//! What the watcher does in every round, and what it remembers in between.

use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use afc_core::{AuthorizedSpendManifest, DistressEnvelope};
use afc_node::{BlockSpend, NodeRpc, RpcError, Theft, Watcher};
use afc_transport::DistressTransport;
use bitcoin::{OutPoint, Txid};
use serde_json::{Value, json};
use tokio::fs;
use tracing::{error, info, warn};

use crate::evidence_file::EvidenceFile;

const SAVE_ATTEMPTS: u32 = 3;
const SAVE_RETRY_INTERVAL: Duration = Duration::from_millis(200);

const DISTRESS_SIGNED: &str = "distress.signed";
const DISTRESS_WITHDRAWN: &str = "distress.withdrawn";
const COIN_SPENT: &str = "coin.spent_in_block";
const COIN_LOST: &str = "alarm.coin_lost_in_block";

/// The institution's list of its own spends.
pub struct ManifestFile {
    path: Option<PathBuf>,
    last_good: AuthorizedSpendManifest,
}

impl ManifestFile {
    /// Without a path no spend is authorized. At startup a file that can not be
    /// read is an error, because there is no earlier one to fall back on.
    pub async fn open(path: Option<PathBuf>) -> Result<Self, Box<dyn Error>> {
        let last_good = match &path {
            Some(path) => read_manifest(path).await?,
            None => AuthorizedSpendManifest::default(),
        };
        Ok(Self { path, last_good })
    }

    /// Reads the file again. If that fails, the last good one stays in use:
    /// without any the watcher would take the institution's own spends for
    /// theft, and if it stopped it would miss one.
    pub async fn refresh(&mut self) -> &AuthorizedSpendManifest {
        if let Some(path) = &self.path {
            match read_manifest(path).await {
                Ok(manifest) => self.last_good = manifest,
                Err(error) => error!(
                    %error,
                    "AUTHORIZED MANIFEST NOT READABLE: using the last good one, \
                     so new spends of your own will be reported as theft"
                ),
            }
        }
        &self.last_good
    }
}

async fn read_manifest(path: &Path) -> Result<AuthorizedSpendManifest, Box<dyn Error>> {
    let text = fs::read_to_string(path)
        .await
        .map_err(|error| format!("{}: {error}", path.display()))?;
    let manifest =
        serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(manifest)
}

pub struct Session {
    watcher: Watcher,
    evidence: EvidenceFile,
    transport: Box<dyn DistressTransport>,
    /// Signed, but not yet both published and on disk.
    pending: Vec<Pending>,
    /// The last theft of each coin that was sent.
    sent: HashMap<OutPoint, Txid>,
    /// Coins whose spend in a block is recorded.
    settled: HashSet<OutPoint>,
}

struct Pending {
    theft: Theft,
    published: bool,
    printed: bool,
}

impl Session {
    pub fn new(
        watcher: Watcher,
        evidence: EvidenceFile,
        transport: Box<dyn DistressTransport>,
    ) -> Self {
        Self {
            watcher,
            evidence,
            transport,
            pending: Vec::new(),
            sent: HashMap::new(),
            settled: HashSet::new(),
        }
    }

    /// One round: reports new thefts in the mempool, then looks for coins that
    /// are already gone. A failure is logged, and the next round tries again.
    ///
    /// The manifest is read after the node has said what spends the coins. The
    /// member lists a spend before broadcasting it, so whatever own spend the
    /// node knows is in the manifest by then.
    ///
    /// `fallback` gets each distress that can not be saved.
    pub async fn round(
        &mut self,
        rpc: &dyn NodeRpc,
        manifest: &mut ManifestFile,
        fallback: &mut dyn Write,
    ) {
        let spends = self.watcher.find_spends(rpc).await;
        let authorized = manifest.refresh().await;
        self.withdraw_authorized(authorized);
        match spends {
            Ok(spends) => self.record_thefts(self.watcher.sign_thefts(&spends, authorized)),
            Err(error) => error!(%error, "mempool check failed, trying again"),
        }
        self.publish().await;
        self.save(fallback).await;

        if let Err(error) = self.check_blocks(rpc, manifest).await {
            error!(%error, "block check failed, trying again");
        }
        self.save(fallback).await;
    }

    /// Drops each distress that was not published yet, if its spend has been
    /// authorized since. The log keeps it, so it says that it no longer counts.
    fn withdraw_authorized(&mut self, authorized: &AuthorizedSpendManifest) {
        let withdrawn = self.pending.extract_if(.., |pending| {
            !pending.published && authorized.is_authorized(&pending.theft.txid.to_string())
        });
        for Pending { theft, .. } in withdrawn {
            warn!(
                coin = %theft.coin,
                txid = %theft.txid,
                "DISTRESS WITHDRAWN, its spend is now in the authorized manifest: \
                 do not pass it on"
            );
            self.evidence.append(
                DISTRESS_WITHDRAWN,
                json!({
                    "coin": theft.coin.to_string(),
                    "txid": theft.txid.to_string(),
                    "reason": "the spend is now in the authorized manifest",
                }),
            );
        }
    }

    /// Records the thefts that were not reported before.
    fn record_thefts(&mut self, thefts: Vec<Theft>) {
        for theft in thefts {
            let known = self.sent.get(&theft.coin) == Some(&theft.txid)
                || self
                    .pending
                    .iter()
                    .any(|p| p.theft.coin == theft.coin && p.theft.txid == theft.txid);
            if known {
                continue;
            }
            warn!(coin = %theft.coin, txid = %theft.txid, "UNAUTHORIZED SPEND, distress signed");
            self.evidence.append(DISTRESS_SIGNED, json!(theft.distress));
            self.pending.push(Pending {
                theft,
                published: false,
                printed: false,
            });
        }
    }

    async fn publish(&mut self) {
        for pending in &mut self.pending {
            if pending.published {
                continue;
            }
            match self.transport.publish(&pending.theft.distress).await {
                Ok(()) => pending.published = true,
                Err(error) => error!(%error, "distress not published, trying again"),
            }
        }
    }

    /// Saves the evidence. Only then do its distresses count as sent. If it
    /// can not be saved, they are printed, because the evidence log is where
    /// the operator takes them from.
    async fn save(&mut self, fallback: &mut dyn Write) {
        let mut attempt = 1;
        while let Err(error) = self.evidence.save() {
            if attempt < SAVE_ATTEMPTS {
                attempt += 1;
                tokio::time::sleep(SAVE_RETRY_INTERVAL).await;
                continue;
            }
            error!(%error, "EVIDENCE LOG NOT WRITTEN, trying again in the next round");
            for pending in &mut self.pending {
                if pending.printed {
                    continue;
                }
                error!(
                    coin = %pending.theft.coin,
                    "this distress is not on disk, pass the line below to miners by hand"
                );
                pending.printed = print_distress(fallback, &pending.theft.distress);
            }
            return;
        }
        for pending in self.pending.extract_if(.., |pending| pending.published) {
            self.sent.insert(pending.theft.coin, pending.theft.txid);
        }
    }

    /// Records each coin that a block spends, once, with an alarm if the
    /// institution did not expect the spend.
    async fn check_blocks(
        &mut self,
        rpc: &dyn NodeRpc,
        manifest: &mut ManifestFile,
    ) -> Result<(), RpcError> {
        for coin in self.watcher.coins() {
            if self.settled.contains(&coin) {
                continue;
            }
            let (kind, detail) = match self.block_spend(rpc, &coin, manifest).await? {
                BlockSpend::None => continue,
                BlockSpend::Expected(txid) => {
                    info!(%coin, %txid, "coin spent in a block, by your own transaction");
                    let detail = json!({ "coin": coin.to_string(), "txid": txid.to_string() });
                    (COIN_SPENT, detail)
                }
                BlockSpend::Unexplained { spender } => {
                    let txid = spender.map(|txid| txid.to_string());
                    error!(
                        %coin,
                        txid = txid.as_deref().unwrap_or("not known to this node"),
                        "ALARM: A REGISTERED COIN IS ALREADY SPENT IN A BLOCK, and no authorized \
                         or recovery spend explains it. A distress can not take it back"
                    );
                    let detail = json!({ "coin": coin.to_string(), "txid": txid });
                    (COIN_LOST, detail)
                }
            };
            // After a restart the log can hold it already.
            if !self.is_recorded(kind, &detail) {
                self.evidence.append(kind, detail);
            }
            self.settled.insert(coin);
        }
        Ok(())
    }

    /// Reads the manifest again before it calls a spend unexplained, because
    /// the member may have listed it after the last time.
    async fn block_spend(
        &self,
        rpc: &dyn NodeRpc,
        coin: &OutPoint,
        manifest: &mut ManifestFile,
    ) -> Result<BlockSpend, RpcError> {
        let known = manifest.last_good.clone();
        let spend = self.watcher.check_blocks(rpc, coin, &known).await?;
        if matches!(spend, BlockSpend::Unexplained { .. }) {
            let authorized = manifest.refresh().await;
            if *authorized != known {
                return self.watcher.check_blocks(rpc, coin, authorized).await;
            }
        }
        Ok(spend)
    }

    fn is_recorded(&self, kind: &str, detail: &Value) -> bool {
        self.evidence
            .events()
            .iter()
            .any(|event| event.kind == kind && event.detail == *detail)
    }
}

fn print_distress(out: &mut dyn Write, distress: &DistressEnvelope) -> bool {
    let printed = serde_json::to_string(distress)
        .map_err(Into::into)
        .and_then(|line| writeln!(out, "{line}"))
        .and_then(|()| out.flush());
    if let Err(error) = &printed {
        error!(%error, "the distress could not be printed either");
    }
    printed.is_ok()
}

#[cfg(test)]
mod tests {
    use std::slice;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use afc_core::EvidenceLog;
    use afc_core::test_support::{
        MEMBER, RECOVERY, THIEF, TriggerCase, coin, pay, recovery, secret_key, signed_spend, theft,
    };
    use afc_node::test_support::MockNode;
    use afc_transport::{InMemoryTransport, TransportError};
    use bitcoin::Transaction;
    use bitcoin::consensus::encode::serialize_hex;
    use tokio::sync::broadcast::Receiver;

    use super::*;
    use crate::evidence_file::Found;
    use crate::test_dir::TestDir;

    /// Watches coins 0 and 1, with the log at this path.
    async fn start(path: &Path) -> (Session, Receiver<Vec<u8>>, Found) {
        let case = TriggerCase::armed();
        let other_recovery = signed_spend(&[coin(1)], vec![pay(RECOVERY, 7_000_000)]);
        let watcher = Watcher::new(
            &case.snapshot,
            &case.trusted_steward_xonly_hex,
            case.expected_network,
            "rec-1",
            secret_key(MEMBER),
            &[
                vec![serialize_hex(&recovery())],
                vec![serialize_hex(&other_recovery)],
            ],
        )
        .expect("starts");
        let transport = InMemoryTransport::new(4);
        let inbox = transport.subscribe().await.expect("subscribes");
        let (evidence, found) = EvidenceFile::open(path).expect("opens");
        (
            Session::new(watcher, evidence, Box::new(transport)),
            inbox,
            found,
        )
    }

    /// Both coins are unspent, apart from this mempool spend of coin 0.
    fn node(spender: Option<&Transaction>) -> MockNode {
        MockNode::default()
            .answer("getblockcount", json!(200))
            .refuse("getmempoolentry", -5, "Transaction not in mempool")
            .refuse("getrawtransaction", -5, "No such mempool transaction")
            .refuse("getblockhash", -1, "Block not available (pruned data)")
            .with_coin(&coin(0), &pay(THIEF, 1))
            .with_coin(&coin(1), &pay(THIEF, 1))
            .with_spend(&coin(0), spender.map(Transaction::compute_txid))
            .with_spend(&coin(1), None)
    }

    async fn round(session: &mut Session, node: &MockNode) -> String {
        let mut manifest = ManifestFile::open(None).await.expect("opens");
        round_with(session, node, &mut manifest).await
    }

    async fn round_with(
        session: &mut Session,
        node: &dyn NodeRpc,
        manifest: &mut ManifestFile,
    ) -> String {
        let mut printed = Vec::new();
        session.round(node, manifest, &mut printed).await;
        String::from_utf8(printed).expect("text")
    }

    fn write_manifest(path: &Path, txids: &[Txid]) -> AuthorizedSpendManifest {
        let txids_hex = txids.iter().map(Txid::to_string).collect();
        let manifest = AuthorizedSpendManifest { txids_hex };
        std::fs::write(path, json!(manifest).to_string()).expect("writes");
        manifest
    }

    /// A node whose first answer to one method arrives just after the member
    /// has listed a transaction.
    struct ListedMeanwhile<'a> {
        node: MockNode,
        method: &'static str,
        manifest: &'a Path,
        listed: Txid,
    }

    #[async_trait::async_trait]
    impl NodeRpc for ListedMeanwhile<'_> {
        async fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
            if method == self.method {
                write_manifest(self.manifest, slice::from_ref(&self.listed));
            }
            self.node.call(method, params).await
        }
    }

    /// Fails until it is told to work, and counts what it published.
    #[derive(Clone, Default)]
    struct FailingTransport {
        works: Arc<AtomicBool>,
        published: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl DistressTransport for FailingTransport {
        async fn publish(&self, _: &DistressEnvelope) -> Result<(), TransportError> {
            if !self.works.load(Ordering::Relaxed) {
                return Err(TransportError::Lagged);
            }
            self.published.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        async fn subscribe(&self) -> Result<Receiver<Vec<u8>>, TransportError> {
            Err(TransportError::Lagged)
        }
    }

    fn events(path: &Path) -> Vec<(String, Value)> {
        let text = std::fs::read_to_string(path).expect("log exists");
        let log = EvidenceLog::from_events(serde_json::from_str(&text).expect("parses"));
        assert!(log.verify_chain());
        log.events()
            .iter()
            .map(|event| (event.kind.clone(), event.detail.clone()))
            .collect()
    }

    #[tokio::test]
    async fn each_theft_is_published_once() {
        let dir = TestDir::new();
        let path = dir.path("evidence.json");
        let (mut session, mut inbox, _) = start(&path).await;
        let bumped = signed_spend(&[coin(0)], vec![pay(THIEF, 1)]);
        for (spender, published) in [
            (None, 0),
            (Some(theft()), 1),
            (Some(theft()), 1),
            (Some(bumped.clone()), 2),
        ] {
            assert_eq!(round(&mut session, &node(spender.as_ref())).await, "");
            assert_eq!(events(&path).len(), published);
        }

        for ((kind, detail), tx) in events(&path).into_iter().zip([theft(), bumped]) {
            let message = inbox.try_recv().expect("published");
            let distress: DistressEnvelope = serde_json::from_slice(&message).expect("parses");
            assert_eq!(
                distress.offending_txids_hex,
                [tx.compute_txid().to_string()]
            );
            let record = &TriggerCase::armed().snapshot.records[0];
            assert_eq!(distress.verify(record), Ok(()));
            assert_eq!(kind, "distress.signed");
            assert_eq!(detail, json!(distress));
        }
        assert!(inbox.try_recv().is_err());
    }

    #[tokio::test]
    async fn distress_that_can_not_be_saved_is_printed_and_saved_later() {
        let dir = TestDir::new();
        std::fs::create_dir(dir.path("logs")).expect("creates");
        let path = dir.path("logs/evidence.json");
        let (mut session, mut inbox, _) = start(&path).await;

        // The disk goes away.
        std::fs::rename(dir.path("logs"), dir.path("away")).expect("renames");
        let node = node(Some(&theft()));
        let printed = round(&mut session, &node).await;
        let distress: DistressEnvelope = serde_json::from_str(&printed).expect("one distress");
        assert_eq!(
            distress.offending_txids_hex,
            [theft().compute_txid().to_string()]
        );
        // The miners did not have to wait for the disk.
        assert!(inbox.try_recv().is_ok());
        assert!(session.sent.is_empty());
        assert_eq!(round(&mut session, &node).await, "");

        std::fs::rename(dir.path("away"), dir.path("logs")).expect("renames");
        assert_eq!(round(&mut session, &node).await, "");
        assert_eq!(events(&path), [("distress.signed".into(), json!(distress))]);
        assert_eq!(session.sent[&coin(0)], theft().compute_txid());
        assert!(inbox.try_recv().is_err());
    }

    #[tokio::test]
    async fn restart_continues_the_log_and_sends_a_live_theft_again() {
        let dir = TestDir::new();
        let path = dir.path("evidence.json");
        let node = node(Some(&theft()));
        let (mut session, _, found) = start(&path).await;
        assert_eq!(found, Found::Nothing);
        round(&mut session, &node).await;
        drop(session);

        let (mut session, mut inbox, found) = start(&path).await;
        assert_eq!(found, Found::Log(1));
        round(&mut session, &node).await;
        assert!(inbox.try_recv().is_ok());
        assert_eq!(events(&path).len(), 2);
    }

    #[tokio::test]
    async fn coin_lost_in_a_block_raises_one_alarm() {
        let dir = TestDir::new();
        let path = dir.path("evidence.json");
        let lost = || node(None).without_coin(&coin(0)).without_coin(&coin(1));
        let expected = |vout| {
            (
                "alarm.coin_lost_in_block".to_string(),
                json!({ "coin": coin(vout).to_string(), "txid": null }),
            )
        };

        let (mut session, mut inbox, _) = start(&path).await;
        round(&mut session, &lost()).await;
        let later = lost();
        round(&mut session, &later).await;
        assert!(!later.methods().contains(&"gettxout".into()));
        assert_eq!(events(&path), [expected(0), expected(1)]);
        assert!(inbox.try_recv().is_err());
        drop(session);

        // The log already has it after a restart.
        let (mut session, _, _) = start(&path).await;
        round(&mut session, &lost()).await;
        assert_eq!(events(&path).len(), 2);
    }

    #[tokio::test]
    async fn recovery_in_a_block_raises_no_alarm() {
        let dir = TestDir::new();
        let path = dir.path("evidence.json");
        let (mut session, _, _) = start(&path).await;
        let node = node(None)
            .without_coin(&coin(0))
            .with_transaction(&recovery());
        round(&mut session, &node).await;
        let txid = recovery().compute_txid().to_string();
        assert_eq!(
            events(&path),
            [(
                "coin.spent_in_block".to_string(),
                json!({ "coin": coin(0).to_string(), "txid": txid })
            )]
        );
    }

    #[tokio::test]
    async fn failed_mempool_check_does_not_hide_a_lost_coin() {
        let dir = TestDir::new();
        let path = dir.path("evidence.json");
        let (mut session, _, _) = start(&path).await;
        let node = node(None)
            .refuse("gettxspendingprevout", -32601, "Method not found")
            .without_coin(&coin(0));
        round(&mut session, &node).await;
        assert_eq!(events(&path)[0].0, "alarm.coin_lost_in_block");
    }

    /// The member lists a spend and broadcasts it while a round is running.
    #[tokio::test]
    async fn own_spend_listed_during_the_check_is_not_a_theft() {
        let dir = TestDir::new();
        let (path, manifest_path) = (dir.path("evidence.json"), dir.path("manifest.json"));
        let other = signed_spend(&[coin(1)], vec![pay(THIEF, 1)]).compute_txid();
        for (listed, thefts) in [(theft().compute_txid(), 0), (other, 1)] {
            write_manifest(&manifest_path, &[]);
            let mut manifest = ManifestFile::open(Some(manifest_path.clone()))
                .await
                .expect("reads");
            let (mut session, mut inbox, _) = start(&path).await;
            let node = ListedMeanwhile {
                node: node(Some(&theft())),
                method: "gettxspendingprevout",
                manifest: &manifest_path,
                listed,
            };
            round_with(&mut session, &node, &mut manifest).await;
            assert_eq!(events(&path).len(), thefts);
            assert_eq!(inbox.try_recv().is_ok(), thefts == 1);
        }
    }

    #[tokio::test]
    async fn own_spend_listed_during_the_block_check_raises_no_alarm() {
        let dir = TestDir::new();
        let (path, manifest_path) = (dir.path("evidence.json"), dir.path("manifest.json"));
        write_manifest(&manifest_path, &[]);
        let mut manifest = ManifestFile::open(Some(manifest_path.clone()))
            .await
            .expect("reads");
        let (mut session, _, _) = start(&path).await;
        let node = ListedMeanwhile {
            node: node(None).without_coin(&coin(0)).with_transaction(&theft()),
            method: "gettxout",
            manifest: &manifest_path,
            listed: theft().compute_txid(),
        };
        round_with(&mut session, &node, &mut manifest).await;
        let kinds: Vec<_> = events(&path).into_iter().map(|(kind, _)| kind).collect();
        assert_eq!(kinds, ["coin.spent_in_block"]);
    }

    #[tokio::test]
    async fn unreadable_manifest_does_not_hide_a_theft_or_forget_own_spends() {
        let dir = TestDir::new();
        let (path, manifest_path) = (dir.path("evidence.json"), dir.path("manifest.json"));
        let bumped = signed_spend(&[coin(0)], vec![pay(THIEF, 1)]);
        write_manifest(&manifest_path, &[bumped.compute_txid()]);
        let mut manifest = ManifestFile::open(Some(manifest_path.clone()))
            .await
            .expect("reads");
        std::fs::write(&manifest_path, "{").expect("writes");
        let (mut session, _, _) = start(&path).await;
        for (spender, thefts) in [(bumped, 0), (theft(), 1)] {
            round_with(&mut session, &node(Some(&spender)), &mut manifest).await;
            assert_eq!(events(&path).len(), thefts);
        }
    }

    #[tokio::test]
    async fn unpublished_distress_is_dropped_once_the_spend_is_authorized() {
        let dir = TestDir::new();
        let (path, manifest_path) = (dir.path("evidence.json"), dir.path("manifest.json"));
        let own = theft().compute_txid();
        // The mempool check itself may fail in the round that drops it.
        for mempool_answers in [true, false] {
            write_manifest(&manifest_path, &[]);
            let mut manifest = ManifestFile::open(Some(manifest_path.clone()))
                .await
                .expect("reads");
            let _ = std::fs::remove_file(&path);
            let (mut session, _, _) = start(&path).await;
            let transport = FailingTransport::default();
            session.transport = Box::new(transport.clone());

            round_with(&mut session, &node(Some(&theft())), &mut manifest).await;
            assert_eq!(session.pending.len(), 1);

            write_manifest(&manifest_path, slice::from_ref(&own));
            transport.works.store(true, Ordering::Relaxed);
            let mut later = node(Some(&theft()));
            if !mempool_answers {
                later = later.refuse("gettxspendingprevout", -28, "Loading");
            }
            for _ in 0..2 {
                round_with(&mut session, &later, &mut manifest).await;
            }
            assert_eq!(transport.published.load(Ordering::Relaxed), 0);
            assert!(session.pending.is_empty());
            // The operator may have passed on the one in the log by hand.
            let log = events(&path);
            assert_eq!(log.len(), 2);
            assert_eq!(
                log[1],
                (
                    "distress.withdrawn".to_string(),
                    json!({
                        "coin": coin(0).to_string(),
                        "txid": own.to_string(),
                        "reason": "the spend is now in the authorized manifest",
                    })
                )
            );
        }
    }

    #[tokio::test]
    async fn last_good_manifest_stays_in_use() {
        let dir = TestDir::new();
        let path = dir.path("manifest.json");
        assert!(ManifestFile::open(Some(path.clone())).await.is_err());

        let write = |txids: &[Txid]| write_manifest(&path, txids);
        let own = theft().compute_txid();
        let good = write(slice::from_ref(&own));
        let mut file = ManifestFile::open(Some(path.clone())).await.expect("reads");
        assert_eq!(file.refresh().await, &good);

        std::fs::write(&path, "{").expect("writes");
        assert_eq!(file.refresh().await, &good);
        std::fs::remove_file(&path).expect("removes");
        assert_eq!(file.refresh().await, &good);

        let newer = write(&[own, recovery().compute_txid()]);
        assert_eq!(file.refresh().await, &newer);
    }
}
