//! Finds spends of a member's registered outpoints that the member did not
//! authorize, and writes the signed distress messages about them.

use std::collections::{BTreeSet, HashSet};

use afc_core::{
    AuthorizedSpendManifest, CircleNetwork, DistressEnvelope, MemberIdentity, PROTOCOL_VERSION,
    RegistrationRecord, RegistrySnapshot, SigningError, TriggerVerdict, check_recovery,
};
use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::secp256k1::SecretKey;
use bitcoin::{OutPoint, Transaction, Txid};

use crate::rpc::{
    NodeRpc, RpcError, confirmed_output, get_block, get_block_count, get_transaction, mempool_fee,
    spending_txid,
};

/// How far back to look for the transaction that spent a coin. About a day.
const BLOCKS_SEARCHED: usize = 144;

/// Bitcoin Core's code for, among others, a block that it has pruned.
const RPC_MISC_ERROR: i64 = -1;

/// Why a [`Watcher`] can not start. These are found at startup, because at the
/// time of a theft it is too late to fix them. Ladders and rungs count from 1.
#[derive(Debug, PartialEq, thiserror::Error)]
pub enum WatcherError {
    #[error("registry snapshot: {0}")]
    Snapshot(#[from] SigningError),
    #[error("the snapshot has no record {0}")]
    NotRegistered(String),
    #[error("no recovery ladder for the registered coin {0}")]
    NoLadder(OutPoint),
    #[error("two recovery ladders for the coin {0}")]
    RepeatedLadder(OutPoint),
    #[error("recovery ladder {0} is empty")]
    EmptyLadder(usize),
    #[error("recovery ladder {ladder}: rung {rung} is not a transaction")]
    NotATransaction { ladder: usize, rung: usize },
    #[error(
        "recovery ladder {ladder}: rung {rung} spends {found}, but the ladder is for {coin} \
         and may spend no other coin"
    )]
    SpendsAnotherCoin {
        ladder: usize,
        rung: usize,
        coin: OutPoint,
        found: OutPoint,
    },
    #[error("recovery ladder {ladder}: miners would refuse rung {rung}: {reason:?}")]
    UnusableRung {
        ladder: usize,
        rung: usize,
        reason: TriggerVerdict,
    },
    #[error(
        "recovery ladder {0}: rung 1, the one that is sent, pays nothing to the recovery address"
    )]
    FirstRungRecoversNothing(usize),
    #[error(
        "recovery ladder {ladder}: the outputs of rung {rung} are not worth less than those of \
         the one before"
    )]
    ValueNotFalling { ladder: usize, rung: usize },
}

/// A registered coin and the transactions that take it back.
struct WatchedCoin {
    outpoint: OutPoint,
    first_rung_hex: String,
    ladder_txids: BTreeSet<Txid>,
}

/// A spend of a registered coin in the mempool that is not a recovery. It may
/// be the member's own.
#[derive(Debug, Clone, PartialEq)]
pub struct Spend {
    coin: OutPoint,
    txid: Txid,
    seen_height: u64,
}

/// A spend in the mempool that the member did not authorize.
#[derive(Debug, Clone, PartialEq)]
pub struct Theft {
    pub coin: OutPoint,
    pub txid: Txid,
    /// Signed, with the first rung of this coin's ladder.
    pub distress: DistressEnvelope,
}

/// What the blocks of the node say about a registered coin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockSpend {
    /// No block spends the coin, or the coin is not in a block yet.
    None,
    /// An authorized spend or a recovery of this coin is in a block.
    Expected(Txid),
    /// The coin is gone, and nothing that the node can show explains it. The
    /// spender is `None` if the node can not show that either.
    Unexplained { spender: Option<Txid> },
}

/// Watches one registration record.
pub struct Watcher {
    network: CircleNetwork,
    snapshot_id: String,
    record_id: String,
    effective_height: u64,
    coins: Vec<WatchedCoin>,
    member_key: SecretKey,
}

impl Watcher {
    /// `ladders` holds one ladder for each registered coin, in any order. A
    /// ladder is the raw recovery transactions as hex, first rung first.
    ///
    /// Every rung may spend only the coin of its ladder. A rung for two coins
    /// would also move, or burn to fees, the one that was not stolen.
    pub fn new(
        snapshot: &RegistrySnapshot,
        trusted_steward_xonly_hex: &str,
        network: CircleNetwork,
        record_id: &str,
        member_key: SecretKey,
        ladders: &[Vec<String>],
    ) -> Result<Self, WatcherError> {
        if snapshot.network != network {
            return Err(SigningError::NetworkMismatch {
                expected: network,
                found: snapshot.network,
            }
            .into());
        }
        snapshot.verify(trusted_steward_xonly_hex)?;
        let record = snapshot
            .find_record(record_id)
            .ok_or_else(|| WatcherError::NotRegistered(record_id.to_string()))?;
        if !MemberIdentity::from_secret(&member_key).same_key(&record.member) {
            return Err(SigningError::MemberKeyMismatch.into());
        }

        let mut coins: Vec<WatchedCoin> = Vec::with_capacity(ladders.len());
        for (index, ladder) in ladders.iter().enumerate() {
            let coin = read_ladder(index + 1, ladder, record, network)?;
            if coins.iter().any(|other| other.outpoint == coin.outpoint) {
                return Err(WatcherError::RepeatedLadder(coin.outpoint));
            }
            coins.push(coin);
        }
        for registered in &record.outpoints {
            let txid: Txid = registered
                .txid_hex
                .parse()
                .map_err(|_| SigningError::BadTxid(registered.txid_hex.clone()))?;
            let outpoint = OutPoint {
                txid,
                vout: registered.vout,
            };
            if !coins.iter().any(|coin| coin.outpoint == outpoint) {
                return Err(WatcherError::NoLadder(outpoint));
            }
        }

        Ok(Self {
            network,
            snapshot_id: snapshot.snapshot_id.clone(),
            record_id: record.record_id.clone(),
            effective_height: record.effective_height,
            coins,
            member_key,
        })
    }

    /// The registered coins.
    pub fn coins(&self) -> impl Iterator<Item = OutPoint> + '_ {
        self.coins.iter().map(|coin| coin.outpoint)
    }

    /// [`Self::find_spends`] and [`Self::sign_thefts`] in one, for a manifest
    /// that does not change in between.
    pub async fn check(
        &self,
        rpc: &dyn NodeRpc,
        authorized: &AuthorizedSpendManifest,
    ) -> Result<Vec<Theft>, RpcError> {
        let spends = self.find_spends(rpc).await?;
        Ok(self.sign_thefts(&spends, authorized))
    }

    /// Asks the node which mempool transactions spend the registered coins,
    /// leaving out the recoveries.
    pub async fn find_spends(&self, rpc: &dyn NodeRpc) -> Result<Vec<Spend>, RpcError> {
        let mut found = Vec::new();
        for coin in &self.coins {
            // Once a recovery has replaced the theft, it is what spends the
            // coin.
            if let Some(txid) = spending_txid(rpc, &coin.outpoint).await?
                && !coin.ladder_txids.contains(&txid)
            {
                found.push((coin.outpoint, txid));
            }
        }
        if found.is_empty() {
            return Ok(Vec::new());
        }

        let seen_height = get_block_count(rpc).await?;
        let spends = found.into_iter().map(|(coin, txid)| Spend {
            coin,
            txid,
            seen_height,
        });
        Ok(spends.collect())
    }

    /// Signs one distress for each stolen coin, because a recovery takes back
    /// one coin. A theft that is still in the mempool is returned again on
    /// every call.
    ///
    /// `authorized` must have been read after `spends` were found. In an older
    /// one, a spend that the member listed and broadcast since is missing, and
    /// would be taken for a theft.
    pub fn sign_thefts(
        &self,
        spends: &[Spend],
        authorized: &AuthorizedSpendManifest,
    ) -> Vec<Theft> {
        let mut thefts = Vec::new();
        for spend in spends {
            let Some(coin) = self.coins.iter().find(|coin| coin.outpoint == spend.coin) else {
                continue;
            };
            if coin.expects(&spend.txid, authorized) {
                continue;
            }
            let mut distress = DistressEnvelope {
                protocol_version: PROTOCOL_VERSION,
                network: self.network,
                registry_snapshot_id: self.snapshot_id.clone(),
                registration_record_id: self.record_id.clone(),
                offending_txids_hex: vec![spend.txid.to_string()],
                recovery_tx_hex: coin.first_rung_hex.clone(),
                first_seen_height: spend.seen_height,
                institution_signature_hex: String::new(),
            };
            distress.sign(&self.member_key);
            thefts.push(Theft {
                coin: coin.outpoint,
                txid: spend.txid,
                distress,
            });
        }
        thefts
    }

    /// Asks whether a block spends a registered coin, and what spent it.
    ///
    /// The node can always tell that a coin is gone. It can show the spender
    /// only if that is in one of the last blocks, or if it keeps a transaction
    /// index and the spender is one that the member expects. An old spend by
    /// the member can therefore come out as unexplained, but a theft is never
    /// reported as expected.
    pub async fn check_blocks(
        &self,
        rpc: &dyn NodeRpc,
        outpoint: &OutPoint,
        authorized: &AuthorizedSpendManifest,
    ) -> Result<BlockSpend, RpcError> {
        let Some(coin) = self.coins.iter().find(|coin| coin.outpoint == *outpoint) else {
            return Ok(BlockSpend::None);
        };
        if confirmed_output(rpc, outpoint).await?.is_some()
            || mempool_fee(rpc, &outpoint.txid).await?.is_some()
        {
            return Ok(BlockSpend::None);
        }

        // A node that is still catching up may not have seen the coin yet.
        let tip = get_block_count(rpc).await?;
        if tip < self.effective_height {
            return Err(RpcError::UnexpectedAnswer {
                method: "getblockcount".to_string(),
                detail: format!(
                    "the node is at block {tip}, before the registration at {}",
                    self.effective_height
                ),
            });
        }

        if let Some(txid) = find_recent_spend(rpc, outpoint, tip).await? {
            return Ok(if coin.expects(&txid, authorized) {
                BlockSpend::Expected(txid)
            } else {
                BlockSpend::Unexplained {
                    spender: Some(txid),
                }
            });
        }
        let authorized_txids = authorized
            .txids_hex
            .iter()
            .filter_map(|txid| txid.parse().ok());
        for txid in coin.ladder_txids.iter().copied().chain(authorized_txids) {
            match get_transaction(rpc, &txid).await {
                Ok(tx) if spends(&tx, outpoint) => return Ok(BlockSpend::Expected(txid)),
                Ok(_) => {}
                Err(error) if error.is_unknown_transaction() => {}
                Err(error) => return Err(error),
            }
        }
        Ok(BlockSpend::Unexplained { spender: None })
    }
}

impl WatchedCoin {
    /// Whether the member itself made this spend of the coin.
    fn expects(&self, txid: &Txid, authorized: &AuthorizedSpendManifest) -> bool {
        self.ladder_txids.contains(txid) || authorized.is_authorized(&txid.to_string())
    }
}

/// Checks a ladder as a miner would check each rung, apart from the fee, which
/// depends on the time of the theft. The first input decides which coin the
/// ladder is for.
///
/// All rungs spend that one coin, so a rung pays a higher fee than the one
/// before exactly if its outputs are worth less.
fn read_ladder(
    ladder: usize,
    rungs_hex: &[String],
    record: &RegistrationRecord,
    network: CircleNetwork,
) -> Result<WatchedCoin, WatcherError> {
    let first_rung_hex = rungs_hex.first().ok_or(WatcherError::EmptyLadder(ladder))?;
    let mut coin = None;
    let mut ladder_txids = BTreeSet::new();
    let mut previous_value = None;
    for (index, tx_hex) in rungs_hex.iter().enumerate() {
        let rung = index + 1;
        let tx: Transaction =
            deserialize_hex(tx_hex).map_err(|_| WatcherError::NotATransaction { ladder, rung })?;
        for txin in &tx.input {
            let found = txin.previous_output;
            let coin = *coin.get_or_insert(found);
            if found != coin {
                return Err(WatcherError::SpendsAnotherCoin {
                    ladder,
                    rung,
                    coin,
                    found,
                });
            }
        }
        check_recovery(&tx, record, &HashSet::from_iter(coin), network).map_err(|reason| {
            WatcherError::UnusableRung {
                ladder,
                rung,
                reason,
            }
        })?;

        // As u128, because a sum of absurd values must not wrap around.
        let value: u128 = tx
            .output
            .iter()
            .map(|output| u128::from(output.value.to_sat()))
            .sum();
        match previous_value {
            // Outputs that do not pay the recovery address are worth nothing,
            // as checked above.
            None if value == 0 => return Err(WatcherError::FirstRungRecoversNothing(ladder)),
            Some(previous) if value >= previous => {
                return Err(WatcherError::ValueNotFalling { ladder, rung });
            }
            _ => previous_value = Some(value),
        }
        ladder_txids.insert(tx.compute_txid());
    }
    Ok(WatchedCoin {
        // Every rung passed the check above, so each spends a coin.
        outpoint: coin.ok_or(WatcherError::EmptyLadder(ladder))?,
        first_rung_hex: first_rung_hex.clone(),
        ladder_txids,
    })
}

/// Looks through the latest blocks, newest first, for the transaction that
/// spends a coin.
async fn find_recent_spend(
    rpc: &dyn NodeRpc,
    outpoint: &OutPoint,
    tip: u64,
) -> Result<Option<Txid>, RpcError> {
    for height in (0..=tip).rev().take(BLOCKS_SEARCHED) {
        let block = match get_block(rpc, height).await {
            Ok(block) => block,
            // Older blocks are pruned too.
            Err(RpcError::Rpc {
                code: RPC_MISC_ERROR,
                ..
            }) => return Ok(None),
            Err(error) => return Err(error),
        };
        if let Some(tx) = block.txdata.iter().find(|tx| spends(tx, outpoint)) {
            return Ok(Some(tx.compute_txid()));
        }
    }
    Ok(None)
}

fn spends(tx: &Transaction, outpoint: &OutPoint) -> bool {
    tx.input
        .iter()
        .any(|txin| txin.previous_output == *outpoint)
}

#[cfg(test)]
mod tests {
    use afc_core::test_support::{
        MEMBER, RECOVERY, THIEF, TriggerCase, coin, op_return, pay, recovery, secret_key,
        signed_spend, theft,
    };
    use bitcoin::block::{self, Block};
    use bitcoin::consensus::encode::serialize_hex;
    use bitcoin::hashes::Hash;
    use bitcoin::{BlockHash, CompactTarget, TxMerkleNode, Witness};
    use serde_json::json;

    use super::*;
    use crate::test_support::MockNode;

    fn second_rung() -> Transaction {
        signed_spend(&[coin(0)], vec![op_return(0)])
    }

    /// Takes back coin 1.
    fn other_recovery() -> Transaction {
        signed_spend(&[coin(1)], vec![pay(RECOVERY, 7_000_000)])
    }

    fn ladder(rungs: &[Transaction]) -> Vec<String> {
        rungs.iter().map(serialize_hex).collect()
    }

    fn ladders() -> [Vec<String>; 2] {
        // Not in the order of the record.
        [
            ladder(&[other_recovery()]),
            ladder(&[recovery(), second_rung()]),
        ]
    }

    /// Watches record `rec-1`, which registers coins 0 and 1.
    fn start(member_seed: u8, ladders: &[Vec<String>]) -> Result<Watcher, WatcherError> {
        let case = TriggerCase::armed();
        Watcher::new(
            &case.snapshot,
            &case.trusted_steward_xonly_hex,
            CircleNetwork::Regtest,
            "rec-1",
            secret_key(member_seed),
            ladders,
        )
    }

    fn watcher() -> Watcher {
        start(MEMBER, &ladders()).expect("starts")
    }

    fn node(coin_0_spender: Option<Txid>, coin_1_spender: Option<Txid>) -> MockNode {
        MockNode::default()
            .answer("getblockcount", json!(200))
            .with_spend(&coin(0), coin_0_spender)
            .with_spend(&coin(1), coin_1_spender)
    }

    fn authorizing(txids: &[Txid]) -> AuthorizedSpendManifest {
        AuthorizedSpendManifest {
            txids_hex: txids
                .iter()
                .map(|txid| txid.to_string().to_uppercase())
                .collect(),
        }
    }

    fn block(nonce: u32, txdata: Vec<Transaction>) -> Block {
        Block {
            header: block::Header {
                version: block::Version::TWO,
                prev_blockhash: BlockHash::all_zeros(),
                merkle_root: TxMerkleNode::all_zeros(),
                time: 0,
                bits: CompactTarget::from_consensus(0),
                nonce,
            },
            txdata,
        }
    }

    #[tokio::test]
    async fn unauthorized_spend_gives_a_distress_that_arms() {
        let mut case = TriggerCase::armed();
        let thefts = watcher()
            .check(&node(Some(theft().compute_txid()), None), &case.authorized)
            .await
            .expect("node answers");

        let [found] = thefts.as_slice() else {
            panic!("one theft expected, found {thefts:?}");
        };
        assert_eq!((found.coin, found.txid), (coin(0), theft().compute_txid()));
        assert_eq!(found.distress.recovery_tx_hex, serialize_hex(&recovery()));
        assert_eq!(found.distress.first_seen_height, 200);
        case.distress = found.distress.clone();
        assert_eq!(case.evaluate(), TriggerVerdict::Armed);
    }

    #[tokio::test]
    async fn every_stolen_coin_gets_its_own_recovery() {
        let other = signed_spend(&[coin(1)], vec![pay(THIEF, 1)]);
        let both = signed_spend(&[coin(0), coin(1)], vec![pay(THIEF, 1)]);
        for [spender_0, spender_1] in [[theft(), other], [both.clone(), both]] {
            let (txid_0, txid_1) = (spender_0.compute_txid(), spender_1.compute_txid());
            let mut thefts = watcher()
                .check(
                    &node(Some(txid_0), Some(txid_1)),
                    &AuthorizedSpendManifest::default(),
                )
                .await
                .expect("node answers");
            thefts.sort_by_key(|theft| theft.coin);

            assert_eq!(thefts.len(), 2);
            for (theft, (outpoint, spender, rung)) in thefts.into_iter().zip([
                (coin(0), spender_0, recovery()),
                (coin(1), spender_1, other_recovery()),
            ]) {
                assert_eq!(theft.coin, outpoint);
                assert_eq!(theft.distress.recovery_tx_hex, serialize_hex(&rung));
                assert_eq!(
                    theft.distress.offending_txids_hex,
                    [spender.compute_txid().to_string()]
                );
                let mut case = TriggerCase::with_txs(&spender, &rung);
                case.distress = theft.distress;
                assert_eq!(case.evaluate(), TriggerVerdict::Armed);
            }
        }
    }

    #[tokio::test]
    async fn unspent_authorized_and_recovery_spends_are_quiet() {
        for spender in [
            None,
            Some(theft().compute_txid()),
            Some(recovery().compute_txid()),
            Some(second_rung().compute_txid()),
        ] {
            let thefts = watcher()
                .check(
                    &node(spender, None),
                    &authorizing(&[theft().compute_txid()]),
                )
                .await
                .expect("node answers");
            assert_eq!(thefts, []);
        }
    }

    #[tokio::test]
    async fn recovery_is_never_named_beside_a_theft() {
        let other = signed_spend(&[coin(1)], vec![pay(THIEF, 1)]).compute_txid();
        let thefts = watcher()
            .check(
                &node(Some(recovery().compute_txid()), Some(other)),
                &AuthorizedSpendManifest::default(),
            )
            .await
            .expect("node answers");
        assert_eq!(thefts.len(), 1);
        assert_eq!(thefts[0].distress.offending_txids_hex, [other.to_string()]);
    }

    #[tokio::test]
    async fn node_failure_is_not_reported_as_quiet() {
        // The mock refuses the question about coin 1.
        let node = MockNode::default().with_spend(&coin(0), None);
        assert!(
            watcher()
                .check(&node, &AuthorizedSpendManifest::default())
                .await
                .is_err()
        );
    }

    /// A node on which coin 0 is gone, and blocks 199 and 200 hold these
    /// transactions. Older blocks are pruned.
    fn node_after(older: Vec<Transaction>, newer: Vec<Transaction>) -> MockNode {
        MockNode::default()
            .answer("getblockcount", json!(200))
            .refuse("getmempoolentry", -5, "Transaction not in mempool")
            .refuse("getrawtransaction", -5, "No such mempool transaction")
            .refuse("getblockhash", -1, "Block not available (pruned data)")
            .without_coin(&coin(0))
            .with_block(199, &block(199, older))
            .with_block(200, &block(200, newer))
    }

    async fn check_coin_0(node: &MockNode, authorized: &[Txid]) -> BlockSpend {
        watcher()
            .check_blocks(node, &coin(0), &authorizing(authorized))
            .await
            .expect("node answers")
    }

    #[tokio::test]
    async fn coin_that_no_block_spends_is_quiet() {
        let unspent = MockNode::default().with_coin(&coin(0), &pay(THIEF, 1));
        assert_eq!(check_coin_0(&unspent, &[]).await, BlockSpend::None);

        // The transaction that creates the coin is still in the mempool.
        let unconfirmed = node_after(vec![], vec![])
            .answer("getmempoolentry", json!({ "fees": { "base": 0.1 } }));
        assert_eq!(check_coin_0(&unconfirmed, &[]).await, BlockSpend::None);
    }

    #[tokio::test]
    async fn theft_in_a_block_is_found_and_named() {
        let stolen = BlockSpend::Unexplained {
            spender: Some(theft().compute_txid()),
        };
        let unrelated = signed_spend(&[coin(9)], vec![pay(THIEF, 1)]);
        for node in [
            node_after(vec![], vec![unrelated.clone(), theft()]),
            node_after(vec![theft()], vec![unrelated.clone()]),
        ] {
            // Another transaction being authorized explains nothing.
            assert_eq!(
                check_coin_0(&node, &[unrelated.compute_txid()]).await,
                stolen
            );
        }
    }

    #[tokio::test]
    async fn own_spend_in_a_block_is_expected() {
        for own in [theft(), recovery(), second_rung()] {
            let txid = own.compute_txid();
            let authorized = [theft().compute_txid()];
            let recent = node_after(vec![], vec![own.clone()]);
            assert_eq!(
                check_coin_0(&recent, &authorized).await,
                BlockSpend::Expected(txid)
            );

            // Too old for the block search, but the node has an index.
            let indexed = node_after(vec![], vec![]).with_transaction(&own);
            assert_eq!(
                check_coin_0(&indexed, &authorized).await,
                BlockSpend::Expected(txid)
            );
        }
    }

    #[tokio::test]
    async fn unknown_spender_is_unexplained() {
        let unknown = BlockSpend::Unexplained { spender: None };
        assert_eq!(
            check_coin_0(&node_after(vec![], vec![]), &[]).await,
            unknown
        );

        // This authorized transaction exists, but spends another coin.
        let elsewhere = signed_spend(&[coin(9)], vec![pay(THIEF, 1)]);
        let node = node_after(vec![], vec![]).with_transaction(&elsewhere);
        assert_eq!(
            check_coin_0(&node, &[elsewhere.compute_txid()]).await,
            unknown
        );

        // No answer is not the same as a coin that is gone, and nor is a node
        // that has not reached the registration at block 100.
        for node in [
            node_after(vec![], vec![]).lose_answer("getblockcount"),
            node_after(vec![], vec![]).answer("getblockcount", json!(99)),
        ] {
            assert!(
                watcher()
                    .check_blocks(&node, &coin(0), &AuthorizedSpendManifest::default())
                    .await
                    .is_err()
            );
        }
    }

    #[test]
    fn wrong_key_refused() {
        assert_eq!(
            start(THIEF, &ladders()).err(),
            Some(WatcherError::Snapshot(SigningError::MemberKeyMismatch))
        );
    }

    #[test]
    fn every_registered_coin_needs_exactly_one_ladder() {
        let [ladder_1, ladder_0] = ladders();
        assert_eq!(
            start(MEMBER, &[]).err(),
            Some(WatcherError::NoLadder(coin(0)))
        );
        assert_eq!(
            start(MEMBER, std::slice::from_ref(&ladder_0)).err(),
            Some(WatcherError::NoLadder(coin(1)))
        );
        assert_eq!(
            start(
                MEMBER,
                &[ladder_0.clone(), ladder_1.clone(), ladder_0.clone()]
            )
            .err(),
            Some(WatcherError::RepeatedLadder(coin(0)))
        );
        assert_eq!(
            start(MEMBER, &[ladder_0, ladder_1, vec![]]).err(),
            Some(WatcherError::EmptyLadder(3))
        );
    }

    #[test]
    fn unusable_rung_refused() {
        // The bad rung comes second, and only in the second ladder.
        let start_with = |bad_rung: String| {
            let mut ladders = ladders();
            ladders[1][1] = bad_rung;
            start(MEMBER, &ladders).err()
        };
        assert_eq!(
            start_with("deadbeef00".into()),
            Some(WatcherError::NotATransaction { ladder: 2, rung: 2 })
        );

        // Burning coin 1 as well is what a ladder for one coin rules out.
        for coins in [vec![coin(0), coin(1)], vec![coin(1)]] {
            let burn = signed_spend(&coins, vec![op_return(0)]);
            assert_eq!(
                start_with(serialize_hex(&burn)),
                Some(WatcherError::SpendsAnotherCoin {
                    ladder: 2,
                    rung: 2,
                    coin: coin(0),
                    found: coin(1),
                })
            );
        }

        let mut unsigned = recovery();
        unsigned.input[0].witness = Witness::new();
        for (bad_rung, reason) in [
            (unsigned, TriggerVerdict::RecoveryInputUnsigned(coin(0))),
            (
                signed_spend(&[coin(0)], vec![]),
                TriggerVerdict::RecoveryHasNoOutputs,
            ),
            (
                signed_spend(&[coin(0)], vec![pay(THIEF, 1)]),
                TriggerVerdict::RecoveryPaysElsewhere { output_index: 0 },
            ),
        ] {
            assert_eq!(
                start_with(serialize_hex(&bad_rung)),
                Some(WatcherError::UnusableRung {
                    ladder: 2,
                    rung: 2,
                    reason,
                })
            );
        }
    }

    /// The first rung is the one that gets sent, so it has to save something.
    #[test]
    fn first_rung_that_recovers_nothing_refused() {
        let [other_ladder, _] = ladders();
        let nothing = signed_spend(&[coin(0)], vec![pay(RECOVERY, 0)]);
        for rungs in [
            vec![second_rung()],
            vec![second_rung(), recovery()],
            vec![nothing],
        ] {
            assert_eq!(
                start(MEMBER, &[other_ladder.clone(), ladder(&rungs)])
                    .err()
                    .map(|error| error.to_string()),
                Some("recovery ladder 2: rung 1, the one that is sent, pays nothing to the recovery address".into())
            );
        }
    }

    #[test]
    fn ladder_whose_value_does_not_fall_refused() {
        let [other_ladder, _] = ladders();
        let rung = |sats: &[u64]| {
            let outputs = sats.iter().map(|sats| pay(RECOVERY, *sats)).collect();
            signed_spend(&[coin(0)], outputs)
        };
        let start_with = |rungs: &[Transaction]| {
            start(MEMBER, &[other_ladder.clone(), ladder(rungs)])
                .err()
                .map(|error| error.to_string())
        };
        // The sum counts, not the largest output.
        assert_eq!(
            start_with(&[rung(&[5_000, 4_000]), rung(&[8_999]), second_rung()]),
            None
        );
        for (rungs, bad) in [
            (vec![rung(&[9_000]), rung(&[9_000])], 2),
            (vec![rung(&[9_000]), rung(&[9_001])], 2),
            (vec![rung(&[5_000]), rung(&[3_000, 3_000])], 2),
            (vec![rung(&[9_000]), rung(&[8_000]), rung(&[8_500])], 3),
            (vec![rung(&[9_000]), second_rung(), second_rung()], 3),
            // More than any sum of u64 values can hold.
            (vec![rung(&[9_000]), rung(&[u64::MAX, u64::MAX])], 2),
        ] {
            assert_eq!(
                start_with(&rungs),
                Some(format!(
                    "recovery ladder 2: the outputs of rung {bad} are not worth less than those of the one before"
                ))
            );
        }
    }

    #[test]
    fn ladder_for_an_unregistered_coin_refused() {
        let [ladder_1, ladder_0] = ladders();
        let stray = ladder(&[signed_spend(&[coin(9)], vec![pay(RECOVERY, 1)])]);
        assert_eq!(
            start(MEMBER, &[ladder_0, ladder_1, stray]).err(),
            Some(WatcherError::UnusableRung {
                ladder: 3,
                rung: 1,
                reason: TriggerVerdict::RecoveryInputNotRegistered(coin(9)),
            })
        );
    }

    #[test]
    fn unusable_registry_refused() {
        let case = TriggerCase::armed();
        let start = |steward: &str, network, record_id: &str| {
            Watcher::new(
                &case.snapshot,
                steward,
                network,
                record_id,
                secret_key(MEMBER),
                &ladders(),
            )
            .err()
        };
        let steward = case.trusted_steward_xonly_hex.as_str();
        assert_eq!(start(steward, CircleNetwork::Regtest, "rec-1"), None);
        assert_eq!(
            start(steward, CircleNetwork::Regtest, "rec-9"),
            Some(WatcherError::NotRegistered("rec-9".into()))
        );
        assert!(matches!(
            start(steward, CircleNetwork::Signet, "rec-1"),
            Some(WatcherError::Snapshot(SigningError::NetworkMismatch { .. }))
        ));
        assert_eq!(
            start(&"11".repeat(32), CircleNetwork::Regtest, "rec-1"),
            Some(WatcherError::Snapshot(SigningError::StewardKeyMismatch))
        );
    }
}
