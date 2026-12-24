use std::error::Error;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use afc_core::{AuthorizedSpendManifest, CircleNetwork, EvidenceLog, RegistrySnapshot};
use afc_node::rpc::check_chain;
use afc_node::{HttpNodeRpc, NodeRpc, RpcConfig, Watcher};
use afc_transport::{DistressTransport, InMemoryTransport, NostrRelayConfig, NostrTransport};
use clap::Parser;
use secp256k1::SecretKey;
use serde::Deserialize;
use tokio::fs;
use tracing::{error, info, warn};
use tracing_subscriber::filter::{EnvFilter, LevelFilter};

#[derive(Parser)]
#[command(name = "afc-watch", about = "Institution Anti-Fraud Circle watcher")]
struct Cli {
    #[arg(long, default_value = "regtest")]
    network: String,
    #[arg(long)]
    rpc_url: String,
    #[arg(long, default_value = "afc")]
    rpc_user: String,
    #[arg(long, default_value = "afc")]
    rpc_password: String,
    #[arg(long)]
    registry_snapshot: PathBuf,
    /// The steward's x-only public key, in hex. Get it from the steward
    /// directly, not from the snapshot.
    #[arg(long)]
    steward_pubkey: String,
    /// The registration record to watch.
    #[arg(long)]
    record_id: String,
    /// Member identity key, as written by `afc-cli keygen`. Never a wallet key.
    #[arg(long)]
    institution_key: PathBuf,
    /// Txids of the institution's own spends. Read again before every check, so
    /// add a txid before broadcasting it.
    #[arg(long)]
    authorized_manifest: Option<PathBuf>,
    #[arg(long)]
    recovery_ladder: PathBuf,
    /// Where to write the evidence log. The file must not exist yet.
    #[arg(long)]
    evidence_log: PathBuf,
    #[arg(long, default_value_t = 1_000)]
    poll_interval_ms: u64,
    #[arg(long)]
    nostr_relay: Option<String>,
}

#[derive(Deserialize)]
struct LadderFile {
    raw_tx_hex: Vec<String>,
}

#[derive(Deserialize)]
struct KeyFile {
    secret_hex: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::builder()
                .with_default_directive(LevelFilter::INFO.into())
                .from_env_lossy(),
        )
        .init();
    let cli = Cli::parse();
    let network = CircleNetwork::parse(&cli.network)?;
    network.assert_pre_alpha()?;

    let snapshot: RegistrySnapshot = serde_json::from_str(&read(&cli.registry_snapshot).await?)?;
    let ladder: LadderFile = serde_json::from_str(&read(&cli.recovery_ladder).await?)?;
    let watcher = Watcher::new(
        &snapshot,
        &cli.steward_pubkey,
        network,
        &cli.record_id,
        parse_key(&read(&cli.institution_key).await?)?,
        &ladder.raw_tx_hex,
    )?;
    load_manifest(cli.authorized_manifest.as_deref()).await?;

    let rpc = HttpNodeRpc::new(RpcConfig {
        url: cli.rpc_url,
        user: cli.rpc_user,
        password: cli.rpc_password,
    });
    check_chain(&rpc, network).await?;

    if fs::try_exists(&cli.evidence_log).await? {
        return Err(format!("{} already exists", cli.evidence_log.display()).into());
    }
    let mut evidence = EvidenceLog::new();
    save(&cli.evidence_log, &evidence).await?;

    let transport: Box<dyn DistressTransport> = match cli.nostr_relay {
        Some(ws_url) => Box::new(NostrTransport::new(NostrRelayConfig { ws_url })),
        None => Box::new(InMemoryTransport::new(64)),
    };
    warn!("no relay is wired up yet: pass the distress in the evidence log to miners by hand");
    info!(record_id = %cli.record_id, "watching");

    let mut last_sent = Vec::new();
    loop {
        let result = match load_manifest(cli.authorized_manifest.as_deref()).await {
            Ok(authorized) => {
                poll(
                    &rpc,
                    &watcher,
                    &authorized,
                    transport.as_ref(),
                    &mut evidence,
                    &mut last_sent,
                )
                .await
            }
            Err(error) => Err(error),
        };
        match result {
            Ok(true) => {
                warn!(txids = ?last_sent, "unauthorized spend found, distress signed");
                if let Err(error) = save(&cli.evidence_log, &evidence).await {
                    error!(%error, "evidence log not written");
                }
            }
            Ok(false) => {}
            Err(error) => error!(%error, "check failed, trying again"),
        }
        tokio::time::sleep(Duration::from_millis(cli.poll_interval_ms)).await;
    }
}

/// Checks once, and publishes a distress unless the last one named the same
/// transactions. Returns whether it published. After an error the next call
/// tries again.
async fn poll(
    rpc: &dyn NodeRpc,
    watcher: &Watcher,
    authorized: &AuthorizedSpendManifest,
    transport: &dyn DistressTransport,
    evidence: &mut EvidenceLog,
    last_sent: &mut Vec<String>,
) -> Result<bool, Box<dyn Error>> {
    let Some(distress) = watcher.check(rpc, authorized).await? else {
        return Ok(false);
    };
    if distress.offending_txids_hex == *last_sent {
        return Ok(false);
    }
    transport.publish(&distress).await?;
    let unix_time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    evidence.append(
        &unix_time.to_string(),
        "watch",
        "distress.signed",
        serde_json::to_value(&distress)?,
    );
    *last_sent = distress.offending_txids_hex;
    Ok(true)
}

/// Leaves the parser's message out of the error, because it can quote the file.
fn parse_key(text: &str) -> Result<SecretKey, String> {
    serde_json::from_str::<KeyFile>(text)
        .ok()
        .and_then(|file| file.secret_hex.parse().ok())
        .ok_or_else(|| "the institution key file is not valid".to_string())
}

async fn load_manifest(path: Option<&Path>) -> Result<AuthorizedSpendManifest, Box<dyn Error>> {
    match path {
        Some(path) => Ok(serde_json::from_str(&read(path).await?)?),
        None => Ok(AuthorizedSpendManifest::default()),
    }
}

async fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path)
        .await
        .map_err(|error| format!("{}: {error}", path.display()))
}

async fn save(path: &Path, evidence: &EvidenceLog) -> Result<(), Box<dyn Error>> {
    fs::write(path, serde_json::to_string_pretty(evidence.events())?).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use afc_core::DistressEnvelope;
    use afc_core::test_support::{MEMBER, THIEF, TriggerCase, coin, pay, secret_key, signed_spend};
    use afc_node::test_support::MockNode;
    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn each_theft_is_published_once() {
        let case = TriggerCase::armed();
        let watcher = Watcher::new(
            &case.snapshot,
            &case.trusted_steward_xonly_hex,
            case.expected_network,
            "rec-1",
            secret_key(MEMBER),
            std::slice::from_ref(&case.distress.recovery_tx_hex),
        )
        .expect("starts");
        let transport = InMemoryTransport::new(4);
        let mut inbox = transport.subscribe().await.expect("subscribes");
        let mut evidence = EvidenceLog::new();
        let mut last_sent = Vec::new();

        let first = case.offending_txs[0].compute_txid();
        let bumped = signed_spend(&[coin(0)], vec![pay(THIEF, 1)]).compute_txid();
        for (spender, published) in [
            (None, false),
            (Some(first), true),
            (Some(first), false),
            (Some(bumped), true),
        ] {
            let node = MockNode::default()
                .answer("getblockcount", json!(200))
                .with_spend(&coin(0), spender)
                .with_spend(&coin(1), None);
            let result = poll(
                &node,
                &watcher,
                &case.authorized,
                &transport,
                &mut evidence,
                &mut last_sent,
            )
            .await;
            assert_eq!(result.expect("node answers"), published);
        }

        for (event, txid) in evidence.events().iter().zip([first, bumped]) {
            let message = inbox.try_recv().expect("published");
            let distress: DistressEnvelope = serde_json::from_slice(&message).expect("parses");
            assert_eq!(distress.offending_txids_hex, [txid.to_string()]);
            assert_eq!(distress.verify(&case.snapshot.records[0]), Ok(()));
            assert_eq!(event.kind, "distress.signed");
            assert_eq!(event.detail, json!(distress));
        }
        assert_eq!(evidence.events().len(), 2);
        assert!(inbox.try_recv().is_err());
    }

    #[test]
    fn key_file_errors_do_not_quote_the_key() {
        let secret_hex = "01".repeat(32);
        let key = parse_key(&json!({ "secret_hex": secret_hex }).to_string());
        assert_eq!(key, Ok(secret_key(MEMBER)));

        for text in [format!("\"{secret_hex}\""), secret_hex] {
            let error = parse_key(&text).expect_err("not a key file");
            assert!(!error.contains("0101"));
        }
    }
}
