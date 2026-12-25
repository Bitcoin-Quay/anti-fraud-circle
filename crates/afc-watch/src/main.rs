use std::error::Error;
use std::path::{Path, PathBuf};
use std::time::Duration;

use afc_core::{CircleNetwork, RegistrySnapshot};
use afc_node::rpc::check_chain;
use afc_node::{HttpNodeRpc, RpcConfig, Watcher};
use afc_transport::{DistressTransport, InMemoryTransport, NostrRelayConfig, NostrTransport};
use clap::Parser;
use secp256k1::SecretKey;
use serde::Deserialize;
use serde_json::json;
use tokio::fs;
use tracing::{info, warn};
use tracing_subscriber::filter::{EnvFilter, LevelFilter};

use crate::evidence_file::{EvidenceFile, Found};
use crate::session::{ManifestFile, Session};

mod evidence_file;
mod session;
#[cfg(test)]
mod test_dir;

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
    /// Txids of the institution's own spends. Without it, every spend of a
    /// registered coin counts as theft. It is read again before a spend is
    /// reported, so add a txid before broadcasting it. Raising the fee of a
    /// transaction gives it a new txid: add that one before broadcasting too.
    /// If the file can not be read, the last good one stays in use.
    #[arg(long)]
    authorized_manifest: Option<PathBuf>,
    /// The recovery ladder of one registered coin, as written by a custody
    /// tool such as `mock-custody`. Repeat it for every coin in the record.
    #[arg(long = "recovery-ladder", required = true)]
    recovery_ladders: Vec<PathBuf>,
    /// The evidence log. An existing log is continued. Anything else at this
    /// path is renamed, never overwritten.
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
    if cli.authorized_manifest.is_none() {
        warn!(
            "NO --authorized-manifest: EVERY SPEND OF A REGISTERED COIN, YOUR OWN INCLUDED, \
             WILL BE REPORTED AS THEFT and answered with a recovery"
        );
    }

    let snapshot: RegistrySnapshot = serde_json::from_str(&read(&cli.registry_snapshot).await?)?;
    let mut ladders = Vec::with_capacity(cli.recovery_ladders.len());
    for path in &cli.recovery_ladders {
        let file: LadderFile = serde_json::from_str(&read(path).await?)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        ladders.push(file.raw_tx_hex);
    }
    let watcher = Watcher::new(
        &snapshot,
        &cli.steward_pubkey,
        network,
        &cli.record_id,
        parse_key(&read(&cli.institution_key).await?)?,
        &ladders,
    )?;
    let mut manifest = ManifestFile::open(cli.authorized_manifest).await?;

    let rpc = HttpNodeRpc::new(RpcConfig {
        url: cli.rpc_url,
        user: cli.rpc_user,
        password: cli.rpc_password,
    })?;
    check_chain(&rpc, network).await?;

    let (mut evidence, found) = EvidenceFile::open(&cli.evidence_log)?;
    let mut set_aside = None;
    match found {
        Found::Nothing => {}
        Found::Log(events) => info!(events, "continuing the existing evidence log"),
        Found::Unusable(path) => {
            let path = path.display().to_string();
            warn!(%path, "THE EXISTING EVIDENCE LOG IS NOT VALID, it was kept under this name");
            set_aside = Some(path);
        }
    }
    evidence.append(
        "watch.started",
        json!({
            "record_id": cli.record_id,
            "snapshot_id": snapshot.snapshot_id,
            "unusable_log": set_aside,
        }),
    );

    let transport: Box<dyn DistressTransport> = match cli.nostr_relay {
        Some(ws_url) => Box::new(NostrTransport::new(NostrRelayConfig { ws_url })),
        None => Box::new(InMemoryTransport::new(64)),
    };
    warn!("no relay is wired up yet: pass the distress in the evidence log to miners by hand");
    info!(record_id = %cli.record_id, "watching");

    let mut session = Session::new(watcher, evidence, transport);
    loop {
        session
            .round(&rpc, &mut manifest, &mut std::io::stdout())
            .await;
        tokio::time::sleep(Duration::from_millis(cli.poll_interval_ms)).await;
    }
}

/// Leaves the parser's message out of the error, because it can quote the file.
fn parse_key(text: &str) -> Result<SecretKey, String> {
    serde_json::from_str::<KeyFile>(text)
        .ok()
        .and_then(|file| file.secret_hex.parse().ok())
        .ok_or_else(|| "the institution key file is not valid".to_string())
}

async fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path)
        .await
        .map_err(|error| format!("{}: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    use afc_core::test_support::{MEMBER, secret_key};

    use super::*;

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
