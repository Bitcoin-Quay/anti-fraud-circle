use std::path::PathBuf;

use afc_core::{
    evaluate_trigger, load_params_toml, AuthorizedSpendManifest, CircleNetwork, DistressEnvelope,
    EvidenceLog, RegistrySnapshot,
};
use afc_node::{HttpNodeRpc, RpcConfig};
use afc_transport::{DistressTransport, InMemoryTransport, NostrRelayConfig, NostrTransport};
use clap::Parser;
use serde::Deserialize;
use tokio::fs;
use tracing::{info, warn};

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
    #[arg(long)]
    authorized_manifest: Option<PathBuf>,
    #[arg(long, default_value = "governance/params.toml")]
    params: PathBuf,
    #[arg(long)]
    recovery_ladder: PathBuf,
    #[arg(long)]
    nostr_relay: Option<String>,
}

#[derive(Deserialize)]
struct LadderFile {
    raw_tx_hex: Vec<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();
    let net = CircleNetwork::parse(&cli.network)?;
    net.assert_pre_alpha()?;

    let params_text = fs::read_to_string(&cli.params).await.unwrap_or_default();
    let params = load_params_toml(&params_text).unwrap_or_default();

    let snapshot_text = fs::read_to_string(&cli.registry_snapshot).await?;
    let snapshot: RegistrySnapshot = serde_json::from_str(&snapshot_text)?;

    let manifest = if let Some(path) = cli.authorized_manifest {
        let text = fs::read_to_string(path).await?;
        serde_json::from_str(&text)?
    } else {
        AuthorizedSpendManifest::default()
    };

    let ladder_text = fs::read_to_string(&cli.recovery_ladder).await?;
    let ladder: LadderFile = serde_json::from_str(&ladder_text)?;

    let transport: Box<dyn DistressTransport> = if let Some(url) = cli.nostr_relay {
        Box::new(NostrTransport::new(NostrRelayConfig { ws_url: url }))
    } else {
        Box::new(InMemoryTransport::new(64))
    };

    let rpc = HttpNodeRpc::new(RpcConfig {
        url: cli.rpc_url,
        user: cli.rpc_user,
        password: cli.rpc_password,
    });

    let mut evidence = EvidenceLog::new();

    // Pre-alpha: one-shot demonstration path (harness calls with env AFC_DEMO_TXID).
    if let Ok(demo_txid) = std::env::var("AFC_DEMO_TXID") {
        if manifest.is_authorized(&demo_txid) {
            info!("authorized spend ignored");
            return Ok(());
        }
        let recovery = ladder.raw_tx_hex.first().cloned().unwrap_or_default();
        let height = afc_node::get_block_count(&rpc).await.unwrap_or(0);
        let envelope = DistressEnvelope {
            protocol_version: 1,
            network: net,
            registry_snapshot_id: snapshot.snapshot_id.clone(),
            registration_record_id: snapshot
                .records
                .first()
                .map(|r| r.record_id.clone())
                .unwrap_or_else(|| "none".into()),
            offending_txids_hex: vec![demo_txid.clone()],
            recovery_tx_hex: recovery,
            first_seen_height: height,
            institution_signature_hex: "demo".into(),
        };
        let verdict = evaluate_trigger(
            &snapshot,
            &envelope,
            height,
            1_000_000,
            10,
            250,
            &params,
            Some(&demo_txid),
        );
        evidence.append(
            "now",
            "watch",
            "trigger.evaluated",
            serde_json::json!({ "verdict": format!("{:?}", verdict) }),
        );
        if matches!(verdict, afc_core::TriggerVerdict::Armed) {
            transport.publish(&envelope).await?;
            evidence.append("now", "watch", "distress.sent", serde_json::json!({}));
            info!("distress published");
        } else {
            warn!(?verdict, "distress not armed");
        }
    } else {
        info!("afc-watch idle — set AFC_DEMO_TXID for harness demo or extend with PollingWatcher");
    }

    let _ = evidence;
    Ok::<(), Box<dyn std::error::Error>>(())
}