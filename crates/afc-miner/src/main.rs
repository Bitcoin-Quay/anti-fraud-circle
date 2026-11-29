use std::path::PathBuf;

use afc_core::{
    compute_claim, evaluate_trigger, load_params_toml, CircleNetwork, DistressEnvelope, EvidenceLog,
    RegistrySnapshot,
};
use afc_node::{HttpNodeRpc, RpcConfig, prioritize_transaction, send_raw_transaction};
use afc_transport::{DistressTransport, InMemoryTransport, NostrRelayConfig, NostrTransport};
use clap::Parser;
use serde::Serialize;
use tracing::{info, warn};

#[derive(Parser)]
#[command(name = "afc-miner", about = "Anti-Fraud Circle miner sidecar")]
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
    #[arg(long, default_value = "governance/params.toml")]
    params: PathBuf,
    #[arg(long)]
    altruist: bool,
    #[arg(long)]
    nostr_relay: Option<String>,
}

#[derive(Debug, Serialize)]
struct ReturnPsbtStub {
    note: &'static str,
    destination: String,
    amount_sats: u64,
    unsigned: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();
    let net = CircleNetwork::parse(&cli.network)?;
    net.assert_pre_alpha()?;

    let params = load_params_toml(
        &tokio::fs::read_to_string(&cli.params)
            .await
            .unwrap_or_default(),
    )
    .unwrap_or_default();

    let snapshot: RegistrySnapshot =
        serde_json::from_str(&tokio::fs::read_to_string(&cli.registry_snapshot).await?)?;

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

    if let Ok(raw) = std::env::var("AFC_DEMO_DISTRESS_JSON") {
        let envelope: DistressEnvelope = serde_json::from_str(&raw)?;
        let height = afc_node::get_block_count(&rpc).await.unwrap_or(0);
        let verdict = evaluate_trigger(
            &snapshot,
            &envelope,
            height,
            2_000_000,
            20,
            250,
            &params,
            None,
        );
        if !matches!(verdict, afc_core::TriggerVerdict::Armed) {
            warn!(?verdict, "rejecting distress");
            evidence.append(
                "now",
                "miner",
                "distress.rejected",
                serde_json::json!({ "verdict": format!("{:?}", verdict) }),
            );
            return Ok(());
        }
        let _ = send_raw_transaction(&rpc, &envelope.recovery_tx_hex).await;
        let recovery_txid = "pending";
        let _ = prioritize_transaction(&rpc, recovery_txid, 1_000_000).await;
        evidence.append(
            "now",
            "miner",
            "priority.set",
            serde_json::json!({ "txid": recovery_txid, "delta": 1_000_000 }),
        );

        if let Some(record) = snapshot.find_record(&envelope.registration_record_id) {
            let claim = compute_claim(2_000_000, 500, 300, &params, cli.altruist);
            let stub = ReturnPsbtStub {
                note: "unsigned PSBT placeholder — operator signs outside afc-miner",
                destination: record.recovery_address.clone(),
                amount_sats: claim.return_to_institution_sats,
                unsigned: true,
            };
            info!(?stub, "return PSBT stub emitted");
            evidence.append("now", "miner", "claim.psbt_stub", serde_json::to_value(stub)?);
        }
    } else {
        let mut sub = transport.subscribe().await?;
        info!("listening for distress (pre-alpha harness uses AFC_DEMO_DISTRESS_JSON)");
        let _ = &mut sub;
    }

    assert!(evidence.verify_chain() || evidence.events().is_empty());
    Ok(())
}