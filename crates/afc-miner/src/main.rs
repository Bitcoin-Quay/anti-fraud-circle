use std::path::{Path, PathBuf};

use afc_core::{
    AuthorizedSpendManifest, CircleNetwork, DistressEnvelope, EvidenceLog, RegistrySnapshot,
    load_params_toml,
};
use afc_miner::flow::{
    MinerConfig, OFFENDING_TX_CHECK_INTERVAL, OFFENDING_TX_CHECKS, Outcome,
    TEMPLATE_CHECK_INTERVAL, handle_distress,
};
use afc_node::rpc::check_chain;
use afc_node::{HttpNodeRpc, RpcConfig};
use afc_transport::{DistressTransport, InMemoryTransport, NostrRelayConfig, NostrTransport};
use clap::Parser;
use tokio::fs;
use tokio::sync::broadcast::error::RecvError;
use tracing::{error, info, warn};
use tracing_subscriber::filter::{EnvFilter, LevelFilter};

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
    /// The steward's x-only public key, in hex. Get it from the steward
    /// directly, not from the snapshot.
    #[arg(long)]
    steward_pubkey: String,
    /// Txids that never count as theft.
    #[arg(long)]
    authorized_manifest: Option<PathBuf>,
    #[arg(long, default_value = "governance/params.toml")]
    params: PathBuf,
    /// Fee, in satoshis, that the node adds on paper to a recovery transaction.
    #[arg(long, default_value_t = 1_000_000)]
    priority_delta_sats: u32,
    #[arg(long)]
    altruist: bool,
    /// Where to write the evidence log. The file must not exist yet.
    #[arg(long)]
    evidence_log: PathBuf,
    /// Handle the distress message in this JSON file and exit.
    #[arg(long)]
    distress: Option<PathBuf>,
    #[arg(long)]
    nostr_relay: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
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

    let params = load_params_toml(&read(&cli.params).await?)?;
    let authorized = match &cli.authorized_manifest {
        Some(path) => serde_json::from_str(&read(path).await?)?,
        None => AuthorizedSpendManifest::default(),
    };
    let snapshot: RegistrySnapshot = serde_json::from_str(&read(&cli.registry_snapshot).await?)?;
    snapshot.verify(&cli.steward_pubkey)?;

    let rpc = HttpNodeRpc::new(RpcConfig {
        url: cli.rpc_url,
        user: cli.rpc_user,
        password: cli.rpc_password,
    })?;
    check_chain(&rpc, network).await?;

    if fs::try_exists(&cli.evidence_log).await? {
        return Err(format!("{} already exists", cli.evidence_log.display()).into());
    }
    let mut evidence = EvidenceLog::new();
    save(&cli.evidence_log, &evidence).await?;

    let config = MinerConfig {
        network,
        trusted_steward_xonly_hex: cli.steward_pubkey,
        params,
        authorized,
        priority_delta_sats: cli.priority_delta_sats,
        altruist: cli.altruist,
        offending_tx_checks: OFFENDING_TX_CHECKS,
        offending_tx_check_interval: OFFENDING_TX_CHECK_INTERVAL,
        template_check_interval: TEMPLATE_CHECK_INTERVAL,
    };

    if let Some(path) = &cli.distress {
        let distress: DistressEnvelope = serde_json::from_str(&read(path).await?)?;
        let result = handle_distress(&rpc, &config, &snapshot, &distress, &mut evidence).await;
        save(&cli.evidence_log, &evidence).await?;
        report(&result?);
        return Ok(());
    }

    let transport: Box<dyn DistressTransport> = match cli.nostr_relay {
        Some(ws_url) => Box::new(NostrTransport::new(NostrRelayConfig { ws_url })),
        None => Box::new(InMemoryTransport::new(64)),
    };
    let mut messages = transport.subscribe().await?;
    warn!("no relay is wired up yet, so no distress can arrive here: use --distress");
    loop {
        let message = match messages.recv().await {
            Ok(message) => message,
            Err(RecvError::Lagged(missed)) => {
                error!(missed, "distress messages were lost");
                continue;
            }
            Err(RecvError::Closed) => return Err("the distress transport closed".into()),
        };
        let distress: DistressEnvelope = match serde_json::from_slice(&message) {
            Ok(distress) => distress,
            Err(error) => {
                warn!(%error, "malformed distress ignored");
                continue;
            }
        };
        match handle_distress(&rpc, &config, &snapshot, &distress, &mut evidence).await {
            Ok(outcome) => report(&outcome),
            Err(error) => error!(%error, "distress could not be handled"),
        }
        if let Err(error) = save(&cli.evidence_log, &evidence).await {
            error!(%error, "evidence log not written");
        }
    }
}

fn report(outcome: &Outcome) {
    match outcome {
        Outcome::Rejected(verdict) => warn!(?verdict, "distress rejected"),
        Outcome::RecoveryAlreadyHeld { recovery_txid } => warn!(
            %recovery_txid,
            "the node already holds the recovery and so no longer holds the theft: \
             this distress can not be verified here, and no claim is made"
        ),
        Outcome::BroadcastUnknown {
            recovery_txid,
            error,
            lookup_error,
        } => error!(
            %recovery_txid,
            %error,
            %lookup_error,
            "the broadcast failed and it is not known whether the node holds the recovery: \
             its priority was kept, no claim made, check the node"
        ),
        Outcome::BroadcastFailed {
            recovery_txid,
            error,
        } => error!(%recovery_txid, %error, "the node refused the recovery, no claim made"),
        Outcome::Accepted {
            recovery_txid,
            in_template: true,
            claim,
        } => info!(
            %recovery_txid,
            claim_if_mined = ?claim,
            "recovery is in the block template, the claim is owed only if this miner mines it"
        ),
        Outcome::Accepted {
            recovery_txid,
            in_template: false,
            claim,
        } => warn!(
            %recovery_txid,
            claim_if_mined = ?claim,
            "the node holds the recovery, but it was not seen in the block template: \
             the claim is owed only if this miner mines it"
        ),
    }
}

async fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path)
        .await
        .map_err(|error| format!("{}: {error}", path.display()))
}

async fn save(path: &Path, evidence: &EvidenceLog) -> Result<(), Box<dyn std::error::Error>> {
    fs::write(path, serde_json::to_string_pretty(evidence.events())?).await?;
    Ok(())
}
