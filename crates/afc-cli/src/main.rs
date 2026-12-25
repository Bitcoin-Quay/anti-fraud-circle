use std::fs;
use std::path::PathBuf;

use afc_core::{EvidenceLog, MemberIdentity, RegistrySnapshot};
use clap::{Parser, Subcommand};
use rand::thread_rng;
use secp256k1::SecretKey;

#[derive(Parser)]
#[command(name = "afc-cli")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a member identity key (BIP340); **test / steward use only**
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Print registry snapshot hash
    SnapshotHash {
        #[arg(long)]
        snapshot: PathBuf,
    },
    /// Verify evidence log hash chain
    VerifyEvidence {
        #[arg(long)]
        log: PathBuf,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Keygen { out } => {
            let key = SecretKey::new(&mut thread_rng());
            let id = MemberIdentity::from_secret(&key);
            fs::write(
                &out,
                serde_json::to_string_pretty(&serde_json::json!({
                    "secret_hex": hex::encode(key.secret_bytes()),
                    "member": id,
                }))?,
            )?;
            println!("wrote {}", out.display());
        }
        Commands::SnapshotHash { snapshot } => {
            let text = fs::read_to_string(snapshot)?;
            let snap: RegistrySnapshot = serde_json::from_str(&text)?;
            println!("{}", snap.content_hash_hex);
        }
        Commands::VerifyEvidence { log } => {
            let text = fs::read_to_string(log)?;
            let events: Vec<afc_core::EvidenceEvent> = serde_json::from_str(&text)?;
            let chain = EvidenceLog::from_events(events);
            println!(
                "evidence chain: {}",
                if chain.verify_chain() { "OK" } else { "FAIL" }
            );
        }
    }
    Ok(())
}
