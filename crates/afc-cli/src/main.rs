use std::fs;
use std::path::{Path, PathBuf};

use afc_core::{EvidenceLog, MemberIdentity, RegistrySnapshot, create_secret_file};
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
        /// Where to write the secret key. The file must not exist yet. Git
        /// ignores names that end in `.key` in this repository.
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
            keygen(&out)?;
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

fn keygen(out: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let key = SecretKey::new(&mut thread_rng());
    let id = MemberIdentity::from_secret(&key);
    let text = serde_json::to_string_pretty(&serde_json::json!({
        "secret_hex": hex::encode(key.secret_bytes()),
        "member": id,
    }))?;
    create_secret_file(out, &text)?;
    Ok(())
}
