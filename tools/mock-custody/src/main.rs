//! TEST ONLY. Does not generate valid mainnet transactions.

use std::fs;
use std::path::PathBuf;

use clap::Parser;
use serde::Serialize;

#[derive(Parser)]
struct Cli {
    #[arg(long)]
    out: PathBuf,
    #[arg(long, default_value = "3")]
    steps: usize,
}

#[derive(Serialize)]
struct LadderFile {
    warning: &'static str,
    raw_tx_hex: Vec<String>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let mut raw_tx_hex = Vec::new();
    for i in 0..cli.steps {
        raw_tx_hex.push(format!("deadbeef{:02x}", i));
    }
    let file = LadderFile {
        warning: "not a valid transaction — harness placeholder only",
        raw_tx_hex,
    };
    fs::write(&cli.out, serde_json::to_string_pretty(&file)?)?;
    println!("wrote {}", cli.out.display());
    Ok(())
}
