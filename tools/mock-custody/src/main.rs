//! TEST ONLY. Command line of the recovery ladder builder.

use std::error::Error;
use std::fs;
use std::path::PathBuf;

use afc_core::{CircleNetwork, create_secret_file};
use bitcoin::Address;
use bitcoin::address::NetworkUnchecked;
use clap::Parser;
use mock_custody::{
    Coin, LadderFile, build_ladder, coin_address, parse_coin, parse_key, recovery_script,
};

#[derive(Parser)]
#[command(
    name = "mock-custody",
    about = "TEST ONLY: signs a ladder of recovery transactions"
)]
struct Cli {
    #[arg(long, default_value = "regtest", value_parser = CircleNetwork::parse)]
    network: CircleNetwork,
    /// The coin to recover, as TXID:VOUT:SATS. It must be at the P2WPKH address
    /// of the key. Build one ladder for each registered coin.
    #[arg(long, value_parser = parse_coin)]
    utxo: Coin,
    /// File holding the test key of the coin, as WIF or 64 hex digits. Hex
    /// does not say which network it is for: never use a key that holds real
    /// money.
    #[arg(long)]
    key_file: PathBuf,
    /// The recovery address in the registration record.
    #[arg(long)]
    recovery_address: Address<NetworkUnchecked>,
    /// The fee of each rung in satoshis, rising, separated by commas. A last
    /// rung that gives everything to fees is always added.
    #[arg(long, required = true, value_delimiter = ',')]
    fee_sats: Vec<u64>,
    /// Where to write the ladder, for one `--recovery-ladder` of `afc-watch`.
    /// The file must not exist yet.
    #[arg(long)]
    out: PathBuf,
}

fn main() -> Result<(), Box<dyn Error>> {
    let cli = Cli::parse();
    let key_text = fs::read_to_string(&cli.key_file)
        .map_err(|error| format!("{}: {error}", cli.key_file.display()))?;
    let key = parse_key(&key_text)?;
    let recovery_script = recovery_script(cli.recovery_address, cli.network)?;

    let ladder = build_ladder(&key, &cli.utxo, &recovery_script, &cli.fee_sats)?;
    let file = LadderFile::new(&ladder);
    create_secret_file(&cli.out, &serde_json::to_string_pretty(&file)?)?;

    // The signatures are only valid if this is where the coin is.
    println!(
        "signed for {} at {}",
        cli.utxo.outpoint,
        coin_address(&key, cli.network)
    );
    for (index, tx) in ladder.iter().enumerate() {
        let fee = match cli.fee_sats.get(index) {
            Some(sats) => format!("{sats} sats"),
            None => "everything".to_string(),
        };
        println!(
            "rung {}: fee {fee}, {} vB, txid {}",
            index + 1,
            tx.vsize(),
            tx.compute_txid()
        );
    }
    println!("wrote {}", cli.out.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use afc_core::test_support::{coin, signed_record};

    use super::*;

    #[test]
    fn command_line() {
        let recovery_address = signed_record("rec-1").recovery_address;
        let parse = |network: &str, utxo: &str, fees: &str| {
            Cli::try_parse_from([
                "mock-custody",
                "--network",
                network,
                "--utxo",
                utxo,
                "--key-file",
                "coin.key",
                "--recovery-address",
                &recovery_address,
                "--fee-sats",
                fees,
                "--out",
                "ladder.json",
            ])
        };
        let txid = "cc".repeat(32);
        let utxo = format!("{txid}:0:100000");

        let cli = parse("signet", &utxo, "1000,2000").expect("valid");
        assert_eq!(cli.network, CircleNetwork::Signet);
        assert_eq!(cli.utxo.outpoint, coin(0));
        assert_eq!(cli.utxo.value.to_sat(), 100_000);
        assert_eq!(cli.fee_sats, [1_000, 2_000]);

        // A ladder is for one coin.
        let args = |utxos: &[&str]| {
            let mut args = vec![
                "mock-custody",
                "--key-file",
                "k",
                "--fee-sats",
                "1",
                "--out",
                "o",
            ];
            args.extend(["--recovery-address", &recovery_address]);
            args.extend(utxos.iter().flat_map(|utxo| ["--utxo", *utxo]));
            Cli::try_parse_from(args).is_ok()
        };
        assert!(args(&[&utxo]));
        assert!(!args(&[]));
        assert!(!args(&[&utxo, &format!("{txid}:1:100000")]));

        for network in ["mainnet", "main", "bitcoin", "testnet", ""] {
            assert!(parse(network, &utxo, "1000").is_err());
        }
        for utxo in [
            "",
            &txid,
            &format!("{txid}:0"),
            &format!("{txid}:0:-1"),
            &format!("{txid}:0:0.001"),
            &format!("{}:0:100000", &txid[2..]),
        ] {
            assert!(parse("regtest", utxo, "1000").is_err());
        }
        for fees in ["", "1000,", "0.1", "-1"] {
            assert!(parse("regtest", &utxo, fees).is_err());
        }
    }
}
