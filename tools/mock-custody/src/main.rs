//! TEST ONLY. Signs a ladder of recovery transactions for P2WPKH coins on
//! regtest or signet.
//!
//! Each rung spends the same coins and pays a higher fee than the one before.
//! The last rung gives everything to fees.

use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::path::PathBuf;

use afc_core::CircleNetwork;
use bitcoin::address::{NetworkUnchecked, ParseError};
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::sighash::{EcdsaSighashType, P2wpkhError, SighashCache};
use bitcoin::{
    Address, Amount, CompressedPublicKey, Network, NetworkKind, OutPoint, PrivateKey, ScriptBuf,
    Sequence, Transaction, TxIn, TxOut, Witness, absolute, ecdsa, transaction,
};
use clap::Parser;
use secp256k1::{Message, SECP256K1, SecretKey};
use serde::Serialize;

#[derive(Parser)]
#[command(
    name = "mock-custody",
    about = "TEST ONLY: signs a ladder of recovery transactions"
)]
struct Cli {
    #[arg(long, default_value = "regtest", value_parser = CircleNetwork::parse)]
    network: CircleNetwork,
    /// A coin to recover, as TXID:VOUT:SATS. Repeat it for more coins. All of
    /// them must be at the P2WPKH address of the key.
    #[arg(long = "utxo", required = true, value_parser = parse_coin)]
    utxos: Vec<Coin>,
    /// File holding the test key of the coins, as WIF or 64 hex digits. Hex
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
    /// Where to write the ladder that `afc-watch --recovery-ladder` reads.
    #[arg(long)]
    out: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Coin {
    outpoint: OutPoint,
    value: Amount,
}

/// The format `afc-watch` reads. It ignores `warning`.
#[derive(Serialize)]
struct LadderFile {
    warning: &'static str,
    raw_tx_hex: Vec<String>,
}

impl LadderFile {
    fn new(ladder: &[Transaction]) -> Self {
        Self {
            warning: "TEST ONLY. Anyone with this file can broadcast any rung, \
                      including the last, which gives everything to fees.",
            raw_tx_hex: ladder.iter().map(serialize_hex).collect(),
        }
    }
}

#[derive(Debug, PartialEq, thiserror::Error)]
enum LadderError {
    #[error("no coins to recover")]
    NoCoins,
    #[error("coin {0} is given twice")]
    RepeatedCoin(OutPoint),
    #[error("the coin values add up to too much")]
    ValueOverflow,
    #[error("no fees given")]
    NoFees,
    #[error("the fee of rung {rung} is not higher than the one before")]
    FeeNotHigher { rung: usize },
    #[error("the fee of rung {rung} leaves less than {least} to recover")]
    TooLittleLeft { rung: usize, least: Amount },
    #[error("signing failed: {0}")]
    Sighash(#[from] P2wpkhError),
}

/// None of these quote the file.
#[derive(Debug, PartialEq, thiserror::Error)]
enum KeyError {
    #[error("the key file holds neither a WIF key nor 64 hex digits")]
    Invalid,
    #[error("the key is a mainnet key, and mainnet is refused during pre-alpha")]
    Mainnet,
    #[error("the key is marked uncompressed, so it has no P2WPKH address")]
    Uncompressed,
}

fn main() -> Result<(), Box<dyn Error>> {
    let cli = Cli::parse();
    let key_text = fs::read_to_string(&cli.key_file)
        .map_err(|error| format!("{}: {error}", cli.key_file.display()))?;
    let key = parse_key(&key_text)?;
    let recovery_script = recovery_script(cli.recovery_address, cli.network)?;

    let ladder = build_ladder(&key, &cli.utxos, &recovery_script, &cli.fee_sats)?;
    let file = LadderFile::new(&ladder);
    fs::write(&cli.out, serde_json::to_string_pretty(&file)?)?;

    // The signatures are only valid if this is where the coins are.
    let coin_address = Address::p2wpkh(&public_key(&key), bitcoin_network(cli.network));
    println!("signed for coins at {coin_address}");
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

fn parse_coin(text: &str) -> Result<Coin, String> {
    let (outpoint, sats) = text.rsplit_once(':').ok_or("expected TXID:VOUT:SATS")?;
    Ok(Coin {
        outpoint: outpoint.parse().map_err(|error| format!("{error}"))?,
        value: Amount::from_sat(sats.parse().map_err(|error| format!("value: {error}"))?),
    })
}

fn parse_key(text: &str) -> Result<SecretKey, KeyError> {
    let text = text.trim();
    if let Ok(key) = text.parse::<SecretKey>() {
        return Ok(key);
    }
    let key = PrivateKey::from_wif(text).map_err(|_| KeyError::Invalid)?;
    if key.network != NetworkKind::Test {
        return Err(KeyError::Mainnet);
    }
    if !key.compressed {
        return Err(KeyError::Uncompressed);
    }
    Ok(key.inner)
}

fn bitcoin_network(network: CircleNetwork) -> Network {
    match network {
        CircleNetwork::Regtest => Network::Regtest,
        CircleNetwork::Signet => Network::Signet,
    }
}

fn recovery_script(
    address: Address<NetworkUnchecked>,
    network: CircleNetwork,
) -> Result<ScriptBuf, ParseError> {
    let address = address.require_network(bitcoin_network(network))?;
    Ok(address.script_pubkey())
}

fn public_key(key: &SecretKey) -> CompressedPublicKey {
    CompressedPublicKey(key.public_key(SECP256K1))
}

/// One signed transaction per fee, then one that gives everything to fees.
/// `coins` must all be at the P2WPKH address of `key`.
fn build_ladder(
    key: &SecretKey,
    coins: &[Coin],
    recovery_script: &ScriptBuf,
    fees_sats: &[u64],
) -> Result<Vec<Transaction>, LadderError> {
    if coins.is_empty() {
        return Err(LadderError::NoCoins);
    }
    let mut seen = HashSet::new();
    let mut total = Amount::ZERO;
    for coin in coins {
        if !seen.insert(coin.outpoint) {
            return Err(LadderError::RepeatedCoin(coin.outpoint));
        }
        total = total
            .checked_add(coin.value)
            .ok_or(LadderError::ValueOverflow)?;
    }
    // Without this the first rung, which the watcher sends, would be the one
    // that gives everything away.
    if fees_sats.is_empty() {
        return Err(LadderError::NoFees);
    }

    // Nodes do not relay an output below this value.
    let least = recovery_script.minimal_non_dust();
    let mut ladder = Vec::with_capacity(fees_sats.len() + 1);
    let mut previous_fee = Amount::ZERO;
    for (index, &sats) in fees_sats.iter().enumerate() {
        let rung = index + 1;
        let fee = Amount::from_sat(sats);
        if fee <= previous_fee {
            return Err(LadderError::FeeNotHigher { rung });
        }
        let value = total
            .checked_sub(fee)
            .filter(|value| *value >= least)
            .ok_or(LadderError::TooLittleLeft { rung, least })?;
        let output = TxOut {
            value,
            script_pubkey: recovery_script.clone(),
        };
        ladder.push(sign_spend(key, coins, output)?);
        previous_fee = fee;
    }

    let everything_to_fees = TxOut {
        value: Amount::ZERO,
        // Without these bytes a one-coin transaction would be below the 65
        // bytes that nodes relay.
        script_pubkey: ScriptBuf::new_op_return(b"afc1"),
    };
    ladder.push(sign_spend(key, coins, everything_to_fees)?);
    Ok(ladder)
}

/// Spends all the coins to one output, replaceable by a later rung.
fn sign_spend(key: &SecretKey, coins: &[Coin], output: TxOut) -> Result<Transaction, P2wpkhError> {
    let mut tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: coins
            .iter()
            .map(|coin| TxIn {
                previous_output: coin.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![output],
    };

    let public_key = public_key(key);
    let coin_script = ScriptBuf::new_p2wpkh(&public_key.wpubkey_hash());
    let sighash_type = EcdsaSighashType::All;
    let mut cache = SighashCache::new(&mut tx);
    for (index, coin) in coins.iter().enumerate() {
        let sighash = cache.p2wpkh_signature_hash(index, &coin_script, coin.value, sighash_type)?;
        let signature = ecdsa::Signature {
            signature: SECP256K1.sign_ecdsa(&Message::from(sighash), key),
            sighash_type,
        };
        if let Some(witness) = cache.witness_mut(index) {
            *witness = Witness::p2wpkh(&signature, &public_key.0);
        }
    }
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use afc_core::test_support::{
        MEMBER, RECOVERY, TriggerCase, coin, pay, secret_key, signed_record_for, signed_snapshot,
        theft,
    };
    use afc_core::{TriggerVerdict, decode_recovery, recovery_fee};
    use afc_node::Watcher;
    use serde_json::Value;

    use super::*;

    /// Seed of the key that `test_support` signs coins with.
    const COIN_SEED: u8 = 3;

    fn coins(values: &[u64]) -> Vec<Coin> {
        (0..)
            .zip(values)
            .map(|(vout, &sats)| Coin {
                outpoint: coin(vout),
                value: Amount::from_sat(sats),
            })
            .collect()
    }

    fn recovery_output() -> ScriptBuf {
        pay(RECOVERY, 0).script_pubkey
    }

    fn build(coins: &[Coin], fees_sats: &[u64]) -> Result<Vec<Transaction>, LadderError> {
        build_ladder(&secret_key(COIN_SEED), coins, &recovery_output(), fees_sats)
    }

    /// Checks one input as a node would for a P2WPKH coin.
    fn assert_input_signed(tx: &Transaction, index: usize, spent: &TxOut) {
        let witness = &tx.input[index].witness;
        assert_eq!(witness.len(), 2);
        let signature = ecdsa::Signature::from_slice(&witness[0]).expect("DER signature");
        let public_key = CompressedPublicKey::from_slice(&witness[1]).expect("public key");
        assert_eq!(
            ScriptBuf::new_p2wpkh(&public_key.wpubkey_hash()),
            spent.script_pubkey
        );
        assert_eq!(signature.sighash_type, EcdsaSighashType::All);
        let sighash = SighashCache::new(tx)
            .p2wpkh_signature_hash(
                index,
                &spent.script_pubkey,
                spent.value,
                signature.sighash_type,
            )
            .expect("input exists");
        SECP256K1
            .verify_ecdsa(&Message::from(sighash), &signature.signature, &public_key.0)
            .expect("valid signature");
    }

    #[test]
    fn rungs_are_signed_and_replaceable_and_fees_rise() {
        let coins = coins(&[600_000, 400_000]);
        let prevouts: HashMap<OutPoint, TxOut> = coins
            .iter()
            .map(|coin| (coin.outpoint, pay(COIN_SEED, coin.value.to_sat())))
            .collect();
        let ladder = build(&coins, &[10_000, 10_001, 500_000]).expect("builds");

        let mut fees = Vec::new();
        for tx in &ladder {
            assert_eq!(tx.input.len(), coins.len());
            for (index, (txin, coin)) in tx.input.iter().zip(&coins).enumerate() {
                assert_eq!(txin.previous_output, coin.outpoint);
                assert!(txin.sequence.is_rbf());
                assert_input_signed(tx, index, &prevouts[&coin.outpoint]);
            }
            fees.push(recovery_fee(tx, &prevouts).expect("known coins"));
        }
        assert_eq!(fees, [10_000, 10_001, 500_000, 1_000_000]);

        let (last, paying) = ladder.split_last().expect("not empty");
        for tx in paying {
            assert_eq!(tx.output.len(), 1);
            assert_eq!(tx.output[0].script_pubkey, recovery_output());
        }
        assert_eq!(last.output.len(), 1);
        assert_eq!(last.output[0].value, Amount::ZERO);
        assert!(last.output[0].script_pubkey.is_op_return());
    }

    #[test]
    fn every_rung_can_be_relayed_for_a_single_coin() {
        for tx in build(&coins(&[100_000]), &[1_000]).expect("builds") {
            assert!(tx.base_size() >= 65);
        }
    }

    #[test]
    fn written_ladder_starts_a_watcher_and_every_rung_arms_the_trigger() {
        let known = TriggerCase::armed().prevouts;
        for vouts in [0..1, 0..2] {
            let outpoints: Vec<OutPoint> = vouts.map(coin).collect();
            let coins: Vec<Coin> = outpoints
                .iter()
                .map(|outpoint| Coin {
                    outpoint: *outpoint,
                    value: known[outpoint].value,
                })
                .collect();
            let ladder = build(&coins, &[100_000, 1_000_000, 5_000_000]).expect("builds");

            // Read back the way afc-watch does.
            let json = serde_json::to_string(&LadderFile::new(&ladder)).expect("serializes");
            let file: Value = serde_json::from_str(&json).expect("parses");
            let raw_tx_hex: Vec<String> =
                serde_json::from_value(file["raw_tx_hex"].clone()).expect("list of strings");
            assert_eq!(raw_tx_hex.len(), 4);

            let case = TriggerCase::armed();
            let watcher = Watcher::new(
                &signed_snapshot(vec![signed_record_for("rec-1", &outpoints)]),
                &case.trusted_steward_xonly_hex,
                case.expected_network,
                "rec-1",
                secret_key(MEMBER),
                &raw_tx_hex,
            );
            assert_eq!(watcher.err(), None);

            for tx_hex in &raw_tx_hex {
                let rung = decode_recovery(tx_hex).expect("decodes");
                for (index, txin) in rung.input.iter().enumerate() {
                    assert_input_signed(&rung, index, &known[&txin.previous_output]);
                }
                assert_eq!(
                    TriggerCase::with_txs(&theft(), &rung).evaluate(),
                    TriggerVerdict::Armed
                );
            }
        }
    }

    #[test]
    fn unusable_fees_refused() {
        let coins = coins(&[100_000]);
        assert_eq!(build(&coins, &[]), Err(LadderError::NoFees));
        for (fees, rung) in [
            (vec![0], 1),
            (vec![1_000, 1_000], 2),
            (vec![1_000, 3_000, 2_000], 3),
        ] {
            assert_eq!(
                build(&coins, &fees),
                Err(LadderError::FeeNotHigher { rung })
            );
        }

        // 294 sats is the smallest P2WPKH output that nodes relay.
        assert!(build(&coins, &[1_000, 99_706]).is_ok());
        for fee in [99_707, 100_000, 100_001, u64::MAX] {
            assert_eq!(
                build(&coins, &[1_000, fee]),
                Err(LadderError::TooLittleLeft {
                    rung: 2,
                    least: Amount::from_sat(294),
                })
            );
        }
    }

    #[test]
    fn unusable_coins_refused() {
        assert_eq!(build(&[], &[1_000]), Err(LadderError::NoCoins));
        assert_eq!(
            build(&coins(&[u64::MAX, 1]), &[1_000]),
            Err(LadderError::ValueOverflow)
        );
        let one = coins(&[100_000])[0];
        assert_eq!(
            build(&[one, one], &[1_000]),
            Err(LadderError::RepeatedCoin(coin(0)))
        );
    }

    #[test]
    fn key_is_read_as_hex_or_test_wif() {
        let key = secret_key(COIN_SEED);
        let wif = |network, compressed| {
            PrivateKey {
                compressed,
                network,
                inner: key,
            }
            .to_wif()
        };
        assert_eq!(parse_key(&format!("{}\n", "03".repeat(32))), Ok(key));
        assert_eq!(parse_key(&wif(NetworkKind::Test, true)), Ok(key));
        assert_eq!(
            parse_key(&wif(NetworkKind::Main, true)),
            Err(KeyError::Mainnet)
        );
        assert_eq!(
            parse_key(&wif(NetworkKind::Test, false)),
            Err(KeyError::Uncompressed)
        );
        for text in ["", "03", &"00".repeat(32), &"03".repeat(33)] {
            assert_eq!(parse_key(text), Err(KeyError::Invalid));
        }
    }

    #[test]
    fn recovery_address_must_be_on_the_chosen_network() {
        let script = recovery_output();
        let address = |network| {
            Address::from_script(&script, network)
                .expect("has an address")
                .into_unchecked()
        };
        for (network, circle) in [
            (Network::Regtest, CircleNetwork::Regtest),
            (Network::Signet, CircleNetwork::Signet),
        ] {
            assert_eq!(
                recovery_script(address(network), circle),
                Ok(script.clone())
            );
            assert!(recovery_script(address(Network::Bitcoin), circle).is_err());
        }
        assert!(recovery_script(address(Network::Signet), CircleNetwork::Regtest).is_err());
        assert!(recovery_script(address(Network::Regtest), CircleNetwork::Signet).is_err());
    }

    #[test]
    fn command_line() {
        let recovery_address = Address::from_script(&recovery_output(), Network::Regtest)
            .expect("has an address")
            .to_string();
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
        assert_eq!(cli.utxos, coins(&[100_000]));
        assert_eq!(cli.fee_sats, [1_000, 2_000]);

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
