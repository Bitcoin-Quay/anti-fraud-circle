//! TEST ONLY. Signs a ladder of recovery transactions for one P2WPKH coin on
//! regtest or signet.
//!
//! Each rung spends that coin and pays a higher fee than the one before. The
//! last rung gives everything to fees. A ladder never covers two coins: that
//! rung would also burn the coin that was not stolen.

use afc_core::CircleNetwork;
use bitcoin::address::{NetworkUnchecked, ParseError};
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::sighash::{EcdsaSighashType, P2wpkhError, SighashCache};
use bitcoin::{
    Address, Amount, CompressedPublicKey, Network, NetworkKind, OutPoint, PrivateKey, ScriptBuf,
    Sequence, Transaction, TxIn, TxOut, Witness, absolute, ecdsa, transaction,
};
use secp256k1::{Message, SECP256K1, SecretKey};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Coin {
    pub outpoint: OutPoint,
    pub value: Amount,
}

/// The format `afc-watch` reads. It ignores `warning`.
#[derive(Serialize)]
pub struct LadderFile {
    warning: &'static str,
    pub raw_tx_hex: Vec<String>,
}

impl LadderFile {
    pub fn new(ladder: &[Transaction]) -> Self {
        Self {
            warning: "TEST ONLY. Anyone with this file can broadcast any rung, \
                      including the last, which gives everything to fees.",
            raw_tx_hex: ladder.iter().map(serialize_hex).collect(),
        }
    }
}

#[derive(Debug, PartialEq, thiserror::Error)]
pub enum LadderError {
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
pub enum KeyError {
    #[error("the key file holds neither a WIF key nor 64 hex digits")]
    Invalid,
    #[error("the key is a mainnet key, and mainnet is refused during pre-alpha")]
    Mainnet,
    #[error("the key is marked uncompressed, so it has no P2WPKH address")]
    Uncompressed,
}

pub fn parse_coin(text: &str) -> Result<Coin, String> {
    let (outpoint, sats) = text.rsplit_once(':').ok_or("expected TXID:VOUT:SATS")?;
    Ok(Coin {
        outpoint: outpoint.parse().map_err(|error| format!("{error}"))?,
        value: Amount::from_sat(sats.parse().map_err(|error| format!("value: {error}"))?),
    })
}

pub fn parse_key(text: &str) -> Result<SecretKey, KeyError> {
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

pub fn bitcoin_network(network: CircleNetwork) -> Network {
    match network {
        CircleNetwork::Regtest => Network::Regtest,
        CircleNetwork::Signet => Network::Signet,
    }
}

pub fn recovery_script(
    address: Address<NetworkUnchecked>,
    network: CircleNetwork,
) -> Result<ScriptBuf, ParseError> {
    let address = address.require_network(bitcoin_network(network))?;
    Ok(address.script_pubkey())
}

/// Where the coins of a key must be for its signatures to be valid.
pub fn coin_address(key: &SecretKey, network: CircleNetwork) -> Address {
    Address::p2wpkh(&public_key(key), bitcoin_network(network))
}

fn public_key(key: &SecretKey) -> CompressedPublicKey {
    CompressedPublicKey(key.public_key(SECP256K1))
}

/// One signed transaction per fee, then one that gives everything to fees.
/// `coin` must be at [`coin_address`] of `key`.
pub fn build_ladder(
    key: &SecretKey,
    coin: &Coin,
    recovery_script: &ScriptBuf,
    fees_sats: &[u64],
) -> Result<Vec<Transaction>, LadderError> {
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
        let value = coin
            .value
            .checked_sub(fee)
            .filter(|value| *value >= least)
            .ok_or(LadderError::TooLittleLeft { rung, least })?;
        let output = TxOut {
            value,
            script_pubkey: recovery_script.clone(),
        };
        ladder.push(sign_spend(key, coin, output, REPLACEABLE)?);
        previous_fee = fee;
    }

    let everything_to_fees = TxOut {
        value: Amount::ZERO,
        // Without these bytes a one-coin transaction would be below the 65
        // bytes that nodes relay.
        script_pubkey: ScriptBuf::new_op_return(b"afc1"),
    };
    ladder.push(sign_spend(key, coin, everything_to_fees, REPLACEABLE)?);
    Ok(ladder)
}

/// Every rung can be replaced by a later one.
const REPLACEABLE: Sequence = Sequence::ENABLE_RBF_NO_LOCKTIME;

/// Spends the whole coin to one output. `coin` must be at [`coin_address`] of
/// `key`.
pub fn sign_spend(
    key: &SecretKey,
    coin: &Coin,
    output: TxOut,
    sequence: Sequence,
) -> Result<Transaction, P2wpkhError> {
    let mut tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: coin.outpoint,
            script_sig: ScriptBuf::new(),
            sequence,
            witness: Witness::new(),
        }],
        output: vec![output],
    };

    let public_key = public_key(key);
    let coin_script = ScriptBuf::new_p2wpkh(&public_key.wpubkey_hash());
    let sighash_type = EcdsaSighashType::All;
    let sighash =
        SighashCache::new(&tx).p2wpkh_signature_hash(0, &coin_script, coin.value, sighash_type)?;
    let signature = ecdsa::Signature {
        signature: SECP256K1.sign_ecdsa(&Message::from(sighash), key),
        sighash_type,
    };
    tx.input[0].witness = Witness::p2wpkh(&signature, &public_key.0);
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use afc_core::test_support::{
        MEMBER, RECOVERY, THIEF, TriggerCase, coin, pay, secret_key, signed_record_for,
        signed_snapshot, signed_spend,
    };
    use afc_core::{TriggerVerdict, decode_recovery, recovery_fee};
    use afc_node::Watcher;
    use serde_json::Value;

    use super::*;

    /// Seed of the key that `test_support` signs coins with.
    const COIN_SEED: u8 = 3;

    fn worth(sats: u64) -> Coin {
        Coin {
            outpoint: coin(0),
            value: Amount::from_sat(sats),
        }
    }

    fn recovery_output() -> ScriptBuf {
        pay(RECOVERY, 0).script_pubkey
    }

    fn build(coin: Coin, fees_sats: &[u64]) -> Result<Vec<Transaction>, LadderError> {
        build_ladder(&secret_key(COIN_SEED), &coin, &recovery_output(), fees_sats)
    }

    /// Checks the one input as a node would for a P2WPKH coin.
    fn assert_signed(tx: &Transaction, spent: &TxOut) {
        assert_eq!(tx.input.len(), 1);
        let witness = &tx.input[0].witness;
        assert_eq!(witness.len(), 2);
        let signature = ecdsa::Signature::from_slice(&witness[0]).expect("DER signature");
        let public_key = CompressedPublicKey::from_slice(&witness[1]).expect("public key");
        assert_eq!(
            ScriptBuf::new_p2wpkh(&public_key.wpubkey_hash()),
            spent.script_pubkey
        );
        assert_eq!(signature.sighash_type, EcdsaSighashType::All);
        let sighash = SighashCache::new(tx)
            .p2wpkh_signature_hash(0, &spent.script_pubkey, spent.value, signature.sighash_type)
            .expect("input exists");
        SECP256K1
            .verify_ecdsa(&Message::from(sighash), &signature.signature, &public_key.0)
            .expect("valid signature");
    }

    #[test]
    fn rungs_are_signed_and_replaceable_and_fees_rise() {
        let prevouts = HashMap::from([(coin(0), pay(COIN_SEED, 1_000_000))]);
        let ladder = build(worth(1_000_000), &[10_000, 10_001, 500_000]).expect("builds");

        let mut fees = Vec::new();
        for tx in &ladder {
            assert_signed(tx, &prevouts[&coin(0)]);
            assert_eq!(tx.input[0].previous_output, coin(0));
            assert!(tx.input[0].sequence.is_rbf());
            fees.push(recovery_fee(tx, &prevouts).expect("known coin"));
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
    fn every_rung_can_be_relayed() {
        for tx in build(worth(100_000), &[1_000]).expect("builds") {
            assert!(tx.base_size() >= 65);
        }
    }

    #[test]
    fn written_ladders_start_a_watcher_and_every_rung_arms_the_trigger() {
        let known = TriggerCase::armed().prevouts;
        let outpoints = [coin(0), coin(1)];
        let ladders = outpoints.map(|outpoint| {
            let coin = Coin {
                outpoint,
                value: known[&outpoint].value,
            };
            let ladder = build(coin, &[100_000, 1_000_000, 5_000_000]).expect("builds");

            // Read back the way afc-watch does.
            let json = serde_json::to_string(&LadderFile::new(&ladder)).expect("serializes");
            let file: Value = serde_json::from_str(&json).expect("parses");
            let raw_tx_hex: Vec<String> =
                serde_json::from_value(file["raw_tx_hex"].clone()).expect("list of strings");
            assert_eq!(raw_tx_hex.len(), 4);
            raw_tx_hex
        });

        let case = TriggerCase::armed();
        let watcher = Watcher::new(
            &signed_snapshot(vec![signed_record_for("rec-1", &outpoints)]),
            &case.trusted_steward_xonly_hex,
            case.expected_network,
            "rec-1",
            secret_key(MEMBER),
            &ladders,
        );
        assert_eq!(watcher.err(), None);

        for (outpoint, ladder) in outpoints.iter().zip(&ladders) {
            let theft = signed_spend(&[*outpoint], vec![pay(THIEF, 9_999_000)]);
            for tx_hex in ladder {
                let rung = decode_recovery(tx_hex).expect("decodes");
                assert_signed(&rung, &known[outpoint]);
                assert_eq!(
                    TriggerCase::with_txs(&theft, &rung).evaluate(),
                    TriggerVerdict::Armed
                );
            }
        }
    }

    #[test]
    fn unusable_fees_refused() {
        let coin = worth(100_000);
        assert_eq!(build(coin, &[]), Err(LadderError::NoFees));
        for (fees, rung) in [
            (vec![0], 1),
            (vec![1_000, 1_000], 2),
            (vec![1_000, 3_000, 2_000], 3),
        ] {
            assert_eq!(build(coin, &fees), Err(LadderError::FeeNotHigher { rung }));
        }

        // 294 sats is the smallest P2WPKH output that nodes relay.
        assert!(build(coin, &[1_000, 99_706]).is_ok());
        for fee in [99_707, 100_000, 100_001, u64::MAX] {
            assert_eq!(
                build(coin, &[1_000, fee]),
                Err(LadderError::TooLittleLeft {
                    rung: 2,
                    least: Amount::from_sat(294),
                })
            );
        }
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
}
