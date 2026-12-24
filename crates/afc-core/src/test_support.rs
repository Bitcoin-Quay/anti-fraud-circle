//! Real keys, signed transactions and signed objects for this crate's tests.

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::{
    Address, Amount, CompressedPublicKey, KnownHrp, OutPoint, ScriptBuf, Sequence, Transaction,
    TxIn, TxOut, Txid, Witness, absolute, ecdsa, transaction,
};
use secp256k1::{Message, SECP256K1, SecretKey};

use crate::distress::DistressEnvelope;
use crate::identity::MemberIdentity;
use crate::network::CircleNetwork;
use crate::registry::{OutpointRef, RegistrationRecord, RegistrySnapshot};
use crate::signing::PROTOCOL_VERSION;

/// Seeds for [`secret_key`].
pub(crate) const MEMBER: u8 = 1;
pub(crate) const STEWARD: u8 = 2;
/// Wallet key of the registered coin. Not the member identity key.
const COIN: u8 = 3;
const RECOVERY: u8 = 4;
const THIEF: u8 = 5;

const COIN_SATS: u64 = 10_000_000;

pub(crate) fn secret_key(seed: u8) -> SecretKey {
    SecretKey::from_slice(&[seed; 32]).expect("valid test key")
}

fn regtest_address(seed: u8) -> Address {
    let public_key = secret_key(seed).public_key(SECP256K1);
    Address::p2wpkh(&CompressedPublicKey(public_key), KnownHrp::Regtest)
}

fn registered_outpoint() -> OutPoint {
    let txid: Txid = "cc".repeat(32).parse().expect("valid txid");
    OutPoint { txid, vout: 0 }
}

/// A signed spend of the registered coin to the address of `to_seed`.
fn spend_registered_coin(to_seed: u8, fee_sats: u64) -> Transaction {
    let mut tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: registered_outpoint(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(COIN_SATS - fee_sats),
            script_pubkey: regtest_address(to_seed).script_pubkey(),
        }],
    };

    let coin_key = secret_key(COIN);
    let sighash_type = EcdsaSighashType::All;
    let sighash = SighashCache::new(&tx)
        .p2wpkh_signature_hash(
            0,
            &regtest_address(COIN).script_pubkey(),
            Amount::from_sat(COIN_SATS),
            sighash_type,
        )
        .expect("input 0 exists");
    let signature = ecdsa::Signature {
        signature: SECP256K1.sign_ecdsa(&Message::from(sighash), &coin_key),
        sighash_type,
    };
    tx.input[0].witness = Witness::p2wpkh(&signature, &coin_key.public_key(SECP256K1));
    tx
}

pub(crate) fn signed_record(record_id: &str) -> RegistrationRecord {
    let outpoint = registered_outpoint();
    let mut record = RegistrationRecord {
        network: CircleNetwork::Regtest,
        record_id: record_id.into(),
        member: MemberIdentity::from_secret(&secret_key(MEMBER)),
        outpoints: vec![OutpointRef {
            txid_hex: outpoint.txid.to_string(),
            vout: outpoint.vout,
        }],
        recovery_address: regtest_address(RECOVERY).to_string(),
        effective_height: 100,
        signed_at: "2026-01-01T00:00:00Z".into(),
        signature_hex: String::new(),
    };
    record.sign(&secret_key(MEMBER)).expect("member key");
    record
}

pub(crate) fn signed_snapshot(records: Vec<RegistrationRecord>) -> RegistrySnapshot {
    let mut snapshot = RegistrySnapshot {
        network: CircleNetwork::Regtest,
        snapshot_id: "snap-1".into(),
        chain_height: 200,
        records,
        content_hash_hex: String::new(),
        steward_pubkey_xonly_hex: String::new(),
        steward_signature_hex: String::new(),
    };
    snapshot.sign(&secret_key(STEWARD));
    snapshot
}

pub(crate) fn signed_distress(record_id: &str) -> DistressEnvelope {
    let theft = spend_registered_coin(THIEF, 1_000);
    let recovery = spend_registered_coin(RECOVERY, 2_000_000);
    let mut envelope = DistressEnvelope {
        protocol_version: PROTOCOL_VERSION,
        network: CircleNetwork::Regtest,
        registry_snapshot_id: "snap-1".into(),
        registration_record_id: record_id.into(),
        offending_txids_hex: vec![theft.compute_txid().to_string()],
        recovery_tx_hex: serialize_hex(&recovery),
        first_seen_height: 200,
        institution_signature_hex: String::new(),
    };
    envelope.sign(&secret_key(MEMBER));
    envelope
}
