//! Real keys, signed transactions and signed objects for tests and the
//! scenario runner. Built only for this crate's tests or with the
//! `test-support` feature. The keys are public knowledge.

use std::collections::HashMap;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::{
    Address, Amount, CompressedPublicKey, KnownHrp, OutPoint, ScriptBuf, Sequence, Transaction,
    TxIn, TxOut, Txid, Witness, absolute, ecdsa, transaction,
};
use secp256k1::{Message, SECP256K1, SecretKey};

use crate::distress::DistressEnvelope;
use crate::identity::MemberIdentity;
use crate::manifest::AuthorizedSpendManifest;
use crate::network::CircleNetwork;
use crate::params::CircleParams;
use crate::registry::{OutpointRef, RegistrationRecord, RegistrySnapshot};
use crate::signing::PROTOCOL_VERSION;
use crate::trigger::{TriggerInput, TriggerVerdict, evaluate_trigger};

/// Seeds for [`secret_key`].
pub const MEMBER: u8 = 1;
pub const STEWARD: u8 = 2;
/// Wallet key of every [`coin`]. Not the member identity key.
const COIN: u8 = 3;
pub const RECOVERY: u8 = 4;
pub const THIEF: u8 = 5;

/// Value of every [`coin`].
const COIN_SATS: u64 = 10_000_000;

pub fn secret_key(seed: u8) -> SecretKey {
    SecretKey::from_slice(&[seed; 32]).expect("valid test key")
}

fn regtest_address(seed: u8) -> Address {
    let public_key = secret_key(seed).public_key(SECP256K1);
    Address::p2wpkh(&CompressedPublicKey(public_key), KnownHrp::Regtest)
}

/// One of the coins that [`signed_spend`] can sign for.
pub fn coin(vout: u32) -> OutPoint {
    let txid: Txid = "cc".repeat(32).parse().expect("valid txid");
    OutPoint { txid, vout }
}

fn coin_output(sats: u64) -> TxOut {
    pay(COIN, sats)
}

/// An output to the address of a key seed.
pub fn pay(seed: u8, sats: u64) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: regtest_address(seed).script_pubkey(),
    }
}

pub fn op_return(sats: u64) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        // OP_RETURN, then a push of four bytes.
        script_pubkey: ScriptBuf::from_bytes(b"\x6a\x04afc1".to_vec()),
    }
}

/// A transaction with a valid signature for every coin it spends.
pub fn signed_spend(coins: &[OutPoint], outputs: Vec<TxOut>) -> Transaction {
    let mut tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: coins
            .iter()
            .map(|coin| TxIn {
                previous_output: *coin,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: outputs,
    };

    let coin_key = secret_key(COIN);
    let spent = coin_output(COIN_SATS);
    let sighash_type = EcdsaSighashType::All;
    let mut cache = SighashCache::new(&tx);
    let mut witnesses = Vec::with_capacity(coins.len());
    for index in 0..coins.len() {
        let sighash = cache
            .p2wpkh_signature_hash(index, &spent.script_pubkey, spent.value, sighash_type)
            .expect("input exists");
        let signature = ecdsa::Signature {
            signature: SECP256K1.sign_ecdsa(&Message::from(sighash), &coin_key),
            sighash_type,
        };
        witnesses.push(Witness::p2wpkh(&signature, &coin_key.public_key(SECP256K1)));
    }
    for (txin, witness) in tx.input.iter_mut().zip(witnesses) {
        txin.witness = witness;
    }
    tx
}

/// Coin 0 taken by the thief, at an ordinary fee.
pub fn theft() -> Transaction {
    signed_spend(&[coin(0)], vec![pay(THIEF, COIN_SATS - 1_000)])
}

/// Coin 0 sent to the recovery address with 2,000,000 sats in fees.
pub fn recovery() -> Transaction {
    signed_spend(&[coin(0)], vec![pay(RECOVERY, COIN_SATS - 2_000_000)])
}

/// Registers coin 0.
pub fn signed_record(record_id: &str) -> RegistrationRecord {
    signed_record_for(record_id, &[coin(0)])
}

pub fn signed_record_for(record_id: &str, coins: &[OutPoint]) -> RegistrationRecord {
    let mut record = RegistrationRecord {
        network: CircleNetwork::Regtest,
        record_id: record_id.into(),
        member: MemberIdentity::from_secret(&secret_key(MEMBER)),
        outpoints: coins
            .iter()
            .map(|coin| OutpointRef {
                txid_hex: coin.txid.to_string(),
                vout: coin.vout,
            })
            .collect(),
        recovery_address: regtest_address(RECOVERY).to_string(),
        effective_height: 100,
        signed_at: "2026-01-01T00:00:00Z".into(),
        signature_hex: String::new(),
    };
    record.sign(&secret_key(MEMBER)).expect("member key");
    record
}

pub fn signed_snapshot(records: Vec<RegistrationRecord>) -> RegistrySnapshot {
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

pub fn signed_distress(record_id: &str) -> DistressEnvelope {
    signed_distress_for(record_id, &theft(), &recovery())
}

pub fn signed_distress_for(
    record_id: &str,
    offending: &Transaction,
    recovery: &Transaction,
) -> DistressEnvelope {
    let mut envelope = DistressEnvelope {
        protocol_version: PROTOCOL_VERSION,
        network: CircleNetwork::Regtest,
        registry_snapshot_id: "snap-1".into(),
        registration_record_id: record_id.into(),
        offending_txids_hex: vec![offending.compute_txid().to_string()],
        recovery_tx_hex: serialize_hex(recovery),
        first_seen_height: 200,
        institution_signature_hex: String::new(),
    };
    envelope.sign(&secret_key(MEMBER));
    envelope
}

/// Everything one trigger evaluation needs. Start from [`Self::armed`] or
/// [`Self::with_txs`], then change what the test is about.
pub struct TriggerCase {
    pub snapshot: RegistrySnapshot,
    pub trusted_steward_xonly_hex: String,
    pub expected_network: CircleNetwork,
    pub distress: DistressEnvelope,
    pub offending_txs: Vec<Transaction>,
    pub prevouts: HashMap<OutPoint, TxOut>,
    pub spend_height: u64,
    pub median_feerate_sats_per_vb: u64,
    pub params: CircleParams,
    pub authorized: AuthorizedSpendManifest,
}

impl TriggerCase {
    /// [`theft`] answered by [`recovery`].
    pub fn armed() -> Self {
        Self::with_txs(&theft(), &recovery())
    }

    /// Record `rec-1` registers coins 0 and 1. The node also knows coin 9,
    /// which nobody registered.
    pub fn with_txs(offending: &Transaction, recovery: &Transaction) -> Self {
        Self {
            snapshot: signed_snapshot(vec![signed_record_for("rec-1", &[coin(0), coin(1)])]),
            trusted_steward_xonly_hex: MemberIdentity::from_secret(&secret_key(STEWARD))
                .pubkey_xonly_hex,
            expected_network: CircleNetwork::Regtest,
            distress: signed_distress_for("rec-1", offending, recovery),
            offending_txs: vec![offending.clone()],
            prevouts: [0, 1, 9]
                .map(|vout| (coin(vout), coin_output(COIN_SATS)))
                .into(),
            spend_height: 200,
            median_feerate_sats_per_vb: 5,
            params: CircleParams::default(),
            authorized: AuthorizedSpendManifest::default(),
        }
    }

    /// Reissues the same registry for signet and evaluates there. The distress
    /// stays the regtest one.
    pub fn move_registry_to_signet(&mut self) {
        for record in &mut self.snapshot.records {
            record.network = CircleNetwork::Signet;
            record.sign(&secret_key(MEMBER)).expect("member key");
        }
        self.snapshot.network = CircleNetwork::Signet;
        self.snapshot.sign(&secret_key(STEWARD));
        self.expected_network = CircleNetwork::Signet;
    }

    pub fn set_prevout_sats(&mut self, coin: OutPoint, sats: u64) {
        self.prevouts.insert(coin, coin_output(sats));
    }

    pub fn evaluate(&self) -> TriggerVerdict {
        evaluate_trigger(&TriggerInput {
            snapshot: &self.snapshot,
            trusted_steward_xonly_hex: &self.trusted_steward_xonly_hex,
            expected_network: self.expected_network,
            distress: &self.distress,
            offending_txs: &self.offending_txs,
            prevouts: &self.prevouts,
            spend_height: self.spend_height,
            median_feerate_sats_per_vb: self.median_feerate_sats_per_vb,
            params: &self.params,
            authorized: &self.authorized,
        })
    }
}
