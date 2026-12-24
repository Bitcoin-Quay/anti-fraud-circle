//! Decides whether a distress message obliges a miner to act.
//!
//! Every check has its own [`TriggerVerdict`], and anything missing or
//! malformed is a rejection.

use std::collections::{BTreeSet, HashMap, HashSet};

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, Amount, Network, OutPoint, Transaction, TxOut, consensus};

use crate::distress::DistressEnvelope;
use crate::manifest::AuthorizedSpendManifest;
use crate::network::CircleNetwork;
use crate::params::CircleParams;
use crate::registry::{RegistrationRecord, RegistrySnapshot};
use crate::signing::{PROTOCOL_VERSION, SigningError};

/// What [`evaluate_trigger`] looks at. Only `snapshot` and `distress` may come
/// from other parties; the rest is the operator's configuration or its node.
#[derive(Debug, Clone, Copy)]
pub struct TriggerInput<'a> {
    pub snapshot: &'a RegistrySnapshot,
    /// Steward key from the operator's configuration, never from the snapshot.
    pub trusted_steward_xonly_hex: &'a str,
    pub expected_network: CircleNetwork,
    pub distress: &'a DistressEnvelope,
    /// The transactions named in `distress.offending_txids_hex`, in any order.
    pub offending_txs: &'a [Transaction],
    /// Outputs spent by the recovery transaction, read from a node. Values
    /// claimed in a message must not be used: they decide the fee.
    pub prevouts: &'a HashMap<OutPoint, TxOut>,
    pub spend_height: u64,
    /// Round a fractional feerate up. Zero means "no estimate" and is refused.
    pub median_feerate_sats_per_vb: u64,
    pub params: &'a CircleParams,
    pub authorized: &'a AuthorizedSpendManifest,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TriggerVerdict {
    Armed,
    /// The snapshot or the distress is for a network we do not run on.
    WrongNetwork {
        expected: CircleNetwork,
        found: CircleNetwork,
    },
    UnsupportedVersion(u32),
    SnapshotInvalid(SigningError),
    /// The distress refers to a different snapshot.
    SnapshotMismatch,
    /// The snapshot has no record with the id in the distress.
    NotRegistered,
    /// The distress is malformed or not signed by the record's member.
    DistressInvalid(SigningError),
    /// The supplied transactions are not exactly the ones the distress names.
    OffendingTxMismatch,
    /// No offending transaction spends an outpoint of the record.
    NoRegisteredOutpointSpent,
    RecoveryTxUndecodable,
    RecoveryInputNotRegistered(OutPoint),
    RecoveryInputRepeated(OutPoint),
    /// The recovery spends nothing that an offending transaction spends.
    RecoveryNotConflicting,
    /// The registered recovery address is not an address on this network.
    RecoveryAddressInvalid,
    /// This recovery output is neither the registered address nor a zero-value
    /// OP_RETURN.
    RecoveryPaysElsewhere {
        output_index: usize,
    },
    PrevoutMissing(OutPoint),
    /// The recovery spends more than its inputs hold, or the sums overflow.
    RecoveryFeeInvalid,
    /// The institution listed an offending transaction as its own spend.
    AuthorizedSpend,
    RegistrationTooYoung {
        registered_at: u64,
        required_confirmations: u32,
    },
    /// The threshold came out as zero, so there is nothing to compare with.
    FeeThresholdUnknown,
    FeeNotAnomalous {
        fee_sats: u64,
        threshold_sats: u64,
    },
}

/// Runs every trigger check and returns the first that fails, or `Armed`.
///
/// Scripts and witnesses are not executed here. The node does that when it is
/// given the recovery transaction.
pub fn evaluate_trigger(input: &TriggerInput<'_>) -> TriggerVerdict {
    match check_trigger(input) {
        Ok(()) => TriggerVerdict::Armed,
        Err(rejection) => rejection,
    }
}

fn check_trigger(input: &TriggerInput<'_>) -> Result<(), TriggerVerdict> {
    let (snapshot, distress) = (input.snapshot, input.distress);

    for found in [snapshot.network, distress.network] {
        if found != input.expected_network {
            return Err(TriggerVerdict::WrongNetwork {
                expected: input.expected_network,
                found,
            });
        }
    }
    if distress.protocol_version != PROTOCOL_VERSION {
        return Err(TriggerVerdict::UnsupportedVersion(
            distress.protocol_version,
        ));
    }
    snapshot
        .verify(input.trusted_steward_xonly_hex)
        .map_err(TriggerVerdict::SnapshotInvalid)?;
    if distress.registry_snapshot_id != snapshot.snapshot_id {
        return Err(TriggerVerdict::SnapshotMismatch);
    }
    let record = snapshot
        .find_record(&distress.registration_record_id)
        .ok_or(TriggerVerdict::NotRegistered)?;
    distress
        .verify(record)
        .map_err(TriggerVerdict::DistressInvalid)?;

    let offending_txids: BTreeSet<String> = input
        .offending_txs
        .iter()
        .map(|tx| tx.compute_txid().to_string())
        .collect();
    let contested = contested_outpoints(input, record, &offending_txids)?;

    let recovery = decode_recovery(&distress.recovery_tx_hex)?;
    check_recovery_inputs(&recovery, record, &contested)?;
    check_recovery_outputs(&recovery, record, input.expected_network)?;
    let fee_sats = recovery_fee(&recovery, input.prevouts)?;

    if offending_txids
        .iter()
        .any(|txid| input.authorized.is_authorized(txid))
    {
        return Err(TriggerVerdict::AuthorizedSpend);
    }

    let required_confirmations = input.params.registration_confirmations;
    let honored_from = record
        .effective_height
        .saturating_add(u64::from(required_confirmations));
    if input.spend_height < honored_from {
        return Err(TriggerVerdict::RegistrationTooYoung {
            registered_at: record.effective_height,
            required_confirmations,
        });
    }

    let threshold_sats = fee_threshold(
        input.median_feerate_sats_per_vb,
        u64::try_from(recovery.vsize()).unwrap_or(u64::MAX),
        input.params.fee_anomaly_multiplier_thousandths,
    );
    if threshold_sats == 0 {
        return Err(TriggerVerdict::FeeThresholdUnknown);
    }
    if fee_sats <= threshold_sats {
        return Err(TriggerVerdict::FeeNotAnomalous {
            fee_sats,
            threshold_sats,
        });
    }
    Ok(())
}

/// The record's outpoints that the offending transactions spend.
fn contested_outpoints(
    input: &TriggerInput<'_>,
    record: &RegistrationRecord,
    offending_txids: &BTreeSet<String>,
) -> Result<HashSet<OutPoint>, TriggerVerdict> {
    let named: BTreeSet<String> = input
        .distress
        .offending_txids_hex
        .iter()
        .map(|txid| txid.to_ascii_lowercase())
        .collect();
    if named != *offending_txids {
        return Err(TriggerVerdict::OffendingTxMismatch);
    }

    let contested: HashSet<OutPoint> = input
        .offending_txs
        .iter()
        .flat_map(|tx| &tx.input)
        .map(|txin| txin.previous_output)
        .filter(|outpoint| is_registered(record, outpoint))
        .collect();
    if contested.is_empty() {
        return Err(TriggerVerdict::NoRegisteredOutpointSpent);
    }
    Ok(contested)
}

fn is_registered(record: &RegistrationRecord, outpoint: &OutPoint) -> bool {
    let txid_hex = outpoint.txid.to_string();
    record
        .outpoints
        .iter()
        .any(|registered| registered.matches(&txid_hex, outpoint.vout))
}

pub fn decode_recovery(tx_hex: &str) -> Result<Transaction, TriggerVerdict> {
    let bytes = hex::decode(tx_hex).map_err(|_| TriggerVerdict::RecoveryTxUndecodable)?;
    // Also refuses bytes left over after the transaction.
    consensus::deserialize(&bytes).map_err(|_| TriggerVerdict::RecoveryTxUndecodable)
}

fn check_recovery_inputs(
    recovery: &Transaction,
    record: &RegistrationRecord,
    contested: &HashSet<OutPoint>,
) -> Result<(), TriggerVerdict> {
    let mut seen = HashSet::new();
    for txin in &recovery.input {
        let outpoint = txin.previous_output;
        if !is_registered(record, &outpoint) {
            return Err(TriggerVerdict::RecoveryInputNotRegistered(outpoint));
        }
        // Counting one coin twice would inflate the fee.
        if !seen.insert(outpoint) {
            return Err(TriggerVerdict::RecoveryInputRepeated(outpoint));
        }
    }
    if seen.is_disjoint(contested) {
        return Err(TriggerVerdict::RecoveryNotConflicting);
    }
    Ok(())
}

fn check_recovery_outputs(
    recovery: &Transaction,
    record: &RegistrationRecord,
    network: CircleNetwork,
) -> Result<(), TriggerVerdict> {
    let network = match network {
        CircleNetwork::Regtest => Network::Regtest,
        CircleNetwork::Signet => Network::Signet,
    };
    let recovery_script = record
        .recovery_address
        .parse::<Address<NetworkUnchecked>>()
        .ok()
        .and_then(|address| address.require_network(network).ok())
        .ok_or(TriggerVerdict::RecoveryAddressInvalid)?
        .script_pubkey();

    for (output_index, output) in recovery.output.iter().enumerate() {
        let burns_nothing = output.value == Amount::ZERO && output.script_pubkey.is_op_return();
        if output.script_pubkey != recovery_script && !burns_nothing {
            return Err(TriggerVerdict::RecoveryPaysElsewhere { output_index });
        }
    }
    Ok(())
}

/// The fee the recovery pays, in satoshis. `prevouts` must come from a node.
pub fn recovery_fee(
    recovery: &Transaction,
    prevouts: &HashMap<OutPoint, TxOut>,
) -> Result<u64, TriggerVerdict> {
    let mut spent = Vec::with_capacity(recovery.input.len());
    for txin in &recovery.input {
        let outpoint = txin.previous_output;
        let prevout = prevouts
            .get(&outpoint)
            .ok_or(TriggerVerdict::PrevoutMissing(outpoint))?;
        spent.push(prevout);
    }
    let total_in = total_sats(spent);
    let total_out = total_sats(&recovery.output);
    total_in
        .zip(total_out)
        .and_then(|(total_in, total_out)| total_in.checked_sub(total_out))
        .ok_or(TriggerVerdict::RecoveryFeeInvalid)
}

fn total_sats<'a>(outputs: impl IntoIterator<Item = &'a TxOut>) -> Option<u64> {
    outputs
        .into_iter()
        .try_fold(0u64, |sum, output| sum.checked_add(output.value.to_sat()))
}

/// The fee a transaction of this size must exceed to count as anomalous.
fn fee_threshold(median_feerate_sats_per_vb: u64, vsize: u64, multiplier_thousandths: u64) -> u64 {
    // The product of two u64 values always fits in a u128. Rounding down is
    // exact here, since fees are whole satoshis.
    let threshold = u128::from(normal_fee_estimate(median_feerate_sats_per_vb, vsize))
        * u128::from(multiplier_thousandths)
        / 1000;
    u64::try_from(threshold).unwrap_or(u64::MAX)
}

pub fn normal_fee_estimate(median_feerate_sats_per_vb: u64, vsize: u64) -> u64 {
    median_feerate_sats_per_vb.saturating_mul(vsize)
}

#[cfg(test)]
mod tests {
    use bitcoin::ScriptBuf;
    use serde::Deserialize;

    use super::*;
    use crate::test_support::{
        MEMBER, RECOVERY, STEWARD, THIEF, TriggerCase, coin, op_return, pay, recovery, secret_key,
        signed_spend, theft,
    };

    /// The usual theft, answered by the given recovery.
    fn with_recovery(inputs: &[OutPoint], outputs: Vec<TxOut>) -> TriggerCase {
        TriggerCase::with_txs(&theft(), &signed_spend(inputs, outputs))
    }

    fn with_recovery_address(address: &str) -> TriggerCase {
        let mut case = TriggerCase::armed();
        let record = &mut case.snapshot.records[0];
        record.recovery_address = address.into();
        record.sign(&secret_key(MEMBER)).expect("member key");
        case.snapshot.sign(&secret_key(STEWARD));
        case
    }

    #[test]
    fn valid_distress_arms() {
        assert_eq!(TriggerCase::armed().evaluate(), TriggerVerdict::Armed);
    }

    #[test]
    fn wrong_network_rejected() {
        let wrong = TriggerVerdict::WrongNetwork {
            expected: CircleNetwork::Signet,
            found: CircleNetwork::Regtest,
        };

        let mut case = TriggerCase::armed();
        case.expected_network = CircleNetwork::Signet;
        assert_eq!(case.evaluate(), wrong);

        // The same member and record on signet, with the regtest distress.
        let mut case = TriggerCase::armed();
        case.move_registry_to_signet();
        assert_eq!(case.evaluate(), wrong);

        // Relabelling the distress breaks its signature.
        case.distress.network = CircleNetwork::Signet;
        assert!(matches!(
            case.evaluate(),
            TriggerVerdict::DistressInvalid(SigningError::Signature(_))
        ));
    }

    #[test]
    fn unsupported_version_rejected() {
        let mut case = TriggerCase::armed();
        case.distress.protocol_version = 2;
        case.distress.sign(&secret_key(MEMBER));
        assert_eq!(case.evaluate(), TriggerVerdict::UnsupportedVersion(2));
    }

    #[test]
    fn snapshot_from_untrusted_steward_rejected() {
        let mut case = TriggerCase::armed();
        case.snapshot.sign(&secret_key(9));
        assert_eq!(
            case.evaluate(),
            TriggerVerdict::SnapshotInvalid(SigningError::StewardKeyMismatch)
        );
    }

    #[test]
    fn distress_for_another_snapshot_rejected() {
        let mut case = TriggerCase::armed();
        case.distress.registry_snapshot_id = "snap-0".into();
        case.distress.sign(&secret_key(MEMBER));
        assert_eq!(case.evaluate(), TriggerVerdict::SnapshotMismatch);
    }

    #[test]
    fn unknown_record_rejected() {
        let mut case = TriggerCase::armed();
        case.distress.registration_record_id = "missing".into();
        case.distress.sign(&secret_key(MEMBER));
        assert_eq!(case.evaluate(), TriggerVerdict::NotRegistered);
    }

    #[test]
    fn forged_distress_rejected() {
        let mut case = TriggerCase::armed();
        case.distress.sign(&secret_key(THIEF));
        assert!(matches!(
            case.evaluate(),
            TriggerVerdict::DistressInvalid(SigningError::Signature(_))
        ));
    }

    #[test]
    fn offending_transactions_must_be_exactly_the_named_ones() {
        let other = signed_spend(&[coin(1)], vec![pay(THIEF, 1)]);

        let mut case = TriggerCase::armed();
        case.offending_txs.push(other.clone());
        assert_eq!(case.evaluate(), TriggerVerdict::OffendingTxMismatch);

        case.offending_txs = vec![other];
        assert_eq!(case.evaluate(), TriggerVerdict::OffendingTxMismatch);

        case.offending_txs.clear();
        assert_eq!(case.evaluate(), TriggerVerdict::OffendingTxMismatch);
    }

    #[test]
    fn offending_txid_case_does_not_matter() {
        let mut case = TriggerCase::armed();
        case.distress.offending_txids_hex[0].make_ascii_uppercase();
        assert_eq!(case.evaluate(), TriggerVerdict::Armed);
    }

    #[test]
    fn offending_transaction_must_spend_a_registered_outpoint() {
        let unrelated = signed_spend(&[coin(9)], vec![pay(THIEF, 9_999_000)]);
        assert_eq!(
            TriggerCase::with_txs(&unrelated, &recovery()).evaluate(),
            TriggerVerdict::NoRegisteredOutpointSpent
        );
    }

    #[test]
    fn undecodable_recovery_rejected() {
        let mut case = TriggerCase::armed();
        case.distress.recovery_tx_hex.push_str("00");
        case.distress.sign(&secret_key(MEMBER));
        assert_eq!(case.evaluate(), TriggerVerdict::RecoveryTxUndecodable);

        case.distress.recovery_tx_hex = "0100000001".into();
        case.distress.sign(&secret_key(MEMBER));
        assert_eq!(case.evaluate(), TriggerVerdict::RecoveryTxUndecodable);
    }

    #[test]
    fn recovery_inputs_must_be_registered_distinct_and_contested() {
        let output = || vec![pay(RECOVERY, 8_000_000)];
        assert_eq!(
            with_recovery(&[coin(0), coin(1)], output()).evaluate(),
            TriggerVerdict::Armed
        );
        assert_eq!(
            with_recovery(&[coin(0), coin(9)], output()).evaluate(),
            TriggerVerdict::RecoveryInputNotRegistered(coin(9))
        );
        assert_eq!(
            with_recovery(&[coin(0), coin(0)], output()).evaluate(),
            TriggerVerdict::RecoveryInputRepeated(coin(0))
        );
        assert_eq!(
            with_recovery(&[coin(1)], output()).evaluate(),
            TriggerVerdict::RecoveryNotConflicting
        );
    }

    #[test]
    fn recovery_pays_only_the_registered_address_or_fees() {
        let arms = [
            vec![op_return(0)],
            vec![pay(RECOVERY, 8_000_000), op_return(0)],
        ];
        for outputs in arms {
            assert_eq!(
                with_recovery(&[coin(0)], outputs).evaluate(),
                TriggerVerdict::Armed
            );
        }

        let to_empty_script = TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new(),
        };
        for stray in [pay(THIEF, 1), op_return(1), to_empty_script] {
            assert_eq!(
                with_recovery(&[coin(0)], vec![pay(RECOVERY, 8_000_000), stray]).evaluate(),
                TriggerVerdict::RecoveryPaysElsewhere { output_index: 1 }
            );
        }
    }

    #[test]
    fn recovery_address_must_be_valid_on_this_network() {
        // The second is the test recovery key's own address on signet.
        for address in [
            "bcrt1qexample",
            "tb1q3zxmh4ue370cp48c9d8eeek43qhnzzhvz4t84j",
        ] {
            assert_eq!(
                with_recovery_address(address).evaluate(),
                TriggerVerdict::RecoveryAddressInvalid
            );
        }
    }

    #[test]
    fn missing_prevout_rejected() {
        let mut case = TriggerCase::armed();
        case.prevouts.remove(&coin(0));
        assert_eq!(case.evaluate(), TriggerVerdict::PrevoutMissing(coin(0)));
    }

    #[test]
    fn impossible_fee_rejected() {
        let mut case = TriggerCase::armed();
        case.set_prevout_sats(coin(0), 1);
        assert_eq!(case.evaluate(), TriggerVerdict::RecoveryFeeInvalid);

        let mut case = with_recovery(&[coin(0), coin(1)], vec![pay(RECOVERY, 1)]);
        case.set_prevout_sats(coin(0), u64::MAX);
        case.set_prevout_sats(coin(1), 1);
        assert_eq!(case.evaluate(), TriggerVerdict::RecoveryFeeInvalid);
    }

    #[test]
    fn authorized_spend_rejected() {
        let mut case = TriggerCase::armed();
        let txid = case.distress.offending_txids_hex[0].to_uppercase();
        case.authorized.txids_hex.insert(txid);
        assert_eq!(case.evaluate(), TriggerVerdict::AuthorizedSpend);
    }

    #[test]
    fn registration_age_boundary() {
        let mut case = TriggerCase::armed();
        case.spend_height = 105;
        assert_eq!(
            case.evaluate(),
            TriggerVerdict::RegistrationTooYoung {
                registered_at: 100,
                required_confirmations: 6,
            }
        );
        case.spend_height = 106;
        assert_eq!(case.evaluate(), TriggerVerdict::Armed);

        // No waiting period still leaves out spends before registration.
        case.params.registration_confirmations = 0;
        case.spend_height = 99;
        assert!(matches!(
            case.evaluate(),
            TriggerVerdict::RegistrationTooYoung { .. }
        ));
    }

    #[test]
    fn fee_boundary_uses_node_values_and_fractional_multiplier() {
        // The recovery pays out 8,000,000 sats.
        let vsize = u64::try_from(recovery().vsize()).expect("small transaction");
        let mut case = TriggerCase::armed();
        case.params.fee_anomaly_multiplier_thousandths = 10_500;
        case.median_feerate_sats_per_vb = 4;
        let threshold_sats = 42 * vsize;

        case.set_prevout_sats(coin(0), 8_000_000 + threshold_sats);
        assert_eq!(
            case.evaluate(),
            TriggerVerdict::FeeNotAnomalous {
                fee_sats: threshold_sats,
                threshold_sats,
            }
        );
        case.set_prevout_sats(coin(0), 8_000_000 + threshold_sats + 1);
        assert_eq!(case.evaluate(), TriggerVerdict::Armed);
    }

    #[test]
    fn zero_feerate_rejected() {
        let mut case = TriggerCase::armed();
        case.median_feerate_sats_per_vb = 0;
        assert_eq!(case.evaluate(), TriggerVerdict::FeeThresholdUnknown);
    }

    #[test]
    fn threshold_keeps_fraction_and_saturates() {
        assert_eq!(fee_threshold(1, 100, 10_500), 1_050);
        assert_eq!(fee_threshold(1, 1, 10_500), 10);
        assert_eq!(fee_threshold(u64::MAX, 2, 10_000), u64::MAX);
        assert_eq!(fee_threshold(u64::MAX, 1, u64::MAX), u64::MAX);
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Vector {
        #[serde(rename = "description")]
        _description: String,
        expected_network: CircleNetwork,
        trusted_steward_pubkey_xonly_hex: String,
        snapshot: RegistrySnapshot,
        distress: DistressEnvelope,
        offending_txs_hex: Vec<String>,
        prevouts: Vec<VectorPrevout>,
        spend_height: u64,
        median_feerate_sats_per_vb: u64,
        params: CircleParams,
        authorized: AuthorizedSpendManifest,
        recovery_vsize: u64,
        recovery_fee_sats: u64,
        threshold_sats: u64,
        expected: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct VectorPrevout {
        txid_hex: String,
        vout: u32,
        value_sats: u64,
        script_pubkey_hex: String,
    }

    #[test]
    fn armed_test_vector() {
        let vector: Vector = serde_json::from_str(include_str!(
            "../../../spec/test-vectors/trigger-armed.json"
        ))
        .expect("vector parses");
        let offending_txs: Vec<Transaction> = vector
            .offending_txs_hex
            .iter()
            .map(|tx| consensus::deserialize(&hex::decode(tx).expect("hex")).expect("transaction"))
            .collect();
        let prevouts: HashMap<OutPoint, TxOut> = vector
            .prevouts
            .iter()
            .map(|prevout| {
                let outpoint = OutPoint {
                    txid: prevout.txid_hex.parse().expect("txid"),
                    vout: prevout.vout,
                };
                let script = hex::decode(&prevout.script_pubkey_hex).expect("hex");
                let output = TxOut {
                    value: Amount::from_sat(prevout.value_sats),
                    script_pubkey: ScriptBuf::from_bytes(script),
                };
                (outpoint, output)
            })
            .collect();
        let input = TriggerInput {
            snapshot: &vector.snapshot,
            trusted_steward_xonly_hex: &vector.trusted_steward_pubkey_xonly_hex,
            expected_network: vector.expected_network,
            distress: &vector.distress,
            offending_txs: &offending_txs,
            prevouts: &prevouts,
            spend_height: vector.spend_height,
            median_feerate_sats_per_vb: vector.median_feerate_sats_per_vb,
            params: &vector.params,
            authorized: &vector.authorized,
        };
        assert_eq!(format!("{:?}", evaluate_trigger(&input)), vector.expected);

        let recovery = decode_recovery(&vector.distress.recovery_tx_hex).expect("decodes");
        assert_eq!(
            u64::try_from(recovery.vsize()).expect("small transaction"),
            vector.recovery_vsize
        );
        assert_eq!(
            recovery_fee(&recovery, &prevouts),
            Ok(vector.recovery_fee_sats)
        );
        assert_eq!(
            fee_threshold(
                vector.median_feerate_sats_per_vb,
                vector.recovery_vsize,
                vector.params.fee_anomaly_multiplier_thousandths,
            ),
            vector.threshold_sats
        );
    }
}
