//! What a miner does with one distress message: check it against its own node,
//! raise the recovery's priority, broadcast it, and work out the claim. That
//! claim is owed only if this miner then mines the recovery.
//!
//! Each step goes into the evidence log, failures included.

use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use afc_core::{
    AuthorizedSpendManifest, CircleNetwork, CircleParams, ClaimBreakdown, DistressEnvelope,
    EvidenceLog, RegistrationRecord, RegistrySnapshot, SigningError, TriggerInput, TriggerVerdict,
    compute_claim, decode_recovery, evaluate_trigger, normal_fee_estimate, recovery_fee,
};
use afc_node::rpc::{
    get_block_count, get_prevout, get_transaction, median_feerate_sats_per_vb, mempool_fee,
    prioritize_transaction, send_raw_transaction, template_contains,
};
use afc_node::{NodeRpc, RpcError};
use bitcoin::{Transaction, Txid};
use serde_json::{Value, json};

/// Size of the transaction that returns the excess fee: one P2WPKH input, one
/// output to the institution and one for change.
const RETURN_TX_VSIZE: u64 = 141;

/// Bitcoin Core may answer with a template that is up to five seconds old, so
/// one look right after the broadcast can miss the recovery.
const TEMPLATE_CHECKS: u32 = 3;
pub const TEMPLATE_CHECK_INTERVAL: Duration = Duration::from_secs(3);

/// A distress can arrive before the theft it names has reached this node. The
/// miner looks this often before it gives up, which takes about half a minute.
pub const OFFENDING_TX_CHECKS: u32 = 10;
pub const OFFENDING_TX_CHECK_INTERVAL: Duration = Duration::from_secs(3);

/// The operator's own configuration. Nothing here comes from a message.
pub struct MinerConfig {
    pub network: CircleNetwork,
    pub trusted_steward_xonly_hex: String,
    pub params: CircleParams,
    pub authorized: AuthorizedSpendManifest,
    /// Extra fee, on paper only, that makes the node prefer the recovery.
    pub priority_delta_sats: u32,
    /// The miner pays the fee of the return transaction.
    pub altruist: bool,
    pub offending_tx_checks: u32,
    pub offending_tx_check_interval: Duration,
    pub template_check_interval: Duration,
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    /// The distress did not pass the trigger. The node was not changed.
    Rejected(TriggerVerdict),
    /// The node already holds the recovery, so it can not also hold the theft
    /// that the recovery conflicts with. Without the theft this distress can
    /// not be verified. The node was not changed and nothing is claimed.
    RecoveryAlreadyHeld { recovery_txid: Txid },
    /// The node refused the recovery, so nothing is owed.
    BroadcastFailed { recovery_txid: Txid, error: String },
    /// The broadcast gave an error, and the node did not say whether it holds
    /// the recovery. The recovery keeps its priority, because the node may
    /// need it. Nothing is claimed.
    BroadcastUnknown {
        recovery_txid: Txid,
        error: String,
        lookup_error: String,
    },
    /// The node holds the recovery.
    Accepted {
        recovery_txid: Txid,
        in_template: bool,
        /// Owed only if this miner mines the recovery.
        claim: ClaimBreakdown,
    },
}

/// Handles one distress message. An error means that the node could not answer
/// a question, never got the theft, or did not set the priority. The recovery
/// was then not broadcast.
pub async fn handle_distress(
    rpc: &dyn NodeRpc,
    config: &MinerConfig,
    snapshot: &RegistrySnapshot,
    distress: &DistressEnvelope,
    evidence: &mut EvidenceLog,
) -> Result<Outcome, RpcError> {
    let result = respond(rpc, config, snapshot, distress, evidence).await;
    if let Err(error) = &result {
        record_event(
            evidence,
            "distress.failed",
            json!({ "error": error.to_string() }),
        );
    }
    result
}

async fn respond(
    rpc: &dyn NodeRpc,
    config: &MinerConfig,
    snapshot: &RegistrySnapshot,
    distress: &DistressEnvelope,
    evidence: &mut EvidenceLog,
) -> Result<Outcome, RpcError> {
    let recovery = match check_distress(rpc, config, snapshot, distress, evidence).await {
        Ok(recovery) => recovery,
        Err(NotArmed::Rejected(verdict)) => {
            let detail = json!({ "verdict": format!("{verdict:?}") });
            record_event(evidence, "distress.rejected", detail);
            return Ok(Outcome::Rejected(verdict));
        }
        Err(NotArmed::RecoveryAlreadyHeld(recovery_txid)) => {
            let detail = json!({ "txid": recovery_txid.to_string() });
            record_event(evidence, "recovery.already_held", detail);
            return Ok(Outcome::RecoveryAlreadyHeld { recovery_txid });
        }
        Err(NotArmed::Unanswered(error)) => return Err(error),
    };
    let txid = recovery.tx.compute_txid();
    let txid_hex = txid.to_string();

    // Priority first: the node counts it when it decides whether the recovery
    // may replace the theft.
    let delta = i64::from(config.priority_delta_sats);
    prioritize_transaction(rpc, &txid, delta).await?;
    record_event(
        evidence,
        "priority.set",
        json!({ "txid": txid_hex, "delta_sats": delta }),
    );

    if let Err(error) = send_raw_transaction(rpc, &recovery.tx).await {
        let error = error.to_string();
        let in_mempool = mempool_fee(rpc, &txid).await.map(|fee| fee.is_some());
        record_event(
            evidence,
            "recovery.broadcast_error",
            json!({ "txid": txid_hex, "error": error, "in_mempool": in_mempool.as_ref().ok() }),
        );
        match in_mempool {
            Ok(true) => {}
            Ok(false) => {
                withdraw_priority(rpc, &txid, delta, evidence).await;
                return Ok(Outcome::BroadcastFailed {
                    recovery_txid: txid,
                    error,
                });
            }
            Err(lookup_error) => {
                let lookup_error = lookup_error.to_string();
                record_event(
                    evidence,
                    "recovery.broadcast_unknown",
                    json!({
                        "txid": txid_hex,
                        "lookup_error": lookup_error,
                        "priority_kept_sats": delta,
                    }),
                );
                return Ok(Outcome::BroadcastUnknown {
                    recovery_txid: txid,
                    error,
                    lookup_error,
                });
            }
        }
    }
    record_event(
        evidence,
        "recovery.accepted",
        json!({ "txid": txid_hex, "fee_sats": recovery.fee_sats }),
    );

    let in_template = match wait_for_template(rpc, &txid, config.template_check_interval).await {
        Ok(in_template) => {
            let detail = json!({ "txid": txid_hex, "in_template": in_template });
            record_event(evidence, "template.checked", detail);
            in_template
        }
        // The node already holds the recovery, so this miner may still mine it.
        Err(error) => {
            let detail = json!({ "txid": txid_hex, "error": error.to_string() });
            record_event(evidence, "template.check_failed", detail);
            false
        }
    };

    let claim = compute_claim(
        recovery.fee_sats,
        normal_fee_estimate(recovery.feerate_sats_per_vb, vsize(&recovery.tx)),
        normal_fee_estimate(recovery.feerate_sats_per_vb, RETURN_TX_VSIZE),
        &config.params,
        config.altruist,
    );
    // Computed now, but this miner may never mine the recovery.
    record_event(
        evidence,
        "claim.if_mined",
        json!({
            "status": "owed only if this miner mines the recovery",
            "recovery_txid": txid_hex,
            "destination": recovery.record.recovery_address,
            "claim": claim,
        }),
    );
    Ok(Outcome::Accepted {
        recovery_txid: txid,
        in_template,
        claim,
    })
}

/// A recovery that passed every trigger check, with what the node said.
struct ArmedRecovery<'a> {
    record: &'a RegistrationRecord,
    tx: Transaction,
    fee_sats: u64,
    feerate_sats_per_vb: u64,
}

enum NotArmed {
    Rejected(TriggerVerdict),
    RecoveryAlreadyHeld(Txid),
    Unanswered(RpcError),
}

impl From<TriggerVerdict> for NotArmed {
    fn from(verdict: TriggerVerdict) -> Self {
        Self::Rejected(verdict)
    }
}

impl From<RpcError> for NotArmed {
    fn from(error: RpcError) -> Self {
        Self::Unanswered(error)
    }
}

/// Reads what the trigger needs from the node and evaluates it.
async fn check_distress<'a>(
    rpc: &dyn NodeRpc,
    config: &MinerConfig,
    snapshot: &'a RegistrySnapshot,
    distress: &DistressEnvelope,
    evidence: &mut EvidenceLog,
) -> Result<ArmedRecovery<'a>, NotArmed> {
    // The trigger repeats these checks. They come first here so that a message
    // no member signed can not make the node do any work.
    snapshot
        .verify(&config.trusted_steward_xonly_hex)
        .map_err(TriggerVerdict::SnapshotInvalid)?;
    let record = snapshot
        .find_record(&distress.registration_record_id)
        .ok_or(TriggerVerdict::NotRegistered)?;
    distress
        .verify(record)
        .map_err(TriggerVerdict::DistressInvalid)?;
    let tx = decode_recovery(&distress.recovery_tx_hex)?;

    let mut offending_txs = Vec::with_capacity(distress.offending_txids_hex.len());
    for txid_hex in &distress.offending_txids_hex {
        let txid: Txid = txid_hex.parse().map_err(|_| {
            TriggerVerdict::DistressInvalid(SigningError::BadTxid(txid_hex.clone()))
        })?;
        offending_txs
            .push(wait_for_offending_tx(rpc, config, &txid, &tx.compute_txid(), evidence).await?);
    }
    let mut prevouts = HashMap::with_capacity(tx.input.len());
    for txin in &tx.input {
        let outpoint = txin.previous_output;
        prevouts.insert(outpoint, get_prevout(rpc, &outpoint).await?);
    }
    let spend_height = get_block_count(rpc).await?;
    let feerate_sats_per_vb = median_feerate_sats_per_vb(rpc).await?;

    let verdict = evaluate_trigger(&TriggerInput {
        snapshot,
        trusted_steward_xonly_hex: &config.trusted_steward_xonly_hex,
        expected_network: config.network,
        distress,
        offending_txs: &offending_txs,
        prevouts: &prevouts,
        spend_height,
        median_feerate_sats_per_vb: feerate_sats_per_vb,
        params: &config.params,
        authorized: &config.authorized,
    });
    if verdict != TriggerVerdict::Armed {
        return Err(verdict.into());
    }
    let fee_sats = recovery_fee(&tx, &prevouts)?;
    Ok(ArmedRecovery {
        record,
        tx,
        fee_sats,
        feerate_sats_per_vb,
    })
}

/// Reads a transaction that the distress names, and waits a bounded time for
/// one that the node does not know yet. Stops at once if the node already holds
/// the recovery, because then the theft can not arrive any more.
async fn wait_for_offending_tx(
    rpc: &dyn NodeRpc,
    config: &MinerConfig,
    txid: &Txid,
    recovery_txid: &Txid,
    evidence: &mut EvidenceLog,
) -> Result<Transaction, NotArmed> {
    let mut check = 1;
    loop {
        let error = match get_transaction(rpc, txid).await {
            Ok(tx) => return Ok(tx),
            Err(error) if error.is_unknown_transaction() => error,
            Err(error) => return Err(error.into()),
        };
        if mempool_fee(rpc, recovery_txid).await?.is_some() {
            return Err(NotArmed::RecoveryAlreadyHeld(*recovery_txid));
        }
        if check >= config.offending_tx_checks {
            return Err(error.into());
        }
        if check == 1 {
            let detail = json!({ "txid": txid.to_string(), "error": error.to_string() });
            record_event(evidence, "theft.awaited", detail);
        }
        check += 1;
        tokio::time::sleep(config.offending_tx_check_interval).await;
    }
}

/// Takes back the priority of a recovery that the node refused. The node would
/// keep it otherwise, and each further attempt would add to it.
async fn withdraw_priority(rpc: &dyn NodeRpc, txid: &Txid, delta: i64, evidence: &mut EvidenceLog) {
    let (kind, error) = match prioritize_transaction(rpc, txid, -delta).await {
        Ok(()) => ("priority.withdrawn", None),
        Err(error) => ("priority.withdraw_failed", Some(error.to_string())),
    };
    let detail = json!({ "txid": txid.to_string(), "delta_sats": -delta, "error": error });
    record_event(evidence, kind, detail);
}

/// Looks for a transaction in the block template a few times, because the node
/// may answer with one that is a few seconds old.
pub async fn wait_for_template(
    rpc: &dyn NodeRpc,
    txid: &Txid,
    interval: Duration,
) -> Result<bool, RpcError> {
    for check in 0..TEMPLATE_CHECKS {
        if check > 0 {
            tokio::time::sleep(interval).await;
        }
        if template_contains(rpc, txid).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn vsize(tx: &Transaction) -> u64 {
    u64::try_from(tx.vsize()).unwrap_or(u64::MAX)
}

fn record_event(evidence: &mut EvidenceLog, kind: &str, detail: Value) {
    let unix_time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    evidence.append(&unix_time.to_string(), "miner", kind, detail);
}

#[cfg(test)]
mod tests {
    use afc_core::test_support::{THIEF, TriggerCase, coin, recovery, secret_key, theft};
    use afc_node::test_support::MockNode;

    use super::*;

    const DELTA_SATS: u32 = 1_000_000;

    const NOT_IN_MEMPOOL: &str = "No such mempool transaction";

    /// What the miner asks before it acts on the usual case.
    const QUESTIONS: [&str; 5] = [
        "getrawtransaction",
        "gettxout",
        "getblockcount",
        "estimatesmartfee",
        "getmempoolinfo",
    ];

    /// A node that knows the case's transactions and coins, estimates 5 sat/vB
    /// and accepts the recovery.
    fn node(case: &TriggerCase) -> MockNode {
        let recovery_txid = recovery().compute_txid().to_string();
        let mut node = MockNode::default()
            .answer("getblockcount", json!(case.spend_height))
            .answer(
                "estimatesmartfee",
                json!({ "feerate": 0.00005, "blocks": 6 }),
            )
            .answer("getmempoolinfo", json!({ "mempoolminfee": 0.00001 }))
            .answer("prioritisetransaction", json!(true))
            .answer("sendrawtransaction", json!(recovery_txid))
            .answer(
                "getblocktemplate",
                json!({ "transactions": [{ "txid": recovery_txid }] }),
            );
        for tx in &case.offending_txs {
            node = node.with_transaction(tx);
        }
        for (outpoint, output) in &case.prevouts {
            node = node.with_coin(outpoint, output);
        }
        node
    }

    async fn handle(
        case: &TriggerCase,
        node: &MockNode,
    ) -> (Result<Outcome, RpcError>, EvidenceLog) {
        let config = MinerConfig {
            network: case.expected_network,
            trusted_steward_xonly_hex: case.trusted_steward_xonly_hex.clone(),
            params: case.params.clone(),
            authorized: case.authorized.clone(),
            priority_delta_sats: DELTA_SATS,
            altruist: false,
            offending_tx_checks: OFFENDING_TX_CHECKS,
            offending_tx_check_interval: Duration::ZERO,
            template_check_interval: Duration::ZERO,
        };
        let mut evidence = EvidenceLog::new();
        let result =
            handle_distress(node, &config, &case.snapshot, &case.distress, &mut evidence).await;
        assert!(evidence.verify_chain());
        (result, evidence)
    }

    fn kinds(evidence: &EvidenceLog) -> Vec<&str> {
        evidence.events().iter().map(|e| e.kind.as_str()).collect()
    }

    fn detail<'a>(evidence: &'a EvidenceLog, kind: &str) -> &'a Value {
        &evidence
            .events()
            .iter()
            .find(|event| event.kind == kind)
            .expect("event recorded")
            .detail
    }

    /// The recovery pays 2,000,000 sats. The bounty is 1% of that, and the
    /// return transaction costs 5 sat/vB.
    fn expected_claim() -> ClaimBreakdown {
        let normal_fee_sats = 5 * vsize(&recovery());
        ClaimBreakdown {
            fee_received_sats: 2_000_000,
            normal_fee_sats,
            bounty_sats: 20_000,
            return_tx_fee_sats: 705,
            return_to_institution_sats: 2_000_000 - normal_fee_sats - 20_000 - 705,
        }
    }

    #[tokio::test]
    async fn accepted_recovery_is_prioritized_then_broadcast_then_claimed() {
        let case = TriggerCase::armed();
        let node = node(&case);
        let (result, evidence) = handle(&case, &node).await;

        assert_eq!(
            result.expect("node answers"),
            Outcome::Accepted {
                recovery_txid: recovery().compute_txid(),
                in_template: true,
                claim: expected_claim(),
            }
        );
        let actions = [
            "prioritisetransaction",
            "sendrawtransaction",
            "getblocktemplate",
        ];
        assert_eq!(node.methods(), [&QUESTIONS[..], &actions].concat());
        assert_eq!(
            node.calls()[QUESTIONS.len()].1,
            json!([recovery().compute_txid().to_string(), null, DELTA_SATS])
        );
        assert_eq!(
            node.calls()[QUESTIONS.len() + 1].1,
            json!([case.distress.recovery_tx_hex, 0])
        );
        assert_eq!(
            kinds(&evidence),
            [
                "priority.set",
                "recovery.accepted",
                "template.checked",
                "claim.if_mined"
            ]
        );
        assert_eq!(
            detail(&evidence, "claim.if_mined"),
            &json!({
                "status": "owed only if this miner mines the recovery",
                "recovery_txid": recovery().compute_txid().to_string(),
                "destination": case.snapshot.records[0].recovery_address,
                "claim": expected_claim(),
            })
        );
    }

    #[tokio::test]
    async fn unsigned_message_never_reaches_the_node() {
        let mut case = TriggerCase::armed();
        case.distress.sign(&secret_key(THIEF));
        let node = node(&case);
        let (result, evidence) = handle(&case, &node).await;

        assert!(matches!(
            result.expect("handled"),
            Outcome::Rejected(TriggerVerdict::DistressInvalid(_))
        ));
        assert!(node.methods().is_empty());
        assert_eq!(kinds(&evidence), ["distress.rejected"]);
    }

    #[tokio::test]
    async fn rejected_distress_changes_nothing_on_the_node() {
        let mut authorized = TriggerCase::armed();
        let txid = authorized.distress.offending_txids_hex[0].clone();
        authorized.authorized.txids_hex.insert(txid);

        // The node says the coin holds only 100 sats more than the recovery
        // pays out.
        let mut small_fee = TriggerCase::armed();
        small_fee.set_prevout_sats(coin(0), 8_000_100);

        let mut too_young = TriggerCase::armed();
        too_young.spend_height = 105;

        let self_named = TriggerCase::with_txs(&recovery(), &recovery());

        let mut unsigned_tx = recovery();
        unsigned_tx.input[0].witness.clear();
        let unsigned = TriggerCase::with_txs(&theft(), &unsigned_tx);

        for case in [authorized, small_fee, too_young, self_named, unsigned] {
            let expected = case.evaluate();
            assert_ne!(expected, TriggerVerdict::Armed);
            let node = node(&case);
            let (result, evidence) = handle(&case, &node).await;
            assert_eq!(result.expect("node answers"), Outcome::Rejected(expected));
            assert_eq!(node.methods(), QUESTIONS);
            assert_eq!(kinds(&evidence), ["distress.rejected"]);
        }
    }

    #[tokio::test]
    async fn late_offending_transaction_is_waited_for() {
        let case = TriggerCase::armed();
        let late = |misses| {
            node(&case)
                .refuse("getmempoolentry", -5, "Transaction not in mempool")
                .refuse_first(misses, "getrawtransaction", -5, NOT_IN_MEMPOOL)
        };

        let (result, evidence) = handle(&case, &late(OFFENDING_TX_CHECKS - 1)).await;
        assert!(matches!(
            result.expect("arrived"),
            Outcome::Accepted { claim, .. } if claim == expected_claim()
        ));
        // One entry, however long the wait was.
        assert_eq!(kinds(&evidence)[..2], ["theft.awaited", "priority.set"]);

        let never = late(u32::MAX);
        let (result, evidence) = handle(&case, &never).await;
        assert!(matches!(result, Err(RpcError::Rpc { code: -5, .. })));
        let looks = never
            .methods()
            .iter()
            .filter(|method| *method == "getrawtransaction")
            .count();
        assert_eq!(looks, 10);
        assert!(!never.methods().contains(&"prioritisetransaction".into()));
        assert_eq!(kinds(&evidence), ["theft.awaited", "distress.failed"]);
    }

    #[tokio::test]
    async fn other_failure_to_read_the_theft_is_not_waited_for() {
        let case = TriggerCase::armed();
        let node = node(&case).refuse("getrawtransaction", -28, "Loading block index");
        let (result, evidence) = handle(&case, &node).await;
        assert!(matches!(result, Err(RpcError::Rpc { code: -28, .. })));
        assert_eq!(node.methods(), ["getrawtransaction"]);
        assert_eq!(kinds(&evidence), ["distress.failed"]);
    }

    /// Once a recovery has replaced the theft, for example one that another
    /// miner sent, the node can not show the theft any more.
    #[tokio::test]
    async fn recovery_already_in_the_mempool_is_reported_without_a_claim() {
        let case = TriggerCase::armed();
        let node = node(&case)
            .refuse("getrawtransaction", -5, NOT_IN_MEMPOOL)
            .answer("getmempoolentry", json!({ "fees": { "base": 0.02 } }));
        let (result, evidence) = handle(&case, &node).await;

        assert_eq!(
            result.expect("handled"),
            Outcome::RecoveryAlreadyHeld {
                recovery_txid: recovery().compute_txid(),
            }
        );
        assert_eq!(node.methods(), ["getrawtransaction", "getmempoolentry"]);
        assert_eq!(
            node.calls()[1].1,
            json!([recovery().compute_txid().to_string()])
        );
        assert_eq!(kinds(&evidence), ["recovery.already_held"]);
    }

    #[tokio::test]
    async fn failed_priority_stops_the_broadcast() {
        let case = TriggerCase::armed();
        let node = node(&case).refuse("prioritisetransaction", -1, "no");
        let (result, evidence) = handle(&case, &node).await;
        assert!(result.is_err());
        assert_eq!(
            node.methods().last().map(String::as_str),
            Some("prioritisetransaction")
        );
        assert_eq!(kinds(&evidence), ["distress.failed"]);
    }

    #[tokio::test]
    async fn refused_broadcast_stops_the_claim() {
        let case = TriggerCase::armed();
        let node = node(&case)
            .refuse("sendrawtransaction", -26, "mandatory-script-verify-flag")
            .refuse("getmempoolentry", -5, "Transaction not in mempool");
        let (result, evidence) = handle(&case, &node).await;

        assert_eq!(
            result.expect("handled"),
            Outcome::BroadcastFailed {
                recovery_txid: recovery().compute_txid(),
                error: "rpc error -26: mandatory-script-verify-flag".into(),
            }
        );
        let (last_method, last_params) = node.calls().pop().expect("called");
        assert_eq!(last_method, "prioritisetransaction");
        assert_eq!(last_params[2], -i64::from(DELTA_SATS));
        assert_eq!(
            kinds(&evidence),
            [
                "priority.set",
                "recovery.broadcast_error",
                "priority.withdrawn"
            ]
        );
        assert_eq!(
            detail(&evidence, "recovery.broadcast_error")["error"],
            "rpc error -26: mandatory-script-verify-flag"
        );
    }

    #[tokio::test]
    async fn broadcast_whose_answer_was_lost_counts_if_the_node_holds_the_recovery() {
        let case = TriggerCase::armed();
        let node = node(&case)
            .lose_answer("sendrawtransaction")
            .answer("getmempoolentry", json!({ "fees": { "base": 0.02 } }));
        let (result, evidence) = handle(&case, &node).await;
        assert!(matches!(
            result.expect("handled"),
            Outcome::Accepted { claim, .. } if claim == expected_claim()
        ));
        assert_eq!(
            detail(&evidence, "recovery.broadcast_error")["in_mempool"],
            true
        );
    }

    #[tokio::test]
    async fn unknown_broadcast_result_keeps_the_priority_and_makes_no_claim() {
        let case = TriggerCase::armed();
        let node = node(&case)
            .lose_answer("sendrawtransaction")
            .lose_answer("getmempoolentry");
        let (result, evidence) = handle(&case, &node).await;

        assert!(matches!(
            result.expect("handled"),
            Outcome::BroadcastUnknown { recovery_txid, .. }
                if recovery_txid == recovery().compute_txid()
        ));
        let priority_calls = node
            .methods()
            .iter()
            .filter(|method| *method == "prioritisetransaction")
            .count();
        assert_eq!(priority_calls, 1);
        assert_eq!(
            kinds(&evidence),
            [
                "priority.set",
                "recovery.broadcast_error",
                "recovery.broadcast_unknown"
            ]
        );
        assert_eq!(
            detail(&evidence, "recovery.broadcast_error")["in_mempool"],
            Value::Null
        );
    }

    #[tokio::test]
    async fn recovery_missing_from_the_template_is_recorded() {
        let case = TriggerCase::armed();
        let node = node(&case).answer(
            "getblocktemplate",
            json!({ "transactions": [{ "txid": theft().compute_txid().to_string() }] }),
        );
        let (result, evidence) = handle(&case, &node).await;
        assert!(matches!(
            result.expect("handled"),
            Outcome::Accepted {
                in_template: false,
                ..
            }
        ));
        let checks = node
            .methods()
            .iter()
            .filter(|method| *method == "getblocktemplate")
            .count();
        assert_eq!(checks, 3);
        assert_eq!(detail(&evidence, "template.checked")["in_template"], false);
    }

    #[tokio::test]
    async fn failed_template_check_keeps_the_claim() {
        let case = TriggerCase::armed();
        let node = node(&case).refuse("getblocktemplate", -10, "downloading blocks");
        let (result, evidence) = handle(&case, &node).await;
        assert!(matches!(
            result.expect("handled"),
            Outcome::Accepted {
                in_template: false,
                ..
            }
        ));
        assert_eq!(
            kinds(&evidence),
            [
                "priority.set",
                "recovery.accepted",
                "template.check_failed",
                "claim.if_mined"
            ]
        );
    }
}
