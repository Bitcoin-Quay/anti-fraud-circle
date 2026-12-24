//! In-process scenario checks for CI (docker integration optional).
//!
//! Every object and transaction is signed with real test keys.

use afc_core::test_support::{
    MEMBER, RECOVERY, THIEF, TriggerCase, coin, pay, recovery, secret_key, signed_spend, theft,
};
use afc_core::{
    CircleNetwork, CircleParams, NetworkError, SigningError, TriggerVerdict, compute_claim,
    destination_change_allowed,
};

fn main() {
    let results = run_scenarios();
    let mut failed = 0;
    for (name, passed) in &results {
        if *passed {
            println!("OK: {name}");
        } else {
            eprintln!("FAILED: {name}");
            failed += 1;
        }
    }
    if failed > 0 {
        eprintln!(
            "scenario-runner: {failed} of {} scenarios failed",
            results.len()
        );
        std::process::exit(1);
    }
    println!("scenario-runner: all {} scenarios OK", results.len());
}

fn run_scenarios() -> Vec<(&'static str, bool)> {
    let mut results = trigger_scenarios();
    results.extend(policy_scenarios());
    results
}

fn trigger_scenarios() -> Vec<(&'static str, bool)> {
    let armed = TriggerCase::armed();

    let mut authorized = TriggerCase::armed();
    let own_txid = authorized.distress.offending_txids_hex[0].clone();
    authorized.authorized.txids_hex.insert(own_txid);

    let mut forged = TriggerCase::armed();
    forged.distress.sign(&secret_key(THIEF));

    // The member registered the same coins on signet, and someone resends the
    // regtest distress there: first as it was, then relabelled.
    let mut replayed = TriggerCase::armed();
    replayed.move_registry_to_signet();
    let mut relabelled = TriggerCase::armed();
    relabelled.move_registry_to_signet();
    relabelled.distress.network = CircleNetwork::Signet;

    let mut unregistered = TriggerCase::armed();
    unregistered.distress.registration_record_id = "missing".into();
    unregistered.distress.sign(&secret_key(MEMBER));

    // Coin 9 is nobody's registered coin.
    let unrelated = TriggerCase::with_txs(
        &signed_spend(&[coin(9)], vec![pay(THIEF, 9_999_000)]),
        &recovery(),
    );

    let redirected = TriggerCase::with_txs(
        &theft(),
        &signed_spend(&[coin(0)], vec![pay(THIEF, 8_000_000)]),
    );

    let mut too_young = TriggerCase::armed();
    too_young.spend_height = 102;

    let low_fee = TriggerCase::with_txs(
        &theft(),
        &signed_spend(&[coin(0)], vec![pay(RECOVERY, 9_999_000)]),
    );

    vec![
        (
            "recovery_trigger_armed",
            armed.evaluate() == TriggerVerdict::Armed,
        ),
        (
            "authorized_spend_ignored",
            authorized.evaluate() == TriggerVerdict::AuthorizedSpend,
        ),
        (
            "forged_distress",
            matches!(
                forged.evaluate(),
                TriggerVerdict::DistressInvalid(SigningError::Signature(_))
            ),
        ),
        (
            "replayed_on_another_network",
            replayed.evaluate()
                == TriggerVerdict::WrongNetwork {
                    expected: CircleNetwork::Signet,
                    found: CircleNetwork::Regtest,
                },
        ),
        (
            "replayed_with_network_relabelled",
            matches!(
                relabelled.evaluate(),
                TriggerVerdict::DistressInvalid(SigningError::Signature(_))
            ),
        ),
        (
            "unregistered",
            unregistered.evaluate() == TriggerVerdict::NotRegistered,
        ),
        (
            "unrelated_transaction",
            unrelated.evaluate() == TriggerVerdict::NoRegisteredOutpointSpent,
        ),
        (
            "redirected_recovery",
            redirected.evaluate() == TriggerVerdict::RecoveryPaysElsewhere { output_index: 0 },
        ),
        (
            "registration_too_young",
            matches!(
                too_young.evaluate(),
                TriggerVerdict::RegistrationTooYoung { .. }
            ),
        ),
        (
            "fee_not_anomalous",
            matches!(
                low_fee.evaluate(),
                TriggerVerdict::FeeNotAnomalous {
                    fee_sats: 1_000,
                    ..
                }
            ),
        ),
    ]
}

fn policy_scenarios() -> Vec<(&'static str, bool)> {
    let params = CircleParams::default();
    let claim = compute_claim(1_000_000, 500, 200, &params, false);
    let altruist = compute_claim(1_000_000, 500, 200, &params, true);

    vec![
        (
            "destination_delay",
            destination_change_allowed(100, 244, params.destination_change_delay),
        ),
        (
            "refund_psbt_math",
            claim.return_to_institution_sats <= claim.fee_received_sats,
        ),
        (
            "altruist_higher_return",
            altruist.return_to_institution_sats >= claim.return_to_institution_sats,
        ),
        (
            "mainnet_refused",
            CircleNetwork::parse("mainnet") == Err(NetworkError::MainnetRefused),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_scenario_passes() {
        for (name, passed) in run_scenarios() {
            assert!(passed, "{name}");
        }
    }
}
