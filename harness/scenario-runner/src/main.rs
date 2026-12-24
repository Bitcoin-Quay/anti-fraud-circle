//! In-process scenario checks for CI (docker integration optional).

fn main() {
    let failures = run_scenarios();
    if failures.is_empty() {
        println!("scenario-runner: all {} scenarios OK", 8);
    } else {
        eprintln!("scenario-runner: {} failed", failures.len());
        for f in &failures {
            eprintln!("  - {f}");
        }
        std::process::exit(1);
    }
}

fn run_scenarios() -> Vec<String> {
    let mut fail = Vec::new();
    macro_rules! check {
        ($name:expr, $cond:expr) => {
            if $cond {
                println!("OK: {}", $name);
            } else {
                fail.push($name.to_string());
            }
        };
    }

    use afc_core::*;

    let params = CircleParams::default();
    let mut snap = RegistrySnapshot {
        network: CircleNetwork::Regtest,
        snapshot_id: "snap-1".into(),
        chain_height: 200,
        records: vec![RegistrationRecord {
            network: CircleNetwork::Regtest,
            record_id: "rec-1".into(),
            member: MemberIdentity {
                pubkey_xonly_hex: "00".repeat(32),
            },
            outpoints: vec![OutpointRef {
                txid_hex: "aa".repeat(32),
                vout: 0,
            }],
            recovery_address: "bcrt1qrecovery".into(),
            effective_height: 100,
            signed_at: "2026-01-01".into(),
            signature_hex: "00".into(),
        }],
        content_hash_hex: RegistrySnapshot::compute_content_hash(&[]),
        steward_pubkey_xonly_hex: "11".repeat(32),
        steward_signature_hex: "11".into(),
    };
    snap.content_hash_hex = RegistrySnapshot::compute_content_hash(&snap.records);

    let distress = DistressEnvelope {
        protocol_version: 1,
        network: CircleNetwork::Regtest,
        registry_snapshot_id: snap.snapshot_id.clone(),
        registration_record_id: "rec-1".into(),
        offending_txids_hex: vec!["bb".repeat(32)],
        recovery_tx_hex: "0100000001".into(),
        first_seen_height: 200,
        institution_signature_hex: "sig".into(),
    };

    check!(
        "recovery_trigger_armed",
        matches!(
            evaluate_trigger(&snap, &distress, 200, 2_000_000, 5, 250, &params, None),
            TriggerVerdict::Armed
        )
    );

    check!(
        "authorized_spend_ignored",
        matches!(
            evaluate_trigger(
                &snap,
                &distress,
                200,
                2_000_000,
                5,
                250,
                &params,
                Some(&distress.offending_txids_hex[0])
            ),
            TriggerVerdict::UnauthorizedIgnored
        )
    );

    check!(
        "forged_unregistered",
        matches!(
            evaluate_trigger(
                &snap,
                &DistressEnvelope {
                    registration_record_id: "missing".into(),
                    ..distress.clone()
                },
                200,
                2_000_000,
                5,
                250,
                &params,
                None
            ),
            TriggerVerdict::NotRegistered
        )
    );

    check!(
        "registration_too_young",
        matches!(
            evaluate_trigger(&snap, &distress, 102, 2_000_000, 5, 250, &params, None),
            TriggerVerdict::RegistrationTooYoung { .. }
        )
    );

    check!(
        "fee_not_anomalous",
        matches!(
            evaluate_trigger(&snap, &distress, 200, 100, 5, 250, &params, None),
            TriggerVerdict::FeeNotAnomalous { .. }
        )
    );

    check!(
        "destination_delay",
        destination_change_allowed(100, 244, params.destination_change_delay)
    );

    let claim = compute_claim(1_000_000, 500, 200, &params, false);
    check!(
        "refund_psbt_math",
        claim.return_to_institution_sats <= claim.fee_received_sats
    );

    let alt = compute_claim(1_000_000, 500, 200, &params, true);
    check!("altruist_higher_return", alt.return_to_institution_sats >= claim.return_to_institution_sats);

    check!(
        "mainnet_refused",
        matches!(CircleNetwork::parse("mainnet"), Err(NetworkError::MainnetRefused))
    );

    fail
}