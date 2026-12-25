use crate::distress::DistressEnvelope;
use crate::params::CircleParams;
use crate::registry::RegistrySnapshot;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TriggerVerdict {
    Armed,
    NotRegistered,
    RegistrationTooYoung {
        registered_at: u64,
        required_confirmations: u32,
    },
    FeeNotAnomalous {
        fee_sats: u64,
        threshold_sats: u64,
    },
    DistressInvalid,
    UnauthorizedIgnored,
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_trigger(
    snapshot: &RegistrySnapshot,
    distress: &DistressEnvelope,
    spend_height: u64,
    fee_sats: u64,
    median_feerate_sats_per_vb: u64,
    vsize: u64,
    params: &CircleParams,
    authorized_txid: Option<&str>,
) -> TriggerVerdict {
    if let Some(txid) = authorized_txid
        && distress
            .offending_txids_hex
            .iter()
            .any(|t| t.eq_ignore_ascii_case(txid))
    {
        return TriggerVerdict::UnauthorizedIgnored;
    }

    let record = match snapshot.find_record(&distress.registration_record_id) {
        Some(r) => r,
        None => return TriggerVerdict::NotRegistered,
    };

    if snapshot
        .covers_outpoint(
            distress
                .offending_txids_hex
                .first()
                .unwrap_or(&String::new()),
            0,
        )
        .is_none()
        && !record.outpoints.is_empty()
    {
        // Distress still valid if record exists; outpoint linkage checked by watcher.
    }

    if spend_height.saturating_sub(record.effective_height)
        < u64::from(params.registration_confirmations)
    {
        return TriggerVerdict::RegistrationTooYoung {
            registered_at: record.effective_height,
            required_confirmations: params.registration_confirmations,
        };
    }

    let threshold = normal_fee_estimate(median_feerate_sats_per_vb, vsize)
        .saturating_mul(params.fee_anomaly_multiplier as u64);

    if fee_sats <= threshold {
        return TriggerVerdict::FeeNotAnomalous {
            fee_sats,
            threshold_sats: threshold,
        };
    }

    TriggerVerdict::Armed
}

pub fn normal_fee_estimate(median_feerate_sats_per_vb: u64, vsize: u64) -> u64 {
    median_feerate_sats_per_vb.saturating_mul(vsize)
}
