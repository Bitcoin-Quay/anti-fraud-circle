use serde::{Deserialize, Serialize};

use crate::params::CircleParams;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimBreakdown {
    pub fee_received_sats: u64,
    pub normal_fee_sats: u64,
    pub bounty_sats: u64,
    pub return_tx_fee_sats: u64,
    pub return_to_institution_sats: u64,
}

/// What the miner of a recovery owes. Nobody else owes anything.
pub fn compute_claim(
    fee_received_sats: u64,
    normal_fee_sats: u64,
    return_tx_fee_sats: u64,
    params: &CircleParams,
    altruist: bool,
) -> ClaimBreakdown {
    // The product of two u64 values always fits in a u128. Rounds down.
    let raw_bounty =
        u128::from(fee_received_sats) * u128::from(params.bounty_rate_millionths) / 1_000_000;
    let bounty_sats = u64::try_from(raw_bounty)
        .unwrap_or(u64::MAX)
        .min(params.bounty_cap_sats);

    let mut return_to = fee_received_sats
        .saturating_sub(normal_fee_sats)
        .saturating_sub(bounty_sats);

    if !altruist {
        return_to = return_to.saturating_sub(return_tx_fee_sats);
    }

    return_to = return_to.min(fee_received_sats);

    ClaimBreakdown {
        fee_received_sats,
        normal_fee_sats,
        bounty_sats,
        return_tx_fee_sats: if altruist { 0 } else { return_tx_fee_sats },
        return_to_institution_sats: return_to,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_exceeds_fee() {
        let p = CircleParams::default();
        let c = compute_claim(1_000_000, 500, 200, &p, false);
        assert!(c.return_to_institution_sats <= 1_000_000);
    }

    #[test]
    fn altruist_pays_return_fee() {
        let p = CircleParams::default();
        let normal = compute_claim(1_000_000, 500, 200, &p, false);
        let alt = compute_claim(1_000_000, 500, 200, &p, true);
        assert!(alt.return_to_institution_sats >= normal.return_to_institution_sats);
    }
}
