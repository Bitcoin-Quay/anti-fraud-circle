use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CircleParams {
    /// Blocks between registration and honored coverage.
    pub registration_confirmations: u32,
    /// Blocks before a destination change becomes effective.
    pub destination_change_delay: u32,
    /// Fee must exceed median feerate * this multiplier to arm distress.
    pub fee_anomaly_multiplier: f64,
    /// Bounty as a fraction of fee received (before cap).
    pub bounty_rate: f64,
    /// Maximum bounty in satoshis.
    pub bounty_cap_sats: u64,
    /// Claim maturation depth after a flagged block.
    pub claim_maturity_depth: u32,
}

impl Default for CircleParams {
    fn default() -> Self {
        Self {
            registration_confirmations: 6,
            destination_change_delay: 144,
            fee_anomaly_multiplier: 10.0,
            bounty_rate: 0.01,
            bounty_cap_sats: 100_000,
            claim_maturity_depth: 100,
        }
    }
}

pub fn load_params_toml(text: &str) -> Result<CircleParams, toml::de::Error> {
    toml::from_str(text)
}
