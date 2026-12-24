use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CircleParams {
    /// Blocks between registration and honored coverage.
    pub registration_confirmations: u32,
    /// Blocks before a destination change becomes effective.
    pub destination_change_delay: u32,
    /// The recovery fee must exceed the normal fee times this to arm distress.
    /// Held in thousandths, so fee checks stay in integers; files write it as
    /// the decimal `fee_anomaly_multiplier`.
    #[serde(rename = "fee_anomaly_multiplier", with = "decimal_thousandths")]
    pub fee_anomaly_multiplier_thousandths: u64,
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
            fee_anomaly_multiplier_thousandths: 10_000,
            bounty_rate: 0.01,
            bounty_cap_sats: 100_000,
            claim_maturity_depth: 100,
        }
    }
}

pub fn load_params_toml(text: &str) -> Result<CircleParams, toml::de::Error> {
    toml::from_str(text)
}

/// A decimal of at least 1 with at most three places, held as thousandths.
mod decimal_thousandths {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(thousandths: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_f64(to_decimal(*thousandths))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let value = f64::deserialize(deserializer)?;
        // The cast turns NaN and negatives into 0 and caps large values. The
        // comparison then refuses anything that did not convert exactly.
        let thousandths = (value * 1000.0).round() as u64;
        if thousandths < 1000 || to_decimal(thousandths) != value {
            return Err(D::Error::custom(format!(
                "{value} is not a decimal of at least 1 with at most three places"
            )));
        }
        Ok(thousandths)
    }

    fn to_decimal(thousandths: u64) -> f64 {
        thousandths as f64 / 1000.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load_multiplier(value: &str) -> Result<u64, toml::de::Error> {
        let text = include_str!("../../../governance/params.toml").replace(
            "fee_anomaly_multiplier = 10.0",
            &format!("fee_anomaly_multiplier = {value}"),
        );
        load_params_toml(&text).map(|params| params.fee_anomaly_multiplier_thousandths)
    }

    #[test]
    fn governance_params_match_defaults() {
        let params = load_params_toml(include_str!("../../../governance/params.toml"));
        assert_eq!(params.expect("parses"), CircleParams::default());
    }

    #[test]
    fn multiplier_keeps_three_places() {
        for (text, thousandths) in [
            ("10.5", 10_500),
            ("10", 10_000),
            ("1.001", 1_001),
            ("4.35", 4_350),
        ] {
            assert_eq!(load_multiplier(text).expect(text), thousandths);
        }
    }

    #[test]
    fn unusable_multiplier_rejected() {
        for text in ["0.0", "0.999", "-10.0", "10.0005", "nan", "inf", "\"10\""] {
            assert!(load_multiplier(text).is_err(), "{text} was accepted");
        }
    }

    #[test]
    fn params_survive_a_round_trip() {
        let params = CircleParams {
            fee_anomaly_multiplier_thousandths: 10_500,
            ..CircleParams::default()
        };
        let text = toml::to_string(&params).expect("serializes");
        assert!(text.contains("fee_anomaly_multiplier = 10.5"));
        assert_eq!(load_params_toml(&text).expect("parses"), params);
    }
}
