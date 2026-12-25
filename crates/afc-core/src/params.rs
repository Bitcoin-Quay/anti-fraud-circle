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
    /// Bounty as a fraction of fee received (before cap), from 0 to 1. Held in
    /// millionths; files write it as the decimal `bounty_rate`.
    #[serde(rename = "bounty_rate", with = "decimal_millionths")]
    pub bounty_rate_millionths: u64,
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
            bounty_rate_millionths: 10_000,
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

    use super::{exact_units, to_decimal};

    const PER_ONE: u32 = 1_000;

    pub fn serialize<S: Serializer>(thousandths: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_f64(to_decimal(*thousandths, PER_ONE))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let value = f64::deserialize(deserializer)?;
        exact_units(value, PER_ONE)
            .filter(|thousandths| *thousandths >= u64::from(PER_ONE))
            .ok_or_else(|| {
                D::Error::custom(format!(
                    "{value} is not a decimal of at least 1 with at most three places"
                ))
            })
    }
}

/// A decimal from 0 to 1 with at most six places, held as millionths.
mod decimal_millionths {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    use super::{exact_units, to_decimal};

    const PER_ONE: u32 = 1_000_000;

    pub fn serialize<S: Serializer>(millionths: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_f64(to_decimal(*millionths, PER_ONE))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let value = f64::deserialize(deserializer)?;
        exact_units(value, PER_ONE)
            .filter(|millionths| *millionths <= u64::from(PER_ONE))
            .ok_or_else(|| {
                D::Error::custom(format!(
                    "{value} is not a decimal from 0 to 1 with at most six places"
                ))
            })
    }
}

/// The value counted in units of which `per_one` make 1, if that is exact.
fn exact_units(value: f64, per_one: u32) -> Option<u64> {
    // The cast turns NaN and negatives into 0 and caps large values. The
    // comparison then refuses anything that did not convert exactly.
    let units = (value * f64::from(per_one)).round() as u64;
    (to_decimal(units, per_one) == value).then_some(units)
}

fn to_decimal(units: u64, per_one: u32) -> f64 {
    units as f64 / f64::from(per_one)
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

    fn load_bounty_rate(value: &str) -> Result<CircleParams, toml::de::Error> {
        let text = include_str!("../../../governance/params.toml")
            .replace("bounty_rate = 0.01", &format!("bounty_rate = {value}"));
        load_params_toml(&text)
    }

    #[test]
    fn bounty_is_exact() {
        for (rate, fee, bounty) in [
            // As f64, 100 * 0.29 is 28.999999999999996.
            ("0.29", 100, 29),
            ("0.01", 199, 1),
            ("0.000001", 1_000_000, 1),
            ("0", 1_000_000, 0),
            ("1", 100_000, 100_000),
            ("1.0", u64::MAX, 100_000),
        ] {
            let params = load_bounty_rate(rate).expect(rate);
            let claim = crate::compute_claim(fee, 0, 0, &params, false);
            assert_eq!(claim.bounty_sats, bounty, "{rate} of {fee}");
        }
    }

    #[test]
    fn unusable_bounty_rate_rejected() {
        for text in [
            "-0.01",
            "1.000001",
            "2",
            "1e300",
            "0.0000001",
            "nan",
            "inf",
            "\"0.01\"",
        ] {
            assert!(load_bounty_rate(text).is_err(), "{text} was accepted");
        }
    }

    #[test]
    fn params_survive_a_round_trip() {
        let params = CircleParams {
            fee_anomaly_multiplier_thousandths: 10_500,
            bounty_rate_millionths: 2_500,
            ..CircleParams::default()
        };
        let text = toml::to_string(&params).expect("serializes");
        assert!(text.contains("fee_anomaly_multiplier = 10.5"));
        assert!(text.contains("bounty_rate = 0.0025"));
        assert_eq!(load_params_toml(&text).expect("parses"), params);
    }
}
