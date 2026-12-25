use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CircleNetwork {
    Regtest,
    Signet,
}

impl CircleNetwork {
    pub fn parse(s: &str) -> Result<Self, NetworkError> {
        match s.trim().to_lowercase().as_str() {
            "regtest" => Ok(Self::Regtest),
            "signet" => Ok(Self::Signet),
            "mainnet" | "main" | "bitcoin" => Err(NetworkError::MainnetRefused),
            other => Err(NetworkError::Unknown(other.to_string())),
        }
    }

    /// Name used in JSON and in signed bytes.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Regtest => "regtest",
            Self::Signet => "signet",
        }
    }

    pub fn assert_pre_alpha(self) -> Result<(), NetworkError> {
        match self {
            CircleNetwork::Regtest | CircleNetwork::Signet => Ok(()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NetworkError {
    #[error("mainnet is refused during pre-alpha")]
    MainnetRefused,
    #[error("unknown network: {0}")]
    Unknown(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_matches_json_and_parse() {
        for network in [CircleNetwork::Regtest, CircleNetwork::Signet] {
            assert_eq!(
                serde_json::to_value(network).expect("serializes"),
                network.as_str()
            );
            assert_eq!(CircleNetwork::parse(network.as_str()), Ok(network));
        }
    }

    #[test]
    fn mainnet_refused() {
        assert!(matches!(
            CircleNetwork::parse("mainnet"),
            Err(NetworkError::MainnetRefused)
        ));
    }
}
