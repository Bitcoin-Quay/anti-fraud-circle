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
    fn mainnet_refused() {
        assert!(matches!(
            CircleNetwork::parse("mainnet"),
            Err(NetworkError::MainnetRefused)
        ));
    }
}
