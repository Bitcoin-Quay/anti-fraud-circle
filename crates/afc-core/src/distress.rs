use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistressEnvelope {
    pub protocol_version: u32,
    pub registry_snapshot_id: String,
    pub registration_record_id: String,
    pub offending_txids_hex: Vec<String>,
    pub recovery_tx_hex: String,
    pub first_seen_height: u64,
    pub institution_signature_hex: String,
}

impl DistressEnvelope {
    pub fn signing_payload(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }
}
