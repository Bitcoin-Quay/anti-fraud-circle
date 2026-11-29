use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::identity::MemberIdentity;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutpointRef {
    pub txid_hex: String,
    pub vout: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegistrationRecord {
    pub record_id: String,
    pub member: MemberIdentity,
    pub outpoints: Vec<OutpointRef>,
    pub recovery_address: String,
    pub effective_height: u64,
    pub signed_at: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegistrySnapshot {
    pub snapshot_id: String,
    pub chain_height: u64,
    pub records: Vec<RegistrationRecord>,
    pub content_hash_hex: String,
    pub steward_pubkey_xonly_hex: String,
    pub steward_signature_hex: String,
}

impl RegistrySnapshot {
    pub fn compute_content_hash(records: &[RegistrationRecord]) -> String {
        let json = serde_json::to_string(records).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(json.as_bytes());
        hex::encode(hasher.finalize())
    }

    pub fn find_record<'a>(&'a self, record_id: &str) -> Option<&'a RegistrationRecord> {
        self.records.iter().find(|r| r.record_id == record_id)
    }

    pub fn covers_outpoint(&self, txid_hex: &str, vout: u32) -> Option<&RegistrationRecord> {
        self.records.iter().find(|r| {
            r.outpoints
                .iter()
                .any(|o| o.txid_hex.eq_ignore_ascii_case(txid_hex) && o.vout == vout)
        })
    }
}

pub fn destination_change_allowed(
    old_effective: u64,
    new_effective: u64,
    delay: u32,
) -> bool {
    new_effective >= old_effective.saturating_add(u64::from(delay))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destination_delay_enforced() {
        assert!(!destination_change_allowed(100, 120, 144));
        assert!(destination_change_allowed(100, 244, 144));
    }
}