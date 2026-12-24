use secp256k1::SecretKey;
use serde::{Deserialize, Serialize};

use crate::identity::sign_digest;
use crate::network::CircleNetwork;
use crate::registry::RegistrationRecord;
use crate::signing::{
    CanonicalEncoder, PROTOCOL_VERSION, SigningError, TAG_DISTRESS, check_txid, tagged_hash,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistressEnvelope {
    pub protocol_version: u32,
    pub network: CircleNetwork,
    pub registry_snapshot_id: String,
    pub registration_record_id: String,
    pub offending_txids_hex: Vec<String>,
    pub recovery_tx_hex: String,
    pub first_seen_height: u64,
    pub institution_signature_hex: String,
}

impl DistressEnvelope {
    pub fn signing_hash(&self) -> [u8; 32] {
        let mut enc = CanonicalEncoder::signed_object(self.protocol_version, self.network);
        enc.put_str(&self.registry_snapshot_id);
        enc.put_str(&self.registration_record_id);
        enc.put_count(self.offending_txids_hex.len());
        for txid in &self.offending_txids_hex {
            enc.put_hex(txid);
        }
        enc.put_hex(&self.recovery_tx_hex);
        enc.put_u64(self.first_seen_height);
        tagged_hash(TAG_DISTRESS, &enc.finish())
    }

    /// Signs with the key of the member that owns the registration record.
    pub fn sign(&mut self, key: &SecretKey) {
        self.institution_signature_hex = sign_digest(key, &self.signing_hash());
    }

    /// Checks that the member who owns `record` signed this message, for that
    /// record and on its network. Take `record` from a snapshot that passed
    /// [`crate::RegistrySnapshot::verify`]. What the transactions do is not
    /// checked here.
    pub fn verify(&self, record: &RegistrationRecord) -> Result<(), SigningError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(SigningError::UnsupportedVersion(self.protocol_version));
        }
        if self.network != record.network {
            return Err(SigningError::NetworkMismatch {
                expected: record.network,
                found: self.network,
            });
        }
        if self.registration_record_id != record.record_id {
            return Err(SigningError::RecordMismatch);
        }
        if self.offending_txids_hex.is_empty() {
            return Err(SigningError::NoOffendingTxids);
        }
        for txid in &self.offending_txids_hex {
            check_txid(txid)?;
        }
        if self.recovery_tx_hex.is_empty() || hex::decode(&self.recovery_tx_hex).is_err() {
            return Err(SigningError::BadRecoveryTxHex);
        }
        record
            .member
            .verify_digest(&self.signing_hash(), &self.institution_signature_hex)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{MEMBER, secret_key, signed_distress, signed_record};

    type Edit = fn(&mut DistressEnvelope);

    #[test]
    fn signing_hash_known_answer() {
        let envelope = DistressEnvelope {
            protocol_version: 1,
            network: CircleNetwork::Signet,
            registry_snapshot_id: "snap-1".into(),
            registration_record_id: "rec-1".into(),
            offending_txids_hex: vec!["Aa".repeat(32), "bb".repeat(32)],
            recovery_tx_hex: "0200FF".into(),
            first_seen_height: 201,
            institution_signature_hex: String::new(),
        };
        assert_eq!(
            hex::encode(envelope.signing_hash()),
            "b1a05a72e203954a4b43993f74cd573c8381bafce253006bd5ad03e618d983cf"
        );
    }

    #[test]
    fn verifies_after_json_round_trip() {
        let record = signed_record("rec-1");
        let envelope = signed_distress("rec-1");
        assert_eq!(envelope.verify(&record), Ok(()));

        let json = serde_json::to_string(&envelope).expect("serializes");
        let read: DistressEnvelope = serde_json::from_str(&json).expect("deserializes");
        assert_eq!(read, envelope);
        assert_eq!(read.verify(&record), Ok(()));
    }

    #[test]
    fn signature_covers_every_field_but_itself() {
        let record = signed_record("rec-1");
        let envelope = signed_distress("rec-1");

        let mut resigned = envelope.clone();
        resigned.institution_signature_hex.clear();
        assert_eq!(resigned.signing_hash(), envelope.signing_hash());
        assert!(resigned.verify(&record).is_err());

        let edits: [Edit; 5] = [
            |e| e.registry_snapshot_id.push('x'),
            |e| e.offending_txids_hex[0] = "bb".repeat(32),
            |e| e.offending_txids_hex.push("bb".repeat(32)),
            |e| e.recovery_tx_hex.push_str("00"),
            |e| e.first_seen_height += 1,
        ];
        for (i, edit) in edits.iter().enumerate() {
            let mut changed = envelope.clone();
            edit(&mut changed);
            assert!(
                matches!(changed.verify(&record), Err(SigningError::Signature(_))),
                "edit {i} was accepted"
            );
        }
    }

    #[test]
    fn forged_signature_rejected() {
        let mut envelope = signed_distress("rec-1");
        envelope.sign(&secret_key(9));
        assert!(matches!(
            envelope.verify(&signed_record("rec-1")),
            Err(SigningError::Signature(_))
        ));
    }

    #[test]
    fn replay_on_another_network_or_record_rejected() {
        let mut other_network = signed_record("rec-1");
        other_network.network = CircleNetwork::Signet;
        other_network.sign(&secret_key(MEMBER)).expect("member key");

        let mut envelope = signed_distress("rec-1");
        assert!(matches!(
            envelope.verify(&other_network),
            Err(SigningError::NetworkMismatch { .. })
        ));
        assert_eq!(
            envelope.verify(&signed_record("rec-2")),
            Err(SigningError::RecordMismatch)
        );

        // Relabelling the network breaks the signature.
        envelope.network = CircleNetwork::Signet;
        assert!(matches!(
            envelope.verify(&other_network),
            Err(SigningError::Signature(_))
        ));
    }

    #[test]
    fn malformed_fields_rejected_even_when_signed() {
        let record = signed_record("rec-1");
        let edits: [(Edit, SigningError); 5] = [
            (
                |e| e.protocol_version = 2,
                SigningError::UnsupportedVersion(2),
            ),
            (
                |e| e.offending_txids_hex.clear(),
                SigningError::NoOffendingTxids,
            ),
            (
                |e| e.offending_txids_hex[0] = "abcd".into(),
                SigningError::BadTxid("abcd".into()),
            ),
            (
                |e| e.recovery_tx_hex.clear(),
                SigningError::BadRecoveryTxHex,
            ),
            (
                |e| e.recovery_tx_hex.push('0'),
                SigningError::BadRecoveryTxHex,
            ),
        ];
        for (edit, expected) in edits {
            let mut envelope = signed_distress("rec-1");
            edit(&mut envelope);
            envelope.sign(&secret_key(MEMBER));
            assert_eq!(envelope.verify(&record), Err(expected));
        }
    }

    #[test]
    fn txid_case_does_not_matter() {
        let mut envelope = signed_distress("rec-1");
        envelope.offending_txids_hex[0].make_ascii_uppercase();
        assert_eq!(envelope.verify(&signed_record("rec-1")), Ok(()));
    }

    #[test]
    fn json_without_a_known_network_rejected() {
        let mut json = serde_json::to_value(signed_distress("rec-1")).expect("serializes");
        json["network"] = "mainnet".into();
        assert!(serde_json::from_value::<DistressEnvelope>(json.clone()).is_err());
        json.as_object_mut().expect("object").remove("network");
        assert!(serde_json::from_value::<DistressEnvelope>(json).is_err());
    }
}
