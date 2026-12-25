use std::collections::HashSet;

use secp256k1::SecretKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::identity::{MemberIdentity, sign_digest};
use crate::network::CircleNetwork;
use crate::signing::{
    CanonicalEncoder, PROTOCOL_VERSION, SigningError, TAG_REGISTRATION, TAG_SNAPSHOT, check_txid,
    tagged_hash,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutpointRef {
    pub txid_hex: String,
    pub vout: u32,
}

impl OutpointRef {
    /// Whether this is the given outpoint, ignoring txid case. `==` does not
    /// ignore case, so use this to compare with an outpoint from elsewhere.
    pub fn matches(&self, txid_hex: &str, vout: u32) -> bool {
        self.vout == vout && self.txid_hex.eq_ignore_ascii_case(txid_hex)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegistrationRecord {
    pub network: CircleNetwork,
    pub record_id: String,
    pub member: MemberIdentity,
    pub outpoints: Vec<OutpointRef>,
    pub recovery_address: String,
    pub effective_height: u64,
    pub signed_at: String,
    pub signature_hex: String,
}

impl RegistrationRecord {
    /// Every field except the signature.
    fn signed_bytes(&self) -> Vec<u8> {
        let mut enc = CanonicalEncoder::signed_object(PROTOCOL_VERSION, self.network);
        enc.put_str(&self.record_id);
        enc.put_hex(&self.member.pubkey_xonly_hex);
        enc.put_count(self.outpoints.len());
        for outpoint in &self.outpoints {
            enc.put_hex(&outpoint.txid_hex);
            enc.put_u32(outpoint.vout);
        }
        enc.put_str(&self.recovery_address);
        enc.put_u64(self.effective_height);
        enc.put_str(&self.signed_at);
        enc.finish()
    }

    pub fn signing_hash(&self) -> [u8; 32] {
        tagged_hash(TAG_REGISTRATION, &self.signed_bytes())
    }

    /// Signs with the member's key. Refuses any other key, so a record can not
    /// silently change hands.
    pub fn sign(&mut self, key: &SecretKey) -> Result<(), SigningError> {
        if !MemberIdentity::from_secret(key).same_key(&self.member) {
            return Err(SigningError::MemberKeyMismatch);
        }
        self.signature_hex = sign_digest(key, &self.signing_hash());
        Ok(())
    }

    /// Checks the member's own signature. This does not show that the steward
    /// accepted the record: use [`RegistrySnapshot::verify`] for that.
    pub fn verify(&self) -> Result<(), SigningError> {
        for outpoint in &self.outpoints {
            check_txid(&outpoint.txid_hex)?;
        }
        self.member
            .verify_digest(&self.signing_hash(), &self.signature_hex)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegistrySnapshot {
    pub network: CircleNetwork,
    pub snapshot_id: String,
    pub chain_height: u64,
    pub records: Vec<RegistrationRecord>,
    pub content_hash_hex: String,
    pub steward_pubkey_xonly_hex: String,
    pub steward_signature_hex: String,
}

impl RegistrySnapshot {
    /// SHA256 of the canonical encoding of the records, signatures included.
    pub fn compute_content_hash(records: &[RegistrationRecord]) -> String {
        let mut enc = CanonicalEncoder::default();
        enc.put_count(records.len());
        for record in records {
            enc.put_encoded(&record.signed_bytes());
            enc.put_hex(&record.signature_hex);
        }
        hex::encode(Sha256::digest(enc.finish()))
    }

    /// Covers the records through `content_hash_hex`, which [`Self::verify`]
    /// recomputes.
    pub fn signing_hash(&self) -> [u8; 32] {
        let mut enc = CanonicalEncoder::signed_object(PROTOCOL_VERSION, self.network);
        enc.put_str(&self.snapshot_id);
        enc.put_u64(self.chain_height);
        enc.put_hex(&self.content_hash_hex);
        enc.put_hex(&self.steward_pubkey_xonly_hex);
        tagged_hash(TAG_SNAPSHOT, &enc.finish())
    }

    /// Fills in the content hash and steward key, then signs. Records must
    /// already carry their members' signatures.
    pub fn sign(&mut self, key: &SecretKey) {
        self.content_hash_hex = Self::compute_content_hash(&self.records);
        self.steward_pubkey_xonly_hex = MemberIdentity::from_secret(key).pubkey_xonly_hex;
        self.steward_signature_hex = sign_digest(key, &self.signing_hash());
    }

    /// Checks the snapshot against the steward key the operator configured.
    /// The key inside the snapshot is only checked to equal it. Callers also
    /// compare `network` with the network they run on.
    pub fn verify(&self, trusted_steward_xonly_hex: &str) -> Result<(), SigningError> {
        let steward = MemberIdentity {
            pubkey_xonly_hex: trusted_steward_xonly_hex.to_string(),
        };
        if !self
            .steward_pubkey_xonly_hex
            .eq_ignore_ascii_case(trusted_steward_xonly_hex)
        {
            return Err(SigningError::StewardKeyMismatch);
        }
        if !self
            .content_hash_hex
            .eq_ignore_ascii_case(&Self::compute_content_hash(&self.records))
        {
            return Err(SigningError::ContentHashMismatch);
        }
        steward.verify_digest(&self.signing_hash(), &self.steward_signature_hex)?;

        let mut record_ids = HashSet::new();
        let mut outpoints = HashSet::new();
        for record in &self.records {
            if !record_ids.insert(record.record_id.as_str()) {
                return Err(SigningError::DuplicateRecordId(record.record_id.clone()));
            }
            self.verify_record(record)
                .map_err(|reason| SigningError::InvalidRecord {
                    record_id: record.record_id.clone(),
                    reason: Box::new(reason),
                })?;
            // One outpoint must lead to one member and one recovery address.
            for outpoint in &record.outpoints {
                let txid_hex = outpoint.txid_hex.to_ascii_lowercase();
                if !outpoints.insert((txid_hex.clone(), outpoint.vout)) {
                    return Err(SigningError::DuplicateOutpoint {
                        txid_hex,
                        vout: outpoint.vout,
                    });
                }
            }
        }
        Ok(())
    }

    fn verify_record(&self, record: &RegistrationRecord) -> Result<(), SigningError> {
        if record.network != self.network {
            return Err(SigningError::NetworkMismatch {
                expected: self.network,
                found: record.network,
            });
        }
        record.verify()
    }

    pub fn find_record(&self, record_id: &str) -> Option<&RegistrationRecord> {
        self.records.iter().find(|r| r.record_id == record_id)
    }

    pub fn covers_outpoint(&self, txid_hex: &str, vout: u32) -> Option<&RegistrationRecord> {
        self.records
            .iter()
            .find(|r| r.outpoints.iter().any(|o| o.matches(txid_hex, vout)))
    }
}

pub fn destination_change_allowed(old_effective: u64, new_effective: u64, delay: u32) -> bool {
    new_effective >= old_effective.saturating_add(u64::from(delay))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        MEMBER, STEWARD, coin, secret_key, signed_record, signed_record_for, signed_snapshot,
    };

    fn steward_hex() -> String {
        MemberIdentity::from_secret(&secret_key(STEWARD)).pubkey_xonly_hex
    }

    #[test]
    fn destination_delay_enforced() {
        assert!(!destination_change_allowed(100, 120, 144));
        assert!(destination_change_allowed(100, 244, 144));
    }

    #[test]
    fn hashes_known_answer() {
        let record = RegistrationRecord {
            network: CircleNetwork::Regtest,
            record_id: "rec-1".into(),
            member: MemberIdentity {
                pubkey_xonly_hex: "AB".repeat(32),
            },
            outpoints: vec![OutpointRef {
                txid_hex: "Cd".repeat(32),
                vout: 3,
            }],
            recovery_address: "bcrt1qexample".into(),
            effective_height: 100,
            signed_at: "2026-01-01T00:00:00Z".into(),
            signature_hex: "EF".repeat(64),
        };
        assert_eq!(
            hex::encode(record.signing_hash()),
            "8336a06cd5a9d0ffe9dd061c9dd2d31c2af1f0dd1cefdf7eb84ba0a5b5bccfa8"
        );
        let content_hash_hex =
            RegistrySnapshot::compute_content_hash(std::slice::from_ref(&record));
        assert_eq!(
            content_hash_hex,
            "8bb9b67a917e78bded18a7e2d73969004c50f33b63415b952131c1373cb7305d"
        );
        let snapshot = RegistrySnapshot {
            network: CircleNetwork::Regtest,
            snapshot_id: "snap-1".into(),
            chain_height: 200,
            records: vec![record],
            content_hash_hex,
            steward_pubkey_xonly_hex: "12".repeat(32),
            steward_signature_hex: String::new(),
        };
        assert_eq!(
            hex::encode(snapshot.signing_hash()),
            "6da0ef617dc6d633eb7751996b0b6bff7a53d634861d85ea16c2ad84df2d3f74"
        );
    }

    #[test]
    fn record_signature_covers_every_field() {
        let record = signed_record("rec-1");
        assert_eq!(record.verify(), Ok(()));

        let edits: [fn(&mut RegistrationRecord); 8] = [
            |r| r.network = CircleNetwork::Signet,
            |r| r.record_id.push('x'),
            |r| r.member = MemberIdentity::from_secret(&secret_key(9)),
            |r| r.outpoints[0].vout += 1,
            |r| r.outpoints[0].txid_hex = "dd".repeat(32),
            |r| r.recovery_address.push('x'),
            |r| r.effective_height -= 1,
            |r| r.signed_at.push('x'),
        ];
        for (i, edit) in edits.iter().enumerate() {
            let mut changed = record.clone();
            edit(&mut changed);
            assert!(
                matches!(changed.verify(), Err(SigningError::Signature(_))),
                "edit {i} was accepted"
            );
        }
    }

    #[test]
    fn record_txid_case_does_not_matter() {
        let mut record = signed_record("rec-1");
        let hash = record.signing_hash();
        record.outpoints[0].txid_hex.make_ascii_uppercase();
        assert_eq!(record.signing_hash(), hash);
        assert_eq!(record.verify(), Ok(()));
    }

    #[test]
    fn record_refuses_wrong_key_and_bad_txid() {
        let mut record = signed_record("rec-1");
        assert_eq!(
            record.sign(&secret_key(9)),
            Err(SigningError::MemberKeyMismatch)
        );

        record.outpoints[0].txid_hex = "abcd".into();
        record.sign(&secret_key(MEMBER)).expect("member key");
        assert_eq!(record.verify(), Err(SigningError::BadTxid("abcd".into())));
    }

    #[test]
    fn snapshot_verifies_after_json_round_trip() {
        let snapshot = signed_snapshot(vec![
            signed_record("rec-1"),
            signed_record_for("rec-2", &[coin(1), coin(2)]),
        ]);
        assert_eq!(snapshot.verify(&steward_hex()), Ok(()));
        assert_eq!(snapshot.verify(&steward_hex().to_uppercase()), Ok(()));

        let json = serde_json::to_string(&snapshot).expect("serializes");
        let read: RegistrySnapshot = serde_json::from_str(&json).expect("deserializes");
        assert_eq!(read.verify(&steward_hex()), Ok(()));
    }

    #[test]
    fn snapshot_signature_covers_every_field() {
        let snapshot = signed_snapshot(vec![signed_record("rec-1")]);
        let edits: [fn(&mut RegistrySnapshot); 4] = [
            |s| s.network = CircleNetwork::Signet,
            |s| s.snapshot_id.push('x'),
            |s| s.chain_height += 1,
            |s| s.steward_signature_hex.clear(),
        ];
        for (i, edit) in edits.iter().enumerate() {
            let mut changed = snapshot.clone();
            edit(&mut changed);
            assert!(
                matches!(
                    changed.verify(&steward_hex()),
                    Err(SigningError::Signature(_))
                ),
                "edit {i} was accepted"
            );
        }
    }

    #[test]
    fn snapshot_from_another_steward_rejected() {
        let mut snapshot = signed_snapshot(vec![signed_record("rec-1")]);
        snapshot.sign(&secret_key(9));
        assert_eq!(
            snapshot.verify(&steward_hex()),
            Err(SigningError::StewardKeyMismatch)
        );

        // Naming the trusted steward does not help without its signature.
        snapshot.steward_pubkey_xonly_hex = steward_hex();
        assert!(matches!(
            snapshot.verify(&steward_hex()),
            Err(SigningError::Signature(_))
        ));
    }

    #[test]
    fn snapshot_content_hash_covers_records_and_their_signatures() {
        let mut snapshot = signed_snapshot(vec![signed_record("rec-1")]);
        snapshot.records[0].signature_hex = "00".repeat(64);
        assert_eq!(
            snapshot.verify(&steward_hex()),
            Err(SigningError::ContentHashMismatch)
        );
    }

    #[test]
    fn steward_can_not_alter_a_member_record() {
        let mut record = signed_record("rec-1");
        record.recovery_address = "bcrt1qsomeoneelse".into();
        let snapshot = signed_snapshot(vec![record]);
        assert!(matches!(
            snapshot.verify(&steward_hex()),
            Err(SigningError::InvalidRecord { record_id, .. }) if record_id == "rec-1"
        ));
    }

    #[test]
    fn duplicate_record_id_rejected() {
        let snapshot = signed_snapshot(vec![signed_record("rec-1"), signed_record("rec-1")]);
        assert_eq!(
            snapshot.verify(&steward_hex()),
            Err(SigningError::DuplicateRecordId("rec-1".into()))
        );
    }

    #[test]
    fn duplicate_outpoint_rejected() {
        let duplicate = Err(SigningError::DuplicateOutpoint {
            txid_hex: "cc".repeat(32),
            vout: 0,
        });

        let mut other = signed_record("rec-2");
        other.outpoints[0].txid_hex.make_ascii_uppercase();
        let across_records = signed_snapshot(vec![signed_record("rec-1"), other]);
        assert_eq!(across_records.verify(&steward_hex()), duplicate);

        let twice = signed_record_for("rec-1", &[coin(0), coin(1), coin(0)]);
        let within_record = signed_snapshot(vec![twice]);
        assert_eq!(within_record.verify(&steward_hex()), duplicate);
    }

    #[test]
    fn harness_fixture_verifies() {
        let fixture: RegistrySnapshot = serde_json::from_str(include_str!(
            "../../../harness/fixtures/registry_snapshot.json"
        ))
        .expect("fixture parses");
        assert_eq!(fixture.verify(&steward_hex()), Ok(()));
    }

    #[test]
    fn record_from_another_network_rejected() {
        let mut record = signed_record("rec-1");
        record.network = CircleNetwork::Signet;
        record.sign(&secret_key(MEMBER)).expect("member key");
        let snapshot = signed_snapshot(vec![record]);
        assert_eq!(
            snapshot.verify(&steward_hex()),
            Err(SigningError::InvalidRecord {
                record_id: "rec-1".into(),
                reason: Box::new(SigningError::NetworkMismatch {
                    expected: CircleNetwork::Regtest,
                    found: CircleNetwork::Signet,
                }),
            })
        );
    }
}
