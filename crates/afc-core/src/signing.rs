//! Canonical bytes and tagged hashes for everything the Circle signs.
//!
//! Signed bytes are a fixed-order, length-prefixed encoding rather than JSON,
//! so two implementations always hash the same object to the same value. The
//! layout of each object is listed in `spec/PROTOCOL.md`.

use sha2::{Digest, Sha256};

use crate::identity::IdentityError;
use crate::network::CircleNetwork;

/// Protocol version written into every signed object.
pub const PROTOCOL_VERSION: u32 = 1;

pub const TAG_REGISTRATION: &str = "AFC/registration/v1";
pub const TAG_SNAPSHOT: &str = "AFC/snapshot/v1";
pub const TAG_DISTRESS: &str = "AFC/distress/v1";

/// BIP340 tagged hash: `SHA256(SHA256(tag) || SHA256(tag) || msg)`.
pub fn tagged_hash(tag: &str, msg: &[u8]) -> [u8; 32] {
    let tag_hash: [u8; 32] = Sha256::digest(tag.as_bytes()).into();
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(msg);
    hasher.finalize().into()
}

/// Why an object could not be signed or was refused.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum SigningError {
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u32),
    #[error("network mismatch: expected {expected:?}, found {found:?}")]
    NetworkMismatch {
        expected: CircleNetwork,
        found: CircleNetwork,
    },
    #[error("txid is not 64 hex characters: {0}")]
    BadTxid(String),
    #[error("distress names no offending transaction")]
    NoOffendingTxids,
    #[error("recovery transaction is empty or not hex")]
    BadRecoveryTxHex,
    #[error("distress is for a different registration record")]
    RecordMismatch,
    #[error("signing key does not belong to the member in the record")]
    MemberKeyMismatch,
    #[error("snapshot was not issued by the trusted steward key")]
    StewardKeyMismatch,
    #[error("snapshot content hash does not match its records")]
    ContentHashMismatch,
    #[error("duplicate record id {0}")]
    DuplicateRecordId(String),
    #[error("outpoint {txid_hex}:{vout} is registered more than once")]
    DuplicateOutpoint { txid_hex: String, vout: u32 },
    #[error("record {record_id}: {reason}")]
    InvalidRecord {
        record_id: String,
        reason: Box<SigningError>,
    },
    #[error("signature check failed: {0}")]
    Signature(#[from] IdentityError),
}

pub(crate) fn check_txid(txid_hex: &str) -> Result<(), SigningError> {
    if txid_hex.len() == 64 && txid_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(SigningError::BadTxid(txid_hex.to_string()))
    }
}

/// Builds canonical bytes. Integers are fixed-width little-endian; strings and
/// lists start with a `u32` little-endian length or count.
///
/// Panics if a string or list is longer than `u32::MAX`: truncating the length
/// instead would let two different objects share the same signed bytes.
#[derive(Debug, Default)]
pub(crate) struct CanonicalEncoder {
    buf: Vec<u8>,
}

impl CanonicalEncoder {
    /// Starts an object with the fields every signed object opens with.
    pub(crate) fn signed_object(protocol_version: u32, network: CircleNetwork) -> Self {
        let mut enc = Self::default();
        enc.put_u32(protocol_version);
        enc.put_str(network.as_str());
        enc
    }

    pub(crate) fn put_u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn put_u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn put_count(&mut self, count: usize) {
        self.put_u32(u32::try_from(count).expect("length fits in u32"));
    }

    pub(crate) fn put_str(&mut self, value: &str) {
        self.put_count(value.len());
        self.buf.extend_from_slice(value.as_bytes());
    }

    /// Hex text (txids, keys, signatures) is written lowercase, so its case
    /// never changes the signed bytes.
    pub(crate) fn put_hex(&mut self, value: &str) {
        self.put_str(&value.to_ascii_lowercase());
    }

    /// Appends bytes that are already canonical.
    pub(crate) fn put_encoded(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Expected values in this crate's hash tests come from a separate Python
    // implementation of the layout in spec/PROTOCOL.md.

    #[test]
    fn tagged_hash_known_answer() {
        assert_eq!(
            hex::encode(tagged_hash(TAG_DISTRESS, b"abc")),
            "0d7caf09ca474375dce4f2a29a688c92ba8837732ace7a747c50273241b3e7c9"
        );
    }

    #[test]
    fn tags_separate_domains() {
        let hashes = [TAG_REGISTRATION, TAG_SNAPSHOT, TAG_DISTRESS].map(|t| tagged_hash(t, b"x"));
        assert_ne!(hashes[0], hashes[1]);
        assert_ne!(hashes[1], hashes[2]);
        assert_ne!(hashes[0], hashes[2]);
    }

    #[test]
    fn encoder_layout() {
        let mut enc = CanonicalEncoder::signed_object(1, CircleNetwork::Signet);
        enc.put_u64(2);
        enc.put_count(1);
        enc.put_hex("AB");
        assert_eq!(
            enc.finish(),
            b"\x01\0\0\0\x06\0\0\0signet\x02\0\0\0\0\0\0\0\x01\0\0\0\x02\0\0\0ab"
        );
    }

    #[test]
    fn length_prefix_keeps_neighbouring_strings_apart() {
        let encode = |a: &str, b: &str| {
            let mut enc = CanonicalEncoder::default();
            enc.put_str(a);
            enc.put_str(b);
            enc.finish()
        };
        assert_ne!(encode("ab", "c"), encode("a", "bc"));
    }

    #[test]
    fn txid_format_checked() {
        assert!(check_txid(&"aB".repeat(32)).is_ok());
        assert!(check_txid("").is_err());
        assert!(check_txid(&"ab".repeat(31)).is_err());
        assert!(check_txid(&"zz".repeat(32)).is_err());
    }
}
