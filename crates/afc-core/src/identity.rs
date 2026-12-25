use rand::thread_rng;
use secp256k1::{Keypair, Message, SECP256K1, SecretKey, XOnlyPublicKey, schnorr::Signature};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberIdentity {
    /// x-only hex (32 bytes), BIP340.
    pub pubkey_xonly_hex: String,
}

impl MemberIdentity {
    pub fn from_secret(key: &SecretKey) -> Self {
        let kp = Keypair::from_secret_key(SECP256K1, key);
        let (xonly, _) = kp.x_only_public_key();
        Self {
            pubkey_xonly_hex: hex::encode(xonly.serialize()),
        }
    }

    /// Whether both identities hold the same key, ignoring hex case.
    pub fn same_key(&self, other: &MemberIdentity) -> bool {
        self.pubkey_xonly_hex
            .eq_ignore_ascii_case(&other.pubkey_xonly_hex)
    }

    /// Verifies a BIP340 signature over a 32-byte hash. Pass a hash from
    /// [`crate::signing::tagged_hash`], never one supplied by the other party.
    pub fn verify_digest(&self, digest: &[u8; 32], sig_hex: &str) -> Result<(), IdentityError> {
        let pk_bytes =
            hex::decode(&self.pubkey_xonly_hex).map_err(|e| IdentityError::Hex(e.to_string()))?;
        if pk_bytes.len() != 32 {
            return Err(IdentityError::BadPubkeyLength);
        }
        let xonly = XOnlyPublicKey::from_slice(&pk_bytes)?;
        let sig_bytes = hex::decode(sig_hex).map_err(|e| IdentityError::Hex(e.to_string()))?;
        let sig = Signature::from_slice(&sig_bytes)?;
        SECP256K1.verify_schnorr(&sig, &Message::from_digest(*digest), &xonly)?;
        Ok(())
    }
}

/// BIP340 signature, as hex, over a 32-byte hash.
pub(crate) fn sign_digest(key: &SecretKey, digest: &[u8; 32]) -> String {
    let kp = Keypair::from_secret_key(SECP256K1, key);
    let msg = Message::from_digest(*digest);
    let sig = SECP256K1.sign_schnorr_with_rng(&msg, &kp, &mut thread_rng());
    hex::encode(sig.serialize())
}

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum IdentityError {
    #[error("hex decode failed: {0}")]
    Hex(String),
    #[error("invalid x-only pubkey length")]
    BadPubkeyLength,
    #[error("secp256k1 error: {0}")]
    Secp(#[from] secp256k1::Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::secret_key;

    #[test]
    fn digest_signature_round_trip() {
        let id = MemberIdentity::from_secret(&secret_key(1));
        let sig = sign_digest(&secret_key(1), &[7; 32]);
        assert_eq!(id.verify_digest(&[7; 32], &sig), Ok(()));
        assert!(id.verify_digest(&[8; 32], &sig).is_err());

        let other = MemberIdentity::from_secret(&secret_key(2));
        assert!(other.verify_digest(&[7; 32], &sig).is_err());
    }

    #[test]
    fn malformed_key_or_signature_rejected() {
        let id = MemberIdentity::from_secret(&secret_key(1));
        let sig = sign_digest(&secret_key(1), &[7; 32]);
        assert!(id.verify_digest(&[7; 32], "").is_err());
        assert!(id.verify_digest(&[7; 32], "not hex").is_err());
        assert!(id.verify_digest(&[7; 32], &sig[2..]).is_err());

        let short = MemberIdentity {
            pubkey_xonly_hex: id.pubkey_xonly_hex[2..].to_string(),
        };
        assert_eq!(
            short.verify_digest(&[7; 32], &sig),
            Err(IdentityError::BadPubkeyLength)
        );
    }
}
