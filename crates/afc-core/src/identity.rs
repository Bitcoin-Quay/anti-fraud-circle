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

    pub fn sign_message(&self, key: &SecretKey, message: &[u8]) -> Result<String, IdentityError> {
        let kp = Keypair::from_secret_key(SECP256K1, key);
        let msg = Message::from_digest(sha256(message));
        let sig = SECP256K1.sign_schnorr_with_rng(&msg, &kp, &mut thread_rng());
        Ok(hex::encode(sig.serialize()))
    }

    pub fn verify_message(&self, message: &[u8], sig_hex: &str) -> Result<(), IdentityError> {
        let pk_bytes =
            hex::decode(&self.pubkey_xonly_hex).map_err(|e| IdentityError::Hex(e.to_string()))?;
        if pk_bytes.len() != 32 {
            return Err(IdentityError::BadPubkeyLength);
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&pk_bytes);
        let xonly = XOnlyPublicKey::from_slice(&arr)?;
        let sig_bytes = hex::decode(sig_hex).map_err(|e| IdentityError::Hex(e.to_string()))?;
        let sig = Signature::from_slice(&sig_bytes).map_err(IdentityError::Secp)?;
        let msg = Message::from_digest(sha256(message));
        SECP256K1
            .verify_schnorr(&sig, &msg, &xonly)
            .map_err(IdentityError::Secp)?;
        Ok(())
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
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
