//! Passphrase-derived, read-only backup access authority.
//!
//! The key is deterministically derived from the recovery passphrase and the backup id, so a
//! user who knows those two values can authenticate read/list requests without first downloading
//! and decrypting the backup. It is not the Person authority and must never be used to sign
//! upload/delete/retire requests.

use argon2::{Algorithm, Argon2, Params, Version};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::BackupError;
use super::crypto::RecoveryPassphrase;

/// Domain-separated prefix for the access-authority salt.
pub const BACKUP_ACCESS_DOMAIN: &[u8] = b"aimail.person-backup.access/v1\0";
/// Argon2id memory cost (KiB) for the access-authority KDF.
pub const BACKUP_ACCESS_ARGON2_M_COST: u32 = 65_536;
/// Argon2id iteration count for the access-authority KDF.
pub const BACKUP_ACCESS_ARGON2_T_COST: u32 = 3;
/// Argon2id parallelism for the access-authority KDF.
pub const BACKUP_ACCESS_ARGON2_P_COST: u32 = 1;
const BACKUP_ACCESS_SALT_LEN: usize = 32;
const BACKUP_ACCESS_KEY_LEN: usize = 32;
const MAX_BACKUP_ID_LEN: usize = 512;

/// Computes the 32-byte Argon2id salt for a backup access authority.
///
/// Exact bytes: `SHA-256("aimail.person-backup.access/v1\0" || backup_id-UTF8)`.
#[must_use]
pub fn backup_access_salt(backup_id: &str) -> [u8; BACKUP_ACCESS_SALT_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(BACKUP_ACCESS_DOMAIN);
    hasher.update(backup_id.as_bytes());
    hasher.finalize().into()
}

/// Deterministic Ed25519 read credential for one backup id.
///
/// The private seed is held only in zeroizing memory, has no serde implementation and this type
/// intentionally has no `Debug`/`Display` implementation. Use [`Self::did`] for the public key
/// or [`Self::sign`] / [`Self::sign_hex`] for request authentication.
pub struct BackupAccessAuthority {
    did: String,
    seed: Zeroizing<[u8; 32]>,
}

impl BackupAccessAuthority {
    /// Derives the access authority from the recovery passphrase and backup id.
    ///
    /// Derivation: salt = [`backup_access_salt`]; seed = Argon2id(passphrase raw bytes, salt,
    /// m=65536 KiB, t=3, p=1, output=32 bytes, Argon2id v0x13); did:key = Ed25519(seed).
    pub fn derive(passphrase: &RecoveryPassphrase, backup_id: &str) -> Result<Self, BackupError> {
        crate::validate_field("backup_id", backup_id)
            .map_err(|error| BackupError::InvalidEnvelope(error.to_string()))?;
        if backup_id.is_empty() || backup_id.len() > MAX_BACKUP_ID_LEN {
            return Err(BackupError::InvalidEnvelope(
                "backup_id must be non-empty and at most 512 bytes".into(),
            ));
        }
        let salt = backup_access_salt(backup_id);
        let params = Params::new(
            BACKUP_ACCESS_ARGON2_M_COST,
            BACKUP_ACCESS_ARGON2_T_COST,
            BACKUP_ACCESS_ARGON2_P_COST,
            Some(BACKUP_ACCESS_KEY_LEN),
        )
        .map_err(|error| {
            BackupError::Crypto(format!("invalid backup access Argon2id params: {error}"))
        })?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut seed = Zeroizing::new([0u8; BACKUP_ACCESS_KEY_LEN]);
        argon2
            .hash_password_into(passphrase.as_bytes(), &salt, &mut seed[..])
            .map_err(|error| {
                BackupError::Crypto(format!("backup access Argon2id derivation: {error}"))
            })?;
        let public_key = crate::crypto::ed25519::public_key_from_seed(&seed);
        Ok(Self {
            did: crate::crypto::encode_did_key(&public_key),
            seed,
        })
    }

    /// Public Ed25519 did:key for this access authority.
    #[must_use]
    pub fn did(&self) -> &str {
        &self.did
    }

    /// Signs arbitrary request bytes as the read-only backup access authority.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let signature = crate::keyvault_core::crypto::ed25519::sign_with_seed(&self.seed, message);
        let mut output = [0u8; 64];
        output.copy_from_slice(&signature);
        output
    }

    /// Signs request bytes and returns 64-byte signature as lowercase hex.
    #[must_use]
    pub fn sign_hex(&self, message: &[u8]) -> String {
        hex::encode(self.sign(message))
    }

    /// Verifies a signature by this authority over arbitrary request bytes.
    #[must_use]
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        verify_backup_access_signature(&self.did, message, signature)
    }
}

/// Verifies a read-access signature using a public access-authority did:key.
#[must_use]
pub fn verify_backup_access_signature(
    authority_did: &str,
    message: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(public_key) = crate::keyvault_core::crypto::decode_did_key_pubkey(authority_did) else {
        return false;
    };
    crate::keyvault_core::crypto::ed25519::verify(&public_key, message, signature)
}
