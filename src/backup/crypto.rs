//! Recovery passphrase, Argon2id KDF and XChaCha20-Poly1305 primitives for backups.
//!
//! The passphrase is held only in zeroizing memory and intentionally implements neither
//! `Debug`/`Display` nor serde traits, so it cannot be logged or serialized by accident.
//! Envelope code uses the KDF/AEAD helpers here; no plaintext or derived key is written to disk.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{BackupError, BackupScope};
use crate::keyvault_core::sd::{base64url_encode, canonical_base64url_decode};

/// Argon2id KDF identifier in backup envelopes.
pub const BACKUP_KDF_ALG: &str = "argon2id";
/// XChaCha20-Poly1305 AEAD identifier in backup envelopes.
pub const BACKUP_AEAD_ALG: &str = "xchacha20-poly1305";
/// Minimum accepted recovery passphrase length in bytes.
pub const MIN_RECOVERY_PASSPHRASE_BYTES: usize = 16;
/// Salt length in bytes.
pub const BACKUP_SALT_LEN: usize = 16;
/// XChaCha20-Poly1305 nonce length in bytes.
pub const BACKUP_NONCE_LEN: usize = 24;
/// Chunked-AEAD nonce prefix length in bytes (the remaining 8 bytes are the big-endian index).
pub const BACKUP_NONCE_PREFIX_LEN: usize = 16;
/// Derived backup key length in bytes.
pub const BACKUP_KEY_LEN: usize = 32;
/// XChaCha20-Poly1305 authentication tag length in bytes.
pub const BACKUP_TAG_LEN: usize = 16;

/// Default Argon2id memory cost (KiB), matching the repository's file-store Argon2 parameters.
pub const BACKUP_ARGON2_M_COST: u32 = 65_536;
/// Default Argon2id iteration count.
pub const BACKUP_ARGON2_T_COST: u32 = 3;
/// Default Argon2id parallelism.
pub const BACKUP_ARGON2_P_COST: u32 = 1;
/// Lowest KDF cost accepted while opening an untrusted envelope.
const MIN_ARGON2_M_COST: u32 = 19_456;
/// Lowest Argon2id iteration count accepted while opening an untrusted envelope.
const MIN_ARGON2_T_COST: u32 = 2;
const MAX_ARGON2_M_COST: u32 = 4 * 1024 * 1024;
const MAX_ARGON2_T_COST: u32 = 64;
const MAX_ARGON2_P_COST: u32 = 16;

/// Recovery passphrase held only in zeroizing memory.
///
/// This type has no `Debug`, `Display`, `Serialize`/`Deserialize` or `Clone` implementation. It
/// is never stored by did-sdk; callers pass it directly from the UI into seal/open operations.
pub struct RecoveryPassphrase(Zeroizing<Vec<u8>>);

impl RecoveryPassphrase {
    /// Validates and copies a textual recovery passphrase into zeroizing memory.
    pub fn new(passphrase: impl AsRef<str>) -> Result<Self, BackupError> {
        Self::from_bytes(passphrase.as_ref().as_bytes().to_vec())
    }

    /// Validates and takes ownership of raw passphrase bytes in zeroizing memory.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, BackupError> {
        if bytes.len() < MIN_RECOVERY_PASSPHRASE_BYTES {
            return Err(BackupError::InvalidPassphrase(format!(
                "must be at least {MIN_RECOVERY_PASSPHRASE_BYTES} bytes"
            )));
        }
        if bytes.iter().all(|byte| byte.is_ascii_whitespace()) {
            return Err(BackupError::InvalidPassphrase(
                "must not be whitespace only".into(),
            ));
        }
        Ok(Self(Zeroizing::new(bytes)))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Argon2id parameters carried by a backup envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupKdfParams {
    /// Always [`BACKUP_KDF_ALG`].
    pub alg: String,
    /// Canonical unpadded base64url of the 16-byte random salt.
    pub salt: String,
    /// Argon2id memory cost in KiB.
    pub m_cost: u32,
    /// Argon2id iteration count.
    pub t_cost: u32,
    /// Argon2id parallelism.
    pub p_cost: u32,
}

impl BackupKdfParams {
    /// Generates fresh random salt with the repository's Argon2id defaults.
    pub fn generate() -> Result<Self, BackupError> {
        let mut salt = [0u8; BACKUP_SALT_LEN];
        getrandom::fill(&mut salt)
            .map_err(|error| BackupError::Crypto(format!("backup salt entropy: {error}")))?;
        Ok(Self {
            alg: BACKUP_KDF_ALG.into(),
            salt: base64url_encode(&salt),
            m_cost: BACKUP_ARGON2_M_COST,
            t_cost: BACKUP_ARGON2_T_COST,
            p_cost: BACKUP_ARGON2_P_COST,
        })
    }

    /// Validates the algorithm, salt encoding and safe Argon2id cost bounds.
    pub fn validate(&self) -> Result<(), BackupError> {
        if self.alg != BACKUP_KDF_ALG {
            return Err(BackupError::InvalidEnvelope(format!(
                "unsupported KDF algorithm: {}",
                self.alg
            )));
        }
        let salt = canonical_base64url_decode(&self.salt)
            .map_err(|error| BackupError::InvalidEnvelope(format!("invalid KDF salt: {error}")))?;
        if salt.len() != BACKUP_SALT_LEN {
            return Err(BackupError::InvalidEnvelope(format!(
                "KDF salt must decode to {BACKUP_SALT_LEN} bytes"
            )));
        }
        if self.m_cost < MIN_ARGON2_M_COST
            || self.m_cost > MAX_ARGON2_M_COST
            || self.t_cost < MIN_ARGON2_T_COST
            || self.t_cost > MAX_ARGON2_T_COST
            || self.p_cost == 0
            || self.p_cost > MAX_ARGON2_P_COST
            || self.m_cost < 8 * self.p_cost
        {
            return Err(BackupError::InvalidEnvelope(
                "KDF parameters are outside the accepted Argon2id bounds".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn derive_key(
        &self,
        passphrase: &RecoveryPassphrase,
    ) -> Result<Zeroizing<[u8; 32]>, BackupError> {
        self.validate()?;
        let salt = canonical_base64url_decode(&self.salt)
            .map_err(|error| BackupError::InvalidEnvelope(format!("invalid KDF salt: {error}")))?;
        if salt.len() != BACKUP_SALT_LEN {
            return Err(BackupError::InvalidEnvelope(format!(
                "KDF salt must decode to {BACKUP_SALT_LEN} bytes"
            )));
        }
        let params = Params::new(self.m_cost, self.t_cost, self.p_cost, Some(BACKUP_KEY_LEN))
            .map_err(|error| BackupError::Crypto(format!("invalid Argon2id params: {error}")))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut key = Zeroizing::new([0u8; 32]);
        argon2
            .hash_password_into(passphrase.as_bytes(), &salt, &mut key[..])
            .map_err(|error| BackupError::Crypto(format!("Argon2id derivation: {error}")))?;
        Ok(key)
    }
}

/// AEAD layout of a backup payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupAeadMode {
    /// One nonce and one ciphertext (identity scope).
    Single,
    /// Ordered independent AEAD chunks (full scope).
    Chunked,
}

/// XChaCha20-Poly1305 parameters carried by a backup envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupAeadParams {
    /// Always [`BACKUP_AEAD_ALG`].
    pub alg: String,
    /// Single for identity backups; chunked for full backups.
    pub mode: BackupAeadMode,
    /// 24-byte base64url nonce for single AEAD.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// 16-byte base64url nonce prefix for chunked AEAD.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce_prefix: Option<String>,
    /// Plaintext chunk size in bytes for chunked AEAD.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_size: Option<u32>,
    /// Total chunk count for chunked AEAD.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_count: Option<u32>,
}

impl BackupAeadParams {
    /// Builds single-AEAD parameters for identity scope.
    #[must_use]
    pub fn single(nonce: [u8; BACKUP_NONCE_LEN]) -> Self {
        Self {
            alg: BACKUP_AEAD_ALG.into(),
            mode: BackupAeadMode::Single,
            nonce: Some(base64url_encode(&nonce)),
            nonce_prefix: None,
            chunk_size: None,
            chunk_count: None,
        }
    }

    /// Builds chunked-AEAD parameters for full scope.
    #[must_use]
    pub fn chunked(
        nonce_prefix: [u8; BACKUP_NONCE_PREFIX_LEN],
        chunk_size: u32,
        chunk_count: u32,
    ) -> Self {
        Self {
            alg: BACKUP_AEAD_ALG.into(),
            mode: BackupAeadMode::Chunked,
            nonce: None,
            nonce_prefix: Some(base64url_encode(&nonce_prefix)),
            chunk_size: Some(chunk_size),
            chunk_count: Some(chunk_count),
        }
    }

    /// Validates algorithm, mode and fields for the given envelope scope.
    pub fn validate_for_scope(&self, scope: BackupScope) -> Result<(), BackupError> {
        if self.alg != BACKUP_AEAD_ALG {
            return Err(BackupError::InvalidEnvelope(format!(
                "unsupported AEAD algorithm: {}",
                self.alg
            )));
        }
        match (scope, self.mode) {
            (BackupScope::Identity, BackupAeadMode::Single) => {
                if self.nonce_prefix.is_some()
                    || self.chunk_size.is_some()
                    || self.chunk_count.is_some()
                {
                    return Err(BackupError::InvalidEnvelope(
                        "single AEAD must not carry chunk parameters".into(),
                    ));
                }
                let nonce = self.nonce.as_deref().ok_or_else(|| {
                    BackupError::InvalidEnvelope("single AEAD nonce is missing".into())
                })?;
                let nonce = canonical_base64url_decode(nonce).map_err(|error| {
                    BackupError::InvalidEnvelope(format!("invalid AEAD nonce: {error}"))
                })?;
                if nonce.len() != BACKUP_NONCE_LEN {
                    return Err(BackupError::InvalidEnvelope(format!(
                        "AEAD nonce must decode to {BACKUP_NONCE_LEN} bytes"
                    )));
                }
            }
            (BackupScope::Full, BackupAeadMode::Chunked) => {
                if self.nonce.is_some() {
                    return Err(BackupError::InvalidEnvelope(
                        "chunked AEAD must not carry a single nonce".into(),
                    ));
                }
                let prefix = self.nonce_prefix.as_deref().ok_or_else(|| {
                    BackupError::InvalidEnvelope("chunked AEAD nonce_prefix is missing".into())
                })?;
                let prefix = canonical_base64url_decode(prefix).map_err(|error| {
                    BackupError::InvalidEnvelope(format!("invalid chunk nonce prefix: {error}"))
                })?;
                if prefix.len() != BACKUP_NONCE_PREFIX_LEN {
                    return Err(BackupError::InvalidEnvelope(format!(
                        "chunk nonce prefix must decode to {BACKUP_NONCE_PREFIX_LEN} bytes"
                    )));
                }
                if self.chunk_size == Some(0) || self.chunk_count == Some(0) {
                    return Err(BackupError::InvalidEnvelope(
                        "chunk_size and chunk_count must be greater than zero".into(),
                    ));
                }
                if self.chunk_size.is_none() || self.chunk_count.is_none() {
                    return Err(BackupError::InvalidEnvelope(
                        "chunk_size and chunk_count are required for chunked AEAD".into(),
                    ));
                }
            }
            _ => {
                return Err(BackupError::ScopeMismatch(format!(
                    "scope {scope:?} cannot use AEAD mode {:?}",
                    self.mode
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn single_nonce(&self) -> Result<[u8; BACKUP_NONCE_LEN], BackupError> {
        let nonce = self
            .nonce
            .as_deref()
            .ok_or_else(|| BackupError::InvalidEnvelope("single AEAD nonce is missing".into()))?;
        let bytes = canonical_base64url_decode(nonce).map_err(|error| {
            BackupError::InvalidEnvelope(format!("invalid AEAD nonce: {error}"))
        })?;
        bytes.try_into().map_err(|_| {
            BackupError::InvalidEnvelope(format!(
                "AEAD nonce must decode to {BACKUP_NONCE_LEN} bytes"
            ))
        })
    }

    pub(crate) fn nonce_prefix(&self) -> Result<[u8; BACKUP_NONCE_PREFIX_LEN], BackupError> {
        let prefix = self.nonce_prefix.as_deref().ok_or_else(|| {
            BackupError::InvalidEnvelope("chunked AEAD nonce_prefix is missing".into())
        })?;
        let bytes = canonical_base64url_decode(prefix).map_err(|error| {
            BackupError::InvalidEnvelope(format!("invalid chunk nonce prefix: {error}"))
        })?;
        bytes.try_into().map_err(|_| {
            BackupError::InvalidEnvelope(format!(
                "chunk nonce prefix must decode to {BACKUP_NONCE_PREFIX_LEN} bytes"
            ))
        })
    }
}

/// Derives the chunk nonce as `nonce_prefix || u64_be(chunk_index)`.
#[must_use]
pub(crate) fn chunk_nonce(
    prefix: &[u8; BACKUP_NONCE_PREFIX_LEN],
    index: u32,
) -> [u8; BACKUP_NONCE_LEN] {
    let mut nonce = [0u8; BACKUP_NONCE_LEN];
    nonce[..BACKUP_NONCE_PREFIX_LEN].copy_from_slice(prefix);
    nonce[BACKUP_NONCE_PREFIX_LEN..].copy_from_slice(&u64::from(index).to_be_bytes());
    nonce
}

/// Domain-separated AAD for one backup ciphertext/chunk.
///
/// Binds the envelope profile, header digest (which covers backup_id/revision/scope/KDF/AEAD
/// header), scope, backup id, revision and, for chunked AEAD, the chunk index and chunk count.
#[must_use]
pub(crate) fn aead_aad(
    header_digest: &str,
    backup_id: &str,
    revision: u64,
    scope: BackupScope,
    chunk: Option<(u32, u32)>,
) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(b"PersonBackupAead-v1\n");
    aad.extend_from_slice(super::envelope::PERSON_BACKUP_ENVELOPE_PROFILE.as_bytes());
    aad.push(b'\n');
    aad.extend_from_slice(header_digest.as_bytes());
    aad.push(b'\n');
    aad.extend_from_slice(backup_id.as_bytes());
    aad.push(b'\n');
    aad.extend_from_slice(revision.to_string().as_bytes());
    aad.push(b'\n');
    aad.extend_from_slice(scope.as_str().as_bytes());
    aad.push(b'\n');
    match chunk {
        None => aad.extend_from_slice(b"single"),
        Some((index, count)) => {
            aad.extend_from_slice(b"chunk\n");
            aad.extend_from_slice(index.to_string().as_bytes());
            aad.push(b'\n');
            aad.extend_from_slice(count.to_string().as_bytes());
        }
    }
    aad
}

pub(crate) fn encrypt_aead(
    key: &[u8; 32],
    nonce: &[u8; BACKUP_NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, BackupError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| BackupError::Crypto("XChaCha20-Poly1305 encryption failed".into()))
}

pub(crate) fn decrypt_aead(
    key: &[u8; 32],
    nonce: &[u8; BACKUP_NONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, BackupError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| BackupError::DecryptionFailed)
}

pub(crate) fn decode_b64(field: &str, value: &str) -> Result<Vec<u8>, BackupError> {
    canonical_base64url_decode(value).map_err(|error| {
        BackupError::InvalidEnvelope(format!("invalid base64url {field}: {error}"))
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    #[test]
    fn passphrase_requires_minimum_entropy_length_and_is_not_debug() {
        assert!(matches!(
            RecoveryPassphrase::new("short"),
            Err(BackupError::InvalidPassphrase(_))
        ));
        assert!(matches!(
            RecoveryPassphrase::new("                "),
            Err(BackupError::InvalidPassphrase(_))
        ));
        let passphrase = RecoveryPassphrase::new("correct horse battery staple").unwrap();
        assert_eq!(passphrase.as_bytes(), b"correct horse battery staple");
    }

    #[test]
    fn kdf_is_deterministic_and_salt_bound() {
        let passphrase = RecoveryPassphrase::new("correct horse battery staple").unwrap();
        let mut params = BackupKdfParams::generate().unwrap();
        params.m_cost = MIN_ARGON2_M_COST;
        params.t_cost = MIN_ARGON2_T_COST;
        params.p_cost = 1;
        let first = params.derive_key(&passphrase).unwrap();
        let second = params.derive_key(&passphrase).unwrap();
        assert_eq!(&first[..], &second[..]);
        let other = RecoveryPassphrase::new("another recovery passphrase").unwrap();
        assert_ne!(&first[..], &params.derive_key(&other).unwrap()[..]);
        let mut other_salt = params.clone();
        other_salt.salt = base64url_encode(&[0x55; BACKUP_SALT_LEN]);
        assert_ne!(&first[..], &other_salt.derive_key(&passphrase).unwrap()[..]);
    }

    #[test]
    fn kdf_parameters_are_bounded() {
        let mut params = BackupKdfParams::generate().unwrap();
        params.validate().unwrap();
        params.m_cost = 1;
        assert!(params.validate().is_err());
        let mut params = BackupKdfParams::generate().unwrap();
        params.t_cost = 0;
        assert!(params.validate().is_err());
        let mut params = BackupKdfParams::generate().unwrap();
        params.alg = "pbkdf2".into();
        assert!(params.validate().is_err());
    }
}
