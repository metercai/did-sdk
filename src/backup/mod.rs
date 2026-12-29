//! Person-level encrypted backup envelopes and isolated recovery snapshots.
//!
//! The backup layer is deliberately separate from Person semantics and anchor governance. It
//! only provides the cryptographic envelope, the backup snapshot data model and an isolated
//! read-only recovery context. The backup service stores opaque envelope bytes; it never sees
//! the recovery passphrase or decrypted contents.
//!
//! `Identity` backups use one XChaCha20-Poly1305 ciphertext. `Full` backups use the same
//! envelope root key with ordered, independently authenticated chunks whose AAD binds the chunk
//! index and total chunk count. A full envelope can never be downgraded to identity: scope,
//! AEAD mode and chunk metadata are all bound by the digest and AEAD AAD.

pub mod access;
pub mod crypto;
pub mod envelope;
pub mod payload;
pub mod snapshot;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use access::{
    BACKUP_ACCESS_ARGON2_M_COST, BACKUP_ACCESS_ARGON2_P_COST, BACKUP_ACCESS_ARGON2_T_COST,
    BACKUP_ACCESS_DOMAIN, BackupAccessAuthority, backup_access_salt,
    verify_backup_access_signature,
};
pub use crypto::{
    BACKUP_AEAD_ALG, BACKUP_KDF_ALG, BackupAeadMode, BackupAeadParams, BackupKdfParams,
    MIN_RECOVERY_PASSPHRASE_BYTES, RecoveryPassphrase,
};
pub use envelope::{
    BACKUP_DEFAULT_CHUNK_SIZE, BackupChunk, FullBackupOpener, FullBackupSealer,
    PERSON_BACKUP_ENVELOPE_PROFILE, PersonBackupEnvelope,
};
pub use payload::{PERSON_BACKUP_PAYLOAD_PROFILE, PersonBackupPayloadV1};
pub use snapshot::{
    BackupActiveIdentity, BackupCredentialEntry, BackupKeyVault, BackupKeyVaultEntry,
    BackupStoreSnapshot, PERSON_BACKUP_STORE_SNAPSHOT_PROFILE, RecoveryContext,
};

/// What a Person backup contains.
///
/// `Identity` (the default) is the Person root plus the complete did-sdk store snapshot in one
/// single AEAD ciphertext. `Full` adds the App's other private data and must use ordered chunked
/// AEAD in the same envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BackupScope {
    /// Person root + did-sdk store snapshot, one single AEAD ciphertext.
    #[default]
    Identity,
    /// `Identity` plus App-private data, chunked AEAD in one envelope.
    Full,
}

impl BackupScope {
    /// Wire string used in AAD and envelope metadata.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Full => "full",
        }
    }

    /// Whether this scope requires the chunked AEAD layout.
    #[must_use]
    pub fn is_full(self) -> bool {
        matches!(self, Self::Full)
    }
}

/// Backup/migration failure.
#[derive(Debug, Error)]
pub enum BackupError {
    /// The recovery passphrase is empty, too short or otherwise unacceptable.
    #[error("invalid recovery passphrase: {0}")]
    InvalidPassphrase(String),
    /// The envelope profile/version is unknown.
    #[error("unsupported backup envelope profile: {0}")]
    UnsupportedProfile(String),
    /// The envelope structure, header or metadata is invalid.
    #[error("invalid backup envelope: {0}")]
    InvalidEnvelope(String),
    /// The envelope scope, AEAD mode and ciphertext layout disagree.
    #[error("backup scope mismatch: {0}")]
    ScopeMismatch(String),
    /// The chunk sequence is missing, duplicated, reordered or truncated.
    #[error("invalid backup chunk layout: {0}")]
    InvalidChunks(String),
    /// The envelope digest does not match the header/ciphertext.
    #[error("backup envelope digest mismatch")]
    DigestMismatch,
    /// Authenticated decryption failed (wrong passphrase or tampered ciphertext).
    #[error("backup decryption failed")]
    DecryptionFailed,
    /// Cryptographic parameter or primitive failure.
    #[error("backup cryptography failed: {0}")]
    Crypto(String),
    /// The decrypted payload is malformed or inconsistent with its envelope.
    #[error("invalid backup payload: {0}")]
    InvalidPayload(String),
    /// The owner signature is missing, malformed or does not verify.
    #[error("backup owner signature invalid: {0}")]
    OwnerSignature(String),
    /// A snapshot field is malformed or inconsistent.
    #[error("invalid backup snapshot: {0}")]
    Snapshot(String),
    /// A KeyVault backup export/import operation failed.
    #[error("backup KeyVault operation failed: {0}")]
    KeyVault(String),
}
