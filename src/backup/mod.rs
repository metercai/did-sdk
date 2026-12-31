//! Exportable did-sdk store snapshot, KeyVault backup extension and snapshot errors.
//!
//! did-sdk owns the snapshot data model but not the App's extra data or backup service. The
//! `BackupKeyVault` trait is an explicit opt-in extension: existing `KeyVault` implementors do
//! not need to change anything, and a platform vault (for example AndroidKeyVault) implements it
//! to report exportable seeds as well as non-exportable hardware-key metadata. Hardware keys
//! never get fabricated secrets: they are exported with `exportable = false` and a reason.
//!
//! A snapshot contains exportable private key material. It MUST only be serialized inside an
//! authenticated, encrypted identity snapshot of the current Person Backup Collection format.
//! Catalog, object and key-derivation behavior lives in [`crate::backup_v2`] and
//! [`crate::recovery_factor`].

pub mod snapshot;

use thiserror::Error;

pub use snapshot::{
    BackupActiveIdentity, BackupCredentialEntry, BackupKeyVault, BackupKeyVaultEntry,
    BackupStoreSnapshot, PERSON_BACKUP_STORE_SNAPSHOT_PROFILE,
};

/// Backup snapshot and KeyVault export failure.
#[derive(Debug, Error)]
pub enum BackupError {
    /// A snapshot field is malformed or inconsistent.
    #[error("invalid backup snapshot: {0}")]
    Snapshot(String),
    /// A KeyVault backup export/import operation failed.
    #[error("backup KeyVault operation failed: {0}")]
    KeyVault(String),
}
