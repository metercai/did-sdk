//! Decrypted `PersonBackupPayloadV1` structure.

use serde::{Deserialize, Serialize};

use super::envelope::PersonBackupEnvelope;
use super::snapshot::BackupStoreSnapshot;
use super::{BackupError, BackupScope};
use crate::person::PersonId;

/// Backup payload profile/version.
pub const PERSON_BACKUP_PAYLOAD_PROFILE: &str = "did-ddk.person-backup-payload/v1";

/// Plaintext payload inside a Person backup envelope.
///
/// It binds the Person id/authority, the envelope scope and creation time to the did-sdk store
/// snapshot. `other_private_data` is App-provided layer-3 data and is only valid inside a
/// `Full` backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonBackupPayloadV1 {
    /// Always [`PERSON_BACKUP_PAYLOAD_PROFILE`].
    pub profile: String,
    /// Stable Person identifier.
    pub person_id: PersonId,
    /// Must equal the enclosing envelope scope.
    pub scope: BackupScope,
    /// RFC3339 creation time; must equal the enclosing envelope created_at.
    pub created_at: String,
    /// Person authority Ed25519 did:key.
    pub person_authority: String,
    /// Optional backup-able recovery authority Ed25519 did:key from the Provider claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_authority: Option<String>,
    /// Complete did-sdk store snapshot.
    pub snapshot: BackupStoreSnapshot,
    /// App-owned layer-3 data; forbidden for identity scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other_private_data: Option<serde_json::Value>,
}

impl PersonBackupPayloadV1 {
    /// Builds a payload in the current profile version.
    #[must_use]
    pub fn new(
        person_id: PersonId,
        scope: BackupScope,
        created_at: impl Into<String>,
        person_authority: impl Into<String>,
        snapshot: BackupStoreSnapshot,
    ) -> Self {
        Self {
            profile: PERSON_BACKUP_PAYLOAD_PROFILE.into(),
            person_id,
            scope,
            created_at: created_at.into(),
            person_authority: person_authority.into(),
            recovery_authority: None,
            snapshot,
            other_private_data: None,
        }
    }

    /// Validates the payload profile, identities, scope, validity fields and snapshot.
    pub fn validate(&self) -> Result<(), BackupError> {
        if self.profile != PERSON_BACKUP_PAYLOAD_PROFILE {
            return Err(BackupError::InvalidPayload(format!(
                "unsupported payload profile: {}",
                self.profile
            )));
        }
        self.person_id
            .validate()
            .map_err(|error| BackupError::InvalidPayload(error.to_string()))?;
        crate::vc::parse_rfc3339_nanos(&self.created_at).map_err(|error| {
            BackupError::InvalidPayload(format!("invalid payload created_at: {error}"))
        })?;
        crate::keyvault_core::crypto::decode_did_key_pubkey(&self.person_authority).map_err(
            |error| {
                BackupError::InvalidPayload(format!(
                    "person_authority must be an Ed25519 did:key: {error}"
                ))
            },
        )?;
        if let Some(recovery_authority) = &self.recovery_authority {
            crate::keyvault_core::crypto::decode_did_key_pubkey(recovery_authority).map_err(
                |error| {
                    BackupError::InvalidPayload(format!(
                        "recovery_authority must be an Ed25519 did:key: {error}"
                    ))
                },
            )?;
            if recovery_authority == &self.person_authority {
                return Err(BackupError::InvalidPayload(
                    "recovery_authority must differ from person_authority".into(),
                ));
            }
        }
        if self.scope == BackupScope::Identity && self.other_private_data.is_some() {
            return Err(BackupError::ScopeMismatch(
                "identity payload must not include other_private_data".into(),
            ));
        }
        self.snapshot.validate()?;
        Ok(())
    }

    /// Serializes and seals this payload into a new envelope.
    pub fn seal(
        &self,
        backup_id: impl Into<String>,
        revision: u64,
        passphrase: &super::RecoveryPassphrase,
    ) -> Result<PersonBackupEnvelope, BackupError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)
            .map_err(|error| BackupError::InvalidPayload(error.to_string()))?;
        let mut envelope = PersonBackupEnvelope::seal(
            self.scope,
            backup_id,
            revision,
            &self.created_at,
            &bytes,
            passphrase,
        )?;
        // The envelope carries the same optional recovery authority so the independent backup
        // service can verify recovery-authority-signed revisions without decrypting the payload.
        envelope.recovery_authority = self.recovery_authority.clone();
        if envelope.recovery_authority.is_some() {
            envelope.validate_structure()?;
        }
        Ok(envelope)
    }
}

impl PersonBackupEnvelope {
    /// Convenience wrapper for [`PersonBackupPayloadV1::seal`].
    pub fn seal_payload(
        payload: &PersonBackupPayloadV1,
        backup_id: impl Into<String>,
        revision: u64,
        passphrase: &super::RecoveryPassphrase,
    ) -> Result<Self, BackupError> {
        payload.seal(backup_id, revision, passphrase)
    }

    /// Decrypts, parses and validates the payload, including envelope/payload scope and time
    /// binding.
    pub fn open_payload(
        &self,
        passphrase: &super::RecoveryPassphrase,
    ) -> Result<PersonBackupPayloadV1, BackupError> {
        let plaintext = self.open(passphrase)?;
        let payload: PersonBackupPayloadV1 = serde_json::from_slice(&plaintext)
            .map_err(|error| BackupError::InvalidPayload(error.to_string()))?;
        payload.validate()?;
        if payload.scope != self.scope {
            return Err(BackupError::ScopeMismatch(format!(
                "envelope scope {:?} does not match payload scope {:?}",
                self.scope, payload.scope
            )));
        }
        if payload.created_at != self.created_at {
            return Err(BackupError::InvalidPayload(
                "payload created_at does not match the envelope".into(),
            ));
        }
        Ok(payload)
    }
}
