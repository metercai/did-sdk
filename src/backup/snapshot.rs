//! Exportable did-sdk store snapshot, KeyVault backup extension and isolated recovery context.
//!
//! did-sdk owns the snapshot data model but not the App's extra data or backup service. The
//! `BackupKeyVault` trait is an explicit opt-in extension: existing `KeyVault` implementors do
//! not need to change anything, and a platform vault (for example AndroidKeyVault) implements it
//! to report exportable seeds as well as non-exportable hardware-key metadata. Hardware keys
//! never get fabricated secrets: they are exported with `exportable = false` and a reason.
//!
//! A decrypted backup is only ever returned as a [`RecoveryContext`], an immutable value that
//! is not connected to any [`DidSdk`] or Host store. Opening a snapshot has no
//! writes and no active-state side effects.

use std::collections::BTreeSet;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::BackupError;
use super::crypto::RecoveryPassphrase;
use super::envelope::PersonBackupEnvelope;
use super::payload::PersonBackupPayloadV1;
use crate::keyvault_core::crypto::{ed25519_dalek, schnorrkel, x25519_dalek};
use crate::keyvault_core::sd::{base64url_encode, canonical_base64url_decode};
use crate::keyvault_core::{KeyAlgorithm, KeyId, KeyNamespace, KeyVaultError, Keypair, PublicKey};
use crate::store::StoredDocument;
use crate::types::{DidDocument, DidRecord, LocalDid};
use crate::{DidSdk, StoredCredential};

/// Snapshot profile/version.
pub const PERSON_BACKUP_STORE_SNAPSHOT_PROFILE: &str = "did-ddk.person-backup-store-snapshot/v1";

/// One KeyVault key/secret record in a snapshot.
///
/// `secret` is canonical unpadded base64url of the raw seed/secret and is present only when
/// `exportable` is true. `Debug` redacts it. Non-exportable hardware keys carry only the key id,
/// namespace, algorithm/public key and an explicit reason; there is never a fabricated secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupKeyVaultEntry {
    /// KeyVault KeyId.
    pub key_id: String,
    /// Namespace prefix of the KeyId.
    pub namespace: KeyNamespace,
    /// Key algorithm for signing/agreement keys; absent for `HostRoot` secrets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<KeyAlgorithm>,
    /// Canonical base64url of the 32-byte public key for non-secret keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// Whether the private bytes are present in `secret`.
    pub exportable: bool,
    /// Canonical base64url of the exportable secret/seed bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// Reason a non-exportable hardware key has metadata only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub non_exportable_reason: Option<String>,
}

impl std::fmt::Debug for BackupKeyVaultEntry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BackupKeyVaultEntry")
            .field("key_id", &self.key_id)
            .field("namespace", &self.namespace)
            .field("algorithm", &self.algorithm)
            .field("public_key", &self.public_key)
            .field("exportable", &self.exportable)
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .field("non_exportable_reason", &self.non_exportable_reason)
            .finish()
    }
}

impl BackupKeyVaultEntry {
    /// Builds an exportable key entry from a KeyId, public key and raw secret/seed bytes.
    pub fn exportable_key(
        key_id: KeyId,
        public_key: PublicKey,
        secret: &[u8],
    ) -> Result<Self, BackupError> {
        let algorithm = public_key.algorithm();
        let entry = Self {
            key_id: key_id.0.clone(),
            namespace: key_id.namespace().ok_or_else(|| {
                BackupError::Snapshot(format!("missing namespace prefix: {}", key_id.0))
            })?,
            algorithm: Some(algorithm),
            public_key: Some(base64url_encode(&public_key.bytes())),
            exportable: true,
            secret: Some(base64url_encode(secret)),
            non_exportable_reason: None,
        };
        entry.validate()?;
        Ok(entry)
    }

    /// Builds an exportable opaque secret entry (currently `HostRoot`).
    pub fn exportable_secret(key_id: KeyId, secret: &[u8]) -> Result<Self, BackupError> {
        let namespace = key_id.namespace().ok_or_else(|| {
            BackupError::Snapshot(format!("missing namespace prefix: {}", key_id.0))
        })?;
        if !namespace.is_secret() {
            return Err(BackupError::Snapshot(format!(
                "namespace {namespace:?} is not a secret namespace"
            )));
        }
        let entry = Self {
            key_id: key_id.0,
            namespace,
            algorithm: None,
            public_key: None,
            exportable: true,
            secret: Some(base64url_encode(secret)),
            non_exportable_reason: None,
        };
        entry.validate()?;
        Ok(entry)
    }

    /// Builds metadata for a non-exportable hardware key (for example AndroidKeyStore).
    pub fn non_exportable_key(
        key_id: KeyId,
        public_key: PublicKey,
        reason: impl Into<String>,
    ) -> Result<Self, BackupError> {
        let algorithm = public_key.algorithm();
        let entry = Self {
            key_id: key_id.0.clone(),
            namespace: key_id.namespace().ok_or_else(|| {
                BackupError::Snapshot(format!("missing namespace prefix: {}", key_id.0))
            })?,
            algorithm: Some(algorithm),
            public_key: Some(base64url_encode(&public_key.bytes())),
            exportable: false,
            secret: None,
            non_exportable_reason: Some(reason.into()),
        };
        entry.validate()?;
        Ok(entry)
    }

    /// Validates KeyId/namespace agreement, secret/public-key consistency and exportability
    /// metadata.
    pub fn validate(&self) -> Result<(), BackupError> {
        let key_id = KeyId(self.key_id.clone());
        let namespace = key_id.namespace().ok_or_else(|| {
            BackupError::Snapshot(format!("missing namespace prefix: {}", self.key_id))
        })?;
        if namespace != self.namespace {
            return Err(BackupError::Snapshot(
                "key_id namespace does not match the entry namespace".into(),
            ));
        }
        if key_id.local_id().is_none_or(str::is_empty) {
            return Err(BackupError::Snapshot(
                "key_id must have a non-empty local id".into(),
            ));
        }
        if self.exportable {
            if self.non_exportable_reason.is_some() {
                return Err(BackupError::Snapshot(
                    "exportable entry must not carry a non-exportable reason".into(),
                ));
            }
            if self.secret.is_none() {
                return Err(BackupError::Snapshot(
                    "exportable entry must carry its secret bytes".into(),
                ));
            }
        } else {
            let reason = self.non_exportable_reason.as_deref().unwrap_or_default();
            if reason.trim().is_empty() {
                return Err(BackupError::Snapshot(
                    "non-exportable entry must carry a reason".into(),
                ));
            }
            if self.secret.is_some() {
                return Err(BackupError::Snapshot(
                    "non-exportable entry must not carry secret bytes".into(),
                ));
            }
        }
        if namespace.is_secret() {
            if self.algorithm.is_some() || self.public_key.is_some() {
                return Err(BackupError::Snapshot(
                    "HostRoot secret entries must not carry key algorithm/public key".into(),
                ));
            }
            if let Some(secret) = &self.secret {
                let bytes = canonical_base64url_decode(secret)
                    .map_err(|error| BackupError::Snapshot(format!("invalid secret: {error}")))?;
                if bytes.is_empty() || bytes.len() > 4096 {
                    return Err(BackupError::Snapshot(
                        "secret entry bytes must be 1..=4096".into(),
                    ));
                }
            }
            return Ok(());
        }
        let algorithm = self.algorithm.ok_or_else(|| {
            BackupError::Snapshot("non-secret entry must carry an algorithm".into())
        })?;
        if namespace.allowed_algorithm() != algorithm {
            return Err(BackupError::Snapshot(
                "entry algorithm does not match its namespace".into(),
            ));
        }
        let public_key = self.public_key.as_deref().ok_or_else(|| {
            BackupError::Snapshot("non-secret entry must carry a public key".into())
        })?;
        let public_bytes = canonical_base64url_decode(public_key)
            .map_err(|error| BackupError::Snapshot(format!("invalid public key: {error}")))?;
        let public_bytes: [u8; 32] = public_bytes
            .try_into()
            .map_err(|_| BackupError::Snapshot("public key must decode to 32 bytes".into()))?;
        if public_bytes.iter().all(|byte| *byte == 0) {
            return Err(BackupError::Snapshot(
                "public key must not be all-zero".into(),
            ));
        }
        if let Some(secret) = &self.secret {
            let secret = Zeroizing::new(
                canonical_base64url_decode(secret)
                    .map_err(|error| BackupError::Snapshot(format!("invalid secret: {error}")))?,
            );
            let (derived, expected_len) = public_from_secret(algorithm, &secret)?;
            if secret.len() != expected_len {
                return Err(BackupError::Snapshot(format!(
                    "secret for {algorithm:?} must be {expected_len} bytes"
                )));
            }
            if derived != public_bytes {
                return Err(BackupError::Snapshot(
                    "secret bytes do not match the entry public key".into(),
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn decode_secret(&self) -> Result<Zeroizing<Vec<u8>>, BackupError> {
        let secret = self
            .secret
            .as_deref()
            .ok_or_else(|| BackupError::Snapshot("entry has no exportable secret".into()))?;
        Ok(Zeroizing::new(canonical_base64url_decode(secret).map_err(
            |error| BackupError::Snapshot(format!("invalid secret: {error}")),
        )?))
    }

    /// Decodes the 32-byte public key metadata.
    pub fn public_key_bytes(&self) -> Result<[u8; 32], BackupError> {
        let public_key = self
            .public_key
            .as_deref()
            .ok_or_else(|| BackupError::Snapshot("entry has no public key".into()))?;
        canonical_base64url_decode(public_key)
            .map_err(|error| BackupError::Snapshot(format!("invalid public key: {error}")))?
            .try_into()
            .map_err(|_| BackupError::Snapshot("public key must be 32 bytes".into()))
    }

    pub(crate) fn to_keypair(&self) -> Result<Keypair, BackupError> {
        let algorithm = self
            .algorithm
            .ok_or_else(|| BackupError::Snapshot("secret entry has no algorithm".into()))?;
        let secret = self.decode_secret()?;
        let _ = public_from_secret(algorithm, &secret)?;
        match algorithm {
            KeyAlgorithm::Ed25519 => {
                let seed: [u8; 32] = secret
                    .as_slice()
                    .try_into()
                    .map_err(|_| BackupError::Snapshot("Ed25519 secret must be 32 bytes".into()))?;
                Ok(Keypair::Ed25519(ed25519_dalek::SigningKey::from_bytes(
                    &seed,
                )))
            }
            KeyAlgorithm::Sr25519 => {
                let secret_key = schnorrkel::SecretKey::from_bytes(&secret)
                    .map_err(|error| BackupError::Snapshot(error.to_string()))?;
                Ok(Keypair::Sr25519(secret_key))
            }
            KeyAlgorithm::X25519 => {
                let bytes: [u8; 32] = secret
                    .as_slice()
                    .try_into()
                    .map_err(|_| BackupError::Snapshot("X25519 secret must be 32 bytes".into()))?;
                Ok(Keypair::X25519(x25519_dalek::StaticSecret::from(bytes)))
            }
        }
    }
}

impl PublicKey {
    fn algorithm(self) -> KeyAlgorithm {
        match self {
            Self::Ed25519(_) => KeyAlgorithm::Ed25519,
            Self::Sr25519(_) => KeyAlgorithm::Sr25519,
            Self::X25519(_) => KeyAlgorithm::X25519,
        }
    }

    fn bytes(self) -> [u8; 32] {
        match self {
            Self::Ed25519(bytes) | Self::Sr25519(bytes) | Self::X25519(bytes) => bytes,
        }
    }
}

fn public_from_secret(
    algorithm: KeyAlgorithm,
    secret: &[u8],
) -> Result<([u8; 32], usize), BackupError> {
    match algorithm {
        KeyAlgorithm::Ed25519 => {
            let seed: [u8; 32] = secret
                .try_into()
                .map_err(|_| BackupError::Snapshot("Ed25519 secret must be 32 bytes".into()))?;
            let key = ed25519_dalek::SigningKey::from_bytes(&seed);
            Ok((key.verifying_key().to_bytes(), 32))
        }
        KeyAlgorithm::Sr25519 => {
            let key = schnorrkel::SecretKey::from_bytes(secret)
                .map_err(|error| BackupError::Snapshot(error.to_string()))?;
            Ok((key.to_public().to_bytes(), 64))
        }
        KeyAlgorithm::X25519 => {
            let bytes: [u8; 32] = secret
                .try_into()
                .map_err(|_| BackupError::Snapshot("X25519 secret must be 32 bytes".into()))?;
            let key = x25519_dalek::StaticSecret::from(bytes);
            Ok((x25519_dalek::PublicKey::from(&key).to_bytes(), 32))
        }
    }
}

/// A credential bundle plus its content-addressed key in a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupCredentialEntry {
    /// Content hash key (`vc_hash`).
    pub key: String,
    /// Stored credential and optional disclosures.
    pub credential: StoredCredential,
}

/// Snapshot of the active local DID pointer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupActiveIdentity {
    /// Active DID.
    pub did: String,
    /// Active KeyVault KeyId.
    pub key_id: String,
}

/// Complete exportable did-sdk store snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupStoreSnapshot {
    /// Always [`PERSON_BACKUP_STORE_SNAPSHOT_PROFILE`].
    pub profile: String,
    /// All exportable keys and non-exportable hardware key metadata.
    pub keyvault: Vec<BackupKeyVaultEntry>,
    /// Content-addressed credential bundles.
    pub credentials: Vec<BackupCredentialEntry>,
    /// All documents from the did-sdk DocumentStore.
    pub documents: Vec<StoredDocument>,
    /// In-memory DID documents.
    pub did_documents: Vec<DidDocument>,
    /// Local DID/key handles.
    pub local_dids: Vec<LocalDid>,
    /// Local DID records.
    pub did_records: Vec<DidRecord>,
    /// Active local DID pointer, when one is set.
    pub active_identity: Option<BackupActiveIdentity>,
}

impl BackupStoreSnapshot {
    /// Validates the snapshot profile, uniqueness, key entries and metadata.
    pub fn validate(&self) -> Result<(), BackupError> {
        if self.profile != PERSON_BACKUP_STORE_SNAPSHOT_PROFILE {
            return Err(BackupError::Snapshot(format!(
                "unsupported snapshot profile: {}",
                self.profile
            )));
        }
        let mut key_ids = BTreeSet::new();
        for entry in &self.keyvault {
            entry.validate()?;
            if !key_ids.insert(entry.key_id.as_str()) {
                return Err(BackupError::Snapshot(format!(
                    "duplicate KeyVault entry: {}",
                    entry.key_id
                )));
            }
        }
        let mut credential_keys = BTreeSet::new();
        for entry in &self.credentials {
            if entry.key.trim().is_empty() || !credential_keys.insert(entry.key.as_str()) {
                return Err(BackupError::Snapshot(
                    "credential keys must be non-empty and unique".into(),
                ));
            }
            let expected = crate::vc_hash(&entry.credential.vc)
                .map_err(|error| BackupError::Snapshot(error.to_string()))?;
            if expected != entry.key {
                return Err(BackupError::Snapshot(
                    "credential key does not match its VC content hash".into(),
                ));
            }
        }
        let mut document_keys = BTreeSet::new();
        for document in &self.documents {
            if document.key.kind.trim().is_empty()
                || document.key.id.trim().is_empty()
                || !document_keys.insert((document.key.kind.as_str(), document.key.id.as_str()))
            {
                return Err(BackupError::Snapshot(
                    "document keys must be non-empty and unique".into(),
                ));
            }
        }
        let mut dids = BTreeSet::new();
        for document in &self.did_documents {
            if document.id.trim().is_empty() || !dids.insert(document.id.as_str()) {
                return Err(BackupError::Snapshot(
                    "did_documents ids must be non-empty and unique".into(),
                ));
            }
        }
        let mut local_dids = BTreeSet::new();
        for local in &self.local_dids {
            if local.did.trim().is_empty() || !local_dids.insert(local.did.as_str()) {
                return Err(BackupError::Snapshot(
                    "local_dids must be non-empty and unique".into(),
                ));
            }
        }
        let mut records = BTreeSet::new();
        for record in &self.did_records {
            if record.did.trim().is_empty() || !records.insert(record.did.as_str()) {
                return Err(BackupError::Snapshot(
                    "did_records must be non-empty and unique".into(),
                ));
            }
        }
        if let Some(active) = &self.active_identity {
            if active.did.trim().is_empty() || active.key_id.trim().is_empty() {
                return Err(BackupError::Snapshot(
                    "active_identity requires a did and key_id".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Explicit opt-in KeyVault extension for exporting/importing backup data.
///
/// This is separate from [`KeyVault`](crate::keyvault_core::KeyVault); existing KeyVault
/// implementors keep compiling and no vault is required to implement it. An App-provided
/// platform vault implements it to export exportable seeds and to report non-exportable
/// hardware keys as metadata with `exportable = false`. The default import fails closed.
#[async_trait]
pub trait BackupKeyVault: Send + Sync {
    /// Exports all keys/secrets this vault can contribute to a Person backup.
    async fn export_backup_entries(&self) -> Result<Vec<BackupKeyVaultEntry>, KeyVaultError>;

    /// Imports one previously exported entry into this vault.
    ///
    /// This must be called on a separate recovery vault, never implicitly on the active Host
    /// store. The default implementation returns `Unsupported`; implementations must never
    /// fabricate a secret for a non-exportable entry.
    async fn import_backup_entry(&self, entry: &BackupKeyVaultEntry) -> Result<(), KeyVaultError> {
        let _ = entry;
        Err(KeyVaultError::Unsupported)
    }
}

impl DidSdk {
    /// Exports the did-sdk-owned stores into an in-memory backup snapshot.
    ///
    /// This is a read-only operation on the SDK, credential store and document store. The
    /// KeyVault export is supplied explicitly through the [`BackupKeyVault`] extension because
    /// `KeyVault` deliberately has no generic export API. The snapshot may contain private key
    /// seeds: it must only be serialized inside a sealed [`PersonBackupEnvelope`], never stored
    /// or logged as plaintext.
    pub async fn export_backup_snapshot(
        &self,
        keyvault: &dyn BackupKeyVault,
    ) -> Result<BackupStoreSnapshot, BackupError> {
        let mut keyvault_entries = keyvault
            .export_backup_entries()
            .await
            .map_err(|error| BackupError::KeyVault(error.to_string()))?;
        keyvault_entries.sort_by(|left, right| left.key_id.cmp(&right.key_id));
        let mut credentials = Vec::new();
        let bundles = self
            .core
            .credentials
            .list()
            .await
            .map_err(|error| BackupError::Snapshot(error.to_string()))?;
        for credential in bundles {
            let key = crate::vc_hash(&credential.vc)
                .map_err(|error| BackupError::Snapshot(error.to_string()))?;
            credentials.push(BackupCredentialEntry { key, credential });
        }
        credentials.sort_by(|left, right| left.key.cmp(&right.key));

        let documents = match &self.documents {
            Some(store) => {
                let metas = store
                    .list_all()
                    .await
                    .map_err(|error| BackupError::Snapshot(error.to_string()))?;
                let mut documents = Vec::with_capacity(metas.len());
                for meta in metas {
                    let document = store
                        .read(&meta.key)
                        .await
                        .map_err(|error| BackupError::Snapshot(error.to_string()))?
                        .ok_or_else(|| {
                            BackupError::Snapshot(format!(
                                "document {} / {} disappeared during export",
                                meta.key.kind, meta.key.id
                            ))
                        })?;
                    documents.push(document);
                }
                documents.sort_by(|left, right| {
                    (&left.key.kind, &left.key.id).cmp(&(&right.key.kind, &right.key.id))
                });
                documents
            }
            None => Vec::new(),
        };

        let mut did_documents: Vec<DidDocument> = self
            .docs
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .cloned()
            .collect();
        did_documents.sort_by(|left, right| left.id.cmp(&right.id));
        let mut local_dids: Vec<LocalDid> = self
            .local_keys
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .cloned()
            .collect();
        local_dids.sort_by(|left, right| left.did.cmp(&right.did));
        let mut did_records: Vec<DidRecord> = self
            .local_dids
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .cloned()
            .collect();
        did_records.sort_by(|left, right| left.did.cmp(&right.did));
        let active_identity = self
            .active
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(|active| BackupActiveIdentity {
                did: active.did.clone(),
                key_id: active.key_id.0.clone(),
            });

        let snapshot = BackupStoreSnapshot {
            profile: PERSON_BACKUP_STORE_SNAPSHOT_PROFILE.into(),
            keyvault: keyvault_entries,
            credentials,
            documents,
            did_documents,
            local_dids,
            did_records,
            active_identity,
        };
        snapshot.validate()?;
        Ok(snapshot)
    }
}

/// Isolated read-only view of a decrypted Person backup.
///
/// Constructing this value never writes to, imports into, or attaches to the active `DidSdk`,
/// HostRuntime or Host store. It exposes only immutable access to the recovered payload and
/// snapshot; callers must explicitly copy selected facts into a new Host/Person flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryContext {
    payload: PersonBackupPayloadV1,
}

impl RecoveryContext {
    /// Wraps and validates a decrypted payload.
    pub fn from_payload(payload: PersonBackupPayloadV1) -> Result<Self, BackupError> {
        payload.validate()?;
        Ok(Self { payload })
    }

    /// Opens an envelope into an isolated recovery context.
    pub fn open(
        envelope: &PersonBackupEnvelope,
        passphrase: &RecoveryPassphrase,
    ) -> Result<Self, BackupError> {
        Self::from_payload(envelope.open_payload(passphrase)?)
    }

    /// Immutable payload view.
    #[must_use]
    pub fn payload(&self) -> &PersonBackupPayloadV1 {
        &self.payload
    }

    /// Person id recovered from the backup.
    #[must_use]
    pub fn person_id(&self) -> &crate::person::PersonId {
        &self.payload.person_id
    }

    /// Backup scope recovered from the payload.
    #[must_use]
    pub fn scope(&self) -> super::BackupScope {
        self.payload.scope
    }

    /// Immutable did-sdk store snapshot.
    #[must_use]
    pub fn snapshot(&self) -> &BackupStoreSnapshot {
        &self.payload.snapshot
    }

    /// Optional recovery authority claim bound by the Provider credential.
    #[must_use]
    pub fn recovery_authority(&self) -> Option<&str> {
        self.payload.recovery_authority.as_deref()
    }

    /// Optional App-owned layer-3 data from a full backup.
    #[must_use]
    pub fn other_private_data(&self) -> Option<&serde_json::Value> {
        self.payload.other_private_data.as_ref()
    }
}
