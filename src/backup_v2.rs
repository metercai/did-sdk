//! Person backup catalog, identity snapshots and private blocks.
//!
//! Objects are independently encrypted and authenticated so a client can download one host
//! identity snapshot, or one dated private block, without the rest of the collection. A signed
//! catalog binds object metadata and append-only revisions.
//!
//! All collection key material comes from [`CollectionKeyMaterial`]: the catalog stores the
//! material's backup-set id and access authority, and object encryption uses its root key. There is
//! no passphrase-only entry point and no self-reported KDF parameters.
//!
//! The legacy `aimail.person-backup.identity-snapshot` profile remains readable through
//! [`IdentitySnapshot::open`] for pre-Profile archives. Its writer [`IdentitySnapshot::seal`]
//! is legacy-only and refuses catalogs owned by the collection writer authority. New bound
//! identity payloads must use [`IdentityPayloadV2`] with
//! [`IdentitySnapshot::seal_v2_with_binding`] / [`IdentitySnapshot::open_v2_with_binding`].

#![allow(missing_docs)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::Sha256;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::PersonId;
use crate::backup::BackupStoreSnapshot;
use crate::backup_authorization::{BackupAuthorization, BackupAuthorizationOperation};
use crate::keyvault_core::crypto::blake2::blake2b256;
use crate::keyvault_core::crypto::decode_did_key_pubkey;
use crate::keyvault_core::crypto::ed25519;
use crate::keyvault_core::sd::{base64url_encode, canonical_base64url_decode, canonical_json};
use crate::person_control::PersonControlState;
use crate::recovery_factor::{CATALOG_SALT_BYTES, CollectionKeyMaterial};

/// Catalog profile.
pub const PERSON_BACKUP_CATALOG_PROFILE: &str = "aimail.person-backup.catalog";
/// Shared object envelope profile.
pub const PERSON_BACKUP_OBJECT_PROFILE: &str = "aimail.person-backup.object";
/// Legacy identity snapshot plaintext payload profile.
pub const PERSON_BACKUP_IDENTITY_SNAPSHOT_PROFILE: &str = "aimail.person-backup.identity-snapshot";
/// Identity backup plaintext payload v2 profile (`08` §6.1).
pub const PERSON_BACKUP_IDENTITY_PAYLOAD_V2_PROFILE: &str =
    "aimail.person-backup.identity-payload/v2";
/// Private data block plaintext payload profile.
pub const PERSON_BACKUP_PRIVATE_BLOCK_PROFILE: &str = "aimail.person-backup.private-block";

const BACKUP_V2_NONCE_LEN: usize = 24;
const BACKUP_V2_KEY_LEN: usize = 32;
const BACKUP_V2_MAX_TEXT_LEN: usize = 512;

const BACKUP_OBJECT_KEY_INFO: &[u8] = b"aimail.person-backup.object-key\0";
const BACKUP_OBJECT_AAD_DOMAIN: &[u8] = b"aimail.person-backup.object-aad\0";
const BACKUP_CATALOG_SIGNATURE_DOMAIN: &[u8] = b"aimail.person-backup.catalog-signature\n";

/// Backup v2 error.
#[derive(Debug, Error)]
pub enum BackupV2Error {
    /// Catalog is malformed or fails structural validation.
    #[error("invalid backup v2 catalog: {0}")]
    InvalidCatalog(String),
    /// Identity snapshot is malformed.
    #[error("invalid identity snapshot: {0}")]
    InvalidIdentitySnapshot(String),
    /// Private data block is malformed.
    #[error("invalid private data block: {0}")]
    InvalidPrivateBlock(String),
    /// Payload is malformed or does not match its envelope.
    #[error("invalid backup v2 payload: {0}")]
    InvalidPayload(String),
    /// Catalog signature is missing or invalid.
    #[error("backup v2 catalog signature invalid: {0}")]
    CatalogSignature(String),
    /// Collection key material does not match the catalog identity.
    #[error("backup collection material does not match catalog: {0}")]
    MaterialMismatch(String),
    /// Cryptography failed.
    #[error("backup v2 cryptography error: {0}")]
    Crypto(String),
    /// AEAD decryption failed.
    #[error("backup v2 decryption failed")]
    DecryptionFailed,
    /// Digest mismatch.
    #[error("backup v2 digest mismatch")]
    DigestMismatch,
    /// Catalog lookup failed.
    #[error("backup v2 catalog lookup failed: {0}")]
    CatalogLookup(String),
    /// Catalog chain/revision invariant failed.
    #[error("backup v2 catalog chain error: {0}")]
    CatalogChain(String),
    /// Catalog revision is older than one already seen by the caller.
    #[error("backup v2 catalog revision rollback: seen revision {seen}, received {received}")]
    CatalogRollback {
        /// Highest revision previously accepted.
        seen: u64,
        /// Revision of the rejected catalog.
        received: u64,
    },
    /// Serialization failed.
    #[error("backup v2 serialization error: {0}")]
    Serialization(String),
    /// The legacy store-snapshot identity profile is read-only for bound collections.
    #[error("legacy identity snapshot profile is not allowed for bound collection writes: {0}")]
    LegacyIdentityProfile(String),
}

/// Catalog entry for one immutable identity snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitySnapshotRef {
    /// HostID whose store is contained in the snapshot.
    pub host_id: String,
    /// Per-host identity version, starting at 1.
    pub identity_version: u64,
    /// Parent identity version, when this is not the first version for the host.
    pub parent_version: Option<u64>,
    /// Snapshot creation time.
    pub created_at: String,
    /// Canonical object reference `identity/{backup_set_id}/{host_id}/{identity_version}`.
    pub snapshot_ref: String,
    /// Blake2b digest of the canonical plaintext payload.
    pub digest: String,
    /// Canonical plaintext payload byte length.
    pub size: u64,
    /// Catalog revision at which this snapshot was published.
    pub catalog_revision: u64,
}

/// Catalog entry for one immutable private data block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateDataBlockRef {
    /// Stable block id `private:{date}:{sequence}`.
    pub block_id: String,
    /// User-local natural date, `YYYY-MM-DD`.
    pub date: String,
    /// IANA timezone recorded for this date key.
    pub timezone: String,
    /// Per-date sequence, positive and unique.
    pub sequence: u64,
    /// Block creation time.
    pub created_at: String,
    /// Canonical object reference `private/{backup_set_id}/{date}/{sequence}`.
    pub block_ref: String,
    /// Blake2b digest of the canonical plaintext payload.
    pub digest: String,
    /// Canonical plaintext payload byte length.
    pub size: u64,
    /// Catalog revision at which this block was published.
    pub catalog_revision: u64,
}

/// Authenticated, append-only Backups v2 collection catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupCatalog {
    /// Always [`PERSON_BACKUP_CATALOG_PROFILE`].
    pub profile: String,
    /// Collection identifier (the derived backup-set handle).
    pub backup_set_id: String,
    /// Person owning this collection.
    pub person_id: PersonId,
    /// Monotonic catalog revision.
    pub catalog_revision: u64,
    /// Initial catalog creation time.
    pub created_at: String,
    /// Time of this revision.
    pub updated_at: String,
    /// All immutable identity snapshot versions (history retained).
    pub identity: Vec<IdentitySnapshotRef>,
    /// HostID -> latest published identity version.
    pub identity_latest: BTreeMap<String, u64>,
    /// All immutable private data blocks.
    pub private_blocks: Vec<PrivateDataBlockRef>,
    /// Pinned owner authority Ed25519 did:key.
    pub owner_authority: String,
    /// Required recovery authority Ed25519 did:key.
    pub recovery_authority: String,
    /// Read-only collection access authority Ed25519 did:key.
    pub backup_access_authority: String,
    /// Canonical unpadded base64url of the 16-byte catalog salt used for the collection root key.
    pub catalog_salt: String,
    /// Digest of the immediately preceding catalog (None for revision 1).
    pub previous_catalog_digest: Option<String>,
    /// Lowercase hex Ed25519 signature over the canonical unsigned catalog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_signature: Option<String>,
}

fn invalid_catalog(message: impl Into<String>) -> BackupV2Error {
    BackupV2Error::InvalidCatalog(message.into())
}

fn invalid_snapshot(message: impl Into<String>) -> BackupV2Error {
    BackupV2Error::InvalidIdentitySnapshot(message.into())
}

fn invalid_block(message: impl Into<String>) -> BackupV2Error {
    BackupV2Error::InvalidPrivateBlock(message.into())
}

fn validate_text(field: &str, value: &str) -> Result<(), String> {
    if value.trim().is_empty()
        || value.len() > BACKUP_V2_MAX_TEXT_LEN
        || value.contains(['\r', '\n'])
    {
        return Err(format!("{field} must be non-empty single-line text"));
    }
    Ok(())
}

fn validate_backup_set_id(value: &str) -> Result<(), String> {
    if value.len() != 43
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(
            "backup_set_id must be the 43-character unpadded base64url collection handle".into(),
        );
    }
    Ok(())
}

fn validate_canonical_backup_set_id(value: &str) -> Result<(), String> {
    if value.len() != 43 {
        return Err(
            "backup_set_id must be the 43-character unpadded base64url collection handle".into(),
        );
    }
    let bytes = canonical_base64url_decode(value)
        .map_err(|_| "backup_set_id must be canonical unpadded base64url".to_string())?;
    if bytes.len() != 32 {
        return Err("backup_set_id must decode to exactly 32 bytes".into());
    }
    Ok(())
}

fn validate_exact_person_id(value: &str) -> Result<(), String> {
    let Some(hex_part) = value.strip_prefix("person:") else {
        return Err("person_id must be person:<32 lowercase hex>".into());
    };
    if hex_part.len() != 32
        || !hex_part
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("person_id must be person:<32 lowercase hex>".into());
    }
    Ok(())
}

fn validate_did_key(field: &str, value: &str) -> Result<(), String> {
    decode_did_key_pubkey(value)
        .map_err(|error| format!("{field} must be an Ed25519 did:key: {error}"))?;
    Ok(())
}

fn validate_catalog_salt(value: &str) -> Result<(), String> {
    let salt = canonical_base64url_decode(value)
        .map_err(|error| format!("catalog_salt must be canonical unpadded base64url: {error}"))?;
    if salt.len() != CATALOG_SALT_BYTES {
        return Err(format!(
            "catalog_salt must decode to {CATALOG_SALT_BYTES} bytes"
        ));
    }
    Ok(())
}

fn validate_digest(field: &str, value: &str) -> Result<(), String> {
    crate::validate_blake2b_hash_field(field, value).map_err(|error| error.to_string())
}

fn validate_created_at(field: &str, value: &str) -> Result<(), String> {
    crate::vc::parse_rfc3339_nanos(value).map_err(|error| format!("{field}: {error}"))?;
    Ok(())
}

fn validate_positive_date(value: &str) -> Result<(), String> {
    if value.len() != 10 {
        return Err("date must be YYYY-MM-DD".into());
    }
    let bytes = value.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return Err("date must be YYYY-MM-DD".into());
    }
    let all_digits = bytes
        .iter()
        .enumerate()
        .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit());
    if !all_digits {
        return Err("date must be YYYY-MM-DD".into());
    }
    crate::vc::parse_rfc3339_nanos(&format!("{value}T00:00:00Z"))
        .map_err(|error| format!("invalid date: {error}"))?;
    Ok(())
}

/// Canonical catalog object reference: `catalog/{backup_set_id}/{catalog_revision}`.
pub fn catalog_object_ref(backup_set_id: &str, catalog_revision: u64) -> String {
    format!("catalog/{backup_set_id}/{catalog_revision}")
}

/// Canonical identity snapshot object reference.
pub fn identity_snapshot_ref(backup_set_id: &str, host_id: &str, identity_version: u64) -> String {
    format!("identity/{backup_set_id}/{host_id}/{identity_version}")
}

/// Canonical private data block object reference.
pub fn private_data_block_ref(backup_set_id: &str, date: &str, sequence: u64) -> String {
    format!("private/{backup_set_id}/{date}/{sequence}")
}

/// Deterministic private block id from date + sequence.
pub fn private_data_block_id(date: &str, sequence: u64) -> String {
    format!("private:{date}:{sequence}")
}

fn content_digest(bytes: &[u8]) -> String {
    format!("blake2b:{}", hex::encode(blake2b256(bytes)))
}

#[allow(clippy::too_many_arguments)]
fn object_context_value(
    object_type: &str,
    backup_set_id: &str,
    person_id: &PersonId,
    host_id: Option<&str>,
    identity_version: Option<u64>,
    parent_version: Option<u64>,
    date: Option<&str>,
    timezone: Option<&str>,
    sequence: Option<u64>,
    catalog_revision: u64,
    digest: &str,
    nonce: &str,
    size: u64,
) -> serde_json::Value {
    serde_json::json!({
        "profile": PERSON_BACKUP_OBJECT_PROFILE,
        "object_type": object_type,
        "backup_set_id": backup_set_id,
        "person_id": person_id.as_str(),
        "host_id": host_id,
        "identity_version": identity_version,
        "parent_version": parent_version,
        "date": date,
        "timezone": timezone,
        "sequence": sequence,
        "catalog_revision": catalog_revision,
        "digest": digest,
        "nonce": nonce,
        "size": size,
    })
}

#[allow(clippy::too_many_arguments)]
fn object_context_bytes(
    object_type: &str,
    backup_set_id: &str,
    person_id: &PersonId,
    host_id: Option<&str>,
    identity_version: Option<u64>,
    parent_version: Option<u64>,
    date: Option<&str>,
    timezone: Option<&str>,
    sequence: Option<u64>,
    catalog_revision: u64,
    digest: &str,
    nonce: &str,
    size: u64,
) -> Vec<u8> {
    canonical_json(&object_context_value(
        object_type,
        backup_set_id,
        person_id,
        host_id,
        identity_version,
        parent_version,
        date,
        timezone,
        sequence,
        catalog_revision,
        digest,
        nonce,
        size,
    ))
    .into_bytes()
}

fn object_aad(context: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(BACKUP_OBJECT_AAD_DOMAIN.len() + context.len());
    aad.extend_from_slice(BACKUP_OBJECT_AAD_DOMAIN);
    aad.extend_from_slice(context);
    aad
}

fn validate_binding_for_collection(
    catalog: &BackupCatalog,
    material: &CollectionKeyMaterial,
    binding: &BackupAuthorization,
) -> Result<(), BackupV2Error> {
    binding.validate().map_err(|error| {
        BackupV2Error::InvalidPayload(format!("collection binding is invalid: {error}"))
    })?;
    if binding.operation != BackupAuthorizationOperation::CollectionBinding {
        return Err(BackupV2Error::InvalidPayload(
            "bound identity snapshots require a collection_binding authorization".into(),
        ));
    }
    let writer_authority = material.writer_authority();
    if binding.backup_set_id != catalog.backup_set_id
        || binding.backup_set_id != material.backup_set_id()
    {
        return Err(BackupV2Error::InvalidPayload(
            "collection binding backup_set_id does not match the collection".into(),
        ));
    }
    if binding.person_id.as_ref() != Some(&catalog.person_id) {
        return Err(BackupV2Error::InvalidPayload(
            "collection binding person_id does not match the catalog".into(),
        ));
    }
    if binding.owner_authority.as_deref() != Some(catalog.owner_authority.as_str())
        || binding.owner_authority.as_deref() != Some(writer_authority.as_str())
    {
        return Err(BackupV2Error::InvalidPayload(
            "collection binding owner_authority is not the catalog collection writer authority"
                .into(),
        ));
    }
    if binding.backup_access_authority.as_deref() != Some(catalog.backup_access_authority.as_str())
    {
        return Err(BackupV2Error::InvalidPayload(
            "collection binding backup_access_authority does not match the catalog".into(),
        ));
    }
    if binding.recovery_authority.as_deref() != Some(catalog.recovery_authority.as_str()) {
        return Err(BackupV2Error::InvalidPayload(
            "collection binding recovery_authority does not match the catalog".into(),
        ));
    }
    if binding.catalog_salt.as_deref() != Some(catalog.catalog_salt.as_str()) {
        return Err(BackupV2Error::InvalidPayload(
            "collection binding catalog_salt does not match the catalog".into(),
        ));
    }
    if binding.catalog_created_at.as_deref() != Some(catalog.created_at.as_str()) {
        return Err(BackupV2Error::InvalidPayload(
            "collection binding catalog_created_at does not match the catalog".into(),
        ));
    }
    let salt_text = binding.catalog_salt.as_deref().ok_or_else(|| {
        BackupV2Error::InvalidPayload("collection binding catalog_salt is missing".into())
    })?;
    let salt_bytes = canonical_base64url_decode(salt_text).map_err(|_| {
        BackupV2Error::InvalidPayload("collection binding catalog_salt is not canonical".into())
    })?;
    let salt = <[u8; CATALOG_SALT_BYTES]>::try_from(salt_bytes.as_slice()).map_err(|_| {
        BackupV2Error::InvalidPayload(
            "collection binding catalog_salt must decode to 16 bytes".into(),
        )
    })?;
    let initial = BackupCatalog::build(
        material,
        salt,
        catalog.person_id.clone(),
        catalog.owner_authority.clone(),
        catalog.recovery_authority.clone(),
        catalog.created_at.clone(),
    )?;
    let initial_digest = initial.catalog_digest()?;
    if binding.initial_catalog_digest.as_deref() != Some(initial_digest.as_str()) {
        return Err(BackupV2Error::InvalidPayload(
            "collection binding initial_catalog_digest does not match the initial catalog".into(),
        ));
    }
    Ok(())
}

fn derive_object_key(
    root_key: &[u8; BACKUP_V2_KEY_LEN],
    context: &[u8],
) -> Result<Zeroizing<[u8; 32]>, BackupV2Error> {
    let mut info = Vec::with_capacity(BACKUP_OBJECT_KEY_INFO.len() + context.len());
    info.extend_from_slice(BACKUP_OBJECT_KEY_INFO);
    info.extend_from_slice(context);
    let hkdf = Hkdf::<Sha256>::new(None, &root_key[..]);
    let mut key = Zeroizing::new([0u8; BACKUP_V2_KEY_LEN]);
    hkdf.expand(&info, &mut key[..])
        .map_err(|_| BackupV2Error::Crypto("HKDF-SHA256 expand failed".into()))?;
    Ok(key)
}

fn encrypt_aead(
    key: &[u8; BACKUP_V2_KEY_LEN],
    nonce: &[u8; BACKUP_V2_NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, BackupV2Error> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| BackupV2Error::Crypto("XChaCha20-Poly1305 encryption failed".into()))
}

fn decrypt_aead(
    key: &[u8; BACKUP_V2_KEY_LEN],
    nonce: &[u8; BACKUP_V2_NONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, BackupV2Error> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| BackupV2Error::DecryptionFailed)
}

fn decode_nonce(
    value: &str,
    invalid: fn(String) -> BackupV2Error,
) -> Result<[u8; BACKUP_V2_NONCE_LEN], BackupV2Error> {
    let bytes = canonical_base64url_decode(value)
        .map_err(|error| invalid(format!("invalid nonce: {error}")))?;
    if bytes.len() != BACKUP_V2_NONCE_LEN {
        return Err(invalid(format!(
            "nonce must decode to {BACKUP_V2_NONCE_LEN} bytes"
        )));
    }
    let mut nonce = [0u8; BACKUP_V2_NONCE_LEN];
    nonce.copy_from_slice(&bytes);
    Ok(nonce)
}

fn decode_ciphertext(
    value: &str,
    invalid: fn(String) -> BackupV2Error,
) -> Result<Vec<u8>, BackupV2Error> {
    canonical_base64url_decode(value)
        .map_err(|error| invalid(format!("invalid ciphertext: {error}")))
}

fn validate_signature_hex(value: &str) -> bool {
    value.len() == 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl BackupCatalog {
    /// Builds a new empty revision-1 catalog for the collection identified by `material`.
    ///
    /// The backup-set id and access authority are copied from `material` and verified to be stored
    /// unchanged. `catalog_salt` must be the 16-byte catalog salt that was used to derive
    /// `material`. Owner, recovery and access authorities must be valid Ed25519 did:keys and
    /// pairwise distinct. The catalog stores no KDF parameters and no secret material.
    pub fn build(
        material: &CollectionKeyMaterial,
        catalog_salt: [u8; CATALOG_SALT_BYTES],
        person_id: PersonId,
        owner_authority: impl Into<String>,
        recovery_authority: impl Into<String>,
        created_at: impl Into<String>,
    ) -> Result<Self, BackupV2Error> {
        let owner_authority = owner_authority.into();
        let recovery_authority = recovery_authority.into();
        let created_at = created_at.into();
        validate_created_at("created_at", &created_at).map_err(invalid_catalog)?;
        let catalog = Self {
            profile: PERSON_BACKUP_CATALOG_PROFILE.into(),
            backup_set_id: material.backup_set_id().to_owned(),
            person_id,
            catalog_revision: 1,
            created_at: created_at.clone(),
            updated_at: created_at,
            identity: Vec::new(),
            identity_latest: BTreeMap::new(),
            private_blocks: Vec::new(),
            owner_authority,
            recovery_authority,
            backup_access_authority: material.access_authority().to_owned(),
            catalog_salt: base64url_encode(&catalog_salt),
            previous_catalog_digest: None,
            owner_signature: None,
        };
        catalog.validate_structure()?;
        catalog.verify_material_identity(material)?;
        Ok(catalog)
    }

    fn verify_material_identity(
        &self,
        material: &CollectionKeyMaterial,
    ) -> Result<(), BackupV2Error> {
        if material.backup_set_id() != self.backup_set_id {
            return Err(BackupV2Error::MaterialMismatch(
                "material backup_set_id does not match the catalog".into(),
            ));
        }
        if material.access_authority() != self.backup_access_authority {
            return Err(BackupV2Error::MaterialMismatch(
                "material access authority does not match the catalog".into(),
            ));
        }
        Ok(())
    }

    /// Next revision an appended object must use.
    pub fn next_catalog_revision(&self) -> Result<u64, BackupV2Error> {
        self.catalog_revision
            .checked_add(1)
            .ok_or_else(|| invalid_catalog("catalog_revision overflow"))
    }

    /// Validates catalog structure, references and `identity_latest` consistency.
    pub fn validate_structure(&self) -> Result<(), BackupV2Error> {
        if self.profile != PERSON_BACKUP_CATALOG_PROFILE {
            return Err(invalid_catalog(format!(
                "unsupported catalog profile: {}",
                self.profile
            )));
        }
        validate_backup_set_id(&self.backup_set_id).map_err(invalid_catalog)?;
        self.person_id
            .validate()
            .map_err(|e| invalid_catalog(e.to_string()))?;
        if self.catalog_revision == 0 {
            return Err(invalid_catalog(
                "catalog_revision must be greater than zero",
            ));
        }
        validate_created_at("created_at", &self.created_at).map_err(invalid_catalog)?;
        validate_created_at("updated_at", &self.updated_at).map_err(invalid_catalog)?;
        validate_did_key("owner_authority", &self.owner_authority).map_err(invalid_catalog)?;
        validate_did_key("recovery_authority", &self.recovery_authority)
            .map_err(invalid_catalog)?;
        if self.recovery_authority == self.owner_authority {
            return Err(invalid_catalog(
                "recovery_authority must differ from owner_authority",
            ));
        }
        validate_did_key("backup_access_authority", &self.backup_access_authority)
            .map_err(invalid_catalog)?;
        if self.backup_access_authority == self.owner_authority {
            return Err(invalid_catalog(
                "backup_access_authority must differ from owner_authority",
            ));
        }
        if self.backup_access_authority == self.recovery_authority {
            return Err(invalid_catalog(
                "backup_access_authority must differ from recovery_authority",
            ));
        }
        validate_catalog_salt(&self.catalog_salt).map_err(invalid_catalog)?;
        if let Some(previous_catalog_digest) = &self.previous_catalog_digest {
            validate_digest("previous_catalog_digest", previous_catalog_digest)
                .map_err(invalid_catalog)?;
        }
        if (self.catalog_revision == 1) != self.previous_catalog_digest.is_none() {
            return Err(invalid_catalog(
                "previous_catalog_digest must be present exactly for catalog revisions above 1",
            ));
        }
        if let Some(signature) = &self.owner_signature
            && !validate_signature_hex(signature)
        {
            return Err(BackupV2Error::CatalogSignature(
                "owner_signature must be 128 lowercase hex characters".into(),
            ));
        }

        let mut hosts = BTreeSet::new();
        let mut per_host: BTreeMap<String, BTreeMap<u64, &IdentitySnapshotRef>> = BTreeMap::new();
        for entry in &self.identity {
            validate_did_key("identity.host_id", &entry.host_id).map_err(invalid_catalog)?;
            if entry.identity_version == 0 {
                return Err(invalid_catalog(
                    "identity_version must be greater than zero",
                ));
            }
            if entry
                .parent_version
                .is_some_and(|parent| parent >= entry.identity_version)
            {
                return Err(invalid_catalog(
                    "parent_version must be lower than identity_version",
                ));
            }
            validate_created_at("identity.created_at", &entry.created_at)
                .map_err(invalid_catalog)?;
            validate_digest("identity.digest", &entry.digest).map_err(invalid_catalog)?;
            if entry.size == 0 {
                return Err(invalid_catalog("identity.size must be greater than zero"));
            }
            if entry.catalog_revision == 0 || entry.catalog_revision > self.catalog_revision {
                return Err(invalid_catalog(
                    "identity.catalog_revision must be in 1..=catalog_revision",
                ));
            }
            if entry.snapshot_ref
                != identity_snapshot_ref(
                    &self.backup_set_id,
                    &entry.host_id,
                    entry.identity_version,
                )
            {
                return Err(invalid_catalog("identity.snapshot_ref is not canonical"));
            }
            hosts.insert(entry.host_id.clone());
            if per_host
                .entry(entry.host_id.clone())
                .or_default()
                .insert(entry.identity_version, entry)
                .is_some()
            {
                return Err(invalid_catalog("duplicate identity host/version reference"));
            }
        }
        for (host_id, versions) in &per_host {
            let latest = versions.keys().next_back().copied().unwrap_or(0);
            if self.identity_latest.get(host_id) != Some(&latest) {
                return Err(invalid_catalog(
                    "identity_latest must exactly name the latest published identity version per host",
                ));
            }
            for (version, entry) in versions {
                if *version == 1 {
                    if entry.parent_version.is_some() {
                        return Err(invalid_catalog(
                            "identity version 1 must not have a parent_version",
                        ));
                    }
                } else if entry.parent_version != Some(*version - 1)
                    || !versions.contains_key(&(*version - 1))
                {
                    return Err(invalid_catalog(
                        "identity versions must form an unbroken parent_version chain from 1",
                    ));
                }
            }
        }
        if self.identity_latest.len() != hosts.len() {
            return Err(invalid_catalog(
                "identity_latest must contain exactly the hosts present in identity",
            ));
        }

        let mut block_keys = BTreeSet::new();
        let mut timezone_for_date: BTreeMap<&str, &str> = BTreeMap::new();
        for entry in &self.private_blocks {
            validate_positive_date(&entry.date).map_err(invalid_catalog)?;
            validate_text("private.timezone", &entry.timezone).map_err(invalid_catalog)?;
            if entry.sequence == 0 {
                return Err(invalid_catalog(
                    "private sequence must be greater than zero",
                ));
            }
            if entry.block_id != private_data_block_id(&entry.date, entry.sequence) {
                return Err(invalid_catalog("private.block_id is not canonical"));
            }
            if entry.block_ref
                != private_data_block_ref(&self.backup_set_id, &entry.date, entry.sequence)
            {
                return Err(invalid_catalog("private.block_ref is not canonical"));
            }
            validate_created_at("private.created_at", &entry.created_at)
                .map_err(invalid_catalog)?;
            validate_digest("private.digest", &entry.digest).map_err(invalid_catalog)?;
            if entry.size == 0 {
                return Err(invalid_catalog("private.size must be greater than zero"));
            }
            if entry.catalog_revision == 0 || entry.catalog_revision > self.catalog_revision {
                return Err(invalid_catalog(
                    "private.catalog_revision must be in 1..=catalog_revision",
                ));
            }
            if !block_keys.insert((entry.date.as_str(), entry.sequence)) {
                return Err(invalid_catalog("duplicate private date/sequence reference"));
            }
            if let Some(existing_timezone) =
                timezone_for_date.insert(entry.date.as_str(), entry.timezone.as_str())
                && existing_timezone != entry.timezone
            {
                return Err(invalid_catalog(
                    "all private blocks for one date must use the same timezone",
                ));
            }
        }
        Ok(())
    }

    fn unsigned_canonical_value(&self) -> Result<serde_json::Value, BackupV2Error> {
        let mut unsigned = self.clone();
        unsigned.owner_signature = None;
        serde_json::to_value(&unsigned)
            .map_err(|error| BackupV2Error::Serialization(error.to_string()))
    }

    /// Canonical unsigned catalog digest: `blake2b:` + BLAKE2b-256(canonical_json(catalog
    /// without owner_signature)).
    pub fn catalog_digest(&self) -> Result<String, BackupV2Error> {
        let value = self.unsigned_canonical_value()?;
        Ok(content_digest(canonical_json(&value).as_bytes()))
    }

    /// Exact UTF-8 bytes signed by the catalog authority (all lines LF-terminated):
    /// `aimail.person-backup.catalog-signature\n{backup_set_id}\n{catalog_revision}\n{catalog_digest}\n{owner_authority}\n`.
    pub fn owner_signing_input(&self) -> Result<Vec<u8>, BackupV2Error> {
        self.validate_structure()?;
        let digest = self.catalog_digest()?;
        let mut input = Vec::new();
        input.extend_from_slice(BACKUP_CATALOG_SIGNATURE_DOMAIN);
        input.extend_from_slice(self.backup_set_id.as_bytes());
        input.push(b'\n');
        input.extend_from_slice(self.catalog_revision.to_string().as_bytes());
        input.push(b'\n');
        input.extend_from_slice(digest.as_bytes());
        input.push(b'\n');
        input.extend_from_slice(self.owner_authority.as_bytes());
        input.push(b'\n');
        Ok(input)
    }

    /// Seals this catalog by attaching and immediately verifying an owner signature.
    pub fn seal(&mut self, authority: &str, signature: &[u8]) -> Result<(), BackupV2Error> {
        let is_owner = authority == self.owner_authority;
        let is_recovery = authority == self.recovery_authority;
        if !is_owner && !is_recovery {
            return Err(BackupV2Error::CatalogSignature(
                "catalog signature authority must equal owner_authority or recovery_authority"
                    .into(),
            ));
        }
        if signature.len() != 64 {
            return Err(BackupV2Error::CatalogSignature(
                "catalog signature must be 64 Ed25519 bytes".into(),
            ));
        }
        self.validate_structure()?;
        self.owner_signature = Some(hex::encode(signature));
        if is_owner {
            self.verify_owner_signature()
        } else {
            self.verify_owner_signature_with(authority)
        }
    }

    /// Verifies the catalog signature against the pinned owner authority only.
    pub fn verify_owner_signature(&self) -> Result<(), BackupV2Error> {
        self.verify_owner_signature_with(&self.owner_authority)
    }

    /// Verifies the catalog signature against a supplied authority did:key.
    pub fn verify_owner_signature_with(&self, authority: &str) -> Result<(), BackupV2Error> {
        let signature = self
            .owner_signature
            .as_deref()
            .ok_or_else(|| BackupV2Error::CatalogSignature("owner_signature is missing".into()))?;
        if !validate_signature_hex(signature) {
            return Err(BackupV2Error::CatalogSignature(
                "owner_signature must be 128 lowercase hex characters".into(),
            ));
        }
        let public = decode_did_key_pubkey(authority).map_err(|error| {
            BackupV2Error::CatalogSignature(format!("invalid catalog signature authority: {error}"))
        })?;
        let signature_bytes = hex::decode(signature)
            .map_err(|_| BackupV2Error::CatalogSignature("owner_signature is not hex".into()))?;
        let input = self.owner_signing_input()?;
        if !ed25519::verify(&public, &input, &signature_bytes) {
            return Err(BackupV2Error::CatalogSignature(
                "signature does not verify over the catalog signing input".into(),
            ));
        }
        Ok(())
    }

    /// Verifies the catalog using the pinned owner or registered recovery authority.
    pub fn verify_owner_or_recovery_signature(&self) -> Result<(), BackupV2Error> {
        match self.verify_owner_signature() {
            Ok(()) => Ok(()),
            Err(owner_error) => {
                if self
                    .verify_owner_signature_with(&self.recovery_authority)
                    .is_ok()
                {
                    return Ok(());
                }
                Err(owner_error)
            }
        }
    }

    /// Parses and verifies a catalog JSON document: structure plus owner/recovery signature.
    pub fn open(bytes: &[u8]) -> Result<Self, BackupV2Error> {
        let catalog: Self = serde_json::from_slice(bytes)
            .map_err(|error| invalid_catalog(format!("catalog JSON: {error}")))?;
        catalog.validate_structure()?;
        catalog.verify_owner_or_recovery_signature()?;
        Ok(catalog)
    }

    /// Lookups an exact identity reference.
    pub fn identity_ref(
        &self,
        host_id: &str,
        identity_version: u64,
    ) -> Option<&IdentitySnapshotRef> {
        self.identity
            .iter()
            .find(|entry| entry.host_id == host_id && entry.identity_version == identity_version)
    }

    /// Lookups the latest identity reference for a host.
    pub fn latest_identity_ref(&self, host_id: &str) -> Option<&IdentitySnapshotRef> {
        self.identity_latest
            .get(host_id)
            .and_then(|version| self.identity_ref(host_id, *version))
    }

    /// Lookups an exact private block reference (date + sequence).
    pub fn private_block_ref(&self, date: &str, sequence: u64) -> Option<&PrivateDataBlockRef> {
        self.private_blocks
            .iter()
            .find(|entry| entry.date == date && entry.sequence == sequence)
    }

    /// Appends one immutable identity snapshot as the next catalog revision and returns the new
    /// unsigned catalog. The previous catalog must carry a valid owner/recovery signature.
    pub fn append_identity_snapshot(
        &self,
        snapshot: &IdentitySnapshot,
    ) -> Result<Self, BackupV2Error> {
        snapshot.validate_structure()?;
        self.validate_structure()?;
        self.verify_owner_or_recovery_signature()?;
        if snapshot.catalog_revision != self.next_catalog_revision()? {
            return Err(invalid_catalog(
                "snapshot catalog_revision must equal current catalog_revision + 1",
            ));
        }
        if snapshot.backup_set_id != self.backup_set_id || snapshot.person_id != self.person_id {
            return Err(invalid_catalog(
                "snapshot backup_set_id/person_id does not match catalog",
            ));
        }
        let existing_latest = self
            .identity_latest
            .get(&snapshot.host_id)
            .copied()
            .unwrap_or(0);
        if snapshot.identity_version != existing_latest + 1 {
            return Err(invalid_catalog(
                "identity_version must equal the host's current latest + 1",
            ));
        }
        if snapshot.parent_version
            != if existing_latest == 0 {
                None
            } else {
                Some(existing_latest)
            }
        {
            return Err(invalid_catalog(
                "snapshot parent_version must follow the host's current latest",
            ));
        }
        let mut next = self.clone();
        let previous_digest = self.catalog_digest()?;
        next.catalog_revision = snapshot.catalog_revision;
        next.updated_at = snapshot.created_at.clone();
        next.previous_catalog_digest = Some(previous_digest);
        next.owner_signature = None;
        next.identity.push(IdentitySnapshotRef {
            host_id: snapshot.host_id.clone(),
            identity_version: snapshot.identity_version,
            parent_version: snapshot.parent_version,
            created_at: snapshot.created_at.clone(),
            snapshot_ref: snapshot.object_ref(),
            digest: snapshot.digest.clone(),
            size: snapshot.size,
            catalog_revision: snapshot.catalog_revision,
        });
        next.identity_latest
            .insert(snapshot.host_id.clone(), snapshot.identity_version);
        next.validate_structure()?;
        Ok(next)
    }

    /// Appends one immutable private data block as the next catalog revision and returns the new
    /// unsigned catalog. The previous catalog must carry a valid owner/recovery signature.
    pub fn append_private_block(&self, block: &PrivateDataBlock) -> Result<Self, BackupV2Error> {
        block.validate_structure()?;
        self.validate_structure()?;
        self.verify_owner_or_recovery_signature()?;
        if block.catalog_revision != self.next_catalog_revision()? {
            return Err(invalid_catalog(
                "private block catalog_revision must equal current catalog_revision + 1",
            ));
        }
        if block.backup_set_id != self.backup_set_id || block.person_id != self.person_id {
            return Err(invalid_catalog(
                "private block backup_set_id/person_id does not match catalog",
            ));
        }
        let max_sequence = self
            .private_blocks
            .iter()
            .filter(|entry| entry.date == block.date)
            .map(|entry| entry.sequence)
            .max()
            .unwrap_or(0);
        if block.sequence <= max_sequence {
            return Err(invalid_catalog(
                "private block sequence must increase monotonically for its date",
            ));
        }
        if let Some(existing) = self
            .private_blocks
            .iter()
            .find(|entry| entry.date == block.date && entry.timezone != block.timezone)
        {
            return Err(invalid_catalog(format!(
                "private block timezone {0} does not match existing date timezone {1}",
                block.timezone, existing.timezone
            )));
        }
        let mut next = self.clone();
        let previous_digest = self.catalog_digest()?;
        next.catalog_revision = block.catalog_revision;
        next.updated_at = block.created_at.clone();
        next.previous_catalog_digest = Some(previous_digest);
        next.owner_signature = None;
        next.private_blocks.push(PrivateDataBlockRef {
            block_id: block.block_id(),
            date: block.date.clone(),
            timezone: block.timezone.clone(),
            sequence: block.sequence,
            created_at: block.created_at.clone(),
            block_ref: block.object_ref(),
            digest: block.digest.clone(),
            size: block.size,
            catalog_revision: block.catalog_revision,
        });
        next.validate_structure()?;
        Ok(next)
    }

    /// Seals a legacy store-snapshot identity at `catalog_revision + 1` for a legacy catalog.
    ///
    /// Refused for writer-bound collections; new bound flows must use
    /// [`BackupCatalog::seal_identity_payload_v2_with_binding`].
    pub fn seal_identity_snapshot(
        &self,
        material: &CollectionKeyMaterial,
        host_id: impl Into<String>,
        identity_version: u64,
        parent_version: Option<u64>,
        created_at: impl Into<String>,
        snapshot: BackupStoreSnapshot,
    ) -> Result<IdentitySnapshot, BackupV2Error> {
        IdentitySnapshot::seal(
            self,
            material,
            host_id,
            identity_version,
            parent_version,
            created_at,
            snapshot,
        )
    }

    /// Seals a v2 identity payload at `catalog_revision + 1` using the bound collection's
    /// writer authority and the existing identity envelope/AAD schedule.
    pub fn seal_identity_payload_v2(
        &self,
        material: &CollectionKeyMaterial,
        payload: &IdentityPayloadV2,
    ) -> Result<IdentitySnapshot, BackupV2Error> {
        IdentitySnapshot::seal_v2(self, material, payload)
    }

    /// Seals a v2 identity payload after validating the signed collection binding authority
    /// generation. New bound Profile/backup flows MUST use this binding-aware method.
    pub fn seal_identity_payload_v2_with_binding(
        &self,
        material: &CollectionKeyMaterial,
        binding: &BackupAuthorization,
        payload: &IdentityPayloadV2,
    ) -> Result<IdentitySnapshot, BackupV2Error> {
        IdentitySnapshot::seal_v2_with_binding(self, material, binding, payload)
    }

    /// Seals a new private data block at `catalog_revision + 1` for this catalog.
    pub fn seal_private_block(
        &self,
        material: &CollectionKeyMaterial,
        date: impl Into<String>,
        timezone: impl Into<String>,
        sequence: u64,
        created_at: impl Into<String>,
        data: serde_json::Value,
    ) -> Result<PrivateDataBlock, BackupV2Error> {
        PrivateDataBlock::seal(self, material, date, timezone, sequence, created_at, data)
    }
}

/// Plaintext payload of an identity snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitySnapshotPayload {
    /// Always [`PERSON_BACKUP_IDENTITY_SNAPSHOT_PROFILE`].
    pub profile: String,
    /// Collection id.
    pub backup_set_id: String,
    /// Person id.
    pub person_id: PersonId,
    /// Host id.
    pub host_id: String,
    /// Identity version.
    pub identity_version: u64,
    /// Parent identity version.
    pub parent_version: Option<u64>,
    /// Creation time.
    pub created_at: String,
    /// Complete did-sdk store snapshot.
    pub snapshot: BackupStoreSnapshot,
}

impl IdentitySnapshotPayload {
    /// Validates payload profile, identities and snapshot.
    pub fn validate(&self) -> Result<(), BackupV2Error> {
        if self.profile != PERSON_BACKUP_IDENTITY_SNAPSHOT_PROFILE {
            return Err(BackupV2Error::InvalidPayload(format!(
                "unsupported identity snapshot profile: {}",
                self.profile
            )));
        }
        validate_backup_set_id(&self.backup_set_id).map_err(BackupV2Error::InvalidPayload)?;
        self.person_id
            .validate()
            .map_err(|error| BackupV2Error::InvalidPayload(error.to_string()))?;
        validate_did_key("host_id", &self.host_id).map_err(BackupV2Error::InvalidPayload)?;
        if self.identity_version == 0 {
            return Err(BackupV2Error::InvalidPayload(
                "identity_version must be greater than zero".into(),
            ));
        }
        if self
            .parent_version
            .is_some_and(|parent| parent >= self.identity_version)
        {
            return Err(BackupV2Error::InvalidPayload(
                "parent_version must be lower than identity_version".into(),
            ));
        }
        validate_created_at("created_at", &self.created_at)
            .map_err(BackupV2Error::InvalidPayload)?;
        self.snapshot
            .validate()
            .map_err(|error| BackupV2Error::InvalidPayload(error.to_string()))?;
        Ok(())
    }
}

fn deserialize_present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// 32-byte Ed25519 seed of the current Person recovery authority carried by identity payload v2.
///
/// The seed is held in zeroizing memory and is intentionally not `Clone`. It exposes no raw-byte
/// accessor and no standalone `Serialize`/`Deserialize` implementation. It may be moved into a
/// recovery import seed/context or moved into [`IdentityPayloadV2`], whose private wire
/// serialization is the only encoded representation. `Debug` is redacted.
///
/// ```compile_fail
/// use did_sdk::backup_v2::RecoveryAuthoritySeed;
/// fn require_clone<T: Clone>() {}
/// fn duplicate() {
///     require_clone::<RecoveryAuthoritySeed>();
/// }
/// ```
///
/// ```compile_fail
/// use did_sdk::backup_v2::RecoveryAuthoritySeed;
/// fn copy(seed: RecoveryAuthoritySeed) {
///     let _ = seed.copy_for_recovery();
/// }
/// ```
///
/// ```compile_fail
/// use did_sdk::backup_v2::RecoveryAuthoritySeed;
/// fn standalone_serialize(seed: RecoveryAuthoritySeed) {
///     let _ = serde_json::to_string(&seed);
/// }
/// ```
///
/// ```compile_fail
/// use did_sdk::backup_v2::RecoveryAuthoritySeed;
/// fn standalone_deserialize() {
///     let _ = serde_json::from_str::<RecoveryAuthoritySeed>("\"AAAA\"");
/// }
/// ```
///
/// ```compile_fail
/// use did_sdk::backup_v2::RecoveryAuthoritySeed;
/// fn raw_constructor() {
///     let _ = RecoveryAuthoritySeed::from_seed_bytes([0u8; 32]);
/// }
/// ```
pub struct RecoveryAuthoritySeed {
    bytes: Option<Zeroizing<[u8; 32]>>,
    #[cfg(test)]
    zeroized: Arc<AtomicBool>,
}

impl RecoveryAuthoritySeed {
    /// Wraps the current recovery authority's 32-byte Ed25519 seed for internal receipt from the
    /// Profile vault or identity payload.
    #[must_use]
    pub(crate) fn from_seed_bytes(seed: [u8; 32]) -> Self {
        Self::from_zeroizing(Zeroizing::new(seed))
    }

    fn from_zeroizing(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self {
            bytes: Some(bytes),
            #[cfg(test)]
            zeroized: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Consumes the seed into a zeroizing import allocation without copying it.
    pub(crate) fn into_recovery_bytes(mut self) -> Zeroizing<[u8; 32]> {
        match self.bytes.take() {
            Some(bytes) => bytes,
            None => unreachable!("RecoveryAuthoritySeed must still own its seed bytes"),
        }
    }

    /// Public Ed25519 `did:key` derived from this seed.
    #[must_use]
    pub fn recovery_authority_did_key(&self) -> String {
        crate::crypto::encode_did_key(&crate::crypto::ed25519::public_key_from_seed(self.bytes()))
    }

    fn bytes(&self) -> &[u8; 32] {
        match self.bytes.as_deref() {
            Some(bytes) => bytes,
            None => unreachable!("RecoveryAuthoritySeed must still own its seed bytes"),
        }
    }

    #[cfg(test)]
    pub(crate) fn zeroization_probe(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.zeroized)
    }
}

impl Drop for RecoveryAuthoritySeed {
    fn drop(&mut self) {
        if let Some(mut bytes) = self.bytes.take() {
            bytes.zeroize();
            #[cfg(test)]
            self.zeroized.store(true, Ordering::SeqCst);
        }
    }
}

impl PartialEq for RecoveryAuthoritySeed {
    fn eq(&self, other: &Self) -> bool {
        self.bytes() == other.bytes()
    }
}

impl Eq for RecoveryAuthoritySeed {}

impl fmt::Debug for RecoveryAuthoritySeed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RecoveryAuthoritySeed(<redacted>)")
    }
}

fn encode_recovery_authority_seed(seed: &RecoveryAuthoritySeed) -> Zeroizing<String> {
    Zeroizing::new(base64url_encode(&seed.bytes()[..]))
}

fn decode_recovery_authority_seed(value: &str) -> Result<RecoveryAuthoritySeed, String> {
    let bytes =
        Zeroizing::new(canonical_base64url_decode(value).map_err(|error| error.to_string())?);
    if bytes.len() != 32 {
        return Err("recovery_authority_seed must decode to exactly 32 bytes".into());
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&bytes);
    Ok(RecoveryAuthoritySeed::from_zeroizing(seed))
}

struct PrivateRecoverySeedRef<'a>(&'a RecoveryAuthoritySeed);

impl Serialize for PrivateRecoverySeedRef<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let encoded = encode_recovery_authority_seed(self.0);
        serializer.serialize_str(encoded.as_str())
    }
}

struct PrivateRecoverySeed(RecoveryAuthoritySeed);

impl<'de> Deserialize<'de> for PrivateRecoverySeed {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Zeroizing::new(String::deserialize(deserializer)?);
        decode_recovery_authority_seed(value.as_str())
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

/// Exact allowlisted plaintext payload of a v2 identity snapshot (`08` §6.1).
///
/// The closed object contains only the public PersonControlState, the envelope/binding fields
/// and the current recovery authority's seed. It never carries HostSeed, HostKey material,
/// HostState, Person authority A material, K_unlock, addresses, Provider/Service credentials or
/// mail/Profile data.
///
/// This payload is intentionally not `Clone`; the seed it owns cannot be duplicated. Its
/// `Serialize`/`Deserialize` implementations exist for the encrypted identity-payload wire only
/// and serialize the seed through a private field wrapper.
///
/// ```compile_fail
/// use did_sdk::backup_v2::IdentityPayloadV2;
/// fn require_clone<T: Clone>() {}
/// fn duplicate() {
///     require_clone::<IdentityPayloadV2>();
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct IdentityPayloadV2 {
    /// Always [`PERSON_BACKUP_IDENTITY_PAYLOAD_V2_PROFILE`].
    pub profile: String,
    /// Collection handle.
    pub backup_set_id: String,
    /// Person identifier.
    pub person_id: PersonId,
    /// Bound Host identifier.
    pub host_id: String,
    /// Positive identity version.
    pub identity_version: u64,
    /// Prior latest version; omitted for version 1 and present for later versions.
    pub parent_version: Option<u64>,
    /// Snapshot creation time (RFC3339).
    pub created_at: String,
    /// Complete public PersonControlState at export time.
    pub person_control_state: PersonControlState,
    /// Current recovery authority Ed25519 seed.
    pub recovery_authority_seed: RecoveryAuthoritySeed,
}

#[derive(Serialize)]
struct IdentityPayloadV2WireRef<'a> {
    profile: &'a str,
    backup_set_id: &'a str,
    person_id: &'a PersonId,
    host_id: &'a str,
    identity_version: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_version: Option<u64>,
    created_at: &'a str,
    person_control_state: &'a PersonControlState,
    recovery_authority_seed: PrivateRecoverySeedRef<'a>,
}

impl Serialize for IdentityPayloadV2 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        IdentityPayloadV2WireRef {
            profile: &self.profile,
            backup_set_id: &self.backup_set_id,
            person_id: &self.person_id,
            host_id: &self.host_id,
            identity_version: self.identity_version,
            parent_version: self.parent_version,
            created_at: &self.created_at,
            person_control_state: &self.person_control_state,
            recovery_authority_seed: PrivateRecoverySeedRef(&self.recovery_authority_seed),
        }
        .serialize(serializer)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityPayloadV2Wire {
    profile: String,
    backup_set_id: String,
    person_id: PersonId,
    host_id: String,
    identity_version: u64,
    #[serde(default, deserialize_with = "deserialize_present")]
    parent_version: Option<u64>,
    created_at: String,
    person_control_state: PersonControlState,
    recovery_authority_seed: PrivateRecoverySeed,
}

impl<'de> Deserialize<'de> for IdentityPayloadV2 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = IdentityPayloadV2Wire::deserialize(deserializer)?;
        Ok(Self {
            profile: wire.profile,
            backup_set_id: wire.backup_set_id,
            person_id: wire.person_id,
            host_id: wire.host_id,
            identity_version: wire.identity_version,
            parent_version: wire.parent_version,
            created_at: wire.created_at,
            person_control_state: wire.person_control_state,
            recovery_authority_seed: wire.recovery_authority_seed.0,
        })
    }
}

fn canonical_identity_payload_v2_plaintext(
    payload: &IdentityPayloadV2,
) -> Result<Zeroizing<Vec<u8>>, BackupV2Error> {
    // Build canonical JSON in exact lexicographic key order without ever materialising the
    // recovery seed in a non-zeroizing `serde_json::Value` or `String`.
    let pcs = canonical_json(
        &serde_json::to_value(&payload.person_control_state)
            .map_err(|error| BackupV2Error::Serialization(error.to_string()))?,
    );
    let mut json = Zeroizing::new(String::new());
    json.push_str("{\"backup_set_id\":");
    json.push_str(
        &serde_json::to_string(&payload.backup_set_id)
            .map_err(|error| BackupV2Error::Serialization(error.to_string()))?,
    );
    json.push_str(",\"created_at\":");
    json.push_str(
        &serde_json::to_string(&payload.created_at)
            .map_err(|error| BackupV2Error::Serialization(error.to_string()))?,
    );
    json.push_str(",\"host_id\":");
    json.push_str(
        &serde_json::to_string(&payload.host_id)
            .map_err(|error| BackupV2Error::Serialization(error.to_string()))?,
    );
    json.push_str(",\"identity_version\":");
    json.push_str(&payload.identity_version.to_string());
    if let Some(parent_version) = payload.parent_version {
        json.push_str(",\"parent_version\":");
        json.push_str(&parent_version.to_string());
    }
    json.push_str(",\"person_control_state\":");
    json.push_str(&pcs);
    json.push_str(",\"person_id\":");
    json.push_str(
        &serde_json::to_string(payload.person_id.as_str())
            .map_err(|error| BackupV2Error::Serialization(error.to_string()))?,
    );
    json.push_str(",\"profile\":");
    json.push_str(
        &serde_json::to_string(&payload.profile)
            .map_err(|error| BackupV2Error::Serialization(error.to_string()))?,
    );
    json.push_str(",\"recovery_authority_seed\":\"");
    let seed = encode_recovery_authority_seed(&payload.recovery_authority_seed);
    json.push_str(seed.as_str());
    json.push_str("\"}");
    let bytes = std::mem::take(&mut *json).into_bytes();
    Ok(Zeroizing::new(bytes))
}

impl IdentityPayloadV2 {
    /// Validate the exact profile, allowlisted field relationships, PCS consistency and
    /// seed-to-recovery-authority derivation.
    pub fn validate(&self) -> Result<(), BackupV2Error> {
        if self.profile != PERSON_BACKUP_IDENTITY_PAYLOAD_V2_PROFILE {
            return Err(BackupV2Error::InvalidPayload(format!(
                "unsupported identity payload profile: {}",
                self.profile
            )));
        }
        validate_canonical_backup_set_id(&self.backup_set_id)
            .map_err(BackupV2Error::InvalidPayload)?;
        validate_exact_person_id(self.person_id.as_str()).map_err(BackupV2Error::InvalidPayload)?;
        validate_did_key("host_id", &self.host_id).map_err(BackupV2Error::InvalidPayload)?;
        if self.identity_version == 0 {
            return Err(BackupV2Error::InvalidPayload(
                "identity_version must be greater than zero".into(),
            ));
        }
        match self.parent_version {
            None if self.identity_version == 1 => {}
            None => {
                return Err(BackupV2Error::InvalidPayload(
                    "parent_version is required for identity versions above 1".into(),
                ));
            }
            Some(_) if self.identity_version == 1 => {
                return Err(BackupV2Error::InvalidPayload(
                    "parent_version must be omitted for identity version 1".into(),
                ));
            }
            Some(parent) if parent >= self.identity_version => {
                return Err(BackupV2Error::InvalidPayload(
                    "parent_version must be lower than identity_version".into(),
                ));
            }
            Some(_) => {}
        }
        validate_created_at("created_at", &self.created_at)
            .map_err(BackupV2Error::InvalidPayload)?;
        self.person_control_state
            .validate()
            .map_err(|error| BackupV2Error::InvalidPayload(error.to_string()))?;
        if self.person_control_state.person_id != self.person_id.as_str() {
            return Err(BackupV2Error::InvalidPayload(
                "person_control_state.person_id does not equal payload person_id".into(),
            ));
        }
        if self.person_control_state.active_host.host_id != self.host_id {
            return Err(BackupV2Error::InvalidPayload(
                "person_control_state.active_host.host_id does not equal payload host_id".into(),
            ));
        }
        if self.recovery_authority_seed.recovery_authority_did_key()
            != self.person_control_state.recovery_authority
        {
            return Err(BackupV2Error::InvalidPayload(
                "recovery_authority_seed does not derive the PCS recovery_authority".into(),
            ));
        }
        Ok(())
    }

    /// Validates this payload against one signed immutable `collection_binding` authorization.
    ///
    /// The binding signatures are verified and its Person/Host/HIA/Person-authority, PCS epoch
    /// and state digest, recovery authority and collection handle must equal this payload and
    /// its embedded PersonControlState. This is the authority-generation check required before
    /// exporting or using an identity payload under a bound collection. Chain-currentness of the
    /// binding and its authorities remain the Backup Service/App responsibility.
    pub fn validate_against_binding(
        &self,
        binding: &BackupAuthorization,
    ) -> Result<(), BackupV2Error> {
        self.validate()?;
        binding.validate().map_err(|error| {
            BackupV2Error::InvalidPayload(format!("collection binding is invalid: {error}"))
        })?;
        if binding.operation != BackupAuthorizationOperation::CollectionBinding {
            return Err(BackupV2Error::InvalidPayload(
                "identity payload must be validated against a collection_binding authorization"
                    .into(),
            ));
        }
        if binding.backup_set_id != self.backup_set_id {
            return Err(BackupV2Error::InvalidPayload(
                "identity payload backup_set_id does not match its collection binding".into(),
            ));
        }
        if binding.person_id.as_ref() != Some(&self.person_id) {
            return Err(BackupV2Error::InvalidPayload(
                "identity payload person_id does not match its collection binding".into(),
            ));
        }
        if binding.host_id.as_deref() != Some(self.host_id.as_str()) {
            return Err(BackupV2Error::InvalidPayload(
                "identity payload host_id does not match its collection binding".into(),
            ));
        }
        if binding.person_authority.as_deref()
            != Some(
                self.person_control_state
                    .active_host
                    .person_authority
                    .as_str(),
            )
        {
            return Err(BackupV2Error::InvalidPayload(
                "identity payload PCS person_authority does not match its collection binding"
                    .into(),
            ));
        }
        if binding.recovery_authority.as_deref()
            != Some(self.person_control_state.recovery_authority.as_str())
        {
            return Err(BackupV2Error::InvalidPayload(
                "identity payload PCS recovery_authority does not match its collection binding"
                    .into(),
            ));
        }
        if binding.host_key_binding_hash.as_deref()
            != Some(
                self.person_control_state
                    .active_host
                    .host_key_binding_hash
                    .as_str(),
            )
        {
            return Err(BackupV2Error::InvalidPayload(
                "identity payload PCS host_key_binding_hash does not match its collection binding"
                    .into(),
            ));
        }
        if binding.hia_id.as_deref() != Some(self.person_control_state.active_host.hia_id.as_str())
        {
            return Err(BackupV2Error::InvalidPayload(
                "identity payload PCS hia_id does not match its collection binding".into(),
            ));
        }
        if binding.pcs_epoch != Some(self.person_control_state.epoch) {
            return Err(BackupV2Error::InvalidPayload(
                "identity payload PCS epoch does not match its collection binding".into(),
            ));
        }
        if binding.pcs_state_digest.as_deref()
            != Some(self.person_control_state.state_digest.as_str())
        {
            return Err(BackupV2Error::InvalidPayload(
                "identity payload PCS state_digest does not match its collection binding".into(),
            ));
        }
        if let Some(active_backup_set_id) = &self.person_control_state.active_backup_set_id
            && active_backup_set_id != &binding.backup_set_id
        {
            return Err(BackupV2Error::InvalidPayload(
                "identity payload PCS active_backup_set_id does not match its collection binding"
                    .into(),
            ));
        }
        Ok(())
    }
}

/// Encrypted identity snapshot object for one (host_id, identity_version).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitySnapshot {
    /// Always [`PERSON_BACKUP_OBJECT_PROFILE`].
    pub profile: String,
    /// Collection id.
    pub backup_set_id: String,
    /// Person id.
    pub person_id: PersonId,
    /// Host id.
    pub host_id: String,
    /// Identity version.
    pub identity_version: u64,
    /// Parent identity version.
    pub parent_version: Option<u64>,
    /// Catalog revision this object is published at.
    pub catalog_revision: u64,
    /// Creation time.
    pub created_at: String,
    /// Digest of canonical payload plaintext.
    pub digest: String,
    /// Canonical payload length.
    pub size: u64,
    /// Canonical base64url XChaCha20-Poly1305 nonce.
    pub nonce: String,
    /// Canonical base64url ciphertext with tag.
    pub ciphertext: String,
}

impl IdentitySnapshot {
    /// Canonical object reference.
    pub fn object_ref(&self) -> String {
        identity_snapshot_ref(&self.backup_set_id, &self.host_id, self.identity_version)
    }

    /// Validates object structure and field shapes.
    pub fn validate_structure(&self) -> Result<(), BackupV2Error> {
        if self.profile != PERSON_BACKUP_OBJECT_PROFILE {
            return Err(invalid_snapshot(format!(
                "unsupported identity snapshot profile: {}",
                self.profile
            )));
        }
        validate_backup_set_id(&self.backup_set_id).map_err(invalid_snapshot)?;
        self.person_id
            .validate()
            .map_err(|error| invalid_snapshot(error.to_string()))?;
        validate_did_key("host_id", &self.host_id).map_err(invalid_snapshot)?;
        if self.identity_version == 0 {
            return Err(invalid_snapshot(
                "identity_version must be greater than zero",
            ));
        }
        if self
            .parent_version
            .is_some_and(|parent| parent >= self.identity_version)
        {
            return Err(invalid_snapshot(
                "parent_version must be lower than identity_version",
            ));
        }
        if self.catalog_revision == 0 {
            return Err(invalid_snapshot(
                "catalog_revision must be greater than zero",
            ));
        }
        validate_created_at("created_at", &self.created_at).map_err(invalid_snapshot)?;
        validate_digest("digest", &self.digest).map_err(invalid_snapshot)?;
        if self.size == 0 {
            return Err(invalid_snapshot("size must be greater than zero"));
        }
        decode_nonce(&self.nonce, invalid_snapshot)?;
        decode_ciphertext(&self.ciphertext, invalid_snapshot)?;
        Ok(())
    }

    /// Seals a legacy complete did-sdk store snapshot at the catalog's next revision.
    ///
    /// This is the legacy archive writer retained for pre-Profile data. It is deliberately
    /// refused for bound collections whose catalog owner is the collection writer authority;
    /// those collections must write [`IdentitySnapshot::seal_v2_with_binding`]. Existing old
    /// archives remain readable through [`IdentitySnapshot::open`].
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        catalog: &BackupCatalog,
        material: &CollectionKeyMaterial,
        host_id: impl Into<String>,
        identity_version: u64,
        parent_version: Option<u64>,
        created_at: impl Into<String>,
        snapshot: BackupStoreSnapshot,
    ) -> Result<Self, BackupV2Error> {
        catalog.validate_structure()?;
        catalog.verify_material_identity(material)?;
        if catalog.owner_authority == material.writer_authority() {
            return Err(BackupV2Error::LegacyIdentityProfile(
                "legacy identity-snapshot writes are forbidden on writer-bound collections; use seal_v2_with_binding"
                    .into(),
            ));
        }
        let host_id = host_id.into();
        let created_at = created_at.into();
        let catalog_revision = catalog.next_catalog_revision()?;
        let payload = IdentitySnapshotPayload {
            profile: PERSON_BACKUP_IDENTITY_SNAPSHOT_PROFILE.into(),
            backup_set_id: catalog.backup_set_id.clone(),
            person_id: catalog.person_id.clone(),
            host_id: host_id.clone(),
            identity_version,
            parent_version,
            created_at: created_at.clone(),
            snapshot,
        };
        payload.validate()?;
        let plaintext = Zeroizing::new(
            canonical_json(
                &serde_json::to_value(&payload)
                    .map_err(|error| BackupV2Error::Serialization(error.to_string()))?,
            )
            .into_bytes(),
        );
        let digest = content_digest(&plaintext[..]);
        let size = plaintext.len() as u64;
        let mut nonce_bytes = [0u8; BACKUP_V2_NONCE_LEN];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|error| BackupV2Error::Crypto(format!("v2 object nonce: {error}")))?;
        let nonce = base64url_encode(&nonce_bytes);
        let context = object_context_bytes(
            "identity_snapshot",
            &catalog.backup_set_id,
            &catalog.person_id,
            Some(&host_id),
            Some(identity_version),
            parent_version,
            None,
            None,
            None,
            catalog_revision,
            &digest,
            &nonce,
            size,
        );
        let aad = object_aad(&context);
        let key = derive_object_key(material.root_key(), &context)?;
        let ciphertext = encrypt_aead(&key, &nonce_bytes, &plaintext[..], &aad)?;
        let snapshot = Self {
            profile: PERSON_BACKUP_OBJECT_PROFILE.into(),
            backup_set_id: catalog.backup_set_id.clone(),
            person_id: catalog.person_id.clone(),
            host_id,
            identity_version,
            parent_version,
            catalog_revision,
            created_at,
            digest,
            size,
            nonce,
            ciphertext: base64url_encode(&ciphertext),
        };
        snapshot.validate_structure()?;
        Ok(snapshot)
    }

    /// Opens and authenticates a legacy identity snapshot against `catalog` and the collection
    /// key material.
    ///
    /// Requires a valid signed catalog, material whose backup-set id and access authority match the
    /// catalog, and an exact matching catalog reference (same host, version, digest, size,
    /// created_at, parent_version and catalog_revision). This method is the legacy archive read
    /// path: it accepts only `aimail.person-backup.identity-snapshot` plaintexts and remains
    /// available for old data. New bound flows must use [`IdentitySnapshot::open_v2_with_binding`].
    pub fn open(
        &self,
        material: &CollectionKeyMaterial,
        catalog: &BackupCatalog,
    ) -> Result<IdentitySnapshotPayload, BackupV2Error> {
        self.validate_structure()?;
        catalog.validate_structure()?;
        catalog.verify_owner_or_recovery_signature()?;
        catalog.verify_material_identity(material)?;
        if catalog.backup_set_id != self.backup_set_id || catalog.person_id != self.person_id {
            return Err(BackupV2Error::CatalogLookup(
                "snapshot backup_set_id/person_id does not match catalog".into(),
            ));
        }
        let entry = catalog
            .identity_ref(&self.host_id, self.identity_version)
            .ok_or_else(|| {
                BackupV2Error::CatalogLookup(
                    "no catalog identity reference for this host/version".into(),
                )
            })?;
        if entry.digest != self.digest
            || entry.size != self.size
            || entry.created_at != self.created_at
            || entry.parent_version != self.parent_version
            || entry.catalog_revision != self.catalog_revision
            || entry.snapshot_ref != self.object_ref()
        {
            return Err(BackupV2Error::CatalogLookup(
                "identity snapshot does not match its catalog reference".into(),
            ));
        }
        let context = self.aad_context()?;
        let aad = object_aad(&context);
        let key = derive_object_key(material.root_key(), &context)?;
        let nonce = decode_nonce(&self.nonce, invalid_snapshot)?;
        let ciphertext = decode_ciphertext(&self.ciphertext, invalid_snapshot)?;
        let plaintext = Zeroizing::new(decrypt_aead(&key, &nonce, &ciphertext, &aad)?);
        if content_digest(&plaintext[..]) != self.digest || plaintext.len() as u64 != self.size {
            return Err(BackupV2Error::DigestMismatch);
        }
        let payload: IdentitySnapshotPayload = serde_json::from_slice(&plaintext[..])
            .map_err(|error| BackupV2Error::InvalidPayload(error.to_string()))?;
        payload.validate()?;
        if payload.backup_set_id != self.backup_set_id
            || payload.person_id != self.person_id
            || payload.host_id != self.host_id
            || payload.identity_version != self.identity_version
            || payload.parent_version != self.parent_version
            || payload.created_at != self.created_at
        {
            return Err(BackupV2Error::InvalidPayload(
                "identity snapshot payload does not match its envelope".into(),
            ));
        }
        Ok(payload)
    }

    /// Seals an allowlisted v2 identity payload using the existing identity envelope, object
    /// key derivation and AAD schedule.
    ///
    /// This lower-level compatibility method checks the catalog/material writer binding but does
    /// not validate a signed `collection_binding` authorization. New bound App/backup flows MUST
    /// use [`IdentitySnapshot::seal_v2_with_binding`], which also enforces the payload's exact
    /// Person/Host/HIA/A/PCS/recovery authority generation.
    pub fn seal_v2(
        catalog: &BackupCatalog,
        material: &CollectionKeyMaterial,
        payload: &IdentityPayloadV2,
    ) -> Result<Self, BackupV2Error> {
        catalog.validate_structure()?;
        catalog.verify_owner_signature()?;
        catalog.verify_material_identity(material)?;
        if catalog.owner_authority != material.writer_authority() {
            return Err(BackupV2Error::MaterialMismatch(
                "catalog owner_authority is not the collection writer authority".into(),
            ));
        }
        payload.validate()?;
        if payload.backup_set_id != catalog.backup_set_id || payload.person_id != catalog.person_id
        {
            return Err(BackupV2Error::InvalidPayload(
                "identity payload v2 backup_set_id/person_id does not match the catalog".into(),
            ));
        }
        if payload.person_control_state.recovery_authority != catalog.recovery_authority {
            return Err(BackupV2Error::InvalidPayload(
                "identity payload v2 PCS recovery_authority does not match catalog recovery_authority"
                    .into(),
            ));
        }
        let catalog_revision = catalog.next_catalog_revision()?;
        let plaintext = canonical_identity_payload_v2_plaintext(payload)?;
        let digest = content_digest(&plaintext[..]);
        let size = plaintext.len() as u64;
        let mut nonce_bytes = [0u8; BACKUP_V2_NONCE_LEN];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|error| BackupV2Error::Crypto(format!("v2 object nonce: {error}")))?;
        let nonce = base64url_encode(&nonce_bytes);
        let context = object_context_bytes(
            "identity_snapshot",
            &catalog.backup_set_id,
            &catalog.person_id,
            Some(&payload.host_id),
            Some(payload.identity_version),
            payload.parent_version,
            None,
            None,
            None,
            catalog_revision,
            &digest,
            &nonce,
            size,
        );
        let aad = object_aad(&context);
        let key = derive_object_key(material.root_key(), &context)?;
        let ciphertext = encrypt_aead(&key, &nonce_bytes, &plaintext[..], &aad)?;
        let snapshot = Self {
            profile: PERSON_BACKUP_OBJECT_PROFILE.into(),
            backup_set_id: catalog.backup_set_id.clone(),
            person_id: catalog.person_id.clone(),
            host_id: payload.host_id.clone(),
            identity_version: payload.identity_version,
            parent_version: payload.parent_version,
            catalog_revision,
            created_at: payload.created_at.clone(),
            digest,
            size,
            nonce,
            ciphertext: base64url_encode(&ciphertext),
        };
        snapshot.validate_structure()?;
        Ok(snapshot)
    }

    /// Seals a v2 identity payload after validating the signed immutable collection binding
    /// against the payload, catalog and collection material.
    ///
    /// This is the binding-aware Profile/write path. The binding must be an authentic
    /// `collection_binding` signed by the PCS Person authority and HostKey, and must match the
    /// payload's Person/Host/HIA/Person-authority/PCS epoch+state-digest/recovery authority and
    /// collection handle, plus the catalog's writer/access/recovery authorities, salt, creation
    /// time and initial catalog digest.
    pub fn seal_v2_with_binding(
        catalog: &BackupCatalog,
        material: &CollectionKeyMaterial,
        binding: &BackupAuthorization,
        payload: &IdentityPayloadV2,
    ) -> Result<Self, BackupV2Error> {
        validate_binding_for_collection(catalog, material, binding)?;
        payload.validate_against_binding(binding)?;
        Self::seal_v2(catalog, material, payload)
    }

    /// Opens and authenticates a v2 identity snapshot against a bound collection's signed
    /// catalog and collection material.
    ///
    /// The current catalog must be owner-signed by the collection writer authority, and the
    /// decrypted plaintext MUST be exactly [`IdentityPayloadV2`]. A legacy
    /// `aimail.person-backup.identity-snapshot` payload is rejected by this new path.
    ///
    /// This lower-level compatibility method does not validate a signed
    /// `collection_binding`; new bound read/import flows MUST use
    /// [`IdentitySnapshot::open_v2_with_binding`].
    pub fn open_v2(
        &self,
        material: &CollectionKeyMaterial,
        catalog: &BackupCatalog,
    ) -> Result<IdentityPayloadV2, BackupV2Error> {
        self.validate_structure()?;
        catalog.validate_structure()?;
        catalog.verify_owner_signature()?;
        catalog.verify_material_identity(material)?;
        if catalog.owner_authority != material.writer_authority() {
            return Err(BackupV2Error::MaterialMismatch(
                "catalog owner_authority is not the collection writer authority".into(),
            ));
        }
        if catalog.backup_set_id != self.backup_set_id || catalog.person_id != self.person_id {
            return Err(BackupV2Error::CatalogLookup(
                "snapshot backup_set_id/person_id does not match catalog".into(),
            ));
        }
        let entry = catalog
            .identity_ref(&self.host_id, self.identity_version)
            .ok_or_else(|| {
                BackupV2Error::CatalogLookup(
                    "no catalog identity reference for this host/version".into(),
                )
            })?;
        if entry.digest != self.digest
            || entry.size != self.size
            || entry.created_at != self.created_at
            || entry.parent_version != self.parent_version
            || entry.catalog_revision != self.catalog_revision
            || entry.snapshot_ref != self.object_ref()
        {
            return Err(BackupV2Error::CatalogLookup(
                "identity snapshot does not match its catalog reference".into(),
            ));
        }
        let context = self.aad_context()?;
        let aad = object_aad(&context);
        let key = derive_object_key(material.root_key(), &context)?;
        let nonce = decode_nonce(&self.nonce, invalid_snapshot)?;
        let ciphertext = decode_ciphertext(&self.ciphertext, invalid_snapshot)?;
        let plaintext = Zeroizing::new(decrypt_aead(&key, &nonce, &ciphertext, &aad)?);
        if content_digest(&plaintext[..]) != self.digest || plaintext.len() as u64 != self.size {
            return Err(BackupV2Error::DigestMismatch);
        }
        let payload: IdentityPayloadV2 = serde_json::from_slice(&plaintext[..])
            .map_err(|error| BackupV2Error::InvalidPayload(error.to_string()))?;
        payload.validate()?;
        if payload.backup_set_id != self.backup_set_id
            || payload.person_id != self.person_id
            || payload.host_id != self.host_id
            || payload.identity_version != self.identity_version
            || payload.parent_version != self.parent_version
            || payload.created_at != self.created_at
        {
            return Err(BackupV2Error::InvalidPayload(
                "identity payload v2 does not match its envelope".into(),
            ));
        }
        if payload.person_control_state.recovery_authority != catalog.recovery_authority {
            return Err(BackupV2Error::InvalidPayload(
                "identity payload v2 PCS recovery_authority does not match catalog recovery_authority"
                    .into(),
            ));
        }
        Ok(payload)
    }

    /// Opens a v2 identity snapshot after validating the signed immutable collection binding
    /// against the payload, catalog and collection material.
    ///
    /// This is the binding-aware Profile/read path. The payload and binding must describe the
    /// exact same collection/Person/Host/HIA/Person-authority/PCS/recovery authority generation.
    pub fn open_v2_with_binding(
        &self,
        material: &CollectionKeyMaterial,
        catalog: &BackupCatalog,
        binding: &BackupAuthorization,
    ) -> Result<IdentityPayloadV2, BackupV2Error> {
        validate_binding_for_collection(catalog, material, binding)?;
        let payload = self.open_v2(material, catalog)?;
        payload.validate_against_binding(binding)?;
        Ok(payload)
    }

    fn aad_context(&self) -> Result<Vec<u8>, BackupV2Error> {
        Ok(object_context_bytes(
            "identity_snapshot",
            &self.backup_set_id,
            &self.person_id,
            Some(&self.host_id),
            Some(self.identity_version),
            self.parent_version,
            None,
            None,
            None,
            self.catalog_revision,
            &self.digest,
            &self.nonce,
            self.size,
        ))
    }
}

/// Plaintext payload of one private data block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateDataBlockPayload {
    /// Always [`PERSON_BACKUP_PRIVATE_BLOCK_PROFILE`].
    pub profile: String,
    /// Collection id.
    pub backup_set_id: String,
    /// Person id.
    pub person_id: PersonId,
    /// Date key.
    pub date: String,
    /// Timezone for the date key.
    pub timezone: String,
    /// Per-date sequence.
    pub sequence: u64,
    /// Creation time.
    pub created_at: String,
    /// App private JSON data.
    pub data: serde_json::Value,
}

impl PrivateDataBlockPayload {
    /// Validates payload shape.
    pub fn validate(&self) -> Result<(), BackupV2Error> {
        if self.profile != PERSON_BACKUP_PRIVATE_BLOCK_PROFILE {
            return Err(BackupV2Error::InvalidPayload(format!(
                "unsupported private block profile: {}",
                self.profile
            )));
        }
        validate_backup_set_id(&self.backup_set_id).map_err(BackupV2Error::InvalidPayload)?;
        self.person_id
            .validate()
            .map_err(|error| BackupV2Error::InvalidPayload(error.to_string()))?;
        validate_positive_date(&self.date).map_err(BackupV2Error::InvalidPayload)?;
        validate_text("timezone", &self.timezone).map_err(BackupV2Error::InvalidPayload)?;
        if self.sequence == 0 {
            return Err(BackupV2Error::InvalidPayload(
                "sequence must be greater than zero".into(),
            ));
        }
        validate_created_at("created_at", &self.created_at)
            .map_err(BackupV2Error::InvalidPayload)?;
        Ok(())
    }
}

/// Encrypted private data block for one (date, sequence) within a collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateDataBlock {
    /// Always [`PERSON_BACKUP_OBJECT_PROFILE`].
    pub profile: String,
    /// Collection id.
    pub backup_set_id: String,
    /// Person id.
    pub person_id: PersonId,
    /// Date key.
    pub date: String,
    /// Timezone for the date key.
    pub timezone: String,
    /// Per-date sequence.
    pub sequence: u64,
    /// Catalog revision this block is published at.
    pub catalog_revision: u64,
    /// Creation time.
    pub created_at: String,
    /// Digest of canonical payload plaintext.
    pub digest: String,
    /// Canonical payload length.
    pub size: u64,
    /// Canonical base64url XChaCha20-Poly1305 nonce.
    pub nonce: String,
    /// Canonical base64url ciphertext with tag.
    pub ciphertext: String,
}

impl PrivateDataBlock {
    /// Canonical stable block id.
    pub fn block_id(&self) -> String {
        private_data_block_id(&self.date, self.sequence)
    }

    /// Canonical object reference.
    pub fn object_ref(&self) -> String {
        private_data_block_ref(&self.backup_set_id, &self.date, self.sequence)
    }

    /// Validates object structure and field shapes.
    pub fn validate_structure(&self) -> Result<(), BackupV2Error> {
        if self.profile != PERSON_BACKUP_OBJECT_PROFILE {
            return Err(invalid_block(format!(
                "unsupported private data block profile: {}",
                self.profile
            )));
        }
        validate_backup_set_id(&self.backup_set_id).map_err(invalid_block)?;
        self.person_id
            .validate()
            .map_err(|error| invalid_block(error.to_string()))?;
        validate_positive_date(&self.date).map_err(invalid_block)?;
        validate_text("timezone", &self.timezone).map_err(invalid_block)?;
        if self.sequence == 0 {
            return Err(invalid_block("sequence must be greater than zero"));
        }
        if self.catalog_revision == 0 {
            return Err(invalid_block("catalog_revision must be greater than zero"));
        }
        validate_created_at("created_at", &self.created_at).map_err(invalid_block)?;
        validate_digest("digest", &self.digest).map_err(invalid_block)?;
        if self.size == 0 {
            return Err(invalid_block("size must be greater than zero"));
        }
        decode_nonce(&self.nonce, invalid_block)?;
        decode_ciphertext(&self.ciphertext, invalid_block)?;
        Ok(())
    }

    /// Seals one independent private data block at the catalog's next revision.
    pub fn seal(
        catalog: &BackupCatalog,
        material: &CollectionKeyMaterial,
        date: impl Into<String>,
        timezone: impl Into<String>,
        sequence: u64,
        created_at: impl Into<String>,
        data: serde_json::Value,
    ) -> Result<Self, BackupV2Error> {
        catalog.validate_structure()?;
        catalog.verify_material_identity(material)?;
        let date = date.into();
        let timezone = timezone.into();
        let created_at = created_at.into();
        let catalog_revision = catalog.next_catalog_revision()?;
        let payload = PrivateDataBlockPayload {
            profile: PERSON_BACKUP_PRIVATE_BLOCK_PROFILE.into(),
            backup_set_id: catalog.backup_set_id.clone(),
            person_id: catalog.person_id.clone(),
            date: date.clone(),
            timezone: timezone.clone(),
            sequence,
            created_at: created_at.clone(),
            data,
        };
        payload.validate()?;
        let plaintext = canonical_json(
            &serde_json::to_value(&payload)
                .map_err(|error| BackupV2Error::Serialization(error.to_string()))?,
        )
        .into_bytes();
        let digest = content_digest(&plaintext[..]);
        let size = plaintext.len() as u64;
        let mut nonce_bytes = [0u8; BACKUP_V2_NONCE_LEN];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|error| BackupV2Error::Crypto(format!("v2 object nonce: {error}")))?;
        let nonce = base64url_encode(&nonce_bytes);
        let context = object_context_bytes(
            "private_data_block",
            &catalog.backup_set_id,
            &catalog.person_id,
            None,
            None,
            None,
            Some(&date),
            Some(&timezone),
            Some(sequence),
            catalog_revision,
            &digest,
            &nonce,
            size,
        );
        let aad = object_aad(&context);
        let key = derive_object_key(material.root_key(), &context)?;
        let ciphertext = encrypt_aead(&key, &nonce_bytes, &plaintext[..], &aad)?;
        let block = Self {
            profile: PERSON_BACKUP_OBJECT_PROFILE.into(),
            backup_set_id: catalog.backup_set_id.clone(),
            person_id: catalog.person_id.clone(),
            date,
            timezone,
            sequence,
            catalog_revision,
            created_at,
            digest,
            size,
            nonce,
            ciphertext: base64url_encode(&ciphertext),
        };
        block.validate_structure()?;
        Ok(block)
    }

    /// Opens and authenticates this private data block against the signed catalog.
    pub fn open(
        &self,
        material: &CollectionKeyMaterial,
        catalog: &BackupCatalog,
    ) -> Result<PrivateDataBlockPayload, BackupV2Error> {
        self.validate_structure()?;
        catalog.validate_structure()?;
        catalog.verify_owner_or_recovery_signature()?;
        catalog.verify_material_identity(material)?;
        if catalog.backup_set_id != self.backup_set_id || catalog.person_id != self.person_id {
            return Err(BackupV2Error::CatalogLookup(
                "private block backup_set_id/person_id does not match catalog".into(),
            ));
        }
        let entry = catalog
            .private_block_ref(&self.date, self.sequence)
            .ok_or_else(|| {
                BackupV2Error::CatalogLookup(
                    "no catalog private block reference for this date/sequence".into(),
                )
            })?;
        if entry.digest != self.digest
            || entry.size != self.size
            || entry.created_at != self.created_at
            || entry.timezone != self.timezone
            || entry.catalog_revision != self.catalog_revision
            || entry.block_ref != self.object_ref()
            || entry.block_id != self.block_id()
        {
            return Err(BackupV2Error::CatalogLookup(
                "private block does not match its catalog reference".into(),
            ));
        }
        let context = self.aad_context();
        let aad = object_aad(&context);
        let key = derive_object_key(material.root_key(), &context)?;
        let nonce = decode_nonce(&self.nonce, invalid_block)?;
        let ciphertext = decode_ciphertext(&self.ciphertext, invalid_block)?;
        let plaintext = decrypt_aead(&key, &nonce, &ciphertext, &aad)?;
        if content_digest(&plaintext[..]) != self.digest || plaintext.len() as u64 != self.size {
            return Err(BackupV2Error::DigestMismatch);
        }
        let payload: PrivateDataBlockPayload = serde_json::from_slice(&plaintext[..])
            .map_err(|error| BackupV2Error::InvalidPayload(error.to_string()))?;
        payload.validate()?;
        if payload.backup_set_id != self.backup_set_id
            || payload.person_id != self.person_id
            || payload.date != self.date
            || payload.timezone != self.timezone
            || payload.sequence != self.sequence
            || payload.created_at != self.created_at
        {
            return Err(BackupV2Error::InvalidPayload(
                "private block payload does not match its envelope".into(),
            ));
        }
        Ok(payload)
    }

    fn aad_context(&self) -> Vec<u8> {
        object_context_bytes(
            "private_data_block",
            &self.backup_set_id,
            &self.person_id,
            None,
            None,
            None,
            Some(&self.date),
            Some(&self.timezone),
            Some(self.sequence),
            self.catalog_revision,
            &self.digest,
            &self.nonce,
            self.size,
        )
    }
}

/// Client-side replay guard for catalog revisions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupCatalogRevisionGuard {
    backup_set_id: String,
    seen_revision: u64,
    seen_digest: Option<String>,
}

impl BackupCatalogRevisionGuard {
    /// Creates an empty guard for one backup_set_id.
    pub fn new(backup_set_id: impl Into<String>) -> Self {
        Self {
            backup_set_id: backup_set_id.into(),
            seen_revision: 0,
            seen_digest: None,
        }
    }

    /// Highest catalog revision accepted so far.
    pub fn seen_revision(&self) -> u64 {
        self.seen_revision
    }

    /// Verifies the catalog signature/structure and advances the guard only for a non-rollback.
    ///
    /// Same revision + same catalog digest is idempotent. Lower revision is rejected with
    /// [`BackupV2Error::CatalogRollback`]. Higher revisions must link their
    /// `previous_catalog_digest` to the last accepted digest.
    pub fn observe(&mut self, catalog: &BackupCatalog) -> Result<(), BackupV2Error> {
        if catalog.backup_set_id != self.backup_set_id {
            return Err(BackupV2Error::CatalogChain(
                "catalog backup_set_id does not match guard".into(),
            ));
        }
        catalog.validate_structure()?;
        catalog.verify_owner_or_recovery_signature()?;
        let digest = catalog.catalog_digest()?;
        if catalog.catalog_revision < self.seen_revision {
            return Err(BackupV2Error::CatalogRollback {
                seen: self.seen_revision,
                received: catalog.catalog_revision,
            });
        }
        if catalog.catalog_revision == self.seen_revision {
            if self.seen_digest.as_deref() == Some(digest.as_str()) {
                return Ok(());
            }
            return Err(BackupV2Error::CatalogChain(
                "same catalog revision has a different digest".into(),
            ));
        }
        if let Some(seen_digest) = self.seen_digest.as_deref()
            && catalog.previous_catalog_digest.as_deref() != Some(seen_digest)
        {
            return Err(BackupV2Error::CatalogChain(
                "catalog previous_catalog_digest does not match the last accepted revision".into(),
            ));
        }
        self.seen_revision = catalog.catalog_revision;
        self.seen_digest = Some(digest);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use std::sync::OnceLock;
    use std::sync::atomic::Ordering;

    use crate::backup::PERSON_BACKUP_STORE_SNAPSHOT_PROFILE;
    use crate::backup_authorization::{
        BackupAuthorization, BackupAuthorizationOperation, PERSON_BACKUP_AUTHORIZATION_PROFILE,
    };
    use crate::host::host_id_from_key_seed;
    use crate::person_control::PersonActiveHost;
    use crate::recovery_factor::KUnlock;
    use crate::{CanonicalNickname, NewProfilePassphrase, PassphraseContext};
    use serde_json::{Value, json};

    const NICKNAME: &str = "Alice";
    const PASSPHRASE: &str = "wN4@qT8#xR2!vK7$";
    const CATALOG_SALT: [u8; 16] = [0x5A; 16];
    const CREATED_AT: &str = "2027-01-02T00:00:00Z";
    const PERSON_ID: &str = "person:0123456789abcdef0123456789abcdef";
    const A_SEED: [u8; 32] = [0x41; 32];
    const R_SEED: [u8; 32] = [0x42; 32];
    const HOST_SEED: [u8; 32] = [0x43; 32];

    fn did(seed: &[u8; 32]) -> String {
        host_id_from_key_seed(seed)
    }

    fn person_id() -> PersonId {
        PersonId::parse(PERSON_ID).unwrap()
    }

    fn material() -> &'static CollectionKeyMaterial {
        static MATERIAL: OnceLock<CollectionKeyMaterial> = OnceLock::new();
        MATERIAL.get_or_init(|| {
            let nickname = CanonicalNickname::parse(NICKNAME).unwrap();
            let context = PassphraseContext::new(nickname.clone());
            let passphrase = NewProfilePassphrase::new(PASSPHRASE, &context).unwrap();
            let unlock = KUnlock::from_device_store_bytes([0x42; 32]);
            CollectionKeyMaterial::derive(&nickname, &passphrase, &unlock, &CATALOG_SALT).unwrap()
        })
    }

    fn person_control_state() -> PersonControlState {
        let mut state = PersonControlState {
            person_id: PERSON_ID.to_string(),
            canonical_nickname: CanonicalNickname::parse(NICKNAME)
                .unwrap()
                .as_str()
                .to_string(),
            epoch: 1,
            active_host: PersonActiveHost {
                host_id: did(&HOST_SEED),
                host_key_binding_hash: format!("blake2b:{}", "11".repeat(32)),
                hia_id: format!("0x{}", "22".repeat(32)),
                person_authority: did(&A_SEED),
            },
            recovery_authority: did(&R_SEED),
            active_backup_set_id: None,
            backup_head: None,
            previous_state_digest: None,
            state_digest: String::new(),
        };
        state.state_digest = state.compute_state_digest().unwrap();
        state.validate().unwrap();
        state
    }

    fn payload(identity_version: u64, parent_version: Option<u64>) -> IdentityPayloadV2 {
        IdentityPayloadV2 {
            profile: PERSON_BACKUP_IDENTITY_PAYLOAD_V2_PROFILE.to_string(),
            backup_set_id: material().backup_set_id().to_string(),
            person_id: person_id(),
            host_id: did(&HOST_SEED),
            identity_version,
            parent_version,
            created_at: CREATED_AT.to_string(),
            person_control_state: person_control_state(),
            recovery_authority_seed: RecoveryAuthoritySeed::from_seed_bytes(R_SEED),
        }
    }

    fn bound_catalog() -> BackupCatalog {
        let material = material();
        let mut catalog = BackupCatalog::build(
            material,
            CATALOG_SALT,
            person_id(),
            material.writer_authority(),
            did(&R_SEED),
            CREATED_AT,
        )
        .unwrap();
        sign_catalog_with_writer(&mut catalog);
        catalog
    }

    fn sign_catalog_with_writer(catalog: &mut BackupCatalog) {
        let material = material();
        let input = catalog.owner_signing_input().unwrap();
        let signature = material.sign_writer_request(&input);
        catalog
            .seal(&material.writer_authority(), &signature)
            .unwrap();
    }

    fn legacy_snapshot() -> BackupStoreSnapshot {
        BackupStoreSnapshot {
            profile: PERSON_BACKUP_STORE_SNAPSHOT_PROFILE.to_string(),
            keyvault: Vec::new(),
            credentials: Vec::new(),
            documents: Vec::new(),
            did_documents: Vec::new(),
            local_dids: Vec::new(),
            did_records: Vec::new(),
            active_identity: None,
        }
    }

    fn legacy_catalog() -> BackupCatalog {
        let material = material();
        let owner_seed = [0x71; 32];
        let owner = did(&owner_seed);
        let mut catalog = BackupCatalog::build(
            material,
            CATALOG_SALT,
            person_id(),
            owner.clone(),
            did(&R_SEED),
            CREATED_AT,
        )
        .unwrap();
        let input = catalog.owner_signing_input().unwrap();
        catalog
            .seal(&owner, &sign_with_seed_bytes(&owner_seed, &input))
            .unwrap();
        catalog
    }

    fn collection_binding_for(catalog: &BackupCatalog) -> BackupAuthorization {
        let material = material();
        let pcs = person_control_state();
        let initial = BackupCatalog::build(
            material,
            CATALOG_SALT,
            person_id(),
            material.writer_authority(),
            did(&R_SEED),
            catalog.created_at.clone(),
        )
        .unwrap();
        let binding = BackupAuthorization {
            profile: PERSON_BACKUP_AUTHORIZATION_PROFILE.to_string(),
            operation: BackupAuthorizationOperation::CollectionBinding,
            backup_set_id: material.backup_set_id().to_string(),
            nonce: "11".repeat(32),
            issued_at: 1_000_000,
            person_id: Some(person_id()),
            person_authority: Some(pcs.active_host.person_authority.clone()),
            recovery_authority: Some(pcs.recovery_authority.clone()),
            host_id: Some(pcs.active_host.host_id.clone()),
            host_key_binding_hash: Some(pcs.active_host.host_key_binding_hash.clone()),
            hia_id: Some(pcs.active_host.hia_id.clone()),
            pcs_epoch: Some(pcs.epoch),
            pcs_state_digest: Some(pcs.state_digest.clone()),
            owner_authority: Some(material.writer_authority()),
            backup_access_authority: Some(material.access_authority().to_string()),
            catalog_salt: Some(base64url_encode(&CATALOG_SALT)),
            catalog_created_at: Some(catalog.created_at.clone()),
            initial_catalog_digest: Some(initial.catalog_digest().unwrap()),
            collection_binding_digest: None,
            capability: None,
            method: None,
            target: None,
            body_digest: None,
            payload_class: None,
            object_ref: None,
            person_authority_signature: None,
            host_key_signature: None,
            capability_signature: None,
        };
        binding
            .sign_person_authority(&A_SEED)
            .unwrap()
            .sign_host_key(&HOST_SEED)
            .unwrap()
    }

    fn resign_binding(mut binding: BackupAuthorization) -> BackupAuthorization {
        binding.person_authority_signature = None;
        binding.host_key_signature = None;
        binding.capability_signature = None;
        binding
            .sign_person_authority(&A_SEED)
            .unwrap()
            .sign_host_key(&HOST_SEED)
            .unwrap()
    }

    fn rehash_payload(payload: &mut IdentityPayloadV2) {
        payload.person_control_state.state_digest =
            payload.person_control_state.compute_state_digest().unwrap();
    }

    fn collect_keys(value: &Value, keys: &mut BTreeSet<String>) {
        if let Some(object) = value.as_object() {
            for (key, child) in object {
                keys.insert(key.clone());
                collect_keys(child, keys);
            }
        } else if let Some(items) = value.as_array() {
            for child in items {
                collect_keys(child, keys);
            }
        }
    }

    #[test]
    fn identity_payload_v2_is_exact_allowlisted_and_seed_is_redacted() {
        let payload_v2 = payload(1, None);
        payload_v2.validate().unwrap();
        assert!(payload_v2.person_control_state.validate().is_ok());
        assert_eq!(
            payload_v2
                .recovery_authority_seed
                .recovery_authority_did_key(),
            did(&R_SEED)
        );
        assert_eq!(&payload_v2.recovery_authority_seed.bytes()[..], &R_SEED[..]);

        let value = serde_json::to_value(&payload_v2).unwrap();
        let keys: BTreeSet<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            BTreeSet::from([
                "backup_set_id",
                "created_at",
                "host_id",
                "identity_version",
                "person_control_state",
                "person_id",
                "profile",
                "recovery_authority_seed",
            ])
        );
        assert!(value.get("parent_version").is_none());
        let seed_string = value["recovery_authority_seed"].as_str().unwrap();
        assert_eq!(seed_string, base64url_encode(&R_SEED));
        assert_eq!(seed_string.len(), 43);
        assert!(!seed_string.contains('='));

        let mut all_keys = BTreeSet::new();
        collect_keys(&value, &mut all_keys);
        for forbidden in [
            "host_seed",
            "host_state",
            "host_key_seed",
            "host_key_private_key",
            "host_key_binding",
            "address_keys",
            "address_key_agreement",
            "person_authority_seed",
            "person_authority_private_key",
            "a_seed",
            "k_unlock",
            "passphrase",
            "collection_passphrase",
            "writer_seed",
            "access_seed",
            "credentials",
            "keyvault",
            "documents",
            "local_dids",
            "did_records",
            "active_identity",
            "provider_credentials",
            "service_relationships",
            "mail",
            "calendar",
            "snapshot",
        ] {
            assert!(
                !all_keys.contains(forbidden),
                "identity payload v2 leaked forbidden key {forbidden}"
            );
        }
        assert!(
            !all_keys.contains("host_key_binding") && all_keys.contains("host_key_binding_hash")
        );

        let debug = format!("{payload_v2:?}");
        assert!(debug.contains("RecoveryAuthoritySeed(<redacted>)"));
        assert!(!debug.contains(&base64url_encode(&R_SEED)));
        assert!(!debug.contains(&hex::encode(R_SEED)));
        assert_eq!(
            format!("{:?}", payload_v2.recovery_authority_seed),
            "RecoveryAuthoritySeed(<redacted>)"
        );

        // v2 payloads carry parent_version only for versions above 1, and never as null.
        let version_two = payload(2, Some(1));
        version_two.validate().unwrap();
        assert_eq!(
            serde_json::to_value(&version_two).unwrap()["parent_version"],
            json!(1)
        );
        assert!(payload(1, Some(1)).validate().is_err());
        assert!(payload(2, None).validate().is_err());
        assert!(payload(2, Some(2)).validate().is_err());

        let mut padded = value.clone();
        let padded_seed = format!("{}=", base64url_encode(&R_SEED));
        padded["recovery_authority_seed"] = Value::String(padded_seed);
        assert!(serde_json::from_value::<IdentityPayloadV2>(padded).is_err());
        let mut unknown = value.clone();
        unknown["host_seed"] = json!("00");
        assert!(serde_json::from_value::<IdentityPayloadV2>(unknown).is_err());
        let mut null_parent = value;
        null_parent["parent_version"] = Value::Null;
        assert!(serde_json::from_value::<IdentityPayloadV2>(null_parent).is_err());
    }

    #[test]
    fn recovery_seed_and_identity_payload_zeroize_on_drop() {
        let seed = RecoveryAuthoritySeed::from_seed_bytes([0x5a; 32]);
        let seed_probe = seed.zeroization_probe();
        assert!(!seed_probe.load(Ordering::SeqCst));
        drop(seed);
        assert!(seed_probe.load(Ordering::SeqCst));

        let payload = payload(1, None);
        let payload_probe = payload.recovery_authority_seed.zeroization_probe();
        assert!(!payload_probe.load(Ordering::SeqCst));
        drop(payload);
        assert!(payload_probe.load(Ordering::SeqCst));
    }

    #[test]
    fn identity_payload_v2_rejects_seed_and_pcs_mismatches() {
        let mut wrong_seed = payload(1, None);
        wrong_seed.recovery_authority_seed = RecoveryAuthoritySeed::from_seed_bytes([0x44; 32]);
        assert!(wrong_seed.validate().is_err());

        let mut wrong_pcs_recovery = payload(1, None);
        wrong_pcs_recovery.person_control_state.recovery_authority = did(&[0x45; 32]);
        wrong_pcs_recovery.person_control_state.state_digest = wrong_pcs_recovery
            .person_control_state
            .compute_state_digest()
            .unwrap();
        wrong_pcs_recovery.person_control_state.validate().unwrap();
        assert!(wrong_pcs_recovery.validate().is_err());

        let mut wrong_host = payload(1, None);
        wrong_host.host_id = did(&[0x46; 32]);
        assert!(wrong_host.validate().is_err());

        let mut wrong_person = payload(1, None);
        wrong_person.person_id =
            PersonId::parse("person:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
        assert!(wrong_person.validate().is_err());

        let mut wrong_profile = payload(1, None);
        wrong_profile.profile = PERSON_BACKUP_IDENTITY_SNAPSHOT_PROFILE.to_string();
        assert!(wrong_profile.validate().is_err());

        let mut wrong_handle = payload(1, None);
        wrong_handle.backup_set_id = "A".repeat(44);
        assert!(wrong_handle.validate().is_err());
    }

    #[test]
    fn identity_payload_v2_canonical_plaintext_and_binding_authority_generation() {
        for test_payload in [payload(1, None), payload(2, Some(1))] {
            let expected =
                canonical_json(&serde_json::to_value(&test_payload).unwrap()).into_bytes();
            let actual = canonical_identity_payload_v2_plaintext(&test_payload).unwrap();
            assert_eq!(&actual[..], expected.as_slice());
        }

        let catalog = bound_catalog();
        let binding = collection_binding_for(&catalog);
        binding.validate().unwrap();
        let original = payload(1, None);
        original.validate_against_binding(&binding).unwrap();

        let mut stale_authority = payload(1, None);
        stale_authority
            .person_control_state
            .active_host
            .person_authority = did(&[0x71; 32]);
        rehash_payload(&mut stale_authority);
        assert!(stale_authority.validate().is_ok());
        assert!(stale_authority.validate_against_binding(&binding).is_err());

        let mut stale_host = payload(1, None);
        let new_host = did(&[0x72; 32]);
        stale_host.host_id = new_host.clone();
        stale_host.person_control_state.active_host.host_id = new_host;
        rehash_payload(&mut stale_host);
        assert!(stale_host.validate().is_ok());
        assert!(stale_host.validate_against_binding(&binding).is_err());

        let mut stale_hia = payload(1, None);
        stale_hia.person_control_state.active_host.hia_id = format!("0x{}", "99".repeat(32));
        rehash_payload(&mut stale_hia);
        assert!(stale_hia.validate().is_ok());
        assert!(stale_hia.validate_against_binding(&binding).is_err());

        let mut stale_host_key_binding = payload(1, None);
        stale_host_key_binding
            .person_control_state
            .active_host
            .host_key_binding_hash = format!("blake2b:{}", "66".repeat(32));
        rehash_payload(&mut stale_host_key_binding);
        assert!(stale_host_key_binding.validate().is_ok());
        assert!(
            stale_host_key_binding
                .validate_against_binding(&binding)
                .is_err()
        );

        let mut stale_epoch = payload(1, None);
        stale_epoch.person_control_state.epoch = 2;
        stale_epoch.person_control_state.previous_state_digest =
            Some(format!("blake2b:{}", "88".repeat(32)));
        rehash_payload(&mut stale_epoch);
        assert!(stale_epoch.validate().is_ok());
        assert!(stale_epoch.validate_against_binding(&binding).is_err());

        let mut stale_recovery = payload(1, None);
        let new_recovery_seed = [0x74; 32];
        stale_recovery.recovery_authority_seed =
            RecoveryAuthoritySeed::from_seed_bytes(new_recovery_seed);
        stale_recovery.person_control_state.recovery_authority = did(&new_recovery_seed);
        rehash_payload(&mut stale_recovery);
        assert!(stale_recovery.validate().is_ok());
        assert!(stale_recovery.validate_against_binding(&binding).is_err());

        let mut stale_state_binding = binding.clone();
        stale_state_binding.pcs_state_digest = Some(format!("blake2b:{}", "77".repeat(32)));
        let stale_state_binding = resign_binding(stale_state_binding);
        stale_state_binding.validate().unwrap();
        assert!(
            original
                .validate_against_binding(&stale_state_binding)
                .is_err()
        );

        let mut other_collection = binding.clone();
        other_collection.backup_set_id = base64url_encode(&[0x99; 32]);
        let other_collection = resign_binding(other_collection);
        other_collection.validate().unwrap();
        assert!(
            original
                .validate_against_binding(&other_collection)
                .is_err()
        );

        let mut unsigned_drift = binding;
        unsigned_drift.pcs_state_digest = Some(format!("blake2b:{}", "55".repeat(32)));
        assert!(original.validate_against_binding(&unsigned_drift).is_err());
    }

    #[test]
    fn identity_payload_v2_seal_open_roundtrip_and_legacy_refusal() {
        let material = material();
        let catalog = bound_catalog();
        assert_eq!(
            catalog.owner_authority,
            material.writer_authority(),
            "bound catalog owner must be the collection writer authority"
        );
        let binding = collection_binding_for(&catalog);
        binding.validate().unwrap();
        let base_payload = payload(1, None);
        base_payload.validate_against_binding(&binding).unwrap();
        let snapshot = catalog
            .seal_identity_payload_v2_with_binding(material, &binding, &base_payload)
            .unwrap();
        assert_eq!(snapshot.profile, PERSON_BACKUP_OBJECT_PROFILE);
        assert_eq!(snapshot.catalog_revision, 2);
        assert_eq!(snapshot.parent_version, None);

        let mut catalog_with_snapshot = catalog.append_identity_snapshot(&snapshot).unwrap();
        sign_catalog_with_writer(&mut catalog_with_snapshot);
        let opened = snapshot
            .open_v2_with_binding(material, &catalog_with_snapshot, &binding)
            .unwrap();
        assert_eq!(opened, base_payload);
        assert_eq!(
            opened.recovery_authority_seed.recovery_authority_did_key(),
            opened.person_control_state.recovery_authority
        );

        let mut stale_authority = payload(1, None);
        stale_authority
            .person_control_state
            .active_host
            .person_authority = did(&[0x71; 32]);
        rehash_payload(&mut stale_authority);
        assert!(
            catalog
                .seal_identity_payload_v2_with_binding(material, &binding, &stale_authority)
                .is_err()
        );

        let mut wrong_binding_owner = binding.clone();
        wrong_binding_owner.owner_authority = Some(did(&[0x75; 32]));
        let wrong_binding_owner = resign_binding(wrong_binding_owner);
        assert!(
            catalog
                .seal_identity_payload_v2_with_binding(
                    material,
                    &wrong_binding_owner,
                    &base_payload,
                )
                .is_err()
        );

        let mut wrong_initial_catalog = binding.clone();
        wrong_initial_catalog.initial_catalog_digest = Some(format!("blake2b:{}", "33".repeat(32)));
        let wrong_initial_catalog = resign_binding(wrong_initial_catalog);
        assert!(
            catalog
                .seal_identity_payload_v2_with_binding(
                    material,
                    &wrong_initial_catalog,
                    &base_payload,
                )
                .is_err()
        );

        let mut stale_open_binding = binding.clone();
        stale_open_binding.pcs_state_digest = Some(format!("blake2b:{}", "44".repeat(32)));
        let stale_open_binding = resign_binding(stale_open_binding);
        assert!(
            snapshot
                .open_v2_with_binding(material, &catalog_with_snapshot, &stale_open_binding)
                .is_err()
        );

        // The legacy reader must not accept a v2 payload either.
        assert!(snapshot.open(material, &catalog_with_snapshot).is_err());

        // The legacy profile remains writable only for legacy (non-writer-bound) catalogs and
        // readable through the legacy archive reader.
        let legacy_catalog = legacy_catalog();
        let legacy = IdentitySnapshot::seal(
            &legacy_catalog,
            material,
            did(&HOST_SEED),
            1,
            None,
            CREATED_AT,
            legacy_snapshot(),
        )
        .unwrap();
        let legacy_owner = did(&[0x71; 32]);
        let mut legacy_catalog = legacy_catalog.append_identity_snapshot(&legacy).unwrap();
        let legacy_input = legacy_catalog.owner_signing_input().unwrap();
        legacy_catalog
            .seal(
                &legacy_owner,
                &sign_with_seed_bytes(&[0x71; 32], &legacy_input),
            )
            .unwrap();
        assert!(legacy.open(material, &legacy_catalog).is_ok());

        // Old profiles can never be written through a writer-bound catalog.
        assert!(matches!(
            IdentitySnapshot::seal(
                &catalog,
                material,
                did(&HOST_SEED),
                1,
                None,
                CREATED_AT,
                legacy_snapshot(),
            ),
            Err(BackupV2Error::LegacyIdentityProfile(_))
        ));
        assert!(matches!(
            catalog.seal_identity_snapshot(
                material,
                did(&HOST_SEED),
                1,
                None,
                CREATED_AT,
                legacy_snapshot(),
            ),
            Err(BackupV2Error::LegacyIdentityProfile(_))
        ));

        // A legacy-profile snapshot cannot be opened through the binding-aware v2 path.
        let mut bound_with_legacy = catalog.append_identity_snapshot(&legacy).unwrap();
        sign_catalog_with_writer(&mut bound_with_legacy);
        assert!(matches!(
            legacy.open_v2_with_binding(material, &bound_with_legacy, &binding),
            Err(BackupV2Error::InvalidPayload(_))
        ));

        // A recovery-authority signature over a writer-owned catalog is not accepted by the
        // new writer-only path.
        let mut recovery_catalog = catalog_with_snapshot.clone();
        let recovery_input = recovery_catalog.owner_signing_input().unwrap();
        let recovery_signature = sign_with_seed_bytes(&[0x42; 32], &recovery_input);
        recovery_catalog
            .seal(&did(&R_SEED), &recovery_signature)
            .unwrap();
        assert!(
            snapshot
                .open_v2_with_binding(material, &recovery_catalog, &binding)
                .is_err()
        );

        // A valid owner signature by a non-writer authority is not accepted by the new
        // writer-only path.
        let mut wrong_owner = BackupCatalog::build(
            material,
            CATALOG_SALT,
            person_id(),
            did(&[0x71; 32]),
            did(&R_SEED),
            CREATED_AT,
        )
        .unwrap();
        let signature =
            sign_with_seed_bytes(&[0x71; 32], &wrong_owner.owner_signing_input().unwrap());
        wrong_owner.seal(&did(&[0x71; 32]), &signature).unwrap();
        assert!(IdentitySnapshot::seal_v2(&wrong_owner, material, &base_payload).is_err());
    }

    fn sign_with_seed_bytes(seed: &[u8; 32], message: &[u8]) -> Vec<u8> {
        crate::crypto::ed25519::sign_with_seed(seed, message)
    }
}
