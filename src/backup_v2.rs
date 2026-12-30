//! Track A backup v2: independent catalog, identity snapshots and private blocks.
//!
//! This module is deliberately separate from the v1 `did_sdk::backup` envelope. There is no v1
//! compatibility or conversion path. Objects are independently encrypted and authenticated so a
//! client can download one host identity snapshot, or one dated private block, without the rest of
//! the collection. A signed catalog binds object metadata and append-only revisions.

#![allow(missing_docs)]

use std::collections::{BTreeMap, BTreeSet};

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::PersonId;
use crate::backup::crypto::{decrypt_aead, encrypt_aead};
use crate::backup::{BackupAccessAuthority, BackupStoreSnapshot, RecoveryPassphrase};
use crate::keyvault_core::crypto::blake2::blake2b256;
use crate::keyvault_core::crypto::decode_did_key_pubkey;
use crate::keyvault_core::crypto::ed25519;
use crate::keyvault_core::sd::{base64url_encode, canonical_base64url_decode, canonical_json};

/// Catalog profile.
pub const PERSON_BACKUP_CATALOG_PROFILE: &str = "did-ddk.person-backup-catalog/v2";
/// Shared object envelope profile.
pub const PERSON_BACKUP_OBJECT_PROFILE: &str = "did-ddk.person-backup-object/v2";
/// Identity snapshot plaintext payload profile.
pub const PERSON_BACKUP_IDENTITY_SNAPSHOT_PROFILE: &str =
    "did-ddk.person-backup-identity-snapshot/v2";
/// Private data block plaintext payload profile.
pub const PERSON_BACKUP_PRIVATE_BLOCK_PROFILE: &str = "did-ddk.person-backup-private-block/v2";

const BACKUP_V2_KDF_ALG: &str = "argon2id";
const BACKUP_V2_ARGON2_M_COST: u32 = 65_536;
const BACKUP_V2_ARGON2_T_COST: u32 = 3;
const BACKUP_V2_ARGON2_P_COST: u32 = 1;
const BACKUP_V2_KDF_SALT_LEN: usize = 16;
const BACKUP_V2_NONCE_LEN: usize = 24;
const BACKUP_V2_KEY_LEN: usize = 32;
const BACKUP_V2_MAX_BACKUP_SET_ID_LEN: usize = 512;
const BACKUP_V2_MAX_TEXT_LEN: usize = 512;

const BACKUP_V2_OBJECT_KEY_INFO: &[u8] = b"aimail.person-backup-v2.object-key/v1\0";
const BACKUP_V2_OBJECT_AAD_DOMAIN: &[u8] = b"aimail.person-backup-v2.object-aad/v1\0";
const BACKUP_CATALOG_SIGNATURE_DOMAIN: &[u8] = b"PersonBackupCatalog-v2-owner\n";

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
}

/// Per-collection Argon2id parameters and random salt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupV2KdfParams {
    /// Always `argon2id`.
    pub alg: String,
    /// Canonical unpadded base64url 16-byte per-collection salt.
    pub salt: String,
    /// Argon2id memory cost in KiB.
    pub m_cost: u32,
    /// Argon2id iterations.
    pub t_cost: u32,
    /// Argon2id parallelism.
    pub p_cost: u32,
}

impl BackupV2KdfParams {
    /// Generates fresh per-collection KDF salt using the v2 Argon2id defaults.
    pub fn generate() -> Result<Self, BackupV2Error> {
        let mut salt = [0u8; BACKUP_V2_KDF_SALT_LEN];
        getrandom::fill(&mut salt)
            .map_err(|error| BackupV2Error::Crypto(format!("v2 kdf salt: {error}")))?;
        Ok(Self {
            alg: BACKUP_V2_KDF_ALG.into(),
            salt: base64url_encode(&salt),
            m_cost: BACKUP_V2_ARGON2_M_COST,
            t_cost: BACKUP_V2_ARGON2_T_COST,
            p_cost: BACKUP_V2_ARGON2_P_COST,
        })
    }

    /// Validates algorithm, salt length and safe Argon2id bounds.
    pub fn validate(&self) -> Result<(), BackupV2Error> {
        if self.alg != BACKUP_V2_KDF_ALG {
            return Err(BackupV2Error::InvalidCatalog(format!(
                "unsupported backup v2 KDF algorithm: {}",
                self.alg
            )));
        }
        let salt = canonical_base64url_decode(&self.salt).map_err(|error| {
            BackupV2Error::InvalidCatalog(format!("invalid v2 KDF salt: {error}"))
        })?;
        if salt.len() != BACKUP_V2_KDF_SALT_LEN {
            return Err(BackupV2Error::InvalidCatalog(format!(
                "v2 KDF salt must decode to {BACKUP_V2_KDF_SALT_LEN} bytes"
            )));
        }
        if self.m_cost < 19_456
            || self.m_cost > 4 * 1024 * 1024
            || self.t_cost < 2
            || self.t_cost > 64
            || self.p_cost == 0
            || self.p_cost > 16
            || self.m_cost < 8 * self.p_cost
        {
            return Err(BackupV2Error::InvalidCatalog(
                "v2 KDF parameters are outside the accepted Argon2id bounds".into(),
            ));
        }
        Ok(())
    }

    /// Derives the 32-byte collection root key: Argon2id(passphrase raw bytes, salt, v0x13).
    pub fn derive_root_key(
        &self,
        passphrase: &RecoveryPassphrase,
    ) -> Result<Zeroizing<[u8; BACKUP_V2_KEY_LEN]>, BackupV2Error> {
        self.validate()?;
        let salt = canonical_base64url_decode(&self.salt).map_err(|error| {
            BackupV2Error::InvalidCatalog(format!("invalid v2 KDF salt: {error}"))
        })?;
        let params = Params::new(self.m_cost, self.t_cost, self.p_cost, Some(32))
            .map_err(|error| BackupV2Error::Crypto(format!("v2 Argon2id params: {error}")))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut root = Zeroizing::new([0u8; BACKUP_V2_KEY_LEN]);
        argon2
            .hash_password_into(passphrase.as_bytes(), &salt, &mut root[..])
            .map_err(|error| BackupV2Error::Crypto(format!("v2 Argon2id derivation: {error}")))?;
        Ok(root)
    }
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
    /// Collection identifier (also the deterministic access-authority input).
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
    /// Optional recovery authority Ed25519 did:key.
    pub recovery_authority: Option<String>,
    /// Passphrase-derived read-only collection access authority Ed25519 did:key.
    pub backup_access_authority: String,
    /// Per-collection KDF parameters and salt.
    pub kdf: BackupV2KdfParams,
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
    if value.is_empty()
        || value.len() > BACKUP_V2_MAX_BACKUP_SET_ID_LEN
        || value
            .bytes()
            .any(|b| b.is_ascii_control() || b == b'/' || b == b'\\')
    {
        return Err(
            "backup_set_id must be non-empty, at most 512 bytes, with no control characters or slashes"
                .into(),
        );
    }
    Ok(())
}

fn validate_did_key(field: &str, value: &str) -> Result<(), String> {
    decode_did_key_pubkey(value)
        .map_err(|error| format!("{field} must be an Ed25519 did:key: {error}"))?;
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
    let mut aad = Vec::with_capacity(BACKUP_V2_OBJECT_AAD_DOMAIN.len() + context.len());
    aad.extend_from_slice(BACKUP_V2_OBJECT_AAD_DOMAIN);
    aad.extend_from_slice(context);
    aad
}

fn derive_object_key(
    root_key: &Zeroizing<[u8; 32]>,
    context: &[u8],
) -> Result<Zeroizing<[u8; 32]>, BackupV2Error> {
    let mut info = Vec::with_capacity(BACKUP_V2_OBJECT_KEY_INFO.len() + context.len());
    info.extend_from_slice(BACKUP_V2_OBJECT_KEY_INFO);
    info.extend_from_slice(context);
    let hkdf = Hkdf::<Sha256>::new(None, &root_key[..]);
    let mut key = Zeroizing::new([0u8; BACKUP_V2_KEY_LEN]);
    hkdf.expand(&info, &mut key[..])
        .map_err(|_| BackupV2Error::Crypto("HKDF-SHA256 expand failed".into()))?;
    Ok(key)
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
    /// Builds a new empty revision-1 catalog and derives its deterministic access authority from
    /// `passphrase + backup_set_id` via the shared [`BackupAccessAuthority`] helper.
    pub fn build(
        passphrase: &RecoveryPassphrase,
        backup_set_id: impl Into<String>,
        person_id: PersonId,
        owner_authority: impl Into<String>,
        recovery_authority: Option<String>,
        created_at: impl Into<String>,
    ) -> Result<Self, BackupV2Error> {
        let backup_set_id = backup_set_id.into();
        let owner_authority = owner_authority.into();
        let created_at = created_at.into();
        validate_backup_set_id(&backup_set_id).map_err(invalid_catalog)?;
        validate_created_at("created_at", &created_at).map_err(invalid_catalog)?;
        let access_authority = BackupAccessAuthority::derive(passphrase, &backup_set_id)
            .map_err(|error| BackupV2Error::Crypto(error.to_string()))?;
        let catalog = Self {
            profile: PERSON_BACKUP_CATALOG_PROFILE.into(),
            backup_set_id,
            person_id,
            catalog_revision: 1,
            created_at: created_at.clone(),
            updated_at: created_at,
            identity: Vec::new(),
            identity_latest: BTreeMap::new(),
            private_blocks: Vec::new(),
            owner_authority,
            recovery_authority,
            backup_access_authority: access_authority.did().to_string(),
            kdf: BackupV2KdfParams::generate()?,
            previous_catalog_digest: None,
            owner_signature: None,
        };
        catalog.validate_structure()?;
        Ok(catalog)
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
        if let Some(recovery_authority) = &self.recovery_authority {
            validate_did_key("recovery_authority", recovery_authority).map_err(invalid_catalog)?;
            if recovery_authority == &self.owner_authority {
                return Err(invalid_catalog(
                    "recovery_authority must differ from owner_authority",
                ));
            }
        }
        validate_did_key("backup_access_authority", &self.backup_access_authority)
            .map_err(invalid_catalog)?;
        if self.backup_access_authority == self.owner_authority
            || self.recovery_authority.as_deref() == Some(self.backup_access_authority.as_str())
        {
            return Err(invalid_catalog(
                "backup_access_authority must differ from owner_authority and recovery_authority",
            ));
        }
        self.kdf.validate()?;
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
    /// `PersonBackupCatalog-v2-owner\n{backup_set_id}\n{catalog_revision}\n{catalog_digest}\n{owner_authority}\n`.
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
        let is_recovery = self.recovery_authority.as_deref() == Some(authority);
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
                if let Some(recovery_authority) = self.recovery_authority.as_deref()
                    && self.verify_owner_signature_with(recovery_authority).is_ok()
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

    /// Seals a new identity snapshot at `catalog_revision + 1` for this catalog.
    pub fn seal_identity_snapshot(
        &self,
        passphrase: &RecoveryPassphrase,
        host_id: impl Into<String>,
        identity_version: u64,
        parent_version: Option<u64>,
        created_at: impl Into<String>,
        snapshot: BackupStoreSnapshot,
    ) -> Result<IdentitySnapshot, BackupV2Error> {
        IdentitySnapshot::seal(
            self,
            passphrase,
            host_id,
            identity_version,
            parent_version,
            created_at,
            snapshot,
        )
    }

    /// Seals a new private data block at `catalog_revision + 1` for this catalog.
    pub fn seal_private_block(
        &self,
        passphrase: &RecoveryPassphrase,
        date: impl Into<String>,
        timezone: impl Into<String>,
        sequence: u64,
        created_at: impl Into<String>,
        data: serde_json::Value,
    ) -> Result<PrivateDataBlock, BackupV2Error> {
        PrivateDataBlock::seal(self, passphrase, date, timezone, sequence, created_at, data)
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

    /// Seals a complete did-sdk store snapshot at the catalog's next revision.
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        catalog: &BackupCatalog,
        passphrase: &RecoveryPassphrase,
        host_id: impl Into<String>,
        identity_version: u64,
        parent_version: Option<u64>,
        created_at: impl Into<String>,
        snapshot: BackupStoreSnapshot,
    ) -> Result<Self, BackupV2Error> {
        catalog.validate_structure()?;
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
        let plaintext = canonical_json(
            &serde_json::to_value(&payload)
                .map_err(|error| BackupV2Error::Serialization(error.to_string()))?,
        )
        .into_bytes();
        let digest = content_digest(&plaintext);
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
        let root = catalog.kdf.derive_root_key(passphrase)?;
        let key = derive_object_key(&root, &context)?;
        let ciphertext = encrypt_aead(&key, &nonce_bytes, &plaintext, &aad)
            .map_err(|error| BackupV2Error::Crypto(error.to_string()))?;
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

    /// Opens and authenticates this snapshot against `catalog` and the recovery passphrase.
    ///
    /// Requires a valid signed catalog and an exact matching catalog reference (same host,
    /// version, digest, size, created_at, parent_version and catalog_revision).
    pub fn open(
        &self,
        passphrase: &RecoveryPassphrase,
        catalog: &BackupCatalog,
    ) -> Result<IdentitySnapshotPayload, BackupV2Error> {
        self.validate_structure()?;
        catalog.validate_structure()?;
        catalog.verify_owner_or_recovery_signature()?;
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
        let root = catalog.kdf.derive_root_key(passphrase)?;
        let key = derive_object_key(&root, &context)?;
        let nonce = decode_nonce(&self.nonce, invalid_snapshot)?;
        let ciphertext = decode_ciphertext(&self.ciphertext, invalid_snapshot)?;
        let plaintext = decrypt_aead(&key, &nonce, &ciphertext, &aad)
            .map_err(|_| BackupV2Error::DecryptionFailed)?;
        if content_digest(&plaintext) != self.digest || plaintext.len() as u64 != self.size {
            return Err(BackupV2Error::DigestMismatch);
        }
        let payload: IdentitySnapshotPayload = serde_json::from_slice(&plaintext)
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
        passphrase: &RecoveryPassphrase,
        date: impl Into<String>,
        timezone: impl Into<String>,
        sequence: u64,
        created_at: impl Into<String>,
        data: serde_json::Value,
    ) -> Result<Self, BackupV2Error> {
        catalog.validate_structure()?;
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
        let digest = content_digest(&plaintext);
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
        let root = catalog.kdf.derive_root_key(passphrase)?;
        let key = derive_object_key(&root, &context)?;
        let ciphertext = encrypt_aead(&key, &nonce_bytes, &plaintext, &aad)
            .map_err(|error| BackupV2Error::Crypto(error.to_string()))?;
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
        passphrase: &RecoveryPassphrase,
        catalog: &BackupCatalog,
    ) -> Result<PrivateDataBlockPayload, BackupV2Error> {
        self.validate_structure()?;
        catalog.validate_structure()?;
        catalog.verify_owner_or_recovery_signature()?;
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
        let root = catalog.kdf.derive_root_key(passphrase)?;
        let key = derive_object_key(&root, &context)?;
        let nonce = decode_nonce(&self.nonce, invalid_block)?;
        let ciphertext = decode_ciphertext(&self.ciphertext, invalid_block)?;
        let plaintext = decrypt_aead(&key, &nonce, &ciphertext, &aad)
            .map_err(|_| BackupV2Error::DecryptionFailed)?;
        if content_digest(&plaintext) != self.digest || plaintext.len() as u64 != self.size {
            return Err(BackupV2Error::DigestMismatch);
        }
        let payload: PrivateDataBlockPayload = serde_json::from_slice(&plaintext)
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
