//! Person backup collection authorization and collection capability wire contract (`08` §3).
//!
//! The Backup Service uses one closed JSON authorization object for collection binding,
//! read/write requests and binding probes. This module owns the exact profile, field presence
//! rules, canonical NUL signing input, role-specific signing and verification helpers, the
//! authorization/body digest domains and collection writer-authority derivation.
//!
//! It is wire-level only. Currentness bundles, collection ledgers, nonce consumption, quotas,
//! HTTP transport and Backup Service state machines are owned by the service/App.

use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::PersonId;
use crate::backup_v2::{
    PERSON_BACKUP_IDENTITY_PAYLOAD_V2_PROFILE, catalog_object_ref, identity_snapshot_ref,
    private_data_block_ref,
};
use crate::crypto::ed25519::{public_key_from_seed, sign_with_seed};
use crate::crypto::encode_did_key;
use crate::keyvault_core::crypto::blake2::blake2b256;
use crate::keyvault_core::crypto::decode_did_key_pubkey;
use crate::keyvault_core::sd::{canonical_base64url_decode, canonical_json};
use crate::person_control::{content_digest, sign_object, verify_object_signature};
use crate::recovery_factor::CollectionKeyMaterial;

/// Exact profile and NUL signing domain of a backup authorization object.
pub const PERSON_BACKUP_AUTHORIZATION_PROFILE: &str = "aimail.person-backup.authorization/v1";
/// Signing domain of a backup authorization object (equal to its profile).
pub const PERSON_BACKUP_AUTHORIZATION_SIGNING_DOMAIN: &str = PERSON_BACKUP_AUTHORIZATION_PROFILE;
/// Digest domain of the complete signed backup authorization (binding/request identity).
pub const PERSON_BACKUP_AUTHORIZATION_DIGEST_DOMAIN: &str =
    "aimail.person-backup.authorization.digest/v1";
/// Digest domain of a parsed backup request body.
pub const PERSON_BACKUP_REQUEST_BODY_DIGEST_DOMAIN: &str = "aimail.person-backup.request-body/v1";
/// Domain of the collection writer-authority seed derivation.
pub const PERSON_BACKUP_WRITER_AUTHORITY_DOMAIN: &str = "aimail.person-backup.writer-authority/v1";
/// Exact `operation=collection_binding` value.
pub const PERSON_BACKUP_OPERATION_COLLECTION_BINDING: &str = "collection_binding";
/// Exact `operation=request` value.
pub const PERSON_BACKUP_OPERATION_REQUEST: &str = "request";
/// Exact `operation=binding_probe` value.
pub const PERSON_BACKUP_OPERATION_BINDING_PROBE: &str = "binding_probe";
/// Exact writer collection capability.
pub const PERSON_BACKUP_CAPABILITY_WRITER: &str = "writer";
/// Exact reader/archive collection capability.
pub const PERSON_BACKUP_CAPABILITY_READER: &str = "reader";
/// Exact payload class for a catalog write.
pub const PERSON_BACKUP_PAYLOAD_CLASS_CATALOG: &str = "aimail.person-backup.catalog";
/// Exact payload class for a v2 identity-snapshot write.
pub const PERSON_BACKUP_PAYLOAD_CLASS_IDENTITY_PAYLOAD_V2: &str =
    PERSON_BACKUP_IDENTITY_PAYLOAD_V2_PROFILE;
/// Exact payload class for a private-block write.
pub const PERSON_BACKUP_PAYLOAD_CLASS_PRIVATE_BLOCK: &str = "aimail.person-backup.private-block";
/// Symmetric first-acceptance clock window for `issued_at` (seconds).
pub const PERSON_BACKUP_AUTHORIZATION_MAX_CLOCK_SKEW_SECS: u64 = 300;

/// Closed backup authorization operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupAuthorizationOperation {
    /// Immutable collection binding (Person authority A + target HostKey).
    CollectionBinding,
    /// Bound collection read/write request.
    Request,
    /// First authenticated binding fetch by a collection reader/writer.
    BindingProbe,
}

impl BackupAuthorizationOperation {
    /// Exact wire value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CollectionBinding => PERSON_BACKUP_OPERATION_COLLECTION_BINDING,
            Self::Request => PERSON_BACKUP_OPERATION_REQUEST,
            Self::BindingProbe => PERSON_BACKUP_OPERATION_BINDING_PROBE,
        }
    }
}

/// Collection capability selected by a request or binding probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BackupCapability {
    /// Collection writer capability (`owner_authority`).
    Writer,
    /// Collection reader/archive capability (`backup_access_authority`).
    Reader,
}

impl BackupCapability {
    /// Exact wire value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Writer => PERSON_BACKUP_CAPABILITY_WRITER,
            Self::Reader => PERSON_BACKUP_CAPABILITY_READER,
        }
    }
}

/// Exact HTTP method covered by a request authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BackupHttpMethod {
    /// `GET`.
    #[serde(rename = "GET")]
    Get,
    /// `PUT`.
    #[serde(rename = "PUT")]
    Put,
    /// `POST`.
    #[serde(rename = "POST")]
    Post,
}

impl BackupHttpMethod {
    /// Exact wire value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Put => "PUT",
            Self::Post => "POST",
        }
    }

    /// Whether this method carries a request body and requires a HostKey signature.
    #[must_use]
    pub const fn is_write(self) -> bool {
        matches!(self, Self::Put | Self::Post)
    }
}

/// Exact payload class for a write request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BackupPayloadClass {
    /// `aimail.person-backup.catalog`.
    #[serde(rename = "aimail.person-backup.catalog")]
    Catalog,
    /// `aimail.person-backup.identity-payload/v2`.
    #[serde(rename = "aimail.person-backup.identity-payload/v2")]
    IdentityPayloadV2,
    /// `aimail.person-backup.private-block`.
    #[serde(rename = "aimail.person-backup.private-block")]
    PrivateBlock,
}

impl BackupPayloadClass {
    /// Exact wire value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Catalog => PERSON_BACKUP_PAYLOAD_CLASS_CATALOG,
            Self::IdentityPayloadV2 => PERSON_BACKUP_PAYLOAD_CLASS_IDENTITY_PAYLOAD_V2,
            Self::PrivateBlock => PERSON_BACKUP_PAYLOAD_CLASS_PRIVATE_BLOCK,
        }
    }
}

/// Backup authorization wire validation, signing or verification error.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum BackupAuthorizationError {
    /// A field is malformed, missing, present when forbidden or otherwise invalid.
    #[error("invalid {field}: {reason}")]
    InvalidField {
        /// Wire field name.
        field: &'static str,
        /// Public reason.
        reason: String,
    },
    /// A signature is malformed or does not verify for its role.
    #[error("invalid signature for {0}")]
    InvalidSignature(&'static str),
    /// The selected capability/role cannot sign this operation or request method.
    #[error("capability or role not allowed: {0}")]
    CapabilityNotAllowed(&'static str),
    /// Canonical serialization failed before signing or hashing.
    #[error("backup authorization serialization failed: {0}")]
    Serialization(String),
}

fn invalid(field: &'static str, reason: impl Into<String>) -> BackupAuthorizationError {
    BackupAuthorizationError::InvalidField {
        field,
        reason: reason.into(),
    }
}

fn serialization(error: serde_json::Error) -> BackupAuthorizationError {
    BackupAuthorizationError::Serialization(error.to_string())
}

fn deserialize_present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn validate_nonce64(field: &'static str, value: &str) -> Result<(), BackupAuthorizationError> {
    if !is_lower_hex(value, 64) {
        return Err(invalid(field, "must be 64 lowercase hex characters"));
    }
    Ok(())
}

fn validate_signature_hex(
    field: &'static str,
    value: &str,
) -> Result<(), BackupAuthorizationError> {
    if !is_lower_hex(value, 128) {
        return Err(invalid(field, "must be 128 lowercase hex characters"));
    }
    Ok(())
}

fn validate_digest(field: &'static str, value: &str) -> Result<(), BackupAuthorizationError> {
    let Some(hex_part) = value.strip_prefix("blake2b:") else {
        return Err(invalid(field, "must be blake2b:<64 lowercase hex>"));
    };
    if !is_lower_hex(hex_part, 64) {
        return Err(invalid(field, "must be blake2b:<64 lowercase hex>"));
    }
    Ok(())
}

fn validate_hia_id(field: &'static str, value: &str) -> Result<(), BackupAuthorizationError> {
    let Some(hex_part) = value.strip_prefix("0x") else {
        return Err(invalid(field, "must be 0x<64 lowercase hex>"));
    };
    if !is_lower_hex(hex_part, 64) {
        return Err(invalid(field, "must be 0x<64 lowercase hex>"));
    }
    Ok(())
}

fn validate_exact_person_id(
    field: &'static str,
    value: &str,
) -> Result<(), BackupAuthorizationError> {
    let Some(hex_part) = value.strip_prefix("person:") else {
        return Err(invalid(field, "must be person:<32 lowercase hex>"));
    };
    if !is_lower_hex(hex_part, 32) {
        return Err(invalid(field, "must be person:<32 lowercase hex>"));
    }
    Ok(())
}

fn validate_ed25519_did_key(
    field: &'static str,
    value: &str,
) -> Result<(), BackupAuthorizationError> {
    decode_did_key_pubkey(value).map_err(|_| invalid(field, "must be an Ed25519 did:key"))?;
    Ok(())
}

fn validate_backup_set_id(value: &str) -> Result<(), BackupAuthorizationError> {
    if value.len() != 43 {
        return Err(invalid(
            "backup_set_id",
            "must be the 43-character unpadded base64url collection handle",
        ));
    }
    let bytes = canonical_base64url_decode(value)
        .map_err(|_| invalid("backup_set_id", "must be canonical unpadded base64url"))?;
    if bytes.len() != 32 {
        return Err(invalid("backup_set_id", "must decode to exactly 32 bytes"));
    }
    Ok(())
}

fn validate_catalog_salt(value: &str) -> Result<(), BackupAuthorizationError> {
    let bytes = canonical_base64url_decode(value)
        .map_err(|_| invalid("catalog_salt", "must be canonical unpadded base64url"))?;
    if bytes.len() != 16 {
        return Err(invalid("catalog_salt", "must decode to exactly 16 bytes"));
    }
    Ok(())
}

fn validate_created_at(field: &'static str, value: &str) -> Result<(), BackupAuthorizationError> {
    crate::vc::parse_rfc3339_nanos(value).map_err(|error| invalid(field, error.to_string()))?;
    Ok(())
}

fn validate_request_target(
    field: &'static str,
    value: &str,
) -> Result<(), BackupAuthorizationError> {
    if value.is_empty()
        || !value.starts_with('/')
        || value.contains('#')
        || !value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
    {
        return Err(invalid(
            field,
            "must be an absolute ASCII path/query with no fragment",
        ));
    }
    Ok(())
}

fn parse_positive_decimal(value: &str) -> Option<u64> {
    if value.is_empty()
        || !value.bytes().all(|byte| byte.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return None;
    }
    let parsed = value.parse::<u64>().ok()?;
    (parsed > 0).then_some(parsed)
}

fn validate_positive_date(value: &str) -> bool {
    if value.len() != 10 {
        return false;
    }
    let bytes = value.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    if !bytes
        .iter()
        .enumerate()
        .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit())
    {
        return false;
    }
    crate::vc::parse_rfc3339_nanos(&format!("{value}T00:00:00Z")).is_ok()
}

fn validate_object_ref(
    payload_class: BackupPayloadClass,
    backup_set_id: &str,
    host_id: Option<&str>,
    object_ref: &str,
) -> Result<(), BackupAuthorizationError> {
    let parts: Vec<&str> = object_ref.split('/').collect();
    let valid = match payload_class {
        BackupPayloadClass::Catalog => {
            parts.len() == 3
                && parts[0] == "catalog"
                && parts[1] == backup_set_id
                && parse_positive_decimal(parts[2]).is_some()
                && object_ref
                    == catalog_object_ref(
                        backup_set_id,
                        parse_positive_decimal(parts[2]).unwrap_or(0),
                    )
        }
        BackupPayloadClass::IdentityPayloadV2 => {
            parts.len() == 4
                && parts[0] == "identity"
                && parts[1] == backup_set_id
                && host_id == Some(parts[2])
                && parse_positive_decimal(parts[3]).is_some()
                && object_ref
                    == identity_snapshot_ref(
                        backup_set_id,
                        parts[2],
                        parse_positive_decimal(parts[3]).unwrap_or(0),
                    )
        }
        BackupPayloadClass::PrivateBlock => {
            parts.len() == 4
                && parts[0] == "private"
                && parts[1] == backup_set_id
                && validate_positive_date(parts[2])
                && parse_positive_decimal(parts[3]).is_some()
                && object_ref
                    == private_data_block_ref(
                        backup_set_id,
                        parts[2],
                        parse_positive_decimal(parts[3]).unwrap_or(0),
                    )
        }
    };
    if !valid {
        return Err(invalid(
            "object_ref",
            "must be the canonical reference for its payload class and collection",
        ));
    }
    Ok(())
}

fn require_present(field: &'static str, present: bool) -> Result<(), BackupAuthorizationError> {
    if present {
        Ok(())
    } else {
        Err(invalid(field, "is required for this operation"))
    }
}

fn require_absent(field: &'static str, present: bool) -> Result<(), BackupAuthorizationError> {
    if present {
        Err(invalid(field, "must be absent for this operation"))
    } else {
        Ok(())
    }
}

fn validate_distinct_dids<'a>(
    field: &'static str,
    values: impl IntoIterator<Item = &'a str>,
) -> Result<(), BackupAuthorizationError> {
    let mut seen = BTreeSet::new();
    for value in values {
        if !seen.insert(value) {
            return Err(invalid(
                field,
                "authority and Host did:key values must be pairwise distinct",
            ));
        }
    }
    Ok(())
}

/// Closed Backup Service authorization envelope (`08` §3).
///
/// All absent optional members are omitted on serialization and explicit `null` is rejected.
/// The operation-specific presence, role/signature and capability rules are enforced by
/// [`BackupAuthorization::validate`] and the signing/verification helpers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupAuthorization {
    /// Exactly [`PERSON_BACKUP_AUTHORIZATION_PROFILE`].
    pub profile: String,
    /// Selected operation.
    pub operation: BackupAuthorizationOperation,
    /// Canonical 43-character unpadded base64url collection handle.
    pub backup_set_id: String,
    /// Fresh 64-lowercase-hex authorization nonce.
    pub nonce: String,
    /// Unsigned Unix-seconds authorization time (non-zero).
    pub issued_at: u64,
    /// PersonID (collection_binding and request).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub person_id: Option<PersonId>,
    /// Current Person authority A0/A1 Ed25519 did:key.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub person_authority: Option<String>,
    /// Current recovery authority R0/R1 Ed25519 did:key.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub recovery_authority: Option<String>,
    /// Bound/request HostID Ed25519 did:key.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub host_id: Option<String>,
    /// Current HostKeyBinding hash.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub host_key_binding_hash: Option<String>,
    /// Current HIA ID `0x...`.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub hia_id: Option<String>,
    /// Current PCS epoch.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub pcs_epoch: Option<u64>,
    /// Current PCS authority state digest.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub pcs_state_digest: Option<String>,
    /// Collection writer authority (`owner_authority`).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub owner_authority: Option<String>,
    /// Collection read/archive authority (`backup_access_authority`).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub backup_access_authority: Option<String>,
    /// Canonical unpadded base64url of the 16-byte catalog salt.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub catalog_salt: Option<String>,
    /// Exact catalog RFC3339 creation timestamp.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub catalog_created_at: Option<String>,
    /// Digest of the empty revision-1 catalog.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub initial_catalog_digest: Option<String>,
    /// Exact stored collection_binding authorization digest.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub collection_binding_digest: Option<String>,
    /// Selected collection capability.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub capability: Option<BackupCapability>,
    /// Exact HTTP method.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub method: Option<BackupHttpMethod>,
    /// Exact request path/query, no fragment.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub target: Option<String>,
    /// Digest of the parsed write body (PUT/POST only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub body_digest: Option<String>,
    /// Exact write payload class (PUT/POST only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub payload_class: Option<BackupPayloadClass>,
    /// Canonical write object reference (PUT/POST only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub object_ref: Option<String>,
    /// Person authority A signature (collection_binding and identity request).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub person_authority_signature: Option<String>,
    /// HostKey signature (collection_binding and write requests).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub host_key_signature: Option<String>,
    /// Collection capability signature (request and binding_probe).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub capability_signature: Option<String>,
}

impl BackupAuthorization {
    /// Exact binding/probe target for a collection binding fetch.
    #[must_use]
    pub fn binding_probe_target(backup_set_id: &str) -> String {
        format!("/person-backups/{backup_set_id}/binding")
    }

    fn require_binding_identity_fields(&self) -> Result<(), BackupAuthorizationError> {
        require_present("person_id", self.person_id.is_some())?;
        require_present("person_authority", self.person_authority.is_some())?;
        require_present("recovery_authority", self.recovery_authority.is_some())?;
        require_present("host_id", self.host_id.is_some())?;
        require_present(
            "host_key_binding_hash",
            self.host_key_binding_hash.is_some(),
        )?;
        require_present("hia_id", self.hia_id.is_some())?;
        require_present("pcs_epoch", self.pcs_epoch.is_some())?;
        require_present("pcs_state_digest", self.pcs_state_digest.is_some())
    }

    fn forbid_binding_only_fields(&self) -> Result<(), BackupAuthorizationError> {
        require_absent("owner_authority", self.owner_authority.is_some())?;
        require_absent(
            "backup_access_authority",
            self.backup_access_authority.is_some(),
        )?;
        require_absent("catalog_salt", self.catalog_salt.is_some())?;
        require_absent("catalog_created_at", self.catalog_created_at.is_some())?;
        require_absent(
            "initial_catalog_digest",
            self.initial_catalog_digest.is_some(),
        )
    }

    fn require_binding_only_fields(&self) -> Result<(), BackupAuthorizationError> {
        require_present("owner_authority", self.owner_authority.is_some())?;
        require_present(
            "backup_access_authority",
            self.backup_access_authority.is_some(),
        )?;
        require_present("catalog_salt", self.catalog_salt.is_some())?;
        require_present("catalog_created_at", self.catalog_created_at.is_some())?;
        require_present(
            "initial_catalog_digest",
            self.initial_catalog_digest.is_some(),
        )
    }

    fn forbid_request_write_fields(&self) -> Result<(), BackupAuthorizationError> {
        require_absent("body_digest", self.body_digest.is_some())?;
        require_absent("payload_class", self.payload_class.is_some())?;
        require_absent("object_ref", self.object_ref.is_some())
    }

    fn validate_unsigned_fields(&self) -> Result<(), BackupAuthorizationError> {
        if self.profile != PERSON_BACKUP_AUTHORIZATION_PROFILE {
            return Err(invalid(
                "profile",
                format!("must be exactly {PERSON_BACKUP_AUTHORIZATION_PROFILE}"),
            ));
        }
        validate_backup_set_id(&self.backup_set_id)?;
        validate_nonce64("nonce", &self.nonce)?;
        if self.issued_at == 0 {
            return Err(invalid("issued_at", "must be non-zero"));
        }
        match self.operation {
            BackupAuthorizationOperation::CollectionBinding => {
                self.require_binding_identity_fields()?;
                self.require_binding_only_fields()?;
                require_absent(
                    "collection_binding_digest",
                    self.collection_binding_digest.is_some(),
                )?;
                require_absent("capability", self.capability.is_some())?;
                require_absent("method", self.method.is_some())?;
                require_absent("target", self.target.is_some())?;
                self.forbid_request_write_fields()?;
            }
            BackupAuthorizationOperation::Request => {
                self.require_binding_identity_fields()?;
                self.forbid_binding_only_fields()?;
                require_present(
                    "collection_binding_digest",
                    self.collection_binding_digest.is_some(),
                )?;
                require_present("capability", self.capability.is_some())?;
                require_present("method", self.method.is_some())?;
                require_present("target", self.target.is_some())?;
                let method = self
                    .method
                    .ok_or_else(|| invalid("method", "is required for a request"))?;
                if method.is_write() {
                    require_present("body_digest", self.body_digest.is_some())?;
                    require_present("payload_class", self.payload_class.is_some())?;
                    require_present("object_ref", self.object_ref.is_some())?;
                    if self.capability == Some(BackupCapability::Reader) {
                        return Err(BackupAuthorizationError::CapabilityNotAllowed(
                            "reader capability cannot authorize a write request",
                        ));
                    }
                    if self.payload_class == Some(BackupPayloadClass::IdentityPayloadV2)
                        && method != BackupHttpMethod::Put
                    {
                        return Err(invalid(
                            "payload_class",
                            "identity-payload/v2 is accepted only for a PUT request",
                        ));
                    }
                } else {
                    self.forbid_request_write_fields()?;
                }
            }
            BackupAuthorizationOperation::BindingProbe => {
                require_present("capability", self.capability.is_some())?;
                require_present("method", self.method.is_some())?;
                require_present("target", self.target.is_some())?;
                require_absent("person_id", self.person_id.is_some())?;
                require_absent("person_authority", self.person_authority.is_some())?;
                require_absent("recovery_authority", self.recovery_authority.is_some())?;
                require_absent("host_id", self.host_id.is_some())?;
                require_absent(
                    "host_key_binding_hash",
                    self.host_key_binding_hash.is_some(),
                )?;
                require_absent("hia_id", self.hia_id.is_some())?;
                require_absent("pcs_epoch", self.pcs_epoch.is_some())?;
                require_absent("pcs_state_digest", self.pcs_state_digest.is_some())?;
                self.forbid_binding_only_fields()?;
                require_absent(
                    "collection_binding_digest",
                    self.collection_binding_digest.is_some(),
                )?;
                self.forbid_request_write_fields()?;
                if self.method != Some(BackupHttpMethod::Get) {
                    return Err(invalid("method", "binding_probe method must be GET"));
                }
                let expected = Self::binding_probe_target(&self.backup_set_id);
                if self.target.as_deref() != Some(expected.as_str()) {
                    return Err(invalid(
                        "target",
                        "binding_probe target must be exactly the binding route for backup_set_id",
                    ));
                }
            }
        }
        self.validate_present_field_shapes()
    }

    fn validate_present_field_shapes(&self) -> Result<(), BackupAuthorizationError> {
        if let Some(person_id) = &self.person_id {
            validate_exact_person_id("person_id", person_id.as_str())?;
        }
        for (field, value) in [
            ("person_authority", self.person_authority.as_deref()),
            ("recovery_authority", self.recovery_authority.as_deref()),
            ("host_id", self.host_id.as_deref()),
            ("owner_authority", self.owner_authority.as_deref()),
            (
                "backup_access_authority",
                self.backup_access_authority.as_deref(),
            ),
        ] {
            if let Some(value) = value {
                validate_ed25519_did_key(field, value)?;
            }
        }
        if let Some(value) = &self.host_key_binding_hash {
            validate_digest("host_key_binding_hash", value)?;
        }
        if let Some(value) = &self.hia_id {
            validate_hia_id("hia_id", value)?;
        }
        if self.pcs_epoch == Some(0) {
            return Err(invalid("pcs_epoch", "must be a valid current PCS epoch"));
        }
        if let Some(value) = &self.pcs_state_digest {
            validate_digest("pcs_state_digest", value)?;
        }
        if let Some(value) = &self.catalog_salt {
            validate_catalog_salt(value)?;
        }
        if let Some(value) = &self.catalog_created_at {
            validate_created_at("catalog_created_at", value)?;
        }
        if let Some(value) = &self.initial_catalog_digest {
            validate_digest("initial_catalog_digest", value)?;
        }
        if let Some(value) = &self.collection_binding_digest {
            validate_digest("collection_binding_digest", value)?;
        }
        if let Some(value) = &self.target {
            validate_request_target("target", value)?;
        }
        if let Some(value) = &self.body_digest {
            validate_digest("body_digest", value)?;
        }
        if let Some(object_ref) = &self.object_ref {
            let Some(payload_class) = self.payload_class else {
                return Err(invalid("payload_class", "is required with object_ref"));
            };
            validate_object_ref(
                payload_class,
                &self.backup_set_id,
                self.host_id.as_deref(),
                object_ref,
            )?;
        }
        match self.operation {
            BackupAuthorizationOperation::CollectionBinding => {
                validate_distinct_dids(
                    "collection_binding",
                    [
                        self.owner_authority.as_deref().unwrap_or_default(),
                        self.backup_access_authority.as_deref().unwrap_or_default(),
                        self.person_authority.as_deref().unwrap_or_default(),
                        self.recovery_authority.as_deref().unwrap_or_default(),
                        self.host_id.as_deref().unwrap_or_default(),
                    ],
                )?;
            }
            BackupAuthorizationOperation::Request => {
                validate_distinct_dids(
                    "request",
                    [
                        self.person_authority.as_deref().unwrap_or_default(),
                        self.recovery_authority.as_deref().unwrap_or_default(),
                        self.host_id.as_deref().unwrap_or_default(),
                    ],
                )?;
            }
            BackupAuthorizationOperation::BindingProbe => {}
        }
        Ok(())
    }

    fn validate_signature_fields(&self) -> Result<(), BackupAuthorizationError> {
        match self.operation {
            BackupAuthorizationOperation::CollectionBinding => {
                require_present(
                    "person_authority_signature",
                    self.person_authority_signature.is_some(),
                )?;
                require_present("host_key_signature", self.host_key_signature.is_some())?;
                require_absent("capability_signature", self.capability_signature.is_some())?;
            }
            BackupAuthorizationOperation::Request => {
                require_present("capability_signature", self.capability_signature.is_some())?;
                if self.method.is_some_and(BackupHttpMethod::is_write) {
                    require_present("host_key_signature", self.host_key_signature.is_some())?;
                    if self.payload_class == Some(BackupPayloadClass::IdentityPayloadV2) {
                        require_present(
                            "person_authority_signature",
                            self.person_authority_signature.is_some(),
                        )?;
                    } else {
                        require_absent(
                            "person_authority_signature",
                            self.person_authority_signature.is_some(),
                        )?;
                    }
                } else {
                    require_absent("host_key_signature", self.host_key_signature.is_some())?;
                    require_absent(
                        "person_authority_signature",
                        self.person_authority_signature.is_some(),
                    )?;
                }
            }
            BackupAuthorizationOperation::BindingProbe => {
                require_present("capability_signature", self.capability_signature.is_some())?;
                require_absent("host_key_signature", self.host_key_signature.is_some())?;
                require_absent(
                    "person_authority_signature",
                    self.person_authority_signature.is_some(),
                )?;
            }
        }
        for (field, signature) in [
            (
                "person_authority_signature",
                self.person_authority_signature.as_deref(),
            ),
            ("host_key_signature", self.host_key_signature.as_deref()),
            ("capability_signature", self.capability_signature.as_deref()),
        ] {
            if let Some(signature) = signature {
                validate_signature_hex(field, signature)?;
            }
        }
        Ok(())
    }

    fn unsigned_value(&self) -> Result<Value, BackupAuthorizationError> {
        let mut value = serde_json::to_value(self).map_err(serialization)?;
        let object = value.as_object_mut().ok_or_else(|| {
            BackupAuthorizationError::Serialization("expected a JSON object".into())
        })?;
        object.remove("person_authority_signature");
        object.remove("host_key_signature");
        object.remove("capability_signature");
        Ok(value)
    }

    fn verify_role_signature(
        &self,
        signature: &str,
        signer_did: &str,
        context: &'static str,
    ) -> Result<(), BackupAuthorizationError> {
        let public = decode_did_key_pubkey(signer_did)
            .map_err(|_| invalid("signer", "must be an Ed25519 did:key"))?;
        let unsigned = self.unsigned_value()?;
        verify_object_signature(
            PERSON_BACKUP_AUTHORIZATION_SIGNING_DOMAIN,
            &unsigned,
            &public,
            signature,
            context,
        )
        .map_err(|_| BackupAuthorizationError::InvalidSignature(context))
    }

    /// Validate all operation-specific presence rules, field shapes and self-contained
    /// Person/Host signatures.
    ///
    /// Capability signatures cannot be verified without the collection binding; check them
    /// with [`BackupAuthorization::verify_capability_signature_with`] or
    /// [`BackupAuthorization::verify_with_binding`].
    pub fn validate(&self) -> Result<(), BackupAuthorizationError> {
        self.validate_unsigned_fields()?;
        self.validate_signature_fields()?;
        if self.person_authority_signature.is_some() {
            self.verify_person_authority_signature()?;
        }
        if self.host_key_signature.is_some() {
            self.verify_host_key_signature()?;
        }
        Ok(())
    }

    /// Require first-acceptance `issued_at` freshness against the verifier clock.
    pub fn validate_at(&self, now: u64) -> Result<(), BackupAuthorizationError> {
        self.validate()?;
        if now.abs_diff(self.issued_at) > PERSON_BACKUP_AUTHORIZATION_MAX_CLOCK_SKEW_SECS {
            return Err(invalid(
                "issued_at",
                "is outside the 300-second authorization clock window",
            ));
        }
        Ok(())
    }

    /// Exact canonical NUL signing input: profile/domain, NUL, canonical JSON without all
    /// signature fields.
    pub fn signing_input(&self) -> Result<Vec<u8>, BackupAuthorizationError> {
        self.validate_unsigned_fields()?;
        let unsigned = self.unsigned_value()?;
        let canonical = canonical_json(&unsigned);
        let mut bytes = Vec::with_capacity(
            PERSON_BACKUP_AUTHORIZATION_SIGNING_DOMAIN.len() + 1 + canonical.len(),
        );
        bytes.extend_from_slice(PERSON_BACKUP_AUTHORIZATION_SIGNING_DOMAIN.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(canonical.as_bytes());
        Ok(bytes)
    }

    /// Sign the unsigned bytes as Person authority A and return the updated authorization.
    pub fn sign_person_authority(
        mut self,
        person_authority_seed: &[u8; 32],
    ) -> Result<Self, BackupAuthorizationError> {
        self.validate_unsigned_fields()?;
        let allowed = matches!(
            self.operation,
            BackupAuthorizationOperation::CollectionBinding
        ) || (self.operation == BackupAuthorizationOperation::Request
            && self.payload_class == Some(BackupPayloadClass::IdentityPayloadV2));
        if !allowed {
            return Err(BackupAuthorizationError::CapabilityNotAllowed(
                "person authority signature is only allowed for collection_binding and identity request payloads",
            ));
        }
        let signer = self
            .person_authority
            .as_deref()
            .ok_or_else(|| invalid("person_authority", "is required"))?;
        if crate::host::host_id_from_key_seed(person_authority_seed) != signer {
            return Err(invalid(
                "person_authority_seed",
                "signing seed does not match person_authority",
            ));
        }
        let unsigned = self.unsigned_value()?;
        let signature = sign_object(
            PERSON_BACKUP_AUTHORIZATION_SIGNING_DOMAIN,
            &unsigned,
            person_authority_seed,
        )
        .map_err(|error| BackupAuthorizationError::Serialization(error.to_string()))?;
        self.person_authority_signature = Some(signature);
        Ok(self)
    }

    /// Sign the unsigned bytes as the HostKey and return the updated authorization.
    pub fn sign_host_key(
        mut self,
        host_key_seed: &[u8; 32],
    ) -> Result<Self, BackupAuthorizationError> {
        self.validate_unsigned_fields()?;
        let allowed = matches!(
            self.operation,
            BackupAuthorizationOperation::CollectionBinding
        ) || (self.operation == BackupAuthorizationOperation::Request
            && self.method.is_some_and(BackupHttpMethod::is_write));
        if !allowed {
            return Err(BackupAuthorizationError::CapabilityNotAllowed(
                "HostKey signature is only allowed for collection_binding and write requests",
            ));
        }
        let signer = self
            .host_id
            .as_deref()
            .ok_or_else(|| invalid("host_id", "is required"))?;
        if crate::host::host_id_from_key_seed(host_key_seed) != signer {
            return Err(invalid(
                "host_key_seed",
                "signing seed does not match host_id",
            ));
        }
        let unsigned = self.unsigned_value()?;
        let signature = sign_object(
            PERSON_BACKUP_AUTHORIZATION_SIGNING_DOMAIN,
            &unsigned,
            host_key_seed,
        )
        .map_err(|error| BackupAuthorizationError::Serialization(error.to_string()))?;
        self.host_key_signature = Some(signature);
        Ok(self)
    }

    /// Sign the unsigned bytes with the collection writer or reader capability derived from
    /// `material` and return the updated authorization.
    ///
    /// The writer seed is derived internally by [`CollectionKeyMaterial::sign_writer_request_hex`]
    /// and is never exposed or serialized. Reader signatures use the existing access authority.
    pub fn sign_capability_with_material(
        mut self,
        material: &CollectionKeyMaterial,
    ) -> Result<Self, BackupAuthorizationError> {
        self.validate_unsigned_fields()?;
        if !matches!(
            self.operation,
            BackupAuthorizationOperation::Request | BackupAuthorizationOperation::BindingProbe
        ) {
            return Err(BackupAuthorizationError::CapabilityNotAllowed(
                "collection capability signatures are only allowed for request and binding_probe",
            ));
        }
        let capability = self
            .capability
            .ok_or_else(|| invalid("capability", "is required"))?;
        let input = self.signing_input()?;
        let signature = match capability {
            BackupCapability::Writer => material.sign_writer_request_hex(&input),
            BackupCapability::Reader => material.sign_access_request_hex(&input),
        };
        self.capability_signature = Some(signature);
        Ok(self)
    }

    /// Verify the Person authority A signature against `person_authority`.
    pub fn verify_person_authority_signature(&self) -> Result<(), BackupAuthorizationError> {
        self.validate_unsigned_fields()?;
        let signature = self
            .person_authority_signature
            .as_deref()
            .ok_or_else(|| invalid("person_authority_signature", "is missing"))?;
        validate_signature_hex("person_authority_signature", signature)?;
        let signer = self
            .person_authority
            .as_deref()
            .ok_or_else(|| invalid("person_authority", "is required"))?;
        self.verify_role_signature(signature, signer, "person_authority")
    }

    /// Verify the HostKey signature against `host_id`.
    pub fn verify_host_key_signature(&self) -> Result<(), BackupAuthorizationError> {
        self.validate_unsigned_fields()?;
        let signature = self
            .host_key_signature
            .as_deref()
            .ok_or_else(|| invalid("host_key_signature", "is missing"))?;
        validate_signature_hex("host_key_signature", signature)?;
        let signer = self
            .host_id
            .as_deref()
            .ok_or_else(|| invalid("host_id", "is required"))?;
        self.verify_role_signature(signature, signer, "host_key")
    }

    /// Verify the capability signature against an explicitly supplied collection authority
    /// did:key.
    ///
    /// For a bound request the caller supplies the binding's `owner_authority` for `writer` or
    /// `backup_access_authority` for `reader`; [`BackupAuthorization::verify_with_binding`] does
    /// that selection and the duplicate-field/digest checks.
    pub fn verify_capability_signature_with(
        &self,
        capability_authority: &str,
    ) -> Result<(), BackupAuthorizationError> {
        self.validate_unsigned_fields()?;
        validate_ed25519_did_key("capability_authority", capability_authority)?;
        let signature = self
            .capability_signature
            .as_deref()
            .ok_or_else(|| invalid("capability_signature", "is missing"))?;
        validate_signature_hex("capability_signature", signature)?;
        let unsigned = self.unsigned_value()?;
        let public = decode_did_key_pubkey(capability_authority)
            .map_err(|_| invalid("capability_authority", "must be an Ed25519 did:key"))?;
        verify_object_signature(
            PERSON_BACKUP_AUTHORIZATION_SIGNING_DOMAIN,
            &unsigned,
            &public,
            signature,
            "backup_collection_capability",
        )
        .map_err(|_| BackupAuthorizationError::InvalidSignature("backup_collection_capability"))
    }

    /// Require this authorization to equal the signed collection binding's capability authority,
    /// binding digest and duplicated binding fields, and verify all role signatures.
    ///
    /// This is a wire-level check only; currentness, nonce consumption and stored-ledger
    /// equality remain service responsibilities.
    pub fn verify_with_binding(
        &self,
        binding: &BackupAuthorization,
    ) -> Result<(), BackupAuthorizationError> {
        self.validate()?;
        binding.validate()?;
        if binding.operation != BackupAuthorizationOperation::CollectionBinding {
            return Err(invalid(
                "binding",
                "must be a collection_binding authorization",
            ));
        }
        if self.operation == BackupAuthorizationOperation::CollectionBinding {
            return Err(invalid(
                "operation",
                "a collection_binding cannot be verified as a request",
            ));
        }
        if self.backup_set_id != binding.backup_set_id {
            return Err(invalid(
                "backup_set_id",
                "does not equal the collection binding",
            ));
        }
        let capability = self
            .capability
            .ok_or_else(|| invalid("capability", "is required"))?;
        let authority = binding.capability_authority(capability)?;
        self.verify_capability_signature_with(authority)?;
        if self.operation == BackupAuthorizationOperation::Request {
            let expected_digest = binding.authorization_digest()?;
            if self.collection_binding_digest.as_deref() != Some(expected_digest.as_str()) {
                return Err(invalid(
                    "collection_binding_digest",
                    "does not equal the exact signed collection_binding digest",
                ));
            }
            if self.person_id != binding.person_id
                || self.person_authority != binding.person_authority
                || self.recovery_authority != binding.recovery_authority
                || self.host_id != binding.host_id
                || self.host_key_binding_hash != binding.host_key_binding_hash
                || self.hia_id != binding.hia_id
                || self.pcs_epoch != binding.pcs_epoch
                || self.pcs_state_digest != binding.pcs_state_digest
            {
                return Err(invalid(
                    "request",
                    "duplicated Person/Host/HIA/PCS fields do not equal the collection binding",
                ));
            }
        }
        Ok(())
    }

    /// Authority did:key for a capability in this collection binding.
    pub fn capability_authority(
        &self,
        capability: BackupCapability,
    ) -> Result<&str, BackupAuthorizationError> {
        if self.operation != BackupAuthorizationOperation::CollectionBinding {
            return Err(invalid(
                "operation",
                "capability authorities are only defined by a collection_binding",
            ));
        }
        match capability {
            BackupCapability::Writer => self
                .owner_authority
                .as_deref()
                .ok_or_else(|| invalid("owner_authority", "is required")),
            BackupCapability::Reader => self
                .backup_access_authority
                .as_deref()
                .ok_or_else(|| invalid("backup_access_authority", "is required")),
        }
    }

    /// Digest of the complete signed authorization object.
    pub fn authorization_digest(&self) -> Result<String, BackupAuthorizationError> {
        self.validate()?;
        backup_authorization_digest(self)
    }

    /// Digest of the complete signed collection binding (its `collection_binding_digest`).
    pub fn collection_binding_digest(&self) -> Result<String, BackupAuthorizationError> {
        if self.operation != BackupAuthorizationOperation::CollectionBinding {
            return Err(invalid(
                "operation",
                "must be collection_binding to compute collection_binding_digest",
            ));
        }
        self.authorization_digest()
    }
}

/// `content_digest("aimail.person-backup.authorization.digest/v1", value)`.
pub fn backup_authorization_digest<T: Serialize>(
    value: &T,
) -> Result<String, BackupAuthorizationError> {
    content_digest(PERSON_BACKUP_AUTHORIZATION_DIGEST_DOMAIN, value)
        .map_err(|error| BackupAuthorizationError::Serialization(error.to_string()))
}

/// `content_digest("aimail.person-backup.request-body/v1", parsed_body)`.
pub fn backup_request_body_digest<T: Serialize>(
    value: &T,
) -> Result<String, BackupAuthorizationError> {
    content_digest(PERSON_BACKUP_REQUEST_BODY_DIGEST_DOMAIN, value)
        .map_err(|error| BackupAuthorizationError::Serialization(error.to_string()))
}

fn derive_writer_seed(root_key: &[u8; 32], handle: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut input = Zeroizing::new(Vec::with_capacity(
        PERSON_BACKUP_WRITER_AUTHORITY_DOMAIN.len() + 1 + 64,
    ));
    input.extend_from_slice(PERSON_BACKUP_WRITER_AUTHORITY_DOMAIN.as_bytes());
    input.push(0);
    input.extend_from_slice(root_key);
    input.extend_from_slice(handle);
    Zeroizing::new(blake2b256(&input))
}

fn writer_authority_from_seed(writer_seed: &[u8; 32]) -> String {
    encode_did_key(&public_key_from_seed(writer_seed))
}

impl CollectionKeyMaterial {
    /// Collection writer authority Ed25519 did:key derived from this material's root key and
    /// handle under `aimail.person-backup.writer-authority/v1`.
    ///
    /// The derived writer seed is never exposed, persisted or serialized by this API.
    #[must_use]
    pub fn writer_authority(&self) -> String {
        let seed = derive_writer_seed(self.root_key(), self.handle());
        writer_authority_from_seed(&seed)
    }

    /// Sign bytes with the collection writer authority.
    ///
    /// The writer seed is derived in zeroizing memory for this call and is never exposed.
    #[must_use]
    pub fn sign_writer_request(&self, message: &[u8]) -> [u8; 64] {
        let seed = derive_writer_seed(self.root_key(), self.handle());
        let signature = sign_with_seed(&seed, message);
        let mut signature_bytes = [0u8; 64];
        signature_bytes.copy_from_slice(&signature);
        signature_bytes
    }

    /// Lowercase hexadecimal form of [`CollectionKeyMaterial::sign_writer_request`].
    #[must_use]
    pub fn sign_writer_request_hex(&self, message: &[u8]) -> String {
        hex::encode(self.sign_writer_request(message))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::crypto::ed25519::verify;
    use crate::keyvault_core::sd::base64url_encode;
    use crate::recovery_factor::KUnlock;
    use crate::{CanonicalNickname, NewProfilePassphrase, PassphraseContext};
    use serde_json::json;

    const NICKNAME: &str = "Alice";
    const PASSPHRASE: &str = "wN4@qT8#xR2!vK7$";
    const CATALOG_SALT: [u8; 16] = [0x5A; 16];
    const PERSON_ID: &str = "person:0123456789abcdef0123456789abcdef";
    const PERSON_A: u8 = 0x21;
    const PERSON_R: u8 = 0x22;
    const HOST: u8 = 0x23;

    fn did(tag: u8) -> String {
        crate::host::host_id_from_key_seed(&[tag; 32])
    }

    fn digest(tag: u8) -> String {
        format!("blake2b:{}", format!("{tag:02x}").repeat(32))
    }

    fn nonce(tag: u8) -> String {
        format!("{tag:02x}").repeat(32)
    }

    fn material() -> &'static CollectionKeyMaterial {
        static MATERIAL: std::sync::OnceLock<CollectionKeyMaterial> = std::sync::OnceLock::new();
        MATERIAL.get_or_init(|| {
            let nickname = CanonicalNickname::parse(NICKNAME).unwrap();
            let context = PassphraseContext::new(nickname.clone());
            let passphrase = NewProfilePassphrase::new(PASSPHRASE, &context).unwrap();
            let unlock = KUnlock::from_device_store_bytes([0x42; 32]);
            CollectionKeyMaterial::derive(&nickname, &passphrase, &unlock, &CATALOG_SALT).unwrap()
        })
    }

    fn common(operation: BackupAuthorizationOperation, issued_at: u64) -> BackupAuthorization {
        BackupAuthorization {
            profile: PERSON_BACKUP_AUTHORIZATION_PROFILE.to_string(),
            operation,
            backup_set_id: material().backup_set_id().to_string(),
            nonce: nonce(0x11),
            issued_at,
            person_id: None,
            person_authority: None,
            recovery_authority: None,
            host_id: None,
            host_key_binding_hash: None,
            hia_id: None,
            pcs_epoch: None,
            pcs_state_digest: None,
            owner_authority: None,
            backup_access_authority: None,
            catalog_salt: None,
            catalog_created_at: None,
            initial_catalog_digest: None,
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
        }
    }

    fn collection_binding_unsigned() -> BackupAuthorization {
        let mut auth = common(BackupAuthorizationOperation::CollectionBinding, 1000);
        auth.person_id = Some(PersonId::parse(PERSON_ID).unwrap());
        auth.person_authority = Some(did(PERSON_A));
        auth.recovery_authority = Some(did(PERSON_R));
        auth.host_id = Some(did(HOST));
        auth.host_key_binding_hash = Some(digest(0x31));
        auth.hia_id = Some(format!("0x{}", "44".repeat(32)));
        auth.pcs_epoch = Some(1);
        auth.pcs_state_digest = Some(digest(0x32));
        auth.owner_authority = Some(material().writer_authority());
        auth.backup_access_authority = Some(material().access_authority().to_string());
        auth.catalog_salt = Some(base64url_encode(&CATALOG_SALT));
        auth.catalog_created_at = Some("2027-01-02T00:00:00Z".to_string());
        auth.initial_catalog_digest = Some(digest(0x33));
        auth
    }

    fn collection_binding() -> BackupAuthorization {
        collection_binding_unsigned()
            .sign_person_authority(&[PERSON_A; 32])
            .unwrap()
            .sign_host_key(&[HOST; 32])
            .unwrap()
    }

    fn request_unsigned(
        capability: BackupCapability,
        method: BackupHttpMethod,
        payload_class: Option<BackupPayloadClass>,
        object_ref: Option<String>,
        binding: &BackupAuthorization,
    ) -> BackupAuthorization {
        let mut auth = common(BackupAuthorizationOperation::Request, 1000);
        auth.person_id = binding.person_id.clone();
        auth.person_authority = binding.person_authority.clone();
        auth.recovery_authority = binding.recovery_authority.clone();
        auth.host_id = binding.host_id.clone();
        auth.host_key_binding_hash = binding.host_key_binding_hash.clone();
        auth.hia_id = binding.hia_id.clone();
        auth.pcs_epoch = binding.pcs_epoch;
        auth.pcs_state_digest = binding.pcs_state_digest.clone();
        auth.collection_binding_digest = Some(binding.authorization_digest().unwrap());
        auth.capability = Some(capability);
        auth.method = Some(method);
        if method.is_write() {
            let payload_class = payload_class.unwrap();
            auth.target = Some(format!("/person-backups/{}/catalog", auth.backup_set_id));
            auth.body_digest = Some(backup_request_body_digest(&json!({"a": 1})).unwrap());
            auth.payload_class = Some(payload_class);
            auth.object_ref = object_ref;
        } else {
            auth.target = Some(format!("/person-backups/{}/catalog", auth.backup_set_id));
        }
        auth
    }

    #[test]
    fn writer_authority_vector_is_exact_and_seed_stays_private() {
        let root_key: [u8; 32] = std::array::from_fn(|index| index as u8);
        let handle: [u8; 32] = std::array::from_fn(|index| (0x20 + index) as u8);
        let seed = derive_writer_seed(&root_key, &handle);
        assert_eq!(
            hex::encode(&seed[..]),
            "db3ea7af19cdf1ae8f1f463814a9db0890729455eb2f7d2098e21a300937d888"
        );
        assert_eq!(
            writer_authority_from_seed(&seed),
            "did:key:z6MkiFTYgYvzfU9FaAfMLZjWFMyvxgC5TZN6azWRdshvhZx3"
        );

        let material = material();
        let expected =
            writer_authority_from_seed(&derive_writer_seed(material.root_key(), material.handle()));
        assert_eq!(material.writer_authority(), expected);
        assert_ne!(material.writer_authority(), material.access_authority());
        let message = b"writer-request-signing-input";
        let signature = material.sign_writer_request(message);
        let public = decode_did_key_pubkey(&material.writer_authority()).unwrap();
        assert!(verify(&public, message, &signature));
        assert_eq!(
            material.sign_writer_request_hex(message),
            hex::encode(signature)
        );
        let debug = format!("{material:?}");
        let material_seed = derive_writer_seed(material.root_key(), material.handle());
        assert!(!debug.contains(&hex::encode(&material_seed[..])));
        assert!(!debug.contains(&material.writer_authority()));
    }

    #[test]
    fn authorization_digest_and_request_body_vectors_are_exact() {
        assert_eq!(
            backup_authorization_digest(&json!({"a": 1, "backup_set_id": "vector"})).unwrap(),
            "blake2b:3cd9750950ac98cb8d9b09a8fb965b6300cec332fd818e39635076af352f0238"
        );
        assert_eq!(
            backup_request_body_digest(&json!({"a": 1, "b": []})).unwrap(),
            "blake2b:4e3a20f3a8ada01bf3d58691f92856d6991798d9d9652e7a6fbb4c2707920136"
        );
    }

    #[test]
    fn collection_binding_signs_exact_unsigned_bytes_and_checks_roles() {
        let binding = collection_binding();
        binding.validate().unwrap();
        binding.validate_at(1000).unwrap();
        assert!(binding.validate_at(1301).is_err());
        let input = binding.signing_input().unwrap();
        assert!(
            input.starts_with(format!("{PERSON_BACKUP_AUTHORIZATION_SIGNING_DOMAIN}\0").as_bytes())
        );
        let unsigned: Value = serde_json::from_slice(&{
            let mut value = serde_json::to_vec(&binding).unwrap();
            let _ = &mut value;
            value
        })
        .unwrap();
        let mut expected_unsigned = unsigned.clone();
        for field in [
            "person_authority_signature",
            "host_key_signature",
            "capability_signature",
        ] {
            expected_unsigned.as_object_mut().unwrap().remove(field);
        }
        assert_eq!(
            input,
            format!(
                "{PERSON_BACKUP_AUTHORIZATION_SIGNING_DOMAIN}\0{}",
                canonical_json(&expected_unsigned)
            )
            .into_bytes()
        );
        assert_eq!(
            binding.authorization_digest().unwrap(),
            binding.collection_binding_digest().unwrap()
        );
        assert_eq!(binding.authorization_digest().unwrap().len(), 72);
        assert_eq!(
            binding
                .capability_authority(BackupCapability::Writer)
                .unwrap(),
            binding.owner_authority.as_deref().unwrap()
        );
        assert_eq!(
            binding
                .capability_authority(BackupCapability::Reader)
                .unwrap(),
            binding.backup_access_authority.as_deref().unwrap()
        );

        let mut swapped = binding.clone();
        core::mem::swap(
            &mut swapped.person_authority_signature,
            &mut swapped.host_key_signature,
        );
        assert!(swapped.validate().is_err());
        let mut wrong_signer = binding.clone();
        wrong_signer.person_authority_signature = Some(
            sign_object(
                PERSON_BACKUP_AUTHORIZATION_SIGNING_DOMAIN,
                &binding.unsigned_value().unwrap(),
                &[HOST; 32],
            )
            .unwrap(),
        );
        assert!(wrong_signer.validate().is_err());
        let mut extra_capability = binding.clone();
        extra_capability.capability_signature = Some("00".repeat(64));
        assert!(extra_capability.validate().is_err());
        let mut duplicate_authority = collection_binding_unsigned();
        duplicate_authority.owner_authority = duplicate_authority.person_authority.clone();
        assert!(
            duplicate_authority
                .sign_person_authority(&[PERSON_A; 32])
                .is_err()
        );
        assert!(
            collection_binding_unsigned()
                .sign_person_authority(&[PERSON_A; 32])
                .unwrap()
                .sign_host_key(&[PERSON_A; 32])
                .is_err()
        );
    }

    #[test]
    fn request_capabilities_and_binding_probe_are_role_separated() {
        let binding = collection_binding();
        let writer_get = request_unsigned(
            BackupCapability::Writer,
            BackupHttpMethod::Get,
            None,
            None,
            &binding,
        )
        .sign_capability_with_material(material())
        .unwrap();
        writer_get.validate().unwrap();
        writer_get.verify_with_binding(&binding).unwrap();
        let reader_get = request_unsigned(
            BackupCapability::Reader,
            BackupHttpMethod::Get,
            None,
            None,
            &binding,
        )
        .sign_capability_with_material(material())
        .unwrap();
        reader_get.validate().unwrap();
        reader_get.verify_with_binding(&binding).unwrap();

        // Reader is rejected on a write at validation and signing time.
        let reader_write = request_unsigned(
            BackupCapability::Reader,
            BackupHttpMethod::Put,
            Some(BackupPayloadClass::Catalog),
            Some(catalog_object_ref(binding.backup_set_id.as_str(), 1)),
            &binding,
        );
        assert!(matches!(
            reader_write.validate(),
            Err(BackupAuthorizationError::CapabilityNotAllowed(_))
        ));
        assert!(matches!(
            reader_write.sign_capability_with_material(material()),
            Err(BackupAuthorizationError::CapabilityNotAllowed(_))
        ));

        // Writer-signed GET with the reader key is a role failure.
        let mut wrong_capability = writer_get.clone();
        let input = writer_get.signing_input().unwrap();
        wrong_capability.capability_signature = Some(material().sign_access_request_hex(&input));
        wrong_capability.validate().unwrap();
        assert!(wrong_capability.verify_with_binding(&binding).is_err());

        // HostKey cannot substitute for a collection capability.
        let mut host_as_capability = writer_get.clone();
        host_as_capability.capability_signature = Some(
            sign_object(
                PERSON_BACKUP_AUTHORIZATION_SIGNING_DOMAIN,
                &writer_get.unsigned_value().unwrap(),
                &[HOST; 32],
            )
            .unwrap(),
        );
        assert!(host_as_capability.verify_with_binding(&binding).is_err());

        // Binding probe signs only the capability.
        let mut probe = common(BackupAuthorizationOperation::BindingProbe, 1000);
        probe.capability = Some(BackupCapability::Reader);
        probe.method = Some(BackupHttpMethod::Get);
        probe.target = Some(BackupAuthorization::binding_probe_target(
            &probe.backup_set_id,
        ));
        let probe = probe.sign_capability_with_material(material()).unwrap();
        probe.validate().unwrap();
        probe.verify_with_binding(&binding).unwrap();
        let mut probe_with_host = probe.clone();
        probe_with_host.host_key_signature = Some("00".repeat(64));
        assert!(probe_with_host.validate().is_err());
        let mut wrong_target = probe.clone();
        wrong_target.target = Some(format!(
            "/person-backups/{}/binding?x=1",
            wrong_target.backup_set_id
        ));
        assert!(wrong_target.validate().is_err());
        let mut wrong_method = probe.clone();
        wrong_method.method = Some(BackupHttpMethod::Post);
        assert!(wrong_method.validate().is_err());
        let mut wrong_binding = binding.clone();
        wrong_binding.backup_set_id = "A".repeat(44);
        assert!(probe.verify_with_binding(&wrong_binding).is_err());
    }

    #[test]
    fn write_requests_require_host_and_identity_requests_also_person_authority() {
        let binding = collection_binding();
        let catalog_input = request_unsigned(
            BackupCapability::Writer,
            BackupHttpMethod::Put,
            Some(BackupPayloadClass::Catalog),
            Some(catalog_object_ref(binding.backup_set_id.as_str(), 1)),
            &binding,
        );
        let catalog = catalog_input
            .clone()
            .sign_host_key(&[HOST; 32])
            .unwrap()
            .sign_capability_with_material(material())
            .unwrap();
        catalog.validate().unwrap();
        catalog.verify_with_binding(&binding).unwrap();
        let mut catalog_with_person = catalog.clone();
        catalog_with_person.person_authority_signature = Some(
            sign_object(
                PERSON_BACKUP_AUTHORIZATION_SIGNING_DOMAIN,
                &catalog.unsigned_value().unwrap(),
                &[PERSON_A; 32],
            )
            .unwrap(),
        );
        assert!(catalog_with_person.validate().is_err());

        let identity_ref = identity_snapshot_ref(
            binding.backup_set_id.as_str(),
            binding.host_id.as_deref().unwrap(),
            1,
        );
        let identity_input = request_unsigned(
            BackupCapability::Writer,
            BackupHttpMethod::Put,
            Some(BackupPayloadClass::IdentityPayloadV2),
            Some(identity_ref),
            &binding,
        );
        assert!(
            identity_input
                .clone()
                .sign_host_key(&[HOST; 32])
                .unwrap()
                .sign_capability_with_material(material())
                .unwrap()
                .validate()
                .is_err()
        );
        let identity = identity_input
            .sign_person_authority(&[PERSON_A; 32])
            .unwrap()
            .sign_host_key(&[HOST; 32])
            .unwrap()
            .sign_capability_with_material(material())
            .unwrap();
        identity.validate().unwrap();
        identity.verify_with_binding(&binding).unwrap();
        let mut identity_post = identity.clone();
        identity_post.method = Some(BackupHttpMethod::Post);
        assert!(identity_post.validate().is_err());

        let private_input = request_unsigned(
            BackupCapability::Writer,
            BackupHttpMethod::Put,
            Some(BackupPayloadClass::PrivateBlock),
            Some(private_data_block_ref(
                binding.backup_set_id.as_str(),
                "2027-01-02",
                1,
            )),
            &binding,
        );
        let private = private_input
            .sign_host_key(&[HOST; 32])
            .unwrap()
            .sign_capability_with_material(material())
            .unwrap();
        private.validate().unwrap();
        private.verify_with_binding(&binding).unwrap();

        // A write's target/body/object binding cannot be silently dropped.
        let mut missing_body = catalog.clone();
        missing_body.body_digest = None;
        assert!(missing_body.validate().is_err());
        let mut wrong_digest = catalog.clone();
        wrong_digest.body_digest = Some(digest(0x55));
        assert!(wrong_digest.verify_with_binding(&binding).is_err());
        let mut wrong_binding_digest = catalog.clone();
        wrong_binding_digest.collection_binding_digest = Some(digest(0x56));
        assert!(wrong_binding_digest.validate().is_err());
        let mut wrong_object_ref = catalog.clone();
        wrong_object_ref.object_ref = Some(format!("catalog/{}/01", binding.backup_set_id));
        assert!(wrong_object_ref.validate().is_err());
        let mut wrong_identity_host = identity.clone();
        wrong_identity_host.object_ref = Some(identity_snapshot_ref(
            binding.backup_set_id.as_str(),
            &did(0x2A),
            1,
        ));
        assert!(wrong_identity_host.validate().is_err());
    }

    #[test]
    fn closed_shape_null_optionals_and_unknown_fields_are_rejected() {
        let binding = collection_binding();
        let mut value = serde_json::to_value(&binding).unwrap();
        value["extra"] = json!(true);
        assert!(serde_json::from_value::<BackupAuthorization>(value).is_err());
        let mut value = serde_json::to_value(&binding).unwrap();
        value["capability"] = Value::Null;
        assert!(serde_json::from_value::<BackupAuthorization>(value).is_err());
        let mut value = serde_json::to_value(&binding).unwrap();
        value.as_object_mut().unwrap().remove("host_key_signature");
        let missing: BackupAuthorization = serde_json::from_value(value).unwrap();
        assert!(missing.validate().is_err());
        let mut value = serde_json::to_value(&binding).unwrap();
        value["operation"] = json!("other");
        assert!(serde_json::from_value::<BackupAuthorization>(value).is_err());
        let mut wrong_profile = binding.clone();
        wrong_profile.profile = "aimail.person-backup.authorization/v2".into();
        assert!(wrong_profile.validate().is_err());
        let mut wrong_nonce = binding.clone();
        wrong_nonce.nonce = "AA".repeat(32);
        assert!(wrong_nonce.validate().is_err());
        let mut wrong_handle = binding;
        wrong_handle.backup_set_id = "A".repeat(44);
        assert!(wrong_handle.validate().is_err());
    }
}
