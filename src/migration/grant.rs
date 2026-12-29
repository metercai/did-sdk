//! Canonical `PersonHostMigrationGrant` fields, signing input and verification helpers.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::keyvault_core::crypto::{decode_did_key_pubkey, ed25519};
use crate::keyvault_core::sd::canonical_json;
use crate::person::PersonId;

/// Migration grant profile/version.
pub const PERSON_HOST_MIGRATION_GRANT_PROFILE: &str = "did-ddk.person-host-migration-grant/v1";
/// Independently domain-separated signing input line.
pub const PERSON_HOST_MIGRATION_GRANT_SIGNING_DOMAIN: &str = "PersonHostMigrationGrant-v1";

const MAX_MIGRATION_ID_LEN: usize = 256;
const MAX_CHALLENGE_LEN: usize = 512;
const MAX_REF_LEN: usize = 512;

/// Allowed migration actions covered by a grant's scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationGrantAction {
    /// Provider-issued PersonIdentityCredential reissue.
    ProviderIdentityReissue,
    /// Gateway/address authority EmailBindingVC / AddressHostBinding reissue.
    AddressReissue,
    /// Service-issued PersonServiceRelationshipVC reissue.
    ServiceRelationshipReissue,
}

impl MigrationGrantAction {
    /// All actions in canonical order.
    #[must_use]
    pub fn all() -> BTreeSet<Self> {
        [
            Self::ProviderIdentityReissue,
            Self::AddressReissue,
            Self::ServiceRelationshipReissue,
        ]
        .into_iter()
        .collect()
    }
}

/// Old Host side of a migration grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationOldHost {
    /// Old HostID (Ed25519 did:key).
    pub host_id: String,
    /// Old HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// Old Person authority Ed25519 did:key.
    pub person_authority: String,
    /// Anchor references supporting the old Host's still-valid credentials.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub credential_anchor_refs: Vec<String>,
}

impl MigrationOldHost {
    /// Validates Host/authority/hash shapes and anchor refs.
    pub fn validate(&self) -> Result<(), MigrationGrantError> {
        validate_host_id("old_host.host_id", &self.host_id)?;
        validate_binding_hash(
            "old_host.host_key_binding_hash",
            &self.host_key_binding_hash,
        )?;
        validate_authority("old_host.person_authority", &self.person_authority)?;
        if self.host_id == self.person_authority {
            return Err(invalid(
                "old_host.person_authority",
                "must differ from old_host.host_id",
            ));
        }
        let mut seen = BTreeSet::new();
        for anchor in &self.credential_anchor_refs {
            validate_text("old_host.credential_anchor_refs", anchor, MAX_REF_LEN)?;
            if !seen.insert(anchor.as_str()) {
                return Err(invalid(
                    "old_host.credential_anchor_refs",
                    "must not contain duplicates",
                ));
            }
        }
        Ok(())
    }
}

/// New Host side of a migration grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationNewHost {
    /// New HostID (Ed25519 did:key).
    pub host_id: String,
    /// New HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// New Person authority Ed25519 did:key.
    pub person_authority: String,
    /// New Host's HostIdentityAnchor id.
    pub host_identity_anchor_id: String,
}

impl MigrationNewHost {
    /// Validates Host/authority/hash and HIA reference shapes.
    pub fn validate(&self) -> Result<(), MigrationGrantError> {
        validate_host_id("new_host.host_id", &self.host_id)?;
        validate_binding_hash(
            "new_host.host_key_binding_hash",
            &self.host_key_binding_hash,
        )?;
        validate_authority("new_host.person_authority", &self.person_authority)?;
        validate_text(
            "new_host.host_identity_anchor_id",
            &self.host_identity_anchor_id,
            MAX_REF_LEN,
        )?;
        if self.host_id == self.person_authority {
            return Err(invalid(
                "new_host.person_authority",
                "must differ from new_host.host_id",
            ));
        }
        Ok(())
    }
}

/// Optional role signatures of a migration grant. Values are 64-byte Ed25519 signatures as
/// lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationGrantSignatures {
    /// Signature by the old Person authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_person_authority: Option<String>,
    /// Signature by the Provider-attested recovery authority (lost-device path).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_authority: Option<String>,
    /// Optional signature by the old HostKey (old-Host exit confirmation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_host_key: Option<String>,
    /// Required signature by the new HostKey accepting the migration target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_host_key: Option<String>,
}

/// Role whose signature is stored in one grant field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MigrationGrantSignerRole {
    /// Old Person authority.
    OldPersonAuthority,
    /// Provider-attested recovery authority.
    RecoveryAuthority,
    /// Old HostKey.
    OldHostKey,
    /// New HostKey.
    NewHostKey,
}

/// `PersonHostMigrationGrant` failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MigrationGrantError {
    /// Unknown grant profile.
    #[error("unsupported PersonHostMigrationGrant profile: {0}")]
    UnsupportedProfile(String),
    /// A grant field is malformed.
    #[error("invalid PersonHostMigrationGrant field {field}: {reason}")]
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Failure reason.
        reason: String,
    },
    /// A required signature is missing.
    #[error("missing PersonHostMigrationGrant signature: {0}")]
    MissingSignature(&'static str),
    /// A signature is malformed or does not verify.
    #[error("invalid PersonHostMigrationGrant signature: {0}")]
    InvalidSignature(String),
    /// The recovery authority public key is required to verify the recovery signature.
    #[error("recovery_authority is required to verify a recovery authority signature")]
    RecoveryAuthorityMissing,
    /// Grant is not valid yet at the supplied time.
    #[error("PersonHostMigrationGrant is not valid before issued_at {issued_at} (now {now})")]
    NotYetValid {
        /// Requested time.
        now: u64,
        /// Grant issued_at.
        issued_at: u64,
    },
    /// Grant is expired at the supplied time.
    #[error("PersonHostMigrationGrant expired at {expires_at} (now {now})")]
    Expired {
        /// Requested time.
        now: u64,
        /// Grant expires_at.
        expires_at: u64,
    },
}

fn invalid(field: &'static str, reason: impl Into<String>) -> MigrationGrantError {
    MigrationGrantError::InvalidField {
        field,
        reason: reason.into(),
    }
}

/// `PersonHostMigrationGrant` with the normative fields from the migration contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonHostMigrationGrant {
    /// Always [`PERSON_HOST_MIGRATION_GRANT_PROFILE`].
    pub profile: String,
    /// Random/unique migration id; caller must bind it to one new Host.
    pub migration_id: String,
    /// Stable Person identifier.
    pub person_id: PersonId,
    /// Old Host/authority target.
    pub old_host: MigrationOldHost,
    /// New Host/authority target (new HostID + new Person authority).
    pub new_host: MigrationNewHost,
    /// One-time nonce.
    pub challenge: String,
    /// Unix seconds the grant becomes valid.
    pub issued_at: u64,
    /// Unix seconds the grant expires.
    pub expires_at: u64,
    /// Allowed migration actions.
    pub scope: BTreeSet<MigrationGrantAction>,
    /// Role signatures.
    #[serde(default)]
    pub signatures: MigrationGrantSignatures,
}

impl PersonHostMigrationGrant {
    /// Builds an unsigned grant and validates its structure.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        migration_id: impl Into<String>,
        person_id: PersonId,
        old_host: MigrationOldHost,
        new_host: MigrationNewHost,
        challenge: impl Into<String>,
        issued_at: u64,
        expires_at: u64,
        scope: BTreeSet<MigrationGrantAction>,
    ) -> Result<Self, MigrationGrantError> {
        let grant = Self {
            profile: PERSON_HOST_MIGRATION_GRANT_PROFILE.into(),
            migration_id: migration_id.into(),
            person_id,
            old_host,
            new_host,
            challenge: challenge.into(),
            issued_at,
            expires_at,
            scope,
            signatures: MigrationGrantSignatures::default(),
        };
        grant.validate_structure()?;
        Ok(grant)
    }

    /// Validates all non-signature fields and signature-field shapes.
    ///
    /// Signature presence and cryptographic verification are enforced by
    /// [`Self::verify_authorized`] / [`Self::verify_active`].
    pub fn validate_structure(&self) -> Result<(), MigrationGrantError> {
        if self.profile != PERSON_HOST_MIGRATION_GRANT_PROFILE {
            return Err(MigrationGrantError::UnsupportedProfile(
                self.profile.clone(),
            ));
        }
        validate_text("migration_id", &self.migration_id, MAX_MIGRATION_ID_LEN)?;
        self.person_id
            .validate()
            .map_err(|error| invalid("person_id", error.to_string()))?;
        self.old_host.validate()?;
        self.new_host.validate()?;
        validate_text("challenge", &self.challenge, MAX_CHALLENGE_LEN)?;
        if self.issued_at == 0 {
            return Err(invalid("issued_at", "must be greater than zero"));
        }
        if self.expires_at <= self.issued_at {
            return Err(invalid("expires_at", "must be after issued_at"));
        }
        if self.scope.is_empty() {
            return Err(invalid(
                "scope",
                "must contain at least one migration action",
            ));
        }
        if self.old_host.host_id == self.new_host.host_id {
            return Err(invalid(
                "new_host.host_id",
                "must differ from old_host.host_id",
            ));
        }
        if self.old_host.person_authority == self.new_host.person_authority {
            return Err(invalid(
                "new_host.person_authority",
                "must differ from old_host.person_authority",
            ));
        }
        self.signatures.validate_shape()
    }

    /// Domain-separated canonical signing input covering every field except `signatures`.
    pub fn signing_input(&self) -> Result<Vec<u8>, MigrationGrantError> {
        self.validate_structure()?;
        #[derive(Serialize)]
        struct GrantSigningPayload<'a> {
            profile: &'a str,
            migration_id: &'a str,
            person_id: &'a PersonId,
            old_host: &'a MigrationOldHost,
            new_host: &'a MigrationNewHost,
            challenge: &'a str,
            issued_at: u64,
            expires_at: u64,
            scope: &'a BTreeSet<MigrationGrantAction>,
        }
        let value = serde_json::to_value(GrantSigningPayload {
            profile: &self.profile,
            migration_id: &self.migration_id,
            person_id: &self.person_id,
            old_host: &self.old_host,
            new_host: &self.new_host,
            challenge: &self.challenge,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            scope: &self.scope,
        })
        .map_err(|error| invalid("grant", error.to_string()))?;
        let mut input = Vec::new();
        input.extend_from_slice(PERSON_HOST_MIGRATION_GRANT_SIGNING_DOMAIN.as_bytes());
        input.push(b'\n');
        input.extend_from_slice(canonical_json(&value).as_bytes());
        input.push(b'\n');
        Ok(input)
    }

    /// Attaches a 64-byte Ed25519 signature for one role (stored as lowercase hex).
    pub fn set_signature(
        &mut self,
        role: MigrationGrantSignerRole,
        signature: &[u8],
    ) -> Result<(), MigrationGrantError> {
        if signature.len() != 64 {
            return Err(MigrationGrantError::InvalidSignature(
                "signature must be 64 Ed25519 bytes".into(),
            ));
        }
        let hex = hex::encode(signature);
        match role {
            MigrationGrantSignerRole::OldPersonAuthority => {
                self.signatures.old_person_authority = Some(hex)
            }
            MigrationGrantSignerRole::RecoveryAuthority => {
                self.signatures.recovery_authority = Some(hex)
            }
            MigrationGrantSignerRole::OldHostKey => self.signatures.old_host_key = Some(hex),
            MigrationGrantSignerRole::NewHostKey => self.signatures.new_host_key = Some(hex),
        }
        Ok(())
    }

    /// Verifies the old Person authority signature.
    pub fn verify_old_person_authority_signature(&self) -> Result<(), MigrationGrantError> {
        self.verify_signature(
            &self.old_host.person_authority,
            self.signatures.old_person_authority.as_deref(),
            "old_person_authority",
        )
    }

    /// Verifies the recovery authority signature against the Provider-attested recovery
    /// authority did:key.
    pub fn verify_recovery_authority_signature(
        &self,
        recovery_authority: &str,
    ) -> Result<(), MigrationGrantError> {
        validate_authority("recovery_authority", recovery_authority)?;
        if recovery_authority == self.old_host.person_authority
            || recovery_authority == self.old_host.host_id
        {
            return Err(invalid(
                "recovery_authority",
                "must differ from old person_authority and old host_id",
            ));
        }
        self.verify_signature(
            recovery_authority,
            self.signatures.recovery_authority.as_deref(),
            "recovery_authority",
        )
    }

    /// Verifies the old HostKey exit-confirmation signature.
    pub fn verify_old_host_key_signature(&self) -> Result<(), MigrationGrantError> {
        self.verify_signature(
            &self.old_host.host_id,
            self.signatures.old_host_key.as_deref(),
            "old_host_key",
        )
    }

    /// Verifies the required new HostKey acceptance signature.
    pub fn verify_new_host_key_signature(&self) -> Result<(), MigrationGrantError> {
        self.verify_signature(
            &self.new_host.host_id,
            self.signatures.new_host_key.as_deref(),
            "new_host_key",
        )
    }

    /// Verifies the signatures needed for an authorized grant.
    ///
    /// Requires at least one of the old Person authority or recovery authority signature;
    /// every present authorization signature must verify; a present old-HostKey signature must
    /// verify; and the new HostKey acceptance signature is mandatory. This does not check time
    /// or replay state; use [`Self::verify_active`] plus the caller's migration_id/challenge
    /// deduplication.
    pub fn verify_authorized(
        &self,
        recovery_authority: Option<&str>,
    ) -> Result<(), MigrationGrantError> {
        self.validate_structure()?;
        let has_old_authority = self.signatures.old_person_authority.is_some();
        let has_recovery = self.signatures.recovery_authority.is_some();
        if !has_old_authority && !has_recovery {
            return Err(MigrationGrantError::MissingSignature(
                "old_person_authority or recovery_authority",
            ));
        }
        if has_old_authority {
            self.verify_old_person_authority_signature()?;
        }
        if has_recovery {
            let recovery_authority =
                recovery_authority.ok_or(MigrationGrantError::RecoveryAuthorityMissing)?;
            self.verify_recovery_authority_signature(recovery_authority)?;
        }
        if self.signatures.old_host_key.is_some() {
            self.verify_old_host_key_signature()?;
        }
        self.verify_new_host_key_signature()?;
        Ok(())
    }

    /// Validates structure and time window then verifies authorized signatures.
    pub fn verify_active(
        &self,
        now: u64,
        recovery_authority: Option<&str>,
    ) -> Result<(), MigrationGrantError> {
        self.validate_structure()?;
        if now < self.issued_at {
            return Err(MigrationGrantError::NotYetValid {
                now,
                issued_at: self.issued_at,
            });
        }
        if now >= self.expires_at {
            return Err(MigrationGrantError::Expired {
                now,
                expires_at: self.expires_at,
            });
        }
        self.verify_authorized(recovery_authority)
    }

    /// Whether this grant targets exactly the supplied new Host tuple.
    #[must_use]
    pub fn binds_new_host(&self, new_host: &MigrationNewHost) -> bool {
        self.new_host == *new_host
    }

    /// Stateless replay fingerprint binding `migration_id` to this target new Host.
    ///
    /// A Provider/Service must persist `migration_id` -> this digest (scoped to its issuer and
    /// Person) and reject a second issuance for the same id with a different digest. did-sdk has
    /// no global migration ledger; the caller also enforces the one-time challenge and expiry.
    pub fn new_host_binding_digest(&self) -> Result<String, MigrationGrantError> {
        self.validate_structure()?;
        #[derive(Serialize)]
        struct Binding<'a> {
            migration_id: &'a str,
            person_id: &'a PersonId,
            new_host: &'a MigrationNewHost,
        }
        let value = serde_json::to_value(Binding {
            migration_id: &self.migration_id,
            person_id: &self.person_id,
            new_host: &self.new_host,
        })
        .map_err(|error| invalid("grant", error.to_string()))?;
        Ok(format!(
            "blake2b:{}",
            hex::encode(crate::keyvault_core::crypto::blake2::blake2b256(
                canonical_json(&value).as_bytes()
            ))
        ))
    }

    fn verify_signature(
        &self,
        signer_did: &str,
        signature: Option<&str>,
        label: &'static str,
    ) -> Result<(), MigrationGrantError> {
        let signature = signature.ok_or(MigrationGrantError::MissingSignature(label))?;
        if signature.len() != 128
            || !signature
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(MigrationGrantError::InvalidSignature(format!(
                "{label} must be 64 lowercase hex bytes"
            )));
        }
        let signature = hex::decode(signature).map_err(|_| {
            MigrationGrantError::InvalidSignature(format!("{label} is not valid hex"))
        })?;
        let public = decode_did_key_pubkey(signer_did).map_err(|error| {
            MigrationGrantError::InvalidSignature(format!(
                "{label} signer is not an Ed25519 did:key: {error}"
            ))
        })?;
        let input = self.signing_input()?;
        if !ed25519::verify(&public, &input, &signature) {
            return Err(MigrationGrantError::InvalidSignature(format!(
                "{label} signature does not verify"
            )));
        }
        Ok(())
    }
}

impl MigrationGrantSignatures {
    fn validate_shape(&self) -> Result<(), MigrationGrantError> {
        for (label, value) in [
            ("old_person_authority", self.old_person_authority.as_deref()),
            ("recovery_authority", self.recovery_authority.as_deref()),
            ("old_host_key", self.old_host_key.as_deref()),
            ("new_host_key", self.new_host_key.as_deref()),
        ] {
            if let Some(value) = value {
                if value.len() != 128
                    || !value
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                {
                    return Err(MigrationGrantError::InvalidSignature(format!(
                        "{label} must be 64 lowercase hex bytes"
                    )));
                }
            }
        }
        Ok(())
    }
}

fn validate_text(
    field: &'static str,
    value: &str,
    max_len: usize,
) -> Result<(), MigrationGrantError> {
    if value.is_empty()
        || value.len() > max_len
        || value.contains(['\r', '\n'])
        || value.chars().any(char::is_control)
    {
        return Err(invalid(
            field,
            format!("must be non-empty, at most {max_len} bytes and single-line"),
        ));
    }
    Ok(())
}

fn validate_host_id(field: &'static str, value: &str) -> Result<(), MigrationGrantError> {
    crate::host::identity::validate_host_id_shape(value)
        .map_err(|error| invalid(field, error.to_string()))
}

fn validate_binding_hash(field: &'static str, value: &str) -> Result<(), MigrationGrantError> {
    crate::validate_blake2b_hash_field(field, value)
        .map_err(|error| invalid(field, error.to_string()))
}

fn validate_authority(field: &'static str, value: &str) -> Result<(), MigrationGrantError> {
    decode_did_key_pubkey(value)
        .map(|_| ())
        .map_err(|error| invalid(field, format!("must be an Ed25519 did:key: {error}")))
}
