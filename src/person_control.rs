//! PersonControlState, recovery transitions, current-host credentials and backup heads.
//!
//! These types are the single shared contract for Person current-Host authority. They carry no
//! product version suffix: a persisted state, transition, credential or head has one shape and
//! one set of signing domains.
//!
//! The chain-owner service validates Host-level evidence (HostIdentityAnchor, HostKeyBinding,
//! active Provider record) around the pure signature checks implemented here.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor::AnchorProof;
use crate::host::HostExecutionProof;
use crate::keyvault_core::crypto::blake2::blake2b256;
use crate::keyvault_core::crypto::{decode_did_key_pubkey, ed25519};
use crate::keyvault_core::sd::canonical_json;
use crate::nickname::CanonicalNickname;

/// Maximum size of a PersonID in bytes.
pub const PERSON_ID_MAX_BYTES: usize = 47;
/// HostCurrentCredential lifetime in seconds.
pub const HOST_CURRENT_CREDENTIAL_TTL_SECS: u64 = 300;
/// Clock-skew allowance for credentials and attestations, in seconds.
pub const PERSON_CONTROL_CLOCK_SKEW_SECS: u64 = 30;
/// Maximum age (and future skew) accepted for a host-operation verification request.
pub const HOST_OPERATION_MAX_AGE_SECS: u64 = 300;
/// Maximum accepted clock difference for a fresh chain-owner attestation.
pub const PERSON_CONTROL_ATTESTATION_MAX_CLOCK_SKEW_SECS: u64 = 300;
/// Maximum age (and future skew) accepted for a Person deletion at first acceptance.
///
/// An exact replay of an already-accepted deletion is not subject to this window; the durable
/// receipt is returned instead. A different deletion for the same Person is always a conflict.
pub const PERSON_DELETION_MAX_AGE_SECS: u64 = 300;
/// Fixed KDF/auth signing-domain separator for the PersonControlState projection.
pub const PERSON_CONTROL_STATE_DIGEST_DOMAIN: &str = "aimail.person-control.state";
/// Signing domain for the initial registration body, as signed by H0.
pub const INITIAL_REGISTRATION_HOST_DOMAIN: &str =
    "aimail.person-control.initial-registration.host-key";
/// Signing domain for the initial registration body, as signed by the Provider.
pub const INITIAL_REGISTRATION_PROVIDER_DOMAIN: &str =
    "aimail.person-control.initial-registration.provider";
/// Digest domain for a recovery transition body.
pub const RECOVERY_TRANSITION_DIGEST_DOMAIN: &str = "aimail.person-control.recovery-transition";
/// Signing domain for the old recovery authority's signature over a transition body.
pub const RECOVERY_TRANSITION_OLD_RECOVERY_AUTHORITY_DOMAIN: &str =
    "aimail.person-control.recovery-transition.old-recovery-authority";
/// Signing domain for the new HostKey's signature over a transition body.
pub const RECOVERY_TRANSITION_HOST_KEY_DOMAIN: &str =
    "aimail.person-control.recovery-transition.host-key";
/// Signing domain for the new recovery authority's proof of possession.
pub const RECOVERY_TRANSITION_RECOVERY_AUTHORITY_DOMAIN: &str =
    "aimail.person-control.recovery-transition.recovery-authority";
/// Signing domain for a backup-head anchor request.
pub const BACKUP_HEAD_ANCHOR_DOMAIN: &str = "aimail.person-control.backup-head-anchor";
/// Signing domain for a current-host credential request.
pub const HOST_CURRENT_CREDENTIAL_REQUEST_DOMAIN: &str =
    "aimail.person-control.host-current-credential-request";
/// Signing domain for a high-risk host operation.
pub const HOST_OPERATION_DOMAIN: &str = "aimail.person-control.host-operation";
/// Digest domain for a Person deletion body.
pub const PERSON_DELETION_DIGEST_DOMAIN: &str = "aimail.person-control.person-deletion";
/// Signing domain for the current HostKey's signature over a Person deletion body.
pub const PERSON_DELETION_HOST_KEY_DOMAIN: &str = "aimail.person-control.person-deletion.host-key";
/// Signing domain for the current recovery authority's signature over a Person deletion body.
pub const PERSON_DELETION_RECOVERY_AUTHORITY_DOMAIN: &str =
    "aimail.person-control.person-deletion.recovery-authority";
/// Digest domain binding a high-risk host operation to one backup HTTP request.
pub const HOST_OPERATION_REQUEST_DIGEST_DOMAIN: &str =
    "aimail.person-backup.host-operation-request";
/// Chain-owner attestation domain for PersonControlState responses.
pub const PERSON_CONTROL_STATE_ATTESTATION_DOMAIN: &str = "aimail.person-control.state.attestation";
/// Chain-owner attestation domain for recovery transition receipts.
pub const RECOVERY_TRANSITION_RECEIPT_ATTESTATION_DOMAIN: &str =
    "aimail.person-control.recovery-transition-receipt.attestation";
/// Chain-owner attestation domain for Person deletion receipts.
pub const PERSON_DELETION_RECEIPT_ATTESTATION_DOMAIN: &str =
    "aimail.person-control.person-deletion-receipt.attestation";
/// Chain-owner attestation domain for host current credentials.
pub const HOST_CURRENT_CREDENTIAL_ATTESTATION_DOMAIN: &str =
    "aimail.person-control.host-current-credential.attestation";
/// Chain-owner attestation domain for host operation verification results.
pub const HOST_OPERATION_VERIFICATION_ATTESTATION_DOMAIN: &str =
    "aimail.person-control.host-operation-verification.attestation";

/// Person authority error. Messages never contain private key material.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PersonControlError {
    /// A field is malformed or outside its accepted range.
    #[error("invalid {field}: {reason}")]
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Public reason.
        reason: String,
    },
    /// A nickname is not canonical under [`CanonicalNickname::parse`].
    #[error("nickname is not canonical: {0}")]
    InvalidNickname(String),
    /// A signature is malformed or does not verify.
    #[error("invalid signature for {0}")]
    InvalidSignature(&'static str),
    /// The derived authority digest does not match the stored digest.
    #[error("PersonControlState state_digest does not match its authority fields")]
    StateDigestMismatch,
    /// A chain-owner attestation envelope, record or signature is invalid.
    #[error("attestation invalid: {0}")]
    AttestationInvalid(String),
    /// The proof signer is not the pinned chain-owner trust root.
    #[error("attestation signer is not the pinned trust root")]
    UntrustedSigner,
    /// An attestation nonce differs from the expected request nonce.
    #[error("attestation nonce mismatch")]
    NonceMismatch,
    /// A fresh attestation is outside the accepted clock window.
    #[error("attestation timestamp is outside the accepted freshness window")]
    AttestationStale,
    /// A host current credential is outside its issuance/TTL window.
    #[error("host current credential is not valid at this time")]
    CredentialNotValid,
    /// A Host execution proof does not match the credential, purpose or payload.
    #[error("host proof is not bound to the credential or operation: {0}")]
    HostProofMismatch(String),
    /// A Host operation is not bound to the verification result.
    #[error("host operation is not bound to its verification result: {0}")]
    OperationMismatch(String),
    /// A Host operation is outside its accepted freshness window.
    #[error("host operation is outside the accepted freshness window")]
    OperationStale,
    /// A recovery transition does not apply to the current state.
    #[error("recovery transition does not apply to the current state: {0}")]
    TransitionMismatch(String),
    /// A Person deletion does not apply to the current state.
    #[error("Person deletion does not apply to the current state: {0}")]
    DeletionMismatch(String),
    /// A Person deletion is outside its accepted issuance window.
    #[error("Person deletion issued_at is outside the accepted freshness window")]
    DeletionStale,
    /// A backup head update conflicts with the active head.
    #[error("backup head update rejected: {0}")]
    HeadConflict(String),
    /// Serialization failed before signing or hashing.
    #[error("person-control serialization failed: {0}")]
    Serialization(String),
}

fn invalid(field: &'static str, reason: impl Into<String>) -> PersonControlError {
    PersonControlError::InvalidField {
        field,
        reason: reason.into(),
    }
}

fn signing_input<T: Serialize>(domain: &str, value: &T) -> Result<Vec<u8>, PersonControlError> {
    if domain.is_empty() || domain.contains('\0') || domain.contains('\n') {
        return Err(invalid("domain", "must be a non-empty single-line domain"));
    }
    let value = serde_json::to_value(value)
        .map_err(|error| PersonControlError::Serialization(error.to_string()))?;
    let canonical = canonical_json(&value);
    let mut bytes = Vec::with_capacity(domain.len() + 1 + canonical.len());
    bytes.extend_from_slice(domain.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(canonical.as_bytes());
    Ok(bytes)
}

/// Compute a domain-separated digest of the canonical JSON form of `value`.
pub fn content_digest<T: Serialize>(domain: &str, value: &T) -> Result<String, PersonControlError> {
    let bytes = signing_input(domain, value)?;
    Ok(format!("blake2b:{}", hex::encode(blake2b256(&bytes))))
}

/// Sign a canonical domain-separated object with a 32-byte Ed25519 seed.
pub fn sign_object<T: Serialize>(
    domain: &str,
    value: &T,
    seed: &[u8; 32],
) -> Result<String, PersonControlError> {
    let input = signing_input(domain, value)?;
    Ok(hex::encode(ed25519::sign_with_seed(seed, &input)))
}

/// Verify a canonical domain-separated object signature against a raw Ed25519 public key.
pub fn verify_object_signature<T: Serialize>(
    domain: &str,
    value: &T,
    public_key: &[u8; 32],
    signature_hex: &str,
    context: &'static str,
) -> Result<(), PersonControlError> {
    let input = signing_input(domain, value)?;
    let signature = decode_signature(signature_hex, context)?;
    if !ed25519::verify(public_key, &input, &signature) {
        return Err(PersonControlError::InvalidSignature(context));
    }
    Ok(())
}

fn verify_object_signature_by_did<T: Serialize>(
    domain: &str,
    value: &T,
    signer_did: &str,
    signature_hex: &str,
    context: &'static str,
) -> Result<(), PersonControlError> {
    let public = decode_did_key_pubkey(signer_did)
        .map_err(|_| invalid("authority", "not an Ed25519 did:key"))?;
    verify_object_signature(domain, value, &public, signature_hex, context)
}

fn decode_signature(
    hex_signature: &str,
    context: &'static str,
) -> Result<Vec<u8>, PersonControlError> {
    if hex_signature.len() != 128
        || !hex_signature
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(PersonControlError::InvalidSignature(context));
    }
    hex::decode(hex_signature).map_err(|_| PersonControlError::InvalidSignature(context))
}

/// Encode a 64-byte Ed25519 signature as the canonical lowercase hex form used by wire objects.
pub fn signature_hex(signature: &[u8]) -> Result<String, PersonControlError> {
    if signature.len() != 64 {
        return Err(invalid("signature", "must be 64 Ed25519 bytes"));
    }
    Ok(hex::encode(signature))
}

/// Compute the digest of one backup HTTP request for a high-risk [`HostOperationBody`].
///
/// The digest binds the HTTP method, exact request target (path and query) and raw body bytes.
/// The Backup Service recomputes this digest before asking chain-owner to verify the operation;
/// the client must use the same function for the request it is about to send.
pub fn host_operation_request_digest(
    method: &str,
    target: &str,
    body: &[u8],
) -> Result<String, PersonControlError> {
    if method.is_empty()
        || method.len() > 16
        || !method
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte == b'-')
    {
        return Err(invalid("method", "must be an uppercase HTTP method"));
    }
    validate_printable("target", target, 1, 2048)?;
    #[derive(Serialize)]
    struct RequestProjection<'a> {
        method: &'a str,
        target: &'a str,
        body_digest: String,
    }
    content_digest(
        HOST_OPERATION_REQUEST_DIGEST_DOMAIN,
        &RequestProjection {
            method,
            target,
            body_digest: format!("blake2b:{}", hex::encode(blake2b256(body))),
        },
    )
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn validate_person_id(value: &str) -> Result<(), PersonControlError> {
    if value.is_empty() || value.len() > PERSON_ID_MAX_BYTES {
        return Err(invalid(
            "person_id",
            format!("must be 1..={PERSON_ID_MAX_BYTES} printable ASCII bytes"),
        ));
    }
    if !value.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
        return Err(invalid(
            "person_id",
            "must be printable ASCII without spaces",
        ));
    }
    Ok(())
}

fn validate_canonical_nickname(value: &str) -> Result<(), PersonControlError> {
    let parsed = CanonicalNickname::parse(value)
        .map_err(|error| PersonControlError::InvalidNickname(error.to_string()))?;
    if parsed.as_str() != value {
        return Err(PersonControlError::InvalidNickname(
            "nickname is not in canonical form".into(),
        ));
    }
    Ok(())
}

fn validate_ed25519_did_key(field: &'static str, value: &str) -> Result<(), PersonControlError> {
    decode_did_key_pubkey(value).map_err(|_| invalid(field, "must be an Ed25519 did:key"))?;
    Ok(())
}

fn validate_digest(field: &'static str, value: &str) -> Result<(), PersonControlError> {
    let Some(hex_part) = value.strip_prefix("blake2b:") else {
        return Err(invalid(field, "must be blake2b:<64 lowercase hex>"));
    };
    if !is_lower_hex(hex_part, 64) {
        return Err(invalid(field, "must be blake2b:<64 lowercase hex>"));
    }
    Ok(())
}

fn validate_nonce(field: &'static str, value: &str) -> Result<(), PersonControlError> {
    if !is_lower_hex(value, 32) {
        return Err(invalid(field, "must be 32 lowercase hex characters"));
    }
    Ok(())
}

fn validate_printable(
    field: &'static str,
    value: &str,
    min: usize,
    max: usize,
) -> Result<(), PersonControlError> {
    if value.len() < min || value.len() > max {
        return Err(invalid(
            field,
            format!("must be {min}..={max} printable ASCII bytes"),
        ));
    }
    if !value.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        return Err(invalid(field, "must be printable ASCII"));
    }
    Ok(())
}

fn validate_backup_set_id(value: &str) -> Result<(), PersonControlError> {
    if value.len() != 43
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(invalid(
            "backup_set_id",
            "must be the 43-character unpadded base64url handle",
        ));
    }
    Ok(())
}

fn validate_hia_id(value: &str) -> Result<(), PersonControlError> {
    if value.is_empty()
        || value.len() > 128
        || !value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
    {
        return Err(invalid("hia_id", "must be 1..=128 printable ASCII bytes"));
    }
    Ok(())
}

fn validate_host_key_binding_hash(value: &str) -> Result<(), PersonControlError> {
    validate_digest("host_key_binding_hash", value)
}

/// Exact active-Host authority recorded in a [`PersonControlState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonActiveHost {
    /// HostID (the Ed25519 did:key of the HostKey).
    pub host_id: String,
    /// `blake2b:` hash of the exact HostKeyBinding.
    pub host_key_binding_hash: String,
    /// HostIdentityAnchor id that establishes the Host-level binding.
    pub hia_id: String,
    /// Person authority (A0 initially, A1 after recovery).
    pub person_authority: String,
}

impl PersonActiveHost {
    /// Validate field shapes only; chain-owner separately validates the HIA record.
    pub fn validate(&self) -> Result<(), PersonControlError> {
        validate_ed25519_did_key("host_id", &self.host_id)?;
        validate_host_key_binding_hash(&self.host_key_binding_hash)?;
        validate_hia_id(&self.hia_id)?;
        validate_ed25519_did_key("person_authority", &self.person_authority)?;
        Ok(())
    }
}

/// The single active backup head recorded by chain-owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupHead {
    /// Catallog revision, starting at 1.
    pub revision: u64,
    /// `blake2b:` digest of the exact published catalog.
    pub digest: String,
    /// Unix seconds when chain-owner anchored this head.
    pub anchored_at: u64,
}

impl BackupHead {
    /// Validate field shapes.
    pub fn validate(&self) -> Result<(), PersonControlError> {
        if self.revision == 0 {
            return Err(invalid("revision", "must be at least 1"));
        }
        validate_digest("digest", &self.digest)?;
        Ok(())
    }
}

/// Chain-owner's unique current authority and active backup head for one Person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonControlState {
    /// PersonID.
    pub person_id: String,
    /// Canonical nickname.
    pub canonical_nickname: String,
    /// Authority epoch, starting at 1 and incremented only by recovery transitions.
    pub epoch: u64,
    /// Exact current Host, HIA, HostKeyBinding and Person authority.
    pub active_host: PersonActiveHost,
    /// Current recovery authority.
    pub recovery_authority: String,
    /// Active collection handle, once one head has been anchored.
    pub active_backup_set_id: Option<String>,
    /// Current active head; absent until the first head is anchored.
    pub backup_head: Option<BackupHead>,
    /// Previous authority state digest; absent for epoch 1.
    pub previous_state_digest: Option<String>,
    /// Digest of the authority fields (person, nickname, epoch, hosts, authorities, previous digest).
    pub state_digest: String,
}

#[derive(Serialize)]
struct AuthorityProjection<'a> {
    person_id: &'a str,
    canonical_nickname: &'a str,
    epoch: u64,
    active_host: &'a PersonActiveHost,
    recovery_authority: &'a str,
    previous_state_digest: &'a Option<String>,
}

impl PersonControlState {
    /// Construct the epoch-1 state for a validated initial registration body.
    pub fn initial(registration: &InitialRegistrationBody) -> Result<Self, PersonControlError> {
        registration.validate()?;
        let mut state = Self {
            person_id: registration.person_id.clone(),
            canonical_nickname: registration.canonical_nickname.clone(),
            epoch: 1,
            active_host: registration.active_host.clone(),
            recovery_authority: registration.recovery_authority.clone(),
            active_backup_set_id: None,
            backup_head: None,
            previous_state_digest: None,
            state_digest: String::new(),
        };
        state.state_digest = state.compute_state_digest()?;
        state.validate()?;
        Ok(state)
    }

    /// Digest of the authority fields. Collection, head and time are deliberately excluded.
    pub fn compute_state_digest(&self) -> Result<String, PersonControlError> {
        content_digest(
            PERSON_CONTROL_STATE_DIGEST_DOMAIN,
            &AuthorityProjection {
                person_id: &self.person_id,
                canonical_nickname: &self.canonical_nickname,
                epoch: self.epoch,
                active_host: &self.active_host,
                recovery_authority: &self.recovery_authority,
                previous_state_digest: &self.previous_state_digest,
            },
        )
    }

    /// Validate all shape and digest invariants of this state.
    pub fn validate(&self) -> Result<(), PersonControlError> {
        validate_person_id(&self.person_id)?;
        validate_canonical_nickname(&self.canonical_nickname)?;
        if self.epoch == 0 {
            return Err(invalid("epoch", "must be at least 1"));
        }
        self.active_host.validate()?;
        validate_ed25519_did_key("recovery_authority", &self.recovery_authority)?;
        match (&self.active_backup_set_id, &self.backup_head) {
            (None, None) => {}
            (Some(backup_set_id), Some(head)) => {
                validate_backup_set_id(backup_set_id)?;
                head.validate()?;
            }
            _ => {
                return Err(invalid(
                    "backup_head",
                    "active_backup_set_id and backup_head must both be present or both absent",
                ));
            }
        }
        match (&self.previous_state_digest, self.epoch) {
            (None, 1) => {}
            (Some(previous), epoch) if epoch > 1 => {
                validate_digest("previous_state_digest", previous)?;
            }
            _ => {
                return Err(invalid(
                    "previous_state_digest",
                    "must be absent at epoch 1 and present after a recovery transition",
                ));
            }
        }
        validate_digest("state_digest", &self.state_digest)?;
        if self.state_digest != self.compute_state_digest()? {
            return Err(PersonControlError::StateDigestMismatch);
        }
        Ok(())
    }

    /// Whether the exact Host, HIA, HostKeyBinding and Person authority match this state.
    #[must_use]
    pub fn has_active_host(&self, host: &PersonActiveHost) -> bool {
        &self.active_host == host
    }

    /// Apply a validated head anchor to this state.
    ///
    /// The caller must first verify that the request was signed by the exact current HostKey and
    /// that the Host-level HIA/HostKeyBinding is still valid. Authority fields and `state_digest`
    /// never change here.
    pub fn apply_backup_head(
        &self,
        request: &BackupHeadAnchorBody,
        anchored_at: u64,
    ) -> Result<(Self, bool), PersonControlError> {
        request.validate()?;
        if request.person_id != self.person_id {
            return Err(PersonControlError::HeadConflict(
                "anchor person_id does not match this state".into(),
            ));
        }
        let mut next = self.clone();
        if self.active_backup_set_id.as_deref() == Some(request.backup_set_id.as_str()) {
            let head = self.backup_head.as_ref().ok_or_else(|| {
                PersonControlError::HeadConflict(
                    "state has an inconsistent active collection/head".into(),
                )
            })?;
            if request.revision == head.revision {
                if request.digest == head.digest {
                    return Ok((next, false));
                }
                return Err(PersonControlError::HeadConflict(
                    "same revision with a different digest".into(),
                ));
            }
            if request.revision < head.revision {
                return Err(PersonControlError::HeadConflict(
                    "revision is lower than the current head".into(),
                ));
            }
            next.backup_head = Some(BackupHead {
                revision: request.revision,
                digest: request.digest.clone(),
                anchored_at,
            });
        } else {
            if request.revision != 1 {
                return Err(PersonControlError::HeadConflict(
                    "a new backup set must start at revision 1".into(),
                ));
            }
            next.active_backup_set_id = Some(request.backup_set_id.clone());
            next.backup_head = Some(BackupHead {
                revision: 1,
                digest: request.digest.clone(),
                anchored_at,
            });
        }
        next.validate()?;
        Ok((next, true))
    }
}

/// Initial epoch-1 registration body. H0 and the Provider sign this exact body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitialRegistrationBody {
    /// Active Provider record id.
    pub provider_id: String,
    /// PersonID.
    pub person_id: String,
    /// Canonical nickname.
    pub canonical_nickname: String,
    /// H0/HIA0/A0 exact authority.
    pub active_host: PersonActiveHost,
    /// Initial recovery authority R0.
    pub recovery_authority: String,
}

impl InitialRegistrationBody {
    /// Validate all field shapes.
    pub fn validate(&self) -> Result<(), PersonControlError> {
        validate_printable("provider_id", &self.provider_id, 1, 256)?;
        validate_person_id(&self.person_id)?;
        validate_canonical_nickname(&self.canonical_nickname)?;
        self.active_host.validate()?;
        validate_ed25519_did_key("recovery_authority", &self.recovery_authority)?;
        Ok(())
    }

    /// Sign the H0 acceptance with the H0 HostKey seed.
    pub fn sign_host_acceptance(&self, host_seed: &[u8; 32]) -> Result<String, PersonControlError> {
        sign_object(INITIAL_REGISTRATION_HOST_DOMAIN, self, host_seed)
    }

    /// Exact bytes that H0 signs for this initial registration body.
    pub fn host_acceptance_signing_input(&self) -> Result<Vec<u8>, PersonControlError> {
        signing_input(INITIAL_REGISTRATION_HOST_DOMAIN, self)
    }

    /// Sign the Provider registration statement with the Provider issuer seed.
    pub fn sign_provider(&self, provider_seed: &[u8; 32]) -> Result<String, PersonControlError> {
        sign_object(INITIAL_REGISTRATION_PROVIDER_DOMAIN, self, provider_seed)
    }

    /// Exact bytes that the Provider issuer signs for this initial registration body.
    pub fn provider_signing_input(&self) -> Result<Vec<u8>, PersonControlError> {
        signing_input(INITIAL_REGISTRATION_PROVIDER_DOMAIN, self)
    }
}

/// Provider-submitted initial PersonControlState registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitialRegistration {
    /// Fields bound by both signatures and written into the state.
    pub body: InitialRegistrationBody,
    /// H0 HostKey acceptance signature over `body`.
    pub host_key_acceptance_signature: String,
    /// Provider issuer signature over `body`.
    pub provider_signature: String,
}

impl InitialRegistration {
    /// Build the request from a Host acceptance and sign the Provider statement.
    pub fn sign_provider(
        body: InitialRegistrationBody,
        host_key_acceptance_signature: String,
        provider_seed: &[u8; 32],
    ) -> Result<Self, PersonControlError> {
        let provider_signature = body.sign_provider(provider_seed)?;
        Ok(Self {
            body,
            host_key_acceptance_signature,
            provider_signature,
        })
    }

    /// Verify the H0 HostKey acceptance over the exact body.
    pub fn verify_host_acceptance(&self) -> Result<(), PersonControlError> {
        self.body.validate()?;
        verify_object_signature_by_did(
            INITIAL_REGISTRATION_HOST_DOMAIN,
            &self.body,
            &self.body.active_host.host_id,
            &self.host_key_acceptance_signature,
            "initial_registration_host_key",
        )
    }

    /// Verify the Provider issuer signature against the resolved Provider public key.
    pub fn verify_provider_signature(
        &self,
        provider_public_key: &[u8; 32],
    ) -> Result<(), PersonControlError> {
        self.body.validate()?;
        verify_object_signature(
            INITIAL_REGISTRATION_PROVIDER_DOMAIN,
            &self.body,
            provider_public_key,
            &self.provider_signature,
            "initial_registration_provider",
        )
    }
}

/// Recovery transition body. R0, H1 and R1 each sign this exact body under distinct domains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryTransitionBody {
    /// PersonID.
    pub person_id: String,
    /// Epoch being replaced.
    pub previous_epoch: u64,
    /// Exact previous authority state digest.
    pub previous_state_digest: String,
    /// H1/HIA1/A1 exact authority.
    pub new_active_host: PersonActiveHost,
    /// New recovery authority R1.
    pub new_recovery_authority: String,
    /// Request nonce.
    pub nonce: String,
    /// Request issuance time in Unix seconds.
    pub issued_at: u64,
}

impl RecoveryTransitionBody {
    /// Validate field shapes.
    pub fn validate(&self) -> Result<(), PersonControlError> {
        validate_person_id(&self.person_id)?;
        if self.previous_epoch == 0 {
            return Err(invalid("previous_epoch", "must be at least 1"));
        }
        validate_digest("previous_state_digest", &self.previous_state_digest)?;
        self.new_active_host.validate()?;
        validate_ed25519_did_key("new_recovery_authority", &self.new_recovery_authority)?;
        validate_nonce("nonce", &self.nonce)?;
        Ok(())
    }

    /// Exact bytes that the old recovery authority signs for this transition body.
    pub fn old_recovery_authority_signing_input(&self) -> Result<Vec<u8>, PersonControlError> {
        signing_input(RECOVERY_TRANSITION_OLD_RECOVERY_AUTHORITY_DOMAIN, self)
    }

    /// Exact bytes that the new HostKey signs for this transition body.
    pub fn new_host_key_acceptance_signing_input(&self) -> Result<Vec<u8>, PersonControlError> {
        signing_input(RECOVERY_TRANSITION_HOST_KEY_DOMAIN, self)
    }

    /// Exact bytes that the new recovery authority signs for this transition body.
    pub fn new_recovery_authority_signing_input(&self) -> Result<Vec<u8>, PersonControlError> {
        signing_input(RECOVERY_TRANSITION_RECOVERY_AUTHORITY_DOMAIN, self)
    }
}

/// Signed recovery transition submitted to chain-owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryTransition {
    /// Fields bound by all three signatures.
    pub body: RecoveryTransitionBody,
    /// R0 signature over `body`.
    pub old_recovery_authority_signature: String,
    /// H1 HostKey acceptance over `body`.
    pub new_host_key_acceptance_signature: String,
    /// R1 proof of possession over `body`.
    pub new_recovery_authority_proof_of_possession: String,
}

impl RecoveryTransition {
    /// Digest of the transition body.
    pub fn transition_digest(&self) -> Result<String, PersonControlError> {
        self.body.validate()?;
        content_digest(RECOVERY_TRANSITION_DIGEST_DOMAIN, &self.body)
    }

    /// Verify the three transition signatures against a supplied old recovery authority.
    ///
    /// This checks only signatures and field shapes. Chain-owner uses it when re-authenticating
    /// an idempotent retry against the stored receipt; ordinary acceptance must use
    /// [`Self::verify_for_state`], which additionally binds the exact previous state.
    pub fn verify_signatures(
        &self,
        old_recovery_authority: &str,
    ) -> Result<(), PersonControlError> {
        self.body.validate()?;
        verify_object_signature_by_did(
            RECOVERY_TRANSITION_OLD_RECOVERY_AUTHORITY_DOMAIN,
            &self.body,
            old_recovery_authority,
            &self.old_recovery_authority_signature,
            "recovery_transition_old_recovery_authority",
        )?;
        verify_object_signature_by_did(
            RECOVERY_TRANSITION_HOST_KEY_DOMAIN,
            &self.body,
            &self.body.new_active_host.host_id,
            &self.new_host_key_acceptance_signature,
            "recovery_transition_new_host_key",
        )?;
        verify_object_signature_by_did(
            RECOVERY_TRANSITION_RECOVERY_AUTHORITY_DOMAIN,
            &self.body,
            &self.body.new_recovery_authority,
            &self.new_recovery_authority_proof_of_possession,
            "recovery_transition_new_recovery_authority",
        )?;
        Ok(())
    }

    /// Verify all transition signatures and exact previous-state binding.
    ///
    /// This does not validate H1's HostIdentityAnchor/HostKeyBinding or the Host-level HIA
    /// currentness; chain-owner must do that against its anchor registry before calling
    /// [`Self::advance`].
    pub fn verify_for_state(&self, current: &PersonControlState) -> Result<(), PersonControlError> {
        self.body.validate()?;
        current.validate()?;
        if self.body.person_id != current.person_id {
            return Err(PersonControlError::TransitionMismatch(
                "person_id does not match".into(),
            ));
        }
        if self.body.previous_epoch != current.epoch {
            return Err(PersonControlError::TransitionMismatch(
                "previous_epoch does not match the current epoch".into(),
            ));
        }
        if self.body.previous_state_digest != current.state_digest {
            return Err(PersonControlError::TransitionMismatch(
                "previous_state_digest does not match the current state".into(),
            ));
        }
        if self.body.new_active_host.host_id == current.active_host.host_id
            || self.body.new_active_host.host_key_binding_hash
                == current.active_host.host_key_binding_hash
            || self.body.new_active_host.hia_id == current.active_host.hia_id
        {
            return Err(PersonControlError::TransitionMismatch(
                "new Host, HIA and HostKeyBinding must all differ from the current values".into(),
            ));
        }
        if self.body.new_active_host.person_authority == current.active_host.person_authority {
            return Err(PersonControlError::TransitionMismatch(
                "new Person authority must differ from the current authority".into(),
            ));
        }
        if self.body.new_recovery_authority == current.recovery_authority {
            return Err(PersonControlError::TransitionMismatch(
                "new recovery authority must differ from the current authority".into(),
            ));
        }
        self.verify_signatures(&current.recovery_authority)
    }

    /// Verify this transition and return the next epoch state.
    pub fn advance(
        &self,
        current: &PersonControlState,
    ) -> Result<PersonControlState, PersonControlError> {
        self.verify_for_state(current)?;
        let mut next = current.clone();
        next.epoch = current
            .epoch
            .checked_add(1)
            .ok_or_else(|| invalid("epoch", "overflow"))?;
        next.previous_state_digest = Some(current.state_digest.clone());
        next.active_host = self.body.new_active_host.clone();
        next.recovery_authority = self.body.new_recovery_authority.clone();
        next.state_digest = String::new();
        next.state_digest = next.compute_state_digest()?;
        next.validate()?;
        Ok(next)
    }

    /// Build the receipt for this transition against the current state.
    pub fn receipt(
        &self,
        current: &PersonControlState,
    ) -> Result<RecoveryTransitionReceipt, PersonControlError> {
        self.verify_for_state(current)?;
        let next = self.advance(current)?;
        Ok(RecoveryTransitionReceipt {
            person_id: current.person_id.clone(),
            transition_digest: self.transition_digest()?,
            previous_epoch: current.epoch,
            current_epoch: next.epoch,
            previous_state_digest: current.state_digest.clone(),
            current_state_digest: next.state_digest.clone(),
            previous_active_host: current.active_host.clone(),
            current_active_host: next.active_host.clone(),
            previous_recovery_authority: current.recovery_authority.clone(),
            current_recovery_authority: next.recovery_authority.clone(),
        })
    }
}

/// Chain-owner-attested recovery transition receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryTransitionReceipt {
    /// PersonID.
    pub person_id: String,
    /// Digest of the accepted transition body, including its nonce and issued_at.
    pub transition_digest: String,
    /// Epoch replaced by the transition.
    pub previous_epoch: u64,
    /// New epoch.
    pub current_epoch: u64,
    /// Previous authority state digest.
    pub previous_state_digest: String,
    /// New authority state digest.
    pub current_state_digest: String,
    /// Complete previous Host/HIA/HostKeyBinding/A0 authority.
    pub previous_active_host: PersonActiveHost,
    /// Complete current Host/HIA/HostKeyBinding/A1 authority.
    pub current_active_host: PersonActiveHost,
    /// Previous recovery authority R0.
    pub previous_recovery_authority: String,
    /// Current recovery authority R1.
    pub current_recovery_authority: String,
}

impl RecoveryTransitionReceipt {
    /// Validate shapes and the invariants of a transition receipt.
    pub fn validate(&self) -> Result<(), PersonControlError> {
        validate_person_id(&self.person_id)?;
        validate_digest("transition_digest", &self.transition_digest)?;
        if self.previous_epoch == 0 {
            return Err(invalid("previous_epoch", "must be at least 1"));
        }
        if self.current_epoch != self.previous_epoch.saturating_add(1) {
            return Err(invalid("current_epoch", "must equal previous_epoch + 1"));
        }
        validate_digest("previous_state_digest", &self.previous_state_digest)?;
        validate_digest("current_state_digest", &self.current_state_digest)?;
        if self.current_state_digest == self.previous_state_digest {
            return Err(invalid(
                "current_state_digest",
                "must differ from the previous state digest",
            ));
        }
        self.previous_active_host.validate()?;
        self.current_active_host.validate()?;
        if self.current_active_host.host_id == self.previous_active_host.host_id
            || self.current_active_host.host_key_binding_hash
                == self.previous_active_host.host_key_binding_hash
            || self.current_active_host.hia_id == self.previous_active_host.hia_id
        {
            return Err(invalid(
                "current_active_host",
                "Host, HIA and HostKeyBinding must all differ from the previous values",
            ));
        }
        if self.current_active_host.person_authority == self.previous_active_host.person_authority {
            return Err(invalid(
                "current_active_host",
                "Person authority must differ from the previous authority",
            ));
        }
        validate_ed25519_did_key(
            "previous_recovery_authority",
            &self.previous_recovery_authority,
        )?;
        validate_ed25519_did_key(
            "current_recovery_authority",
            &self.current_recovery_authority,
        )?;
        if self.current_recovery_authority == self.previous_recovery_authority {
            return Err(invalid(
                "current_recovery_authority",
                "must differ from the previous recovery authority",
            ));
        }
        Ok(())
    }

    /// Whether this receipt still describes the current authority of `state`.
    ///
    /// Later head anchors do not affect this; a later recovery transition does.
    #[must_use]
    pub fn matches_state(&self, state: &PersonControlState) -> bool {
        self.person_id == state.person_id
            && self.current_epoch == state.epoch
            && self.current_state_digest == state.state_digest
            && self.current_active_host == state.active_host
            && self.current_recovery_authority == state.recovery_authority
    }
}

/// Person deletion body signed by the current HostKey and the current recovery authority.
///
/// A deletion permanently retires one Person and frees its current Host. It is destructive and is
/// deliberately not authorized by a credential, HIA, Provider or anchor alone: both independent
/// current authorities must sign this exact body under their deletion-specific domains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonDeletionBody {
    /// PersonID being permanently deleted.
    pub person_id: String,
    /// Epoch being deleted.
    pub previous_epoch: u64,
    /// Exact previous authority state digest.
    pub previous_state_digest: String,
    /// Request nonce, also used as the deletion idempotency key.
    pub nonce: String,
    /// Request issuance time in Unix seconds.
    pub issued_at: u64,
}

impl PersonDeletionBody {
    /// Validate field shapes.
    pub fn validate(&self) -> Result<(), PersonControlError> {
        validate_person_id(&self.person_id)?;
        if self.previous_epoch == 0 {
            return Err(invalid("previous_epoch", "must be at least 1"));
        }
        validate_digest("previous_state_digest", &self.previous_state_digest)?;
        validate_nonce("nonce", &self.nonce)?;
        if self.issued_at == 0 {
            return Err(invalid("issued_at", "must be a non-zero Unix timestamp"));
        }
        Ok(())
    }

    /// Exact bytes that the current HostKey signs for this deletion body.
    pub fn host_key_signing_input(&self) -> Result<Vec<u8>, PersonControlError> {
        signing_input(PERSON_DELETION_HOST_KEY_DOMAIN, self)
    }

    /// Exact bytes that the current recovery authority signs for this deletion body.
    pub fn recovery_authority_signing_input(&self) -> Result<Vec<u8>, PersonControlError> {
        signing_input(PERSON_DELETION_RECOVERY_AUTHORITY_DOMAIN, self)
    }

    /// Sign the deletion body with the current HostKey seed.
    pub fn sign_host_key(&self, host_seed: &[u8; 32]) -> Result<String, PersonControlError> {
        sign_object(PERSON_DELETION_HOST_KEY_DOMAIN, self, host_seed)
    }

    /// Sign the deletion body with the current recovery authority seed.
    pub fn sign_recovery_authority(
        &self,
        recovery_authority_seed: &[u8; 32],
    ) -> Result<String, PersonControlError> {
        sign_object(
            PERSON_DELETION_RECOVERY_AUTHORITY_DOMAIN,
            self,
            recovery_authority_seed,
        )
    }
}

/// Signed Person deletion submitted to chain-owner.
///
/// `host_key_signature` is produced by the current active HostKey and
/// `recovery_authority_signature` by the current recovery authority. The chain-owner verifies
/// both against the exact current `PersonControlState` before retiring the Person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonDeletion {
    /// Fields bound by both signatures.
    pub body: PersonDeletionBody,
    /// Current HostKey signature over `body`.
    pub host_key_signature: String,
    /// Current recovery authority signature over `body`.
    pub recovery_authority_signature: String,
}

impl PersonDeletion {
    /// Build and sign a deletion body with the current HostKey and recovery authority seeds.
    pub fn sign(
        body: PersonDeletionBody,
        host_seed: &[u8; 32],
        recovery_authority_seed: &[u8; 32],
    ) -> Result<Self, PersonControlError> {
        body.validate()?;
        let host_key_signature = body.sign_host_key(host_seed)?;
        let recovery_authority_signature = body.sign_recovery_authority(recovery_authority_seed)?;
        Ok(Self {
            body,
            host_key_signature,
            recovery_authority_signature,
        })
    }

    /// Digest of the deletion body, including its nonce and issued_at.
    pub fn deletion_digest(&self) -> Result<String, PersonControlError> {
        self.body.validate()?;
        content_digest(PERSON_DELETION_DIGEST_DOMAIN, &self.body)
    }

    /// Verify both deletion signatures against the supplied HostID and recovery authority.
    ///
    /// This checks only signatures and field shapes. Chain-owner uses it for an exact replay
    /// against the tombstone's previous authorities. Ordinary acceptance must use
    /// [`Self::verify_for_state`], which additionally binds the exact current state.
    pub fn verify_signatures(
        &self,
        current_host_id: &str,
        current_recovery_authority: &str,
    ) -> Result<(), PersonControlError> {
        self.body.validate()?;
        verify_object_signature_by_did(
            PERSON_DELETION_HOST_KEY_DOMAIN,
            &self.body,
            current_host_id,
            &self.host_key_signature,
            "person_deletion_host_key",
        )?;
        verify_object_signature_by_did(
            PERSON_DELETION_RECOVERY_AUTHORITY_DOMAIN,
            &self.body,
            current_recovery_authority,
            &self.recovery_authority_signature,
            "person_deletion_recovery_authority",
        )?;
        Ok(())
    }

    /// Verify both signatures and exact person/epoch/state-digest binding to `current`.
    ///
    /// This does not check `issued_at` freshness nor HostIdentityAnchor/HostKeyBinding
    /// currentness. Chain-owner calls [`Self::validate_freshness`] at first acceptance and
    /// validates Host-level evidence for the current active Host before applying the deletion.
    /// An exact replay after deletion is checked against the stored tombstone instead.
    pub fn verify_for_state(&self, current: &PersonControlState) -> Result<(), PersonControlError> {
        self.body.validate()?;
        current.validate()?;
        if self.body.person_id != current.person_id {
            return Err(PersonControlError::DeletionMismatch(
                "person_id does not match".into(),
            ));
        }
        if self.body.previous_epoch != current.epoch {
            return Err(PersonControlError::DeletionMismatch(
                "previous_epoch does not match the current epoch".into(),
            ));
        }
        if self.body.previous_state_digest != current.state_digest {
            return Err(PersonControlError::DeletionMismatch(
                "previous_state_digest does not match the current state".into(),
            ));
        }
        self.verify_signatures(&current.active_host.host_id, &current.recovery_authority)
    }

    /// Whether `issued_at` is inside the accepted deletion freshness window at `now`.
    ///
    /// The window is symmetric: up to [`PERSON_DELETION_MAX_AGE_SECS`] into the past or future.
    /// It is checked only when the deletion is first accepted. An exact replay returns the
    /// previously accepted receipt regardless of age.
    #[must_use]
    pub fn is_fresh_at(&self, now: u64) -> bool {
        now.abs_diff(self.body.issued_at) <= PERSON_DELETION_MAX_AGE_SECS
    }

    /// Fail unless `issued_at` is inside the accepted freshness window at `now`.
    pub fn validate_freshness(&self, now: u64) -> Result<(), PersonControlError> {
        self.body.validate()?;
        if !self.is_fresh_at(now) {
            return Err(PersonControlError::DeletionStale);
        }
        Ok(())
    }
}

/// Chain-owner-attested Person deletion receipt.
///
/// The receipt is durable evidence that the Person was permanently retired and its Host freed.
/// It is returned by the deletion route and stored in the chain-owner tombstone. It can be
/// presented later, so attestation verification does not apply a read-response freshness window;
/// its `deletion_digest` still binds the exact accepted deletion body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonDeletionReceipt {
    /// PersonID permanently deleted.
    pub person_id: String,
    /// Epoch retired by the deletion.
    pub previous_epoch: u64,
    /// Exact authority state digest retired by the deletion.
    pub previous_state_digest: String,
    /// HostID freed by the deletion.
    pub host_id: String,
    /// Chain-owner Unix time when the deletion was accepted.
    pub retired_at: u64,
    /// Digest of the accepted deletion body, including its nonce and issued_at.
    pub deletion_digest: String,
}

impl PersonDeletionReceipt {
    /// Validate shapes and the digest/authority field invariants of a deletion receipt.
    pub fn validate(&self) -> Result<(), PersonControlError> {
        validate_person_id(&self.person_id)?;
        if self.previous_epoch == 0 {
            return Err(invalid("previous_epoch", "must be at least 1"));
        }
        validate_digest("previous_state_digest", &self.previous_state_digest)?;
        validate_ed25519_did_key("host_id", &self.host_id)?;
        validate_digest("deletion_digest", &self.deletion_digest)?;
        Ok(())
    }
}

/// Backup head anchor fields signed by the current HostKey.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupHeadAnchorBody {
    /// PersonID.
    pub person_id: String,
    /// Collection handle.
    pub backup_set_id: String,
    /// Catalog revision.
    pub revision: u64,
    /// Catalog digest.
    pub digest: String,
    /// Request nonce.
    pub nonce: String,
    /// Request issuance time in Unix seconds.
    pub issued_at: u64,
}

impl BackupHeadAnchorBody {
    /// Validate field shapes.
    pub fn validate(&self) -> Result<(), PersonControlError> {
        validate_person_id(&self.person_id)?;
        validate_backup_set_id(&self.backup_set_id)?;
        if self.revision == 0 {
            return Err(invalid("revision", "must be at least 1"));
        }
        validate_digest("digest", &self.digest)?;
        validate_nonce("nonce", &self.nonce)?;
        Ok(())
    }

    /// Exact bytes that the current HostKey signs for this head anchor.
    pub fn signing_input(&self) -> Result<Vec<u8>, PersonControlError> {
        signing_input(BACKUP_HEAD_ANCHOR_DOMAIN, self)
    }
}

/// Signed backup-head anchor request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupHeadAnchor {
    /// Signed fields.
    pub body: BackupHeadAnchorBody,
    /// HostKey signature over `body`.
    pub host_signature: String,
}

impl BackupHeadAnchor {
    /// Sign fields with the current HostKey seed.
    pub fn sign(
        body: BackupHeadAnchorBody,
        host_seed: &[u8; 32],
    ) -> Result<Self, PersonControlError> {
        body.validate()?;
        let host_signature = sign_object(BACKUP_HEAD_ANCHOR_DOMAIN, &body, host_seed)?;
        Ok(Self {
            body,
            host_signature,
        })
    }

    /// Build a head anchor from a 64-byte HostKey signature over [`BackupHeadAnchorBody`].
    pub fn from_signature(
        body: BackupHeadAnchorBody,
        signature: &[u8],
    ) -> Result<Self, PersonControlError> {
        body.validate()?;
        Ok(Self {
            body,
            host_signature: signature_hex(signature)?,
        })
    }

    /// Verify the signature and exact current-Host binding for `state`.
    ///
    /// Chain-owner separately validates that the state's HIA/HostKeyBinding is still active at
    /// the current time.
    pub fn verify_for_state(&self, state: &PersonControlState) -> Result<(), PersonControlError> {
        self.body.validate()?;
        if self.body.person_id != state.person_id {
            return Err(PersonControlError::HeadConflict(
                "anchor person_id does not match the state".into(),
            ));
        }
        verify_object_signature_by_did(
            BACKUP_HEAD_ANCHOR_DOMAIN,
            &self.body,
            &state.active_host.host_id,
            &self.host_signature,
            "backup_head_anchor_host_key",
        )
    }
}

/// Host current credential request fields signed by the current HostKey.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostCurrentCredentialRequestBody {
    /// PersonID.
    pub person_id: String,
    /// HostID asserted by the requester.
    pub host_id: String,
    /// HIA id asserted by the requester.
    pub hia_id: String,
    /// HostKeyBinding hash asserted by the requester.
    pub host_key_binding_hash: String,
    /// Request nonce.
    pub nonce: String,
    /// Request issuance time in Unix seconds.
    pub issued_at: u64,
}

impl HostCurrentCredentialRequestBody {
    /// Validate field shapes.
    pub fn validate(&self) -> Result<(), PersonControlError> {
        validate_person_id(&self.person_id)?;
        validate_ed25519_did_key("host_id", &self.host_id)?;
        validate_hia_id(&self.hia_id)?;
        validate_host_key_binding_hash(&self.host_key_binding_hash)?;
        validate_nonce("nonce", &self.nonce)?;
        Ok(())
    }

    /// Exact bytes that the current HostKey signs for this credential request.
    pub fn signing_input(&self) -> Result<Vec<u8>, PersonControlError> {
        signing_input(HOST_CURRENT_CREDENTIAL_REQUEST_DOMAIN, self)
    }
}

/// Signed request for a short-lived ordinary-operation Host credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostCurrentCredentialRequest {
    /// Signed fields.
    pub body: HostCurrentCredentialRequestBody,
    /// HostKey signature over `body`.
    pub host_signature: String,
}

impl HostCurrentCredentialRequest {
    /// Sign fields with the current HostKey seed.
    pub fn sign(
        body: HostCurrentCredentialRequestBody,
        host_seed: &[u8; 32],
    ) -> Result<Self, PersonControlError> {
        body.validate()?;
        let host_signature = sign_object(HOST_CURRENT_CREDENTIAL_REQUEST_DOMAIN, &body, host_seed)?;
        Ok(Self {
            body,
            host_signature,
        })
    }

    /// Build a request from a 64-byte HostKey signature over the request body.
    pub fn from_signature(
        body: HostCurrentCredentialRequestBody,
        signature: &[u8],
    ) -> Result<Self, PersonControlError> {
        body.validate()?;
        Ok(Self {
            body,
            host_signature: signature_hex(signature)?,
        })
    }

    /// Verify the signature and exact current-Host binding for `state`.
    pub fn verify_for_state(&self, state: &PersonControlState) -> Result<(), PersonControlError> {
        self.body.validate()?;
        if self.body.person_id != state.person_id
            || self.body.host_id != state.active_host.host_id
            || self.body.hia_id != state.active_host.hia_id
            || self.body.host_key_binding_hash != state.active_host.host_key_binding_hash
        {
            return Err(invalid(
                "active_host",
                "credential request must exactly match the current active Host",
            ));
        }
        verify_object_signature_by_did(
            HOST_CURRENT_CREDENTIAL_REQUEST_DOMAIN,
            &self.body,
            &state.active_host.host_id,
            &self.host_signature,
            "host_current_credential_request",
        )
    }
}

/// Chain-owner-issued ordinary-operation credential.
///
/// The credential is not a bearer token: it must be paired with a matching HostKey execution
/// proof for the operation payload. High-risk operations must use online chain-owner verification
/// instead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostCurrentCredential {
    /// PersonID.
    pub person_id: String,
    /// HostID.
    pub host_id: String,
    /// HIA id.
    pub hia_id: String,
    /// Exact HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// Person authority at issuance.
    pub person_authority: String,
    /// Authority epoch at issuance.
    pub host_epoch: u64,
    /// Authority state digest at issuance.
    pub state_digest: String,
    /// Issuance time.
    pub issued_at: u64,
    /// Exclusive expiry time.
    pub valid_until: u64,
}

impl HostCurrentCredential {
    /// Construct a credential from the current state at `issued_at`.
    pub fn issue(state: &PersonControlState, issued_at: u64) -> Result<Self, PersonControlError> {
        state.validate()?;
        Ok(Self {
            person_id: state.person_id.clone(),
            host_id: state.active_host.host_id.clone(),
            hia_id: state.active_host.hia_id.clone(),
            host_key_binding_hash: state.active_host.host_key_binding_hash.clone(),
            person_authority: state.active_host.person_authority.clone(),
            host_epoch: state.epoch,
            state_digest: state.state_digest.clone(),
            issued_at,
            valid_until: issued_at.saturating_add(HOST_CURRENT_CREDENTIAL_TTL_SECS),
        })
    }

    /// Validate field shapes and the fixed TTL.
    pub fn validate(&self) -> Result<(), PersonControlError> {
        validate_person_id(&self.person_id)?;
        validate_ed25519_did_key("host_id", &self.host_id)?;
        validate_hia_id(&self.hia_id)?;
        validate_host_key_binding_hash(&self.host_key_binding_hash)?;
        validate_ed25519_did_key("person_authority", &self.person_authority)?;
        if self.host_epoch == 0 {
            return Err(invalid("host_epoch", "must be at least 1"));
        }
        validate_digest("state_digest", &self.state_digest)?;
        if self.valid_until
            != self
                .issued_at
                .checked_add(HOST_CURRENT_CREDENTIAL_TTL_SECS)
                .ok_or_else(|| invalid("valid_until", "overflow"))?
        {
            return Err(invalid(
                "valid_until",
                "must equal issued_at plus the fixed credential TTL",
            ));
        }
        Ok(())
    }

    /// Whether this credential is inside its issuance/TTL window at `now`.
    ///
    /// This check alone never authorises an operation; use [`Self::authorize_host_proof`] with
    /// the matching HostKey execution proof.
    #[must_use]
    pub fn is_valid_at(&self, now: u64) -> bool {
        now.saturating_add(PERSON_CONTROL_CLOCK_SKEW_SECS) >= self.issued_at
            && now
                <= self
                    .valid_until
                    .saturating_add(PERSON_CONTROL_CLOCK_SKEW_SECS)
    }

    /// Whether this credential describes exactly `state`'s current active Host.
    #[must_use]
    pub fn matches_state(&self, state: &PersonControlState) -> bool {
        self.person_id == state.person_id
            && self.host_id == state.active_host.host_id
            && self.hia_id == state.active_host.hia_id
            && self.host_key_binding_hash == state.active_host.host_key_binding_hash
            && self.person_authority == state.active_host.person_authority
            && self.host_epoch == state.epoch
            && self.state_digest == state.state_digest
    }

    /// Authorise an ordinary Person operation using a matching HostKey execution proof.
    ///
    /// The caller must check the credential's TTL (`is_valid_at`) and expected Person. This
    /// method requires the exact HostID/HostKeyBinding from the credential, the expected purpose,
    /// and a proof over the exact operation payload. It must not be used for high-risk operations.
    pub fn authorize_host_proof(
        &self,
        proof: &HostExecutionProof,
        payload: &[u8],
        expected_purpose: &str,
    ) -> Result<(), PersonControlError> {
        self.validate()?;
        if proof.purpose != expected_purpose {
            return Err(PersonControlError::HostProofMismatch(
                "HostKey execution proof purpose does not match".into(),
            ));
        }
        if proof.host_id != self.host_id {
            return Err(PersonControlError::HostProofMismatch(
                "HostKey execution proof HostID does not match the credential".into(),
            ));
        }
        if proof.host_key_binding_hash != self.host_key_binding_hash {
            return Err(PersonControlError::HostProofMismatch(
                "HostKey execution proof binding hash does not match the credential".into(),
            ));
        }
        proof.verify_payload(payload).map_err(|_| {
            PersonControlError::HostProofMismatch(
                "HostKey execution proof signature or payload mismatch".into(),
            )
        })
    }
}

/// High-risk Host operation fields signed by the HostKey.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostOperationBody {
    /// PersonID.
    pub person_id: String,
    /// Collection handle.
    pub backup_set_id: String,
    /// Operation method, for example `object.put`.
    pub method: String,
    /// Operation target.
    pub target: String,
    /// Digest of the exact request body/path that the verifier will act on.
    pub request_digest: String,
    /// Request nonce.
    pub nonce: String,
    /// Request issuance time in Unix seconds.
    pub issued_at: u64,
}

impl HostOperationBody {
    /// Validate field shapes.
    pub fn validate(&self) -> Result<(), PersonControlError> {
        validate_person_id(&self.person_id)?;
        validate_backup_set_id(&self.backup_set_id)?;
        validate_printable("method", &self.method, 1, 64)?;
        if !self
            .method
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(invalid(
                "method",
                "must contain letters, digits, dot, underscore or hyphen",
            ));
        }
        validate_printable("target", &self.target, 0, 512)?;
        validate_digest("request_digest", &self.request_digest)?;
        validate_nonce("nonce", &self.nonce)?;
        Ok(())
    }

    /// Exact bytes that the current HostKey signs for this high-risk operation.
    pub fn signing_input(&self) -> Result<Vec<u8>, PersonControlError> {
        signing_input(HOST_OPERATION_DOMAIN, self)
    }
}

/// Signed high-risk Host operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostOperation {
    /// Signed fields.
    pub body: HostOperationBody,
    /// HostKey signature over `body`.
    pub host_signature: String,
}

impl HostOperation {
    /// Sign fields with the current HostKey seed.
    pub fn sign(body: HostOperationBody, host_seed: &[u8; 32]) -> Result<Self, PersonControlError> {
        body.validate()?;
        let host_signature = sign_object(HOST_OPERATION_DOMAIN, &body, host_seed)?;
        Ok(Self {
            body,
            host_signature,
        })
    }

    /// Build an operation from a 64-byte HostKey signature over the operation body.
    pub fn from_signature(
        body: HostOperationBody,
        signature: &[u8],
    ) -> Result<Self, PersonControlError> {
        body.validate()?;
        Ok(Self {
            body,
            host_signature: signature_hex(signature)?,
        })
    }

    /// Verify the signature and freshness against the current state.
    pub fn verify_for_state(
        &self,
        state: &PersonControlState,
        now: u64,
    ) -> Result<(), PersonControlError> {
        self.body.validate()?;
        if self.body.person_id != state.person_id {
            return Err(PersonControlError::OperationMismatch(
                "operation person_id does not match the state".into(),
            ));
        }
        if now.abs_diff(self.body.issued_at) > HOST_OPERATION_MAX_AGE_SECS {
            return Err(PersonControlError::OperationStale);
        }
        verify_object_signature_by_did(
            HOST_OPERATION_DOMAIN,
            &self.body,
            &state.active_host.host_id,
            &self.host_signature,
            "host_operation",
        )
    }
}

/// Chain-owner-attested result of online current-Host verification for one operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostOperationVerification {
    /// PersonID.
    pub person_id: String,
    /// Bound collection handle.
    pub backup_set_id: String,
    /// Bound method.
    pub method: String,
    /// Bound target.
    pub target: String,
    /// Bound request digest.
    pub request_digest: String,
    /// Bound request nonce.
    pub nonce: String,
    /// Bound request issuance time.
    pub issued_at: u64,
    /// Verified current HostID.
    pub host_id: String,
    /// Verified current HIA id.
    pub hia_id: String,
    /// Verified current HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// Verified current Person authority.
    pub person_authority: String,
    /// Verified current epoch.
    pub host_epoch: u64,
    /// Verified current authority state digest.
    pub state_digest: String,
}

impl HostOperationVerification {
    /// Build a verification result from the operation and current state.
    pub fn issue(
        operation: &HostOperationBody,
        state: &PersonControlState,
    ) -> Result<Self, PersonControlError> {
        operation.validate()?;
        state.validate()?;
        if operation.person_id != state.person_id {
            return Err(PersonControlError::OperationMismatch(
                "operation person_id does not match the state".into(),
            ));
        }
        Ok(Self {
            person_id: state.person_id.clone(),
            backup_set_id: operation.backup_set_id.clone(),
            method: operation.method.clone(),
            target: operation.target.clone(),
            request_digest: operation.request_digest.clone(),
            nonce: operation.nonce.clone(),
            issued_at: operation.issued_at,
            host_id: state.active_host.host_id.clone(),
            hia_id: state.active_host.hia_id.clone(),
            host_key_binding_hash: state.active_host.host_key_binding_hash.clone(),
            person_authority: state.active_host.person_authority.clone(),
            host_epoch: state.epoch,
            state_digest: state.state_digest.clone(),
        })
    }

    /// Validate field shapes.
    pub fn validate(&self) -> Result<(), PersonControlError> {
        validate_person_id(&self.person_id)?;
        validate_backup_set_id(&self.backup_set_id)?;
        validate_printable("method", &self.method, 1, 64)?;
        if !self
            .method
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(invalid(
                "method",
                "must contain letters, digits, dot, underscore or hyphen",
            ));
        }
        validate_printable("target", &self.target, 0, 512)?;
        validate_digest("request_digest", &self.request_digest)?;
        validate_nonce("nonce", &self.nonce)?;
        validate_ed25519_did_key("host_id", &self.host_id)?;
        validate_hia_id(&self.hia_id)?;
        validate_host_key_binding_hash(&self.host_key_binding_hash)?;
        validate_ed25519_did_key("person_authority", &self.person_authority)?;
        if self.host_epoch == 0 {
            return Err(invalid("host_epoch", "must be at least 1"));
        }
        validate_digest("state_digest", &self.state_digest)?;
        Ok(())
    }

    /// Whether the result is bound to exactly this operation body.
    #[must_use]
    pub fn matches_operation(&self, operation: &HostOperationBody) -> bool {
        self.person_id == operation.person_id
            && self.backup_set_id == operation.backup_set_id
            && self.method == operation.method
            && self.target == operation.target
            && self.request_digest == operation.request_digest
            && self.nonce == operation.nonce
            && self.issued_at == operation.issued_at
    }
}

/// Chain-owner-attested PersonControlState record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestedPersonControlState {
    /// Exact serialized state JSON covered by `proof`.
    pub state_json: String,
    /// Chain-owner attestation proof.
    pub proof: AnchorProof,
}

/// Chain-owner-attested recovery transition receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestedRecoveryTransitionReceipt {
    /// Exact serialized receipt JSON covered by `proof`.
    pub receipt_json: String,
    /// Chain-owner attestation proof.
    pub proof: AnchorProof,
}

/// Chain-owner-attested Person deletion receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestedPersonDeletionReceipt {
    /// Exact serialized receipt JSON covered by `proof`.
    pub receipt_json: String,
    /// Chain-owner attestation proof.
    pub proof: AnchorProof,
}

/// Chain-owner-attested Host current credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestedHostCurrentCredential {
    /// Exact serialized credential JSON covered by `proof`.
    pub credential_json: String,
    /// Chain-owner attestation proof.
    pub proof: AnchorProof,
}

/// Chain-owner-attested high-risk host operation verification result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestedHostOperationVerification {
    /// Exact serialized verification JSON covered by `proof`.
    pub verification_json: String,
    /// Chain-owner attestation proof.
    pub proof: AnchorProof,
}

fn parse_record<T: DeserializeOwned>(
    record_json: &str,
    context: &'static str,
) -> Result<T, PersonControlError> {
    serde_json::from_str(record_json)
        .map_err(|error| PersonControlError::AttestationInvalid(format!("{context}: {error}")))
}

fn verify_attestation_proof(
    domain: &str,
    record_json: &str,
    proof: &AnchorProof,
    trust_root: &str,
    expected_nonce: Option<&str>,
    freshness: Option<(u64, u64)>,
) -> Result<(), PersonControlError> {
    if proof.version != 1 {
        return Err(PersonControlError::AttestationInvalid(format!(
            "unsupported proof version {}",
            proof.version
        )));
    }
    if proof.nonce.is_empty()
        || proof.nonce.len() > 256
        || proof.nonce.chars().any(char::is_control)
    {
        return Err(PersonControlError::AttestationInvalid(
            "proof nonce is malformed".into(),
        ));
    }
    if let Some(expected) = expected_nonce
        && proof.nonce != expected
    {
        return Err(PersonControlError::NonceMismatch);
    }
    if proof.signer != trust_root {
        return Err(PersonControlError::UntrustedSigner);
    }
    if let Some((now, max_age)) = freshness {
        if proof.attested_at > now.saturating_add(max_age)
            || now > proof.attested_at.saturating_add(max_age)
        {
            return Err(PersonControlError::AttestationStale);
        }
    }
    let public = decode_did_key_pubkey(trust_root).map_err(|_| {
        PersonControlError::AttestationInvalid("trust root is not an Ed25519 did:key".into())
    })?;
    let signature =
        decode_signature(&proof.signature, "chain_owner_attestation").map_err(|_| {
            PersonControlError::AttestationInvalid("proof signature is malformed".into())
        })?;
    let input = format!(
        "{domain}\n{}\n{}\n{record_json}",
        proof.nonce, proof.attested_at
    );
    if !ed25519::verify(&public, input.as_bytes(), &signature) {
        return Err(PersonControlError::AttestationInvalid(
            "proof signature does not verify".into(),
        ));
    }
    Ok(())
}

/// Verify a fresh chain-owner-attested PersonControlState for `expected_person_id`.
///
/// `expected_nonce` must be the nonce sent with the request. Freshness is bounded by
/// [`PERSON_CONTROL_ATTESTATION_MAX_CLOCK_SKEW_SECS`].
pub fn verify_attested_person_control_state(
    attested: &AttestedPersonControlState,
    trust_root: &str,
    expected_person_id: &str,
    expected_nonce: &str,
    now: u64,
) -> Result<PersonControlState, PersonControlError> {
    verify_attestation_proof(
        PERSON_CONTROL_STATE_ATTESTATION_DOMAIN,
        &attested.state_json,
        &attested.proof,
        trust_root,
        Some(expected_nonce),
        Some((now, PERSON_CONTROL_ATTESTATION_MAX_CLOCK_SKEW_SECS)),
    )?;
    let state: PersonControlState = parse_record(&attested.state_json, "state")?;
    state.validate()?;
    if state.person_id != expected_person_id {
        return Err(PersonControlError::AttestationInvalid(
            "state person_id does not match the requested Person".into(),
        ));
    }
    Ok(state)
}

/// Verify the chain-owner attestation on a recovery transition receipt.
///
/// The receipt can be stored and presented later, so this check does not apply the read-response
/// freshness window. Callers must still compare it with the current attested state
/// ([`RecoveryTransitionReceipt::matches_state`]); the receipt alone never makes a Host current.
pub fn verify_attested_recovery_transition_receipt(
    attested: &AttestedRecoveryTransitionReceipt,
    trust_root: &str,
) -> Result<RecoveryTransitionReceipt, PersonControlError> {
    verify_attestation_proof(
        RECOVERY_TRANSITION_RECEIPT_ATTESTATION_DOMAIN,
        &attested.receipt_json,
        &attested.proof,
        trust_root,
        None,
        None,
    )?;
    let receipt: RecoveryTransitionReceipt = parse_record(&attested.receipt_json, "receipt")?;
    receipt.validate()?;
    Ok(receipt)
}

/// Verify the chain-owner attestation on a Person deletion receipt.
///
/// The proof must be signed by `trust_root`, carry `expected_nonce` (the request nonce), and
/// cover a receipt for `expected_person_id`. The receipt is durable and may be replayed after
/// acceptance, so no read-response freshness window is applied. The caller must also bind it to
/// the exact submitted deletion by comparing `deletion_digest`, `previous_epoch` and
/// `previous_state_digest`, and may compare `host_id` with its last known current Host.
pub fn verify_attested_person_deletion_receipt(
    attested: &AttestedPersonDeletionReceipt,
    trust_root: &str,
    expected_person_id: &str,
    expected_nonce: &str,
) -> Result<PersonDeletionReceipt, PersonControlError> {
    verify_attestation_proof(
        PERSON_DELETION_RECEIPT_ATTESTATION_DOMAIN,
        &attested.receipt_json,
        &attested.proof,
        trust_root,
        Some(expected_nonce),
        None,
    )?;
    let receipt: PersonDeletionReceipt = parse_record(&attested.receipt_json, "receipt")?;
    receipt.validate()?;
    if receipt.person_id != expected_person_id {
        return Err(PersonControlError::AttestationInvalid(
            "deletion receipt person_id does not match the expected Person".into(),
        ));
    }
    Ok(receipt)
}

/// Verify a chain-owner-attested current credential and its fixed TTL.
///
/// The returned credential is still not a bearer token; pass a matching HostKey execution proof
/// to [`HostCurrentCredential::authorize_host_proof`] before authorising an operation.
pub fn verify_attested_host_current_credential(
    attested: &AttestedHostCurrentCredential,
    trust_root: &str,
    expected_person_id: &str,
    now: u64,
) -> Result<HostCurrentCredential, PersonControlError> {
    verify_attestation_proof(
        HOST_CURRENT_CREDENTIAL_ATTESTATION_DOMAIN,
        &attested.credential_json,
        &attested.proof,
        trust_root,
        None,
        None,
    )?;
    let credential: HostCurrentCredential = parse_record(&attested.credential_json, "credential")?;
    credential.validate()?;
    if credential.person_id != expected_person_id {
        return Err(PersonControlError::AttestationInvalid(
            "credential person_id does not match the expected Person".into(),
        ));
    }
    if !credential.is_valid_at(now) {
        return Err(PersonControlError::CredentialNotValid);
    }
    Ok(credential)
}

/// Verify a chain-owner-attested online high-risk host operation verification.
///
/// The result must be bound to the exact operation body, the operation must be signed by the
/// verified current HostKey, both the operation and the attestation must be fresh, and the
/// attestation must be signed by the pinned chain-owner trust root. Results are single-use and
/// must never be cached by the caller.
pub fn verify_attested_host_operation_verification(
    attested: &AttestedHostOperationVerification,
    trust_root: &str,
    operation: &HostOperation,
    now: u64,
) -> Result<HostOperationVerification, PersonControlError> {
    operation.body.validate()?;
    verify_attestation_proof(
        HOST_OPERATION_VERIFICATION_ATTESTATION_DOMAIN,
        &attested.verification_json,
        &attested.proof,
        trust_root,
        Some(&operation.body.nonce),
        Some((now, PERSON_CONTROL_ATTESTATION_MAX_CLOCK_SKEW_SECS)),
    )?;
    let verification: HostOperationVerification =
        parse_record(&attested.verification_json, "verification")?;
    verification.validate()?;
    if !verification.matches_operation(&operation.body) {
        return Err(PersonControlError::OperationMismatch(
            "verification result does not match the operation body".into(),
        ));
    }
    if now.abs_diff(operation.body.issued_at) > HOST_OPERATION_MAX_AGE_SECS {
        return Err(PersonControlError::OperationStale);
    }
    verify_object_signature_by_did(
        HOST_OPERATION_DOMAIN,
        &operation.body,
        &verification.host_id,
        &operation.host_signature,
        "host_operation",
    )?;
    Ok(verification)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::host::host_id_from_key_seed;
    use crate::keyvault_core::crypto::ed25519::sign_with_seed;

    const HOST_SEED: [u8; 32] = [1u8; 32];
    const PROVIDER_SEED: [u8; 32] = [2u8; 32];
    const A0_SEED: [u8; 32] = [3u8; 32];
    const R0_SEED: [u8; 32] = [4u8; 32];
    const H1_SEED: [u8; 32] = [5u8; 32];
    const A1_SEED: [u8; 32] = [6u8; 32];
    const R1_SEED: [u8; 32] = [7u8; 32];
    const CHAIN_OWNER_SEED: [u8; 32] = [9u8; 32];
    const NOW: u64 = 1_800_000_000;
    const HIA0: &str = "0x0000000000000000000000000000000000000000000000000000000000000001";
    const HIA1: &str = "0x0000000000000000000000000000000000000000000000000000000000000002";
    const NONCE: &str = "00112233445566778899aabbccddeeff";

    fn hkb_hash(seed: u8) -> String {
        format!("blake2b:{}", hex::encode([seed; 32]))
    }

    fn active_host(seed: [u8; 32], authority: [u8; 32], hia: &str, hash: u8) -> PersonActiveHost {
        PersonActiveHost {
            host_id: host_id_from_key_seed(&seed),
            host_key_binding_hash: hkb_hash(hash),
            hia_id: hia.to_string(),
            person_authority: host_id_from_key_seed(&authority),
        }
    }

    fn registration_body() -> InitialRegistrationBody {
        InitialRegistrationBody {
            provider_id: "phase1-simple".into(),
            person_id: "person:0123456789abcdef0123456789abcdef".into(),
            canonical_nickname: "测试 person".into(),
            active_host: active_host(HOST_SEED, A0_SEED, HIA0, 0xaa),
            recovery_authority: host_id_from_key_seed(&R0_SEED),
        }
    }

    fn initial_state() -> PersonControlState {
        PersonControlState::initial(&registration_body()).unwrap()
    }

    fn transition_body(current: &PersonControlState) -> RecoveryTransitionBody {
        RecoveryTransitionBody {
            person_id: current.person_id.clone(),
            previous_epoch: current.epoch,
            previous_state_digest: current.state_digest.clone(),
            new_active_host: active_host(H1_SEED, A1_SEED, HIA1, 0xbb),
            new_recovery_authority: host_id_from_key_seed(&R1_SEED),
            nonce: NONCE.into(),
            issued_at: NOW,
        }
    }

    fn signed_transition(body: RecoveryTransitionBody) -> RecoveryTransition {
        RecoveryTransition {
            old_recovery_authority_signature: sign_object(
                RECOVERY_TRANSITION_OLD_RECOVERY_AUTHORITY_DOMAIN,
                &body,
                &R0_SEED,
            )
            .unwrap(),
            new_host_key_acceptance_signature: sign_object(
                RECOVERY_TRANSITION_HOST_KEY_DOMAIN,
                &body,
                &H1_SEED,
            )
            .unwrap(),
            new_recovery_authority_proof_of_possession: sign_object(
                RECOVERY_TRANSITION_RECOVERY_AUTHORITY_DOMAIN,
                &body,
                &R1_SEED,
            )
            .unwrap(),
            body,
        }
    }

    fn deletion_body(state: &PersonControlState) -> PersonDeletionBody {
        PersonDeletionBody {
            person_id: state.person_id.clone(),
            previous_epoch: state.epoch,
            previous_state_digest: state.state_digest.clone(),
            nonce: NONCE.into(),
            issued_at: NOW,
        }
    }

    fn signed_deletion(state: &PersonControlState) -> PersonDeletion {
        PersonDeletion::sign(deletion_body(state), &HOST_SEED, &R0_SEED).unwrap()
    }

    fn anchor_proof<T: Serialize>(
        domain: &str,
        nonce: &str,
        attested_at: u64,
        value: &T,
    ) -> (String, AnchorProof) {
        let json = serde_json::to_string(value).unwrap();
        let input = format!("{domain}\n{nonce}\n{attested_at}\n{json}");
        (
            json,
            AnchorProof {
                version: 1,
                nonce: nonce.into(),
                attested_at,
                signer: host_id_from_key_seed(&CHAIN_OWNER_SEED),
                signature: hex::encode(sign_with_seed(&CHAIN_OWNER_SEED, input.as_bytes())),
            },
        )
    }

    fn chain_owner_root() -> String {
        host_id_from_key_seed(&CHAIN_OWNER_SEED)
    }

    fn backup_set(n: u8) -> String {
        let mut value = vec![b'A'; 43];
        value[42] = if n == 1 { b'A' } else { b'B' };
        String::from_utf8(value).unwrap()
    }

    #[test]
    fn initial_state_binds_authority_and_keeps_unit_shape() {
        let body = registration_body();
        assert!(body.sign_host_acceptance(&HOST_SEED).is_ok());
        let registration = InitialRegistration::sign_provider(
            body.clone(),
            body.sign_host_acceptance(&HOST_SEED).unwrap(),
            &PROVIDER_SEED,
        )
        .unwrap();
        registration.verify_host_acceptance().unwrap();
        let provider_public =
            decode_did_key_pubkey(&host_id_from_key_seed(&PROVIDER_SEED)).unwrap();
        registration
            .verify_provider_signature(&provider_public)
            .unwrap();
        let state = PersonControlState::initial(&registration.body).unwrap();
        assert_eq!(state.epoch, 1);
        assert!(state.previous_state_digest.is_none());
        assert!(state.active_backup_set_id.is_none());
        state.validate().unwrap();
        assert!(state.has_active_host(&body.active_host));
        assert_eq!(state.canonical_nickname, "测试 person");
    }

    #[test]
    fn registration_rejects_wrong_signers_and_noncanonical_nickname() {
        let body = registration_body();
        let registration = InitialRegistration::sign_provider(
            body.clone(),
            body.sign_host_acceptance(&HOST_SEED).unwrap(),
            &PROVIDER_SEED,
        )
        .unwrap();
        let mut tampered = registration.clone();
        tampered.body.recovery_authority = host_id_from_key_seed(&A1_SEED);
        assert_eq!(
            tampered.verify_host_acceptance(),
            Err(PersonControlError::InvalidSignature(
                "initial_registration_host_key"
            ))
        );
        let provider_public =
            decode_did_key_pubkey(&host_id_from_key_seed(&PROVIDER_SEED)).unwrap();
        assert_eq!(
            tampered.verify_provider_signature(&provider_public),
            Err(PersonControlError::InvalidSignature(
                "initial_registration_provider"
            ))
        );
        let mut noncanonical = body;
        noncanonical.canonical_nickname = "Test  Person".into();
        assert!(noncanonical.validate().is_err());
    }

    #[test]
    fn state_digest_excludes_head_and_head_transitions_are_monotonic() {
        let state = initial_state();
        let digest = state.state_digest.clone();
        let anchor = BackupHeadAnchor::sign(
            BackupHeadAnchorBody {
                person_id: state.person_id.clone(),
                backup_set_id: backup_set(1),
                revision: 1,
                digest: format!("blake2b:{}", hex::encode([0x11; 32])),
                nonce: NONCE.into(),
                issued_at: NOW,
            },
            &HOST_SEED,
        )
        .unwrap();
        anchor.verify_for_state(&state).unwrap();
        let (first, changed) = state.apply_backup_head(&anchor.body, NOW).unwrap();
        assert!(changed);
        assert_eq!(first.state_digest, digest);
        assert_eq!(
            first.active_backup_set_id.as_deref(),
            Some(backup_set(1).as_str())
        );
        assert_eq!(first.backup_head.as_ref().unwrap().revision, 1);
        let (same, changed) = first.apply_backup_head(&anchor.body, NOW + 1).unwrap();
        assert!(!changed);
        assert_eq!(same, first);

        let mut second = anchor.body.clone();
        second.revision = 2;
        second.digest = format!("blake2b:{}", hex::encode([0x22; 32]));
        let (updated, changed) = first.apply_backup_head(&second, NOW + 2).unwrap();
        assert!(changed);
        assert_eq!(updated.backup_head.as_ref().unwrap().revision, 2);
        let mut rollback = second.clone();
        rollback.revision = 1;
        rollback.digest = format!("blake2b:{}", hex::encode([0x33; 32]));
        assert!(matches!(
            updated.apply_backup_head(&rollback, NOW + 3),
            Err(PersonControlError::HeadConflict(_))
        ));
        let mut conflicting = second.clone();
        conflicting.digest = format!("blake2b:{}", hex::encode([0x44; 32]));
        assert!(matches!(
            updated.apply_backup_head(&conflicting, NOW + 4),
            Err(PersonControlError::HeadConflict(_))
        ));
    }

    #[test]
    fn new_collection_replaces_head_atomically() {
        let state = initial_state();
        let set1 = backup_set(1);
        let set2 = backup_set(2);
        let head_digest = format!("blake2b:{}", hex::encode([0x11; 32]));
        let body = |backup_set_id: String, revision: u64, digest: String| BackupHeadAnchorBody {
            person_id: state.person_id.clone(),
            backup_set_id,
            revision,
            digest,
            nonce: NONCE.into(),
            issued_at: NOW,
        };
        let (first, _) = state
            .apply_backup_head(&body(set1.clone(), 1, head_digest.clone()), NOW)
            .unwrap();
        let mut new_set = body(
            set2.clone(),
            1,
            format!("blake2b:{}", hex::encode([0x55; 32])),
        );
        let (rotated, changed) = first.apply_backup_head(&new_set, NOW + 1).unwrap();
        assert!(changed);
        assert_eq!(rotated.active_backup_set_id.as_deref(), Some(set2.as_str()));
        assert_eq!(rotated.backup_head.as_ref().unwrap().revision, 1);
        assert_eq!(rotated.state_digest, state.state_digest);
        new_set.revision = 2;
        assert!(matches!(
            first.apply_backup_head(&new_set, NOW + 2),
            Err(PersonControlError::HeadConflict(_))
        ));
        // A fresh collection may not skip revision 1.
        let mut bad = body(backup_set(3), 2, head_digest);
        assert!(matches!(
            first.apply_backup_head(&bad, NOW + 3),
            Err(PersonControlError::HeadConflict(_))
        ));
        bad.revision = 1;
        assert!(first.apply_backup_head(&bad, NOW + 3).is_ok());
    }

    #[test]
    fn transition_switches_authority_atomically_and_verifies_all_signatures() {
        let state = initial_state();
        let transition = signed_transition(transition_body(&state));
        let next = transition.advance(&state).unwrap();
        assert_eq!(next.epoch, 2);
        assert_eq!(
            next.previous_state_digest.as_deref(),
            Some(state.state_digest.as_str())
        );
        assert_eq!(next.active_host, transition.body.new_active_host);
        assert_eq!(
            next.recovery_authority,
            transition.body.new_recovery_authority
        );
        assert_eq!(next.state_digest, next.compute_state_digest().unwrap());
        assert!(!next.has_active_host(&state.active_host));
        let receipt = transition.receipt(&state).unwrap();
        receipt.validate().unwrap();
        assert!(receipt.matches_state(&next));
        assert!(!receipt.matches_state(&state));
        assert_eq!(
            receipt.transition_digest,
            transition.transition_digest().unwrap()
        );
        assert_eq!(receipt.previous_active_host, state.active_host);
        assert_eq!(receipt.current_active_host, next.active_host);
    }

    #[test]
    fn transition_rejects_pseudo_switch_wrong_previous_and_bad_proofs() {
        let state = initial_state();
        let body = transition_body(&state);
        let transition = signed_transition(body.clone());
        let mut same_host = body.clone();
        same_host.new_active_host = state.active_host.clone();
        assert!(signed_transition(same_host).advance(&state).is_err());
        let mut same_a1 = body.clone();
        same_a1.new_active_host.person_authority = state.active_host.person_authority.clone();
        assert!(signed_transition(same_a1).advance(&state).is_err());
        let mut same_r1 = body.clone();
        same_r1.new_recovery_authority = state.recovery_authority.clone();
        assert!(signed_transition(same_r1).advance(&state).is_err());
        let mut old_epoch = body.clone();
        old_epoch.previous_epoch = 2;
        assert!(matches!(
            signed_transition(old_epoch).advance(&state),
            Err(PersonControlError::TransitionMismatch(_))
        ));
        let mut old_digest = body.clone();
        old_digest.previous_state_digest = format!("blake2b:{}", hex::encode([0x66; 32]));
        assert!(matches!(
            signed_transition(old_digest).advance(&state),
            Err(PersonControlError::TransitionMismatch(_))
        ));
        let mut wrong_r0 = transition.clone();
        wrong_r0.old_recovery_authority_signature = sign_object(
            RECOVERY_TRANSITION_OLD_RECOVERY_AUTHORITY_DOMAIN,
            &body,
            &A1_SEED,
        )
        .unwrap();
        assert_eq!(
            wrong_r0.advance(&state),
            Err(PersonControlError::InvalidSignature(
                "recovery_transition_old_recovery_authority"
            ))
        );
        let mut wrong_h1 = transition.clone();
        wrong_h1.new_host_key_acceptance_signature = sign_object(
            RECOVERY_TRANSITION_HOST_KEY_DOMAIN,
            &body,
            &H0_SEED_FOR_TEST,
        )
        .unwrap();
        assert_eq!(
            wrong_h1.advance(&state),
            Err(PersonControlError::InvalidSignature(
                "recovery_transition_new_host_key"
            ))
        );
        let mut wrong_r1 = transition;
        wrong_r1.new_recovery_authority_proof_of_possession = sign_object(
            RECOVERY_TRANSITION_RECOVERY_AUTHORITY_DOMAIN,
            &body,
            &A1_SEED,
        )
        .unwrap();
        assert_eq!(
            wrong_r1.advance(&state),
            Err(PersonControlError::InvalidSignature(
                "recovery_transition_new_recovery_authority"
            ))
        );
    }

    const H0_SEED_FOR_TEST: [u8; 32] = [8u8; 32];

    #[test]
    fn credential_is_ttl_bounded_and_requires_matching_host_proof() {
        let state = initial_state();
        let credential = HostCurrentCredential::issue(&state, NOW).unwrap();
        credential.validate().unwrap();
        assert!(credential.matches_state(&state));
        assert!(credential.is_valid_at(NOW));
        assert!(credential.is_valid_at(NOW + HOST_CURRENT_CREDENTIAL_TTL_SECS));
        assert!(!credential.is_valid_at(NOW + HOST_CURRENT_CREDENTIAL_TTL_SECS + 31));
        assert!(!credential.is_valid_at(NOW - PERSON_CONTROL_CLOCK_SKEW_SECS - 1));
        let mut long_lived = credential.clone();
        long_lived.valid_until += 1;
        assert!(long_lived.validate().is_err());

        // A credential plus a proof for a different payload or wrong purpose must not authorise.
        let payload = b"send-email-request";
        let purpose = "mail.send";
        let proof = HostExecutionProof {
            profile: crate::host::HOST_EXECUTION_PROOF_PROFILE.into(),
            purpose: purpose.into(),
            payload_hash: crate::host::proof::payload_hash(payload),
            host_id: state.active_host.host_id.clone(),
            host_key_binding_hash: state.active_host.host_key_binding_hash.clone(),
            issued_at: NOW,
            nonce: hex::encode([0x77u8; 32]),
            signature: sign_with_seed(
                &HOST_SEED,
                &crate::keyvault_core::signing_input::host_execution_proof_v2(
                    crate::host::HOST_EXECUTION_PROOF_PROFILE,
                    purpose,
                    &crate::host::proof::payload_hash(payload),
                    &state.active_host.host_id,
                    &state.active_host.host_key_binding_hash,
                    NOW,
                    &hex::encode([0x77u8; 32]),
                ),
            ),
        };
        credential
            .authorize_host_proof(&proof, payload, purpose)
            .unwrap();
        assert!(matches!(
            credential.authorize_host_proof(&proof, b"other", purpose),
            Err(PersonControlError::HostProofMismatch(_))
        ));
        assert!(matches!(
            credential.authorize_host_proof(&proof, payload, "other.purpose"),
            Err(PersonControlError::HostProofMismatch(_))
        ));
        let mut wrong_credential = credential.clone();
        wrong_credential.host_key_binding_hash = hkb_hash(0xfe);
        assert!(matches!(
            wrong_credential.authorize_host_proof(&proof, payload, purpose),
            Err(PersonControlError::HostProofMismatch(_))
        ));
    }

    #[test]
    fn credential_request_requires_exact_current_host() {
        let state = initial_state();
        let body = HostCurrentCredentialRequestBody {
            person_id: state.person_id.clone(),
            host_id: state.active_host.host_id.clone(),
            hia_id: state.active_host.hia_id.clone(),
            host_key_binding_hash: state.active_host.host_key_binding_hash.clone(),
            nonce: NONCE.into(),
            issued_at: NOW,
        };
        let request = HostCurrentCredentialRequest::sign(body.clone(), &HOST_SEED).unwrap();
        request.verify_for_state(&state).unwrap();
        let mut wrong_hia = body.clone();
        wrong_hia.hia_id = HIA1.into();
        assert!(
            HostCurrentCredentialRequest::sign(wrong_hia, &HOST_SEED)
                .unwrap()
                .verify_for_state(&state)
                .is_err()
        );
        let mut wrong_key = HostCurrentCredentialRequest::sign(body, &H1_SEED).unwrap();
        assert!(wrong_key.verify_for_state(&state).is_err());
        wrong_key.host_signature = sign_object(
            HOST_CURRENT_CREDENTIAL_REQUEST_DOMAIN,
            &wrong_key.body,
            &H0_SEED_FOR_TEST,
        )
        .unwrap();
        assert!(wrong_key.verify_for_state(&state).is_err());
    }

    #[test]
    fn attested_state_checks_trust_root_nonce_and_freshness() {
        let state = initial_state();
        let (state_json, proof) =
            anchor_proof(PERSON_CONTROL_STATE_ATTESTATION_DOMAIN, NONCE, NOW, &state);
        let attested = AttestedPersonControlState {
            state_json,
            proof: proof.clone(),
        };
        let verified = verify_attested_person_control_state(
            &attested,
            &chain_owner_root(),
            &state.person_id,
            NONCE,
            NOW,
        )
        .unwrap();
        assert_eq!(verified, state);
        assert!(matches!(
            verify_attested_person_control_state(
                &attested,
                &chain_owner_root(),
                "person:other",
                NONCE,
                NOW
            ),
            Err(PersonControlError::AttestationInvalid(_))
        ));
        assert!(matches!(
            verify_attested_person_control_state(
                &attested,
                &chain_owner_root(),
                &state.person_id,
                "ffffffffffffffffffffffffffffffff",
                NOW
            ),
            Err(PersonControlError::NonceMismatch)
        ));
        assert!(matches!(
            verify_attested_person_control_state(
                &attested,
                &host_id_from_key_seed(&HOST_SEED),
                &state.person_id,
                NONCE,
                NOW
            ),
            Err(PersonControlError::UntrustedSigner)
        ));
        assert!(matches!(
            verify_attested_person_control_state(
                &attested,
                &chain_owner_root(),
                &state.person_id,
                NONCE,
                NOW + 10_000
            ),
            Err(PersonControlError::AttestationStale)
        ));
        let mut bad_json = attested.clone();
        bad_json.state_json.push(' ');
        assert!(matches!(
            verify_attested_person_control_state(
                &bad_json,
                &chain_owner_root(),
                &state.person_id,
                NONCE,
                NOW
            ),
            Err(PersonControlError::AttestationInvalid(_))
        ));
    }

    #[test]
    fn attestation_never_accepts_wrong_chain_owner_signer() {
        let state = initial_state();
        let (state_json, mut proof) =
            anchor_proof(PERSON_CONTROL_STATE_ATTESTATION_DOMAIN, NONCE, NOW, &state);
        proof.signer = host_id_from_key_seed(&HOST_SEED);
        let attested = AttestedPersonControlState { state_json, proof };
        assert!(matches!(
            verify_attested_person_control_state(
                &attested,
                &chain_owner_root(),
                &state.person_id,
                NONCE,
                NOW
            ),
            Err(PersonControlError::UntrustedSigner)
        ));
    }

    #[test]
    fn receipt_and_credential_attestations_verify_and_bind_person() {
        let state = initial_state();
        let transition = signed_transition(transition_body(&state));
        let receipt = transition.receipt(&state).unwrap();
        let next = transition.advance(&state).unwrap();
        let (receipt_json, proof) = anchor_proof(
            RECOVERY_TRANSITION_RECEIPT_ATTESTATION_DOMAIN,
            NONCE,
            NOW,
            &receipt,
        );
        let attested = AttestedRecoveryTransitionReceipt {
            receipt_json,
            proof,
        };
        let verified =
            verify_attested_recovery_transition_receipt(&attested, &chain_owner_root()).unwrap();
        assert!(verified.matches_state(&next));
        assert!(!verified.matches_state(&state));
        let mut tampered = attested;
        tampered.proof.signer = host_id_from_key_seed(&HOST_SEED);
        assert!(matches!(
            verify_attested_recovery_transition_receipt(&tampered, &chain_owner_root()),
            Err(PersonControlError::UntrustedSigner)
        ));

        let credential = HostCurrentCredential::issue(&next, NOW).unwrap();
        let (credential_json, proof) = anchor_proof(
            HOST_CURRENT_CREDENTIAL_ATTESTATION_DOMAIN,
            NONCE,
            NOW,
            &credential,
        );
        let attested = AttestedHostCurrentCredential {
            credential_json,
            proof,
        };
        let verified = verify_attested_host_current_credential(
            &attested,
            &chain_owner_root(),
            &next.person_id,
            NOW + 10,
        )
        .unwrap();
        assert_eq!(verified, credential);
        assert_eq!(
            verify_attested_host_current_credential(
                &attested,
                &chain_owner_root(),
                &next.person_id,
                NOW + HOST_CURRENT_CREDENTIAL_TTL_SECS + 31,
            ),
            Err(PersonControlError::CredentialNotValid)
        );
        assert!(
            verify_attested_host_current_credential(
                &attested,
                &chain_owner_root(),
                "person:someone-else",
                NOW
            )
            .is_err()
        );
    }

    #[test]
    fn host_operation_verification_is_bound_to_operation_and_fresh() {
        let state = initial_state();
        let operation = HostOperation::sign(
            HostOperationBody {
                person_id: state.person_id.clone(),
                backup_set_id: backup_set(1),
                method: "object.put".into(),
                target: "objects/abc".into(),
                request_digest: format!("blake2b:{}", hex::encode([0x88; 32])),
                nonce: NONCE.into(),
                issued_at: NOW,
            },
            &HOST_SEED,
        )
        .unwrap();
        operation.verify_for_state(&state, NOW).unwrap();
        let verification = HostOperationVerification::issue(&operation.body, &state).unwrap();
        let (verification_json, proof) = anchor_proof(
            HOST_OPERATION_VERIFICATION_ATTESTATION_DOMAIN,
            NONCE,
            NOW + 1,
            &verification,
        );
        let attested = AttestedHostOperationVerification {
            verification_json,
            proof,
        };
        let verified = verify_attested_host_operation_verification(
            &attested,
            &chain_owner_root(),
            &operation,
            NOW + 2,
        )
        .unwrap();
        assert_eq!(verified, verification);
        assert_eq!(
            verify_attested_host_operation_verification(
                &attested,
                &chain_owner_root(),
                &operation,
                NOW + HOST_OPERATION_MAX_AGE_SECS + 3,
            ),
            Err(PersonControlError::AttestationStale)
        );
        assert!(matches!(
            verify_attested_host_operation_verification(
                &attested,
                &host_id_from_key_seed(&HOST_SEED),
                &operation,
                NOW + 2,
            ),
            Err(PersonControlError::UntrustedSigner)
        ));

        let mut other = operation.clone();
        other.body.target = "objects/other".into();
        other.host_signature = sign_object(HOST_OPERATION_DOMAIN, &other.body, &HOST_SEED).unwrap();
        assert!(matches!(
            verify_attested_host_operation_verification(
                &attested,
                &chain_owner_root(),
                &other,
                NOW + 2
            ),
            Err(PersonControlError::OperationMismatch(_))
        ));
        let mut wrong_person = verification.clone();
        wrong_person.person_id = "person:someone-else".into();
        let (json, proof) = anchor_proof(
            HOST_OPERATION_VERIFICATION_ATTESTATION_DOMAIN,
            NONCE,
            NOW + 1,
            &wrong_person,
        );
        assert!(
            verify_attested_host_operation_verification(
                &AttestedHostOperationVerification {
                    verification_json: json,
                    proof,
                },
                &chain_owner_root(),
                &operation,
                NOW + 2
            )
            .is_err()
        );
        let mut wrong_key = operation.clone();
        wrong_key.host_signature =
            sign_object(HOST_OPERATION_DOMAIN, &wrong_key.body, &H1_SEED).unwrap();
        assert_eq!(
            verify_attested_host_operation_verification(
                &attested,
                &chain_owner_root(),
                &wrong_key,
                NOW + 2
            ),
            Err(PersonControlError::InvalidSignature("host_operation"))
        );
    }

    #[test]
    fn deletion_requires_exact_state_and_both_current_authorities() {
        let state = initial_state();
        let deletion = signed_deletion(&state);
        assert!(deletion.verify_for_state(&state).is_ok());
        assert_eq!(
            deletion.deletion_digest().unwrap(),
            deletion.deletion_digest().unwrap()
        );
        assert!(deletion.deletion_digest().unwrap().starts_with("blake2b:"));

        let mut wrong_person = deletion.clone();
        wrong_person.body.person_id = "person:fedcba9876543210fedcba9876543210".into();
        assert!(matches!(
            wrong_person.verify_for_state(&state),
            Err(PersonControlError::DeletionMismatch(_))
        ));

        let mut wrong_epoch = deletion.clone();
        wrong_epoch.body.previous_epoch += 1;
        assert_eq!(
            wrong_epoch.verify_for_state(&state),
            Err(PersonControlError::DeletionMismatch(
                "previous_epoch does not match the current epoch".into()
            ))
        );

        let mut wrong_digest = deletion.clone();
        wrong_digest.body.previous_state_digest = hkb_hash(0xee);
        assert_eq!(
            wrong_digest.verify_for_state(&state),
            Err(PersonControlError::DeletionMismatch(
                "previous_state_digest does not match the current state".into()
            ))
        );

        let mut wrong_host = deletion.clone();
        wrong_host.host_key_signature = deletion.body.sign_host_key(&H1_SEED).unwrap();
        assert_eq!(
            wrong_host.verify_for_state(&state),
            Err(PersonControlError::InvalidSignature(
                "person_deletion_host_key"
            ))
        );

        let mut wrong_recovery = deletion.clone();
        wrong_recovery.recovery_authority_signature =
            deletion.body.sign_recovery_authority(&R1_SEED).unwrap();
        assert_eq!(
            wrong_recovery.verify_for_state(&state),
            Err(PersonControlError::InvalidSignature(
                "person_deletion_recovery_authority"
            ))
        );

        let mut transition_domain_host = deletion.clone();
        transition_domain_host.host_key_signature = sign_object(
            RECOVERY_TRANSITION_HOST_KEY_DOMAIN,
            &deletion.body,
            &HOST_SEED,
        )
        .unwrap();
        assert_eq!(
            transition_domain_host.verify_for_state(&state),
            Err(PersonControlError::InvalidSignature(
                "person_deletion_host_key"
            ))
        );

        let mut transition_domain_recovery = deletion.clone();
        transition_domain_recovery.recovery_authority_signature = sign_object(
            RECOVERY_TRANSITION_OLD_RECOVERY_AUTHORITY_DOMAIN,
            &deletion.body,
            &R0_SEED,
        )
        .unwrap();
        assert_eq!(
            transition_domain_recovery.verify_for_state(&state),
            Err(PersonControlError::InvalidSignature(
                "person_deletion_recovery_authority"
            ))
        );

        let mut changed_digest = deletion.clone();
        changed_digest.body.nonce = "00112233445566778899aabbccddee00".into();
        assert_ne!(
            changed_digest.deletion_digest().unwrap(),
            deletion.deletion_digest().unwrap()
        );
        let mut changed_issued_at = deletion.clone();
        changed_issued_at.body.issued_at += 1;
        assert_ne!(
            changed_issued_at.deletion_digest().unwrap(),
            deletion.deletion_digest().unwrap()
        );

        let next = signed_transition(transition_body(&state))
            .advance(&state)
            .unwrap();
        assert_eq!(
            deletion.verify_for_state(&next),
            Err(PersonControlError::DeletionMismatch(
                "previous_epoch does not match the current epoch".into()
            ))
        );
        let mut next_body = deletion_body(&next);
        next_body.nonce = "00112233445566778899aabbccddee01".into();
        let next_deletion = PersonDeletion::sign(next_body, &H1_SEED, &R1_SEED).unwrap();
        assert!(next_deletion.verify_for_state(&next).is_ok());
        assert!(matches!(
            next_deletion.verify_for_state(&state),
            Err(PersonControlError::DeletionMismatch(_))
        ));
    }

    #[test]
    fn deletion_freshness_is_bounded_at_first_acceptance() {
        let state = initial_state();
        let deletion = signed_deletion(&state);
        assert!(deletion.is_fresh_at(NOW));
        assert!(deletion.is_fresh_at(NOW - PERSON_DELETION_MAX_AGE_SECS));
        assert!(deletion.is_fresh_at(NOW + PERSON_DELETION_MAX_AGE_SECS));
        assert!(deletion.validate_freshness(NOW).is_ok());
        assert!(!deletion.is_fresh_at(NOW - PERSON_DELETION_MAX_AGE_SECS - 1));
        assert_eq!(
            deletion.validate_freshness(NOW - PERSON_DELETION_MAX_AGE_SECS - 1),
            Err(PersonControlError::DeletionStale)
        );
        assert_eq!(
            deletion.validate_freshness(NOW + PERSON_DELETION_MAX_AGE_SECS + 1),
            Err(PersonControlError::DeletionStale)
        );

        let mut zero = deletion_body(&state);
        zero.issued_at = 0;
        assert!(matches!(
            zero.validate(),
            Err(PersonControlError::InvalidField {
                field: "issued_at",
                ..
            })
        ));
    }

    #[test]
    fn deletion_receipt_attestation_binds_person_nonce_and_exact_record() {
        let state = initial_state();
        let deletion = signed_deletion(&state);
        let receipt = PersonDeletionReceipt {
            person_id: state.person_id.clone(),
            previous_epoch: state.epoch,
            previous_state_digest: state.state_digest.clone(),
            host_id: state.active_host.host_id.clone(),
            retired_at: NOW,
            deletion_digest: deletion.deletion_digest().unwrap(),
        };
        receipt.validate().unwrap();
        let (receipt_json, proof) = anchor_proof(
            PERSON_DELETION_RECEIPT_ATTESTATION_DOMAIN,
            NONCE,
            NOW,
            &receipt,
        );
        let attested = AttestedPersonDeletionReceipt {
            receipt_json,
            proof,
        };
        let verified = verify_attested_person_deletion_receipt(
            &attested,
            &chain_owner_root(),
            &state.person_id,
            NONCE,
        )
        .unwrap();
        assert_eq!(verified, receipt);
        assert_eq!(
            verified.previous_state_digest,
            deletion.body.previous_state_digest
        );
        assert_eq!(
            verified.deletion_digest,
            deletion.deletion_digest().unwrap()
        );
        assert_eq!(
            verify_attested_person_deletion_receipt(
                &attested,
                &chain_owner_root(),
                &state.person_id,
                "00112233445566778899aabbccddee99"
            ),
            Err(PersonControlError::NonceMismatch)
        );
        assert!(matches!(
            verify_attested_person_deletion_receipt(
                &attested,
                &chain_owner_root(),
                "person:someone-else",
                NONCE
            ),
            Err(PersonControlError::AttestationInvalid(_))
        ));
        let mut wrong_root = attested.clone();
        wrong_root.proof.signer = host_id_from_key_seed(&HOST_SEED);
        assert_eq!(
            verify_attested_person_deletion_receipt(
                &wrong_root,
                &chain_owner_root(),
                &state.person_id,
                NONCE
            ),
            Err(PersonControlError::UntrustedSigner)
        );

        let mut tampered_receipt = receipt.clone();
        tampered_receipt.host_id = host_id_from_key_seed(&H1_SEED);
        let tampered = AttestedPersonDeletionReceipt {
            receipt_json: serde_json::to_string(&tampered_receipt).unwrap(),
            proof: attested.proof.clone(),
        };
        assert!(matches!(
            verify_attested_person_deletion_receipt(
                &tampered,
                &chain_owner_root(),
                &state.person_id,
                NONCE
            ),
            Err(PersonControlError::AttestationInvalid(_))
        ));
        let mut bad_host = receipt;
        bad_host.host_id = "did:web:not-a-host-key".into();
        assert!(matches!(
            bad_host.validate(),
            Err(PersonControlError::InvalidField {
                field: "host_id",
                ..
            })
        ));
    }

    #[test]
    fn reused_host_proves_only_its_own_person() {
        let state_a = initial_state();
        // A's transition retires H0 and frees it for another Person. chain-owner enforces that
        // no two non-deleted states are active on H0 at once; the old state here is historical.
        let next_a = signed_transition(transition_body(&state_a))
            .advance(&state_a)
            .unwrap();
        assert!(next_a.has_active_host(&transition_body(&state_a).new_active_host));
        let mut body_b = registration_body();
        body_b.person_id = "person:fedcba9876543210fedcba9876543210".into();
        body_b.canonical_nickname = "person b".into();
        let state_b = PersonControlState::initial(&body_b).unwrap();
        assert_eq!(state_a.active_host.host_id, state_b.active_host.host_id);
        assert_eq!(state_a.active_host.hia_id, state_b.active_host.hia_id);
        assert_ne!(state_a.active_host.host_id, next_a.active_host.host_id);
        // A HostKey request/credential for the retired A state does not match B's PCS on the
        // reused Host.
        let request = HostCurrentCredentialRequest::sign(
            HostCurrentCredentialRequestBody {
                person_id: state_a.person_id.clone(),
                host_id: state_a.active_host.host_id.clone(),
                hia_id: state_a.active_host.hia_id.clone(),
                host_key_binding_hash: state_a.active_host.host_key_binding_hash.clone(),
                nonce: NONCE.into(),
                issued_at: NOW,
            },
            &HOST_SEED,
        )
        .unwrap();
        assert!(request.verify_for_state(&state_a).is_ok());
        assert!(request.verify_for_state(&state_b).is_err());
        let credential_a = HostCurrentCredential::issue(&state_a, NOW).unwrap();
        assert!(credential_a.matches_state(&state_a));
        assert!(!credential_a.matches_state(&state_b));
        assert!(state_b.has_active_host(&state_b.active_host));
    }

    #[test]
    fn host_signing_inputs_support_external_signers_and_bind_one_http_request() {
        let body = registration_body();
        assert_eq!(
            hex::encode(sign_with_seed(
                &HOST_SEED,
                &body.host_acceptance_signing_input().unwrap()
            )),
            body.sign_host_acceptance(&HOST_SEED).unwrap()
        );
        assert_eq!(
            hex::encode(sign_with_seed(
                &PROVIDER_SEED,
                &body.provider_signing_input().unwrap()
            )),
            body.sign_provider(&PROVIDER_SEED).unwrap()
        );

        let state = initial_state();
        let transition_body = transition_body(&state);
        let signed = signed_transition(transition_body.clone());
        assert_eq!(
            hex::encode(sign_with_seed(
                &R0_SEED,
                &transition_body
                    .old_recovery_authority_signing_input()
                    .unwrap()
            )),
            signed.old_recovery_authority_signature
        );
        assert_eq!(
            hex::encode(sign_with_seed(
                &H1_SEED,
                &transition_body
                    .new_host_key_acceptance_signing_input()
                    .unwrap()
            )),
            signed.new_host_key_acceptance_signature
        );
        assert_eq!(
            hex::encode(sign_with_seed(
                &R1_SEED,
                &transition_body
                    .new_recovery_authority_signing_input()
                    .unwrap()
            )),
            signed.new_recovery_authority_proof_of_possession
        );

        let head_body = BackupHeadAnchorBody {
            person_id: state.person_id.clone(),
            backup_set_id: {
                let mut value = vec![b'A'; 43];
                value[42] = b'B';
                String::from_utf8(value).unwrap()
            },
            revision: 1,
            digest: format!("blake2b:{}", hex::encode([0x11u8; 32])),
            nonce: NONCE.into(),
            issued_at: NOW,
        };
        let head_signature = sign_with_seed(&HOST_SEED, &head_body.signing_input().unwrap());
        let head = BackupHeadAnchor::from_signature(head_body.clone(), &head_signature).unwrap();
        assert_eq!(head, BackupHeadAnchor::sign(head_body, &HOST_SEED).unwrap());

        let credential_body = HostCurrentCredentialRequestBody {
            person_id: state.person_id.clone(),
            host_id: state.active_host.host_id.clone(),
            hia_id: state.active_host.hia_id.clone(),
            host_key_binding_hash: state.active_host.host_key_binding_hash.clone(),
            nonce: NONCE.into(),
            issued_at: NOW,
        };
        let credential_signature =
            sign_with_seed(&HOST_SEED, &credential_body.signing_input().unwrap());
        let credential_request = HostCurrentCredentialRequest::from_signature(
            credential_body.clone(),
            &credential_signature,
        )
        .unwrap();
        assert_eq!(
            credential_request,
            HostCurrentCredentialRequest::sign(credential_body, &HOST_SEED).unwrap()
        );

        let operation_body = HostOperationBody {
            person_id: state.person_id.clone(),
            backup_set_id: {
                let mut value = vec![b'A'; 43];
                value[42] = b'C';
                String::from_utf8(value).unwrap()
            },
            method: "object.put".into(),
            target: "objects/catalog".into(),
            request_digest: format!("blake2b:{}", hex::encode([0x22u8; 32])),
            nonce: NONCE.into(),
            issued_at: NOW,
        };
        let operation_signature =
            sign_with_seed(&HOST_SEED, &operation_body.signing_input().unwrap());
        let operation =
            HostOperation::from_signature(operation_body.clone(), &operation_signature).unwrap();
        assert_eq!(
            operation,
            HostOperation::sign(operation_body, &HOST_SEED).unwrap()
        );
        assert!(signature_hex(&[0u8; 63]).is_err());

        let digest =
            host_operation_request_digest("PUT", "/person-backups/x/catalog", b"{}").unwrap();
        assert_eq!(
            digest,
            host_operation_request_digest("PUT", "/person-backups/x/catalog", b"{}").unwrap()
        );
        assert_ne!(
            digest,
            host_operation_request_digest("PUT", "/person-backups/y/catalog", b"{}").unwrap()
        );
        assert_ne!(
            digest,
            host_operation_request_digest("PUT", "/person-backups/x/catalog", b"[]").unwrap()
        );
        assert_ne!(
            digest,
            host_operation_request_digest("POST", "/person-backups/x/catalog", b"{}").unwrap()
        );
        assert!(host_operation_request_digest("put", "/x", b"").is_err());
    }
}
