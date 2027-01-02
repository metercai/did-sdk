//! One-Person-One-Host wire contract: host reservations, HIA v3, lifecycle currentness and
//! retirement.
//!
//! This module implements the frozen `00`–`02` objects that connect a HostKey, a deterministic
//! HostIdentityAnchor v3, a HostClaim, PersonControlState and chain-owner `HostProof` responses.
//! It is deliberately wire-level: it validates closed shapes, reconstructs exact signing inputs,
//! signs and verifies the defined role signatures and computes the specified digests. Registry
//! occupancy, permanent key ownership, provider registry state, freshness clocks on the
//! chain-owner write routes and state-transition atomicity remain chain-owner responsibilities.
//!
//! All new signatures use the canonical `ASCII(domain) || 0x00 || canonical_json(object)` rule
//! through the did-sdk helpers. Existing v1 recovery-transition and line-based anchor/HostBinding
//! wire formats are not changed or reused here.

use std::collections::BTreeSet;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::host::HostKeyBinding;
use crate::keyvault_core::crypto::decode_did_key_pubkey;
use crate::keyvault_core::sd::canonical_json;
use crate::person_control::{
    self, INITIAL_REGISTRATION_HOST_DOMAIN, InitialRegistrationBody, PersonActiveHost,
    PersonControlState, PersonDeletion, PersonDeletionReceipt, content_digest, sign_object,
    verify_object_signature,
};

/// Exact profile and signing domain of a [`HostBootstrapBinding`].
pub const HOST_BOOTSTRAP_BINDING_PROFILE: &str = "host.bootstrap-binding/v1";
/// Signing domain of a [`HostBootstrapBinding`] (equal to its profile).
pub const HOST_BOOTSTRAP_BINDING_SIGNING_DOMAIN: &str = HOST_BOOTSTRAP_BINDING_PROFILE;
/// Exact profile and signing domain of a [`HostBootstrapAcceptance`].
pub const HOST_BOOTSTRAP_ACCEPTANCE_PROFILE: &str = "host.bootstrap-acceptance/v1";
/// Signing domain of a [`HostBootstrapAcceptance`] (equal to its profile).
pub const HOST_BOOTSTRAP_ACCEPTANCE_SIGNING_DOMAIN: &str = HOST_BOOTSTRAP_ACCEPTANCE_PROFILE;
/// Exact profile and signing domain of a [`HostIdentityAnchorV3`].
pub const HOST_IDENTITY_ANCHOR_V3_PROFILE: &str = "host.identity-anchor/v3";
/// Signing domain of a [`HostIdentityAnchorV3`] (equal to its profile).
pub const HOST_IDENTITY_ANCHOR_V3_SIGNING_DOMAIN: &str = HOST_IDENTITY_ANCHOR_V3_PROFILE;
/// Shared profile of a [`HostClaim`] and a [`HostLifecycleStatus`] payload.
pub const HOST_LIFECYCLE_STATUS_PROFILE: &str = "host.lifecycle-status/v1";
/// Exact profile and signing domain of a [`HostRetirementAttestation`] leaf.
pub const HOST_RETIREMENT_ATTESTATION_PROFILE: &str = "host.retirement-attestation/v1";
/// Signing domain of a [`HostRetirementAttestation`] leaf.
pub const HOST_RETIREMENT_ATTESTATION_SIGNING_DOMAIN: &str = HOST_RETIREMENT_ATTESTATION_PROFILE;
/// Exact profile of a [`HostCurrentnessBundle`] payload.
pub const PERSON_HOST_CURRENTNESS_PROFILE: &str = "person.host-currentness/v1";
/// Exact profile of a [`HostReservationBody`].
pub const HOST_RESERVATION_PROFILE: &str = "aimail.host-reservation/v1";
/// Exact profile and signing domain of a [`HostReservationCancel`].
pub const HOST_RESERVATION_CANCEL_PROFILE: &str = "aimail.host-reservation-cancel/v1";
/// Exact profile and signing domain of a [`ProviderReservationAuthorization`].
pub const PROVIDER_RESERVATION_AUTHORIZATION_PROFILE: &str =
    "aimail.provider-reservation-authorization/v1";
/// Exact profile and signing domain of a [`ProviderHostActivation`].
pub const PROVIDER_HOST_ACTIVATION_PROFILE: &str = "aimail.provider-host-activation/v1";

/// Person-authority (A0 enrollment / A1 migration) signing domain of a HostReservation body.
pub const HOST_RESERVATION_PERSON_AUTHORITY_DOMAIN: &str =
    "aimail.host-reservation.person-authority/v1";
/// Recovery-authority (R0 enrollment / R1 migration) signing domain of a HostReservation body.
pub const HOST_RESERVATION_RECOVERY_AUTHORITY_DOMAIN: &str =
    "aimail.host-reservation.recovery-authority/v1";
/// Current-R0 signing domain of a migration HostReservation body.
pub const HOST_RESERVATION_CURRENT_RECOVERY_AUTHORITY_DOMAIN: &str =
    "aimail.host-reservation.current-recovery-authority/v1";
/// Target HostKey signing domain of a HostReservation body.
pub const HOST_RESERVATION_HOST_KEY_DOMAIN: &str = "aimail.host-reservation.host-key/v1";
/// Signing domain of a [`HostReservationCancel`].
pub const HOST_RESERVATION_CANCEL_SIGNING_DOMAIN: &str = HOST_RESERVATION_CANCEL_PROFILE;
/// Provider-issuer signing domain of a [`ProviderReservationAuthorization`].
pub const PROVIDER_RESERVATION_AUTHORIZATION_SIGNING_DOMAIN: &str =
    PROVIDER_RESERVATION_AUTHORIZATION_PROFILE;
/// Provider-issuer signing domain of a [`ProviderHostActivation`].
pub const PROVIDER_HOST_ACTIVATION_SIGNING_DOMAIN: &str = PROVIDER_HOST_ACTIVATION_PROFILE;

/// Current-R0 signing domain of a `RecoveryTransition` v2 body.
pub const RECOVERY_TRANSITION_V2_OLD_RECOVERY_AUTHORITY_DOMAIN: &str =
    "aimail.person-control.recovery-transition.v2.old-recovery-authority";
/// Target-HostKey signing domain of a `RecoveryTransition` v2 body.
pub const RECOVERY_TRANSITION_V2_HOST_KEY_DOMAIN: &str =
    "aimail.person-control.recovery-transition.v2.host-key";
/// Target-A1 signing domain of a `RecoveryTransition` v2 body.
pub const RECOVERY_TRANSITION_V2_PERSON_AUTHORITY_DOMAIN: &str =
    "aimail.person-control.recovery-transition.v2.person-authority";
/// Target-R1 signing domain of a `RecoveryTransition` v2 body.
pub const RECOVERY_TRANSITION_V2_RECOVERY_AUTHORITY_DOMAIN: &str =
    "aimail.person-control.recovery-transition.v2.recovery-authority";

/// Digest domain for the deterministic HostReservation ID.
pub const HOST_RESERVATION_ID_DOMAIN: &str = "aimail.host.reservation-id.v1";
/// Digest domain for the deterministic reserved HIA ID.
pub const HOST_HIA_ID_DOMAIN: &str = "aimail.host.hia-id.v1";
/// Digest domain for the full signed HostReservation.
pub const HOST_RESERVATION_DIGEST_DOMAIN: &str = "aimail.host.reservation-digest/v1";
/// Digest domain for a HostBootstrapBinding with its signature removed.
pub const HOST_BOOTSTRAP_BINDING_DIGEST_DOMAIN: &str = "aimail.host.bootstrap-binding-digest/v1";
/// Digest domain for a HostBootstrapAcceptance with its signature removed.
pub const HOST_BOOTSTRAP_ACCEPTANCE_DIGEST_DOMAIN: &str =
    "aimail.host.bootstrap-acceptance-digest/v1";
/// Digest domain for the full signed HostIdentityAnchor v3.
pub const HOST_IDENTITY_ANCHOR_V3_DIGEST_DOMAIN: &str = "aimail.host.identity-anchor-digest/v1";
/// Digest domain for a fully signed HostReservationCancel.
pub const HOST_RESERVATION_CANCEL_DIGEST_DOMAIN: &str = "aimail.host.reservation-cancel-digest/v1";
/// Digest domain for the full signed ProviderReservationAuthorization.
pub const PROVIDER_RESERVATION_AUTHORIZATION_DIGEST_DOMAIN: &str =
    "aimail.provider-reservation-authorization.digest/v1";
/// Digest domain for the full signed ProviderHostActivation.
pub const PROVIDER_HOST_ACTIVATION_DIGEST_DOMAIN: &str =
    "aimail.provider-host-activation.digest/v1";
/// Digest domain for the deterministic retirement ID.
pub const HOST_RETIREMENT_ID_DOMAIN: &str = "aimail.host.retirement-id/v1";
/// Digest domain for a `RecoveryTransition` v2 body.
pub const RECOVERY_TRANSITION_V2_DIGEST_DOMAIN: &str =
    "aimail.person-control.recovery-transition.v2";

/// `HostProof` read domain of the Host-only lifecycle status.
pub const HOST_LIFECYCLE_STATUS_PROOF_DOMAIN: &str = HOST_LIFECYCLE_STATUS_PROFILE;
/// `HostProof` read domain of the Person HostCurrentnessBundle.
pub const PERSON_HOST_CURRENTNESS_PROOF_DOMAIN: &str = PERSON_HOST_CURRENTNESS_PROFILE;
/// `HostProof` read domain of a fresh HostRetirementAttestation retrieval.
pub const HOST_RETIREMENT_ATTESTATION_READ_PROOF_DOMAIN: &str =
    "host.retirement-attestation.read/v1";
/// `HostProof` read domain of the authority key-role status payload.
pub const AUTHORITY_KEY_BINDING_STATUS_PROOF_DOMAIN: &str =
    "aimail.authority-key-binding-status/v1";
/// `HostProof` write-receipt domain of Host reservation creation.
pub const HOST_RESERVATION_RECEIPT_PROOF_DOMAIN: &str = "aimail.host-reservation-receipt/v1";
/// `HostProof` write-receipt domain of enrollment activation.
pub const HOST_ENROLLMENT_ACTIVATION_RECEIPT_PROOF_DOMAIN: &str =
    "aimail.host-enrollment-activation-receipt/v1";
/// `HostProof` write-receipt domain of migration activation.
pub const HOST_MIGRATION_ACTIVATION_RECEIPT_PROOF_DOMAIN: &str =
    "aimail.host-migration-activation-receipt/v1";
/// `HostProof` write-receipt domain of reservation cancellation.
pub const HOST_RESERVATION_CANCEL_RECEIPT_PROOF_DOMAIN: &str =
    "aimail.host-reservation-cancel-receipt/v1";
/// `HostProof` write-receipt domain of Person deletion.
pub const PERSON_DELETION_RESULT_PROOF_DOMAIN: &str = "aimail.person-deletion-result/v1";

/// Symmetric freshness window for all fresh `HostProof` reads (seconds).
pub const HOST_PROOF_MAX_CLOCK_SKEW_SECS: u64 = 300;
/// Symmetric first-acceptance freshness window for a [`HostReservationCancel`].
pub const HOST_RESERVATION_CANCEL_MAX_CLOCK_SKEW_SECS: u64 = 300;
/// Symmetric first-acceptance freshness window for `RecoveryTransition` v2.
pub const RECOVERY_TRANSITION_V2_MAX_CLOCK_SKEW_SECS: u64 = 300;
/// Maximum accepted future `issued_at` skew for a [`ProviderReservationAuthorization`].
pub const PROVIDER_AUTHORIZATION_MAX_FUTURE_SKEW_SECS: u64 = 300;

/// Wire validation, signing or verification error.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum HostLifecycleError {
    /// A field is malformed, missing, present when forbidden or otherwise invalid.
    #[error("invalid {field}: {reason}")]
    InvalidField {
        /// Wire field name.
        field: &'static str,
        /// Public reason.
        reason: String,
    },
    /// A signature is malformed or does not verify.
    #[error("invalid signature for {0}")]
    InvalidSignature(&'static str),
    /// A HostKeyBinding is invalid for this Host-level flow.
    #[error("invalid host key binding: {0}")]
    InvalidHostKeyBinding(String),
    /// A `HostProof` envelope or its payload is malformed or mismatched.
    #[error("invalid host proof: {0}")]
    Proof(String),
    /// The signer is not a pinned chain-owner attestation trust root.
    #[error("signer is not a pinned chain-owner attestation trust root for {0}")]
    UntrustedSigner(&'static str),
    /// Canonical serialization failed before signing or hashing.
    #[error("host lifecycle serialization failed: {0}")]
    Serialization(String),
    /// An existing person-control object failed validation.
    #[error(transparent)]
    PersonControl(#[from] person_control::PersonControlError),
}

fn invalid(field: &'static str, reason: impl Into<String>) -> HostLifecycleError {
    HostLifecycleError::InvalidField {
        field,
        reason: reason.into(),
    }
}

fn serialization(error: serde_json::Error) -> HostLifecycleError {
    HostLifecycleError::Serialization(error.to_string())
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn validate_lower_hex(
    field: &'static str,
    value: &str,
    len: usize,
    description: &'static str,
) -> Result<(), HostLifecycleError> {
    if !is_lower_hex(value, len) {
        return Err(invalid(field, description));
    }
    Ok(())
}

fn validate_signature_hex(field: &'static str, value: &str) -> Result<(), HostLifecycleError> {
    validate_lower_hex(field, value, 128, "must be 128 lowercase hex characters")
}

fn validate_nonce64(field: &'static str, value: &str) -> Result<(), HostLifecycleError> {
    validate_lower_hex(field, value, 64, "must be 64 lowercase hex characters")
}

fn validate_digest(field: &'static str, value: &str) -> Result<(), HostLifecycleError> {
    let Some(hex_part) = value.strip_prefix("blake2b:") else {
        return Err(invalid(field, "must be blake2b:<64 lowercase hex>"));
    };
    if !is_lower_hex(hex_part, 64) {
        return Err(invalid(field, "must be blake2b:<64 lowercase hex>"));
    }
    Ok(())
}

fn validate_hia_id(field: &'static str, value: &str) -> Result<(), HostLifecycleError> {
    let Some(hex_part) = value.strip_prefix("0x") else {
        return Err(invalid(field, "must be 0x<64 lowercase hex>"));
    };
    if !is_lower_hex(hex_part, 64) {
        return Err(invalid(field, "must be 0x<64 lowercase hex>"));
    }
    Ok(())
}

fn validate_backup_set_id(value: &str) -> Result<(), HostLifecycleError> {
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

fn validate_reservation_id(field: &'static str, value: &str) -> Result<(), HostLifecycleError> {
    let Some(hex_part) = value.strip_prefix("reservation:") else {
        return Err(invalid(field, "must be reservation:<64 lowercase hex>"));
    };
    if !is_lower_hex(hex_part, 64) {
        return Err(invalid(field, "must be reservation:<64 lowercase hex>"));
    }
    Ok(())
}

fn validate_person_id(field: &'static str, value: &str) -> Result<(), HostLifecycleError> {
    let Some(hex_part) = value.strip_prefix("person:") else {
        return Err(invalid(field, "must be person:<32 lowercase hex>"));
    };
    if !is_lower_hex(hex_part, 32) {
        return Err(invalid(field, "must be person:<32 lowercase hex>"));
    }
    Ok(())
}

fn validate_ed25519_did_key(field: &'static str, value: &str) -> Result<(), HostLifecycleError> {
    decode_did_key_pubkey(value).map_err(|_| invalid(field, "must be an Ed25519 did:key"))?;
    Ok(())
}

fn validate_did(field: &'static str, value: &str) -> Result<(), HostLifecycleError> {
    crate::validate_did_field(field, value).map_err(|_| invalid(field, "must be a DID"))?;
    Ok(())
}

fn validate_verification_method(
    field: &'static str,
    value: &str,
) -> Result<(), HostLifecycleError> {
    let Some((did, fragment)) = value.split_once('#') else {
        return Err(invalid(field, "must be a DID URL with a fragment"));
    };
    if fragment.is_empty() || value.chars().any(char::is_whitespace) {
        return Err(invalid(field, "must be a DID URL with a fragment"));
    }
    validate_did(field, did)
}

fn validate_provider_id(field: &'static str, value: &str) -> Result<(), HostLifecycleError> {
    if value.is_empty() || value.len() > 256 {
        return Err(invalid(field, "must be 1..=256 printable ASCII bytes"));
    }
    if !value.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        return Err(invalid(field, "must be printable ASCII"));
    }
    Ok(())
}

fn validate_profile(
    field: &'static str,
    value: &str,
    expected: &str,
) -> Result<(), HostLifecycleError> {
    if value != expected {
        return Err(invalid(field, format!("must be exactly {expected}")));
    }
    Ok(())
}

/// Validate the canonical signing-domain grammar of 00 §2.
pub fn validate_signing_domain(domain: &str) -> Result<(), HostLifecycleError> {
    if domain.is_empty()
        || !domain
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'/' | b'-'))
    {
        return Err(invalid(
            "domain",
            "must be a non-empty single-line [A-Za-z0-9._/-] identifier",
        ));
    }
    Ok(())
}

fn signing_input<T: Serialize>(domain: &str, value: &T) -> Result<Vec<u8>, HostLifecycleError> {
    validate_signing_domain(domain)?;
    let value = serde_json::to_value(value).map_err(serialization)?;
    let canonical = canonical_json(&value);
    let mut bytes = Vec::with_capacity(domain.len() + 1 + canonical.len());
    bytes.extend_from_slice(domain.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(canonical.as_bytes());
    Ok(bytes)
}

fn without_signature<T: Serialize>(
    value: &T,
    signature_field: &'static str,
) -> Result<Value, HostLifecycleError> {
    let mut value = serde_json::to_value(value).map_err(serialization)?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| HostLifecycleError::Serialization("expected a JSON object".into()))?;
    if object.remove(signature_field).is_none() {
        return Err(HostLifecycleError::Serialization(format!(
            "object has no {signature_field} field"
        )));
    }
    Ok(value)
}

fn unsigned_signing_input<T: Serialize>(
    domain: &str,
    value: &T,
    signature_field: &'static str,
) -> Result<Vec<u8>, HostLifecycleError> {
    validate_signing_domain(domain)?;
    let unsigned = without_signature(value, signature_field)?;
    signing_input(domain, &unsigned)
}

fn sign_unsigned<T: Serialize>(
    domain: &str,
    value: &T,
    signature_field: &'static str,
    seed: &[u8; 32],
) -> Result<String, HostLifecycleError> {
    validate_signing_domain(domain)?;
    let unsigned = without_signature(value, signature_field)?;
    sign_object(domain, &unsigned, seed).map_err(Into::into)
}

fn verify_unsigned_signature<T: Serialize>(
    domain: &str,
    value: &T,
    signature_field: &'static str,
    signer_did: &str,
    signature: &str,
    context: &'static str,
) -> Result<(), HostLifecycleError> {
    validate_signing_domain(domain)?;
    validate_signature_hex("signature", signature)?;
    let public = decode_did_key_pubkey(signer_did)
        .map_err(|_| invalid("signer", "must be an Ed25519 did:key"))?;
    let unsigned = without_signature(value, signature_field)?;
    verify_object_signature(domain, &unsigned, &public, signature, context)
        .map_err(|_| HostLifecycleError::InvalidSignature(context))
}

fn verify_object_signature_by_did<T: Serialize>(
    domain: &str,
    value: &T,
    signer_did: &str,
    signature: &str,
    context: &'static str,
) -> Result<(), HostLifecycleError> {
    validate_signing_domain(domain)?;
    validate_signature_hex("signature", signature)?;
    let public = decode_did_key_pubkey(signer_did)
        .map_err(|_| invalid("signer", "must be an Ed25519 did:key"))?;
    verify_object_signature(domain, value, &public, signature, context)
        .map_err(|_| HostLifecycleError::InvalidSignature(context))
}

fn sign_body<T: Serialize>(
    domain: &str,
    body: &T,
    seed: &[u8; 32],
) -> Result<String, HostLifecycleError> {
    validate_signing_domain(domain)?;
    sign_object(domain, body, seed).map_err(Into::into)
}

fn body_signing_input<T: Serialize>(domain: &str, body: &T) -> Result<Vec<u8>, HostLifecycleError> {
    signing_input(domain, body)
}

fn ensure_seed_matches(
    field: &'static str,
    expected_key_did: &str,
    seed: &[u8; 32],
) -> Result<(), HostLifecycleError> {
    if crate::host::host_id_from_key_seed(seed) != expected_key_did {
        return Err(invalid(
            field,
            "signing seed does not match the key named by the object",
        ));
    }
    Ok(())
}

fn require_trusted_signer(
    context: &'static str,
    signer: &str,
    trusted_signers: &[String],
) -> Result<(), HostLifecycleError> {
    if trusted_signers.iter().any(|trusted| trusted == signer) {
        Ok(())
    } else {
        Err(HostLifecycleError::UntrustedSigner(context))
    }
}

fn digest_hex_without_prefix<T: Serialize>(
    domain: &str,
    value: &T,
) -> Result<String, HostLifecycleError> {
    let digest = content_digest(domain, value)?;
    let Some(hex_part) = digest.strip_prefix("blake2b:") else {
        return Err(HostLifecycleError::Serialization(
            "content_digest did not return a blake2b: digest".into(),
        ));
    };
    Ok(hex_part.to_string())
}

fn decode_proof_payload<T: DeserializeOwned>(proof: &HostProof) -> Result<T, HostLifecycleError> {
    serde_json::from_value(proof.payload.clone()).map_err(|error| {
        HostLifecycleError::Proof(format!("payload does not match its closed shape: {error}"))
    })
}

fn deserialize_present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Reserved-HIA / reservation kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReservationKind {
    /// Initial enrollment reservation (Provider authorization + PCS registration).
    Enrollment,
    /// Migration reservation (PCS references + target A1/R1, no Provider).
    Migration,
}

/// HostClaim lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HostClaimState {
    /// Reservation accepted, no active HIA or PCS yet.
    Reserved,
    /// HIA v3, HostClaim and PCS are active.
    Active,
    /// Terminal; never returns to Reserved or Active.
    Retired,
}

/// Reason recorded when a HostClaim becomes Retired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostRetirementReason {
    /// Enrollment reservation canceled before activation.
    ProfileAbandoned,
    /// Migration reservation canceled before activation.
    CancelledReservation,
    /// Source Host retired by a successful migration.
    Migration,
    /// Reserved or Active HostClaim retired by Person deletion.
    PersonDeletion,
}

/// HIA state carried by [`HostLifecycleStatus`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HiaState {
    /// The anchor is active.
    Active,
    /// The anchor was retired with its HostClaim.
    Retired,
    /// The anchor was independently revoked.
    Revoked,
    /// The anchor independently expired.
    Expired,
}

/// Chain-owner proof object embedded in a [`HostProof`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostProofMetadata {
    /// Proof envelope version; exactly `1`.
    pub version: u64,
    /// Exact endpoint/read domain.
    pub domain: String,
    /// Caller nonce (64 lowercase hex, or 32 for the Person-deletion result receipt).
    pub nonce: String,
    /// Chain-owner signing time in unsigned Unix seconds.
    pub attested_at: u64,
    /// Pinned chain-owner attestation signer DID.
    pub signer: String,
    /// Ed25519 signature over the canonical statement.
    pub signature: String,
}

#[derive(Serialize)]
struct HostProofStatement<'a> {
    version: u64,
    domain: &'a str,
    payload: &'a Value,
    nonce: &'a str,
    attested_at: u64,
    signer: &'a str,
}

/// New signed chain-owner read/write-receipt envelope (`01` §2).
///
/// A `HostProof` is not an `AnchorProof`, `HostExecutionProof` or HostIdentityAnchor. Its
/// signature covers the canonical statement containing `version`, `domain`, the parsed payload,
/// `nonce`, `attested_at` and `signer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostProof {
    /// Exact parsed payload object; its shape is closed by the endpoint-specific type.
    pub payload: Value,
    /// Closed proof object.
    pub proof: HostProofMetadata,
}

impl HostProof {
    fn validate_fields(&self) -> Result<(), HostLifecycleError> {
        if !self.payload.is_object() {
            return Err(invalid("payload", "must be a JSON object"));
        }
        if self.proof.version != 1 {
            return Err(invalid("version", "must be exactly 1"));
        }
        validate_signing_domain(&self.proof.domain)?;
        if self.proof.domain == PERSON_DELETION_RESULT_PROOF_DOMAIN {
            validate_lower_hex(
                "nonce",
                &self.proof.nonce,
                32,
                "must be 32 lowercase hex characters for a Person deletion result receipt",
            )?;
        } else {
            validate_nonce64("nonce", &self.proof.nonce)?;
        }
        if self.proof.attested_at == 0 {
            return Err(invalid("attested_at", "must be non-zero"));
        }
        validate_ed25519_did_key("signer", &self.proof.signer)?;
        Ok(())
    }

    /// Validate the envelope fields, including the lowercase-hex signature encoding.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        self.validate_fields()?;
        validate_signature_hex("signature", &self.proof.signature)
    }

    /// Reconstruct the exact canonical statement signed by the chain-owner signer.
    pub fn signing_input(&self) -> Result<Vec<u8>, HostLifecycleError> {
        self.validate_fields()?;
        let statement = HostProofStatement {
            version: self.proof.version,
            domain: &self.proof.domain,
            payload: &self.payload,
            nonce: &self.proof.nonce,
            attested_at: self.proof.attested_at,
            signer: &self.proof.signer,
        };
        signing_input(&self.proof.domain, &statement)
    }

    /// Sign `payload` with a chain-owner attestation signer seed.
    ///
    /// The signer DID is derived from the seed. The proof is signed over the exact parsed payload
    /// under `domain`; `version` is always 1.
    pub fn sign(
        payload: Value,
        domain: &str,
        nonce: &str,
        attested_at: u64,
        signer_seed: &[u8; 32],
    ) -> Result<Self, HostLifecycleError> {
        let proof = Self {
            payload,
            proof: HostProofMetadata {
                version: 1,
                domain: domain.to_string(),
                nonce: nonce.to_string(),
                attested_at,
                signer: crate::host::host_id_from_key_seed(signer_seed),
                signature: String::new(),
            },
        };
        proof.validate_fields()?;
        let statement = HostProofStatement {
            version: proof.proof.version,
            domain: &proof.proof.domain,
            payload: &proof.payload,
            nonce: &proof.proof.nonce,
            attested_at: proof.proof.attested_at,
            signer: &proof.proof.signer,
        };
        let signature = sign_object(domain, &statement, signer_seed)?;
        let mut proof = proof;
        proof.proof.signature = signature;
        proof.validate()?;
        Ok(proof)
    }

    /// Verify the signature against the pinned chain-owner attestation trust roots.
    pub fn verify_signature(&self, trusted_signers: &[String]) -> Result<(), HostLifecycleError> {
        self.validate()?;
        require_trusted_signer("host_proof", &self.proof.signer, trusted_signers)?;
        let statement = HostProofStatement {
            version: self.proof.version,
            domain: &self.proof.domain,
            payload: &self.payload,
            nonce: &self.proof.nonce,
            attested_at: self.proof.attested_at,
            signer: &self.proof.signer,
        };
        verify_object_signature(
            &self.proof.domain,
            &statement,
            &decode_did_key_pubkey(&self.proof.signer)
                .map_err(|_| invalid("signer", "must be an Ed25519 did:key"))?,
            &self.proof.signature,
            "host_proof",
        )
        .map_err(|_| HostLifecycleError::InvalidSignature("host_proof"))
    }

    /// Verify domain, expected nonce, pinned signer and signature without a freshness check.
    pub fn verify_envelope(
        &self,
        expected_domain: &str,
        expected_nonce: &str,
        trusted_signers: &[String],
    ) -> Result<(), HostLifecycleError> {
        validate_signing_domain(expected_domain)?;
        if self.proof.domain != expected_domain {
            return Err(invalid(
                "domain",
                format!("must equal the expected domain {expected_domain}"),
            ));
        }
        if self.proof.nonce != expected_nonce {
            return Err(invalid("nonce", "does not equal the expected fresh nonce"));
        }
        self.verify_signature(trusted_signers)
    }

    /// Verify a fresh proof: envelope, expected nonce and the symmetric 300-second window.
    pub fn verify_fresh(
        &self,
        expected_domain: &str,
        expected_nonce: &str,
        trusted_signers: &[String],
        now: u64,
    ) -> Result<(), HostLifecycleError> {
        self.verify_envelope(expected_domain, expected_nonce, trusted_signers)?;
        if now.abs_diff(self.proof.attested_at) > HOST_PROOF_MAX_CLOCK_SKEW_SECS {
            return Err(HostLifecycleError::Proof(
                "attested_at is outside the 300-second freshness window".into(),
            ));
        }
        Ok(())
    }

    /// Decode the validated payload into an endpoint-specific closed type.
    pub fn decode_payload<T: DeserializeOwned>(&self) -> Result<T, HostLifecycleError> {
        if !self.payload.is_object() {
            return Err(invalid("payload", "must be a JSON object"));
        }
        decode_proof_payload(self)
    }
}

/// Provider-signed reservation authorization shared with Provider-ops (`00` §10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderReservationAuthorization {
    /// Exactly [`PROVIDER_RESERVATION_AUTHORIZATION_PROFILE`].
    pub profile: String,
    /// Provider record identifier.
    pub provider_id: String,
    /// Provider service identity DID.
    pub provider_service_id: String,
    /// Current Provider issuer verification method (DID URL).
    pub verification_method: String,
    /// Reservation nonce, 64 lowercase hex.
    pub reservation_nonce: String,
    /// PersonID.
    pub person_id: String,
    /// Enrollment Person authority A0.
    pub person_authority: String,
    /// Enrollment recovery authority R0.
    pub recovery_authority: String,
    /// Target HostID.
    pub host_id: String,
    /// Target HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// Provider issuance time (non-zero Unix seconds).
    pub issued_at: u64,
    /// Authorization expiry (strictly after `issued_at`).
    pub expires_at: u64,
    /// Provider-issuer signature over the unsigned object, 128 lowercase hex.
    pub provider_signature: String,
}

impl ProviderReservationAuthorization {
    fn validate_fields(&self) -> Result<(), HostLifecycleError> {
        validate_profile(
            "profile",
            &self.profile,
            PROVIDER_RESERVATION_AUTHORIZATION_PROFILE,
        )?;
        validate_provider_id("provider_id", &self.provider_id)?;
        validate_did("provider_service_id", &self.provider_service_id)?;
        validate_verification_method("verification_method", &self.verification_method)?;
        validate_nonce64("reservation_nonce", &self.reservation_nonce)?;
        validate_person_id("person_id", &self.person_id)?;
        validate_ed25519_did_key("person_authority", &self.person_authority)?;
        validate_ed25519_did_key("recovery_authority", &self.recovery_authority)?;
        validate_ed25519_did_key("host_id", &self.host_id)?;
        validate_digest("host_key_binding_hash", &self.host_key_binding_hash)?;
        if self.issued_at == 0 {
            return Err(invalid("issued_at", "must be non-zero"));
        }
        if self.expires_at <= self.issued_at {
            return Err(invalid("expires_at", "must be greater than issued_at"));
        }
        let mut keys = BTreeSet::new();
        for key in [
            &self.person_authority,
            &self.recovery_authority,
            &self.host_id,
        ] {
            if !keys.insert(key.as_str()) {
                return Err(invalid(
                    "authorization",
                    "person authority, recovery authority and HostKey must be distinct",
                ));
            }
        }
        Ok(())
    }

    /// Validate field shapes and the non-signature invariants.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        self.validate_fields()?;
        validate_signature_hex("provider_signature", &self.provider_signature)
    }

    /// Exact bytes signed by the Provider issuer (the object without `provider_signature`).
    pub fn signing_input(&self) -> Result<Vec<u8>, HostLifecycleError> {
        self.validate_fields()?;
        unsigned_signing_input(
            PROVIDER_RESERVATION_AUTHORIZATION_SIGNING_DOMAIN,
            self,
            "provider_signature",
        )
    }

    /// Sign the authorization with a Provider issuer seed.
    pub fn sign(mut self, provider_seed: &[u8; 32]) -> Result<Self, HostLifecycleError> {
        self.provider_signature.clear();
        self.validate_fields()?;
        self.provider_signature = sign_unsigned(
            PROVIDER_RESERVATION_AUTHORIZATION_SIGNING_DOMAIN,
            &self,
            "provider_signature",
            provider_seed,
        )?;
        self.validate()?;
        Ok(self)
    }

    /// Verify only the Provider signature against the resolved Provider issuer public key.
    ///
    /// Host signatures and the chain-owner bootstrap-binding signature are checked by the other
    /// methods; call [`Self::verify_with_trusted_roots`] for the complete signature set.
    pub fn verify_provider_signature(
        &self,
        provider_public_key: &[u8; 32],
    ) -> Result<(), HostLifecycleError> {
        self.validate_fields()?;
        validate_signature_hex("provider_signature", &self.provider_signature)?;
        let unsigned = without_signature(self, "provider_signature")?;
        verify_object_signature(
            PROVIDER_RESERVATION_AUTHORIZATION_SIGNING_DOMAIN,
            &unsigned,
            provider_public_key,
            &self.provider_signature,
            "provider_reservation_authorization",
        )
        .map_err(|_| HostLifecycleError::InvalidSignature("provider_reservation_authorization"))
    }

    /// Validate the authorization against chain-owner time at reservation consumption.
    pub fn validate_at(&self, now: u64) -> Result<(), HostLifecycleError> {
        self.validate()?;
        if now >= self.expires_at {
            return Err(invalid("expires_at", "authorization has expired"));
        }
        if self.issued_at > now.saturating_add(PROVIDER_AUTHORIZATION_MAX_FUTURE_SKEW_SECS) {
            return Err(invalid(
                "issued_at",
                "is more than 300 seconds ahead of chain-owner time",
            ));
        }
        Ok(())
    }

    /// `provider_authorization_digest` from `00` §10 over the full signed object.
    pub fn provider_authorization_digest(&self) -> Result<String, HostLifecycleError> {
        self.validate()?;
        Ok(content_digest(
            PROVIDER_RESERVATION_AUTHORIZATION_DIGEST_DOMAIN,
            self,
        )?)
    }

    /// Cross-check the exact authorization fields against an enrollment reservation body.
    ///
    /// This does not resolve the Provider registry record or verify the Provider signature; those
    /// require the current Provider public key and registry state.
    pub fn verify_matches_reservation_body(
        &self,
        body: &HostReservationBody,
    ) -> Result<(), HostLifecycleError> {
        self.validate()?;
        validate_profile("profile", &body.profile, HOST_RESERVATION_PROFILE)?;
        body.id_input().validate()?;
        if body.kind != ReservationKind::Enrollment {
            return Err(invalid(
                "provider_authorization",
                "must be absent for a migration reservation",
            ));
        }
        let mismatched = self.provider_id != body.provider_id.as_deref().unwrap_or_default()
            || self.reservation_nonce != body.reservation_nonce
            || self.person_id != body.person_id
            || self.person_authority != body.person_authority
            || self.recovery_authority != body.recovery_authority
            || self.host_id != body.host_id
            || self.host_key_binding_hash != body.host_key_binding_hash;
        if mismatched {
            return Err(invalid(
                "provider_authorization",
                "fields do not match the reservation body",
            ));
        }
        if body.provider_authorization_digest.as_deref()
            != Some(self.provider_authorization_digest()?.as_str())
        {
            return Err(invalid(
                "provider_authorization_digest",
                "does not match the full signed Provider authorization",
            ));
        }
        Ok(())
    }
}

/// The immutable `id_input` object used to derive a reservation ID and reserved HIA ID (`00` §4).
///
/// Optional fields are omitted from serialization when absent and `null` is rejected on input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostReservationIdInput {
    /// Reservation kind.
    pub kind: ReservationKind,
    /// Target HostID.
    pub host_id: String,
    /// Target HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// PersonID.
    pub person_id: String,
    /// Person authority A0/A1.
    pub person_authority: String,
    /// Recovery authority R0/R1.
    pub recovery_authority: String,
    /// Reservation nonce.
    pub reservation_nonce: String,
    /// Provider ID (enrollment only, absent for migration).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub provider_id: Option<String>,
    /// Provider authorization digest (enrollment only, absent for migration).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub provider_authorization_digest: Option<String>,
    /// Previous PCS epoch (migration only, absent for enrollment).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub previous_epoch: Option<u64>,
    /// Previous PCS state digest (migration only, absent for enrollment).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub previous_state_digest: Option<String>,
}

impl HostReservationIdInput {
    /// Validate common identifier shapes and exact per-kind field presence.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        validate_ed25519_did_key("host_id", &self.host_id)?;
        validate_digest("host_key_binding_hash", &self.host_key_binding_hash)?;
        validate_person_id("person_id", &self.person_id)?;
        validate_ed25519_did_key("person_authority", &self.person_authority)?;
        validate_ed25519_did_key("recovery_authority", &self.recovery_authority)?;
        validate_nonce64("reservation_nonce", &self.reservation_nonce)?;
        let mut keys = BTreeSet::new();
        for key in [
            &self.host_id,
            &self.person_authority,
            &self.recovery_authority,
        ] {
            if !keys.insert(key.as_str()) {
                return Err(invalid(
                    "reservation",
                    "person authority, recovery authority and HostKey must be distinct",
                ));
            }
        }
        match self.kind {
            ReservationKind::Enrollment => {
                if self.previous_epoch.is_some() || self.previous_state_digest.is_some() {
                    return Err(invalid(
                        "previous_epoch",
                        "must be absent for an enrollment reservation",
                    ));
                }
                let Some(provider_id) = self.provider_id.as_deref() else {
                    return Err(invalid("provider_id", "is required for enrollment"));
                };
                validate_provider_id("provider_id", provider_id)?;
                let Some(digest) = self.provider_authorization_digest.as_deref() else {
                    return Err(invalid(
                        "provider_authorization_digest",
                        "is required for enrollment",
                    ));
                };
                validate_digest("provider_authorization_digest", digest)?;
            }
            ReservationKind::Migration => {
                if self.provider_id.is_some() || self.provider_authorization_digest.is_some() {
                    return Err(invalid(
                        "provider_id",
                        "Provider fields must be absent for a migration reservation",
                    ));
                }
                let Some(epoch) = self.previous_epoch else {
                    return Err(invalid(
                        "previous_epoch",
                        "is required for a migration reservation",
                    ));
                };
                if epoch == 0 {
                    return Err(invalid("previous_epoch", "must be at least 1"));
                }
                let Some(digest) = self.previous_state_digest.as_deref() else {
                    return Err(invalid(
                        "previous_state_digest",
                        "is required for a migration reservation",
                    ));
                };
                validate_digest("previous_state_digest", digest)?;
            }
        }
        Ok(())
    }

    /// Deterministic `reservation_id` from `00` §4.
    pub fn reservation_id(&self) -> Result<String, HostLifecycleError> {
        self.validate()?;
        Ok(format!(
            "reservation:{}",
            digest_hex_without_prefix(HOST_RESERVATION_ID_DOMAIN, self)?
        ))
    }

    /// Deterministic `reserved_hia_id` from `00` §4.
    pub fn reserved_hia_id(&self) -> Result<String, HostLifecycleError> {
        self.validate()?;
        Ok(format!(
            "0x{}",
            digest_hex_without_prefix(HOST_HIA_ID_DOMAIN, self)?
        ))
    }
}

/// Signed HostReservation body (`aimail.host-reservation/v1`).
///
/// Enrollment and migration share this closed body type; provider fields and PCS reference fields
/// are optional on the wire and are required/forbidden according to `kind`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostReservationBody {
    /// Exactly [`HOST_RESERVATION_PROFILE`].
    pub profile: String,
    /// Reservation kind.
    pub kind: ReservationKind,
    /// Target HostID.
    pub host_id: String,
    /// Target HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// PersonID.
    pub person_id: String,
    /// Person authority A0 (enrollment) or A1 (migration).
    pub person_authority: String,
    /// Recovery authority R0 (enrollment) or R1 (migration).
    pub recovery_authority: String,
    /// Reservation nonce, 64 lowercase hex.
    pub reservation_nonce: String,
    /// Provider ID (enrollment only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub provider_id: Option<String>,
    /// Full ProviderReservationAuthorization (enrollment only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub provider_authorization: Option<ProviderReservationAuthorization>,
    /// Digest of the full signed authorization (enrollment only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub provider_authorization_digest: Option<String>,
    /// Previous PCS epoch (migration only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub previous_epoch: Option<u64>,
    /// Previous PCS state digest (migration only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub previous_state_digest: Option<String>,
}

impl HostReservationBody {
    /// Validate profile, identifier shapes, exact per-kind presence and Provider authorization.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        validate_profile("profile", &self.profile, HOST_RESERVATION_PROFILE)?;
        self.id_input().validate()?;
        match self.kind {
            ReservationKind::Enrollment => {
                let Some(authorization) = self.provider_authorization.as_ref() else {
                    return Err(invalid(
                        "provider_authorization",
                        "is required for an enrollment reservation",
                    ));
                };
                authorization.validate()?;
                authorization.verify_matches_reservation_body(self)?;
            }
            ReservationKind::Migration => {
                if self.provider_authorization.is_some() {
                    return Err(invalid(
                        "provider_authorization",
                        "must be absent for a migration reservation",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Project the exact per-kind `id_input` used for deterministic ID derivation.
    pub fn id_input(&self) -> HostReservationIdInput {
        HostReservationIdInput {
            kind: self.kind,
            host_id: self.host_id.clone(),
            host_key_binding_hash: self.host_key_binding_hash.clone(),
            person_id: self.person_id.clone(),
            person_authority: self.person_authority.clone(),
            recovery_authority: self.recovery_authority.clone(),
            reservation_nonce: self.reservation_nonce.clone(),
            provider_id: self.provider_id.clone(),
            provider_authorization_digest: self.provider_authorization_digest.clone(),
            previous_epoch: self.previous_epoch,
            previous_state_digest: self.previous_state_digest.clone(),
        }
    }

    /// Deterministic reservation ID.
    pub fn reservation_id(&self) -> Result<String, HostLifecycleError> {
        self.validate()?;
        self.id_input().reservation_id()
    }

    /// Deterministic reserved HIA ID.
    pub fn reserved_hia_id(&self) -> Result<String, HostLifecycleError> {
        self.validate()?;
        self.id_input().reserved_hia_id()
    }

    /// Exact bytes signed by the person authority (A0 enrollment / A1 migration).
    pub fn person_authority_signing_input(&self) -> Result<Vec<u8>, HostLifecycleError> {
        body_signing_input(HOST_RESERVATION_PERSON_AUTHORITY_DOMAIN, self)
    }

    /// Exact bytes signed by the recovery authority (R0 enrollment / R1 migration).
    pub fn recovery_authority_signing_input(&self) -> Result<Vec<u8>, HostLifecycleError> {
        body_signing_input(HOST_RESERVATION_RECOVERY_AUTHORITY_DOMAIN, self)
    }

    /// Exact bytes signed by the current R0 on a migration reservation.
    pub fn current_recovery_authority_signing_input(&self) -> Result<Vec<u8>, HostLifecycleError> {
        body_signing_input(HOST_RESERVATION_CURRENT_RECOVERY_AUTHORITY_DOMAIN, self)
    }

    /// Exact bytes signed by the target HostKey.
    pub fn host_key_signing_input(&self) -> Result<Vec<u8>, HostLifecycleError> {
        body_signing_input(HOST_RESERVATION_HOST_KEY_DOMAIN, self)
    }

    /// Sign the exact body with the named person-authority seed.
    pub fn sign_person_authority(
        &self,
        signer_seed: &[u8; 32],
    ) -> Result<String, HostLifecycleError> {
        self.validate()?;
        ensure_seed_matches("person_authority", &self.person_authority, signer_seed)?;
        sign_body(HOST_RESERVATION_PERSON_AUTHORITY_DOMAIN, self, signer_seed)
    }

    /// Sign the exact body with the named recovery-authority seed.
    pub fn sign_recovery_authority(
        &self,
        signer_seed: &[u8; 32],
    ) -> Result<String, HostLifecycleError> {
        self.validate()?;
        ensure_seed_matches("recovery_authority", &self.recovery_authority, signer_seed)?;
        sign_body(
            HOST_RESERVATION_RECOVERY_AUTHORITY_DOMAIN,
            self,
            signer_seed,
        )
    }

    /// Sign the exact body with the current R0 seed (migration only).
    pub fn sign_current_recovery_authority(
        &self,
        signer_seed: &[u8; 32],
    ) -> Result<String, HostLifecycleError> {
        self.validate()?;
        if self.kind != ReservationKind::Migration {
            return Err(invalid(
                "current_recovery_authority_signature",
                "must be absent for an enrollment reservation",
            ));
        }
        sign_body(
            HOST_RESERVATION_CURRENT_RECOVERY_AUTHORITY_DOMAIN,
            self,
            signer_seed,
        )
    }

    /// Sign the exact body with the target HostKey seed.
    pub fn sign_host_key(&self, signer_seed: &[u8; 32]) -> Result<String, HostLifecycleError> {
        self.validate()?;
        ensure_seed_matches("host_id", &self.host_id, signer_seed)?;
        sign_body(HOST_RESERVATION_HOST_KEY_DOMAIN, self, signer_seed)
    }
}

fn validate_reservation_binding(
    body: &HostReservationBody,
    binding: &HostKeyBinding,
) -> Result<(), HostLifecycleError> {
    binding
        .verify_self()
        .map_err(|error| HostLifecycleError::InvalidHostKeyBinding(error.to_string()))?;
    if binding.valid_until.is_some() {
        return Err(HostLifecycleError::InvalidHostKeyBinding(
            "Profile HostKeyBindings must not carry valid_until".into(),
        ));
    }
    if binding.host_id != body.host_id {
        return Err(HostLifecycleError::InvalidHostKeyBinding(
            "HostKeyBinding host_id does not match the reservation body".into(),
        ));
    }
    if binding.binding_hash() != body.host_key_binding_hash {
        return Err(HostLifecycleError::InvalidHostKeyBinding(
            "HostKeyBinding hash does not match the reservation body".into(),
        ));
    }
    Ok(())
}

/// Complete signed enrollment or migration HostReservation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostReservation {
    /// Signed body shared by every role signature.
    pub body: HostReservationBody,
    /// Exact target HostKeyBinding (existing v2 wire object).
    pub host_key_binding: HostKeyBinding,
    /// A0 (enrollment) or A1 (migration) signature over `body`.
    pub person_authority_signature: String,
    /// R0 (enrollment) or R1 (migration) signature over `body`.
    pub recovery_authority_signature: String,
    /// Current-R0 signature over `body` (migration only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub current_recovery_authority_signature: Option<String>,
    /// Target HostKey acceptance signature over `body`.
    pub host_key_acceptance_signature: String,
}

impl HostReservation {
    /// Validate shapes, exact per-kind fields, role separation and HostKeyBinding self-signature.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        self.body.validate()?;
        validate_reservation_binding(&self.body, &self.host_key_binding)?;
        validate_signature_hex(
            "person_authority_signature",
            &self.person_authority_signature,
        )?;
        validate_signature_hex(
            "recovery_authority_signature",
            &self.recovery_authority_signature,
        )?;
        validate_signature_hex(
            "host_key_acceptance_signature",
            &self.host_key_acceptance_signature,
        )?;
        match self.body.kind {
            ReservationKind::Enrollment => {
                if self.current_recovery_authority_signature.is_some() {
                    return Err(invalid(
                        "current_recovery_authority_signature",
                        "must be absent for an enrollment reservation",
                    ));
                }
            }
            ReservationKind::Migration => {
                let Some(signature) = self.current_recovery_authority_signature.as_deref() else {
                    return Err(invalid(
                        "current_recovery_authority_signature",
                        "is required for a migration reservation",
                    ));
                };
                validate_signature_hex("current_recovery_authority_signature", signature)?;
            }
        }
        Ok(())
    }

    /// Validate shapes and that the HostKeyBinding validity window contains `now`.
    pub fn validate_at(&self, now: u64) -> Result<(), HostLifecycleError> {
        self.validate()?;
        if !self.host_key_binding.is_valid_at(now) {
            return Err(HostLifecycleError::InvalidHostKeyBinding(
                "HostKeyBinding validity window does not contain reservation time".into(),
            ));
        }
        Ok(())
    }

    /// Build and sign an enrollment reservation from its exact body and HostKeyBinding.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_enrollment(
        body: HostReservationBody,
        host_key_binding: HostKeyBinding,
        person_authority_seed: &[u8; 32],
        recovery_authority_seed: &[u8; 32],
        host_key_seed: &[u8; 32],
    ) -> Result<Self, HostLifecycleError> {
        if body.kind != ReservationKind::Enrollment {
            return Err(invalid("kind", "must be enrollment"));
        }
        body.validate()?;
        validate_reservation_binding(&body, &host_key_binding)?;
        let reservation = Self {
            person_authority_signature: body.sign_person_authority(person_authority_seed)?,
            recovery_authority_signature: body.sign_recovery_authority(recovery_authority_seed)?,
            host_key_acceptance_signature: body.sign_host_key(host_key_seed)?,
            current_recovery_authority_signature: None,
            body,
            host_key_binding,
        };
        reservation.validate()?;
        Ok(reservation)
    }

    /// Build and sign a migration reservation from its exact body and HostKeyBinding.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_migration(
        body: HostReservationBody,
        host_key_binding: HostKeyBinding,
        person_authority_seed: &[u8; 32],
        recovery_authority_seed: &[u8; 32],
        current_recovery_authority_seed: &[u8; 32],
        host_key_seed: &[u8; 32],
    ) -> Result<Self, HostLifecycleError> {
        if body.kind != ReservationKind::Migration {
            return Err(invalid("kind", "must be migration"));
        }
        body.validate()?;
        validate_reservation_binding(&body, &host_key_binding)?;
        let reservation = Self {
            person_authority_signature: body.sign_person_authority(person_authority_seed)?,
            recovery_authority_signature: body.sign_recovery_authority(recovery_authority_seed)?,
            current_recovery_authority_signature: Some(
                body.sign_current_recovery_authority(current_recovery_authority_seed)?,
            ),
            host_key_acceptance_signature: body.sign_host_key(host_key_seed)?,
            body,
            host_key_binding,
        };
        reservation.validate()?;
        Ok(reservation)
    }

    /// Verify the A/A and target HostKey role signatures over the exact body.
    ///
    /// For enrollment this verifies all three role signatures. For migration this deliberately
    /// leaves the current-R0 signature caller-verified; use [`Self::verify_signatures`] with
    /// `Some(current PCS R0)` or a receipt helper with a current R0 to complete the set. Provider
    /// authorization and registry state are checked separately.
    pub fn verify_role_signatures_without_current_recovery_authority(
        &self,
    ) -> Result<(), HostLifecycleError> {
        self.validate()?;
        verify_object_signature_by_did(
            HOST_RESERVATION_PERSON_AUTHORITY_DOMAIN,
            &self.body,
            &self.body.person_authority,
            &self.person_authority_signature,
            "host_reservation_person_authority",
        )?;
        verify_object_signature_by_did(
            HOST_RESERVATION_RECOVERY_AUTHORITY_DOMAIN,
            &self.body,
            &self.body.recovery_authority,
            &self.recovery_authority_signature,
            "host_reservation_recovery_authority",
        )?;
        verify_object_signature_by_did(
            HOST_RESERVATION_HOST_KEY_DOMAIN,
            &self.body,
            &self.body.host_id,
            &self.host_key_acceptance_signature,
            "host_reservation_host_key",
        )?;
        Ok(())
    }

    /// Verify all role signatures over the exact body.
    ///
    /// `current_recovery_authority` must be `None` for enrollment and `Some(current PCS R0)` for
    /// migration. Provider authorization and registry state are checked separately.
    pub fn verify_signatures(
        &self,
        current_recovery_authority: Option<&str>,
    ) -> Result<(), HostLifecycleError> {
        self.verify_role_signatures_without_current_recovery_authority()?;
        match self.body.kind {
            ReservationKind::Enrollment => {
                if current_recovery_authority.is_some() {
                    return Err(invalid(
                        "current_recovery_authority",
                        "must be None for an enrollment reservation",
                    ));
                }
            }
            ReservationKind::Migration => {
                let Some(current) = current_recovery_authority else {
                    return Err(invalid(
                        "current_recovery_authority",
                        "is required for a migration reservation",
                    ));
                };
                if current == self.body.person_authority
                    || current == self.body.recovery_authority
                    || current == self.body.host_id
                {
                    return Err(invalid(
                        "current_recovery_authority",
                        "must be distinct from target A1, R1 and HostKey",
                    ));
                }
                let Some(signature) = self.current_recovery_authority_signature.as_deref() else {
                    return Err(invalid(
                        "current_recovery_authority_signature",
                        "is required for a migration reservation",
                    ));
                };
                verify_object_signature_by_did(
                    HOST_RESERVATION_CURRENT_RECOVERY_AUTHORITY_DOMAIN,
                    &self.body,
                    current,
                    signature,
                    "host_reservation_current_recovery_authority",
                )?;
            }
        }
        Ok(())
    }

    /// Verify a migration reservation against the exact current PersonControlState references.
    ///
    /// This checks PersonID, epoch, previous state digest, current R0 and key distinctness. It
    /// does not inspect HostClaim/HIA occupancy or authority-key registry state.
    pub fn verify_migration_for_state(
        &self,
        current: &PersonControlState,
    ) -> Result<(), HostLifecycleError> {
        self.validate()?;
        current.validate()?;
        if self.body.kind != ReservationKind::Migration {
            return Err(invalid("kind", "must be migration"));
        }
        if self.body.person_id != current.person_id {
            return Err(invalid(
                "person_id",
                "does not match the current PersonControlState",
            ));
        }
        if self.body.previous_epoch != Some(current.epoch) {
            return Err(invalid(
                "previous_epoch",
                "does not match the current epoch",
            ));
        }
        if self.body.previous_state_digest.as_deref() != Some(current.state_digest.as_str()) {
            return Err(invalid(
                "previous_state_digest",
                "does not match the current state digest",
            ));
        }
        if self.body.host_id == current.active_host.host_id
            || self.body.host_key_binding_hash == current.active_host.host_key_binding_hash
            || self.body.reserved_hia_id()? == current.active_host.hia_id
        {
            return Err(invalid(
                "host_id",
                "target Host, HostKeyBinding and HIA must differ from the current Host",
            ));
        }
        if self.body.person_authority == current.active_host.person_authority
            || self.body.person_authority == current.recovery_authority
            || self.body.person_authority == current.active_host.host_id
        {
            return Err(invalid(
                "person_authority",
                "target A1 must differ from the current A0, R0 and HostKey",
            ));
        }
        if self.body.recovery_authority == current.recovery_authority
            || self.body.recovery_authority == current.active_host.person_authority
            || self.body.recovery_authority == current.active_host.host_id
        {
            return Err(invalid(
                "recovery_authority",
                "target R1 must differ from the current R0, A0 and HostKey",
            ));
        }
        if self.body.host_id == current.active_host.person_authority
            || self.body.host_id == current.recovery_authority
        {
            return Err(invalid(
                "host_id",
                "target HostKey must differ from the current A0 and R0",
            ));
        }
        self.verify_signatures(Some(&current.recovery_authority))
    }

    /// Deterministic reservation ID.
    pub fn reservation_id(&self) -> Result<String, HostLifecycleError> {
        self.body.reservation_id()
    }

    /// Deterministic reserved HIA ID.
    pub fn reserved_hia_id(&self) -> Result<String, HostLifecycleError> {
        self.body.reserved_hia_id()
    }

    /// `reservation_digest` over the complete signed outer object (`01` §3.2).
    pub fn reservation_digest(&self) -> Result<String, HostLifecycleError> {
        self.validate()?;
        Ok(content_digest(HOST_RESERVATION_DIGEST_DOMAIN, self)?)
    }

    /// Build and sign the chain-owner [`HostBootstrapBinding`] for this reservation.
    pub fn build_bootstrap_binding(
        &self,
        issued_at: u64,
        chain_owner_signer_seed: &[u8; 32],
    ) -> Result<HostBootstrapBinding, HostLifecycleError> {
        HostBootstrapBinding::for_reservation(self, issued_at, chain_owner_signer_seed)
    }
}

/// Chain-owner-signed Host-level bootstrap binding issued with a HostReservation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostBootstrapBinding {
    /// Exactly [`HOST_BOOTSTRAP_BINDING_PROFILE`].
    pub profile: String,
    /// Reservation identifier.
    pub reservation_id: String,
    /// Deterministic reserved HIA ID.
    pub reserved_hia_id: String,
    /// Reservation kind.
    pub reservation_kind: ReservationKind,
    /// Digest of the complete signed HostReservation.
    pub reservation_digest: String,
    /// Target HostID.
    pub host_id: String,
    /// Target HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// Chain-owner issuance time (equals HostClaim.reserved_at).
    pub issued_at: u64,
    /// Pinned chain-owner attestation signer.
    pub signer: String,
    /// Chain-owner signature over the object without `signature`, 128 lowercase hex.
    pub signature: String,
}

impl HostBootstrapBinding {
    fn validate_fields(&self) -> Result<(), HostLifecycleError> {
        validate_profile("profile", &self.profile, HOST_BOOTSTRAP_BINDING_PROFILE)?;
        validate_reservation_id("reservation_id", &self.reservation_id)?;
        validate_hia_id("reserved_hia_id", &self.reserved_hia_id)?;
        validate_digest("reservation_digest", &self.reservation_digest)?;
        validate_ed25519_did_key("host_id", &self.host_id)?;
        validate_digest("host_key_binding_hash", &self.host_key_binding_hash)?;
        validate_ed25519_did_key("signer", &self.signer)?;
        Ok(())
    }

    /// Validate shapes and the signature encoding.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        self.validate_fields()?;
        validate_signature_hex("signature", &self.signature)
    }

    /// Digest of the binding with `signature` removed.
    pub fn host_bootstrap_binding_hash(&self) -> Result<String, HostLifecycleError> {
        self.validate_fields()?;
        Ok(content_digest(
            HOST_BOOTSTRAP_BINDING_DIGEST_DOMAIN,
            &without_signature(self, "signature")?,
        )?)
    }

    /// Exact bytes signed by the chain-owner signer (the object without `signature`).
    pub fn signing_input(&self) -> Result<Vec<u8>, HostLifecycleError> {
        self.validate_fields()?;
        unsigned_signing_input(HOST_BOOTSTRAP_BINDING_SIGNING_DOMAIN, self, "signature")
    }

    /// Set `signer` from the seed and sign the binding.
    pub fn sign(mut self, signer_seed: &[u8; 32]) -> Result<Self, HostLifecycleError> {
        self.signer = crate::host::host_id_from_key_seed(signer_seed);
        self.signature.clear();
        self.validate_fields()?;
        self.signature = sign_unsigned(
            HOST_BOOTSTRAP_BINDING_SIGNING_DOMAIN,
            &self,
            "signature",
            signer_seed,
        )?;
        self.validate()?;
        Ok(self)
    }

    /// Verify the chain-owner signature against the pinned attestation trust roots.
    pub fn verify_signature(&self, trusted_signers: &[String]) -> Result<(), HostLifecycleError> {
        self.validate()?;
        require_trusted_signer("host_bootstrap_binding", &self.signer, trusted_signers)?;
        verify_unsigned_signature(
            HOST_BOOTSTRAP_BINDING_SIGNING_DOMAIN,
            self,
            "signature",
            &self.signer,
            &self.signature,
            "host_bootstrap_binding",
        )
    }

    /// Construct and sign a binding from a complete HostReservation.
    pub fn for_reservation(
        reservation: &HostReservation,
        issued_at: u64,
        chain_owner_signer_seed: &[u8; 32],
    ) -> Result<Self, HostLifecycleError> {
        reservation.validate()?;
        let binding = Self {
            profile: HOST_BOOTSTRAP_BINDING_PROFILE.to_string(),
            reservation_id: reservation.reservation_id()?,
            reserved_hia_id: reservation.reserved_hia_id()?,
            reservation_kind: reservation.body.kind,
            reservation_digest: reservation.reservation_digest()?,
            host_id: reservation.body.host_id.clone(),
            host_key_binding_hash: reservation.body.host_key_binding_hash.clone(),
            issued_at,
            signer: String::new(),
            signature: String::new(),
        };
        binding.sign(chain_owner_signer_seed)
    }
}

/// HostKey-signed acceptance of a chain-owner HostBootstrapBinding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostBootstrapAcceptance {
    /// Exactly [`HOST_BOOTSTRAP_ACCEPTANCE_PROFILE`].
    pub profile: String,
    /// Reservation identifier.
    pub reservation_id: String,
    /// Deterministic reserved HIA ID.
    pub reserved_hia_id: String,
    /// Reservation kind.
    pub reservation_kind: ReservationKind,
    /// Target HostID.
    pub host_id: String,
    /// Target HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// PersonID bound by the Host acceptance.
    pub person_id: String,
    /// Person authority A0/A1 bound by the Host acceptance.
    pub person_authority: String,
    /// Recovery authority R0/R1 bound by the Host acceptance.
    pub recovery_authority: String,
    /// Hash of the exact chain-owner binding.
    pub host_bootstrap_binding_hash: String,
    /// Host acceptance time (non-zero, not earlier than binding `issued_at`).
    pub accepted_at: u64,
    /// HostKey signature over the object without `signature`, 128 lowercase hex.
    pub signature: String,
}

impl HostBootstrapAcceptance {
    fn validate_fields(&self) -> Result<(), HostLifecycleError> {
        validate_profile("profile", &self.profile, HOST_BOOTSTRAP_ACCEPTANCE_PROFILE)?;
        validate_reservation_id("reservation_id", &self.reservation_id)?;
        validate_hia_id("reserved_hia_id", &self.reserved_hia_id)?;
        validate_ed25519_did_key("host_id", &self.host_id)?;
        validate_digest("host_key_binding_hash", &self.host_key_binding_hash)?;
        validate_person_id("person_id", &self.person_id)?;
        validate_ed25519_did_key("person_authority", &self.person_authority)?;
        validate_ed25519_did_key("recovery_authority", &self.recovery_authority)?;
        validate_digest(
            "host_bootstrap_binding_hash",
            &self.host_bootstrap_binding_hash,
        )?;
        if self.accepted_at == 0 {
            return Err(invalid("accepted_at", "must be non-zero"));
        }
        let mut keys = BTreeSet::new();
        for key in [
            &self.host_id,
            &self.person_authority,
            &self.recovery_authority,
        ] {
            if !keys.insert(key.as_str()) {
                return Err(invalid(
                    "acceptance",
                    "HostKey, person authority and recovery authority must be distinct",
                ));
            }
        }
        Ok(())
    }

    /// Validate shapes and the signature encoding.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        self.validate_fields()?;
        validate_signature_hex("signature", &self.signature)
    }

    /// Digest of the acceptance with `signature` removed (`01` §3.2).
    pub fn host_bootstrap_acceptance_hash(&self) -> Result<String, HostLifecycleError> {
        self.validate_fields()?;
        Ok(content_digest(
            HOST_BOOTSTRAP_ACCEPTANCE_DIGEST_DOMAIN,
            &without_signature(self, "signature")?,
        )?)
    }

    /// Exact bytes signed by the HostKey.
    pub fn signing_input(&self) -> Result<Vec<u8>, HostLifecycleError> {
        self.validate_fields()?;
        unsigned_signing_input(HOST_BOOTSTRAP_ACCEPTANCE_SIGNING_DOMAIN, self, "signature")
    }

    /// Sign the acceptance with the target HostKey seed.
    pub fn sign(mut self, host_key_seed: &[u8; 32]) -> Result<Self, HostLifecycleError> {
        ensure_seed_matches("host_id", &self.host_id, host_key_seed)?;
        self.signature.clear();
        self.validate_fields()?;
        self.signature = sign_unsigned(
            HOST_BOOTSTRAP_ACCEPTANCE_SIGNING_DOMAIN,
            &self,
            "signature",
            host_key_seed,
        )?;
        self.validate()?;
        Ok(self)
    }

    /// Verify the HostKey signature against `host_id`.
    pub fn verify_host_signature(&self) -> Result<(), HostLifecycleError> {
        self.validate()?;
        verify_unsigned_signature(
            HOST_BOOTSTRAP_ACCEPTANCE_SIGNING_DOMAIN,
            self,
            "signature",
            &self.host_id,
            &self.signature,
            "host_bootstrap_acceptance",
        )
    }

    /// Cross-check the acceptance against the exact chain-owner binding and time rule.
    pub fn validate_against_binding(
        &self,
        binding: &HostBootstrapBinding,
    ) -> Result<(), HostLifecycleError> {
        self.validate_fields()?;
        binding.validate()?;
        if self.reservation_id != binding.reservation_id
            || self.reserved_hia_id != binding.reserved_hia_id
            || self.reservation_kind != binding.reservation_kind
            || self.host_id != binding.host_id
            || self.host_key_binding_hash != binding.host_key_binding_hash
        {
            return Err(invalid(
                "host_bootstrap_acceptance",
                "shared fields do not match the HostBootstrapBinding",
            ));
        }
        if self.host_bootstrap_binding_hash != binding.host_bootstrap_binding_hash()? {
            return Err(invalid(
                "host_bootstrap_binding_hash",
                "does not match the exact binding",
            ));
        }
        if self.accepted_at < binding.issued_at {
            return Err(invalid(
                "accepted_at",
                "must not be earlier than the binding issued_at",
            ));
        }
        Ok(())
    }

    /// Build and sign an acceptance from the exact binding and Host claim values.
    #[allow(clippy::too_many_arguments)]
    pub fn for_binding(
        binding: &HostBootstrapBinding,
        person_id: String,
        person_authority: String,
        recovery_authority: String,
        accepted_at: u64,
        host_key_seed: &[u8; 32],
    ) -> Result<Self, HostLifecycleError> {
        binding.validate()?;
        ensure_seed_matches("host_id", &binding.host_id, host_key_seed)?;
        let acceptance = Self {
            profile: HOST_BOOTSTRAP_ACCEPTANCE_PROFILE.to_string(),
            reservation_id: binding.reservation_id.clone(),
            reserved_hia_id: binding.reserved_hia_id.clone(),
            reservation_kind: binding.reservation_kind,
            host_id: binding.host_id.clone(),
            host_key_binding_hash: binding.host_key_binding_hash.clone(),
            person_id,
            person_authority,
            recovery_authority,
            host_bootstrap_binding_hash: binding.host_bootstrap_binding_hash()?,
            accepted_at,
            signature: String::new(),
        };
        acceptance.validate_against_binding(binding)?;
        acceptance.sign(host_key_seed)
    }
}

/// HostKey-signed HostIdentityAnchor v3 (`host.identity-anchor/v3`).
///
/// The HIA public payload is Host-level: it intentionally has no PersonID and no Person/recovery
/// authority fields. Person linkage is committed by the deterministic `anchor_id` and the
/// separately supplied `host_bootstrap_acceptance_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostIdentityAnchorV3 {
    /// Exactly [`HOST_IDENTITY_ANCHOR_V3_PROFILE`].
    pub profile: String,
    /// Deterministic reserved HIA ID.
    pub anchor_id: String,
    /// Target HostID.
    pub host_id: String,
    /// Target HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// Reservation identifier.
    pub reservation_id: String,
    /// Reservation kind.
    pub reservation_kind: ReservationKind,
    /// Exact chain-owner-signed bootstrap binding.
    pub host_bootstrap_binding: HostBootstrapBinding,
    /// Hash of the exact HostBootstrapAcceptance.
    pub host_bootstrap_acceptance_hash: String,
    /// HostKey signature over the object without `signature`, 128 lowercase hex.
    pub signature: String,
}

impl HostIdentityAnchorV3 {
    fn validate_fields(&self) -> Result<(), HostLifecycleError> {
        validate_profile("profile", &self.profile, HOST_IDENTITY_ANCHOR_V3_PROFILE)?;
        validate_hia_id("anchor_id", &self.anchor_id)?;
        validate_ed25519_did_key("host_id", &self.host_id)?;
        validate_digest("host_key_binding_hash", &self.host_key_binding_hash)?;
        validate_reservation_id("reservation_id", &self.reservation_id)?;
        self.host_bootstrap_binding.validate()?;
        if self.anchor_id != self.host_bootstrap_binding.reserved_hia_id
            || self.host_id != self.host_bootstrap_binding.host_id
            || self.host_key_binding_hash != self.host_bootstrap_binding.host_key_binding_hash
            || self.reservation_id != self.host_bootstrap_binding.reservation_id
            || self.reservation_kind != self.host_bootstrap_binding.reservation_kind
        {
            return Err(invalid(
                "host_bootstrap_binding",
                "embedded binding does not match the HIA Host and reservation fields",
            ));
        }
        validate_digest(
            "host_bootstrap_acceptance_hash",
            &self.host_bootstrap_acceptance_hash,
        )?;
        Ok(())
    }

    /// Validate shapes, embedded binding fields and the signature encoding.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        self.validate_fields()?;
        validate_signature_hex("signature", &self.signature)
    }

    /// Digest of the full signed HIA v3, also the anchor record `payload_hash`.
    pub fn host_identity_anchor_hash(&self) -> Result<String, HostLifecycleError> {
        self.validate()?;
        Ok(content_digest(HOST_IDENTITY_ANCHOR_V3_DIGEST_DOMAIN, self)?)
    }

    /// Exact bytes signed by the HostKey.
    pub fn signing_input(&self) -> Result<Vec<u8>, HostLifecycleError> {
        self.validate_fields()?;
        unsigned_signing_input(HOST_IDENTITY_ANCHOR_V3_SIGNING_DOMAIN, self, "signature")
    }

    /// Sign the HIA with the target HostKey seed.
    pub fn sign(mut self, host_key_seed: &[u8; 32]) -> Result<Self, HostLifecycleError> {
        ensure_seed_matches("host_id", &self.host_id, host_key_seed)?;
        self.signature.clear();
        self.validate_fields()?;
        self.signature = sign_unsigned(
            HOST_IDENTITY_ANCHOR_V3_SIGNING_DOMAIN,
            &self,
            "signature",
            host_key_seed,
        )?;
        self.validate()?;
        Ok(self)
    }

    /// Verify the HIA HostKey signature against `host_id`.
    pub fn verify_host_signature(&self) -> Result<(), HostLifecycleError> {
        self.validate()?;
        verify_unsigned_signature(
            HOST_IDENTITY_ANCHOR_V3_SIGNING_DOMAIN,
            self,
            "signature",
            &self.host_id,
            &self.signature,
            "host_identity_anchor_v3",
        )
    }

    /// Verify the embedded chain-owner bootstrap binding signature.
    pub fn verify_bootstrap_binding_signature(
        &self,
        trusted_signers: &[String],
    ) -> Result<(), HostLifecycleError> {
        self.validate()?;
        self.host_bootstrap_binding
            .verify_signature(trusted_signers)
    }

    /// Cross-check this HIA against a supplied acceptance, including both Host signatures.
    ///
    /// The embedded HostBootstrapBinding's chain-owner signature is validated for shape only
    /// here. Call [`Self::verify_bootstrap_binding_signature`] with the pinned chain-owner
    /// attestation trust roots for the full binding-authenticity check.
    pub fn verify_against_acceptance(
        &self,
        acceptance: &HostBootstrapAcceptance,
    ) -> Result<(), HostLifecycleError> {
        self.verify_host_signature()?;
        acceptance.verify_host_signature()?;
        acceptance.validate_against_binding(&self.host_bootstrap_binding)?;
        if self.anchor_id != acceptance.reserved_hia_id
            || self.host_id != acceptance.host_id
            || self.host_key_binding_hash != acceptance.host_key_binding_hash
            || self.reservation_id != acceptance.reservation_id
            || self.reservation_kind != acceptance.reservation_kind
        {
            return Err(invalid(
                "host_bootstrap_acceptance",
                "shared fields do not match the HostIdentityAnchor",
            ));
        }
        if self.host_bootstrap_acceptance_hash != acceptance.host_bootstrap_acceptance_hash()? {
            return Err(invalid(
                "host_bootstrap_acceptance_hash",
                "does not match the supplied HostBootstrapAcceptance",
            ));
        }
        self.verify_bootstrap_binding_signature_field_only()?;
        Ok(())
    }

    fn verify_bootstrap_binding_signature_field_only(&self) -> Result<(), HostLifecycleError> {
        // The caller verifies the binding against its pinned trust root separately; this only
        // checks the binding signature encoding and shape through `validate`.
        self.host_bootstrap_binding.validate()
    }

    /// Build and sign a complete HIA v3 from a binding and the Host's acceptance.
    pub fn for_acceptance(
        acceptance: &HostBootstrapAcceptance,
        binding: &HostBootstrapBinding,
        host_key_seed: &[u8; 32],
    ) -> Result<Self, HostLifecycleError> {
        acceptance.validate_against_binding(binding)?;
        ensure_seed_matches("host_id", &binding.host_id, host_key_seed)?;
        let hia = Self {
            profile: HOST_IDENTITY_ANCHOR_V3_PROFILE.to_string(),
            anchor_id: binding.reserved_hia_id.clone(),
            host_id: binding.host_id.clone(),
            host_key_binding_hash: binding.host_key_binding_hash.clone(),
            reservation_id: binding.reservation_id.clone(),
            reservation_kind: binding.reservation_kind,
            host_bootstrap_binding: binding.clone(),
            host_bootstrap_acceptance_hash: acceptance.host_bootstrap_acceptance_hash()?,
            signature: String::new(),
        };
        hia.validate_fields()?;
        hia.sign(host_key_seed)
    }
}

/// The `initial_registration` member of a ProviderHostActivation.
///
/// This deliberately omits the legacy `provider_signature`: for Profile Hosts the only Provider
/// signature is the one on the enclosing ProviderHostActivation. The embedded body is the
/// existing [`InitialRegistrationBody`] and its Host acceptance reuses the existing domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostInitialRegistration {
    /// Existing epoch-1 PCS initial registration body.
    pub body: InitialRegistrationBody,
    /// H0 HostKey acceptance signature over `body`.
    pub host_key_acceptance_signature: String,
}

impl HostInitialRegistration {
    /// Validate body shapes, the new exact PersonID format and the signature encoding.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        self.body.validate()?;
        validate_person_id("body.person_id", &self.body.person_id)?;
        validate_hia_id("body.active_host.hia_id", &self.body.active_host.hia_id)?;
        validate_signature_hex(
            "host_key_acceptance_signature",
            &self.host_key_acceptance_signature,
        )
    }

    /// Exact bytes accepted by the H0 HostKey (existing PersonControl domain, unchanged).
    pub fn host_acceptance_signing_input(&self) -> Result<Vec<u8>, HostLifecycleError> {
        self.validate()?;
        signing_input(INITIAL_REGISTRATION_HOST_DOMAIN, &self.body)
    }

    /// Build and sign the initial-registration evidence with the H0 HostKey seed.
    pub fn sign(
        body: InitialRegistrationBody,
        host_key_seed: &[u8; 32],
    ) -> Result<Self, HostLifecycleError> {
        body.validate()?;
        ensure_seed_matches(
            "body.active_host.host_id",
            &body.active_host.host_id,
            host_key_seed,
        )?;
        let registration = Self {
            host_key_acceptance_signature: body.sign_host_acceptance(host_key_seed)?,
            body,
        };
        registration.validate()?;
        Ok(registration)
    }

    /// Verify the H0 HostKey acceptance against the H0 HostID in the body.
    pub fn verify_host_acceptance(&self) -> Result<(), HostLifecycleError> {
        self.validate()?;
        verify_object_signature_by_did(
            INITIAL_REGISTRATION_HOST_DOMAIN,
            &self.body,
            &self.body.active_host.host_id,
            &self.host_key_acceptance_signature,
            "initial_registration_host_key",
        )
    }
}

/// Complete Provider-signed enrollment activation (`aimail.provider-host-activation/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderHostActivation {
    /// Exactly [`PROVIDER_HOST_ACTIVATION_PROFILE`].
    pub profile: String,
    /// Provider record identifier.
    pub provider_id: String,
    /// Current Provider service identity DID.
    pub provider_service_id: String,
    /// Current Provider issuer verification method (DID URL).
    pub verification_method: String,
    /// Reservation identifier.
    pub reservation_id: String,
    /// Deterministic reserved HIA ID.
    pub reserved_hia_id: String,
    /// Target HostID.
    pub host_id: String,
    /// Target HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// Complete Host-signed HIA v3.
    pub host_identity_anchor: HostIdentityAnchorV3,
    /// Complete Host-signed bootstrap acceptance.
    pub host_bootstrap_acceptance: HostBootstrapAcceptance,
    /// Profile Host initial PCS registration with H0 acceptance.
    pub initial_registration: HostInitialRegistration,
    /// Provider-issuer signature over the object without `provider_signature`.
    pub provider_signature: String,
}

impl ProviderHostActivation {
    fn validate_fields(&self) -> Result<(), HostLifecycleError> {
        validate_profile("profile", &self.profile, PROVIDER_HOST_ACTIVATION_PROFILE)?;
        validate_provider_id("provider_id", &self.provider_id)?;
        validate_did("provider_service_id", &self.provider_service_id)?;
        validate_verification_method("verification_method", &self.verification_method)?;
        validate_reservation_id("reservation_id", &self.reservation_id)?;
        validate_hia_id("reserved_hia_id", &self.reserved_hia_id)?;
        validate_ed25519_did_key("host_id", &self.host_id)?;
        validate_digest("host_key_binding_hash", &self.host_key_binding_hash)?;
        self.host_identity_anchor.validate()?;
        self.host_bootstrap_acceptance.validate()?;
        self.initial_registration.validate()?;

        let hia = &self.host_identity_anchor;
        let acceptance = &self.host_bootstrap_acceptance;
        if hia.reservation_kind != ReservationKind::Enrollment
            || acceptance.reservation_kind != ReservationKind::Enrollment
        {
            return Err(invalid(
                "reservation_kind",
                "ProviderHostActivation requires an enrollment reservation",
            ));
        }
        if hia.reservation_id != self.reservation_id
            || hia.anchor_id != self.reserved_hia_id
            || hia.host_id != self.host_id
            || hia.host_key_binding_hash != self.host_key_binding_hash
        {
            return Err(invalid(
                "host_identity_anchor",
                "HIA fields do not match the activation/reservation identity",
            ));
        }
        if acceptance.reservation_id != self.reservation_id
            || acceptance.reserved_hia_id != self.reserved_hia_id
            || acceptance.host_id != self.host_id
            || acceptance.host_key_binding_hash != self.host_key_binding_hash
        {
            return Err(invalid(
                "host_bootstrap_acceptance",
                "acceptance fields do not match the activation/reservation identity",
            ));
        }
        if hia.host_bootstrap_acceptance_hash != acceptance.host_bootstrap_acceptance_hash()? {
            return Err(invalid(
                "host_bootstrap_acceptance_hash",
                "does not match the supplied acceptance",
            ));
        }
        if acceptance.host_bootstrap_binding_hash
            != hia.host_bootstrap_binding.host_bootstrap_binding_hash()?
        {
            return Err(invalid(
                "host_bootstrap_binding_hash",
                "does not match the HIA's embedded binding",
            ));
        }
        let body = &self.initial_registration.body;
        if body.provider_id != self.provider_id {
            return Err(invalid(
                "initial_registration.body.provider_id",
                "must equal the activation provider_id",
            ));
        }
        if body.person_id != acceptance.person_id {
            return Err(invalid(
                "initial_registration.body.person_id",
                "must equal the acceptance person_id",
            ));
        }
        if body.active_host.host_id != self.host_id
            || body.active_host.host_key_binding_hash != self.host_key_binding_hash
            || body.active_host.hia_id != self.reserved_hia_id
            || body.active_host.person_authority != acceptance.person_authority
            || body.recovery_authority != acceptance.recovery_authority
        {
            return Err(invalid(
                "initial_registration.body",
                "PCS authority fields do not match the acceptance/activation identity",
            ));
        }
        Ok(())
    }

    /// Validate shapes, exact HIA/acceptance/PCS cross-checks and signature encodings.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        self.validate_fields()?;
        validate_signature_hex("provider_signature", &self.provider_signature)
    }

    /// Exact bytes signed by the current Provider issuer.
    pub fn signing_input(&self) -> Result<Vec<u8>, HostLifecycleError> {
        self.validate_fields()?;
        unsigned_signing_input(
            PROVIDER_HOST_ACTIVATION_SIGNING_DOMAIN,
            self,
            "provider_signature",
        )
    }

    /// Sign the activation with the current Provider issuer seed.
    pub fn sign(mut self, provider_seed: &[u8; 32]) -> Result<Self, HostLifecycleError> {
        self.provider_signature.clear();
        self.validate_fields()?;
        self.provider_signature = sign_unsigned(
            PROVIDER_HOST_ACTIVATION_SIGNING_DOMAIN,
            &self,
            "provider_signature",
            provider_seed,
        )?;
        self.validate()?;
        Ok(self)
    }

    /// Verify the Provider signature against the resolved Provider issuer public key.
    pub fn verify_provider_signature(
        &self,
        provider_public_key: &[u8; 32],
    ) -> Result<(), HostLifecycleError> {
        self.validate_fields()?;
        validate_signature_hex("provider_signature", &self.provider_signature)?;
        let unsigned = without_signature(self, "provider_signature")?;
        verify_object_signature(
            PROVIDER_HOST_ACTIVATION_SIGNING_DOMAIN,
            &unsigned,
            provider_public_key,
            &self.provider_signature,
            "provider_host_activation",
        )
        .map_err(|_| HostLifecycleError::InvalidSignature("provider_host_activation"))
    }

    /// Verify the HIA Host proof, bootstrap acceptance proof and H0 PCS Host acceptance.
    ///
    /// This lower-level path does not verify the Provider signature or authenticate the embedded
    /// chain-owner HostBootstrapBinding against pinned trust roots.
    pub fn verify_host_signatures(&self) -> Result<(), HostLifecycleError> {
        self.validate()?;
        self.host_identity_anchor
            .verify_against_acceptance(&self.host_bootstrap_acceptance)?;
        self.initial_registration.verify_host_acceptance()
    }

    /// Verify the embedded chain-owner bootstrap binding signature against pinned roots.
    pub fn verify_bootstrap_binding_signature(
        &self,
        trusted_signers: &[String],
    ) -> Result<(), HostLifecycleError> {
        self.validate()?;
        self.host_identity_anchor
            .verify_bootstrap_binding_signature(trusted_signers)
    }

    /// Verify every embedded signature: Provider, HIA/acceptance/H0 Host proofs and the
    /// chain-owner bootstrap binding against pinned attestation trust roots.
    ///
    /// The caller must still resolve `provider_public_key` from the current active Provider
    /// verification method, check the Provider registry validity window and the Provider's
    /// current `provider_issuer` role lifetime.
    pub fn verify_with_trusted_roots(
        &self,
        provider_public_key: &[u8; 32],
        trusted_signers: &[String],
    ) -> Result<(), HostLifecycleError> {
        self.verify_host_signatures()?;
        self.verify_provider_signature(provider_public_key)?;
        self.verify_bootstrap_binding_signature(trusted_signers)
    }

    /// `activation_digest` over the complete signed activation (`03` §3.3).
    pub fn activation_digest(&self) -> Result<String, HostLifecycleError> {
        self.validate()?;
        Ok(content_digest(
            PROVIDER_HOST_ACTIVATION_DIGEST_DOMAIN,
            self,
        )?)
    }
}

/// Body of a Profile Host migration activation (`RecoveryTransition` v2 extension).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryTransitionV2Body {
    /// PersonID.
    pub person_id: String,
    /// Epoch being replaced.
    pub previous_epoch: u64,
    /// Exact previous authority state digest.
    pub previous_state_digest: String,
    /// Target H1/HIA1/A1 authority (existing PersonActiveHost shape).
    pub new_active_host: PersonActiveHost,
    /// Target recovery authority R1.
    pub new_recovery_authority: String,
    /// Target migration reservation ID.
    pub reservation_id: String,
    /// Digest of the complete signed target HIA v3.
    pub host_identity_anchor_hash: String,
    /// Digest of the target HostBootstrapAcceptance with signature removed.
    pub host_bootstrap_acceptance_hash: String,
    /// Transition nonce, 64 lowercase hex.
    pub nonce: String,
    /// Transition issue time (non-zero Unix seconds).
    pub issued_at: u64,
}

impl RecoveryTransitionV2Body {
    /// Validate field shapes and target-role separation.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        validate_person_id("person_id", &self.person_id)?;
        if self.previous_epoch == 0 {
            return Err(invalid("previous_epoch", "must be at least 1"));
        }
        validate_digest("previous_state_digest", &self.previous_state_digest)?;
        self.new_active_host.validate()?;
        validate_hia_id("new_active_host.hia_id", &self.new_active_host.hia_id)?;
        validate_ed25519_did_key("new_recovery_authority", &self.new_recovery_authority)?;
        validate_reservation_id("reservation_id", &self.reservation_id)?;
        validate_digest("host_identity_anchor_hash", &self.host_identity_anchor_hash)?;
        validate_digest(
            "host_bootstrap_acceptance_hash",
            &self.host_bootstrap_acceptance_hash,
        )?;
        validate_nonce64("nonce", &self.nonce)?;
        if self.issued_at == 0 {
            return Err(invalid("issued_at", "must be non-zero"));
        }
        let mut keys = BTreeSet::new();
        for key in [
            &self.new_active_host.host_id,
            &self.new_active_host.person_authority,
            &self.new_recovery_authority,
        ] {
            if !keys.insert(key.as_str()) {
                return Err(invalid(
                    "new_active_host",
                    "target HostKey, A1 and R1 must be distinct",
                ));
            }
        }
        Ok(())
    }

    /// Exact bytes signed by the current R0.
    pub fn old_recovery_authority_signing_input(&self) -> Result<Vec<u8>, HostLifecycleError> {
        body_signing_input(RECOVERY_TRANSITION_V2_OLD_RECOVERY_AUTHORITY_DOMAIN, self)
    }

    /// Exact bytes signed by the target H1 HostKey.
    pub fn new_host_key_signing_input(&self) -> Result<Vec<u8>, HostLifecycleError> {
        body_signing_input(RECOVERY_TRANSITION_V2_HOST_KEY_DOMAIN, self)
    }

    /// Exact bytes signed by the target A1.
    pub fn new_person_authority_signing_input(&self) -> Result<Vec<u8>, HostLifecycleError> {
        body_signing_input(RECOVERY_TRANSITION_V2_PERSON_AUTHORITY_DOMAIN, self)
    }

    /// Exact bytes signed by the target R1.
    pub fn new_recovery_authority_signing_input(&self) -> Result<Vec<u8>, HostLifecycleError> {
        body_signing_input(RECOVERY_TRANSITION_V2_RECOVERY_AUTHORITY_DOMAIN, self)
    }

    /// Sign the exact body with the target HostKey seed.
    pub fn sign_new_host_key(&self, signer_seed: &[u8; 32]) -> Result<String, HostLifecycleError> {
        self.validate()?;
        ensure_seed_matches(
            "new_active_host.host_id",
            &self.new_active_host.host_id,
            signer_seed,
        )?;
        sign_body(RECOVERY_TRANSITION_V2_HOST_KEY_DOMAIN, self, signer_seed)
    }

    /// Sign the exact body with the target A1 Person authority seed.
    pub fn sign_new_person_authority(
        &self,
        signer_seed: &[u8; 32],
    ) -> Result<String, HostLifecycleError> {
        self.validate()?;
        ensure_seed_matches(
            "new_active_host.person_authority",
            &self.new_active_host.person_authority,
            signer_seed,
        )?;
        sign_body(
            RECOVERY_TRANSITION_V2_PERSON_AUTHORITY_DOMAIN,
            self,
            signer_seed,
        )
    }

    /// Sign the exact body with the target R1 recovery authority seed.
    pub fn sign_new_recovery_authority(
        &self,
        signer_seed: &[u8; 32],
    ) -> Result<String, HostLifecycleError> {
        self.validate()?;
        ensure_seed_matches(
            "new_recovery_authority",
            &self.new_recovery_authority,
            signer_seed,
        )?;
        sign_body(
            RECOVERY_TRANSITION_V2_RECOVERY_AUTHORITY_DOMAIN,
            self,
            signer_seed,
        )
    }

    /// Sign the exact body with the current R0 seed.
    ///
    /// The current R0 DID is not a field of the body; the caller must later verify with the
    /// current PersonControlState recovery authority.
    pub fn sign_old_recovery_authority(
        &self,
        signer_seed: &[u8; 32],
    ) -> Result<String, HostLifecycleError> {
        self.validate()?;
        sign_body(
            RECOVERY_TRANSITION_V2_OLD_RECOVERY_AUTHORITY_DOMAIN,
            self,
            signer_seed,
        )
    }
}

/// Signed Profile Host migration transition (`RecoveryTransition` v2 extension).
///
/// This is a separate wire type from the existing v1 [`person_control::RecoveryTransition`];
/// the v1 type and domains remain untouched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryTransitionV2 {
    /// Signed transition body.
    pub body: RecoveryTransitionV2Body,
    /// Complete target HIA v3.
    pub host_identity_anchor: HostIdentityAnchorV3,
    /// Complete target HostBootstrapAcceptance.
    pub host_bootstrap_acceptance: HostBootstrapAcceptance,
    /// Current-R0 signature over `body`.
    pub old_recovery_authority_signature: String,
    /// Target-H1 HostKey signature over `body`.
    pub new_host_key_acceptance_signature: String,
    /// Target-A1 proof of possession over `body`.
    pub new_person_authority_proof_of_possession: String,
    /// Target-R1 proof of possession over `body`.
    pub new_recovery_authority_proof_of_possession: String,
}

impl RecoveryTransitionV2 {
    fn validate_fields(&self) -> Result<(), HostLifecycleError> {
        self.body.validate()?;
        self.host_identity_anchor.validate()?;
        self.host_bootstrap_acceptance.validate()?;
        if self.host_identity_anchor.reservation_kind != ReservationKind::Migration
            || self.host_bootstrap_acceptance.reservation_kind != ReservationKind::Migration
        {
            return Err(invalid(
                "reservation_kind",
                "RecoveryTransition v2 requires a migration reservation",
            ));
        }
        let body = &self.body;
        let hia = &self.host_identity_anchor;
        let acceptance = &self.host_bootstrap_acceptance;
        if hia.reservation_id != body.reservation_id
            || hia.anchor_id != body.new_active_host.hia_id
            || hia.host_id != body.new_active_host.host_id
            || hia.host_key_binding_hash != body.new_active_host.host_key_binding_hash
        {
            return Err(invalid(
                "host_identity_anchor",
                "HIA fields do not match the transition target",
            ));
        }
        if acceptance.reservation_id != body.reservation_id
            || acceptance.reserved_hia_id != body.new_active_host.hia_id
            || acceptance.host_id != body.new_active_host.host_id
            || acceptance.host_key_binding_hash != body.new_active_host.host_key_binding_hash
            || acceptance.person_id != body.person_id
            || acceptance.person_authority != body.new_active_host.person_authority
            || acceptance.recovery_authority != body.new_recovery_authority
        {
            return Err(invalid(
                "host_bootstrap_acceptance",
                "acceptance fields do not match the transition target",
            ));
        }
        if body.host_identity_anchor_hash != hia.host_identity_anchor_hash()? {
            return Err(invalid(
                "host_identity_anchor_hash",
                "does not match the complete signed HIA v3",
            ));
        }
        if body.host_bootstrap_acceptance_hash != acceptance.host_bootstrap_acceptance_hash()? {
            return Err(invalid(
                "host_bootstrap_acceptance_hash",
                "does not match the supplied HostBootstrapAcceptance",
            ));
        }
        if hia.host_bootstrap_acceptance_hash != body.host_bootstrap_acceptance_hash {
            return Err(invalid(
                "host_bootstrap_acceptance_hash",
                "HIA and transition body disagree",
            ));
        }
        if acceptance.host_bootstrap_binding_hash
            != hia.host_bootstrap_binding.host_bootstrap_binding_hash()?
        {
            return Err(invalid(
                "host_bootstrap_binding_hash",
                "does not match the HIA's embedded binding",
            ));
        }
        Ok(())
    }

    /// Validate the body, HIA, acceptance, cross-hashes and signature encodings.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        self.validate_fields()?;
        validate_signature_hex(
            "old_recovery_authority_signature",
            &self.old_recovery_authority_signature,
        )?;
        validate_signature_hex(
            "new_host_key_acceptance_signature",
            &self.new_host_key_acceptance_signature,
        )?;
        validate_signature_hex(
            "new_person_authority_proof_of_possession",
            &self.new_person_authority_proof_of_possession,
        )?;
        validate_signature_hex(
            "new_recovery_authority_proof_of_possession",
            &self.new_recovery_authority_proof_of_possession,
        )
    }

    /// Validate shapes and the symmetric 300-second first-acceptance window.
    pub fn validate_at(&self, now: u64) -> Result<(), HostLifecycleError> {
        self.validate()?;
        if now.abs_diff(self.body.issued_at) > RECOVERY_TRANSITION_V2_MAX_CLOCK_SKEW_SECS {
            return Err(invalid(
                "issued_at",
                "is outside the symmetric 300-second freshness window",
            ));
        }
        Ok(())
    }

    /// Digest of the exact v2 transition body.
    pub fn transition_digest(&self) -> Result<String, HostLifecycleError> {
        self.body.validate()?;
        Ok(content_digest(
            RECOVERY_TRANSITION_V2_DIGEST_DOMAIN,
            &self.body,
        )?)
    }

    /// Build and sign the four-signature v2 transition from exact inputs.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        body: RecoveryTransitionV2Body,
        host_identity_anchor: HostIdentityAnchorV3,
        host_bootstrap_acceptance: HostBootstrapAcceptance,
        old_recovery_authority_seed: &[u8; 32],
        new_host_key_seed: &[u8; 32],
        new_person_authority_seed: &[u8; 32],
        new_recovery_authority_seed: &[u8; 32],
    ) -> Result<Self, HostLifecycleError> {
        let transition = Self {
            old_recovery_authority_signature: body
                .sign_old_recovery_authority(old_recovery_authority_seed)?,
            new_host_key_acceptance_signature: body.sign_new_host_key(new_host_key_seed)?,
            new_person_authority_proof_of_possession: body
                .sign_new_person_authority(new_person_authority_seed)?,
            new_recovery_authority_proof_of_possession: body
                .sign_new_recovery_authority(new_recovery_authority_seed)?,
            body,
            host_identity_anchor,
            host_bootstrap_acceptance,
        };
        transition.validate()?;
        Ok(transition)
    }

    /// Verify all four v2 role signatures, HIA Host proof and acceptance Host proof.
    ///
    /// This lower-level path does not authenticate the embedded HostBootstrapBinding against the
    /// pinned chain-owner attestation trust roots, so it is not a full verification path. Use
    /// [`Self::verify_with_trusted_roots`] when the caller has the pinned signer roots.
    pub fn verify_signatures(
        &self,
        current_recovery_authority: &str,
    ) -> Result<(), HostLifecycleError> {
        self.validate()?;
        validate_ed25519_did_key("current_recovery_authority", current_recovery_authority)?;
        let body = &self.body;
        if current_recovery_authority == body.new_active_host.person_authority
            || current_recovery_authority == body.new_recovery_authority
            || current_recovery_authority == body.new_active_host.host_id
        {
            return Err(invalid(
                "current_recovery_authority",
                "must be distinct from target A1, R1 and HostKey",
            ));
        }
        verify_object_signature_by_did(
            RECOVERY_TRANSITION_V2_OLD_RECOVERY_AUTHORITY_DOMAIN,
            body,
            current_recovery_authority,
            &self.old_recovery_authority_signature,
            "recovery_transition_v2_old_recovery_authority",
        )?;
        verify_object_signature_by_did(
            RECOVERY_TRANSITION_V2_HOST_KEY_DOMAIN,
            body,
            &body.new_active_host.host_id,
            &self.new_host_key_acceptance_signature,
            "recovery_transition_v2_host_key",
        )?;
        verify_object_signature_by_did(
            RECOVERY_TRANSITION_V2_PERSON_AUTHORITY_DOMAIN,
            body,
            &body.new_active_host.person_authority,
            &self.new_person_authority_proof_of_possession,
            "recovery_transition_v2_person_authority",
        )?;
        verify_object_signature_by_did(
            RECOVERY_TRANSITION_V2_RECOVERY_AUTHORITY_DOMAIN,
            body,
            &body.new_recovery_authority,
            &self.new_recovery_authority_proof_of_possession,
            "recovery_transition_v2_recovery_authority",
        )?;
        self.host_identity_anchor
            .verify_against_acceptance(&self.host_bootstrap_acceptance)
    }

    /// Verify every embedded signature, including the chain-owner bootstrap-binding signature.
    ///
    /// `current_recovery_authority` is the current PCS R0; `trusted_signers` is the pinned set of
    /// chain-owner attestation signer DIDs. Registry occupancy and state-transition checks remain
    /// the caller's responsibility.
    pub fn verify_with_trusted_roots(
        &self,
        current_recovery_authority: &str,
        trusted_signers: &[String],
    ) -> Result<(), HostLifecycleError> {
        self.verify_signatures(current_recovery_authority)?;
        self.host_identity_anchor
            .verify_bootstrap_binding_signature(trusted_signers)
    }

    /// Verify v2 signatures and exact references against the current PersonControlState.
    ///
    /// This checks PersonID, epoch, previous state digest, distinct source/target keys and the
    /// current R0 signer. It does not perform HostClaim/HIA occupancy or registry checks and does
    /// not compute the next PCS state. Like [`Self::verify_signatures`], this lower-level path
    /// does not authenticate the embedded chain-owner bootstrap binding; use
    /// [`Self::verify_for_state_with_trusted_roots`] for the full signature verification.
    pub fn verify_for_state(&self, current: &PersonControlState) -> Result<(), HostLifecycleError> {
        self.validate()?;
        current.validate()?;
        let body = &self.body;
        if body.person_id != current.person_id {
            return Err(invalid(
                "person_id",
                "does not match the current PersonControlState",
            ));
        }
        if body.previous_epoch != current.epoch {
            return Err(invalid(
                "previous_epoch",
                "does not match the current epoch",
            ));
        }
        if body.previous_state_digest != current.state_digest {
            return Err(invalid(
                "previous_state_digest",
                "does not match the current state digest",
            ));
        }
        if body.new_active_host.host_id == current.active_host.host_id
            || body.new_active_host.host_key_binding_hash
                == current.active_host.host_key_binding_hash
            || body.new_active_host.hia_id == current.active_host.hia_id
        {
            return Err(invalid(
                "new_active_host",
                "target Host, HIA and HostKeyBinding must differ from the current values",
            ));
        }
        if body.new_active_host.host_id == current.active_host.person_authority
            || body.new_active_host.host_id == current.recovery_authority
        {
            return Err(invalid(
                "new_active_host.host_id",
                "target HostKey must differ from the current A0 and R0",
            ));
        }
        if body.new_active_host.person_authority == current.active_host.person_authority
            || body.new_active_host.person_authority == current.recovery_authority
            || body.new_active_host.person_authority == current.active_host.host_id
        {
            return Err(invalid(
                "new_active_host.person_authority",
                "target A1 must differ from the current A0, R0 and HostKey",
            ));
        }
        if body.new_recovery_authority == current.recovery_authority
            || body.new_recovery_authority == current.active_host.person_authority
            || body.new_recovery_authority == current.active_host.host_id
        {
            return Err(invalid(
                "new_recovery_authority",
                "target R1 must differ from the current R0, A0 and HostKey",
            ));
        }
        self.verify_signatures(&current.recovery_authority)
    }

    /// Verify all embedded signatures and exact references against the current state.
    ///
    /// This is [`Self::verify_for_state`] plus authentication of the embedded HostBootstrapBinding
    /// against the pinned chain-owner attestation trust roots.
    pub fn verify_for_state_with_trusted_roots(
        &self,
        current: &PersonControlState,
        trusted_signers: &[String],
    ) -> Result<(), HostLifecycleError> {
        self.verify_for_state(current)?;
        self.host_identity_anchor
            .verify_bootstrap_binding_signature(trusted_signers)
    }
}

/// Current-R0-signed cancellation of a Reserved HostReservation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostReservationCancel {
    /// Exactly [`HOST_RESERVATION_CANCEL_PROFILE`].
    pub profile: String,
    /// Reservation identifier.
    pub reservation_id: String,
    /// Deterministic reserved HIA ID.
    pub reserved_hia_id: String,
    /// Reservation kind.
    pub reservation_kind: ReservationKind,
    /// Target HostID.
    pub host_id: String,
    /// Target HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// PersonID.
    pub person_id: String,
    /// Previous PCS epoch (migration only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub previous_epoch: Option<u64>,
    /// Previous PCS state digest (migration only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub previous_state_digest: Option<String>,
    /// Cancellation nonce, 64 lowercase hex.
    pub nonce: String,
    /// Cancellation issue time in Unix seconds.
    pub issued_at: u64,
    /// Current-R0 signature over the object without `signature`.
    pub signature: String,
}

impl HostReservationCancel {
    fn validate_fields(&self) -> Result<(), HostLifecycleError> {
        validate_profile("profile", &self.profile, HOST_RESERVATION_CANCEL_PROFILE)?;
        validate_reservation_id("reservation_id", &self.reservation_id)?;
        validate_hia_id("reserved_hia_id", &self.reserved_hia_id)?;
        validate_ed25519_did_key("host_id", &self.host_id)?;
        validate_digest("host_key_binding_hash", &self.host_key_binding_hash)?;
        validate_person_id("person_id", &self.person_id)?;
        validate_nonce64("nonce", &self.nonce)?;
        match self.reservation_kind {
            ReservationKind::Enrollment => {
                if self.previous_epoch.is_some() || self.previous_state_digest.is_some() {
                    return Err(invalid(
                        "previous_epoch",
                        "must be absent for an enrollment cancellation",
                    ));
                }
            }
            ReservationKind::Migration => {
                let Some(epoch) = self.previous_epoch else {
                    return Err(invalid(
                        "previous_epoch",
                        "is required for a migration cancellation",
                    ));
                };
                if epoch == 0 {
                    return Err(invalid("previous_epoch", "must be at least 1"));
                }
                let Some(digest) = self.previous_state_digest.as_deref() else {
                    return Err(invalid(
                        "previous_state_digest",
                        "is required for a migration cancellation",
                    ));
                };
                validate_digest("previous_state_digest", digest)?;
            }
        }
        Ok(())
    }

    /// Validate shapes and the signature encoding.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        self.validate_fields()?;
        validate_signature_hex("signature", &self.signature)
    }

    /// Validate shapes and the symmetric 300-second first-acceptance window.
    pub fn validate_at(&self, now: u64) -> Result<(), HostLifecycleError> {
        self.validate()?;
        if now.abs_diff(self.issued_at) > HOST_RESERVATION_CANCEL_MAX_CLOCK_SKEW_SECS {
            return Err(invalid(
                "issued_at",
                "is outside the symmetric 300-second freshness window",
            ));
        }
        Ok(())
    }

    /// Exact bytes signed by the current recovery authority.
    pub fn signing_input(&self) -> Result<Vec<u8>, HostLifecycleError> {
        self.validate_fields()?;
        unsigned_signing_input(HOST_RESERVATION_CANCEL_SIGNING_DOMAIN, self, "signature")
    }

    /// Sign the cancellation with the current R0 seed.
    pub fn sign(mut self, recovery_authority_seed: &[u8; 32]) -> Result<Self, HostLifecycleError> {
        self.signature.clear();
        self.validate_fields()?;
        self.signature = sign_unsigned(
            HOST_RESERVATION_CANCEL_SIGNING_DOMAIN,
            &self,
            "signature",
            recovery_authority_seed,
        )?;
        self.validate()?;
        Ok(self)
    }

    /// Verify the single current-R0 signature.
    pub fn verify_signature(
        &self,
        current_recovery_authority: &str,
    ) -> Result<(), HostLifecycleError> {
        self.validate()?;
        verify_unsigned_signature(
            HOST_RESERVATION_CANCEL_SIGNING_DOMAIN,
            self,
            "signature",
            current_recovery_authority,
            &self.signature,
            "host_reservation_cancel",
        )
    }

    /// Cross-check the cancel fields against the exact reservation body.
    pub fn validate_for_reservation_body(
        &self,
        body: &HostReservationBody,
    ) -> Result<(), HostLifecycleError> {
        self.validate()?;
        body.validate()?;
        if self.reservation_id != body.reservation_id()?
            || self.reserved_hia_id != body.reserved_hia_id()?
            || self.reservation_kind != body.kind
            || self.host_id != body.host_id
            || self.host_key_binding_hash != body.host_key_binding_hash
            || self.person_id != body.person_id
            || self.previous_epoch != body.previous_epoch
            || self.previous_state_digest != body.previous_state_digest
        {
            return Err(invalid(
                "cancel_reservation",
                "fields do not match the stored reservation",
            ));
        }
        Ok(())
    }

    /// Digest of the complete signed cancellation.
    pub fn cancel_reservation_digest(&self) -> Result<String, HostLifecycleError> {
        self.validate()?;
        Ok(content_digest(HOST_RESERVATION_CANCEL_DIGEST_DOMAIN, self)?)
    }
}

/// Profile Host backup-head anchor body signed by the current HostKey (`02` §5.4.1).
///
/// This is the existing generic `BackupHeadAnchor` wire shape with the Profile Host nonce rule
/// tightened to exactly 64 lowercase hex characters and a non-zero `issued_at`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileHostBackupHeadAnchorBody {
    /// PersonID.
    pub person_id: String,
    /// Existing 43-character unpadded base64url collection handle.
    pub backup_set_id: String,
    /// Catalog revision, at least 1.
    pub revision: u64,
    /// `blake2b:` digest of the exact published catalog.
    pub digest: String,
    /// Operation nonce, exactly 64 lowercase hex characters.
    pub nonce: String,
    /// Request issue time (non-zero Unix seconds).
    pub issued_at: u64,
}

impl ProfileHostBackupHeadAnchorBody {
    /// Validate the Profile Host field shapes.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        validate_person_id("person_id", &self.person_id)?;
        validate_backup_set_id(&self.backup_set_id)?;
        if self.revision == 0 {
            return Err(invalid("revision", "must be at least 1"));
        }
        validate_digest("digest", &self.digest)?;
        validate_nonce64("nonce", &self.nonce)?;
        if self.issued_at == 0 {
            return Err(invalid("issued_at", "must be non-zero"));
        }
        Ok(())
    }

    /// Exact canonical bytes signed by the current HostKey.
    ///
    /// The signing domain is the existing `aimail.person-control.backup-head-anchor` domain;
    /// only the Profile Host nonce and timestamp rules are tightened.
    pub fn signing_input(&self) -> Result<Vec<u8>, HostLifecycleError> {
        self.validate()?;
        body_signing_input(person_control::BACKUP_HEAD_ANCHOR_DOMAIN, self)
    }
}

/// Profile Host backup-head anchor request (existing wire shape, Profile Host validation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileHostBackupHeadAnchor {
    /// Closed request body.
    pub body: ProfileHostBackupHeadAnchorBody,
    /// Current HostKey signature over `body`, 128 lowercase hex.
    pub host_signature: String,
}

impl ProfileHostBackupHeadAnchor {
    /// Validate shapes and the lowercase signature encoding.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        self.body.validate()?;
        validate_signature_hex("host_signature", &self.host_signature)
    }

    /// Sign a Profile Host backup-head anchor with the current HostKey seed.
    pub fn sign(
        body: ProfileHostBackupHeadAnchorBody,
        host_key_seed: &[u8; 32],
    ) -> Result<Self, HostLifecycleError> {
        body.validate()?;
        let anchor = Self {
            host_signature: sign_body(
                person_control::BACKUP_HEAD_ANCHOR_DOMAIN,
                &body,
                host_key_seed,
            )?,
            body,
        };
        anchor.validate()?;
        Ok(anchor)
    }

    /// Verify the HostKey signature against the current HostID.
    pub fn verify_host_signature(&self, current_host_id: &str) -> Result<(), HostLifecycleError> {
        self.validate()?;
        verify_object_signature_by_did(
            person_control::BACKUP_HEAD_ANCHOR_DOMAIN,
            &self.body,
            current_host_id,
            &self.host_signature,
            "profile_host_backup_head_anchor",
        )
    }

    /// Verify PersonID and the HostKey signature against one PersonControlState's current Host.
    pub fn verify_for_state(&self, current: &PersonControlState) -> Result<(), HostLifecycleError> {
        self.validate()?;
        current.validate()?;
        if self.body.person_id != current.person_id {
            return Err(invalid(
                "person_id",
                "does not match the current PersonControlState",
            ));
        }
        self.verify_host_signature(&current.active_host.host_id)
    }

    /// Check the symmetric 300-second first-presentation freshness window.
    ///
    /// Use this for a first presentation that would change the PCS head. An idempotent request
    /// whose collection, revision and digest already equal the current PCS head, and an exact
    /// stored replay, do not require this age check; use
    /// [`Self::validate_at_for_state`] for the same-head exception.
    pub fn validate_at(&self, now: u64) -> Result<(), HostLifecycleError> {
        self.validate()?;
        if now.abs_diff(self.body.issued_at) > HOST_PROOF_MAX_CLOCK_SKEW_SECS {
            return Err(invalid(
                "issued_at",
                "is outside the symmetric 300-second freshness window",
            ));
        }
        Ok(())
    }

    /// Apply the Profile Host first-presentation freshness rule against one current PCS.
    ///
    /// A request whose collection, revision and digest already equal the current PCS head is
    /// treated as an idempotent same-head request and does not require the 300-second window.
    /// Every other shape (including a new collection) requires it. This helper checks freshness
    /// only; revision rollback/conflict, nonce consumption and high-water rules remain
    /// chain-owner route logic.
    pub fn validate_at_for_state(
        &self,
        now: u64,
        current: &PersonControlState,
    ) -> Result<(), HostLifecycleError> {
        self.validate()?;
        current.validate()?;
        if self.body.person_id != current.person_id {
            return Err(invalid(
                "person_id",
                "does not match the current PersonControlState",
            ));
        }
        let same_head = current.active_backup_set_id.as_deref()
            == Some(self.body.backup_set_id.as_str())
            && current.backup_head.as_ref().is_some_and(|head| {
                head.revision == self.body.revision && head.digest == self.body.digest
            });
        if same_head {
            return Ok(());
        }
        if now.abs_diff(self.body.issued_at) > HOST_PROOF_MAX_CLOCK_SKEW_SECS {
            return Err(invalid(
                "issued_at",
                "is outside the symmetric 300-second freshness window",
            ));
        }
        Ok(())
    }
}

/// Chain-owner HostClaim record (`host.lifecycle-status/v1`, distinct closed shape from
/// [`HostLifecycleStatus`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostClaim {
    /// Exactly [`HOST_LIFECYCLE_STATUS_PROFILE`].
    pub profile: String,
    /// HostID primary key.
    pub host_id: String,
    /// Immutable HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// Immutable PersonID.
    pub person_id: String,
    /// Reservation kind.
    pub reservation_kind: ReservationKind,
    /// Provider ID (enrollment only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub provider_id: Option<String>,
    /// Provider authorization digest (enrollment only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub provider_authorization_digest: Option<String>,
    /// Issuing Person authority A0/A1.
    pub person_authority: String,
    /// Issuing recovery authority R0/R1.
    pub recovery_authority: String,
    /// Deterministic reserved HIA ID.
    pub hia_id: String,
    /// Reservation identifier.
    pub reservation_id: String,
    /// Lifecycle state.
    pub state: HostClaimState,
    /// Reservation creation time.
    pub reserved_at: u64,
    /// Activation time (present for Active, and for a Retired claim that was Active).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub activated_at: Option<u64>,
    /// Retirement time (retired only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub retired_at: Option<u64>,
    /// Retirement reason (retired only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub retirement_reason: Option<HostRetirementReason>,
    /// Deterministic retirement ID (retired only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub retirement_id: Option<String>,
}

impl HostClaim {
    /// Validate closed fields, immutable identity shapes and state-dependent presence rules.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        validate_profile("profile", &self.profile, HOST_LIFECYCLE_STATUS_PROFILE)?;
        validate_ed25519_did_key("host_id", &self.host_id)?;
        validate_digest("host_key_binding_hash", &self.host_key_binding_hash)?;
        validate_person_id("person_id", &self.person_id)?;
        validate_ed25519_did_key("person_authority", &self.person_authority)?;
        validate_ed25519_did_key("recovery_authority", &self.recovery_authority)?;
        validate_hia_id("hia_id", &self.hia_id)?;
        validate_reservation_id("reservation_id", &self.reservation_id)?;
        let mut keys = BTreeSet::new();
        for key in [
            &self.host_id,
            &self.person_authority,
            &self.recovery_authority,
        ] {
            if !keys.insert(key.as_str()) {
                return Err(invalid(
                    "host_claim",
                    "HostKey, person authority and recovery authority must be distinct",
                ));
            }
        }
        match self.reservation_kind {
            ReservationKind::Enrollment => {
                let Some(provider_id) = self.provider_id.as_deref() else {
                    return Err(invalid("provider_id", "is required for enrollment"));
                };
                validate_provider_id("provider_id", provider_id)?;
                let Some(digest) = self.provider_authorization_digest.as_deref() else {
                    return Err(invalid(
                        "provider_authorization_digest",
                        "is required for enrollment",
                    ));
                };
                validate_digest("provider_authorization_digest", digest)?;
            }
            ReservationKind::Migration => {
                if self.provider_id.is_some() || self.provider_authorization_digest.is_some() {
                    return Err(invalid(
                        "provider_id",
                        "Provider fields must be absent for a migration claim",
                    ));
                }
            }
        }
        match self.state {
            HostClaimState::Reserved => {
                if self.activated_at.is_some() {
                    return Err(invalid(
                        "activated_at",
                        "must be absent while the HostClaim is reserved",
                    ));
                }
                if self.retired_at.is_some()
                    || self.retirement_reason.is_some()
                    || self.retirement_id.is_some()
                {
                    return Err(invalid(
                        "retirement",
                        "retirement fields must be absent while reserved",
                    ));
                }
            }
            HostClaimState::Active => {
                if self.activated_at.is_none() {
                    return Err(invalid("activated_at", "is required while active"));
                }
                if self.retired_at.is_some()
                    || self.retirement_reason.is_some()
                    || self.retirement_id.is_some()
                {
                    return Err(invalid(
                        "retirement",
                        "retirement fields must be absent while active",
                    ));
                }
            }
            HostClaimState::Retired => {
                let Some(retired_at) = self.retired_at else {
                    return Err(invalid("retired_at", "is required for a retired claim"));
                };
                let _ = retired_at;
                let Some(reason) = self.retirement_reason else {
                    return Err(invalid(
                        "retirement_reason",
                        "is required for a retired claim",
                    ));
                };
                let Some(retirement_id) = self.retirement_id.as_deref() else {
                    return Err(invalid("retirement_id", "is required for a retired claim"));
                };
                validate_digest("retirement_id", retirement_id)?;
                match reason {
                    HostRetirementReason::ProfileAbandoned => {
                        if self.reservation_kind != ReservationKind::Enrollment {
                            return Err(invalid(
                                "retirement_reason",
                                "profile_abandoned requires an enrollment reservation kind",
                            ));
                        }
                        if self.activated_at.is_some() {
                            return Err(invalid(
                                "activated_at",
                                "must be absent for a HostClaim retired before activation",
                            ));
                        }
                    }
                    HostRetirementReason::CancelledReservation => {
                        if self.reservation_kind != ReservationKind::Migration {
                            return Err(invalid(
                                "retirement_reason",
                                "cancelled_reservation requires a migration reservation kind",
                            ));
                        }
                        if self.activated_at.is_some() {
                            return Err(invalid(
                                "activated_at",
                                "must be absent for a HostClaim retired before activation",
                            ));
                        }
                    }
                    HostRetirementReason::Migration => {
                        if self.activated_at.is_none() {
                            return Err(invalid(
                                "activated_at",
                                "is required for a HostClaim retired by migration",
                            ));
                        }
                    }
                    HostRetirementReason::PersonDeletion => {}
                }
            }
        }
        if let Some(retirement_id) = self.retirement_id.as_deref() {
            validate_digest("retirement_id", retirement_id)?;
        }
        Ok(())
    }
}

/// Host-only lifecycle currentness payload (`02` §1.2); wrapped in a fresh [`HostProof`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLifecycleStatus {
    /// Exactly [`HOST_LIFECYCLE_STATUS_PROFILE`].
    pub profile: String,
    /// HostID.
    pub host_id: String,
    /// Immutable HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// Deterministic HIA ID.
    pub hia_id: String,
    /// HostClaim state.
    pub host_claim_state: HostClaimState,
    /// HIA state, present iff an HIA anchor has ever been activated for this claim.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub hia_state: Option<HiaState>,
    /// Deterministic retirement ID, present iff the claim is retired.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub retirement_id: Option<String>,
    /// Chain-owner state version.
    pub state_version: u64,
    /// Chain-owner audit id of the exposed state.
    pub audit_id: u64,
}

impl HostLifecycleStatus {
    /// Validate closed fields and the claim/HIA/retirement consistency rules of `02` §1.2.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        validate_profile("profile", &self.profile, HOST_LIFECYCLE_STATUS_PROFILE)?;
        validate_ed25519_did_key("host_id", &self.host_id)?;
        validate_digest("host_key_binding_hash", &self.host_key_binding_hash)?;
        validate_hia_id("hia_id", &self.hia_id)?;
        match self.host_claim_state {
            HostClaimState::Reserved => {
                if self.hia_state.is_some() {
                    return Err(invalid(
                        "hia_state",
                        "must be absent while the HostClaim is reserved",
                    ));
                }
                if self.retirement_id.is_some() {
                    return Err(invalid(
                        "retirement_id",
                        "must be absent while the HostClaim is reserved",
                    ));
                }
            }
            HostClaimState::Active => {
                match self.hia_state {
                    Some(HiaState::Active | HiaState::Revoked | HiaState::Expired) => {}
                    Some(HiaState::Retired) => {
                        return Err(invalid(
                            "hia_state",
                            "retired HIA cannot coexist with an active HostClaim",
                        ));
                    }
                    None => {
                        return Err(invalid(
                            "hia_state",
                            "is required while the HostClaim is active",
                        ));
                    }
                }
                if self.retirement_id.is_some() {
                    return Err(invalid(
                        "retirement_id",
                        "must be absent while the HostClaim is active",
                    ));
                }
            }
            HostClaimState::Retired => {
                let Some(retirement_id) = self.retirement_id.as_deref() else {
                    return Err(invalid(
                        "retirement_id",
                        "is required for a retired HostClaim",
                    ));
                };
                validate_digest("retirement_id", retirement_id)?;
                if matches!(self.hia_state, Some(HiaState::Active)) {
                    return Err(invalid(
                        "hia_state",
                        "active HIA cannot coexist with a retired HostClaim",
                    ));
                }
            }
        }
        if self.hia_state.is_some() && self.host_claim_state == HostClaimState::Reserved {
            return Err(invalid(
                "hia_state",
                "must be absent while the HostClaim is reserved",
            ));
        }
        Ok(())
    }

    /// Parse and verify a fresh lifecycle-status read proof.
    pub fn verify_proof(
        proof: &HostProof,
        trusted_signers: &[String],
        expected_nonce: &str,
        now: u64,
    ) -> Result<Self, HostLifecycleError> {
        proof.verify_fresh(
            HOST_LIFECYCLE_STATUS_PROOF_DOMAIN,
            expected_nonce,
            trusted_signers,
            now,
        )?;
        let status: Self = proof.decode_payload()?;
        status.validate()?;
        Ok(status)
    }
}

/// Person-aware currentness bundle payload (`02` §3); wrapped in a fresh [`HostProof`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostCurrentnessBundle {
    /// Exactly [`PERSON_HOST_CURRENTNESS_PROFILE`].
    pub profile: String,
    /// PersonID.
    pub person_id: String,
    /// Chain-owner state version shared by every embedded object.
    pub state_version: u64,
    /// Chain-owner audit id shared by every embedded object.
    pub audit_id: u64,
    /// Complete existing PersonControlState.
    pub person_control_state: PersonControlState,
    /// Complete HostClaim.
    pub host_claim: HostClaim,
    /// Complete signed HIA v3.
    pub host_identity_anchor: HostIdentityAnchorV3,
    /// Complete HostBootstrapAcceptance evidence.
    pub host_bootstrap_acceptance: HostBootstrapAcceptance,
    /// HostLifecycleStatus payload embedded without its own proof.
    pub host_lifecycle: HostLifecycleStatus,
}

impl HostCurrentnessBundle {
    /// Validate the closed shape, same-version rule and all Person/Host/authority cross-checks.
    ///
    /// This is the strict currentness path: the HostLifecycleStatus HIA state must be `active`.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        self.validate_with_policy(false)
    }

    /// Validate a committed-but-unusable lifecycle bundle (`02` §3.3 terminal-HIA fallback).
    ///
    /// This accepts an Active HostClaim and matching PCS with HIA state `active`, `revoked` or
    /// `expired`. A `revoked`/`expired` bundle is lifecycle-only evidence and is never currentness;
    /// it must not authorize credentials, Service relationships or Profile operations. A retired
    /// HIA with an Active HostClaim remains invalid.
    pub fn validate_lifecycle(&self) -> Result<(), HostLifecycleError> {
        self.validate_with_policy(true)
    }

    fn validate_with_policy(&self, allow_terminal_hia: bool) -> Result<(), HostLifecycleError> {
        validate_profile("profile", &self.profile, PERSON_HOST_CURRENTNESS_PROFILE)?;
        validate_person_id("person_id", &self.person_id)?;
        self.person_control_state.validate()?;
        self.host_claim.validate()?;
        self.host_identity_anchor.validate()?;
        self.host_bootstrap_acceptance.validate()?;
        self.host_lifecycle.validate()?;

        if self.person_id != self.person_control_state.person_id
            || self.person_id != self.host_claim.person_id
            || self.person_id != self.host_bootstrap_acceptance.person_id
        {
            return Err(invalid(
                "person_id",
                "must equal the PCS, HostClaim and acceptance PersonIDs",
            ));
        }
        if self.host_claim.state != HostClaimState::Active
            || self.host_lifecycle.host_claim_state != HostClaimState::Active
            || self.host_lifecycle.retirement_id.is_some()
        {
            return Err(invalid(
                "host_lifecycle",
                "an active HostCurrentnessBundle requires an Active HostClaim",
            ));
        }
        let hia_state_allowed = match self.host_lifecycle.hia_state {
            Some(HiaState::Active) => true,
            Some(HiaState::Revoked | HiaState::Expired) => allow_terminal_hia,
            Some(HiaState::Retired) | None => false,
        };
        if !hia_state_allowed {
            return Err(invalid(
                "host_lifecycle.hia_state",
                if allow_terminal_hia {
                    "must be active, revoked or expired for a lifecycle bundle"
                } else {
                    "must be active for a currentness bundle"
                },
            ));
        }
        if self.state_version != self.host_lifecycle.state_version
            || self.audit_id != self.host_lifecycle.audit_id
        {
            return Err(invalid(
                "state_version",
                "bundle and lifecycle state_version/audit_id must be identical",
            ));
        }
        let pcs_host = &self.person_control_state.active_host;
        let claim = &self.host_claim;
        let hia = &self.host_identity_anchor;
        let acceptance = &self.host_bootstrap_acceptance;
        let lifecycle = &self.host_lifecycle;
        if pcs_host.host_id != claim.host_id
            || pcs_host.host_id != hia.host_id
            || pcs_host.host_id != acceptance.host_id
            || pcs_host.host_id != lifecycle.host_id
        {
            return Err(invalid(
                "host_id",
                "PCS, HostClaim, HIA and lifecycle disagree",
            ));
        }
        let hkb_hash = &pcs_host.host_key_binding_hash;
        if hkb_hash != &claim.host_key_binding_hash
            || hkb_hash != &hia.host_key_binding_hash
            || hkb_hash != &acceptance.host_key_binding_hash
            || hkb_hash != &lifecycle.host_key_binding_hash
        {
            return Err(invalid(
                "host_key_binding_hash",
                "PCS, HostClaim, HIA and lifecycle disagree",
            ));
        }
        if pcs_host.hia_id != claim.hia_id
            || pcs_host.hia_id != hia.anchor_id
            || pcs_host.hia_id != acceptance.reserved_hia_id
            || pcs_host.hia_id != lifecycle.hia_id
        {
            return Err(invalid(
                "hia_id",
                "PCS, HostClaim, HIA and lifecycle disagree",
            ));
        }
        if pcs_host.person_authority != claim.person_authority
            || pcs_host.person_authority != acceptance.person_authority
        {
            return Err(invalid(
                "person_authority",
                "PCS, HostClaim and acceptance disagree",
            ));
        }
        if self.person_control_state.recovery_authority != claim.recovery_authority
            || self.person_control_state.recovery_authority != acceptance.recovery_authority
        {
            return Err(invalid(
                "recovery_authority",
                "PCS, HostClaim and acceptance disagree",
            ));
        }
        if claim.reservation_id != hia.reservation_id
            || claim.reservation_id != acceptance.reservation_id
            || claim.reservation_kind != hia.reservation_kind
            || claim.reservation_kind != acceptance.reservation_kind
        {
            return Err(invalid(
                "reservation_id",
                "HostClaim, HIA and acceptance disagree",
            ));
        }
        if claim.reserved_at != hia.host_bootstrap_binding.issued_at {
            return Err(invalid(
                "reserved_at",
                "HostClaim.reserved_at must equal the binding issued_at",
            ));
        }
        if acceptance.host_bootstrap_binding_hash
            != hia.host_bootstrap_binding.host_bootstrap_binding_hash()?
        {
            return Err(invalid(
                "host_bootstrap_binding_hash",
                "does not equal the embedded binding hash",
            ));
        }
        if hia.host_bootstrap_acceptance_hash != acceptance.host_bootstrap_acceptance_hash()? {
            return Err(invalid(
                "host_bootstrap_acceptance_hash",
                "does not equal the supplied acceptance hash",
            ));
        }
        Ok(())
    }

    /// Verify all signatures embedded in a bundle proof (Host proofs, binding proof and PCS).
    pub fn verify_embedded_signatures(
        &self,
        trusted_signers: &[String],
    ) -> Result<(), HostLifecycleError> {
        self.verify_embedded_signatures_with_policy(trusted_signers, false)
    }

    /// Verify all embedded signatures for a lifecycle-only bundle (HIA active/revoked/expired).
    pub fn verify_lifecycle_embedded_signatures(
        &self,
        trusted_signers: &[String],
    ) -> Result<(), HostLifecycleError> {
        self.verify_embedded_signatures_with_policy(trusted_signers, true)
    }

    fn verify_embedded_signatures_with_policy(
        &self,
        trusted_signers: &[String],
        allow_terminal_hia: bool,
    ) -> Result<(), HostLifecycleError> {
        self.validate_with_policy(allow_terminal_hia)?;
        self.host_identity_anchor.verify_host_signature()?;
        self.host_bootstrap_acceptance.verify_host_signature()?;
        self.host_identity_anchor
            .host_bootstrap_binding
            .verify_signature(trusted_signers)?;
        self.host_identity_anchor
            .verify_against_acceptance(&self.host_bootstrap_acceptance)
    }

    /// Parse, verify (freshness, chain-owner proof, embedded signatures) and return the bundle.
    pub fn verify_proof(
        proof: &HostProof,
        trusted_signers: &[String],
        expected_nonce: &str,
        now: u64,
    ) -> Result<Self, HostLifecycleError> {
        proof.verify_fresh(
            PERSON_HOST_CURRENTNESS_PROOF_DOMAIN,
            expected_nonce,
            trusted_signers,
            now,
        )?;
        let bundle: Self = proof.decode_payload()?;
        bundle.validate()?;
        bundle.verify_embedded_signatures(trusted_signers)?;
        Ok(bundle)
    }

    /// Parse and verify a fresh lifecycle-only bundle with HIA active, revoked or expired.
    ///
    /// The returned bundle is committed-but-unusable when the HIA state is `revoked`/`expired`;
    /// callers must not use it as currentness for credentials, Services or Profile operations.
    pub fn verify_lifecycle_proof(
        proof: &HostProof,
        trusted_signers: &[String],
        expected_nonce: &str,
        now: u64,
    ) -> Result<Self, HostLifecycleError> {
        proof.verify_fresh(
            PERSON_HOST_CURRENTNESS_PROOF_DOMAIN,
            expected_nonce,
            trusted_signers,
            now,
        )?;
        let bundle: Self = proof.decode_payload()?;
        bundle.validate_lifecycle()?;
        bundle.verify_lifecycle_embedded_signatures(trusted_signers)?;
        Ok(bundle)
    }
}

/// Claim state immediately before retirement, used as retirement-ID input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RetirementClaimState {
    /// The HostClaim was reserved.
    Reserved,
    /// The HostClaim was active.
    Active,
}

/// Deterministic retirement ID preimage (`02` §2.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetirementIdInput {
    /// HostID.
    pub host_id: String,
    /// HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// Reserved HIA ID.
    pub hia_id: String,
    /// PersonID.
    pub person_id: String,
    /// Reservation identifier.
    pub reservation_id: String,
    /// Reservation kind.
    pub reservation_kind: ReservationKind,
    /// Claim state immediately before retirement.
    pub previous_claim_state: RetirementClaimState,
    /// Retirement reason.
    pub retirement_reason: HostRetirementReason,
    /// Trigger operation nonce (64 lowercase hex, except PersonDeletion's 32 lowercase hex).
    pub trigger_nonce: String,
}

impl RetirementIdInput {
    /// Validate field shapes and trigger-nonce encoding.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        validate_ed25519_did_key("host_id", &self.host_id)?;
        validate_digest("host_key_binding_hash", &self.host_key_binding_hash)?;
        validate_hia_id("hia_id", &self.hia_id)?;
        validate_person_id("person_id", &self.person_id)?;
        validate_reservation_id("reservation_id", &self.reservation_id)?;
        if self.retirement_reason == HostRetirementReason::PersonDeletion {
            validate_lower_hex(
                "trigger_nonce",
                &self.trigger_nonce,
                32,
                "must be 32 lowercase hex characters for Person deletion",
            )?;
        } else {
            validate_nonce64("trigger_nonce", &self.trigger_nonce)?;
        }
        match (self.retirement_reason, self.previous_claim_state) {
            (HostRetirementReason::ProfileAbandoned, RetirementClaimState::Reserved) => {
                if self.reservation_kind != ReservationKind::Enrollment {
                    return Err(invalid(
                        "reservation_kind",
                        "profile_abandoned requires an enrollment reservation kind",
                    ));
                }
            }
            (HostRetirementReason::CancelledReservation, RetirementClaimState::Reserved) => {
                if self.reservation_kind != ReservationKind::Migration {
                    return Err(invalid(
                        "reservation_kind",
                        "cancelled_reservation requires a migration reservation kind",
                    ));
                }
            }
            (HostRetirementReason::Migration, RetirementClaimState::Active) => {}
            (HostRetirementReason::PersonDeletion, _) => {}
            _ => {
                return Err(invalid(
                    "previous_claim_state",
                    "does not match the retirement_reason (ProfileAbandoned/CancelledReservation require Reserved; Migration requires Active)",
                ));
            }
        }
        Ok(())
    }

    /// Deterministic `blake2b:<64 lowercase hex>` retirement ID.
    pub fn retirement_id(&self) -> Result<String, HostLifecycleError> {
        self.validate()?;
        Ok(content_digest(HOST_RETIREMENT_ID_DOMAIN, self)?)
    }
}

/// Chain-owner-signed HostRetirementAttestation leaf (`02` §2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRetirementAttestation {
    /// Exactly [`HOST_RETIREMENT_ATTESTATION_PROFILE`].
    pub profile: String,
    /// HostID of the retired formerly-Active Host.
    pub host_id: String,
    /// HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// Previously active HIA ID.
    pub hia_id: String,
    /// Retirement transaction time in unsigned Unix seconds.
    pub retired_at: u64,
    /// Deterministic retirement ID.
    pub retirement_id: String,
    /// Retirement transaction state version.
    pub state_version: u64,
    /// Retirement transaction audit id.
    pub audit_id: u64,
    /// Pinned chain-owner attestation signer.
    pub signer: String,
    /// Chain-owner signature over the object without `signature`.
    pub signature: String,
}

impl HostRetirementAttestation {
    fn validate_fields(&self) -> Result<(), HostLifecycleError> {
        validate_profile(
            "profile",
            &self.profile,
            HOST_RETIREMENT_ATTESTATION_PROFILE,
        )?;
        validate_ed25519_did_key("host_id", &self.host_id)?;
        validate_digest("host_key_binding_hash", &self.host_key_binding_hash)?;
        validate_hia_id("hia_id", &self.hia_id)?;
        if self.retired_at == 0 {
            return Err(invalid("retired_at", "must be non-zero"));
        }
        validate_digest("retirement_id", &self.retirement_id)?;
        validate_ed25519_did_key("signer", &self.signer)?;
        Ok(())
    }

    /// Validate shapes and the signature encoding.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        self.validate_fields()?;
        validate_signature_hex("signature", &self.signature)
    }

    /// Exact bytes signed by the chain-owner attestation signer.
    pub fn signing_input(&self) -> Result<Vec<u8>, HostLifecycleError> {
        self.validate_fields()?;
        unsigned_signing_input(
            HOST_RETIREMENT_ATTESTATION_SIGNING_DOMAIN,
            self,
            "signature",
        )
    }

    /// Set `signer` from the seed and sign the leaf.
    pub fn sign(mut self, signer_seed: &[u8; 32]) -> Result<Self, HostLifecycleError> {
        self.signer = crate::host::host_id_from_key_seed(signer_seed);
        self.signature.clear();
        self.validate_fields()?;
        self.signature = sign_unsigned(
            HOST_RETIREMENT_ATTESTATION_SIGNING_DOMAIN,
            &self,
            "signature",
            signer_seed,
        )?;
        self.validate()?;
        Ok(self)
    }

    /// Verify the leaf signature against the pinned chain-owner attestation trust roots.
    pub fn verify_signature(&self, trusted_signers: &[String]) -> Result<(), HostLifecycleError> {
        self.validate()?;
        require_trusted_signer("host_retirement_attestation", &self.signer, trusted_signers)?;
        verify_unsigned_signature(
            HOST_RETIREMENT_ATTESTATION_SIGNING_DOMAIN,
            self,
            "signature",
            &self.signer,
            &self.signature,
            "host_retirement_attestation",
        )
    }

    /// Verify a fresh read proof whose payload is this exact leaf.
    ///
    /// `retired_at` is the immutability-preserving retirement transaction time, while the
    /// wrapping proof's `attested_at` is the fresh read signing time. A read cannot attest a
    /// retirement that happened after the read proof was signed, so `retired_at` must not be
    /// greater than `proof.attested_at`.
    pub fn verify_read_proof(
        proof: &HostProof,
        trusted_signers: &[String],
        expected_nonce: &str,
        now: u64,
    ) -> Result<Self, HostLifecycleError> {
        proof.verify_fresh(
            HOST_RETIREMENT_ATTESTATION_READ_PROOF_DOMAIN,
            expected_nonce,
            trusted_signers,
            now,
        )?;
        let attestation: Self = proof.decode_payload()?;
        attestation.validate()?;
        attestation.verify_signature(trusted_signers)?;
        if attestation.retired_at > proof.proof.attested_at {
            return Err(invalid(
                "retired_at",
                "must not be later than the HostProof attested_at",
            ));
        }
        Ok(attestation)
    }
}

/// Five permanent authority key roles (`01` §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityKeyRole {
    /// HostKey / HostID.
    Host,
    /// Person authority A0/A1.
    PersonAuthority,
    /// Person recovery authority R0/R1.
    PersonRecovery,
    /// Provider issuer key.
    ProviderIssuer,
    /// Service (including Gateway address-authority) issuer key.
    ServiceIssuer,
}

/// Principal kind of an [`AuthorityKeyBinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthorityPrincipalKind {
    /// Host principal, identified by HostID.
    Host,
    /// Person principal, identified by PersonID.
    Person,
    /// Provider principal, identified by provider_id.
    Provider,
    /// Service principal, identified by service_id.
    Service,
}

/// Permanent authority key-role registry entry (`01` §6.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityKeyBinding {
    /// Ed25519 did:key; unique primary key forever.
    pub key_did: String,
    /// Authority role.
    pub role: AuthorityKeyRole,
    /// Principal kind.
    pub principal_kind: AuthorityPrincipalKind,
    /// Principal identifier.
    pub principal_id: String,
    /// Verification method, present only for provider_issuer and service_issuer.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub verification_method: Option<String>,
    /// Chain-owner time the entry was created.
    pub bound_at: u64,
    /// Retirement time, present iff retirement was persisted.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub retired_at: Option<u64>,
}

impl AuthorityKeyBinding {
    /// Validate the role/principal pairing, verification-method presence and field shapes.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        validate_ed25519_did_key("key_did", &self.key_did)?;
        let expected_principal = match self.role {
            AuthorityKeyRole::Host => AuthorityPrincipalKind::Host,
            AuthorityKeyRole::PersonAuthority | AuthorityKeyRole::PersonRecovery => {
                AuthorityPrincipalKind::Person
            }
            AuthorityKeyRole::ProviderIssuer => AuthorityPrincipalKind::Provider,
            AuthorityKeyRole::ServiceIssuer => AuthorityPrincipalKind::Service,
        };
        if self.principal_kind != expected_principal {
            return Err(invalid(
                "principal_kind",
                "does not match the authority key role",
            ));
        }
        match self.role {
            AuthorityKeyRole::Host => {
                if self.principal_id != self.key_did {
                    return Err(invalid(
                        "principal_id",
                        "must equal key_did for the host role",
                    ));
                }
                if self.verification_method.is_some() {
                    return Err(invalid(
                        "verification_method",
                        "must be omitted for the host role",
                    ));
                }
            }
            AuthorityKeyRole::PersonAuthority | AuthorityKeyRole::PersonRecovery => {
                validate_person_id("principal_id", &self.principal_id)?;
                if self.verification_method.is_some() {
                    return Err(invalid(
                        "verification_method",
                        "must be omitted for a Person authority role",
                    ));
                }
            }
            AuthorityKeyRole::ProviderIssuer => {
                validate_provider_id("principal_id", &self.principal_id)?;
                let Some(method) = self.verification_method.as_deref() else {
                    return Err(invalid(
                        "verification_method",
                        "is required for the provider_issuer role",
                    ));
                };
                validate_verification_method("verification_method", method)?;
            }
            AuthorityKeyRole::ServiceIssuer => {
                validate_did("principal_id", &self.principal_id)?;
                let Some(method) = self.verification_method.as_deref() else {
                    return Err(invalid(
                        "verification_method",
                        "is required for the service_issuer role",
                    ));
                };
                validate_verification_method("verification_method", method)?;
            }
        }
        Ok(())
    }
}

/// Status value of a signed authority key-role read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthorityKeyBindingStatusKind {
    /// The key has a registry entry (possibly retired).
    Bound,
    /// No role lifetime exists for the key.
    Unbound,
}

/// Closed payload of the signed authority key-role read (`02` §5.1.1); has no profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityKeyBindingStatus {
    /// Queried Ed25519 did:key.
    pub key_did: String,
    /// Bound or unbound.
    pub status: AuthorityKeyBindingStatusKind,
    /// Exact binding, present iff `status == bound`.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub binding: Option<AuthorityKeyBinding>,
    /// Signed read's currentness state version.
    pub state_version: u64,
    /// Signed read's currentness audit id.
    pub audit_id: u64,
}

impl AuthorityKeyBindingStatus {
    /// Validate key shape, bound/unbound consistency and the embedded binding.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        validate_ed25519_did_key("key_did", &self.key_did)?;
        match self.status {
            AuthorityKeyBindingStatusKind::Bound => {
                let Some(binding) = self.binding.as_ref() else {
                    return Err(invalid("binding", "is required when status is bound"));
                };
                binding.validate()?;
                if binding.key_did != self.key_did {
                    return Err(invalid("binding.key_did", "must equal the queried key_did"));
                }
            }
            AuthorityKeyBindingStatusKind::Unbound => {
                if self.binding.is_some() {
                    return Err(invalid("binding", "must be absent when status is unbound"));
                }
            }
        }
        Ok(())
    }

    /// Parse and verify a fresh signed authority key-role read.
    pub fn verify_proof(
        proof: &HostProof,
        trusted_signers: &[String],
        expected_nonce: &str,
        now: u64,
    ) -> Result<Self, HostLifecycleError> {
        proof.verify_fresh(
            AUTHORITY_KEY_BINDING_STATUS_PROOF_DOMAIN,
            expected_nonce,
            trusted_signers,
            now,
        )?;
        let status: Self = proof.decode_payload()?;
        status.validate()?;
        Ok(status)
    }
}

/// Cause of a permanent PersonID tombstone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersonTombstoneCause {
    /// An enrollment reservation was canceled before activation.
    EnrollmentCancelled,
    /// An active Person was permanently deleted.
    PersonDeleted,
}

/// Permanent Person tombstone record (`02` §4.1).
///
/// The active-deletion extras use the snake_case wire names `previous_epoch`,
/// `previous_state_digest`, `person_deletion_receipt` (the accepted existing
/// [`PersonDeletionReceipt`]) and `person_deletion_digest` (the accepted PersonDeletion body
/// digest). They are required for `person_deleted` and forbidden for `enrollment_cancelled`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonTombstone {
    /// Permanently tombstoned PersonID.
    pub person_id: String,
    /// Tombstone cause.
    pub cause: PersonTombstoneCause,
    /// Chain-owner time the tombstone was committed.
    pub tombstoned_at: u64,
    /// Trigger operation nonce (64 hex for enrollment cancel, 32 hex for Person deletion).
    pub trigger_nonce: String,
    /// Digest of the accepted trigger: full signed CancelReservation or PersonDeletion body digest.
    pub trigger_digest: String,
    /// Complete retired HostID list for this Person.
    pub retired_host_ids: Vec<String>,
    /// Previous PCS epoch (person_deleted only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub previous_epoch: Option<u64>,
    /// Previous PCS state digest (person_deleted only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub previous_state_digest: Option<String>,
    /// Accepted PersonDeletion receipt (person_deleted only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub person_deletion_receipt: Option<PersonDeletionReceipt>,
    /// Accepted PersonDeletion body digest (person_deleted only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub person_deletion_digest: Option<String>,
}

impl PersonTombstone {
    /// Validate fields, complete HostID list and the cause-specific required/forbidden extras.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        validate_person_id("person_id", &self.person_id)?;
        validate_digest("trigger_digest", &self.trigger_digest)?;
        if self.retired_host_ids.is_empty() {
            return Err(invalid(
                "retired_host_ids",
                "must contain the complete non-empty retired HostID list",
            ));
        }
        let mut seen = BTreeSet::new();
        for host_id in &self.retired_host_ids {
            validate_ed25519_did_key("retired_host_ids", host_id)?;
            if !seen.insert(host_id.as_str()) {
                return Err(invalid(
                    "retired_host_ids",
                    "must not contain duplicate HostIDs",
                ));
            }
        }
        match self.cause {
            PersonTombstoneCause::EnrollmentCancelled => {
                validate_nonce64("trigger_nonce", &self.trigger_nonce)?;
                if self.previous_epoch.is_some()
                    || self.previous_state_digest.is_some()
                    || self.person_deletion_receipt.is_some()
                    || self.person_deletion_digest.is_some()
                {
                    return Err(invalid(
                        "person_tombstone",
                        "active-deletion extras must be absent for enrollment_cancelled",
                    ));
                }
            }
            PersonTombstoneCause::PersonDeleted => {
                validate_lower_hex(
                    "trigger_nonce",
                    &self.trigger_nonce,
                    32,
                    "must be 32 lowercase hex characters for Person deletion",
                )?;
                let Some(previous_epoch) = self.previous_epoch else {
                    return Err(invalid(
                        "previous_epoch",
                        "is required for a person_deleted tombstone",
                    ));
                };
                if previous_epoch == 0 {
                    return Err(invalid("previous_epoch", "must be at least 1"));
                }
                let Some(previous_state_digest) = self.previous_state_digest.as_deref() else {
                    return Err(invalid(
                        "previous_state_digest",
                        "is required for a person_deleted tombstone",
                    ));
                };
                validate_digest("previous_state_digest", previous_state_digest)?;
                let Some(receipt) = self.person_deletion_receipt.as_ref() else {
                    return Err(invalid(
                        "person_deletion_receipt",
                        "is required for a person_deleted tombstone",
                    ));
                };
                receipt.validate()?;
                let Some(deletion_digest) = self.person_deletion_digest.as_deref() else {
                    return Err(invalid(
                        "person_deletion_digest",
                        "is required for a person_deleted tombstone",
                    ));
                };
                validate_digest("person_deletion_digest", deletion_digest)?;
                if receipt.person_id != self.person_id
                    || receipt.previous_epoch != previous_epoch
                    || receipt.previous_state_digest != previous_state_digest
                {
                    return Err(invalid(
                        "person_deletion_receipt",
                        "does not match the tombstone Person and previous state",
                    ));
                }
                if receipt.deletion_digest != deletion_digest
                    || self.trigger_digest != deletion_digest
                {
                    return Err(invalid(
                        "person_deletion_digest",
                        "must equal the accepted PersonDeletion receipt/trigger digest",
                    ));
                }
                if !self
                    .retired_host_ids
                    .iter()
                    .any(|host_id| host_id == &receipt.host_id)
                {
                    return Err(invalid(
                        "retired_host_ids",
                        "must contain the HostID retired by the PersonDeletion receipt",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Cross-check an enrollment-cancellation tombstone against its accepted cancel object.
    pub fn validate_against_cancel(
        &self,
        cancel: &HostReservationCancel,
    ) -> Result<(), HostLifecycleError> {
        self.validate()?;
        cancel.validate()?;
        if self.cause != PersonTombstoneCause::EnrollmentCancelled {
            return Err(invalid(
                "cause",
                "must be enrollment_cancelled for a reservation cancel receipt",
            ));
        }
        if cancel.reservation_kind != ReservationKind::Enrollment {
            return Err(invalid(
                "reservation_kind",
                "must be enrollment for an enrollment_cancelled tombstone",
            ));
        }
        if self.person_id != cancel.person_id
            || self.trigger_nonce != cancel.nonce
            || self.trigger_digest != cancel.cancel_reservation_digest()?
        {
            return Err(invalid(
                "person_tombstone",
                "does not bind the exact accepted HostReservationCancel",
            ));
        }
        if !self
            .retired_host_ids
            .iter()
            .any(|host_id| host_id == &cancel.host_id)
        {
            return Err(invalid(
                "retired_host_ids",
                "must contain the canceled reservation HostID",
            ));
        }
        Ok(())
    }
}

/// Closed payload of the HostReservation creation receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostReservationReceiptPayload {
    /// Exact accepted signed reservation.
    pub host_reservation: HostReservation,
    /// Exact chain-owner bootstrap binding.
    pub host_bootstrap_binding: HostBootstrapBinding,
    /// Reserved HostClaim.
    pub host_claim: HostClaim,
}

impl HostReservationReceiptPayload {
    /// Validate the closed payload and cross-check reservation, binding and reserved claim.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        self.host_reservation.validate()?;
        self.host_bootstrap_binding.validate()?;
        self.host_claim.validate()?;
        let reservation = &self.host_reservation;
        let binding = &self.host_bootstrap_binding;
        let claim = &self.host_claim;
        if binding.reservation_id != reservation.reservation_id()?
            || binding.reserved_hia_id != reservation.reserved_hia_id()?
            || binding.reservation_kind != reservation.body.kind
            || binding.reservation_digest != reservation.reservation_digest()?
            || binding.host_id != reservation.body.host_id
            || binding.host_key_binding_hash != reservation.body.host_key_binding_hash
        {
            return Err(invalid(
                "host_bootstrap_binding",
                "does not match the accepted HostReservation",
            ));
        }
        if claim.reservation_id != binding.reservation_id
            || claim.hia_id != binding.reserved_hia_id
            || claim.host_id != reservation.body.host_id
            || claim.host_key_binding_hash != reservation.body.host_key_binding_hash
            || claim.person_id != reservation.body.person_id
            || claim.reservation_kind != reservation.body.kind
            || claim.person_authority != reservation.body.person_authority
            || claim.recovery_authority != reservation.body.recovery_authority
            || claim.provider_id != reservation.body.provider_id
            || claim.provider_authorization_digest != reservation.body.provider_authorization_digest
            || claim.state != HostClaimState::Reserved
            || claim.reserved_at != binding.issued_at
        {
            return Err(invalid(
                "host_claim",
                "does not match the reserved reservation and binding",
            ));
        }
        Ok(())
    }

    /// Verify a reservation creation receipt; freshness is a caller policy (write receipts may be
    /// replayed by exact identity).
    ///
    /// The proof nonce must equal both the caller's `expected_nonce` and the embedded reservation
    /// nonce. The chain-owner binding, the A/A and target-HostKey role signatures are verified.
    /// For a migration reservation the current-R0 signature cannot be verified without the
    /// current PersonControlState R0; use
    /// [`Self::verify_proof_with_current_recovery_authority`] for that signature.
    pub fn verify_proof(
        proof: &HostProof,
        trusted_signers: &[String],
        expected_nonce: &str,
    ) -> Result<Self, HostLifecycleError> {
        proof.verify_envelope(
            HOST_RESERVATION_RECEIPT_PROOF_DOMAIN,
            expected_nonce,
            trusted_signers,
        )?;
        let payload: Self = proof.decode_payload()?;
        payload.validate()?;
        if payload.host_reservation.body.reservation_nonce != expected_nonce {
            return Err(invalid(
                "nonce",
                "must equal the embedded reservation nonce",
            ));
        }
        payload
            .host_bootstrap_binding
            .verify_signature(trusted_signers)?;
        payload
            .host_reservation
            .verify_role_signatures_without_current_recovery_authority()?;
        Ok(payload)
    }

    /// Verify a migration reservation receipt including its current-R0 signature.
    ///
    /// This is for a migration reservation receipt; an enrollment receipt has no current-R0
    /// signature and should use [`Self::verify_proof`].
    pub fn verify_proof_with_current_recovery_authority(
        proof: &HostProof,
        trusted_signers: &[String],
        expected_nonce: &str,
        current_recovery_authority: &str,
    ) -> Result<Self, HostLifecycleError> {
        let payload = Self::verify_proof(proof, trusted_signers, expected_nonce)?;
        if payload.host_reservation.body.kind != ReservationKind::Migration {
            return Err(invalid(
                "current_recovery_authority",
                "must not be supplied for an enrollment reservation receipt",
            ));
        }
        payload
            .host_reservation
            .verify_signatures(Some(current_recovery_authority))?;
        Ok(payload)
    }
}

/// Closed payload of the HostReservation cancellation receipt (`01` §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostReservationCancelReceiptPayload {
    /// Exact accepted signed cancellation.
    pub cancel_reservation: HostReservationCancel,
    /// Retired HostClaim.
    pub host_claim: HostClaim,
    /// Enrollment-cancellation Person tombstone; absent for a migration cancellation.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub person_tombstone: Option<PersonTombstone>,
}

impl HostReservationCancelReceiptPayload {
    /// Validate fields and the exact enrollment-cancel / migration-cancel payload rules.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        self.cancel_reservation.validate()?;
        self.host_claim.validate()?;
        let cancel = &self.cancel_reservation;
        let claim = &self.host_claim;
        if cancel.reservation_id != claim.reservation_id
            || cancel.reserved_hia_id != claim.hia_id
            || cancel.reservation_kind != claim.reservation_kind
            || cancel.host_id != claim.host_id
            || cancel.host_key_binding_hash != claim.host_key_binding_hash
            || cancel.person_id != claim.person_id
        {
            return Err(invalid(
                "cancel_reservation",
                "does not match the retired HostClaim",
            ));
        }
        if claim.state != HostClaimState::Retired {
            return Err(invalid(
                "host_claim.state",
                "must be retired for a cancellation receipt",
            ));
        }
        match cancel.reservation_kind {
            ReservationKind::Enrollment => {
                if claim.retirement_reason != Some(HostRetirementReason::ProfileAbandoned) {
                    return Err(invalid(
                        "host_claim.retirement_reason",
                        "must be profile_abandoned for an enrollment cancellation",
                    ));
                }
                let Some(tombstone) = self.person_tombstone.as_ref() else {
                    return Err(invalid(
                        "person_tombstone",
                        "is required for an enrollment cancellation",
                    ));
                };
                tombstone.validate_against_cancel(cancel)?;
                if tombstone.person_id != claim.person_id {
                    return Err(invalid(
                        "person_tombstone.person_id",
                        "must equal the retired HostClaim PersonID",
                    ));
                }
            }
            ReservationKind::Migration => {
                if claim.retirement_reason != Some(HostRetirementReason::CancelledReservation) {
                    return Err(invalid(
                        "host_claim.retirement_reason",
                        "must be cancelled_reservation for a migration cancellation",
                    ));
                }
                if self.person_tombstone.is_some() {
                    return Err(invalid(
                        "person_tombstone",
                        "must be absent for a migration cancellation",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Verify a cancellation receipt.
    ///
    /// The proof nonce must equal both the caller's `expected_nonce` and the embedded cancel
    /// nonce. The enrollment current-R0 signature is verified against the reserved HostClaim's
    /// stored R0. A migration cancellation is signed by the current PCS R0, which is not carried
    /// in this payload; use [`Self::verify_proof_with_current_recovery_authority`] to verify that
    /// signature against the current PCS recovery authority.
    pub fn verify_proof(
        proof: &HostProof,
        trusted_signers: &[String],
        expected_nonce: &str,
    ) -> Result<Self, HostLifecycleError> {
        proof.verify_envelope(
            HOST_RESERVATION_CANCEL_RECEIPT_PROOF_DOMAIN,
            expected_nonce,
            trusted_signers,
        )?;
        let payload: Self = proof.decode_payload()?;
        payload.validate()?;
        if payload.cancel_reservation.nonce != expected_nonce {
            return Err(invalid(
                "nonce",
                "must equal the embedded cancellation nonce",
            ));
        }
        if payload.cancel_reservation.reservation_kind == ReservationKind::Enrollment {
            payload
                .cancel_reservation
                .verify_signature(&payload.host_claim.recovery_authority)?;
        }
        Ok(payload)
    }

    /// Verify a cancellation receipt including the current-R0 signature.
    ///
    /// `current_recovery_authority` is the current PCS R0 for a migration cancellation (or the
    /// reserved HostClaim R0 for enrollment). This completes the signature verification that
    /// [`Self::verify_proof`] leaves caller-verified for migration cancellations.
    pub fn verify_proof_with_current_recovery_authority(
        proof: &HostProof,
        trusted_signers: &[String],
        expected_nonce: &str,
        current_recovery_authority: &str,
    ) -> Result<Self, HostLifecycleError> {
        let payload = Self::verify_proof(proof, trusted_signers, expected_nonce)?;
        payload
            .cancel_reservation
            .verify_signature(current_recovery_authority)?;
        Ok(payload)
    }
}

/// Closed payload of the enrollment activation receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostEnrollmentActivationReceiptPayload {
    /// Epoch-1 PersonControlState created by activation.
    pub person_control_state: PersonControlState,
    /// Active enrollment HostClaim.
    pub host_claim: HostClaim,
    /// Complete signed HIA v3 created at the reserved ID.
    pub host_identity_anchor: HostIdentityAnchorV3,
    /// Committed state version of the original activation transaction (`1..=2^63-1`).
    pub state_version: u64,
    /// Committed successful audit ID of the original activation transaction (`1..=2^63-1`).
    pub audit_id: u64,
}

impl HostEnrollmentActivationReceiptPayload {
    /// Validate the closed payload and cross-check the epoch-1 active PCS, claim and HIA.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        if self.state_version == 0 || self.state_version > i64::MAX as u64 {
            return Err(invalid(
                "state_version",
                "must be in the positive signed-64-bit range 1..=2^63-1",
            ));
        }
        if self.audit_id == 0 || self.audit_id > i64::MAX as u64 {
            return Err(invalid(
                "audit_id",
                "must be in the positive signed-64-bit range 1..=2^63-1",
            ));
        }
        self.person_control_state.validate()?;
        self.host_claim.validate()?;
        self.host_identity_anchor.validate()?;
        let pcs = &self.person_control_state;
        let claim = &self.host_claim;
        let hia = &self.host_identity_anchor;
        if pcs.epoch != 1 {
            return Err(invalid("person_control_state.epoch", "must be 1"));
        }
        if claim.state != HostClaimState::Active
            || claim.reservation_kind != ReservationKind::Enrollment
            || hia.reservation_kind != ReservationKind::Enrollment
        {
            return Err(invalid(
                "host_claim",
                "enrollment receipt requires an active enrollment claim and HIA",
            ));
        }
        if pcs.person_id != claim.person_id
            || pcs.active_host.host_id != claim.host_id
            || pcs.active_host.host_key_binding_hash != claim.host_key_binding_hash
            || pcs.active_host.hia_id != claim.hia_id
            || pcs.active_host.person_authority != claim.person_authority
            || pcs.recovery_authority != claim.recovery_authority
            || claim.host_id != hia.host_id
            || claim.host_key_binding_hash != hia.host_key_binding_hash
            || claim.hia_id != hia.anchor_id
            || claim.reservation_id != hia.reservation_id
        {
            return Err(invalid("host_claim", "PCS, claim and HIA fields disagree"));
        }
        if claim.reserved_at != hia.host_bootstrap_binding.issued_at {
            return Err(invalid(
                "reserved_at",
                "must equal the embedded binding issued_at",
            ));
        }
        Ok(())
    }

    /// Verify an enrollment activation receipt.
    pub fn verify_proof(
        proof: &HostProof,
        trusted_signers: &[String],
        expected_nonce: &str,
    ) -> Result<Self, HostLifecycleError> {
        proof.verify_envelope(
            HOST_ENROLLMENT_ACTIVATION_RECEIPT_PROOF_DOMAIN,
            expected_nonce,
            trusted_signers,
        )?;
        let payload: Self = proof.decode_payload()?;
        payload.validate()?;
        payload.host_identity_anchor.verify_host_signature()?;
        payload
            .host_identity_anchor
            .host_bootstrap_binding
            .verify_signature(trusted_signers)?;
        Ok(payload)
    }
}

/// Closed payload of the migration activation receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostMigrationActivationReceiptPayload {
    /// Updated PersonControlState.
    pub person_control_state: PersonControlState,
    /// Active target HostClaim.
    pub host_claim: HostClaim,
    /// Complete target HIA v3.
    pub host_identity_anchor: HostIdentityAnchorV3,
    /// Retired source HostClaim.
    pub previous_host_claim: HostClaim,
    /// Retirement attestation for the source Active Host.
    pub host_retirement_attestation: HostRetirementAttestation,
}

impl HostMigrationActivationReceiptPayload {
    /// Validate the closed payload and cross-check target/source/attestation linkage.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        self.person_control_state.validate()?;
        self.host_claim.validate()?;
        self.host_identity_anchor.validate()?;
        self.previous_host_claim.validate()?;
        self.host_retirement_attestation.validate()?;
        let pcs = &self.person_control_state;
        let claim = &self.host_claim;
        let hia = &self.host_identity_anchor;
        let previous = &self.previous_host_claim;
        let attestation = &self.host_retirement_attestation;
        if claim.state != HostClaimState::Active
            || claim.reservation_kind != ReservationKind::Migration
            || hia.reservation_kind != ReservationKind::Migration
        {
            return Err(invalid(
                "host_claim",
                "migration receipt requires an active migration claim and HIA",
            ));
        }
        if previous.state != HostClaimState::Retired
            || previous.retirement_reason != Some(HostRetirementReason::Migration)
        {
            return Err(invalid(
                "previous_host_claim",
                "must be retired with reason migration",
            ));
        }
        if pcs.person_id != claim.person_id
            || pcs.person_id != previous.person_id
            || pcs.active_host.host_id != claim.host_id
            || pcs.active_host.host_key_binding_hash != claim.host_key_binding_hash
            || pcs.active_host.hia_id != claim.hia_id
            || pcs.active_host.person_authority != claim.person_authority
            || pcs.recovery_authority != claim.recovery_authority
            || claim.host_id != hia.host_id
            || claim.host_key_binding_hash != hia.host_key_binding_hash
            || claim.hia_id != hia.anchor_id
            || claim.reservation_id != hia.reservation_id
            || previous.host_id == claim.host_id
            || previous.hia_id == claim.hia_id
            || previous.host_key_binding_hash == claim.host_key_binding_hash
        {
            return Err(invalid(
                "host_claim",
                "PCS, target claim, HIA and previous claim disagree",
            ));
        }
        if attestation.host_id != previous.host_id
            || attestation.host_key_binding_hash != previous.host_key_binding_hash
            || attestation.hia_id != previous.hia_id
            || previous.retirement_id.as_deref() != Some(attestation.retirement_id.as_str())
            || previous.retired_at != Some(attestation.retired_at)
        {
            return Err(invalid(
                "host_retirement_attestation",
                "does not match the retired previous HostClaim",
            ));
        }
        if claim.reserved_at != hia.host_bootstrap_binding.issued_at {
            return Err(invalid(
                "reserved_at",
                "must equal the embedded binding issued_at",
            ));
        }
        Ok(())
    }

    /// Verify a migration activation receipt.
    pub fn verify_proof(
        proof: &HostProof,
        trusted_signers: &[String],
        expected_nonce: &str,
    ) -> Result<Self, HostLifecycleError> {
        proof.verify_envelope(
            HOST_MIGRATION_ACTIVATION_RECEIPT_PROOF_DOMAIN,
            expected_nonce,
            trusted_signers,
        )?;
        let payload: Self = proof.decode_payload()?;
        payload.validate()?;
        payload.host_identity_anchor.verify_host_signature()?;
        payload
            .host_identity_anchor
            .verify_bootstrap_binding_signature(trusted_signers)?;
        payload
            .host_retirement_attestation
            .verify_signature(trusted_signers)?;
        Ok(payload)
    }
}

/// Closed payload of the Person deletion result receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDeletionResultPayload {
    /// Exact accepted existing PersonDeletion.
    pub person_deletion: PersonDeletion,
    /// Existing PersonDeletionReceipt.
    pub person_deletion_receipt: PersonDeletionReceipt,
    /// Every retired HostClaim for the Person.
    pub retired_host_claims: Vec<HostClaim>,
    /// Every generated HostRetirementAttestation.
    pub host_retirement_attestations: Vec<HostRetirementAttestation>,
}

impl HostDeletionResultPayload {
    /// Validate the closed payload and its Person/retired-claim/attestation linkage.
    pub fn validate(&self) -> Result<(), HostLifecycleError> {
        self.person_deletion.body.validate()?;
        self.person_deletion_receipt.validate()?;
        let deletion = &self.person_deletion;
        let receipt = &self.person_deletion_receipt;
        if receipt.person_id != deletion.body.person_id
            || receipt.previous_epoch != deletion.body.previous_epoch
            || receipt.previous_state_digest != deletion.body.previous_state_digest
            || receipt.deletion_digest != deletion.deletion_digest()?
        {
            return Err(invalid(
                "person_deletion_receipt",
                "does not match the accepted PersonDeletion",
            ));
        }
        let mut host_ids = BTreeSet::new();
        let mut receipt_claim = None;
        for claim in &self.retired_host_claims {
            claim.validate()?;
            if claim.person_id != deletion.body.person_id {
                return Err(invalid(
                    "retired_host_claims",
                    "contains a HostClaim for another Person",
                ));
            }
            if claim.state != HostClaimState::Retired {
                return Err(invalid(
                    "retired_host_claims",
                    "must contain only retired HostClaims",
                ));
            }
            if !host_ids.insert(claim.host_id.as_str()) {
                return Err(invalid(
                    "retired_host_claims",
                    "must not contain duplicate HostClaims for one HostID",
                ));
            }
            if claim.host_id == receipt.host_id {
                receipt_claim = Some(claim);
            }
        }
        let Some(receipt_claim) = receipt_claim else {
            return Err(invalid(
                "retired_host_claims",
                "does not contain the current Host retired by the deletion receipt",
            ));
        };
        if receipt_claim.retirement_reason != Some(HostRetirementReason::PersonDeletion)
            || receipt_claim.retired_at != Some(receipt.retired_at)
            || receipt_claim.activated_at.is_none()
        {
            return Err(invalid(
                "retired_host_claims",
                "the receipt HostClaim must be an Active-retired claim with reason person_deletion and the receipt's retired_at",
            ));
        }

        let attestation_matches = |claim: &HostClaim, attestation: &HostRetirementAttestation| {
            claim.host_id == attestation.host_id
                && claim.host_key_binding_hash == attestation.host_key_binding_hash
                && claim.hia_id == attestation.hia_id
                && claim.retirement_id.as_deref() == Some(attestation.retirement_id.as_str())
                && claim.retired_at == Some(attestation.retired_at)
        };
        for attestation in &self.host_retirement_attestations {
            attestation.validate()?;
            let Some(claim) = self
                .retired_host_claims
                .iter()
                .find(|claim| claim.host_id == attestation.host_id)
            else {
                return Err(invalid(
                    "host_retirement_attestations",
                    "attestation does not match a retired HostClaim",
                ));
            };
            if claim.activated_at.is_none() {
                return Err(invalid(
                    "host_retirement_attestations",
                    "attestation is forbidden for a never-active HostClaim",
                ));
            }
            if !attestation_matches(claim, attestation) {
                return Err(invalid(
                    "host_retirement_attestations",
                    "attestation does not match its retired HostClaim",
                ));
            }
        }
        for claim in &self.retired_host_claims {
            if claim.activated_at.is_none() {
                continue;
            }
            let count = self
                .host_retirement_attestations
                .iter()
                .filter(|attestation| attestation_matches(claim, attestation))
                .count();
            if count != 1 {
                return Err(invalid(
                    "host_retirement_attestations",
                    "each Active-retired HostClaim requires exactly one matching HostRetirementAttestation",
                ));
            }
        }
        Ok(())
    }

    /// Verify a deletion result receipt. The proof nonce is the existing 32-hex deletion nonce.
    ///
    /// The proof nonce must equal both the caller's `expected_nonce` and the embedded
    /// PersonDeletion body nonce. All HostRetirementAttestation signatures and the current HostKey
    /// signature are verified. The current R0 signature cannot be verified without the current
    /// PCS recovery authority; use [`Self::verify_proof_with_current_recovery_authority`] to
    /// verify both PersonDeletion signatures.
    pub fn verify_proof(
        proof: &HostProof,
        trusted_signers: &[String],
        expected_nonce: &str,
    ) -> Result<Self, HostLifecycleError> {
        proof.verify_envelope(
            PERSON_DELETION_RESULT_PROOF_DOMAIN,
            expected_nonce,
            trusted_signers,
        )?;
        let payload: Self = proof.decode_payload()?;
        payload.validate()?;
        if payload.person_deletion.body.nonce != expected_nonce {
            return Err(invalid(
                "nonce",
                "must equal the embedded PersonDeletion nonce",
            ));
        }
        for attestation in &payload.host_retirement_attestations {
            attestation.verify_signature(trusted_signers)?;
        }
        // The HostKey signature is verifiable from the deletion receipt's retired HostID; the
        // current R0 is not carried in this payload and must be checked against stored PCS state.
        let public = decode_did_key_pubkey(&payload.person_deletion_receipt.host_id)
            .map_err(|_| invalid("host_id", "must be an Ed25519 did:key"))?;
        verify_object_signature(
            person_control::PERSON_DELETION_HOST_KEY_DOMAIN,
            &payload.person_deletion.body,
            &public,
            &payload.person_deletion.host_key_signature,
            "person_deletion_host_key",
        )
        .map_err(|_| HostLifecycleError::InvalidSignature("person_deletion_host_key"))?;
        Ok(payload)
    }

    /// Verify a deletion result receipt including both current PersonDeletion signatures.
    ///
    /// `current_recovery_authority` is the current PersonControlState R0. The HostKey signer is
    /// the receipt's retired current HostID.
    pub fn verify_proof_with_current_recovery_authority(
        proof: &HostProof,
        trusted_signers: &[String],
        expected_nonce: &str,
        current_recovery_authority: &str,
    ) -> Result<Self, HostLifecycleError> {
        let payload = Self::verify_proof(proof, trusted_signers, expected_nonce)?;
        payload.person_deletion.verify_signatures(
            &payload.person_deletion_receipt.host_id,
            current_recovery_authority,
        )?;
        Ok(payload)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::crypto::ed25519::public_key_from_seed;
    use crate::host::key_binding::sign_host_key_binding;
    use crate::host::{HOST_KEY_BINDING_PROFILE, HOST_ROOT_SCHEME};
    use crate::keyvault_core::crypto::blake2::blake2b256;
    use crate::keyvault_core::sd::canonical_json;
    use crate::person_control::{
        InitialRegistrationBody, PersonActiveHost, PersonControlState, PersonDeletionBody,
        RECOVERY_TRANSITION_OLD_RECOVERY_AUTHORITY_DOMAIN, content_digest, sign_object,
    };
    use serde_json::json;

    const CHAIN: u8 = 1;
    const HOST: u8 = 2;
    const A0: u8 = 3;
    const R0: u8 = 4;
    const PROVIDER: u8 = 5;
    const A1: u8 = 6;
    const R1: u8 = 7;
    const SOURCE_HOST: u8 = 8;
    const SOURCE_A0: u8 = 9;
    const SOURCE_R0: u8 = 10;
    const OTHER: u8 = 11;
    const PROVIDER_ID: &str = "test-provider";
    const PROVIDER_SERVICE_ID: &str = "did:web:provider.example";
    const PROVIDER_METHOD: &str = "did:web:provider.example#person-issuer";
    const PERSON_ID: &str = "person:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const NICKNAME: &str = "alice";

    fn s(tag: u8) -> [u8; 32] {
        [tag; 32]
    }

    fn d(tag: u8) -> String {
        crate::host::host_id_from_key_seed(&s(tag))
    }

    fn nonce(tag: u8) -> String {
        format!("{tag:02x}").repeat(32)
    }

    fn digest(tag: u8) -> String {
        format!("blake2b:{}", format!("{tag:02x}").repeat(32))
    }

    fn trusted_chain() -> Vec<String> {
        vec![d(CHAIN)]
    }

    fn host_binding(
        host_seed: &[u8; 32],
        issued_at: u64,
        valid_from: Option<u64>,
        valid_until: Option<u64>,
    ) -> HostKeyBinding {
        let mut binding = HostKeyBinding {
            profile: HOST_KEY_BINDING_PROFILE.to_string(),
            host_id: crate::host::host_id_from_key_seed(host_seed),
            issued_at,
            valid_from,
            valid_until,
            host_root_scheme: HOST_ROOT_SCHEME,
            host_fingerprint_provider: "test.provider".to_string(),
            signature: Vec::new(),
        };
        binding.signature = sign_host_key_binding(&binding, host_seed);
        binding
    }

    struct EnrollmentFixture {
        host_binding: HostKeyBinding,
        authorization: ProviderReservationAuthorization,
        body: HostReservationBody,
        reservation: HostReservation,
        binding: HostBootstrapBinding,
        acceptance: HostBootstrapAcceptance,
        hia: HostIdentityAnchorV3,
        initial_registration: HostInitialRegistration,
    }

    fn enrollment_fixture() -> EnrollmentFixture {
        let host_binding = host_binding(&s(HOST), 100, Some(100), None);
        let authorization = ProviderReservationAuthorization {
            profile: PROVIDER_RESERVATION_AUTHORIZATION_PROFILE.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            provider_service_id: PROVIDER_SERVICE_ID.to_string(),
            verification_method: PROVIDER_METHOD.to_string(),
            reservation_nonce: nonce(0x11),
            person_id: PERSON_ID.to_string(),
            person_authority: d(A0),
            recovery_authority: d(R0),
            host_id: d(HOST),
            host_key_binding_hash: host_binding.binding_hash(),
            issued_at: 1000,
            expires_at: 1600,
            provider_signature: String::new(),
        }
        .sign(&s(PROVIDER))
        .unwrap();
        let body = HostReservationBody {
            profile: HOST_RESERVATION_PROFILE.to_string(),
            kind: ReservationKind::Enrollment,
            host_id: d(HOST),
            host_key_binding_hash: host_binding.binding_hash(),
            person_id: PERSON_ID.to_string(),
            person_authority: d(A0),
            recovery_authority: d(R0),
            reservation_nonce: nonce(0x11),
            provider_id: Some(PROVIDER_ID.to_string()),
            provider_authorization: Some(authorization.clone()),
            provider_authorization_digest: Some(
                authorization.provider_authorization_digest().unwrap(),
            ),
            previous_epoch: None,
            previous_state_digest: None,
        };
        let reservation = HostReservation::sign_enrollment(
            body.clone(),
            host_binding.clone(),
            &s(A0),
            &s(R0),
            &s(HOST),
        )
        .unwrap();
        let binding = reservation.build_bootstrap_binding(200, &s(CHAIN)).unwrap();
        let acceptance = HostBootstrapAcceptance::for_binding(
            &binding,
            PERSON_ID.to_string(),
            d(A0),
            d(R0),
            210,
            &s(HOST),
        )
        .unwrap();
        let hia = HostIdentityAnchorV3::for_acceptance(&acceptance, &binding, &s(HOST)).unwrap();
        let initial_body = InitialRegistrationBody {
            provider_id: PROVIDER_ID.to_string(),
            person_id: PERSON_ID.to_string(),
            canonical_nickname: NICKNAME.to_string(),
            active_host: PersonActiveHost {
                host_id: d(HOST),
                host_key_binding_hash: host_binding.binding_hash(),
                hia_id: binding.reserved_hia_id.clone(),
                person_authority: d(A0),
            },
            recovery_authority: d(R0),
        };
        let host_acceptance = initial_body.sign_host_acceptance(&s(HOST)).unwrap();
        let initial_registration = HostInitialRegistration {
            body: initial_body,
            host_key_acceptance_signature: host_acceptance,
        };
        EnrollmentFixture {
            authorization,
            host_binding,
            body,
            reservation,
            binding,
            acceptance,
            hia,
            initial_registration,
        }
    }

    fn reserved_claim(f: &EnrollmentFixture) -> HostClaim {
        HostClaim {
            profile: HOST_LIFECYCLE_STATUS_PROFILE.to_string(),
            host_id: f.body.host_id.clone(),
            host_key_binding_hash: f.body.host_key_binding_hash.clone(),
            person_id: f.body.person_id.clone(),
            reservation_kind: ReservationKind::Enrollment,
            provider_id: f.body.provider_id.clone(),
            provider_authorization_digest: f.body.provider_authorization_digest.clone(),
            person_authority: f.body.person_authority.clone(),
            recovery_authority: f.body.recovery_authority.clone(),
            hia_id: f.binding.reserved_hia_id.clone(),
            reservation_id: f.binding.reservation_id.clone(),
            state: HostClaimState::Reserved,
            reserved_at: f.binding.issued_at,
            activated_at: None,
            retired_at: None,
            retirement_reason: None,
            retirement_id: None,
        }
    }

    fn active_claim(f: &EnrollmentFixture) -> HostClaim {
        let mut claim = reserved_claim(f);
        claim.state = HostClaimState::Active;
        claim.activated_at = Some(300);
        claim
    }

    fn retired_claim(f: &EnrollmentFixture) -> HostClaim {
        let mut claim = active_claim(f);
        claim.state = HostClaimState::Retired;
        claim.retired_at = Some(400);
        claim.retirement_reason = Some(HostRetirementReason::Migration);
        claim.retirement_id = Some(digest(0x44));
        claim
    }

    fn activation_fixture(f: &EnrollmentFixture) -> ProviderHostActivation {
        ProviderHostActivation {
            profile: PROVIDER_HOST_ACTIVATION_PROFILE.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            provider_service_id: PROVIDER_SERVICE_ID.to_string(),
            verification_method: PROVIDER_METHOD.to_string(),
            reservation_id: f.binding.reservation_id.clone(),
            reserved_hia_id: f.binding.reserved_hia_id.clone(),
            host_id: f.body.host_id.clone(),
            host_key_binding_hash: f.body.host_key_binding_hash.clone(),
            host_identity_anchor: f.hia.clone(),
            host_bootstrap_acceptance: f.acceptance.clone(),
            initial_registration: f.initial_registration.clone(),
            provider_signature: String::new(),
        }
        .sign(&s(PROVIDER))
        .unwrap()
    }

    struct MigrationFixture {
        source_pcs: PersonControlState,
        target_host_binding: HostKeyBinding,
        reservation: HostReservation,
        binding: HostBootstrapBinding,
        acceptance: HostBootstrapAcceptance,
        hia: HostIdentityAnchorV3,
        transition: RecoveryTransitionV2,
    }

    fn migration_fixture() -> MigrationFixture {
        let source_binding = host_binding(&s(SOURCE_HOST), 100, Some(100), None);
        let source_initial = InitialRegistrationBody {
            provider_id: PROVIDER_ID.to_string(),
            person_id: PERSON_ID.to_string(),
            canonical_nickname: NICKNAME.to_string(),
            active_host: PersonActiveHost {
                host_id: d(SOURCE_HOST),
                host_key_binding_hash: source_binding.binding_hash(),
                hia_id: format!("0x{}", "ab".repeat(32)),
                person_authority: d(SOURCE_A0),
            },
            recovery_authority: d(SOURCE_R0),
        };
        let source_pcs = PersonControlState::initial(&source_initial).unwrap();
        let target_host_binding = host_binding(&s(HOST), 300, Some(300), None);
        let body = HostReservationBody {
            profile: HOST_RESERVATION_PROFILE.to_string(),
            kind: ReservationKind::Migration,
            host_id: d(HOST),
            host_key_binding_hash: target_host_binding.binding_hash(),
            person_id: PERSON_ID.to_string(),
            person_authority: d(A1),
            recovery_authority: d(R1),
            reservation_nonce: nonce(0x22),
            provider_id: None,
            provider_authorization: None,
            provider_authorization_digest: None,
            previous_epoch: Some(source_pcs.epoch),
            previous_state_digest: Some(source_pcs.state_digest.clone()),
        };
        let reservation = HostReservation::sign_migration(
            body,
            target_host_binding.clone(),
            &s(A1),
            &s(R1),
            &s(SOURCE_R0),
            &s(HOST),
        )
        .unwrap();
        let binding = reservation.build_bootstrap_binding(500, &s(CHAIN)).unwrap();
        let acceptance = HostBootstrapAcceptance::for_binding(
            &binding,
            PERSON_ID.to_string(),
            d(A1),
            d(R1),
            510,
            &s(HOST),
        )
        .unwrap();
        let hia = HostIdentityAnchorV3::for_acceptance(&acceptance, &binding, &s(HOST)).unwrap();
        let transition_body = RecoveryTransitionV2Body {
            person_id: PERSON_ID.to_string(),
            previous_epoch: source_pcs.epoch,
            previous_state_digest: source_pcs.state_digest.clone(),
            new_active_host: PersonActiveHost {
                host_id: d(HOST),
                host_key_binding_hash: target_host_binding.binding_hash(),
                hia_id: binding.reserved_hia_id.clone(),
                person_authority: d(A1),
            },
            new_recovery_authority: d(R1),
            reservation_id: binding.reservation_id.clone(),
            host_identity_anchor_hash: hia.host_identity_anchor_hash().unwrap(),
            host_bootstrap_acceptance_hash: acceptance.host_bootstrap_acceptance_hash().unwrap(),
            nonce: nonce(0x33),
            issued_at: 520,
        };
        let transition = RecoveryTransitionV2::sign(
            transition_body,
            hia.clone(),
            acceptance.clone(),
            &s(SOURCE_R0),
            &s(HOST),
            &s(A1),
            &s(R1),
        )
        .unwrap();
        MigrationFixture {
            source_pcs,
            target_host_binding,
            reservation,
            binding,
            acceptance,
            hia,
            transition,
        }
    }

    fn sign_chain_proof(payload: Value, domain: &str, nonce: &str, at: u64) -> HostProof {
        HostProof::sign(payload, domain, nonce, at, &s(CHAIN)).unwrap()
    }

    struct DeletionFixture {
        pcs: PersonControlState,
        deletion: PersonDeletion,
        receipt: PersonDeletionReceipt,
        claim: HostClaim,
        attestation: HostRetirementAttestation,
    }

    fn deletion_fixture() -> DeletionFixture {
        let f = enrollment_fixture();
        let pcs = PersonControlState::initial(&f.initial_registration.body).unwrap();
        let body = PersonDeletionBody {
            person_id: PERSON_ID.to_string(),
            previous_epoch: pcs.epoch,
            previous_state_digest: pcs.state_digest.clone(),
            nonce: "ab".repeat(16),
            issued_at: 1000,
        };
        let deletion = PersonDeletion::sign(body, &s(HOST), &s(R0)).unwrap();
        let retired_at = 1200;
        let retirement_id = digest(0x44);
        let mut claim = active_claim(&f);
        claim.state = HostClaimState::Retired;
        claim.retired_at = Some(retired_at);
        claim.retirement_reason = Some(HostRetirementReason::PersonDeletion);
        claim.retirement_id = Some(retirement_id.clone());
        claim.validate().unwrap();
        let receipt = PersonDeletionReceipt {
            person_id: PERSON_ID.to_string(),
            previous_epoch: pcs.epoch,
            previous_state_digest: pcs.state_digest.clone(),
            host_id: d(HOST),
            retired_at,
            deletion_digest: deletion.deletion_digest().unwrap(),
        };
        let attestation = HostRetirementAttestation {
            profile: HOST_RETIREMENT_ATTESTATION_PROFILE.to_string(),
            host_id: d(HOST),
            host_key_binding_hash: f.body.host_key_binding_hash.clone(),
            hia_id: f.binding.reserved_hia_id.clone(),
            retired_at,
            retirement_id,
            state_version: 5,
            audit_id: 6,
            signer: String::new(),
            signature: String::new(),
        }
        .sign(&s(CHAIN))
        .unwrap();
        DeletionFixture {
            pcs,
            deletion,
            receipt,
            claim,
            attestation,
        }
    }

    fn currentness_bundle_fixture() -> HostCurrentnessBundle {
        let f = enrollment_fixture();
        let pcs = PersonControlState::initial(&f.initial_registration.body).unwrap();
        let claim = active_claim(&f);
        let lifecycle = HostLifecycleStatus {
            profile: HOST_LIFECYCLE_STATUS_PROFILE.to_string(),
            host_id: claim.host_id.clone(),
            host_key_binding_hash: claim.host_key_binding_hash.clone(),
            hia_id: claim.hia_id.clone(),
            host_claim_state: HostClaimState::Active,
            hia_state: Some(HiaState::Active),
            retirement_id: None,
            state_version: 7,
            audit_id: 9,
        };
        HostCurrentnessBundle {
            profile: PERSON_HOST_CURRENTNESS_PROFILE.to_string(),
            person_id: PERSON_ID.to_string(),
            state_version: 7,
            audit_id: 9,
            person_control_state: pcs,
            host_claim: claim,
            host_identity_anchor: f.hia,
            host_bootstrap_acceptance: f.acceptance,
            host_lifecycle: lifecycle,
        }
    }

    #[test]
    fn deterministic_id_vectors_match_06_section_1() {
        let enrollment_json = r#"{"host_id":"did:key:z6MkjeJhmiwCCBU3dcaZuk7rjeqPt8HFGG3GETw1J4kC37aF","host_key_binding_hash":"blake2b:6a6cb580833ef264e014b80bece6d4483fd7f1129021ca6e5292c8ddcef39401","kind":"enrollment","person_authority":"did:key:z6MknuKmtg6T5SrakoHT8x1ri6rht2rwk2dburBTnwEQaPFH","person_id":"person:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","provider_authorization_digest":"blake2b:1111111111111111111111111111111111111111111111111111111111111111","provider_id":"phase1-simple","recovery_authority":"did:key:z6MkgouazN7ECNHzVe34L8TEyCkY7KvRyZ4peZhWEryesmiW","reservation_nonce":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"}"#;
        let enrollment: HostReservationIdInput = serde_json::from_str(enrollment_json).unwrap();
        assert_eq!(
            canonical_json(&serde_json::to_value(&enrollment).unwrap()),
            enrollment_json
        );
        assert_eq!(
            enrollment.reservation_id().unwrap(),
            "reservation:256b35f215405f1b78f7ec2a8cfe3701ebae5ebddd5d235d0dd88fdd41da848c"
        );
        assert_eq!(
            enrollment.reserved_hia_id().unwrap(),
            "0xd8b174b39605e27bb170d5ac04dc484b0b8740a08d15c166d5913ac1abe5cc04"
        );

        let migration_json = r#"{"host_id":"did:key:z6MkjM1NFzYCZUyopENt37ctqFEC1KA14gNVS9YyV3vGyLQW","host_key_binding_hash":"blake2b:0b1ea6b0a008cf622cdececfe451171c61eb769491f3a7ebeab1db5a07168e8a","kind":"migration","person_authority":"did:key:z6Mkhdo5SWmTrAZiXuqN6Rgen6rkck9X45DHGzhmrr2WpmLH","person_id":"person:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","previous_epoch":1,"previous_state_digest":"blake2b:2222222222222222222222222222222222222222222222222222222222222222","recovery_authority":"did:key:z6MkpjGetemS3r8oDFsT5on39UGMZJaYoLFDn2pc3TXRVQAK","reservation_nonce":"101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"}"#;
        let migration: HostReservationIdInput = serde_json::from_str(migration_json).unwrap();
        assert_eq!(
            canonical_json(&serde_json::to_value(&migration).unwrap()),
            migration_json
        );
        assert_eq!(
            migration.reservation_id().unwrap(),
            "reservation:a1dbbfe67097fdfcac6e84c222d3768472ff6e5bab7195a0a766418020bf8333"
        );
        assert_eq!(
            migration.reserved_hia_id().unwrap(),
            "0x9d809f1e5c1387e93a2f63fbeed43af2f11124291e6cab4478f910d2e077a55a"
        );

        // The vectors are the BLAKE2b-256 of domain || NUL || exact canonical id_input.
        let canonical = canonical_json(&serde_json::to_value(&enrollment).unwrap());
        let mut preimage = HOST_RESERVATION_ID_DOMAIN.as_bytes().to_vec();
        preimage.push(0);
        preimage.extend_from_slice(canonical.as_bytes());
        assert_eq!(
            format!("reservation:{}", hex::encode(blake2b256(&preimage))),
            enrollment.reservation_id().unwrap()
        );
        let mut with_newline = preimage.clone();
        with_newline.push(b'\n');
        assert_ne!(
            format!("reservation:{}", hex::encode(blake2b256(&with_newline))),
            enrollment.reservation_id().unwrap()
        );

        let mut wrong_kind = migration.clone();
        wrong_kind.provider_id = Some("phase1-simple".to_string());
        assert!(wrong_kind.validate().is_err());
        let mut wrong_case = enrollment.clone();
        wrong_case.reservation_nonce = wrong_case.reservation_nonce.to_uppercase();
        assert!(wrong_case.validate().is_err());
    }

    #[test]
    fn host_proof_statement_domain_nonce_and_trust() {
        let domain = "aimail.host-reservation-receipt/v1";
        let proof_nonce = nonce(0x77);
        let payload = json!({"beta": 2, "alpha": 1});
        let proof = sign_chain_proof(payload.clone(), domain, &proof_nonce, 1234);
        let signer = d(CHAIN);
        let statement = format!(
            "{{\"attested_at\":1234,\"domain\":\"{domain}\",\"nonce\":\"{proof_nonce}\",\"payload\":{{\"alpha\":1,\"beta\":2}},\"signer\":\"{signer}\",\"version\":1}}"
        );
        assert_eq!(
            proof.signing_input().unwrap(),
            format!("{domain}\0{statement}").into_bytes()
        );

        let trusted = trusted_chain();
        proof.verify_signature(&trusted).unwrap();
        proof
            .verify_envelope(domain, &proof_nonce, &trusted)
            .unwrap();
        proof
            .verify_fresh(domain, &proof_nonce, &trusted, 1234)
            .unwrap();
        proof
            .verify_fresh(domain, &proof_nonce, &trusted, 1534)
            .unwrap();
        assert!(
            proof
                .verify_fresh(domain, &proof_nonce, &trusted, 1535)
                .is_err()
        );
        assert!(
            proof
                .verify_envelope(domain, &nonce(0x78), &trusted)
                .is_err()
        );
        assert!(
            proof
                .verify_envelope("host.lifecycle-status/v1", &proof_nonce, &trusted)
                .is_err()
        );

        let mut changed = proof.clone();
        changed.proof.signature = "00".repeat(64);
        assert_eq!(
            changed.signing_input().unwrap(),
            proof.signing_input().unwrap()
        );
        assert!(changed.verify_signature(&trusted).is_err());

        let mut changed_payload = proof.clone();
        changed_payload.payload["alpha"] = json!(9);
        assert!(changed_payload.verify_signature(&trusted).is_err());

        let other_proof = HostProof::sign(payload, domain, &proof_nonce, 1234, &s(OTHER)).unwrap();
        assert!(matches!(
            other_proof.verify_signature(&trusted),
            Err(HostLifecycleError::UntrustedSigner(_))
        ));

        let mut bad_version = proof.clone();
        bad_version.proof.version = 2;
        assert!(bad_version.validate().is_err());
        let mut bad_payload = proof.clone();
        bad_payload.payload = Value::String("not an object".to_string());
        assert!(bad_payload.validate().is_err());

        let mut value = serde_json::to_value(&proof).unwrap();
        value["proof"]["extra"] = json!(true);
        assert!(serde_json::from_value::<HostProof>(value).is_err());

        let deletion_nonce = "ab".repeat(16);
        let deletion = sign_chain_proof(
            json!({"receipt": true}),
            PERSON_DELETION_RESULT_PROOF_DOMAIN,
            &deletion_nonce,
            100,
        );
        deletion
            .verify_envelope(
                PERSON_DELETION_RESULT_PROOF_DOMAIN,
                &deletion_nonce,
                &trusted,
            )
            .unwrap();
        assert!(
            HostProof::sign(
                json!({}),
                HOST_RESERVATION_RECEIPT_PROOF_DOMAIN,
                &deletion_nonce,
                100,
                &s(CHAIN)
            )
            .is_err()
        );
        assert!(
            HostProof::sign(
                json!({}),
                PERSON_DELETION_RESULT_PROOF_DOMAIN,
                &proof_nonce,
                100,
                &s(CHAIN)
            )
            .is_err()
        );
    }

    #[test]
    fn reservation_enrollment_role_domains_and_hostkey_rules() {
        let f = enrollment_fixture();
        f.reservation.validate().unwrap();
        f.reservation.verify_signatures(None).unwrap();
        assert!(f.reservation.verify_signatures(Some(&d(R0))).is_err());
        assert_eq!(
            f.reservation.reservation_id().unwrap(),
            f.binding.reservation_id
        );
        assert_eq!(
            f.reservation.reserved_hia_id().unwrap(),
            f.binding.reserved_hia_id
        );
        assert!(f.reservation.validate_at(150).is_ok());
        assert!(f.reservation.validate_at(99).is_err());

        let digest = f.reservation.reservation_digest().unwrap();
        assert_eq!(digest, f.reservation.clone().reservation_digest().unwrap());
        let mut altered = f.reservation.clone();
        altered.recovery_authority_signature = "00".repeat(64);
        altered.validate().unwrap();
        assert_ne!(altered.reservation_digest().unwrap(), digest);

        let mut swapped = f.reservation.clone();
        swapped.person_authority_signature = f.reservation.recovery_authority_signature.clone();
        swapped.recovery_authority_signature = f.reservation.person_authority_signature.clone();
        assert!(swapped.verify_signatures(None).is_err());

        let mut wrong_key = f.reservation.clone();
        wrong_key.recovery_authority_signature =
            sign_object(HOST_RESERVATION_RECOVERY_AUTHORITY_DOMAIN, &f.body, &s(A0)).unwrap();
        wrong_key.validate().unwrap();
        assert!(wrong_key.verify_signatures(None).is_err());

        let mut wrong_domain = f.reservation.clone();
        wrong_domain.person_authority_signature =
            sign_object(HOST_RESERVATION_HOST_KEY_DOMAIN, &f.body, &s(A0)).unwrap();
        wrong_domain.validate().unwrap();
        assert!(wrong_domain.verify_signatures(None).is_err());

        let mut uppercase = f.reservation.clone();
        uppercase.person_authority_signature = uppercase.person_authority_signature.to_uppercase();
        assert!(uppercase.validate().is_err());

        let expired = host_binding(&s(HOST), 100, Some(100), Some(300));
        let mut body_for_expired = f.body.clone();
        body_for_expired.host_key_binding_hash = expired.binding_hash();
        assert!(matches!(
            validate_reservation_binding(&body_for_expired, &expired),
            Err(HostLifecycleError::InvalidHostKeyBinding(_))
        ));

        let mut value = serde_json::to_value(&f.reservation).unwrap();
        value["extra"] = json!(true);
        assert!(serde_json::from_value::<HostReservation>(value).is_err());

        let mut body_value = serde_json::to_value(&f.body).unwrap();
        body_value["previous_epoch"] = Value::Null;
        assert!(serde_json::from_value::<HostReservationBody>(body_value).is_err());
    }

    #[test]
    fn provider_authorization_signature_digest_window_and_fields() {
        let f = enrollment_fixture();
        let authorization = &f.authorization;
        authorization.validate().unwrap();
        authorization
            .verify_provider_signature(&public_key_from_seed(&s(PROVIDER)))
            .unwrap();
        assert!(
            authorization
                .verify_provider_signature(&public_key_from_seed(&s(OTHER)))
                .is_err()
        );
        authorization.validate_at(1000).unwrap();
        authorization.validate_at(1599).unwrap();
        assert!(authorization.validate_at(1600).is_err());
        assert!(authorization.validate_at(699).is_err());

        let digest = authorization.provider_authorization_digest().unwrap();
        assert_eq!(
            digest,
            content_digest(
                PROVIDER_RESERVATION_AUTHORIZATION_DIGEST_DOMAIN,
                authorization
            )
            .unwrap()
        );
        assert!(
            authorization
                .verify_matches_reservation_body(&f.body)
                .is_ok()
        );

        let mut tampered = authorization.clone();
        tampered.expires_at += 1;
        tampered.validate().unwrap();
        assert!(
            tampered
                .verify_provider_signature(&public_key_from_seed(&s(PROVIDER)))
                .is_err()
        );

        let mut mismatched = f.body.clone();
        mismatched.person_id = format!("person:{}", "b".repeat(32));
        assert!(
            authorization
                .verify_matches_reservation_body(&mismatched)
                .is_err()
        );

        let mut uppercase = authorization.clone();
        uppercase.provider_signature = uppercase.provider_signature.to_uppercase();
        assert!(uppercase.validate().is_err());

        let mut value = serde_json::to_value(authorization).unwrap();
        value["extra"] = json!(true);
        assert!(serde_json::from_value::<ProviderReservationAuthorization>(value).is_err());
    }

    #[test]
    fn bootstrap_binding_acceptance_and_hia_cross_binding() {
        let f = enrollment_fixture();
        let trusted = trusted_chain();
        assert_eq!(f.host_binding.binding_hash(), f.body.host_key_binding_hash);
        f.binding.validate().unwrap();
        f.binding.verify_signature(&trusted).unwrap();
        f.acceptance.validate().unwrap();
        f.acceptance.verify_host_signature().unwrap();
        f.acceptance.validate_against_binding(&f.binding).unwrap();
        f.hia.validate().unwrap();
        f.hia.verify_host_signature().unwrap();
        f.hia.verify_bootstrap_binding_signature(&trusted).unwrap();
        f.hia.verify_against_acceptance(&f.acceptance).unwrap();
        assert_eq!(
            f.hia.host_bootstrap_acceptance_hash,
            f.acceptance.host_bootstrap_acceptance_hash().unwrap()
        );
        assert_eq!(
            f.acceptance.host_bootstrap_binding_hash,
            f.binding.host_bootstrap_binding_hash().unwrap()
        );

        let mut changed_binding = f.binding.clone();
        changed_binding.signature = "00".repeat(64);
        changed_binding.validate().unwrap();
        assert_eq!(
            changed_binding.host_bootstrap_binding_hash().unwrap(),
            f.binding.host_bootstrap_binding_hash().unwrap()
        );
        assert!(changed_binding.verify_signature(&trusted).is_err());

        let mut changed_acceptance = f.acceptance.clone();
        changed_acceptance.signature = "00".repeat(64);
        changed_acceptance.validate().unwrap();
        assert_eq!(
            changed_acceptance.host_bootstrap_acceptance_hash().unwrap(),
            f.acceptance.host_bootstrap_acceptance_hash().unwrap()
        );
        assert!(changed_acceptance.verify_host_signature().is_err());

        let mut changed_hia = f.hia.clone();
        changed_hia.signature = "00".repeat(64);
        changed_hia.validate().unwrap();
        assert_ne!(
            changed_hia.host_identity_anchor_hash().unwrap(),
            f.hia.host_identity_anchor_hash().unwrap()
        );
        assert!(changed_hia.verify_host_signature().is_err());

        let mut wrong_host_sig = f.hia.clone();
        wrong_host_sig.signature = sign_unsigned(
            HOST_IDENTITY_ANCHOR_V3_SIGNING_DOMAIN,
            &wrong_host_sig,
            "signature",
            &s(OTHER),
        )
        .unwrap();
        wrong_host_sig.validate().unwrap();
        assert!(wrong_host_sig.verify_host_signature().is_err());

        let untrusted = f.binding.clone().sign(&s(OTHER)).unwrap();
        assert!(matches!(
            untrusted.verify_signature(&trusted),
            Err(HostLifecycleError::UntrustedSigner(_))
        ));

        assert!(
            HostBootstrapAcceptance::for_binding(
                &f.binding,
                PERSON_ID.to_string(),
                d(A0),
                d(R0),
                199,
                &s(HOST)
            )
            .is_err()
        );
        assert!(
            HostBootstrapAcceptance::for_binding(
                &f.binding,
                PERSON_ID.to_string(),
                d(A0),
                d(R0),
                0,
                &s(HOST)
            )
            .is_err()
        );

        let mut hia_value = serde_json::to_value(&f.hia).unwrap();
        hia_value["profile"] = json!("host.identity-anchor/v2");
        let v2_named: HostIdentityAnchorV3 = serde_json::from_value(hia_value).unwrap();
        assert!(v2_named.validate().is_err());
        let mut hia_value = serde_json::to_value(&f.hia).unwrap();
        hia_value["person_id"] = json!(PERSON_ID);
        assert!(serde_json::from_value::<HostIdentityAnchorV3>(hia_value).is_err());
        let mut hia_value = serde_json::to_value(&f.hia).unwrap();
        hia_value["host_bootstrap_binding"]["host_id"] = json!(d(OTHER));
        let bad_binding: HostIdentityAnchorV3 = serde_json::from_value(hia_value).unwrap();
        assert!(bad_binding.validate().is_err());

        let mut wrong_binding = f.hia.clone();
        wrong_binding.host_bootstrap_binding.signature = "00".repeat(64);
        assert!(
            wrong_binding
                .verify_bootstrap_binding_signature(&trusted)
                .is_err()
        );
    }

    #[test]
    fn migration_reservation_and_recovery_transition_v2() {
        let m = migration_fixture();
        m.acceptance.verify_host_signature().unwrap();
        m.reservation.validate().unwrap();
        m.reservation
            .verify_signatures(Some(&d(SOURCE_R0)))
            .unwrap();
        m.reservation
            .verify_migration_for_state(&m.source_pcs)
            .unwrap();
        assert!(m.reservation.verify_signatures(None).is_err());
        assert!(m.reservation.verify_signatures(Some(&d(OTHER))).is_err());

        let mut stale = m.reservation.clone();
        stale.body.previous_epoch = Some(2);
        assert!(stale.verify_migration_for_state(&m.source_pcs).is_err());
        let mut r1_eq_current_a0 = m.reservation.clone();
        r1_eq_current_a0.body.recovery_authority = d(SOURCE_A0);
        assert!(matches!(
            r1_eq_current_a0.verify_migration_for_state(&m.source_pcs),
            Err(HostLifecycleError::InvalidField {
                field: "recovery_authority",
                ..
            })
        ));
        let mut a1_eq_current_r0 = m.reservation.clone();
        a1_eq_current_r0.body.person_authority = d(SOURCE_R0);
        assert!(matches!(
            a1_eq_current_r0.verify_migration_for_state(&m.source_pcs),
            Err(HostLifecycleError::InvalidField {
                field: "person_authority",
                ..
            })
        ));

        m.transition.validate().unwrap();
        m.transition.validate_at(520).unwrap();
        m.transition.validate_at(820).unwrap();
        assert!(m.transition.validate_at(821).is_err());
        m.transition.verify_signatures(&d(SOURCE_R0)).unwrap();
        m.transition.verify_for_state(&m.source_pcs).unwrap();
        assert!(m.transition.verify_signatures(&d(A1)).is_err());

        let mut old_domain = m.transition.clone();
        old_domain.old_recovery_authority_signature = sign_object(
            RECOVERY_TRANSITION_OLD_RECOVERY_AUTHORITY_DOMAIN,
            &m.transition.body,
            &s(SOURCE_R0),
        )
        .unwrap();
        old_domain.validate().unwrap();
        assert!(old_domain.verify_signatures(&d(SOURCE_R0)).is_err());

        let mut wrong_a1 = m.transition.clone();
        wrong_a1.new_person_authority_proof_of_possession = sign_object(
            RECOVERY_TRANSITION_V2_PERSON_AUTHORITY_DOMAIN,
            &m.transition.body,
            &s(R1),
        )
        .unwrap();
        wrong_a1.validate().unwrap();
        assert!(wrong_a1.verify_signatures(&d(SOURCE_R0)).is_err());

        let mut v = serde_json::to_value(&m.transition).unwrap();
        v["body"].as_object_mut().unwrap().remove("reservation_id");
        assert!(serde_json::from_value::<RecoveryTransitionV2>(v).is_err());
        let mut v = serde_json::to_value(&m.transition).unwrap();
        v["provider_id"] = json!(PROVIDER_ID);
        assert!(serde_json::from_value::<RecoveryTransitionV2>(v).is_err());

        let mut hash_mismatch = m.transition.clone();
        hash_mismatch.body.host_bootstrap_acceptance_hash = digest(0x99);
        assert!(hash_mismatch.validate().is_err());

        let mut stale_reference = m.transition.clone();
        stale_reference.body.previous_state_digest = digest(0x98);
        assert!(stale_reference.verify_for_state(&m.source_pcs).is_err());

        assert!(m.transition.verify_for_state(&m.source_pcs).is_ok());
        assert_eq!(
            m.transition.transition_digest().unwrap(),
            content_digest(RECOVERY_TRANSITION_V2_DIGEST_DOMAIN, &m.transition.body).unwrap()
        );
    }

    #[test]
    fn provider_host_activation_signatures_and_pcs_cross_checks() {
        let f = enrollment_fixture();
        let activation = activation_fixture(&f);
        activation.validate().unwrap();
        activation
            .verify_provider_signature(&public_key_from_seed(&s(PROVIDER)))
            .unwrap();
        activation.verify_host_signatures().unwrap();
        activation
            .verify_bootstrap_binding_signature(&trusted_chain())
            .unwrap();
        assert!(
            activation
                .verify_provider_signature(&public_key_from_seed(&s(OTHER)))
                .is_err()
        );
        let activation_digest = activation.activation_digest().unwrap();
        assert_eq!(
            activation_digest,
            content_digest(PROVIDER_HOST_ACTIVATION_DIGEST_DOMAIN, &activation).unwrap()
        );

        let other_signer = ProviderHostActivation {
            provider_signature: String::new(),
            ..activation.clone()
        }
        .sign(&s(OTHER))
        .unwrap();
        other_signer
            .verify_provider_signature(&public_key_from_seed(&s(OTHER)))
            .unwrap();
        assert!(
            other_signer
                .verify_provider_signature(&public_key_from_seed(&s(PROVIDER)))
                .is_err()
        );

        let mut bad_hia = activation.clone();
        bad_hia.host_identity_anchor.profile = "host.identity-anchor/v2".to_string();
        assert!(bad_hia.validate().is_err());
        let mut bad_pcs_provider = activation.clone();
        bad_pcs_provider.initial_registration.body.provider_id = "other-provider".to_string();
        assert!(bad_pcs_provider.validate().is_err());
        let mut bad_hia_hash = activation.clone();
        bad_hia_hash
            .host_identity_anchor
            .host_bootstrap_acceptance_hash = digest(0x97);
        assert!(bad_hia_hash.validate().is_err());

        let mut v = serde_json::to_value(&activation).unwrap();
        v["initial_registration"]["provider_signature"] = json!("00".repeat(64));
        assert!(serde_json::from_value::<ProviderHostActivation>(v).is_err());
        let mut v = serde_json::to_value(&activation).unwrap();
        v["extra"] = json!(true);
        assert!(serde_json::from_value::<ProviderHostActivation>(v).is_err());
    }

    #[test]
    fn host_claim_state_rules_and_lifecycle_status() {
        let f = enrollment_fixture();
        let reserved = reserved_claim(&f);
        reserved.validate().unwrap();
        assert!(
            serde_json::to_value(&reserved)
                .unwrap()
                .get("activated_at")
                .is_none()
        );
        let active = active_claim(&f);
        active.validate().unwrap();
        let retired = retired_claim(&f);
        retired.validate().unwrap();

        let mut bad = reserved.clone();
        bad.activated_at = Some(1);
        assert!(bad.validate().is_err());
        let mut bad = active.clone();
        bad.activated_at = None;
        assert!(bad.validate().is_err());
        let mut bad = retired.clone();
        bad.retirement_id = None;
        assert!(bad.validate().is_err());
        let mut bad = retired.clone();
        bad.retirement_reason = Some(HostRetirementReason::ProfileAbandoned);
        assert!(bad.validate().is_err());
        let mut bad = retired.clone();
        bad.activated_at = None;
        assert!(bad.validate().is_err());
        let mut never_active = retired.clone();
        never_active.retirement_reason = Some(HostRetirementReason::ProfileAbandoned);
        never_active.activated_at = None;
        never_active.validate().unwrap();
        let mut bad = retired.clone();
        bad.retirement_reason = Some(HostRetirementReason::CancelledReservation);
        bad.activated_at = None;
        assert!(bad.validate().is_err());
        let mut bad = reserved_claim(&f);
        bad.provider_id = None;
        assert!(bad.validate().is_err());
        let mut bad = active.clone();
        bad.recovery_authority = bad.person_authority.clone();
        assert!(bad.validate().is_err());

        let mut value = serde_json::to_value(&reserved).unwrap();
        value["activated_at"] = Value::Null;
        assert!(serde_json::from_value::<HostClaim>(value).is_err());
        let mut value = serde_json::to_value(&reserved).unwrap();
        value["extra"] = json!(true);
        assert!(serde_json::from_value::<HostClaim>(value).is_err());

        let reserved_status = HostLifecycleStatus {
            profile: HOST_LIFECYCLE_STATUS_PROFILE.to_string(),
            host_id: reserved.host_id.clone(),
            host_key_binding_hash: reserved.host_key_binding_hash.clone(),
            hia_id: reserved.hia_id.clone(),
            host_claim_state: HostClaimState::Reserved,
            hia_state: None,
            retirement_id: None,
            state_version: 1,
            audit_id: 2,
        };
        reserved_status.validate().unwrap();

        let mut active_status = reserved_status.clone();
        active_status.host_claim_state = HostClaimState::Active;
        active_status.hia_state = Some(HiaState::Active);
        active_status.validate().unwrap();

        let mut retired_status = reserved_status.clone();
        retired_status.host_claim_state = HostClaimState::Retired;
        retired_status.retirement_id = retired.retirement_id.clone();
        retired_status.validate().unwrap();
        retired_status.hia_state = Some(HiaState::Retired);
        retired_status.validate().unwrap();

        let mut bad = active_status.clone();
        bad.hia_state = Some(HiaState::Retired);
        assert!(bad.validate().is_err());
        let mut bad = active_status.clone();
        bad.hia_state = None;
        assert!(bad.validate().is_err());
        let mut bad = reserved_status.clone();
        bad.hia_state = Some(HiaState::Active);
        assert!(bad.validate().is_err());
        let mut bad = retired_status.clone();
        bad.hia_state = Some(HiaState::Active);
        assert!(bad.validate().is_err());
        let mut bad = retired_status.clone();
        bad.retirement_id = None;
        assert!(bad.validate().is_err());

        let proof_nonce = nonce(0x66);
        let proof = sign_chain_proof(
            serde_json::to_value(&active_status).unwrap(),
            HOST_LIFECYCLE_STATUS_PROOF_DOMAIN,
            &proof_nonce,
            1000,
        );
        let trusted = trusted_chain();
        let got = HostLifecycleStatus::verify_proof(&proof, &trusted, &proof_nonce, 1000).unwrap();
        assert_eq!(got, active_status);
        assert!(HostLifecycleStatus::verify_proof(&proof, &trusted, &nonce(0x67), 1000).is_err());
        assert!(HostLifecycleStatus::verify_proof(&proof, &trusted, &proof_nonce, 1401).is_err());

        let mut value = serde_json::to_value(&reserved_status).unwrap();
        value["profile"] = json!("host.identity-anchor/v3");
        assert!(
            serde_json::from_value::<HostLifecycleStatus>(value)
                .unwrap()
                .validate()
                .is_err()
        );
    }

    #[test]
    fn currentness_bundle_cross_checks_and_proof() {
        let f = enrollment_fixture();
        let pcs = PersonControlState::initial(&f.initial_registration.body).unwrap();
        let claim = active_claim(&f);
        let lifecycle = HostLifecycleStatus {
            profile: HOST_LIFECYCLE_STATUS_PROFILE.to_string(),
            host_id: claim.host_id.clone(),
            host_key_binding_hash: claim.host_key_binding_hash.clone(),
            hia_id: claim.hia_id.clone(),
            host_claim_state: HostClaimState::Active,
            hia_state: Some(HiaState::Active),
            retirement_id: None,
            state_version: 7,
            audit_id: 9,
        };
        let bundle = HostCurrentnessBundle {
            profile: PERSON_HOST_CURRENTNESS_PROFILE.to_string(),
            person_id: PERSON_ID.to_string(),
            state_version: 7,
            audit_id: 9,
            person_control_state: pcs,
            host_claim: claim,
            host_identity_anchor: f.hia.clone(),
            host_bootstrap_acceptance: f.acceptance.clone(),
            host_lifecycle: lifecycle,
        };
        bundle.validate().unwrap();
        bundle.verify_embedded_signatures(&trusted_chain()).unwrap();

        let proof_nonce = nonce(0x68);
        let proof = sign_chain_proof(
            serde_json::to_value(&bundle).unwrap(),
            PERSON_HOST_CURRENTNESS_PROOF_DOMAIN,
            &proof_nonce,
            1000,
        );
        let trusted = trusted_chain();
        let got =
            HostCurrentnessBundle::verify_proof(&proof, &trusted, &proof_nonce, 1000).unwrap();
        assert_eq!(got, bundle);

        let mut bad = bundle.clone();
        bad.state_version = 8;
        assert!(bad.validate().is_err());
        let mut bad = bundle.clone();
        bad.host_lifecycle.hia_state = Some(HiaState::Retired);
        assert!(bad.validate().is_err());
        let mut bad = bundle.clone();
        bad.person_control_state.recovery_authority = d(OTHER);
        assert!(bad.validate().is_err());
        let mut bad = bundle.clone();
        bad.host_claim.state = HostClaimState::Reserved;
        assert!(bad.validate().is_err());
        let mut bad = bundle.clone();
        bad.person_id = format!("person:{}", "b".repeat(32));
        assert!(bad.validate().is_err());

        assert!(HostCurrentnessBundle::verify_proof(&proof, &trusted, &proof_nonce, 1301).is_err());
        assert!(HostCurrentnessBundle::verify_proof(&proof, &trusted, &nonce(0x69), 1000).is_err());
    }

    #[test]
    fn retirement_id_attestation_and_fresh_read_proof() {
        let f = enrollment_fixture();
        let claim = active_claim(&f);
        let input = RetirementIdInput {
            host_id: claim.host_id.clone(),
            host_key_binding_hash: claim.host_key_binding_hash.clone(),
            hia_id: claim.hia_id.clone(),
            person_id: claim.person_id.clone(),
            reservation_id: claim.reservation_id.clone(),
            reservation_kind: claim.reservation_kind,
            previous_claim_state: RetirementClaimState::Active,
            retirement_reason: HostRetirementReason::Migration,
            trigger_nonce: nonce(0x33),
        };
        input.validate().unwrap();
        let retirement_id = input.retirement_id().unwrap();
        assert_eq!(
            retirement_id,
            content_digest(HOST_RETIREMENT_ID_DOMAIN, &input).unwrap()
        );
        assert_eq!(retirement_id.len(), 8 + 64);

        let mut deletion_input = input.clone();
        deletion_input.retirement_reason = HostRetirementReason::PersonDeletion;
        deletion_input.previous_claim_state = RetirementClaimState::Reserved;
        deletion_input.trigger_nonce = "ab".repeat(16);
        assert!(deletion_input.retirement_id().is_ok());
        deletion_input.trigger_nonce = nonce(0x11);
        assert!(deletion_input.validate().is_err());
        let mut migration_32 = input.clone();
        migration_32.trigger_nonce = "ab".repeat(16);
        assert!(migration_32.validate().is_err());
        let mut bad = input.clone();
        bad.previous_claim_state = RetirementClaimState::Reserved;
        assert!(bad.validate().is_err());
        let mut bad = input.clone();
        bad.retirement_reason = HostRetirementReason::CancelledReservation;
        bad.previous_claim_state = RetirementClaimState::Reserved;
        assert!(bad.validate().is_err());
        let mut bad = input.clone();
        bad.retirement_reason = HostRetirementReason::ProfileAbandoned;
        bad.previous_claim_state = RetirementClaimState::Reserved;
        bad.reservation_kind = ReservationKind::Migration;
        assert!(bad.validate().is_err());
        let mut bad = input.clone();
        bad.retirement_reason = HostRetirementReason::CancelledReservation;
        bad.previous_claim_state = RetirementClaimState::Reserved;
        bad.reservation_kind = ReservationKind::Enrollment;
        assert!(bad.validate().is_err());
        let mut bad = input.clone();
        bad.retirement_reason = HostRetirementReason::ProfileAbandoned;
        assert!(bad.validate().is_err());

        let attestation = HostRetirementAttestation {
            profile: HOST_RETIREMENT_ATTESTATION_PROFILE.to_string(),
            host_id: claim.host_id.clone(),
            host_key_binding_hash: claim.host_key_binding_hash.clone(),
            hia_id: claim.hia_id.clone(),
            retired_at: 900,
            retirement_id: retirement_id.clone(),
            state_version: 10,
            audit_id: 11,
            signer: String::new(),
            signature: String::new(),
        }
        .sign(&s(CHAIN))
        .unwrap();
        let trusted = trusted_chain();
        attestation.verify_signature(&trusted).unwrap();

        let proof_nonce = nonce(0x6a);
        let proof = sign_chain_proof(
            serde_json::to_value(&attestation).unwrap(),
            HOST_RETIREMENT_ATTESTATION_READ_PROOF_DOMAIN,
            &proof_nonce,
            1000,
        );
        let got =
            HostRetirementAttestation::verify_read_proof(&proof, &trusted, &proof_nonce, 1000)
                .unwrap();
        assert_eq!(got, attestation);
        assert!(
            HostRetirementAttestation::verify_read_proof(&proof, &trusted, &proof_nonce, 1000)
                .is_ok()
        );
        let early_nonce = nonce(0x6b);
        let early_proof = sign_chain_proof(
            serde_json::to_value(&attestation).unwrap(),
            HOST_RETIREMENT_ATTESTATION_READ_PROOF_DOMAIN,
            &early_nonce,
            800,
        );
        assert!(
            HostRetirementAttestation::verify_read_proof(&early_proof, &trusted, &early_nonce, 800)
                .is_err()
        );

        let other = attestation.clone().sign(&s(OTHER)).unwrap();
        assert!(matches!(
            other.verify_signature(&trusted),
            Err(HostLifecycleError::UntrustedSigner(_))
        ));
        let mut tampered = attestation.clone();
        tampered.signature = "00".repeat(64);
        assert!(tampered.verify_signature(&trusted).is_err());

        let mut value = serde_json::to_value(&attestation).unwrap();
        value["person_id"] = json!(PERSON_ID);
        assert!(serde_json::from_value::<HostRetirementAttestation>(value).is_err());
        let mut value = serde_json::to_value(&attestation).unwrap();
        value["extra"] = json!(true);
        assert!(serde_json::from_value::<HostRetirementAttestation>(value).is_err());
    }

    #[test]
    fn authority_key_binding_registry_and_signed_status_read() {
        let host_entry = AuthorityKeyBinding {
            key_did: d(HOST),
            role: AuthorityKeyRole::Host,
            principal_kind: AuthorityPrincipalKind::Host,
            principal_id: d(HOST),
            verification_method: None,
            bound_at: 100,
            retired_at: None,
        };
        host_entry.validate().unwrap();
        let value = serde_json::to_value(&host_entry).unwrap();
        assert!(value.get("verification_method").is_none());
        assert!(value.get("retired_at").is_none());

        let provider_entry = AuthorityKeyBinding {
            key_did: d(OTHER),
            role: AuthorityKeyRole::ProviderIssuer,
            principal_kind: AuthorityPrincipalKind::Provider,
            principal_id: PROVIDER_ID.to_string(),
            verification_method: Some(PROVIDER_METHOD.to_string()),
            bound_at: 100,
            retired_at: None,
        };
        provider_entry.validate().unwrap();
        let mut bad = provider_entry.clone();
        bad.verification_method = None;
        assert!(bad.validate().is_err());
        let mut bad = host_entry.clone();
        bad.principal_id = d(A0);
        assert!(bad.validate().is_err());
        let mut bad = host_entry.clone();
        bad.verification_method = Some(PROVIDER_METHOD.to_string());
        assert!(bad.validate().is_err());
        let mut bad = provider_entry.clone();
        bad.principal_kind = AuthorityPrincipalKind::Host;
        assert!(bad.validate().is_err());

        let mut value = serde_json::to_value(&provider_entry).unwrap();
        value["retired_at"] = Value::Null;
        assert!(serde_json::from_value::<AuthorityKeyBinding>(value).is_err());
        let mut value = serde_json::to_value(&provider_entry).unwrap();
        value["extra"] = json!(true);
        assert!(serde_json::from_value::<AuthorityKeyBinding>(value).is_err());

        let bound = AuthorityKeyBindingStatus {
            key_did: provider_entry.key_did.clone(),
            status: AuthorityKeyBindingStatusKind::Bound,
            binding: Some(provider_entry.clone()),
            state_version: 12,
            audit_id: 13,
        };
        bound.validate().unwrap();
        let unbound = AuthorityKeyBindingStatus {
            key_did: d(A0),
            status: AuthorityKeyBindingStatusKind::Unbound,
            binding: None,
            state_version: 12,
            audit_id: 13,
        };
        unbound.validate().unwrap();
        assert!(
            serde_json::to_value(&unbound)
                .unwrap()
                .get("binding")
                .is_none()
        );

        let mut bad = bound.clone();
        bad.binding = None;
        assert!(bad.validate().is_err());
        let mut bad = unbound.clone();
        bad.binding = Some(provider_entry);
        assert!(bad.validate().is_err());
        let mut bad = bound.clone();
        bad.binding.as_mut().unwrap().key_did = d(A1);
        assert!(bad.validate().is_err());

        let trusted = trusted_chain();
        let nonce = nonce(0x6b);
        let proof = sign_chain_proof(
            serde_json::to_value(&bound).unwrap(),
            AUTHORITY_KEY_BINDING_STATUS_PROOF_DOMAIN,
            &nonce,
            2000,
        );
        let got = AuthorityKeyBindingStatus::verify_proof(&proof, &trusted, &nonce, 2000).unwrap();
        assert_eq!(got, bound);
        let unbound_proof = sign_chain_proof(
            serde_json::to_value(&unbound).unwrap(),
            AUTHORITY_KEY_BINDING_STATUS_PROOF_DOMAIN,
            &nonce,
            2000,
        );
        assert!(
            AuthorityKeyBindingStatus::verify_proof(&unbound_proof, &trusted, &nonce, 2000).is_ok()
        );
        let mut value = serde_json::to_value(&bound).unwrap();
        value["profile"] = json!("host.lifecycle-status/v1");
        assert!(serde_json::from_value::<AuthorityKeyBindingStatus>(value).is_err());
    }

    #[test]
    fn host_reservation_cancel_roles_freshness_and_digest() {
        let f = enrollment_fixture();
        let cancel = HostReservationCancel {
            profile: HOST_RESERVATION_CANCEL_PROFILE.to_string(),
            reservation_id: f.binding.reservation_id.clone(),
            reserved_hia_id: f.binding.reserved_hia_id.clone(),
            reservation_kind: ReservationKind::Enrollment,
            host_id: f.body.host_id.clone(),
            host_key_binding_hash: f.body.host_key_binding_hash.clone(),
            person_id: f.body.person_id.clone(),
            previous_epoch: None,
            previous_state_digest: None,
            nonce: nonce(0x55),
            issued_at: 1000,
            signature: String::new(),
        }
        .sign(&s(R0))
        .unwrap();
        cancel.validate().unwrap();
        cancel.verify_signature(&d(R0)).unwrap();
        assert!(cancel.verify_signature(&d(A0)).is_err());
        cancel.validate_at(1000).unwrap();
        cancel.validate_at(1300).unwrap();
        assert!(cancel.validate_at(1301).is_err());
        assert!(
            cancel
                .validate_for_reservation_body(&f.reservation.body)
                .is_ok()
        );
        assert_eq!(
            cancel.cancel_reservation_digest().unwrap(),
            content_digest(HOST_RESERVATION_CANCEL_DIGEST_DOMAIN, &cancel).unwrap()
        );

        let wrong_signer = HostReservationCancel {
            signature: String::new(),
            ..cancel.clone()
        }
        .sign(&s(OTHER))
        .unwrap();
        assert!(wrong_signer.verify_signature(&d(R0)).is_err());

        let mut bad = cancel.clone();
        bad.previous_epoch = Some(1);
        assert!(bad.validate().is_err());
        let mut value = serde_json::to_value(&cancel).unwrap();
        value["previous_epoch"] = Value::Null;
        assert!(serde_json::from_value::<HostReservationCancel>(value).is_err());

        let m = migration_fixture();
        let migration_cancel = HostReservationCancel {
            profile: HOST_RESERVATION_CANCEL_PROFILE.to_string(),
            reservation_id: m.binding.reservation_id.clone(),
            reserved_hia_id: m.binding.reserved_hia_id.clone(),
            reservation_kind: ReservationKind::Migration,
            host_id: d(HOST),
            host_key_binding_hash: m.target_host_binding.binding_hash(),
            person_id: PERSON_ID.to_string(),
            previous_epoch: Some(m.source_pcs.epoch),
            previous_state_digest: Some(m.source_pcs.state_digest.clone()),
            nonce: nonce(0x56),
            issued_at: 1000,
            signature: String::new(),
        }
        .sign(&s(SOURCE_R0))
        .unwrap();
        migration_cancel.validate().unwrap();
        migration_cancel.verify_signature(&d(SOURCE_R0)).unwrap();
        migration_cancel
            .validate_for_reservation_body(&m.reservation.body)
            .unwrap();
        let mut missing = migration_cancel.clone();
        missing.previous_state_digest = None;
        assert!(missing.validate().is_err());
    }

    #[test]
    fn receipt_payloads_and_migration_receipt_linkage() {
        let f = enrollment_fixture();
        let reservation_payload = HostReservationReceiptPayload {
            host_reservation: f.reservation.clone(),
            host_bootstrap_binding: f.binding.clone(),
            host_claim: reserved_claim(&f),
        };
        reservation_payload.validate().unwrap();
        let reservation_proof = sign_chain_proof(
            serde_json::to_value(&reservation_payload).unwrap(),
            HOST_RESERVATION_RECEIPT_PROOF_DOMAIN,
            &nonce(0x11),
            2000,
        );
        let trusted = trusted_chain();
        let got =
            HostReservationReceiptPayload::verify_proof(&reservation_proof, &trusted, &nonce(0x11))
                .unwrap();
        assert_eq!(got, reservation_payload);
        assert!(
            HostReservationReceiptPayload::verify_proof(&reservation_proof, &trusted, &nonce(0x12))
                .is_err()
        );

        let activation_payload = HostEnrollmentActivationReceiptPayload {
            person_control_state: PersonControlState::initial(&f.initial_registration.body)
                .unwrap(),
            host_claim: active_claim(&f),
            host_identity_anchor: f.hia.clone(),
            state_version: 300,
            audit_id: 400,
        };
        activation_payload.validate().unwrap();
        let activation_proof = sign_chain_proof(
            serde_json::to_value(&activation_payload).unwrap(),
            HOST_ENROLLMENT_ACTIVATION_RECEIPT_PROOF_DOMAIN,
            &nonce(0x11),
            2100,
        );
        let got = HostEnrollmentActivationReceiptPayload::verify_proof(
            &activation_proof,
            &trusted,
            &nonce(0x11),
        )
        .unwrap();
        assert_eq!(got, activation_payload);
        assert_eq!(got.state_version, 300);
        assert_eq!(got.audit_id, 400);

        // A re-signed proof for the same original payload (new attested_at) retains the
        // original activation state version/audit ID; those fields are covered by the proof.
        let replayed_proof = sign_chain_proof(
            serde_json::to_value(&activation_payload).unwrap(),
            HOST_ENROLLMENT_ACTIVATION_RECEIPT_PROOF_DOMAIN,
            &nonce(0x11),
            2200,
        );
        let replayed = HostEnrollmentActivationReceiptPayload::verify_proof(
            &replayed_proof,
            &trusted,
            &nonce(0x11),
        )
        .unwrap();
        assert_eq!(replayed, activation_payload);
        assert_eq!(replayed.state_version, 300);
        assert_eq!(replayed.audit_id, 400);

        let mut tampered_proof = activation_proof.clone();
        tampered_proof.payload["state_version"] = json!(301);
        assert!(
            HostEnrollmentActivationReceiptPayload::verify_proof(
                &tampered_proof,
                &trusted,
                &nonce(0x11)
            )
            .is_err()
        );
        let mut zero_state = activation_payload.clone();
        zero_state.state_version = 0;
        assert!(zero_state.validate().is_err());
        let mut zero_audit = activation_payload.clone();
        zero_audit.audit_id = 0;
        assert!(zero_audit.validate().is_err());
        let mut max_metadata = activation_payload.clone();
        max_metadata.state_version = i64::MAX as u64;
        max_metadata.audit_id = i64::MAX as u64;
        max_metadata.validate().unwrap();
        let mut too_large_state = activation_payload.clone();
        too_large_state.state_version = i64::MAX as u64 + 1;
        assert!(too_large_state.validate().is_err());
        let mut too_large_audit = activation_payload.clone();
        too_large_audit.audit_id = i64::MAX as u64 + 1;
        assert!(too_large_audit.validate().is_err());
        let mut missing_state = serde_json::to_value(&activation_payload).unwrap();
        missing_state
            .as_object_mut()
            .unwrap()
            .remove("state_version");
        assert!(
            serde_json::from_value::<HostEnrollmentActivationReceiptPayload>(missing_state)
                .is_err()
        );
        let mut null_audit = serde_json::to_value(&activation_payload).unwrap();
        null_audit["audit_id"] = Value::Null;
        assert!(
            serde_json::from_value::<HostEnrollmentActivationReceiptPayload>(null_audit).is_err()
        );
        let mut above_bound = serde_json::to_value(&activation_payload).unwrap();
        above_bound["state_version"] = json!(i64::MAX as u64 + 1);
        assert!(
            serde_json::from_value::<HostEnrollmentActivationReceiptPayload>(above_bound)
                .unwrap()
                .validate()
                .is_err()
        );
        let mut negative = serde_json::to_value(&activation_payload).unwrap();
        negative["audit_id"] = json!(-1);
        assert!(
            serde_json::from_value::<HostEnrollmentActivationReceiptPayload>(negative).is_err()
        );
        let mut non_integer = serde_json::to_value(&activation_payload).unwrap();
        non_integer["audit_id"] = json!(1.5);
        assert!(
            serde_json::from_value::<HostEnrollmentActivationReceiptPayload>(non_integer).is_err()
        );

        let m = migration_fixture();
        let source_claim = HostClaim {
            profile: HOST_LIFECYCLE_STATUS_PROFILE.to_string(),
            host_id: m.source_pcs.active_host.host_id.clone(),
            host_key_binding_hash: m.source_pcs.active_host.host_key_binding_hash.clone(),
            person_id: PERSON_ID.to_string(),
            reservation_kind: ReservationKind::Enrollment,
            provider_id: Some(PROVIDER_ID.to_string()),
            provider_authorization_digest: Some(digest(0x99)),
            person_authority: m.source_pcs.active_host.person_authority.clone(),
            recovery_authority: m.source_pcs.recovery_authority.clone(),
            hia_id: m.source_pcs.active_host.hia_id.clone(),
            reservation_id: format!("reservation:{}", "cd".repeat(32)),
            state: HostClaimState::Retired,
            reserved_at: 100,
            activated_at: Some(150),
            retired_at: Some(530),
            retirement_reason: Some(HostRetirementReason::Migration),
            retirement_id: Some(digest(0x45)),
        };
        source_claim.validate().unwrap();
        let target_claim = HostClaim {
            profile: HOST_LIFECYCLE_STATUS_PROFILE.to_string(),
            host_id: d(HOST),
            host_key_binding_hash: m.target_host_binding.binding_hash(),
            person_id: PERSON_ID.to_string(),
            reservation_kind: ReservationKind::Migration,
            provider_id: None,
            provider_authorization_digest: None,
            person_authority: d(A1),
            recovery_authority: d(R1),
            hia_id: m.binding.reserved_hia_id.clone(),
            reservation_id: m.binding.reservation_id.clone(),
            state: HostClaimState::Active,
            reserved_at: m.binding.issued_at,
            activated_at: Some(540),
            retired_at: None,
            retirement_reason: None,
            retirement_id: None,
        };
        target_claim.validate().unwrap();
        let mut target_pcs = m.source_pcs.clone();
        target_pcs.epoch = 2;
        target_pcs.previous_state_digest = Some(m.source_pcs.state_digest.clone());
        target_pcs.active_host = PersonActiveHost {
            host_id: d(HOST),
            host_key_binding_hash: m.target_host_binding.binding_hash(),
            hia_id: m.binding.reserved_hia_id.clone(),
            person_authority: d(A1),
        };
        target_pcs.recovery_authority = d(R1);
        target_pcs.state_digest = String::new();
        target_pcs.state_digest = target_pcs.compute_state_digest().unwrap();
        target_pcs.validate().unwrap();
        let attestation = HostRetirementAttestation {
            profile: HOST_RETIREMENT_ATTESTATION_PROFILE.to_string(),
            host_id: source_claim.host_id.clone(),
            host_key_binding_hash: source_claim.host_key_binding_hash.clone(),
            hia_id: source_claim.hia_id.clone(),
            retired_at: 530,
            retirement_id: digest(0x45),
            state_version: 9,
            audit_id: 10,
            signer: String::new(),
            signature: String::new(),
        }
        .sign(&s(CHAIN))
        .unwrap();
        let migration_payload = HostMigrationActivationReceiptPayload {
            person_control_state: target_pcs,
            host_claim: target_claim,
            host_identity_anchor: m.hia.clone(),
            previous_host_claim: source_claim,
            host_retirement_attestation: attestation,
        };
        migration_payload.validate().unwrap();
        let migration_proof = sign_chain_proof(
            serde_json::to_value(&migration_payload).unwrap(),
            HOST_MIGRATION_ACTIVATION_RECEIPT_PROOF_DOMAIN,
            &nonce(0x33),
            2200,
        );
        let got = HostMigrationActivationReceiptPayload::verify_proof(
            &migration_proof,
            &trusted,
            &nonce(0x33),
        )
        .unwrap();
        assert_eq!(got, migration_payload);

        let mut bad = migration_payload.clone();
        bad.previous_host_claim.host_id = d(OTHER);
        assert!(bad.validate().is_err());
    }

    #[test]
    fn invalid_identifiers_hex_and_closed_shapes_are_rejected() {
        let f = enrollment_fixture();

        let mut claim = reserved_claim(&f);
        claim.person_id = format!("person:{}", "A".repeat(32));
        assert!(claim.validate().is_err());
        let mut claim = reserved_claim(&f);
        claim.hia_id =
            "d8b174b39605e27bb170d5ac04dc484b0b8740a08d15c166d5913ac1abe5cc04".to_string();
        assert!(claim.validate().is_err());
        let mut claim = reserved_claim(&f);
        claim.reservation_id = format!("reservation:{}", "AA".repeat(32));
        assert!(claim.validate().is_err());
        let mut claim = reserved_claim(&f);
        claim.host_key_binding_hash = format!("blake2b:{}", "A".repeat(64));
        assert!(claim.validate().is_err());
        let mut claim = reserved_claim(&f);
        claim.host_id = "did:web:not-a-host".to_string();
        assert!(claim.validate().is_err());

        let mut binding = f.binding.clone();
        binding.reserved_hia_id = "not-an-hia-id".to_string();
        assert!(binding.validate().is_err());
        let mut binding = f.binding.clone();
        binding.signature = binding.signature.to_uppercase();
        assert!(binding.validate().is_err());
        let mut binding = f.binding.clone();
        binding.signature = "00".repeat(63);
        assert!(binding.validate().is_err());

        let mut value = serde_json::to_value(&f.binding).unwrap();
        value["extra"] = json!(true);
        assert!(serde_json::from_value::<HostBootstrapBinding>(value).is_err());
        let mut value = serde_json::to_value(&f.acceptance).unwrap();
        value["extra"] = json!(true);
        assert!(serde_json::from_value::<HostBootstrapAcceptance>(value).is_err());
        let mut value = serde_json::to_value(&f.hia).unwrap();
        value["extra"] = json!(true);
        assert!(serde_json::from_value::<HostIdentityAnchorV3>(value).is_err());

        let mut reservation = f.reservation.clone();
        reservation.current_recovery_authority_signature = Some("00".repeat(64));
        assert!(reservation.validate().is_err());
        let mut bad = f.reservation.clone();
        bad.body.person_authority = d(A1);
        assert!(bad.validate().is_err());
        let mut bad = f.reservation.clone();
        bad.body.kind = ReservationKind::Migration;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn profile_host_backup_head_anchor_wire_and_freshness() {
        let f = enrollment_fixture();
        let state = PersonControlState::initial(&f.initial_registration.body).unwrap();
        let body = ProfileHostBackupHeadAnchorBody {
            person_id: PERSON_ID.to_string(),
            backup_set_id: "A".repeat(43),
            revision: 1,
            digest: digest(0x21),
            nonce: nonce(0x71),
            issued_at: 1000,
        };
        let anchor = ProfileHostBackupHeadAnchor::sign(body.clone(), &s(HOST)).unwrap();
        anchor.validate().unwrap();
        anchor.verify_host_signature(&d(HOST)).unwrap();
        assert!(anchor.verify_host_signature(&d(OTHER)).is_err());
        anchor.verify_for_state(&state).unwrap();
        anchor.validate_at(1000).unwrap();
        anchor.validate_at(1300).unwrap();
        assert!(anchor.validate_at(1301).is_err());
        let input = body.signing_input().unwrap();
        assert!(input.starts_with(
            format!("{}\0", crate::person_control::BACKUP_HEAD_ANCHOR_DOMAIN).as_bytes()
        ));

        let mut bad = body.clone();
        bad.nonce = "ab".repeat(16);
        assert!(bad.validate().is_err());
        let mut bad = body.clone();
        bad.issued_at = 0;
        assert!(bad.validate().is_err());
        let mut bad = body.clone();
        bad.revision = 0;
        assert!(bad.validate().is_err());
        let mut bad = body.clone();
        bad.backup_set_id = "A".repeat(42);
        assert!(bad.validate().is_err());
        let mut bad = body.clone();
        bad.backup_set_id = format!("{}+", "A".repeat(42));
        assert!(bad.validate().is_err());
        let mut bad = body.clone();
        bad.digest = format!("blake2b:{}", "A".repeat(64));
        assert!(bad.validate().is_err());
        let mut bad = nonce(0x72);
        bad.push('0');
        let mut bad_body = body.clone();
        bad_body.nonce = bad;
        assert!(bad_body.validate().is_err());

        let mut bad_anchor = anchor.clone();
        bad_anchor.host_signature = bad_anchor.host_signature.to_uppercase();
        assert!(bad_anchor.validate().is_err());
        let mut bad_anchor = anchor.clone();
        bad_anchor.body.revision = 2;
        assert!(bad_anchor.verify_host_signature(&d(HOST)).is_err());

        let mut value = serde_json::to_value(&anchor).unwrap();
        value["extra"] = json!(true);
        assert!(serde_json::from_value::<ProfileHostBackupHeadAnchor>(value).is_err());
        let mut value = serde_json::to_value(&body).unwrap();
        value["extra"] = json!(true);
        assert!(serde_json::from_value::<ProfileHostBackupHeadAnchorBody>(value).is_err());

        let mut same_head_state = state.clone();
        same_head_state.active_backup_set_id = Some(body.backup_set_id.clone());
        same_head_state.backup_head = Some(crate::person_control::BackupHead {
            revision: body.revision,
            digest: body.digest.clone(),
            anchored_at: 999,
        });
        same_head_state.validate().unwrap();
        anchor
            .validate_at_for_state(5000, &same_head_state)
            .unwrap();
        assert!(anchor.validate_at_for_state(5000, &state).is_err());
        let mut changed = anchor.clone();
        changed.body.revision = 2;
        assert!(
            changed
                .validate_at_for_state(5000, &same_head_state)
                .is_err()
        );
    }

    #[test]
    fn lifecycle_only_bundle_accepts_revoked_and_expired_hia() {
        let bundle = currentness_bundle_fixture();
        let trusted = trusted_chain();
        bundle.validate().unwrap();
        for state in [HiaState::Revoked, HiaState::Expired] {
            let mut lifecycle_bundle = bundle.clone();
            lifecycle_bundle.host_lifecycle.hia_state = Some(state);
            assert!(lifecycle_bundle.validate().is_err());
            lifecycle_bundle.validate_lifecycle().unwrap();
            lifecycle_bundle
                .verify_lifecycle_embedded_signatures(&trusted)
                .unwrap();
            let proof_nonce = nonce(0x72);
            let proof = sign_chain_proof(
                serde_json::to_value(&lifecycle_bundle).unwrap(),
                PERSON_HOST_CURRENTNESS_PROOF_DOMAIN,
                &proof_nonce,
                1000,
            );
            assert!(
                HostCurrentnessBundle::verify_proof(&proof, &trusted, &proof_nonce, 1000).is_err()
            );
            let got =
                HostCurrentnessBundle::verify_lifecycle_proof(&proof, &trusted, &proof_nonce, 1000)
                    .unwrap();
            assert_eq!(got, lifecycle_bundle);
            assert!(
                HostCurrentnessBundle::verify_lifecycle_proof(&proof, &trusted, &nonce(0x73), 1000)
                    .is_err()
            );
        }
        let mut retired = bundle;
        retired.host_lifecycle.hia_state = Some(HiaState::Retired);
        assert!(retired.validate_lifecycle().is_err());
    }

    #[test]
    fn trusted_roots_required_for_embedded_bootstrap_binding() {
        let trusted = trusted_chain();
        let f = enrollment_fixture();
        let fake_binding = f
            .reservation
            .build_bootstrap_binding(200, &s(OTHER))
            .unwrap();
        let fake_acceptance = HostBootstrapAcceptance::for_binding(
            &fake_binding,
            PERSON_ID.to_string(),
            d(A0),
            d(R0),
            210,
            &s(HOST),
        )
        .unwrap();
        let fake_hia =
            HostIdentityAnchorV3::for_acceptance(&fake_acceptance, &fake_binding, &s(HOST))
                .unwrap();
        let mut fake_activation = activation_fixture(&f);
        fake_activation.host_identity_anchor = fake_hia;
        fake_activation.host_bootstrap_acceptance = fake_acceptance;
        fake_activation.provider_signature.clear();
        let fake_activation = fake_activation.sign(&s(PROVIDER)).unwrap();
        let provider_key = public_key_from_seed(&s(PROVIDER));
        fake_activation.verify_host_signatures().unwrap();
        fake_activation
            .verify_provider_signature(&provider_key)
            .unwrap();
        assert!(
            fake_activation
                .verify_bootstrap_binding_signature(&trusted)
                .is_err()
        );
        assert!(
            fake_activation
                .verify_with_trusted_roots(&provider_key, &trusted)
                .is_err()
        );
        activation_fixture(&f)
            .verify_with_trusted_roots(&provider_key, &trusted)
            .unwrap();

        let m = migration_fixture();
        let fake_binding = m
            .reservation
            .build_bootstrap_binding(500, &s(OTHER))
            .unwrap();
        let fake_acceptance = HostBootstrapAcceptance::for_binding(
            &fake_binding,
            PERSON_ID.to_string(),
            d(A1),
            d(R1),
            510,
            &s(HOST),
        )
        .unwrap();
        let fake_hia =
            HostIdentityAnchorV3::for_acceptance(&fake_acceptance, &fake_binding, &s(HOST))
                .unwrap();
        let mut fake_body = m.transition.body.clone();
        fake_body.host_identity_anchor_hash = fake_hia.host_identity_anchor_hash().unwrap();
        fake_body.host_bootstrap_acceptance_hash =
            fake_acceptance.host_bootstrap_acceptance_hash().unwrap();
        let fake_transition = RecoveryTransitionV2::sign(
            fake_body,
            fake_hia,
            fake_acceptance,
            &s(SOURCE_R0),
            &s(HOST),
            &s(A1),
            &s(R1),
        )
        .unwrap();
        fake_transition.verify_signatures(&d(SOURCE_R0)).unwrap();
        fake_transition.verify_for_state(&m.source_pcs).unwrap();
        assert!(
            fake_transition
                .verify_with_trusted_roots(&d(SOURCE_R0), &trusted)
                .is_err()
        );
        assert!(
            fake_transition
                .verify_for_state_with_trusted_roots(&m.source_pcs, &trusted)
                .is_err()
        );
        m.transition
            .verify_with_trusted_roots(&d(SOURCE_R0), &trusted)
            .unwrap();
        m.transition
            .verify_for_state_with_trusted_roots(&m.source_pcs, &trusted)
            .unwrap();
    }

    #[test]
    fn person_tombstone_and_cancel_receipt_payload() {
        let f = enrollment_fixture();
        let cancel = HostReservationCancel {
            profile: HOST_RESERVATION_CANCEL_PROFILE.to_string(),
            reservation_id: f.binding.reservation_id.clone(),
            reserved_hia_id: f.binding.reserved_hia_id.clone(),
            reservation_kind: ReservationKind::Enrollment,
            host_id: f.body.host_id.clone(),
            host_key_binding_hash: f.body.host_key_binding_hash.clone(),
            person_id: f.body.person_id.clone(),
            previous_epoch: None,
            previous_state_digest: None,
            nonce: nonce(0x55),
            issued_at: 1000,
            signature: String::new(),
        }
        .sign(&s(R0))
        .unwrap();
        let mut claim = reserved_claim(&f);
        claim.state = HostClaimState::Retired;
        claim.retired_at = Some(1100);
        claim.retirement_reason = Some(HostRetirementReason::ProfileAbandoned);
        claim.retirement_id = Some(digest(0x51));
        claim.validate().unwrap();
        let tombstone = PersonTombstone {
            person_id: PERSON_ID.to_string(),
            cause: PersonTombstoneCause::EnrollmentCancelled,
            tombstoned_at: 1100,
            trigger_nonce: cancel.nonce.clone(),
            trigger_digest: cancel.cancel_reservation_digest().unwrap(),
            retired_host_ids: vec![cancel.host_id.clone()],
            previous_epoch: None,
            previous_state_digest: None,
            person_deletion_receipt: None,
            person_deletion_digest: None,
        };
        tombstone.validate().unwrap();
        tombstone.validate_against_cancel(&cancel).unwrap();
        let payload = HostReservationCancelReceiptPayload {
            cancel_reservation: cancel.clone(),
            host_claim: claim.clone(),
            person_tombstone: Some(tombstone.clone()),
        };
        payload.validate().unwrap();
        let trusted = trusted_chain();
        let proof = sign_chain_proof(
            serde_json::to_value(&payload).unwrap(),
            HOST_RESERVATION_CANCEL_RECEIPT_PROOF_DOMAIN,
            &cancel.nonce,
            2000,
        );
        HostReservationCancelReceiptPayload::verify_proof(&proof, &trusted, &cancel.nonce).unwrap();
        HostReservationCancelReceiptPayload::verify_proof_with_current_recovery_authority(
            &proof,
            &trusted,
            &cancel.nonce,
            &d(R0),
        )
        .unwrap();
        assert!(
            HostReservationCancelReceiptPayload::verify_proof_with_current_recovery_authority(
                &proof,
                &trusted,
                &cancel.nonce,
                &d(OTHER),
            )
            .is_err()
        );
        assert!(
            HostReservationCancelReceiptPayload::verify_proof(&proof, &trusted, &nonce(0x56),)
                .is_err()
        );
        let other_nonce = nonce(0x56);
        let other_proof = sign_chain_proof(
            serde_json::to_value(&payload).unwrap(),
            HOST_RESERVATION_CANCEL_RECEIPT_PROOF_DOMAIN,
            &other_nonce,
            2000,
        );
        assert!(HostReservationCancelReceiptPayload::verify_proof(
            &other_proof,
            &trusted,
            &other_nonce,
        )
        .is_err());

        let mut missing_tombstone = payload.clone();
        missing_tombstone.person_tombstone = None;
        assert!(missing_tombstone.validate().is_err());
        let mut wrong_cause = payload.clone();
        wrong_cause.person_tombstone.as_mut().unwrap().cause = PersonTombstoneCause::PersonDeleted;
        assert!(wrong_cause.validate().is_err());
        let mut wrong_digest = payload.clone();
        wrong_digest
            .person_tombstone
            .as_mut()
            .unwrap()
            .trigger_digest = digest(0x99);
        assert!(wrong_digest.validate().is_err());
        let mut extras = payload.clone();
        extras.person_tombstone.as_mut().unwrap().previous_epoch = Some(1);
        assert!(extras.validate().is_err());
        let mut wrong_reason = payload.clone();
        wrong_reason.host_claim.retirement_reason = Some(HostRetirementReason::Migration);
        wrong_reason.host_claim.activated_at = Some(300);
        assert!(wrong_reason.validate().is_err());

        let bad_cancel = HostReservationCancel {
            signature: String::new(),
            ..cancel.clone()
        }
        .sign(&s(OTHER))
        .unwrap();
        let bad_tombstone = PersonTombstone {
            trigger_digest: bad_cancel.cancel_reservation_digest().unwrap(),
            ..tombstone.clone()
        };
        let bad_payload = HostReservationCancelReceiptPayload {
            cancel_reservation: bad_cancel.clone(),
            host_claim: claim.clone(),
            person_tombstone: Some(bad_tombstone),
        };
        bad_payload.validate().unwrap();
        let bad_proof = sign_chain_proof(
            serde_json::to_value(&bad_payload).unwrap(),
            HOST_RESERVATION_CANCEL_RECEIPT_PROOF_DOMAIN,
            &bad_cancel.nonce,
            2000,
        );
        assert!(
            HostReservationCancelReceiptPayload::verify_proof(
                &bad_proof,
                &trusted,
                &bad_cancel.nonce,
            )
            .is_err()
        );

        let m = migration_fixture();
        let migration_claim = HostClaim {
            profile: HOST_LIFECYCLE_STATUS_PROFILE.to_string(),
            host_id: d(HOST),
            host_key_binding_hash: m.target_host_binding.binding_hash(),
            person_id: PERSON_ID.to_string(),
            reservation_kind: ReservationKind::Migration,
            provider_id: None,
            provider_authorization_digest: None,
            person_authority: d(A1),
            recovery_authority: d(R1),
            hia_id: m.binding.reserved_hia_id.clone(),
            reservation_id: m.binding.reservation_id.clone(),
            state: HostClaimState::Retired,
            reserved_at: m.binding.issued_at,
            activated_at: None,
            retired_at: Some(1300),
            retirement_reason: Some(HostRetirementReason::CancelledReservation),
            retirement_id: Some(digest(0x52)),
        };
        migration_claim.validate().unwrap();
        let migration_cancel = HostReservationCancel {
            profile: HOST_RESERVATION_CANCEL_PROFILE.to_string(),
            reservation_id: m.binding.reservation_id.clone(),
            reserved_hia_id: m.binding.reserved_hia_id.clone(),
            reservation_kind: ReservationKind::Migration,
            host_id: d(HOST),
            host_key_binding_hash: m.target_host_binding.binding_hash(),
            person_id: PERSON_ID.to_string(),
            previous_epoch: Some(m.source_pcs.epoch),
            previous_state_digest: Some(m.source_pcs.state_digest.clone()),
            nonce: nonce(0x56),
            issued_at: 1000,
            signature: String::new(),
        }
        .sign(&s(SOURCE_R0))
        .unwrap();
        let migration_payload = HostReservationCancelReceiptPayload {
            cancel_reservation: migration_cancel.clone(),
            host_claim: migration_claim,
            person_tombstone: None,
        };
        migration_payload.validate().unwrap();
        let migration_proof = sign_chain_proof(
            serde_json::to_value(&migration_payload).unwrap(),
            HOST_RESERVATION_CANCEL_RECEIPT_PROOF_DOMAIN,
            &migration_cancel.nonce,
            2000,
        );
        HostReservationCancelReceiptPayload::verify_proof(
            &migration_proof,
            &trusted,
            &migration_cancel.nonce,
        )
        .unwrap();
        HostReservationCancelReceiptPayload::verify_proof_with_current_recovery_authority(
            &migration_proof,
            &trusted,
            &migration_cancel.nonce,
            &d(SOURCE_R0),
        )
        .unwrap();
        assert!(
            HostReservationCancelReceiptPayload::verify_proof_with_current_recovery_authority(
                &migration_proof,
                &trusted,
                &migration_cancel.nonce,
                &d(A1),
            )
            .is_err()
        );
        let mut migration_with_tombstone = migration_payload;
        migration_with_tombstone.person_tombstone = Some(tombstone);
        assert!(migration_with_tombstone.validate().is_err());
    }

    #[test]
    fn deletion_result_attestation_completeness_and_nonce() {
        let deletion = deletion_fixture();
        let payload = HostDeletionResultPayload {
            person_deletion: deletion.deletion.clone(),
            person_deletion_receipt: deletion.receipt.clone(),
            retired_host_claims: vec![deletion.claim.clone()],
            host_retirement_attestations: vec![deletion.attestation.clone()],
        };
        payload.validate().unwrap();
        let deletion_nonce = deletion.deletion.body.nonce.clone();
        let trusted = trusted_chain();
        let proof = sign_chain_proof(
            serde_json::to_value(&payload).unwrap(),
            PERSON_DELETION_RESULT_PROOF_DOMAIN,
            &deletion_nonce,
            2000,
        );
        HostDeletionResultPayload::verify_proof(&proof, &trusted, &deletion_nonce).unwrap();
        HostDeletionResultPayload::verify_proof_with_current_recovery_authority(
            &proof,
            &trusted,
            &deletion_nonce,
            &d(R0),
        )
        .unwrap();
        assert!(
            HostDeletionResultPayload::verify_proof_with_current_recovery_authority(
                &proof,
                &trusted,
                &deletion_nonce,
                &d(OTHER),
            )
            .is_err()
        );
        let other_nonce = "cd".repeat(16);
        let other_proof = sign_chain_proof(
            serde_json::to_value(&payload).unwrap(),
            PERSON_DELETION_RESULT_PROOF_DOMAIN,
            &other_nonce,
            2000,
        );
        assert!(
            HostDeletionResultPayload::verify_proof(&other_proof, &trusted, &other_nonce).is_err()
        );

        let mut missing_attestation = payload.clone();
        missing_attestation.host_retirement_attestations.clear();
        assert!(missing_attestation.validate().is_err());

        let f = enrollment_fixture();
        let mut spurious_claim = reserved_claim(&f);
        spurious_claim.host_id = d(OTHER);
        spurious_claim.host_key_binding_hash = digest(0x77);
        spurious_claim.hia_id = format!("0x{}", "cd".repeat(32));
        spurious_claim.reservation_id = format!("reservation:{}", "ce".repeat(32));
        spurious_claim.state = HostClaimState::Retired;
        spurious_claim.retired_at = Some(1300);
        spurious_claim.retirement_reason = Some(HostRetirementReason::PersonDeletion);
        spurious_claim.retirement_id = Some(digest(0x46));
        spurious_claim.validate().unwrap();
        let spurious_attestation = HostRetirementAttestation {
            profile: HOST_RETIREMENT_ATTESTATION_PROFILE.to_string(),
            host_id: spurious_claim.host_id.clone(),
            host_key_binding_hash: spurious_claim.host_key_binding_hash.clone(),
            hia_id: spurious_claim.hia_id.clone(),
            retired_at: 1300,
            retirement_id: digest(0x46),
            state_version: 7,
            audit_id: 8,
            signer: String::new(),
            signature: String::new(),
        }
        .sign(&s(CHAIN))
        .unwrap();
        let mut spurious = payload.clone();
        spurious.retired_host_claims.push(spurious_claim);
        spurious
            .host_retirement_attestations
            .push(spurious_attestation);
        assert!(spurious.validate().is_err());

        let mut wrong_reason = payload.clone();
        wrong_reason.retired_host_claims[0].retirement_reason =
            Some(HostRetirementReason::Migration);
        assert!(wrong_reason.validate().is_err());
        let mut wrong_retired_at = payload.clone();
        wrong_retired_at.retired_host_claims[0].retired_at = Some(1201);
        assert!(wrong_retired_at.validate().is_err());

        let mut bad_host_sig = payload.clone();
        bad_host_sig.person_deletion.host_key_signature = "00".repeat(64);
        bad_host_sig.validate().unwrap();
        let bad_host_proof = sign_chain_proof(
            serde_json::to_value(&bad_host_sig).unwrap(),
            PERSON_DELETION_RESULT_PROOF_DOMAIN,
            &deletion_nonce,
            2000,
        );
        assert!(
            HostDeletionResultPayload::verify_proof(&bad_host_proof, &trusted, &deletion_nonce)
                .is_err()
        );

        let tombstone = PersonTombstone {
            person_id: PERSON_ID.to_string(),
            cause: PersonTombstoneCause::PersonDeleted,
            tombstoned_at: 1200,
            trigger_nonce: "ab".repeat(16),
            trigger_digest: deletion.receipt.deletion_digest.clone(),
            retired_host_ids: vec![deletion.receipt.host_id.clone()],
            previous_epoch: Some(deletion.pcs.epoch),
            previous_state_digest: Some(deletion.pcs.state_digest.clone()),
            person_deletion_receipt: Some(deletion.receipt.clone()),
            person_deletion_digest: Some(deletion.receipt.deletion_digest.clone()),
        };
        tombstone.validate().unwrap();
        let mut bad = tombstone.clone();
        bad.previous_epoch = None;
        assert!(bad.validate().is_err());
        let mut bad = tombstone.clone();
        bad.trigger_nonce = nonce(0x11);
        assert!(bad.validate().is_err());
        let mut bad = tombstone.clone();
        bad.trigger_digest = digest(0x99);
        assert!(bad.validate().is_err());
        let mut bad = tombstone.clone();
        bad.person_deletion_receipt = None;
        assert!(bad.validate().is_err());
        let mut bad = tombstone;
        bad.retired_host_ids = vec![d(HOST), d(HOST)];
        assert!(bad.validate().is_err());
    }

    #[test]
    fn migration_reservation_receipt_nonce_and_current_r0_helper() {
        let m = migration_fixture();
        let reserved_claim = HostClaim {
            profile: HOST_LIFECYCLE_STATUS_PROFILE.to_string(),
            host_id: d(HOST),
            host_key_binding_hash: m.target_host_binding.binding_hash(),
            person_id: PERSON_ID.to_string(),
            reservation_kind: ReservationKind::Migration,
            provider_id: None,
            provider_authorization_digest: None,
            person_authority: d(A1),
            recovery_authority: d(R1),
            hia_id: m.binding.reserved_hia_id.clone(),
            reservation_id: m.binding.reservation_id.clone(),
            state: HostClaimState::Reserved,
            reserved_at: m.binding.issued_at,
            activated_at: None,
            retired_at: None,
            retirement_reason: None,
            retirement_id: None,
        };
        reserved_claim.validate().unwrap();
        let payload = HostReservationReceiptPayload {
            host_reservation: m.reservation.clone(),
            host_bootstrap_binding: m.binding.clone(),
            host_claim: reserved_claim.clone(),
        };
        payload.validate().unwrap();
        let trusted = trusted_chain();
        let reservation_nonce = m.reservation.body.reservation_nonce.clone();
        let proof = sign_chain_proof(
            serde_json::to_value(&payload).unwrap(),
            HOST_RESERVATION_RECEIPT_PROOF_DOMAIN,
            &reservation_nonce,
            2000,
        );
        HostReservationReceiptPayload::verify_proof(&proof, &trusted, &reservation_nonce).unwrap();
        HostReservationReceiptPayload::verify_proof_with_current_recovery_authority(
            &proof,
            &trusted,
            &reservation_nonce,
            &d(SOURCE_R0),
        )
        .unwrap();
        assert!(
            HostReservationReceiptPayload::verify_proof_with_current_recovery_authority(
                &proof,
                &trusted,
                &reservation_nonce,
                &d(OTHER),
            )
            .is_err()
        );
        let other_nonce = nonce(0x23);
        let other_proof = sign_chain_proof(
            serde_json::to_value(&payload).unwrap(),
            HOST_RESERVATION_RECEIPT_PROOF_DOMAIN,
            &other_nonce,
            2000,
        );
        assert!(
            HostReservationReceiptPayload::verify_proof(&other_proof, &trusted, &other_nonce)
                .is_err()
        );

        let mut no_current_r0 = m.reservation.clone();
        no_current_r0.current_recovery_authority_signature = Some("00".repeat(64));
        no_current_r0.validate().unwrap();
        let binding = no_current_r0
            .build_bootstrap_binding(m.binding.issued_at, &s(CHAIN))
            .unwrap();
        let no_current_payload = HostReservationReceiptPayload {
            host_reservation: no_current_r0,
            host_bootstrap_binding: binding,
            host_claim: reserved_claim.clone(),
        };
        no_current_payload.validate().unwrap();
        let no_current_proof = sign_chain_proof(
            serde_json::to_value(&no_current_payload).unwrap(),
            HOST_RESERVATION_RECEIPT_PROOF_DOMAIN,
            &reservation_nonce,
            2000,
        );
        HostReservationReceiptPayload::verify_proof(
            &no_current_proof,
            &trusted,
            &reservation_nonce,
        )
        .unwrap();
        assert!(
            HostReservationReceiptPayload::verify_proof_with_current_recovery_authority(
                &no_current_proof,
                &trusted,
                &reservation_nonce,
                &d(SOURCE_R0),
            )
            .is_err()
        );

        let mut bad_a1 = m.reservation.clone();
        bad_a1.person_authority_signature = "00".repeat(64);
        bad_a1.validate().unwrap();
        let binding = bad_a1
            .build_bootstrap_binding(m.binding.issued_at, &s(CHAIN))
            .unwrap();
        let bad_a1_payload = HostReservationReceiptPayload {
            host_reservation: bad_a1,
            host_bootstrap_binding: binding,
            host_claim: reserved_claim,
        };
        bad_a1_payload.validate().unwrap();
        let bad_a1_proof = sign_chain_proof(
            serde_json::to_value(&bad_a1_payload).unwrap(),
            HOST_RESERVATION_RECEIPT_PROOF_DOMAIN,
            &reservation_nonce,
            2000,
        );
        assert!(
            HostReservationReceiptPayload::verify_proof(
                &bad_a1_proof,
                &trusted,
                &reservation_nonce,
            )
            .is_err()
        );
    }
}
