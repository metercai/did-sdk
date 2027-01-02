//! One-Person-One-Host Provider/Service v2 wire contract (`03-provider-service.md`).
//!
//! This module implements the frozen new protocol objects that are not already provided by
//! [`crate::host_lifecycle`]: Provider reservation-authorization requests, Provider enrollment
//! activation requests/responses, Provider credential acceptance/reissue objects, the async
//! ServiceConfirmation v2 request/QR/response/consent/receipt contract, the Service relationship
//! v2 credential claims and the Service relationship recovery objects.
//!
//! It is deliberately wire-level. Signature inputs, signers, closed shapes and digest domains
//! are implemented here; Provider/Service registry currentness, authority-key registry lifetime,
//! SQLite ledgers, leases, state machines, HTTP routes and network clients remain service
//! responsibilities. Existing named wire types (`HostKeyBinding`, `HostExecutionProof`,
//! `PersonHostBinding`, `PersonIdentityCredential`, `IssuanceReceipt`, the W3C VC envelope and
//! the `host_lifecycle` objects) are reused unmodified.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::email_binding_vc::{EMAIL_BINDING_VC_TYPE, verify_email_binding_vc_host_evidence};
use crate::host::{
    HOST_BINDING_ACCEPT_PURPOSE, HOST_BINDING_ISSUE_PURPOSE, HOST_EXECUTION_PROOF_PROFILE,
    HOST_PRINCIPAL_BINDING_PROFILE, HostBindingClaims, HostExecutionProof, HostKeyBinding, HostRef,
    PrincipalHostBinding,
};
use crate::host_lifecycle::{
    AuthorityKeyBinding, AuthorityKeyRole, AuthorityPrincipalKind,
    HOST_ENROLLMENT_ACTIVATION_RECEIPT_PROOF_DOMAIN, HiaState, HostBootstrapAcceptance,
    HostClaimState, HostCurrentnessBundle, HostEnrollmentActivationReceiptPayload,
    HostIdentityAnchorV3, HostInitialRegistration, HostLifecycleError, HostProof,
    PERSON_HOST_CURRENTNESS_PROFILE, PERSON_HOST_CURRENTNESS_PROOF_DOMAIN,
    PROVIDER_HOST_ACTIVATION_PROFILE, ProviderHostActivation, ReservationKind,
};
use crate::issuance_policy::IssuanceReason;
use crate::issuance_v2::IssuanceReceipt;
use crate::keyvault_core::crypto::{decode_did_key_pubkey, ed25519};
use crate::keyvault_core::sd::canonical_json;
use crate::person::{
    PERSON_HOST_BINDING_SUBJECT_KIND, PERSON_IDENTITY_CREDENTIAL_TYPE, PersonAssurance,
    PersonHostBinding, PersonIdentityCredential, PersonRelationshipScope,
};
use crate::person_control::{content_digest, sign_object, verify_object_signature};
use crate::profile::{EMAIL_BINDING_VC_PROFILE, PERSON_IDENTITY_CREDENTIAL_PROFILE};
use crate::types::VerifiableCredential;

/// Person-authority A0 signing domain of a Provider reservation-authorization request body.
pub const PROVIDER_RESERVATION_AUTHORIZATION_PERSON_AUTHORITY_DOMAIN: &str =
    "aimail.provider-reservation-authorization.person-authority/v1";
/// Recovery-authority R0 signing domain of a Provider reservation-authorization request body.
pub const PROVIDER_RESERVATION_AUTHORIZATION_RECOVERY_AUTHORITY_DOMAIN: &str =
    "aimail.provider-reservation-authorization.recovery-authority/v1";
/// Target HostKey signing domain of a Provider reservation-authorization request body.
pub const PROVIDER_RESERVATION_AUTHORIZATION_HOST_KEY_DOMAIN: &str =
    "aimail.provider-reservation-authorization.host-key/v1";
/// Digest domain of the complete signed Provider authorization issuance request.
pub const PROVIDER_AUTHORIZATION_REQUEST_DIGEST_DOMAIN: &str =
    "aimail.provider-reservation-authorization-request.digest/v1";
/// Digest domain of the complete signed Provider enrollment activation receipt-loss fallback
/// `HostCurrentnessBundle` `HostProof`.
pub const ACTIVATION_EVIDENCE_DIGEST_DOMAIN: &str = "aimail.activation-evidence.digest/v1";
/// Digest domain of the Provider PCS identity projection.
pub const PROVIDER_PCS_IDENTITY_DIGEST_DOMAIN: &str = "aimail.provider-pcs-identity/v1";
/// Digest domain of the Provider credential issuance identity.
pub const PROVIDER_CREDENTIAL_ISSUANCE_ID_DOMAIN: &str =
    "aimail.provider-credential-issuance-id/v1";
/// Digest domain of the exact existing `IssuanceReceipt` JSON.
pub const PROVIDER_CREDENTIAL_ISSUANCE_RECEIPT_DIGEST_DOMAIN: &str =
    "aimail.provider-credential-issuance-receipt.digest/v1";
/// Digest domain of the Provider credential renewal authorization evidence.
pub const PROVIDER_CREDENTIAL_REISSUE_AUTHORIZATION_DIGEST_DOMAIN: &str =
    "aimail.provider-credential-reissue-authorization/v1";
/// Signing domain of a Person credential-acceptance object (not a profile).
pub const PROVIDER_CREDENTIAL_ACCEPTANCE_SIGNING_DOMAIN: &str =
    "aimail.provider-credential-acceptance/v1";
/// Digest domain of the complete signed Person credential-acceptance object.
pub const PROVIDER_CREDENTIAL_ACCEPTANCE_DIGEST_DOMAIN: &str =
    "aimail.provider-credential-acceptance.digest/v1";
/// Prefix of the stable Provider credential anchor idempotency key.
pub const PROVIDER_CREDENTIAL_ANCHOR_IDEMPOTENCY_KEY_PREFIX: &str =
    "aimail.provider-credential-anchor/v2:";
/// Prefix of the planned Provider credential VC id.
pub const PROVIDER_CREDENTIAL_PLANNED_VC_ID_PREFIX: &str = "urn:aimail:provider-credential:";
/// `HostExecutionProof` purpose of a Provider credential reissue request.
pub const PROVIDER_CREDENTIAL_REISSUE_REQUEST_PROOF_PURPOSE: &str =
    "aimail.provider-credential-reissue.request/v1";
/// Exact profile and signing domain of a ServiceConfirmation request v2.
pub const SERVICE_CONFIRMATION_REQUEST_PROFILE: &str = "aimail.service-confirmation-request/v2";
/// Signing domain of a ServiceConfirmation request v2 (equal to its profile).
pub const SERVICE_CONFIRMATION_REQUEST_SIGNING_DOMAIN: &str = SERVICE_CONFIRMATION_REQUEST_PROFILE;
/// Digest domain of the complete signed ServiceConfirmation request v2.
pub const SERVICE_CONFIRMATION_REQUEST_DIGEST_DOMAIN: &str =
    "aimail.service-confirmation-request.digest/v2";
/// Exact profile of a ServiceConfirmation QR v2.
pub const SERVICE_CONFIRMATION_QR_PROFILE: &str = "aimail.service-confirmation-qr/v2";
/// Exact profile of a ServiceConfirmation response v2.
pub const SERVICE_CONFIRMATION_RESPONSE_PROFILE: &str = "aimail.service-confirmation-response/v2";
/// Digest domain of the complete ServiceConfirmation response v2.
pub const SERVICE_CONFIRMATION_RESPONSE_DIGEST_DOMAIN: &str =
    "aimail.service-confirmation-response.digest/v2";
/// Exact profile and signing domain of a Person consent proof v2.
pub const SERVICE_CONFIRMATION_PERSON_CONSENT_PROFILE: &str =
    "aimail.service-confirmation-person-consent/v2";
/// Signing domain of a Person consent proof v2 (equal to its profile).
pub const SERVICE_CONFIRMATION_PERSON_CONSENT_SIGNING_DOMAIN: &str =
    SERVICE_CONFIRMATION_PERSON_CONSENT_PROFILE;
/// Digest domain of the complete signed Person consent proof v2.
pub const SERVICE_CONFIRMATION_PERSON_CONSENT_DIGEST_DOMAIN: &str =
    "aimail.service-confirmation-person-consent.digest/v2";
/// `HostExecutionProof` purpose of a Host confirmation statement.
pub const SERVICE_CONFIRMATION_HOST_PROOF_PURPOSE: &str = "aimail.host-confirmation/v2";
/// Digest domain of the confirmation object binding Host statement, Host proof and Person
/// consent.
pub const SERVICE_CONFIRMATION_DIGEST_DOMAIN: &str = "aimail.service-confirmation.digest/v2";
/// Signing domain of a ServiceConfirmation receipt v2.
pub const SERVICE_CONFIRMATION_RECEIPT_SIGNING_DOMAIN: &str =
    "aimail.service-confirmation-receipt/v2";
/// Exact `credentialSubject.profile` of a PersonServiceRelationshipVC v2.
pub const PERSON_SERVICE_RELATIONSHIP_V2_PROFILE: &str =
    "credential.person-service-relationship/v2";
/// Digest domain of a Service relationship issuance identity.
pub const SERVICE_RELATIONSHIP_ISSUANCE_ID_DOMAIN: &str =
    "aimail.service-relationship-issuance-id/v1";
/// Prefix of the stable Service relationship anchor idempotency key.
pub const SERVICE_RELATIONSHIP_ANCHOR_IDEMPOTENCY_KEY_PREFIX: &str =
    "aimail.service-relationship-anchor/v2:";
/// Prefix of the planned Service relationship VC id.
pub const SERVICE_RELATIONSHIP_PLANNED_VC_ID_PREFIX: &str = "urn:aimail:service-relationship:";
/// `HostExecutionProof` purpose of a Service relationship recovery request.
pub const SERVICE_RELATIONSHIP_RECOVERY_REQUEST_PROOF_PURPOSE: &str =
    "aimail.service-relationship-recovery.request/v1";
/// Digest domain of a Service relationship recovery identity.
pub const SERVICE_RELATIONSHIP_RECOVERY_ID_DOMAIN: &str =
    "aimail.service-relationship-recovery-id/v1";
/// Digest domain of the full `PersonHostBinding` content.
pub const PERSON_HOST_BINDING_DIGEST_DOMAIN: &str = "aimail.person-host-binding.digest/v1";
/// Exact profile and signing domain of a Gateway address evidence object (`04` §5.5).
pub const GATEWAY_ADDRESS_EVIDENCE_PROFILE: &str = "aimail.gateway-address-evidence/v1";
/// Signing domain of a Gateway address evidence object (equal to its profile).
pub const GATEWAY_ADDRESS_EVIDENCE_SIGNING_DOMAIN: &str = GATEWAY_ADDRESS_EVIDENCE_PROFILE;
/// Digest domain of the complete signed Gateway address evidence object.
pub const GATEWAY_ADDRESS_EVIDENCE_DIGEST_DOMAIN: &str =
    "aimail.gateway-address-evidence.digest/v1";

/// Minimum valid PCS epoch for signing-time PCS evidence in general Provider/Service v2
/// objects.
pub const SERVICE_V2_MIN_PCS_EPOCH: u64 = 1;
/// Exact PCS epoch required for an enrollment activation fallback bundle and the initial
/// enrollment activation receipt.
pub const SERVICE_V2_ENROLLMENT_PCS_EPOCH: u64 = 1;
/// Maximum future skew accepted for Host/Person/Service first-processing timestamps.
pub const SERVICE_V2_FUTURE_CLOCK_SKEW_SECS: u64 = 60;
/// Maximum ServiceConfirmation request lifetime.
pub const SERVICE_CONFIRMATION_REQUEST_MAX_TTL_SECS: u64 = 300;
/// Maximum Provider credential acceptance lifetime.
pub const PROVIDER_CREDENTIAL_ACCEPTANCE_MAX_TTL_SECS: u64 = 300;
/// Maximum relationship validity.
pub const SERVICE_RELATIONSHIP_MAX_VALIDITY_SECS: u64 = 7_776_000;
/// Maximum Gateway address evidence lifetime.
pub const GATEWAY_ADDRESS_EVIDENCE_MAX_LIFETIME_SECS: u64 = 300;

/// Wire validation, signing or verification error for the Provider/Service v2 contract.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ServiceV2Error {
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
    /// A HostKeyBinding is malformed or does not match the enclosing object.
    #[error("invalid host key binding: {0}")]
    InvalidHostKeyBinding(String),
    /// An embedded Host/Person binding failed validation.
    #[error("invalid embedded binding: {0}")]
    InvalidBinding(String),
    /// An embedded credential failed validation.
    #[error("invalid embedded credential: {0}")]
    InvalidCredential(String),
    /// An existing HostBinding object failed validation.
    #[error(transparent)]
    HostBinding(#[from] crate::host::HostBindingError),
    /// An object carries the wrong exact profile string.
    #[error("unsupported profile: {0}")]
    UnsupportedProfile(String),
    /// Canonical serialization failed before signing or hashing.
    #[error("service v2 serialization failed: {0}")]
    Serialization(String),
    /// An existing person-control object failed validation.
    #[error(transparent)]
    PersonControl(#[from] crate::person_control::PersonControlError),
    /// An existing host-lifecycle object failed validation.
    #[error(transparent)]
    HostLifecycle(#[from] HostLifecycleError),
}

fn invalid(field: &'static str, reason: impl Into<String>) -> ServiceV2Error {
    ServiceV2Error::InvalidField {
        field,
        reason: reason.into(),
    }
}

fn serialization(error: serde_json::Error) -> ServiceV2Error {
    ServiceV2Error::Serialization(error.to_string())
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
) -> Result<(), ServiceV2Error> {
    if !is_lower_hex(value, len) {
        return Err(invalid(field, description));
    }
    Ok(())
}

fn validate_nonce64(field: &'static str, value: &str) -> Result<(), ServiceV2Error> {
    validate_lower_hex(field, value, 64, "must be 64 lowercase hex characters")
}

fn validate_signature_hex(field: &'static str, value: &str) -> Result<(), ServiceV2Error> {
    validate_lower_hex(field, value, 128, "must be 128 lowercase hex characters")
}

fn validate_digest(field: &'static str, value: &str) -> Result<(), ServiceV2Error> {
    let Some(hex_part) = value.strip_prefix("blake2b:") else {
        return Err(invalid(field, "must be blake2b:<64 lowercase hex>"));
    };
    if !is_lower_hex(hex_part, 64) {
        return Err(invalid(field, "must be blake2b:<64 lowercase hex>"));
    }
    Ok(())
}

fn validate_hia_id(field: &'static str, value: &str) -> Result<(), ServiceV2Error> {
    let Some(hex_part) = value.strip_prefix("0x") else {
        return Err(invalid(field, "must be 0x<64 lowercase hex>"));
    };
    if !is_lower_hex(hex_part, 64) {
        return Err(invalid(field, "must be 0x<64 lowercase hex>"));
    }
    Ok(())
}

fn validate_reservation_id(field: &'static str, value: &str) -> Result<(), ServiceV2Error> {
    let Some(hex_part) = value.strip_prefix("reservation:") else {
        return Err(invalid(field, "must be reservation:<64 lowercase hex>"));
    };
    if !is_lower_hex(hex_part, 64) {
        return Err(invalid(field, "must be reservation:<64 lowercase hex>"));
    }
    Ok(())
}

fn validate_person_id(field: &'static str, value: &str) -> Result<(), ServiceV2Error> {
    let Some(hex_part) = value.strip_prefix("person:") else {
        return Err(invalid(field, "must be person:<32 lowercase hex>"));
    };
    if !is_lower_hex(hex_part, 32) {
        return Err(invalid(field, "must be person:<32 lowercase hex>"));
    }
    Ok(())
}

fn validate_ed25519_did_key(field: &'static str, value: &str) -> Result<(), ServiceV2Error> {
    decode_did_key_pubkey(value).map_err(|_| invalid(field, "must be an Ed25519 did:key"))?;
    Ok(())
}

fn validate_did(field: &'static str, value: &str) -> Result<(), ServiceV2Error> {
    crate::validate_did_field(field, value).map_err(|_| invalid(field, "must be a DID"))?;
    Ok(())
}

fn validate_verification_method(field: &'static str, value: &str) -> Result<(), ServiceV2Error> {
    let Some((did, fragment)) = value.split_once('#') else {
        return Err(invalid(field, "must be a DID URL with a fragment"));
    };
    if fragment.is_empty() || value.chars().any(char::is_whitespace) {
        return Err(invalid(field, "must be a DID URL with a fragment"));
    }
    validate_did(field, did)
}

fn validate_provider_id(field: &'static str, value: &str) -> Result<(), ServiceV2Error> {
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
) -> Result<(), ServiceV2Error> {
    if value != expected {
        return Err(invalid(field, format!("must be exactly {expected}")));
    }
    Ok(())
}

fn validate_text_value(
    field: &'static str,
    value: &str,
    max_len: usize,
) -> Result<(), ServiceV2Error> {
    crate::person::validate_text_claim(value, max_len).map_err(|reason| invalid(field, reason))
}

fn validate_error_detail(field: &'static str, value: &str) -> Result<(), ServiceV2Error> {
    if value.len() > 512 || value.chars().any(char::is_control) {
        return Err(invalid(
            field,
            "must be at most 512 bytes and control-character-free",
        ));
    }
    Ok(())
}

/// Validate a canonical lower-case bare email addr-spec.
fn validate_canonical_address(field: &'static str, value: &str) -> Result<(), ServiceV2Error> {
    let canonical = crate::anchor_claim::canonical_email(value)
        .map_err(|error| invalid(field, error.to_string()))?;
    if canonical != value {
        return Err(invalid(
            field,
            "must already be the canonical lower-case bare addr-spec",
        ));
    }
    Ok(())
}

fn validate_assurance(field: &'static str, value: &PersonAssurance) -> Result<(), ServiceV2Error> {
    value
        .validate()
        .map_err(|error| invalid(field, error.to_string()))?;
    if value.rank().is_none() {
        return Err(invalid(field, "must be an existing PersonAssurance value"));
    }
    Ok(())
}

fn validate_claim_set(field: &'static str, values: &[String]) -> Result<(), ServiceV2Error> {
    for (index, value) in values.iter().enumerate() {
        validate_text_value(field, value, 256)?;
        if index > 0 && values[index - 1] >= *value {
            return Err(invalid(
                field,
                "must be lexicographically sorted and duplicate-free",
            ));
        }
    }
    Ok(())
}

fn validate_provider_id_set(field: &'static str, values: &[String]) -> Result<(), ServiceV2Error> {
    for (index, value) in values.iter().enumerate() {
        validate_provider_id(field, value)?;
        if index > 0 && values[index - 1] >= *value {
            return Err(invalid(
                field,
                "must be lexicographically sorted and duplicate-free",
            ));
        }
    }
    Ok(())
}

fn validate_relationship_validity(value: u64) -> Result<(), ServiceV2Error> {
    if value == 0 || value > SERVICE_RELATIONSHIP_MAX_VALIDITY_SECS {
        return Err(invalid(
            "relationship_validity_secs",
            "must be in 1..=7776000",
        ));
    }
    Ok(())
}

fn validate_current_pcs_epoch(value: u64) -> Result<(), ServiceV2Error> {
    if value < SERVICE_V2_MIN_PCS_EPOCH {
        return Err(invalid(
            "pcs_epoch",
            "must be a valid nonzero current PCS epoch",
        ));
    }
    Ok(())
}

fn deserialize_present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Validate the canonical signing-domain grammar of `00` §2.
pub fn validate_service_v2_signing_domain(domain: &str) -> Result<(), ServiceV2Error> {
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

fn nul_signing_input<T: Serialize>(domain: &str, value: &T) -> Result<Vec<u8>, ServiceV2Error> {
    validate_service_v2_signing_domain(domain)?;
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
) -> Result<Value, ServiceV2Error> {
    let mut value = serde_json::to_value(value).map_err(serialization)?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| ServiceV2Error::Serialization("expected a JSON object".into()))?;
    if object.remove(signature_field).is_none() {
        return Err(ServiceV2Error::Serialization(format!(
            "object has no {signature_field} field"
        )));
    }
    Ok(value)
}

fn unsigned_signing_input<T: Serialize>(
    domain: &str,
    value: &T,
    signature_field: &'static str,
) -> Result<Vec<u8>, ServiceV2Error> {
    let unsigned = without_signature(value, signature_field)?;
    nul_signing_input(domain, &unsigned)
}

fn verify_object_signature_by_key<T: Serialize>(
    domain: &str,
    value: &T,
    public_key: &[u8; 32],
    signature: &str,
    context: &'static str,
) -> Result<(), ServiceV2Error> {
    validate_signature_hex("signature", signature)?;
    verify_object_signature(domain, value, public_key, signature, context)
        .map_err(|_| ServiceV2Error::InvalidSignature(context))
}

fn verify_unsigned_signature_by_did<T>(
    domain: &str,
    value: &T,
    signer_did: &str,
    signature: &str,
    context: &'static str,
) -> Result<(), ServiceV2Error>
where
    T: Serialize,
{
    let public = decode_did_key_pubkey(signer_did)
        .map_err(|_| invalid("signer", "must be an Ed25519 did:key"))?;
    verify_object_signature_by_key(domain, value, &public, signature, context)
}

fn verify_signed_object_by_did<T>(
    domain: &str,
    value: &T,
    signer_did: &str,
    signature_field: &'static str,
    signature: &str,
    context: &'static str,
) -> Result<(), ServiceV2Error>
where
    T: Serialize,
{
    let unsigned = without_signature(value, signature_field)?;
    verify_unsigned_signature_by_did(domain, &unsigned, signer_did, signature, context)
}

fn ensure_seed_matches(
    field: &'static str,
    expected_key_did: &str,
    seed: &[u8; 32],
) -> Result<(), ServiceV2Error> {
    if crate::host::host_id_from_key_seed(seed) != expected_key_did {
        return Err(invalid(
            field,
            "signing seed does not match the key named by the object",
        ));
    }
    Ok(())
}

fn canonical_object_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, ServiceV2Error> {
    let value = serde_json::to_value(value).map_err(serialization)?;
    Ok(canonical_json(&value).into_bytes())
}

fn verify_host_key_binding(
    binding: &HostKeyBinding,
    expected_host_id: &str,
    expected_hash: &str,
    require_no_valid_until: bool,
    context: &'static str,
) -> Result<(), ServiceV2Error> {
    binding
        .verify_self()
        .map_err(|error| ServiceV2Error::InvalidHostKeyBinding(format!("{context}: {error}")))?;
    if binding.host_id != expected_host_id {
        return Err(invalid(
            "host_key_binding",
            format!("{context}: host_id must equal the enclosing host_id"),
        ));
    }
    if binding.binding_hash() != expected_hash {
        return Err(invalid(
            "host_key_binding",
            format!("{context}: binding hash must equal host_key_binding_hash"),
        ));
    }
    if require_no_valid_until && binding.valid_until.is_some() {
        return Err(invalid(
            "host_key_binding.valid_until",
            format!("{context}: a Profile Host binding must not carry valid_until"),
        ));
    }
    Ok(())
}

fn sign_host_proof_for_payload(
    purpose: &str,
    payload: &[u8],
    binding: &HostKeyBinding,
    host_key_seed: &[u8; 32],
    issued_at: u64,
    nonce: String,
) -> Result<HostExecutionProof, ServiceV2Error> {
    binding
        .verify_self()
        .map_err(|error| ServiceV2Error::InvalidHostKeyBinding(error.to_string()))?;
    ensure_seed_matches("host_key_seed", &binding.host_id, host_key_seed)?;
    let mut proof = HostExecutionProof {
        profile: HOST_EXECUTION_PROOF_PROFILE.to_string(),
        purpose: purpose.to_string(),
        payload_hash: crate::host::proof::payload_hash(payload),
        host_id: binding.host_id.clone(),
        host_key_binding_hash: binding.binding_hash(),
        issued_at,
        nonce,
        signature: vec![0u8; 64],
    };
    proof
        .validate_shape()
        .map_err(|error| ServiceV2Error::InvalidField {
            field: "host_execution_proof",
            reason: error.to_string(),
        })?;
    proof.signature = ed25519::sign_with_seed(host_key_seed, &proof.signing_input());
    Ok(proof)
}

fn verify_host_proof_binding(
    purpose: &str,
    payload: &[u8],
    proof: &HostExecutionProof,
    binding: &HostKeyBinding,
    expected_host_id: &str,
    expected_hash: &str,
    context: &'static str,
) -> Result<(), ServiceV2Error> {
    if proof.purpose != purpose {
        return Err(invalid(
            "host_execution_proof.purpose",
            format!("must be exactly {purpose}"),
        ));
    }
    if proof.host_id != expected_host_id {
        return Err(invalid(
            "host_execution_proof.host_id",
            "must equal the enclosing host_id",
        ));
    }
    if proof.host_id != binding.host_id {
        return Err(invalid(
            "host_execution_proof.host_id",
            "must equal the HostKeyBinding host_id",
        ));
    }
    if binding.binding_hash() != expected_hash {
        return Err(invalid(
            "host_key_binding",
            "binding hash must equal the enclosing host_key_binding_hash",
        ));
    }
    proof
        .verify(payload, binding)
        .map_err(|_| ServiceV2Error::InvalidSignature(context))?;
    Ok(())
}

fn digest_lower_hex<'a>(value: &'a str, field: &'static str) -> Result<&'a str, ServiceV2Error> {
    let Some(hex_part) = value.strip_prefix("blake2b:") else {
        return Err(invalid(field, "must be blake2b:<64 lowercase hex>"));
    };
    if !is_lower_hex(hex_part, 64) {
        return Err(invalid(field, "must be blake2b:<64 lowercase hex>"));
    }
    Ok(hex_part)
}

/// Stable Provider credential anchor idempotency key for one credential issuance ID.
pub fn provider_credential_anchor_idempotency_key(
    credential_issuance_id: &str,
) -> Result<String, ServiceV2Error> {
    let hex = digest_lower_hex(credential_issuance_id, "credential_issuance_id")?;
    Ok(format!(
        "{PROVIDER_CREDENTIAL_ANCHOR_IDEMPOTENCY_KEY_PREFIX}{hex}"
    ))
}

/// Deterministic planned Provider credential VC id for one credential issuance ID.
pub fn provider_credential_vc_id(credential_issuance_id: &str) -> Result<String, ServiceV2Error> {
    let hex = digest_lower_hex(credential_issuance_id, "credential_issuance_id")?;
    Ok(format!("{PROVIDER_CREDENTIAL_PLANNED_VC_ID_PREFIX}{hex}"))
}

/// Stable Service relationship anchor idempotency key for one relationship issuance ID.
pub fn service_relationship_anchor_idempotency_key(
    relationship_issuance_id: &str,
) -> Result<String, ServiceV2Error> {
    let hex = digest_lower_hex(relationship_issuance_id, "relationship_issuance_id")?;
    Ok(format!(
        "{SERVICE_RELATIONSHIP_ANCHOR_IDEMPOTENCY_KEY_PREFIX}{hex}"
    ))
}

/// Deterministic planned Service relationship VC id for one relationship issuance ID.
pub fn service_relationship_vc_id(
    relationship_issuance_id: &str,
) -> Result<String, ServiceV2Error> {
    let hex = digest_lower_hex(relationship_issuance_id, "relationship_issuance_id")?;
    Ok(format!("{SERVICE_RELATIONSHIP_PLANNED_VC_ID_PREFIX}{hex}"))
}

/// `blake2b:`-prefixed existing `did_sdk::vc_hash` of a W3C VC.
pub fn prefixed_vc_hash(vc: &VerifiableCredential) -> Result<String, ServiceV2Error> {
    let hash =
        crate::vc_hash(vc).map_err(|error| ServiceV2Error::InvalidCredential(error.to_string()))?;
    Ok(format!("blake2b:{hash}"))
}

/// Verify an existing Ed25519 W3C VC issuer proof against a resolved issuer public key.
///
/// This checks only the existing proof signature and signing input. Provider/Service authority
/// role, key lifetime, anchor and currentness checks remain caller responsibilities.
pub fn verify_vc_issuer_signature(
    vc: &VerifiableCredential,
    issuer_public_key: &[u8; 32],
) -> Result<(), ServiceV2Error> {
    let proof = vc
        .proof
        .as_ref()
        .ok_or(ServiceV2Error::InvalidSignature("vc_issuer"))?;
    if proof.type_ != "Ed25519Signature2020" {
        return Err(ServiceV2Error::InvalidSignature("vc_issuer"));
    }
    let signature = crate::keyvault_core::crypto::base58::decode(&proof.jws)
        .map_err(|_| ServiceV2Error::InvalidSignature("vc_issuer"))?;
    if signature.len() != 64 {
        return Err(ServiceV2Error::InvalidSignature("vc_issuer"));
    }
    let input = crate::vc::vc_signing_input(vc)
        .map_err(|error| ServiceV2Error::InvalidCredential(error.to_string()))?;
    if !ed25519::verify(issuer_public_key, &input, &signature) {
        return Err(ServiceV2Error::InvalidSignature("vc_issuer"));
    }
    Ok(())
}

/// Verify an existing Ed25519 W3C VC issuer proof against a `did:key` signer.
pub fn verify_vc_issuer_signature_by_did_key(
    vc: &VerifiableCredential,
    key_did: &str,
) -> Result<(), ServiceV2Error> {
    let public = decode_did_key_pubkey(key_did)
        .map_err(|_| invalid("key_did", "must be an Ed25519 did:key"))?;
    verify_vc_issuer_signature(vc, &public)
}

/// Content digest of the complete exact `PersonHostBinding` object (`03` §7.1).
pub fn person_host_binding_digest(binding: &PersonHostBinding) -> Result<String, ServiceV2Error> {
    Ok(content_digest(PERSON_HOST_BINDING_DIGEST_DOMAIN, binding)?)
}

/// Digest of the complete signed Provider authorization issuance request (`03` §2.2).
pub fn provider_authorization_request_digest<T: Serialize>(
    request: &T,
) -> Result<String, ServiceV2Error> {
    Ok(content_digest(
        PROVIDER_AUTHORIZATION_REQUEST_DIGEST_DOMAIN,
        request,
    )?)
}

/// Digest of the complete signed activation-evidence `HostProof` (`03` §3.3).
pub fn activation_evidence_digest(proof: &HostProof) -> Result<String, ServiceV2Error> {
    Ok(content_digest(ACTIVATION_EVIDENCE_DIGEST_DOMAIN, proof)?)
}

/// Digest of a complete exact existing `IssuanceReceipt` (`03` §4.4).
pub fn issuance_receipt_digest(receipt: &IssuanceReceipt) -> Result<String, ServiceV2Error> {
    Ok(content_digest(
        PROVIDER_CREDENTIAL_ISSUANCE_RECEIPT_DIGEST_DOMAIN,
        receipt,
    )?)
}

/// Existing reference to one anchored credential/relationship VC.
///
/// Used as `previous_credential` on a Provider credential reissue request/response and as
/// `previous_relationship` on a Service relationship recovery request. `vc_hash` is always the
/// prefixed `blake2b:<64 lowercase hex>` form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedVcReference {
    /// Issuer DID of the anchored VC.
    pub issuer: String,
    /// Prefixed exact VC content hash.
    pub vc_hash: String,
    /// Existing IssuedVc anchor id.
    pub anchor_id: String,
}

impl IssuedVcReference {
    /// Validate issuer, prefixed hash and anchor-id shapes.
    pub fn validate(&self, vc_hash_field: &'static str) -> Result<(), ServiceV2Error> {
        validate_did("issuer", &self.issuer)?;
        validate_digest(vc_hash_field, &self.vc_hash)?;
        validate_text_value("anchor_id", &self.anchor_id, 512)
    }
}

/// Person authority, recovery authority and HostKey role signatures over one authorization body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderReservationAuthorizationRequestBody {
    /// Configured Provider record id.
    pub provider_id: String,
    /// Provider ServiceID DID.
    pub provider_service_id: String,
    /// Configured current Provider issuer verification method.
    pub verification_method: String,
    /// App-chosen single-use reservation nonce, 64 lowercase hex.
    pub reservation_nonce: String,
    /// PersonID.
    pub person_id: String,
    /// Enrollment Person authority A0 `did:key`.
    pub person_authority: String,
    /// Enrollment recovery authority R0 `did:key`.
    pub recovery_authority: String,
    /// Target HostID `did:key`.
    pub host_id: String,
    /// Target HostKeyBinding hash.
    pub host_key_binding_hash: String,
}

impl ProviderReservationAuthorizationRequestBody {
    fn validate_fields(&self) -> Result<(), ServiceV2Error> {
        validate_provider_id("provider_id", &self.provider_id)?;
        validate_did("provider_service_id", &self.provider_service_id)?;
        validate_verification_method("verification_method", &self.verification_method)?;
        validate_nonce64("reservation_nonce", &self.reservation_nonce)?;
        validate_person_id("person_id", &self.person_id)?;
        validate_ed25519_did_key("person_authority", &self.person_authority)?;
        validate_ed25519_did_key("recovery_authority", &self.recovery_authority)?;
        validate_ed25519_did_key("host_id", &self.host_id)?;
        validate_digest("host_key_binding_hash", &self.host_key_binding_hash)?;
        if self.person_authority == self.recovery_authority
            || self.person_authority == self.host_id
            || self.recovery_authority == self.host_id
        {
            return Err(invalid(
                "authorization",
                "person authority, recovery authority and HostKey must be distinct",
            ));
        }
        Ok(())
    }

    /// Validate all body field shapes and the three-distinct-key rule.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        self.validate_fields()
    }

    /// Exact bytes signed by the Person authority A0 over this body.
    pub fn person_authority_signing_input(&self) -> Result<Vec<u8>, ServiceV2Error> {
        self.validate_fields()?;
        nul_signing_input(
            PROVIDER_RESERVATION_AUTHORIZATION_PERSON_AUTHORITY_DOMAIN,
            self,
        )
    }

    /// Exact bytes signed by the recovery authority R0 over this body.
    pub fn recovery_authority_signing_input(&self) -> Result<Vec<u8>, ServiceV2Error> {
        self.validate_fields()?;
        nul_signing_input(
            PROVIDER_RESERVATION_AUTHORIZATION_RECOVERY_AUTHORITY_DOMAIN,
            self,
        )
    }

    /// Exact bytes signed by the target HostKey over this body.
    pub fn host_key_signing_input(&self) -> Result<Vec<u8>, ServiceV2Error> {
        self.validate_fields()?;
        nul_signing_input(PROVIDER_RESERVATION_AUTHORIZATION_HOST_KEY_DOMAIN, self)
    }

    /// Sign the body as Person authority A0, returning 128 lowercase hex.
    pub fn sign_person_authority(&self, seed: &[u8; 32]) -> Result<String, ServiceV2Error> {
        self.validate_fields()?;
        ensure_seed_matches("person_authority_seed", &self.person_authority, seed)?;
        sign_object(
            PROVIDER_RESERVATION_AUTHORIZATION_PERSON_AUTHORITY_DOMAIN,
            self,
            seed,
        )
        .map_err(Into::into)
    }

    /// Sign the body as recovery authority R0, returning 128 lowercase hex.
    pub fn sign_recovery_authority(&self, seed: &[u8; 32]) -> Result<String, ServiceV2Error> {
        self.validate_fields()?;
        ensure_seed_matches("recovery_authority_seed", &self.recovery_authority, seed)?;
        sign_object(
            PROVIDER_RESERVATION_AUTHORIZATION_RECOVERY_AUTHORITY_DOMAIN,
            self,
            seed,
        )
        .map_err(Into::into)
    }

    /// Sign the body as target HostKey, returning 128 lowercase hex.
    pub fn sign_host_key(&self, seed: &[u8; 32]) -> Result<String, ServiceV2Error> {
        self.validate_fields()?;
        ensure_seed_matches("host_key_seed", &self.host_id, seed)?;
        sign_object(
            PROVIDER_RESERVATION_AUTHORIZATION_HOST_KEY_DOMAIN,
            self,
            seed,
        )
        .map_err(Into::into)
    }

    /// Verify a Person authority signature over this body.
    pub fn verify_person_authority_signature(&self, signature: &str) -> Result<(), ServiceV2Error> {
        self.validate_fields()?;
        verify_unsigned_signature_by_did(
            PROVIDER_RESERVATION_AUTHORIZATION_PERSON_AUTHORITY_DOMAIN,
            self,
            &self.person_authority,
            signature,
            "provider_reservation_authorization_person_authority",
        )
    }

    /// Verify a recovery authority signature over this body.
    pub fn verify_recovery_authority_signature(
        &self,
        signature: &str,
    ) -> Result<(), ServiceV2Error> {
        self.validate_fields()?;
        verify_unsigned_signature_by_did(
            PROVIDER_RESERVATION_AUTHORIZATION_RECOVERY_AUTHORITY_DOMAIN,
            self,
            &self.recovery_authority,
            signature,
            "provider_reservation_authorization_recovery_authority",
        )
    }

    /// Verify a HostKey signature over this body.
    pub fn verify_host_key_signature(&self, signature: &str) -> Result<(), ServiceV2Error> {
        self.validate_fields()?;
        verify_unsigned_signature_by_did(
            PROVIDER_RESERVATION_AUTHORIZATION_HOST_KEY_DOMAIN,
            self,
            &self.host_id,
            signature,
            "provider_reservation_authorization_host_key",
        )
    }
}

/// App request for one Provider-signed reservation authorization (`03` §2.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderReservationAuthorizationRequest {
    /// Exact three-role signed body.
    pub body: ProviderReservationAuthorizationRequestBody,
    /// Existing `host.key-binding/v2` object (the only existing-wire optional exception here).
    pub host_key_binding: HostKeyBinding,
    /// Person authority A0 signature over `body`.
    pub person_authority_signature: String,
    /// Recovery authority R0 signature over `body`.
    pub recovery_authority_signature: String,
    /// Target HostKey signature over `body`.
    pub host_key_signature: String,
}

impl ProviderReservationAuthorizationRequest {
    fn validate_fields(&self) -> Result<(), ServiceV2Error> {
        self.body.validate_fields()?;
        verify_host_key_binding(
            &self.host_key_binding,
            &self.body.host_id,
            &self.body.host_key_binding_hash,
            true,
            "ProviderReservationAuthorizationRequest",
        )?;
        validate_signature_hex(
            "person_authority_signature",
            &self.person_authority_signature,
        )?;
        validate_signature_hex(
            "recovery_authority_signature",
            &self.recovery_authority_signature,
        )?;
        validate_signature_hex("host_key_signature", &self.host_key_signature)
    }

    /// Validate fields, the HostKeyBinding self-signature and all three role signatures.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        self.validate_fields()?;
        self.body
            .verify_person_authority_signature(&self.person_authority_signature)?;
        self.body
            .verify_recovery_authority_signature(&self.recovery_authority_signature)?;
        self.body
            .verify_host_key_signature(&self.host_key_signature)
    }

    /// Verify the three embedded role signatures over `body`.
    pub fn verify_signatures(&self) -> Result<(), ServiceV2Error> {
        self.body
            .verify_person_authority_signature(&self.person_authority_signature)?;
        self.body
            .verify_recovery_authority_signature(&self.recovery_authority_signature)?;
        self.body
            .verify_host_key_signature(&self.host_key_signature)
    }

    /// Sign as Person authority A0 and return the updated request.
    pub fn sign_person_authority(mut self, seed: &[u8; 32]) -> Result<Self, ServiceV2Error> {
        self.person_authority_signature = self.body.sign_person_authority(seed)?;
        Ok(self)
    }

    /// Sign as recovery authority R0 and return the updated request.
    pub fn sign_recovery_authority(mut self, seed: &[u8; 32]) -> Result<Self, ServiceV2Error> {
        self.recovery_authority_signature = self.body.sign_recovery_authority(seed)?;
        Ok(self)
    }

    /// Sign as target HostKey and return the updated request.
    pub fn sign_host_key(mut self, seed: &[u8; 32]) -> Result<Self, ServiceV2Error> {
        self.host_key_signature = self.body.sign_host_key(seed)?;
        Ok(self)
    }

    /// Digest of the complete signed request, the exact-replay identity (`03` §2.2).
    pub fn request_digest(&self) -> Result<String, ServiceV2Error> {
        self.validate_fields()?;
        provider_authorization_request_digest(self)
    }
}

/// App → Provider-ops enrollment activation request (`03` §3.1).
///
/// It contains the exact Host-signed HIA v3, bootstrap acceptance and initial PCS registration,
/// and deliberately carries no Provider fields or Provider signature. Provider-ops supplies the
/// current Provider role when it builds the signed [`ProviderHostActivation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentActivationRequest {
    /// Reservation identifier.
    pub reservation_id: String,
    /// Complete Host-signed HIA v3.
    pub host_identity_anchor: HostIdentityAnchorV3,
    /// Complete Host-signed bootstrap acceptance.
    pub host_bootstrap_acceptance: HostBootstrapAcceptance,
    /// Complete H0-accepted initial PCS registration.
    pub initial_registration: HostInitialRegistration,
}

impl EnrollmentActivationRequest {
    fn placeholder_activation(&self) -> Result<ProviderHostActivation, ServiceV2Error> {
        Ok(ProviderHostActivation {
            profile: PROVIDER_HOST_ACTIVATION_PROFILE.to_string(),
            provider_id: self.initial_registration.body.provider_id.clone(),
            provider_service_id: "did:web:placeholder.invalid".to_string(),
            verification_method: "did:web:placeholder.invalid#issuer".to_string(),
            reservation_id: self.reservation_id.clone(),
            reserved_hia_id: self.host_identity_anchor.anchor_id.clone(),
            host_id: self.host_identity_anchor.host_id.clone(),
            host_key_binding_hash: self.host_identity_anchor.host_key_binding_hash.clone(),
            host_identity_anchor: self.host_identity_anchor.clone(),
            host_bootstrap_acceptance: self.host_bootstrap_acceptance.clone(),
            initial_registration: self.initial_registration.clone(),
            provider_signature: "00".repeat(64),
        })
    }

    /// Validate all closed shapes and the exact HIA/acceptance/initial-registration cross-checks.
    ///
    /// This uses the existing [`ProviderHostActivation`] cross-checks with placeholder Provider
    /// fields; it also verifies the HIA, bootstrap-acceptance and initial-registration HostKey
    /// signatures.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        let activation = self.placeholder_activation()?;
        activation.verify_host_signatures().map_err(Into::into)
    }

    /// Verify the HIA v3 Host signature, the bootstrap-acceptance Host signature and the initial
    /// registration H0 HostKey acceptance.
    ///
    /// This reuses the existing [`ProviderHostActivation::verify_host_signatures`] cross-checks,
    /// including `HostBootstrapAcceptance.accepted_at >= HostBootstrapBinding.issued_at` via
    /// `HostBootstrapAcceptance::validate_against_binding`.
    pub fn verify_host_signatures(&self) -> Result<(), ServiceV2Error> {
        let activation = self.placeholder_activation()?;
        activation.verify_host_signatures().map_err(Into::into)
    }

    /// Verify the embedded chain-owner HostBootstrapBinding signature against pinned roots.
    pub fn verify_bootstrap_binding_signature(
        &self,
        trusted_signers: &[String],
    ) -> Result<(), ServiceV2Error> {
        self.host_identity_anchor
            .verify_bootstrap_binding_signature(trusted_signers)?;
        Ok(())
    }

    /// Build the unsigned Provider activation envelope with Provider-ops's current role fields.
    ///
    /// The returned value has an empty `provider_signature` and must be signed by the current
    /// Provider issuer via [`ProviderHostActivation::sign`]. All App-side fields and the
    /// Provider-role field shapes are validated first.
    pub fn into_unsigned_provider_host_activation(
        &self,
        provider_id: &str,
        provider_service_id: &str,
        verification_method: &str,
    ) -> Result<ProviderHostActivation, ServiceV2Error> {
        let mut activation = ProviderHostActivation {
            profile: PROVIDER_HOST_ACTIVATION_PROFILE.to_string(),
            provider_id: provider_id.to_string(),
            provider_service_id: provider_service_id.to_string(),
            verification_method: verification_method.to_string(),
            reservation_id: self.reservation_id.clone(),
            reserved_hia_id: self.host_identity_anchor.anchor_id.clone(),
            host_id: self.host_identity_anchor.host_id.clone(),
            host_key_binding_hash: self.host_identity_anchor.host_key_binding_hash.clone(),
            host_identity_anchor: self.host_identity_anchor.clone(),
            host_bootstrap_acceptance: self.host_bootstrap_acceptance.clone(),
            initial_registration: self.initial_registration.clone(),
            provider_signature: "00".repeat(64),
        };
        activation.validate()?;
        activation.provider_signature.clear();
        Ok(activation)
    }
}

/// Activation lifecycle state reported by the Provider-ops enrollment route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivationState {
    /// Immutable activation inputs accepted; no signed activation yet.
    Prepared,
    /// A signed activation was submitted and its outcome is not yet verified.
    ActivationPending,
    /// Chain activation was verified by a receipt or the signed fallback bundle.
    ChainActive,
    /// Provider-ops definitively rejected the activation inputs locally.
    ActivationRejected,
    /// Verified signed evidence established a historical outcome.
    Historical,
}

/// Evidence kind of a chain-active activation outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivationEvidenceKind {
    /// Receipt-loss fallback backed by a complete signed `HostCurrentnessBundle` `HostProof`.
    HostCurrentnessBundle,
}

/// Signed activation fallback evidence (`03` §3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivationEvidence {
    /// Exactly [`ActivationEvidenceKind::HostCurrentnessBundle`].
    pub kind: ActivationEvidenceKind,
    /// Exact digest of the complete signed bundle `HostProof`.
    pub digest: String,
    /// Bundle top-level state version.
    pub state_version: u64,
    /// Bundle top-level audit id.
    pub audit_id: u64,
    /// Exact complete signed `HostCurrentnessBundle` proof envelope.
    pub host_currentness_bundle: HostProof,
}

impl ActivationEvidence {
    fn validate_fields(&self) -> Result<(), ServiceV2Error> {
        if self.kind != ActivationEvidenceKind::HostCurrentnessBundle {
            return Err(invalid("kind", "must be host_currentness_bundle"));
        }
        validate_digest("digest", &self.digest)?;
        self.host_currentness_bundle.validate()?;
        if self.host_currentness_bundle.proof.domain != PERSON_HOST_CURRENTNESS_PROOF_DOMAIN {
            return Err(invalid(
                "host_currentness_bundle.proof.domain",
                "must be person.host-currentness/v1",
            ));
        }
        let bundle: HostCurrentnessBundle = self.host_currentness_bundle.decode_payload()?;
        if bundle.profile != PERSON_HOST_CURRENTNESS_PROFILE {
            return Err(invalid(
                "host_currentness_bundle.payload.profile",
                "must be person.host-currentness/v1",
            ));
        }
        if bundle.state_version != self.state_version
            || bundle.audit_id != self.audit_id
            || bundle.host_lifecycle.state_version != self.state_version
            || bundle.host_lifecycle.audit_id != self.audit_id
        {
            return Err(invalid(
                "state_version",
                "evidence, bundle and embedded lifecycle state_version/audit_id must match",
            ));
        }
        // Active HIA is the currentness case; revoked/expired is the frozen lifecycle-only
        // fallback. `validate_lifecycle` accepts exactly those three HIA states with an Active
        // HostClaim and matching PCS/HIA/acceptance, and never treats a terminal HIA as current.
        bundle.validate_lifecycle()?;
        let expected = activation_evidence_digest(&self.host_currentness_bundle)?;
        if self.digest != expected {
            return Err(invalid(
                "digest",
                "does not equal the activation-evidence digest of the complete signed bundle",
            ));
        }
        Ok(())
    }

    /// Validate the evidence fields, exact digest and bundle/lifecycle consistency.
    ///
    /// This is a shape/digest check only. It intentionally does not bind the bundle to the
    /// expected activation or the stored Provider authorization digest; fallback acceptance must
    /// use [`ActivationEvidence::validate_against_activation`] or
    /// [`ActivationEvidence::verify_proof_envelope`], and the response-level
    /// [`EnrollmentActivationResponse::verify_activation_evidence`] enforces the same binding.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        self.validate_fields()
    }

    /// Decode the complete signed `HostCurrentnessBundle` payload without treating it as a
    /// currentness lease.
    ///
    /// Like [`ActivationEvidence::validate`], this does not bind the bundle to an expected
    /// activation; use the expected-binding verification methods for fallback acceptance.
    pub fn host_currentness_bundle(&self) -> Result<HostCurrentnessBundle, ServiceV2Error> {
        self.validate_fields()?;
        self.host_currentness_bundle
            .decode_payload()
            .map_err(Into::into)
    }

    /// Validate the decoded bundle against the exact expected signed Provider activation and the
    /// expected stored Provider authorization digest, without re-verifying the chain-owner proof
    /// envelope.
    ///
    /// The expected digest is not carried by the evidence or response. The caller MUST obtain it
    /// from the Provider-ops authorization ledger (or compute it from the stored signed
    /// `ProviderReservationAuthorization`) and pass it here. The caller also remains responsible
    /// for authenticating the expected activation's Provider signature against the current
    /// active Provider record/`provider_issuer` lifetime; this method verifies the activation's
    /// Host-side inputs/signatures and the bundle-to-activation binding.
    pub fn validate_against_activation(
        &self,
        expected_activation: &ProviderHostActivation,
        expected_provider_authorization_digest: &str,
    ) -> Result<HostCurrentnessBundle, ServiceV2Error> {
        self.validate_fields()?;
        let bundle: HostCurrentnessBundle = self.host_currentness_bundle.decode_payload()?;
        validate_activation_evidence_binding(
            &bundle,
            expected_activation,
            expected_provider_authorization_digest,
        )?;
        Ok(bundle)
    }

    /// Verify the embedded `HostProof` envelope/signature against pinned chain-owner roots and
    /// strictly bind the decoded bundle to the expected signed activation and authorization
    /// digest (`03` §3.3).
    ///
    /// The proof's own nonce is used (the App does not choose it); no freshness check is applied
    /// because this is retained activation evidence, not a currentness read. The expected
    /// Provider authorization digest MUST be supplied by the caller from its stored Provider
    /// authorization record; it is not present in the response or bundle.
    pub fn verify_proof_envelope(
        &self,
        trusted_signers: &[String],
        expected_activation: &ProviderHostActivation,
        expected_provider_authorization_digest: &str,
    ) -> Result<HostCurrentnessBundle, ServiceV2Error> {
        self.validate_fields()?;
        self.host_currentness_bundle.verify_envelope(
            PERSON_HOST_CURRENTNESS_PROOF_DOMAIN,
            &self.host_currentness_bundle.proof.nonce,
            trusted_signers,
        )?;
        let bundle: HostCurrentnessBundle = self.host_currentness_bundle.decode_payload()?;
        bundle.verify_lifecycle_embedded_signatures(trusted_signers)?;
        validate_activation_evidence_binding(
            &bundle,
            expected_activation,
            expected_provider_authorization_digest,
        )?;
        Ok(bundle)
    }
}

/// Strict expected-binding validation for a decoded enrollment activation fallback bundle
/// (`03` §3.3).
///
/// It enforces the exact expected signed activation (HIA v3, acceptance, initial registration),
/// PersonID/HostID/HKB/HIA id/reservation identity, enrollment reservation kind, Active
/// HostClaim/lifecycle, PCS epoch exactly 1, A0/R0, provider id and the expected stored
/// `provider_authorization_digest`. The expected activation's Provider signature/current
/// Provider record and the source of the expected authorization digest remain caller
/// obligations; the expected digest must be passed in and is compared to the HostClaim.
pub fn validate_activation_evidence_binding(
    bundle: &HostCurrentnessBundle,
    expected_activation: &ProviderHostActivation,
    expected_provider_authorization_digest: &str,
) -> Result<(), ServiceV2Error> {
    validate_digest(
        "expected_provider_authorization_digest",
        expected_provider_authorization_digest,
    )?;
    expected_activation.verify_host_signatures()?;
    bundle.validate_lifecycle()?;
    let initial = &expected_activation.initial_registration.body;
    let pcs = &bundle.person_control_state;
    let claim = &bundle.host_claim;
    let hia = &bundle.host_identity_anchor;
    let acceptance = &bundle.host_bootstrap_acceptance;
    if claim.reservation_kind != ReservationKind::Enrollment
        || hia.reservation_kind != ReservationKind::Enrollment
        || acceptance.reservation_kind != ReservationKind::Enrollment
        || hia.host_bootstrap_binding.reservation_kind != ReservationKind::Enrollment
    {
        return Err(invalid(
            "reservation_kind",
            "fallback activation evidence requires an enrollment reservation",
        ));
    }
    if pcs.epoch != SERVICE_V2_ENROLLMENT_PCS_EPOCH {
        return Err(invalid(
            "person_control_state.epoch",
            "fallback activation evidence requires the epoch-1 enrollment PCS",
        ));
    }
    if bundle.person_id != expected_activation.host_bootstrap_acceptance.person_id
        || bundle.person_id != initial.person_id
        || bundle.person_id != acceptance.person_id
        || bundle.person_id != pcs.person_id
        || bundle.person_id != claim.person_id
    {
        return Err(invalid(
            "person_id",
            "bundle, activation and PCS PersonIDs disagree",
        ));
    }

    if acceptance != &expected_activation.host_bootstrap_acceptance {
        return Err(invalid(
            "host_bootstrap_acceptance",
            "does not equal the expected signed activation acceptance",
        ));
    }
    if hia != &expected_activation.host_identity_anchor {
        return Err(invalid(
            "host_identity_anchor",
            "does not equal the expected signed activation HIA v3",
        ));
    }
    if claim.reservation_id != expected_activation.reservation_id
        || hia.reservation_id != expected_activation.reservation_id
        || acceptance.reservation_id != expected_activation.reservation_id
        || claim.hia_id != expected_activation.reserved_hia_id
        || hia.anchor_id != expected_activation.reserved_hia_id
        || acceptance.reserved_hia_id != expected_activation.reserved_hia_id
    {
        return Err(invalid(
            "reservation_id",
            "fallback bundle reservation/HIA identity does not equal the expected activation",
        ));
    }
    if claim.host_id != expected_activation.host_id
        || hia.host_id != expected_activation.host_id
        || acceptance.host_id != expected_activation.host_id
        || pcs.active_host.host_id != expected_activation.host_id
        || claim.host_key_binding_hash != expected_activation.host_key_binding_hash
        || hia.host_key_binding_hash != expected_activation.host_key_binding_hash
        || acceptance.host_key_binding_hash != expected_activation.host_key_binding_hash
        || pcs.active_host.host_key_binding_hash != expected_activation.host_key_binding_hash
    {
        return Err(invalid(
            "host_id",
            "fallback bundle Host/HIA id/HostKeyBinding does not equal the expected activation",
        ));
    }
    if pcs.canonical_nickname != initial.canonical_nickname
        || pcs.active_host != initial.active_host
        || pcs.recovery_authority != initial.recovery_authority
    {
        return Err(invalid(
            "person_control_state",
            "PCS authority/nickname evidence does not equal the expected activation initial registration",
        ));
    }
    if claim.person_authority != acceptance.person_authority
        || claim.recovery_authority != acceptance.recovery_authority
        || pcs.active_host.person_authority != acceptance.person_authority
        || pcs.recovery_authority != acceptance.recovery_authority
        || initial.active_host.person_authority != acceptance.person_authority
        || initial.recovery_authority != acceptance.recovery_authority
    {
        return Err(invalid(
            "person_authority",
            "A0/R0 evidence does not equal the expected activation acceptance",
        ));
    }
    if claim.provider_id.as_deref() != Some(expected_activation.provider_id.as_str())
        || initial.provider_id != expected_activation.provider_id
    {
        return Err(invalid(
            "provider_id",
            "fallback bundle provider id does not equal the expected activation",
        ));
    }
    if claim.provider_authorization_digest.as_deref()
        != Some(expected_provider_authorization_digest)
    {
        return Err(invalid(
            "provider_authorization_digest",
            "HostClaim does not commit to the expected stored Provider authorization digest",
        ));
    }
    Ok(())
}

/// Credential delivery status reported by enrollment activation responses.
///
/// A terminal failed Provider credential issuance job that has no deliverable final credential is
/// reported as [`CredentialStatus::Failed`] on the successful chain-active activation response.
/// Reissue success bodies use [`ProviderCredentialReissueStatus`], which has no `failed` value; an
/// existing terminal failed reissue job returns the standard `409 provider_credential_failed`
/// error envelope represented by [`ProviderOpsErrorEnvelope`] instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialStatus {
    /// Issuance job exists and its credential/receipt are not ready.
    Pending,
    /// Exact credential and receipt are available.
    CredentialReady,
    /// Person acceptance is stored.
    Accepted,
    /// Credential was superseded and is not current.
    Superseded,
    /// Credential is historical and is not current.
    Historical,
    /// Existing issuance job is terminal and produced no deliverable final credential.
    ///
    /// On a chain-active activation response this status is accompanied by
    /// `credential_issuance_id` but no `credential` or `issuance_receipt`; it carries no
    /// acceptance, credential currentness, readiness or Profile-Active claim. The job is never
    /// an issued credential or predecessor, must not be revived or signed later, and must not be
    /// replaced by an automatic second issuance. Reissue maps this terminal job to the standard
    /// `409 provider_credential_failed` error envelope rather than a `200`/`202` success body.
    Failed,
}

/// Closed success body of the Provider-ops enrollment activation route (`03` §3.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentActivationResponse {
    /// Reservation identifier.
    pub reservation_id: String,
    /// Deterministic reserved HIA ID.
    pub reserved_hia_id: String,
    /// Aggregate activation state.
    pub activation_state: ActivationState,
    /// Attempt number reported by Provider-ops.
    pub activation_attempt: u64,
    /// Exact signed activation envelope; omitted before it exists.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub provider_host_activation: Option<ProviderHostActivation>,
    /// Verified chain-owner activation receipt (receipt path only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub activation_receipt: Option<HostProof>,
    /// Verified signed fallback evidence (fallback path only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub activation_evidence: Option<ActivationEvidence>,
    /// Credential status; present only once a credential issuance job exists.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential_status: Option<CredentialStatus>,
    /// Provider credential issuance identity.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential_issuance_id: Option<String>,
    /// Exact signed Provider credential, omitted unless delivered.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential: Option<PersonIdentityCredential>,
    /// Exact existing issuance receipt paired with the credential.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub issuance_receipt: Option<IssuanceReceipt>,
}

impl EnrollmentActivationResponse {
    fn validate_fields(&self) -> Result<(), ServiceV2Error> {
        validate_reservation_id("reservation_id", &self.reservation_id)?;
        validate_hia_id("reserved_hia_id", &self.reserved_hia_id)?;
        if let Some(activation) = &self.provider_host_activation {
            activation.validate()?;
            if activation.reservation_id != self.reservation_id
                || activation.reserved_hia_id != self.reserved_hia_id
            {
                return Err(invalid(
                    "provider_host_activation",
                    "reservation_id/reserved_hia_id must equal the response identity",
                ));
            }
        }
        if let Some(receipt) = &self.activation_receipt {
            receipt.validate()?;
            if receipt.proof.domain != HOST_ENROLLMENT_ACTIVATION_RECEIPT_PROOF_DOMAIN {
                return Err(invalid(
                    "activation_receipt.proof.domain",
                    "must equal aimail.host-enrollment-activation-receipt/v1",
                ));
            }
        }
        if let Some(evidence) = &self.activation_evidence {
            evidence.validate()?;
            let bundle = evidence.host_currentness_bundle()?;
            if matches!(
                bundle.host_lifecycle.hia_state,
                Some(HiaState::Revoked | HiaState::Expired)
            ) && (self.credential_status.is_some()
                || self.credential_issuance_id.is_some()
                || self.credential.is_some()
                || self.issuance_receipt.is_some())
            {
                return Err(invalid(
                    "credential_status",
                    "all credential members must be absent for a terminal-HIA lifecycle-only fallback",
                ));
            }
        }
        let chain_active = self.activation_state == ActivationState::ChainActive;
        if chain_active {
            if self.activation_receipt.is_some() == self.activation_evidence.is_some() {
                return Err(invalid(
                    "activation_state",
                    "a chain_active response requires exactly one of activation_receipt or activation_evidence",
                ));
            }
            if self.provider_host_activation.is_none() {
                return Err(invalid(
                    "provider_host_activation",
                    "is required when activation_state is chain_active",
                ));
            }
        } else if self.activation_receipt.is_some() || self.activation_evidence.is_some() {
            return Err(invalid(
                "activation_state",
                "activation evidence must be absent unless activation_state is chain_active",
            ));
        }

        match self.credential_status {
            None => {
                if self.credential_issuance_id.is_some()
                    || self.credential.is_some()
                    || self.issuance_receipt.is_some()
                {
                    return Err(invalid(
                        "credential_status",
                        "credential members must be absent when no issuance job exists",
                    ));
                }
            }
            Some(status) => {
                let Some(issuance_id) = self.credential_issuance_id.as_deref() else {
                    return Err(invalid(
                        "credential_issuance_id",
                        "is required when credential_status is present",
                    ));
                };
                validate_digest("credential_issuance_id", issuance_id)?;
                if self.credential.is_some() != self.issuance_receipt.is_some() {
                    return Err(invalid(
                        "credential",
                        "credential and issuance_receipt must be present together",
                    ));
                }
                match status {
                    CredentialStatus::Pending => {
                        if self.credential.is_some() {
                            return Err(invalid(
                                "credential",
                                "must be absent while credential_status is pending",
                            ));
                        }
                    }
                    CredentialStatus::CredentialReady | CredentialStatus::Accepted => {
                        if self.credential.is_none() {
                            return Err(invalid(
                                "credential",
                                "is required for credential_ready or accepted status",
                            ));
                        }
                    }
                    CredentialStatus::Failed => {
                        if !chain_active {
                            return Err(invalid(
                                "credential_status",
                                "failed is only valid on a chain_active activation response",
                            ));
                        }
                        if self.credential.is_some() || self.issuance_receipt.is_some() {
                            return Err(invalid(
                                "credential",
                                "credential and issuance_receipt must be absent while credential_status is failed",
                            ));
                        }
                    }
                    CredentialStatus::Superseded | CredentialStatus::Historical => {}
                }
                if let (Some(credential), Some(receipt)) =
                    (&self.credential, &self.issuance_receipt)
                {
                    validate_enrollment_credential_delivery(
                        credential,
                        receipt,
                        Some(issuance_id),
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Validate the closed response shape, chain-active evidence exclusivity and credential
    /// delivery consistency.
    ///
    /// Fallback evidence is only shape/digest-validated here. Acceptance of a fallback must
    /// additionally call [`Self::verify_activation_evidence`] or
    /// [`Self::verify_activation_evidence_against`] with the expected stored
    /// `provider_authorization_digest`, which binds the bundle to the exact expected activation.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        self.validate_fields()
    }

    fn activation_receipt_parts(
        &self,
    ) -> Result<(&HostProof, &ProviderHostActivation), ServiceV2Error> {
        self.validate_fields()?;
        if self.activation_state != ActivationState::ChainActive {
            return Err(invalid(
                "activation_state",
                "must be chain_active for a receipt verification",
            ));
        }
        let Some(proof) = &self.activation_receipt else {
            return Err(invalid(
                "activation_receipt",
                "is required for the receipt path",
            ));
        };
        let Some(activation) = &self.provider_host_activation else {
            return Err(invalid(
                "provider_host_activation",
                "is required for the receipt path",
            ));
        };
        Ok((proof, activation))
    }

    fn validate_activation_receipt_payload(
        &self,
        payload: &HostEnrollmentActivationReceiptPayload,
        activation: &ProviderHostActivation,
    ) -> Result<(), ServiceV2Error> {
        if payload.host_identity_anchor != activation.host_identity_anchor {
            return Err(invalid(
                "activation_receipt",
                "receipt HIA does not equal the signed activation HIA",
            ));
        }
        let claim = &payload.host_claim;
        let hia = &payload.host_identity_anchor;
        let acceptance = &activation.host_bootstrap_acceptance;
        let pcs = &payload.person_control_state;
        if claim.reservation_id != self.reservation_id
            || claim.reservation_id != activation.reservation_id
            || hia.reservation_id != activation.reservation_id
            || claim.hia_id != self.reserved_hia_id
            || hia.anchor_id != self.reserved_hia_id
            || claim.host_id != activation.host_id
            || claim.host_key_binding_hash != activation.host_key_binding_hash
            || claim.person_id != acceptance.person_id
            || claim.person_authority != acceptance.person_authority
            || claim.recovery_authority != acceptance.recovery_authority
        {
            return Err(invalid(
                "activation_receipt",
                "receipt claim does not match the stored reservation/activation identity",
            ));
        }
        if claim.provider_id.as_deref() != Some(activation.provider_id.as_str()) {
            return Err(invalid(
                "activation_receipt",
                "receipt provider_id does not equal the signed activation provider_id",
            ));
        }
        if pcs.person_id != claim.person_id
            || pcs.active_host.host_id != activation.host_id
            || pcs.active_host.host_key_binding_hash != activation.host_key_binding_hash
            || pcs.active_host.hia_id != self.reserved_hia_id
            || pcs.active_host.person_authority != acceptance.person_authority
            || pcs.recovery_authority != acceptance.recovery_authority
            || pcs.epoch != SERVICE_V2_ENROLLMENT_PCS_EPOCH
        {
            return Err(invalid(
                "activation_receipt",
                "receipt PersonControlState does not match the epoch-1 enrollment activation identity",
            ));
        }
        Ok(())
    }

    /// Verify a **fresh** initial-transition enrollment activation receipt (`03` §3.3) against
    /// pinned chain-owner roots, the expected stored operation nonce and the verifier clock.
    ///
    /// Provider-ops MUST use this fresh verifier at the first `chain_active` transition because
    /// the receipt proof is a fresh chain-owner read (`attested_at` within the 300-second
    /// symmetric window). The response must be in `chain_active` state, carry a receipt and the
    /// exact signed activation.
    pub fn verify_activation_receipt_fresh(
        &self,
        trusted_signers: &[String],
        expected_nonce: &str,
        now: u64,
    ) -> Result<HostEnrollmentActivationReceiptPayload, ServiceV2Error> {
        let (proof, activation) = self.activation_receipt_parts()?;
        proof.verify_fresh(
            HOST_ENROLLMENT_ACTIVATION_RECEIPT_PROOF_DOMAIN,
            expected_nonce,
            trusted_signers,
            now,
        )?;
        let payload = HostEnrollmentActivationReceiptPayload::verify_proof(
            proof,
            trusted_signers,
            expected_nonce,
        )?;
        self.validate_activation_receipt_payload(&payload, activation)?;
        Ok(payload)
    }

    /// Verify an already-stored enrollment activation receipt for exact replay.
    ///
    /// This verifies the envelope/domain/nonce/signers and payload signatures but deliberately
    /// does **not** re-evaluate the 300-second freshness window; it is for stored-replay and
    /// receipt-resume paths after the initial fresh verification has already succeeded. First
    /// `chain_active` transitions must use [`EnrollmentActivationResponse::verify_activation_receipt_fresh`].
    pub fn verify_activation_receipt_stored_replay(
        &self,
        trusted_signers: &[String],
        expected_nonce: &str,
    ) -> Result<HostEnrollmentActivationReceiptPayload, ServiceV2Error> {
        let (proof, activation) = self.activation_receipt_parts()?;
        let payload = HostEnrollmentActivationReceiptPayload::verify_proof(
            proof,
            trusted_signers,
            expected_nonce,
        )?;
        self.validate_activation_receipt_payload(&payload, activation)?;
        Ok(payload)
    }

    /// Backward-compatible alias for [`Self::verify_activation_receipt_stored_replay`].
    ///
    /// This is the non-fresh stored-replay verifier. New first-transition callers must use
    /// [`Self::verify_activation_receipt_fresh`].
    pub fn verify_activation_receipt(
        &self,
        trusted_signers: &[String],
        expected_nonce: &str,
    ) -> Result<HostEnrollmentActivationReceiptPayload, ServiceV2Error> {
        self.verify_activation_receipt_stored_replay(trusted_signers, expected_nonce)
    }

    /// Verify a fallback `activation_evidence` proof against pinned chain-owner roots and bind
    /// it to the response's own signed activation and the expected stored Provider authorization
    /// digest.
    ///
    /// The expected digest is not carried by the response; the caller MUST pass it from the
    /// stored Provider authorization ledger (or compute it from the stored signed
    /// `ProviderReservationAuthorization`). The bundle may carry an independently
    /// revoked/expired HIA (lifecycle-only chain-active evidence); callers must not treat it as
    /// credential currentness in that case. For a separately supplied expected activation, use
    /// [`Self::verify_activation_evidence_against`].
    pub fn verify_activation_evidence(
        &self,
        trusted_signers: &[String],
        expected_provider_authorization_digest: &str,
    ) -> Result<HostCurrentnessBundle, ServiceV2Error> {
        self.validate_fields()?;
        if self.activation_state != ActivationState::ChainActive {
            return Err(invalid(
                "activation_state",
                "must be chain_active for fallback evidence verification",
            ));
        }
        let Some(evidence) = &self.activation_evidence else {
            return Err(invalid(
                "activation_evidence",
                "is required for the fallback path",
            ));
        };
        let Some(activation) = &self.provider_host_activation else {
            return Err(invalid(
                "provider_host_activation",
                "is required for the fallback path",
            ));
        };
        evidence.verify_proof_envelope(
            trusted_signers,
            activation,
            expected_provider_authorization_digest,
        )
    }

    /// Verify fallback evidence against an externally supplied expected signed activation and
    /// expected stored Provider authorization digest, requiring the response's activation to
    /// equal that expected activation.
    pub fn verify_activation_evidence_against(
        &self,
        trusted_signers: &[String],
        expected_activation: &ProviderHostActivation,
        expected_provider_authorization_digest: &str,
    ) -> Result<HostCurrentnessBundle, ServiceV2Error> {
        self.validate_fields()?;
        if self.activation_state != ActivationState::ChainActive {
            return Err(invalid(
                "activation_state",
                "must be chain_active for fallback evidence verification",
            ));
        }
        let Some(evidence) = &self.activation_evidence else {
            return Err(invalid(
                "activation_evidence",
                "is required for the fallback path",
            ));
        };
        if self.provider_host_activation.as_ref() != Some(expected_activation) {
            return Err(invalid(
                "provider_host_activation",
                "must equal the expected signed activation",
            ));
        }
        evidence.verify_proof_envelope(
            trusted_signers,
            expected_activation,
            expected_provider_authorization_digest,
        )
    }
}

/// Provider credential issuance kind (`03` §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialIssuanceKind {
    /// Fresh enrollment issuance.
    Enrollment,
    /// First Provider credential after chain migration without a predecessor credential.
    RecoveryInitial,
    /// Migration reissue with a Provider-issued predecessor.
    MigrationReissue,
    /// Provider-currentness reissue with a Provider-issued predecessor.
    ProviderReissue,
}

/// Stable PCS identity projection used by the Provider credential issuance identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderPcsIdentity {
    /// PersonID.
    pub person_id: String,
    /// Valid nonzero current PCS epoch.
    pub pcs_epoch: u64,
    /// Current HostID.
    pub host_id: String,
    /// Current HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// Current HIA ID.
    pub hia_id: String,
    /// Current Person authority A.
    pub person_authority: String,
    /// Current recovery authority R.
    pub recovery_authority: String,
}

impl ProviderPcsIdentity {
    /// Validate field shapes, exact epoch 1 and distinct Host/person/recovery keys.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        validate_person_id("person_id", &self.person_id)?;
        validate_current_pcs_epoch(self.pcs_epoch)?;
        validate_ed25519_did_key("host_id", &self.host_id)?;
        validate_digest("host_key_binding_hash", &self.host_key_binding_hash)?;
        validate_hia_id("hia_id", &self.hia_id)?;
        validate_ed25519_did_key("person_authority", &self.person_authority)?;
        validate_ed25519_did_key("recovery_authority", &self.recovery_authority)?;
        if self.person_authority == self.recovery_authority
            || self.person_authority == self.host_id
            || self.recovery_authority == self.host_id
        {
            return Err(invalid(
                "pcs_identity",
                "HostKey, person authority and recovery authority must be distinct",
            ));
        }
        Ok(())
    }
}

/// `pcs_identity_digest` from `03` §4.1.
pub fn pcs_identity_digest(identity: &ProviderPcsIdentity) -> Result<String, ServiceV2Error> {
    identity.validate()?;
    Ok(content_digest(
        PROVIDER_PCS_IDENTITY_DIGEST_DOMAIN,
        identity,
    )?)
}

/// Exact digest input of the Provider credential issuance identity (`03` §4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialIssuanceIdInput {
    /// Provider id.
    pub provider_id: String,
    /// Issuance kind.
    pub issuance_kind: CredentialIssuanceKind,
    /// Reservation identifier (enrollment only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub reservation_id: Option<String>,
    /// Reserved HIA identifier (enrollment only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub reserved_hia_id: Option<String>,
    /// PCS identity digest.
    pub pcs_identity_digest: String,
    /// Previous credential VC hash (migration_reissue/provider_reissue only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub previous_credential_vc_hash: Option<String>,
    /// Exact Provider credential profile.
    pub credential_profile: String,
}

impl CredentialIssuanceIdInput {
    /// Validate field shapes and the kind-dependent presence rules.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        validate_provider_id("provider_id", &self.provider_id)?;
        validate_digest("pcs_identity_digest", &self.pcs_identity_digest)?;
        validate_profile(
            "credential_profile",
            &self.credential_profile,
            PERSON_IDENTITY_CREDENTIAL_PROFILE,
        )?;
        if let Some(reservation_id) = &self.reservation_id {
            validate_reservation_id("reservation_id", reservation_id)?;
        }
        if let Some(hia_id) = &self.reserved_hia_id {
            validate_hia_id("reserved_hia_id", hia_id)?;
        }
        if let Some(vc_hash) = &self.previous_credential_vc_hash {
            validate_digest("previous_credential_vc_hash", vc_hash)?;
        }
        match self.issuance_kind {
            CredentialIssuanceKind::Enrollment => {
                if self.reservation_id.is_none()
                    || self.reserved_hia_id.is_none()
                    || self.previous_credential_vc_hash.is_some()
                {
                    return Err(invalid(
                        "issuance_kind",
                        "enrollment requires reservation_id and reserved_hia_id and no previous credential",
                    ));
                }
            }
            CredentialIssuanceKind::RecoveryInitial => {
                if self.reservation_id.is_some()
                    || self.reserved_hia_id.is_some()
                    || self.previous_credential_vc_hash.is_some()
                {
                    return Err(invalid(
                        "issuance_kind",
                        "recovery_initial has no reservation, HIA reservation or previous credential",
                    ));
                }
            }
            CredentialIssuanceKind::MigrationReissue | CredentialIssuanceKind::ProviderReissue => {
                if self.reservation_id.is_some()
                    || self.reserved_hia_id.is_some()
                    || self.previous_credential_vc_hash.is_none()
                {
                    return Err(invalid(
                        "issuance_kind",
                        "migration_reissue/provider_reissue require a previous credential and no reservation fields",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// `credential_issuance_id` from `03` §4.1.
pub fn credential_issuance_id(input: &CredentialIssuanceIdInput) -> Result<String, ServiceV2Error> {
    input.validate()?;
    Ok(content_digest(
        PROVIDER_CREDENTIAL_ISSUANCE_ID_DOMAIN,
        input,
    )?)
}

/// Reason of a Host-authenticated Provider credential reissue request (`03` §4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderCredentialReissueReason {
    /// The Person migrated and needs a credential for the target PCS identity.
    Migration,
    /// The previous Provider credential is no longer current under the Provider.
    ProviderCurrentness,
}

/// Digest input of the Provider credential renewal authorization evidence (`03` §4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderCredentialReissueAuthorizationInput {
    /// Provider id.
    pub provider_id: String,
    /// PersonID.
    pub person_id: String,
    /// PCS identity digest.
    pub pcs_identity_digest: String,
    /// Previous credential VC hash.
    pub previous_credential_vc_hash: String,
    /// Reissue reason.
    pub reason: ProviderCredentialReissueReason,
}

impl ProviderCredentialReissueAuthorizationInput {
    /// Validate field shapes.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        validate_provider_id("provider_id", &self.provider_id)?;
        validate_person_id("person_id", &self.person_id)?;
        validate_digest("pcs_identity_digest", &self.pcs_identity_digest)?;
        validate_digest(
            "previous_credential_vc_hash",
            &self.previous_credential_vc_hash,
        )
    }
}

/// `authorization_digest` of a Provider credential renewal receipt (`03` §4.2).
pub fn provider_credential_reissue_authorization_digest(
    input: &ProviderCredentialReissueAuthorizationInput,
) -> Result<String, ServiceV2Error> {
    input.validate()?;
    Ok(content_digest(
        PROVIDER_CREDENTIAL_REISSUE_AUTHORIZATION_DIGEST_DOMAIN,
        input,
    )?)
}

/// Person credential acceptance (`credential_acceptance`, `03` §4.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderCredentialAcceptance {
    /// Provider id.
    pub provider_id: String,
    /// Provider service identity DID.
    pub provider_service_id: String,
    /// Current Provider issuer verification method.
    pub verification_method: String,
    /// Provider credential issuance identity.
    pub credential_issuance_id: String,
    /// Exact Provider credential profile.
    pub credential_profile: String,
    /// Credential issuer DID.
    pub credential_issuer: String,
    /// Prefixed exact credential VC hash.
    pub credential_vc_hash: String,
    /// Exact credential anchor id.
    pub credential_anchor_id: String,
    /// Digest of the exact existing `IssuanceReceipt`.
    pub issuance_receipt_digest: String,
    /// PersonID.
    pub person_id: String,
    /// HostID.
    pub host_id: String,
    /// HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// HIA ID.
    pub hia_id: String,
    /// Current Person authority A.
    pub person_authority: String,
    /// Signing-time valid nonzero current PCS epoch.
    pub pcs_epoch: u64,
    /// Signing-time PCS state digest.
    pub pcs_state_digest: String,
    /// Person-chosen acceptance nonce.
    pub acceptance_nonce: String,
    /// Acceptance signing time.
    pub issued_at: u64,
    /// Acceptance expiry.
    pub expires_at: u64,
    /// Person authority signature over the unsigned object, 128 lowercase hex.
    pub signature: String,
}

impl ProviderCredentialAcceptance {
    fn validate_fields(&self) -> Result<(), ServiceV2Error> {
        validate_provider_id("provider_id", &self.provider_id)?;
        validate_did("provider_service_id", &self.provider_service_id)?;
        validate_verification_method("verification_method", &self.verification_method)?;
        validate_digest("credential_issuance_id", &self.credential_issuance_id)?;
        validate_profile(
            "credential_profile",
            &self.credential_profile,
            PERSON_IDENTITY_CREDENTIAL_PROFILE,
        )?;
        validate_did("credential_issuer", &self.credential_issuer)?;
        validate_digest("credential_vc_hash", &self.credential_vc_hash)?;
        validate_text_value("credential_anchor_id", &self.credential_anchor_id, 512)?;
        validate_digest("issuance_receipt_digest", &self.issuance_receipt_digest)?;
        validate_person_id("person_id", &self.person_id)?;
        validate_ed25519_did_key("host_id", &self.host_id)?;
        validate_digest("host_key_binding_hash", &self.host_key_binding_hash)?;
        validate_hia_id("hia_id", &self.hia_id)?;
        validate_ed25519_did_key("person_authority", &self.person_authority)?;
        validate_current_pcs_epoch(self.pcs_epoch)?;
        validate_digest("pcs_state_digest", &self.pcs_state_digest)?;
        validate_nonce64("acceptance_nonce", &self.acceptance_nonce)?;
        if self.issued_at == 0 {
            return Err(invalid("issued_at", "must be non-zero"));
        }
        if self.expires_at <= self.issued_at {
            return Err(invalid("expires_at", "must be greater than issued_at"));
        }
        if self.expires_at - self.issued_at > PROVIDER_CREDENTIAL_ACCEPTANCE_MAX_TTL_SECS {
            return Err(invalid(
                "expires_at",
                "acceptance lifetime must be at most 300 seconds",
            ));
        }
        validate_signature_hex("signature", &self.signature)?;
        if self.person_authority == self.host_id {
            return Err(invalid("person_authority", "must differ from host_id"));
        }
        Ok(())
    }

    /// Exact bytes signed by the Person authority over the unsigned acceptance object.
    ///
    /// The signature field is ignored (it must still be present on the wire object), so this
    /// also serves as the canonical object input for the closed `credential_acceptance` Person
    /// Signer action.
    pub fn signing_input(&self) -> Result<Vec<u8>, ServiceV2Error> {
        let mut copy = self.clone();
        copy.signature = "00".repeat(64);
        copy.validate_fields()?;
        unsigned_signing_input(
            PROVIDER_CREDENTIAL_ACCEPTANCE_SIGNING_DOMAIN,
            &copy,
            "signature",
        )
    }

    /// Validate fields and the Person authority signature.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        self.validate_fields()?;
        self.verify_signature()
    }

    /// Verify the embedded Person authority signature.
    pub fn verify_signature(&self) -> Result<(), ServiceV2Error> {
        self.validate_fields()?;
        verify_signed_object_by_did(
            PROVIDER_CREDENTIAL_ACCEPTANCE_SIGNING_DOMAIN,
            self,
            &self.person_authority,
            "signature",
            &self.signature,
            "provider_credential_acceptance",
        )
    }

    /// Sign the acceptance as the current Person authority and return the signed object.
    pub fn sign(mut self, person_authority_seed: &[u8; 32]) -> Result<Self, ServiceV2Error> {
        self.validate_fields_without_signature()?;
        ensure_seed_matches(
            "person_authority_seed",
            &self.person_authority,
            person_authority_seed,
        )?;
        self.signature = sign_object(
            PROVIDER_CREDENTIAL_ACCEPTANCE_SIGNING_DOMAIN,
            &unsigned_for_signature(&self, "signature")?,
            person_authority_seed,
        )?;
        self.validate()?;
        Ok(self)
    }

    fn validate_fields_without_signature(&self) -> Result<(), ServiceV2Error> {
        let mut copy = self.clone();
        copy.signature = "00".repeat(64);
        copy.validate_fields()
    }

    /// Ledger identity digest of the complete signed acceptance (`03` §4.4).
    pub fn acceptance_hash(&self) -> Result<String, ServiceV2Error> {
        self.validate_fields()?;
        Ok(content_digest(
            PROVIDER_CREDENTIAL_ACCEPTANCE_DIGEST_DOMAIN,
            self,
        )?)
    }

    /// Check the acceptance's signing-time window and first-acceptance skew.
    pub fn validate_at(&self, now: u64) -> Result<(), ServiceV2Error> {
        self.validate()?;
        if self.issued_at > now.saturating_add(SERVICE_V2_FUTURE_CLOCK_SKEW_SECS) {
            return Err(invalid(
                "issued_at",
                "is more than 60 seconds ahead of the verifier clock",
            ));
        }
        if now >= self.expires_at {
            return Err(invalid("expires_at", "acceptance has expired"));
        }
        Ok(())
    }

    /// Cross-check the acceptance references against the exact signed credential and receipt.
    ///
    /// This validates hashes, the planned deterministic VC id, receipt fields and Profile claims;
    /// Provider record/key currentness and the Person/Host freshness bundle remain caller checks.
    pub fn validate_against_credential(
        &self,
        credential: &PersonIdentityCredential,
        receipt: &IssuanceReceipt,
    ) -> Result<(), ServiceV2Error> {
        self.validate_fields()?;
        let vc = credential.credential();
        let Some(proof) = vc.proof.as_ref() else {
            return Err(invalid(
                "credential.proof",
                "is required for a Provider credential acceptance",
            ));
        };
        if self.provider_service_id != vc.issuer {
            return Err(invalid(
                "provider_service_id",
                "must equal the exact credential issuer",
            ));
        }
        if self.verification_method != proof.verification_method {
            return Err(invalid(
                "verification_method",
                "must equal the credential proof verificationMethod",
            ));
        }
        validate_provider_credential_delivery(
            credential,
            receipt,
            Some(&self.credential_issuance_id),
        )?;
        let claims = credential.claims();
        if self.credential_profile != PERSON_IDENTITY_CREDENTIAL_PROFILE
            || self.credential_issuer != credential.credential().issuer
            || self.credential_vc_hash != prefixed_vc_hash(credential.credential())?
            || self.credential_anchor_id != credential.anchor_id()
            || self.person_id != claims.person_id.as_str()
            || self.host_id != claims.host_id
            || self.person_authority != claims.person_authority
            || self.issuance_receipt_digest != issuance_receipt_digest(receipt)?
        {
            return Err(invalid(
                "acceptance",
                "acceptance references do not equal the exact credential and receipt",
            ));
        }
        Ok(())
    }
}

/// Fixed success status of a credential-acceptance confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CredentialAcceptanceConfirmationStatus {
    /// The acceptance is stored.
    Accepted,
}

/// Closed success body of the Provider-ops credential-acceptance route (`03` §4.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialAcceptanceConfirmation {
    /// Exactly `accepted`.
    pub status: CredentialAcceptanceConfirmationStatus,
    /// Credential issuance identity.
    pub credential_issuance_id: String,
    /// Acceptance ledger identity.
    pub acceptance_hash: String,
    /// Prefixed credential VC hash.
    pub credential_vc_hash: String,
    /// Exact credential anchor id.
    pub credential_anchor_id: String,
}

impl CredentialAcceptanceConfirmation {
    /// Validate all five closed field shapes.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        if self.status != CredentialAcceptanceConfirmationStatus::Accepted {
            return Err(invalid("status", "must be accepted"));
        }
        validate_digest("credential_issuance_id", &self.credential_issuance_id)?;
        validate_digest("acceptance_hash", &self.acceptance_hash)?;
        validate_digest("credential_vc_hash", &self.credential_vc_hash)?;
        validate_text_value("credential_anchor_id", &self.credential_anchor_id, 512)
    }
}

/// Canonical Host proof payload/body of a Provider credential reissue request.
///
/// This is not a separately transmitted profile object: it is exactly the object covered by the
/// request's `host_execution_proof.payload_hash` (`03` §4.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderCredentialReissueRequestBody {
    /// Provider id.
    pub provider_id: String,
    /// PersonID.
    pub person_id: String,
    /// Current HostID.
    pub host_id: String,
    /// Current HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// Current HIA ID.
    pub hia_id: String,
    /// Current Person authority A.
    pub person_authority: String,
    /// Reissue reason.
    pub reason: ProviderCredentialReissueReason,
    /// Optional supplied predecessor reference; Provider-ops resolves the latest when omitted.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub previous_credential: Option<IssuedVcReference>,
}

impl ProviderCredentialReissueRequestBody {
    /// Validate all body field shapes and the previous-credential reference.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        validate_provider_id("provider_id", &self.provider_id)?;
        validate_person_id("person_id", &self.person_id)?;
        validate_ed25519_did_key("host_id", &self.host_id)?;
        validate_digest("host_key_binding_hash", &self.host_key_binding_hash)?;
        validate_hia_id("hia_id", &self.hia_id)?;
        validate_ed25519_did_key("person_authority", &self.person_authority)?;
        if self.person_authority == self.host_id {
            return Err(invalid("person_authority", "must differ from host_id"));
        }
        if let Some(previous) = &self.previous_credential {
            previous.validate("previous_credential.vc_hash")?;
        }
        Ok(())
    }

    /// Exact canonical bytes covered by the Host execution proof.
    pub fn host_proof_payload(&self) -> Result<Vec<u8>, ServiceV2Error> {
        self.validate()?;
        canonical_object_bytes(self)
    }

    /// Exact `blake2b:` payload hash of the canonical Host proof payload.
    pub fn host_proof_payload_hash(&self) -> Result<String, ServiceV2Error> {
        Ok(crate::host::proof::payload_hash(
            &self.host_proof_payload()?,
        ))
    }

    /// Sign this body as a Host capability with the current HostKeyBinding and return the closed
    /// reissue request.
    pub fn sign_host_proof(
        self,
        host_key_binding: HostKeyBinding,
        host_key_seed: &[u8; 32],
        issued_at: u64,
        nonce: impl Into<String>,
    ) -> Result<ProviderCredentialReissueRequest, ServiceV2Error> {
        self.validate()?;
        verify_host_key_binding(
            &host_key_binding,
            &self.host_id,
            &self.host_key_binding_hash,
            false,
            "ProviderCredentialReissueRequest",
        )?;
        let payload = canonical_object_bytes(&self)?;
        let host_execution_proof = sign_host_proof_for_payload(
            PROVIDER_CREDENTIAL_REISSUE_REQUEST_PROOF_PURPOSE,
            &payload,
            &host_key_binding,
            host_key_seed,
            issued_at,
            nonce.into(),
        )?;
        Ok(ProviderCredentialReissueRequest {
            provider_id: self.provider_id,
            person_id: self.person_id,
            host_id: self.host_id,
            host_key_binding_hash: self.host_key_binding_hash,
            hia_id: self.hia_id,
            person_authority: self.person_authority,
            reason: self.reason,
            previous_credential: self.previous_credential,
            host_key_binding,
            host_execution_proof,
        })
    }
}

/// Host-authenticated Provider credential reissue request (`03` §4.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderCredentialReissueRequest {
    /// Provider id.
    pub provider_id: String,
    /// PersonID.
    pub person_id: String,
    /// Current HostID.
    pub host_id: String,
    /// Current HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// Current HIA ID.
    pub hia_id: String,
    /// Current Person authority A.
    pub person_authority: String,
    /// Reissue reason.
    pub reason: ProviderCredentialReissueReason,
    /// Optional supplied predecessor reference.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub previous_credential: Option<IssuedVcReference>,
    /// Exact current HostKeyBinding.
    pub host_key_binding: HostKeyBinding,
    /// HostKey proof purpose `aimail.provider-credential-reissue.request/v1`.
    pub host_execution_proof: HostExecutionProof,
}

impl ProviderCredentialReissueRequest {
    /// Extract the canonical proof payload/body.
    pub fn body(&self) -> ProviderCredentialReissueRequestBody {
        ProviderCredentialReissueRequestBody {
            provider_id: self.provider_id.clone(),
            person_id: self.person_id.clone(),
            host_id: self.host_id.clone(),
            host_key_binding_hash: self.host_key_binding_hash.clone(),
            hia_id: self.hia_id.clone(),
            person_authority: self.person_authority.clone(),
            reason: self.reason,
            previous_credential: self.previous_credential.clone(),
        }
    }

    /// Exact canonical bytes covered by the Host proof.
    pub fn host_proof_payload(&self) -> Result<Vec<u8>, ServiceV2Error> {
        self.body().host_proof_payload()
    }

    /// Validate fields, HostKeyBinding and the Host execution proof.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        let body = self.body();
        body.validate()?;
        verify_host_key_binding(
            &self.host_key_binding,
            &self.host_id,
            &self.host_key_binding_hash,
            false,
            "ProviderCredentialReissueRequest",
        )?;
        verify_host_proof_binding(
            PROVIDER_CREDENTIAL_REISSUE_REQUEST_PROOF_PURPOSE,
            &body.host_proof_payload()?,
            &self.host_execution_proof,
            &self.host_key_binding,
            &self.host_id,
            &self.host_key_binding_hash,
            "provider_credential_reissue_host_proof",
        )
    }

    /// Check the Host proof's first-processing future clock skew.
    pub fn validate_at(&self, now: u64) -> Result<(), ServiceV2Error> {
        self.validate()?;
        if self.host_execution_proof.issued_at
            > now.saturating_add(SERVICE_V2_FUTURE_CLOCK_SKEW_SECS)
        {
            return Err(invalid(
                "host_execution_proof.issued_at",
                "is more than 60 seconds ahead of the verifier clock",
            ));
        }
        Ok(())
    }
}

/// Credential delivery status of a Provider credential reissue success body.
///
/// This success enum is closed to `pending`, `credential_ready` and `accepted`. A terminal failed
/// reissue job never returns a `200`/`202` success body and is never represented here; the route
/// returns exactly `409 provider_credential_failed` using [`ProviderOpsErrorEnvelope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderCredentialReissueStatus {
    /// Issuance job exists and is not yet complete.
    Pending,
    /// Exact credential and receipt are available.
    CredentialReady,
    /// Person acceptance is stored.
    Accepted,
}

/// Closed success body of the Provider-ops credential-reissue route (`03` §4.5).
///
/// Terminally failed jobs are not a success-body status: they return the standard
/// `409 provider_credential_failed` error envelope with no credential, receipt, readiness or
/// currentness fields and no `200`/`202` path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderCredentialReissueResponse {
    /// Provider credential issuance identity.
    pub credential_issuance_id: String,
    /// Provider id.
    pub provider_id: String,
    /// Aggregate credential status.
    pub credential_status: ProviderCredentialReissueStatus,
    /// Resolved predecessor, omitted for recovery_initial.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub previous_credential: Option<IssuedVcReference>,
    /// Exact signed credential for credential_ready/accepted.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential: Option<PersonIdentityCredential>,
    /// Exact existing issuance receipt paired with the credential.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub issuance_receipt: Option<IssuanceReceipt>,
}

impl ProviderCredentialReissueResponse {
    /// Validate fields, optional delivery rules and credential/receipt/hash consistency.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        validate_digest("credential_issuance_id", &self.credential_issuance_id)?;
        validate_provider_id("provider_id", &self.provider_id)?;
        if let Some(previous) = &self.previous_credential {
            previous.validate("previous_credential.vc_hash")?;
        }
        if self.credential.is_some() != self.issuance_receipt.is_some() {
            return Err(invalid(
                "credential",
                "credential and issuance_receipt must be present together",
            ));
        }
        match self.credential_status {
            ProviderCredentialReissueStatus::Pending => {
                if self.credential.is_some() {
                    return Err(invalid(
                        "credential",
                        "must be absent while credential_status is pending",
                    ));
                }
            }
            ProviderCredentialReissueStatus::CredentialReady
            | ProviderCredentialReissueStatus::Accepted => {
                if self.credential.is_none() {
                    return Err(invalid(
                        "credential",
                        "is required for credential_ready or accepted status",
                    ));
                }
            }
        }
        if let (Some(credential), Some(receipt)) = (&self.credential, &self.issuance_receipt) {
            validate_provider_credential_delivery(
                credential,
                receipt,
                Some(&self.credential_issuance_id),
            )?;
            if let Some(previous) = &self.previous_credential {
                let Some(predecessor) = &receipt.predecessor else {
                    return Err(invalid(
                        "previous_credential",
                        "a renewal receipt must carry the exact predecessor",
                    ));
                };
                if predecessor.issuer != previous.issuer
                    || predecessor.anchor_id != previous.anchor_id
                    || format!("blake2b:{}", predecessor.vc_hash) != previous.vc_hash
                {
                    return Err(invalid(
                        "previous_credential",
                        "does not equal the renewal receipt predecessor",
                    ));
                }
            } else if receipt.issuance_reason != IssuanceReason::Fresh
                || receipt.predecessor.is_some()
            {
                return Err(invalid(
                    "previous_credential",
                    "is absent only for a Fresh recovery_initial issuance",
                ));
            }
        }
        Ok(())
    }
}

fn unsigned_for_signature<T: Serialize>(
    value: &T,
    signature_field: &'static str,
) -> Result<Value, ServiceV2Error> {
    without_signature(value, signature_field)
}

/// Validate an existing Provider credential and `IssuanceReceipt` delivery pair for v2 flows.
fn validate_provider_credential_delivery(
    credential: &PersonIdentityCredential,
    receipt: &IssuanceReceipt,
    credential_issuance_id: Option<&str>,
) -> Result<(), ServiceV2Error> {
    let vc = credential.credential();
    let claims = credential.claims();
    if vc.proof.is_none() {
        return Err(invalid(
            "credential.proof",
            "is required for a Provider credential delivery",
        ));
    }
    if receipt.profile != PERSON_IDENTITY_CREDENTIAL_PROFILE {
        return Err(invalid(
            "issuance_receipt.profile",
            "must equal credential.person-identity/v1",
        ));
    }
    match receipt.issuance_reason {
        IssuanceReason::Fresh => {
            if receipt.predecessor.is_some() || receipt.authorization_digest.is_some() {
                return Err(invalid(
                    "issuance_receipt",
                    "a fresh receipt must carry null predecessor and authorization_digest",
                ));
            }
        }
        IssuanceReason::Renewal => {
            let Some(predecessor) = receipt.predecessor.as_ref() else {
                return Err(invalid(
                    "issuance_receipt.predecessor",
                    "a renewal receipt requires the exact predecessor reference",
                ));
            };
            predecessor
                .validate()
                .map_err(|error| invalid("issuance_receipt.predecessor", error.to_string()))?;
            let Some(authorization_digest) = receipt.authorization_digest.as_deref() else {
                return Err(invalid(
                    "issuance_receipt.authorization_digest",
                    "a renewal receipt requires the authorization/evidence digest",
                ));
            };
            validate_digest(
                "issuance_receipt.authorization_digest",
                authorization_digest,
            )?;
        }
        IssuanceReason::Ordinary => {
            return Err(invalid(
                "issuance_receipt.issuance_reason",
                "legacy ordinary issuance is not accepted for v2 Provider credentials",
            ));
        }
    }
    if claims.recovery_authority.is_none() {
        return Err(invalid(
            "credential.credentialSubject.recovery_authority",
            "is required for the v2 Provider credential flow",
        ));
    }
    if claims.recovery_transition_digest.is_some() {
        return Err(invalid(
            "credential.credentialSubject.recovery_transition_digest",
            "must be absent for v2 Provider credentials",
        ));
    }
    if vc.expiration_date.is_none() {
        return Err(invalid(
            "credential.expirationDate",
            "is required for the v2 Provider credential flow",
        ));
    }
    if receipt.new_credential.issuer != vc.issuer {
        return Err(invalid(
            "issuance_receipt.new_credential.issuer",
            "must equal the credential issuer",
        ));
    }
    if receipt.new_credential.credential_type != PERSON_IDENTITY_CREDENTIAL_TYPE {
        return Err(invalid(
            "issuance_receipt.new_credential.credential_type",
            "must equal PersonIdentityCredential",
        ));
    }
    let unprefixed =
        crate::vc_hash(vc).map_err(|error| ServiceV2Error::InvalidCredential(error.to_string()))?;
    if receipt.new_credential.vc_hash != unprefixed {
        return Err(invalid(
            "issuance_receipt.new_credential.vc_hash",
            "must equal the exact credential vc_hash",
        ));
    }
    let Some(anchor) = &receipt.new_anchor else {
        return Err(invalid(
            "issuance_receipt.new_anchor",
            "is required for an anchored v2 credential",
        ));
    };
    if credential.anchor_id() != anchor.anchor_id {
        return Err(invalid(
            "credential.anchor_id",
            "must equal the receipt new_anchor.anchor_id",
        ));
    }
    let payload_hash = credential
        .anchor_payload_hash()
        .map_err(|error| ServiceV2Error::InvalidCredential(error.to_string()))?;
    if anchor.payload_hash.as_deref() != Some(payload_hash.as_str()) {
        return Err(invalid(
            "issuance_receipt.new_anchor.payload_hash",
            "must equal the credential anchor payload hash",
        ));
    }
    let expiration = vc.expiration_date.as_deref().unwrap_or_default();
    let valid_until = crate::issuance_policy::requested_valid_until_from_rfc3339(expiration)
        .map_err(|error| ServiceV2Error::InvalidCredential(error.to_string()))?;
    if receipt.effective_valid_until != Some(valid_until) {
        return Err(invalid(
            "issuance_receipt.effective_valid_until",
            "must equal the credential expiration",
        ));
    }
    if let Some(issuance_id) = credential_issuance_id {
        validate_digest("credential_issuance_id", issuance_id)?;
        let expected_id = provider_credential_vc_id(issuance_id)?;
        if vc.id != expected_id {
            return Err(invalid(
                "credential.id",
                "must equal urn:aimail:provider-credential:<credential_issuance_id hex>",
            ));
        }
    }
    Ok(())
}

/// Enrollment activation credential delivery is always a first Fresh issuance: no renewal,
/// predecessor or authorization digest is accepted (`03` §4.2).
fn validate_enrollment_credential_delivery(
    credential: &PersonIdentityCredential,
    receipt: &IssuanceReceipt,
    credential_issuance_id: Option<&str>,
) -> Result<(), ServiceV2Error> {
    validate_provider_credential_delivery(credential, receipt, credential_issuance_id)?;
    if receipt.issuance_reason != IssuanceReason::Fresh
        || receipt.predecessor.is_some()
        || receipt.authorization_digest.is_some()
    {
        return Err(invalid(
            "issuance_receipt.issuance_reason",
            "enrollment activation delivery requires Fresh issuance with no predecessor and null authorization_digest",
        ));
    }
    Ok(())
}

fn validate_request_address_fields(
    scope: PersonRelationshipScope,
    address: Option<&str>,
    address_evidence_nonce: Option<&str>,
    challenge: &str,
) -> Result<(), ServiceV2Error> {
    match scope {
        PersonRelationshipScope::Person => {
            if address.is_some() || address_evidence_nonce.is_some() {
                return Err(invalid(
                    "address",
                    "address and address_evidence_nonce must be absent for person scope",
                ));
            }
        }
        PersonRelationshipScope::Address => {
            let Some(address) = address else {
                return Err(invalid("address", "is required for address scope"));
            };
            let Some(nonce) = address_evidence_nonce else {
                return Err(invalid(
                    "address_evidence_nonce",
                    "is required for address scope",
                ));
            };
            validate_canonical_address("address", address)?;
            validate_nonce64("address_evidence_nonce", nonce)?;
            if nonce == challenge {
                return Err(invalid(
                    "address_evidence_nonce",
                    "must differ from the request challenge",
                ));
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_address_reference_fields(
    scope: PersonRelationshipScope,
    address: Option<&str>,
    address_evidence_nonce: Option<&str>,
    address_host_binding_hash: Option<&str>,
    email_binding_anchor_id: Option<&str>,
    email_binding_vc_hash: Option<&str>,
    gateway_service_id: Option<&str>,
    gateway_address_evidence_hash: Option<&str>,
) -> Result<(), ServiceV2Error> {
    match scope {
        PersonRelationshipScope::Person => {
            if address.is_some()
                || address_evidence_nonce.is_some()
                || address_host_binding_hash.is_some()
                || email_binding_anchor_id.is_some()
                || email_binding_vc_hash.is_some()
                || gateway_service_id.is_some()
                || gateway_address_evidence_hash.is_some()
            {
                return Err(invalid(
                    "address",
                    "all address-scope members must be absent for person scope",
                ));
            }
        }
        PersonRelationshipScope::Address => {
            let Some(address) = address else {
                return Err(invalid("address", "is required for address scope"));
            };
            let Some(nonce) = address_evidence_nonce else {
                return Err(invalid(
                    "address_evidence_nonce",
                    "is required for address scope",
                ));
            };
            let Some(address_host_binding_hash) = address_host_binding_hash else {
                return Err(invalid(
                    "address_host_binding_hash",
                    "is required for address scope",
                ));
            };
            let Some(anchor_id) = email_binding_anchor_id else {
                return Err(invalid(
                    "email_binding_anchor_id",
                    "is required for address scope",
                ));
            };
            let Some(email_binding_vc_hash) = email_binding_vc_hash else {
                return Err(invalid(
                    "email_binding_vc_hash",
                    "is required for address scope",
                ));
            };
            let Some(gateway_service_id) = gateway_service_id else {
                return Err(invalid(
                    "gateway_service_id",
                    "is required for address scope",
                ));
            };
            let Some(gateway_address_evidence_hash) = gateway_address_evidence_hash else {
                return Err(invalid(
                    "gateway_address_evidence_hash",
                    "is required for address scope",
                ));
            };
            validate_canonical_address("address", address)?;
            validate_nonce64("address_evidence_nonce", nonce)?;
            validate_digest("address_host_binding_hash", address_host_binding_hash)?;
            validate_text_value("email_binding_anchor_id", anchor_id, 512)?;
            validate_digest("email_binding_vc_hash", email_binding_vc_hash)?;
            validate_did("gateway_service_id", gateway_service_id)?;
            validate_digest(
                "gateway_address_evidence_hash",
                gateway_address_evidence_hash,
            )?;
        }
    }
    Ok(())
}

/// Exact signed ServiceConfirmation request v2 (`03` §6.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfirmationRequest {
    /// Exactly [`SERVICE_CONFIRMATION_REQUEST_PROFILE`].
    pub profile: String,
    /// ServiceID DID.
    pub service_id: String,
    /// Service-generated 64-lowercase-hex request id.
    pub request_id: String,
    /// Service-generated 64-lowercase-hex challenge.
    pub challenge: String,
    /// Confirmation scope.
    pub scope: PersonRelationshipScope,
    /// Non-empty control-free relation text, at most 512 bytes.
    pub relation: String,
    /// Duplicate-free lexicographically sorted requested claim labels.
    pub requested_claims: Vec<String>,
    /// Duplicate-free lexicographically sorted accepted Provider ids; empty means no extra
    /// Provider-id restriction.
    pub accepted_provider_ids: Vec<String>,
    /// Minimum existing PersonAssurance label.
    pub minimum_assurance: PersonAssurance,
    /// Exact current ServiceHostBinding HostRef.
    pub service_host: HostRef,
    /// Exact active existing `ServiceRole::Issuer` verification method.
    pub verification_method: String,
    /// Relationship validity in seconds, `1..=7_776_000`.
    pub relationship_validity_secs: u64,
    /// Service signing time.
    pub issued_at: u64,
    /// Request expiry, at most 300 seconds after `issued_at`.
    pub expires_at: u64,
    /// Canonical external address (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub address: Option<String>,
    /// Provider-ops-allocated address-evidence nonce (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub address_evidence_nonce: Option<String>,
    /// Service issuer signature over the object without `signature`, 128 lowercase hex.
    pub signature: String,
}

impl ServiceConfirmationRequest {
    fn validate_fields(&self) -> Result<(), ServiceV2Error> {
        validate_profile(
            "profile",
            &self.profile,
            SERVICE_CONFIRMATION_REQUEST_PROFILE,
        )?;
        validate_did("service_id", &self.service_id)?;
        validate_nonce64("request_id", &self.request_id)?;
        validate_nonce64("challenge", &self.challenge)?;
        validate_text_value("relation", &self.relation, 512)?;
        validate_claim_set("requested_claims", &self.requested_claims)?;
        validate_provider_id_set("accepted_provider_ids", &self.accepted_provider_ids)?;
        validate_assurance("minimum_assurance", &self.minimum_assurance)?;
        self.service_host
            .validate()
            .map_err(|error| invalid("service_host", error.to_string()))?;
        validate_verification_method("verification_method", &self.verification_method)?;
        validate_relationship_validity(self.relationship_validity_secs)?;
        if self.issued_at == 0 {
            return Err(invalid("issued_at", "must be non-zero"));
        }
        if self.expires_at <= self.issued_at {
            return Err(invalid("expires_at", "must be greater than issued_at"));
        }
        if self.expires_at - self.issued_at > SERVICE_CONFIRMATION_REQUEST_MAX_TTL_SECS {
            return Err(invalid(
                "expires_at",
                "request lifetime must be at most 300 seconds",
            ));
        }
        validate_request_address_fields(
            self.scope,
            self.address.as_deref(),
            self.address_evidence_nonce.as_deref(),
            &self.challenge,
        )?;
        if let Some(nonce) = &self.address_evidence_nonce {
            if nonce == &self.request_id {
                return Err(invalid(
                    "address_evidence_nonce",
                    "must differ from the request id",
                ));
            }
        }
        validate_signature_hex("signature", &self.signature)
    }

    /// Validate all field shapes, exact profile, sets, scope/address members and TTL bounds.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        self.validate_fields()
    }

    /// Exact bytes signed by the active Service issuer role over the unsigned request.
    pub fn signing_input(&self) -> Result<Vec<u8>, ServiceV2Error> {
        let mut copy = self.clone();
        copy.signature = "00".repeat(64);
        copy.validate_fields()?;
        unsigned_signing_input(
            SERVICE_CONFIRMATION_REQUEST_SIGNING_DOMAIN,
            &copy,
            "signature",
        )
    }

    /// Sign the request with a Service issuer seed and return the signed request.
    pub fn sign(mut self, service_issuer_seed: &[u8; 32]) -> Result<Self, ServiceV2Error> {
        let mut copy = self.clone();
        copy.signature = "00".repeat(64);
        copy.validate_fields()?;
        let unsigned = without_signature(&copy, "signature")?;
        self.signature = sign_object(
            SERVICE_CONFIRMATION_REQUEST_SIGNING_DOMAIN,
            &unsigned,
            service_issuer_seed,
        )?;
        self.validate()?;
        Ok(self)
    }

    /// Verify the Service issuer signature against a resolved issuer public key.
    pub fn verify_signature(
        &self,
        service_issuer_public_key: &[u8; 32],
    ) -> Result<(), ServiceV2Error> {
        self.validate_fields()?;
        let unsigned = without_signature(self, "signature")?;
        verify_object_signature_by_key(
            SERVICE_CONFIRMATION_REQUEST_SIGNING_DOMAIN,
            &unsigned,
            service_issuer_public_key,
            &self.signature,
            "service_confirmation_request",
        )
    }

    /// Request TTL and first-processing freshness against the verifier clock.
    pub fn validate_at(&self, now: u64) -> Result<(), ServiceV2Error> {
        self.validate()?;
        if self.issued_at > now.saturating_add(SERVICE_V2_FUTURE_CLOCK_SKEW_SECS) {
            return Err(invalid(
                "issued_at",
                "is more than 60 seconds ahead of the verifier clock",
            ));
        }
        if now >= self.expires_at {
            return Err(invalid("expires_at", "request has expired"));
        }
        Ok(())
    }

    /// Digest of the complete signed request (`03` §6.1).
    pub fn request_hash(&self) -> Result<String, ServiceV2Error> {
        self.validate_fields()?;
        Ok(content_digest(
            SERVICE_CONFIRMATION_REQUEST_DIGEST_DOMAIN,
            self,
        )?)
    }

    /// QR v2 locator/commitment for this exact signed request.
    pub fn qr(&self) -> Result<ServiceConfirmationQr, ServiceV2Error> {
        Ok(ServiceConfirmationQr {
            profile: SERVICE_CONFIRMATION_QR_PROFILE.to_string(),
            service_id: self.service_id.clone(),
            request_id: self.request_id.clone(),
            challenge: self.challenge.clone(),
            request_hash: self.request_hash()?,
        })
    }
}

/// ServiceConfirmation QR v2 (`03` §6.2): a locator/commitment, not an authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfirmationQr {
    /// Exactly [`SERVICE_CONFIRMATION_QR_PROFILE`].
    pub profile: String,
    /// ServiceID DID.
    pub service_id: String,
    /// Request id.
    pub request_id: String,
    /// Request challenge.
    pub challenge: String,
    /// Prefixed digest of the exact signed request.
    pub request_hash: String,
}

impl ServiceConfirmationQr {
    /// Build the QR for an exact signed request.
    pub fn from_request(request: &ServiceConfirmationRequest) -> Result<Self, ServiceV2Error> {
        request.qr()
    }

    /// Validate the exact v2 profile and all fields.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        validate_profile("profile", &self.profile, SERVICE_CONFIRMATION_QR_PROFILE)?;
        validate_did("service_id", &self.service_id)?;
        validate_nonce64("request_id", &self.request_id)?;
        validate_nonce64("challenge", &self.challenge)?;
        validate_digest("request_hash", &self.request_hash)
    }

    /// Require this QR to locator/commit exactly the supplied signed request.
    pub fn verify_matches_request(
        &self,
        request: &ServiceConfirmationRequest,
    ) -> Result<(), ServiceV2Error> {
        self.validate()?;
        request.validate()?;
        let actual_hash = request.request_hash()?;
        if self.service_id != request.service_id
            || self.request_id != request.request_id
            || self.challenge != request.challenge
            || self.request_hash != actual_hash
        {
            return Err(invalid(
                "qr",
                "does not match the exact signed ServiceConfirmation request",
            ));
        }
        Ok(())
    }
}

/// Closed `{request, qr}` response of the Service request storage/retrieval routes (`03` §6.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfirmationInvitation {
    /// Exact signed ServiceConfirmation request v2.
    pub request: ServiceConfirmationRequest,
    /// QR v2 for the exact request.
    pub qr: ServiceConfirmationQr,
}

impl ServiceConfirmationInvitation {
    /// Validate the QR-to-request commitment and signed request shape.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        self.request.validate()?;
        self.qr.verify_matches_request(&self.request)
    }
}

/// Host confirmation statement, the exact payload of the Host execution proof (`03` §7.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfirmationHostStatement {
    /// ServiceID DID.
    pub service_id: String,
    /// Request id.
    pub request_id: String,
    /// Request challenge.
    pub challenge: String,
    /// Exact signed request hash.
    pub request_hash: String,
    /// Confirmation scope.
    pub scope: PersonRelationshipScope,
    /// Relation text.
    pub relation: String,
    /// PersonID.
    pub person_id: String,
    /// Exact Person HostRef.
    pub host_ref: HostRef,
    /// Current HIA ID.
    pub hia_id: String,
    /// Current Person authority A.
    pub person_authority: String,
    /// Valid nonzero current PCS epoch (signing-time evidence).
    pub pcs_epoch: u64,
    /// Signing-time PCS state digest.
    pub pcs_state_digest: String,
    /// Provider id.
    pub provider_id: String,
    /// Exact Provider credential profile.
    pub provider_credential_profile: String,
    /// Exact Provider credential issuer.
    pub provider_credential_issuer: String,
    /// Prefixed Provider credential VC hash.
    pub provider_credential_vc_hash: String,
    /// Provider credential anchor id.
    pub provider_credential_anchor_id: String,
    /// PersonHostBinding claims hash.
    pub person_host_binding_hash: String,
    /// Full PersonHostBinding content digest.
    pub person_host_binding_digest: String,
    /// Host signing time.
    pub confirmed_at: u64,
    /// Relationship expiry, `confirmed_at + relationship_validity_secs`.
    pub valid_until: u64,
    /// Canonical external address (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub address: Option<String>,
    /// Address-evidence nonce (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub address_evidence_nonce: Option<String>,
    /// AddressHostBinding claims hash (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub address_host_binding_hash: Option<String>,
    /// EmailBinding anchor id (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub email_binding_anchor_id: Option<String>,
    /// EmailBindingVC prefixed hash (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub email_binding_vc_hash: Option<String>,
    /// Gateway ServiceID (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub gateway_service_id: Option<String>,
    /// GatewayAddressEvidence digest (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub gateway_address_evidence_hash: Option<String>,
}

impl ServiceConfirmationHostStatement {
    fn validate_fields(&self) -> Result<(), ServiceV2Error> {
        validate_did("service_id", &self.service_id)?;
        validate_nonce64("request_id", &self.request_id)?;
        validate_nonce64("challenge", &self.challenge)?;
        validate_digest("request_hash", &self.request_hash)?;
        validate_text_value("relation", &self.relation, 512)?;
        validate_person_id("person_id", &self.person_id)?;
        self.host_ref
            .validate()
            .map_err(|error| invalid("host_ref", error.to_string()))?;
        validate_hia_id("hia_id", &self.hia_id)?;
        validate_ed25519_did_key("person_authority", &self.person_authority)?;
        validate_current_pcs_epoch(self.pcs_epoch)?;
        validate_digest("pcs_state_digest", &self.pcs_state_digest)?;
        validate_provider_id("provider_id", &self.provider_id)?;
        validate_profile(
            "provider_credential_profile",
            &self.provider_credential_profile,
            PERSON_IDENTITY_CREDENTIAL_PROFILE,
        )?;
        validate_did(
            "provider_credential_issuer",
            &self.provider_credential_issuer,
        )?;
        validate_digest(
            "provider_credential_vc_hash",
            &self.provider_credential_vc_hash,
        )?;
        validate_text_value(
            "provider_credential_anchor_id",
            &self.provider_credential_anchor_id,
            512,
        )?;
        validate_digest("person_host_binding_hash", &self.person_host_binding_hash)?;
        validate_digest(
            "person_host_binding_digest",
            &self.person_host_binding_digest,
        )?;
        if self.confirmed_at == 0 {
            return Err(invalid("confirmed_at", "must be non-zero"));
        }
        if self.valid_until <= self.confirmed_at {
            return Err(invalid("valid_until", "must be greater than confirmed_at"));
        }
        if self.valid_until - self.confirmed_at > SERVICE_RELATIONSHIP_MAX_VALIDITY_SECS {
            return Err(invalid(
                "valid_until",
                "relationship validity must be at most 7776000 seconds",
            ));
        }
        validate_address_reference_fields(
            self.scope,
            self.address.as_deref(),
            self.address_evidence_nonce.as_deref(),
            self.address_host_binding_hash.as_deref(),
            self.email_binding_anchor_id.as_deref(),
            self.email_binding_vc_hash.as_deref(),
            self.gateway_service_id.as_deref(),
            self.gateway_address_evidence_hash.as_deref(),
        )
    }

    /// Validate all field shapes, scope/address members and validity bounds.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        self.validate_fields()
    }

    /// Exact canonical statement bytes covered by the Host proof payload hash.
    pub fn payload_bytes(&self) -> Result<Vec<u8>, ServiceV2Error> {
        self.validate_fields()?;
        canonical_object_bytes(self)
    }

    /// Exact Host confirmation payload hash (`host_confirmation_hash`).
    pub fn payload_hash(&self) -> Result<String, ServiceV2Error> {
        Ok(crate::host::proof::payload_hash(&self.payload_bytes()?))
    }

    /// Build and sign the Host execution proof for this statement with the current
    /// HostKeyBinding and HostKey seed.
    ///
    /// `issued_at` is exactly `confirmed_at`; `nonce` must be 64 lowercase hex.
    pub fn sign_host_proof(
        &self,
        host_key_binding: &HostKeyBinding,
        host_key_seed: &[u8; 32],
        nonce: impl Into<String>,
    ) -> Result<HostExecutionProof, ServiceV2Error> {
        self.validate_fields()?;
        verify_host_key_binding(
            host_key_binding,
            &self.host_ref.host_id,
            &self.host_ref.host_key_binding_hash,
            false,
            "ServiceConfirmationHostStatement",
        )?;
        sign_host_proof_for_payload(
            SERVICE_CONFIRMATION_HOST_PROOF_PURPOSE,
            &self.payload_bytes()?,
            host_key_binding,
            host_key_seed,
            self.confirmed_at,
            nonce.into(),
        )
    }

    /// Require this statement to match the exact signed request it answers.
    pub fn validate_against_request(
        &self,
        request: &ServiceConfirmationRequest,
    ) -> Result<(), ServiceV2Error> {
        self.validate_fields()?;
        request.validate()?;
        if self.service_id != request.service_id
            || self.request_id != request.request_id
            || self.challenge != request.challenge
            || self.request_hash != request.request_hash()?
            || self.scope != request.scope
            || self.relation != request.relation
            || self.address != request.address
            || self.address_evidence_nonce != request.address_evidence_nonce
        {
            return Err(invalid(
                "host_statement",
                "does not match the exact signed ServiceConfirmation request",
            ));
        }
        if self.confirmed_at < request.issued_at || self.confirmed_at >= request.expires_at {
            return Err(invalid(
                "confirmed_at",
                "must be within the request issuance/expiry window",
            ));
        }
        let expected_valid_until = self
            .confirmed_at
            .checked_add(request.relationship_validity_secs)
            .ok_or_else(|| invalid("valid_until", "timestamp overflow"))?;
        if self.valid_until != expected_valid_until {
            return Err(invalid(
                "valid_until",
                "must equal confirmed_at + request.relationship_validity_secs",
            ));
        }
        Ok(())
    }
}

/// Exact signed Person consent proof v2 (`service_confirmation`, `03` §7.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfirmationPersonConsentProof {
    /// Exactly [`SERVICE_CONFIRMATION_PERSON_CONSENT_PROFILE`].
    pub profile: String,
    /// ServiceID DID.
    pub service_id: String,
    /// Request id.
    pub request_id: String,
    /// Request challenge.
    pub challenge: String,
    /// Exact signed request hash.
    pub request_hash: String,
    /// Confirmation scope.
    pub scope: PersonRelationshipScope,
    /// Relation text.
    pub relation: String,
    /// PersonID.
    pub person_id: String,
    /// Exact Person HostRef.
    pub host_ref: HostRef,
    /// Current HIA ID.
    pub hia_id: String,
    /// Current Person authority A.
    pub person_authority: String,
    /// Valid nonzero current PCS epoch (signing-time evidence).
    pub pcs_epoch: u64,
    /// Signing-time PCS state digest.
    pub pcs_state_digest: String,
    /// Provider id.
    pub provider_id: String,
    /// Exact Provider credential profile.
    pub provider_credential_profile: String,
    /// Exact Provider credential issuer.
    pub provider_credential_issuer: String,
    /// Prefixed Provider credential VC hash.
    pub provider_credential_vc_hash: String,
    /// Provider credential anchor id.
    pub provider_credential_anchor_id: String,
    /// PersonHostBinding claims hash.
    pub person_host_binding_hash: String,
    /// Full PersonHostBinding content digest.
    pub person_host_binding_digest: String,
    /// Exact Host execution proof payload hash.
    pub host_confirmation_hash: String,
    /// Host signing/confirmation time.
    pub confirmed_at: u64,
    /// Relationship expiry.
    pub valid_until: u64,
    /// Person-chosen 64-lowercase-hex consent nonce.
    pub consent_nonce: String,
    /// Consent signing time.
    pub issued_at: u64,
    /// Consent expiry, equal to the request expiry.
    pub expires_at: u64,
    /// Canonical external address (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub address: Option<String>,
    /// Address-evidence nonce (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub address_evidence_nonce: Option<String>,
    /// AddressHostBinding claims hash (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub address_host_binding_hash: Option<String>,
    /// EmailBinding anchor id (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub email_binding_anchor_id: Option<String>,
    /// EmailBindingVC prefixed hash (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub email_binding_vc_hash: Option<String>,
    /// Gateway ServiceID (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub gateway_service_id: Option<String>,
    /// GatewayAddressEvidence digest (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub gateway_address_evidence_hash: Option<String>,
    /// Person authority signature over the object without `signature`.
    pub signature: String,
}

impl ServiceConfirmationPersonConsentProof {
    fn validate_fields(&self) -> Result<(), ServiceV2Error> {
        validate_profile(
            "profile",
            &self.profile,
            SERVICE_CONFIRMATION_PERSON_CONSENT_PROFILE,
        )?;
        validate_did("service_id", &self.service_id)?;
        validate_nonce64("request_id", &self.request_id)?;
        validate_nonce64("challenge", &self.challenge)?;
        validate_digest("request_hash", &self.request_hash)?;
        validate_text_value("relation", &self.relation, 512)?;
        validate_person_id("person_id", &self.person_id)?;
        self.host_ref
            .validate()
            .map_err(|error| invalid("host_ref", error.to_string()))?;
        validate_hia_id("hia_id", &self.hia_id)?;
        validate_ed25519_did_key("person_authority", &self.person_authority)?;
        validate_current_pcs_epoch(self.pcs_epoch)?;
        validate_digest("pcs_state_digest", &self.pcs_state_digest)?;
        validate_provider_id("provider_id", &self.provider_id)?;
        validate_profile(
            "provider_credential_profile",
            &self.provider_credential_profile,
            PERSON_IDENTITY_CREDENTIAL_PROFILE,
        )?;
        validate_did(
            "provider_credential_issuer",
            &self.provider_credential_issuer,
        )?;
        validate_digest(
            "provider_credential_vc_hash",
            &self.provider_credential_vc_hash,
        )?;
        validate_text_value(
            "provider_credential_anchor_id",
            &self.provider_credential_anchor_id,
            512,
        )?;
        validate_digest("person_host_binding_hash", &self.person_host_binding_hash)?;
        validate_digest(
            "person_host_binding_digest",
            &self.person_host_binding_digest,
        )?;
        validate_digest("host_confirmation_hash", &self.host_confirmation_hash)?;
        if self.confirmed_at == 0 {
            return Err(invalid("confirmed_at", "must be non-zero"));
        }
        if self.valid_until <= self.confirmed_at {
            return Err(invalid("valid_until", "must be greater than confirmed_at"));
        }
        if self.valid_until - self.confirmed_at > SERVICE_RELATIONSHIP_MAX_VALIDITY_SECS {
            return Err(invalid(
                "valid_until",
                "relationship validity must be at most 7776000 seconds",
            ));
        }
        validate_nonce64("consent_nonce", &self.consent_nonce)?;
        if self.issued_at == 0 {
            return Err(invalid("issued_at", "must be non-zero"));
        }
        if self.expires_at <= self.issued_at {
            return Err(invalid("expires_at", "must be greater than issued_at"));
        }
        validate_address_reference_fields(
            self.scope,
            self.address.as_deref(),
            self.address_evidence_nonce.as_deref(),
            self.address_host_binding_hash.as_deref(),
            self.email_binding_anchor_id.as_deref(),
            self.email_binding_vc_hash.as_deref(),
            self.gateway_service_id.as_deref(),
            self.gateway_address_evidence_hash.as_deref(),
        )?;
        if self.consent_nonce == self.challenge
            || self
                .address_evidence_nonce
                .as_deref()
                .is_some_and(|nonce| nonce == self.consent_nonce)
        {
            return Err(invalid(
                "consent_nonce",
                "must differ from the request challenge and address-evidence nonce",
            ));
        }
        validate_signature_hex("signature", &self.signature)
    }

    /// Exact bytes signed by the current Person authority over the unsigned consent.
    ///
    /// The signature field is ignored (it must still be present on the wire object), so this
    /// also serves as the canonical object input for the closed `service_confirmation` Person
    /// Signer action.
    pub fn signing_input(&self) -> Result<Vec<u8>, ServiceV2Error> {
        let mut copy = self.clone();
        copy.signature = "00".repeat(64);
        copy.validate_fields()?;
        unsigned_signing_input(
            SERVICE_CONFIRMATION_PERSON_CONSENT_SIGNING_DOMAIN,
            &copy,
            "signature",
        )
    }

    /// Validate all fields and the embedded Person authority signature.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        self.validate_fields()?;
        self.verify_signature()
    }

    /// Verify the embedded current-Person-authority signature.
    pub fn verify_signature(&self) -> Result<(), ServiceV2Error> {
        self.validate_fields()?;
        verify_signed_object_by_did(
            SERVICE_CONFIRMATION_PERSON_CONSENT_SIGNING_DOMAIN,
            self,
            &self.person_authority,
            "signature",
            &self.signature,
            "service_confirmation_person_consent",
        )
    }

    /// Sign the consent as the current Person authority and return the signed object.
    pub fn sign(mut self, person_authority_seed: &[u8; 32]) -> Result<Self, ServiceV2Error> {
        let mut copy = self.clone();
        copy.signature = "00".repeat(64);
        copy.validate_fields()?;
        ensure_seed_matches(
            "person_authority_seed",
            &self.person_authority,
            person_authority_seed,
        )?;
        let unsigned = without_signature(&copy, "signature")?;
        self.signature = sign_object(
            SERVICE_CONFIRMATION_PERSON_CONSENT_SIGNING_DOMAIN,
            &unsigned,
            person_authority_seed,
        )?;
        self.validate()?;
        Ok(self)
    }

    /// Digest of the complete signed consent (`person_consent_hash`).
    pub fn consent_hash(&self) -> Result<String, ServiceV2Error> {
        self.validate_fields()?;
        Ok(content_digest(
            SERVICE_CONFIRMATION_PERSON_CONSENT_DIGEST_DOMAIN,
            self,
        )?)
    }

    fn matches_host_statement(
        &self,
        statement: &ServiceConfirmationHostStatement,
    ) -> Result<(), ServiceV2Error> {
        if self.service_id != statement.service_id
            || self.request_id != statement.request_id
            || self.challenge != statement.challenge
            || self.request_hash != statement.request_hash
            || self.scope != statement.scope
            || self.relation != statement.relation
            || self.person_id != statement.person_id
            || self.host_ref != statement.host_ref
            || self.hia_id != statement.hia_id
            || self.person_authority != statement.person_authority
            || self.pcs_epoch != statement.pcs_epoch
            || self.pcs_state_digest != statement.pcs_state_digest
            || self.provider_id != statement.provider_id
            || self.provider_credential_profile != statement.provider_credential_profile
            || self.provider_credential_issuer != statement.provider_credential_issuer
            || self.provider_credential_vc_hash != statement.provider_credential_vc_hash
            || self.provider_credential_anchor_id != statement.provider_credential_anchor_id
            || self.person_host_binding_hash != statement.person_host_binding_hash
            || self.person_host_binding_digest != statement.person_host_binding_digest
            || self.confirmed_at != statement.confirmed_at
            || self.valid_until != statement.valid_until
            || self.address != statement.address
            || self.address_evidence_nonce != statement.address_evidence_nonce
            || self.address_host_binding_hash != statement.address_host_binding_hash
            || self.email_binding_anchor_id != statement.email_binding_anchor_id
            || self.email_binding_vc_hash != statement.email_binding_vc_hash
            || self.gateway_service_id != statement.gateway_service_id
            || self.gateway_address_evidence_hash != statement.gateway_address_evidence_hash
        {
            return Err(invalid(
                "person_consent",
                "does not equal the Host confirmation statement",
            ));
        }
        if self.host_confirmation_hash != statement.payload_hash()? {
            return Err(invalid(
                "host_confirmation_hash",
                "must equal the Host confirmation statement payload hash",
            ));
        }
        Ok(())
    }

    /// Require the consent fields to equal the exact Host statement.
    pub fn validate_against_host_statement(
        &self,
        statement: &ServiceConfirmationHostStatement,
    ) -> Result<(), ServiceV2Error> {
        self.validate()?;
        statement.validate_fields()?;
        self.matches_host_statement(statement)
    }

    /// Require the consent fields to equal the statement and its exact Host proof payload hash,
    /// and require the Host proof nonce to differ from `consent_nonce`.
    pub fn validate_against_host_confirmation(
        &self,
        statement: &ServiceConfirmationHostStatement,
        host_proof: &HostExecutionProof,
    ) -> Result<(), ServiceV2Error> {
        self.validate()?;
        statement.validate_fields()?;
        self.matches_host_statement(statement)?;
        if host_proof.purpose != SERVICE_CONFIRMATION_HOST_PROOF_PURPOSE {
            return Err(invalid(
                "host_proof.purpose",
                "must equal aimail.host-confirmation/v2",
            ));
        }
        if host_proof.issued_at != statement.confirmed_at {
            return Err(invalid(
                "host_proof.issued_at",
                "must equal the Host confirmation time",
            ));
        }
        if host_proof.host_id != statement.host_ref.host_id
            || host_proof.host_key_binding_hash != statement.host_ref.host_key_binding_hash
        {
            return Err(invalid(
                "host_proof",
                "HostRef does not equal the Host confirmation statement host_ref",
            ));
        }
        if host_proof.payload_hash != statement.payload_hash()? {
            return Err(invalid(
                "host_proof.payload_hash",
                "must equal the Host confirmation statement payload hash",
            ));
        }
        host_proof
            .verify_payload(&statement.payload_bytes()?)
            .map_err(|_| ServiceV2Error::InvalidSignature("service_confirmation_host_proof"))?;
        if self.host_confirmation_hash != host_proof.payload_hash {
            return Err(invalid(
                "host_confirmation_hash",
                "must equal the Host execution proof payload_hash",
            ));
        }
        if host_proof.nonce == self.consent_nonce {
            return Err(invalid(
                "consent_nonce",
                "must differ from the Host proof nonce",
            ));
        }
        Ok(())
    }

    /// Require all request binding fields, consent times and expiry rules to match.
    pub fn validate_against_request(
        &self,
        request: &ServiceConfirmationRequest,
    ) -> Result<(), ServiceV2Error> {
        self.validate_fields()?;
        request.validate()?;
        if self.service_id != request.service_id
            || self.request_id != request.request_id
            || self.challenge != request.challenge
            || self.request_hash != request.request_hash()?
            || self.scope != request.scope
            || self.relation != request.relation
            || self.address != request.address
            || self.address_evidence_nonce != request.address_evidence_nonce
        {
            return Err(invalid(
                "person_consent",
                "request binding fields do not equal the exact signed request",
            ));
        }
        if self.expires_at != request.expires_at {
            return Err(invalid(
                "expires_at",
                "must equal the Service request expiry",
            ));
        }
        if self.confirmed_at < request.issued_at || self.confirmed_at >= request.expires_at {
            return Err(invalid(
                "confirmed_at",
                "must be within the request issuance/expiry window",
            ));
        }
        if self.issued_at
            < request
                .issued_at
                .saturating_sub(SERVICE_V2_FUTURE_CLOCK_SKEW_SECS)
            || self.issued_at >= request.expires_at
        {
            return Err(invalid(
                "issued_at",
                "must be within 60 seconds before request issuance and before request expiry",
            ));
        }
        let expected_valid_until = self
            .confirmed_at
            .checked_add(request.relationship_validity_secs)
            .ok_or_else(|| invalid("valid_until", "timestamp overflow"))?;
        if self.valid_until != expected_valid_until {
            return Err(invalid(
                "valid_until",
                "must equal confirmed_at + request.relationship_validity_secs",
            ));
        }
        Ok(())
    }

    /// First-processing time windows for the consent against a verifier clock.
    pub fn validate_first_processing_at(
        &self,
        request: &ServiceConfirmationRequest,
        now: u64,
    ) -> Result<(), ServiceV2Error> {
        self.validate()?;
        request.validate_at(now)?;
        self.validate_against_request(request)?;
        if self.issued_at > now.saturating_add(SERVICE_V2_FUTURE_CLOCK_SKEW_SECS) {
            return Err(invalid(
                "issued_at",
                "is more than 60 seconds ahead of the verifier clock",
            ));
        }
        if self.confirmed_at > now.saturating_add(SERVICE_V2_FUTURE_CLOCK_SKEW_SECS) {
            return Err(invalid(
                "confirmed_at",
                "is more than 60 seconds ahead of the verifier clock",
            ));
        }
        if now >= self.expires_at {
            return Err(invalid("expires_at", "consent has expired"));
        }
        Ok(())
    }
}

fn verify_principal_host_binding_signatures(
    binding: &PrincipalHostBinding,
    context: &'static str,
) -> Result<(), ServiceV2Error> {
    if binding.profile != HOST_PRINCIPAL_BINDING_PROFILE {
        return Err(invalid(
            "embedded_binding.profile",
            "must equal host.principal-binding/v2",
        ));
    }
    binding
        .claims
        .validate()
        .map_err(|error| ServiceV2Error::InvalidBinding(error.to_string()))?;
    let signing_input = binding
        .signing_input()
        .map_err(|error| ServiceV2Error::InvalidBinding(error.to_string()))?;
    if binding.issuer_host_proof.purpose != HOST_BINDING_ISSUE_PURPOSE {
        return Err(invalid(
            "embedded_binding.issuer_host_proof.purpose",
            "must equal host.principal-binding.issue",
        ));
    }
    binding
        .issuer_host_proof
        .verify_payload(&signing_input)
        .map_err(|_| ServiceV2Error::InvalidSignature(context))?;
    if binding.issuer_host_proof.host_ref() != binding.claims.issuer_host {
        return Err(ServiceV2Error::InvalidBinding(
            "issuer_host_proof does not match claims.issuer_host".into(),
        ));
    }
    if binding.host_acceptance.purpose != HOST_BINDING_ACCEPT_PURPOSE {
        return Err(invalid(
            "embedded_binding.host_acceptance.purpose",
            "must equal host.principal-binding.accept",
        ));
    }
    binding
        .host_acceptance
        .verify_payload(&signing_input)
        .map_err(|_| ServiceV2Error::InvalidSignature(context))?;
    if binding.host_acceptance.host_id != binding.claims.host_id {
        return Err(ServiceV2Error::InvalidBinding(
            "host_acceptance does not match claims.host_id".into(),
        ));
    }
    if !binding.host_acceptance_matches_initial_hkb() {
        return Err(ServiceV2Error::InvalidBinding(
            "host_acceptance does not pin the initial HostKeyBinding hash".into(),
        ));
    }
    binding
        .verify_did_key_authority_signature(&signing_input)
        .map_err(|_| ServiceV2Error::InvalidSignature(context))?;
    Ok(())
}

#[derive(Serialize)]
struct ConfirmationDigestInput<'a> {
    host_statement: &'a ServiceConfirmationHostStatement,
    host_proof: &'a HostExecutionProof,
    person_consent: &'a ServiceConfirmationPersonConsentProof,
}

fn confirmation_hash_value(
    statement: &ServiceConfirmationHostStatement,
    host_proof: &HostExecutionProof,
    person_consent: &ServiceConfirmationPersonConsentProof,
) -> Result<String, ServiceV2Error> {
    Ok(content_digest(
        SERVICE_CONFIRMATION_DIGEST_DOMAIN,
        &ConfirmationDigestInput {
            host_statement: statement,
            host_proof,
            person_consent,
        },
    )?)
}

/// Exact ServiceConfirmation response v2 (`03` §7.2).
///
/// There is deliberately no App signature: the HostKey proof and Person authority consent are
/// the two signing capabilities carried inside this closed response object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfirmationResponse {
    /// Exactly [`SERVICE_CONFIRMATION_RESPONSE_PROFILE`].
    pub profile: String,
    /// ServiceID DID.
    pub service_id: String,
    /// Request id.
    pub request_id: String,
    /// Request challenge.
    pub challenge: String,
    /// Exact signed request hash.
    pub request_hash: String,
    /// Confirmation scope.
    pub scope: PersonRelationshipScope,
    /// Relation text.
    pub relation: String,
    /// PersonID.
    pub person_id: String,
    /// Exact Person HostRef.
    pub host_ref: HostRef,
    /// Current HIA ID.
    pub hia_id: String,
    /// Current Person authority A.
    pub person_authority: String,
    /// Valid nonzero current PCS epoch (signing-time evidence).
    pub pcs_epoch: u64,
    /// Signing-time PCS state digest.
    pub pcs_state_digest: String,
    /// Provider id.
    pub provider_id: String,
    /// Exact Provider credential profile.
    pub provider_credential_profile: String,
    /// Exact Provider credential issuer.
    pub provider_credential_issuer: String,
    /// Prefixed Provider credential VC hash.
    pub provider_credential_vc_hash: String,
    /// Provider credential anchor id.
    pub provider_credential_anchor_id: String,
    /// PersonHostBinding claims hash.
    pub person_host_binding_hash: String,
    /// Full PersonHostBinding content digest.
    pub person_host_binding_digest: String,
    /// Complete exact Provider credential.
    pub person_identity_credential: PersonIdentityCredential,
    /// Complete exact PersonHostBinding (including authority proof, issuer Host proof and Host
    /// acceptance).
    pub person_host_binding: PersonHostBinding,
    /// Complete exact Host execution proof with purpose `aimail.host-confirmation/v2`.
    pub host_proof: HostExecutionProof,
    /// Complete exact signed Person consent proof v2.
    pub person_consent: ServiceConfirmationPersonConsentProof,
    /// Digest of the complete signed Person consent.
    pub person_consent_hash: String,
    /// Competing confirmation hash binding Host statement, Host proof and Person consent.
    pub confirmation_hash: String,
    /// Host signing time, equal to `host_proof.issued_at`.
    pub confirmed_at: u64,
    /// Relationship expiry.
    pub valid_until: u64,
    /// Canonical external address (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub address: Option<String>,
    /// Address-evidence nonce (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub address_evidence_nonce: Option<String>,
    /// Complete AddressHostBinding (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub address_host_binding: Option<PrincipalHostBinding>,
    /// AddressHostBinding claims hash (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub address_host_binding_hash: Option<String>,
    /// Complete exact EmailBindingVC (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub email_binding_vc: Option<VerifiableCredential>,
    /// Prefixed EmailBindingVC hash (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub email_binding_vc_hash: Option<String>,
    /// EmailBinding anchor id (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub email_binding_anchor_id: Option<String>,
    /// Complete exact GatewayAddressEvidence (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub gateway_address_evidence: Option<GatewayAddressEvidence>,
    /// Digest of the complete signed GatewayAddressEvidence (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub gateway_address_evidence_hash: Option<String>,
    /// Gateway ServiceID (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub gateway_service_id: Option<String>,
}

impl ServiceConfirmationResponse {
    /// Reconstruct the exact Host confirmation statement from the response fields.
    pub fn host_statement(&self) -> ServiceConfirmationHostStatement {
        ServiceConfirmationHostStatement {
            service_id: self.service_id.clone(),
            request_id: self.request_id.clone(),
            challenge: self.challenge.clone(),
            request_hash: self.request_hash.clone(),
            scope: self.scope,
            relation: self.relation.clone(),
            person_id: self.person_id.clone(),
            host_ref: self.host_ref.clone(),
            hia_id: self.hia_id.clone(),
            person_authority: self.person_authority.clone(),
            pcs_epoch: self.pcs_epoch,
            pcs_state_digest: self.pcs_state_digest.clone(),
            provider_id: self.provider_id.clone(),
            provider_credential_profile: self.provider_credential_profile.clone(),
            provider_credential_issuer: self.provider_credential_issuer.clone(),
            provider_credential_vc_hash: self.provider_credential_vc_hash.clone(),
            provider_credential_anchor_id: self.provider_credential_anchor_id.clone(),
            person_host_binding_hash: self.person_host_binding_hash.clone(),
            person_host_binding_digest: self.person_host_binding_digest.clone(),
            confirmed_at: self.confirmed_at,
            valid_until: self.valid_until,
            address: self.address.clone(),
            address_evidence_nonce: self.address_evidence_nonce.clone(),
            address_host_binding_hash: self.address_host_binding_hash.clone(),
            email_binding_anchor_id: self.email_binding_anchor_id.clone(),
            email_binding_vc_hash: self.email_binding_vc_hash.clone(),
            gateway_service_id: self.gateway_service_id.clone(),
            gateway_address_evidence_hash: self.gateway_address_evidence_hash.clone(),
        }
    }

    fn validate_provider_credential_fields(&self) -> Result<(), ServiceV2Error> {
        let credential = &self.person_identity_credential;
        let vc = credential.credential();
        let claims = credential.claims();
        if claims.person_id.as_str() != self.person_id
            || claims.host_id != self.host_ref.host_id
            || claims.person_authority != self.person_authority
        {
            return Err(invalid(
                "person_identity_credential",
                "credential Person/Host/authority claims do not match the response",
            ));
        }
        if claims.recovery_authority.is_none() {
            return Err(invalid(
                "person_identity_credential.credentialSubject.recovery_authority",
                "is required for the v2 flow",
            ));
        }
        if claims.recovery_transition_digest.is_some() {
            return Err(invalid(
                "person_identity_credential.credentialSubject.recovery_transition_digest",
                "must be absent for v2 Provider credentials",
            ));
        }
        if vc.expiration_date.is_none() {
            return Err(invalid(
                "person_identity_credential.expirationDate",
                "is required for the v2 flow",
            ));
        }
        if vc.issuer != self.provider_credential_issuer {
            return Err(invalid(
                "person_identity_credential.issuer",
                "must equal provider_credential_issuer",
            ));
        }
        if credential.anchor_id() != self.provider_credential_anchor_id {
            return Err(invalid(
                "person_identity_credential.anchor_id",
                "must equal provider_credential_anchor_id",
            ));
        }
        if prefixed_vc_hash(vc)? != self.provider_credential_vc_hash {
            return Err(invalid(
                "provider_credential_vc_hash",
                "must equal the prefixed exact credential vc_hash",
            ));
        }
        Ok(())
    }

    fn validate_person_host_binding_fields(&self) -> Result<(), ServiceV2Error> {
        let binding = &self.person_host_binding;
        binding
            .validate_shape()
            .map_err(|error| ServiceV2Error::InvalidBinding(error.to_string()))?;
        verify_principal_host_binding_signatures(
            binding.as_principal_host_binding(),
            "person_host_binding",
        )?;
        let claims = binding.claims();
        if claims.issuer != self.person_authority
            || claims.subject_kind != PERSON_HOST_BINDING_SUBJECT_KIND
            || claims.subject_id != self.person_id
            || claims.host_id != self.host_ref.host_id
            || claims.initial_host_key_binding_hash != self.host_ref.host_key_binding_hash
            || claims.role.is_some()
            || claims.scope.is_some()
            || claims.workspace.is_some()
            || claims.binding_state != crate::host::HostBindingState::Active
        {
            return Err(ServiceV2Error::InvalidBinding(
                "PersonHostBinding claims do not match the response identity".into(),
            ));
        }
        let binding_hash = binding
            .binding_hash()
            .map_err(|error| ServiceV2Error::InvalidBinding(error.to_string()))?;
        if binding_hash != self.person_host_binding_hash {
            return Err(invalid(
                "person_host_binding_hash",
                "must equal the exact PersonHostBinding claims hash",
            ));
        }
        if person_host_binding_digest(binding)? != self.person_host_binding_digest {
            return Err(invalid(
                "person_host_binding_digest",
                "must equal the digest of the complete exact PersonHostBinding",
            ));
        }
        Ok(())
    }

    fn validate_address_scope_objects(&self) -> Result<(), ServiceV2Error> {
        match self.scope {
            PersonRelationshipScope::Person => {
                if self.address_host_binding.is_some()
                    || self.email_binding_vc.is_some()
                    || self.gateway_address_evidence.is_some()
                {
                    return Err(invalid(
                        "address",
                        "address-scope objects must be absent for person scope",
                    ));
                }
            }
            PersonRelationshipScope::Address => {
                let Some(address) = self.address.as_deref() else {
                    return Err(invalid("address", "is required for address scope"));
                };
                let Some(address_binding) = self.address_host_binding.as_ref() else {
                    return Err(invalid(
                        "address_host_binding",
                        "is required for address scope",
                    ));
                };
                let Some(email_binding_vc) = self.email_binding_vc.as_ref() else {
                    return Err(invalid("email_binding_vc", "is required for address scope"));
                };
                let Some(evidence) = self.gateway_address_evidence.as_ref() else {
                    return Err(invalid(
                        "gateway_address_evidence",
                        "is required for address scope",
                    ));
                };
                let Some(address_binding_hash) = self.address_host_binding_hash.as_deref() else {
                    return Err(invalid(
                        "address_host_binding_hash",
                        "is required for address scope",
                    ));
                };
                let Some(email_anchor_id) = self.email_binding_anchor_id.as_deref() else {
                    return Err(invalid(
                        "email_binding_anchor_id",
                        "is required for address scope",
                    ));
                };
                let Some(email_vc_hash) = self.email_binding_vc_hash.as_deref() else {
                    return Err(invalid(
                        "email_binding_vc_hash",
                        "is required for address scope",
                    ));
                };
                let Some(gateway_service_id) = self.gateway_service_id.as_deref() else {
                    return Err(invalid(
                        "gateway_service_id",
                        "is required for address scope",
                    ));
                };
                let Some(evidence_hash) = self.gateway_address_evidence_hash.as_deref() else {
                    return Err(invalid(
                        "gateway_address_evidence_hash",
                        "is required for address scope",
                    ));
                };

                evidence.validate()?;
                verify_principal_host_binding_signatures(address_binding, "address_host_binding")?;
                let claims = &address_binding.claims;
                if claims != &evidence.address_host_binding_claims {
                    return Err(invalid(
                        "address_host_binding",
                        "claims do not equal the Gateway evidence address_host_binding_claims",
                    ));
                }
                if claims.subject_kind != "address"
                    || claims.subject_id != address
                    || claims.host_id != self.host_ref.host_id
                    || claims.initial_host_key_binding_hash != self.host_ref.host_key_binding_hash
                    || claims.role.is_some()
                    || claims.scope.is_some()
                    || claims.workspace.is_some()
                    || claims.binding_state != crate::host::HostBindingState::Active
                {
                    return Err(invalid(
                        "address_host_binding",
                        "does not match the response address/Host identity or is not active",
                    ));
                }
                if address_binding
                    .binding_hash()
                    .map_err(|error| ServiceV2Error::InvalidBinding(error.to_string()))?
                    != address_binding_hash
                    || address_binding_hash != evidence.address_host_binding_hash
                {
                    return Err(invalid(
                        "address_host_binding_hash",
                        "does not equal the AddressHostBinding claims hash and evidence hash",
                    ));
                }
                if evidence.address != address
                    || evidence.nonce != self.address_evidence_nonce.clone().unwrap_or_default()
                    || evidence.owner_host_id != self.host_ref.host_id
                    || evidence.gateway_service_id != gateway_service_id
                    || evidence.address_host_binding_hash != address_binding_hash
                    || evidence.email_binding_anchor_id != email_anchor_id
                    || evidence.email_binding_vc_hash != email_vc_hash
                {
                    return Err(invalid(
                        "gateway_address_evidence",
                        "evidence address/nonce/owner/Gateway/binding references do not match the response",
                    ));
                }
                if evidence.host_lifecycle.host_id != self.host_ref.host_id
                    || evidence.host_lifecycle.host_key_binding_hash
                        != self.host_ref.host_key_binding_hash
                    || evidence.host_lifecycle.hia_id != self.hia_id
                {
                    return Err(invalid(
                        "gateway_address_evidence.host_lifecycle",
                        "does not match the response HostRef/HIA",
                    ));
                }
                if evidence.signer == self.host_ref.host_id
                    || evidence.signer == self.person_authority
                    || self
                        .person_identity_credential
                        .claims()
                        .recovery_authority
                        .as_deref()
                        == Some(evidence.signer.as_str())
                {
                    return Err(invalid(
                        "gateway_address_evidence.signer",
                        "must be distinct from the current Host, Person authority and recovery authority",
                    ));
                }
                if gateway_address_evidence_hash(evidence)? != evidence_hash {
                    return Err(invalid(
                        "gateway_address_evidence_hash",
                        "must equal the digest of the complete signed evidence object",
                    ));
                }
                if email_binding_vc.types.last().map(String::as_str) != Some(EMAIL_BINDING_VC_TYPE)
                {
                    return Err(invalid(
                        "email_binding_vc",
                        "credential type must end with EmailBindingVC",
                    ));
                }
                let subject_profile = email_binding_vc
                    .credential_subject
                    .get("profile")
                    .and_then(Value::as_str);
                if subject_profile != Some(EMAIL_BINDING_VC_PROFILE) {
                    return Err(invalid(
                        "email_binding_vc.credentialSubject.profile",
                        "must equal credential.email-binding-vc/v1",
                    ));
                }
                if email_binding_vc.issuer != gateway_service_id {
                    return Err(invalid(
                        "email_binding_vc.issuer",
                        "must equal gateway_service_id",
                    ));
                }
                let email_subject =
                    email_binding_vc
                        .credential_subject
                        .as_object()
                        .ok_or_else(|| {
                            invalid("email_binding_vc.credentialSubject", "must be an object")
                        })?;
                if email_subject.get("email").and_then(Value::as_str) != Some(address) {
                    return Err(invalid(
                        "email_binding_vc.credentialSubject.email",
                        "must equal the response address",
                    ));
                }
                if email_subject.get("subject_host").and_then(Value::as_str)
                    != Some(self.host_ref.host_id.as_str())
                {
                    return Err(invalid(
                        "email_binding_vc.credentialSubject.subject_host",
                        "must equal the response host_ref.host_id",
                    ));
                }
                if email_binding_vc.anchor_id.as_deref() != Some(email_anchor_id) {
                    return Err(invalid(
                        "email_binding_vc.anchor_id",
                        "must equal email_binding_anchor_id",
                    ));
                }
                verify_email_binding_vc_host_evidence(email_binding_vc)
                    .map_err(|error| invalid("email_binding_vc", error.to_string()))?;
                if prefixed_vc_hash(email_binding_vc)? != email_vc_hash {
                    return Err(invalid(
                        "email_binding_vc_hash",
                        "must equal the prefixed exact EmailBindingVC hash",
                    ));
                }
            }
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), ServiceV2Error> {
        validate_profile(
            "profile",
            &self.profile,
            SERVICE_CONFIRMATION_RESPONSE_PROFILE,
        )?;
        let statement = self.host_statement();
        statement.validate_fields()?;
        if self.person_host_binding_hash != statement.person_host_binding_hash
            || self.person_host_binding_digest != statement.person_host_binding_digest
        {
            return Err(invalid(
                "person_host_binding",
                "response hashes do not match the reconstructed Host statement",
            ));
        }
        if self.host_proof.purpose != SERVICE_CONFIRMATION_HOST_PROOF_PURPOSE {
            return Err(invalid(
                "host_proof.purpose",
                "must equal aimail.host-confirmation/v2",
            ));
        }
        if self.host_proof.issued_at != self.confirmed_at {
            return Err(invalid("host_proof.issued_at", "must equal confirmed_at"));
        }
        if self.host_proof.host_id != self.host_ref.host_id
            || self.host_proof.host_key_binding_hash != self.host_ref.host_key_binding_hash
        {
            return Err(invalid(
                "host_proof",
                "HostRef does not equal the response host_ref",
            ));
        }
        let statement_payload = statement.payload_bytes()?;
        if self.host_proof.payload_hash != crate::host::proof::payload_hash(&statement_payload) {
            return Err(invalid(
                "host_proof.payload_hash",
                "must equal the exact Host statement payload hash",
            ));
        }
        self.host_proof
            .verify_payload(&statement_payload)
            .map_err(|_| ServiceV2Error::InvalidSignature("service_confirmation_host_proof"))?;
        self.person_consent
            .validate_against_host_confirmation(&statement, &self.host_proof)?;
        if self.person_consent_hash != self.person_consent.consent_hash()? {
            return Err(invalid(
                "person_consent_hash",
                "must equal the digest of the complete signed Person consent",
            ));
        }
        if self.confirmation_hash
            != confirmation_hash_value(&statement, &self.host_proof, &self.person_consent)?
        {
            return Err(invalid(
                "confirmation_hash",
                "must equal the confirmation hash over the Host statement, Host proof and Person consent",
            ));
        }
        self.validate_provider_credential_fields()?;
        self.validate_person_host_binding_fields()?;
        self.validate_address_scope_objects()?;
        Ok(())
    }

    /// Validate the closed response, exact Host statement/proof, Person consent, confirmation
    /// hash, credential/PHB references and all embedded self-contained signatures.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        self.validate_fields()
    }

    /// Digest of the complete response object (`response_digest`, `03` §7.2).
    pub fn response_digest(&self) -> Result<String, ServiceV2Error> {
        self.validate_fields()?;
        Ok(content_digest(
            SERVICE_CONFIRMATION_RESPONSE_DIGEST_DOMAIN,
            self,
        )?)
    }

    /// The exact confirmation hash the response must carry.
    pub fn computed_confirmation_hash(&self) -> Result<String, ServiceV2Error> {
        self.validate_fields()?;
        confirmation_hash_value(
            &self.host_statement(),
            &self.host_proof,
            &self.person_consent,
        )
    }

    /// Require all response fields and embedded consent times to match the signed request.
    pub fn validate_against_request(
        &self,
        request: &ServiceConfirmationRequest,
    ) -> Result<(), ServiceV2Error> {
        self.validate_fields()?;
        self.host_statement().validate_against_request(request)?;
        request.validate()?;
        if self.service_id != request.service_id
            || self.request_id != request.request_id
            || self.challenge != request.challenge
            || self.request_hash != request.request_hash()?
            || self.scope != request.scope
            || self.relation != request.relation
            || self.address != request.address
            || self.address_evidence_nonce != request.address_evidence_nonce
        {
            return Err(invalid(
                "service_confirmation_response",
                "does not match the exact signed ServiceConfirmation request",
            ));
        }
        self.person_consent.validate_against_request(request)
    }

    /// First-processing windows and signing-time active PHB/address checks against a verifier
    /// clock, using only self-contained data plus the signed request.
    pub fn validate_first_processing_at(
        &self,
        request: &ServiceConfirmationRequest,
        now: u64,
    ) -> Result<(), ServiceV2Error> {
        self.validate_against_request(request)?;
        request.validate_at(now)?;
        if self.confirmed_at > now.saturating_add(SERVICE_V2_FUTURE_CLOCK_SKEW_SECS) {
            return Err(invalid(
                "confirmed_at",
                "is more than 60 seconds ahead of the verifier clock",
            ));
        }
        self.person_consent
            .validate_first_processing_at(request, now)?;
        if !self.person_host_binding.is_active_at(now) {
            return Err(invalid(
                "person_host_binding",
                "is not active at the verifier clock",
            ));
        }
        match self.scope {
            PersonRelationshipScope::Person => {}
            PersonRelationshipScope::Address => {
                let Some(address_binding) = self.address_host_binding.as_ref() else {
                    return Err(invalid(
                        "address_host_binding",
                        "is required for address scope",
                    ));
                };
                if !address_binding.claims.is_active_at(now) {
                    return Err(invalid(
                        "address_host_binding",
                        "claims are not active at the verifier clock",
                    ));
                }
                let Some(evidence) = self.gateway_address_evidence.as_ref() else {
                    return Err(invalid(
                        "gateway_address_evidence",
                        "is required for address scope",
                    ));
                };
                evidence.validate_at(now)?;
                if evidence.issued_at
                    < request
                        .issued_at
                        .saturating_sub(SERVICE_V2_FUTURE_CLOCK_SKEW_SECS)
                {
                    return Err(invalid(
                        "gateway_address_evidence.issued_at",
                        "must not be earlier than request.issued_at - 60 seconds",
                    ));
                }
                if evidence.email_binding_state != GatewayEmailBindingState::Active
                    || evidence.email_binding_valid_until <= now
                {
                    return Err(invalid(
                        "gateway_address_evidence.email_binding_state",
                        "email binding must be active and unexpired at the verifier clock",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Verify the embedded Provider credential's existing W3C issuer proof against a resolved
    /// Provider issuer public key. Provider record/key currentness and the anchor remain caller
    /// checks.
    pub fn verify_provider_credential_signature(
        &self,
        provider_issuer_public_key: &[u8; 32],
    ) -> Result<(), ServiceV2Error> {
        verify_vc_issuer_signature(
            self.person_identity_credential.credential(),
            provider_issuer_public_key,
        )
    }
}

/// Exact signed ServiceConfirmation receipt v2 (`03` §7.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfirmationReceipt {
    /// ServiceID DID.
    pub service_id: String,
    /// Request id.
    pub request_id: String,
    /// Exact signed request hash.
    pub request_hash: String,
    /// Request challenge.
    pub challenge: String,
    /// Confirmation scope.
    pub scope: PersonRelationshipScope,
    /// Relation text.
    pub relation: String,
    /// PersonID.
    pub person_id: String,
    /// HostID.
    pub host_id: String,
    /// HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// HIA ID.
    pub hia_id: String,
    /// Person authority A.
    pub person_authority: String,
    /// Valid nonzero current PCS epoch (signing-time evidence).
    pub pcs_epoch: u64,
    /// Signing-time PCS state digest.
    pub pcs_state_digest: String,
    /// Provider id.
    pub provider_id: String,
    /// Exact Provider credential profile.
    pub provider_credential_profile: String,
    /// Exact Provider credential issuer.
    pub provider_credential_issuer: String,
    /// Prefixed Provider credential VC hash.
    pub provider_credential_vc_hash: String,
    /// Provider credential anchor id.
    pub provider_credential_anchor_id: String,
    /// PersonHostBinding claims hash.
    pub person_host_binding_hash: String,
    /// Full PersonHostBinding content digest.
    pub person_host_binding_digest: String,
    /// Digest of the complete signed Person consent.
    pub person_consent_hash: String,
    /// Host confirmation proof payload hash.
    pub host_confirmation_hash: String,
    /// Confirmation hash binding statement, proof and consent.
    pub confirmation_hash: String,
    /// Exact Service relationship v2 profile.
    pub relationship_profile: String,
    /// ServiceID equal to the relationship VC issuer.
    pub relationship_issuer: String,
    /// IssuedVc anchor id of the relationship VC.
    pub relationship_anchor_id: String,
    /// Prefixed exact relationship VC hash.
    pub relationship_vc_hash: String,
    /// Host signing time.
    pub confirmed_at: u64,
    /// Relationship expiry.
    pub valid_until: u64,
    /// Service issuer verification method.
    pub verification_method: String,
    /// Canonical external address (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub address: Option<String>,
    /// Address-evidence nonce (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub address_evidence_nonce: Option<String>,
    /// AddressHostBinding claims hash (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub address_host_binding_hash: Option<String>,
    /// EmailBinding anchor id (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub email_binding_anchor_id: Option<String>,
    /// EmailBindingVC prefixed hash (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub email_binding_vc_hash: Option<String>,
    /// Gateway ServiceID (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub gateway_service_id: Option<String>,
    /// GatewayAddressEvidence digest (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub gateway_address_evidence_hash: Option<String>,
    /// Service issuer signature over the object without `signature`.
    pub signature: String,
}

impl ServiceConfirmationReceipt {
    fn validate_fields(&self) -> Result<(), ServiceV2Error> {
        validate_did("service_id", &self.service_id)?;
        validate_nonce64("request_id", &self.request_id)?;
        validate_digest("request_hash", &self.request_hash)?;
        validate_nonce64("challenge", &self.challenge)?;
        validate_text_value("relation", &self.relation, 512)?;
        validate_person_id("person_id", &self.person_id)?;
        validate_ed25519_did_key("host_id", &self.host_id)?;
        validate_digest("host_key_binding_hash", &self.host_key_binding_hash)?;
        validate_hia_id("hia_id", &self.hia_id)?;
        validate_ed25519_did_key("person_authority", &self.person_authority)?;
        validate_current_pcs_epoch(self.pcs_epoch)?;
        validate_digest("pcs_state_digest", &self.pcs_state_digest)?;
        validate_provider_id("provider_id", &self.provider_id)?;
        validate_profile(
            "provider_credential_profile",
            &self.provider_credential_profile,
            PERSON_IDENTITY_CREDENTIAL_PROFILE,
        )?;
        validate_did(
            "provider_credential_issuer",
            &self.provider_credential_issuer,
        )?;
        validate_digest(
            "provider_credential_vc_hash",
            &self.provider_credential_vc_hash,
        )?;
        validate_text_value(
            "provider_credential_anchor_id",
            &self.provider_credential_anchor_id,
            512,
        )?;
        validate_digest("person_host_binding_hash", &self.person_host_binding_hash)?;
        validate_digest(
            "person_host_binding_digest",
            &self.person_host_binding_digest,
        )?;
        validate_digest("person_consent_hash", &self.person_consent_hash)?;
        validate_digest("host_confirmation_hash", &self.host_confirmation_hash)?;
        validate_digest("confirmation_hash", &self.confirmation_hash)?;
        validate_profile(
            "relationship_profile",
            &self.relationship_profile,
            PERSON_SERVICE_RELATIONSHIP_V2_PROFILE,
        )?;
        validate_did("relationship_issuer", &self.relationship_issuer)?;
        if self.relationship_issuer != self.service_id {
            return Err(invalid(
                "relationship_issuer",
                "must equal the receipt service_id and relationship VC issuer",
            ));
        }
        validate_text_value("relationship_anchor_id", &self.relationship_anchor_id, 512)?;
        validate_digest("relationship_vc_hash", &self.relationship_vc_hash)?;
        if self.confirmed_at == 0 {
            return Err(invalid("confirmed_at", "must be non-zero"));
        }
        if self.valid_until <= self.confirmed_at {
            return Err(invalid("valid_until", "must be greater than confirmed_at"));
        }
        if self.valid_until - self.confirmed_at > SERVICE_RELATIONSHIP_MAX_VALIDITY_SECS {
            return Err(invalid(
                "valid_until",
                "relationship validity must be at most 7776000 seconds",
            ));
        }
        validate_verification_method("verification_method", &self.verification_method)?;
        validate_address_reference_fields(
            self.scope,
            self.address.as_deref(),
            self.address_evidence_nonce.as_deref(),
            self.address_host_binding_hash.as_deref(),
            self.email_binding_anchor_id.as_deref(),
            self.email_binding_vc_hash.as_deref(),
            self.gateway_service_id.as_deref(),
            self.gateway_address_evidence_hash.as_deref(),
        )?;
        validate_signature_hex("signature", &self.signature)
    }

    /// Validate all receipt field shapes.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        self.validate_fields()
    }

    /// Exact bytes signed by the Service issuer role over the unsigned receipt.
    pub fn signing_input(&self) -> Result<Vec<u8>, ServiceV2Error> {
        let mut copy = self.clone();
        copy.signature = "00".repeat(64);
        copy.validate_fields()?;
        unsigned_signing_input(
            SERVICE_CONFIRMATION_RECEIPT_SIGNING_DOMAIN,
            &copy,
            "signature",
        )
    }

    /// Sign the receipt with a Service issuer seed and return the signed receipt.
    pub fn sign(mut self, service_issuer_seed: &[u8; 32]) -> Result<Self, ServiceV2Error> {
        let mut copy = self.clone();
        copy.signature = "00".repeat(64);
        copy.validate_fields()?;
        let unsigned = without_signature(&copy, "signature")?;
        self.signature = sign_object(
            SERVICE_CONFIRMATION_RECEIPT_SIGNING_DOMAIN,
            &unsigned,
            service_issuer_seed,
        )?;
        self.validate()?;
        Ok(self)
    }

    /// Verify the Service issuer signature against a resolved issuer public key.
    pub fn verify_signature(
        &self,
        service_issuer_public_key: &[u8; 32],
    ) -> Result<(), ServiceV2Error> {
        self.validate_fields()?;
        let unsigned = without_signature(self, "signature")?;
        verify_object_signature_by_key(
            SERVICE_CONFIRMATION_RECEIPT_SIGNING_DOMAIN,
            &unsigned,
            service_issuer_public_key,
            &self.signature,
            "service_confirmation_receipt",
        )
    }

    /// Require all receipt request/relationship fields to match the exact signed request.
    pub fn validate_against_request(
        &self,
        request: &ServiceConfirmationRequest,
    ) -> Result<(), ServiceV2Error> {
        self.validate_fields()?;
        request.validate()?;
        if self.service_id != request.service_id
            || self.request_id != request.request_id
            || self.challenge != request.challenge
            || self.request_hash != request.request_hash()?
            || self.scope != request.scope
            || self.relation != request.relation
            || self.address != request.address
            || self.address_evidence_nonce != request.address_evidence_nonce
        {
            return Err(invalid(
                "service_confirmation_receipt",
                "does not match the exact signed ServiceConfirmation request",
            ));
        }
        if self.verification_method != request.verification_method {
            return Err(invalid(
                "verification_method",
                "must equal the ServiceConfirmation request verification_method",
            ));
        }
        let expected_valid_until = self
            .confirmed_at
            .checked_add(request.relationship_validity_secs)
            .ok_or_else(|| invalid("valid_until", "timestamp overflow"))?;
        if self.valid_until != expected_valid_until {
            return Err(invalid(
                "valid_until",
                "must equal confirmed_at + request.relationship_validity_secs",
            ));
        }
        Ok(())
    }
}

/// Exact `credentialSubject` claims of a PersonServiceRelationshipVC v2 (`03` §10.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonServiceRelationshipV2Claims {
    /// Exactly [`PERSON_SERVICE_RELATIONSHIP_V2_PROFILE`].
    pub profile: String,
    /// ServiceID and VC issuer.
    pub service_id: String,
    /// PersonID.
    pub person_id: String,
    /// Relationship text, equal to the request/response/consent `relation`.
    pub relationship: String,
    /// Confirmation scope.
    pub scope: PersonRelationshipScope,
    /// Request id.
    pub request_id: String,
    /// Exact signed request hash.
    pub request_hash: String,
    /// Confirmation hash binding statement, proof and consent.
    pub confirmation_hash: String,
    /// Host confirmation proof payload hash.
    pub host_confirmation_hash: String,
    /// Provider id.
    pub provider_id: String,
    /// Exact Provider credential profile.
    pub provider_credential_profile: String,
    /// Exact Provider credential issuer.
    pub provider_credential_issuer: String,
    /// Prefixed Provider credential VC hash.
    pub provider_credential_vc_hash: String,
    /// Provider credential anchor id.
    pub provider_credential_anchor_id: String,
    /// PersonHostBinding claims hash.
    pub person_host_binding_hash: String,
    /// Full PersonHostBinding content digest.
    pub person_host_binding_digest: String,
    /// Person authority A0/A1.
    pub person_authority: String,
    /// HostID.
    pub host_id: String,
    /// HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// HIA ID.
    pub hia_id: String,
    /// Valid nonzero current PCS epoch (signing-time evidence).
    pub pcs_epoch: u64,
    /// Signing-time PCS state digest.
    pub pcs_state_digest: String,
    /// Digest of the complete signed Person consent.
    pub person_consent_hash: String,
    /// Complete exact signed Person consent embedded in the relationship VC.
    pub person_consent: ServiceConfirmationPersonConsentProof,
    /// Host signing time.
    pub confirmed_at: u64,
    /// Relationship expiry.
    pub valid_until: u64,
    /// Canonical external address (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub address: Option<String>,
    /// Address-evidence nonce (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub address_evidence_nonce: Option<String>,
    /// AddressHostBinding claims hash (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub address_host_binding_hash: Option<String>,
    /// EmailBinding anchor id (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub email_binding_anchor_id: Option<String>,
    /// EmailBindingVC prefixed hash (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub email_binding_vc_hash: Option<String>,
    /// Gateway ServiceID (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub gateway_service_id: Option<String>,
    /// GatewayAddressEvidence digest (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub gateway_address_evidence_hash: Option<String>,
}

impl PersonServiceRelationshipV2Claims {
    fn validate_fields(&self) -> Result<(), ServiceV2Error> {
        validate_profile(
            "profile",
            &self.profile,
            PERSON_SERVICE_RELATIONSHIP_V2_PROFILE,
        )?;
        validate_did("service_id", &self.service_id)?;
        validate_person_id("person_id", &self.person_id)?;
        validate_text_value("relationship", &self.relationship, 512)?;
        validate_nonce64("request_id", &self.request_id)?;
        validate_digest("request_hash", &self.request_hash)?;
        validate_digest("confirmation_hash", &self.confirmation_hash)?;
        validate_digest("host_confirmation_hash", &self.host_confirmation_hash)?;
        validate_provider_id("provider_id", &self.provider_id)?;
        validate_profile(
            "provider_credential_profile",
            &self.provider_credential_profile,
            PERSON_IDENTITY_CREDENTIAL_PROFILE,
        )?;
        validate_did(
            "provider_credential_issuer",
            &self.provider_credential_issuer,
        )?;
        validate_digest(
            "provider_credential_vc_hash",
            &self.provider_credential_vc_hash,
        )?;
        validate_text_value(
            "provider_credential_anchor_id",
            &self.provider_credential_anchor_id,
            512,
        )?;
        validate_digest("person_host_binding_hash", &self.person_host_binding_hash)?;
        validate_digest(
            "person_host_binding_digest",
            &self.person_host_binding_digest,
        )?;
        validate_ed25519_did_key("person_authority", &self.person_authority)?;
        validate_ed25519_did_key("host_id", &self.host_id)?;
        validate_digest("host_key_binding_hash", &self.host_key_binding_hash)?;
        validate_hia_id("hia_id", &self.hia_id)?;
        validate_current_pcs_epoch(self.pcs_epoch)?;
        validate_digest("pcs_state_digest", &self.pcs_state_digest)?;
        validate_digest("person_consent_hash", &self.person_consent_hash)?;
        if self.confirmed_at == 0 {
            return Err(invalid("confirmed_at", "must be non-zero"));
        }
        if self.valid_until <= self.confirmed_at {
            return Err(invalid("valid_until", "must be greater than confirmed_at"));
        }
        if self.valid_until - self.confirmed_at > SERVICE_RELATIONSHIP_MAX_VALIDITY_SECS {
            return Err(invalid(
                "valid_until",
                "relationship validity must be at most 7776000 seconds",
            ));
        }
        validate_address_reference_fields(
            self.scope,
            self.address.as_deref(),
            self.address_evidence_nonce.as_deref(),
            self.address_host_binding_hash.as_deref(),
            self.email_binding_anchor_id.as_deref(),
            self.email_binding_vc_hash.as_deref(),
            self.gateway_service_id.as_deref(),
            self.gateway_address_evidence_hash.as_deref(),
        )?;
        self.person_consent.validate()?;
        if self.person_consent_hash != self.person_consent.consent_hash()? {
            return Err(invalid(
                "person_consent_hash",
                "must equal the digest of the embedded signed Person consent",
            ));
        }
        let consent = &self.person_consent;
        if consent.service_id != self.service_id
            || consent.request_id != self.request_id
            || consent.request_hash != self.request_hash
            || consent.scope != self.scope
            || consent.relation != self.relationship
            || consent.person_id != self.person_id
            || consent.host_ref.host_id != self.host_id
            || consent.host_ref.host_key_binding_hash != self.host_key_binding_hash
            || consent.hia_id != self.hia_id
            || consent.person_authority != self.person_authority
            || consent.pcs_epoch != self.pcs_epoch
            || consent.pcs_state_digest != self.pcs_state_digest
            || consent.provider_id != self.provider_id
            || consent.provider_credential_profile != self.provider_credential_profile
            || consent.provider_credential_issuer != self.provider_credential_issuer
            || consent.provider_credential_vc_hash != self.provider_credential_vc_hash
            || consent.provider_credential_anchor_id != self.provider_credential_anchor_id
            || consent.person_host_binding_hash != self.person_host_binding_hash
            || consent.person_host_binding_digest != self.person_host_binding_digest
            || consent.host_confirmation_hash != self.host_confirmation_hash
            || consent.confirmed_at != self.confirmed_at
            || consent.valid_until != self.valid_until
            || consent.address != self.address
            || consent.address_evidence_nonce != self.address_evidence_nonce
            || consent.address_host_binding_hash != self.address_host_binding_hash
            || consent.email_binding_anchor_id != self.email_binding_anchor_id
            || consent.email_binding_vc_hash != self.email_binding_vc_hash
            || consent.gateway_service_id != self.gateway_service_id
            || consent.gateway_address_evidence_hash != self.gateway_address_evidence_hash
        {
            return Err(invalid(
                "person_consent",
                "embedded consent fields do not match the relationship claims",
            ));
        }
        Ok(())
    }

    /// Validate the exact claims, embedded Person consent and all cross-field bindings.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        self.validate_fields()
    }

    /// Whether the relationship claim validity window contains `now`.
    pub fn is_active_at(&self, now: u64) -> bool {
        now >= self.confirmed_at && now < self.valid_until
    }

    /// Build the exact relationship issuance-id digest input from the claims.
    pub fn relationship_issuance_id_input(
        &self,
    ) -> Result<ServiceRelationshipIssuanceIdInput, ServiceV2Error> {
        self.validate_fields()?;
        Ok(ServiceRelationshipIssuanceIdInput {
            service_id: self.service_id.clone(),
            request_id: self.request_id.clone(),
            request_hash: self.request_hash.clone(),
            person_consent_hash: self.person_consent_hash.clone(),
            provider_credential_profile: self.provider_credential_profile.clone(),
            provider_credential_issuer: self.provider_credential_issuer.clone(),
            provider_credential_vc_hash: self.provider_credential_vc_hash.clone(),
            provider_credential_anchor_id: self.provider_credential_anchor_id.clone(),
            person_host_binding_digest: self.person_host_binding_digest.clone(),
            address_host_binding_hash: self.address_host_binding_hash.clone(),
            email_binding_anchor_id: self.email_binding_anchor_id.clone(),
            email_binding_vc_hash: self.email_binding_vc_hash.clone(),
            gateway_service_id: self.gateway_service_id.clone(),
            gateway_address_evidence_hash: self.gateway_address_evidence_hash.clone(),
        })
    }

    /// Stable relationship issuance identity from the claims.
    pub fn relationship_issuance_id(&self) -> Result<String, ServiceV2Error> {
        service_relationship_issuance_id(&self.relationship_issuance_id_input()?)
    }

    /// Require these claims to equal a bound ServiceConfirmation response and its signed
    /// objects/hashes.
    pub fn validate_against_response(
        &self,
        response: &ServiceConfirmationResponse,
    ) -> Result<(), ServiceV2Error> {
        self.validate_fields()?;
        response.validate()?;
        if self.service_id != response.service_id
            || self.person_id != response.person_id
            || self.relationship != response.relation
            || self.scope != response.scope
            || self.request_id != response.request_id
            || self.request_hash != response.request_hash
            || self.confirmation_hash != response.confirmation_hash
            || self.host_confirmation_hash != response.host_proof.payload_hash
            || self.provider_id != response.provider_id
            || self.provider_credential_profile != response.provider_credential_profile
            || self.provider_credential_issuer != response.provider_credential_issuer
            || self.provider_credential_vc_hash != response.provider_credential_vc_hash
            || self.provider_credential_anchor_id != response.provider_credential_anchor_id
            || self.person_host_binding_hash != response.person_host_binding_hash
            || self.person_host_binding_digest != response.person_host_binding_digest
            || self.person_authority != response.person_authority
            || self.host_id != response.host_ref.host_id
            || self.host_key_binding_hash != response.host_ref.host_key_binding_hash
            || self.hia_id != response.hia_id
            || self.pcs_epoch != response.pcs_epoch
            || self.pcs_state_digest != response.pcs_state_digest
            || self.person_consent_hash != response.person_consent_hash
            || self.person_consent != response.person_consent
            || self.confirmed_at != response.confirmed_at
            || self.valid_until != response.valid_until
            || self.address != response.address
            || self.address_evidence_nonce != response.address_evidence_nonce
            || self.address_host_binding_hash != response.address_host_binding_hash
            || self.email_binding_anchor_id != response.email_binding_anchor_id
            || self.email_binding_vc_hash != response.email_binding_vc_hash
            || self.gateway_service_id != response.gateway_service_id
            || self.gateway_address_evidence_hash != response.gateway_address_evidence_hash
        {
            return Err(invalid(
                "relationship_claims",
                "do not match the bound ServiceConfirmation response and embedded consent",
            ));
        }
        Ok(())
    }
}

/// Parsed `credential.person-service-relationship/v2` W3C credential.
///
/// The wrapper serializes/deserializes as the existing [`VerifiableCredential`] envelope and
/// validates the exact v2 profile, claims, planned VC id, dates and existing W3C proof shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "VerifiableCredential", into = "VerifiableCredential")]
pub struct PersonServiceRelationshipV2 {
    credential: VerifiableCredential,
    claims: PersonServiceRelationshipV2Claims,
}

impl PersonServiceRelationshipV2 {
    /// Parse and validate the exact v2 relationship VC envelope and claims.
    pub fn try_from_credential(credential: VerifiableCredential) -> Result<Self, ServiceV2Error> {
        if !credential
            .types
            .iter()
            .any(|kind| kind == "VerifiableCredential")
            || credential.types.last().map(String::as_str)
                != Some(crate::person::PERSON_SERVICE_RELATIONSHIP_VC_TYPE)
        {
            return Err(invalid(
                "type",
                "must contain VerifiableCredential and end with PersonServiceRelationshipVC",
            ));
        }
        validate_did("issuer", &credential.issuer)?;
        let subject = credential
            .credential_subject
            .as_object()
            .ok_or_else(|| invalid("credentialSubject", "must be an object"))?;
        let profile = subject
            .get("profile")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("credentialSubject.profile", "must be a string"))?;
        if profile != PERSON_SERVICE_RELATIONSHIP_V2_PROFILE {
            return Err(ServiceV2Error::UnsupportedProfile(profile.into()));
        }
        let claims: PersonServiceRelationshipV2Claims =
            serde_json::from_value(Value::Object(subject.clone())).map_err(|error| {
                invalid(
                    "credentialSubject",
                    format!("does not match the closed v2 claims: {error}"),
                )
            })?;
        claims.validate_fields()?;
        if credential.issuer != claims.service_id {
            return Err(invalid("issuer", "must equal credentialSubject.service_id"));
        }
        let anchor_id = credential
            .anchor_id
            .as_deref()
            .ok_or_else(|| invalid("anchor_id", "top-level anchor_id is required"))?;
        validate_text_value("anchor_id", anchor_id, 512)?;
        let issuance_date = crate::vc::parse_rfc3339_nanos(&credential.issuance_date)
            .map_err(|error| invalid("issuanceDate", error.to_string()))?;
        let expiration_date = credential
            .expiration_date
            .as_deref()
            .ok_or_else(|| invalid("expirationDate", "is required for relationship v2"))?;
        let expiration = crate::vc::parse_rfc3339_nanos(expiration_date)
            .map_err(|error| invalid("expirationDate", error.to_string()))?;
        if issuance_date != i128::from(claims.confirmed_at) * 1_000_000_000
            || expiration != i128::from(claims.valid_until) * 1_000_000_000
        {
            return Err(invalid(
                "issuanceDate",
                "issuanceDate/expirationDate must equal confirmed_at/valid_until",
            ));
        }
        let proof = credential
            .proof
            .as_ref()
            .ok_or_else(|| invalid("proof", "is required for relationship v2"))?;
        if proof.type_ != "Ed25519Signature2020" {
            return Err(invalid("proof.type", "must equal Ed25519Signature2020"));
        }
        if proof.created != claims.confirmed_at {
            return Err(invalid("proof.created", "must equal confirmed_at"));
        }
        validate_verification_method("proof.verificationMethod", &proof.verification_method)?;
        let signature = crate::keyvault_core::crypto::base58::decode(&proof.jws)
            .map_err(|_| invalid("proof.jws", "must be base58-encoded Ed25519 signature"))?;
        if signature.len() != 64 {
            return Err(invalid(
                "proof.jws",
                "must decode to a 64-byte Ed25519 signature",
            ));
        }
        let issuance_id = claims.relationship_issuance_id()?;
        if credential.id != service_relationship_vc_id(&issuance_id)? {
            return Err(invalid(
                "id",
                "must equal urn:aimail:service-relationship:<relationship_issuance_id hex>",
            ));
        }
        Ok(Self { credential, claims })
    }

    /// Borrows the underlying existing W3C credential envelope.
    #[must_use]
    pub fn credential(&self) -> &VerifiableCredential {
        &self.credential
    }

    /// Borrows the exact v2 relationship claims.
    #[must_use]
    pub fn claims(&self) -> &PersonServiceRelationshipV2Claims {
        &self.claims
    }

    /// Consumes the wrapper and returns the existing W3C credential envelope.
    #[must_use]
    pub fn into_credential(self) -> VerifiableCredential {
        self.credential
    }

    /// Top-level IssuedVc anchor id.
    #[must_use]
    pub fn anchor_id(&self) -> &str {
        self.credential.anchor_id.as_deref().unwrap_or_default()
    }

    /// Existing anchor payload hash (`blake2b:...`).
    pub fn anchor_payload_hash(&self) -> Result<String, ServiceV2Error> {
        crate::anchor_payload_hash(&self.credential)
            .map_err(|error| ServiceV2Error::InvalidCredential(error.to_string()))
    }

    /// Prefixed exact VC content hash.
    pub fn vc_hash_prefixed(&self) -> Result<String, ServiceV2Error> {
        prefixed_vc_hash(&self.credential)
    }

    /// Revalidate claims, profile, issuer, dates, proof shape and deterministic VC id.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        let reparsed = Self::try_from_credential(self.credential.clone())?;
        if reparsed.claims != self.claims {
            return Err(invalid(
                "relationship_claims",
                "wrapped claims differ from the credentialSubject",
            ));
        }
        Ok(())
    }

    /// Verify the existing W3C issuer proof against the exact historical/resolved Ed25519 key.
    pub fn verify_issuer_proof_signature(
        &self,
        issuer_public_key: &[u8; 32],
    ) -> Result<(), ServiceV2Error> {
        verify_vc_issuer_signature(&self.credential, issuer_public_key)
    }

    /// Verify the existing W3C issuer proof against an exact `did:key` signing key.
    pub fn verify_issuer_proof_signature_by_did_key(
        &self,
        key_did: &str,
    ) -> Result<(), ServiceV2Error> {
        verify_vc_issuer_signature_by_did_key(&self.credential, key_did)
    }
}

impl TryFrom<VerifiableCredential> for PersonServiceRelationshipV2 {
    type Error = ServiceV2Error;

    fn try_from(credential: VerifiableCredential) -> Result<Self, Self::Error> {
        Self::try_from_credential(credential)
    }
}

impl From<PersonServiceRelationshipV2> for VerifiableCredential {
    fn from(credential: PersonServiceRelationshipV2) -> Self {
        credential.credential
    }
}

/// Digest input of the Service relationship issuance identity (`03` §9.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRelationshipIssuanceIdInput {
    /// ServiceID.
    pub service_id: String,
    /// Request id.
    pub request_id: String,
    /// Exact signed request hash.
    pub request_hash: String,
    /// Digest of the complete signed Person consent.
    pub person_consent_hash: String,
    /// Exact Provider credential profile.
    pub provider_credential_profile: String,
    /// Exact Provider credential issuer.
    pub provider_credential_issuer: String,
    /// Prefixed Provider credential VC hash.
    pub provider_credential_vc_hash: String,
    /// Provider credential anchor id.
    pub provider_credential_anchor_id: String,
    /// Full PersonHostBinding content digest.
    pub person_host_binding_digest: String,
    /// AddressHostBinding claims hash (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub address_host_binding_hash: Option<String>,
    /// EmailBinding anchor id (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub email_binding_anchor_id: Option<String>,
    /// EmailBindingVC prefixed hash (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub email_binding_vc_hash: Option<String>,
    /// Gateway ServiceID (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub gateway_service_id: Option<String>,
    /// GatewayAddressEvidence digest (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub gateway_address_evidence_hash: Option<String>,
}

impl ServiceRelationshipIssuanceIdInput {
    /// Validate fields and the all-address-fields-present-or-absent rule.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        validate_did("service_id", &self.service_id)?;
        validate_nonce64("request_id", &self.request_id)?;
        validate_digest("request_hash", &self.request_hash)?;
        validate_digest("person_consent_hash", &self.person_consent_hash)?;
        validate_profile(
            "provider_credential_profile",
            &self.provider_credential_profile,
            PERSON_IDENTITY_CREDENTIAL_PROFILE,
        )?;
        validate_did(
            "provider_credential_issuer",
            &self.provider_credential_issuer,
        )?;
        validate_digest(
            "provider_credential_vc_hash",
            &self.provider_credential_vc_hash,
        )?;
        validate_text_value(
            "provider_credential_anchor_id",
            &self.provider_credential_anchor_id,
            512,
        )?;
        validate_digest(
            "person_host_binding_digest",
            &self.person_host_binding_digest,
        )?;
        let address_fields = [
            self.address_host_binding_hash.is_some(),
            self.email_binding_anchor_id.is_some(),
            self.email_binding_vc_hash.is_some(),
            self.gateway_service_id.is_some(),
            self.gateway_address_evidence_hash.is_some(),
        ];
        let any = address_fields.iter().any(|present| *present);
        let all = address_fields.iter().all(|present| *present);
        if any && !all {
            return Err(invalid(
                "address_host_binding_hash",
                "all five address-scope fields must be present together or absent together",
            ));
        }
        if all {
            validate_digest(
                "address_host_binding_hash",
                self.address_host_binding_hash
                    .as_deref()
                    .unwrap_or_default(),
            )?;
            validate_text_value(
                "email_binding_anchor_id",
                self.email_binding_anchor_id.as_deref().unwrap_or_default(),
                512,
            )?;
            validate_digest(
                "email_binding_vc_hash",
                self.email_binding_vc_hash.as_deref().unwrap_or_default(),
            )?;
            validate_did(
                "gateway_service_id",
                self.gateway_service_id.as_deref().unwrap_or_default(),
            )?;
            validate_digest(
                "gateway_address_evidence_hash",
                self.gateway_address_evidence_hash
                    .as_deref()
                    .unwrap_or_default(),
            )?;
        }
        Ok(())
    }
}

/// `relationship_issuance_id` from `03` §9.4.
pub fn service_relationship_issuance_id(
    input: &ServiceRelationshipIssuanceIdInput,
) -> Result<String, ServiceV2Error> {
    input.validate()?;
    Ok(content_digest(
        SERVICE_RELATIONSHIP_ISSUANCE_ID_DOMAIN,
        input,
    )?)
}

/// Closed `{receipt, relationship_vc}` completed ServiceConfirmation result (`03` §7.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfirmationResult {
    /// Complete exact signed receipt v2.
    pub receipt: ServiceConfirmationReceipt,
    /// Complete exact anchored PersonServiceRelationshipVC v2.
    pub relationship_vc: PersonServiceRelationshipV2,
}

impl ServiceConfirmationResult {
    /// Validate the receipt/relationship cross-references and all exact hashes.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        self.receipt.validate_fields()?;
        self.relationship_vc.validate()?;
        let claims = self.relationship_vc.claims();
        let receipt = &self.receipt;
        if receipt.relationship_profile != claims.profile
            || receipt.relationship_profile != PERSON_SERVICE_RELATIONSHIP_V2_PROFILE
            || receipt.relationship_issuer != claims.service_id
            || receipt.relationship_issuer != self.relationship_vc.credential().issuer
            || receipt.relationship_issuer != receipt.service_id
            || receipt.relationship_anchor_id != self.relationship_vc.anchor_id()
            || receipt.relationship_vc_hash != self.relationship_vc.vc_hash_prefixed()?
        {
            return Err(invalid(
                "service_confirmation_result",
                "receipt relationship references do not match the exact relationship VC",
            ));
        }
        let Some(proof) = self.relationship_vc.credential().proof.as_ref() else {
            return Err(invalid("relationship_vc.proof", "is required"));
        };
        if receipt.verification_method != proof.verification_method {
            return Err(invalid(
                "verification_method",
                "receipt and relationship VC proof must use the same Service issuer method",
            ));
        }
        if receipt.service_id != claims.service_id
            || receipt.request_id != claims.request_id
            || receipt.request_hash != claims.request_hash
            || receipt.person_id != claims.person_id
            || receipt.host_id != claims.host_id
            || receipt.host_key_binding_hash != claims.host_key_binding_hash
            || receipt.hia_id != claims.hia_id
            || receipt.person_authority != claims.person_authority
            || receipt.pcs_epoch != claims.pcs_epoch
            || receipt.pcs_state_digest != claims.pcs_state_digest
            || receipt.provider_id != claims.provider_id
            || receipt.provider_credential_profile != claims.provider_credential_profile
            || receipt.provider_credential_issuer != claims.provider_credential_issuer
            || receipt.provider_credential_vc_hash != claims.provider_credential_vc_hash
            || receipt.provider_credential_anchor_id != claims.provider_credential_anchor_id
            || receipt.person_host_binding_hash != claims.person_host_binding_hash
            || receipt.person_host_binding_digest != claims.person_host_binding_digest
            || receipt.person_consent_hash != claims.person_consent_hash
            || receipt.host_confirmation_hash != claims.host_confirmation_hash
            || receipt.confirmation_hash != claims.confirmation_hash
            || receipt.confirmed_at != claims.confirmed_at
            || receipt.valid_until != claims.valid_until
            || receipt.address != claims.address
            || receipt.address_evidence_nonce != claims.address_evidence_nonce
            || receipt.address_host_binding_hash != claims.address_host_binding_hash
            || receipt.email_binding_anchor_id != claims.email_binding_anchor_id
            || receipt.email_binding_vc_hash != claims.email_binding_vc_hash
            || receipt.gateway_service_id != claims.gateway_service_id
            || receipt.gateway_address_evidence_hash != claims.gateway_address_evidence_hash
        {
            return Err(invalid(
                "service_confirmation_result",
                "receipt fields do not equal the relationship claims",
            ));
        }
        Ok(())
    }

    /// Require the completed result to bind the exact signed request.
    pub fn validate_against_request(
        &self,
        request: &ServiceConfirmationRequest,
    ) -> Result<(), ServiceV2Error> {
        self.validate()?;
        self.receipt.validate_against_request(request)?;
        let claims = self.relationship_vc.claims();
        if claims.service_id != request.service_id
            || claims.request_id != request.request_id
            || claims.request_hash != request.request_hash()?
            || claims.scope != request.scope
            || claims.relationship != request.relation
            || claims.address != request.address
            || claims.address_evidence_nonce != request.address_evidence_nonce
        {
            return Err(invalid(
                "relationship_vc",
                "does not match the exact signed ServiceConfirmation request",
            ));
        }
        claims.person_consent.validate_against_request(request)
    }

    /// Verify the Service receipt signature and relationship VC issuer proof against the same
    /// resolved Service issuer public key.
    pub fn verify_service_signatures(
        &self,
        service_issuer_public_key: &[u8; 32],
    ) -> Result<(), ServiceV2Error> {
        self.receipt.verify_signature(service_issuer_public_key)?;
        self.relationship_vc
            .verify_issuer_proof_signature(service_issuer_public_key)
    }
}

/// Digest input of a Service relationship recovery identity (`03` §11.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRelationshipRecoveryIdInput {
    /// ServiceID.
    pub service_id: String,
    /// PersonID.
    pub person_id: String,
    /// Previous relationship issuer (this ServiceID).
    pub previous_relationship_issuer: String,
    /// Previous relationship prefixed VC hash.
    pub previous_relationship_vc_hash: String,
    /// Previous relationship anchor id.
    pub previous_relationship_anchor_id: String,
}

impl ServiceRelationshipRecoveryIdInput {
    /// Validate field shapes.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        validate_did("service_id", &self.service_id)?;
        validate_person_id("person_id", &self.person_id)?;
        validate_did(
            "previous_relationship_issuer",
            &self.previous_relationship_issuer,
        )?;
        if self.previous_relationship_issuer != self.service_id {
            return Err(invalid(
                "previous_relationship_issuer",
                "must equal service_id",
            ));
        }
        validate_digest(
            "previous_relationship_vc_hash",
            &self.previous_relationship_vc_hash,
        )?;
        validate_text_value(
            "previous_relationship_anchor_id",
            &self.previous_relationship_anchor_id,
            512,
        )
    }
}

/// `recovery_id` from `03` §11.2.
pub fn service_relationship_recovery_id(
    input: &ServiceRelationshipRecoveryIdInput,
) -> Result<String, ServiceV2Error> {
    input.validate()?;
    Ok(content_digest(
        SERVICE_RELATIONSHIP_RECOVERY_ID_DOMAIN,
        input,
    )?)
}

/// Canonical Host proof payload/body of a Service relationship recovery request (`03` §11.1).
///
/// This is not a separately transmitted profile object: it is exactly the object covered by the
/// request's `host_execution_proof.payload_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRelationshipRecoveryRequestBody {
    /// ServiceID.
    pub service_id: String,
    /// PersonID.
    pub person_id: String,
    /// Current HostID.
    pub host_id: String,
    /// Current HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// Current HIA ID.
    pub hia_id: String,
    /// Current Person authority A.
    pub person_authority: String,
    /// Exact previous anchored relationship.
    pub previous_relationship: IssuedVcReference,
    /// Confirmation scope.
    pub scope: PersonRelationshipScope,
    /// Relation text (the same relation).
    pub relation: String,
    /// Requested claim labels.
    pub requested_claims: Vec<String>,
    /// Accepted Provider ids.
    pub accepted_provider_ids: Vec<String>,
    /// Minimum existing PersonAssurance label.
    pub minimum_assurance: PersonAssurance,
    /// Relationship validity in seconds.
    pub relationship_validity_secs: u64,
    /// Host/App-chosen single-use 64-lowercase-hex nonce.
    pub recovery_nonce: String,
    /// Canonical external address (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub address: Option<String>,
}

impl ServiceRelationshipRecoveryRequestBody {
    fn validate_fields(&self) -> Result<(), ServiceV2Error> {
        validate_did("service_id", &self.service_id)?;
        validate_person_id("person_id", &self.person_id)?;
        validate_ed25519_did_key("host_id", &self.host_id)?;
        validate_digest("host_key_binding_hash", &self.host_key_binding_hash)?;
        validate_hia_id("hia_id", &self.hia_id)?;
        validate_ed25519_did_key("person_authority", &self.person_authority)?;
        if self.person_authority == self.host_id {
            return Err(invalid("person_authority", "must differ from host_id"));
        }
        self.previous_relationship
            .validate("previous_relationship.vc_hash")?;
        if self.previous_relationship.issuer != self.service_id {
            return Err(invalid(
                "previous_relationship.issuer",
                "must equal the ServiceID",
            ));
        }
        validate_text_value("relation", &self.relation, 512)?;
        validate_claim_set("requested_claims", &self.requested_claims)?;
        validate_provider_id_set("accepted_provider_ids", &self.accepted_provider_ids)?;
        validate_assurance("minimum_assurance", &self.minimum_assurance)?;
        validate_relationship_validity(self.relationship_validity_secs)?;
        validate_nonce64("recovery_nonce", &self.recovery_nonce)?;
        match self.scope {
            PersonRelationshipScope::Person => {
                if self.address.is_some() {
                    return Err(invalid("address", "must be absent for person scope"));
                }
            }
            PersonRelationshipScope::Address => {
                let Some(address) = self.address.as_deref() else {
                    return Err(invalid("address", "is required for address scope"));
                };
                validate_canonical_address("address", address)?;
            }
        }
        Ok(())
    }

    /// Validate all recovery body field shapes.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        self.validate_fields()
    }

    /// Exact canonical bytes covered by the Host proof payload hash.
    pub fn host_proof_payload(&self) -> Result<Vec<u8>, ServiceV2Error> {
        self.validate_fields()?;
        canonical_object_bytes(self)
    }

    /// Exact `blake2b:` payload hash of the canonical Host proof payload.
    pub fn host_proof_payload_hash(&self) -> Result<String, ServiceV2Error> {
        Ok(crate::host::proof::payload_hash(
            &self.host_proof_payload()?,
        ))
    }

    /// Sign this body as a Host capability and return the closed recovery request.
    pub fn sign_host_proof(
        self,
        host_key_binding: HostKeyBinding,
        host_key_seed: &[u8; 32],
        issued_at: u64,
        nonce: impl Into<String>,
    ) -> Result<ServiceRelationshipRecoveryRequest, ServiceV2Error> {
        self.validate_fields()?;
        verify_host_key_binding(
            &host_key_binding,
            &self.host_id,
            &self.host_key_binding_hash,
            false,
            "ServiceRelationshipRecoveryRequest",
        )?;
        let payload = canonical_object_bytes(&self)?;
        let host_execution_proof = sign_host_proof_for_payload(
            SERVICE_RELATIONSHIP_RECOVERY_REQUEST_PROOF_PURPOSE,
            &payload,
            &host_key_binding,
            host_key_seed,
            issued_at,
            nonce.into(),
        )?;
        Ok(ServiceRelationshipRecoveryRequest {
            service_id: self.service_id,
            person_id: self.person_id,
            host_id: self.host_id,
            host_key_binding_hash: self.host_key_binding_hash,
            hia_id: self.hia_id,
            person_authority: self.person_authority,
            previous_relationship: self.previous_relationship,
            scope: self.scope,
            relation: self.relation,
            requested_claims: self.requested_claims,
            accepted_provider_ids: self.accepted_provider_ids,
            minimum_assurance: self.minimum_assurance,
            relationship_validity_secs: self.relationship_validity_secs,
            recovery_nonce: self.recovery_nonce,
            address: self.address,
            host_key_binding,
            host_execution_proof,
        })
    }
}

/// Host-authenticated Service relationship recovery request (`03` §11.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRelationshipRecoveryRequest {
    /// ServiceID.
    pub service_id: String,
    /// PersonID.
    pub person_id: String,
    /// Current HostID.
    pub host_id: String,
    /// Current HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// Current HIA ID.
    pub hia_id: String,
    /// Current Person authority A.
    pub person_authority: String,
    /// Exact previous anchored relationship.
    pub previous_relationship: IssuedVcReference,
    /// Confirmation scope.
    pub scope: PersonRelationshipScope,
    /// Relation text (the same relation).
    pub relation: String,
    /// Requested claim labels.
    pub requested_claims: Vec<String>,
    /// Accepted Provider ids.
    pub accepted_provider_ids: Vec<String>,
    /// Minimum existing PersonAssurance label.
    pub minimum_assurance: PersonAssurance,
    /// Relationship validity in seconds.
    pub relationship_validity_secs: u64,
    /// Host/App-chosen single-use nonce; no `attempt_no` is carried.
    pub recovery_nonce: String,
    /// Canonical external address (address scope only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub address: Option<String>,
    /// Exact current HostKeyBinding.
    pub host_key_binding: HostKeyBinding,
    /// HostKey proof purpose `aimail.service-relationship-recovery.request/v1`.
    pub host_execution_proof: HostExecutionProof,
}

impl ServiceRelationshipRecoveryRequest {
    /// Extract the canonical Host proof payload/body.
    pub fn body(&self) -> ServiceRelationshipRecoveryRequestBody {
        ServiceRelationshipRecoveryRequestBody {
            service_id: self.service_id.clone(),
            person_id: self.person_id.clone(),
            host_id: self.host_id.clone(),
            host_key_binding_hash: self.host_key_binding_hash.clone(),
            hia_id: self.hia_id.clone(),
            person_authority: self.person_authority.clone(),
            previous_relationship: self.previous_relationship.clone(),
            scope: self.scope,
            relation: self.relation.clone(),
            requested_claims: self.requested_claims.clone(),
            accepted_provider_ids: self.accepted_provider_ids.clone(),
            minimum_assurance: self.minimum_assurance.clone(),
            relationship_validity_secs: self.relationship_validity_secs,
            recovery_nonce: self.recovery_nonce.clone(),
            address: self.address.clone(),
        }
    }

    /// Exact canonical bytes covered by the Host proof.
    pub fn host_proof_payload(&self) -> Result<Vec<u8>, ServiceV2Error> {
        self.body().host_proof_payload()
    }

    /// Validate fields, HostKeyBinding and the Host execution proof.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        let body = self.body();
        body.validate_fields()?;
        verify_host_key_binding(
            &self.host_key_binding,
            &self.host_id,
            &self.host_key_binding_hash,
            false,
            "ServiceRelationshipRecoveryRequest",
        )?;
        verify_host_proof_binding(
            SERVICE_RELATIONSHIP_RECOVERY_REQUEST_PROOF_PURPOSE,
            &body.host_proof_payload()?,
            &self.host_execution_proof,
            &self.host_key_binding,
            &self.host_id,
            &self.host_key_binding_hash,
            "service_relationship_recovery_host_proof",
        )?;
        if self.recovery_nonce == self.host_execution_proof.nonce {
            return Err(invalid(
                "recovery_nonce",
                "must differ from the Host proof nonce",
            ));
        }
        Ok(())
    }

    /// Check the Host proof's first-processing future clock skew.
    pub fn validate_at(&self, now: u64) -> Result<(), ServiceV2Error> {
        self.validate()?;
        if self.host_execution_proof.issued_at
            > now.saturating_add(SERVICE_V2_FUTURE_CLOCK_SKEW_SECS)
        {
            return Err(invalid(
                "host_execution_proof.issued_at",
                "is more than 60 seconds ahead of the verifier clock",
            ));
        }
        Ok(())
    }

    /// Exact relationship recovery identity derived from the previous relationship.
    pub fn recovery_id(&self) -> Result<String, ServiceV2Error> {
        self.validate()?;
        service_relationship_recovery_id(&ServiceRelationshipRecoveryIdInput {
            service_id: self.service_id.clone(),
            person_id: self.person_id.clone(),
            previous_relationship_issuer: self.previous_relationship.issuer.clone(),
            previous_relationship_vc_hash: self.previous_relationship.vc_hash.clone(),
            previous_relationship_anchor_id: self.previous_relationship.anchor_id.clone(),
        })
    }
}

/// Aggregate status of a Service relationship recovery route response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceRelationshipRecoveryStatus {
    /// New request persisted; no current successor result exists.
    ConfirmationPending,
    /// The new request's normal confirmation completed and is current.
    Completed,
}

/// Closed Service relationship recovery route response (`03` §11.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRelationshipRecoveryResponse {
    /// Recovery identity.
    pub recovery_id: String,
    /// Current attempt number, starting at 1.
    pub attempt: u64,
    /// Aggregate status.
    pub status: ServiceRelationshipRecoveryStatus,
    /// Exact new signed ServiceConfirmation request v2.
    pub request: ServiceConfirmationRequest,
    /// QR for the new request.
    pub qr: ServiceConfirmationQr,
    /// Completed current confirmation result; present only for `completed`.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub confirmation_result: Option<ServiceConfirmationResult>,
}

impl ServiceRelationshipRecoveryResponse {
    /// Validate the recovery id, attempt, request/QR commitment and completed-result rules.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        validate_digest("recovery_id", &self.recovery_id)?;
        if self.attempt == 0 {
            return Err(invalid("attempt", "must be at least 1"));
        }
        self.request.validate()?;
        self.qr.verify_matches_request(&self.request)?;
        match self.status {
            ServiceRelationshipRecoveryStatus::ConfirmationPending => {
                if self.confirmation_result.is_some() {
                    return Err(invalid(
                        "confirmation_result",
                        "must be absent while status is confirmation_pending",
                    ));
                }
            }
            ServiceRelationshipRecoveryStatus::Completed => {
                let Some(result) = &self.confirmation_result else {
                    return Err(invalid(
                        "confirmation_result",
                        "is required when status is completed",
                    ));
                };
                result.validate_against_request(&self.request)?;
            }
        }
        Ok(())
    }
}

/// Exact anchored-successor report embedded in the `409
/// service_relationship_recovery_successor` error body (`03` §11.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRelationshipRecoverySuccessor {
    /// Current ServiceID and relationship VC issuer.
    pub issuer: String,
    /// Prefixed exact relationship VC hash.
    pub vc_hash: String,
    /// Exact IssuedVc relationship anchor id.
    pub anchor_id: String,
    /// Exactly `credential.person-service-relationship/v2`.
    pub profile: String,
    /// Exact historical Ed25519 `did:key` that signed the relationship VC.
    pub key_did: String,
    /// Exact permanent chain-owner authority-key registry binding for `key_did`.
    pub authority_key_binding: AuthorityKeyBinding,
    /// Complete exact signed relationship VC v2 from the issuance ledger row.
    pub relationship_vc: PersonServiceRelationshipV2,
}

impl ServiceRelationshipRecoverySuccessor {
    /// Validate the historical key/binding, lifetime coverage, VC hash/anchor and VC signature.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        validate_did("issuer", &self.issuer)?;
        validate_digest("vc_hash", &self.vc_hash)?;
        validate_text_value("anchor_id", &self.anchor_id, 512)?;
        validate_profile(
            "profile",
            &self.profile,
            PERSON_SERVICE_RELATIONSHIP_V2_PROFILE,
        )?;
        validate_ed25519_did_key("key_did", &self.key_did)?;
        self.authority_key_binding.validate()?;
        self.relationship_vc.validate()?;
        let vc = self.relationship_vc.credential();
        let claims = self.relationship_vc.claims();
        let Some(proof) = vc.proof.as_ref() else {
            return Err(invalid("relationship_vc.proof", "is required"));
        };
        if self.authority_key_binding.role != AuthorityKeyRole::ServiceIssuer
            || self.authority_key_binding.principal_kind != AuthorityPrincipalKind::Service
            || self.authority_key_binding.principal_id != self.issuer
            || self.authority_key_binding.key_did != self.key_did
            || self.authority_key_binding.verification_method.as_deref()
                != Some(proof.verification_method.as_str())
            || self.relationship_vc.claims().service_id != self.issuer
            || vc.issuer != self.issuer
            || self.profile != claims.profile
            || self.profile != PERSON_SERVICE_RELATIONSHIP_V2_PROFILE
            || self.vc_hash != self.relationship_vc.vc_hash_prefixed()?
            || self.anchor_id != self.relationship_vc.anchor_id()
        {
            return Err(invalid(
                "successor",
                "issuer/profile/key/binding/hash/anchor fields do not match the exact relationship VC",
            ));
        }
        if self.authority_key_binding.bound_at > claims.confirmed_at
            || self
                .authority_key_binding
                .retired_at
                .is_some_and(|retired_at| claims.confirmed_at >= retired_at)
        {
            return Err(invalid(
                "successor.authority_key_binding",
                "binding lifetime must cover the relationship signing time",
            ));
        }
        self.relationship_vc
            .verify_issuer_proof_signature_by_did_key(&self.key_did)
    }
}

/// Closed `409 service_relationship_recovery_successor` body (`03` §11.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRelationshipRecoverySuccessorReport {
    /// Exactly `service_relationship_recovery_successor`.
    pub error: String,
    /// Bounded human text (informative only).
    pub detail: String,
    /// Recovery identity.
    pub recovery_id: String,
    /// Current highest attempt number.
    pub attempt_no: u64,
    /// Exact anchored successor evidence.
    pub successor: ServiceRelationshipRecoverySuccessor,
}

impl ServiceRelationshipRecoverySuccessorReport {
    /// Validate the exact error code, bounded detail and embedded anchored-successor report.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        if self.error != "service_relationship_recovery_successor" {
            return Err(invalid(
                "error",
                "must equal service_relationship_recovery_successor",
            ));
        }
        validate_error_detail("detail", &self.detail)?;
        validate_digest("recovery_id", &self.recovery_id)?;
        if self.attempt_no == 0 {
            return Err(invalid("attempt_no", "must be at least 1"));
        }
        self.successor.validate()
    }
}

/// Generic Provider-ops error envelope (`03` §12.2).
///
/// The anchored-successor conflict uses the closed
/// [`ServiceRelationshipRecoverySuccessorReport`] instead of this generic shape. A terminal failed
/// Provider credential reissue job uses this envelope with
/// `error = "provider_credential_failed"` and no extra fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderOpsErrorEnvelope {
    /// Stable lowercase snake_case Provider-ops error code.
    pub error: String,
    /// Bounded human text, at most 512 bytes and control-character-free.
    pub detail: String,
}

impl ProviderOpsErrorEnvelope {
    /// Validate the error-code syntax and bounded detail rules.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        let mut bytes = self.error.bytes();
        let Some(first) = bytes.next() else {
            return Err(invalid(
                "error",
                "must be a non-empty lowercase snake_case code",
            ));
        };
        if !first.is_ascii_lowercase()
            || !bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        {
            return Err(invalid(
                "error",
                "must be a stable lowercase snake_case Provider-ops error code",
            ));
        }
        validate_error_detail("detail", &self.detail)
    }
}

/// Gateway address kind carried in GatewayAddressEvidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayAddressKind {
    /// External (non-Gateway-hosted) address.
    External,
}

/// Gateway email-binding state carried in GatewayAddressEvidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayEmailBindingState {
    /// Binding is active.
    Active,
    /// Binding is revoked.
    Revoked,
    /// Binding is expired.
    Expired,
}

/// Host lifecycle observation embedded in GatewayAddressEvidence (`04` §5.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayHostLifecycleObservation {
    /// HostID.
    pub host_id: String,
    /// HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// HIA ID.
    pub hia_id: String,
    /// HostClaim state; must be active for signed evidence.
    pub host_claim_state: HostClaimState,
    /// HIA state; must be active for signed evidence.
    pub hia_state: HiaState,
    /// Observation state version.
    pub state_version: u64,
    /// Observation audit id.
    pub audit_id: u64,
}

impl GatewayHostLifecycleObservation {
    fn validate(&self) -> Result<(), ServiceV2Error> {
        validate_ed25519_did_key("host_lifecycle.host_id", &self.host_id)?;
        validate_digest(
            "host_lifecycle.host_key_binding_hash",
            &self.host_key_binding_hash,
        )?;
        validate_hia_id("host_lifecycle.hia_id", &self.hia_id)?;
        if self.host_claim_state != HostClaimState::Active || self.hia_state != HiaState::Active {
            return Err(invalid(
                "host_lifecycle",
                "signed address evidence requires active HostClaim and active HIA",
            ));
        }
        Ok(())
    }
}

/// Gateway-issued external address evidence (`04` §5.5; consumed by `03` §8).
///
/// This type is owned by the Gateway contract but is defined here because no earlier did-sdk
/// module contains it and the ServiceConfirmation v2 response must embed the exact closed object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayAddressEvidence {
    /// Exactly [`GATEWAY_ADDRESS_EVIDENCE_PROFILE`].
    pub profile: String,
    /// Gateway ServiceID DID.
    pub gateway_service_id: String,
    /// Current Gateway address-authority issuer `did:key`.
    pub signer: String,
    /// Exactly `external`.
    pub address_kind: GatewayAddressKind,
    /// Canonical lower-case bare external addr-spec.
    pub address: String,
    /// HostID that owns the AddressHostBinding.
    pub owner_host_id: String,
    /// Exact existing immutable HostBindingClaims for the external address.
    pub address_host_binding_claims: HostBindingClaims,
    /// Exact claims binding hash.
    pub address_host_binding_hash: String,
    /// Active EmailBinding anchor id.
    pub email_binding_anchor_id: String,
    /// Prefixed exact EmailBindingVC hash.
    pub email_binding_vc_hash: String,
    /// Email binding state; signed evidence requires `active`.
    pub email_binding_state: GatewayEmailBindingState,
    /// Email binding expiry.
    pub email_binding_valid_until: u64,
    /// Host-only derived lifecycle observation.
    pub host_lifecycle: GatewayHostLifecycleObservation,
    /// Fresh Provider-ops request address-evidence nonce.
    pub nonce: String,
    /// Gateway signing time.
    pub issued_at: u64,
    /// Evidence expiry, at most 300 seconds after `issued_at`.
    pub expires_at: u64,
    /// Gateway address-authority signature over the object without `signature`.
    pub signature: String,
}

impl GatewayAddressEvidence {
    fn validate_fields(&self) -> Result<(), ServiceV2Error> {
        validate_profile("profile", &self.profile, GATEWAY_ADDRESS_EVIDENCE_PROFILE)?;
        validate_did("gateway_service_id", &self.gateway_service_id)?;
        validate_ed25519_did_key("signer", &self.signer)?;
        if self.address_kind != GatewayAddressKind::External {
            return Err(invalid("address_kind", "must equal external"));
        }
        validate_canonical_address("address", &self.address)?;
        validate_ed25519_did_key("owner_host_id", &self.owner_host_id)?;
        self.address_host_binding_claims.validate()?;
        if self.address_host_binding_claims.issuer != self.signer {
            return Err(invalid(
                "address_host_binding_claims.issuer",
                "must equal the Gateway evidence signer",
            ));
        }
        if self.signer == self.owner_host_id {
            return Err(invalid("signer", "must differ from owner_host_id"));
        }
        if self.signer == self.address_host_binding_claims.issuer_host.host_id {
            return Err(invalid(
                "signer",
                "must differ from the Gateway issuer Host",
            ));
        }
        if self.owner_host_id == self.address_host_binding_claims.issuer_host.host_id {
            return Err(invalid(
                "owner_host_id",
                "must differ from the Gateway issuer Host",
            ));
        }
        if self.address_host_binding_claims.subject_kind != "address"
            || self.address_host_binding_claims.subject_id != self.address
            || self.address_host_binding_claims.host_id != self.owner_host_id
            || self.address_host_binding_claims.role.is_some()
            || self.address_host_binding_claims.scope.is_some()
            || self.address_host_binding_claims.workspace.is_some()
            || self.address_host_binding_claims.binding_state
                != crate::host::HostBindingState::Active
        {
            return Err(invalid(
                "address_host_binding_claims",
                "must be active address claims for this owner Host and address with no role/scope/workspace",
            ));
        }
        if self.address_host_binding_claims.binding_hash()? != self.address_host_binding_hash {
            return Err(invalid(
                "address_host_binding_hash",
                "must equal the exact HostBindingClaims binding hash",
            ));
        }
        validate_text_value(
            "email_binding_anchor_id",
            &self.email_binding_anchor_id,
            512,
        )?;
        validate_digest("email_binding_vc_hash", &self.email_binding_vc_hash)?;
        if self.email_binding_state != GatewayEmailBindingState::Active {
            return Err(invalid(
                "email_binding_state",
                "signed active address evidence requires active",
            ));
        }
        self.host_lifecycle.validate()?;
        if self.host_lifecycle.host_id != self.owner_host_id
            || self.host_lifecycle.host_key_binding_hash
                != self
                    .address_host_binding_claims
                    .initial_host_key_binding_hash
        {
            return Err(invalid(
                "host_lifecycle",
                "must match the owner Host and AddressHostBinding HostKeyBinding pin",
            ));
        }
        validate_nonce64("nonce", &self.nonce)?;
        if self.issued_at == 0 {
            return Err(invalid("issued_at", "must be non-zero"));
        }
        if self.expires_at <= self.issued_at {
            return Err(invalid("expires_at", "must be greater than issued_at"));
        }
        if self.expires_at - self.issued_at > GATEWAY_ADDRESS_EVIDENCE_MAX_LIFETIME_SECS {
            return Err(invalid(
                "expires_at",
                "evidence lifetime must be at most 300 seconds",
            ));
        }
        if self.email_binding_valid_until <= self.issued_at {
            return Err(invalid(
                "email_binding_valid_until",
                "must be greater than the evidence issued_at",
            ));
        }
        validate_signature_hex("signature", &self.signature)
    }

    /// Exact bytes signed by the Gateway address-authority issuer.
    pub fn signing_input(&self) -> Result<Vec<u8>, ServiceV2Error> {
        let mut copy = self.clone();
        copy.signature = "00".repeat(64);
        copy.validate_fields()?;
        unsigned_signing_input(GATEWAY_ADDRESS_EVIDENCE_SIGNING_DOMAIN, &copy, "signature")
    }

    /// Validate all fields and the embedded Gateway issuer signature.
    pub fn validate(&self) -> Result<(), ServiceV2Error> {
        self.validate_fields()?;
        self.verify_signature()
    }

    /// Verify the embedded Gateway address-authority signature against `signer`.
    pub fn verify_signature(&self) -> Result<(), ServiceV2Error> {
        self.validate_fields()?;
        verify_signed_object_by_did(
            GATEWAY_ADDRESS_EVIDENCE_SIGNING_DOMAIN,
            self,
            &self.signer,
            "signature",
            &self.signature,
            "gateway_address_evidence",
        )
    }

    /// Sign the evidence as the Gateway address-authority issuer.
    pub fn sign(mut self, signer_seed: &[u8; 32]) -> Result<Self, ServiceV2Error> {
        let mut copy = self.clone();
        copy.signature = "00".repeat(64);
        copy.validate_fields()?;
        ensure_seed_matches("signer_seed", &self.signer, signer_seed)?;
        let unsigned = without_signature(&copy, "signature")?;
        self.signature = sign_object(
            GATEWAY_ADDRESS_EVIDENCE_SIGNING_DOMAIN,
            &unsigned,
            signer_seed,
        )?;
        self.validate()?;
        Ok(self)
    }

    /// First-processing time windows, email-binding currentness and claim active check.
    pub fn validate_at(&self, now: u64) -> Result<(), ServiceV2Error> {
        self.validate()?;
        if self.issued_at > now.saturating_add(SERVICE_V2_FUTURE_CLOCK_SKEW_SECS) {
            return Err(invalid(
                "issued_at",
                "is more than 60 seconds ahead of the verifier clock",
            ));
        }
        if now >= self.expires_at {
            return Err(invalid("expires_at", "evidence has expired"));
        }
        if self.issued_at < now.saturating_sub(GATEWAY_ADDRESS_EVIDENCE_MAX_LIFETIME_SECS) {
            return Err(invalid(
                "issued_at",
                "is older than 300 seconds at the verifier clock",
            ));
        }
        if self.email_binding_valid_until <= now {
            return Err(invalid(
                "email_binding_valid_until",
                "has elapsed at the verifier clock",
            ));
        }
        if !self.address_host_binding_claims.is_active_at(now) {
            return Err(invalid(
                "address_host_binding_claims",
                "is not active at the verifier clock",
            ));
        }
        Ok(())
    }
}

/// Digest of the complete signed Gateway address evidence (`03` §7.2).
pub fn gateway_address_evidence_hash(
    evidence: &GatewayAddressEvidence,
) -> Result<String, ServiceV2Error> {
    evidence.validate_fields()?;
    Ok(content_digest(
        GATEWAY_ADDRESS_EVIDENCE_DIGEST_DOMAIN,
        evidence,
    )?)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::email_binding_vc::EMAIL_BINDING_VC_ISSUE_PURPOSE;
    use crate::host::key_binding::sign_host_key_binding;
    use crate::host::{
        HOST_KEY_BINDING_PROFILE, HOST_ROOT_SCHEME, HostBindingAuthorityProof, HostBindingState,
    };
    use crate::host_lifecycle::{
        HOST_LIFECYCLE_STATUS_PROFILE, HOST_RESERVATION_PROFILE, HostBootstrapBinding, HostClaim,
        HostLifecycleStatus, HostReservation, HostReservationBody,
        PROVIDER_RESERVATION_AUTHORIZATION_PROFILE, ProviderReservationAuthorization,
        ReservationKind,
    };
    use crate::issuance_policy::IssuanceReason;
    use crate::issuance_v2::{IssuanceAnchorRef, IssuedCredentialRef, PredecessorCredentialRef};
    use crate::person_control::{InitialRegistrationBody, PersonActiveHost, PersonControlState};
    use crate::types::Proof;
    use serde_json::json;

    const HOST: u8 = 0x21;
    const PERSON_A: u8 = 0x22;
    const PERSON_R: u8 = 0x23;
    const PROVIDER: u8 = 0x24;
    const SERVICE: u8 = 0x25;
    const GATEWAY: u8 = 0x26;
    const CHAIN: u8 = 0x27;
    const OTHER: u8 = 0x28;
    const GATEWAY_HOST: u8 = 0x29;
    const PROVIDER_ID: &str = "test-provider";
    const PROVIDER_SERVICE_ID: &str = "did:web:provider.example";
    const PROVIDER_METHOD: &str = "did:web:provider.example#person-issuer";
    const SERVICE_ID: &str = "did:web:service.example";
    const SERVICE_METHOD: &str = "did:web:service.example#issuer";
    const GATEWAY_ID: &str = "did:web:gateway.example";
    const PERSON_ID: &str = "person:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const RESERVATION_ID: &str =
        "reservation:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const HIA_ID: &str = "0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
    const PROVIDER_ANCHOR_ID: &str = "anchor:provider-credential-1";
    const RELATIONSHIP_ANCHOR_ID: &str = "anchor:service-relationship-1";
    const EMAIL_ANCHOR_ID: &str = "anchor:email-binding-1";
    const ADDRESS: &str = "alice@example.com";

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

    fn public(tag: u8) -> [u8; 32] {
        crate::crypto::ed25519::public_key_from_seed(&s(tag))
    }

    fn host_binding_for(seed_tag: u8, issued_at: u64, valid_until: Option<u64>) -> HostKeyBinding {
        let mut binding = HostKeyBinding {
            profile: HOST_KEY_BINDING_PROFILE.to_string(),
            host_id: d(seed_tag),
            issued_at,
            valid_from: Some(issued_at),
            valid_until,
            host_root_scheme: HOST_ROOT_SCHEME,
            host_fingerprint_provider: "test.provider".to_string(),
            signature: Vec::new(),
        };
        binding.signature = sign_host_key_binding(&binding, &s(seed_tag));
        binding
    }

    fn host_binding(issued_at: u64, valid_until: Option<u64>) -> HostKeyBinding {
        host_binding_for(HOST, issued_at, valid_until)
    }

    fn host_execution_proof_signed(
        binding: &HostKeyBinding,
        host_key_seed: &[u8; 32],
        purpose: &str,
        payload: &[u8],
        issued_at: u64,
        nonce: String,
    ) -> HostExecutionProof {
        let mut proof = HostExecutionProof {
            profile: HOST_EXECUTION_PROOF_PROFILE.to_string(),
            purpose: purpose.to_string(),
            payload_hash: crate::host::proof::payload_hash(payload),
            host_id: binding.host_id.clone(),
            host_key_binding_hash: binding.binding_hash(),
            issued_at,
            nonce,
            signature: vec![0u8; 64],
        };
        proof.signature = ed25519::sign_with_seed(host_key_seed, &proof.signing_input());
        proof
    }

    fn host_execution_proof(
        binding: &HostKeyBinding,
        purpose: &str,
        payload: &[u8],
        issued_at: u64,
        nonce: String,
    ) -> HostExecutionProof {
        host_execution_proof_signed(binding, &s(HOST), purpose, payload, issued_at, nonce)
    }

    fn sign_vc(vc: &mut VerifiableCredential, seed: &[u8; 32], method: &str, created: u64) {
        let input = crate::vc::vc_signing_input(vc).unwrap();
        let signature = ed25519::sign_with_seed(seed, &input);
        vc.proof = Some(Proof {
            type_: "Ed25519Signature2020".to_string(),
            created,
            verification_method: method.to_string(),
            jws: crate::keyvault_core::crypto::base58::encode(&signature),
        });
    }

    fn authorization_request() -> ProviderReservationAuthorizationRequest {
        let binding = host_binding(100, None);
        let body = ProviderReservationAuthorizationRequestBody {
            provider_id: PROVIDER_ID.to_string(),
            provider_service_id: PROVIDER_SERVICE_ID.to_string(),
            verification_method: PROVIDER_METHOD.to_string(),
            reservation_nonce: nonce(0x11),
            person_id: PERSON_ID.to_string(),
            person_authority: d(PERSON_A),
            recovery_authority: d(PERSON_R),
            host_id: d(HOST),
            host_key_binding_hash: binding.binding_hash(),
        };
        ProviderReservationAuthorizationRequest {
            body,
            host_key_binding: binding,
            person_authority_signature: String::new(),
            recovery_authority_signature: String::new(),
            host_key_signature: String::new(),
        }
        .sign_person_authority(&s(PERSON_A))
        .unwrap()
        .sign_recovery_authority(&s(PERSON_R))
        .unwrap()
        .sign_host_key(&s(HOST))
        .unwrap()
    }

    struct ProviderCredentialFixture {
        credential: PersonIdentityCredential,
        receipt: IssuanceReceipt,
        issuance_id: String,
        host_binding: HostKeyBinding,
        pcs_epoch: u64,
    }

    fn provider_credential_fixture() -> ProviderCredentialFixture {
        provider_credential_fixture_with_epoch(1)
    }

    fn provider_credential_fixture_with_epoch(pcs_epoch: u64) -> ProviderCredentialFixture {
        let binding = host_binding(100, None);
        let pcs = ProviderPcsIdentity {
            person_id: PERSON_ID.to_string(),
            pcs_epoch,
            host_id: d(HOST),
            host_key_binding_hash: binding.binding_hash(),
            hia_id: HIA_ID.to_string(),
            person_authority: d(PERSON_A),
            recovery_authority: d(PERSON_R),
        };
        let pcs_digest = pcs_identity_digest(&pcs).unwrap();
        let issuance_id = credential_issuance_id(&CredentialIssuanceIdInput {
            provider_id: PROVIDER_ID.to_string(),
            issuance_kind: CredentialIssuanceKind::Enrollment,
            reservation_id: Some(RESERVATION_ID.to_string()),
            reserved_hia_id: Some(HIA_ID.to_string()),
            pcs_identity_digest: pcs_digest,
            previous_credential_vc_hash: None,
            credential_profile: PERSON_IDENTITY_CREDENTIAL_PROFILE.to_string(),
        })
        .unwrap();
        let subject = json!({
            "profile": PERSON_IDENTITY_CREDENTIAL_PROFILE,
            "person_id": PERSON_ID,
            "person_authority": d(PERSON_A),
            "host_id": d(HOST),
            "assurance": "phase1-simple",
            "recovery_authority": d(PERSON_R),
        });
        let expiration = "2030-01-01T00:00:00Z";
        let mut vc = VerifiableCredential {
            context: vec!["https://www.w3.org/ns/credentials/v2".to_string()],
            id: provider_credential_vc_id(&issuance_id).unwrap(),
            types: vec![
                "VerifiableCredential".to_string(),
                "PersonIdentityCredential".to_string(),
            ],
            issuer: PROVIDER_SERVICE_ID.to_string(),
            issuance_date: "2027-01-02T00:00:00Z".to_string(),
            expiration_date: Some(expiration.to_string()),
            credential_subject: subject,
            credential_status: None,
            proof: None,
            anchor_id: Some(PROVIDER_ANCHOR_ID.to_string()),
            host_proof: None,
        };
        sign_vc(&mut vc, &s(PROVIDER), PROVIDER_METHOD, 900);
        let credential = PersonIdentityCredential::try_from_credential(vc).unwrap();
        let valid_until =
            crate::issuance_policy::requested_valid_until_from_rfc3339(expiration).unwrap();
        let receipt = IssuanceReceipt {
            profile: PERSON_IDENTITY_CREDENTIAL_PROFILE.to_string(),
            policy_id: "aimail.phase1.issuance-policy".to_string(),
            policy_version: 1,
            issuance_reason: IssuanceReason::Fresh,
            predecessor: None,
            authorization_digest: None,
            new_credential: IssuedCredentialRef {
                vc_hash: crate::vc_hash(credential.credential()).unwrap(),
                issuer: PROVIDER_SERVICE_ID.to_string(),
                credential_type: PERSON_IDENTITY_CREDENTIAL_TYPE.to_string(),
            },
            new_anchor: Some(IssuanceAnchorRef {
                anchor_id: PROVIDER_ANCHOR_ID.to_string(),
                payload_hash: Some(credential.anchor_payload_hash().unwrap()),
            }),
            effective_valid_until: Some(valid_until),
        };
        ProviderCredentialFixture {
            credential,
            receipt,
            issuance_id,
            host_binding: binding,
            pcs_epoch,
        }
    }

    fn provider_acceptance(fixture: &ProviderCredentialFixture) -> ProviderCredentialAcceptance {
        ProviderCredentialAcceptance {
            provider_id: PROVIDER_ID.to_string(),
            provider_service_id: PROVIDER_SERVICE_ID.to_string(),
            verification_method: PROVIDER_METHOD.to_string(),
            credential_issuance_id: fixture.issuance_id.clone(),
            credential_profile: PERSON_IDENTITY_CREDENTIAL_PROFILE.to_string(),
            credential_issuer: PROVIDER_SERVICE_ID.to_string(),
            credential_vc_hash: prefixed_vc_hash(fixture.credential.credential()).unwrap(),
            credential_anchor_id: PROVIDER_ANCHOR_ID.to_string(),
            issuance_receipt_digest: issuance_receipt_digest(&fixture.receipt).unwrap(),
            person_id: PERSON_ID.to_string(),
            host_id: d(HOST),
            host_key_binding_hash: fixture.host_binding.binding_hash(),
            hia_id: HIA_ID.to_string(),
            person_authority: d(PERSON_A),
            pcs_epoch: fixture.pcs_epoch,
            pcs_state_digest: digest(0x33),
            acceptance_nonce: nonce(0x44),
            issued_at: 1000,
            expires_at: 1300,
            signature: String::new(),
        }
        .sign(&s(PERSON_A))
        .unwrap()
    }

    fn person_host_binding(host_binding: &HostKeyBinding, valid_from: u64) -> PersonHostBinding {
        let claims = HostBindingClaims {
            issuer: d(PERSON_A),
            subject_kind: PERSON_HOST_BINDING_SUBJECT_KIND.to_string(),
            subject_id: PERSON_ID.to_string(),
            host_id: d(HOST),
            role: None,
            scope: None,
            workspace: None,
            valid_from,
            valid_until: Some(10_000),
            binding_state: HostBindingState::Active,
            initial_host_key_binding_hash: host_binding.binding_hash(),
            issuer_host: HostRef::from_binding(host_binding),
        };
        let input = claims.signing_input().unwrap();
        let authority_signature = ed25519::sign_with_seed(&s(PERSON_A), &input);
        let principal = PrincipalHostBinding {
            profile: HOST_PRINCIPAL_BINDING_PROFILE.to_string(),
            authority_proof: HostBindingAuthorityProof::did_key_ed25519(
                &d(PERSON_A),
                &hex::encode(authority_signature),
            ),
            issuer_host_proof: host_execution_proof(
                host_binding,
                HOST_BINDING_ISSUE_PURPOSE,
                &input,
                900,
                nonce(0x51),
            ),
            host_acceptance: host_execution_proof(
                host_binding,
                HOST_BINDING_ACCEPT_PURPOSE,
                &input,
                900,
                nonce(0x52),
            ),
            claims,
        };
        PersonHostBinding::from_principal_host_binding(principal).unwrap()
    }

    struct EnrollmentFixture {
        host_binding: HostKeyBinding,
        authorization: ProviderReservationAuthorization,
        binding: HostBootstrapBinding,
        acceptance: HostBootstrapAcceptance,
        hia: HostIdentityAnchorV3,
        initial_body: InitialRegistrationBody,
        initial_registration: HostInitialRegistration,
    }

    fn enrollment_fixture() -> EnrollmentFixture {
        enrollment_fixture_for(HOST, 0x11)
    }

    fn enrollment_fixture_for(host_tag: u8, nonce_tag: u8) -> EnrollmentFixture {
        let host_binding = host_binding_for(host_tag, 100, None);
        let authorization = ProviderReservationAuthorization {
            profile: PROVIDER_RESERVATION_AUTHORIZATION_PROFILE.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            provider_service_id: PROVIDER_SERVICE_ID.to_string(),
            verification_method: PROVIDER_METHOD.to_string(),
            reservation_nonce: nonce(nonce_tag),
            person_id: PERSON_ID.to_string(),
            person_authority: d(PERSON_A),
            recovery_authority: d(PERSON_R),
            host_id: d(host_tag),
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
            host_id: d(host_tag),
            host_key_binding_hash: host_binding.binding_hash(),
            person_id: PERSON_ID.to_string(),
            person_authority: d(PERSON_A),
            recovery_authority: d(PERSON_R),
            reservation_nonce: nonce(nonce_tag),
            provider_id: Some(PROVIDER_ID.to_string()),
            provider_authorization: Some(authorization.clone()),
            provider_authorization_digest: Some(
                authorization.provider_authorization_digest().unwrap(),
            ),
            previous_epoch: None,
            previous_state_digest: None,
        };
        let reservation = HostReservation::sign_enrollment(
            body,
            host_binding.clone(),
            &s(PERSON_A),
            &s(PERSON_R),
            &s(host_tag),
        )
        .unwrap();
        let binding = reservation.build_bootstrap_binding(200, &s(CHAIN)).unwrap();
        let acceptance = HostBootstrapAcceptance::for_binding(
            &binding,
            PERSON_ID.to_string(),
            d(PERSON_A),
            d(PERSON_R),
            210,
            &s(host_tag),
        )
        .unwrap();
        let hia =
            HostIdentityAnchorV3::for_acceptance(&acceptance, &binding, &s(host_tag)).unwrap();
        let initial_body = InitialRegistrationBody {
            provider_id: PROVIDER_ID.to_string(),
            person_id: PERSON_ID.to_string(),
            canonical_nickname: "alice".to_string(),
            active_host: PersonActiveHost {
                host_id: d(host_tag),
                host_key_binding_hash: host_binding.binding_hash(),
                hia_id: binding.reserved_hia_id.clone(),
                person_authority: d(PERSON_A),
            },
            recovery_authority: d(PERSON_R),
        };
        let host_acceptance = initial_body.sign_host_acceptance(&s(host_tag)).unwrap();
        let initial_registration = HostInitialRegistration {
            body: initial_body.clone(),
            host_key_acceptance_signature: host_acceptance,
        };
        EnrollmentFixture {
            host_binding,
            authorization,
            binding,
            acceptance,
            hia,
            initial_body,
            initial_registration,
        }
    }

    fn activation_request(fixture: &EnrollmentFixture) -> EnrollmentActivationRequest {
        EnrollmentActivationRequest {
            reservation_id: fixture.binding.reservation_id.clone(),
            host_identity_anchor: fixture.hia.clone(),
            host_bootstrap_acceptance: fixture.acceptance.clone(),
            initial_registration: fixture.initial_registration.clone(),
        }
    }

    fn active_claim(fixture: &EnrollmentFixture) -> HostClaim {
        HostClaim {
            profile: HOST_LIFECYCLE_STATUS_PROFILE.to_string(),
            host_id: fixture.host_binding.host_id.clone(),
            host_key_binding_hash: fixture.host_binding.binding_hash(),
            person_id: PERSON_ID.to_string(),
            reservation_kind: ReservationKind::Enrollment,
            provider_id: Some(PROVIDER_ID.to_string()),
            provider_authorization_digest: Some(
                fixture
                    .authorization
                    .provider_authorization_digest()
                    .unwrap(),
            ),
            person_authority: d(PERSON_A),
            recovery_authority: d(PERSON_R),
            hia_id: fixture.binding.reserved_hia_id.clone(),
            reservation_id: fixture.binding.reservation_id.clone(),
            state: HostClaimState::Active,
            reserved_at: fixture.binding.issued_at,
            activated_at: Some(300),
            retired_at: None,
            retirement_reason: None,
            retirement_id: None,
        }
    }

    fn activation_receipt(
        fixture: &EnrollmentFixture,
        state_version: u64,
        audit_id: u64,
    ) -> HostProof {
        let payload = HostEnrollmentActivationReceiptPayload {
            person_control_state: PersonControlState::initial(&fixture.initial_body).unwrap(),
            host_claim: active_claim(fixture),
            host_identity_anchor: fixture.hia.clone(),
            state_version,
            audit_id,
        };
        HostProof::sign(
            serde_json::to_value(payload).unwrap(),
            HOST_ENROLLMENT_ACTIVATION_RECEIPT_PROOF_DOMAIN,
            &nonce(0x61),
            300,
            &s(CHAIN),
        )
        .unwrap()
    }

    fn currentness_bundle_proof(
        fixture: &EnrollmentFixture,
        state_version: u64,
        audit_id: u64,
    ) -> HostProof {
        let host_lifecycle = HostLifecycleStatus {
            profile: HOST_LIFECYCLE_STATUS_PROFILE.to_string(),
            host_id: fixture.host_binding.host_id.clone(),
            host_key_binding_hash: fixture.host_binding.binding_hash(),
            hia_id: fixture.binding.reserved_hia_id.clone(),
            host_claim_state: HostClaimState::Active,
            hia_state: Some(HiaState::Active),
            retirement_id: None,
            state_version,
            audit_id,
        };
        let bundle = HostCurrentnessBundle {
            profile: PERSON_HOST_CURRENTNESS_PROFILE.to_string(),
            person_id: PERSON_ID.to_string(),
            state_version,
            audit_id,
            person_control_state: PersonControlState::initial(&fixture.initial_body).unwrap(),
            host_claim: active_claim(fixture),
            host_identity_anchor: fixture.hia.clone(),
            host_bootstrap_acceptance: fixture.acceptance.clone(),
            host_lifecycle,
        };
        bundle.validate().unwrap();
        HostProof::sign(
            serde_json::to_value(bundle).unwrap(),
            PERSON_HOST_CURRENTNESS_PROOF_DOMAIN,
            &nonce(0x62),
            300,
            &s(CHAIN),
        )
        .unwrap()
    }

    fn terminal_currentness_evidence(
        fixture: &EnrollmentFixture,
        state: HiaState,
        nonce_tag: u8,
    ) -> ActivationEvidence {
        let proof = currentness_bundle_proof(fixture, 300, 400);
        let mut bundle: HostCurrentnessBundle = proof.decode_payload().unwrap();
        bundle.host_lifecycle.hia_state = Some(state);
        bundle.validate_lifecycle().unwrap();
        let proof = HostProof::sign(
            serde_json::to_value(bundle).unwrap(),
            PERSON_HOST_CURRENTNESS_PROOF_DOMAIN,
            &nonce(nonce_tag),
            300,
            &s(CHAIN),
        )
        .unwrap();
        ActivationEvidence {
            kind: ActivationEvidenceKind::HostCurrentnessBundle,
            digest: activation_evidence_digest(&proof).unwrap(),
            state_version: 300,
            audit_id: 400,
            host_currentness_bundle: proof,
        }
    }

    fn signed_provider_activation(fixture: &EnrollmentFixture) -> ProviderHostActivation {
        activation_request(fixture)
            .into_unsigned_provider_host_activation(
                PROVIDER_ID,
                PROVIDER_SERVICE_ID,
                PROVIDER_METHOD,
            )
            .unwrap()
            .sign(&s(PROVIDER))
            .unwrap()
    }

    #[test]
    fn provider_authorization_request_signs_exact_body_and_rejects_role_swaps() {
        let request = authorization_request();
        request.validate().unwrap();
        assert_eq!(request.body.person_authority, d(PERSON_A));
        assert_eq!(request.body.recovery_authority, d(PERSON_R));
        assert_eq!(request.body.host_id, d(HOST));

        let expected_person_input = {
            let mut bytes = PROVIDER_RESERVATION_AUTHORIZATION_PERSON_AUTHORITY_DOMAIN
                .as_bytes()
                .to_vec();
            bytes.push(0);
            bytes.extend_from_slice(
                canonical_json(&serde_json::to_value(&request.body).unwrap()).as_bytes(),
            );
            bytes
        };
        assert_eq!(
            request.body.person_authority_signing_input().unwrap(),
            expected_person_input
        );
        assert!(
            request
                .body
                .person_authority_signing_input()
                .unwrap()
                .starts_with(
                    format!("{PROVIDER_RESERVATION_AUTHORIZATION_PERSON_AUTHORITY_DOMAIN}\0")
                        .as_bytes()
                )
        );
        assert!(
            request
                .body
                .recovery_authority_signing_input()
                .unwrap()
                .starts_with(
                    format!("{PROVIDER_RESERVATION_AUTHORIZATION_RECOVERY_AUTHORITY_DOMAIN}\0")
                        .as_bytes()
                )
        );
        assert!(request.body.host_key_signing_input().unwrap().starts_with(
            format!("{PROVIDER_RESERVATION_AUTHORIZATION_HOST_KEY_DOMAIN}\0").as_bytes()
        ));
        assert_eq!(
            request.request_digest().unwrap(),
            provider_authorization_request_digest(&request).unwrap()
        );
        assert!(request.request_digest().unwrap().starts_with("blake2b:"));
        assert_eq!(request.request_digest().unwrap().len(), 72);

        // Moving signatures between the A0/R0/HostKey roles is rejected.
        let mut moved = request.clone();
        moved.person_authority_signature = request.recovery_authority_signature.clone();
        assert!(moved.validate().is_err());
        let mut moved = request.clone();
        moved.recovery_authority_signature = request.host_key_signature.clone();
        assert!(moved.validate().is_err());
        let mut moved = request.clone();
        moved.host_key_signature = request.person_authority_signature.clone();
        assert!(moved.validate().is_err());

        // A signature over the same body under the wrong domain is rejected.
        let wrong_domain = sign_object(
            SERVICE_CONFIRMATION_RESPONSE_PROFILE,
            &request.body,
            &s(PERSON_A),
        )
        .unwrap();
        let mut wrong = request.clone();
        wrong.person_authority_signature = wrong_domain;
        assert!(wrong.validate().is_err());

        // A different signer key cannot fill a role.
        let wrong_signer = sign_object(
            PROVIDER_RESERVATION_AUTHORIZATION_PERSON_AUTHORITY_DOMAIN,
            &request.body,
            &s(PERSON_R),
        )
        .unwrap();
        let mut wrong = request.clone();
        wrong.person_authority_signature = wrong_signer;
        assert!(wrong.validate().is_err());

        // Signing helpers refuse a seed that does not own the named role key.
        assert!(request.body.sign_person_authority(&s(OTHER)).is_err());
        assert!(request.body.sign_recovery_authority(&s(PERSON_A)).is_err());
        assert!(request.body.sign_host_key(&s(OTHER)).is_err());

        // Uppercase/odd signature encodings are rejected.
        let mut uppercase = request.clone();
        uppercase.person_authority_signature = uppercase.person_authority_signature.to_uppercase();
        assert!(uppercase.validate().is_err());
        let mut short = request.clone();
        short.person_authority_signature.truncate(126);
        assert!(short.validate().is_err());
    }

    #[test]
    fn provider_authorization_request_closed_shapes_and_profile_host_binding_rules() {
        let request = authorization_request();
        let mut value = serde_json::to_value(&request).unwrap();
        value["extra"] = json!(true);
        assert!(serde_json::from_value::<ProviderReservationAuthorizationRequest>(value).is_err());

        let mut null_optional = serde_json::to_value(&request).unwrap();
        null_optional["host_key_binding"]["valid_until"] = Value::Null;
        // HostKeyBinding retains its existing optional encoding (null allowed).
        assert!(
            serde_json::from_value::<ProviderReservationAuthorizationRequest>(null_optional)
                .is_ok()
        );

        let mut value = serde_json::to_value(&request).unwrap();
        value["body"]["extra"] = json!("x");
        assert!(serde_json::from_value::<ProviderReservationAuthorizationRequest>(value).is_err());

        // A Profile Host binding with a non-null valid_until is rejected.
        let future_binding = host_binding(100, Some(500));
        let mut invalid_binding = request.clone();
        invalid_binding.host_key_binding = future_binding;
        assert!(invalid_binding.validate().is_err());

        // A HostKeyBinding hash or host_id mismatch is rejected.
        let mut wrong_hash = request.clone();
        wrong_hash.host_key_binding = host_binding(101, None);
        assert!(wrong_hash.validate().is_err());

        // A0/R0/HostKey must be distinct Ed25519 did:key values.
        let mut duplicate = request.clone();
        duplicate.body.recovery_authority = duplicate.body.person_authority.clone();
        assert!(duplicate.validate().is_err());
        duplicate.body.recovery_authority = d(PERSON_R);
        duplicate.body.host_id = duplicate.body.person_authority.clone();
        assert!(duplicate.validate().is_err());

        // The body has no issued_at/expires_at and refuses shape violations.
        let mut value = serde_json::to_value(&request).unwrap();
        value["body"]["issued_at"] = json!(1);
        assert!(serde_json::from_value::<ProviderReservationAuthorizationRequest>(value).is_err());
        let mut body = request.body.clone();
        body.reservation_nonce = nonce(0xab).to_uppercase();
        assert!(body.validate().is_err());
        body.reservation_nonce = "11".repeat(31);
        assert!(body.validate().is_err());
    }

    #[test]
    fn provider_pcs_and_credential_issuance_identities_are_deterministic() {
        let fixture = provider_credential_fixture();
        let pcs = ProviderPcsIdentity {
            person_id: PERSON_ID.to_string(),
            pcs_epoch: 1,
            host_id: d(HOST),
            host_key_binding_hash: fixture.host_binding.binding_hash(),
            hia_id: HIA_ID.to_string(),
            person_authority: d(PERSON_A),
            recovery_authority: d(PERSON_R),
        };
        let first = pcs_identity_digest(&pcs).unwrap();
        assert_eq!(first, pcs_identity_digest(&pcs).unwrap());
        assert_ne!(first, digest(0x00));
        let mut changed = pcs.clone();
        changed.recovery_authority = d(OTHER);
        assert_ne!(first, pcs_identity_digest(&changed).unwrap());
        let mut epoch_two = pcs.clone();
        epoch_two.pcs_epoch = 2;
        let epoch_two_digest = pcs_identity_digest(&epoch_two).unwrap();
        assert_ne!(first, epoch_two_digest);
        let mut wrong_epoch = pcs.clone();
        wrong_epoch.pcs_epoch = 0;
        assert!(pcs_identity_digest(&wrong_epoch).is_err());

        let input = CredentialIssuanceIdInput {
            provider_id: PROVIDER_ID.to_string(),
            issuance_kind: CredentialIssuanceKind::Enrollment,
            reservation_id: Some(RESERVATION_ID.to_string()),
            reserved_hia_id: Some(HIA_ID.to_string()),
            pcs_identity_digest: first,
            previous_credential_vc_hash: None,
            credential_profile: PERSON_IDENTITY_CREDENTIAL_PROFILE.to_string(),
        };
        let issuance_id = credential_issuance_id(&input).unwrap();
        assert_eq!(issuance_id, fixture.issuance_id);
        assert_eq!(
            credential_issuance_id(&input).unwrap(),
            credential_issuance_id(&input).unwrap()
        );
        assert_eq!(
            provider_credential_anchor_idempotency_key(&issuance_id).unwrap(),
            format!(
                "{}{}",
                PROVIDER_CREDENTIAL_ANCHOR_IDEMPOTENCY_KEY_PREFIX,
                issuance_id.strip_prefix("blake2b:").unwrap()
            )
        );
        assert_eq!(
            provider_credential_vc_id(&issuance_id).unwrap(),
            format!(
                "{}{}",
                PROVIDER_CREDENTIAL_PLANNED_VC_ID_PREFIX,
                issuance_id.strip_prefix("blake2b:").unwrap()
            )
        );
        assert!(provider_credential_anchor_idempotency_key("blake2b:bad").is_err());
        assert!(provider_credential_vc_id("not-a-digest").is_err());

        // Kind-dependent presence rules.
        let mut enrollment_with_previous = input.clone();
        enrollment_with_previous.previous_credential_vc_hash = Some(digest(0x12));
        assert!(credential_issuance_id(&enrollment_with_previous).is_err());
        let mut recovery_initial = input.clone();
        recovery_initial.issuance_kind = CredentialIssuanceKind::RecoveryInitial;
        recovery_initial.reservation_id = None;
        recovery_initial.reserved_hia_id = None;
        let id = credential_issuance_id(&recovery_initial).unwrap();
        assert_ne!(id, issuance_id);
        recovery_initial.previous_credential_vc_hash = Some(digest(0x13));
        assert!(credential_issuance_id(&recovery_initial).is_err());
        let mut reissue = CredentialIssuanceIdInput {
            provider_id: PROVIDER_ID.to_string(),
            issuance_kind: CredentialIssuanceKind::ProviderReissue,
            reservation_id: None,
            reserved_hia_id: None,
            pcs_identity_digest: pcs_identity_digest(&pcs).unwrap(),
            previous_credential_vc_hash: Some(digest(0x13)),
            credential_profile: PERSON_IDENTITY_CREDENTIAL_PROFILE.to_string(),
        };
        assert!(credential_issuance_id(&reissue).is_ok());
        reissue.previous_credential_vc_hash = None;
        assert!(credential_issuance_id(&reissue).is_err());

        let reissue_auth = ProviderCredentialReissueAuthorizationInput {
            provider_id: PROVIDER_ID.to_string(),
            person_id: PERSON_ID.to_string(),
            pcs_identity_digest: pcs_identity_digest(&pcs).unwrap(),
            previous_credential_vc_hash: digest(0x13),
            reason: ProviderCredentialReissueReason::ProviderCurrentness,
        };
        let auth_digest = provider_credential_reissue_authorization_digest(&reissue_auth).unwrap();
        assert_eq!(
            auth_digest,
            provider_credential_reissue_authorization_digest(&reissue_auth).unwrap()
        );
        assert_eq!(auth_digest.len(), 72);
        assert_eq!(
            issuance_receipt_digest(&fixture.receipt).unwrap(),
            issuance_receipt_digest(&fixture.receipt).unwrap()
        );
    }

    #[test]
    fn terminal_hia_fallback_rejects_credential_members_but_active_hia_allows_them() {
        let fixture = enrollment_fixture();
        let expected_digest = fixture
            .authorization
            .provider_authorization_digest()
            .unwrap();
        let activation = signed_provider_activation(&fixture);
        let provider = provider_credential_fixture();

        let revoked_evidence = terminal_currentness_evidence(&fixture, HiaState::Revoked, 0x63);
        let terminal_revoked = EnrollmentActivationResponse {
            reservation_id: fixture.binding.reservation_id.clone(),
            reserved_hia_id: fixture.binding.reserved_hia_id.clone(),
            activation_state: ActivationState::ChainActive,
            activation_attempt: 1,
            provider_host_activation: Some(activation.clone()),
            activation_receipt: None,
            activation_evidence: Some(revoked_evidence),
            credential_status: None,
            credential_issuance_id: None,
            credential: None,
            issuance_receipt: None,
        };
        terminal_revoked.validate().unwrap();
        terminal_revoked
            .verify_activation_evidence(&trusted_chain(), &expected_digest)
            .unwrap();

        let mut revoked_with_job = terminal_revoked.clone();
        revoked_with_job.credential_status = Some(CredentialStatus::Pending);
        revoked_with_job.credential_issuance_id = Some(provider.issuance_id.clone());
        assert!(revoked_with_job.validate().is_err());
        let mut revoked_with_id_only = terminal_revoked.clone();
        revoked_with_id_only.credential_issuance_id = Some(provider.issuance_id.clone());
        assert!(revoked_with_id_only.validate().is_err());
        let mut revoked_with_delivery = terminal_revoked.clone();
        revoked_with_delivery.credential_status = Some(CredentialStatus::CredentialReady);
        revoked_with_delivery.credential_issuance_id = Some(provider.issuance_id.clone());
        revoked_with_delivery.credential = Some(provider.credential.clone());
        revoked_with_delivery.issuance_receipt = Some(provider.receipt.clone());
        assert!(revoked_with_delivery.validate().is_err());
        let mut revoked_with_failed = terminal_revoked.clone();
        revoked_with_failed.credential_status = Some(CredentialStatus::Failed);
        revoked_with_failed.credential_issuance_id = Some(provider.issuance_id.clone());
        assert!(revoked_with_failed.validate().is_err());

        let expired_evidence = terminal_currentness_evidence(&fixture, HiaState::Expired, 0x64);
        let terminal_expired = EnrollmentActivationResponse {
            activation_evidence: Some(expired_evidence),
            ..terminal_revoked.clone()
        };
        terminal_expired.validate().unwrap();
        let mut expired_with_job = terminal_expired.clone();
        expired_with_job.credential_status = Some(CredentialStatus::Pending);
        expired_with_job.credential_issuance_id = Some(provider.issuance_id.clone());
        assert!(expired_with_job.validate().is_err());
        let mut expired_with_delivery = terminal_expired.clone();
        expired_with_delivery.credential_status = Some(CredentialStatus::CredentialReady);
        expired_with_delivery.credential_issuance_id = Some(provider.issuance_id.clone());
        expired_with_delivery.credential = Some(provider.credential.clone());
        expired_with_delivery.issuance_receipt = Some(provider.receipt.clone());
        assert!(expired_with_delivery.validate().is_err());

        // An active-HIA fallback may expose the credential issuance job and delivered credential.
        let active_proof = currentness_bundle_proof(&fixture, 300, 400);
        let active_evidence = ActivationEvidence {
            kind: ActivationEvidenceKind::HostCurrentnessBundle,
            digest: activation_evidence_digest(&active_proof).unwrap(),
            state_version: 300,
            audit_id: 400,
            host_currentness_bundle: active_proof,
        };
        let active_fallback = EnrollmentActivationResponse {
            reservation_id: fixture.binding.reservation_id.clone(),
            reserved_hia_id: fixture.binding.reserved_hia_id.clone(),
            activation_state: ActivationState::ChainActive,
            activation_attempt: 1,
            provider_host_activation: Some(activation),
            activation_receipt: None,
            activation_evidence: Some(active_evidence),
            credential_status: Some(CredentialStatus::CredentialReady),
            credential_issuance_id: Some(provider.issuance_id.clone()),
            credential: Some(provider.credential.clone()),
            issuance_receipt: Some(provider.receipt.clone()),
        };
        active_fallback.validate().unwrap();
        let mut active_fallback_failed = active_fallback.clone();
        active_fallback_failed.credential_status = Some(CredentialStatus::Failed);
        active_fallback_failed.credential = None;
        active_fallback_failed.issuance_receipt = None;
        active_fallback_failed.validate().unwrap();
        active_fallback
            .verify_activation_evidence(&trusted_chain(), &expected_digest)
            .unwrap();
    }

    #[test]
    fn fallback_activation_evidence_is_strictly_bound_to_expected_activation() {
        let fixture = enrollment_fixture();
        let expected_digest = fixture
            .authorization
            .provider_authorization_digest()
            .unwrap();
        let activation = signed_provider_activation(&fixture);
        let bundle_proof = currentness_bundle_proof(&fixture, 300, 400);
        let evidence = ActivationEvidence {
            kind: ActivationEvidenceKind::HostCurrentnessBundle,
            digest: activation_evidence_digest(&bundle_proof).unwrap(),
            state_version: 300,
            audit_id: 400,
            host_currentness_bundle: bundle_proof.clone(),
        };
        let response = EnrollmentActivationResponse {
            reservation_id: fixture.binding.reservation_id.clone(),
            reserved_hia_id: fixture.binding.reserved_hia_id.clone(),
            activation_state: ActivationState::ChainActive,
            activation_attempt: 1,
            provider_host_activation: Some(activation.clone()),
            activation_receipt: None,
            activation_evidence: Some(evidence.clone()),
            credential_status: None,
            credential_issuance_id: None,
            credential: None,
            issuance_receipt: None,
        };
        response.validate().unwrap();
        response
            .verify_activation_evidence(&trusted_chain(), &expected_digest)
            .unwrap();
        assert!(
            response
                .verify_activation_evidence(&trusted_chain(), &digest(0x99))
                .is_err()
        );
        evidence
            .verify_proof_envelope(&trusted_chain(), &activation, &expected_digest)
            .unwrap();
        evidence
            .validate_against_activation(&activation, &expected_digest)
            .unwrap();
        assert!(
            evidence
                .validate_against_activation(&activation, &digest(0x99))
                .is_err()
        );
        assert!(matches!(
            evidence.verify_proof_envelope(&trusted_chain(), &activation, &digest(0x99)),
            Err(ServiceV2Error::InvalidField {
                field: "provider_authorization_digest",
                ..
            })
        ));

        // A different Host/reservation activation is rejected even though both fixtures are
        // individually valid.
        let other_fixture = enrollment_fixture_for(0x29, 0x12);
        let other_activation = signed_provider_activation(&other_fixture);
        assert!(matches!(
            evidence.verify_proof_envelope(&trusted_chain(), &other_activation, &expected_digest),
            Err(ServiceV2Error::InvalidField {
                field: "host_bootstrap_acceptance",
                ..
            })
        ));
        assert!(
            response
                .verify_activation_evidence_against(
                    &trusted_chain(),
                    &other_activation,
                    &expected_digest
                )
                .is_err()
        );

        // A validly signed activation with a different acceptance/HIA is rejected.
        let mut mismatched_acceptance = fixture.acceptance.clone();
        mismatched_acceptance.accepted_at += 1;
        mismatched_acceptance.signature.clear();
        let mismatched_acceptance = mismatched_acceptance.sign(&s(HOST)).unwrap();
        let mut mismatched_hia = fixture.hia.clone();
        mismatched_hia.host_bootstrap_acceptance_hash = mismatched_acceptance
            .host_bootstrap_acceptance_hash()
            .unwrap();
        mismatched_hia.signature.clear();
        let mismatched_hia = mismatched_hia.sign(&s(HOST)).unwrap();
        let mut mismatched_activation = activation.clone();
        mismatched_activation.host_identity_anchor = mismatched_hia;
        mismatched_activation.host_bootstrap_acceptance = mismatched_acceptance;
        mismatched_activation.provider_signature.clear();
        let mismatched_activation = mismatched_activation.sign(&s(PROVIDER)).unwrap();
        mismatched_activation.validate().unwrap();
        assert!(matches!(
            evidence.verify_proof_envelope(
                &trusted_chain(),
                &mismatched_activation,
                &expected_digest
            ),
            Err(ServiceV2Error::InvalidField {
                field: "host_bootstrap_acceptance",
                ..
            })
        ));

        // A validly signed activation for a different PersonID is rejected.
        let different_person = format!("person:{}", "dd".repeat(16));
        let mut different_acceptance = fixture.acceptance.clone();
        different_acceptance.person_id = different_person.clone();
        different_acceptance.signature.clear();
        let different_acceptance = different_acceptance.sign(&s(HOST)).unwrap();
        let mut different_hia = fixture.hia.clone();
        different_hia.host_bootstrap_acceptance_hash = different_acceptance
            .host_bootstrap_acceptance_hash()
            .unwrap();
        different_hia.signature.clear();
        let different_hia = different_hia.sign(&s(HOST)).unwrap();
        let mut different_body = fixture.initial_body.clone();
        different_body.person_id = different_person;
        let different_initial = HostInitialRegistration {
            host_key_acceptance_signature: different_body.sign_host_acceptance(&s(HOST)).unwrap(),
            body: different_body,
        };
        let mut different_person_activation = activation.clone();
        different_person_activation.host_identity_anchor = different_hia;
        different_person_activation.host_bootstrap_acceptance = different_acceptance;
        different_person_activation.initial_registration = different_initial;
        different_person_activation.provider_signature.clear();
        let different_person_activation = different_person_activation.sign(&s(PROVIDER)).unwrap();
        different_person_activation.validate().unwrap();
        assert!(matches!(
            evidence.verify_proof_envelope(
                &trusted_chain(),
                &different_person_activation,
                &expected_digest
            ),
            Err(ServiceV2Error::InvalidField {
                field: "person_id",
                ..
            })
        ));

        // A structurally migration-shaped bundle is never accepted as an enrollment fallback.
        let original_bundle: HostCurrentnessBundle = bundle_proof.decode_payload().unwrap();
        let mut migration_bundle = original_bundle.clone();
        migration_bundle.host_claim.reservation_kind = ReservationKind::Migration;
        migration_bundle.host_claim.provider_id = None;
        migration_bundle.host_claim.provider_authorization_digest = None;
        migration_bundle.host_identity_anchor.reservation_kind = ReservationKind::Migration;
        migration_bundle
            .host_identity_anchor
            .host_bootstrap_binding
            .reservation_kind = ReservationKind::Migration;
        migration_bundle.host_bootstrap_acceptance.reservation_kind = ReservationKind::Migration;
        migration_bundle
            .host_bootstrap_acceptance
            .host_bootstrap_binding_hash = migration_bundle
            .host_identity_anchor
            .host_bootstrap_binding
            .host_bootstrap_binding_hash()
            .unwrap();
        migration_bundle
            .host_identity_anchor
            .host_bootstrap_acceptance_hash = migration_bundle
            .host_bootstrap_acceptance
            .host_bootstrap_acceptance_hash()
            .unwrap();
        migration_bundle.validate_lifecycle().unwrap();
        assert!(matches!(
            validate_activation_evidence_binding(&migration_bundle, &activation, &expected_digest),
            Err(ServiceV2Error::InvalidField {
                field: "reservation_kind",
                ..
            })
        ));

        // The enrollment fallback still requires epoch exactly 1, unlike general v2 objects.
        let mut epoch_two_bundle = original_bundle;
        let previous_digest = epoch_two_bundle.person_control_state.state_digest.clone();
        epoch_two_bundle.person_control_state.epoch = 2;
        epoch_two_bundle.person_control_state.previous_state_digest = Some(previous_digest);
        epoch_two_bundle.person_control_state.state_digest = epoch_two_bundle
            .person_control_state
            .compute_state_digest()
            .unwrap();
        epoch_two_bundle.validate_lifecycle().unwrap();
        assert!(matches!(
            validate_activation_evidence_binding(&epoch_two_bundle, &activation, &expected_digest),
            Err(ServiceV2Error::InvalidField {
                field: "person_control_state.epoch",
                ..
            })
        ));
    }

    #[test]
    fn migrated_pcs_epoch_two_is_valid_for_acceptance_and_service_confirmation() {
        let provider = provider_credential_fixture_with_epoch(2);
        assert_eq!(provider.pcs_epoch, 2);
        let acceptance = provider_acceptance(&provider);
        acceptance.validate().unwrap();
        acceptance
            .validate_against_credential(&provider.credential, &provider.receipt)
            .unwrap();
        acceptance.validate_at(1000).unwrap();

        let fixture = person_confirmation_with_epoch(2);
        fixture.response.validate().unwrap();
        fixture
            .response
            .validate_against_request(&fixture.request)
            .unwrap();
        fixture
            .response
            .validate_first_processing_at(&fixture.request, 1011)
            .unwrap();
        assert_eq!(fixture.statement.pcs_epoch, 2);
        assert_eq!(fixture.consent.pcs_epoch, 2);
        assert_eq!(fixture.response.pcs_epoch, 2);
        assert_eq!(fixture.relationship_vc.claims().pcs_epoch, 2);
        assert_eq!(fixture.result.receipt.pcs_epoch, 2);
        fixture.result.validate().unwrap();
        fixture
            .result
            .validate_against_request(&fixture.request)
            .unwrap();
        fixture
            .relationship_vc
            .claims()
            .validate_against_response(&fixture.response)
            .unwrap();
        fixture
            .result
            .verify_service_signatures(&public(SERVICE))
            .unwrap();
    }

    #[test]
    fn provider_credential_acceptance_signing_hash_and_reference_validation() {
        let fixture = provider_credential_fixture();
        let acceptance = provider_acceptance(&fixture);
        acceptance.validate().unwrap();
        acceptance
            .validate_against_credential(&fixture.credential, &fixture.receipt)
            .unwrap();
        acceptance.validate_at(1000).unwrap();
        assert!(acceptance.validate_at(1300).is_err());
        assert!(acceptance.validate_at(900).is_err());

        let expected_input = {
            let mut bytes = PROVIDER_CREDENTIAL_ACCEPTANCE_SIGNING_DOMAIN
                .as_bytes()
                .to_vec();
            bytes.push(0);
            let unsigned = without_signature(&acceptance, "signature").unwrap();
            bytes.extend_from_slice(canonical_json(&unsigned).as_bytes());
            bytes
        };
        assert_eq!(acceptance.signing_input().unwrap(), expected_input);
        let mut unsigned_acceptance_fields = acceptance.clone();
        unsigned_acceptance_fields.signature = String::new();
        assert_eq!(
            unsigned_acceptance_fields.signing_input().unwrap(),
            expected_input
        );
        assert!(
            acceptance.signing_input().unwrap().starts_with(
                format!("{PROVIDER_CREDENTIAL_ACCEPTANCE_SIGNING_DOMAIN}\0").as_bytes()
            )
        );
        let hash = acceptance.acceptance_hash().unwrap();
        assert_eq!(hash, acceptance.acceptance_hash().unwrap());
        assert_eq!(hash.len(), 72);
        assert_ne!(
            hash,
            content_digest(
                "aimail.provider-credential-acceptance.digest/v1",
                &without_signature(&acceptance, "signature").unwrap(),
            )
            .unwrap()
        );

        // The HostKey cannot sign as the Person authority.
        let unsigned = without_signature(&acceptance, "signature").unwrap();
        let host_signature = sign_object(
            PROVIDER_CREDENTIAL_ACCEPTANCE_SIGNING_DOMAIN,
            &unsigned,
            &s(HOST),
        )
        .unwrap();
        let mut wrong_signer = acceptance.clone();
        wrong_signer.signature = host_signature;
        assert!(wrong_signer.validate().is_err());

        // A signature over a changed field does not verify.
        let mut tampered = acceptance.clone();
        tampered.host_key_binding_hash = digest(0x55);
        assert!(tampered.validate().is_err());

        // Signing with a seed other than the named Person authority is refused.
        let mut unsigned_acceptance = acceptance.clone();
        unsigned_acceptance.signature = String::new();
        assert!(unsigned_acceptance.sign(&s(HOST)).is_err());

        // Acceptance fields must reference the exact credential and receipt.
        let mut wrong_credential_ref = acceptance.clone();
        wrong_credential_ref.credential_vc_hash = digest(0x99);
        assert!(
            wrong_credential_ref
                .validate_against_credential(&fixture.credential, &fixture.receipt)
                .is_err()
        );
        let mut wrong_receipt = acceptance.clone();
        wrong_receipt.issuance_receipt_digest = digest(0x98);
        assert!(
            wrong_receipt
                .validate_against_credential(&fixture.credential, &fixture.receipt)
                .is_err()
        );
        let mut wrong_issuance = acceptance.clone();
        wrong_issuance.credential_issuance_id = digest(0x97);
        assert!(
            wrong_issuance
                .validate_against_credential(&fixture.credential, &fixture.receipt)
                .is_err()
        );
        let mut wrong_provider_service = acceptance.clone();
        wrong_provider_service.provider_service_id = "did:web:other.example".to_string();
        assert!(
            wrong_provider_service
                .validate_against_credential(&fixture.credential, &fixture.receipt)
                .is_err()
        );
        let mut wrong_verification_method = acceptance.clone();
        wrong_verification_method.verification_method = format!("{PROVIDER_SERVICE_ID}#other");
        assert!(
            wrong_verification_method
                .validate_against_credential(&fixture.credential, &fixture.receipt)
                .is_err()
        );
        let mut proof_less_vc = fixture.credential.credential().clone();
        proof_less_vc.proof = None;
        let proof_less = PersonIdentityCredential::try_from_credential(proof_less_vc).unwrap();
        assert!(
            acceptance
                .validate_against_credential(&proof_less, &fixture.receipt)
                .is_err()
        );

        // Unknown fields and null optionals are rejected where no optional exists.
        let mut value = serde_json::to_value(&acceptance).unwrap();
        value["extra"] = json!(1);
        assert!(serde_json::from_value::<ProviderCredentialAcceptance>(value).is_err());
        let mut value = serde_json::to_value(&acceptance).unwrap();
        value["issued_at"] = Value::Null;
        assert!(serde_json::from_value::<ProviderCredentialAcceptance>(value).is_err());

        let confirmation = CredentialAcceptanceConfirmation {
            status: CredentialAcceptanceConfirmationStatus::Accepted,
            credential_issuance_id: acceptance.credential_issuance_id.clone(),
            acceptance_hash: hash,
            credential_vc_hash: acceptance.credential_vc_hash.clone(),
            credential_anchor_id: acceptance.credential_anchor_id.clone(),
        };
        confirmation.validate().unwrap();
        let mut value = serde_json::to_value(&confirmation).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 5);
        value["status"] = json!("already_accepted");
        assert!(serde_json::from_value::<CredentialAcceptanceConfirmation>(value).is_err());
    }

    #[test]
    fn provider_credential_reissue_request_host_proof_payload_and_closed_shape() {
        let fixture = provider_credential_fixture();
        let body = ProviderCredentialReissueRequestBody {
            provider_id: PROVIDER_ID.to_string(),
            person_id: PERSON_ID.to_string(),
            host_id: d(HOST),
            host_key_binding_hash: fixture.host_binding.binding_hash(),
            hia_id: HIA_ID.to_string(),
            person_authority: d(PERSON_A),
            reason: ProviderCredentialReissueReason::Migration,
            previous_credential: Some(IssuedVcReference {
                issuer: PROVIDER_SERVICE_ID.to_string(),
                vc_hash: prefixed_vc_hash(fixture.credential.credential()).unwrap(),
                anchor_id: PROVIDER_ANCHOR_ID.to_string(),
            }),
        };
        let request = body
            .clone()
            .sign_host_proof(fixture.host_binding.clone(), &s(HOST), 1000, nonce(0x71))
            .unwrap();
        request.validate().unwrap();
        request.validate_at(1000).unwrap();
        assert_eq!(
            request.host_proof_payload().unwrap(),
            body.host_proof_payload().unwrap()
        );
        assert_eq!(
            request.host_execution_proof.payload_hash,
            body.host_proof_payload_hash().unwrap()
        );
        assert_eq!(
            request.host_execution_proof.purpose,
            PROVIDER_CREDENTIAL_REISSUE_REQUEST_PROOF_PURPOSE
        );
        assert!(request.host_proof_payload().unwrap().starts_with(b"{\""));
        assert!(
            !request
                .host_proof_payload()
                .unwrap()
                .starts_with(provision_purpose_prefix().as_bytes())
        );

        // Wrong purpose, moved signature, wrong HostKeyBinding and wrong nonce fail.
        let mut wrong_purpose = request.clone();
        wrong_purpose.host_execution_proof.purpose = "aimail.provider-credential.other/v1".into();
        assert!(wrong_purpose.validate().is_err());
        let mut moved = request.clone();
        moved.host_execution_proof.signature =
            ed25519::sign_with_seed(&s(PERSON_A), &moved.host_execution_proof.signing_input());
        assert!(moved.validate().is_err());
        let mut wrong_binding = request.clone();
        wrong_binding.host_key_binding = host_binding(100, Some(5000));
        assert!(wrong_binding.validate().is_err());
        let mut wrong_nonce = request.clone();
        wrong_nonce.host_execution_proof.nonce = "XYZ".repeat(20);
        assert!(wrong_nonce.validate().is_err());

        // A Person signature cannot satisfy the Host proof.
        let person_signed_body = body.clone().sign_host_proof(
            fixture.host_binding.clone(),
            &s(PERSON_A),
            1000,
            nonce(0x72),
        );
        assert!(person_signed_body.is_err());

        // Unknown fields and explicit null for the optional previous_credential are rejected.
        let mut value = serde_json::to_value(&request).unwrap();
        value["extra"] = json!(true);
        assert!(serde_json::from_value::<ProviderCredentialReissueRequest>(value).is_err());
        let mut value = serde_json::to_value(&request).unwrap();
        value["previous_credential"] = Value::Null;
        assert!(serde_json::from_value::<ProviderCredentialReissueRequest>(value).is_err());
        let mut omitted = serde_json::to_value(&request).unwrap();
        omitted
            .as_object_mut()
            .unwrap()
            .remove("previous_credential");
        let decoded: ProviderCredentialReissueRequest = serde_json::from_value(omitted).unwrap();
        assert!(decoded.previous_credential.is_none());

        let mut bad_reason = serde_json::to_value(&request).unwrap();
        bad_reason["reason"] = json!("provider_currentness");
        assert!(serde_json::from_value::<ProviderCredentialReissueRequest>(bad_reason).is_ok());
        let mut unknown_reason = serde_json::to_value(&request).unwrap();
        unknown_reason["reason"] = json!("legacy");
        assert!(
            serde_json::from_value::<ProviderCredentialReissueRequest>(unknown_reason).is_err()
        );
    }

    fn provision_purpose_prefix() -> String {
        // A value that is deliberately not the canonical JSON payload prefix; used to assert the
        // payload is a plain canonical JSON object rather than a profile/domain prefix.
        "HostExecutionProof-v2".to_string()
    }

    #[test]
    fn enrollment_activation_request_validates_and_builds_provider_activation() {
        let fixture = enrollment_fixture();
        let request = activation_request(&fixture);
        request.validate().unwrap();
        request
            .verify_bootstrap_binding_signature(&trusted_chain())
            .unwrap();
        assert_eq!(request.reservation_id, fixture.binding.reservation_id);
        assert_eq!(request.host_identity_anchor, fixture.hia);

        let activation = signed_provider_activation(&fixture);
        activation.validate().unwrap();
        activation
            .verify_provider_signature(&public(PROVIDER))
            .unwrap();
        activation.verify_host_signatures().unwrap();
        assert_eq!(
            activation.activation_digest().unwrap(),
            activation.activation_digest().unwrap()
        );

        // A wrong reservation id breaks the HIA/acceptance/initial-registration linkage.
        let mut wrong_reservation = request.clone();
        wrong_reservation.reservation_id = format!("reservation:{}", "cc".repeat(32));
        assert!(wrong_reservation.validate().is_err());

        // HIA v2 is explicitly refused.
        let mut v2 = request.clone();
        v2.host_identity_anchor.profile = "host.identity-anchor/v2".into();
        assert!(v2.validate().is_err());

        // A validly signed acceptance whose accepted_at precedes the binding issued_at is
        // rejected by the reused ProviderHostActivation host verifier (01 §4.2).
        let mut early_acceptance = fixture.acceptance.clone();
        early_acceptance.accepted_at = fixture.binding.issued_at - 1;
        early_acceptance.signature.clear();
        let early_acceptance = early_acceptance.sign(&s(HOST)).unwrap();
        let mut early_hia = fixture.hia.clone();
        early_hia.host_bootstrap_acceptance_hash =
            early_acceptance.host_bootstrap_acceptance_hash().unwrap();
        early_hia.signature.clear();
        let early_hia = early_hia.sign(&s(HOST)).unwrap();
        let early_request = EnrollmentActivationRequest {
            reservation_id: fixture.binding.reservation_id.clone(),
            host_identity_anchor: early_hia,
            host_bootstrap_acceptance: early_acceptance,
            initial_registration: fixture.initial_registration.clone(),
        };
        assert!(early_request.validate().is_err());
        assert!(early_request.verify_host_signatures().is_err());

        // Missing/wrong Host signatures are rejected without a Provider signature.
        let mut wrong_hia = request.clone();
        wrong_hia.host_identity_anchor.signature = "00".repeat(64);
        assert!(wrong_hia.validate().is_err());
        let mut wrong_acceptance = request.clone();
        wrong_acceptance.host_bootstrap_acceptance.signature = "00".repeat(64);
        assert!(wrong_acceptance.validate().is_err());
        let mut wrong_initial = request.clone();
        wrong_initial
            .initial_registration
            .host_key_acceptance_signature = "00".repeat(64);
        assert!(wrong_initial.validate().is_err());

        // Unknown fields are rejected.
        let mut value = serde_json::to_value(&request).unwrap();
        value["provider_signature"] = json!("00".repeat(64));
        assert!(serde_json::from_value::<EnrollmentActivationRequest>(value).is_err());

        // Provider role fields must equal the initial registration provider id.
        assert!(
            request
                .into_unsigned_provider_host_activation(
                    "other-provider",
                    PROVIDER_SERVICE_ID,
                    PROVIDER_METHOD
                )
                .is_err()
        );
    }

    #[test]
    fn enrollment_activation_receipt_and_fallback_evidence_are_verified() {
        let fixture = enrollment_fixture();
        let expected_digest = fixture
            .authorization
            .provider_authorization_digest()
            .unwrap();
        let activation = signed_provider_activation(&fixture);
        let receipt = activation_receipt(&fixture, 300, 400);
        let response = EnrollmentActivationResponse {
            reservation_id: fixture.binding.reservation_id.clone(),
            reserved_hia_id: fixture.binding.reserved_hia_id.clone(),
            activation_state: ActivationState::ChainActive,
            activation_attempt: 1,
            provider_host_activation: Some(activation.clone()),
            activation_receipt: Some(receipt),
            activation_evidence: None,
            credential_status: None,
            credential_issuance_id: None,
            credential: None,
            issuance_receipt: None,
        };
        response.validate().unwrap();
        let payload = response
            .verify_activation_receipt(&trusted_chain(), &nonce(0x61))
            .unwrap();
        assert_eq!(payload.host_identity_anchor, fixture.hia);
        assert_eq!(payload.host_claim.person_id, PERSON_ID);
        assert_eq!(payload.state_version, 300);
        assert_eq!(payload.audit_id, 400);
        let stored_payload = response
            .verify_activation_receipt_stored_replay(&trusted_chain(), &nonce(0x61))
            .unwrap();
        assert_eq!(stored_payload, payload);
        let replayed_proof = HostProof::sign(
            serde_json::to_value(&payload).unwrap(),
            HOST_ENROLLMENT_ACTIVATION_RECEIPT_PROOF_DOMAIN,
            &nonce(0x61),
            350,
            &s(CHAIN),
        )
        .unwrap();
        let mut replay_response = response.clone();
        replay_response.activation_receipt = Some(replayed_proof);
        let replayed = replay_response
            .verify_activation_receipt_stored_replay(&trusted_chain(), &nonce(0x61))
            .unwrap();
        assert_eq!(replayed, payload);
        assert_eq!(replayed.state_version, 300);
        assert_eq!(replayed.audit_id, 400);
        response
            .verify_activation_receipt_fresh(&trusted_chain(), &nonce(0x61), 300)
            .unwrap();
        response
            .verify_activation_receipt_fresh(&trusted_chain(), &nonce(0x61), 600)
            .unwrap();
        assert!(
            response
                .verify_activation_receipt_fresh(&trusted_chain(), &nonce(0x61), 601)
                .is_err()
        );
        assert!(
            response
                .verify_activation_receipt(&trusted_chain(), &nonce(0x62))
                .is_err()
        );
        assert!(
            response
                .verify_activation_receipt(&[d(OTHER)], &nonce(0x61))
                .is_err()
        );

        // Receipt and fallback evidence are mutually exclusive.
        let bundle_proof = currentness_bundle_proof(&fixture, 300, 400);
        let evidence = ActivationEvidence {
            kind: ActivationEvidenceKind::HostCurrentnessBundle,
            digest: activation_evidence_digest(&bundle_proof).unwrap(),
            state_version: 300,
            audit_id: 400,
            host_currentness_bundle: bundle_proof.clone(),
        };
        let mut both = response.clone();
        both.activation_evidence = Some(evidence.clone());
        assert!(both.validate().is_err());

        let fallback = EnrollmentActivationResponse {
            reservation_id: fixture.binding.reservation_id.clone(),
            reserved_hia_id: fixture.binding.reserved_hia_id.clone(),
            activation_state: ActivationState::ChainActive,
            activation_attempt: 1,
            provider_host_activation: Some(activation),
            activation_receipt: None,
            activation_evidence: Some(evidence),
            credential_status: None,
            credential_issuance_id: None,
            credential: None,
            issuance_receipt: None,
        };
        fallback.validate().unwrap();
        let bundle = fallback
            .verify_activation_evidence(&trusted_chain(), &expected_digest)
            .unwrap();
        assert_eq!(bundle.state_version, 300);
        assert_eq!(bundle.host_claim.host_id, d(HOST));
        assert!(
            fallback
                .verify_activation_evidence(&[d(OTHER)], &expected_digest)
                .is_err()
        );

        // Revoked/expired HIA bundles are lifecycle-only chain-active evidence; a retired HIA
        // with an Active HostClaim remains invalid.
        let mut terminal_bundle: HostCurrentnessBundle = bundle_proof.decode_payload().unwrap();
        terminal_bundle.host_lifecycle.hia_state = Some(HiaState::Revoked);
        assert!(terminal_bundle.validate().is_err());
        terminal_bundle.validate_lifecycle().unwrap();
        let terminal_proof = HostProof::sign(
            serde_json::to_value(&terminal_bundle).unwrap(),
            PERSON_HOST_CURRENTNESS_PROOF_DOMAIN,
            &nonce(0x63),
            300,
            &s(CHAIN),
        )
        .unwrap();
        let terminal_evidence = ActivationEvidence {
            kind: ActivationEvidenceKind::HostCurrentnessBundle,
            digest: activation_evidence_digest(&terminal_proof).unwrap(),
            state_version: 300,
            audit_id: 400,
            host_currentness_bundle: terminal_proof,
        };
        let mut terminal = fallback.clone();
        terminal.activation_evidence = Some(terminal_evidence.clone());
        terminal.validate().unwrap();
        assert_eq!(
            terminal
                .verify_activation_evidence(&trusted_chain(), &expected_digest)
                .unwrap()
                .host_lifecycle
                .hia_state,
            Some(HiaState::Revoked)
        );
        let mut retired_bundle = terminal_bundle;
        retired_bundle.host_lifecycle.hia_state = Some(HiaState::Retired);
        let retired_proof = HostProof::sign(
            serde_json::to_value(&retired_bundle).unwrap(),
            PERSON_HOST_CURRENTNESS_PROOF_DOMAIN,
            &nonce(0x64),
            300,
            &s(CHAIN),
        )
        .unwrap();
        let retired_evidence = ActivationEvidence {
            kind: ActivationEvidenceKind::HostCurrentnessBundle,
            digest: activation_evidence_digest(&retired_proof).unwrap(),
            state_version: 300,
            audit_id: 400,
            host_currentness_bundle: retired_proof,
        };
        let mut retired = fallback.clone();
        retired.activation_evidence = Some(retired_evidence);
        assert!(retired.validate().is_err());

        let mut wrong_digest = fallback.clone();
        wrong_digest.activation_evidence.as_mut().unwrap().digest = digest(0x77);
        assert!(wrong_digest.validate().is_err());
        let mut wrong_version = fallback.clone();
        wrong_version
            .activation_evidence
            .as_mut()
            .unwrap()
            .state_version = 301;
        assert!(wrong_version.validate().is_err());
        let mut no_activation = fallback.clone();
        no_activation.provider_host_activation = None;
        assert!(no_activation.validate().is_err());
        let mut not_chain_active = fallback.clone();
        not_chain_active.activation_state = ActivationState::ActivationPending;
        assert!(not_chain_active.validate().is_err());

        // Unknown fields and explicit null optionals are rejected.
        let mut value = serde_json::to_value(&response).unwrap();
        value["extra"] = json!(true);
        assert!(serde_json::from_value::<EnrollmentActivationResponse>(value).is_err());
        let mut value = serde_json::to_value(&response).unwrap();
        value["credential_status"] = Value::Null;
        assert!(serde_json::from_value::<EnrollmentActivationResponse>(value).is_err());
    }

    struct AddressObjects {
        address_host_binding: PrincipalHostBinding,
        email_binding_vc: VerifiableCredential,
        gateway_address_evidence: GatewayAddressEvidence,
    }

    struct ConfirmationFixture {
        request: ServiceConfirmationRequest,
        host_binding: HostKeyBinding,
        statement: ServiceConfirmationHostStatement,
        host_proof: HostExecutionProof,
        consent: ServiceConfirmationPersonConsentProof,
        response: ServiceConfirmationResponse,
        relationship_vc: PersonServiceRelationshipV2,
        result: ServiceConfirmationResult,
    }

    fn person_request(host_binding: &HostKeyBinding) -> ServiceConfirmationRequest {
        ServiceConfirmationRequest {
            profile: SERVICE_CONFIRMATION_REQUEST_PROFILE.to_string(),
            service_id: SERVICE_ID.to_string(),
            request_id: nonce(0x71),
            challenge: nonce(0x72),
            scope: PersonRelationshipScope::Person,
            relation: "member".to_string(),
            requested_claims: vec!["email".to_string(), "name".to_string()],
            accepted_provider_ids: vec![PROVIDER_ID.to_string()],
            minimum_assurance: PersonAssurance::phase1_simple(),
            service_host: HostRef::from_binding(host_binding),
            verification_method: SERVICE_METHOD.to_string(),
            relationship_validity_secs: 3600,
            issued_at: 1000,
            expires_at: 1300,
            address: None,
            address_evidence_nonce: None,
            signature: String::new(),
        }
        .sign(&s(SERVICE))
        .unwrap()
    }

    fn address_request(
        host_binding: &HostKeyBinding,
        address_nonce: String,
    ) -> ServiceConfirmationRequest {
        ServiceConfirmationRequest {
            profile: SERVICE_CONFIRMATION_REQUEST_PROFILE.to_string(),
            service_id: SERVICE_ID.to_string(),
            request_id: nonce(0x73),
            challenge: nonce(0x74),
            scope: PersonRelationshipScope::Address,
            relation: "member".to_string(),
            requested_claims: vec!["email".to_string(), "name".to_string()],
            accepted_provider_ids: vec![PROVIDER_ID.to_string()],
            minimum_assurance: PersonAssurance::phase1_simple(),
            service_host: HostRef::from_binding(host_binding),
            verification_method: SERVICE_METHOD.to_string(),
            relationship_validity_secs: 3600,
            issued_at: 1000,
            expires_at: 1300,
            address: Some(ADDRESS.to_string()),
            address_evidence_nonce: Some(address_nonce),
            signature: String::new(),
        }
        .sign(&s(SERVICE))
        .unwrap()
    }

    fn address_host_binding(
        owner_host_binding: &HostKeyBinding,
        gateway_host_binding: &HostKeyBinding,
    ) -> PrincipalHostBinding {
        let claims = HostBindingClaims {
            issuer: d(GATEWAY),
            subject_kind: "address".to_string(),
            subject_id: ADDRESS.to_string(),
            host_id: owner_host_binding.host_id.clone(),
            role: None,
            scope: None,
            workspace: None,
            valid_from: 1000,
            valid_until: Some(2000),
            binding_state: HostBindingState::Active,
            initial_host_key_binding_hash: owner_host_binding.binding_hash(),
            issuer_host: HostRef::from_binding(gateway_host_binding),
        };
        let input = claims.signing_input().unwrap();
        let authority_signature = ed25519::sign_with_seed(&s(GATEWAY), &input);
        PrincipalHostBinding {
            profile: HOST_PRINCIPAL_BINDING_PROFILE.to_string(),
            authority_proof: HostBindingAuthorityProof::did_key_ed25519(
                &d(GATEWAY),
                &hex::encode(authority_signature),
            ),
            issuer_host_proof: host_execution_proof_signed(
                gateway_host_binding,
                &s(GATEWAY_HOST),
                HOST_BINDING_ISSUE_PURPOSE,
                &input,
                1000,
                nonce(0xa2),
            ),
            host_acceptance: host_execution_proof(
                owner_host_binding,
                HOST_BINDING_ACCEPT_PURPOSE,
                &input,
                1000,
                nonce(0xa3),
            ),
            claims,
        }
    }

    fn email_binding_vc_with(
        gateway_host_binding: &HostKeyBinding,
        issuer: &str,
        email: &str,
        subject_host: &str,
        anchor_id: &str,
    ) -> VerifiableCredential {
        let subject = json!({
            "id": d(OTHER),
            "email": email,
            "profile": EMAIL_BINDING_VC_PROFILE,
            "issuer_host": HostRef::from_binding(gateway_host_binding),
            "subject_host": subject_host,
        });
        let mut vc = VerifiableCredential {
            context: vec!["https://www.w3.org/ns/credentials/v2".to_string()],
            id: "urn:did-sdk:vc:email-test".to_string(),
            types: vec![
                "VerifiableCredential".to_string(),
                "EmailBindingVC".to_string(),
            ],
            issuer: issuer.to_string(),
            issuance_date: "2027-01-02T00:00:00Z".to_string(),
            expiration_date: Some("2030-01-01T00:00:00Z".to_string()),
            credential_subject: subject,
            credential_status: None,
            proof: None,
            anchor_id: Some(anchor_id.to_string()),
            host_proof: None,
        };
        sign_vc(
            &mut vc,
            &s(GATEWAY),
            &format!("{GATEWAY_ID}#issuer-mail"),
            1000,
        );
        let host_signing_input = crate::vc::vc_signing_input(&vc).unwrap();
        vc.host_proof = Some(host_execution_proof_signed(
            gateway_host_binding,
            &s(GATEWAY_HOST),
            EMAIL_BINDING_VC_ISSUE_PURPOSE,
            &host_signing_input,
            1000,
            nonce(0xa1),
        ));
        crate::email_binding_vc::verify_email_binding_vc_host_evidence(&vc).unwrap();
        vc
    }

    fn email_binding_vc(gateway_host_binding: &HostKeyBinding) -> VerifiableCredential {
        email_binding_vc_with(
            gateway_host_binding,
            GATEWAY_ID,
            ADDRESS,
            &d(HOST),
            EMAIL_ANCHOR_ID,
        )
    }

    fn address_objects_with_email(
        owner_host_binding: &HostKeyBinding,
        gateway_host_binding: &HostKeyBinding,
        address_nonce: String,
        email_binding_vc: VerifiableCredential,
        email_binding_anchor_id: &str,
    ) -> AddressObjects {
        let address_host_binding = address_host_binding(owner_host_binding, gateway_host_binding);
        let claims = address_host_binding.claims.clone();
        let evidence = GatewayAddressEvidence {
            profile: GATEWAY_ADDRESS_EVIDENCE_PROFILE.to_string(),
            gateway_service_id: GATEWAY_ID.to_string(),
            signer: d(GATEWAY),
            address_kind: GatewayAddressKind::External,
            address: ADDRESS.to_string(),
            owner_host_id: owner_host_binding.host_id.clone(),
            address_host_binding_hash: claims.binding_hash().unwrap(),
            address_host_binding_claims: claims,
            email_binding_anchor_id: email_binding_anchor_id.to_string(),
            email_binding_vc_hash: prefixed_vc_hash(&email_binding_vc).unwrap(),
            email_binding_state: GatewayEmailBindingState::Active,
            email_binding_valid_until: 2000,
            host_lifecycle: GatewayHostLifecycleObservation {
                host_id: owner_host_binding.host_id.clone(),
                host_key_binding_hash: owner_host_binding.binding_hash(),
                hia_id: HIA_ID.to_string(),
                host_claim_state: HostClaimState::Active,
                hia_state: HiaState::Active,
                state_version: 10,
                audit_id: 11,
            },
            nonce: address_nonce,
            issued_at: 1005,
            expires_at: 1300,
            signature: String::new(),
        }
        .sign(&s(GATEWAY))
        .unwrap();
        AddressObjects {
            address_host_binding,
            email_binding_vc,
            gateway_address_evidence: evidence,
        }
    }

    fn address_objects(host_binding: &HostKeyBinding, address_nonce: String) -> AddressObjects {
        let gateway_host_binding = host_binding_for(GATEWAY_HOST, 100, None);
        let email_binding_vc = email_binding_vc(&gateway_host_binding);
        address_objects_with_email(
            host_binding,
            &gateway_host_binding,
            address_nonce,
            email_binding_vc,
            EMAIL_ANCHOR_ID,
        )
    }

    fn confirmation_fixture(
        request: ServiceConfirmationRequest,
        provider: ProviderCredentialFixture,
        host_binding: HostKeyBinding,
        phb: PersonHostBinding,
        address_objects: Option<AddressObjects>,
        pcs_epoch: u64,
        check_valid: bool,
    ) -> ConfirmationFixture {
        let address = address_objects
            .as_ref()
            .map(|objects| objects.gateway_address_evidence.address.clone());
        let address_evidence_nonce = address_objects
            .as_ref()
            .map(|objects| objects.gateway_address_evidence.nonce.clone());
        let address_host_binding_hash = address_objects
            .as_ref()
            .map(|objects| objects.address_host_binding.binding_hash().unwrap());
        let email_binding_anchor_id = address_objects.as_ref().map(|objects| {
            objects
                .gateway_address_evidence
                .email_binding_anchor_id
                .clone()
        });
        let email_binding_vc_hash = address_objects
            .as_ref()
            .map(|objects| prefixed_vc_hash(&objects.email_binding_vc).unwrap());
        let gateway_service_id = address_objects
            .as_ref()
            .map(|objects| objects.gateway_address_evidence.gateway_service_id.clone());
        let gateway_address_evidence_hash = address_objects.as_ref().map(|objects| {
            gateway_address_evidence_hash(&objects.gateway_address_evidence).unwrap()
        });
        match request.scope {
            PersonRelationshipScope::Person => {
                assert!(address_objects.is_none());
            }
            PersonRelationshipScope::Address => {
                assert!(address_objects.is_some());
                assert_eq!(address.as_deref(), request.address.as_deref());
                assert_eq!(
                    address_evidence_nonce.as_deref(),
                    request.address_evidence_nonce.as_deref()
                );
            }
        }

        let host_ref = HostRef::from_binding(&host_binding);
        let provider_credential_profile = PERSON_IDENTITY_CREDENTIAL_PROFILE.to_string();
        let provider_credential_issuer = PROVIDER_SERVICE_ID.to_string();
        let provider_credential_vc_hash =
            prefixed_vc_hash(provider.credential.credential()).unwrap();
        let provider_credential_anchor_id = PROVIDER_ANCHOR_ID.to_string();
        let person_host_binding_hash = phb.binding_hash().unwrap();
        let person_host_binding_digest = person_host_binding_digest(&phb).unwrap();
        let confirmed_at = request.issued_at + 10;
        let valid_until = confirmed_at + request.relationship_validity_secs;
        let pcs_state_digest = digest(0x33);

        let statement = ServiceConfirmationHostStatement {
            service_id: request.service_id.clone(),
            request_id: request.request_id.clone(),
            challenge: request.challenge.clone(),
            request_hash: request.request_hash().unwrap(),
            scope: request.scope,
            relation: request.relation.clone(),
            person_id: PERSON_ID.to_string(),
            host_ref: host_ref.clone(),
            hia_id: HIA_ID.to_string(),
            person_authority: d(PERSON_A),
            pcs_epoch,
            pcs_state_digest: pcs_state_digest.clone(),
            provider_id: PROVIDER_ID.to_string(),
            provider_credential_profile: provider_credential_profile.clone(),
            provider_credential_issuer: provider_credential_issuer.clone(),
            provider_credential_vc_hash: provider_credential_vc_hash.clone(),
            provider_credential_anchor_id: provider_credential_anchor_id.clone(),
            person_host_binding_hash: person_host_binding_hash.clone(),
            person_host_binding_digest: person_host_binding_digest.clone(),
            confirmed_at,
            valid_until,
            address: address.clone(),
            address_evidence_nonce: address_evidence_nonce.clone(),
            address_host_binding_hash: address_host_binding_hash.clone(),
            email_binding_anchor_id: email_binding_anchor_id.clone(),
            email_binding_vc_hash: email_binding_vc_hash.clone(),
            gateway_service_id: gateway_service_id.clone(),
            gateway_address_evidence_hash: gateway_address_evidence_hash.clone(),
        };
        statement.validate().unwrap();
        let host_proof = statement
            .sign_host_proof(&host_binding, &s(HOST), nonce(0x81))
            .unwrap();
        let consent = ServiceConfirmationPersonConsentProof {
            profile: SERVICE_CONFIRMATION_PERSON_CONSENT_PROFILE.to_string(),
            service_id: request.service_id.clone(),
            request_id: request.request_id.clone(),
            challenge: request.challenge.clone(),
            request_hash: statement.request_hash.clone(),
            scope: request.scope,
            relation: request.relation.clone(),
            person_id: PERSON_ID.to_string(),
            host_ref: host_ref.clone(),
            hia_id: HIA_ID.to_string(),
            person_authority: d(PERSON_A),
            pcs_epoch,
            pcs_state_digest: pcs_state_digest.clone(),
            provider_id: PROVIDER_ID.to_string(),
            provider_credential_profile: provider_credential_profile.clone(),
            provider_credential_issuer: provider_credential_issuer.clone(),
            provider_credential_vc_hash: provider_credential_vc_hash.clone(),
            provider_credential_anchor_id: provider_credential_anchor_id.clone(),
            person_host_binding_hash: person_host_binding_hash.clone(),
            person_host_binding_digest: person_host_binding_digest.clone(),
            host_confirmation_hash: host_proof.payload_hash.clone(),
            confirmed_at,
            valid_until,
            consent_nonce: nonce(0x82),
            issued_at: request.issued_at,
            expires_at: request.expires_at,
            address: address.clone(),
            address_evidence_nonce: address_evidence_nonce.clone(),
            address_host_binding_hash: address_host_binding_hash.clone(),
            email_binding_anchor_id: email_binding_anchor_id.clone(),
            email_binding_vc_hash: email_binding_vc_hash.clone(),
            gateway_service_id: gateway_service_id.clone(),
            gateway_address_evidence_hash: gateway_address_evidence_hash.clone(),
            signature: String::new(),
        }
        .sign(&s(PERSON_A))
        .unwrap();
        let person_consent_hash = consent.consent_hash().unwrap();
        let confirmation_hash = confirmation_hash_value(&statement, &host_proof, &consent).unwrap();
        let response = ServiceConfirmationResponse {
            profile: SERVICE_CONFIRMATION_RESPONSE_PROFILE.to_string(),
            service_id: request.service_id.clone(),
            request_id: request.request_id.clone(),
            challenge: request.challenge.clone(),
            request_hash: statement.request_hash.clone(),
            scope: request.scope,
            relation: request.relation.clone(),
            person_id: PERSON_ID.to_string(),
            host_ref: host_ref.clone(),
            hia_id: HIA_ID.to_string(),
            person_authority: d(PERSON_A),
            pcs_epoch,
            pcs_state_digest: pcs_state_digest.clone(),
            provider_id: PROVIDER_ID.to_string(),
            provider_credential_profile: provider_credential_profile.clone(),
            provider_credential_issuer: provider_credential_issuer.clone(),
            provider_credential_vc_hash: provider_credential_vc_hash.clone(),
            provider_credential_anchor_id: provider_credential_anchor_id.clone(),
            person_host_binding_hash: person_host_binding_hash.clone(),
            person_host_binding_digest: person_host_binding_digest.clone(),
            person_identity_credential: provider.credential.clone(),
            person_host_binding: phb.clone(),
            host_proof: host_proof.clone(),
            person_consent: consent.clone(),
            person_consent_hash,
            confirmation_hash: confirmation_hash.clone(),
            confirmed_at,
            valid_until,
            address: address.clone(),
            address_evidence_nonce: address_evidence_nonce.clone(),
            address_host_binding: address_objects
                .as_ref()
                .map(|objects| objects.address_host_binding.clone()),
            address_host_binding_hash: address_host_binding_hash.clone(),
            email_binding_vc: address_objects
                .as_ref()
                .map(|objects| objects.email_binding_vc.clone()),
            email_binding_vc_hash: email_binding_vc_hash.clone(),
            email_binding_anchor_id: email_binding_anchor_id.clone(),
            gateway_address_evidence: address_objects
                .as_ref()
                .map(|objects| objects.gateway_address_evidence.clone()),
            gateway_address_evidence_hash: gateway_address_evidence_hash.clone(),
            gateway_service_id: gateway_service_id.clone(),
        };
        if check_valid {
            response.validate().unwrap();
        }

        let claims = PersonServiceRelationshipV2Claims {
            profile: PERSON_SERVICE_RELATIONSHIP_V2_PROFILE.to_string(),
            service_id: request.service_id.clone(),
            person_id: PERSON_ID.to_string(),
            relationship: request.relation.clone(),
            scope: request.scope,
            request_id: request.request_id.clone(),
            request_hash: statement.request_hash.clone(),
            confirmation_hash: confirmation_hash.clone(),
            host_confirmation_hash: host_proof.payload_hash.clone(),
            provider_id: PROVIDER_ID.to_string(),
            provider_credential_profile: provider_credential_profile.clone(),
            provider_credential_issuer: provider_credential_issuer.clone(),
            provider_credential_vc_hash: provider_credential_vc_hash.clone(),
            provider_credential_anchor_id: provider_credential_anchor_id.clone(),
            person_host_binding_hash: person_host_binding_hash.clone(),
            person_host_binding_digest: person_host_binding_digest.clone(),
            person_authority: d(PERSON_A),
            host_id: d(HOST),
            host_key_binding_hash: host_binding.binding_hash(),
            hia_id: HIA_ID.to_string(),
            pcs_epoch,
            pcs_state_digest: pcs_state_digest.clone(),
            person_consent_hash: consent.consent_hash().unwrap(),
            person_consent: consent.clone(),
            confirmed_at,
            valid_until,
            address: address.clone(),
            address_evidence_nonce: address_evidence_nonce.clone(),
            address_host_binding_hash: address_host_binding_hash.clone(),
            email_binding_anchor_id: email_binding_anchor_id.clone(),
            email_binding_vc_hash: email_binding_vc_hash.clone(),
            gateway_service_id: gateway_service_id.clone(),
            gateway_address_evidence_hash: gateway_address_evidence_hash.clone(),
        };
        let issuance_id = claims.relationship_issuance_id().unwrap();
        let mut vc = VerifiableCredential {
            context: vec!["https://www.w3.org/ns/credentials/v2".to_string()],
            id: service_relationship_vc_id(&issuance_id).unwrap(),
            types: vec![
                "VerifiableCredential".to_string(),
                "PersonServiceRelationshipVC".to_string(),
            ],
            issuer: SERVICE_ID.to_string(),
            issuance_date: crate::vc::rfc3339_utc(confirmed_at),
            expiration_date: Some(crate::vc::rfc3339_utc(valid_until)),
            credential_subject: serde_json::to_value(&claims).unwrap(),
            credential_status: None,
            proof: None,
            anchor_id: Some(RELATIONSHIP_ANCHOR_ID.to_string()),
            host_proof: None,
        };
        sign_vc(&mut vc, &s(SERVICE), SERVICE_METHOD, confirmed_at);
        let relationship_vc = PersonServiceRelationshipV2::try_from_credential(vc).unwrap();
        let relationship_vc_hash = relationship_vc.vc_hash_prefixed().unwrap();
        let receipt = ServiceConfirmationReceipt {
            service_id: request.service_id.clone(),
            request_id: request.request_id.clone(),
            request_hash: statement.request_hash.clone(),
            challenge: request.challenge.clone(),
            scope: request.scope,
            relation: request.relation.clone(),
            person_id: PERSON_ID.to_string(),
            host_id: d(HOST),
            host_key_binding_hash: host_binding.binding_hash(),
            hia_id: HIA_ID.to_string(),
            person_authority: d(PERSON_A),
            pcs_epoch,
            pcs_state_digest: pcs_state_digest.clone(),
            provider_id: PROVIDER_ID.to_string(),
            provider_credential_profile: provider_credential_profile.clone(),
            provider_credential_issuer: provider_credential_issuer.clone(),
            provider_credential_vc_hash: provider_credential_vc_hash.clone(),
            provider_credential_anchor_id: provider_credential_anchor_id.clone(),
            person_host_binding_hash: person_host_binding_hash.clone(),
            person_host_binding_digest: person_host_binding_digest.clone(),
            person_consent_hash: consent.consent_hash().unwrap(),
            host_confirmation_hash: host_proof.payload_hash.clone(),
            confirmation_hash: confirmation_hash.clone(),
            relationship_profile: PERSON_SERVICE_RELATIONSHIP_V2_PROFILE.to_string(),
            relationship_issuer: SERVICE_ID.to_string(),
            relationship_anchor_id: RELATIONSHIP_ANCHOR_ID.to_string(),
            relationship_vc_hash,
            confirmed_at,
            valid_until,
            verification_method: request.verification_method.clone(),
            address: address.clone(),
            address_evidence_nonce: address_evidence_nonce.clone(),
            address_host_binding_hash: address_host_binding_hash.clone(),
            email_binding_anchor_id: email_binding_anchor_id.clone(),
            email_binding_vc_hash: email_binding_vc_hash.clone(),
            gateway_service_id: gateway_service_id.clone(),
            gateway_address_evidence_hash: gateway_address_evidence_hash.clone(),
            signature: String::new(),
        }
        .sign(&s(SERVICE))
        .unwrap();
        let result = ServiceConfirmationResult {
            receipt,
            relationship_vc: relationship_vc.clone(),
        };
        if check_valid {
            result.validate().unwrap();
        }
        ConfirmationFixture {
            request,
            host_binding,
            statement,
            host_proof,
            consent,
            response,
            relationship_vc,
            result,
        }
    }

    fn person_confirmation() -> ConfirmationFixture {
        person_confirmation_with_epoch(1)
    }

    fn person_confirmation_with_epoch(pcs_epoch: u64) -> ConfirmationFixture {
        let provider = provider_credential_fixture_with_epoch(pcs_epoch);
        let host_binding = provider.host_binding.clone();
        let request = person_request(&host_binding);
        let phb = person_host_binding(&host_binding, 900);
        confirmation_fixture(request, provider, host_binding, phb, None, pcs_epoch, true)
    }

    fn address_confirmation() -> ConfirmationFixture {
        let provider = provider_credential_fixture();
        let host_binding = provider.host_binding.clone();
        let address_nonce = nonce(0x75);
        let request = address_request(&host_binding, address_nonce.clone());
        let phb = person_host_binding(&host_binding, 900);
        let objects = address_objects(&host_binding, address_nonce);
        confirmation_fixture(request, provider, host_binding, phb, Some(objects), 1, true)
    }

    fn address_confirmation_with_email(
        email_binding_vc: VerifiableCredential,
        evidence_anchor_id: &str,
    ) -> ConfirmationFixture {
        let provider = provider_credential_fixture();
        let host_binding = provider.host_binding.clone();
        let gateway_host_binding = host_binding_for(GATEWAY_HOST, 100, None);
        let address_nonce = nonce(0x75);
        let request = address_request(&host_binding, address_nonce.clone());
        let phb = person_host_binding(&host_binding, 900);
        let objects = address_objects_with_email(
            &host_binding,
            &gateway_host_binding,
            address_nonce,
            email_binding_vc,
            evidence_anchor_id,
        );
        confirmation_fixture(
            request,
            provider,
            host_binding,
            phb,
            Some(objects),
            1,
            false,
        )
    }

    #[test]
    fn service_confirmation_request_qr_and_v1_rejections() {
        let provider = provider_credential_fixture();
        let binding = provider.host_binding.clone();
        let request = person_request(&binding);
        request.validate().unwrap();
        request.verify_signature(&public(SERVICE)).unwrap();
        request.validate_at(1000).unwrap();
        assert!(request.validate_at(1300).is_err());
        assert_eq!(
            request.verify_signature(&public(OTHER)),
            Err(ServiceV2Error::InvalidSignature(
                "service_confirmation_request"
            ))
        );
        let input = request.signing_input().unwrap();
        let mut unsigned_request = request.clone();
        unsigned_request.signature = String::new();
        assert_eq!(unsigned_request.signing_input().unwrap(), input);
        assert!(
            input
                .starts_with(format!("{SERVICE_CONFIRMATION_REQUEST_SIGNING_DOMAIN}\0").as_bytes())
        );
        let request_hash = request.request_hash().unwrap();
        assert_eq!(request_hash.len(), 72);
        assert_eq!(request_hash, request.request_hash().unwrap());

        let qr = request.qr().unwrap();
        qr.verify_matches_request(&request).unwrap();
        assert_eq!(ServiceConfirmationQr::from_request(&request).unwrap(), qr);
        let invitation = ServiceConfirmationInvitation {
            request: request.clone(),
            qr: qr.clone(),
        };
        invitation.validate().unwrap();
        let qr_value = serde_json::to_value(&qr).unwrap();
        assert_eq!(qr_value.as_object().unwrap().len(), 5);
        assert!(qr_value.get("person_id").is_none());
        assert!(qr_value.get("host_id").is_none());
        assert!(qr_value.get("signature").is_none());
        let mut wrong_qr = qr.clone();
        wrong_qr.request_hash = digest(0x12);
        assert!(wrong_qr.verify_matches_request(&request).is_err());
        let mut wrong_challenge = qr;
        wrong_challenge.challenge = nonce(0x99);
        assert!(wrong_challenge.verify_matches_request(&request).is_err());

        // A v1 request profile is refused without any translation.
        let mut v1 = request.clone();
        v1.profile = "aimail.service-confirmation-request/v1".into();
        assert!(v1.validate().is_err());

        // Wrong signature domain/signer is refused.
        let unsigned = without_signature(&request, "signature").unwrap();
        let wrong_domain = sign_object(
            SERVICE_CONFIRMATION_RESPONSE_PROFILE,
            &unsigned,
            &s(SERVICE),
        )
        .unwrap();
        let mut wrong = request.clone();
        wrong.signature = wrong_domain;
        assert!(wrong.verify_signature(&public(SERVICE)).is_err());

        // Address-only members are rejected on person scope and required on address scope.
        let mut person_with_address = request.clone();
        person_with_address.address = Some(ADDRESS.into());
        person_with_address.address_evidence_nonce = Some(nonce(0x76));
        assert!(person_with_address.validate().is_err());
        let mut address_without_fields = request.clone();
        address_without_fields.scope = PersonRelationshipScope::Address;
        assert!(address_without_fields.validate().is_err());

        // TTL > 300 and an already expired request are rejected.
        let mut long = request.clone();
        long.expires_at = long.issued_at + 301;
        long.signature = sign_object(
            SERVICE_CONFIRMATION_REQUEST_SIGNING_DOMAIN,
            &without_signature(&long, "signature").unwrap(),
            &s(SERVICE),
        )
        .unwrap();
        assert!(long.validate().is_err());
        let address_nonce = nonce(0x75);
        let address_request = address_request(&binding, address_nonce);
        address_request.validate().unwrap();
        assert!(address_request.validate_at(1299).is_ok());
        assert!(address_request.validate_at(1300).is_err());

        // Arrays must be sorted, duplicate-free and within their bounds.
        let mut unsorted = request.clone();
        unsorted.requested_claims = vec!["name".into(), "email".into()];
        assert!(unsorted.validate().is_err());
        let mut duplicate = request.clone();
        duplicate.accepted_provider_ids = vec![PROVIDER_ID.into(), PROVIDER_ID.into()];
        assert!(duplicate.validate().is_err());
        let mut empty_claim = request.clone();
        empty_claim.requested_claims = vec![String::new()];
        assert!(empty_claim.validate().is_err());
        let mut bad_assurance = request.clone();
        bad_assurance.minimum_assurance = PersonAssurance::new("unknown-assurance").unwrap();
        assert!(bad_assurance.validate().is_err());
        let mut bad_validity = request.clone();
        bad_validity.relationship_validity_secs = 0;
        assert!(bad_validity.validate().is_err());
        bad_validity.relationship_validity_secs = SERVICE_RELATIONSHIP_MAX_VALIDITY_SECS + 1;
        assert!(bad_validity.validate().is_err());

        // Unknown fields, null optional and missing required members are rejected.
        let mut value = serde_json::to_value(&request).unwrap();
        value["extra"] = json!("x");
        assert!(serde_json::from_value::<ServiceConfirmationRequest>(value).is_err());
        let mut value = serde_json::to_value(&request).unwrap();
        value["address"] = Value::Null;
        assert!(serde_json::from_value::<ServiceConfirmationRequest>(value).is_err());
        let mut value = serde_json::to_value(&request).unwrap();
        value.as_object_mut().unwrap().remove("signature");
        assert!(serde_json::from_value::<ServiceConfirmationRequest>(value).is_err());
        let mut value = serde_json::to_value(&address_request).unwrap();
        value.as_object_mut().unwrap().remove("address");
        let missing: ServiceConfirmationRequest = serde_json::from_value(value).unwrap();
        assert!(missing.validate().is_err());
        let mut value = serde_json::to_value(&address_request).unwrap();
        value["address_evidence_nonce"] = Value::Null;
        assert!(serde_json::from_value::<ServiceConfirmationRequest>(value).is_err());
    }

    #[test]
    fn service_confirmation_response_consent_and_hash_bindings() {
        let fixture = person_confirmation();
        let response = &fixture.response;
        response.validate().unwrap();
        response.validate_against_request(&fixture.request).unwrap();
        response
            .validate_first_processing_at(&fixture.request, 1011)
            .unwrap();
        assert!(
            response
                .validate_first_processing_at(&fixture.request, 1300)
                .is_err()
        );
        assert_eq!(
            response.response_digest().unwrap(),
            response.response_digest().unwrap()
        );
        assert_eq!(response.response_digest().unwrap().len(), 72);
        assert_eq!(
            response.computed_confirmation_hash().unwrap(),
            response.confirmation_hash
        );
        response
            .verify_provider_credential_signature(&public(PROVIDER))
            .unwrap();
        assert!(
            response
                .verify_provider_credential_signature(&public(OTHER))
                .is_err()
        );

        let value = serde_json::to_value(response).unwrap();
        assert!(value.get("signature").is_none());
        assert!(value.get("app_signature").is_none());
        assert!(value.get("person_consent").is_some());
        assert!(value.get("person_host_binding").is_some());

        let statement = response.host_statement();
        assert_eq!(statement, fixture.statement);
        assert_eq!(
            fixture.host_proof.payload_hash,
            statement.payload_hash().unwrap()
        );
        assert_ne!(
            fixture.consent.person_authority, fixture.host_binding.host_id,
            "the fixture must use distinct Person and Host keys"
        );

        // The consent is Person-authority signed; the HostKey cannot satisfy it.
        assert!(fixture.consent.signing_input().unwrap().starts_with(
            format!("{SERVICE_CONFIRMATION_PERSON_CONSENT_SIGNING_DOMAIN}\0").as_bytes()
        ));
        let consent_unsigned = without_signature(&fixture.consent, "signature").unwrap();
        let host_signature = sign_object(
            SERVICE_CONFIRMATION_PERSON_CONSENT_SIGNING_DOMAIN,
            &consent_unsigned,
            &s(HOST),
        )
        .unwrap();
        let mut wrong_person = fixture.consent.clone();
        wrong_person.signature = host_signature;
        assert!(wrong_person.validate().is_err());
        let mut response_wrong_person = response.clone();
        response_wrong_person.person_consent = wrong_person.clone();
        assert!(response_wrong_person.validate().is_err());

        // The Host proof cannot be signed by the Person authority or use the v1 purpose.
        let mut response_wrong_host = response.clone();
        let mut host_proof = response.host_proof.clone();
        host_proof.signature = ed25519::sign_with_seed(&s(PERSON_A), &host_proof.signing_input());
        response_wrong_host.host_proof = host_proof;
        assert!(response_wrong_host.validate().is_err());
        let v1_proof = sign_host_proof_for_payload(
            "aimail.host-confirmation/v1",
            &statement.payload_bytes().unwrap(),
            &fixture.host_binding,
            &s(HOST),
            statement.confirmed_at,
            nonce(0x8a),
        )
        .unwrap();
        let mut response_wrong_purpose = response.clone();
        response_wrong_purpose.host_proof = v1_proof;
        assert!(response_wrong_purpose.validate().is_err());

        // The Host proof nonce must differ from the consent nonce.
        let mut colliding_consent = fixture.consent.clone();
        colliding_consent.consent_nonce = fixture.host_proof.nonce.clone();
        colliding_consent.signature = sign_object(
            SERVICE_CONFIRMATION_PERSON_CONSENT_SIGNING_DOMAIN,
            &without_signature(&colliding_consent, "signature").unwrap(),
            &s(PERSON_A),
        )
        .unwrap();
        let mut response_nonce = response.clone();
        response_nonce.person_consent = colliding_consent;
        assert!(response_nonce.validate().is_err());

        // Confirmation/hash/credential/PHB bindings are all covered.
        let mut wrong_statement_hash = fixture.consent.clone();
        wrong_statement_hash.host_confirmation_hash = digest(0x23);
        wrong_statement_hash.signature = sign_object(
            SERVICE_CONFIRMATION_PERSON_CONSENT_SIGNING_DOMAIN,
            &without_signature(&wrong_statement_hash, "signature").unwrap(),
            &s(PERSON_A),
        )
        .unwrap();
        assert!(
            wrong_statement_hash
                .validate_against_host_statement(&fixture.statement)
                .is_err()
        );

        let mut wrong_hash = response.clone();
        wrong_hash.confirmation_hash = digest(0x12);
        assert!(wrong_hash.validate().is_err());
        let mut wrong_consent_hash = response.clone();
        wrong_consent_hash.person_consent_hash = digest(0x13);
        assert!(wrong_consent_hash.validate().is_err());
        let mut wrong_vc_hash = response.clone();
        wrong_vc_hash.provider_credential_vc_hash = digest(0x14);
        assert!(wrong_vc_hash.validate().is_err());
        let mut wrong_phb_digest = response.clone();
        wrong_phb_digest.person_host_binding_digest = digest(0x15);
        assert!(wrong_phb_digest.validate().is_err());
        let mut wrong_phb_hash = response.clone();
        wrong_phb_hash.person_host_binding_hash = digest(0x16);
        assert!(wrong_phb_hash.validate().is_err());
        let mut wrong_statement = response.clone();
        wrong_statement.relation = "different".into();
        assert!(wrong_statement.validate().is_err());

        // Person-scope responses must not carry address-scope objects.
        let mut person_with_address_object = response.clone();
        let gateway_host_binding = host_binding_for(GATEWAY_HOST, 100, None);
        person_with_address_object.address_host_binding = Some(address_host_binding(
            &fixture.host_binding,
            &gateway_host_binding,
        ));
        assert!(person_with_address_object.validate().is_err());

        // Unknown fields, removed Person consent and explicit null optionals are rejected.
        let mut value = serde_json::to_value(response).unwrap();
        value["extra"] = json!(true);
        assert!(serde_json::from_value::<ServiceConfirmationResponse>(value).is_err());
        let mut value = serde_json::to_value(response).unwrap();
        value.as_object_mut().unwrap().remove("person_consent");
        assert!(serde_json::from_value::<ServiceConfirmationResponse>(value).is_err());
        let mut value = serde_json::to_value(response).unwrap();
        value["address"] = Value::Null;
        assert!(serde_json::from_value::<ServiceConfirmationResponse>(value).is_err());
        let mut value = serde_json::to_value(&fixture.consent).unwrap();
        value["extra"] = json!("x");
        assert!(serde_json::from_value::<ServiceConfirmationPersonConsentProof>(value).is_err());
        let mut value = serde_json::to_value(&fixture.consent).unwrap();
        value["gateway_address_evidence_hash"] = Value::Null;
        assert!(serde_json::from_value::<ServiceConfirmationPersonConsentProof>(value).is_err());
    }

    #[test]
    fn service_confirmation_receipt_result_and_relationship_v2() {
        let fixture = person_confirmation();
        let result = &fixture.result;
        result.validate().unwrap();
        result.validate_against_request(&fixture.request).unwrap();
        result.verify_service_signatures(&public(SERVICE)).unwrap();
        assert!(result.verify_service_signatures(&public(OTHER)).is_err());
        fixture
            .relationship_vc
            .claims()
            .validate_against_response(&fixture.response)
            .unwrap();
        fixture.relationship_vc.validate().unwrap();
        fixture
            .relationship_vc
            .verify_issuer_proof_signature(&public(SERVICE))
            .unwrap();
        assert!(
            fixture
                .relationship_vc
                .verify_issuer_proof_signature(&public(OTHER))
                .is_err()
        );

        let claims = fixture.relationship_vc.claims();
        let issuance_id = claims.relationship_issuance_id().unwrap();
        assert_eq!(
            issuance_id,
            service_relationship_issuance_id(&claims.relationship_issuance_id_input().unwrap())
                .unwrap()
        );
        assert_eq!(
            service_relationship_anchor_idempotency_key(&issuance_id).unwrap(),
            format!(
                "{}{}",
                SERVICE_RELATIONSHIP_ANCHOR_IDEMPOTENCY_KEY_PREFIX,
                issuance_id.strip_prefix("blake2b:").unwrap()
            )
        );
        assert_eq!(
            fixture.relationship_vc.credential().id,
            service_relationship_vc_id(&issuance_id).unwrap()
        );
        assert!(fixture.relationship_vc.claims().is_active_at(1011));
        assert!(!fixture.relationship_vc.claims().is_active_at(4610));

        // The relationship VC must carry its exact signed consent and hash.
        assert_eq!(
            claims.person_consent_hash,
            fixture.consent.consent_hash().unwrap()
        );
        assert_eq!(claims.person_consent, fixture.consent);
        let mut wrong_consent = claims.clone();
        wrong_consent.person_consent_hash = digest(0x21);
        assert!(wrong_consent.validate().is_err());
        let mut wrong_confirmation = claims.clone();
        wrong_confirmation.confirmation_hash = digest(0x22);
        assert!(
            wrong_confirmation
                .validate_against_response(&fixture.response)
                .is_err()
        );

        // v1 profile, v1 field set and unknown claim fields are rejected.
        let mut v1 = fixture.relationship_vc.credential().clone();
        v1.credential_subject["profile"] = json!("credential.person-service-relationship/v1");
        assert!(PersonServiceRelationshipV2::try_from_credential(v1).is_err());
        let mut unknown = fixture.relationship_vc.credential().clone();
        unknown.credential_subject["extra"] = json!(true);
        assert!(PersonServiceRelationshipV2::try_from_credential(unknown).is_err());
        let mut missing = fixture.relationship_vc.credential().clone();
        missing
            .credential_subject
            .as_object_mut()
            .unwrap()
            .remove("person_consent");
        assert!(PersonServiceRelationshipV2::try_from_credential(missing).is_err());

        // Receipt signature domain and relationship references are bound.
        let unsigned = without_signature(&fixture.result.receipt, "signature").unwrap();
        let wrong_domain = sign_object(
            "aimail.service-confirmation-response/v2",
            &unsigned,
            &s(SERVICE),
        )
        .unwrap();
        let mut wrong_receipt = fixture.result.receipt.clone();
        wrong_receipt.signature = wrong_domain;
        assert!(wrong_receipt.verify_signature(&public(SERVICE)).is_err());

        let mut wrong_request_method = fixture.result.receipt.clone();
        wrong_request_method.verification_method = format!("{SERVICE_ID}#other");
        assert!(
            wrong_request_method
                .validate_against_request(&fixture.request)
                .is_err()
        );

        let mut wrong_ref = fixture.result.clone();
        wrong_ref.receipt.relationship_anchor_id = "anchor:other".into();
        wrong_ref.receipt.signature = sign_object(
            SERVICE_CONFIRMATION_RECEIPT_SIGNING_DOMAIN,
            &without_signature(&wrong_ref.receipt, "signature").unwrap(),
            &s(SERVICE),
        )
        .unwrap();
        assert!(wrong_ref.validate().is_err());
        let mut wrong_method = fixture.result.clone();
        wrong_method.receipt.verification_method = format!("{SERVICE_ID}#other");
        wrong_method.receipt.signature = sign_object(
            SERVICE_CONFIRMATION_RECEIPT_SIGNING_DOMAIN,
            &without_signature(&wrong_method.receipt, "signature").unwrap(),
            &s(SERVICE),
        )
        .unwrap();
        assert!(wrong_method.validate().is_err());

        // The receipt is a closed object with no vc/v1 alias.
        let mut value = serde_json::to_value(&fixture.result.receipt).unwrap();
        value["vc"] = json!({});
        assert!(serde_json::from_value::<ServiceConfirmationReceipt>(value).is_err());
        let mut value = serde_json::to_value(&fixture.result.receipt).unwrap();
        value["profile"] = json!(SERVICE_CONFIRMATION_REQUEST_PROFILE);
        assert!(serde_json::from_value::<ServiceConfirmationReceipt>(value).is_err());
        let mut value = serde_json::to_value(&fixture.result).unwrap();
        value["extra"] = json!(true);
        assert!(serde_json::from_value::<ServiceConfirmationResult>(value).is_err());
    }

    #[test]
    fn service_confirmation_address_scope_binds_gateway_evidence() {
        let fixture = address_confirmation();
        let response = &fixture.response;
        response.validate().unwrap();
        response.validate_against_request(&fixture.request).unwrap();
        response
            .validate_first_processing_at(&fixture.request, 1011)
            .unwrap();
        fixture.result.validate().unwrap();
        fixture
            .result
            .validate_against_request(&fixture.request)
            .unwrap();
        fixture
            .relationship_vc
            .claims()
            .validate_against_response(&fixture.response)
            .unwrap();
        assert_eq!(fixture.request.scope, PersonRelationshipScope::Address);
        assert_eq!(fixture.request.address.as_deref(), Some(ADDRESS));
        assert_eq!(
            fixture.request.address_evidence_nonce.as_deref(),
            Some(nonce(0x75).as_str())
        );
        let evidence = response.gateway_address_evidence.as_ref().unwrap();
        assert_eq!(
            evidence.nonce,
            fixture.request.address_evidence_nonce.clone().unwrap()
        );
        assert_eq!(
            evidence.email_binding_state,
            GatewayEmailBindingState::Active
        );
        assert!(evidence.validate_at(1011).is_ok());
        assert!(evidence.validate_at(1300).is_err());
        assert_eq!(
            response.gateway_address_evidence_hash.as_deref(),
            Some(gateway_address_evidence_hash(evidence).unwrap().as_str())
        );

        // Every address-scope member is required; person-scope fallback is impossible.
        let mut value = serde_json::to_value(response).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .remove("gateway_address_evidence");
        let missing: ServiceConfirmationResponse = serde_json::from_value(value).unwrap();
        assert!(missing.validate().is_err());
        let mut value = serde_json::to_value(response).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .remove("address_host_binding");
        let missing: ServiceConfirmationResponse = serde_json::from_value(value).unwrap();
        assert!(missing.validate().is_err());
        let mut value = serde_json::to_value(response).unwrap();
        value.as_object_mut().unwrap().remove("email_binding_vc");
        let missing: ServiceConfirmationResponse = serde_json::from_value(value).unwrap();
        assert!(missing.validate().is_err());
        let mut value = serde_json::to_value(&fixture.request).unwrap();
        value.as_object_mut().unwrap().remove("address");
        let person_scope: ServiceConfirmationRequest = serde_json::from_value(value).unwrap();
        assert!(person_scope.validate().is_err());
        let mut value = serde_json::to_value(response).unwrap();
        value["gateway_address_evidence"] = Value::Null;
        assert!(serde_json::from_value::<ServiceConfirmationResponse>(value).is_err());

        // Altering evidence references or the evidence signature fails closed.
        let mut wrong_hash = response.clone();
        wrong_hash.gateway_address_evidence_hash = Some(digest(0x31));
        assert!(wrong_hash.validate().is_err());
        let mut wrong_binding_hash = response.clone();
        wrong_binding_hash.address_host_binding_hash = Some(digest(0x32));
        assert!(wrong_binding_hash.validate().is_err());
        let mut wrong_email_hash = response.clone();
        wrong_email_hash.email_binding_vc_hash = Some(digest(0x33));
        assert!(wrong_email_hash.validate().is_err());
        let mut wrong_nonce = response.clone();
        wrong_nonce.address_evidence_nonce = Some(nonce(0x91));
        assert!(wrong_nonce.validate().is_err());
        let mut wrong_evidence = response.clone();
        wrong_evidence
            .gateway_address_evidence
            .as_mut()
            .unwrap()
            .nonce = nonce(0x92);
        assert!(wrong_evidence.validate().is_err());
        let mut wrong_signer = response.clone();
        let mut evidence = evidence.clone();
        evidence.signature = sign_object(
            GATEWAY_ADDRESS_EVIDENCE_SIGNING_DOMAIN,
            &without_signature(&evidence, "signature").unwrap(),
            &s(OTHER),
        )
        .unwrap();
        // Replacing only the signature still fails signer verification.
        wrong_signer.gateway_address_evidence = Some(evidence);
        assert!(wrong_signer.validate().is_err());

        // Gateway evidence signer must not equal the current Host/Person keys.
        let mut conflicting = response.clone();
        let mut evidence = conflicting.gateway_address_evidence.clone().unwrap();
        evidence.signer = d(HOST);
        evidence.signature = String::new();
        evidence.signature = sign_object(
            GATEWAY_ADDRESS_EVIDENCE_SIGNING_DOMAIN,
            &without_signature(&evidence, "signature").unwrap(),
            &s(HOST),
        )
        .unwrap();
        conflicting.gateway_address_evidence = Some(evidence);
        assert!(conflicting.validate().is_err());

        let mut wrong_email_vc = response.clone();
        wrong_email_vc
            .email_binding_vc
            .as_mut()
            .unwrap()
            .credential_subject["profile"] = json!("credential.email-binding-vc/v2");
        assert!(wrong_email_vc.validate().is_err());

        // Address-scope receipt/result also carry all address references.
        let mut wrong_receipt = fixture.result.clone();
        wrong_receipt.receipt.address_host_binding_hash = Some(digest(0x34));
        assert!(wrong_receipt.validate().is_err());
        let mut wrong_claims = fixture.relationship_vc.claims().clone();
        wrong_claims.address = Some("bob@example.com".into());
        assert!(wrong_claims.validate().is_err());
        wrong_claims.address = Some(ADDRESS.into());
        wrong_claims.gateway_address_evidence_hash = Some(digest(0x35));
        assert!(wrong_claims.validate().is_err());
    }

    fn recovery_request(fixture: &ConfirmationFixture) -> ServiceRelationshipRecoveryRequest {
        ServiceRelationshipRecoveryRequestBody {
            service_id: SERVICE_ID.to_string(),
            person_id: PERSON_ID.to_string(),
            host_id: d(HOST),
            host_key_binding_hash: fixture.host_binding.binding_hash(),
            hia_id: HIA_ID.to_string(),
            person_authority: d(PERSON_A),
            previous_relationship: IssuedVcReference {
                issuer: SERVICE_ID.to_string(),
                vc_hash: fixture.relationship_vc.vc_hash_prefixed().unwrap(),
                anchor_id: RELATIONSHIP_ANCHOR_ID.to_string(),
            },
            scope: fixture.request.scope,
            relation: fixture.request.relation.clone(),
            requested_claims: fixture.request.requested_claims.clone(),
            accepted_provider_ids: fixture.request.accepted_provider_ids.clone(),
            minimum_assurance: fixture.request.minimum_assurance.clone(),
            relationship_validity_secs: fixture.request.relationship_validity_secs,
            recovery_nonce: nonce(0x83),
            address: fixture.request.address.clone(),
        }
        .sign_host_proof(fixture.host_binding.clone(), &s(HOST), 1200, nonce(0x84))
        .unwrap()
    }

    #[test]
    fn service_relationship_recovery_request_is_host_authenticated_and_exact() {
        let fixture = person_confirmation();
        let request = recovery_request(&fixture);
        request.validate().unwrap();
        request.validate_at(1200).unwrap();
        assert_eq!(
            request.host_execution_proof.purpose,
            SERVICE_RELATIONSHIP_RECOVERY_REQUEST_PROOF_PURPOSE
        );
        assert_eq!(
            request.host_execution_proof.payload_hash,
            request.body().host_proof_payload_hash().unwrap()
        );
        assert!(request.host_proof_payload().unwrap().starts_with(b"{\""));
        let recovery_id = request.recovery_id().unwrap();
        assert_eq!(recovery_id, request.recovery_id().unwrap());
        assert_eq!(recovery_id.len(), 72);
        assert_eq!(
            recovery_id,
            service_relationship_recovery_id(&ServiceRelationshipRecoveryIdInput {
                service_id: SERVICE_ID.to_string(),
                person_id: PERSON_ID.to_string(),
                previous_relationship_issuer: SERVICE_ID.to_string(),
                previous_relationship_vc_hash: fixture.relationship_vc.vc_hash_prefixed().unwrap(),
                previous_relationship_anchor_id: RELATIONSHIP_ANCHOR_ID.to_string(),
            })
            .unwrap()
        );
        let wrong_recovery_id_input = ServiceRelationshipRecoveryIdInput {
            service_id: SERVICE_ID.to_string(),
            person_id: PERSON_ID.to_string(),
            previous_relationship_issuer: "did:web:other.example".to_string(),
            previous_relationship_vc_hash: fixture.relationship_vc.vc_hash_prefixed().unwrap(),
            previous_relationship_anchor_id: RELATIONSHIP_ANCHOR_ID.to_string(),
        };
        assert!(service_relationship_recovery_id(&wrong_recovery_id_input).is_err());

        // The previous relationship must be a relationship of this Service.
        let mut body = request.body();
        body.previous_relationship.issuer = "did:web:other.example".into();
        assert!(body.validate().is_err());
        let mut body = request.body();
        body.previous_relationship.vc_hash = digest(0x41);
        body.previous_relationship.anchor_id = "anchor:other".into();
        let changed = body
            .sign_host_proof(fixture.host_binding.clone(), &s(HOST), 1200, nonce(0x84))
            .unwrap();
        assert_ne!(changed.recovery_id().unwrap(), recovery_id);

        // A signed-only/un-anchored relationship is not a predecessor: the anchor id is required.
        let mut body = request.body();
        body.previous_relationship.anchor_id = String::new();
        assert!(body.validate().is_err());

        // Address scope requires the exact address and carries no other address-scope objects.
        let mut body = request.body();
        body.scope = PersonRelationshipScope::Address;
        body.address = None;
        assert!(body.validate().is_err());
        body.address = Some(ADDRESS.into());
        assert!(body.validate().is_ok());

        // A moved or differently-purposed Host signature is rejected.
        let mut moved = request.clone();
        moved.host_execution_proof.signature =
            ed25519::sign_with_seed(&s(PERSON_A), &moved.host_execution_proof.signing_input());
        assert!(moved.validate().is_err());
        let mut wrong_purpose = request.clone();
        wrong_purpose.host_execution_proof.purpose = "aimail.service-confirmation.order/v1".into();
        wrong_purpose.host_execution_proof.signature = ed25519::sign_with_seed(
            &s(HOST),
            &wrong_purpose.host_execution_proof.signing_input(),
        );
        assert!(wrong_purpose.validate().is_err());
        let mut wrong_binding = request.clone();
        wrong_binding.host_key_binding = host_binding(100, Some(5000));
        assert!(wrong_binding.validate().is_err());
        let mut wrong_nonce = request.clone();
        wrong_nonce.recovery_nonce = "aa".repeat(31);
        assert!(wrong_nonce.validate().is_err());

        // The request carries no attempt_no and rejects unknown/null optional fields.
        let mut value = serde_json::to_value(&request).unwrap();
        value["attempt_no"] = json!(1);
        assert!(serde_json::from_value::<ServiceRelationshipRecoveryRequest>(value).is_err());
        let mut value = serde_json::to_value(&request).unwrap();
        value["address"] = Value::Null;
        assert!(serde_json::from_value::<ServiceRelationshipRecoveryRequest>(value).is_err());
        let mut value = serde_json::to_value(&request).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .remove("previous_relationship");
        assert!(serde_json::from_value::<ServiceRelationshipRecoveryRequest>(value).is_err());
    }

    #[test]
    fn service_relationship_recovery_response_and_anchored_successor_report() {
        let fixture = person_confirmation();
        let recovery = recovery_request(&fixture);
        let recovery_id = recovery.recovery_id().unwrap();
        let request = fixture.request.clone();
        let qr = request.qr().unwrap();
        let pending = ServiceRelationshipRecoveryResponse {
            recovery_id: recovery_id.clone(),
            attempt: 1,
            status: ServiceRelationshipRecoveryStatus::ConfirmationPending,
            request: request.clone(),
            qr: qr.clone(),
            confirmation_result: None,
        };
        pending.validate().unwrap();
        let mut completed = pending.clone();
        completed.status = ServiceRelationshipRecoveryStatus::Completed;
        completed.confirmation_result = Some(fixture.result.clone());
        completed.validate().unwrap();

        let mut pending_with_result = pending.clone();
        pending_with_result.confirmation_result = Some(fixture.result.clone());
        assert!(pending_with_result.validate().is_err());
        let mut completed_without_result = completed.clone();
        completed_without_result.confirmation_result = None;
        assert!(completed_without_result.validate().is_err());
        let mut zero_attempt = pending.clone();
        zero_attempt.attempt = 0;
        assert!(zero_attempt.validate().is_err());
        let mut bad_qr = pending.clone();
        bad_qr.qr.request_hash = digest(0x51);
        assert!(bad_qr.validate().is_err());
        let mut bad_result = completed.clone();
        bad_result
            .confirmation_result
            .as_mut()
            .unwrap()
            .receipt
            .request_id = nonce(0x55);
        assert!(bad_result.validate().is_err());
        let mut value = serde_json::to_value(&pending).unwrap();
        value["extra"] = json!(true);
        assert!(serde_json::from_value::<ServiceRelationshipRecoveryResponse>(value).is_err());
        let mut value = serde_json::to_value(&pending).unwrap();
        value["confirmation_result"] = Value::Null;
        assert!(serde_json::from_value::<ServiceRelationshipRecoveryResponse>(value).is_err());

        let successor = ServiceRelationshipRecoverySuccessor {
            issuer: SERVICE_ID.to_string(),
            vc_hash: fixture.relationship_vc.vc_hash_prefixed().unwrap(),
            anchor_id: RELATIONSHIP_ANCHOR_ID.to_string(),
            profile: PERSON_SERVICE_RELATIONSHIP_V2_PROFILE.to_string(),
            key_did: d(SERVICE),
            authority_key_binding: AuthorityKeyBinding {
                key_did: d(SERVICE),
                role: AuthorityKeyRole::ServiceIssuer,
                principal_kind: AuthorityPrincipalKind::Service,
                principal_id: SERVICE_ID.to_string(),
                verification_method: Some(SERVICE_METHOD.to_string()),
                bound_at: 900,
                retired_at: None,
            },
            relationship_vc: fixture.relationship_vc.clone(),
        };
        successor.validate().unwrap();
        let report = ServiceRelationshipRecoverySuccessorReport {
            error: "service_relationship_recovery_successor".to_string(),
            detail: "an anchored successor relationship exists".to_string(),
            recovery_id: recovery_id.clone(),
            attempt_no: 1,
            successor: successor.clone(),
        };
        report.validate().unwrap();

        let mut retired_after_signing = successor.clone();
        retired_after_signing.authority_key_binding.retired_at = Some(2000);
        retired_after_signing.validate().unwrap();
        let mut retired_at_signing = successor.clone();
        retired_at_signing.authority_key_binding.retired_at = Some(1010);
        assert!(retired_at_signing.validate().is_err());
        let mut bound_late = successor.clone();
        bound_late.authority_key_binding.bound_at = 1011;
        assert!(bound_late.validate().is_err());
        let mut wrong_key = successor.clone();
        wrong_key.key_did = d(OTHER);
        assert!(wrong_key.validate().is_err());
        let mut wrong_vc_hash = successor.clone();
        wrong_vc_hash.vc_hash = digest(0x61);
        assert!(wrong_vc_hash.validate().is_err());
        let mut wrong_profile = successor.clone();
        wrong_profile.profile = "credential.person-service-relationship/v1".into();
        assert!(wrong_profile.validate().is_err());
        let mut wrong_anchor = successor;
        wrong_anchor.anchor_id = "anchor:other".into();
        assert!(wrong_anchor.validate().is_err());

        let mut wrong_error = report.clone();
        wrong_error.error = "conflict".into();
        assert!(wrong_error.validate().is_err());
        let mut wrong_detail = report.clone();
        wrong_detail.detail = "line\nbreak".into();
        assert!(wrong_detail.validate().is_err());
        let mut value = serde_json::to_value(&report).unwrap();
        assert!(
            value["successor"]["authority_key_binding"]
                .get("retired_at")
                .is_none()
        );
        value["extra"] = json!(true);
        assert!(
            serde_json::from_value::<ServiceRelationshipRecoverySuccessorReport>(value).is_err()
        );
    }

    #[test]
    fn credential_status_variants_and_reissue_success_status_are_closed() {
        for (status, wire) in [
            (CredentialStatus::Pending, "pending"),
            (CredentialStatus::CredentialReady, "credential_ready"),
            (CredentialStatus::Accepted, "accepted"),
            (CredentialStatus::Superseded, "superseded"),
            (CredentialStatus::Historical, "historical"),
            (CredentialStatus::Failed, "failed"),
        ] {
            assert_eq!(serde_json::to_value(status).unwrap(), json!(wire));
            assert_eq!(
                serde_json::from_value::<CredentialStatus>(json!(wire)).unwrap(),
                status
            );
        }
        assert!(serde_json::from_value::<CredentialStatus>(json!("failed_reissue")).is_err());

        for (status, wire) in [
            (ProviderCredentialReissueStatus::Pending, "pending"),
            (
                ProviderCredentialReissueStatus::CredentialReady,
                "credential_ready",
            ),
            (ProviderCredentialReissueStatus::Accepted, "accepted"),
        ] {
            assert_eq!(serde_json::to_value(status).unwrap(), json!(wire));
            assert_eq!(
                serde_json::from_value::<ProviderCredentialReissueStatus>(json!(wire)).unwrap(),
                status
            );
        }
        assert!(
            serde_json::from_value::<ProviderCredentialReissueStatus>(json!("failed")).is_err()
        );
    }

    #[test]
    fn activation_and_reissue_responses_enforce_credential_delivery_rules() {
        let enrollment = enrollment_fixture();
        let activation = signed_provider_activation(&enrollment);
        let receipt = activation_receipt(&enrollment, 300, 400);
        let provider = provider_credential_fixture();
        let delivered = EnrollmentActivationResponse {
            reservation_id: enrollment.binding.reservation_id.clone(),
            reserved_hia_id: enrollment.binding.reserved_hia_id.clone(),
            activation_state: ActivationState::ChainActive,
            activation_attempt: 1,
            provider_host_activation: Some(activation.clone()),
            activation_receipt: Some(receipt.clone()),
            activation_evidence: None,
            credential_status: Some(CredentialStatus::CredentialReady),
            credential_issuance_id: Some(provider.issuance_id.clone()),
            credential: Some(provider.credential.clone()),
            issuance_receipt: Some(provider.receipt.clone()),
        };
        delivered.validate().unwrap();
        let accepted = EnrollmentActivationResponse {
            credential_status: Some(CredentialStatus::Accepted),
            ..delivered.clone()
        };
        accepted.validate().unwrap();
        let pending = EnrollmentActivationResponse {
            credential_status: Some(CredentialStatus::Pending),
            credential_issuance_id: Some(provider.issuance_id.clone()),
            credential: None,
            issuance_receipt: None,
            ..delivered.clone()
        };
        pending.validate().unwrap();
        let mut pending_with_credential = pending.clone();
        pending_with_credential.credential = Some(provider.credential.clone());
        pending_with_credential.issuance_receipt = Some(provider.receipt.clone());
        assert!(pending_with_credential.validate().is_err());
        for status in [CredentialStatus::Superseded, CredentialStatus::Historical] {
            let terminal_without_delivery = EnrollmentActivationResponse {
                credential_status: Some(status),
                credential_issuance_id: Some(provider.issuance_id.clone()),
                credential: None,
                issuance_receipt: None,
                ..delivered.clone()
            };
            terminal_without_delivery.validate().unwrap();
        }
        let failed = EnrollmentActivationResponse {
            credential_status: Some(CredentialStatus::Failed),
            credential_issuance_id: Some(provider.issuance_id.clone()),
            credential: None,
            issuance_receipt: None,
            ..delivered.clone()
        };
        failed.validate().unwrap();
        let failed_value = serde_json::to_value(&failed).unwrap();
        assert_eq!(failed_value["credential_status"], json!("failed"));
        for forbidden in [
            "credential",
            "issuance_receipt",
            "acceptance",
            "credential_ready",
            "currentness",
            "readiness",
        ] {
            assert!(!failed_value.as_object().unwrap().contains_key(forbidden));
        }
        let deserialized: EnrollmentActivationResponse =
            serde_json::from_value(failed_value).unwrap();
        assert_eq!(
            deserialized.credential_status,
            Some(CredentialStatus::Failed)
        );
        deserialized.validate().unwrap();
        let mut failed_with_delivery = failed.clone();
        failed_with_delivery.credential = Some(provider.credential.clone());
        failed_with_delivery.issuance_receipt = Some(provider.receipt.clone());
        assert!(failed_with_delivery.validate().is_err());
        let mut failed_without_id = failed.clone();
        failed_without_id.credential_issuance_id = None;
        assert!(failed_without_id.validate().is_err());
        let mut failed_not_chain_active = failed.clone();
        failed_not_chain_active.activation_state = ActivationState::ActivationPending;
        failed_not_chain_active.activation_receipt = None;
        assert!(failed_not_chain_active.validate().is_err());
        let mut status_without_id = delivered.clone();
        status_without_id.credential_issuance_id = None;
        assert!(status_without_id.validate().is_err());
        let mut no_job_with_id = delivered.clone();
        no_job_with_id.credential_status = None;
        no_job_with_id.credential = None;
        no_job_with_id.issuance_receipt = None;
        assert!(no_job_with_id.validate().is_err());
        let mut wrong_credential = delivered.clone();
        wrong_credential.credential_issuance_id = Some(digest(0x71));
        assert!(wrong_credential.validate().is_err());
        let mut wrong_receipt = delivered.clone();
        wrong_receipt.issuance_receipt = Some(IssuanceReceipt {
            issuance_reason: IssuanceReason::Renewal,
            ..provider.receipt.clone()
        });
        assert!(wrong_receipt.validate().is_err());
        let valid_renewal_receipt = IssuanceReceipt {
            issuance_reason: IssuanceReason::Renewal,
            predecessor: Some(PredecessorCredentialRef {
                vc_hash: "aa".repeat(32),
                anchor_id: "anchor:older-credential".to_string(),
                issuer: PROVIDER_SERVICE_ID.to_string(),
            }),
            authorization_digest: Some(digest(0x73)),
            ..provider.receipt.clone()
        };
        let mut renewal_delivery = delivered.clone();
        renewal_delivery.issuance_receipt = Some(valid_renewal_receipt);
        assert!(renewal_delivery.validate().is_err());

        let reissue_pending = ProviderCredentialReissueResponse {
            credential_issuance_id: provider.issuance_id.clone(),
            provider_id: PROVIDER_ID.to_string(),
            credential_status: ProviderCredentialReissueStatus::Pending,
            previous_credential: Some(IssuedVcReference {
                issuer: PROVIDER_SERVICE_ID.to_string(),
                vc_hash: prefixed_vc_hash(provider.credential.credential()).unwrap(),
                anchor_id: PROVIDER_ANCHOR_ID.to_string(),
            }),
            credential: None,
            issuance_receipt: None,
        };
        reissue_pending.validate().unwrap();
        let mut failed_reissue_success = serde_json::to_value(&reissue_pending).unwrap();
        failed_reissue_success["credential_status"] = json!("failed");
        assert!(
            serde_json::from_value::<ProviderCredentialReissueResponse>(failed_reissue_success)
                .is_err()
        );
        let reissue_delivered = ProviderCredentialReissueResponse {
            credential_issuance_id: provider.issuance_id.clone(),
            provider_id: PROVIDER_ID.to_string(),
            credential_status: ProviderCredentialReissueStatus::Accepted,
            previous_credential: None,
            credential: Some(provider.credential.clone()),
            issuance_receipt: Some(provider.receipt.clone()),
        };
        reissue_delivered.validate().unwrap();
        let mut pending_with_credential = reissue_pending.clone();
        pending_with_credential.credential = Some(provider.credential.clone());
        pending_with_credential.issuance_receipt = Some(provider.receipt.clone());
        assert!(pending_with_credential.validate().is_err());
        let mut unexpected_predecessor = reissue_delivered.clone();
        unexpected_predecessor.previous_credential = Some(IssuedVcReference {
            issuer: PROVIDER_SERVICE_ID.to_string(),
            vc_hash: digest(0x72),
            anchor_id: "anchor:previous".into(),
        });
        assert!(unexpected_predecessor.validate().is_err());
        let mut value = serde_json::to_value(&reissue_pending).unwrap();
        value["credential"] = Value::Null;
        assert!(serde_json::from_value::<ProviderCredentialReissueResponse>(value).is_err());
    }
    #[test]
    fn gateway_evidence_rejects_gateway_owner_and_gateway_host_key_conflicts() {
        let fixture = address_confirmation();
        let response = &fixture.response;
        let base = response.gateway_address_evidence.clone().unwrap();
        let owner_host_binding = &fixture.host_binding;

        // signer == owner_host_id
        let mut claims = base.address_host_binding_claims.clone();
        claims.issuer = d(HOST);
        let binding_hash = claims.binding_hash().unwrap();
        let mut evidence = base.clone();
        evidence.signer = d(HOST);
        evidence.address_host_binding_claims = claims;
        evidence.address_host_binding_hash = binding_hash;
        evidence.signature = String::new();
        evidence.signature = sign_object(
            GATEWAY_ADDRESS_EVIDENCE_SIGNING_DOMAIN,
            &without_signature(&evidence, "signature").unwrap(),
            &s(HOST),
        )
        .unwrap();
        assert!(matches!(
            evidence.validate(),
            Err(ServiceV2Error::InvalidField {
                field: "signer",
                ..
            })
        ));

        // signer == gateway issuer Host
        let mut claims = base.address_host_binding_claims.clone();
        claims.issuer = d(GATEWAY_HOST);
        let binding_hash = claims.binding_hash().unwrap();
        let mut evidence = base.clone();
        evidence.signer = d(GATEWAY_HOST);
        evidence.address_host_binding_claims = claims;
        evidence.address_host_binding_hash = binding_hash;
        evidence.signature = String::new();
        evidence.signature = sign_object(
            GATEWAY_ADDRESS_EVIDENCE_SIGNING_DOMAIN,
            &without_signature(&evidence, "signature").unwrap(),
            &s(GATEWAY_HOST),
        )
        .unwrap();
        assert!(matches!(
            evidence.validate(),
            Err(ServiceV2Error::InvalidField {
                field: "signer",
                ..
            })
        ));

        // owner Host == gateway issuer Host
        let mut claims = base.address_host_binding_claims.clone();
        claims.issuer_host = HostRef::from_binding(owner_host_binding);
        let binding_hash = claims.binding_hash().unwrap();
        let mut evidence = base.clone();
        evidence.address_host_binding_claims = claims;
        evidence.address_host_binding_hash = binding_hash;
        evidence.signature = String::new();
        evidence.signature = sign_object(
            GATEWAY_ADDRESS_EVIDENCE_SIGNING_DOMAIN,
            &without_signature(&evidence, "signature").unwrap(),
            &s(GATEWAY),
        )
        .unwrap();
        assert!(matches!(
            evidence.validate(),
            Err(ServiceV2Error::InvalidField {
                field: "owner_host_id",
                ..
            })
        ));

        // The conformant fixture uses distinct Gateway issuer, Gateway Host and owner Host keys.
        assert_ne!(base.signer, base.owner_host_id);
        assert_ne!(
            base.signer,
            base.address_host_binding_claims.issuer_host.host_id
        );
        assert_ne!(
            base.owner_host_id,
            base.address_host_binding_claims.issuer_host.host_id
        );
        base.validate().unwrap();
    }

    #[test]
    fn address_scope_binds_email_binding_vc_internal_fields() {
        let gateway_host_binding = host_binding_for(GATEWAY_HOST, 100, None);
        let cases = [
            (
                email_binding_vc_with(
                    &gateway_host_binding,
                    "did:web:other.example",
                    ADDRESS,
                    &d(HOST),
                    EMAIL_ANCHOR_ID,
                ),
                "email_binding_vc.issuer",
            ),
            (
                email_binding_vc_with(
                    &gateway_host_binding,
                    GATEWAY_ID,
                    "bob@example.com",
                    &d(HOST),
                    EMAIL_ANCHOR_ID,
                ),
                "email_binding_vc.credentialSubject.email",
            ),
            (
                email_binding_vc_with(
                    &gateway_host_binding,
                    GATEWAY_ID,
                    ADDRESS,
                    &d(OTHER),
                    EMAIL_ANCHOR_ID,
                ),
                "email_binding_vc.credentialSubject.subject_host",
            ),
            (
                email_binding_vc_with(
                    &gateway_host_binding,
                    GATEWAY_ID,
                    ADDRESS,
                    &d(HOST),
                    "anchor:other",
                ),
                "email_binding_vc.anchor_id",
            ),
        ];
        for (email_binding_vc, expected_field) in cases {
            let fixture = address_confirmation_with_email(email_binding_vc, EMAIL_ANCHOR_ID);
            assert!(matches!(
                fixture.response.validate(),
                Err(ServiceV2Error::InvalidField { field, .. }) if field == expected_field
            ));
        }
    }

    #[test]
    fn provider_ops_error_envelope_is_closed_and_detail_is_bounded() {
        let envelope = ProviderOpsErrorEnvelope {
            error: "invalid_argument".to_string(),
            detail: "request body is not closed".to_string(),
        };
        envelope.validate().unwrap();
        let provider_credential_failed = ProviderOpsErrorEnvelope {
            error: "provider_credential_failed".to_string(),
            detail: "terminal failed issuance".to_string(),
        };
        provider_credential_failed.validate().unwrap();
        assert_eq!(
            serde_json::to_value(&provider_credential_failed).unwrap(),
            json!({
                "error": "provider_credential_failed",
                "detail": "terminal failed issuance"
            })
        );
        let empty_detail = ProviderOpsErrorEnvelope {
            error: "service_not_allowed".to_string(),
            detail: String::new(),
        };
        empty_detail.validate().unwrap();
        let mut invalid_code = envelope.clone();
        invalid_code.error = "Invalid-Argument".to_string();
        assert!(invalid_code.validate().is_err());
        let mut invalid_detail = envelope.clone();
        invalid_detail.detail = "x".repeat(513);
        assert!(invalid_detail.validate().is_err());
        let mut control_detail = envelope.clone();
        control_detail.detail = "line\nbreak".to_string();
        assert!(control_detail.validate().is_err());
        let value = serde_json::to_value(&envelope).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 2);
        let mut value = serde_json::to_value(&envelope).unwrap();
        value["extra"] = json!(true);
        assert!(serde_json::from_value::<ProviderOpsErrorEnvelope>(value).is_err());
        let mut value = serde_json::to_value(&envelope).unwrap();
        value["detail"] = Value::Null;
        assert!(serde_json::from_value::<ProviderOpsErrorEnvelope>(value).is_err());
    }
}
