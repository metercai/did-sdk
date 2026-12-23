//! New Provider-format credentials (HostLicense, ServiceIdentityBinding, AuthorityDelegation).
//!
//! The already implemented Host profiles keep their own v1 wire forms. New profiles use the
//! common envelope from `docs/Credential-Profile-Wire-Contract.md`: a profile ID, typed claims,
//! an authority proof and the issuer Host's execution proof. Both proofs sign the same canonical
//! claims input.

pub mod service_identity_binding;

pub use service_identity_binding::{
    SERVICE_IDENTITY_BINDING_AUTHORITY_SCHEME, SERVICE_IDENTITY_BINDING_ISSUE_PURPOSE,
    ServiceIdentityBinding, ServiceIdentityBindingAuthoritySigner, ServiceIdentityBindingClaims,
    issue_service_identity_binding,
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::host::{HostExecutionProof, HostRef};

/// Domain line of the common Provider VC claims signing input.
pub const PROVIDER_CREDENTIAL_CLAIMS_DOMAIN: &str = "ProviderCredentialClaims-v1";

/// A typed `{scheme, data}` authority proof envelope.
///
/// The profile fixes the allowed scheme and the data shape. The authority-specific verifier
/// checks the signature and also performs role/registry/HostBinding checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderAuthorityProof {
    /// Proof scheme identifier, interpreted by the profile verifier.
    pub scheme: String,
    /// Scheme-specific proof data.
    pub data: serde_json::Value,
}

/// Provider-format credential failure.
#[derive(Debug, Error)]
pub enum ProviderCredentialError {
    /// The profile is unknown, unregistered or not the expected profile.
    #[error("unsupported Provider credential profile: {0}")]
    UnsupportedProfile(String),
    /// A signed claim or proof field is malformed.
    #[error("invalid Provider credential field {field}: {reason}")]
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Failure reason.
        reason: String,
    },
    /// Claims could not be serialized into the canonical signing input.
    #[error("Provider credential serialization failed: {0}")]
    Serialization(String),
    /// The authority proof or an authority fact was rejected.
    #[error("Provider credential authority rejected: {0}")]
    AuthorityRejected(String),
    /// The issuer Host execution proof is invalid.
    #[error("Provider credential issuer Host proof invalid: {0}")]
    HostProofInvalid(String),
    /// The issuer Host execution proof does not match the signed issuerHost claim.
    #[error("Provider credential issuerHost proof does not match issuer_host")]
    IssuerHostMismatch,
    /// Host or authority signing failed.
    #[error("Provider credential signing failed: {0}")]
    SigningFailed(String),
}

/// Canonical bytes signed by both the authority proof and the issuer Host proof.
pub fn claims_signing_input<C: Serialize>(
    profile: &str,
    claims: &C,
) -> Result<Vec<u8>, ProviderCredentialError> {
    if profile.is_empty() || profile.contains(['\r', '\n']) {
        return Err(ProviderCredentialError::InvalidField {
            field: "profile",
            reason: "must be non-empty and single-line".into(),
        });
    }
    let value = serde_json::to_value(claims)
        .map_err(|error| ProviderCredentialError::Serialization(error.to_string()))?;
    let canonical = crate::keyvault_core::sd::canonical_json(&value);
    let mut input = Vec::new();
    input.extend_from_slice(PROVIDER_CREDENTIAL_CLAIMS_DOMAIN.as_bytes());
    input.push(b'\n');
    input.extend_from_slice(profile.as_bytes());
    input.push(b'\n');
    input.extend_from_slice(canonical.as_bytes());
    input.push(b'\n');
    Ok(input)
}

/// Verify the issuer Host proof shape, purpose, payload and signed Host reference.
///
/// Host-key currentness and the authority's HostBinding are caller/profile responsibilities.
pub fn verify_issuer_host_proof(
    proof: &HostExecutionProof,
    expected_host: &HostRef,
    expected_purpose: &str,
    signing_input: &[u8],
) -> Result<(), ProviderCredentialError> {
    if proof.purpose != expected_purpose {
        return Err(ProviderCredentialError::HostProofInvalid(
            "issuerHost proof has the wrong purpose".into(),
        ));
    }
    proof
        .verify_payload(signing_input)
        .map_err(|error| ProviderCredentialError::HostProofInvalid(error.to_string()))?;
    if proof.host_ref() != *expected_host {
        return Err(ProviderCredentialError::IssuerHostMismatch);
    }
    Ok(())
}
