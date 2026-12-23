//! PrincipalHostBinding: authority-issued Host authorization claims and Host acceptance proofs.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::DidSdkError;
use crate::profile::{CredentialProfileKind, ProfileRegistry};

use super::context::HostContext;
use super::identity::validate_host_id_shape;
use super::proof::HostExecutionProof;
use super::reference::HostRef;

/// Provider profile ID for PrincipalHostBinding.
pub const HOST_PRINCIPAL_BINDING_PROFILE: &str = "host.principal-binding/v1";
/// Host execution proof purpose used by the issuing authority's Host.
pub const HOST_BINDING_ISSUE_PURPOSE: &str = "host.principal-binding.issue";
/// Host execution proof purpose used by the bound Host.
pub const HOST_BINDING_ACCEPT_PURPOSE: &str = "host.principal-binding.accept";
/// Built-in authority proof scheme: Ed25519 signature by a did:key authority.
pub const HOST_BINDING_AUTHORITY_DID_KEY_SCHEME: &str = "did:key-ed25519-v1";

/// Lifecycle state of a PrincipalHostBinding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostBindingState {
    /// Binding is active.
    Active,
    /// Binding is reserved but not yet active.
    Reserved,
    /// Binding is revoked.
    Revoked,
}

impl HostBindingState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Reserved => "reserved",
            Self::Revoked => "revoked",
        }
    }
}

/// Authority-specific proof for a PrincipalHostBinding.
///
/// The `data` shape is defined by the authority domain. Verification is delegated to a
/// [`HostBindingAuthorityVerifier`] supplied by the authority/profile integrator; did-sdk does not
/// treat arbitrary `data` as trusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostBindingAuthorityProof {
    /// Proof/authority scheme identifier, interpreted by the authority verifier.
    pub scheme: String,
    /// Scheme-specific proof data.
    pub data: serde_json::Value,
}

impl HostBindingAuthorityProof {
    /// Construct the built-in `did:key-ed25519-v1` authority proof envelope.
    #[must_use]
    pub fn did_key_ed25519(signer: &str, signature_hex: &str) -> Self {
        Self {
            scheme: HOST_BINDING_AUTHORITY_DID_KEY_SCHEME.into(),
            data: serde_json::json!({
                "signer": signer,
                "signature": signature_hex,
            }),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DidKeyAuthorityProofData {
    signer: String,
    signature: String,
}

/// Signed claim set of a PrincipalHostBinding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostBindingClaims {
    /// Authority identifier for this binding.
    pub issuer: String,
    /// `address`, `service`, `participant`, or an authority-defined kind.
    pub subject_kind: String,
    /// Stable HostedPrincipal/SID identifier.
    pub subject_id: String,
    /// Host authorized for the principal.
    pub host_id: String,
    /// Optional role/scope constraint; not a grant by itself.
    pub role: Option<String>,
    /// Optional service/address scope.
    pub scope: Option<String>,
    /// Optional address workspace constraint.
    pub workspace: Option<String>,
    /// Unix seconds, must be > 0.
    pub valid_from: u64,
    /// Optional Unix-seconds end.
    pub valid_until: Option<u64>,
    /// Binding lifecycle state.
    pub binding_state: HostBindingState,
    /// Initial HostKeyBinding hash for global HostIdentityAnchor trust.
    pub initial_host_key_binding_hash: String,
    /// Initial HostKeyBinding generation for global HostIdentityAnchor trust.
    pub initial_hkb_generation: u64,
    /// Host that executed the authority's issuance.
    pub issuer_host: HostRef,
}

/// Authority-issued authorization of a HostedPrincipal to act through a Host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalHostBinding {
    /// Profile identifier.
    pub profile: String,
    /// Principal/Host claims.
    pub claims: HostBindingClaims,
    /// Scheme-specific authority proof.
    pub authority_proof: HostBindingAuthorityProof,
    /// Host execution proof by the authority's Host.
    pub issuer_host_proof: HostExecutionProof,
    /// Host execution proof accepting the binding.
    pub host_acceptance: HostExecutionProof,
}

/// Validation error for PrincipalHostBinding.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HostBindingError {
    /// Profile is unsupported.
    #[error("unsupported HostBinding profile: {0}")]
    UnsupportedProfile(String),
    /// A field is malformed.
    #[error("invalid HostBinding field {field}: {reason}")]
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Reason.
        reason: String,
    },
    /// Authority proof verification failed.
    #[error("HostBinding authority rejected: {0}")]
    AuthorityRejected(String),
    /// A Host execution proof is invalid.
    #[error("HostBinding Host proof invalid: {0}")]
    HostProofInvalid(String),
    /// The issuer Host proof does not match the issuerHost claim.
    #[error("HostBinding issuerHost proof does not match issuer_host")]
    IssuerHostMismatch,
    /// The accepting Host proof does not match the bound HostID.
    #[error("HostBinding Host acceptance proof does not match host_id")]
    HostIdMismatch,
    /// Binding is not active at the requested time.
    #[error("HostBinding is not active")]
    NotActive,
    /// Host execution proof or authority signing failed.
    #[error("HostBinding signing failed: {0}")]
    SigningFailed(String),
}

impl HostBindingClaims {
    /// Validate claim shapes without access to the proof objects.
    pub fn validate(&self) -> Result<(), HostBindingError> {
        validate_line_field("issuer", &self.issuer)?;
        validate_line_field("subject_kind", &self.subject_kind)?;
        validate_line_field("subject_id", &self.subject_id)?;
        validate_host_id_shape(&self.host_id).map_err(|error| HostBindingError::InvalidField {
            field: "host_id",
            reason: error.to_string(),
        })?;
        validate_optional_field("role", self.role.as_deref())?;
        validate_optional_field("scope", self.scope.as_deref())?;
        validate_optional_field("workspace", self.workspace.as_deref())?;
        if self.valid_from == 0 {
            return Err(HostBindingError::InvalidField {
                field: "valid_from",
                reason: "must be greater than zero".into(),
            });
        }
        if let Some(valid_until) = self.valid_until {
            if valid_until < self.valid_from {
                return Err(HostBindingError::InvalidField {
                    field: "valid_until",
                    reason: "must not be before valid_from".into(),
                });
            }
        }
        crate::validate_blake2b_hash_field(
            "initial_host_key_binding_hash",
            &self.initial_host_key_binding_hash,
        )
        .map_err(|error| HostBindingError::InvalidField {
            field: "initial_host_key_binding_hash",
            reason: error.to_string(),
        })?;
        if self.initial_hkb_generation == 0 {
            return Err(HostBindingError::InvalidField {
                field: "initial_hkb_generation",
                reason: "must be greater than zero".into(),
            });
        }
        self.issuer_host
            .validate()
            .map_err(|error| HostBindingError::InvalidField {
                field: "issuer_host",
                reason: error.to_string(),
            })?;
        Ok(())
    }

    /// Canonical bytes signed by authority proof, issuer Host proof and bound Host acceptance proof.
    pub fn signing_input(&self) -> Result<Vec<u8>, HostBindingError> {
        self.validate()?;
        let role = self.role.as_deref().unwrap_or("-");
        let scope = self.scope.as_deref().unwrap_or("-");
        let workspace = self.workspace.as_deref().unwrap_or("-");
        let valid_until = self
            .valid_until
            .map(|value| value.to_string())
            .unwrap_or_else(|| "-".to_string());
        Ok(format!(
            "HostPrincipalBinding-v1\n{profile}\n{issuer}\n{subject_kind}\n{subject_id}\n{host_id}\n{role}\n{scope}\n{workspace}\n{valid_from}\n{valid_until}\n{binding_state}\n{initial_hash}\n{initial_generation}\n{issuer_host_id}\n{issuer_host_did}\n{issuer_host_hash}\n{issuer_host_generation}",
            profile = HOST_PRINCIPAL_BINDING_PROFILE,
            issuer = self.issuer,
            subject_kind = self.subject_kind,
            subject_id = self.subject_id,
            host_id = self.host_id,
            valid_from = self.valid_from,
            binding_state = self.binding_state.as_str(),
            initial_hash = self.initial_host_key_binding_hash,
            initial_generation = self.initial_hkb_generation,
            issuer_host_id = self.issuer_host.host_id,
            issuer_host_did = self.issuer_host.host_did,
            issuer_host_hash = self.issuer_host.host_key_binding_hash,
            issuer_host_generation = self.issuer_host.generation,
        )
        .into_bytes())
    }

    /// BLAKE2b hash of the canonical HostBinding claims.
    pub fn binding_hash(&self) -> Result<String, HostBindingError> {
        let input = self.signing_input()?;
        Ok(format!(
            "blake2b:{}",
            hex::encode(crate::keyvault_core::crypto::blake2::blake2b256(&input))
        ))
    }

    /// Whether this binding claims an active/unexpired relationship for the bound HostID.
    #[must_use]
    pub fn is_active_at(&self, now: u64) -> bool {
        self.binding_state == HostBindingState::Active
            && self.valid_from <= now
            && self.valid_until.is_none_or(|until| now < until)
    }
}

impl PrincipalHostBinding {
    /// Canonical bytes signed by all proofs.
    pub fn signing_input(&self) -> Result<Vec<u8>, HostBindingError> {
        self.claims.signing_input()
    }

    /// Binding hash of the immutable claim set.
    pub fn binding_hash(&self) -> Result<String, HostBindingError> {
        self.claims.binding_hash()
    }

    /// Whether the Host acceptance proof currently references the initial HostKeyBinding pin.
    ///
    /// Initial global HostIdentityAnchor validation requires this relation. It is not required
    /// after HostDID rotation, where host_acceptance may be refreshed while the initial pin stays
    /// fixed.
    #[must_use]
    pub fn host_acceptance_matches_initial_hkb(&self) -> bool {
        self.host_acceptance.generation == self.claims.initial_hkb_generation
            && self.host_acceptance.host_key_binding_hash
                == self.claims.initial_host_key_binding_hash
    }

    /// Verify the built-in `did:key-ed25519-v1` authority proof over the claims.
    ///
    /// The `issuer` claim must equal the did:key signer. Authority role/registry checks (for
    /// example whether that DID is an active Gateway issuer or chain-owner authority) remain the
    /// caller's responsibility. Use this inside a
    /// [`HostBindingAuthorityVerifier`] implementation.
    pub fn verify_did_key_authority_signature(
        &self,
        claims_input: &[u8],
    ) -> Result<(), HostBindingError> {
        if self.authority_proof.scheme != HOST_BINDING_AUTHORITY_DID_KEY_SCHEME {
            return Err(HostBindingError::AuthorityRejected(
                "authority proof is not did:key-ed25519-v1".into(),
            ));
        }
        let data: DidKeyAuthorityProofData =
            serde_json::from_value(self.authority_proof.data.clone()).map_err(|error| {
                HostBindingError::AuthorityRejected(format!(
                    "invalid did:key authority proof data: {error}"
                ))
            })?;
        if data.signer != self.claims.issuer {
            return Err(HostBindingError::AuthorityRejected(
                "did:key authority signer does not match issuer".into(),
            ));
        }
        let signature = hex::decode(&data.signature).map_err(|_| {
            HostBindingError::AuthorityRejected(
                "did:key authority signature is not valid hex".into(),
            )
        })?;
        if signature.len() != 64 {
            return Err(HostBindingError::AuthorityRejected(
                "did:key authority signature must be 64 bytes".into(),
            ));
        }
        let public =
            crate::keyvault_core::crypto::decode_did_key_pubkey(&data.signer).map_err(|error| {
                HostBindingError::AuthorityRejected(format!(
                    "invalid did:key authority signer: {error}"
                ))
            })?;
        if !crate::crypto::ed25519::verify(&public, claims_input, &signature) {
            return Err(HostBindingError::AuthorityRejected(
                "did:key authority signature mismatch".into(),
            ));
        }
        Ok(())
    }

    /// Validate profile/claim/proof shapes and both Host execution proofs.
    ///
    /// Authority-specific proof validation is performed by the supplied verifier. Host currentness
    /// (HostIdentityAnchor or trusted HostBinding/session evidence) and role authority remain the
    /// caller/profile's responsibility.
    pub async fn verify_claims(
        &self,
        verifier: &dyn HostBindingAuthorityVerifier,
    ) -> Result<(), HostBindingError> {
        if !ProfileRegistry::CORE
            .matches(&self.profile, CredentialProfileKind::PrincipalHostBinding)
        {
            return Err(HostBindingError::UnsupportedProfile(self.profile.clone()));
        }
        let input = self.signing_input()?;
        validate_line_field("authority_proof.scheme", &self.authority_proof.scheme)?;
        if self.issuer_host_proof.purpose != HOST_BINDING_ISSUE_PURPOSE {
            return Err(HostBindingError::HostProofInvalid(
                "issuer_host_proof has the wrong purpose".into(),
            ));
        }
        self.issuer_host_proof
            .verify_payload(&input)
            .map_err(|error| HostBindingError::HostProofInvalid(error.to_string()))?;
        if self.issuer_host_proof.host_ref() != self.claims.issuer_host {
            return Err(HostBindingError::IssuerHostMismatch);
        }
        if self.host_acceptance.purpose != HOST_BINDING_ACCEPT_PURPOSE {
            return Err(HostBindingError::HostProofInvalid(
                "host_acceptance has the wrong purpose".into(),
            ));
        }
        self.host_acceptance
            .verify_payload(&input)
            .map_err(|error| HostBindingError::HostProofInvalid(error.to_string()))?;
        if self.host_acceptance.host_id != self.claims.host_id {
            return Err(HostBindingError::HostIdMismatch);
        }
        verifier.verify(self, &input).await?;
        Ok(())
    }

    /// Verify the binding and require it to be active at `now`.
    pub async fn verify_active(
        &self,
        verifier: &dyn HostBindingAuthorityVerifier,
        now: u64,
    ) -> Result<(), HostBindingError> {
        self.verify_claims(verifier).await?;
        if !self.claims.is_active_at(now) {
            return Err(HostBindingError::NotActive);
        }
        Ok(())
    }
}

/// Authority-specific verification of a HostBinding's issuer and authority proof.
#[async_trait]
pub trait HostBindingAuthorityVerifier: Send + Sync {
    /// Validate the authority proof, authorization scope and any authority lifecycle rules.
    ///
    /// `claims_input` is the canonical bytes from [`PrincipalHostBinding::signing_input`].
    async fn verify(
        &self,
        binding: &PrincipalHostBinding,
        claims_input: &[u8],
    ) -> Result<(), HostBindingError>;
}

/// Signing side of a PrincipalHostBinding authority.
///
/// The issuer key signs the canonical claims input; the authority's own Host execution proof is
/// produced separately from the supplied [`HostContext`].
#[async_trait]
pub trait HostBindingAuthoritySigner: Send + Sync {
    /// did:key identifier of the authority signing key.
    fn issuer_did(&self) -> &str;

    /// Sign the canonical HostBinding claims input (`PrincipalHostBinding::signing_input`).
    async fn sign_host_binding_claims(&self, claims_input: &[u8]) -> Result<Vec<u8>, DidSdkError>;
}

fn validate_initial_pin_not_ahead(
    initial_hash: &str,
    initial_generation: u64,
    reference_hash: &str,
    reference_generation: u64,
) -> Result<(), HostBindingError> {
    if initial_generation > reference_generation {
        return Err(HostBindingError::InvalidField {
            field: "initial_hkb_generation",
            reason: "must not exceed the HostKeyBinding generation carrying the proof".into(),
        });
    }
    if initial_generation == reference_generation && initial_hash != reference_hash {
        return Err(HostBindingError::InvalidField {
            field: "initial_host_key_binding_hash",
            reason: "does not match the HostKeyBinding at the same generation".into(),
        });
    }
    Ok(())
}

/// Have a Host accept a proposed PrincipalHostBinding claim set.
///
/// The proof is signed with the Host's current HostKeyBinding. When the initial pin generation
/// equals the current generation, its hash must match; older initial pins are allowed for refresh
/// proofs but still require the bound HostID to match.
pub fn accept_principal_host_binding(
    host: &HostContext,
    claims: &HostBindingClaims,
) -> Result<HostExecutionProof, HostBindingError> {
    claims.validate()?;
    if claims.host_id != host.host_id() {
        return Err(HostBindingError::HostIdMismatch);
    }
    let current = host.current_host_key_binding();
    validate_initial_pin_not_ahead(
        &claims.initial_host_key_binding_hash,
        claims.initial_hkb_generation,
        &current.binding_hash(),
        current.generation,
    )?;
    let input = claims.signing_input()?;
    host.sign_execution(HOST_BINDING_ACCEPT_PURPOSE, &input)
        .map_err(|error| HostBindingError::SigningFailed(error.to_string()))
}

/// Assemble and sign a PrincipalHostBinding for an authority's Host.
///
/// The authority supplies the claims policy (principal, role/scope/workspace, validity and
/// lifecycle) and the bound Host's acceptance proof. This helper verifies the structural host
/// relation, signs the issuer Host proof from `authority_host`, and signs the canonical claims with
/// `authority` under the built-in `did:key-ed25519-v1` authority scheme. Authority role/registry
/// policy remains the caller/verifier's responsibility.
pub async fn issue_principal_host_binding(
    authority_host: &HostContext,
    authority: &dyn HostBindingAuthoritySigner,
    claims: HostBindingClaims,
    host_acceptance: HostExecutionProof,
) -> Result<PrincipalHostBinding, HostBindingError> {
    claims.validate()?;
    let issuer_host = authority_host.host_ref();
    if claims.issuer_host != issuer_host {
        return Err(HostBindingError::IssuerHostMismatch);
    }
    if claims.issuer != authority.issuer_did() {
        return Err(HostBindingError::AuthorityRejected(
            "issuer claim does not match authority signing key".into(),
        ));
    }
    crate::keyvault_core::crypto::decode_did_key_pubkey(authority.issuer_did()).map_err(
        |error| {
            HostBindingError::AuthorityRejected(format!(
                "authority signer is not an Ed25519 did:key: {error}"
            ))
        },
    )?;
    if host_acceptance.purpose != HOST_BINDING_ACCEPT_PURPOSE {
        return Err(HostBindingError::HostProofInvalid(
            "host_acceptance has the wrong purpose".into(),
        ));
    }
    if host_acceptance.host_id != claims.host_id {
        return Err(HostBindingError::HostIdMismatch);
    }
    let input = claims.signing_input()?;
    host_acceptance
        .verify_payload(&input)
        .map_err(|error| HostBindingError::HostProofInvalid(error.to_string()))?;
    validate_initial_pin_not_ahead(
        &claims.initial_host_key_binding_hash,
        claims.initial_hkb_generation,
        &host_acceptance.host_key_binding_hash,
        host_acceptance.generation,
    )?;

    let issuer_host_proof = authority_host
        .sign_execution(HOST_BINDING_ISSUE_PURPOSE, &input)
        .map_err(|error| HostBindingError::SigningFailed(error.to_string()))?;
    if issuer_host_proof.host_ref() != claims.issuer_host {
        return Err(HostBindingError::IssuerHostMismatch);
    }
    let signature = authority
        .sign_host_binding_claims(&input)
        .await
        .map_err(|error| HostBindingError::SigningFailed(error.to_string()))?;
    let binding = PrincipalHostBinding {
        profile: HOST_PRINCIPAL_BINDING_PROFILE.into(),
        authority_proof: HostBindingAuthorityProof::did_key_ed25519(
            &claims.issuer,
            &hex::encode(signature),
        ),
        claims,
        issuer_host_proof,
        host_acceptance,
    };
    binding.verify_did_key_authority_signature(&input)?;
    Ok(binding)
}

fn validate_line_field(field: &'static str, value: &str) -> Result<(), HostBindingError> {
    if value.is_empty() || value.contains(['\r', '\n']) {
        return Err(HostBindingError::InvalidField {
            field,
            reason: "must be non-empty and single-line".into(),
        });
    }
    Ok(())
}

fn validate_optional_field(
    field: &'static str,
    value: Option<&str>,
) -> Result<(), HostBindingError> {
    if let Some(value) = value {
        if value.is_empty() || value == "-" || value.contains(['\r', '\n']) {
            return Err(HostBindingError::InvalidField {
                field,
                reason: "optional value must be non-empty, not '-', and single-line".into(),
            });
        }
    }
    Ok(())
}

// `HostBindingError` intentionally does not implement conversion from `DidSdkError`; callers see
// Host proof failures as a HostBindingError variant with the original diagnostic.

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::host::HostRuntime;
    use crate::host::identity::{HOST_ROOT_SCHEME, derive_host_id, host_did_from_seed};
    use crate::host::key_binding::{
        HOST_KEY_BINDING_PROFILE, HostKeyBinding, sign_current_generation,
    };
    use crate::host::proof::sign_host_execution_proof;
    use crate::host::runtime::test_support::initialize_test_main;

    struct TestAuthority;

    #[async_trait]
    impl HostBindingAuthorityVerifier for TestAuthority {
        async fn verify(
            &self,
            binding: &PrincipalHostBinding,
            claims_input: &[u8],
        ) -> Result<(), HostBindingError> {
            if binding.authority_proof.scheme != "test"
                || binding.authority_proof.data["allow"] != serde_json::Value::Bool(true)
            {
                return Err(HostBindingError::AuthorityRejected(
                    "test authority proof was not allowed".into(),
                ));
            }
            if binding.claims.signing_input().unwrap() != claims_input {
                return Err(HostBindingError::AuthorityRejected(
                    "authority was asked to sign different claims".into(),
                ));
            }
            Ok(())
        }
    }

    struct TestSigner {
        seed: [u8; 32],
        issuer: String,
    }

    impl TestSigner {
        fn new(seed: [u8; 32]) -> Self {
            Self {
                seed,
                issuer: host_did_from_seed(&seed),
            }
        }
    }

    #[async_trait]
    impl HostBindingAuthoritySigner for TestSigner {
        fn issuer_did(&self) -> &str {
            &self.issuer
        }

        async fn sign_host_binding_claims(
            &self,
            claims_input: &[u8],
        ) -> Result<Vec<u8>, DidSdkError> {
            Ok(crate::crypto::ed25519::sign_with_seed(
                &self.seed,
                claims_input,
            ))
        }
    }

    struct DidKeyAuthority {
        expected_issuer: String,
    }

    #[async_trait]
    impl HostBindingAuthorityVerifier for DidKeyAuthority {
        async fn verify(
            &self,
            binding: &PrincipalHostBinding,
            claims_input: &[u8],
        ) -> Result<(), HostBindingError> {
            if binding.claims.issuer != self.expected_issuer {
                return Err(HostBindingError::AuthorityRejected(
                    "unexpected authority issuer".into(),
                ));
            }
            binding.verify_did_key_authority_signature(claims_input)
        }
    }

    fn runtime_claims(
        signer: &TestSigner,
        authority_host: &HostContext,
        bound_host: &HostContext,
    ) -> HostBindingClaims {
        let bound_binding = bound_host.current_host_key_binding();
        HostBindingClaims {
            issuer: signer.issuer.clone(),
            subject_kind: "address".into(),
            subject_id: "alice@example.com".into(),
            host_id: bound_host.host_id().to_string(),
            role: None,
            scope: None,
            workspace: None,
            valid_from: 1,
            valid_until: None,
            binding_state: HostBindingState::Active,
            initial_host_key_binding_hash: bound_binding.binding_hash(),
            initial_hkb_generation: bound_binding.generation,
            issuer_host: authority_host.host_ref(),
        }
    }

    #[tokio::test]
    async fn host_context_issuance_produces_a_verifiable_did_key_binding() {
        let (authority_runtime, _authority_dir) = initialize_test_main().await;
        let (bound_runtime, _bound_dir) = initialize_test_main().await;
        let authority = authority_runtime.context();
        let bound = bound_runtime.context();
        let signer = TestSigner::new([0x77; 32]);
        let claims = runtime_claims(&signer, &authority, &bound);
        let acceptance = accept_principal_host_binding(&bound, &claims).unwrap();
        let binding = issue_principal_host_binding(&authority, &signer, claims, acceptance)
            .await
            .unwrap();

        assert_eq!(
            binding.authority_proof.scheme,
            HOST_BINDING_AUTHORITY_DID_KEY_SCHEME
        );
        assert_eq!(binding.claims.issuer_host, authority.host_ref());
        assert_eq!(binding.issuer_host_proof.host_ref(), authority.host_ref());
        assert_eq!(binding.host_acceptance.host_id, bound.host_id());
        assert!(binding.host_acceptance_matches_initial_hkb());
        binding
            .verify_claims(&DidKeyAuthority {
                expected_issuer: signer.issuer.clone(),
            })
            .await
            .expect("issued binding verifies");
    }

    #[tokio::test]
    async fn host_binding_issuance_rejects_wrong_hosts_and_authority() {
        let (authority_runtime, _authority_dir) = initialize_test_main().await;
        let (bound_runtime, _bound_dir) = initialize_test_main().await;
        let authority = authority_runtime.context();
        let bound = bound_runtime.context();
        let signer = TestSigner::new([0x78; 32]);
        let claims = runtime_claims(&signer, &authority, &bound);
        let acceptance = accept_principal_host_binding(&bound, &claims).unwrap();

        let mut wrong_host = claims.clone();
        wrong_host.host_id = authority.host_id().to_string();
        assert_eq!(
            accept_principal_host_binding(&bound, &wrong_host).unwrap_err(),
            HostBindingError::HostIdMismatch
        );
        let mut wrong_pin = claims.clone();
        wrong_pin.initial_host_key_binding_hash = format!("blake2b:{}", "33".repeat(32));
        assert!(matches!(
            accept_principal_host_binding(&bound, &wrong_pin),
            Err(HostBindingError::InvalidField {
                field: "initial_host_key_binding_hash",
                ..
            })
        ));
        assert_eq!(
            issue_principal_host_binding(&authority, &signer, wrong_host, acceptance.clone())
                .await
                .unwrap_err(),
            HostBindingError::HostIdMismatch
        );

        let mut wrong_issuer_host = claims.clone();
        wrong_issuer_host.issuer_host = bound.host_ref();
        assert_eq!(
            issue_principal_host_binding(
                &authority,
                &signer,
                wrong_issuer_host,
                acceptance.clone(),
            )
            .await
            .unwrap_err(),
            HostBindingError::IssuerHostMismatch
        );

        let mut wrong_issuer = claims.clone();
        wrong_issuer.issuer = host_did_from_seed(&[0x79; 32]);
        assert!(matches!(
            issue_principal_host_binding(&authority, &signer, wrong_issuer, acceptance)
                .await
                .unwrap_err(),
            HostBindingError::AuthorityRejected(_)
        ));
    }

    #[tokio::test]
    async fn child_host_context_accepts_with_the_inherited_host_key() {
        let (authority_runtime, _authority_dir) = initialize_test_main().await;
        let (bound_runtime, _bound_dir) = initialize_test_main().await;
        let authority = authority_runtime.context();
        let child_runtime =
            HostRuntime::from_child_session(bound_runtime.issue_child_session().unwrap()).unwrap();
        let child = child_runtime.context();
        assert!(!child.is_main());
        assert_eq!(child.host_id(), bound_runtime.host_id());

        let signer = TestSigner::new([0x7a; 32]);
        let claims = runtime_claims(&signer, &authority, &child);
        let acceptance = accept_principal_host_binding(&child, &claims).unwrap();
        assert_eq!(acceptance.host_id, child.host_id());
        assert_eq!(acceptance.host_did, child.host_did());
    }

    fn test_binding(seed: &[u8; 32], host_root: [u8; 32]) -> HostKeyBinding {
        let mut binding = HostKeyBinding {
            profile: HOST_KEY_BINDING_PROFILE.into(),
            host_id: derive_host_id(&host_root),
            host_did: host_did_from_seed(seed),
            generation: 1,
            previous_binding_id: None,
            previous_host_did: None,
            issued_at: 100,
            valid_from: Some(100),
            valid_until: None,
            key_nonce: hex::encode([5u8; 32]),
            host_root_scheme: HOST_ROOT_SCHEME,
            host_fingerprint_provider: "test.provider".into(),
            signature: Vec::new(),
            rotation_signature: None,
        };
        binding.signature = sign_current_generation(&binding, seed);
        binding
    }

    fn fixture() -> (PrincipalHostBinding, HostKeyBinding, HostKeyBinding) {
        let authority_seed = [0x31; 32];
        let bound_seed = [0x32; 32];
        let authority_binding = test_binding(&authority_seed, [0x41; 32]);
        let bound_binding = test_binding(&bound_seed, [0x42; 32]);
        let claims = HostBindingClaims {
            issuer: "authority:test".into(),
            subject_kind: "address".into(),
            subject_id: "alice@example.com".into(),
            host_id: bound_binding.host_id.clone(),
            role: Some("mail-sender".into()),
            scope: Some("example.com".into()),
            workspace: None,
            valid_from: 100,
            valid_until: Some(500),
            binding_state: HostBindingState::Active,
            initial_host_key_binding_hash: bound_binding.binding_hash(),
            initial_hkb_generation: bound_binding.generation,
            issuer_host: HostRef::from_binding(&authority_binding),
        };
        let input = claims.signing_input().unwrap();
        let issuer_host_proof = sign_host_execution_proof(
            &authority_binding,
            &authority_seed,
            HOST_BINDING_ISSUE_PURPOSE,
            &input,
        )
        .unwrap();
        let host_acceptance = sign_host_execution_proof(
            &bound_binding,
            &bound_seed,
            HOST_BINDING_ACCEPT_PURPOSE,
            &input,
        )
        .unwrap();
        let binding = PrincipalHostBinding {
            profile: HOST_PRINCIPAL_BINDING_PROFILE.into(),
            claims,
            authority_proof: HostBindingAuthorityProof {
                scheme: "test".into(),
                data: serde_json::json!({"allow": true}),
            },
            issuer_host_proof,
            host_acceptance,
        };
        (binding, authority_binding, bound_binding)
    }

    #[tokio::test]
    async fn valid_binding_verifies_claims_and_activity() {
        let (binding, authority_binding, bound_binding) = fixture();
        assert_eq!(
            binding.signing_input().unwrap(),
            binding.claims.signing_input().unwrap()
        );
        assert!(binding.binding_hash().unwrap().starts_with("blake2b:"));
        binding
            .verify_claims(&TestAuthority)
            .await
            .expect("valid claims");
        binding
            .verify_active(&TestAuthority, 150)
            .await
            .expect("active binding");
        assert!(binding.verify_active(&TestAuthority, 500).await.is_err());
        assert_eq!(
            binding.claims.issuer_host,
            HostRef::from_binding(&authority_binding)
        );
        assert_eq!(binding.host_acceptance.host_id, bound_binding.host_id);
        assert!(binding.host_acceptance_matches_initial_hkb());
    }

    #[tokio::test]
    async fn authority_rejection_and_tampering_fail() {
        let (mut binding, _, _) = fixture();
        binding.authority_proof.data = serde_json::json!({"allow": false});
        assert_eq!(
            binding
                .verify_active(&TestAuthority, 150)
                .await
                .unwrap_err(),
            HostBindingError::AuthorityRejected("test authority proof was not allowed".into())
        );
        binding.authority_proof.data = serde_json::json!({"allow": true});
        binding.claims.role = Some("different".into());
        assert!(binding.verify_claims(&TestAuthority).await.is_err());
    }

    #[tokio::test]
    async fn host_acceptance_must_match_purpose_and_host() {
        let (binding, _, _) = fixture();
        let mut wrong_purpose = binding.clone();
        wrong_purpose.host_acceptance.purpose = HOST_BINDING_ISSUE_PURPOSE.into();
        assert!(wrong_purpose.verify_claims(&TestAuthority).await.is_err());

        let mut wrong_host = binding.clone();
        wrong_host.host_acceptance.host_id = wrong_host.claims.issuer_host.host_id.clone();
        assert!(wrong_host.verify_claims(&TestAuthority).await.is_err());
    }

    #[tokio::test]
    async fn authority_rejection_is_reported() {
        let (mut binding, _, _) = fixture();
        binding.authority_proof.data = serde_json::json!({"allow": false});
        assert!(matches!(
            binding.verify_claims(&TestAuthority).await,
            Err(HostBindingError::AuthorityRejected(_))
        ));
    }

    #[test]
    fn did_key_authority_scheme_binds_issuer_and_signature() {
        let (mut binding, _, _) = fixture();
        let authority_seed = [0x51; 32];
        let issuer = host_did_from_seed(&authority_seed);
        binding.claims.issuer = issuer.clone();
        let input = binding.claims.signing_input().unwrap();
        let signature = crate::crypto::ed25519::sign_with_seed(&authority_seed, &input);
        binding.authority_proof =
            HostBindingAuthorityProof::did_key_ed25519(&issuer, &hex::encode(signature));
        binding
            .verify_did_key_authority_signature(&input)
            .expect("valid did:key authority proof");

        let mut wrong_signature = binding.clone();
        wrong_signature.authority_proof.data["signature"] = serde_json::json!("00".repeat(64));
        assert!(
            wrong_signature
                .verify_did_key_authority_signature(&input)
                .is_err()
        );

        let mut wrong_issuer = binding.clone();
        wrong_issuer.claims.issuer = host_did_from_seed(&[0x52; 32]);
        assert!(
            wrong_issuer
                .verify_did_key_authority_signature(&input)
                .is_err()
        );
    }
}
