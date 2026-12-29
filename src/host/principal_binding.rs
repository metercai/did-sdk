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
pub const HOST_PRINCIPAL_BINDING_PROFILE: &str = "host.principal-binding/v2";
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
    /// HostKeyBinding hash for the Host's single fixed key.
    pub initial_host_key_binding_hash: String,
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
    /// The issuer-side VC issuance policy denied the binding or was unavailable.
    #[error(transparent)]
    IssuancePolicy(#[from] crate::issuance_policy::IssuancePolicyError),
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
            "HostPrincipalBinding-v2\n{profile}\n{issuer}\n{subject_kind}\n{subject_id}\n{host_id}\n{role}\n{scope}\n{workspace}\n{valid_from}\n{valid_until}\n{binding_state}\n{initial_hash}\n{issuer_host_id}\n{issuer_host_hash}",
            profile = HOST_PRINCIPAL_BINDING_PROFILE,
            issuer = self.issuer,
            subject_kind = self.subject_kind,
            subject_id = self.subject_id,
            host_id = self.host_id,
            valid_from = self.valid_from,
            binding_state = self.binding_state.as_str(),
            initial_hash = self.initial_host_key_binding_hash,
            issuer_host_id = self.issuer_host.host_id,
            issuer_host_hash = self.issuer_host.host_key_binding_hash,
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

    /// Whether the Host acceptance proof references the claims' HostKeyBinding pin.
    #[must_use]
    pub fn host_acceptance_matches_initial_hkb(&self) -> bool {
        self.host_acceptance.host_key_binding_hash == self.claims.initial_host_key_binding_hash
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

    /// Issuer-side VC issuance policy registry for this authority. `None` is
    /// the legacy no-policy mode; an installed registry is evaluated before
    /// signing (deny/unavailable fail closed).
    fn issuance_policy_registry(
        &self,
    ) -> Option<std::sync::Arc<crate::issuance_policy::IssuancePolicyRegistry>> {
        None
    }
}

fn validate_initial_pin(initial_hash: &str, reference_hash: &str) -> Result<(), HostBindingError> {
    if initial_hash != reference_hash {
        return Err(HostBindingError::InvalidField {
            field: "initial_host_key_binding_hash",
            reason: "does not match the current HostKeyBinding".into(),
        });
    }
    Ok(())
}

/// Have a Host accept a proposed PrincipalHostBinding claim set.
///
/// The proof is signed with the Host's current HostKeyBinding. Its initial pin hash must equal the
/// current HostKeyBinding hash; there is no generation or legacy-pin exception. The bound HostID
/// must also match.
pub fn accept_principal_host_binding(
    host: &HostContext,
    claims: &HostBindingClaims,
) -> Result<HostExecutionProof, HostBindingError> {
    claims.validate()?;
    if claims.host_id != host.host_id() {
        return Err(HostBindingError::HostIdMismatch);
    }
    let current = host.current_host_key_binding();
    validate_initial_pin(
        &claims.initial_host_key_binding_hash,
        &current.binding_hash(),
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
    validate_initial_pin(
        &claims.initial_host_key_binding_hash,
        &host_acceptance.host_key_binding_hash,
    )?;

    // Issuer-side, versioned VC issuance policy gate. The Host acceptance
    // proof signs the exact claim set, so a policy validity cap that would
    // change claims.valid_until cannot be applied silently after acceptance:
    // fail closed; the issuer must apply the cap before asking the Host to
    // accept the claims.
    let policy_requested_valid_until = claims.valid_until.filter(|value| *value != 0);
    let policy_claims =
        serde_json::to_value(&claims).map_err(|error| HostBindingError::InvalidField {
            field: "claims",
            reason: error.to_string(),
        })?;
    let policy_context = crate::issuance_policy::IssuancePolicyContext::new(
        claims.issuer.clone(),
        HOST_PRINCIPAL_BINDING_PROFILE,
        HOST_PRINCIPAL_BINDING_PROFILE,
        policy_claims,
        policy_requested_valid_until,
        crate::CredentialKind::Vc,
        crate::CredentialFormat::ProviderVc,
    );
    let policy_registry = authority.issuance_policy_registry();
    if let Some(max_valid_until) = crate::issuance_policy::evaluate_optional_registry(
        policy_registry.as_deref(),
        &policy_context,
    )? {
        let effective = crate::issuance_policy::effective_valid_until(
            policy_requested_valid_until,
            Some(max_valid_until),
        );
        if effective != policy_requested_valid_until {
            return Err(HostBindingError::IssuancePolicy(
                crate::issuance_policy::IssuancePolicyError::Denied(format!(
                    "issuance policy caps valid_until at {max_valid_until}; apply the cap before Host acceptance"
                )),
            ));
        }
    }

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
