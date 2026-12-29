//! AuthorityDelegation v2: merged root/governance delegation with stable participant subject.
//!
//! Owner decision B keeps the legacy issuer/revocation modes but requires the delegated operator
//! to be a stable chain-owner participant with an active PrincipalHostBinding. The profile uses
//! the common Provider envelope and the built-in SS58 chain-account sr25519 authority proof.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::DidSdkError;
use crate::host::{HostBindingClaims, HostContext, HostExecutionProof, HostRef};
use crate::keyvault_core::crypto::ss58::ss58_to_account_id;
use crate::profile::{AUTHORITY_DELEGATION_PROFILE, CredentialProfileKind, ProfileRegistry};

use super::{
    CHAIN_ACCOUNT_SR25519_AUTHORITY_SCHEME, ProviderAuthorityProof, ProviderCredentialError,
    claims_signing_input, verify_chain_account_sr25519_authority_proof, verify_issuer_host_proof,
};

/// Host execution proof purpose for AuthorityDelegation issuance.
pub const AUTHORITY_DELEGATION_ISSUE_PURPOSE: &str = "credential.authority-delegation.issue";
/// Built-in authority proof scheme for the root/governance chain account.
pub const AUTHORITY_DELEGATION_AUTHORITY_SCHEME: &str = CHAIN_ACCOUNT_SR25519_AUTHORITY_SCHEME;

/// Legacy issuer/revocation mode carried by the merged v2 delegation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityDelegationMode {
    /// Chain-owner platform-authority record mode (no embedded time window).
    PlatformRecord,
    /// Advanced validity/window mode.
    Validity,
}

/// Signed claims of an AuthorityDelegation v2 provider credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityDelegationClaims {
    /// Root/governance SS58 that issued this delegation.
    pub issuer: String,
    /// Delegated operator SS58.
    pub delegate: String,
    /// Stable chain-owner participant ID mapped to `delegate`.
    pub delegate_participant_id: u32,
    /// Lifetime/revocation mode.
    pub delegation_mode: AuthorityDelegationMode,
    /// Service kind for the chain-owner platform-record mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_kind: Option<String>,
    /// Platform scope for the chain-owner platform-record mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<String>,
    /// Delegation identifier for the validity mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_id: Option<String>,
    /// ServiceID scope for the validity mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_id: Option<String>,
    /// Validity start for the validity mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<u64>,
    /// Validity end for the validity mode (`0` means no expiry).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<u64>,
    /// Delegation epoch for the validity mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
    /// Host that executed the root's issuance.
    pub issuer_host: HostRef,
}

impl AuthorityDelegationClaims {
    /// Validate profile-independent claim shape and mode-specific fields.
    pub fn validate(&self) -> Result<(), ProviderCredentialError> {
        validate_ss58("issuer", &self.issuer)?;
        validate_ss58("delegate", &self.delegate)?;
        self.issuer_host
            .validate()
            .map_err(|error| invalid_field("issuer_host", error.to_string()))?;

        match self.delegation_mode {
            AuthorityDelegationMode::PlatformRecord => {
                require_field("service_kind", self.service_kind.as_deref())?;
                require_field("scope_id", self.scope_id.as_deref())?;
                if self.delegation_id.is_some()
                    || self.service_id.is_some()
                    || self.valid_from.is_some()
                    || self.valid_until.is_some()
                    || self.epoch.is_some()
                {
                    return Err(invalid_field(
                        "delegation_mode",
                        "platform_record forbids validity/delegation fields",
                    ));
                }
            }
            AuthorityDelegationMode::Validity => {
                require_field("delegation_id", self.delegation_id.as_deref())?;
                require_field("service_id", self.service_id.as_deref())?;
                let valid_from = self
                    .valid_from
                    .ok_or_else(|| invalid_field("valid_from", "is required"))?;
                let valid_until = self
                    .valid_until
                    .ok_or_else(|| invalid_field("valid_until", "is required"))?;
                self.epoch
                    .ok_or_else(|| invalid_field("epoch", "is required"))?;
                if valid_until != 0 && valid_until < valid_from {
                    return Err(invalid_field(
                        "valid_until",
                        "must be 0 (no expiry) or not before valid_from",
                    ));
                }
                if self.service_kind.is_some() || self.scope_id.is_some() {
                    return Err(invalid_field(
                        "delegation_mode",
                        "validity forbids service_kind/scope_id fields",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Canonical Provider claims signing input.
    pub fn signing_input(&self) -> Result<Vec<u8>, ProviderCredentialError> {
        self.validate()?;
        claims_signing_input(AUTHORITY_DELEGATION_PROFILE, self)
    }

    /// Whether the embedded time window covers `now`. Platform-record mode is timeless.
    #[must_use]
    pub fn is_active_at(&self, now: u64) -> bool {
        match self.delegation_mode {
            AuthorityDelegationMode::PlatformRecord => true,
            AuthorityDelegationMode::Validity => {
                let valid_from = self.valid_from.unwrap_or(u64::MAX);
                let valid_until = self.valid_until.unwrap_or(u64::MAX);
                now >= valid_from && (valid_until == 0 || now <= valid_until)
            }
        }
    }
}

/// Host-grounded AuthorityDelegation v2 provider credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityDelegation {
    /// Exact profile identifier.
    pub profile: String,
    /// Signed claims.
    pub claims: AuthorityDelegationClaims,
    /// Root/governance authority proof.
    pub authority_proof: ProviderAuthorityProof,
    /// Host proof of the issuer Host.
    pub issuer_host_proof: HostExecutionProof,
}

/// Caller-supplied authority currentness inputs for the stable-participant B semantics.
#[derive(Debug, Clone, Copy)]
pub struct AuthorityDelegationVerificationContext<'a> {
    /// Verification time.
    pub now: u64,
    /// Whether the chain-owner platform-authority record is active (platform_record mode).
    pub authority_record_active: bool,
    /// Resolved operator SS58 for `delegate_participant_id` in the authority's participant registry.
    pub delegate_operator: &'a str,
    /// Claims of a verified active PrincipalHostBinding for the participant. The caller must
    /// verify the full binding's authority proof, acceptance and Host currentness before
    /// supplying its claims here.
    pub active_host_binding: Option<&'a HostBindingClaims>,
}

impl AuthorityDelegation {
    /// Validate profile/claim/proof envelope shapes without verifying signatures.
    pub fn validate_shape(&self) -> Result<(), ProviderCredentialError> {
        if !ProfileRegistry::CORE.matches(&self.profile, CredentialProfileKind::AuthorityDelegation)
        {
            return Err(ProviderCredentialError::UnsupportedProfile(
                self.profile.clone(),
            ));
        }
        self.claims.validate()?;
        if self.authority_proof.scheme != AUTHORITY_DELEGATION_AUTHORITY_SCHEME {
            return Err(ProviderCredentialError::AuthorityRejected(format!(
                "authority proof scheme must be {AUTHORITY_DELEGATION_AUTHORITY_SCHEME}"
            )));
        }
        if !self.authority_proof.data.is_object() {
            return Err(ProviderCredentialError::AuthorityRejected(
                "authority proof data must be an object".into(),
            ));
        }
        Ok(())
    }

    /// Canonical signing input for the authority proof and issuer Host proof.
    pub fn signing_input(&self) -> Result<Vec<u8>, ProviderCredentialError> {
        self.claims.signing_input()
    }

    /// Verify the root/governance authority proof.
    pub fn verify_authority_signature(
        &self,
        signing_input: &[u8],
    ) -> Result<(), ProviderCredentialError> {
        verify_chain_account_sr25519_authority_proof(
            &self.authority_proof,
            &self.claims.issuer,
            signing_input,
        )
    }

    /// Verify the issuer Host execution proof.
    pub fn verify_issuer_host_proof(
        &self,
        signing_input: &[u8],
    ) -> Result<(), ProviderCredentialError> {
        verify_issuer_host_proof(
            &self.issuer_host_proof,
            &self.claims.issuer_host,
            AUTHORITY_DELEGATION_ISSUE_PURPOSE,
            signing_input,
        )
    }

    /// Validate shape and verify both built-in proofs.
    pub fn verify_proofs(&self) -> Result<(), ProviderCredentialError> {
        self.validate_shape()?;
        let input = self.signing_input()?;
        self.verify_authority_signature(&input)?;
        self.verify_issuer_host_proof(&input)?;
        Ok(())
    }

    /// Whether this delegation is active at `now` in the embedded/legacy sense.
    #[must_use]
    pub fn is_active_at(&self, now: u64) -> bool {
        self.claims.is_active_at(now)
    }

    /// Verify proofs plus the B-upgrade authority context: participant-to-operator mapping and the
    /// verified active PrincipalHostBinding claims for the delegated participant.
    ///
    /// The caller resolves participant mapping and verifies the full PrincipalHostBinding
    /// through the authority's HostBinding verifier before supplying its claims.
    pub fn verify_with_context(
        &self,
        context: &AuthorityDelegationVerificationContext<'_>,
    ) -> Result<(), ProviderCredentialError> {
        self.verify_proofs()?;
        if self.claims.delegate != context.delegate_operator {
            return Err(ProviderCredentialError::AuthorityRejected(
                "delegate participant does not map to the delegate SS58".into(),
            ));
        }
        let Some(binding) = context.active_host_binding else {
            return Err(ProviderCredentialError::AuthorityRejected(
                "an active PrincipalHostBinding is required".into(),
            ));
        };
        if binding.subject_kind != "participant"
            || binding.subject_id != self.claims.delegate_participant_id.to_string()
            || !binding.is_active_at(context.now)
        {
            return Err(ProviderCredentialError::AuthorityRejected(
                "active PrincipalHostBinding does not match the delegation subject".into(),
            ));
        }
        match self.claims.delegation_mode {
            AuthorityDelegationMode::PlatformRecord => {
                if !context.authority_record_active {
                    return Err(ProviderCredentialError::AuthorityRejected(
                        "platform authority record is not active".into(),
                    ));
                }
            }
            AuthorityDelegationMode::Validity => {
                if !self.claims.is_active_at(context.now) {
                    return Err(ProviderCredentialError::AuthorityRejected(
                        "authority delegation is not active at this time".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Signing side of an AuthorityDelegation root/governance authority.
#[async_trait]
pub trait AuthorityDelegationAuthoritySigner: Send + Sync {
    /// Root/governance SS58 issuer identifier.
    fn issuer(&self) -> &str;

    /// Sign the canonical AuthorityDelegation claims input.
    async fn sign_authority_delegation_claims(
        &self,
        signing_input: &[u8],
    ) -> Result<Vec<u8>, DidSdkError>;

    /// Issuer-side VC issuance policy registry. `None` is legacy no-policy.
    fn issuance_policy_registry(
        &self,
    ) -> Option<std::sync::Arc<crate::issuance_policy::IssuancePolicyRegistry>> {
        None
    }
}

/// Assemble and sign an AuthorityDelegation v2 credential.
pub async fn issue_authority_delegation(
    authority_host: &HostContext,
    authority: &dyn AuthorityDelegationAuthoritySigner,
    mut claims: AuthorityDelegationClaims,
) -> Result<AuthorityDelegation, ProviderCredentialError> {
    claims.validate()?;
    if claims.issuer_host != authority_host.host_ref() {
        return Err(ProviderCredentialError::IssuerHostMismatch);
    }
    if claims.issuer != authority.issuer() {
        return Err(ProviderCredentialError::AuthorityRejected(
            "issuer claim does not match authority signer".into(),
        ));
    }

    // Issuer-side versioned VC issuance policy gate, before signing.
    let policy_requested_valid_until = claims.valid_until.filter(|value| *value != 0);
    let policy_claims = serde_json::to_value(&claims)
        .map_err(|error| ProviderCredentialError::Serialization(error.to_string()))?;
    let policy_context = crate::issuance_policy::IssuancePolicyContext::new(
        claims.issuer.clone(),
        AUTHORITY_DELEGATION_PROFILE,
        AUTHORITY_DELEGATION_PROFILE,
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
            claims.valid_until = effective;
            claims.validate()?;
        }
    }

    let input = claims.signing_input()?;
    let issuer_host_proof = authority_host
        .sign_execution(AUTHORITY_DELEGATION_ISSUE_PURPOSE, &input)
        .map_err(|error| ProviderCredentialError::SigningFailed(error.to_string()))?;
    let signature = authority
        .sign_authority_delegation_claims(&input)
        .await
        .map_err(|error| ProviderCredentialError::SigningFailed(error.to_string()))?;
    let binding = AuthorityDelegation {
        profile: AUTHORITY_DELEGATION_PROFILE.into(),
        claims,
        authority_proof: ProviderAuthorityProof {
            scheme: AUTHORITY_DELEGATION_AUTHORITY_SCHEME.into(),
            data: serde_json::json!({
                "signer": authority.issuer(),
                "signature": hex::encode(signature),
            }),
        },
        issuer_host_proof,
    };
    binding.verify_proofs()?;
    Ok(binding)
}

fn invalid_field(field: &'static str, reason: impl Into<String>) -> ProviderCredentialError {
    ProviderCredentialError::InvalidField {
        field,
        reason: reason.into(),
    }
}

fn require_field(field: &'static str, value: Option<&str>) -> Result<(), ProviderCredentialError> {
    let value = value.ok_or_else(|| invalid_field(field, "is required for this mode"))?;
    if value.is_empty() || value.contains(['\r', '\n']) {
        return Err(invalid_field(field, "must be non-empty and single-line"));
    }
    Ok(())
}

fn validate_ss58(field: &'static str, value: &str) -> Result<(), ProviderCredentialError> {
    ss58_to_account_id(value)
        .map(|_| ())
        .map_err(|error| invalid_field(field, format!("invalid SS58: {error}")))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use std::sync::Arc;

    use super::*;
    use crate::host::runtime::test_support::initialize_test_main;
    use crate::host::{
        HOST_PRINCIPAL_BINDING_PROFILE, HostBindingAuthorityProof, HostBindingClaims,
        HostBindingState, PrincipalHostBinding,
    };
    use crate::keyvault_core::{KeyAlgorithm, KeyId, KeyNamespace, KeyVault, MemoryKeystore};

    const PARTICIPANT_ID: u32 = 7;

    struct TestSigner {
        vault: Arc<MemoryKeystore>,
        key: KeyId,
        issuer: String,
    }

    impl TestSigner {
        async fn new() -> Self {
            let vault = Arc::new(MemoryKeystore::new());
            let key = vault
                .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
                .await
                .unwrap();
            let issuer = key
                .0
                .strip_prefix("chain-account/")
                .expect("chain-account key id")
                .to_string();
            Self { vault, key, issuer }
        }
    }

    #[async_trait]
    impl AuthorityDelegationAuthoritySigner for TestSigner {
        fn issuer(&self) -> &str {
            &self.issuer
        }

        async fn sign_authority_delegation_claims(
            &self,
            signing_input: &[u8],
        ) -> Result<Vec<u8>, DidSdkError> {
            self.vault
                .sign(&self.key, signing_input)
                .await
                .map(|signature| signature.0)
                .map_err(|error| DidSdkError::SigningFailed(error.to_string()))
        }
    }

    async fn delegate_ss58() -> String {
        let vault = MemoryKeystore::new();
        let key = vault
            .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
            .await
            .unwrap();
        key.0
            .strip_prefix("chain-account/")
            .expect("chain-account key id")
            .to_string()
    }

    fn platform_claims(
        signer: &TestSigner,
        delegate: &str,
        host: &HostContext,
    ) -> AuthorityDelegationClaims {
        AuthorityDelegationClaims {
            issuer: signer.issuer.clone(),
            delegate: delegate.into(),
            delegate_participant_id: PARTICIPANT_ID,
            delegation_mode: AuthorityDelegationMode::PlatformRecord,
            service_kind: Some("BaseGateway".into()),
            scope_id: Some("service:test".into()),
            delegation_id: None,
            service_id: None,
            valid_from: None,
            valid_until: None,
            epoch: None,
            issuer_host: host.host_ref(),
        }
    }

    fn validity_claims(
        signer: &TestSigner,
        delegate: &str,
        host: &HostContext,
    ) -> AuthorityDelegationClaims {
        AuthorityDelegationClaims {
            issuer: signer.issuer.clone(),
            delegate: delegate.into(),
            delegate_participant_id: PARTICIPANT_ID,
            delegation_mode: AuthorityDelegationMode::Validity,
            service_kind: None,
            scope_id: None,
            delegation_id: Some("delegation-1".into()),
            service_id: Some("service:test".into()),
            valid_from: Some(100),
            valid_until: Some(200),
            epoch: Some(7),
            issuer_host: host.host_ref(),
        }
    }

    fn host_binding(
        host: &HostContext,
        active: bool,
        subject_kind: &str,
        subject_host: &str,
    ) -> PrincipalHostBinding {
        let host_ref = host.host_ref();
        let claims = HostBindingClaims {
            issuer: "did:key:z6MkTestAuthority".into(),
            subject_kind: subject_kind.into(),
            subject_id: PARTICIPANT_ID.to_string(),
            host_id: subject_host.into(),
            role: None,
            scope: None,
            workspace: None,
            valid_from: 1,
            valid_until: None,
            binding_state: if active {
                HostBindingState::Active
            } else {
                HostBindingState::Revoked
            },
            initial_host_key_binding_hash: host_ref.host_key_binding_hash.clone(),
            issuer_host: host_ref,
        };
        PrincipalHostBinding {
            profile: HOST_PRINCIPAL_BINDING_PROFILE.into(),
            claims,
            authority_proof: HostBindingAuthorityProof {
                scheme: "test".into(),
                data: serde_json::json!({}),
            },
            issuer_host_proof: host
                .sign_execution("test.host-binding.issuer", b"issuer")
                .unwrap(),
            host_acceptance: host
                .sign_execution("test.host-binding.accept", b"accept")
                .unwrap(),
        }
    }

    #[tokio::test]
    async fn platform_record_issuance_and_context_verification() {
        let (runtime, _dir) = initialize_test_main().await;
        let host = runtime.context();
        let signer = TestSigner::new().await;
        let delegate = delegate_ss58().await;
        let binding =
            issue_authority_delegation(&host, &signer, platform_claims(&signer, &delegate, &host))
                .await
                .unwrap();
        binding.verify_proofs().unwrap();
        assert!(binding.is_active_at(1));
        assert_eq!(
            binding.claims.delegation_mode,
            AuthorityDelegationMode::PlatformRecord
        );

        let active_binding = host_binding(&host, true, "participant", host.host_id());
        let context = AuthorityDelegationVerificationContext {
            now: 1_000,
            authority_record_active: true,
            delegate_operator: &delegate,
            active_host_binding: Some(&active_binding.claims),
        };
        binding.verify_with_context(&context).unwrap();

        let wrong_operator = AuthorityDelegationVerificationContext {
            delegate_operator: "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty",
            ..context
        };
        assert!(matches!(
            binding.verify_with_context(&wrong_operator),
            Err(ProviderCredentialError::AuthorityRejected(_))
        ));

        let inactive_record = AuthorityDelegationVerificationContext {
            authority_record_active: false,
            ..context
        };
        assert!(matches!(
            binding.verify_with_context(&inactive_record),
            Err(ProviderCredentialError::AuthorityRejected(_))
        ));

        let revoked_binding = host_binding(&host, false, "participant", host.host_id());
        let revoked = AuthorityDelegationVerificationContext {
            active_host_binding: Some(&revoked_binding.claims),
            ..context
        };
        assert!(matches!(
            binding.verify_with_context(&revoked),
            Err(ProviderCredentialError::AuthorityRejected(_))
        ));

        let wrong_subject = host_binding(&host, true, "service", host.host_id());
        let wrong_subject_context = AuthorityDelegationVerificationContext {
            active_host_binding: Some(&wrong_subject.claims),
            ..context
        };
        assert!(matches!(
            binding.verify_with_context(&wrong_subject_context),
            Err(ProviderCredentialError::AuthorityRejected(_))
        ));

        let missing_binding = AuthorityDelegationVerificationContext {
            active_host_binding: None,
            ..context
        };
        assert!(matches!(
            binding.verify_with_context(&missing_binding),
            Err(ProviderCredentialError::AuthorityRejected(_))
        ));
    }

    #[tokio::test]
    async fn validity_issuance_and_time_window() {
        let (runtime, _dir) = initialize_test_main().await;
        let host = runtime.context();
        let signer = TestSigner::new().await;
        let delegate = delegate_ss58().await;
        let binding =
            issue_authority_delegation(&host, &signer, validity_claims(&signer, &delegate, &host))
                .await
                .unwrap();
        binding.verify_proofs().unwrap();
        assert!(!binding.is_active_at(99));
        assert!(binding.is_active_at(100));
        assert!(binding.is_active_at(200));
        assert!(!binding.is_active_at(201));

        let active_binding = host_binding(&host, true, "participant", host.host_id());
        let context = AuthorityDelegationVerificationContext {
            now: 150,
            authority_record_active: false,
            delegate_operator: &delegate,
            active_host_binding: Some(&active_binding.claims),
        };
        binding.verify_with_context(&context).unwrap();
        assert!(matches!(
            binding.verify_with_context(&AuthorityDelegationVerificationContext {
                now: 201,
                ..context
            }),
            Err(ProviderCredentialError::AuthorityRejected(_))
        ));
    }

    #[tokio::test]
    async fn mode_specific_fields_and_shapes_are_rejected() {
        let (runtime, _dir) = initialize_test_main().await;
        let host = runtime.context();
        let signer = TestSigner::new().await;
        let delegate = delegate_ss58().await;

        let mut platform = platform_claims(&signer, &delegate, &host);
        platform.delegation_id = Some("not-allowed".into());
        assert!(matches!(
            platform.validate(),
            Err(ProviderCredentialError::InvalidField {
                field: "delegation_mode",
                ..
            })
        ));

        let mut validity = validity_claims(&signer, &delegate, &host);
        validity.service_kind = Some("BaseGateway".into());
        assert!(matches!(
            validity.validate(),
            Err(ProviderCredentialError::InvalidField {
                field: "delegation_mode",
                ..
            })
        ));

        let mut missing_window = validity_claims(&signer, &delegate, &host);
        missing_window.valid_from = None;
        assert!(matches!(
            missing_window.validate(),
            Err(ProviderCredentialError::InvalidField {
                field: "valid_from",
                ..
            })
        ));

        let mut invalid_issuer = platform_claims(&signer, &delegate, &host);
        invalid_issuer.issuer = "not-an-ss58".into();
        assert!(matches!(
            invalid_issuer.validate(),
            Err(ProviderCredentialError::InvalidField {
                field: "issuer",
                ..
            })
        ));

        let mut tampered =
            issue_authority_delegation(&host, &signer, platform_claims(&signer, &delegate, &host))
                .await
                .unwrap();
        tampered.claims.delegate_participant_id = PARTICIPANT_ID + 1;
        assert!(matches!(
            tampered.verify_proofs(),
            Err(ProviderCredentialError::AuthorityRejected(_))
        ));
    }
}
