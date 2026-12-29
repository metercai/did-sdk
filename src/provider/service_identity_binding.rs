//! ServiceIdentityBinding: authority-issued service identity binding with Host evidence.
//!
//! This is the host-grounded `credential.service-identity-binding/v2` profile. The legacy
//! chain-sdk legacy service-identity line format remains a separate historical type and is not
//! accepted as this profile.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::DidSdkError;
use crate::host::{HostContext, HostExecutionProof, HostRef};
use crate::profile::{CredentialProfileKind, ProfileRegistry, SERVICE_IDENTITY_BINDING_PROFILE};

use super::{
    CHAIN_ACCOUNT_SR25519_AUTHORITY_SCHEME, ProviderAuthorityProof, ProviderCredentialError,
    claims_signing_input, verify_chain_account_sr25519_authority_proof, verify_issuer_host_proof,
};

/// Host execution proof purpose for ServiceIdentityBinding issuance.
pub const SERVICE_IDENTITY_BINDING_ISSUE_PURPOSE: &str =
    "credential.service-identity-binding.issue";
/// Built-in authority proof scheme: SS58 chain-account sr25519 signature.
pub const SERVICE_IDENTITY_BINDING_AUTHORITY_SCHEME: &str = CHAIN_ACCOUNT_SR25519_AUTHORITY_SCHEME;

/// Signed claim set of a ServiceIdentityBinding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceIdentityBindingClaims {
    /// Binding id/nonce.
    pub binding_id: String,
    /// Stable ServiceID: a canonical did:web DID.
    pub service_id: String,
    /// Full verification-method DID URL of this role within the ServiceID document.
    pub verification_method: String,
    /// `service` or `issuer`.
    pub role: String,
    /// Business scope; `None` for role=service, required for role=issuer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Must be `chain_account` in this version.
    pub authority_kind: String,
    /// SS58 chain-account authority.
    pub authority: String,
    /// Issued-at Unix seconds.
    pub issued_at: u64,
    /// Valid-from Unix seconds.
    pub valid_from: u64,
    /// Valid-until Unix seconds; omitted or zero means no expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<u64>,
    /// Delegation epoch.
    pub epoch: u64,
    /// Host that executed the authority's issuance.
    pub issuer_host: HostRef,
}

impl ServiceIdentityBindingClaims {
    /// Validate claim shapes without verifying signatures.
    pub fn validate(&self) -> Result<(), ProviderCredentialError> {
        validate_line_field("binding_id", &self.binding_id)?;
        validate_line_field("service_id", &self.service_id)?;
        validate_line_field("verification_method", &self.verification_method)?;
        validate_line_field("role", &self.role)?;
        validate_line_field("authority_kind", &self.authority_kind)?;
        validate_line_field("authority", &self.authority)?;
        validate_did_web_service_id(&self.service_id)?;
        validate_verification_method(&self.service_id, &self.verification_method)?;
        match self.role.as_str() {
            "service" => {
                if self.scope.is_some() {
                    return Err(invalid_field("scope", "must be absent for role=service"));
                }
            }
            "issuer" => {
                let Some(scope) = &self.scope else {
                    return Err(invalid_field("scope", "is required for role=issuer"));
                };
                validate_line_field("scope", scope)?;
                if scope.trim().is_empty() {
                    return Err(invalid_field("scope", "must be non-empty"));
                }
            }
            _ => return Err(invalid_field("role", "must be service or issuer")),
        }
        if self.authority_kind != "chain_account" {
            return Err(invalid_field("authority_kind", "must be chain_account"));
        }
        if self.valid_from == 0 {
            return Err(invalid_field("valid_from", "must be greater than zero"));
        }
        self.issuer_host
            .validate()
            .map_err(|error| invalid_field("issuer_host", error.to_string()))?;
        Ok(())
    }

    /// Canonical Provider VC claims signing input for this profile.
    pub fn signing_input(&self) -> Result<Vec<u8>, ProviderCredentialError> {
        self.validate()?;
        claims_signing_input(SERVICE_IDENTITY_BINDING_PROFILE, self)
    }

    /// Whether the claims' validity window covers `now`.
    ///
    /// This preserves the legacy ServiceIdentityBinding boundary: an absent or zero `valid_until`
    /// means no expiry, otherwise `now <= valid_until`.
    #[must_use]
    pub fn is_valid_at(&self, now: u64) -> bool {
        now >= self.valid_from
            && self
                .valid_until
                .is_none_or(|until| until == 0 || now <= until)
    }
}

/// Host-grounded ServiceIdentityBinding credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceIdentityBinding {
    /// Exact profile identifier.
    pub profile: String,
    /// Signed claims.
    pub claims: ServiceIdentityBindingClaims,
    /// Signed authority proof.
    pub authority_proof: ProviderAuthorityProof,
    /// Authority Host execution proof.
    pub issuer_host_proof: HostExecutionProof,
}

impl ServiceIdentityBinding {
    /// Canonical claims input signed by both proofs.
    pub fn signing_input(&self) -> Result<Vec<u8>, ProviderCredentialError> {
        self.claims.signing_input()
    }

    /// Validate profile, claim and proof envelope shapes without verifying signatures.
    pub fn validate_shape(&self) -> Result<(), ProviderCredentialError> {
        if !ProfileRegistry::CORE
            .matches(&self.profile, CredentialProfileKind::ServiceIdentityBinding)
        {
            return Err(ProviderCredentialError::UnsupportedProfile(
                self.profile.clone(),
            ));
        }
        self.claims.validate()?;
        if self.authority_proof.scheme != SERVICE_IDENTITY_BINDING_AUTHORITY_SCHEME {
            return Err(ProviderCredentialError::AuthorityRejected(format!(
                "authority proof scheme must be {SERVICE_IDENTITY_BINDING_AUTHORITY_SCHEME}"
            )));
        }
        if !self.authority_proof.data.is_object() {
            return Err(ProviderCredentialError::AuthorityRejected(
                "authority proof data must be an object".into(),
            ));
        }
        Ok(())
    }

    /// Verify the built-in SS58 sr25519 authority proof over `signing_input`.
    ///
    /// Authority role, registry and HostBinding policy remain the caller's responsibility.
    pub fn verify_authority_signature(
        &self,
        signing_input: &[u8],
    ) -> Result<(), ProviderCredentialError> {
        verify_chain_account_sr25519_authority_proof(
            &self.authority_proof,
            &self.claims.authority,
            signing_input,
        )
    }

    /// Verify the issuer Host execution proof over `signing_input`.
    ///
    /// The caller must separately verify Host-key currentness and authority correlation.
    pub fn verify_issuer_host_proof(
        &self,
        signing_input: &[u8],
    ) -> Result<(), ProviderCredentialError> {
        verify_issuer_host_proof(
            &self.issuer_host_proof,
            &self.claims.issuer_host,
            SERVICE_IDENTITY_BINDING_ISSUE_PURPOSE,
            signing_input,
        )
    }

    /// Validate shape and verify both built-in proofs.
    ///
    /// This does not verify the root/platform authority role, Host-key currentness or the
    /// Service's active PrincipalHostBinding; those are authority/profile verifier duties.
    pub fn verify_proofs(&self) -> Result<(), ProviderCredentialError> {
        self.validate_shape()?;
        let input = self.signing_input()?;
        self.verify_authority_signature(&input)?;
        self.verify_issuer_host_proof(&input)?;
        Ok(())
    }

    /// Whether the claims' validity window covers `now`.
    #[must_use]
    pub fn is_active_at(&self, now: u64) -> bool {
        self.claims.is_valid_at(now)
    }
}

fn validate_line_field(field: &'static str, value: &str) -> Result<(), ProviderCredentialError> {
    if value.is_empty() || value.contains(['\r', '\n']) {
        return Err(invalid_field(field, "must be non-empty and single-line"));
    }
    Ok(())
}

fn validate_did_web_service_id(service_id: &str) -> Result<(), ProviderCredentialError> {
    let Some(rest) = service_id.strip_prefix("did:web:") else {
        return Err(invalid_field("service_id", "must be a did:web DID"));
    };
    if rest.is_empty()
        || rest.contains(['#', '?', '\r', '\n'])
        || rest.chars().any(char::is_whitespace)
    {
        return Err(invalid_field(
            "service_id",
            "must be a canonical did:web DID without fragment or query",
        ));
    }
    Ok(())
}

fn validate_verification_method(
    service_id: &str,
    verification_method: &str,
) -> Result<(), ProviderCredentialError> {
    let Some(fragment) = verification_method
        .strip_prefix(service_id)
        .and_then(|rest| rest.strip_prefix('#'))
    else {
        return Err(invalid_field(
            "verification_method",
            "must be a verification-method DID URL under service_id",
        ));
    };
    if fragment.is_empty() || fragment.contains('#') {
        return Err(invalid_field(
            "verification_method",
            "must have exactly one non-empty fragment",
        ));
    }
    Ok(())
}

fn invalid_field(field: &'static str, reason: impl Into<String>) -> ProviderCredentialError {
    ProviderCredentialError::InvalidField {
        field,
        reason: reason.into(),
    }
}

/// Signing side of a ServiceIdentityBinding chain-account authority.
#[async_trait]
pub trait ServiceIdentityBindingAuthoritySigner: Send + Sync {
    /// SS58 chain-account authority that must match `claims.authority`.
    fn authority(&self) -> &str;

    /// Sign the canonical ServiceIdentityBinding claims input.
    async fn sign_service_identity_binding_claims(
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

/// Assemble and sign a ServiceIdentityBinding with authority Host evidence.
///
/// The supplied Host context signs the issuer Host proof. The authority signer signs the same
/// canonical claims input. Authority role/HostBinding and Host-key currentness remain the
/// caller's/verifier's responsibility.
pub async fn issue_service_identity_binding(
    authority_host: &HostContext,
    authority: &dyn ServiceIdentityBindingAuthoritySigner,
    mut claims: ServiceIdentityBindingClaims,
) -> Result<ServiceIdentityBinding, ProviderCredentialError> {
    claims.validate()?;
    if claims.issuer_host != authority_host.host_ref() {
        return Err(ProviderCredentialError::IssuerHostMismatch);
    }
    if claims.authority != authority.authority() {
        return Err(ProviderCredentialError::AuthorityRejected(
            "authority claim does not match authority signer".into(),
        ));
    }

    // Issuer-side versioned VC issuance policy gate: evaluate before any
    // signing; a denial/unavailable policy fails closed and a cap rewrites
    // claims.valid_until before the canonical signing input is computed.
    let policy_requested_valid_until = claims.valid_until.filter(|value| *value != 0);
    let policy_claims = serde_json::to_value(&claims)
        .map_err(|error| ProviderCredentialError::Serialization(error.to_string()))?;
    let policy_context = crate::issuance_policy::IssuancePolicyContext::new(
        claims.authority.clone(),
        SERVICE_IDENTITY_BINDING_PROFILE,
        SERVICE_IDENTITY_BINDING_PROFILE,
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
        .sign_execution(SERVICE_IDENTITY_BINDING_ISSUE_PURPOSE, &input)
        .map_err(|error| ProviderCredentialError::SigningFailed(error.to_string()))?;
    let signature = authority
        .sign_service_identity_binding_claims(&input)
        .await
        .map_err(|error| ProviderCredentialError::SigningFailed(error.to_string()))?;
    let binding = ServiceIdentityBinding {
        profile: SERVICE_IDENTITY_BINDING_PROFILE.into(),
        claims,
        authority_proof: ProviderAuthorityProof {
            scheme: SERVICE_IDENTITY_BINDING_AUTHORITY_SCHEME.into(),
            data: serde_json::json!({
                "signer": authority.authority(),
                "signature": hex::encode(signature),
            }),
        },
        issuer_host_proof,
    };
    binding.verify_proofs()?;
    Ok(binding)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use std::sync::Arc;

    use super::*;
    use crate::host::HostRuntime;
    use crate::host::runtime::test_support::initialize_test_main;
    use crate::keyvault_core::{KeyAlgorithm, KeyId, KeyNamespace, KeyVault, MemoryKeystore};

    struct TestSigner {
        vault: Arc<MemoryKeystore>,
        key: KeyId,
        authority: String,
    }

    impl TestSigner {
        async fn new() -> Self {
            let vault = Arc::new(MemoryKeystore::new());
            let key = vault
                .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
                .await
                .unwrap();
            let authority = key
                .0
                .strip_prefix("chain-account/")
                .expect("chain-account key id")
                .to_string();
            Self {
                vault,
                key,
                authority,
            }
        }
    }

    #[async_trait]
    impl ServiceIdentityBindingAuthoritySigner for TestSigner {
        fn authority(&self) -> &str {
            &self.authority
        }

        async fn sign_service_identity_binding_claims(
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

    fn claims(authority_host: &HostContext, signer: &TestSigner) -> ServiceIdentityBindingClaims {
        ServiceIdentityBindingClaims {
            binding_id: "binding-1".into(),
            service_id: "did:web:service.test".into(),
            verification_method: "did:web:service.test#issuer-mail".into(),
            role: "issuer".into(),
            scope: Some("mail".into()),
            authority_kind: "chain_account".into(),
            authority: signer.authority.clone(),
            issued_at: 1_700_000_000,
            valid_from: 1_700_000_000,
            valid_until: Some(1_800_000_000),
            epoch: 7,
            issuer_host: authority_host.host_ref(),
        }
    }

    async fn issued() -> (
        HostRuntime,
        tempfile::TempDir,
        HostRuntime,
        tempfile::TempDir,
        TestSigner,
        ServiceIdentityBinding,
    ) {
        let (authority_runtime, authority_dir) = initialize_test_main().await;
        let (other_runtime, other_dir) = initialize_test_main().await;
        let authority_host = authority_runtime.context();
        let signer = TestSigner::new().await;
        let binding = issue_service_identity_binding(
            &authority_host,
            &signer,
            claims(&authority_host, &signer),
        )
        .await
        .unwrap();
        (
            authority_runtime,
            authority_dir,
            other_runtime,
            other_dir,
            signer,
            binding,
        )
    }

    #[tokio::test]
    async fn issuance_produces_a_registered_verifiable_provider_credential() {
        let (_authority_runtime, _authority_dir, _other_runtime, _other_dir, _signer, binding) =
            issued().await;
        assert_eq!(binding.profile, SERVICE_IDENTITY_BINDING_PROFILE);
        assert!(ProfileRegistry::CORE.matches(
            &binding.profile,
            CredentialProfileKind::ServiceIdentityBinding
        ));
        binding.verify_proofs().expect("proofs verify");
        assert!(binding.is_active_at(1_700_000_001));
        assert!(!binding.is_active_at(1_800_000_001));
    }

    #[tokio::test]
    async fn wrong_identity_profile_and_proofs_are_rejected() {
        let (_authority_runtime, _authority_dir, other_runtime, _other_dir, _signer, binding) =
            issued().await;

        let mut wrong_profile = binding.clone();
        wrong_profile.profile = "credential.host-license/v1".into();
        assert!(matches!(
            wrong_profile.verify_proofs(),
            Err(ProviderCredentialError::UnsupportedProfile(_))
        ));

        let mut wrong_signature = binding.clone();
        wrong_signature.authority_proof.data["signature"] =
            serde_json::Value::String("00".repeat(64));
        assert!(matches!(
            wrong_signature.verify_proofs(),
            Err(ProviderCredentialError::AuthorityRejected(_))
        ));

        let mut wrong_signature_hex = binding.clone();
        wrong_signature_hex.authority_proof.data["signature"] =
            serde_json::Value::String("AA".repeat(64));
        assert!(matches!(
            wrong_signature_hex.verify_proofs(),
            Err(ProviderCredentialError::AuthorityRejected(_))
        ));

        let mut wrong_purpose = binding.clone();
        wrong_purpose.issuer_host_proof.purpose = "credential.issue".into();
        assert!(matches!(
            wrong_purpose.verify_proofs(),
            Err(ProviderCredentialError::HostProofInvalid(_))
        ));

        let other_host = other_runtime.context();
        let input = binding.signing_input().unwrap();
        let other_proof = other_host
            .sign_execution(SERVICE_IDENTITY_BINDING_ISSUE_PURPOSE, &input)
            .unwrap();
        let mut wrong_issuer_host = binding.clone();
        wrong_issuer_host.issuer_host_proof = other_proof;
        assert!(matches!(
            wrong_issuer_host.verify_proofs(),
            Err(ProviderCredentialError::IssuerHostMismatch)
        ));
    }

    #[tokio::test]
    async fn issuance_rejects_wrong_authority_or_issuer_host() {
        let (authority_runtime, _authority_dir, other_runtime, _other_dir, signer, _binding) =
            issued().await;
        let authority_host = authority_runtime.context();
        let other_host = other_runtime.context();
        let mut wrong_host = claims(&authority_host, &signer);
        wrong_host.issuer_host = other_host.host_ref();
        assert!(matches!(
            issue_service_identity_binding(&authority_host, &signer, wrong_host).await,
            Err(ProviderCredentialError::IssuerHostMismatch)
        ));

        let mut wrong_authority = claims(&authority_host, &signer);
        wrong_authority.authority = "5C4hrfjw9DjXZTzV3MwzrrAr9P1MJhSrvWGWqi1eSuyUpnhM".into();
        assert!(matches!(
            issue_service_identity_binding(&authority_host, &signer, wrong_authority).await,
            Err(ProviderCredentialError::AuthorityRejected(_))
        ));
    }

    #[test]
    fn claim_shape_and_legacy_validity_rules_hold() {
        let host_ref = HostRef {
            host_id: "did:key:z6MkmFTQAcaCqUyvehNZtzRetuhE7Q1UBfGRRymhgNwSNUtP".into(),
            host_key_binding_hash: format!("blake2b:{}", "11".repeat(32)),
        };
        let mut claims = ServiceIdentityBindingClaims {
            binding_id: "binding-1".into(),
            service_id: "did:web:service.test".into(),
            verification_method: "did:web:service.test#service".into(),
            role: "service".into(),
            scope: None,
            authority_kind: "chain_account".into(),
            authority: "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY".into(),
            issued_at: 1,
            valid_from: 10,
            valid_until: None,
            epoch: 1,
            issuer_host: host_ref,
        };
        claims.validate().unwrap();
        assert!(claims.is_valid_at(10));
        assert!(claims.is_valid_at(u64::MAX));

        claims.role = "issuer".into();
        claims.scope = Some("mail".into());
        claims.validate().unwrap();
        claims.scope = None;
        assert!(claims.validate().is_err());
        claims.role = "admin".into();
        claims.scope = Some("mail".into());
        assert!(claims.validate().is_err());
        claims.role = "service".into();
        claims.scope = None;
        claims.valid_until = Some(0);
        assert!(claims.is_valid_at(u64::MAX));
        claims.valid_until = Some(20);
        assert!(claims.is_valid_at(20));
        assert!(!claims.is_valid_at(21));
        claims.valid_from = 0;
        assert!(claims.validate().is_err());
    }

    #[tokio::test]
    #[ignore]
    async fn regenerate_vector_fixture() {
        let (authority_runtime, _authority_dir) = initialize_test_main().await;
        let authority_host = authority_runtime.context();
        let signer = TestSigner::new().await;
        let binding = issue_service_identity_binding(
            &authority_host,
            &signer,
            claims(&authority_host, &signer),
        )
        .await
        .unwrap();
        let json = serde_json::to_string_pretty(&binding).unwrap();
        std::fs::write(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/vectors/service_identity_binding_fixture.json"
            ),
            json,
        )
        .unwrap();
    }

    struct FixedSvcPolicy {
        decision: crate::issuance_policy::IssuancePolicyDecision,
    }

    impl crate::issuance_policy::IssuancePolicy for FixedSvcPolicy {
        fn policy_id(&self) -> &str {
            "svc-issuance-test"
        }

        fn version(&self) -> u64 {
            1
        }

        fn evaluate(
            &self,
            _context: &crate::issuance_policy::IssuancePolicyContext,
        ) -> crate::issuance_policy::IssuancePolicyDecision {
            self.decision.clone()
        }
    }

    struct PolicySigner {
        inner: TestSigner,
        registry: Arc<crate::issuance_policy::IssuancePolicyRegistry>,
    }

    #[async_trait]
    impl ServiceIdentityBindingAuthoritySigner for PolicySigner {
        fn authority(&self) -> &str {
            self.inner.authority()
        }

        async fn sign_service_identity_binding_claims(
            &self,
            signing_input: &[u8],
        ) -> Result<Vec<u8>, DidSdkError> {
            self.inner
                .sign_service_identity_binding_claims(signing_input)
                .await
        }

        fn issuance_policy_registry(
            &self,
        ) -> Option<Arc<crate::issuance_policy::IssuancePolicyRegistry>> {
            Some(self.registry.clone())
        }
    }

    fn svc_policy_registry(
        decision: crate::issuance_policy::IssuancePolicyDecision,
    ) -> Arc<crate::issuance_policy::IssuancePolicyRegistry> {
        let mut registry = crate::issuance_policy::IssuancePolicyRegistry::new();
        registry
            .register(Arc::new(FixedSvcPolicy { decision }))
            .unwrap();
        registry.activate(
            SERVICE_IDENTITY_BINDING_PROFILE,
            crate::issuance_policy::IssuancePolicyRef::new("svc-issuance-test", 1),
        );
        Arc::new(registry)
    }

    #[tokio::test]
    async fn service_identity_binding_policy_caps_valid_until_and_denies() {
        let (authority_runtime, _authority_dir) = initialize_test_main().await;
        let authority_host = authority_runtime.context();
        let signer = TestSigner::new().await;
        let grant = PolicySigner {
            inner: signer,
            registry: svc_policy_registry(
                crate::issuance_policy::IssuancePolicyDecision::allow_until(1_750_000_000),
            ),
        };
        let wanted = claims(&authority_host, &grant.inner);
        let binding = issue_service_identity_binding(&authority_host, &grant, wanted)
            .await
            .unwrap();
        assert_eq!(binding.claims.valid_until, Some(1_750_000_000));
        binding.verify_proofs().unwrap();

        let deny = PolicySigner {
            inner: TestSigner::new().await,
            registry: svc_policy_registry(crate::issuance_policy::IssuancePolicyDecision::deny(
                "not allowed",
            )),
        };
        let denied_claims = claims(&authority_host, &deny.inner);
        let error = issue_service_identity_binding(&authority_host, &deny, denied_claims)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ProviderCredentialError::IssuancePolicy(
                crate::issuance_policy::IssuancePolicyError::Denied(_)
            )
        ));
    }
}
