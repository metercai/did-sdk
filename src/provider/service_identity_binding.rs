//! ServiceIdentityBinding: authority-issued service identity binding with Host evidence.
//!
//! This is the host-grounded `credential.service-identity-binding/v1` profile. The legacy
//! chain-sdk `SelfIdentityBinding-v1` line format remains a separate historical type and is not
//! accepted as this profile.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::DidSdkError;
use crate::host::{HostContext, HostExecutionProof, HostRef};
use crate::keyvault_core::crypto::{sr25519, ss58::ss58_to_account_id};
use crate::profile::{CredentialProfileKind, ProfileRegistry, SERVICE_IDENTITY_BINDING_PROFILE};

use super::{
    ProviderAuthorityProof, ProviderCredentialError, claims_signing_input, verify_issuer_host_proof,
};

/// Host execution proof purpose for ServiceIdentityBinding issuance.
pub const SERVICE_IDENTITY_BINDING_ISSUE_PURPOSE: &str =
    "credential.service-identity-binding.issue";
/// Built-in authority proof scheme: SS58 chain-account sr25519 signature.
pub const SERVICE_IDENTITY_BINDING_AUTHORITY_SCHEME: &str = "chain-account-sr25519-v1";

/// Signed claim set of a ServiceIdentityBinding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceIdentityBindingClaims {
    /// Binding id/nonce.
    pub binding_id: String,
    /// Stable ServiceID.
    pub service_id: String,
    /// ServiceDID or IssuerDID reference.
    pub subject_did: String,
    /// `service_did` or `issuer_did` (replaces the legacy ambiguous `subject_kind`).
    pub binding_target: String,
    /// Roles, unique and lexicographically sorted by the issuer.
    pub roles: Vec<String>,
    /// `system`, `platform`, or `chain_owner`.
    pub scope_kind: String,
    /// Scope identifier.
    pub scope_id: String,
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
        validate_line_field("subject_did", &self.subject_did)?;
        validate_line_field("binding_target", &self.binding_target)?;
        validate_line_field("scope_kind", &self.scope_kind)?;
        validate_line_field("scope_id", &self.scope_id)?;
        validate_line_field("authority_kind", &self.authority_kind)?;
        validate_line_field("authority", &self.authority)?;

        if self.binding_target != "service_did" && self.binding_target != "issuer_did" {
            return Err(invalid_field(
                "binding_target",
                "must be service_did or issuer_did",
            ));
        }
        if self.authority_kind != "chain_account" {
            return Err(invalid_field("authority_kind", "must be chain_account"));
        }
        if self.scope_kind != "system"
            && self.scope_kind != "platform"
            && self.scope_kind != "chain_owner"
        {
            return Err(invalid_field(
                "scope_kind",
                "must be system, platform, or chain_owner",
            ));
        }
        if self.roles.is_empty() {
            return Err(invalid_field("roles", "must not be empty"));
        }
        for role in &self.roles {
            if role.is_empty() || role.contains([',', '\r', '\n']) {
                return Err(invalid_field(
                    "roles",
                    "roles must be non-empty, single-line and must not contain commas",
                ));
            }
        }
        if self.roles.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(invalid_field(
                "roles",
                "roles must be unique and lexicographically sorted",
            ));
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
        if self.authority_proof.scheme != SERVICE_IDENTITY_BINDING_AUTHORITY_SCHEME {
            return Err(ProviderCredentialError::AuthorityRejected(format!(
                "authority proof scheme must be {SERVICE_IDENTITY_BINDING_AUTHORITY_SCHEME}"
            )));
        }
        let data: Sr25519AuthorityProofData =
            serde_json::from_value(self.authority_proof.data.clone()).map_err(|error| {
                ProviderCredentialError::AuthorityRejected(format!(
                    "invalid sr25519 authority proof data: {error}"
                ))
            })?;
        if data.signer != self.claims.authority {
            return Err(ProviderCredentialError::AuthorityRejected(
                "authority signer does not match claims.authority".into(),
            ));
        }
        let account = ss58_to_account_id(&data.signer).map_err(|error| {
            ProviderCredentialError::AuthorityRejected(format!("invalid authority SS58: {error}"))
        })?;
        let signature_hex = data.signature;
        if signature_hex.len() != 128
            || signature_hex
                .bytes()
                .any(|byte| !(byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
        {
            return Err(ProviderCredentialError::AuthorityRejected(
                "authority signature must be 64 bytes encoded as lowercase hex".into(),
            ));
        }
        let signature = hex::decode(&signature_hex).map_err(|error| {
            ProviderCredentialError::AuthorityRejected(format!("authority signature hex: {error}"))
        })?;
        if !sr25519::verify(&account, signing_input, &signature) {
            return Err(ProviderCredentialError::AuthorityRejected(
                "authority signature mismatch".into(),
            ));
        }
        Ok(())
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sr25519AuthorityProofData {
    signer: String,
    signature: String,
}

fn validate_line_field(field: &'static str, value: &str) -> Result<(), ProviderCredentialError> {
    if value.is_empty() || value.contains(['\r', '\n']) {
        return Err(invalid_field(field, "must be non-empty and single-line"));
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
}

/// Assemble and sign a ServiceIdentityBinding with authority Host evidence.
///
/// The supplied Host context signs the issuer Host proof. The authority signer signs the same
/// canonical claims input. Authority role/HostBinding and Host-key currentness remain the
/// caller's/verifier's responsibility.
pub async fn issue_service_identity_binding(
    authority_host: &HostContext,
    authority: &dyn ServiceIdentityBindingAuthoritySigner,
    claims: ServiceIdentityBindingClaims,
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
    use crate::profile::HOST_LICENSE_PROFILE;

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
            service_id: "service:test".into(),
            subject_did: "did:key:z6MkTestService".into(),
            binding_target: "issuer_did".into(),
            roles: vec!["issuer".into(), "service".into()],
            scope_kind: "platform".into(),
            scope_id: "scope:test".into(),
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
        wrong_profile.profile = HOST_LICENSE_PROFILE.into();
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
            host_id: "host_d9f70bfb2b1d7edfe928d6e20cb4419ddd672032db1a97101f12665efc6d04f8".into(),
            host_did: "did:key:z6MkmFTQAcaCqUyvehNZtzRetuhE7Q1UBfGRRymhgNwSNUtP".into(),
            host_key_binding_hash: format!("blake2b:{}", "11".repeat(32)),
            generation: 1,
        };
        let mut claims = ServiceIdentityBindingClaims {
            binding_id: "binding-1".into(),
            service_id: "service:test".into(),
            subject_did: "did:key:z6MkTestService".into(),
            binding_target: "service_did".into(),
            roles: vec!["service".into()],
            scope_kind: "system".into(),
            scope_id: "scope".into(),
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

        claims.roles = vec!["service".into(), "issuer".into()];
        assert!(claims.validate().is_err());
        claims.roles = vec!["service".into()];
        claims.valid_until = Some(0);
        assert!(claims.is_valid_at(u64::MAX));
        claims.valid_until = Some(20);
        assert!(claims.is_valid_at(20));
        assert!(!claims.is_valid_at(21));
        claims.valid_from = 0;
        assert!(claims.validate().is_err());
    }

    #[test]
    fn signing_input_matches_frozen_provider_v1_bytes() {
        let claims = ServiceIdentityBindingClaims {
            binding_id: "binding-1".into(),
            service_id: "service:test".into(),
            subject_did: "did:key:z6MkTestService".into(),
            binding_target: "service_did".into(),
            roles: vec!["service".into()],
            scope_kind: "system".into(),
            scope_id: "scope".into(),
            authority_kind: "chain_account".into(),
            authority: "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY".into(),
            issued_at: 1,
            valid_from: 10,
            valid_until: None,
            epoch: 1,
            issuer_host: HostRef {
                host_id: "host_d9f70bfb2b1d7edfe928d6e20cb4419ddd672032db1a97101f12665efc6d04f8"
                    .into(),
                host_did: "did:key:z6MkmFTQAcaCqUyvehNZtzRetuhE7Q1UBfGRRymhgNwSNUtP".into(),
                host_key_binding_hash: format!("blake2b:{}", "11".repeat(32)),
                generation: 1,
            },
        };
        let expected = r#"ProviderCredentialClaims-v1
credential.service-identity-binding/v1
{"authority":"5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY","authority_kind":"chain_account","binding_id":"binding-1","binding_target":"service_did","epoch":1,"issued_at":1,"issuer_host":{"generation":1,"host_did":"did:key:z6MkmFTQAcaCqUyvehNZtzRetuhE7Q1UBfGRRymhgNwSNUtP","host_id":"host_d9f70bfb2b1d7edfe928d6e20cb4419ddd672032db1a97101f12665efc6d04f8","host_key_binding_hash":"blake2b:1111111111111111111111111111111111111111111111111111111111111111"},"roles":["service"],"scope_id":"scope","scope_kind":"system","service_id":"service:test","subject_did":"did:key:z6MkTestService","valid_from":10}
"#;
        assert_eq!(
            String::from_utf8(claims.signing_input().unwrap()).unwrap(),
            expected
        );
    }
}
