//! Issuer-side VC issuance-policy gate integration tests (W3C paths).

#![allow(clippy::field_reassign_with_default)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use did_sdk::keyvault_core::MemoryKeystore;
use did_sdk::server_request::AutoConfirmHandler;
use did_sdk::{
    CredentialFormat, CredentialIssuer, CredentialKind, DidSdk, DidSdkConfig, DidSdkError,
    IssuancePolicy, IssuancePolicyContext, IssuancePolicyDecision, IssuancePolicyError,
    IssuancePolicyRef, IssuancePolicyRegistry, ServiceCredentialRequest, Signature, SigningContext,
    build_did_sdk_with_vault,
};
use secrecy::SecretString;
use serde_json::json;

fn config(dir: &Path) -> DidSdkConfig {
    let mut config = DidSdkConfig::default();
    config.store_root = dir.join("vc");
    config.key_vault_scheme = "memory-keystore".into();
    config.resolved_password = Some(SecretString::from("test".to_string()));
    config
}

fn sdk(dir: &Path) -> Arc<DidSdk> {
    build_did_sdk_with_vault(&config(dir), Arc::new(MemoryKeystore::new())).unwrap()
}

struct LocalIssuer {
    sdk: Arc<DidSdk>,
    did: String,
    sign_calls: AtomicUsize,
}

#[async_trait]
impl CredentialIssuer for LocalIssuer {
    fn issuer_did(&self) -> &str {
        &self.did
    }

    async fn sign_credential(&self, signing_input: &[u8]) -> Result<Signature, DidSdkError> {
        self.sign_calls.fetch_add(1, Ordering::SeqCst);
        self.sdk
            .sign_with_did(
                &self.did,
                signing_input,
                SigningContext {
                    purpose: "credential-issue".into(),
                    payload_summary: "test service VC".into(),
                    requestor: None,
                },
            )
            .await
    }
}

struct RecordingPolicy {
    decision: IssuancePolicyDecision,
    contexts: Mutex<Vec<IssuancePolicyContext>>,
}

impl IssuancePolicy for RecordingPolicy {
    fn policy_id(&self) -> &str {
        "issuer-policy-test"
    }

    fn version(&self) -> u64 {
        1
    }

    fn evaluate(&self, context: &IssuancePolicyContext) -> IssuancePolicyDecision {
        self.contexts.lock().unwrap().push(context.clone());
        self.decision.clone()
    }
}

fn request() -> ServiceCredentialRequest {
    ServiceCredentialRequest {
        credential_type: "TestPolicyCredential".into(),
        credential_subject: json!({
            "id": "did:key:z6MkTestPolicySubject",
            "profile": "credential.test-policy/v1",
            "display_name": "Alice",
        }),
        disclosable: Vec::new(),
        expiration_date: Some("2035-01-01T00:00:00Z".into()),
        credential_status: None,
    }
}

#[tokio::test]
async fn w3c_service_vc_policy_allows_with_cap_then_denies_and_unknown_version() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = sdk(dir.path());
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    let did = sdk.generate_did_key().await.unwrap();
    let issuer = Arc::new(LocalIssuer {
        sdk: sdk.clone(),
        did,
        sign_calls: AtomicUsize::new(0),
    });

    // Allow with a cap below the requested 2035 expiration.
    let allow = Arc::new(RecordingPolicy {
        decision: IssuancePolicyDecision::allow_until(1_900_000_000),
        contexts: Mutex::new(Vec::new()),
    });
    let mut registry = IssuancePolicyRegistry::new();
    registry.register(allow.clone()).unwrap();
    registry.activate(
        "credential.test-policy/v1",
        IssuancePolicyRef::new("issuer-policy-test", 1),
    );
    sdk.set_issuance_policy_registry(Arc::new(registry));
    let issued = sdk
        .issue_service_vc(issuer.clone(), request(), None)
        .await
        .unwrap();
    assert_eq!(
        issued.credential.expiration_date.as_deref(),
        Some("2030-03-17T17:46:40Z")
    );
    assert_eq!(issuer.sign_calls.load(Ordering::SeqCst), 1);
    let contexts = allow.contexts.lock().unwrap().clone();
    assert_eq!(contexts.len(), 1);
    assert_eq!(contexts[0].issuer, issuer.did);
    assert_eq!(contexts[0].profile, "credential.test-policy/v1");
    assert_eq!(
        contexts[0].subject.as_deref(),
        Some("did:key:z6MkTestPolicySubject")
    );
    assert_eq!(contexts[0].requested_valid_until, Some(2_051_222_400));
    assert_eq!(contexts[0].credential_kind, CredentialKind::Vc);
    assert_eq!(contexts[0].credential_format, CredentialFormat::W3cVc);
    assert_eq!(contexts[0].credential_type, "TestPolicyCredential");
    assert_eq!(contexts[0].attribute("display_name"), Some("Alice"));

    // Deny: the gate fails before signing (sign count stays 1).
    let deny = Arc::new(RecordingPolicy {
        decision: IssuancePolicyDecision::deny("not eligible"),
        contexts: Mutex::new(Vec::new()),
    });
    let mut denial = IssuancePolicyRegistry::new();
    denial.register(deny).unwrap();
    denial.activate(
        "credential.test-policy/v1",
        IssuancePolicyRef::new("issuer-policy-test", 1),
    );
    sdk.set_issuance_policy_registry(Arc::new(denial));
    let error = sdk
        .issue_service_vc(issuer.clone(), request(), None)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        DidSdkError::IssuancePolicy(IssuancePolicyError::Denied(_))
    ));
    assert_eq!(issuer.sign_calls.load(Ordering::SeqCst), 1);

    // Active policy reference to an unknown/unregistered version fails closed.
    let mut unknown = IssuancePolicyRegistry::new();
    unknown.activate(
        "credential.test-policy/v1",
        IssuancePolicyRef::new("issuer-policy-test", 99),
    );
    sdk.set_issuance_policy_registry(Arc::new(unknown));
    let error = sdk
        .issue_service_vc(issuer.clone(), request(), None)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        DidSdkError::IssuancePolicy(IssuancePolicyError::Unavailable(_))
    ));
    assert_eq!(issuer.sign_calls.load(Ordering::SeqCst), 1);

    // No registry (legacy no-policy mode) still issues with the requested expiry.
    sdk.clear_issuance_policy_registry();
    let issued = sdk
        .issue_service_vc(issuer.clone(), request(), None)
        .await
        .unwrap();
    assert_eq!(
        issued.credential.expiration_date.as_deref(),
        Some("2035-01-01T00:00:00Z")
    );
    assert_eq!(issuer.sign_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn required_policy_profile_without_active_policy_blocks_w3c_issuance() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = sdk(dir.path());
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    let did = sdk.generate_did_key().await.unwrap();
    let issuer = Arc::new(LocalIssuer {
        sdk: sdk.clone(),
        did,
        sign_calls: AtomicUsize::new(0),
    });
    let mut registry = IssuancePolicyRegistry::new();
    registry.require("credential.test-policy/v1");
    sdk.set_issuance_policy_registry(Arc::new(registry));
    let error = sdk
        .issue_service_vc(issuer.clone(), request(), None)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        DidSdkError::IssuancePolicy(IssuancePolicyError::Unavailable(_))
    ));
    assert_eq!(issuer.sign_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn self_asserted_vc_policy_caps_expiration() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = sdk(dir.path());
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    sdk.generate_did_key().await.unwrap();
    let allow = Arc::new(RecordingPolicy {
        decision: IssuancePolicyDecision::allow_until(1_900_000_000),
        contexts: Mutex::new(Vec::new()),
    });
    let mut registry = IssuancePolicyRegistry::new();
    registry.register(allow.clone()).unwrap();
    registry.activate(
        "TestPolicyClaim",
        IssuancePolicyRef::new("issuer-policy-test", 1),
    );
    sdk.set_issuance_policy_registry(Arc::new(registry));
    let vc = sdk
        .issue_self_asserted_vc(json!({"type": "TestPolicyClaim", "name": "Alice"}))
        .await
        .unwrap();
    assert_eq!(vc.expiration_date.as_deref(), Some("2030-03-17T17:46:40Z"));
    let contexts = allow.contexts.lock().unwrap().clone();
    assert_eq!(contexts.len(), 1);
    assert_eq!(contexts[0].profile, "TestPolicyClaim");
    assert_eq!(contexts[0].credential_format, CredentialFormat::W3cVc);
}
