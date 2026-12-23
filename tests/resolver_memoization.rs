//! Per-verification DID resolver memoization, including failed resolutions.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use did_sdk::keyvault_core::{KeyVault, MemoryKeystore};
use did_sdk::server_request::AutoConfirmHandler;
use did_sdk::{
    DidDocument, DidResolver, DidSdkConfig, DidSdkError, VerifiableCredential,
    VerifiablePresentation, build_did_sdk_with_vault_and_resolver,
};
use secrecy::SecretString;
use serde_json::json;

fn config(dir: &Path) -> DidSdkConfig {
    let mut config = DidSdkConfig::default();
    config.vc_storage_path = dir.join("vc");
    config.key_vault.scheme = "memory-keystore".into();
    config.resolved_password = Some(SecretString::from("test".to_string()));
    config
}

struct CountingResolver {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl DidResolver for CountingResolver {
    async fn resolve_did(&self, _did: &str) -> Result<Option<DidDocument>, DidSdkError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(None)
    }
}

#[tokio::test]
async fn repeated_unresolved_issuer_is_memoized_within_one_verification() {
    let dir = tempfile::tempdir().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
    let sdk = build_did_sdk_with_vault_and_resolver(
        &config(dir.path()),
        vault,
        Arc::new(CountingResolver {
            calls: calls.clone(),
        }),
    )
    .unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    let holder = sdk.generate_did_key().await.unwrap();

    let vc = VerifiableCredential {
        context: vec!["https://www.w3.org/ns/credentials/v2".into()],
        id: "urn:did-sdk:vc:missing-issuer".into(),
        types: vec!["VerifiableCredential".into(), "TestCredential".into()],
        issuer: "did:web:missing.example.com".into(),
        issuance_date: "2026-01-01T00:00:00Z".into(),
        expiration_date: None,
        credential_subject: json!({"id": holder}),
        credential_status: None,
        proof: None,
        anchor_id: None,
        host_proof: None,
    };
    let vp = VerifiablePresentation {
        context: vec!["https://www.w3.org/ns/credentials/v2".into()],
        types: vec!["VerifiablePresentation".into()],
        holder,
        verifiable_credential: vec![vc; 10],
        challenge: "challenge".into(),
        domain: "example.com".into(),
        disclosures: None,
        proof: None,
    };

    let result = sdk.verify_vp(&vp, "challenge").await.unwrap();
    assert_eq!(result.credentials.len(), 10);
    assert!(!result.verified);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "a failed issuer resolution must be reused by every VC in the same verification"
    );
}
