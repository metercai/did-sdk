//! Verification-time VP size and attribution caps.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::path::Path;
use std::sync::Arc;

use did_sdk::server_request::AutoConfirmHandler;
use did_sdk::{
    DidSdkConfig, DidSdkError, Disclosure, VerifiableCredential, VerifiablePresentation,
    build_did_sdk,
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

fn presentation(
    holder: &str,
    credentials: Vec<VerifiableCredential>,
    disclosures: Option<Vec<Disclosure>>,
) -> VerifiablePresentation {
    VerifiablePresentation {
        context: vec!["https://www.w3.org/ns/credentials/v2".into()],
        types: vec!["VerifiablePresentation".into()],
        holder: holder.to_string(),
        verifiable_credential: credentials,
        challenge: "challenge".into(),
        domain: "example.com".into(),
        disclosures,
        proof: None,
    }
}

#[tokio::test]
async fn verify_vp_enforces_credential_disclosure_and_serialized_size_limits() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&config(dir.path())).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    let did = sdk.generate_did_key().await.unwrap();
    let vc = sdk
        .issue_self_asserted_vc(json!({"type": "TestCredential", "name": "Alice"}))
        .await
        .unwrap();

    let too_many_vcs = presentation(&did, vec![vc.clone(); 257], None);
    let error = sdk.verify_vp(&too_many_vcs, "challenge").await.unwrap_err();
    assert!(
        matches!(error, DidSdkError::InvalidArgument(_)),
        "257 credentials must be rejected, got {error:?}"
    );
    assert!(
        error.to_string().contains("too many credentials"),
        "unexpected error: {error}"
    );

    let disclosure = Disclosure::generate("name", json!("Alice")).unwrap();
    let too_many_disclosures = presentation(&did, vec![vc.clone()], Some(vec![disclosure; 8193]));
    let error = sdk
        .verify_vp(&too_many_disclosures, "challenge")
        .await
        .unwrap_err();
    assert!(
        matches!(error, DidSdkError::InvalidArgument(_)),
        "8193 disclosures must be rejected, got {error:?}"
    );
    assert!(
        error.to_string().contains("too many disclosures"),
        "unexpected error: {error}"
    );

    let mut huge_vc = vc;
    huge_vc.credential_subject = json!({
        "id": did,
        "blob": "x".repeat(16 * 1024 * 1024 + 1024),
    });
    let oversized = presentation(&did, vec![huge_vc], None);
    let error = sdk.verify_vp(&oversized, "challenge").await.unwrap_err();
    assert!(
        matches!(error, DidSdkError::InvalidArgument(_)),
        "oversized VP must be rejected, got {error:?}"
    );
    assert!(
        error.to_string().contains("maximum serialized size"),
        "unexpected error: {error}"
    );
}
