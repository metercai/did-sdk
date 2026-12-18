//! S3: VC/VP verification is available from the base (non-server) SDK path.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::path::Path;
use std::sync::Arc;

use did_sdk::server_request::AutoConfirmHandler;
use did_sdk::{DidSdkConfig, build_did_sdk};
use secrecy::SecretString;
use serde_json::json;

fn config(dir: &Path) -> DidSdkConfig {
    let mut config = DidSdkConfig::default();
    config.vc_storage_path = dir.join("vc");
    config.key_vault.scheme = "memory-keystore".into();
    config.resolved_password = Some(SecretString::from("test".to_string()));
    config
}

#[tokio::test]
async fn client_verifies_its_self_asserted_vc_and_vp() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&config(dir.path())).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    sdk.generate_did_key().await.unwrap();

    let vc = sdk
        .issue_self_asserted_vc(json!({"name": "Alice", "type": "TestCredential"}))
        .await
        .unwrap();
    let vc_result = sdk.verify_vc(&vc).await.unwrap();
    assert!(vc_result.verified, "issuer must resolve through did:key");

    let vp = sdk
        .build_vp(vec![vc], "challenge-1", "example.com")
        .await
        .unwrap();
    let vp_result = sdk.verify_vp(&vp, "challenge-1").await.unwrap();
    assert!(vp_result.verified);
    assert_eq!(vp_result.credentials.len(), 1);
}

#[tokio::test]
async fn client_does_not_claim_support_for_did_web_without_a_resolver() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&config(dir.path())).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    sdk.generate_did_key().await.unwrap();
    let mut vc = sdk
        .issue_self_asserted_vc(json!({"name": "Alice"}))
        .await
        .unwrap();
    vc.issuer = "did:web:example.com".into();

    let result = sdk.verify_vc(&vc).await.unwrap();
    assert!(!result.verified);
    assert!(!result.issuer_resolved);
}
