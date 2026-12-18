//! VC 静态加密测试。

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::path::Path;
use std::sync::Arc;

use did_sdk::keyvault_core::crypto::blake2::blake2b256;
use did_sdk::server_request::AutoConfirmHandler;
use did_sdk::{DidSdkConfig, build_did_sdk};
use secrecy::SecretString;

fn client_config(dir: &Path) -> DidSdkConfig {
    let mut config = DidSdkConfig::default();
    config.vc_storage_path = dir.join("client-vc");
    config.key_vault.scheme = "memory-keystore".into();
    config.resolved_password = Some(SecretString::from("test".to_string()));
    config
}

fn vc_file(dir: &Path, anchor_id: &str) -> std::path::PathBuf {
    dir.join("client-vc").join(format!(
        "{}.json",
        hex::encode(blake2b256(anchor_id.as_bytes()))
    ))
}

#[tokio::test]
async fn client_vc_is_stored_as_ciphertext_and_reloads() {
    let dir = tempfile::tempdir().unwrap();
    let config = client_config(dir.path());
    let sdk = build_did_sdk(&config).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    sdk.generate_did_key().await.unwrap();
    let vc = sdk
        .issue_self_asserted_vc(serde_json::json!({"name": "Alice", "email": "alice@example.com"}))
        .await
        .unwrap();
    let anchor_id = vc.anchor_id.clone().unwrap();
    sdk.store_vc(vc.clone()).await.unwrap();

    let bytes = std::fs::read(vc_file(dir.path(), &anchor_id)).unwrap();
    assert!(bytes.starts_with(b"DVCS"), "VC file must be encrypted");
    let text = String::from_utf8_lossy(&bytes);
    assert!(!text.contains("Alice"));
    assert!(!text.contains("alice@example.com"));
    assert!(!text.contains(&vc.id));
    assert!(!text.contains("issuer"));

    // 重新打开（自动密码文件 + meta salt）仍可解密。
    let reopened = build_did_sdk(&config).unwrap();
    let loaded = reopened.get_vc(&anchor_id).await.unwrap().unwrap();
    assert_eq!(loaded.id, vc.id);
    assert_eq!(loaded.credential_subject["claims"]["name"], "Alice");
}

#[tokio::test]
async fn client_vc_key_follows_keyvault_password() {
    let dir = tempfile::tempdir().unwrap();
    let config = client_config(dir.path());
    let sdk = build_did_sdk(&config).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    sdk.generate_did_key().await.unwrap();
    let vc = sdk
        .issue_self_asserted_vc(serde_json::json!({"name": "Alice"}))
        .await
        .unwrap();
    let anchor_id = vc.anchor_id.clone().unwrap();
    sdk.store_vc(vc).await.unwrap();

    let mut wrong = config.clone();
    wrong.resolved_password = Some(SecretString::from("wrong-password".to_string()));
    let reopened = build_did_sdk(&wrong).unwrap();
    assert!(reopened.get_vc(&anchor_id).await.is_err());
}
