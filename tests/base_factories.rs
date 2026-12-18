//! Target base SDK factories: config, host vault, and non-native resolver injection.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::sync::Arc;

use async_trait::async_trait;
use did_sdk::keyvault_core::{KeyVault, MemoryKeystore};
use did_sdk::server_request::AutoConfirmHandler;
use did_sdk::{
    DidDocument, DidResolver, DidSdkConfig, DidSdkError, SigningContext, build_did_sdk,
    build_did_sdk_with_vault, build_did_sdk_with_vault_and_resolver,
};
use secrecy::SecretString;
use serde_json::json;

fn config(dir: &tempfile::TempDir) -> DidSdkConfig {
    let mut config = DidSdkConfig::default();
    config.vc_storage_path = dir.path().join("vc");
    config.key_vault.scheme = "memory-keystore".into();
    config.resolved_password = Some(SecretString::from("test".to_string()));
    config
}

fn context() -> SigningContext {
    SigningContext {
        purpose: "factory".into(),
        payload_summary: "base factory test".into(),
        requestor: None,
    }
}

#[tokio::test]
async fn build_did_sdk_uses_target_name_and_base_methods() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&config(&dir)).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    let did = sdk.generate_did_key().await.unwrap();
    let message = b"target factory";
    let signature = sdk.sign_with_did(&did, message, context()).await.unwrap();
    assert!(
        sdk.verify_with_did(&did, message, &signature.0)
            .await
            .unwrap()
    );
    assert_eq!(sdk.list_local_dids().len(), 1);
}

#[tokio::test]
async fn build_did_sdk_with_host_vault_uses_that_vault() {
    let dir = tempfile::tempdir().unwrap();
    let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
    let sdk = build_did_sdk_with_vault(&config(&dir), vault.clone()).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    let did = sdk.generate_did_key().await.unwrap();
    let message = b"host vault";
    let signature = sdk.sign_with_did(&did, message, context()).await.unwrap();
    assert!(
        sdk.verify_with_did(&did, message, &signature.0)
            .await
            .unwrap()
    );
}

struct StaticResolver {
    did: String,
    document: DidDocument,
}

#[async_trait]
impl DidResolver for StaticResolver {
    async fn resolve_did(&self, did: &str) -> Result<Option<DidDocument>, DidSdkError> {
        if did == self.did {
            Ok(Some(self.document.clone()))
        } else {
            Ok(None)
        }
    }
}

#[tokio::test]
async fn build_did_sdk_with_resolver_uses_injected_resolver() {
    let dir = tempfile::tempdir().unwrap();
    let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
    let mut document = did_sdk::did::did_key_document(&[1u8; 32]);
    document.id = "did:web:issuer.example.com".into();
    let resolver = Arc::new(StaticResolver {
        did: "did:web:issuer.example.com".into(),
        document,
    });
    let sdk = build_did_sdk_with_vault_and_resolver(&config(&dir), vault, resolver).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));

    sdk.generate_did_key().await.unwrap();
    let mut vc = sdk
        .issue_self_asserted_vc(json!({"name": "Alice"}))
        .await
        .unwrap();
    vc.issuer = "did:web:issuer.example.com".into();

    let result: did_sdk::VcVerificationResult = sdk.verify_vc(&vc).await.unwrap();
    assert!(result.issuer_resolved);
    assert!(
        !result.verified,
        "the proof does not match the injected issuer key"
    );
}
