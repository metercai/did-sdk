//! SelfIdentityManager lifecycle and provider tests.

#![allow(clippy::expect_used)]

use std::sync::Arc;

use async_trait::async_trait;
use did_sdk::keyvault_core::MemoryKeystore;
use did_sdk::{
    DidSdkError, SelfIdentity, SelfIdentityBindingProvider, SelfIdentityBindingVerification,
    SelfIdentityBindingView, SelfIdentityManager, SelfIdentityState,
};

fn new_manager(namespace: did_sdk::keyvault_core::KeyNamespace) -> SelfIdentityManager {
    SelfIdentityManager::new(Arc::new(MemoryKeystore::new()), namespace, None)
}

#[tokio::test]
async fn generate_and_load_identity_did() {
    let manager = new_manager(did_sdk::keyvault_core::KeyNamespace::ClientDid);
    let identity = manager.generate(Some("client")).await.expect("generate");
    assert_eq!(identity.self_id, identity.active_did);
    assert_eq!(identity.label.as_deref(), Some("client"));
    assert_eq!(identity.state, SelfIdentityState::Active);
    assert!(identity.active_did.starts_with("did:key:"));

    let loaded = manager
        .load(&identity.self_id)
        .expect("load")
        .expect("exists");
    assert_eq!(loaded, identity);
    assert_eq!(
        manager.active_did(&identity.self_id).expect("active"),
        Some(identity.active_did.clone())
    );
    assert_eq!(manager.list().len(), 1);
}

#[tokio::test]
async fn rotate_history_and_revoke() {
    let manager = new_manager(did_sdk::keyvault_core::KeyNamespace::ServiceDid);
    let first = manager.generate(None).await.expect("generate");
    let second = manager.rotate(&first.self_id).await.expect("rotate");
    assert_eq!(second.self_id, second.active_did);
    assert_ne!(second.self_id, first.self_id);
    assert_eq!(second.state, SelfIdentityState::Active);
    assert_eq!(manager.history(&second.self_id).expect("history").len(), 1);
    assert_eq!(manager.history(&first.self_id).expect("history").len(), 1);
    assert!(manager.load(&first.self_id).expect("load").is_none());
    assert_eq!(
        manager
            .load(&second.self_id)
            .expect("load")
            .expect("exists")
            .active_did,
        second.active_did
    );

    manager
        .revoke(&second.self_id, &second.active_did)
        .await
        .expect("revoke");
    assert_eq!(manager.active_did(&second.self_id).expect("active"), None);
    assert!(matches!(
        manager.rotate(&second.self_id).await,
        Err(DidSdkError::SelfIdentityRevoked(_))
    ));
}

#[tokio::test]
async fn backup_restore_preserves_history() {
    let manager = new_manager(did_sdk::keyvault_core::KeyNamespace::IssuerDid);
    let first = manager.generate(None).await.expect("generate");
    let second = manager.rotate(&first.self_id).await.expect("rotate");
    let backup = manager.backup().await.expect("backup");

    let restored = new_manager(did_sdk::keyvault_core::KeyNamespace::IssuerDid);
    // memory keystore is not shared: use the same manager to verify serialization semantics
    let parsed: Vec<SelfIdentity> = serde_json::from_slice(
        &serde_json::to_vec(&manager.history(&second.self_id).expect("history")).expect("encode"),
    )
    .expect("decode");
    assert_eq!(parsed[0].active_did, first.active_did);

    restored.restore(&backup).await.expect("restore");
    assert_eq!(
        restored
            .load(&second.self_id)
            .expect("load")
            .expect("exists")
            .active_did,
        second.active_did
    );
}

struct TestProvider;

#[async_trait]
impl SelfIdentityBindingProvider for TestProvider {
    async fn bindings(&self, self_id: &str) -> Result<Vec<SelfIdentityBindingView>, DidSdkError> {
        Ok(vec![SelfIdentityBindingView {
            self_id: self_id.to_string(),
            did: "did:key:test".into(),
            role: "issuer".into(),
            valid_until: None,
            epoch: 1,
        }])
    }

    async fn verify_binding(
        &self,
        _self_id: &str,
        _did: &str,
        credential: &[u8],
    ) -> Result<SelfIdentityBindingVerification, DidSdkError> {
        Ok(SelfIdentityBindingVerification {
            valid: credential == b"valid",
            reason: None,
        })
    }
}

#[tokio::test]
async fn binding_provider_is_optional_and_opaque() {
    let manager = new_manager(did_sdk::keyvault_core::KeyNamespace::ServiceDid);
    assert!(matches!(
        manager.bindings("x").await,
        Err(DidSdkError::SelfIdentityBindingUnavailable)
    ));

    let provider: Arc<dyn SelfIdentityBindingProvider> = Arc::new(TestProvider);
    let manager = SelfIdentityManager::new(
        Arc::new(MemoryKeystore::new()),
        did_sdk::keyvault_core::KeyNamespace::ServiceDid,
        Some(provider),
    );
    assert_eq!(manager.bindings("x").await.expect("bindings").len(), 1);
    assert!(
        manager
            .verify_binding("x", "did", b"valid")
            .await
            .expect("verify")
            .valid
    );
    assert!(
        !manager
            .verify_binding("x", "did", b"invalid")
            .await
            .expect("verify")
            .valid
    );
}
