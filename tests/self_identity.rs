//! SelfIdentityManager lifecycle and provider tests.

#![allow(clippy::expect_used)]

use std::sync::Arc;

use async_trait::async_trait;
use did_sdk::keyvault_core::{KeyNamespace, KeyVault, MemoryKeystore};
use did_sdk::{
    DidSdkError, MemorySelfIdentityStateStore, SelfIdentity, SelfIdentityBindingProvider,
    SelfIdentityBindingVerification, SelfIdentityBindingView, SelfIdentityManager,
    SelfIdentityState, SelfIdentityStateStore,
};

fn memory_store() -> Arc<dyn SelfIdentityStateStore> {
    Arc::new(MemorySelfIdentityStateStore::new())
}

async fn new_manager(namespace: KeyNamespace) -> SelfIdentityManager {
    let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
    SelfIdentityManager::open(vault, namespace, None, memory_store())
        .await
        .expect("open")
}

#[tokio::test]
async fn create_and_load_stable_identity() {
    let manager = new_manager(KeyNamespace::ClientDid).await;
    let identity = manager
        .create("client-host", Some("client"))
        .await
        .expect("create");
    assert_eq!(identity.self_id, "client-host");
    assert_ne!(identity.self_id, identity.active_did);
    assert_eq!(identity.label.as_deref(), Some("client"));
    assert_eq!(identity.state, SelfIdentityState::Active);
    assert!(identity.active_did.starts_with("did:key:"));

    let loaded = manager
        .load(&identity.self_id)
        .await
        .expect("load")
        .expect("exists");
    assert_eq!(loaded, identity);
    assert_eq!(
        manager.active_did(&identity.self_id).await.expect("active"),
        Some(identity.active_did.clone())
    );
    assert_eq!(manager.list().await.expect("list").len(), 1);
}

#[tokio::test]
async fn rotate_history_and_revoke() {
    let manager = new_manager(KeyNamespace::ServiceDid).await;
    let first = manager.create("service-a", None).await.expect("create");
    let second = manager.rotate(&first.self_id).await.expect("rotate");
    assert_eq!(second.self_id, first.self_id);
    assert_ne!(second.active_did, first.active_did);
    assert_eq!(second.state, SelfIdentityState::Active);
    assert_eq!(
        manager
            .history(&first.self_id)
            .await
            .expect("history")
            .len(),
        1
    );
    assert_eq!(
        manager
            .load(&first.self_id)
            .await
            .expect("load")
            .expect("exists")
            .active_did,
        second.active_did
    );
    assert_eq!(
        manager
            .load(&second.self_id)
            .await
            .expect("load")
            .expect("exists")
            .active_did,
        second.active_did
    );

    manager
        .revoke(&second.self_id, &second.active_did)
        .await
        .expect("revoke");
    assert_eq!(
        manager.active_did(&second.self_id).await.expect("active"),
        None
    );
    assert!(matches!(
        manager.rotate(&second.self_id).await,
        Err(DidSdkError::SelfIdentityRevoked(_))
    ));
}

#[tokio::test]
async fn backup_restore_preserves_history() {
    let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
    let manager =
        SelfIdentityManager::open(vault.clone(), KeyNamespace::IssuerDid, None, memory_store())
            .await
            .expect("open");
    let first = manager.create("issuer-a", None).await.expect("create");
    let second = manager.rotate(&first.self_id).await.expect("rotate");
    let backup = manager.backup().await.expect("backup");

    let restored = SelfIdentityManager::open(vault, KeyNamespace::IssuerDid, None, memory_store())
        .await
        .expect("open restored");
    restored.restore(&backup).await.expect("restore");
    assert_eq!(
        restored
            .load(&second.self_id)
            .await
            .expect("load")
            .expect("exists")
            .active_did,
        second.active_did
    );
    let history = restored.history(&second.self_id).await.expect("history");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].active_did, first.active_did);
    assert_eq!(history[0].state, SelfIdentityState::Inactive);
}

#[tokio::test]
async fn ensure_and_rekey_preserve_stable_identity() {
    let manager = new_manager(KeyNamespace::ClientDid).await;
    let first = manager.ensure("client-a", None).await.expect("ensure");
    let same = manager
        .ensure("client-a", None)
        .await
        .expect("ensure again");
    assert_eq!(first, same);

    let rekeyed = manager.rekey("client-a", None).await.expect("rekey");
    assert_eq!(rekeyed.self_id, "client-a");
    assert_ne!(rekeyed.active_did, first.active_did);
    let history = manager.history("client-a").await.expect("history");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].active_did, first.active_did);
    assert_eq!(history[0].state, SelfIdentityState::Inactive);

    manager
        .revoke("client-a", &rekeyed.active_did)
        .await
        .expect("revoke current");
    assert!(matches!(
        manager.ensure("client-a", None).await,
        Err(DidSdkError::SelfIdentityRevoked(_))
    ));
    let recovered = manager
        .rekey("client-a", None)
        .await
        .expect("rekey revoked");
    assert_eq!(recovered.self_id, "client-a");
    assert_eq!(recovered.state, SelfIdentityState::Active);
    assert_ne!(recovered.active_did, rekeyed.active_did);

    assert!(manager.create("client-a", None).await.is_err());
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
    let manager = new_manager(KeyNamespace::ServiceDid).await;
    assert!(matches!(
        manager.bindings("x").await,
        Err(DidSdkError::SelfIdentityBindingUnavailable)
    ));

    let provider: Arc<dyn SelfIdentityBindingProvider> = Arc::new(TestProvider);
    let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
    let manager = SelfIdentityManager::open(
        vault,
        KeyNamespace::ServiceDid,
        Some(provider),
        memory_store(),
    )
    .await
    .expect("open with provider");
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

// Keep the unused import warning-free when this file is compiled alone.
#[allow(dead_code)]
fn _identity_type_check(identity: SelfIdentity) -> SelfIdentity {
    identity
}
