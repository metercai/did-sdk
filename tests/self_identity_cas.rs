//! Self Identity CAS, refresh, restore and key-cleanup regressions.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use did_sdk::keyvault_core::{
    KeyAlgorithm, KeyId, KeyNamespace, KeyVault, KeyVaultError, MemoryKeystore, PublicKey,
    Signature,
};
use did_sdk::{
    DidSdkError, FileSelfIdentityStateStore, MemorySelfIdentityStateStore, SelfIdentityManager,
    SelfIdentityState, SelfIdentityStateStore,
};
use serde_json::{Value, json};

fn memory_store() -> Arc<dyn SelfIdentityStateStore> {
    Arc::new(MemorySelfIdentityStateStore::new())
}

async fn try_open(
    vault: Arc<dyn KeyVault>,
    store: Arc<dyn SelfIdentityStateStore>,
) -> Result<SelfIdentityManager, DidSdkError> {
    SelfIdentityManager::open(vault, KeyNamespace::ClientDid, None, store).await
}

async fn open_manager(
    vault: Arc<dyn KeyVault>,
    store: Arc<dyn SelfIdentityStateStore>,
) -> SelfIdentityManager {
    try_open(vault, store).await.expect("open manager")
}

async fn assert_store_revision_cas(store: Arc<dyn SelfIdentityStateStore>) {
    store.save(0, br#"{"revision":1}"#).await.unwrap();
    assert!(matches!(
        store.save(0, br#"{"revision":1}"#).await,
        Err(DidSdkError::SelfIdentityStateConflict)
    ));
    assert!(matches!(
        store.save(1, br#"{"revision":1}"#).await,
        Err(DidSdkError::InvalidArgument(_))
    ));
    store.save(1, br#"{"revision":2}"#).await.unwrap();
    assert!(matches!(
        store.save(1, br#"{"revision":2}"#).await,
        Err(DidSdkError::SelfIdentityStateConflict)
    ));
}

#[tokio::test]
async fn state_stores_enforce_revision_cas() {
    assert_store_revision_cas(Arc::new(MemorySelfIdentityStateStore::new())).await;

    let dir = tempfile::tempdir().unwrap();
    assert_store_revision_cas(Arc::new(FileSelfIdentityStateStore::new(
        dir.path().join("state.json"),
    )))
    .await;
}

#[tokio::test]
async fn memory_store_reloads_committed_state_before_mutations() {
    let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
    let store: Arc<dyn SelfIdentityStateStore> = Arc::new(MemorySelfIdentityStateStore::new());
    let manager_a = open_manager(vault.clone(), store.clone()).await;
    let manager_b = open_manager(vault.clone(), store.clone()).await;

    let a_identity = manager_a.generate(None).await.unwrap();
    // A sequential stale manager reloads the committed revision and must not lose
    // the first manager's identity.
    let b_identity = manager_b.generate(None).await.unwrap();
    assert_ne!(a_identity.self_id, b_identity.self_id);
    assert_eq!(
        vault
            .list_keys(Some(KeyNamespace::ClientDid))
            .await
            .unwrap()
            .len(),
        2
    );

    manager_a
        .revoke(&a_identity.self_id, &a_identity.active_did)
        .await
        .unwrap();
    let error = manager_b.rotate(&a_identity.self_id).await.unwrap_err();
    assert!(
        matches!(error, DidSdkError::SelfIdentityRevoked(_)),
        "a manager must observe a revoked lineage before rotating it, got {error:?}"
    );
    assert_eq!(
        vault
            .list_keys(Some(KeyNamespace::ClientDid))
            .await
            .unwrap()
            .len(),
        2
    );

    let reopened = open_manager(vault, store).await;
    assert_eq!(reopened.list().await.unwrap().len(), 2);
    assert_eq!(
        reopened
            .load(&a_identity.self_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        SelfIdentityState::Revoked
    );
    assert_eq!(
        reopened
            .load(&b_identity.self_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        SelfIdentityState::Active
    );
}

#[tokio::test]
async fn file_store_reloads_committed_state_before_mutations() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("self-identity-state.json");
    let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
    let store_a: Arc<dyn SelfIdentityStateStore> = Arc::new(FileSelfIdentityStateStore::new(&path));
    let store_b: Arc<dyn SelfIdentityStateStore> = Arc::new(FileSelfIdentityStateStore::new(&path));
    let manager_a = open_manager(vault.clone(), store_a).await;
    let manager_b = open_manager(vault.clone(), store_b).await;

    let a_identity = manager_a.generate(None).await.unwrap();
    let b_identity = manager_b.generate(None).await.unwrap();
    assert_ne!(a_identity.self_id, b_identity.self_id);
    assert_eq!(
        vault
            .list_keys(Some(KeyNamespace::ClientDid))
            .await
            .unwrap()
            .len(),
        2
    );
    assert!(path.exists());

    manager_a
        .revoke(&a_identity.self_id, &a_identity.active_did)
        .await
        .unwrap();
    let error = manager_b.rotate(&a_identity.self_id).await.unwrap_err();
    assert!(
        matches!(error, DidSdkError::SelfIdentityRevoked(_)),
        "a file-backed manager must observe a revoked lineage before rotating it, got {error:?}"
    );

    let reopened = open_manager(vault, Arc::new(FileSelfIdentityStateStore::new(&path))).await;
    assert_eq!(reopened.list().await.unwrap().len(), 2);
    assert_eq!(
        reopened
            .load(&a_identity.self_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        SelfIdentityState::Revoked
    );
    assert_eq!(
        reopened
            .load(&b_identity.self_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        SelfIdentityState::Active
    );
}

struct FailOnDemandStore {
    inner: MemorySelfIdentityStateStore,
    fail: AtomicBool,
}

impl FailOnDemandStore {
    fn new() -> Self {
        Self {
            inner: MemorySelfIdentityStateStore::new(),
            fail: AtomicBool::new(false),
        }
    }

    fn set_fail(&self, value: bool) {
        self.fail.store(value, Ordering::SeqCst);
    }
}

#[async_trait]
impl SelfIdentityStateStore for FailOnDemandStore {
    async fn load(&self) -> Result<Option<Vec<u8>>, DidSdkError> {
        self.inner.load().await
    }

    async fn save(&self, expected_revision: u64, state: &[u8]) -> Result<(), DidSdkError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(DidSdkError::SelfIdentityStateConflict);
        }
        self.inner.save(expected_revision, state).await
    }
}

#[tokio::test]
async fn generate_and_rotate_clean_up_keys_when_the_store_save_conflicts() {
    let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
    let store = Arc::new(FailOnDemandStore::new());
    let manager = open_manager(vault.clone(), store.clone()).await;

    store.set_fail(true);
    let error = manager.generate(None).await.unwrap_err();
    assert!(matches!(error, DidSdkError::SelfIdentityStateConflict));
    assert!(
        vault
            .list_keys(Some(KeyNamespace::ClientDid))
            .await
            .unwrap()
            .is_empty(),
        "a failed generate must not leave an orphan key"
    );

    store.set_fail(false);
    let first = manager.generate(None).await.unwrap();
    assert_eq!(
        vault
            .list_keys(Some(KeyNamespace::ClientDid))
            .await
            .unwrap()
            .len(),
        1
    );

    store.set_fail(true);
    let error = manager.rotate(&first.self_id).await.unwrap_err();
    assert!(matches!(error, DidSdkError::SelfIdentityStateConflict));
    let keys = vault
        .list_keys(Some(KeyNamespace::ClientDid))
        .await
        .unwrap();
    assert_eq!(
        keys.len(),
        1,
        "a failed rotate must not leave an orphan key"
    );
    let loaded = manager.load(&first.self_id).await.unwrap().unwrap();
    assert_eq!(loaded.state, SelfIdentityState::Active);
    assert_eq!(loaded.active_did, first.active_did);
}

#[tokio::test]
async fn restore_rejects_an_old_backup_that_would_revive_a_revoked_identity() {
    let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
    let manager = open_manager(vault, memory_store()).await;
    let identity = manager.generate(None).await.unwrap();
    let backup = manager.backup().await.unwrap();

    manager
        .revoke(&identity.self_id, &identity.active_did)
        .await
        .unwrap();
    assert_eq!(
        manager
            .load(&identity.self_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        SelfIdentityState::Revoked
    );

    let error = manager.restore(&backup).await.unwrap_err();
    assert!(
        matches!(error, DidSdkError::InvalidArgument(_)),
        "restoring a pre-revoke backup must be rejected, got {error:?}"
    );
    assert_eq!(
        manager
            .load(&identity.self_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        SelfIdentityState::Revoked,
        "a rejected restore must leave current state untouched"
    );
}

async fn seeded_store(
    identities: Value,
    history: Value,
    lineages: Value,
) -> Arc<dyn SelfIdentityStateStore> {
    let state = json!({
        "identities": identities,
        "history": history,
        "lineages": lineages,
        "revision": 1u64,
    });
    let bytes = serde_json::to_vec(&state).unwrap();
    let store: Arc<dyn SelfIdentityStateStore> = Arc::new(MemorySelfIdentityStateStore::new());
    store.save(0, &bytes).await.unwrap();
    store
}

#[tokio::test]
async fn open_rejects_orphan_history_lineages_and_lineage_cycles() {
    let orphan = json!({
        "self_id": "did:key:zOrphan",
        "active_did": "did:key:zOrphan",
        "key_id": "client-did/orphan",
        "label": null,
        "state": "inactive",
        "created_at": 1,
        "updated_at": 1,
    });
    let orphan_store = seeded_store(
        json!({}),
        json!({"orphan-lineage": [orphan]}),
        json!({"did:key:zOrphan": "orphan-lineage"}),
    )
    .await;
    let error = match try_open(Arc::new(MemoryKeystore::new()), orphan_store).await {
        Ok(_) => panic!("orphan history lineage must be rejected"),
        Err(error) => error,
    };
    assert!(
        matches!(error, DidSdkError::InvalidArgument(_)),
        "orphan history lineage must be rejected, got {error:?}"
    );

    let cyclic = json!({
        "self_id": "did:key:zA",
        "active_did": "did:key:zA",
        "key_id": "client-did/a",
        "label": null,
        "state": "active",
        "created_at": 1,
        "updated_at": 1,
    });
    let cycle_store = seeded_store(
        json!({"did:key:zA": cyclic}),
        json!({}),
        json!({"did:key:zA": "did:key:zB", "did:key:zB": "did:key:zA"}),
    )
    .await;
    let error = match try_open(Arc::new(MemoryKeystore::new()), cycle_store).await {
        Ok(_) => panic!("lineage cycle must be rejected"),
        Err(error) => error,
    };
    assert!(
        matches!(error, DidSdkError::InvalidArgument(_)),
        "lineage cycle must be rejected, got {error:?}"
    );

    let unreachable_active = json!({
        "self_id": "did:key:zA",
        "active_did": "did:key:zA",
        "key_id": "client-did/a",
        "label": null,
        "state": "active",
        "created_at": 1,
        "updated_at": 1,
    });
    let unreachable_store = seeded_store(
        json!({"did:key:zA": unreachable_active}),
        json!({}),
        json!({
            "did:key:zA": "did:key:zA",
            "did:key:zUnreachable": "did:key:zUnreachable",
        }),
    )
    .await;
    let error = match try_open(Arc::new(MemoryKeystore::new()), unreachable_store).await {
        Ok(_) => panic!("unreachable lineage mapping must be rejected"),
        Err(error) => error,
    };
    assert!(
        matches!(error, DidSdkError::InvalidArgument(_)),
        "unreachable lineage mapping must be rejected, got {error:?}"
    );

    let duplicate_a = json!({
        "self_id": "did:key:zA",
        "active_did": "did:key:zA",
        "key_id": "client-did/a",
        "label": null,
        "state": "active",
        "created_at": 1,
        "updated_at": 1,
    });
    let duplicate_b = json!({
        "self_id": "did:key:zB",
        "active_did": "did:key:zB",
        "key_id": "client-did/b",
        "label": null,
        "state": "active",
        "created_at": 1,
        "updated_at": 1,
    });
    let duplicate_store = seeded_store(
        json!({"did:key:zA": duplicate_a, "did:key:zB": duplicate_b}),
        json!({}),
        json!({"did:key:zA": "did:key:zA", "did:key:zB": "did:key:zA"}),
    )
    .await;
    let error = match try_open(Arc::new(MemoryKeystore::new()), duplicate_store).await {
        Ok(_) => panic!("duplicate current identities in a lineage must be rejected"),
        Err(error) => error,
    };
    assert!(
        matches!(error, DidSdkError::InvalidArgument(_)),
        "duplicate current identities must be rejected, got {error:?}"
    );

    let current_also_history = json!({
        "self_id": "did:key:zA",
        "active_did": "did:key:zA",
        "key_id": "client-did/a",
        "label": null,
        "state": "active",
        "created_at": 1,
        "updated_at": 1,
    });
    let history_current_store = seeded_store(
        json!({"did:key:zA": current_also_history.clone()}),
        json!({"did:key:zA": [json!({
            "self_id": "did:key:zA",
            "active_did": "did:key:zA",
            "key_id": "client-did/a",
            "label": null,
            "state": "inactive",
            "created_at": 1,
            "updated_at": 1,
        })]}),
        json!({"did:key:zA": "did:key:zA"}),
    )
    .await;
    let error = match try_open(Arc::new(MemoryKeystore::new()), history_current_store).await {
        Ok(_) => panic!("history containing a current identity must be rejected"),
        Err(error) => error,
    };
    assert!(
        matches!(error, DidSdkError::InvalidArgument(_)),
        "history containing a current identity must be rejected, got {error:?}"
    );
}

#[tokio::test]
async fn stale_manager_restore_reloads_the_latest_revocation() {
    let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
    let store = memory_store();
    let manager_a = open_manager(vault.clone(), store.clone()).await;
    let manager_b = open_manager(vault, store).await;

    let identity = manager_a.generate(None).await.unwrap();
    let backup = manager_a.backup().await.unwrap();
    manager_a
        .revoke(&identity.self_id, &identity.active_did)
        .await
        .unwrap();

    let error = manager_b.restore(&backup).await.unwrap_err();
    assert!(
        matches!(error, DidSdkError::InvalidArgument(_)),
        "a stale manager restoring an old backup must reload the revocation, got {error:?}"
    );
}

struct FailingPublicKeyVault {
    inner: MemoryKeystore,
}

#[async_trait]
impl KeyVault for FailingPublicKeyVault {
    async fn generate(
        &self,
        namespace: KeyNamespace,
        algorithm: KeyAlgorithm,
    ) -> Result<KeyId, KeyVaultError> {
        self.inner.generate(namespace, algorithm).await
    }

    async fn load(&self, key_id: &KeyId) -> Result<(), KeyVaultError> {
        self.inner.load(key_id).await
    }

    async fn sign(&self, key_id: &KeyId, payload: &[u8]) -> Result<Signature, KeyVaultError> {
        self.inner.sign(key_id, payload).await
    }

    async fn public_key(&self, _key_id: &KeyId) -> Result<PublicKey, KeyVaultError> {
        Err(KeyVaultError::IoError(
            "simulated public key read failure".into(),
        ))
    }

    async fn list_keys(
        &self,
        namespace: Option<KeyNamespace>,
    ) -> Result<Vec<KeyId>, KeyVaultError> {
        self.inner.list_keys(namespace).await
    }

    async fn delete(&self, key_id: &KeyId) -> Result<(), KeyVaultError> {
        self.inner.delete(key_id).await
    }

    async fn sign_checked(
        &self,
        key_id: &KeyId,
        payload: &[u8],
        expected_namespace: KeyNamespace,
        expected_algorithm: KeyAlgorithm,
    ) -> Result<Signature, KeyVaultError> {
        self.inner
            .sign_checked(key_id, payload, expected_namespace, expected_algorithm)
            .await
    }
}

#[tokio::test]
async fn import_existing_keys_propagates_non_unsupported_vault_errors() {
    let inner = MemoryKeystore::new();
    inner
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let vault: Arc<dyn KeyVault> = Arc::new(FailingPublicKeyVault { inner });
    let manager = open_manager(vault, memory_store()).await;

    let error = manager.import_existing_keys().await.unwrap_err();
    assert!(
        matches!(error, DidSdkError::BackendUnavailable(_)),
        "vault read failures must propagate from import, got {error:?}"
    );
    assert!(manager.list().await.unwrap().is_empty());
}

struct AliasVault {
    inner: MemoryKeystore,
    inner_key: KeyId,
    alias: KeyId,
}

#[async_trait]
impl KeyVault for AliasVault {
    async fn generate(
        &self,
        namespace: KeyNamespace,
        algorithm: KeyAlgorithm,
    ) -> Result<KeyId, KeyVaultError> {
        self.inner.generate(namespace, algorithm).await
    }

    async fn load(&self, key_id: &KeyId) -> Result<(), KeyVaultError> {
        self.inner.load(key_id).await
    }

    async fn sign(&self, key_id: &KeyId, payload: &[u8]) -> Result<Signature, KeyVaultError> {
        self.inner.sign(key_id, payload).await
    }

    async fn public_key(&self, key_id: &KeyId) -> Result<PublicKey, KeyVaultError> {
        if key_id == &self.alias {
            self.inner.public_key(&self.inner_key).await
        } else {
            self.inner.public_key(key_id).await
        }
    }

    async fn list_keys(
        &self,
        namespace: Option<KeyNamespace>,
    ) -> Result<Vec<KeyId>, KeyVaultError> {
        let mut keys = self.inner.list_keys(namespace).await?;
        if namespace.is_none_or(|namespace| namespace == KeyNamespace::ClientDid) {
            keys.push(self.alias.clone());
        }
        keys.sort_by(|left, right| left.0.cmp(&right.0));
        Ok(keys)
    }

    async fn delete(&self, key_id: &KeyId) -> Result<(), KeyVaultError> {
        self.inner.delete(key_id).await
    }

    async fn sign_checked(
        &self,
        key_id: &KeyId,
        payload: &[u8],
        expected_namespace: KeyNamespace,
        expected_algorithm: KeyAlgorithm,
    ) -> Result<Signature, KeyVaultError> {
        self.inner
            .sign_checked(key_id, payload, expected_namespace, expected_algorithm)
            .await
    }
}

#[tokio::test]
async fn import_existing_keys_dedupes_two_key_ids_that_derive_the_same_did() {
    let inner = MemoryKeystore::new();
    let inner_key = inner
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let alias = KeyId::new(KeyNamespace::ClientDid, "zz-alias");
    let vault: Arc<dyn KeyVault> = Arc::new(AliasVault {
        inner,
        inner_key: inner_key.clone(),
        alias,
    });
    let manager = open_manager(vault.clone(), memory_store()).await;

    let imported = manager.import_existing_keys().await.unwrap();
    assert_eq!(imported.len(), 1, "one derived DID must yield one identity");
    assert_eq!(imported[0].key_id, inner_key);
    assert_eq!(manager.list().await.unwrap().len(), 1);
    assert!(
        manager.import_existing_keys().await.unwrap().is_empty(),
        "already imported DIDs must not be imported again"
    );
    assert_eq!(
        vault
            .list_keys(Some(KeyNamespace::ClientDid))
            .await
            .unwrap()
            .len(),
        2,
        "the alias key remains in the vault but must not become another identity"
    );
}

#[tokio::test]
async fn rotate_sets_a_new_created_at() {
    let manager = open_manager(Arc::new(MemoryKeystore::new()), memory_store()).await;
    let first = manager.generate(None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let second = manager.rotate(&first.self_id).await.unwrap();

    assert!(
        second.created_at > first.created_at,
        "rotate must timestamp the successor when it is created"
    );
    let history = manager.history(&second.self_id).await.unwrap();
    let previous = history
        .iter()
        .find(|identity| identity.self_id == first.self_id)
        .expect("history entry");
    assert_eq!(previous.created_at, first.created_at);
    assert_eq!(previous.updated_at, second.created_at);
}

#[tokio::test]
async fn refresh_reconciles_a_deleted_vault_key() {
    let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
    let manager = open_manager(vault.clone(), memory_store()).await;
    let identity = manager.generate(None).await.unwrap();

    vault.delete(&identity.key_id).await.unwrap();
    manager.refresh().await.unwrap();

    let loaded = manager.load(&identity.self_id).await.unwrap().unwrap();
    assert_eq!(loaded.state, SelfIdentityState::Revoked);
    assert_eq!(manager.active_did(&identity.self_id).await.unwrap(), None);
}
