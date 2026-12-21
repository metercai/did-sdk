//! Self-identity persistence, state transitions and restore validation.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::sync::Arc;

use async_trait::async_trait;
use did_sdk::keyvault_core::{
    KeyAlgorithm, KeyId, KeyNamespace, KeyVault, KeyVaultError, MemoryKeystore, PublicKey,
    Signature,
};
use did_sdk::{
    DidSdkError, FileSelfIdentityStateStore, MemorySelfIdentityStateStore, SelfIdentityManager,
    SelfIdentityState, SelfIdentityStateStore,
};

fn memory_store() -> Arc<dyn SelfIdentityStateStore> {
    Arc::new(MemorySelfIdentityStateStore::new())
}

async fn open_manager(
    vault: Arc<dyn KeyVault>,
    namespace: KeyNamespace,
    store: Arc<dyn SelfIdentityStateStore>,
) -> SelfIdentityManager {
    SelfIdentityManager::open(vault, namespace, None, store)
        .await
        .expect("open manager")
}

#[tokio::test]
async fn state_persists_across_restart_with_memory_store() {
    let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
    let store = memory_store();
    let manager = open_manager(vault.clone(), KeyNamespace::ServiceDid, store.clone()).await;
    let first = manager.create("service-a", Some("svc")).await.unwrap();
    let second = manager.rotate(&first.self_id).await.unwrap();
    drop(manager);

    let reopened = open_manager(vault.clone(), KeyNamespace::ServiceDid, store.clone()).await;
    let loaded = reopened.load(&second.self_id).await.unwrap().unwrap();
    assert_eq!(loaded.state, SelfIdentityState::Active);
    assert_eq!(loaded.active_did, second.active_did);
    let history = reopened.history(&second.self_id).await.unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].active_did, first.active_did);
    assert_eq!(history[0].state, SelfIdentityState::Inactive);

    reopened
        .revoke(&second.self_id, &first.active_did)
        .await
        .unwrap();
    drop(reopened);
    let reopened = open_manager(vault, KeyNamespace::ServiceDid, store).await;
    let history = reopened.history(&second.self_id).await.unwrap();
    let revoked = history
        .iter()
        .find(|entry| entry.active_did == first.active_did)
        .expect("history entry");
    assert_eq!(revoked.state, SelfIdentityState::Revoked);
}

#[tokio::test]
async fn state_persists_across_restart_with_file_store() {
    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("self-identity-state.json");
    let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
    let store: Arc<dyn SelfIdentityStateStore> =
        Arc::new(FileSelfIdentityStateStore::new(&state_path));

    let manager = open_manager(vault.clone(), KeyNamespace::IssuerDid, store).await;
    let first = manager.create("issuer-a", None).await.unwrap();
    let second = manager.rotate(&first.self_id).await.unwrap();
    assert!(state_path.exists(), "file state store must be written");
    drop(manager);

    let reopened = open_manager(
        vault,
        KeyNamespace::IssuerDid,
        Arc::new(FileSelfIdentityStateStore::new(&state_path)),
    )
    .await;
    let loaded = reopened.load(&second.self_id).await.unwrap().unwrap();
    assert_eq!(loaded.state, SelfIdentityState::Active);
    assert_eq!(loaded.active_did, second.active_did);
    let history = reopened.history(&second.self_id).await.unwrap();
    assert!(
        history
            .iter()
            .any(|entry| entry.active_did == first.active_did
                && entry.state == SelfIdentityState::Inactive)
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn file_state_store_lock_wait_is_offloaded_from_async_worker() {
    use std::os::unix::fs::OpenOptionsExt;
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("self-identity-state.json");
    let store = FileSelfIdentityStateStore::new(&state_path);
    store.save(0, br#"{"revision":1}"#).await.unwrap();

    let lock_path = dir.path().join("self-identity-state.json.lock");
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
        .unwrap();
    rustix::fs::flock(&lock_file, rustix::fs::FlockOperation::LockExclusive).unwrap();

    let ticker_sample = Arc::new(std::sync::Mutex::new(None::<Instant>));
    let ticker_task = Arc::clone(&ticker_sample);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1)).await;
        *ticker_task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Instant::now());
    });
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(150));
        rustix::fs::flock(&lock_file, rustix::fs::FlockOperation::Unlock).unwrap();
        drop(lock_file);
    });

    store.save(1, br#"{"revision":2}"#).await.unwrap();
    let completed_at = Instant::now();
    releaser.join().unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;
    let ticker_at = ticker_sample
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .expect("ticker task must run");
    assert!(
        ticker_at < completed_at,
        "FileSelfIdentityStateStore::save blocked the async worker while waiting for the OS lock"
    );
}

#[tokio::test]
async fn activate_and_revoke_state_invariants() {
    let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
    let manager = open_manager(vault, KeyNamespace::ClientDid, memory_store()).await;
    let first = manager.create("client-a", None).await.unwrap();
    let second = manager.rotate(&first.self_id).await.unwrap();

    let history = manager.history(&second.self_id).await.unwrap();
    assert!(
        history
            .iter()
            .any(|entry| entry.active_did == first.active_did
                && entry.state == SelfIdentityState::Inactive)
    );
    assert!(
        history
            .iter()
            .all(|entry| entry.active_did != second.active_did)
    );

    let activated = manager
        .activate(&second.self_id, &first.active_did)
        .await
        .unwrap();
    assert_eq!(activated.active_did, first.active_did);
    assert_eq!(activated.state, SelfIdentityState::Active);
    assert_eq!(
        manager
            .load(&first.self_id)
            .await
            .unwrap()
            .unwrap()
            .active_did,
        first.active_did
    );

    // Activating a history DID removes it from history; the current DID is never
    // present in history.
    let history = manager.history(&first.self_id).await.unwrap();
    assert!(
        history
            .iter()
            .all(|entry| entry.active_did != first.active_did)
    );
    assert!(
        history
            .iter()
            .any(|entry| entry.active_did == second.active_did
                && entry.state == SelfIdentityState::Inactive)
    );

    // Revoking a history DID resolves through the stable self_id.
    manager
        .revoke(&first.self_id, &second.active_did)
        .await
        .unwrap();
    let history = manager.history(&first.self_id).await.unwrap();
    assert!(
        history
            .iter()
            .any(|entry| entry.active_did == second.active_did
                && entry.state == SelfIdentityState::Revoked)
    );
    assert!(matches!(
        manager.activate(&first.self_id, &second.active_did).await,
        Err(DidSdkError::SelfIdentityRevoked(_))
    ));

    // Revoking the current DID uses the same stable self_id.
    manager
        .revoke(&first.self_id, &first.active_did)
        .await
        .unwrap();
    assert_eq!(manager.active_did(&first.self_id).await.unwrap(), None);
    assert_eq!(manager.active_did(&second.self_id).await.unwrap(), None);
    assert!(matches!(
        manager.rotate(&first.self_id).await,
        Err(DidSdkError::SelfIdentityRevoked(_))
    ));
}

struct WrongKeyVault;

#[async_trait]
impl KeyVault for WrongKeyVault {
    async fn generate(
        &self,
        _namespace: KeyNamespace,
        _algorithm: KeyAlgorithm,
    ) -> Result<KeyId, KeyVaultError> {
        Err(KeyVaultError::Unsupported)
    }

    async fn load(&self, _key_id: &KeyId) -> Result<(), KeyVaultError> {
        Err(KeyVaultError::Unsupported)
    }

    async fn sign(&self, _key_id: &KeyId, _payload: &[u8]) -> Result<Signature, KeyVaultError> {
        Err(KeyVaultError::Unsupported)
    }

    async fn public_key(&self, _key_id: &KeyId) -> Result<PublicKey, KeyVaultError> {
        Ok(PublicKey::Ed25519([0x11; 32]))
    }

    async fn list_keys(
        &self,
        _namespace: Option<KeyNamespace>,
    ) -> Result<Vec<KeyId>, KeyVaultError> {
        Ok(Vec::new())
    }

    async fn delete(&self, _key_id: &KeyId) -> Result<(), KeyVaultError> {
        Err(KeyVaultError::Unsupported)
    }

    async fn sign_checked(
        &self,
        _key_id: &KeyId,
        _payload: &[u8],
        _expected_namespace: KeyNamespace,
        _expected_algorithm: KeyAlgorithm,
    ) -> Result<Signature, KeyVaultError> {
        Err(KeyVaultError::Unsupported)
    }
}

#[tokio::test]
async fn restore_rejects_missing_wrong_or_wrong_namespace_key() {
    let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
    let manager = open_manager(vault.clone(), KeyNamespace::ClientDid, memory_store()).await;
    let identity = manager.create("client-a", None).await.unwrap();
    let backup = manager.backup().await.unwrap();

    // Missing key: a manager backed by a different, empty vault.
    let empty_vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
    let missing = open_manager(empty_vault, KeyNamespace::ClientDid, memory_store()).await;
    assert!(matches!(
        missing.restore(&backup).await,
        Err(DidSdkError::SelfIdentityBindingInvalid)
    ));
    assert!(missing.list().await.unwrap().is_empty());

    // Wrong key for the same KeyId: restore must reject the backup and leave the
    // manager's existing state untouched.
    let wrong_key_vault: Arc<dyn KeyVault> = Arc::new(WrongKeyVault);
    let wrong = open_manager(wrong_key_vault, KeyNamespace::ClientDid, memory_store()).await;
    assert!(matches!(
        wrong.restore(&backup).await,
        Err(DidSdkError::SelfIdentityBindingInvalid)
    ));

    // Wrong namespace for the backup's identities.
    let namespace_mismatch =
        open_manager(vault.clone(), KeyNamespace::ServiceDid, memory_store()).await;
    let existing = namespace_mismatch.create("service-a", None).await.unwrap();
    assert!(matches!(
        namespace_mismatch.restore(&backup).await,
        Err(DidSdkError::SelfIdentityBindingInvalid)
    ));
    let listed = namespace_mismatch.list().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].self_id, existing.self_id);
    assert!(listed.iter().all(|entry| entry.self_id != identity.self_id));
}
