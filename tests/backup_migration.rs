//! Current store snapshot and KeyVault backup extension tests.

#![allow(
    clippy::expect_used,
    clippy::field_reassign_with_default,
    clippy::unwrap_used
)]

use std::sync::Arc;

use did_sdk::backup::{BackupError, BackupKeyVault, BackupKeyVaultEntry, BackupStoreSnapshot};
use did_sdk::keyvault_core::sd::base64url_encode;
use did_sdk::keyvault_core::{KeyNamespace, KeyVault, KeyVaultError, MemoryKeystore, PublicKey};
use did_sdk::{
    AutoConfirmHandler, DidSdkConfig, PERSON_BACKUP_STORE_SNAPSHOT_PROFILE,
    build_did_sdk_with_vault,
};
use secrecy::SecretString;
use serde_json::json;

fn empty_snapshot() -> BackupStoreSnapshot {
    BackupStoreSnapshot {
        profile: PERSON_BACKUP_STORE_SNAPSHOT_PROFILE.into(),
        keyvault: Vec::new(),
        credentials: Vec::new(),
        documents: Vec::new(),
        did_documents: Vec::new(),
        local_dids: Vec::new(),
        did_records: Vec::new(),
        active_identity: None,
    }
}

fn test_config(dir: &std::path::Path) -> DidSdkConfig {
    let mut config = DidSdkConfig::default();
    config.store_root = dir.join("store");
    config.key_vault_scheme = "memory-keystore".into();
    config.resolved_password = Some(SecretString::from("test".to_string()));
    config
}

#[test]
fn snapshot_profile_is_unversioned_and_rejects_the_old_profile() {
    let snapshot = empty_snapshot();
    assert_eq!(snapshot.profile, "aimail.person-backup.store-snapshot");
    snapshot.validate().unwrap();

    let mut old_profile = snapshot;
    old_profile.profile = "did-ddk.person-backup-store-snapshot/v1".into();
    assert!(matches!(
        old_profile.validate(),
        Err(BackupError::Snapshot(_))
    ));
}

#[test]
fn non_exportable_key_metadata_is_preserved_and_never_fabricated() {
    let public = PublicKey::Ed25519([0x77; 32]);
    let entry = BackupKeyVaultEntry::non_exportable_key(
        did_sdk::keyvault_core::KeyId::new(KeyNamespace::ClientDid, "android-keystore-alias"),
        public,
        "android-keystore key is non-exportable",
    )
    .unwrap();
    assert!(!entry.exportable);
    assert!(entry.secret.is_none());
    assert!(entry.non_exportable_reason.is_some());
    let mut snapshot = empty_snapshot();
    snapshot.keyvault.push(entry.clone());
    snapshot.validate().unwrap();
    let roundtrip: BackupStoreSnapshot =
        serde_json::from_slice(&serde_json::to_vec(&snapshot).unwrap()).unwrap();
    assert_eq!(roundtrip, snapshot);

    let mut forged = entry.clone();
    forged.exportable = true;
    assert!(forged.validate().is_err());
    let mut forged_secret = entry;
    forged_secret.secret = Some(base64url_encode(&[0x77; 32]));
    assert!(forged_secret.validate().is_err());

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let vault = MemoryKeystore::new();
        assert!(matches!(
            vault.import_backup_entry(&roundtrip.keyvault[0]).await,
            Err(KeyVaultError::Unsupported)
        ));
    });
}

#[tokio::test]
async fn snapshot_export_roundtrip_reimport_is_read_only() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(MemoryKeystore::new());
    let sdk = build_did_sdk_with_vault(&test_config(dir.path()), vault.clone()).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    let did = sdk.generate_did_key().await.unwrap();
    let vc = sdk
        .issue_self_asserted_vc(json!({"name": "Alice", "profile": "credential.test/v1"}))
        .await
        .unwrap();
    let vc_key = sdk.store_vc(vc.clone()).await.unwrap();

    let dids_before = sdk.list_local_dids();
    let vcs_before = sdk.list_vcs().await.unwrap();
    let keys_before = vault.list_keys(None).await.unwrap();

    let snapshot = sdk.export_backup_snapshot(vault.as_ref()).await.unwrap();
    snapshot.validate().unwrap();
    assert_eq!(snapshot.profile, PERSON_BACKUP_STORE_SNAPSHOT_PROFILE);
    assert_eq!(snapshot.profile, "aimail.person-backup.store-snapshot");
    assert_eq!(snapshot.credentials.len(), 1);
    assert_eq!(snapshot.credentials[0].key, vc_key);
    assert_eq!(snapshot.credentials[0].credential.vc, vc);
    assert!(snapshot.local_dids.iter().any(|local| local.did == did));
    assert!(snapshot.active_identity.is_some());
    assert!(snapshot.keyvault.iter().any(|entry| {
        entry.namespace == KeyNamespace::ClientDid && entry.exportable && entry.secret.is_some()
    }));

    let snapshot_json = serde_json::to_vec(&snapshot).unwrap();
    let decoded_snapshot: BackupStoreSnapshot = serde_json::from_slice(&snapshot_json).unwrap();
    assert_eq!(decoded_snapshot, snapshot);
    decoded_snapshot.validate().unwrap();

    let restored_vault = MemoryKeystore::new();
    for entry in &snapshot.keyvault {
        restored_vault.import_backup_entry(entry).await.unwrap();
    }
    let mut original_entries = snapshot.keyvault.clone();
    original_entries.sort_by(|left, right| left.key_id.cmp(&right.key_id));
    let mut restored_entries = restored_vault.export_backup_entries().await.unwrap();
    restored_entries.sort_by(|left, right| left.key_id.cmp(&right.key_id));
    assert_eq!(restored_entries, original_entries);

    assert_eq!(sdk.list_local_dids(), dids_before);
    assert_eq!(sdk.list_vcs().await.unwrap(), vcs_before);
    assert_eq!(vault.list_keys(None).await.unwrap(), keys_before);
}
