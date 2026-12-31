//! Current store snapshot, KeyVault backup extension and Host migration grant tests.

#![allow(
    clippy::expect_used,
    clippy::field_reassign_with_default,
    clippy::unwrap_used
)]

use std::sync::Arc;

use did_sdk::backup::{BackupError, BackupKeyVault, BackupKeyVaultEntry, BackupStoreSnapshot};
use did_sdk::host::host_id_from_key_seed;
use did_sdk::keyvault_core::crypto::ed25519::sign_with_seed;
use did_sdk::keyvault_core::sd::base64url_encode;
use did_sdk::keyvault_core::{KeyNamespace, KeyVault, KeyVaultError, MemoryKeystore, PublicKey};
use did_sdk::{
    AutoConfirmHandler, DidSdkConfig, MigrationGrantAction, MigrationGrantError,
    MigrationGrantSignerRole, MigrationNewHost, MigrationOldHost,
    PERSON_BACKUP_STORE_SNAPSHOT_PROFILE, PERSON_HOST_MIGRATION_GRANT_SIGNING_DOMAIN,
    PersonHostMigrationGrant, PersonId, build_did_sdk_with_vault,
};
use secrecy::SecretString;
use serde_json::json;

fn binding_hash(byte: u8) -> String {
    format!("blake2b:{}", format!("{byte:02x}").repeat(32))
}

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

#[test]
fn migration_grant_signatures_scope_expiry_and_new_host_binding() {
    let old_host_seed = [0x21; 32];
    let new_host_seed = [0x22; 32];
    let old_authority_seed = [0x11; 32];
    let new_authority_seed = [0x12; 32];
    let recovery_seed = [0x13; 32];
    let old_authority = host_id_from_key_seed(&old_authority_seed);
    let new_authority = host_id_from_key_seed(&new_authority_seed);
    let recovery_authority = host_id_from_key_seed(&recovery_seed);
    let old_host_id = host_id_from_key_seed(&old_host_seed);
    let new_host_id = host_id_from_key_seed(&new_host_seed);

    let old_host = MigrationOldHost {
        host_id: old_host_id.clone(),
        host_key_binding_hash: binding_hash(0x11),
        person_authority: old_authority.clone(),
        credential_anchor_refs: vec!["anchor:old-person-credential".into()],
    };
    let new_host = MigrationNewHost {
        host_id: new_host_id.clone(),
        host_key_binding_hash: binding_hash(0x22),
        person_authority: new_authority.clone(),
        host_identity_anchor_id: "anchor:new-host-hia".into(),
    };
    let person_id = PersonId::parse("person:0123456789abcdef0123456789abcdef").unwrap();
    let mut grant = PersonHostMigrationGrant::new(
        "migration-1",
        person_id.clone(),
        old_host.clone(),
        new_host.clone(),
        "challenge-one-time",
        100,
        200,
        MigrationGrantAction::all(),
    )
    .unwrap();
    let signing_input = grant.signing_input().unwrap();
    assert!(
        signing_input
            .starts_with(format!("{PERSON_HOST_MIGRATION_GRANT_SIGNING_DOMAIN}\n").as_bytes())
    );
    assert!(String::from_utf8_lossy(&signing_input).contains("\"migration_id\":\"migration-1\""));
    assert!(String::from_utf8_lossy(&signing_input).contains("\"host_identity_anchor_id\""));
    assert!(!String::from_utf8_lossy(&signing_input).contains("signatures"));

    grant
        .set_signature(
            MigrationGrantSignerRole::OldPersonAuthority,
            &sign_with_seed(&old_authority_seed, &signing_input),
        )
        .unwrap();
    assert!(matches!(
        grant.verify_authorized(None),
        Err(MigrationGrantError::MissingSignature(_))
    ));
    grant
        .set_signature(
            MigrationGrantSignerRole::NewHostKey,
            &sign_with_seed(&new_host_seed, &signing_input),
        )
        .unwrap();
    grant.verify_authorized(None).unwrap();
    grant.verify_active(150, None).unwrap();
    assert!(matches!(
        grant.verify_active(99, None),
        Err(MigrationGrantError::NotYetValid { .. })
    ));
    assert!(matches!(
        grant.verify_active(200, None),
        Err(MigrationGrantError::Expired { .. })
    ));

    let mut old_host_signed = grant.clone();
    old_host_signed
        .set_signature(
            MigrationGrantSignerRole::OldHostKey,
            &sign_with_seed(&old_host_seed, &signing_input),
        )
        .unwrap();
    old_host_signed.verify_authorized(None).unwrap();
    let mut wrong_old_host = grant.clone();
    wrong_old_host
        .set_signature(
            MigrationGrantSignerRole::OldHostKey,
            &sign_with_seed(&old_authority_seed, &signing_input),
        )
        .unwrap();
    assert!(wrong_old_host.verify_authorized(None).is_err());

    let mut tampered = grant.clone();
    tampered.challenge = "a-different-challenge".into();
    assert!(matches!(
        tampered.verify_authorized(None),
        Err(MigrationGrantError::InvalidSignature(_))
    ));

    let mut recovery_grant = grant.clone();
    recovery_grant.signatures.old_person_authority = None;
    recovery_grant
        .set_signature(
            MigrationGrantSignerRole::RecoveryAuthority,
            &sign_with_seed(&recovery_seed, &signing_input),
        )
        .unwrap();
    assert!(matches!(
        recovery_grant.verify_authorized(None),
        Err(MigrationGrantError::RecoveryAuthorityMissing)
    ));
    recovery_grant
        .verify_authorized(Some(&recovery_authority))
        .unwrap();
    assert!(
        recovery_grant
            .verify_authorized(Some(&old_authority))
            .is_err()
    );

    let first_digest = grant.new_host_binding_digest().unwrap();
    assert_eq!(first_digest, grant.new_host_binding_digest().unwrap());
    assert!(grant.binds_new_host(&new_host));
    let mut other_new_host = new_host.clone();
    other_new_host.host_identity_anchor_id = "anchor:other-host-hia".into();
    let other_grant = PersonHostMigrationGrant::new(
        "migration-1",
        person_id,
        old_host,
        other_new_host,
        "challenge-one-time",
        100,
        200,
        MigrationGrantAction::all(),
    )
    .unwrap();
    assert_ne!(first_digest, other_grant.new_host_binding_digest().unwrap());

    let mut same_host = new_host.clone();
    same_host.host_id = old_host_id.clone();
    assert!(
        PersonHostMigrationGrant::new(
            "migration-same-host",
            PersonId::parse("person:abc").unwrap(),
            MigrationOldHost {
                host_id: old_host_id.clone(),
                host_key_binding_hash: binding_hash(0x11),
                person_authority: old_authority.clone(),
                credential_anchor_refs: Vec::new(),
            },
            same_host,
            "challenge",
            100,
            200,
            MigrationGrantAction::all(),
        )
        .is_err()
    );
    let mut same_authority = new_host;
    same_authority.host_id = new_host_id;
    same_authority.person_authority = old_authority.clone();
    assert!(
        PersonHostMigrationGrant::new(
            "migration-same-authority",
            PersonId::parse("person:abc").unwrap(),
            MigrationOldHost {
                host_id: old_host_id,
                host_key_binding_hash: binding_hash(0x11),
                person_authority: old_authority,
                credential_anchor_refs: Vec::new(),
            },
            same_authority,
            "challenge",
            100,
            200,
            MigrationGrantAction::all(),
        )
        .is_err()
    );
}
