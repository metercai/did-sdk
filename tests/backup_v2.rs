//! Track A backup v2 core tests: independent objects, bindings and revision rollback.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use did_sdk::PersonId;
use did_sdk::backup::{
    BackupAccessAuthority, BackupStoreSnapshot, PERSON_BACKUP_STORE_SNAPSHOT_PROFILE,
    RecoveryPassphrase,
};
use did_sdk::backup_v2::{
    BackupCatalog, BackupCatalogRevisionGuard, BackupV2Error, IdentitySnapshot, PrivateDataBlock,
};
use did_sdk::host::host_id_from_key_seed;
use did_sdk::keyvault_core::crypto::ed25519::sign_with_seed;
use serde_json::json;

const BACKUP_SET_ID: &str = "backup-set-v2-smoke";
const CREATED_AT: &str = "2026-12-30T00:00:00Z";
const OWNER_SEED: [u8; 32] = [0x71; 32];
const RECOVERY_SEED: [u8; 32] = [0x72; 32];

fn passphrase() -> RecoveryPassphrase {
    RecoveryPassphrase::new("correct horse battery staple").unwrap()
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

fn sign_catalog(mut catalog: BackupCatalog) -> BackupCatalog {
    let owner_did = host_id_from_key_seed(&OWNER_SEED);
    let input = catalog.owner_signing_input().unwrap();
    let signature = sign_with_seed(&OWNER_SEED, &input);
    catalog.seal(&owner_did, &signature).unwrap();
    catalog
}

#[test]
fn backup_v2_independent_snapshot_private_block_open_and_binding_guards() {
    let passphrase = passphrase();
    let owner_did = host_id_from_key_seed(&OWNER_SEED);
    let recovery_did = host_id_from_key_seed(&RECOVERY_SEED);
    let person_id = PersonId::parse("person:0123456789abcdef0123456789abcdef").unwrap();
    let host_a = host_id_from_key_seed(&[0x51; 32]);
    let host_b = host_id_from_key_seed(&[0x52; 32]);

    let catalog1 = BackupCatalog::build(
        &passphrase,
        BACKUP_SET_ID,
        person_id.clone(),
        owner_did.clone(),
        Some(recovery_did.clone()),
        CREATED_AT,
    )
    .unwrap();
    let access = BackupAccessAuthority::derive(&passphrase, BACKUP_SET_ID).unwrap();
    assert_eq!(
        catalog1.backup_access_authority,
        access.did(),
        "build derives the deterministic backup access authority from passphrase + backup_set_id"
    );
    let catalog1 = sign_catalog(catalog1);
    assert!(catalog1.identity.is_empty());
    assert_eq!(catalog1.catalog_revision, 1);

    // A registered recovery authority may also sign a catalog revision.
    let mut recovery_signed = BackupCatalog::build(
        &passphrase,
        "backup-set-v2-recovery-signer",
        person_id.clone(),
        owner_did.clone(),
        Some(recovery_did.clone()),
        CREATED_AT,
    )
    .unwrap();
    let recovery_input = recovery_signed.owner_signing_input().unwrap();
    recovery_signed
        .seal(
            &recovery_did,
            &sign_with_seed(&RECOVERY_SEED, &recovery_input),
        )
        .unwrap();
    assert!(recovery_signed.verify_owner_signature().is_err());
    recovery_signed
        .verify_owner_or_recovery_signature()
        .unwrap();

    // Build and publish identity version 1 for one host as catalog revision 2.
    let snapshot = catalog1
        .seal_identity_snapshot(&passphrase, &host_a, 1, None, CREATED_AT, empty_snapshot())
        .unwrap();
    assert_eq!(snapshot.catalog_revision, 2);
    assert_eq!(snapshot.backup_set_id, BACKUP_SET_ID);
    assert_eq!(snapshot.host_id, host_a);
    let catalog2 = sign_catalog(catalog1.append_identity_snapshot(&snapshot).unwrap());
    assert_eq!(catalog2.catalog_revision, 2);
    assert_eq!(
        catalog2.identity_latest.get(&host_a),
        Some(&1),
        "latest identity version is tracked per host"
    );
    assert_eq!(
        catalog2.previous_catalog_digest,
        Some(catalog1.catalog_digest().unwrap())
    );

    // Independent download: only this snapshot object + signed catalog are needed.
    let snapshot_wire = serde_json::to_vec(&snapshot).unwrap();
    let downloaded_snapshot: IdentitySnapshot = serde_json::from_slice(&snapshot_wire).unwrap();
    assert_eq!(downloaded_snapshot, snapshot);
    let opened = downloaded_snapshot
        .open(&passphrase, &catalog2)
        .expect("standalone snapshot opens without private blocks");
    assert_eq!(opened.host_id, host_a);
    assert_eq!(opened.identity_version, 1);
    assert_eq!(opened.snapshot, empty_snapshot());

    // Host, version and enrollment proof bindings must not be replaceable.
    let mut wrong_host = snapshot.clone();
    wrong_host.host_id = host_b.clone();
    assert!(matches!(
        wrong_host.open(&passphrase, &catalog2),
        Err(BackupV2Error::CatalogLookup(_))
    ));
    let mut wrong_version = snapshot.clone();
    wrong_version.identity_version = 2;
    assert!(matches!(
        wrong_version.open(&passphrase, &catalog2),
        Err(BackupV2Error::CatalogLookup(_))
    ));
    let mut wrong_digest = snapshot.clone();
    wrong_digest.digest = format!("blake2b:{}", "00".repeat(32));
    assert!(matches!(
        wrong_digest.open(&passphrase, &catalog2),
        Err(BackupV2Error::CatalogLookup(_))
    ));

    // Build a private block for one date. It is an independent object and opens without the
    // snapshot object, while its catalog revision is 3.
    let block_data = json!({"mail": "private body", "attachments": 2});
    let block = catalog2
        .seal_private_block(
            &passphrase,
            "2026-12-30",
            "Asia/Shanghai",
            1,
            CREATED_AT,
            block_data.clone(),
        )
        .unwrap();
    assert_eq!(block.catalog_revision, 3);
    let catalog3 = sign_catalog(catalog2.append_private_block(&block).unwrap());
    assert_eq!(catalog3.catalog_revision, 3);
    assert_eq!(
        catalog3
            .private_block_ref("2026-12-30", 1)
            .map(|r| r.sequence),
        Some(1)
    );

    let block_wire = serde_json::to_vec(&block).unwrap();
    let downloaded_block: PrivateDataBlock = serde_json::from_slice(&block_wire).unwrap();
    let opened_block = downloaded_block
        .open(&passphrase, &catalog3)
        .expect("standalone private block opens without snapshot bytes");
    assert_eq!(opened_block.data, block_data);
    assert_eq!(opened_block.sequence, 1);
    assert_eq!(opened_block.timezone, "Asia/Shanghai");

    // The snapshot is still addressable through the later catalog revision.
    assert_eq!(
        snapshot.open(&passphrase, &catalog3).unwrap().snapshot,
        empty_snapshot()
    );

    // Wrong date/sequence/timezone substitution fails.
    let mut wrong_date = block.clone();
    wrong_date.date = "2026-12-31".into();
    assert!(matches!(
        wrong_date.open(&passphrase, &catalog3),
        Err(BackupV2Error::CatalogLookup(_))
    ));
    let mut wrong_sequence = block.clone();
    wrong_sequence.sequence = 2;
    assert!(matches!(
        wrong_sequence.open(&passphrase, &catalog3),
        Err(BackupV2Error::CatalogLookup(_))
    ));
    let mut wrong_timezone = block.clone();
    wrong_timezone.timezone = "UTC".into();
    assert!(matches!(
        wrong_timezone.open(&passphrase, &catalog3),
        Err(BackupV2Error::CatalogLookup(_))
    ));
    let wrong_passphrase =
        RecoveryPassphrase::new("a completely different recovery passphrase").unwrap();
    assert!(matches!(
        snapshot.open(&wrong_passphrase, &catalog2),
        Err(BackupV2Error::DecryptionFailed)
    ));

    // Catalog bytes are signed; mutating a catalog field invalidates the signature.
    let catalog_wire = serde_json::to_vec(&catalog3).unwrap();
    BackupCatalog::open(&catalog_wire).expect("signed catalog opens");
    let mut tampered_catalog = catalog3.clone();
    tampered_catalog.updated_at = "2026-12-31T00:00:00Z".into();
    assert!(
        tampered_catalog
            .verify_owner_or_recovery_signature()
            .is_err()
    );
    assert!(BackupCatalog::open(&serde_json::to_vec(&tampered_catalog).unwrap()).is_err());

    // Client-side rollback guard: revisions 1,2,3 are accepted in order; replaying revision 2
    // after revision 3 is rejected.
    let mut guard = BackupCatalogRevisionGuard::new(BACKUP_SET_ID);
    guard.observe(&catalog1).unwrap();
    guard.observe(&catalog2).unwrap();
    guard.observe(&catalog3).unwrap();
    assert_eq!(guard.seen_revision(), 3);
    assert!(matches!(
        guard.observe(&catalog2),
        Err(BackupV2Error::CatalogRollback {
            seen: 3,
            received: 2
        })
    ));
    assert_eq!(guard.seen_revision(), 3);
}
