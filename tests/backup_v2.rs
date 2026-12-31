//! Person backup catalog/object core tests: independent objects, collection material binding,
//! stable format and revision rollback.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::OnceLock;

use did_sdk::backup::{BackupStoreSnapshot, PERSON_BACKUP_STORE_SNAPSHOT_PROFILE};
use did_sdk::backup_v2::{
    BackupCatalog, BackupCatalogRevisionGuard, BackupV2Error, IdentitySnapshot,
    IdentitySnapshotPayload, PERSON_BACKUP_CATALOG_PROFILE,
    PERSON_BACKUP_IDENTITY_SNAPSHOT_PROFILE, PERSON_BACKUP_OBJECT_PROFILE,
    PERSON_BACKUP_PRIVATE_BLOCK_PROFILE, PrivateDataBlock, PrivateDataBlockPayload,
};
use did_sdk::host::host_id_from_key_seed;
use did_sdk::keyvault_core::crypto::ed25519::sign_with_seed;
use did_sdk::keyvault_core::sd::{base64url_encode, canonical_base64url_decode};
use did_sdk::recovery_factor::{CATALOG_SALT_BYTES, CollectionKeyMaterial, KUnlock};
use did_sdk::{
    CanonicalNickname, ExistingPassphrase, NewProfilePassphrase, PassphraseContext, PersonId,
};
use serde_json::{Value, json};

const NICKNAME: &str = "Alice";
const PASSPHRASE: &str = "wN4@qT8#xR2!vK7$";
const CATALOG_SALT: [u8; CATALOG_SALT_BYTES] = [0x5A; CATALOG_SALT_BYTES];
const OTHER_CATALOG_SALT: [u8; CATALOG_SALT_BYTES] = [0xA5; CATALOG_SALT_BYTES];
const CREATED_AT: &str = "2026-12-30T00:00:00Z";
const PERSON_ID: &str = "person:0123456789abcdef0123456789abcdef";
const OWNER_SEED: [u8; 32] = [0x71; 32];
const RECOVERY_SEED: [u8; 32] = [0x72; 32];

struct BaseFixture {
    material: CollectionKeyMaterial,
    unlock: KUnlock,
}

fn base_fixture() -> &'static BaseFixture {
    static FIXTURE: OnceLock<BaseFixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let unlock = KUnlock::generate().unwrap();
        let material = derive_material(NICKNAME, PASSPHRASE, &unlock, &CATALOG_SALT);
        BaseFixture { material, unlock }
    })
}

fn derive_material(
    nickname: &str,
    passphrase: &str,
    unlock: &KUnlock,
    salt: &[u8; CATALOG_SALT_BYTES],
) -> CollectionKeyMaterial {
    let canonical = CanonicalNickname::parse(nickname).unwrap();
    let context = PassphraseContext::new(canonical.clone());
    let passphrase = NewProfilePassphrase::new(passphrase, &context).unwrap();
    CollectionKeyMaterial::derive(&canonical, &passphrase, unlock, salt).unwrap()
}

fn derive_existing_material(
    nickname: &str,
    passphrase: &str,
    unlock: &KUnlock,
    salt: &[u8; CATALOG_SALT_BYTES],
) -> CollectionKeyMaterial {
    let canonical = CanonicalNickname::parse(nickname).unwrap();
    let passphrase = ExistingPassphrase::new(passphrase);
    CollectionKeyMaterial::derive_existing(&canonical, &passphrase, unlock, salt).unwrap()
}

fn other_collection_material() -> &'static CollectionKeyMaterial {
    static MATERIAL: OnceLock<CollectionKeyMaterial> = OnceLock::new();
    MATERIAL.get_or_init(|| {
        let base = base_fixture();
        derive_existing_material("Bob", PASSPHRASE, &base.unlock, &CATALOG_SALT)
    })
}

fn salt_variant_material() -> &'static CollectionKeyMaterial {
    static MATERIAL: OnceLock<CollectionKeyMaterial> = OnceLock::new();
    MATERIAL.get_or_init(|| {
        let base = base_fixture();
        derive_material(NICKNAME, PASSPHRASE, &base.unlock, &OTHER_CATALOG_SALT)
    })
}

fn person_id() -> PersonId {
    PersonId::parse(PERSON_ID).unwrap()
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
fn backup_v2_collection_catalog_objects_and_material_binding() {
    assert_eq!(
        PERSON_BACKUP_STORE_SNAPSHOT_PROFILE,
        "aimail.person-backup.store-snapshot"
    );
    let base = base_fixture();
    let material = &base.material;
    let wrong_material = other_collection_material();
    let salt_variant = salt_variant_material();
    assert_eq!(
        salt_variant.backup_set_id(),
        material.backup_set_id(),
        "changing only the catalog salt must not change the backup-set id"
    );
    assert_eq!(
        salt_variant.access_authority(),
        material.access_authority(),
        "changing only the catalog salt must not change the access authority"
    );
    assert_ne!(salt_variant.root_key(), material.root_key());

    let owner_did = host_id_from_key_seed(&OWNER_SEED);
    let recovery_did = host_id_from_key_seed(&RECOVERY_SEED);
    let person_id = person_id();
    let host_a = host_id_from_key_seed(&[0x51; 32]);
    let host_b = host_id_from_key_seed(&[0x52; 32]);

    let catalog1 = BackupCatalog::build(
        material,
        CATALOG_SALT,
        person_id.clone(),
        owner_did.clone(),
        recovery_did.clone(),
        CREATED_AT,
    )
    .unwrap();
    assert_eq!(catalog1.profile, PERSON_BACKUP_CATALOG_PROFILE);
    assert_eq!(catalog1.profile, "aimail.person-backup.catalog");
    assert_eq!(catalog1.backup_set_id, material.backup_set_id());
    assert_eq!(
        catalog1.backup_access_authority,
        material.access_authority(),
        "build stores the access authority derived by the collection material"
    );
    assert_eq!(catalog1.catalog_salt, base64url_encode(&CATALOG_SALT));
    assert_eq!(catalog1.recovery_authority, recovery_did);
    assert_eq!(catalog1.owner_authority, owner_did);
    assert_eq!(catalog1.catalog_revision, 1);
    assert!(catalog1.identity.is_empty());

    // The signing input is unversioned and binds backup_set_id, revision, digest and owner.
    let signing_input = catalog1.owner_signing_input().unwrap();
    let expected_signing_input = format!(
        "aimail.person-backup.catalog-signature\n{}\n{}\n{}\n{}\n",
        catalog1.backup_set_id,
        catalog1.catalog_revision,
        catalog1.catalog_digest().unwrap(),
        catalog1.owner_authority
    );
    assert_eq!(
        String::from_utf8(signing_input).unwrap(),
        expected_signing_input
    );
    assert!(catalog1.owner_signature.is_none());

    // A signature made over the old versioned domain is not accepted.
    let mut old_domain_catalog = catalog1.clone();
    let old_domain_input = expected_signing_input
        .replacen(
            "aimail.person-backup.catalog-signature",
            "PersonBackupCatalog-v2-owner",
            1,
        )
        .into_bytes();
    let old_domain_signature = sign_with_seed(&OWNER_SEED, &old_domain_input);
    assert!(matches!(
        old_domain_catalog.seal(&owner_did, &old_domain_signature),
        Err(BackupV2Error::CatalogSignature(_))
    ));

    let catalog1 = sign_catalog(catalog1);
    assert!(catalog1.verify_owner_signature().is_ok());
    assert!(catalog1.verify_owner_or_recovery_signature().is_ok());

    // A registered recovery authority may also sign a catalog revision.
    let mut recovery_signed = BackupCatalog::build(
        material,
        CATALOG_SALT,
        person_id.clone(),
        owner_did.clone(),
        recovery_did.clone(),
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
        .seal_identity_snapshot(material, &host_a, 1, None, CREATED_AT, empty_snapshot())
        .unwrap();
    assert_eq!(snapshot.profile, PERSON_BACKUP_OBJECT_PROFILE);
    assert_eq!(snapshot.profile, "aimail.person-backup.object");
    assert_eq!(snapshot.catalog_revision, 2);
    assert_eq!(snapshot.backup_set_id, material.backup_set_id());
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
        .open(material, &catalog2)
        .expect("standalone snapshot opens without private blocks");
    assert_eq!(opened.profile, PERSON_BACKUP_IDENTITY_SNAPSHOT_PROFILE);
    assert_eq!(opened.profile, "aimail.person-backup.identity-snapshot");
    assert_eq!(opened.host_id, host_a);
    assert_eq!(opened.identity_version, 1);
    assert_eq!(opened.snapshot, empty_snapshot());

    // Old versioned payload/object profiles are not accepted.
    let mut old_payload_profile = opened.clone();
    old_payload_profile.profile = "did-ddk.person-backup-identity-snapshot/v2".into();
    assert!(matches!(
        old_payload_profile.validate(),
        Err(BackupV2Error::InvalidPayload(_))
    ));
    let mut old_object_profile = snapshot.clone();
    old_object_profile.profile = "did-ddk.person-backup-object/v2".into();
    assert!(matches!(
        old_object_profile.validate_structure(),
        Err(BackupV2Error::InvalidIdentitySnapshot(_))
    ));

    // A material from another collection is rejected by every open and seal helper.
    assert!(matches!(
        snapshot.open(wrong_material, &catalog2),
        Err(BackupV2Error::MaterialMismatch(_))
    ));
    assert!(matches!(
        catalog2.seal_identity_snapshot(
            wrong_material,
            &host_b,
            1,
            None,
            CREATED_AT,
            empty_snapshot()
        ),
        Err(BackupV2Error::MaterialMismatch(_))
    ));
    assert!(matches!(
        catalog2.seal_private_block(
            wrong_material,
            "2026-12-30",
            "Asia/Shanghai",
            1,
            CREATED_AT,
            json!({})
        ),
        Err(BackupV2Error::MaterialMismatch(_))
    ));
    assert!(matches!(
        IdentitySnapshot::seal(
            &catalog2,
            wrong_material,
            &host_b,
            1,
            None,
            CREATED_AT,
            empty_snapshot()
        ),
        Err(BackupV2Error::MaterialMismatch(_))
    ));
    assert!(matches!(
        PrivateDataBlock::seal(
            &catalog2,
            wrong_material,
            "2026-12-30",
            "Asia/Shanghai",
            1,
            CREATED_AT,
            json!({})
        ),
        Err(BackupV2Error::MaterialMismatch(_))
    ));

    // Even with the same backup_set_id, a material for another access authority is rejected.
    let mut access_replaced = catalog2.clone();
    access_replaced.backup_access_authority = wrong_material.access_authority().to_owned();
    let access_replaced = sign_catalog(access_replaced);
    assert_eq!(access_replaced.backup_set_id, snapshot.backup_set_id);
    assert!(matches!(
        snapshot.open(material, &access_replaced),
        Err(BackupV2Error::MaterialMismatch(_))
    ));
    assert!(matches!(
        access_replaced.seal_identity_snapshot(
            material,
            &host_b,
            1,
            None,
            CREATED_AT,
            empty_snapshot()
        ),
        Err(BackupV2Error::MaterialMismatch(_))
    ));

    // Matching ids but a root key derived with a different catalog salt cannot decrypt.
    assert!(matches!(
        snapshot.open(salt_variant, &catalog2),
        Err(BackupV2Error::DecryptionFailed)
    ));

    // Host, version and digest bindings must not be replaceable.
    let mut wrong_host = snapshot.clone();
    wrong_host.host_id = host_b.clone();
    assert!(matches!(
        wrong_host.open(material, &catalog2),
        Err(BackupV2Error::CatalogLookup(_))
    ));
    let mut wrong_version = snapshot.clone();
    wrong_version.identity_version = 2;
    assert!(matches!(
        wrong_version.open(material, &catalog2),
        Err(BackupV2Error::CatalogLookup(_))
    ));
    let mut wrong_digest = snapshot.clone();
    wrong_digest.digest = format!("blake2b:{}", "00".repeat(32));
    assert!(matches!(
        wrong_digest.open(material, &catalog2),
        Err(BackupV2Error::CatalogLookup(_))
    ));

    // Build a private block for one date. It is an independent object and opens without the
    // snapshot object, while its catalog revision is 3.
    let block_data = json!({"mail": "private body", "attachments": 2});
    let block = catalog2
        .seal_private_block(
            material,
            "2026-12-30",
            "Asia/Shanghai",
            1,
            CREATED_AT,
            block_data.clone(),
        )
        .unwrap();
    assert_eq!(block.profile, PERSON_BACKUP_OBJECT_PROFILE);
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
        .open(material, &catalog3)
        .expect("standalone private block opens without snapshot bytes");
    assert_eq!(opened_block.profile, PERSON_BACKUP_PRIVATE_BLOCK_PROFILE);
    assert_eq!(opened_block.profile, "aimail.person-backup.private-block");
    assert_eq!(opened_block.data, block_data);
    assert_eq!(opened_block.sequence, 1);
    assert_eq!(opened_block.timezone, "Asia/Shanghai");

    // Old versioned block payload/object profiles are not accepted.
    let mut old_block_payload_profile = opened_block.clone();
    old_block_payload_profile.profile = "did-ddk.person-backup-private-block/v2".into();
    assert!(matches!(
        old_block_payload_profile.validate(),
        Err(BackupV2Error::InvalidPayload(_))
    ));
    let mut old_block_object_profile = block.clone();
    old_block_object_profile.profile = "did-ddk.person-backup-object/v2".into();
    assert!(matches!(
        old_block_object_profile.validate_structure(),
        Err(BackupV2Error::InvalidPrivateBlock(_))
    ));

    // The snapshot is still addressable through the later catalog revision.
    assert_eq!(
        snapshot.open(material, &catalog3).unwrap().snapshot,
        empty_snapshot()
    );

    // A material from another collection cannot open the block either.
    assert!(matches!(
        block.open(wrong_material, &catalog3),
        Err(BackupV2Error::MaterialMismatch(_))
    ));

    // Tampered ciphertext fails AEAD authentication even though catalog metadata still matches.
    let mut tampered_block = block.clone();
    let mut tampered_ciphertext = canonical_base64url_decode(&tampered_block.ciphertext).unwrap();
    tampered_ciphertext[0] ^= 0x01;
    tampered_block.ciphertext = base64url_encode(&tampered_ciphertext);
    assert!(matches!(
        tampered_block.open(material, &catalog3),
        Err(BackupV2Error::DecryptionFailed)
    ));

    // Wrong date/sequence/timezone substitution fails.
    let mut wrong_date = block.clone();
    wrong_date.date = "2026-12-31".into();
    assert!(matches!(
        wrong_date.open(material, &catalog3),
        Err(BackupV2Error::CatalogLookup(_))
    ));
    let mut wrong_sequence = block.clone();
    wrong_sequence.sequence = 2;
    assert!(matches!(
        wrong_sequence.open(material, &catalog3),
        Err(BackupV2Error::CatalogLookup(_))
    ));
    let mut wrong_timezone = block.clone();
    wrong_timezone.timezone = "UTC".into();
    assert!(matches!(
        wrong_timezone.open(material, &catalog3),
        Err(BackupV2Error::CatalogLookup(_))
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
    let mut guard = BackupCatalogRevisionGuard::new(material.backup_set_id());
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

#[test]
fn backup_catalog_requires_catalog_salt_recovery_authority_and_stable_format() {
    let material = &base_fixture().material;
    let owner_did = host_id_from_key_seed(&OWNER_SEED);
    let recovery_did = host_id_from_key_seed(&RECOVERY_SEED);
    let person_id = person_id();
    let catalog = BackupCatalog::build(
        material,
        CATALOG_SALT,
        person_id.clone(),
        owner_did.clone(),
        recovery_did.clone(),
        CREATED_AT,
    )
    .unwrap();
    let valid_salt = base64url_encode(&CATALOG_SALT);
    assert_eq!(catalog.profile, PERSON_BACKUP_CATALOG_PROFILE);
    assert_eq!(catalog.profile, "aimail.person-backup.catalog");
    assert_eq!(catalog.catalog_salt, valid_salt);

    // KDF parameters are not part of the catalog and cannot be supplied.
    let value = serde_json::to_value(&catalog).unwrap();
    let serialized = serde_json::to_string(&catalog).unwrap();
    assert!(!serialized.contains("\"kdf\""));
    assert!(!serialized.contains("m_cost"));
    assert!(!serialized.contains("t_cost"));
    assert!(!serialized.contains("p_cost"));
    let mut with_kdf_params = value.clone();
    with_kdf_params["kdf"] = json!({
        "alg": "argon2id",
        "salt": valid_salt,
        "m_cost": 65_536,
        "t_cost": 3,
        "p_cost": 1,
    });
    assert!(serde_json::from_value::<BackupCatalog>(with_kdf_params).is_err());
    let mut with_cost = value.clone();
    with_cost["m_cost"] = json!(8);
    assert!(serde_json::from_value::<BackupCatalog>(with_cost).is_err());

    // The recovery authority is required and must be a did:key, not null or absent.
    let mut missing_recovery = value.clone();
    missing_recovery
        .as_object_mut()
        .unwrap()
        .remove("recovery_authority");
    let missing_error = serde_json::from_value::<BackupCatalog>(missing_recovery)
        .unwrap_err()
        .to_string();
    assert!(missing_error.contains("recovery_authority"));
    let mut null_recovery = value.clone();
    null_recovery["recovery_authority"] = Value::Null;
    assert!(serde_json::from_value::<BackupCatalog>(null_recovery).is_err());

    // The catalog salt is required and must be canonical unpadded base64url of exactly 16 bytes.
    let mut missing_salt = value.clone();
    missing_salt.as_object_mut().unwrap().remove("catalog_salt");
    assert!(serde_json::from_value::<BackupCatalog>(missing_salt).is_err());
    for bad_salt in [
        base64url_encode(&[0u8; CATALOG_SALT_BYTES - 1]),
        base64url_encode(&[0u8; CATALOG_SALT_BYTES + 1]),
        format!("{valid_salt}="),
        "!!!!".to_owned(),
        String::new(),
    ] {
        let mut tampered = catalog.clone();
        tampered.catalog_salt = bad_salt.clone();
        assert!(
            matches!(
                tampered.validate_structure(),
                Err(BackupV2Error::InvalidCatalog(_))
            ),
            "catalog_salt {bad_salt:?} was accepted"
        );
    }

    // Old versioned catalog profile is rejected.
    let mut old_profile = catalog.clone();
    old_profile.profile = "did-ddk.person-backup-catalog/v2".into();
    assert!(matches!(
        old_profile.validate_structure(),
        Err(BackupV2Error::InvalidCatalog(_))
    ));

    // Owner, recovery and access authorities must be valid and pairwise distinct.
    let invalid_owner = BackupCatalog::build(
        material,
        CATALOG_SALT,
        person_id.clone(),
        "not-a-did-key",
        recovery_did.clone(),
        CREATED_AT,
    )
    .unwrap_err();
    assert!(matches!(invalid_owner, BackupV2Error::InvalidCatalog(_)));
    let invalid_recovery = BackupCatalog::build(
        material,
        CATALOG_SALT,
        person_id.clone(),
        owner_did.clone(),
        "not-a-did-key",
        CREATED_AT,
    )
    .unwrap_err();
    assert!(matches!(invalid_recovery, BackupV2Error::InvalidCatalog(_)));
    let owner_is_recovery = BackupCatalog::build(
        material,
        CATALOG_SALT,
        person_id.clone(),
        owner_did.clone(),
        owner_did.clone(),
        CREATED_AT,
    )
    .unwrap_err();
    assert!(matches!(
        &owner_is_recovery,
        BackupV2Error::InvalidCatalog(_)
    ));
    assert!(owner_is_recovery.to_string().contains("must differ"));
    let access_is_owner = BackupCatalog::build(
        material,
        CATALOG_SALT,
        person_id.clone(),
        material.access_authority(),
        recovery_did.clone(),
        CREATED_AT,
    )
    .unwrap_err();
    assert!(matches!(&access_is_owner, BackupV2Error::InvalidCatalog(_)));
    assert!(access_is_owner.to_string().contains("must differ"));
    let access_is_recovery = BackupCatalog::build(
        material,
        CATALOG_SALT,
        person_id.clone(),
        owner_did,
        material.access_authority(),
        CREATED_AT,
    )
    .unwrap_err();
    assert!(matches!(
        &access_is_recovery,
        BackupV2Error::InvalidCatalog(_)
    ));
    assert!(access_is_recovery.to_string().contains("must differ"));
}

#[test]
fn backup_v2_exposes_only_collection_material_objects_and_unversioned_format() {
    let source = include_str!("../src/backup_v2.rs");
    for forbidden in [
        "RecoveryPassphrase",
        "BackupAccessAuthority",
        "BackupV2KdfParams",
        "Argon2",
        "argon2",
        "did-ddk.person-backup-catalog/v2",
        "did-ddk.person-backup-object/v2",
        "did-ddk.person-backup-identity-snapshot/v2",
        "did-ddk.person-backup-private-block/v2",
        "PersonBackupCatalog-v2-owner",
        "backup-v2",
    ] {
        assert!(
            !source.contains(forbidden),
            "forbidden legacy reference in backup_v2.rs: {forbidden}"
        );
    }
    for required in [
        "aimail.person-backup.catalog",
        "aimail.person-backup.object",
        "aimail.person-backup.identity-snapshot",
        "aimail.person-backup.private-block",
        "aimail.person-backup.object-key\\0",
        "aimail.person-backup.object-aad\\0",
        "aimail.person-backup.catalog-signature\\n",
    ] {
        assert!(
            source.contains(required),
            "missing stable purpose string: {required}"
        );
    }

    // Only collection-material APIs exist for these object operations.
    let _: fn(
        &IdentitySnapshot,
        &CollectionKeyMaterial,
        &BackupCatalog,
    ) -> Result<IdentitySnapshotPayload, BackupV2Error> = IdentitySnapshot::open;
    let _: fn(
        &PrivateDataBlock,
        &CollectionKeyMaterial,
        &BackupCatalog,
    ) -> Result<PrivateDataBlockPayload, BackupV2Error> = PrivateDataBlock::open;
}
