//! P1/P2 Person backup envelope, snapshot and Host migration grant tests.

#![allow(
    clippy::expect_used,
    clippy::field_reassign_with_default,
    clippy::unwrap_used
)]

use std::sync::Arc;

use did_sdk::backup::{
    BackupAccessAuthority, BackupAeadMode, BackupError, BackupKeyVault, BackupKeyVaultEntry,
    BackupScope, BackupStoreSnapshot, FullBackupOpener, FullBackupSealer, PersonBackupEnvelope,
    PersonBackupPayloadV1, RecoveryContext, RecoveryPassphrase, backup_access_salt,
    verify_backup_access_signature,
};
use did_sdk::host::host_id_from_key_seed;
use did_sdk::keyvault_core::crypto::blake2::blake2b256;
use did_sdk::keyvault_core::crypto::ed25519::sign_with_seed;
use did_sdk::keyvault_core::sd::{base64url_decode, base64url_encode, canonical_json};
use did_sdk::keyvault_core::{KeyNamespace, KeyVault, KeyVaultError, MemoryKeystore, PublicKey};
use did_sdk::{
    AutoConfirmHandler, DidSdkConfig, MigrationGrantAction, MigrationGrantError,
    MigrationGrantSignerRole, MigrationNewHost, MigrationOldHost,
    PERSON_BACKUP_STORE_SNAPSHOT_PROFILE, PERSON_HOST_MIGRATION_GRANT_SIGNING_DOMAIN,
    PersonHostMigrationGrant, PersonId, build_did_sdk_with_vault,
};
use secrecy::SecretString;
use serde_json::json;

const CREATED_AT: &str = "2026-12-29T00:00:00Z";

fn passphrase() -> RecoveryPassphrase {
    RecoveryPassphrase::new("correct horse battery staple").unwrap()
}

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
fn backup_access_authority_derivation_is_deterministic_and_backup_scoped() {
    let passphrase = passphrase();
    let first = BackupAccessAuthority::derive(&passphrase, "backup-1").unwrap();
    let again = BackupAccessAuthority::derive(&passphrase, "backup-1").unwrap();
    let other_backup = BackupAccessAuthority::derive(&passphrase, "backup-2").unwrap();
    let other_passphrase =
        RecoveryPassphrase::new("another long enough recovery passphrase").unwrap();
    let other_pass = BackupAccessAuthority::derive(&other_passphrase, "backup-1").unwrap();

    assert_eq!(first.did(), again.did());
    assert_ne!(first.did(), other_backup.did());
    assert_ne!(first.did(), other_pass.did());
    assert_eq!(
        hex::encode(backup_access_salt("backup-1")),
        "722718308c5426f2fd39a8622a2095735b0848a8f90a7e57106e339740541d5a"
    );
    assert_eq!(
        hex::encode(backup_access_salt("backup-2")),
        "9f7375f02d011c0694e3722cf6344c343fd8b6d5fa43dac1bfee47eae39bff44"
    );

    let message = b"GET /person-backups/backup-1";
    let signature = first.sign(message);
    assert_eq!(signature.len(), 64);
    assert!(first.verify(message, &signature));
    assert!(verify_backup_access_signature(
        first.did(),
        message,
        &signature
    ));
    assert!(!first.verify(b"other request", &signature));
    assert_eq!(first.sign_hex(message), hex::encode(signature));
}

#[test]
fn identity_envelope_roundtrip_tamper_and_owner_signature() {
    let plaintext = b"person identity backup plaintext";
    let passphrase = passphrase();
    let envelope = PersonBackupEnvelope::seal(
        BackupScope::Identity,
        "backup-1",
        1,
        CREATED_AT,
        plaintext,
        &passphrase,
    )
    .unwrap();
    assert_eq!(envelope.scope, BackupScope::Identity);
    assert_eq!(envelope.aead.mode, BackupAeadMode::Single);
    assert!(envelope.chunks.is_empty());
    assert!(envelope.ciphertext.is_some());
    assert_eq!(envelope.open(&passphrase).unwrap(), plaintext);
    let access_authority = BackupAccessAuthority::derive(&passphrase, &envelope.backup_id).unwrap();
    assert_eq!(
        envelope.backup_access_authority.as_deref(),
        Some(access_authority.did())
    );
    let header_value = json!({
        "profile": &envelope.profile,
        "backup_id": &envelope.backup_id,
        "revision": envelope.revision,
        "created_at": &envelope.created_at,
        "scope": &envelope.scope,
        "kdf": &envelope.kdf,
        "aead": &envelope.aead,
    });
    let expected_header_digest = format!(
        "blake2b:{}",
        hex::encode(blake2b256(canonical_json(&header_value).as_bytes()))
    );
    assert_eq!(envelope.header_digest().unwrap(), expected_header_digest);
    let digest_value = json!({
        "header_digest": expected_header_digest,
        "ciphertext": &envelope.ciphertext,
        "chunks": &envelope.chunks,
    });
    let expected_digest = format!(
        "blake2b:{}",
        hex::encode(blake2b256(canonical_json(&digest_value).as_bytes()))
    );
    assert_eq!(envelope.digest, expected_digest);

    let wrong = RecoveryPassphrase::new("wrong but long enough passphrase").unwrap();
    assert!(matches!(
        envelope.open(&wrong),
        Err(BackupError::DecryptionFailed)
    ));

    let wire = serde_json::to_vec(&envelope).unwrap();
    let decoded: PersonBackupEnvelope = serde_json::from_slice(&wire).unwrap();
    assert_eq!(decoded, envelope);
    assert_eq!(decoded.open(&passphrase).unwrap(), plaintext);
    let mut legacy_wire: serde_json::Value = serde_json::from_slice(&wire).unwrap();
    legacy_wire
        .as_object_mut()
        .unwrap()
        .remove("recovery_authority");
    let legacy: PersonBackupEnvelope = serde_json::from_value(legacy_wire.clone()).unwrap();
    assert!(legacy.recovery_authority.is_none());
    assert_eq!(legacy.open(&passphrase).unwrap(), plaintext);
    let mut legacy_without_access = legacy_wire;
    legacy_without_access
        .as_object_mut()
        .unwrap()
        .remove("backup_access_authority");
    let legacy_no_access: PersonBackupEnvelope =
        serde_json::from_value(legacy_without_access).unwrap();
    assert!(legacy_no_access.backup_access_authority.is_none());
    assert_eq!(legacy_no_access.open(&passphrase).unwrap(), plaintext);

    let mut tampered_ciphertext = envelope.clone();
    let mut ciphertext = tampered_ciphertext.ciphertext.take().unwrap().into_bytes();
    ciphertext[0] = if ciphertext[0] == b'A' { b'B' } else { b'A' };
    tampered_ciphertext.ciphertext = Some(String::from_utf8(ciphertext).unwrap());
    assert!(matches!(
        tampered_ciphertext.open(&passphrase),
        Err(BackupError::DigestMismatch)
    ));

    let mut tampered_digest = envelope.clone();
    tampered_digest.digest = format!("blake2b:{}", "00".repeat(32));
    assert!(matches!(
        tampered_digest.open(&passphrase),
        Err(BackupError::DigestMismatch)
    ));

    let mut tampered_header = envelope.clone();
    tampered_header.revision = 2;
    assert!(matches!(
        tampered_header.open(&passphrase),
        Err(BackupError::DigestMismatch)
    ));

    let mut downgraded = envelope.clone();
    downgraded.scope = BackupScope::Full;
    assert!(matches!(
        downgraded.open(&passphrase),
        Err(BackupError::ScopeMismatch(_))
    ));

    let mut unknown_profile = envelope.clone();
    unknown_profile.profile = "did-ddk.person-backup-envelope/v2".into();
    assert!(matches!(
        unknown_profile.open(&passphrase),
        Err(BackupError::UnsupportedProfile(_))
    ));

    let again = PersonBackupEnvelope::seal(
        BackupScope::Identity,
        "backup-1",
        1,
        CREATED_AT,
        plaintext,
        &passphrase,
    )
    .unwrap();
    assert_ne!(again.kdf.salt, envelope.kdf.salt);
    assert_ne!(again.ciphertext, envelope.ciphertext);

    let seed = [0x71; 32];
    let authority = host_id_from_key_seed(&seed);
    let signing_input = envelope.owner_signing_input(&authority).unwrap();
    assert_eq!(
        signing_input,
        format!(
            "PersonBackupEnvelope-v1-owner\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
            envelope.profile,
            envelope.backup_id,
            envelope.revision,
            envelope.scope.as_str(),
            envelope.digest,
            authority,
            "-",
            access_authority.did()
        )
        .into_bytes()
    );
    let signature = sign_with_seed(&seed, &signing_input);
    let mut signed = envelope.clone();
    signed.set_owner_signature(&authority, &signature).unwrap();
    signed.verify_owner_signature().unwrap();
    assert_eq!(signed.open(&passphrase).unwrap(), plaintext);

    let recovery_seed = [0x72; 32];
    let recovery_authority = host_id_from_key_seed(&recovery_seed);
    let mut with_recovery = envelope.clone();
    with_recovery.recovery_authority = Some(recovery_authority.clone());
    let recovery_input = with_recovery.owner_signing_input(&authority).unwrap();
    assert_eq!(
        recovery_input,
        format!(
            "PersonBackupEnvelope-v1-owner\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
            with_recovery.profile,
            with_recovery.backup_id,
            with_recovery.revision,
            with_recovery.scope.as_str(),
            with_recovery.digest,
            authority,
            recovery_authority,
            access_authority.did()
        )
        .into_bytes()
    );
    let recovery_signature = sign_with_seed(&seed, &recovery_input);
    with_recovery
        .set_owner_signature(&authority, &recovery_signature)
        .unwrap();
    with_recovery.verify_owner_signature().unwrap();
    assert_eq!(with_recovery.open(&passphrase).unwrap(), plaintext);
    let recovery_signed_input = with_recovery.owner_signing_input(&authority).unwrap();
    let recovery_signed_signature = sign_with_seed(&recovery_seed, &recovery_signed_input);
    let mut recovery_signed = with_recovery.clone();
    recovery_signed
        .set_owner_signature(&authority, &recovery_signed_signature)
        .unwrap();
    assert_eq!(
        recovery_signed.owner_authority.as_deref(),
        Some(authority.as_str())
    );
    assert_eq!(
        recovery_signed.recovery_authority.as_deref(),
        Some(recovery_authority.as_str())
    );
    assert!(recovery_signed.verify_owner_signature().is_err());
    recovery_signed
        .verify_owner_signature_with(&recovery_authority)
        .unwrap();
    recovery_signed
        .verify_recovery_authority_signature()
        .unwrap();
    recovery_signed
        .verify_owner_or_recovery_signature()
        .unwrap();
    assert_eq!(recovery_signed.open(&passphrase).unwrap(), plaintext);
    let recovery_wire = serde_json::to_value(&with_recovery).unwrap();
    assert_eq!(recovery_wire["recovery_authority"], recovery_authority);
    let decoded_recovery: PersonBackupEnvelope = serde_json::from_value(recovery_wire).unwrap();
    assert_eq!(decoded_recovery, with_recovery);

    let mut changed_recovery = with_recovery.clone();
    changed_recovery.recovery_authority = Some(host_id_from_key_seed(&[0x73; 32]));
    assert!(matches!(
        changed_recovery.open(&passphrase),
        Err(BackupError::OwnerSignature(_))
    ));
    let mut same_as_owner = with_recovery.clone();
    same_as_owner.recovery_authority = Some(authority.clone());
    assert!(matches!(
        same_as_owner.validate_structure(),
        Err(BackupError::OwnerSignature(_))
    ));
    let mut invalid_recovery = with_recovery.clone();
    invalid_recovery.recovery_authority = Some("did:web:not-a-did-key".into());
    assert!(invalid_recovery.validate_structure().is_err());

    let mut invalid_access = envelope.clone();
    invalid_access.backup_access_authority = Some("did:web:not-a-did-key".into());
    assert!(invalid_access.validate_structure().is_err());

    let mut access_same_as_owner = signed.clone();
    access_same_as_owner.backup_access_authority = Some(authority.clone());
    assert!(matches!(
        access_same_as_owner.validate_structure(),
        Err(BackupError::OwnerSignature(_))
    ));

    let mut access_same_as_recovery = with_recovery.clone();
    access_same_as_recovery.backup_access_authority = Some(recovery_authority.clone());
    assert!(matches!(
        access_same_as_recovery.validate_structure(),
        Err(BackupError::OwnerSignature(_))
    ));

    let mut tampered_access = signed.clone();
    tampered_access.backup_access_authority = Some(host_id_from_key_seed(&[0x74; 32]));
    assert!(matches!(
        tampered_access.open(&passphrase),
        Err(BackupError::OwnerSignature(_))
    ));

    let mut bad_signature = signed.clone();
    bad_signature.owner_signature = Some("00".repeat(64));
    assert!(matches!(
        bad_signature.open(&passphrase),
        Err(BackupError::OwnerSignature(_))
    ));
}

#[test]
fn full_chunked_envelope_roundtrip_streaming_and_layout_rejection() {
    let passphrase = passphrase();
    let chunks = vec![vec![0x11; 8], vec![0x22; 8], vec![0x33; 4]];
    let expected: Vec<u8> = chunks.concat();
    let envelope = PersonBackupEnvelope::seal_full_chunked(
        "backup-full",
        3,
        CREATED_AT,
        8,
        chunks.iter().map(Vec::as_slice),
        &passphrase,
    )
    .unwrap();
    assert_eq!(envelope.scope, BackupScope::Full);
    assert_eq!(envelope.aead.mode, BackupAeadMode::Chunked);
    assert_eq!(envelope.chunks.len(), 3);
    assert_eq!(envelope.open(&passphrase).unwrap(), expected);
    let full_access = BackupAccessAuthority::derive(&passphrase, "backup-full").unwrap();
    assert_eq!(
        envelope.backup_access_authority.as_deref(),
        Some(full_access.did())
    );

    let mut opener = FullBackupOpener::new(&envelope, &passphrase).unwrap();
    assert_eq!(opener.chunk_count(), 3);
    let mut streamed = Vec::new();
    while let Some(chunk) = opener.next_chunk().unwrap() {
        streamed.extend_from_slice(&chunk);
    }
    assert_eq!(streamed, expected);
    assert!(opener.next_chunk().unwrap().is_none());

    let mut sealer =
        FullBackupSealer::new("backup-full-2", 4, CREATED_AT, 8, 3, &passphrase).unwrap();
    for chunk in &chunks {
        sealer.push_chunk(chunk).unwrap();
    }
    let streamed_envelope = sealer.finish().unwrap();
    assert_eq!(streamed_envelope.open(&passphrase).unwrap(), expected);
    assert!(streamed_envelope.backup_access_authority.is_some());
    assert_ne!(
        streamed_envelope.backup_access_authority,
        envelope.backup_access_authority
    );

    let mut missing = envelope.clone();
    missing.chunks.remove(1);
    assert!(matches!(
        missing.open(&passphrase),
        Err(BackupError::InvalidChunks(_))
    ));

    let mut reordered = envelope.clone();
    reordered.chunks.swap(0, 1);
    assert!(matches!(
        reordered.open(&passphrase),
        Err(BackupError::InvalidChunks(_))
    ));

    let mut duplicated = envelope.clone();
    duplicated.chunks[1] = duplicated.chunks[0].clone();
    assert!(matches!(
        duplicated.open(&passphrase),
        Err(BackupError::InvalidChunks(_))
    ));

    let mut truncated = envelope.clone();
    let last = truncated.chunks.last_mut().unwrap();
    let mut bytes = base64url_decode(&last.ciphertext).unwrap();
    bytes.pop();
    last.ciphertext = base64url_encode(&bytes);
    assert!(truncated.open(&passphrase).is_err());

    let mut count_changed = envelope.clone();
    count_changed.aead.chunk_count = Some(2);
    assert!(count_changed.open(&passphrase).is_err());

    let mut downgraded = envelope.clone();
    downgraded.scope = BackupScope::Identity;
    assert!(matches!(
        downgraded.open(&passphrase),
        Err(BackupError::ScopeMismatch(_))
    ));

    let mut short_sealer =
        FullBackupSealer::new("backup-short", 1, CREATED_AT, 8, 2, &passphrase).unwrap();
    short_sealer.push_chunk(&[0x11; 8]).unwrap();
    assert!(matches!(
        short_sealer.finish(),
        Err(BackupError::InvalidChunks(_))
    ));

    let mut short_chunk_sealer =
        FullBackupSealer::new("backup-short-chunk", 1, CREATED_AT, 8, 2, &passphrase).unwrap();
    assert!(matches!(
        short_chunk_sealer.push_chunk(&[0x11; 7]),
        Err(BackupError::InvalidChunks(_))
    ));
}

#[test]
fn backup_payload_scope_rules_and_full_private_data() {
    let passphrase = passphrase();
    let person_id = PersonId::parse("person:0123456789abcdef0123456789abcdef").unwrap();
    let authority = host_id_from_key_seed(&[0x41; 32]);
    let recovery = host_id_from_key_seed(&[0x42; 32]);
    let mut payload = PersonBackupPayloadV1::new(
        person_id.clone(),
        BackupScope::Identity,
        CREATED_AT,
        authority.clone(),
        empty_snapshot(),
    );
    payload.recovery_authority = Some(recovery.clone());
    payload.validate().unwrap();
    let envelope = payload.seal("backup-payload", 1, &passphrase).unwrap();
    assert_eq!(
        envelope.recovery_authority.as_deref(),
        Some(recovery.as_str())
    );
    let payload_access = BackupAccessAuthority::derive(&passphrase, "backup-payload").unwrap();
    assert_eq!(
        envelope.backup_access_authority.as_deref(),
        Some(payload_access.did())
    );
    let opened = envelope.open_payload(&passphrase).unwrap();
    assert_eq!(opened, payload);

    let context = RecoveryContext::open(&envelope, &passphrase).unwrap();
    assert_eq!(context.person_id(), &person_id);
    assert_eq!(context.snapshot(), &empty_snapshot());
    assert_eq!(context.recovery_authority(), Some(recovery.as_str()));

    let mut identity_with_private = payload.clone();
    identity_with_private.other_private_data = Some(json!({"mail": "secret"}));
    assert!(matches!(
        identity_with_private.validate(),
        Err(BackupError::ScopeMismatch(_))
    ));

    let mut full = payload.clone();
    full.scope = BackupScope::Full;
    full.other_private_data = Some(json!({"mail": "secret", "token": "private"}));
    let full_envelope = full.seal("backup-full-payload", 2, &passphrase).unwrap();
    assert_eq!(full_envelope.scope, BackupScope::Full);
    assert_eq!(full_envelope.aead.mode, BackupAeadMode::Chunked);
    let full_context = RecoveryContext::open(&full_envelope, &passphrase).unwrap();
    assert_eq!(
        full_context.other_private_data(),
        Some(&json!({"mail": "secret", "token": "private"}))
    );
    assert_eq!(full_context.scope(), BackupScope::Full);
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
async fn snapshot_export_roundtrip_reimport_and_recovery_context_isolation() {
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

    let snapshot = sdk.export_backup_snapshot(vault.as_ref()).await.unwrap();
    snapshot.validate().unwrap();
    assert_eq!(snapshot.profile, PERSON_BACKUP_STORE_SNAPSHOT_PROFILE);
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

    let dids_before = sdk.list_local_dids();
    let vcs_before = sdk.list_vcs().await.unwrap();
    let keys_before = vault.list_keys(None).await.unwrap();

    let passphrase = passphrase();
    let payload = PersonBackupPayloadV1::new(
        PersonId::parse("person:0123456789abcdef0123456789abcdef").unwrap(),
        BackupScope::Identity,
        CREATED_AT,
        host_id_from_key_seed(&[0x41; 32]),
        snapshot.clone(),
    );
    let envelope = payload.seal("backup-snapshot", 1, &passphrase).unwrap();
    let context = RecoveryContext::open(&envelope, &passphrase).unwrap();
    assert_eq!(context.snapshot(), &snapshot);
    assert_eq!(context.scope(), BackupScope::Identity);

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
