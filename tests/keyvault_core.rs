//! keyvault-core 公共 API 集成测试（namespace 版本）。

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use did_sdk::keyvault_core::crypto::{
    account_id_to_ss58, blake2::blake2b256, encode_did_key, ss58_to_account_id,
};
use did_sdk::keyvault_core::{
    AddressKeyAgreementKey, DerivedSecret, FileKeystore, KeyAlgorithm, KeyId, KeyNamespace,
    KeyVault, KeyVaultError, MemoryKeystore, PasswordSource, PublicKey, Signature,
};
use ed25519_dalek::Signer as _;
use secrecy::SecretString;

#[tokio::test]
async fn memory_keystore_namespace_roundtrip() {
    let vault = MemoryKeystore::new();
    let client_key = vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    assert!(client_key.0.starts_with("client-did/"));
    assert_eq!(client_key.namespace(), Some(KeyNamespace::ClientDid));
    let public = vault.public_key(&client_key).await.unwrap();
    let did_sdk::keyvault_core::PublicKey::Ed25519(public_bytes) = public else {
        panic!("expected ed25519");
    };
    let signature = vault.sign(&client_key, b"hello").await.unwrap();
    assert!(did_sdk::keyvault_core::crypto::ed25519::verify(
        &public_bytes,
        b"hello",
        &signature.0
    ));
    assert_eq!(
        vault
            .list_keys(Some(KeyNamespace::ClientDid))
            .await
            .unwrap(),
        vec![client_key.clone()]
    );

    let chain_key = vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .unwrap();
    assert!(chain_key.0.starts_with("chain-account/"));
    let did_sdk::keyvault_core::PublicKey::Sr25519(chain_public) =
        vault.public_key(&chain_key).await.unwrap()
    else {
        panic!("expected sr25519");
    };
    let signature = vault.sign(&chain_key, b"extrinsic").await.unwrap();
    assert!(did_sdk::keyvault_core::crypto::sr25519::verify(
        &chain_public,
        b"extrinsic",
        &signature.0
    ));
    assert_eq!(
        vault
            .list_keys(Some(KeyNamespace::ChainAccount))
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(vault.list_keys(None).await.unwrap().len(), 2);

    vault.delete(&client_key).await.unwrap();
    assert!(matches!(
        vault.load(&client_key).await,
        Err(KeyVaultError::KeyNotFound(_))
    ));
}

#[tokio::test]
async fn rejects_invalid_namespace_algorithm_combination() {
    let vault = MemoryKeystore::new();
    let error = vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Sr25519)
        .await
        .unwrap_err();
    assert!(matches!(error, KeyVaultError::AlgorithmMismatch { .. }));
}

#[tokio::test]
async fn sign_checked_enforces_namespace_and_algorithm() {
    let vault = MemoryKeystore::new();
    let client_key = vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let chain_key = vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .unwrap();

    let error = vault
        .sign_checked(
            &client_key,
            b"x",
            KeyNamespace::ChainAccount,
            KeyAlgorithm::Sr25519,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, KeyVaultError::NamespaceViolation { .. }));

    let error = vault
        .sign_checked(
            &chain_key,
            b"x",
            KeyNamespace::ChainAccount,
            KeyAlgorithm::Ed25519,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, KeyVaultError::AlgorithmMismatch { .. }));

    assert!(
        vault
            .sign_checked(
                &client_key,
                b"x",
                KeyNamespace::ClientDid,
                KeyAlgorithm::Ed25519
            )
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn file_keystore_namespace_layout_and_reload() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    let password = SecretString::from("correct horse battery staple".to_string());

    let vault = FileKeystore::new(path.clone(), password.clone()).unwrap();
    let client_key = vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let participant_key = vault
        .generate(KeyNamespace::ParticipantDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let chain_key = vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .unwrap();

    assert!(path.join("client-did").exists());
    assert!(path.join("participant-did").exists());
    assert!(path.join("chain-account").exists());
    for key in [&client_key, &participant_key, &chain_key] {
        let entry = key.local_id().unwrap();
        assert!(!entry.is_empty());
    }

    let signature = vault.sign(&client_key, b"payload").await.unwrap();
    let public = match vault.public_key(&client_key).await.unwrap() {
        did_sdk::keyvault_core::PublicKey::Ed25519(bytes) => bytes,
        _ => panic!("expected ed25519"),
    };
    assert!(did_sdk::keyvault_core::crypto::ed25519::verify(
        &public,
        b"payload",
        &signature.0
    ));

    let reopened = FileKeystore::new(path.clone(), password.clone()).unwrap();
    reopened.load(&client_key).await.unwrap();
    reopened.load(&participant_key).await.unwrap();
    reopened.load(&chain_key).await.unwrap();
    assert_eq!(reopened.list_keys(None).await.unwrap().len(), 3);
    assert_eq!(
        reopened
            .list_keys(Some(KeyNamespace::ParticipantDid))
            .await
            .unwrap()
            .len(),
        1
    );

    let wrong = FileKeystore::new(path, SecretString::from("wrong".to_string())).unwrap();
    assert!(matches!(
        wrong.load(&client_key).await,
        Err(KeyVaultError::InvalidPassword)
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn file_keystore_offloads_argon2_and_io_from_async_worker() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    let password = SecretString::from("password".to_string());
    let vault = Arc::new(FileKeystore::new(path, password).unwrap());

    let ticker_sample = Arc::new(std::sync::Mutex::new(None::<Instant>));
    let ticker_task = Arc::clone(&ticker_sample);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1)).await;
        *ticker_task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Instant::now());
    });

    let key = vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let completed_at = Instant::now();
    // Let a ticker starved by synchronous work run before inspecting its sample.
    tokio::time::sleep(Duration::from_millis(25)).await;
    let ticker_at = ticker_sample
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .expect("ticker task must run");
    assert!(
        ticker_at < completed_at,
        "FileKeystore::generate held the async worker while Argon2id/file IO ran"
    );
    assert!(key.0.starts_with("client-did/"));
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn file_keystore_lock_wait_is_offloaded_from_async_worker() {
    use std::os::unix::fs::OpenOptionsExt;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    let password = SecretString::from("password".to_string());
    let vault = FileKeystore::new(path.clone(), password).unwrap();
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path.join(".index.lock"))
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

    let key = vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let completed_at = Instant::now();
    releaser.join().unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;
    let ticker_at = ticker_sample
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .expect("ticker task must run");
    assert!(
        ticker_at < completed_at,
        "FileKeystore::generate blocked the async worker while waiting for the OS index lock"
    );
    assert!(key.0.starts_with("client-did/"));
}

#[tokio::test]
async fn file_keystore_sign_checked_rejects_cross_namespace() {
    let dir = tempfile::tempdir().unwrap();
    let vault = FileKeystore::new(
        dir.path().join("keys"),
        SecretString::from("password".to_string()),
    )
    .unwrap();
    let client_key = vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let error = vault
        .sign_checked(
            &client_key,
            b"x",
            KeyNamespace::ChainAccount,
            KeyAlgorithm::Sr25519,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, KeyVaultError::NamespaceViolation { .. }));
}

#[test]
fn did_key_roundtrip_and_rejects_bad_prefix() {
    let public = [7u8; 32];
    let did = encode_did_key(&public);
    assert!(did.starts_with("did:key:z"));
    assert_eq!(
        did_sdk::keyvault_core::crypto::decode_did_key_pubkey(&did).unwrap(),
        public
    );
    assert!(did_sdk::keyvault_core::crypto::decode_did_key_pubkey("did:key:zNotAKey").is_err());
    assert!(did_sdk::keyvault_core::crypto::decode_did_key_pubkey("did:example:123").is_err());
}

#[test]
fn ss58_roundtrip_and_checksum() {
    let account = [9u8; 32];
    let address = account_id_to_ss58(&account, 42);
    assert_eq!(ss58_to_account_id(&address).unwrap(), account);
    let mut corrupted = address.clone();
    corrupted.pop();
    corrupted.push('x');
    assert!(ss58_to_account_id(&corrupted).is_err());
}

#[test]
fn blake2b256_known_vector() {
    assert_eq!(
        hex::encode(blake2b256(b"abc")),
        "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
    );
}

#[tokio::test]
async fn password_sources() {
    let dir = tempfile::tempdir().unwrap();

    let direct = PasswordSource::Direct(SecretString::from("direct".to_string()));
    assert_eq!(
        secrecy::ExposeSecret::expose_secret(
            &did_sdk::keyvault_core::resolve_password(&direct).expect("direct")
        ),
        "direct"
    );

    let file = dir.path().join("password.txt");
    std::fs::write(&file, "from-file\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let source = PasswordSource::File(file);
    assert_eq!(
        secrecy::ExposeSecret::expose_secret(
            &did_sdk::keyvault_core::resolve_password(&source).expect("file")
        ),
        "from-file"
    );

    let target = dir.path().join("auto.password");
    let source = PasswordSource::AutoGenerate {
        target_file: target.clone(),
    };
    let generated = did_sdk::keyvault_core::resolve_password(&source).expect("auto");
    assert!(target.exists());
    let generated_again = did_sdk::keyvault_core::resolve_password(&source).expect("auto again");
    assert_eq!(
        secrecy::ExposeSecret::expose_secret(&generated),
        secrecy::ExposeSecret::expose_secret(&generated_again)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&target).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn env_password_source() {
    temp_env::with_vars([("KV_TEST_PASSWORD", Some("from-env"))], || {
        let source = PasswordSource::Env("KV_TEST_PASSWORD".into());
        let password = did_sdk::keyvault_core::resolve_password(&source).unwrap();
        assert_eq!(secrecy::ExposeSecret::expose_secret(&password), "from-env");
    });
}

#[tokio::test]
async fn corrupt_index_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    let vault =
        FileKeystore::new(path.clone(), SecretString::from("password".to_string())).unwrap();
    vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    std::fs::write(path.join("index.json"), b"{ not json").unwrap();
    assert!(matches!(
        FileKeystore::new(path, SecretString::from("password".to_string())),
        Err(KeyVaultError::InvalidKeyFormat(_))
    ));
}

#[tokio::test]
async fn tampered_key_file_fails_to_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    let password = SecretString::from("password".to_string());
    let vault = FileKeystore::new(path.clone(), password.clone()).unwrap();
    let key_id = vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();

    let index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path.join("index.json")).unwrap()).unwrap();
    let file = index["keys"][0]["file"].as_str().unwrap();
    let key_path = path.join("client-did").join(file);
    let mut bytes = std::fs::read(&key_path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    std::fs::write(&key_path, bytes).unwrap();

    let reopened = FileKeystore::new(path, password).unwrap();
    assert!(reopened.load(&key_id).await.is_err());
}

#[tokio::test]
async fn user_rejected_variant_exists() {
    let error = KeyVaultError::UserRejected;
    assert!(matches!(error, KeyVaultError::UserRejected));
    let _ = KeyId("client-did/test".into());
}

#[test]
fn sr25519_verify_matches_schnorrkel() {
    use schnorrkel::{ExpansionMode, MiniSecretKey, signing_context};

    let mini = MiniSecretKey::from_bytes(&[7u8; 32]).unwrap();
    let keypair = mini.expand_to_keypair(ExpansionMode::Ed25519);
    let public = keypair.public.to_bytes();
    let message = b"sr25519 message";
    let signature = keypair.sign(signing_context(b"substrate").bytes(message));
    assert!(did_sdk::keyvault_core::crypto::sr25519::verify(
        &public,
        message,
        &signature.to_bytes()
    ));
}

#[test]
fn fixed_seed_signature_is_deterministic() {
    let seed = [0x11u8; 32];
    let payload = b"deterministic";
    let first = did_sdk::keyvault_core::crypto::ed25519::sign_with_seed(&seed, payload);
    let second = did_sdk::keyvault_core::crypto::ed25519::sign_with_seed(&seed, payload);
    assert_eq!(first, second);
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let expected = signing_key.sign(payload).to_bytes().to_vec();
    assert_eq!(first, expected);
}

#[tokio::test]
async fn index_algorithm_mismatch_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    let password = SecretString::from("password".to_string());
    let vault = FileKeystore::new(path.clone(), password.clone()).unwrap();
    let key_id = vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();

    let index_path = path.join("index.json");
    let mut index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&index_path).unwrap()).unwrap();
    index["keys"][0]["algorithm"] = serde_json::json!("sr25519");
    std::fs::write(&index_path, serde_json::to_vec(&index).unwrap()).unwrap();

    let reopened = FileKeystore::new(path, password);
    assert!(matches!(
        reopened,
        Err(KeyVaultError::AlgorithmMismatch { .. })
    ));
    let _ = key_id;
}

#[tokio::test]
async fn self_identity_namespaces_are_isolated() {
    let vault = MemoryKeystore::new();
    let service = vault
        .generate(KeyNamespace::ServiceDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let issuer = vault
        .generate(KeyNamespace::IssuerDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let attestation = vault
        .generate(KeyNamespace::Attestation, KeyAlgorithm::Ed25519)
        .await
        .unwrap();

    assert!(service.0.starts_with("service-did/"));
    assert!(issuer.0.starts_with("issuer-did/"));
    assert!(attestation.0.starts_with("attestation/"));
    assert_eq!(service.namespace(), Some(KeyNamespace::ServiceDid));
    assert_eq!(issuer.namespace(), Some(KeyNamespace::IssuerDid));
    assert_eq!(attestation.namespace(), Some(KeyNamespace::Attestation));

    assert!(
        vault
            .generate(KeyNamespace::ServiceDid, KeyAlgorithm::Sr25519)
            .await
            .is_err()
    );
    assert!(matches!(
        vault
            .sign_checked(
                &service,
                b"payload",
                KeyNamespace::IssuerDid,
                KeyAlgorithm::Ed25519,
            )
            .await,
        Err(KeyVaultError::NamespaceViolation { .. })
    ));

    // FileKeystore must create the new namespace directories on construction.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    let password = SecretString::from("password".to_string());
    let file_vault = FileKeystore::new(path.clone(), password).unwrap();
    let _ = file_vault
        .generate(KeyNamespace::ServiceDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    assert!(path.join("service-did").is_dir());
    assert!(path.join("issuer-did").is_dir());
    assert!(path.join("attestation").is_dir());
}

#[tokio::test]
async fn service_did_derivation_is_deterministic_and_domain_separated() {
    let vault = MemoryKeystore::new();
    let service = vault
        .generate(KeyNamespace::ServiceDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let db_a = vault
        .derive_key(
            &service,
            KeyNamespace::ServiceDid,
            b"AIMail:advanced:db:v1",
            32,
        )
        .await
        .unwrap();
    let db_b = vault
        .derive_key(
            &service,
            KeyNamespace::ServiceDid,
            b"AIMail:advanced:db:v1",
            32,
        )
        .await
        .unwrap();
    let seal = vault
        .derive_key(
            &service,
            KeyNamespace::ServiceDid,
            b"AIMail:advanced:seal:v1",
            32,
        )
        .await
        .unwrap();
    assert_eq!(db_a.as_bytes(), db_b.as_bytes());
    assert_ne!(db_a.as_bytes(), seal.as_bytes());
    assert_eq!(db_a.len(), 32);

    let client = vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    assert!(matches!(
        vault
            .derive_key(&client, KeyNamespace::ServiceDid, b"x", 32)
            .await,
        Err(KeyVaultError::NamespaceViolation { .. })
    ));
    assert!(matches!(
        vault
            .derive_key(&service, KeyNamespace::IssuerDid, b"x", 32)
            .await,
        Err(KeyVaultError::NamespaceViolation { .. })
    ));
    assert!(
        vault
            .derive_key(&service, KeyNamespace::ServiceDid, b"x", 0)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn file_keystore_derived_secret_survives_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    let password = SecretString::from("password".to_string());
    let first = FileKeystore::new(path.clone(), password.clone()).unwrap();
    let service = first
        .generate(KeyNamespace::ServiceDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let before = first
        .derive_key(
            &service,
            KeyNamespace::ServiceDid,
            b"AIMail:advanced:db:v1",
            32,
        )
        .await
        .unwrap()
        .as_bytes()
        .to_vec();
    drop(first);

    let reopened = FileKeystore::new(path, password).unwrap();
    let after = reopened
        .derive_key(
            &service,
            KeyNamespace::ServiceDid,
            b"AIMail:advanced:db:v1",
            32,
        )
        .await
        .unwrap();
    assert_eq!(before, after.as_bytes());
}

#[tokio::test]
async fn swapped_key_files_fail_public_key_validation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    let password = SecretString::from("password".to_string());
    let vault = FileKeystore::new(path.clone(), password.clone()).unwrap();
    let first = vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let second = vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    assert_ne!(first, second);

    let index_path = path.join("index.json");
    let mut index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&index_path).unwrap()).unwrap();
    let first_file = index["keys"][0]["file"].as_str().unwrap().to_string();
    let second_file = index["keys"][1]["file"].as_str().unwrap().to_string();
    index["keys"][0]["file"] = serde_json::json!(second_file);
    index["keys"][1]["file"] = serde_json::json!(first_file);
    std::fs::write(&index_path, serde_json::to_vec(&index).unwrap()).unwrap();

    let reopened = FileKeystore::new(path, password).unwrap();
    assert!(matches!(
        reopened.load(&first).await,
        Err(KeyVaultError::InvalidKeyFormat(_))
    ));
    assert!(matches!(
        reopened.load(&second).await,
        Err(KeyVaultError::InvalidKeyFormat(_))
    ));
}

#[tokio::test]
async fn index_rejects_malformed_local_ids() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("client-keys");
    let password = SecretString::from("password".to_string());
    let vault = FileKeystore::new(path.clone(), password.clone()).unwrap();
    vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let index_path = path.join("index.json");
    let mut index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&index_path).unwrap()).unwrap();
    index["keys"][0]["key_id"] = serde_json::json!("client-did/not_a_did_key");
    std::fs::write(&index_path, serde_json::to_vec(&index).unwrap()).unwrap();
    assert!(matches!(
        FileKeystore::new(path, password),
        Err(KeyVaultError::InvalidKeyFormat(_))
    ));

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("chain-keys");
    let password = SecretString::from("password".to_string());
    let vault = FileKeystore::new(path.clone(), password.clone()).unwrap();
    vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .unwrap();
    let index_path = path.join("index.json");
    let mut index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&index_path).unwrap()).unwrap();
    index["keys"][0]["key_id"] = serde_json::json!("chain-account/not-an-ss58");
    std::fs::write(&index_path, serde_json::to_vec(&index).unwrap()).unwrap();
    assert!(matches!(
        FileKeystore::new(path, password),
        Err(KeyVaultError::InvalidKeyFormat(_))
    ));
}

#[tokio::test]
async fn missing_index_with_key_files_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    let password = SecretString::from("password".to_string());
    let vault = FileKeystore::new(path.clone(), password.clone()).unwrap();
    vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    std::fs::remove_file(path.join("index.json")).unwrap();
    assert!(matches!(
        FileKeystore::new(path, password),
        Err(KeyVaultError::InvalidKeyFormat(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_file_keystore_generations_all_persist() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    let password = SecretString::from("password".to_string());
    // Both instances load the same empty index before either mutates it.
    let vault_a = FileKeystore::new(path.clone(), password.clone()).unwrap();
    let vault_b = FileKeystore::new(path.clone(), password.clone()).unwrap();
    let (key_a, key_b) = std::thread::scope(|scope| {
        let handle_a = scope.spawn(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            runtime.block_on(vault_a.generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519))
        });
        let handle_b = scope.spawn(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            runtime.block_on(vault_b.generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519))
        });
        (
            handle_a.join().unwrap().unwrap(),
            handle_b.join().unwrap().unwrap(),
        )
    });
    assert_ne!(key_a, key_b);
    let reopened = FileKeystore::new(path, password).unwrap();
    let keys = reopened.list_keys(None).await.unwrap();
    assert_eq!(keys.len(), 2);
    assert!(keys.contains(&key_a));
    assert!(keys.contains(&key_b));
}

#[tokio::test]
async fn orphan_index_lock_file_does_not_block() {
    use std::io::Write as _;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    let password = SecretString::from("password".to_string());
    let vault = FileKeystore::new(path.clone(), password.clone()).unwrap();
    let lock_path = path.join(".index.lock");
    let mut lock = std::fs::File::create(&lock_path).unwrap();
    lock.write_all(b"stale-lock").unwrap();
    lock.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(60))
        .unwrap();
    drop(lock);

    let key = vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let reopened = FileKeystore::new(path, password).unwrap();
    assert_eq!(reopened.list_keys(None).await.unwrap(), vec![key]);
}

#[tokio::test]
async fn cross_instance_generate_is_visible_to_other_instance() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    let password = SecretString::from("password".to_string());
    let reader = FileKeystore::new(path.clone(), password.clone()).unwrap();
    let writer = FileKeystore::new(path, password).unwrap();

    let client_key = writer
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    assert_eq!(
        reader.list_keys(None).await.unwrap(),
        vec![client_key.clone()]
    );
    reader.load(&client_key).await.unwrap();
    assert!(
        !reader
            .sign(&client_key, b"payload")
            .await
            .unwrap()
            .0
            .is_empty()
    );
    assert!(matches!(
        reader.public_key(&client_key).await.unwrap(),
        did_sdk::keyvault_core::PublicKey::Ed25519(_)
    ));
    reader
        .sign_checked(
            &client_key,
            b"checked",
            KeyNamespace::ClientDid,
            KeyAlgorithm::Ed25519,
        )
        .await
        .unwrap();

    let service_key = writer
        .generate(KeyNamespace::ServiceDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    assert_eq!(
        reader
            .derive_key(
                &service_key,
                KeyNamespace::ServiceDid,
                b"AIMail:advanced:db:v1",
                32
            )
            .await
            .unwrap()
            .len(),
        32
    );
}

#[tokio::test]
async fn index_cache_invalidates_on_external_index_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    let password = SecretString::from("password".to_string());
    let reader = FileKeystore::new(path.clone(), password.clone()).unwrap();
    let writer = FileKeystore::new(path.clone(), password).unwrap();
    let first = writer
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();

    // Warm the reader's index cache and unlocked-key cache.
    reader.load(&first).await.unwrap();
    assert_eq!(reader.list_keys(None).await.unwrap(), vec![first.clone()]);

    let second = writer
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let mut expected = vec![first.clone(), second.clone()];
    expected.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(reader.list_keys(None).await.unwrap(), expected);
    assert!(matches!(
        reader.public_key(&second).await.unwrap(),
        did_sdk::keyvault_core::PublicKey::Ed25519(_)
    ));

    // Replace index.json outside FileKeystore (as a restore tool would) while
    // keeping the first entry. The reader must observe the replacement.
    let index_path = path.join("index.json");
    let mut index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&index_path).unwrap()).unwrap();
    index["keys"] = serde_json::json!([index["keys"][0].clone()]);
    let replacement = path.join("index.json.replacement");
    std::fs::write(&replacement, serde_json::to_vec(&index).unwrap()).unwrap();
    std::fs::rename(&replacement, &index_path).unwrap();

    assert_eq!(reader.list_keys(None).await.unwrap(), vec![first.clone()]);
    assert!(matches!(
        reader.load(&second).await,
        Err(KeyVaultError::KeyNotFound(_))
    ));
    assert!(matches!(
        reader.sign(&second, b"removed").await,
        Err(KeyVaultError::KeyNotFound(_))
    ));
}

#[tokio::test]
async fn cross_instance_delete_invalidates_cached_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    let password = SecretString::from("password".to_string());
    let reader = FileKeystore::new(path.clone(), password.clone()).unwrap();
    let writer = FileKeystore::new(path, password).unwrap();

    let client_key = reader
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    reader.sign(&client_key, b"warm cache").await.unwrap();
    writer.delete(&client_key).await.unwrap();
    assert!(matches!(
        reader.sign(&client_key, b"after delete").await,
        Err(KeyVaultError::KeyNotFound(_))
    ));
    assert!(matches!(
        reader.public_key(&client_key).await,
        Err(KeyVaultError::KeyNotFound(_))
    ));
    assert!(matches!(
        reader.load(&client_key).await,
        Err(KeyVaultError::KeyNotFound(_))
    ));
    assert!(reader.list_keys(None).await.unwrap().is_empty());

    let service_key = reader
        .generate(KeyNamespace::ServiceDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    reader
        .derive_key(
            &service_key,
            KeyNamespace::ServiceDid,
            b"AIMail:advanced:db:v1",
            32,
        )
        .await
        .unwrap();
    writer.delete(&service_key).await.unwrap();
    assert!(matches!(
        reader
            .derive_key(
                &service_key,
                KeyNamespace::ServiceDid,
                b"AIMail:advanced:db:v1",
                32
            )
            .await,
        Err(KeyVaultError::KeyNotFound(_))
    ));
}

#[tokio::test]
async fn same_instance_delete_invalidates_cached_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    let password = SecretString::from("password".to_string());
    let vault = FileKeystore::new(path, password).unwrap();
    let key = vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    vault.sign(&key, b"warm cache").await.unwrap();
    vault.delete(&key).await.unwrap();
    assert!(matches!(
        vault.sign(&key, b"after delete").await,
        Err(KeyVaultError::KeyNotFound(_))
    ));
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn os_lock_blocks_mutation_until_released() {
    use std::os::unix::fs::OpenOptionsExt;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    let password = SecretString::from("password".to_string());
    let vault = FileKeystore::new(path.clone(), password.clone()).unwrap();
    let lock_path = path.join(".index.lock");
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
        .unwrap();
    rustix::fs::flock(&lock_file, rustix::fs::FlockOperation::LockExclusive).unwrap();

    let (sender, receiver) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let result =
            runtime.block_on(vault.generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519));
        sender.send(result).unwrap();
    });
    assert!(
        receiver
            .recv_timeout(std::time::Duration::from_secs(1))
            .is_err(),
        "generate must wait while another process holds the OS lock"
    );
    rustix::fs::flock(&lock_file, rustix::fs::FlockOperation::Unlock).unwrap();
    let key = receiver
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap()
        .unwrap();
    handle.join().unwrap();
    let reopened = FileKeystore::new(path, password).unwrap();
    assert_eq!(reopened.list_keys(None).await.unwrap(), vec![key]);
}

#[test]
fn file_keystore_rejects_empty_password() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    assert!(matches!(
        FileKeystore::new(path, SecretString::from(String::new())),
        Err(KeyVaultError::InvalidPassword)
    ));
}

#[test]
fn file_keystore_keeps_index_format_error_with_empty_password() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    std::fs::create_dir_all(&path).unwrap();
    std::fs::write(path.join("index.json"), b"{ not json").unwrap();
    assert!(matches!(
        FileKeystore::new(path, SecretString::from(String::new())),
        Err(KeyVaultError::InvalidKeyFormat(_))
    ));
}

#[cfg(unix)]
#[test]
fn password_file_with_group_or_other_permissions_is_rejected() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("password.txt");
    std::fs::write(&file, "from-file\n").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
    let source = PasswordSource::File(file);
    assert!(matches!(
        did_sdk::keyvault_core::resolve_password(&source),
        Err(KeyVaultError::IoError(_))
    ));
}

#[test]
fn oversized_password_file_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("password.txt");
    std::fs::write(&file, vec![b'a'; 64 * 1024 + 1]).unwrap();
    let source = PasswordSource::File(file);
    assert!(matches!(
        did_sdk::keyvault_core::resolve_password(&source),
        Err(KeyVaultError::IoError(_))
    ));
}

#[test]
fn ss58_rejects_reserved_prefix_byte() {
    let mut data = vec![0x80u8];
    data.extend_from_slice(&[7u8; 32]);
    data.extend_from_slice(&[0u8; 2]);
    let address = bs58::encode(data).into_string();
    assert!(ss58_to_account_id(&address).is_err());
}

#[test]
#[should_panic(expected = "SS58 prefix")]
fn ss58_encode_rejects_out_of_range_prefix() {
    let _ = account_id_to_ss58(&[9u8; 32], 0x4000);
}

#[tokio::test]
async fn memory_keystore_host_root_secret_roundtrip() {
    let vault = MemoryKeystore::new();
    let key = KeyId::new(KeyNamespace::HostRoot, "seed");
    assert!(matches!(
        vault.load_secret(&key).await,
        Err(KeyVaultError::KeyNotFound(_))
    ));
    let secret = b"host-seed-secret-bytes";
    vault.store_secret(&key, secret).await.unwrap();
    assert_eq!(vault.load_secret(&key).await.unwrap().as_slice(), secret);
    assert!(matches!(
        vault.store_secret(&key, b"overwrite").await,
        Err(KeyVaultError::KeyAlreadyExists(_))
    ));
    assert!(vault.list_keys(None).await.unwrap().is_empty());
    let wrong_namespace = KeyId::new(KeyNamespace::ClientDid, "seed");
    assert!(vault.store_secret(&wrong_namespace, b"x").await.is_err());
    assert!(vault.load_secret(&wrong_namespace).await.is_err());
    vault.delete_secret(&key).await.unwrap();
    assert!(matches!(
        vault.load_secret(&key).await,
        Err(KeyVaultError::KeyNotFound(_))
    ));
}

#[tokio::test]
async fn file_keystore_host_root_secret_persists_encrypted() {
    fn collect_plaintext_hits(root: &std::path::Path, needle: &[u8]) -> Vec<std::path::PathBuf> {
        let mut hits = Vec::new();
        let mut pending = vec![root.to_path_buf()];
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else if std::fs::read(&path)
                    .unwrap()
                    .windows(needle.len())
                    .any(|w| w == needle)
                {
                    hits.push(path);
                }
            }
        }
        hits
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    let password = SecretString::from("host-root-secret-password".to_string());
    let secret = b"this-host-seed-must-not-appear-in-plaintext";
    let key = KeyId::new(KeyNamespace::HostRoot, "seed");

    let vault = FileKeystore::new(path.clone(), password.clone()).unwrap();
    vault.store_secret(&key, secret).await.unwrap();
    assert!(collect_plaintext_hits(&path, secret).is_empty());
    assert_eq!(vault.load_secret(&key).await.unwrap().as_slice(), secret);
    assert!(matches!(
        vault.store_secret(&key, b"overwrite").await,
        Err(KeyVaultError::KeyAlreadyExists(_))
    ));

    let wrong = FileKeystore::new(
        path.clone(),
        SecretString::from("wrong-password".to_string()),
    )
    .unwrap();
    assert!(matches!(
        wrong.load_secret(&key).await,
        Err(KeyVaultError::InvalidPassword)
    ));

    let reopened = FileKeystore::new(path.clone(), password.clone()).unwrap();
    assert_eq!(reopened.load_secret(&key).await.unwrap().as_slice(), secret);
    reopened.delete_secret(&key).await.unwrap();
    assert!(matches!(
        reopened.load_secret(&key).await,
        Err(KeyVaultError::KeyNotFound(_))
    ));

    let after_delete = FileKeystore::new(path, password).unwrap();
    assert!(matches!(
        after_delete.load_secret(&key).await,
        Err(KeyVaultError::KeyNotFound(_))
    ));
}

#[tokio::test]
async fn host_root_namespace_is_not_a_signing_namespace() {
    let vault = MemoryKeystore::new();
    assert!(matches!(
        vault
            .generate(KeyNamespace::HostRoot, KeyAlgorithm::Ed25519)
            .await,
        Err(KeyVaultError::Unsupported)
    ));
    let dir = tempfile::tempdir().unwrap();
    let file_vault = FileKeystore::new(
        dir.path().join("keys"),
        SecretString::from("password".to_string()),
    )
    .unwrap();
    assert!(matches!(
        file_vault
            .generate(KeyNamespace::HostRoot, KeyAlgorithm::Ed25519)
            .await,
        Err(KeyVaultError::Unsupported)
    ));
    assert!(KeyId::new(KeyNamespace::HostRoot, "seed").namespace() == Some(KeyNamespace::HostRoot));
}

#[tokio::test]
async fn address_x25519_child_is_stable_and_seed_stays_inside_the_vault() {
    use did_sdk::keyvault_core::PublicKey;

    let vault = MemoryKeystore::new();
    let address = vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let PublicKey::Ed25519(ed_public) = vault.public_key(&address).await.unwrap() else {
        panic!("expected an Ed25519 address key");
    };
    let first = vault.derive_x25519(&address).await.unwrap();
    let second = vault.derive_x25519(&address).await.unwrap();
    assert_eq!(first, second, "same seed must derive the same child key");
    assert_ne!(first, address, "the X25519 child is not the signing key");
    assert_eq!(
        first.namespace(),
        Some(KeyNamespace::AddressKeyAgreement),
        "the X25519 child lives in its own namespace"
    );
    assert!(first.0.starts_with("address-key-agreement/x25519_"));
    let PublicKey::X25519(agreement_public) = vault.public_key(&first).await.unwrap() else {
        panic!("expected an X25519 child key");
    };
    let ensured = vault.ensure_address_key_agreement(&address).await.unwrap();
    assert_eq!(ensured.key_id(), &first);
    assert_eq!(ensured.public_key(), &agreement_public);
    assert_eq!(
        vault.ensure_address_key_agreement(&address).await.unwrap(),
        ensured
    );
    assert_ne!(
        agreement_public, ed_public,
        "the X25519 child is domain-separated from the Ed25519 signing key"
    );
    assert!(
        vault.sign(&first, b"x").await.is_err(),
        "X25519 keys cannot sign"
    );

    let peer_address = vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let peer = vault.derive_x25519(&peer_address).await.unwrap();
    let PublicKey::X25519(peer_public) = vault.public_key(&peer).await.unwrap() else {
        panic!("expected an X25519 peer key");
    };
    let shared_a = vault.x25519_agree(&first, &peer_public).await.unwrap();
    let shared_b = vault.x25519_agree(&peer, &agreement_public).await.unwrap();
    assert_eq!(shared_a.as_bytes(), shared_b.as_bytes());
    assert_eq!(shared_a.len(), 32);
    assert_eq!(
        shared_a.as_bytes(),
        vault
            .x25519_agree(&first, &peer_public)
            .await
            .unwrap()
            .as_bytes(),
        "agreement must be deterministic"
    );

    assert!(matches!(
        vault.derive_x25519(&first).await,
        Err(KeyVaultError::NamespaceViolation { .. })
    ));
    assert!(matches!(
        vault
            .derive_x25519(&KeyId::new(KeyNamespace::ClientDid, "did_key_missing"))
            .await,
        Err(KeyVaultError::KeyNotFound(_))
    ));
    assert!(matches!(
        vault.x25519_agree(&address, &peer_public).await,
        Err(KeyVaultError::NamespaceViolation { .. })
    ));
    assert!(matches!(
        vault.x25519_agree(&first, &[0u8; 32]).await,
        Err(KeyVaultError::AgreementFailed(_))
    ));
    assert_eq!(
        vault
            .list_keys(Some(KeyNamespace::AddressKeyAgreement))
            .await
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn file_keystore_x25519_child_survives_reopen() {
    use did_sdk::keyvault_core::PublicKey;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    let password = SecretString::from("password".to_string());
    let vault = FileKeystore::new(path.clone(), password.clone()).unwrap();
    let address = vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let derived = vault.derive_x25519(&address).await.unwrap();
    let PublicKey::X25519(agreement_public) = vault.public_key(&derived).await.unwrap() else {
        panic!("expected an X25519 child key");
    };
    let peer_address = vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let peer = vault.derive_x25519(&peer_address).await.unwrap();
    let PublicKey::X25519(peer_public) = vault.public_key(&peer).await.unwrap() else {
        panic!("expected an X25519 peer key");
    };
    let shared = vault
        .x25519_agree(&derived, &peer_public)
        .await
        .unwrap()
        .as_bytes()
        .to_vec();
    assert!(path.join("address-key-agreement").is_dir());
    drop(vault);

    let reopened = FileKeystore::new(path, password).unwrap();
    assert_eq!(
        reopened.derive_x25519(&address).await.unwrap(),
        derived,
        "deriving after reopen must be idempotent"
    );
    assert_eq!(
        reopened.public_key(&derived).await.unwrap(),
        PublicKey::X25519(agreement_public)
    );
    let ensured = reopened
        .ensure_address_key_agreement(&address)
        .await
        .unwrap();
    assert_eq!(ensured.key_id(), &derived);
    assert_eq!(ensured.public_key(), &agreement_public);
    assert_eq!(
        reopened
            .x25519_agree(&derived, &peer_public)
            .await
            .unwrap()
            .as_bytes(),
        shared.as_slice()
    );
    assert_eq!(
        reopened
            .list_keys(Some(KeyNamespace::AddressKeyAgreement))
            .await
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn address_key_agreement_result_validates_key_namespace_and_public_key() {
    let agreement_key = KeyId::new(KeyNamespace::AddressKeyAgreement, "platform_alias_1");
    let valid = AddressKeyAgreementKey::new(agreement_key.clone(), [0x42; 32]).unwrap();
    assert_eq!(valid.key_id(), &agreement_key);
    assert_eq!(valid.public_key(), &[0x42; 32]);
    let (key_id, public_key) = valid.clone().into_parts();
    assert_eq!(key_id, agreement_key);
    assert_eq!(public_key, [0x42; 32]);

    assert!(matches!(
        AddressKeyAgreementKey::new(KeyId::new(KeyNamespace::ClientDid, "address"), [0x42; 32]),
        Err(KeyVaultError::NamespaceViolation { .. })
    ));
    assert!(matches!(
        AddressKeyAgreementKey::new(KeyId("no-namespace".into()), [0x42; 32]),
        Err(KeyVaultError::InvalidKeyFormat(_))
    ));
    assert!(matches!(
        AddressKeyAgreementKey::new(agreement_key, [0; 32]),
        Err(KeyVaultError::InvalidKeyFormat(_))
    ));
}

/// A KeyVault model with the Android constraint: the Ed25519 address key is non-exportable, so
/// seed-derived X25519 is unavailable. It instead creates and remembers a platform X25519 key
/// for each address key, returning a stable KeyId/public key.
struct PlatformLikeVault {
    inner: MemoryKeystore,
    agreement_keys: Mutex<HashMap<KeyId, KeyId>>,
}

impl PlatformLikeVault {
    fn new() -> Self {
        Self {
            inner: MemoryKeystore::new(),
            agreement_keys: Mutex::new(HashMap::new()),
        }
    }

    async fn record_address_agreement(
        &self,
        address_key_id: &KeyId,
    ) -> Result<AddressKeyAgreementKey, KeyVaultError> {
        let existing = self
            .agreement_keys
            .lock()
            .unwrap()
            .get(address_key_id)
            .cloned();
        if let Some(key_id) = existing {
            let public_key = match self.inner.public_key(&key_id).await? {
                PublicKey::X25519(public_key) => public_key,
                _ => {
                    return Err(KeyVaultError::InvalidKeyFormat(
                        "stored address agreement key is not X25519".into(),
                    ));
                }
            };
            return AddressKeyAgreementKey::new(key_id, public_key);
        }
        let key_id = self
            .inner
            .generate(KeyNamespace::AddressKeyAgreement, KeyAlgorithm::X25519)
            .await?;
        let public_key = match self.inner.public_key(&key_id).await? {
            PublicKey::X25519(public_key) => public_key,
            _ => {
                return Err(KeyVaultError::InvalidKeyFormat(
                    "generated address agreement key is not X25519".into(),
                ));
            }
        };
        self.agreement_keys
            .lock()
            .unwrap()
            .insert(address_key_id.clone(), key_id.clone());
        AddressKeyAgreementKey::new(key_id, public_key)
    }
}

#[async_trait]
impl KeyVault for PlatformLikeVault {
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
        self.inner.public_key(key_id).await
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

    async fn derive_key(
        &self,
        key_id: &KeyId,
        expected_namespace: KeyNamespace,
        context: &[u8],
        length: usize,
    ) -> Result<DerivedSecret, KeyVaultError> {
        self.inner
            .derive_key(key_id, expected_namespace, context, length)
            .await
    }

    async fn derive_x25519(&self, address_key_id: &KeyId) -> Result<KeyId, KeyVaultError> {
        let _ = address_key_id;
        Err(KeyVaultError::Unsupported)
    }

    async fn ensure_address_key_agreement(
        &self,
        address_key_id: &KeyId,
    ) -> Result<AddressKeyAgreementKey, KeyVaultError> {
        let namespace = address_key_id.namespace().ok_or_else(|| {
            KeyVaultError::InvalidKeyFormat(format!(
                "missing namespace prefix: {}",
                address_key_id.0
            ))
        })?;
        if namespace != KeyNamespace::ClientDid {
            return Err(KeyVaultError::NamespaceViolation {
                key: address_key_id.0.clone(),
                actual: namespace,
                expected: KeyNamespace::ClientDid,
            });
        }
        match self.inner.public_key(address_key_id).await? {
            PublicKey::Ed25519(_) => {}
            PublicKey::Sr25519(_) => {
                return Err(KeyVaultError::AlgorithmMismatch {
                    key: address_key_id.0.clone(),
                    actual: KeyAlgorithm::Sr25519,
                    expected: KeyAlgorithm::Ed25519,
                });
            }
            PublicKey::X25519(_) => {
                return Err(KeyVaultError::AlgorithmMismatch {
                    key: address_key_id.0.clone(),
                    actual: KeyAlgorithm::X25519,
                    expected: KeyAlgorithm::Ed25519,
                });
            }
        }
        self.record_address_agreement(address_key_id).await
    }

    async fn x25519_agree(
        &self,
        key_id: &KeyId,
        peer_public_key: &[u8; 32],
    ) -> Result<DerivedSecret, KeyVaultError> {
        self.inner.x25519_agree(key_id, peer_public_key).await
    }

    async fn store_secret(&self, key_id: &KeyId, secret: &[u8]) -> Result<(), KeyVaultError> {
        self.inner.store_secret(key_id, secret).await
    }

    async fn load_secret(
        &self,
        key_id: &KeyId,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, KeyVaultError> {
        self.inner.load_secret(key_id).await
    }

    async fn delete_secret(&self, key_id: &KeyId) -> Result<(), KeyVaultError> {
        self.inner.delete_secret(key_id).await
    }
}

#[tokio::test]
async fn platform_keyvault_supplies_stable_non_derived_address_agreement_keys() {
    let vault = PlatformLikeVault::new();
    let address = vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    assert!(matches!(
        vault.derive_x25519(&address).await,
        Err(KeyVaultError::Unsupported)
    ));

    let first = vault.ensure_address_key_agreement(&address).await.unwrap();
    let second = vault.ensure_address_key_agreement(&address).await.unwrap();
    assert_eq!(first, second, "platform agreement key must be stable");
    assert_eq!(
        first.key_id().namespace(),
        Some(KeyNamespace::AddressKeyAgreement)
    );
    assert_ne!(first.key_id(), &address);
    let PublicKey::X25519(stored_public) = vault.public_key(first.key_id()).await.unwrap() else {
        panic!("expected an X25519 agreement key");
    };
    assert_eq!(first.public_key(), &stored_public);
    assert!(vault.sign(first.key_id(), b"x").await.is_err());
    assert!(matches!(
        vault.ensure_address_key_agreement(first.key_id()).await,
        Err(KeyVaultError::NamespaceViolation { .. })
    ));

    let peer_address = vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let peer = vault
        .ensure_address_key_agreement(&peer_address)
        .await
        .unwrap();
    assert_ne!(peer.key_id(), first.key_id());
    let shared_a = vault
        .x25519_agree(first.key_id(), peer.public_key())
        .await
        .unwrap();
    let shared_b = vault
        .x25519_agree(peer.key_id(), first.public_key())
        .await
        .unwrap();
    assert_eq!(shared_a.as_bytes(), shared_b.as_bytes());
    assert_eq!(shared_a.len(), 32);
    assert!(matches!(
        vault.x25519_agree(first.key_id(), &[0u8; 32]).await,
        Err(KeyVaultError::AgreementFailed(_))
    ));
    assert_eq!(
        vault
            .list_keys(Some(KeyNamespace::AddressKeyAgreement))
            .await
            .unwrap()
            .len(),
        2
    );
}
