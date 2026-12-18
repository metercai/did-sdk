//! 三种 DID 方法与 proof/verify 测试。

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::path::Path;
use std::sync::Arc;

use did_sdk::keyvault_core::{KeyVault, MemoryKeystore};
use did_sdk::{DidMethod, DidSdkConfig, PeerNumalgo, build_did_sdk, build_did_sdk_with_vault};
use secrecy::SecretString;

fn client_config(dir: &Path) -> DidSdkConfig {
    let mut config = DidSdkConfig::default();
    config.vc_storage_path = dir.join("vc");
    config.key_vault.scheme = "memory-keystore".into();
    config.resolved_password = Some(SecretString::from("test".to_string()));
    config
}

#[tokio::test]
async fn did_key_generation_and_record() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&client_config(dir.path())).unwrap();
    let did = sdk.generate_did_key().await.unwrap();
    assert!(did.starts_with("did:key:z"));
    assert_eq!(
        sdk.resolve_did(&did).unwrap().unwrap().method,
        DidMethod::Key
    );
    let record = sdk.create_did().await.unwrap();
    assert_eq!(record.method, DidMethod::Key);
}

#[tokio::test]
async fn did_peer_numalgos_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&client_config(dir.path())).unwrap();
    for numalgo in [PeerNumalgo::Zero, PeerNumalgo::One, PeerNumalgo::Two] {
        let did = sdk.generate_did_peer(numalgo).await.unwrap();
        assert!(did.starts_with("did:peer:"), "{did}");
        let document = sdk.resolve_did_peer(&did).unwrap();
        assert_eq!(document.id, did);
        assert_eq!(document.verification_method.len(), 1);
        assert!(
            document.verification_method[0]
                .public_key_multibase
                .as_deref()
                .unwrap()
                .starts_with('z')
        );
    }
}

#[tokio::test]
async fn did_peer_one_document_is_cached_for_resolution() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&client_config(dir.path())).unwrap();
    let did = sdk.generate_did_peer(PeerNumalgo::One).await.unwrap();
    assert!(sdk.resolve_did_peer(&did).is_ok());
}

#[tokio::test]
async fn did_peer_one_document_can_be_restored_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
    let sdk = build_did_sdk_with_vault(&client_config(dir.path()), vault.clone()).unwrap();
    let did = sdk.generate_did_peer(PeerNumalgo::One).await.unwrap();
    let document = sdk.resolve_did_peer(&did).unwrap();
    let local = sdk
        .list_local_dids()
        .into_iter()
        .find(|local| local.did == did)
        .expect("local did");
    drop(sdk);

    let reopened = build_did_sdk_with_vault(&client_config(dir.path()), vault).unwrap();
    assert!(reopened.resolve_did_peer(&did).is_err());
    reopened.register_did_document(document.clone()).unwrap();
    assert_eq!(reopened.resolve_did_peer(&did).unwrap(), document);
    reopened
        .attach_did_key(&did, local.key_id, None)
        .await
        .unwrap();
    reopened.set_active_did(&did).unwrap();
}

#[tokio::test]
async fn did_peer_one_generated_hash_validates() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&client_config(dir.path())).unwrap();
    let did = sdk.generate_did_peer(PeerNumalgo::One).await.unwrap();
    let document = sdk.resolve_did_peer(&did).unwrap();
    let multibase = document.verification_method[0]
        .public_key_multibase
        .clone()
        .expect("publicKeyMultibase");
    let generator = serde_json::json!({ "publicKeyMultibase": multibase }).to_string();
    let expected_hash = multibase::encode(
        multibase::Base::Base58Btc,
        did_sdk::keyvault_core::crypto::blake2::blake2b256(generator.as_bytes()),
    );
    let expected = format!("did:peer:1{expected_hash}");
    assert_eq!(did, expected);

    let mut tampered = document.clone();
    tampered.verification_method[0].public_key_multibase = Some("z6MkTampered".into());
    let mut docs = std::collections::HashMap::new();
    docs.insert(did.clone(), tampered);
    assert!(
        did_sdk::did::resolve_peer(&did, &docs).is_err(),
        "did:peer:1 document hash must be validated on resolution"
    );
}
