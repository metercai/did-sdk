//! did:peer:1 document persistence through the unified store.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::sync::Arc;

use did_sdk::{DidSdk, DidStore, PeerNumalgo, StoreConfig, StoreScope};
use secrecy::SecretString;

#[tokio::test]
async fn did_peer_one_document_survives_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let config = StoreConfig {
        root: dir.path().join("store"),
        scope: StoreScope::for_host_home(dir.path()).unwrap(),
    };
    let password = SecretString::from("test-password".to_string());
    let store = Arc::new(DidStore::open_file(&config, &password).unwrap());
    let sdk = DidSdk::from_store(store.clone(), None).await.unwrap();
    let did = sdk.generate_did_peer(PeerNumalgo::One).await.unwrap();
    let document = sdk.resolve_did_peer(&did).unwrap();
    drop(sdk);

    let reopened = DidSdk::from_store(store, None).await.unwrap();
    assert_eq!(reopened.resolve_did_peer(&did).unwrap(), document);
}

#[tokio::test]
async fn did_key_document_is_not_persisted() {
    let dir = tempfile::tempdir().unwrap();
    let config = StoreConfig {
        root: dir.path().join("store"),
        scope: StoreScope::for_host_home(dir.path()).unwrap(),
    };
    let password = SecretString::from("test-password".to_string());
    let store = Arc::new(DidStore::open_file(&config, &password).unwrap());
    let sdk = DidSdk::from_store(store.clone(), None).await.unwrap();
    let _ = sdk.generate_did_key().await.unwrap();
    let kind = did_sdk::DocumentKind::new("did-document").unwrap();
    assert!(store.documents().list(&kind).await.unwrap().is_empty());
}

fn client_config(dir: &std::path::Path) -> did_sdk::DidSdkConfig {
    let mut config = did_sdk::DidSdkConfig::default();
    config.store_root = dir.join("store");
    config.resolved_password = Some(SecretString::from("test-password".to_string()));
    config
}

#[tokio::test]
async fn did_peer_one_document_survives_builder_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let config = client_config(dir.path());
    let sdk = did_sdk::build_did_sdk(&config).unwrap();
    let did = sdk.generate_did_peer(PeerNumalgo::One).await.unwrap();
    let document = sdk.resolve_did_peer(&did).unwrap();
    drop(sdk);

    let reopened = did_sdk::build_did_sdk(&config).unwrap();
    assert_eq!(reopened.resolve_did_peer(&did).unwrap(), document);
}
