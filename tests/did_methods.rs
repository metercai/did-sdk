//! 三种 DID 方法与 Server proof/verify 测试。

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::path::Path;

use did_sdk::{DidMethod, DidSdkConfig, PeerNumalgo, build_did_sdk};
use secrecy::SecretString;

fn client_config(dir: &Path) -> DidSdkConfig {
    let mut config = DidSdkConfig::default();
    config.vc_storage_path = dir.join("vc");
    config.key_vault.scheme = "memory-keystore".into();
    config.resolved_password = Some(SecretString::from("test".to_string()));
    config
}

#[test]
fn did_key_generation_and_record() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&client_config(dir.path())).unwrap();
    let did = sdk.generate_did_key().unwrap();
    assert!(did.starts_with("did:key:z"));
    assert_eq!(
        sdk.resolve_did(&did).unwrap().unwrap().method,
        DidMethod::Key
    );
    let record = sdk.create_did().unwrap();
    assert_eq!(record.method, DidMethod::Key);
}

#[test]
fn did_peer_numalgos_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&client_config(dir.path())).unwrap();
    for numalgo in [PeerNumalgo::Zero, PeerNumalgo::One, PeerNumalgo::Two] {
        let did = sdk.generate_did_peer(numalgo).unwrap();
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

#[test]
fn did_peer_one_document_is_cached_for_resolution() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&client_config(dir.path())).unwrap();
    let did = sdk.generate_did_peer(PeerNumalgo::One).unwrap();
    assert!(sdk.resolve_did_peer(&did).is_ok());
}
