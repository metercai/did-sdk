//! DID parsing regressions: malformed did:peer input must return an error,
//! never panic.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::path::Path;

use did_sdk::{DidSdkConfig, build_did_sdk};
use secrecy::SecretString;

fn config(dir: &Path) -> DidSdkConfig {
    let mut config = DidSdkConfig::default();
    config.vc_storage_path = dir.join("vc");
    config.key_vault.scheme = "memory-keystore".into();
    config.resolved_password = Some(SecretString::from("test".to_string()));
    config
}

#[tokio::test]
async fn malformed_did_peer_returns_error_without_panicking() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&config(dir.path())).unwrap();

    for did in [
        "did:peer:",
        "did:peer:é",
        "did:peer:💥",
        "did:peer:0",
        "did:peer:1",
        "did:peer:2",
        "did:peer:9abc",
        "did:peer:1é",
    ] {
        assert!(
            sdk.resolve_did_peer(did).is_err(),
            "resolve_did_peer must reject {did:?}"
        );
        assert!(
            sdk.verify_with_did(did, b"message", &[0u8; 64])
                .await
                .is_err(),
            "verify_with_did must reject {did:?}"
        );
        assert!(
            sdk.resolve_did(did).unwrap().is_none(),
            "unresolvable malformed did:peer must not produce a record: {did:?}"
        );
    }
}
