//! S3: local DID index, explicit signer, attach-existing-key, offline verify.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::path::Path;
use std::sync::Arc;

use did_sdk::keyvault_core::{
    KeyAlgorithm, KeyNamespace, KeyVault, MemoryKeystore, PublicKey, crypto::encode_did_key,
};
use did_sdk::server_request::AutoConfirmHandler;
use did_sdk::{DidSdkConfig, SigningContext, build_did_sdk, build_did_sdk_with_vault};
use secrecy::SecretString;

fn config(dir: &Path) -> DidSdkConfig {
    let mut config = DidSdkConfig::default();
    config.store_root = dir.join("vc");
    config.key_vault_scheme = "memory-keystore".into();
    config.resolved_password = Some(SecretString::from("test".to_string()));
    config
}

fn context(purpose: &str) -> SigningContext {
    SigningContext {
        purpose: purpose.into(),
        payload_summary: "local DID test".into(),
        requestor: Some("test".into()),
    }
}

#[tokio::test]
async fn explicit_signer_does_not_change_active_did() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&config(dir.path())).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));

    let first = sdk
        .generate_did_key_with_label(Some("mail-signing"))
        .await
        .unwrap();
    let second = sdk
        .generate_did_key_with_label(Some("api-access"))
        .await
        .unwrap();

    let listed = sdk.list_local_dids();
    assert_eq!(listed.len(), 2);
    assert!(
        listed
            .iter()
            .any(|local| local.did == first.did && local.label.as_deref() == Some("mail-signing"))
    );
    assert!(
        listed
            .iter()
            .any(|local| local.did == second.did && local.label.as_deref() == Some("api-access"))
    );

    let message = b"explicit signer";
    let signature = sdk
        .sign_with_did(&first.did, message, context("http"))
        .await
        .unwrap();
    assert!(
        sdk.verify_with_did(&first.did, message, &signature.0)
            .await
            .unwrap()
    );

    // The explicit call did not switch active signer from second -> first.
    let active_signature = sdk
        .sign_with_did_key(message, context("http"))
        .await
        .unwrap();
    assert!(
        sdk.verify_with_did(&second.did, message, &active_signature.0)
            .await
            .unwrap()
    );

    // Setting active DID changes the convenience signer.
    sdk.set_active_did(&first.did).unwrap();
    let active_signature = sdk
        .sign_with_did_key(message, context("http"))
        .await
        .unwrap();
    assert!(
        sdk.verify_with_did(&first.did, message, &active_signature.0)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn attach_an_existing_host_key_and_sign_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(MemoryKeystore::new());
    let sdk = build_did_sdk_with_vault(&config(dir.path()), vault.clone()).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));

    let key_id = vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let public = match vault.public_key(&key_id).await.unwrap() {
        PublicKey::Ed25519(bytes) => bytes,
        PublicKey::Sr25519(_) | PublicKey::X25519(_) => panic!("expected ed25519"),
    };
    let did = encode_did_key(&public);

    let local = sdk
        .attach_did_key(&did, key_id, Some("host".into()))
        .await
        .unwrap();
    assert_eq!(local.did, did);
    assert_eq!(local.label.as_deref(), Some("host"));
    assert_eq!(sdk.list_local_dids().len(), 1);

    let message = b"host key roundtrip";
    let signature = sdk
        .sign_with_did(&did, message, context("mail"))
        .await
        .unwrap();
    assert!(
        sdk.verify_with_did(&did, message, &signature.0)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn attach_rejects_a_did_that_does_not_match_the_key() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(MemoryKeystore::new());
    let sdk = build_did_sdk_with_vault(&config(dir.path()), vault.clone()).unwrap();

    let key_id = vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let generated = sdk.generate_did_key().await.unwrap();

    assert!(sdk.attach_did_key(&generated, key_id, None).await.is_err());
}

#[tokio::test]
async fn verify_with_did_rejects_unsupported_methods() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&config(dir.path())).unwrap();
    let error = sdk
        .verify_with_did("did:web:example.com", b"x", &[0u8; 64])
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        did_sdk::DidSdkError::UnsupportedDidMethod(_)
    ));
}

#[tokio::test]
async fn address_key_agreement_child_shares_the_one_did_and_cannot_back_a_second_did() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(MemoryKeystore::new());
    let sdk = build_did_sdk_with_vault(&config(dir.path()), vault.clone()).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));

    let key_id = vault
        .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let public = match vault.public_key(&key_id).await.unwrap() {
        PublicKey::Ed25519(bytes) => bytes,
        PublicKey::Sr25519(_) | PublicKey::X25519(_) => panic!("expected ed25519"),
    };
    let did = encode_did_key(&public);
    sdk.attach_did_key(&did, key_id.clone(), Some("address".into()))
        .await
        .unwrap();

    // Signing and verification keep using the one address did:key DID.
    let signature = sdk
        .sign_with_did(&did, b"mail-signing", context("mail-signing"))
        .await
        .unwrap();
    assert!(
        sdk.verify_with_did(&did, b"mail-signing", &signature.0)
            .await
            .unwrap()
    );

    // The X25519 child agrees with a peer but is not a second DID/identity.
    let agreement_key = vault.derive_x25519(&key_id).await.unwrap();
    assert!(matches!(
        vault.public_key(&agreement_key).await.unwrap(),
        PublicKey::X25519(_)
    ));
    let locals = sdk.list_local_dids();
    assert_eq!(
        locals.len(),
        1,
        "the X25519 child must not create another DID"
    );
    assert_eq!(locals[0].did, did);
    assert!(sdk.attach_did_key(&did, agreement_key, None).await.is_err());
}
