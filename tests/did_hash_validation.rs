//! DID, SS58 and hash-form validation regressions for authorization APIs.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::path::Path;
use std::sync::Arc;

use did_sdk::server_request::AutoConfirmHandler;
use did_sdk::{DelegationAuthorization, DidSdkConfig, DidSdkError, build_did_sdk};
use secrecy::SecretString;

const VALID_OPERATOR: &str = "5CDvHBym6RLoxTdX9MS1acpaDbNxaFagqM5LpBiFGjWT6o1n";
const CHAIN_DID: &str = "did:web:identity.example.com:chain-owner";
const HEX_HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const DELEGATION_HASH: &str =
    "blake2b:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const VC_HASH_2: &str = "blake2b:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

fn config(dir: &Path) -> DidSdkConfig {
    let mut config = DidSdkConfig::default();
    config.vc_storage_path = dir.join("vc");
    config.key_vault.scheme = "memory-keystore".into();
    config.resolved_password = Some(SecretString::from("test".to_string()));
    config
}

#[tokio::test]
async fn issue_authorization_requires_valid_did_and_unprefixed_hex_hash() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&config(dir.path())).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    sdk.generate_did_key().await.unwrap();

    for invalid_did in [
        "did:",
        "did:web:",
        "did:web",
        "did::id",
        "did:WEB:id",
        "did:web: ",
        "did:web:id with space",
    ] {
        let error = sdk
            .sign_issue_authorization(invalid_did, "TestCredential", HEX_HASH, 1)
            .await
            .unwrap_err();
        assert!(
            matches!(error, DidSdkError::InvalidArgument(_)),
            "invalid DID {invalid_did:?} returned {error:?}"
        );
    }

    for invalid_hash in [
        String::new(),
        "blake2b:".to_string() + HEX_HASH,
        HEX_HASH[..63].to_string(),
        "A".repeat(64),
        format!("{HEX_HASH}\n"),
    ] {
        let error = sdk
            .sign_issue_authorization(CHAIN_DID, "TestCredential", &invalid_hash, 1)
            .await
            .unwrap_err();
        assert!(
            matches!(error, DidSdkError::InvalidArgument(_)),
            "invalid vc_hash {invalid_hash:?} returned {error:?}"
        );
    }

    // A three-part DID is accepted and the unprefixed lowercase hash is canonical here.
    let signature = sdk
        .sign_issue_authorization(CHAIN_DID, "TestCredential", HEX_HASH, 1)
        .await
        .unwrap();
    assert_eq!(signature.0.len(), 64);
}

#[tokio::test]
async fn delegation_authorization_requires_blake2b_hash_valid_did_and_valid_ss58_operator() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&config(dir.path())).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    sdk.generate_did_key().await.unwrap();

    for invalid_did in ["did:", "did:web:", "did:web", "did::id", "did:WEB:id"] {
        let error = sdk
            .sign_delegation_authorization(DELEGATION_HASH, invalid_did, VALID_OPERATOR, 1)
            .await
            .unwrap_err();
        assert!(
            matches!(error, DidSdkError::InvalidArgument(_)),
            "invalid delegate_did {invalid_did:?} returned {error:?}"
        );
    }

    for invalid_operator in [
        "",
        "not-an-ss58",
        "5OtherOperator",
        "5GrwvaEF5zXb26Fz9rcQpDWSZ",
    ] {
        let error = sdk
            .sign_delegation_authorization(DELEGATION_HASH, CHAIN_DID, invalid_operator, 1)
            .await
            .unwrap_err();
        assert!(
            matches!(error, DidSdkError::InvalidArgument(_)),
            "invalid delegate_operator {invalid_operator:?} returned {error:?}"
        );
    }

    for invalid_hash in [
        String::new(),
        HEX_HASH.to_string(),
        "blake2b:abc".to_string(),
        DELEGATION_HASH[8..].to_string(),
        format!("blake2b:{}", "A".repeat(64)),
    ] {
        let error = sdk
            .sign_delegation_authorization(&invalid_hash, CHAIN_DID, VALID_OPERATOR, 1)
            .await
            .unwrap_err();
        assert!(
            matches!(error, DidSdkError::InvalidArgument(_)),
            "invalid vc_hash {invalid_hash:?} returned {error:?}"
        );
    }

    let authorization = sdk
        .sign_delegation_authorization(DELEGATION_HASH, CHAIN_DID, VALID_OPERATOR, 1)
        .await
        .unwrap();
    assert_eq!(authorization.vc_hash, DELEGATION_HASH);
    assert_eq!(authorization.delegate_operator, VALID_OPERATOR);
    authorization.verify().unwrap();
}

#[test]
fn delegation_authorization_validates_the_same_field_forms() {
    let valid = DelegationAuthorization {
        version: 1,
        vc_hash: DELEGATION_HASH.into(),
        delegate_did: CHAIN_DID.into(),
        delegate_operator: VALID_OPERATOR.into(),
        timestamp: 1,
        signer_did: "did:key:z6MkSigner".into(),
        signature: vec![0u8; 64],
    };
    valid.to_bytes().unwrap();

    let mut raw_hash = valid.clone();
    raw_hash.vc_hash = HEX_HASH.into();
    assert!(matches!(
        raw_hash.to_bytes(),
        Err(DidSdkError::InvalidArgument(_))
    ));

    let mut bad_operator = valid.clone();
    bad_operator.delegate_operator = "not-an-ss58".into();
    assert!(matches!(
        bad_operator.to_bytes(),
        Err(DidSdkError::InvalidArgument(_))
    ));

    let mut bad_did = valid.clone();
    bad_did.delegate_did = "did:web:".into();
    assert!(matches!(
        bad_did.to_bytes(),
        Err(DidSdkError::InvalidArgument(_))
    ));

    let mut wrong_hash = valid;
    wrong_hash.vc_hash = VC_HASH_2.into();
    assert!(wrong_hash.to_bytes().is_ok());
    assert!(wrong_hash.verify().is_err());
}
