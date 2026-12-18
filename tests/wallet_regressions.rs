//! Wallet and selective-disclosure closure regressions.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::path::Path;
use std::sync::Arc;

use did_sdk::server_request::AutoConfirmHandler;
use did_sdk::{DidSdkConfig, DidSdkError, SelectiveVpRequest, build_did_sdk};
use secrecy::SecretString;
use serde_json::json;

fn config(dir: &Path) -> DidSdkConfig {
    let mut config = DidSdkConfig::default();
    config.vc_storage_path = dir.join("vc");
    config.key_vault.scheme = "memory-keystore".into();
    config.resolved_password = Some(SecretString::from("test".to_string()));
    config
}

#[tokio::test]
async fn build_vp_selective_rejects_duplicate_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&config(dir.path())).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    sdk.generate_did_key().await.unwrap();

    let (vc, disclosures) = sdk
        .issue_selective_vc(
            json!({"type": "IDCardVC", "name": "Alice", "gender": "F"}),
            &["name".into(), "gender".into()],
        )
        .await
        .unwrap();
    sdk.store_vc_with_disclosures(vc.clone(), disclosures)
        .await
        .unwrap();

    let error = sdk
        .build_vp_selective(
            vec![
                SelectiveVpRequest {
                    credential: vc.clone(),
                    disclose: vec!["name".into()],
                },
                SelectiveVpRequest {
                    credential: vc,
                    disclose: vec!["gender".into()],
                },
            ],
            "challenge",
            "example.com",
        )
        .await
        .unwrap_err();
    assert!(
        matches!(error, DidSdkError::DisclosureAmbiguous(_)),
        "duplicate credentials must be rejected by the shared attribution preflight, got {error:?}"
    );
}

#[tokio::test]
async fn a_disclosure_name_present_as_plaintext_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&config(dir.path())).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    sdk.generate_did_key().await.unwrap();

    let (mut vc, disclosures) = sdk
        .issue_selective_vc(
            json!({"type": "IDCardVC", "name": "Alice", "gender": "F"}),
            &["name".into(), "gender".into()],
        )
        .await
        .unwrap();
    // A malicious or buggy issuer can sign both the hash commitment and a plaintext claim.
    vc.credential_subject["name"] = json!("Mallory");

    let error = sdk
        .store_vc_with_disclosures(vc.clone(), disclosures.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(error, DidSdkError::InvalidArgument(_)),
        "store must reject plaintext/disclosure name ambiguity, got {error:?}"
    );

    let error = did_sdk::sd::group_disclosures(&[vc], &disclosures[..1]).unwrap_err();
    assert!(
        matches!(error, DidSdkError::InvalidArgument(_)),
        "VP attribution must reject plaintext/disclosure name ambiguity, got {error:?}"
    );
}

#[tokio::test]
async fn store_vc_preserves_existing_disclosures_under_content_key() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&config(dir.path())).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    sdk.generate_did_key().await.unwrap();

    let (vc, disclosures) = sdk
        .issue_selective_vc(
            json!({"type": "IDCardVC", "name": "Alice", "gender": "F"}),
            &["name".into(), "gender".into()],
        )
        .await
        .unwrap();
    let vc_hash = sdk
        .store_vc_with_disclosures(vc.clone(), disclosures.clone())
        .await
        .unwrap();

    // Re-storing the identical VC through store_vc must not erase its disclosures.
    assert_eq!(sdk.store_vc(vc.clone()).await.unwrap(), vc_hash);
    let (stored, stored_disclosures) = sdk
        .get_vc_with_disclosures(&vc_hash)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored, vc);
    assert_eq!(stored_disclosures, disclosures);
    assert_eq!(
        sdk.list_disclosable_attributes(&vc_hash).await.unwrap(),
        vec!["gender".to_string(), "name".to_string()]
    );

    // A different VC has a different content key; it must not replace the
    // selective bundle or erase its disclosures.
    let mut conflicting = vc.clone();
    conflicting.credential_subject["extra"] = json!("changed");
    let conflicting_hash = sdk.store_vc(conflicting).await.unwrap();
    assert_ne!(conflicting_hash, vc_hash);
    let (stored, stored_disclosures) = sdk
        .get_vc_with_disclosures(&vc_hash)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored, vc);
    assert_eq!(stored_disclosures, disclosures);
}
