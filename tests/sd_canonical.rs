//! Selective-disclosure v2 canonicalization regressions and per-VC attribution.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::path::Path;
use std::sync::Arc;

use did_sdk::keyvault_core::sd::base64url_encode;
use did_sdk::server_request::AutoConfirmHandler;
use did_sdk::{
    DidSdkConfig, DidSdkError, Disclosure, SelectiveVpRequest, VerifiableCredential,
    VerifiablePresentation, build_did_sdk,
};
use secrecy::SecretString;
use serde_json::json;

fn config(dir: &Path) -> DidSdkConfig {
    let mut config = DidSdkConfig::default();
    config.vc_storage_path = dir.join("vc");
    config.key_vault.scheme = "memory-keystore".into();
    config.resolved_password = Some(SecretString::from("test".to_string()));
    config
}

fn fixed_salt() -> String {
    base64url_encode(&[7u8; 16])
}

#[test]
fn disclosure_hash_binds_name_value_boundary() {
    let salt = fixed_salt();
    // Old v1 concatenation collision: b64("foo")+b64("Alice") == b64("fooAli")+b64("ce").
    let first = Disclosure {
        salt: salt.clone(),
        name: "foo".into(),
        value: json!("Alice"),
    };
    let second = Disclosure {
        salt,
        name: "fooAli".into(),
        value: json!("ce"),
    };
    assert_ne!(
        first.hash_string().unwrap(),
        second.hash_string().unwrap(),
        "v2 hash must not allow moving the name/value boundary"
    );
}

#[test]
fn disclosure_hash_preserves_json_types() {
    let salt = fixed_salt();
    for (string_value, typed_value) in [
        ("false", json!(false)),
        ("true", json!(true)),
        ("null", json!(null)),
        ("123", json!(123)),
        ("[1]", json!([1])),
    ] {
        let as_string = Disclosure {
            salt: salt.clone(),
            name: "value".into(),
            value: json!(string_value),
        };
        let as_json = Disclosure {
            salt: salt.clone(),
            name: "value".into(),
            value: typed_value,
        };
        assert_ne!(
            as_string.hash_string().unwrap(),
            as_json.hash_string().unwrap(),
            "string {string_value:?} must not collide with a non-string JSON value"
        );
    }
}

#[test]
fn disclosure_hash_requires_canonical_16_byte_salt() {
    for salt in [base64url_encode(&[0u8; 15]), base64url_encode(&[0u8; 17])] {
        let disclosure = Disclosure {
            salt,
            name: "name".into(),
            value: json!("Alice"),
        };
        assert!(matches!(
            disclosure.hash_string(),
            Err(DidSdkError::InvalidArgument(_))
        ));
    }

    let padded = format!("{}=", fixed_salt());
    let disclosure = Disclosure {
        salt: padded,
        name: "name".into(),
        value: json!("Alice"),
    };
    assert!(disclosure.hash_string().is_err());
}

#[tokio::test]
async fn old_sd_algorithm_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&config(dir.path())).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    sdk.generate_did_key().await.unwrap();
    let (mut vc, _) = sdk
        .issue_selective_vc(
            json!({"type": "TestCredential", "name": "Alice"}),
            &["name".into()],
        )
        .await
        .unwrap();
    vc.credential_subject["_sd_alg"] = json!("sha-256");
    assert!(matches!(
        sdk.verify_vc(&vc).await,
        Err(DidSdkError::SdAlgUnsupported(_))
    ));
}

#[tokio::test]
async fn per_vc_disclosure_attribution_allows_same_name_across_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&config(dir.path())).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    sdk.generate_did_key().await.unwrap();

    let (vc_a, disclosures_a) = sdk
        .issue_selective_vc(
            json!({"type": "TestCredential", "name": "Alice", "role": "private"}),
            &["name".into()],
        )
        .await
        .unwrap();
    let (vc_b, disclosures_b) = sdk
        .issue_selective_vc(
            json!({"type": "TestCredential", "name": "Bob", "role": "private"}),
            &["name".into()],
        )
        .await
        .unwrap();
    sdk.store_vc_with_disclosures(vc_a.clone(), disclosures_a)
        .await
        .unwrap();
    sdk.store_vc_with_disclosures(vc_b.clone(), disclosures_b)
        .await
        .unwrap();

    let vp = sdk
        .build_vp_selective(
            vec![
                SelectiveVpRequest {
                    credential: vc_a,
                    disclose: vec!["name".into()],
                },
                SelectiveVpRequest {
                    credential: vc_b,
                    disclose: vec!["name".into()],
                },
            ],
            "challenge",
            "example.com",
        )
        .await
        .unwrap();

    let result = sdk.verify_vp(&vp, "challenge").await.unwrap();
    assert!(result.verified, "reason: {:?}", result.reason);
    assert_eq!(result.disclosure_count, 2);
    assert_eq!(result.credential_disclosures.len(), 2);
    assert_eq!(result.credential_disclosures[0].len(), 1);
    assert_eq!(result.credential_disclosures[0][0].name, "name");
    assert_eq!(result.credential_disclosures[0][0].value, json!("Alice"));
    assert_eq!(result.credential_disclosures[1].len(), 1);
    assert_eq!(result.credential_disclosures[1][0].name, "name");
    assert_eq!(result.credential_disclosures[1][0].value, json!("Bob"));

    // Repeating the same disclosure name within one credential is rejected.
    let mut duplicate = vp.clone();
    let repeated = duplicate.disclosures.as_ref().unwrap()[0].clone();
    duplicate.disclosures.as_mut().unwrap().push(repeated);
    assert!(matches!(
        sdk.verify_vp(&duplicate, "challenge").await,
        Err(DidSdkError::DisclosureDuplicate(_))
    ));
}

#[tokio::test]
async fn disclosure_matching_multiple_credentials_is_ambiguous() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&config(dir.path())).unwrap();
    let did = sdk.generate_did_key().await.unwrap();

    let disclosure = Disclosure {
        salt: fixed_salt(),
        name: "name".into(),
        value: json!("Alice"),
    };
    let hash = disclosure.hash_string().unwrap();
    let make_vc = |id: &str| VerifiableCredential {
        context: vec!["https://www.w3.org/ns/credentials/v2".into()],
        id: id.to_string(),
        types: vec!["VerifiableCredential".into(), "TestCredential".into()],
        issuer: did.clone(),
        issuance_date: "2025-01-01T00:00:00Z".into(),
        expiration_date: None,
        credential_subject: json!({
            "id": did,
            "_sd": [&hash],
            "_sd_alg": "sha-256-v2",
        }),
        credential_status: None,
        proof: None,
        anchor_id: Some(id.to_string()),
        host_proof: None,
    };
    let vp = VerifiablePresentation {
        context: vec!["https://www.w3.org/ns/credentials/v2".into()],
        types: vec!["VerifiablePresentation".into()],
        holder: did.clone(),
        verifiable_credential: vec![make_vc("urn:vc:ambiguous-1"), make_vc("urn:vc:ambiguous-2")],
        challenge: "challenge".into(),
        domain: "example.com".into(),
        disclosures: Some(vec![disclosure]),
        proof: None,
    };

    assert!(matches!(
        sdk.verify_vp(&vp, "challenge").await,
        Err(DidSdkError::DisclosureAmbiguous(_))
    ));
}
