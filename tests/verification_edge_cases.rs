//! Verification edge cases: strict RFC3339 expiration/issuance handling,
//! domain coverage, challenge and verification-method binding.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use did_sdk::server_request::AutoConfirmHandler;
use did_sdk::{
    DidSdk, DidSdkConfig, Proof, SigningContext, VerifiableCredential, VerificationReason,
    build_did_sdk,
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

fn context() -> SigningContext {
    SigningContext {
        purpose: "verification-edge".into(),
        payload_summary: "re-sign VC".into(),
        requestor: None,
    }
}

/// Re-sign a VC after mutating a signed field, using only public API.
async fn resign_vc(sdk: &DidSdk, vc: &mut VerifiableCredential) {
    let subject_did = vc
        .credential_subject
        .get("id")
        .and_then(|value| value.as_str())
        .unwrap_or(&vc.issuer)
        .to_string();
    let vc_type = vc
        .types
        .last()
        .cloned()
        .unwrap_or_else(|| "SelfAssertedCredential".into());
    let hash = did_sdk::vc_hash_without_proof(vc).unwrap();
    let input = did_sdk::keyvault_core::signing_input::issued_vc_v1(
        &vc.issuer,
        &subject_did,
        &vc_type,
        &hash,
    );
    let signature = sdk
        .sign_with_did(&vc.issuer, &input, context())
        .await
        .unwrap();
    vc.proof = Some(Proof {
        type_: "Ed25519Signature2020".into(),
        created: 1,
        verification_method: format!("{}#key-1", vc.issuer),
        jws: did_sdk::keyvault_core::crypto::base58::encode(&signature.0),
    });
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = if month <= 2 { year + 1 } else { year };
    (year, month as u32, day as u32)
}

fn format_rfc3339(unix_secs: i64, offset_minutes: i64, fraction: Option<&str>) -> String {
    let local = unix_secs + offset_minutes * 60;
    let days = local.div_euclid(86_400);
    let secs_of_day = local.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let (sign, absolute_offset) = if offset_minutes >= 0 {
        ('+', offset_minutes)
    } else {
        ('-', -offset_minutes)
    };
    let suffix = if offset_minutes == 0 {
        "Z".to_string()
    } else {
        format!(
            "{sign}{:02}:{:02}",
            absolute_offset / 60,
            absolute_offset % 60
        )
    };
    let fraction = fraction
        .map(|value| format!(".{value}"))
        .unwrap_or_default();
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}{fraction}{suffix}")
}

#[tokio::test]
async fn expiration_uses_strict_rfc3339_instant_comparison() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&config(dir.path())).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    sdk.generate_did_key().await.unwrap();
    let mut vc = sdk
        .issue_self_asserted_vc(json!({"type": "TestCredential", "name": "Alice"}))
        .await
        .unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    vc.expiration_date = Some("not-a-date".into());
    resign_vc(sdk.as_ref(), &mut vc).await;
    let result = sdk.verify_vc(&vc).await.unwrap();
    assert!(!result.verified);
    assert_eq!(
        result.reason,
        Some(VerificationReason::ExpirationDateInvalid)
    );

    vc.expiration_date = Some("2000-01-01T00:00:00Z".into());
    resign_vc(sdk.as_ref(), &mut vc).await;
    let result = sdk.verify_vc(&vc).await.unwrap();
    assert!(!result.verified);
    assert_eq!(result.reason, Some(VerificationReason::Expired));

    // Already expired in UTC, but its +14:00 wall clock is later than now.
    // The old lexicographic comparison accepted this.
    vc.expiration_date = Some(format_rfc3339(now - 3_600, 14 * 60, None));
    resign_vc(sdk.as_ref(), &mut vc).await;
    let result = sdk.verify_vc(&vc).await.unwrap();
    assert!(!result.verified, "offset expiration was accepted");
    assert_eq!(result.reason, Some(VerificationReason::Expired));

    // Still valid in UTC, but its -12:00 wall clock is earlier than now.
    // The old lexicographic comparison rejected this.
    let future = now + 3_600;
    vc.expiration_date = Some(format_rfc3339(future, -12 * 60, None));
    resign_vc(sdk.as_ref(), &mut vc).await;
    let result = sdk.verify_vc(&vc).await.unwrap();
    assert!(
        result.verified,
        "offset expiration was rejected: {:?}",
        result.reason
    );
    assert_eq!(result.reason, None);

    vc.expiration_date = Some(format_rfc3339(future, 0, Some("123456789")));
    resign_vc(sdk.as_ref(), &mut vc).await;
    let result = sdk.verify_vc(&vc).await.unwrap();
    assert!(
        result.verified,
        "fractional expiration was rejected: {:?}",
        result.reason
    );

    vc.expiration_date = Some("2099-01-01T00:00:00+25:00".into());
    resign_vc(sdk.as_ref(), &mut vc).await;
    let result = sdk.verify_vc(&vc).await.unwrap();
    assert!(!result.verified);
    assert_eq!(
        result.reason,
        Some(VerificationReason::ExpirationDateInvalid)
    );
}

#[tokio::test]
async fn vp_domain_is_signed_and_bound_to_the_holder_proof() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&config(dir.path())).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    sdk.generate_did_key().await.unwrap();
    let vc = sdk
        .issue_self_asserted_vc(json!({"type": "TestCredential", "name": "Alice"}))
        .await
        .unwrap();
    let vp = sdk
        .build_vp(vec![vc.clone()], "challenge", "example.com")
        .await
        .unwrap();
    assert_eq!(vp.domain, "example.com");
    assert!(sdk.verify_vp(&vp, "challenge").await.unwrap().verified);

    // Contract helper check: domain is part of the shared signing input.
    let vc_hashes = vec![did_sdk::vc_hash(&vc).unwrap()];
    let expected_input = did_sdk::keyvault_core::signing_input::vp_v1(
        &vp.holder,
        "challenge",
        "example.com",
        &vc_hashes,
    );
    let other_domain_input = did_sdk::keyvault_core::signing_input::vp_v1(
        &vp.holder,
        "challenge",
        "evil.example",
        &vc_hashes,
    );
    assert_ne!(expected_input, other_domain_input);
    assert!(
        String::from_utf8(expected_input)
            .unwrap()
            .contains("example.com")
    );

    // Challenge mismatch is reported as a structured failure reason.
    let mismatch = sdk.verify_vp(&vp, "other-challenge").await.unwrap();
    assert!(!mismatch.verified);
    assert_eq!(mismatch.reason, Some(VerificationReason::ChallengeMismatch));

    // Changing the domain without re-signing invalidates the holder proof.
    let mut tampered_domain = vp.clone();
    tampered_domain.domain = "evil.example".into();
    let result = sdk.verify_vp(&tampered_domain, "challenge").await.unwrap();
    assert!(!result.verified);

    // Verification methods must be present in the DID document.
    let mut wrong_method = vp.clone();
    wrong_method.proof.as_mut().unwrap().verification_method = format!("{}#missing", vp.holder);
    let result = sdk.verify_vp(&wrong_method, "challenge").await.unwrap();
    assert!(!result.verified);
    assert_eq!(
        result.reason,
        Some(VerificationReason::VerificationMethodInvalid)
    );
}

#[tokio::test]
async fn proof_created_is_documented_as_advisory_and_not_covered_by_the_signature() {
    // Contract note: IssuedVc-v1/VP-v1 sign the VC/VP body and holder fields, not
    // `Proof.created`. This test locks the current behavior: mutating `created`
    // must not change the verification result. If proof options are ever bound
    // into a new signing object, this test must change together with the contract.
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&config(dir.path())).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    sdk.generate_did_key().await.unwrap();
    let vc = sdk
        .issue_self_asserted_vc(json!({"type": "TestCredential", "name": "Alice"}))
        .await
        .unwrap();

    let mut mutated_vc = vc.clone();
    mutated_vc.proof.as_mut().unwrap().created = 0;
    assert!(
        sdk.verify_vc(&mutated_vc).await.unwrap().verified,
        "Proof.created is currently outside the signed issuer proof"
    );
    mutated_vc.proof.as_mut().unwrap().created = u64::MAX;
    assert!(
        sdk.verify_vc(&mutated_vc).await.unwrap().verified,
        "Proof.created is currently outside the signed issuer proof"
    );

    let vp = sdk
        .build_vp(vec![vc], "challenge", "example.com")
        .await
        .unwrap();
    let mut mutated_vp = vp.clone();
    mutated_vp.proof.as_mut().unwrap().created = 0;
    assert!(
        sdk.verify_vp(&mutated_vp, "challenge")
            .await
            .unwrap()
            .verified,
        "Proof.created is currently outside the signed holder proof"
    );
}
