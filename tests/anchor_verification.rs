//! Anchor lifecycle and VC-binding tests.
//!
//! AnchorProof verification itself is covered through the two-stage
//! [`did_sdk::AnchorVerifier`] in `anchor_verifier.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use did_sdk::{
    AnchorRecord, AnchorSubject, AnchorType, AnchorVerificationError, VerifiableCredential,
    anchor_payload_hash, verify_anchor_active, verify_vc_anchor_binding,
};

fn vc(anchor_id: &str, issuer: &str) -> VerifiableCredential {
    VerifiableCredential {
        context: vec!["https://www.w3.org/ns/credentials/v2".into()],
        id: "urn:uuid:anchor-test".into(),
        types: vec!["VerifiableCredential".into(), "EmailBindingVC".into()],
        issuer: issuer.into(),
        issuance_date: "2026-01-01T00:00:00Z".into(),
        expiration_date: None,
        credential_subject: serde_json::json!({"id": "did:key:subject"}),
        credential_status: None,
        proof: None,
        anchor_id: Some(anchor_id.into()),
        host_proof: None,
    }
}

fn record(anchor_id: &str, payload_hash: &str, issuer: &str) -> AnchorRecord {
    AnchorRecord {
        anchor_id: anchor_id.into(),
        anchor_type: AnchorType::IssuedVc,
        submitter_id: 1,
        issuer_did: issuer.into(),
        delegated_by_did: None,
        payload_hash: payload_hash.into(),
        revoked: false,
        created_at: 1,
        valid_until: 0,
        subject: Some(AnchorSubject::Email("alice@example.com".into())),
        public_payload: None,
        service_id: None,
        profile: None,
        issuer_host: None,
        issuer_host_proof: None,
        subject_host: None,
    }
}

#[test]
fn validates_anchor_lifecycle() {
    let mut anchor = record("anchor:1", "blake2b:aa", "did:web:issuer.example");

    verify_anchor_active(&anchor, 10).unwrap();

    anchor.valid_until = 100;
    verify_anchor_active(&anchor, 99).unwrap();
    assert!(matches!(
        verify_anchor_active(&anchor, 100),
        Err(AnchorVerificationError::AnchorExpired(id)) if id == "anchor:1"
    ));

    anchor.valid_until = 0;
    anchor.revoked = true;
    assert!(matches!(
        verify_anchor_active(&anchor, 10),
        Err(AnchorVerificationError::AnchorRevoked(id)) if id == "anchor:1"
    ));
}

#[test]
fn verifies_vc_anchor_binding() {
    let issuer = "did:web:issuer.example";
    let vc = vc("anchor:1", issuer);
    let payload_hash = anchor_payload_hash(&vc).unwrap();
    let anchor = record("anchor:1", &payload_hash, issuer);

    verify_vc_anchor_binding(&vc, &anchor).unwrap();

    let mut missing = vc.clone();
    missing.anchor_id = None;
    assert_eq!(
        verify_vc_anchor_binding(&missing, &anchor),
        Err(AnchorVerificationError::CredentialAnchorMissing)
    );

    let mut wrong_id = vc.clone();
    wrong_id.anchor_id = Some("anchor:2".into());
    assert!(matches!(
        verify_vc_anchor_binding(&wrong_id, &anchor),
        Err(AnchorVerificationError::AnchorIdMismatch { .. })
    ));

    let mut wrong_type = anchor.clone();
    wrong_type.anchor_type = AnchorType::EmailBinding;
    assert!(matches!(
        verify_vc_anchor_binding(&vc, &wrong_type),
        Err(AnchorVerificationError::AnchorTypeMismatch { .. })
    ));

    let mut wrong_issuer = vc.clone();
    wrong_issuer.issuer = "did:web:other.example".into();
    assert!(matches!(
        verify_vc_anchor_binding(&wrong_issuer, &anchor),
        Err(AnchorVerificationError::IssuerMismatch { .. })
    ));

    let mut wrong_hash = anchor;
    wrong_hash.payload_hash = "blake2b:00".into();
    assert!(matches!(
        verify_vc_anchor_binding(&vc, &wrong_hash),
        Err(AnchorVerificationError::PayloadHashMismatch { .. })
    ));
}
