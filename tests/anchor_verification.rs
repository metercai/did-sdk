//! Anchor evidence verification tests.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use did_sdk::keyvault_core::crypto::{
    ed25519::sign_with_seed, ed25519_dalek::SigningKey, encode_did_key,
};
use did_sdk::{
    AnchorProof, AnchorRecord, AnchorSubject, AnchorType, AnchorVerificationError, AttestedAnchor,
    TrustAnchorStore, VerifiableCredential, anchor_payload_hash, verify_anchor_active,
    verify_attested_anchor, verify_attested_vc_anchor, verify_vc_anchor_binding,
};

const SIGNER_SEED: [u8; 32] = [0x33; 32];
const OTHER_SEED: [u8; 32] = [0x44; 32];
const NONCE: &str = "bm9uY2U";

fn signer_did(seed: &[u8; 32]) -> String {
    let signing_key = SigningKey::from_bytes(seed);
    encode_did_key(&signing_key.verifying_key().to_bytes())
}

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

fn make_attested(record: &AnchorRecord, seed: &[u8; 32]) -> AttestedAnchor {
    let anchor_json = serde_json::to_string(record).unwrap();
    let seed_signer = signer_did(seed);
    let input = format!("AnchorAttestation-v1\n{NONCE}\n1700000000\n{anchor_json}");
    AttestedAnchor {
        anchor_json,
        proof: AnchorProof {
            version: 1,
            nonce: NONCE.into(),
            attested_at: 1_700_000_000,
            signer: seed_signer,
            signature: hex::encode(sign_with_seed(seed, input.as_bytes())),
        },
    }
}

#[test]
fn verifies_a_valid_attestation() {
    let signer = signer_did(&SIGNER_SEED);
    let record = record("anchor:1", "blake2b:aa", "did:web:issuer.example");
    let attested = make_attested(&record, &SIGNER_SEED);

    let verified = verify_attested_anchor(&attested, "anchor:1", NONCE, &signer).unwrap();
    assert_eq!(verified, record);
}

#[test]
fn rejects_bad_proof_binding() {
    let signer = signer_did(&SIGNER_SEED);
    let record = record("anchor:1", "blake2b:aa", "did:web:issuer.example");
    let valid = make_attested(&record, &SIGNER_SEED);

    let mut wrong_version = valid.clone();
    wrong_version.proof.version = 2;
    assert_eq!(
        verify_attested_anchor(&wrong_version, "anchor:1", NONCE, &signer),
        Err(AnchorVerificationError::UnsupportedVersion(2))
    );

    assert_eq!(
        verify_attested_anchor(&valid, "anchor:1", "other", &signer),
        Err(AnchorVerificationError::NonceMismatch)
    );

    assert!(matches!(
        verify_attested_anchor(&valid, "anchor:1", NONCE, &signer_did(&OTHER_SEED)),
        Err(AnchorVerificationError::SignerMismatch { .. })
    ));

    assert_eq!(
        verify_attested_anchor(&valid, "anchor:2", NONCE, &signer),
        Err(AnchorVerificationError::AnchorIdMismatch {
            expected: "anchor:2".into(),
            actual: "anchor:1".into(),
        })
    );

    let mut tampered = valid.clone();
    tampered.anchor_json = tampered.anchor_json.replace("blake2b:aa", "blake2b:bb");
    assert!(matches!(
        verify_attested_anchor(&tampered, "anchor:1", NONCE, &signer),
        Err(AnchorVerificationError::InvalidProof(_))
    ));

    let mut malformed = valid;
    malformed.anchor_json = "not-json".into();
    assert!(matches!(
        verify_attested_anchor(&malformed, "anchor:1", NONCE, &signer),
        Err(AnchorVerificationError::InvalidAnchorJson(_))
    ));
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

#[test]
fn verifies_composed_vc_anchor_evidence() {
    let issuer = "did:web:issuer.example";
    let credential = vc("anchor:1", issuer);
    let payload_hash = anchor_payload_hash(&credential).unwrap();
    let anchor = record("anchor:1", &payload_hash, issuer);
    let attested = make_attested(&anchor, &SIGNER_SEED);
    let signer = signer_did(&SIGNER_SEED);

    let verified = verify_attested_vc_anchor(&attested, &credential, NONCE, &signer, 10).unwrap();
    assert_eq!(verified, anchor);

    let mut revoked = anchor;
    revoked.revoked = true;
    let attested = make_attested(&revoked, &SIGNER_SEED);
    assert!(matches!(
        verify_attested_vc_anchor(&attested, &credential, NONCE, &signer, 10),
        Err(AnchorVerificationError::AnchorRevoked(_))
    ));
}

#[test]
fn trust_store_is_source_bound_and_multi_root() {
    let signer_a = signer_did(&SIGNER_SEED);
    let signer_b = signer_did(&OTHER_SEED);
    let record = record("anchor:1", "blake2b:aa", "did:web:issuer.example");
    let attested_a = make_attested(&record, &SIGNER_SEED);
    let attested_b = make_attested(&record, &OTHER_SEED);

    let mut store = TrustAnchorStore::new();
    store.insert_signer("source-a", &signer_a).unwrap();
    store.insert_signer("source-a", &signer_b).unwrap();
    store.insert_signer("source-b", &signer_b).unwrap();

    assert_eq!(store.signers("source-a").unwrap().len(), 2);
    store
        .verify_attested_anchor("source-a", &attested_a, "anchor:1", NONCE)
        .unwrap();
    store
        .verify_attested_anchor("source-a", &attested_b, "anchor:1", NONCE)
        .unwrap();
    store
        .verify_attested_anchor_with_signer("source-a", &signer_b, &attested_b, "anchor:1", NONCE)
        .unwrap();
    assert!(matches!(
        store.verify_attested_anchor_with_signer(
            "source-b",
            &signer_a,
            &attested_a,
            "anchor:1",
            NONCE
        ),
        Err(AnchorVerificationError::UntrustedSigner { .. })
    ));
    assert!(matches!(
        store.verify_attested_anchor_with_signer(
            "source-a",
            &signer_a,
            &attested_b,
            "anchor:1",
            NONCE
        ),
        Err(AnchorVerificationError::SignerMismatch { .. })
    ));
    assert_eq!(
        store.verify_attested_anchor("source-b", &attested_a, "anchor:1", NONCE),
        Err(AnchorVerificationError::UntrustedSigner {
            source_id: "source-b".into(),
            signer: signer_a.clone(),
        })
    );
    assert_eq!(
        store.verify_attested_anchor("source-c", &attested_a, "anchor:1", NONCE),
        Err(AnchorVerificationError::NoTrustedSigner("source-c".into()))
    );

    assert!(matches!(
        store.insert_signer("source-c", "did:key:not-a-key"),
        Err(AnchorVerificationError::InvalidTrustAnchor(_))
    ));
    assert!(matches!(
        store.insert_signer("", &signer_a),
        Err(AnchorVerificationError::InvalidTrustAnchor(_))
    ));
    assert!(store.remove_signer("source-a", &signer_a));
    assert!(store.remove_signer("source-a", &signer_b));
    assert!(!store.remove_signer("source-a", &signer_a));
}

#[test]
fn trust_store_round_trips_through_json() {
    let signer = signer_did(&SIGNER_SEED);
    let mut store = TrustAnchorStore::new();
    store.insert_signer("source-a", &signer).unwrap();

    let json = serde_json::to_string(&store).unwrap();
    let restored: TrustAnchorStore = serde_json::from_str(&json).unwrap();
    assert_eq!(restored, store);
    assert!(restored.signers("source-a").unwrap().contains(&signer));
}
