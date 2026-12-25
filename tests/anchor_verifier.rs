//! Two-stage Anchor verifier tests through the public API.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashSet;

use did_sdk::host::{HOST_EXECUTION_PROOF_PROFILE, HostExecutionProof, HostRef};
use did_sdk::keyvault_core::crypto::{
    ed25519::sign_with_seed, ed25519_dalek::SigningKey, encode_did_key,
};
use did_sdk::{
    ANCHOR_EMAIL_BINDING_ISSUE_PURPOSE, ANCHOR_PROOF_V1_DOMAIN, AnchorClaimContext,
    AnchorClaimError, AnchorClaimKey, AnchorClaimVerifier, AnchorError, AnchorEvidence,
    AnchorHostEvidenceClaims, AnchorProof, AnchorProofError, AnchorProofRoots,
    AnchorProofV1Verifier, AnchorRecord, AnchorSubject, AnchorType, AnchorVerificationError,
    AnchorVerifier, EMAIL_BINDING_PROFILE, EmailBindingClaim, EmailBindingClaimVerifier,
    Expectation, IssuedVcClaim, IssuedVcClaimVerifier, VerifiableCredential, anchor_payload_hash,
    anchor_proof_v1_signing_input,
};

const SIGNER_SEED: [u8; 32] = [0x51; 32];
const OTHER_SEED: [u8; 32] = [0x52; 32];
const NONCE: &str = "anchor-verifier-nonce";
const ATTESTED_AT: u64 = 1_700_000_000;
const NOW: u64 = 1_700_000_100;
const ISSUER: &str = "did:web:issuer.example";

fn signer_did(seed: &[u8; 32]) -> String {
    let signing_key = SigningKey::from_bytes(seed);
    encode_did_key(&signing_key.verifying_key().to_bytes())
}

fn roots(seed: &[u8; 32]) -> AnchorProofRoots {
    AnchorProofRoots::from_dids([signer_did(seed)]).unwrap()
}

fn expectation(anchor_id: &str) -> Expectation {
    Expectation::new(anchor_id, NONCE)
}

fn evidence_for_json(anchor_json: String, seed: &[u8; 32]) -> AnchorEvidence {
    let signing_input = anchor_proof_v1_signing_input(NONCE, ATTESTED_AT, &anchor_json);
    AnchorEvidence {
        anchor_json,
        proof: AnchorProof {
            version: 1,
            nonce: NONCE.into(),
            attested_at: ATTESTED_AT,
            signer: signer_did(seed),
            signature: hex::encode(sign_with_seed(seed, &signing_input)),
        },
    }
}

fn evidence(record: &AnchorRecord, seed: &[u8; 32]) -> AnchorEvidence {
    evidence_for_json(serde_json::to_string(record).unwrap(), seed)
}

fn issued_vc(anchor_id: &str) -> VerifiableCredential {
    VerifiableCredential {
        context: vec!["https://www.w3.org/ns/credentials/v2".into()],
        id: "urn:uuid:anchor-verifier-vc".into(),
        types: vec!["VerifiableCredential".into(), "EmailBindingVC".into()],
        issuer: ISSUER.into(),
        issuance_date: "2026-01-01T00:00:00Z".into(),
        expiration_date: None,
        credential_subject: serde_json::json!({"id": "did:key:subject"}),
        credential_status: None,
        proof: None,
        anchor_id: Some(anchor_id.into()),
        host_proof: None,
    }
}

fn issued_vc_fixture() -> (VerifiableCredential, AnchorRecord) {
    let anchor_id = "anchor:issued-vc";
    let vc = issued_vc(anchor_id);
    let record = AnchorRecord {
        anchor_id: anchor_id.into(),
        anchor_type: AnchorType::IssuedVc,
        submitter_id: 1,
        issuer_did: ISSUER.into(),
        delegated_by_did: None,
        payload_hash: anchor_payload_hash(&vc).unwrap(),
        revoked: false,
        created_at: 1,
        valid_until: 0,
        subject: None,
        public_payload: None,
        service_id: None,
        profile: None,
        issuer_host: None,
        issuer_host_proof: None,
        subject_host: None,
    };
    (vc, record)
}

fn plain_record(anchor_type: AnchorType, profile: Option<&str>) -> AnchorRecord {
    AnchorRecord {
        anchor_id: "anchor:plain".into(),
        anchor_type,
        submitter_id: 1,
        issuer_did: ISSUER.into(),
        delegated_by_did: None,
        payload_hash: "blake2b:00".into(),
        revoked: false,
        created_at: 1,
        valid_until: 0,
        subject: Some(AnchorSubject::Email("alice@example.com".into())),
        public_payload: None,
        service_id: None,
        profile: profile.map(str::to_string),
        issuer_host: None,
        issuer_host_proof: None,
        subject_host: None,
    }
}

const EMAIL_BINDING_V2_PROFILE: &str = EMAIL_BINDING_PROFILE;
const ADDRESS_DID: &str = "did:key:z6MkEmail";
const EMAIL: &str = "alice@example.com";
const KEY_AGREEMENT_PUBLIC_KEY: &str = "foWHoS3zKhJZPeXs5xtCqo157CAUMFqFKcMatb_uuhg";
const OTHER_KEY_AGREEMENT_PUBLIC_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
const SUBJECT_HOST: &str = "host_d9f70bfb2b1d7edfe928d6e20cb4419ddd672032db1a97101f12665efc6d04f8";
const HOST_SEED: [u8; 32] = [0x71; 32];

fn email_binding_context<'a>(
    did: &'a str,
    email: &'a str,
    key_agreement_public_key: &'a str,
) -> AnchorClaimContext<'a> {
    AnchorClaimContext::EmailBinding {
        did,
        email,
        key_agreement_public_key,
    }
}

fn sign_email_binding_host_evidence(record: &mut AnchorRecord) {
    let host_ref = HostRef {
        host_id: format!("host_{}", "44".repeat(32)),
        host_did: signer_did(&HOST_SEED),
        host_key_binding_hash: format!("blake2b:{}", "55".repeat(32)),
        generation: 1,
    };
    record.issuer_host = Some(host_ref.clone());
    let claims = AnchorHostEvidenceClaims::from_record(record).unwrap();
    let input = claims.signing_input(EMAIL_BINDING_PROFILE).unwrap();
    let mut proof = HostExecutionProof {
        profile: HOST_EXECUTION_PROOF_PROFILE.into(),
        purpose: ANCHOR_EMAIL_BINDING_ISSUE_PURPOSE.into(),
        payload_hash: did_sdk::host::proof::payload_hash(&input),
        host_id: host_ref.host_id.clone(),
        host_did: host_ref.host_did.clone(),
        host_key_binding_hash: host_ref.host_key_binding_hash.clone(),
        generation: 1,
        issued_at: 1_700_000_000,
        nonce: "ab".repeat(32),
        signature: Vec::new(),
    };
    proof.signature = sign_with_seed(&HOST_SEED, &proof.signing_input());
    record.issuer_host_proof = Some(proof);
}

fn email_binding_record(anchor_id: &str) -> AnchorRecord {
    let preimage = did_sdk::anchor_claim::email_binding_preimage(
        ADDRESS_DID,
        EMAIL,
        ISSUER,
        KEY_AGREEMENT_PUBLIC_KEY,
    )
    .unwrap();
    let mut record = AnchorRecord {
        anchor_id: anchor_id.into(),
        anchor_type: AnchorType::EmailBinding,
        submitter_id: 1,
        issuer_did: ISSUER.into(),
        delegated_by_did: None,
        payload_hash: did_sdk::anchor_claim::payload_hash(&preimage),
        revoked: false,
        created_at: 1,
        valid_until: 0,
        subject: Some(AnchorSubject::Email(EMAIL.into())),
        public_payload: Some(serde_json::json!({
            "did": ADDRESS_DID,
            "keyAgreementPublicKey": KEY_AGREEMENT_PUBLIC_KEY,
        })),
        service_id: Some("service:test".into()),
        profile: Some(EMAIL_BINDING_PROFILE.into()),
        issuer_host: None,
        issuer_host_proof: None,
        subject_host: Some(SUBJECT_HOST.into()),
    };
    sign_email_binding_host_evidence(&mut record);
    record
}

fn verifier_with_issued_vc(seed: &[u8; 32]) -> AnchorVerifier {
    let mut verifier = AnchorVerifier::new(roots(seed));
    verifier
        .register_claim_verifier(Box::new(IssuedVcClaimVerifier))
        .unwrap();
    verifier
}

#[test]
fn valid_proof_and_explicitly_registered_claim_succeeds() {
    let (vc, record) = issued_vc_fixture();
    let evidence = evidence(&record, &SIGNER_SEED);
    let expected = expectation(&record.anchor_id);
    let ctx = AnchorClaimContext::IssuedVc { vc: &vc };

    let mut verifier = AnchorVerifier::new(roots(&SIGNER_SEED));
    assert_eq!(
        verifier
            .verify(&evidence, &expected, &ctx, NOW)
            .unwrap_err(),
        AnchorError::UnsupportedClaimKey(AnchorClaimKey::new(AnchorType::IssuedVc, None))
    );

    verifier
        .register_claim_verifier(Box::new(IssuedVcClaimVerifier))
        .unwrap();
    let verified = verifier.verify(&evidence, &expected, &ctx, NOW).unwrap();
    assert_eq!(verified.record(), &record);
    assert_eq!(
        verified.claim_key(),
        AnchorClaimKey::new(AnchorType::IssuedVc, None)
    );
    assert_eq!(verified.claim_as::<IssuedVcClaim>().unwrap().vc_id, vc.id);
    assert_eq!(verified.into_record(), record);
}

#[test]
fn default_registry_only_has_the_available_default_claims_and_proof_v1() {
    let verifier = AnchorVerifier::new(roots(&SIGNER_SEED));
    assert_eq!(verifier.proof_versions().collect::<Vec<_>>(), vec![1]);

    let keys: HashSet<AnchorClaimKey> = verifier.claim_keys().collect();
    assert_eq!(
        keys,
        HashSet::from([
            AnchorClaimKey::new(
                AnchorType::EmailBinding,
                Some(EMAIL_BINDING_V2_PROFILE.into())
            ),
            AnchorClaimKey::new(
                AnchorType::DomainControl,
                Some("anchor.domain-control/v1".into())
            ),
            AnchorClaimKey::new(
                AnchorType::HostIdentityAnchor,
                Some("host.identity-anchor/v1".into())
            ),
        ])
    );
    assert!(!keys.contains(&AnchorClaimKey::new(
        AnchorType::EmailBinding,
        Some("anchor.email-binding/v1".into())
    )));
    assert!(!keys.contains(&AnchorClaimKey::new(AnchorType::IssuedVc, None)));
}

#[test]
fn proof_binding_failures_fail_closed() {
    let verifier = verifier_with_issued_vc(&SIGNER_SEED);
    let (vc, record) = issued_vc_fixture();
    let valid = evidence(&record, &SIGNER_SEED);
    let ctx = AnchorClaimContext::IssuedVc { vc: &vc };

    let mut wrong_version = valid.clone();
    wrong_version.proof.version = 2;
    assert_eq!(
        verifier
            .verify(&wrong_version, &expectation(&record.anchor_id), &ctx, NOW)
            .unwrap_err(),
        AnchorError::Proof(AnchorProofError::UnsupportedVersion(2))
    );

    let wrong_nonce = Expectation::new(&record.anchor_id, "other-nonce");
    assert_eq!(
        verifier
            .verify(&valid, &wrong_nonce, &ctx, NOW)
            .unwrap_err(),
        AnchorError::Proof(AnchorProofError::NonceMismatch)
    );

    let untrusted = evidence(&record, &OTHER_SEED);
    assert_eq!(
        verifier
            .verify(&untrusted, &expectation(&record.anchor_id), &ctx, NOW)
            .unwrap_err(),
        AnchorError::Proof(AnchorProofError::UntrustedSigner(signer_did(&OTHER_SEED)))
    );

    let wrong_id = Expectation::new("anchor:other", NONCE);
    assert_eq!(
        verifier.verify(&valid, &wrong_id, &ctx, NOW).unwrap_err(),
        AnchorError::Proof(AnchorProofError::AnchorIdMismatch {
            expected: "anchor:other".into(),
            actual: record.anchor_id.clone(),
        })
    );

    let mut tampered = valid.clone();
    tampered.anchor_json = tampered
        .anchor_json
        .replacen(&record.payload_hash, "blake2b:00", 1);
    assert_ne!(tampered.anchor_json, valid.anchor_json);
    assert!(matches!(
        verifier.verify(&tampered, &expectation(&record.anchor_id), &ctx, NOW),
        Err(AnchorError::Proof(AnchorProofError::InvalidProof(_)))
    ));

    let malformed = evidence_for_json("not-json".into(), &SIGNER_SEED);
    assert!(matches!(
        verifier.verify(&malformed, &expectation(&record.anchor_id), &ctx, NOW),
        Err(AnchorError::Proof(AnchorProofError::InvalidAnchorJson(_)))
    ));
}

#[test]
fn anchor_proof_v1_signing_domain_is_strict() {
    assert_eq!(ANCHOR_PROOF_V1_DOMAIN, "AnchorProof-v1");
    assert_eq!(
        String::from_utf8(anchor_proof_v1_signing_input(
            NONCE,
            ATTESTED_AT,
            "{\"a\":1}"
        ))
        .unwrap(),
        format!("AnchorProof-v1\n{NONCE}\n{ATTESTED_AT}\n{{\"a\":1}}")
    );

    let (vc, record) = issued_vc_fixture();
    let anchor_json = serde_json::to_string(&record).unwrap();
    let legacy_input = format!("AnchorAttestation-v1\n{NONCE}\n{ATTESTED_AT}\n{anchor_json}");
    let legacy = AnchorEvidence {
        anchor_json,
        proof: AnchorProof {
            version: 1,
            nonce: NONCE.into(),
            attested_at: ATTESTED_AT,
            signer: signer_did(&SIGNER_SEED),
            signature: hex::encode(sign_with_seed(&SIGNER_SEED, legacy_input.as_bytes())),
        },
    };
    let verifier = verifier_with_issued_vc(&SIGNER_SEED);
    assert!(matches!(
        verifier.verify(
            &legacy,
            &expectation(&record.anchor_id),
            &AnchorClaimContext::IssuedVc { vc: &vc },
            NOW
        ),
        Err(AnchorError::Proof(AnchorProofError::InvalidProof(_)))
    ));
}

#[test]
fn revoked_and_expired_anchors_fail_after_the_proof_check() {
    let verifier = verifier_with_issued_vc(&SIGNER_SEED);
    let (vc, record) = issued_vc_fixture();
    let ctx = AnchorClaimContext::IssuedVc { vc: &vc };

    let mut revoked = record.clone();
    revoked.revoked = true;
    let revoked_evidence = evidence(&revoked, &SIGNER_SEED);
    assert_eq!(
        verifier
            .verify(
                &revoked_evidence,
                &expectation(&record.anchor_id),
                &ctx,
                NOW
            )
            .unwrap_err(),
        AnchorError::Lifecycle(AnchorVerificationError::AnchorRevoked(
            record.anchor_id.clone()
        ))
    );

    // The proof stage runs before lifecycle: a bad nonce on a revoked record is a proof error.
    let mut wrong_nonce_evidence = revoked_evidence.clone();
    wrong_nonce_evidence.proof.nonce = "other-nonce".into();
    assert_eq!(
        verifier
            .verify(
                &wrong_nonce_evidence,
                &expectation(&record.anchor_id),
                &ctx,
                NOW
            )
            .unwrap_err(),
        AnchorError::Proof(AnchorProofError::NonceMismatch)
    );

    let mut expired = record.clone();
    expired.valid_until = NOW;
    let expired_evidence = evidence(&expired, &SIGNER_SEED);
    assert_eq!(
        verifier
            .verify(
                &expired_evidence,
                &expectation(&record.anchor_id),
                &ctx,
                NOW
            )
            .unwrap_err(),
        AnchorError::Lifecycle(AnchorVerificationError::AnchorExpired(
            record.anchor_id.clone()
        ))
    );

    expired.valid_until = NOW + 1;
    let still_active = evidence(&expired, &SIGNER_SEED);
    verifier
        .verify(&still_active, &expectation(&record.anchor_id), &ctx, NOW)
        .unwrap();

    // Lifecycle also runs before claim lookup: an unknown claim key does not hide revocation.
    let default_verifier = AnchorVerifier::new(roots(&SIGNER_SEED));
    let unknown_claim = plain_record(AnchorType::EmailBinding, Some("anchor.email-binding/v1"));
    let mut revoked_unknown = unknown_claim.clone();
    revoked_unknown.revoked = true;
    let revoked_unknown_evidence = evidence(&revoked_unknown, &SIGNER_SEED);
    assert!(matches!(
        default_verifier.verify(
            &revoked_unknown_evidence,
            &expectation(&unknown_claim.anchor_id),
            &ctx,
            NOW
        ),
        Err(AnchorError::Lifecycle(
            AnchorVerificationError::AnchorRevoked(_)
        ))
    ));
}

#[test]
fn email_binding_v2_key_matches_exactly_and_is_not_replaceable() {
    let mut verifier = AnchorVerifier::new(roots(&SIGNER_SEED));
    let ctx = email_binding_context(ADDRESS_DID, EMAIL, KEY_AGREEMENT_PUBLIC_KEY);
    let record = email_binding_record("anchor:email-binding");
    let valid = evidence(&record, &SIGNER_SEED);
    verifier
        .verify(&valid, &expectation(&record.anchor_id), &ctx, NOW)
        .unwrap();

    assert!(
        matches!(
            verifier.register_claim_verifier(Box::new(EmailBindingClaimVerifier)),
            Err(AnchorError::DuplicateClaimVerifier(_))
        ),
        "the EmailBinding v2 verifier is a default and cannot be replaced"
    );

    for profile in [
        Some("anchor.email-binding/v1"),
        Some("anchor.email-binding/v2 "),
        Some("anchor.email-binding/v2-extra"),
        Some(""),
        None,
    ] {
        let mut wrong_profile = record.clone();
        wrong_profile.profile = profile.map(str::to_string);
        let wrong_evidence = evidence(&wrong_profile, &SIGNER_SEED);
        assert!(
            matches!(
                verifier.verify(
                    &wrong_evidence,
                    &expectation(&wrong_profile.anchor_id),
                    &ctx,
                    NOW
                ),
                Err(AnchorError::UnsupportedClaimKey(_))
            ),
            "profile {profile:?} must not match the v2 verifier"
        );
        assert!(matches!(
            EmailBindingClaimVerifier.verify(&wrong_profile, &ctx),
            Err(AnchorClaimError::ProfileMismatch { .. })
        ));
    }
}

#[test]
fn email_binding_v2_default_claim_verifies_and_returns_did_email_key_agreement() {
    let record = email_binding_record("anchor:email-binding");
    let anchor_id = record.anchor_id.clone();
    let anchor_evidence = evidence(&record, &SIGNER_SEED);
    let ctx = email_binding_context(ADDRESS_DID, EMAIL, KEY_AGREEMENT_PUBLIC_KEY);
    let verifier = AnchorVerifier::new(roots(&SIGNER_SEED));

    let verified = verifier
        .verify(&anchor_evidence, &expectation(&anchor_id), &ctx, NOW)
        .unwrap();
    assert_eq!(verified.record(), &record);
    assert_eq!(
        verified.claim_key(),
        AnchorClaimKey::new(
            AnchorType::EmailBinding,
            Some(EMAIL_BINDING_V2_PROFILE.into())
        )
    );
    let claim = verified.claim_as::<EmailBindingClaim>().unwrap();
    assert_eq!(claim.did, ADDRESS_DID);
    assert_eq!(claim.email, EMAIL);
    assert_eq!(claim.key_agreement_public_key, KEY_AGREEMENT_PUBLIC_KEY);
    assert_eq!(
        claim.key_agreement_public_key_bytes().unwrap(),
        did_sdk::decode_key_agreement_public_key(KEY_AGREEMENT_PUBLIC_KEY).unwrap()
    );

    // The key agreement public key is part of the type-level claim: different evidence mismatch.
    let wrong_key_ctx = email_binding_context(ADDRESS_DID, EMAIL, OTHER_KEY_AGREEMENT_PUBLIC_KEY);
    assert!(matches!(
        verifier.verify(
            &anchor_evidence,
            &expectation(&anchor_id),
            &wrong_key_ctx,
            NOW
        ),
        Err(AnchorError::Claim(
            AnchorClaimError::PayloadHashMismatch { .. }
        ))
    ));
    // A malformed key fails closed before any hash comparison.
    let malformed_ctx = email_binding_context(ADDRESS_DID, EMAIL, "not-a-public-key");
    assert!(matches!(
        verifier.verify(
            &anchor_evidence,
            &expectation(&anchor_id),
            &malformed_ctx,
            NOW
        ),
        Err(AnchorError::Claim(
            AnchorClaimError::InvalidKeyAgreementPublicKey(_)
        ))
    ));
    // EmailBinding v1 (same DID/email/issuer, no key agreement) is not accepted.
    let mut v1 = record.clone();
    v1.profile = Some("anchor.email-binding/v1".into());
    let v1_evidence = evidence(&v1, &SIGNER_SEED);
    assert!(matches!(
        verifier.verify(&v1_evidence, &expectation(&anchor_id), &ctx, NOW),
        Err(AnchorError::UnsupportedClaimKey(_))
    ));

    // A revoked EmailBinding v2 anchor fails closed at the lifecycle stage.
    let mut revoked = record.clone();
    revoked.revoked = true;
    let revoked_evidence = evidence(&revoked, &SIGNER_SEED);
    assert!(matches!(
        verifier.verify(&revoked_evidence, &expectation(&anchor_id), &ctx, NOW),
        Err(AnchorError::Lifecycle(
            AnchorVerificationError::AnchorRevoked(_)
        ))
    ));
}

#[test]
fn email_binding_v2_public_payload_must_match_the_claim_and_key_must_be_present() {
    let verifier = AnchorVerifier::new(roots(&SIGNER_SEED));
    let ctx = email_binding_context(ADDRESS_DID, EMAIL, KEY_AGREEMENT_PUBLIC_KEY);
    let record = email_binding_record("anchor:email-binding");
    let anchor_id = record.anchor_id.clone();

    let mut missing_payload = record.clone();
    missing_payload.public_payload = None;
    sign_email_binding_host_evidence(&mut missing_payload);
    let missing_evidence = evidence(&missing_payload, &SIGNER_SEED);
    assert!(matches!(
        verifier.verify(&missing_evidence, &expectation(&anchor_id), &ctx, NOW),
        Err(AnchorError::Claim(
            AnchorClaimError::InvalidEmailBindingPublicPayload(_)
        ))
    ));

    let mut missing_key = record.clone();
    missing_key.public_payload = Some(serde_json::json!({"did": ADDRESS_DID}));
    sign_email_binding_host_evidence(&mut missing_key);
    let missing_key_evidence = evidence(&missing_key, &SIGNER_SEED);
    assert!(matches!(
        verifier.verify(&missing_key_evidence, &expectation(&anchor_id), &ctx, NOW),
        Err(AnchorError::Claim(
            AnchorClaimError::InvalidEmailBindingPublicPayload(_)
        ))
    ));

    let mut malformed_key = record.clone();
    malformed_key.public_payload = Some(serde_json::json!({
        "did": ADDRESS_DID,
        "keyAgreementPublicKey": "not-base64-url",
    }));
    sign_email_binding_host_evidence(&mut malformed_key);
    let malformed_evidence = evidence(&malformed_key, &SIGNER_SEED);
    assert!(matches!(
        verifier.verify(&malformed_evidence, &expectation(&anchor_id), &ctx, NOW),
        Err(AnchorError::Claim(
            AnchorClaimError::InvalidEmailBindingPublicPayload(_)
        ))
    ));

    let mut wrong_key = record.clone();
    wrong_key.public_payload = Some(serde_json::json!({
        "did": ADDRESS_DID,
        "keyAgreementPublicKey": OTHER_KEY_AGREEMENT_PUBLIC_KEY,
    }));
    sign_email_binding_host_evidence(&mut wrong_key);
    let wrong_key_evidence = evidence(&wrong_key, &SIGNER_SEED);
    assert!(matches!(
        verifier.verify(&wrong_key_evidence, &expectation(&anchor_id), &ctx, NOW),
        Err(AnchorError::Claim(
            AnchorClaimError::InvalidEmailBindingPublicPayload(_)
        ))
    ));

    let mut missing_host_proof = record.clone();
    missing_host_proof.issuer_host_proof = None;
    let missing_host_proof_evidence = evidence(&missing_host_proof, &SIGNER_SEED);
    assert!(matches!(
        verifier.verify(
            &missing_host_proof_evidence,
            &expectation(&anchor_id),
            &ctx,
            NOW
        ),
        Err(AnchorError::Claim(AnchorClaimError::HostEvidence(_)))
    ));
}

#[test]
fn default_registry_rejects_unknown_legacy_key_encryption_and_removed_claims() {
    let verifier = AnchorVerifier::new(roots(&SIGNER_SEED));
    let ctx = email_binding_context(ADDRESS_DID, EMAIL, KEY_AGREEMENT_PUBLIC_KEY);
    let cases = [
        (
            AnchorType::EmailBinding,
            Some("anchor.email-binding/v1".to_string()),
        ),
        (AnchorType::EmailBinding, None),
        (AnchorType::DomainControl, None),
        (
            AnchorType::DomainControl,
            Some("anchor.domain-control/v1 ".to_string()),
        ),
        (AnchorType::HostIdentityAnchor, None),
        (AnchorType::IssuedVc, None),
    ];

    for (anchor_type, profile) in cases {
        let record = plain_record(anchor_type.clone(), profile.as_deref());
        let evidence = evidence(&record, &SIGNER_SEED);
        assert_eq!(
            verifier
                .verify(&evidence, &expectation(&record.anchor_id), &ctx, NOW)
                .unwrap_err(),
            AnchorError::UnsupportedClaimKey(AnchorClaimKey::new(anchor_type, profile)),
            "claim key must fail closed"
        );
    }
}

#[test]
fn proof_roots_are_any_of_and_validated() {
    let signer = signer_did(&SIGNER_SEED);
    let other = signer_did(&OTHER_SEED);
    let mut roots = AnchorProofRoots::new();
    roots.insert(&signer).unwrap();
    roots.insert(&other).unwrap();
    assert_eq!(roots.len(), 2);
    assert!(roots.contains(&signer));
    assert!(roots.contains(&other));

    let (vc, record) = issued_vc_fixture();
    let ctx = AnchorClaimContext::IssuedVc { vc: &vc };
    let mut verifier = AnchorVerifier::new(roots.clone());
    verifier
        .register_claim_verifier(Box::new(IssuedVcClaimVerifier))
        .unwrap();

    // Any trusted root works; there is no m-of-n requirement.
    verifier
        .verify(
            &evidence(&record, &OTHER_SEED),
            &expectation(&record.anchor_id),
            &ctx,
            NOW,
        )
        .unwrap();

    let untrusted_seed = [0x53u8; 32];
    assert!(matches!(
        verifier.verify(
            &evidence(&record, &untrusted_seed),
            &expectation(&record.anchor_id),
            &ctx,
            NOW
        ),
        Err(AnchorError::Proof(AnchorProofError::UntrustedSigner(_)))
    ));

    // No roots also fails closed.
    let empty_verifier = AnchorVerifier::new(AnchorProofRoots::new());
    assert!(matches!(
        empty_verifier.verify(
            &evidence(&record, &SIGNER_SEED),
            &expectation(&record.anchor_id),
            &ctx,
            NOW
        ),
        Err(AnchorError::Proof(AnchorProofError::UntrustedSigner(_)))
    ));

    // Roots are validated on construction, JSON decoding and insertion.
    assert!(matches!(
        AnchorProofRoots::from_dids(["did:key:not-a-key"]),
        Err(AnchorProofError::InvalidRoot { .. })
    ));
    assert!(serde_json::from_str::<AnchorProofRoots>(r#"["did:key:not-a-key"]"#).is_err());
    let json = serde_json::to_string(&roots).unwrap();
    let restored: AnchorProofRoots = serde_json::from_str(&json).unwrap();
    assert_eq!(restored, roots);

    let mut shrunk = roots;
    assert!(shrunk.remove(&signer));
    assert!(!shrunk.remove(&signer));
    assert_eq!(shrunk.len(), 1);
    assert!(!shrunk.is_empty());
    assert_eq!(shrunk.iter().collect::<Vec<_>>(), vec![other.as_str()]);
}

#[test]
fn duplicate_registrations_are_rejected_and_roots_can_be_replaced() {
    let mut verifier = AnchorVerifier::new(roots(&SIGNER_SEED));
    assert_eq!(
        verifier
            .register_proof_verifier(Box::new(AnchorProofV1Verifier))
            .unwrap_err(),
        AnchorError::DuplicateProofVerifier(1)
    );
    verifier
        .register_claim_verifier(Box::new(IssuedVcClaimVerifier))
        .unwrap();
    assert!(matches!(
        verifier.register_claim_verifier(Box::new(IssuedVcClaimVerifier)),
        Err(AnchorError::DuplicateClaimVerifier(AnchorClaimKey {
            anchor_type: AnchorType::IssuedVc,
            ..
        }))
    ));

    let (vc, record) = issued_vc_fixture();
    let ctx = AnchorClaimContext::IssuedVc { vc: &vc };
    let other_evidence = evidence(&record, &OTHER_SEED);
    assert!(matches!(
        verifier.verify(&other_evidence, &expectation(&record.anchor_id), &ctx, NOW),
        Err(AnchorError::Proof(AnchorProofError::UntrustedSigner(_)))
    ));

    verifier.set_roots(roots(&OTHER_SEED));
    assert_eq!(verifier.roots(), &roots(&OTHER_SEED));
    verifier
        .verify(&other_evidence, &expectation(&record.anchor_id), &ctx, NOW)
        .unwrap();
}
