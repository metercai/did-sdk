#![allow(
    clippy::expect_used,
    clippy::field_reassign_with_default,
    clippy::unwrap_used
)]

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{Value, json};

use super::*;
use crate::host::runtime::test_support::initialize_test_main;
use crate::host::{HostBindingAuthoritySigner, HostContext, HostRuntime};
use crate::keyvault_core::MemoryKeystore;
use crate::keyvault_core::crypto::ed25519::sign_with_seed;
use crate::server_request::AutoConfirmHandler;
use crate::vc::AnchorIntent;
use crate::{
    AnchorClaimContext, AnchorEvidence, AnchorProof, AnchorProofRoots, AnchorRecord, AnchorType,
    AnchorVerifier, CredentialAnchorProvider, CredentialIssuer, DidSdk, DidSdkConfig, DidSdkError,
    Expectation, IssuedVcClaimVerifier, Signature, SigningContext, VerifiableCredential,
    VerifiedAnchor, anchor_payload_hash, anchor_proof_v1_signing_input, build_did_sdk_with_vault,
};

const ANCHOR_SEED: [u8; 32] = [0x71; 32];
const ANCHOR_NONCE: &str = "person-anchor-test-nonce";
const ANCHOR_ATTESTED_AT: u64 = 1_700_000_000;
const ANCHOR_ID: &str = "anchor:person-test-1";

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct TestIssuer {
    sdk: Arc<DidSdk>,
    did: String,
}

#[async_trait]
impl CredentialIssuer for TestIssuer {
    fn issuer_did(&self) -> &str {
        &self.did
    }

    async fn sign_credential(&self, signing_input: &[u8]) -> Result<Signature, DidSdkError> {
        self.sdk
            .sign_with_did(
                &self.did,
                signing_input,
                SigningContext {
                    purpose: "credential-issue".into(),
                    payload_summary: "sign Person credential".into(),
                    requestor: None,
                },
            )
            .await
    }
}

struct FailingIssuer {
    did: String,
}

#[async_trait]
impl CredentialIssuer for FailingIssuer {
    fn issuer_did(&self) -> &str {
        &self.did
    }

    async fn sign_credential(&self, _signing_input: &[u8]) -> Result<Signature, DidSdkError> {
        Err(DidSdkError::SigningFailed(
            "issuer signer unavailable".into(),
        ))
    }
}

struct TestAuthoritySigner {
    sdk: Arc<DidSdk>,
    did: String,
}

#[async_trait]
impl HostBindingAuthoritySigner for TestAuthoritySigner {
    fn issuer_did(&self) -> &str {
        &self.did
    }

    async fn sign_host_binding_claims(&self, claims_input: &[u8]) -> Result<Vec<u8>, DidSdkError> {
        let signature = self
            .sdk
            .sign_with_did(
                &self.did,
                claims_input,
                SigningContext {
                    purpose: "person-host-binding".into(),
                    payload_summary: "sign PersonHostBinding claims".into(),
                    requestor: None,
                },
            )
            .await?;
        Ok(signature.0.to_vec())
    }
}

struct MockAnchorProvider {
    anchor_id: String,
    fail_revocation: bool,
    creates: Mutex<Vec<(AnchorIntent, String)>>,
    revocations: Mutex<Vec<(AnchorIntent, String)>>,
}

impl MockAnchorProvider {
    fn new(anchor_id: &str) -> Self {
        Self {
            anchor_id: anchor_id.into(),
            fail_revocation: false,
            creates: Mutex::new(Vec::new()),
            revocations: Mutex::new(Vec::new()),
        }
    }

    fn failing_revocation(mut self) -> Self {
        self.fail_revocation = true;
        self
    }
}

#[async_trait]
impl CredentialAnchorProvider for MockAnchorProvider {
    fn anchor_intent(&self) -> AnchorIntent {
        AnchorIntent {
            anchor_type: json!({"kind": "IssuedVc"}),
            valid_until: 0,
            subject: None,
            public_payload: None,
            service_id: None,
            idempotency_key: Some("person-test-issuance".into()),
        }
    }

    async fn create_anchor(
        &self,
        intent: &AnchorIntent,
        payload_hash: &str,
    ) -> Result<String, DidSdkError> {
        self.creates
            .lock()
            .unwrap()
            .push((intent.clone(), payload_hash.to_string()));
        Ok(self.anchor_id.clone())
    }

    async fn revoke_anchor(
        &self,
        intent: &AnchorIntent,
        anchor_id: &str,
    ) -> Result<(), DidSdkError> {
        self.revocations
            .lock()
            .unwrap()
            .push((intent.clone(), anchor_id.to_string()));
        if self.fail_revocation {
            return Err(DidSdkError::BackendUnavailable(
                "revocation backend unavailable".into(),
            ));
        }
        Ok(())
    }
}

fn test_sdk() -> (Arc<DidSdk>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut config = DidSdkConfig::default();
    config.store_root = dir.path().join("store");
    config.key_vault_scheme = "memory-keystore".into();
    config.resolved_password = Some(SecretString::from("test".to_string()));
    let sdk = build_did_sdk_with_vault(&config, Arc::new(MemoryKeystore::new())).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    (sdk, dir)
}

fn anchor_roots() -> AnchorProofRoots {
    AnchorProofRoots::from_dids([crate::host::host_id_from_key_seed(&ANCHOR_SEED)]).unwrap()
}

fn anchor_record_for(vc: &VerifiableCredential, valid_until: u64, revoked: bool) -> AnchorRecord {
    AnchorRecord {
        anchor_id: vc.anchor_id.clone().expect("anchored credential"),
        anchor_type: AnchorType::IssuedVc,
        submitter_id: 1,
        issuer_did: vc.issuer.clone(),
        delegated_by_did: None,
        payload_hash: anchor_payload_hash(vc).unwrap(),
        revoked,
        created_at: 1,
        valid_until,
        subject: None,
        public_payload: None,
        service_id: None,
        profile: None,
        issuer_host: None,
        issuer_host_proof: None,
        subject_host: None,
    }
}

fn anchor_evidence(record: &AnchorRecord) -> AnchorEvidence {
    let anchor_json = serde_json::to_string(record).unwrap();
    let signing_input =
        anchor_proof_v1_signing_input(ANCHOR_NONCE, ANCHOR_ATTESTED_AT, &anchor_json);
    AnchorEvidence {
        anchor_json,
        proof: AnchorProof {
            version: 1,
            nonce: ANCHOR_NONCE.into(),
            attested_at: ANCHOR_ATTESTED_AT,
            signer: crate::host::host_id_from_key_seed(&ANCHOR_SEED),
            signature: hex::encode(sign_with_seed(&ANCHOR_SEED, &signing_input)),
        },
    }
}

fn anchor_verifier() -> AnchorVerifier {
    let mut verifier = AnchorVerifier::new(anchor_roots());
    verifier
        .register_claim_verifier(Box::new(IssuedVcClaimVerifier))
        .unwrap();
    verifier
}

fn verify_anchor(
    vc: &VerifiableCredential,
    record: &AnchorRecord,
    now: u64,
) -> Result<VerifiedAnchor, crate::AnchorError> {
    let verifier = anchor_verifier();
    verifier.verify(
        &anchor_evidence(record),
        &Expectation::new(record.anchor_id.clone(), ANCHOR_NONCE),
        &AnchorClaimContext::IssuedVc { vc },
        now,
    )
}

struct Fixture {
    sdk: Arc<DidSdk>,
    _sdk_dir: tempfile::TempDir,
    _runtime: HostRuntime,
    _host_dir: tempfile::TempDir,
    host: HostContext,
    provider_did: String,
    authority_did: String,
    person: Person,
    credential: PersonIdentityCredential,
    verified_anchor: VerifiedAnchor,
    host_binding: PersonHostBinding,
    provider: PersonProviderIdentity,
    policy: PersonProviderPolicy,
    now: u64,
}

async fn fixture() -> Fixture {
    let (sdk, sdk_dir) = test_sdk();
    let provider_did = sdk.generate_did_key().await.unwrap();
    let authority_did = sdk.generate_did_key().await.unwrap();
    let person = Person::with_new_id(&authority_did).unwrap();
    let (runtime, host_dir) = initialize_test_main().await;
    let host = runtime.context();
    let now = unix_now();
    let provider = Arc::new(MockAnchorProvider::new(ANCHOR_ID));
    let recovery_authority = crate::host::host_id_from_key_seed(&[0x99; 32]);
    let mut request = PersonIdentityCredentialIssueRequest::new(
        &person,
        host.host_id(),
        PersonAssurance::phase1_simple(),
        Some("Alice".into()),
    );
    request.recovery_authority = Some(recovery_authority.clone());
    let credential = sdk
        .issue_person_identity_credential(
            Arc::new(TestIssuer {
                sdk: sdk.clone(),
                did: provider_did.clone(),
            }),
            request,
            provider,
        )
        .await
        .unwrap();
    assert_eq!(
        credential.claims().recovery_authority.as_deref(),
        Some(recovery_authority.as_str())
    );
    let record = anchor_record_for(credential.credential(), 0, false);
    let verified_anchor = verify_anchor(credential.credential(), &record, now).unwrap();
    let authority = TestAuthoritySigner {
        sdk: sdk.clone(),
        did: authority_did.clone(),
    };
    let host_binding = issue_person_host_binding(
        &host,
        &authority,
        &person,
        now.saturating_sub(60),
        Some(now + 3600),
    )
    .await
    .unwrap();
    let provider_identity = PersonProviderIdentity::new(
        "simple-provider",
        provider_did.clone(),
        PersonAssurance::phase1_simple(),
    )
    .unwrap();
    let policy =
        PersonProviderPolicy::new(["simple-provider"], PersonAssurance::phase1_simple()).unwrap();
    Fixture {
        sdk,
        _sdk_dir: sdk_dir,
        _runtime: runtime,
        _host_dir: host_dir,
        host,
        provider_did,
        authority_did,
        person,
        credential,
        verified_anchor,
        host_binding,
        provider: provider_identity,
        policy,
        now,
    }
}

impl Fixture {
    fn input(&self) -> PersonIdentityVerificationInput<'_> {
        PersonIdentityVerificationInput {
            credential: &self.credential,
            anchor: &self.verified_anchor,
            provider: &self.provider,
            policy: &self.policy,
            host_binding: &self.host_binding,
            expected_host: None,
            now: self.now,
        }
    }
}

#[test]
fn person_id_is_generated_opaque_stable_and_validated() {
    let first = PersonId::generate().unwrap();
    let second = PersonId::generate().unwrap();
    assert_ne!(first, second);
    assert!(first.as_str().starts_with("person:"));
    assert_eq!(first.as_str().len(), "person:".len() + 32);
    assert_eq!(PersonId::parse(first.as_str()).unwrap(), first);
    assert!(first.to_string() == first.as_str());

    for invalid in ["", "person id", "person:bad\n", "person:bad/é"] {
        assert!(PersonId::parse(invalid).is_err(), "invalid id {invalid:?}");
    }

    let authority = crate::host::host_id_from_key_seed(&[0x41; 32]);
    let person = Person::new(first.clone(), authority.clone()).unwrap();
    assert_eq!(person.person_id, first);
    assert!(person.validate_for_host(&authority).is_err());
    assert!(Person::new(first, "did:web:not-a-did-key").is_err());

    let generated = Person::with_new_id(&authority).unwrap();
    assert_ne!(generated.person_id, person.person_id);
    generated
        .validate_for_host(&crate::host::host_id_from_key_seed(&[0x42; 32]))
        .unwrap();
}

#[test]
fn person_assurance_scale_is_fail_closed() {
    let simple = PersonAssurance::new("phase1-simple").unwrap();
    assert_eq!(simple, PersonAssurance::phase1_simple());
    assert_eq!(simple.rank(), Some(1));
    assert_eq!(PersonAssurance::new("legal-id").unwrap().rank(), None);
    assert!(PersonAssurance::new("bad assurance").is_err());
    assert!(PersonAssurance::new("").is_err());
}

#[tokio::test]
async fn person_identity_credential_is_anchored_and_serializes_typed() {
    let fixture = fixture().await;
    let credential = &fixture.credential;
    assert_eq!(credential.anchor_id(), ANCHOR_ID);
    assert_eq!(
        credential.anchor_payload_hash().unwrap(),
        anchor_payload_hash(credential.credential()).unwrap()
    );
    assert_eq!(credential.claims().display_name.as_deref(), Some("Alice"));
    assert_eq!(
        credential.claims().assurance,
        PersonAssurance::phase1_simple()
    );

    let json = serde_json::to_value(credential).unwrap();
    let decoded: PersonIdentityCredential = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(&decoded, credential);
    assert_eq!(json["anchor_id"], ANCHOR_ID);

    let mut wrong_profile = json.clone();
    wrong_profile["credentialSubject"]["profile"] =
        Value::String("credential.person-identity/v2".into());
    let wrong_profile: VerifiableCredential = serde_json::from_value(wrong_profile).unwrap();
    assert!(matches!(
        PersonIdentityCredential::try_from(wrong_profile),
        Err(PersonIdentityCredentialError::UnsupportedProfile(_))
    ));

    let mut missing_anchor = json.clone();
    missing_anchor.as_object_mut().unwrap().remove("anchor_id");
    let missing_anchor: VerifiableCredential = serde_json::from_value(missing_anchor).unwrap();
    assert!(matches!(
        PersonIdentityCredential::try_from(missing_anchor),
        Err(PersonIdentityCredentialError::InvalidField {
            field: "anchor_id",
            ..
        })
    ));

    let mut missing_claim = json;
    missing_claim["credentialSubject"]
        .as_object_mut()
        .unwrap()
        .remove("host_id");
    let missing_claim: VerifiableCredential = serde_json::from_value(missing_claim).unwrap();
    assert!(matches!(
        PersonIdentityCredential::try_from(missing_claim),
        Err(PersonIdentityCredentialError::InvalidField {
            field: "credentialSubject.host_id",
            ..
        })
    ));
}

#[tokio::test]
async fn anchor_verifier_still_requires_explicit_issued_vc_registration() {
    let fixture = fixture().await;
    let record = anchor_record_for(fixture.credential.credential(), 0, false);
    let verifier = AnchorVerifier::new(anchor_roots());
    assert!(matches!(
        verifier.verify(
            &anchor_evidence(&record),
            &Expectation::new(record.anchor_id.clone(), ANCHOR_NONCE),
            &AnchorClaimContext::IssuedVc {
                vc: fixture.credential.credential(),
            },
            fixture.now,
        ),
        Err(crate::AnchorError::UnsupportedClaimKey(_))
    ));
}

#[tokio::test]
async fn combined_person_chain_verifies_and_returns_typed_identity() {
    let fixture = fixture().await;
    let host_ref = fixture.host.host_ref();
    let mut input = fixture.input();
    input.expected_host = Some(&host_ref);
    let verified = fixture
        .sdk
        .verify_person_identity_chain(&input)
        .await
        .unwrap();
    assert_eq!(verified.person_id(), &fixture.person.person_id);
    assert_eq!(verified.person_authority(), fixture.authority_did);
    assert_eq!(verified.host_id(), fixture.host.host_id());
    assert_eq!(verified.provider_id, "simple-provider");
    assert_eq!(verified.anchor_id, ANCHOR_ID);
    assert_eq!(
        verified.host_key_binding_hash,
        fixture.host_binding.host_key_binding_hash()
    );
    assert_eq!(
        verified.vc_hash,
        crate::vc_hash(fixture.credential.credential()).unwrap()
    );
}

#[tokio::test]
async fn combined_person_chain_rejects_provider_policy_and_attribution() {
    let fixture = fixture().await;

    let other_policy =
        PersonProviderPolicy::new(["other-provider"], PersonAssurance::phase1_simple()).unwrap();
    let mut input = fixture.input();
    input.policy = &other_policy;
    assert!(matches!(
        fixture.sdk.verify_person_identity_chain(&input).await,
        Err(PersonIdentityVerificationError::ProviderPolicy(
            PersonProviderPolicyError::ProviderNotAccepted(_)
        ))
    ));

    let unknown_assurance = PersonAssurance::new("phase2-unknown").unwrap();
    let unknown_policy =
        PersonProviderPolicy::new(["simple-provider"], unknown_assurance.clone()).unwrap();
    let mut input = fixture.input();
    input.policy = &unknown_policy;
    assert!(matches!(
        fixture.sdk.verify_person_identity_chain(&input).await,
        Err(PersonIdentityVerificationError::ProviderPolicy(
            PersonProviderPolicyError::UnknownAssurance(_)
        ))
    ));

    let other_issuer = fixture.sdk.generate_did_key().await.unwrap();
    let other_provider = PersonProviderIdentity::new(
        "simple-provider",
        other_issuer,
        PersonAssurance::phase1_simple(),
    )
    .unwrap();
    let mut input = fixture.input();
    input.provider = &other_provider;
    assert!(matches!(
        fixture.sdk.verify_person_identity_chain(&input).await,
        Err(PersonIdentityVerificationError::ProviderIssuerMismatch { .. })
    ));

    let mismatched_assurance = PersonProviderIdentity::new(
        "simple-provider",
        fixture.provider_did.clone(),
        unknown_assurance,
    )
    .unwrap();
    let mut input = fixture.input();
    input.provider = &mismatched_assurance;
    assert!(matches!(
        fixture.sdk.verify_person_identity_chain(&input).await,
        Err(PersonIdentityVerificationError::ProviderAssuranceMismatch { .. })
    ));
}

#[tokio::test]
async fn combined_person_chain_rejects_tampered_credential_and_foreign_anchor() {
    let fixture = fixture().await;

    let mut tampered_vc = fixture.credential.credential().clone();
    tampered_vc.credential_subject["display_name"] = Value::String("Mallory".into());
    let tampered = PersonIdentityCredential::try_from(tampered_vc).unwrap();
    let input = PersonIdentityVerificationInput {
        credential: &tampered,
        anchor: &fixture.verified_anchor,
        provider: &fixture.provider,
        policy: &fixture.policy,
        host_binding: &fixture.host_binding,
        expected_host: None,
        now: fixture.now,
    };
    assert!(matches!(
        fixture.sdk.verify_person_identity_chain(&input).await,
        Err(PersonIdentityVerificationError::CredentialRejected(result)) if !result.verified
    ));

    let other = fixture
        .sdk
        .issue_person_identity_credential(
            Arc::new(TestIssuer {
                sdk: fixture.sdk.clone(),
                did: fixture.provider_did.clone(),
            }),
            PersonIdentityCredentialIssueRequest::new(
                &fixture.person,
                fixture.host.host_id(),
                PersonAssurance::phase1_simple(),
                Some("Other".into()),
            ),
            Arc::new(MockAnchorProvider::new(ANCHOR_ID)),
        )
        .await
        .unwrap();
    let other_record = anchor_record_for(other.credential(), 0, false);
    let other_anchor = verify_anchor(other.credential(), &other_record, fixture.now).unwrap();
    let mut input = fixture.input();
    input.anchor = &other_anchor;
    assert!(matches!(
        fixture.sdk.verify_person_identity_chain(&input).await,
        Err(PersonIdentityVerificationError::Anchor(_))
    ));
}

#[tokio::test]
async fn combined_person_chain_rejects_expired_anchor_after_earlier_proof() {
    let fixture = fixture().await;
    let record = anchor_record_for(fixture.credential.credential(), fixture.now + 60, false);
    let verified = verify_anchor(fixture.credential.credential(), &record, fixture.now).unwrap();

    let mut input = PersonIdentityVerificationInput {
        credential: &fixture.credential,
        anchor: &verified,
        provider: &fixture.provider,
        policy: &fixture.policy,
        host_binding: &fixture.host_binding,
        expected_host: None,
        now: fixture.now,
    };
    fixture
        .sdk
        .verify_person_identity_chain(&input)
        .await
        .unwrap();
    input.now = fixture.now + 60;
    assert!(matches!(
        fixture.sdk.verify_person_identity_chain(&input).await,
        Err(PersonIdentityVerificationError::Anchor(
            crate::AnchorVerificationError::AnchorExpired(_)
        ))
    ));

    let mut revoked = record;
    revoked.revoked = true;
    assert!(matches!(
        verify_anchor(fixture.credential.credential(), &revoked, fixture.now),
        Err(crate::AnchorError::Lifecycle(
            crate::AnchorVerificationError::AnchorRevoked(_)
        ))
    ));
}

#[tokio::test]
async fn combined_person_chain_rejects_binding_mismatches_and_expected_host() {
    let fixture = fixture().await;

    let (other_runtime, _other_dir) = initialize_test_main().await;
    let other_host = other_runtime.context();
    let other_host_ref = other_host.host_ref();
    let mut input = fixture.input();
    input.expected_host = Some(&other_host_ref);
    assert!(matches!(
        fixture.sdk.verify_person_identity_chain(&input).await,
        Err(PersonIdentityVerificationError::HostRefMismatch)
    ));

    let other_person = Person::with_new_id(&fixture.authority_did).unwrap();
    let authority = TestAuthoritySigner {
        sdk: fixture.sdk.clone(),
        did: fixture.authority_did.clone(),
    };
    let other_binding = issue_person_host_binding(
        &fixture.host,
        &authority,
        &other_person,
        fixture.now.saturating_sub(60),
        Some(fixture.now + 3600),
    )
    .await
    .unwrap();
    let mut input = fixture.input();
    input.host_binding = &other_binding;
    assert!(matches!(
        fixture.sdk.verify_person_identity_chain(&input).await,
        Err(PersonIdentityVerificationError::HostBindingMismatch(field)) if field == "person_id"
    ));

    let mut wrong_binding = fixture.host_binding.as_principal_host_binding().clone();
    wrong_binding.claims.subject_kind = "service".into();
    assert!(matches!(
        PersonHostBinding::try_from(wrong_binding.clone()),
        Err(PersonHostBindingError::WrongSubjectKind(_))
    ));
    wrong_binding.claims.subject_kind = "person".into();
    wrong_binding.claims.role = Some("admin".into());
    assert!(matches!(
        PersonHostBinding::try_from(wrong_binding.clone()),
        Err(PersonHostBindingError::ConstraintNotAllowed)
    ));
}

#[tokio::test]
async fn person_host_binding_offer_accept_verify_and_serialization() {
    let fixture = fixture().await;
    let binding = &fixture.host_binding;
    assert_eq!(binding.person_id(), fixture.person.person_id.as_str());
    assert_eq!(binding.person_authority(), fixture.authority_did);
    assert_eq!(binding.host_id(), fixture.host.host_id());
    assert_eq!(
        binding.claims().subject_kind,
        PERSON_HOST_BINDING_SUBJECT_KIND
    );
    assert!(binding.claims().role.is_none());
    assert!(binding.claims().scope.is_none());
    assert!(binding.claims().workspace.is_none());
    assert_eq!(
        binding.claims().initial_host_key_binding_hash,
        fixture.host.current_host_key_binding().binding_hash()
    );
    assert_eq!(binding.claims().issuer_host, fixture.host.host_ref());
    assert!(binding.is_active_at(fixture.now));
    binding.verify_active(fixture.now).await.unwrap();

    let wire = serde_json::to_value(binding).unwrap();
    let decoded: PersonHostBinding = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(&decoded, binding);
    assert_eq!(serde_json::to_value(&decoded).unwrap(), wire);
    assert_eq!(wire["profile"], "host.principal-binding/v2");
    assert_eq!(wire["claims"]["subject_kind"], "person");

    let mut wrong_host_binding = wire.clone();
    wrong_host_binding["claims"]["host_id"] =
        Value::String(fixture.host.host_id().to_string() + "x");
    assert!(serde_json::from_value::<PersonHostBinding>(wrong_host_binding).is_err());

    let mut wrong_kind = wire;
    wrong_kind["claims"]["subject_kind"] = Value::String("service".into());
    assert!(serde_json::from_value::<PersonHostBinding>(wrong_kind).is_err());

    let claims = person_host_binding_claims(
        &fixture.person,
        &fixture.host,
        fixture.now.saturating_sub(10),
        Some(fixture.now + 10),
    )
    .unwrap();
    let acceptance = accept_person_host_binding(&fixture.host, &claims).unwrap();
    let wrong_authority = TestAuthoritySigner {
        sdk: fixture.sdk.clone(),
        did: fixture.provider_did.clone(),
    };
    assert!(matches!(
        issue_person_host_binding_from_claims(
            &fixture.host,
            &wrong_authority,
            claims.clone(),
            acceptance.clone(),
        )
        .await,
        Err(PersonHostBindingError::HostBinding(_))
    ));
    let valid_authority = TestAuthoritySigner {
        sdk: fixture.sdk.clone(),
        did: fixture.authority_did.clone(),
    };
    let reissued =
        issue_person_host_binding_from_claims(&fixture.host, &valid_authority, claims, acceptance)
            .await
            .unwrap();
    reissued.verify_active(fixture.now).await.unwrap();

    // Activity uses the signed claim window, so issuing a short lived binding covers expiry.
    let short_claims = person_host_binding_claims(
        &fixture.person,
        &fixture.host,
        fixture.now.saturating_sub(10),
        Some(fixture.now + 5),
    )
    .unwrap();
    let short_acceptance = accept_person_host_binding(&fixture.host, &short_claims).unwrap();
    let short_binding = issue_person_host_binding_from_claims(
        &fixture.host,
        &valid_authority,
        short_claims,
        short_acceptance,
    )
    .await
    .unwrap();
    short_binding
        .verify_active(fixture.now + 5)
        .await
        .unwrap_err();
}

#[tokio::test]
async fn person_host_binding_uniqueness_is_enforced_on_candidate_sets() {
    let fixture = fixture().await;
    let (second_runtime, _second_dir) = initialize_test_main().await;
    let second_host = second_runtime.context();
    let authority = TestAuthoritySigner {
        sdk: fixture.sdk.clone(),
        did: fixture.authority_did.clone(),
    };
    let second_binding = issue_person_host_binding(
        &second_host,
        &authority,
        &fixture.person,
        fixture.now.saturating_sub(60),
        Some(fixture.now + 3600),
    )
    .await
    .unwrap();
    assert!(matches!(
        verify_person_host_binding_set([&fixture.host_binding, &second_binding], fixture.now),
        Err(PersonHostBindingError::MultipleActiveHostsForPerson(_))
    ));

    let other_person = Person::with_new_id(&fixture.authority_did).unwrap();
    let same_host_other_person = issue_person_host_binding(
        &fixture.host,
        &authority,
        &other_person,
        fixture.now.saturating_sub(60),
        Some(fixture.now + 3600),
    )
    .await
    .unwrap();
    assert!(matches!(
        verify_person_host_binding_set(
            [&fixture.host_binding, &same_host_other_person],
            fixture.now
        ),
        Err(PersonHostBindingError::MultipleActivePersonsForHost(_))
    ));

    // An earlier expired binding for the same Person does not conflict with the current one.
    let old_binding = issue_person_host_binding(
        &second_host,
        &authority,
        &fixture.person,
        fixture.now.saturating_sub(120),
        Some(fixture.now.saturating_sub(60)),
    )
    .await
    .unwrap();
    verify_person_host_binding_set([&fixture.host_binding, &old_binding], fixture.now).unwrap();
}

#[tokio::test]
async fn person_identity_issuance_compensates_anchor_when_signing_fails() {
    let (sdk, _sdk_dir) = test_sdk();
    let provider_did = sdk.generate_did_key().await.unwrap();
    let authority_did = sdk.generate_did_key().await.unwrap();
    let person = Person::with_new_id(&authority_did).unwrap();
    let (runtime, _host_dir) = initialize_test_main().await;
    let host = runtime.context();
    let anchor = Arc::new(MockAnchorProvider::new(ANCHOR_ID));
    let error = sdk
        .issue_person_identity_credential(
            Arc::new(FailingIssuer {
                did: provider_did.clone(),
            }),
            PersonIdentityCredentialIssueRequest::new(
                &person,
                host.host_id(),
                PersonAssurance::phase1_simple(),
                None,
            ),
            anchor.clone(),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, DidSdkError::SigningFailed(_)));
    assert_eq!(anchor.creates.lock().unwrap().len(), 1);
    let revocations = anchor.revocations.lock().unwrap().clone();
    assert_eq!(revocations.len(), 1);
    assert_eq!(revocations[0].1, ANCHOR_ID);
    assert_eq!(revocations[0].0.anchor_type, json!({"kind": "IssuedVc"}));

    let anchor = Arc::new(MockAnchorProvider::new(ANCHOR_ID).failing_revocation());
    let error = sdk
        .issue_person_identity_credential(
            Arc::new(FailingIssuer {
                did: provider_did.clone(),
            }),
            PersonIdentityCredentialIssueRequest::new(
                &person,
                host.host_id(),
                PersonAssurance::phase1_simple(),
                None,
            ),
            anchor,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, DidSdkError::AnchorCompensationFailed(_)));
}

#[tokio::test]
async fn person_identity_issuance_rejects_self_issuance_authority_and_host() {
    let (sdk, _sdk_dir) = test_sdk();
    let authority_did = sdk.generate_did_key().await.unwrap();
    let person = Person::with_new_id(&authority_did).unwrap();
    let (runtime, _host_dir) = initialize_test_main().await;
    let host = runtime.context();
    let anchor = Arc::new(MockAnchorProvider::new(ANCHOR_ID));
    for issuer_did in [authority_did.clone(), host.host_id().to_string()] {
        let error = sdk
            .issue_person_identity_credential(
                Arc::new(TestIssuer {
                    sdk: sdk.clone(),
                    did: issuer_did,
                }),
                PersonIdentityCredentialIssueRequest::new(
                    &person,
                    host.host_id(),
                    PersonAssurance::phase1_simple(),
                    None,
                ),
                anchor.clone(),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, DidSdkError::InvalidArgument(_)));
    }
}

#[tokio::test]
async fn person_service_relationship_is_issued_anchored_and_verified() {
    let (sdk, _sdk_dir) = test_sdk();
    let service_did = sdk.generate_did_key().await.unwrap();
    let now = unix_now();
    let claims = PersonServiceRelationshipClaims {
        service_id: service_did.clone(),
        person_id: PersonId::parse("person:0123456789abcdef0123456789abcdef").unwrap(),
        relationship: "member".into(),
        scope: PersonRelationshipScope::Person,
        request_id: "request-1".into(),
        confirmation_hash: "confirmation-hash-1".into(),
        host_id: crate::host::host_id_from_key_seed(&[0x31; 32]),
        confirmed_at: now - 10,
        valid_until: now + 3600,
        address: None,
        person_authority: Some(crate::host::host_id_from_key_seed(&[0x41; 32])),
        recovery_authority: Some(crate::host::host_id_from_key_seed(&[0x42; 32])),
        recovery_transition_digest: Some(format!("blake2b:{}", "ab".repeat(32))),
    };
    let anchor = Arc::new(MockAnchorProvider::new(ANCHOR_ID));
    let credential = sdk
        .issue_person_service_relationship_vc(
            Arc::new(TestIssuer {
                sdk: sdk.clone(),
                did: service_did.clone(),
            }),
            claims.clone(),
            anchor.clone(),
        )
        .await
        .unwrap();
    assert_eq!(credential.anchor_id(), ANCHOR_ID);
    assert_eq!(credential.claims(), &claims);
    assert_eq!(anchor.creates.lock().unwrap().len(), 1);

    let json = serde_json::to_value(&credential).unwrap();
    assert_eq!(json["type"][1], "PersonServiceRelationshipVC");
    let decoded: PersonServiceRelationshipVc = serde_json::from_value(json).unwrap();
    assert_eq!(decoded, credential);

    let record = anchor_record_for(credential.credential(), 0, false);
    let anchor = verify_anchor(credential.credential(), &record, now).unwrap();
    let verified = sdk
        .verify_person_service_relationship(&credential, &anchor, now)
        .await
        .unwrap();
    assert_eq!(verified.claims, claims);
    assert_eq!(verified.anchor_id, ANCHOR_ID);

    assert!(matches!(
        sdk.verify_person_service_relationship(&credential, &anchor, now + 3600)
            .await,
        Err(PersonServiceRelationshipVerificationError::NotActive(_))
    ));

    let anchor_provider = Arc::new(MockAnchorProvider::new("anchor:person-relationship-2"));
    let mut address_claims = claims.clone();
    address_claims.scope = PersonRelationshipScope::Address;
    address_claims.address = Some("alice@example.com".into());
    sdk.issue_person_service_relationship_vc(
        Arc::new(TestIssuer {
            sdk: sdk.clone(),
            did: service_did.clone(),
        }),
        address_claims.clone(),
        anchor_provider,
    )
    .await
    .unwrap();

    let mut bad_scope = address_claims;
    bad_scope.scope = PersonRelationshipScope::Person;
    let anchor = Arc::new(MockAnchorProvider::new("anchor:bad-scope"));
    assert!(matches!(
        sdk.issue_person_service_relationship_vc(
            Arc::new(TestIssuer {
                sdk: sdk.clone(),
                did: service_did.clone(),
            }),
            bad_scope,
            anchor,
        )
        .await,
        Err(DidSdkError::InvalidArgument(_))
    ));

    let mut wrong_issuer_claims = claims;
    wrong_issuer_claims.service_id = "did:web:other-service.example".into();
    let anchor = Arc::new(MockAnchorProvider::new("anchor:wrong-issuer"));
    assert!(matches!(
        sdk.issue_person_service_relationship_vc(
            Arc::new(TestIssuer {
                sdk: sdk.clone(),
                did: service_did,
            }),
            wrong_issuer_claims,
            anchor,
        )
        .await,
        Err(DidSdkError::InvalidArgument(_))
    ));
}

#[tokio::test]
async fn person_service_relationship_rejects_expired_anchor_and_profile_mutations() {
    let (sdk, _sdk_dir) = test_sdk();
    let service_did = sdk.generate_did_key().await.unwrap();
    let now = unix_now();
    let claims = PersonServiceRelationshipClaims {
        service_id: service_did.clone(),
        person_id: PersonId::parse("person:0123456789abcdef0123456789abcdef").unwrap(),
        relationship: "member".into(),
        scope: PersonRelationshipScope::Person,
        request_id: "request-1".into(),
        confirmation_hash: "confirmation-hash-1".into(),
        host_id: crate::host::host_id_from_key_seed(&[0x31; 32]),
        confirmed_at: now - 10,
        valid_until: now + 3600,
        address: None,
        person_authority: None,
        recovery_authority: None,
        recovery_transition_digest: None,
    };
    let anchor = Arc::new(MockAnchorProvider::new(ANCHOR_ID));
    let credential = sdk
        .issue_person_service_relationship_vc(
            Arc::new(TestIssuer {
                sdk: sdk.clone(),
                did: service_did,
            }),
            claims.clone(),
            anchor,
        )
        .await
        .unwrap();
    let record = anchor_record_for(credential.credential(), now + 30, false);
    let verified = verify_anchor(credential.credential(), &record, now).unwrap();
    assert!(matches!(
        sdk.verify_person_service_relationship(&credential, &verified, now + 30)
            .await,
        Err(PersonServiceRelationshipVerificationError::Anchor(
            crate::AnchorVerificationError::AnchorExpired(_)
        ))
    ));

    let mut json = serde_json::to_value(&credential).unwrap();
    json["credentialSubject"]["profile"] =
        Value::String("credential.person-service-relationship/v2".into());
    let changed: VerifiableCredential = serde_json::from_value(json).unwrap();
    assert!(matches!(
        PersonServiceRelationshipVc::try_from(changed),
        Err(PersonServiceRelationshipError::UnsupportedProfile(_))
    ));

    let mut json = serde_json::to_value(&credential).unwrap();
    json["issuer"] = Value::String("did:web:other-service.example".into());
    let changed: VerifiableCredential = serde_json::from_value(json).unwrap();
    assert!(matches!(
        PersonServiceRelationshipVc::try_from(changed),
        Err(PersonServiceRelationshipError::IssuerMismatch { .. })
    ));

    let mut json = serde_json::to_value(&credential).unwrap();
    json.as_object_mut().unwrap().remove("anchor_id");
    let changed: VerifiableCredential = serde_json::from_value(json).unwrap();
    assert!(matches!(
        PersonServiceRelationshipVc::try_from(changed),
        Err(PersonServiceRelationshipError::InvalidField {
            field: "anchor_id",
            ..
        })
    ));
}
