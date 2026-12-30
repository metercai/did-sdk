//! Track B unified issuance v2 tests: shared context/receipt, dispatcher and policy gates.

#![allow(clippy::field_reassign_with_default)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use did_sdk::issuance_v2::{
    IssuanceAnchorMode, IssuanceOrigin, IssuanceRequest, IssuanceV2Error, PredecessorCredentialRef,
    ProfileReissueDispatcher, ReissueAuthorization, ReissueSuccessor, ReissueValidator,
    host_migration_grant_digest,
};
use did_sdk::keyvault_core::MemoryKeystore;
use did_sdk::migration::{MigrationGrantAction, MigrationNewHost, MigrationOldHost};
use did_sdk::server_request::AutoConfirmHandler;
use did_sdk::{
    AnchorIntent, CredentialAnchorProvider, CredentialIssuer, DidSdk, DidSdkConfig, DidSdkError,
    EMAIL_BINDING_VC_PROFILE, EMAIL_BINDING_VC_TYPE, IssuancePolicy, IssuancePolicyContext,
    IssuancePolicyDecision, IssuancePolicyError, IssuancePolicyRef, IssuancePolicyRegistry,
    ServiceCredentialRequest, Signature, SigningContext, build_did_sdk_with_vault, host, vc_hash,
};
use did_sdk::{PersonHostMigrationGrant, PersonId};
use secrecy::SecretString;
use serde_json::{Value, json};

const PROFILE: &str = "credential.test-policy/v1";
const CREDENTIAL_TYPE: &str = "TestPolicyCredential";

fn config(dir: &Path) -> DidSdkConfig {
    let mut config = DidSdkConfig::default();
    config.store_root = dir.join("vc");
    config.key_vault_scheme = "memory-keystore".into();
    config.resolved_password = Some(SecretString::from("test".to_string()));
    config
}

fn sdk(dir: &Path) -> Arc<DidSdk> {
    build_did_sdk_with_vault(&config(dir), Arc::new(MemoryKeystore::new())).unwrap()
}

struct LocalIssuer {
    sdk: Arc<DidSdk>,
    did: String,
    sign_calls: AtomicUsize,
}

#[async_trait]
impl CredentialIssuer for LocalIssuer {
    fn issuer_did(&self) -> &str {
        &self.did
    }

    async fn sign_credential(&self, signing_input: &[u8]) -> Result<Signature, DidSdkError> {
        self.sign_calls.fetch_add(1, Ordering::SeqCst);
        self.sdk
            .sign_with_did(
                &self.did,
                signing_input,
                SigningContext {
                    purpose: "credential-issue".into(),
                    payload_summary: "test issuance v2 VC".into(),
                    requestor: None,
                },
            )
            .await
    }
}

struct RecordingPolicy {
    policy_id: &'static str,
    version: u64,
    decision: Mutex<IssuancePolicyDecision>,
    deny_reissue: bool,
    contexts: Mutex<Vec<IssuancePolicyContext>>,
}

impl RecordingPolicy {
    fn allowing(policy_id: &'static str, version: u64) -> Arc<Self> {
        Arc::new(Self {
            policy_id,
            version,
            decision: Mutex::new(IssuancePolicyDecision::Allow {
                max_valid_until: None,
            }),
            deny_reissue: false,
            contexts: Mutex::new(Vec::new()),
        })
    }

    fn with_cap(policy_id: &'static str, version: u64, cap: u64) -> Arc<Self> {
        Arc::new(Self {
            policy_id,
            version,
            decision: Mutex::new(IssuancePolicyDecision::Allow {
                max_valid_until: Some(cap),
            }),
            deny_reissue: false,
            contexts: Mutex::new(Vec::new()),
        })
    }

    fn deny_all(policy_id: &'static str, version: u64) -> Arc<Self> {
        Arc::new(Self {
            policy_id,
            version,
            decision: Mutex::new(IssuancePolicyDecision::Deny {
                reason: "not eligible".into(),
            }),
            deny_reissue: false,
            contexts: Mutex::new(Vec::new()),
        })
    }

    fn allowing_fresh_but_denying_reissue(policy_id: &'static str, version: u64) -> Arc<Self> {
        Arc::new(Self {
            policy_id,
            version,
            decision: Mutex::new(IssuancePolicyDecision::Allow {
                max_valid_until: None,
            }),
            deny_reissue: true,
            contexts: Mutex::new(Vec::new()),
        })
    }

    fn contexts(&self) -> Vec<IssuancePolicyContext> {
        self.contexts.lock().unwrap().clone()
    }
}

impl IssuancePolicy for RecordingPolicy {
    fn policy_id(&self) -> &str {
        self.policy_id
    }

    fn version(&self) -> u64 {
        self.version
    }

    fn evaluate(&self, context: &IssuancePolicyContext) -> IssuancePolicyDecision {
        self.contexts.lock().unwrap().push(context.clone());
        if self.deny_reissue {
            return if matches!(
                context.issuance_reason,
                did_sdk::IssuanceReason::Fresh | did_sdk::IssuanceReason::Ordinary
            ) {
                IssuancePolicyDecision::allow()
            } else {
                IssuancePolicyDecision::deny("reissue reason is not permitted by this policy")
            };
        }
        self.decision.lock().unwrap().clone()
    }
}

fn registry_for_profile(
    policy: Arc<dyn IssuancePolicy>,
    policy_id: &str,
    version: u64,
    profile: &str,
) -> Arc<IssuancePolicyRegistry> {
    let mut registry = IssuancePolicyRegistry::new();
    registry.register(policy).unwrap();
    registry.activate(profile, IssuancePolicyRef::new(policy_id, version));
    Arc::new(registry)
}

fn registry(
    policy: Arc<dyn IssuancePolicy>,
    policy_id: &str,
    version: u64,
) -> Arc<IssuancePolicyRegistry> {
    registry_for_profile(policy, policy_id, version, PROFILE)
}

struct TestAnchorProvider {
    create_calls: AtomicUsize,
    revoke_calls: AtomicUsize,
    anchor_id: &'static str,
}

impl TestAnchorProvider {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            create_calls: AtomicUsize::new(0),
            revoke_calls: AtomicUsize::new(0),
            anchor_id: "anchor:v2-new",
        })
    }
}

#[async_trait]
impl CredentialAnchorProvider for TestAnchorProvider {
    fn anchor_intent(&self) -> AnchorIntent {
        AnchorIntent {
            anchor_type: json!("IssuedVc"),
            valid_until: 0,
            subject: None,
            public_payload: None,
            service_id: None,
            idempotency_key: Some("issuance-v2-test".into()),
        }
    }

    async fn create_anchor(
        &self,
        _intent: &AnchorIntent,
        _payload_hash: &str,
    ) -> Result<String, DidSdkError> {
        self.create_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.anchor_id.to_string())
    }

    async fn revoke_anchor(
        &self,
        _intent: &AnchorIntent,
        _anchor_id: &str,
    ) -> Result<(), DidSdkError> {
        self.revoke_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

struct FixedSuccessorValidator {
    profile: &'static str,
    claims: Value,
    requested_valid_until: Option<u64>,
    credential_status: Option<Value>,
    calls: AtomicUsize,
}

impl FixedSuccessorValidator {
    fn new(profile: &'static str, claims: Value, requested_valid_until: Option<u64>) -> Self {
        Self {
            profile,
            claims,
            requested_valid_until,
            credential_status: None,
            calls: AtomicUsize::new(0),
        }
    }

    fn with_credential_status(mut self, credential_status: Value) -> Self {
        self.credential_status = Some(credential_status);
        self
    }
}

#[async_trait]
impl ReissueValidator for FixedSuccessorValidator {
    type Evidence = ();

    fn profile(&self) -> &str {
        self.profile
    }

    async fn validate(
        &self,
        request: &IssuanceRequest,
        authorization: &ReissueAuthorization,
        _evidence: &Self::Evidence,
    ) -> Result<ReissueSuccessor, IssuanceV2Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if request.origin.reason() != authorization.reason {
            return Err(IssuanceV2Error::InvalidAuthorization(
                "test validator observed a mismatched origin".into(),
            ));
        }
        Ok(ReissueSuccessor {
            credential_type: request.credential_type.clone(),
            claims: self.claims.clone(),
            requested_valid_until: self.requested_valid_until,
            disclosable: Vec::new(),
            credential_status: self.credential_status.clone(),
        })
    }
}

fn predecessor(issuer: &str) -> PredecessorCredentialRef {
    PredecessorCredentialRef::new("ab".repeat(32), "anchor:old", issuer).unwrap()
}

fn expected_new_host() -> host::HostRef {
    host::HostRef {
        host_id: host::host_id_from_key_seed(&[0x42; 32]),
        host_key_binding_hash: format!("blake2b:{}", "cd".repeat(32)),
    }
}

fn host_migration_authorization(issuer: &str) -> ReissueAuthorization {
    ReissueAuthorization::host_migration(
        predecessor(issuer),
        "migration-v2-1",
        format!("blake2b:{}", "ef".repeat(32)),
        expected_new_host(),
    )
    .unwrap()
}

const EMAIL_ANCHOR_ID: &str = "anchor:email-preserved-1";

fn email_credential_status() -> Value {
    json!({
        "id": format!("chain:{EMAIL_ANCHOR_ID}"),
        "type": "AnchorStatus",
        "anchorId": EMAIL_ANCHOR_ID,
    })
}

fn email_claims(subject_host: &str) -> Value {
    json!({
        "id": host::host_id_from_key_seed(&[0x56; 32]),
        "email": "alice@example.com",
        "profile": EMAIL_BINDING_VC_PROFILE,
        "issuer_host": {
            "host_id": host::host_id_from_key_seed(&[0x55; 32]),
            "host_key_binding_hash": format!("blake2b:{}", "66".repeat(32)),
        },
        "subject_host": subject_host,
    })
}

fn email_host_proof() -> did_sdk::host::HostExecutionProof {
    did_sdk::host::HostExecutionProof {
        profile: "aimail.host-execution-proof/v2".into(),
        purpose: "credential.email-binding-vc.issue".into(),
        payload_hash: format!("blake2b:{}", "11".repeat(32)),
        host_id: host::host_id_from_key_seed(&[0x55; 32]),
        host_key_binding_hash: format!("blake2b:{}", "66".repeat(32)),
        issued_at: 1,
        nonce: "00".repeat(32),
        signature: vec![0x33; 64],
    }
}

fn claims(host_id: Option<&str>, display_name: &str) -> Value {
    let mut value = json!({
        "id": "did:key:z6MkTestPolicySubject",
        "profile": PROFILE,
        "display_name": display_name,
    });
    if let Some(host_id) = host_id {
        value["host_id"] = json!(host_id);
    }
    value
}

#[tokio::test]
async fn fresh_issuance_uses_shared_policy_context_and_returns_fresh_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = sdk(dir.path());
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    let did = sdk.generate_did_key().await.unwrap();
    let issuer = Arc::new(LocalIssuer {
        sdk: sdk.clone(),
        did: did.clone(),
        sign_calls: AtomicUsize::new(0),
    });
    let policy = RecordingPolicy::with_cap("issuance-v2-policy", 7, 1_900_000_000);
    sdk.set_issuance_policy_registry(registry(policy.clone(), "issuance-v2-policy", 7));

    let anchor = TestAnchorProvider::new();
    let request = ServiceCredentialRequest {
        credential_type: CREDENTIAL_TYPE.into(),
        credential_subject: claims(None, "Alice"),
        disclosable: Vec::new(),
        expiration_date: Some("2035-01-01T00:00:00Z".into()),
        credential_status: None,
    };
    let result = sdk
        .issue_fresh_service_vc_v2(issuer.clone(), request, Some(anchor.clone()))
        .await
        .unwrap();

    assert_eq!(issuer.sign_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        result.receipt.issuance_reason,
        did_sdk::IssuanceReason::Fresh
    );
    assert_eq!(result.receipt.policy_id, "issuance-v2-policy");
    assert_eq!(result.receipt.policy_version, 7);
    assert_eq!(result.receipt.profile, PROFILE);
    assert!(result.receipt.predecessor.is_none());
    assert!(result.receipt.migration_id.is_none());
    assert!(result.receipt.authorization_digest.is_none());
    assert!(result.receipt.expected_new_host.is_none());
    assert_eq!(result.receipt.effective_valid_until, Some(1_900_000_000));
    assert_eq!(result.receipt.new_credential.issuer, did);
    assert_eq!(
        result.receipt.new_credential.credential_type,
        CREDENTIAL_TYPE
    );
    assert_eq!(
        result.receipt.new_credential.vc_hash,
        vc_hash(&result.issued.credential).unwrap()
    );
    assert_eq!(
        result
            .receipt
            .new_anchor
            .as_ref()
            .map(|anchor| anchor.anchor_id.as_str()),
        Some("anchor:v2-new")
    );
    assert_eq!(anchor.create_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        result.issued.credential.expiration_date.as_deref(),
        Some("2030-03-17T17:46:40Z")
    );

    let contexts = policy.contexts();
    assert_eq!(contexts.len(), 1);
    let context = &contexts[0];
    assert_eq!(context.issuance_reason, did_sdk::IssuanceReason::Fresh);
    assert_eq!(context.issuer, did);
    assert_eq!(context.profile, PROFILE);
    assert_eq!(
        context.subject.as_deref(),
        Some("did:key:z6MkTestPolicySubject")
    );
    assert_eq!(context.requested_valid_until, Some(2_051_222_400));
    assert_eq!(context.attribute("display_name"), Some("Alice"));
    assert!(context.predecessor.is_none());
    assert!(context.migration_id.is_none());
    assert!(context.authorization_digest.is_none());
    assert!(context.expected_new_host.is_none());

    // The receipt survives wire serialization with its reason and policy identity.
    let roundtrip: did_sdk::issuance_v2::IssuanceReceipt =
        serde_json::from_str(&serde_json::to_string(&result.receipt).unwrap()).unwrap();
    assert_eq!(roundtrip, result.receipt);
}

#[tokio::test]
async fn reissue_uses_same_policy_context_and_returns_predecessor_and_anchor_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = sdk(dir.path());
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    let did = sdk.generate_did_key().await.unwrap();
    let issuer = Arc::new(LocalIssuer {
        sdk: sdk.clone(),
        did: did.clone(),
        sign_calls: AtomicUsize::new(0),
    });
    let policy = RecordingPolicy::with_cap("issuance-v2-policy", 3, 1_950_000_000);
    sdk.set_issuance_policy_registry(registry(policy.clone(), "issuance-v2-policy", 3));
    let anchor = TestAnchorProvider::new();
    let new_host = host::host_id_from_key_seed(&[0x42; 32]);
    let validator = FixedSuccessorValidator::new(
        PROFILE,
        claims(Some(&new_host), "Alice on new host"),
        Some(2_000_000_000),
    );
    let authorization = host_migration_authorization(&did);
    let request =
        IssuanceRequest::reissue_intent(&did, PROFILE, CREDENTIAL_TYPE, authorization.clone())
            .unwrap();
    let dispatcher = sdk.issuance_v2_dispatcher().unwrap();
    let authorized = dispatcher
        .authorize_reissue(request, &validator, &())
        .await
        .unwrap();
    assert_eq!(validator.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        authorized.policy_context().issuance_reason(),
        did_sdk::IssuanceReason::HostMigrationReissue
    );
    assert_eq!(
        authorized.policy_context().predecessor(),
        Some(&authorization.predecessor)
    );
    assert_eq!(
        authorized.policy_context().migration_id(),
        Some("migration-v2-1")
    );
    assert_eq!(
        authorized.policy_context().grant_digest(),
        Some(authorization.authorization_digest.as_str())
    );
    assert_eq!(
        authorized.policy_context().expected_new_host(),
        Some(&expected_new_host())
    );

    let result = sdk
        .issue_authorized_v2(issuer.clone(), authorized, Some(anchor.clone()))
        .await
        .unwrap();
    assert_eq!(issuer.sign_calls.load(Ordering::SeqCst), 1);
    assert_eq!(anchor.create_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        result.receipt.issuance_reason,
        did_sdk::IssuanceReason::HostMigrationReissue
    );
    assert_eq!(
        result.receipt.predecessor.as_ref(),
        Some(&authorization.predecessor)
    );
    assert_eq!(
        result.receipt.migration_id.as_deref(),
        Some("migration-v2-1")
    );
    assert_eq!(
        result.receipt.authorization_digest.as_deref(),
        Some(authorization.authorization_digest.as_str())
    );
    assert_eq!(result.receipt.expected_new_host, Some(expected_new_host()));
    assert_eq!(result.receipt.new_credential.issuer, did);
    assert_eq!(
        result.receipt.new_credential.vc_hash,
        vc_hash(&result.issued.credential).unwrap()
    );
    let receipt_anchor = result.receipt.new_anchor.expect("reissue receipt anchor");
    assert_eq!(receipt_anchor.anchor_id, "anchor:v2-new");
    assert_eq!(
        receipt_anchor.payload_hash,
        result.issued.anchor_payload_hash
    );
    assert_eq!(result.receipt.effective_valid_until, Some(1_950_000_000));
    assert_eq!(
        result.issued.credential.credential_subject["host_id"],
        json!(new_host)
    );

    let contexts = policy.contexts();
    assert_eq!(contexts.len(), 1);
    let context = &contexts[0];
    assert_eq!(
        context.issuance_reason,
        did_sdk::IssuanceReason::HostMigrationReissue
    );
    assert_eq!(
        context.predecessor.as_ref(),
        Some(&authorization.predecessor)
    );
    assert_eq!(context.migration_id.as_deref(), Some("migration-v2-1"));
    assert_eq!(
        context.authorization_digest.as_deref(),
        Some(authorization.authorization_digest.as_str())
    );
    assert_eq!(context.expected_new_host, Some(expected_new_host()));
    // One policy evaluation for both dispatch and signing; signing cannot re-evaluate with a Fresh context.
    assert_eq!(context.issuance_reason, result.receipt.issuance_reason);
}

#[tokio::test]
async fn dispatcher_rejects_crossed_origins_and_wrong_validator_profile() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = sdk(dir.path());
    let did = sdk.generate_did_key().await.unwrap();
    let policy = RecordingPolicy::allowing("issuance-v2-policy", 1);
    sdk.set_issuance_policy_registry(registry(policy.clone(), "issuance-v2-policy", 1));
    let dispatcher = sdk.issuance_v2_dispatcher().unwrap();

    let fresh = IssuanceRequest::fresh(&did, PROFILE, CREDENTIAL_TYPE, claims(None, "Alice"), None);
    let validator = FixedSuccessorValidator::new(PROFILE, claims(None, "Alice"), None);
    assert!(matches!(
        dispatcher.authorize_reissue(fresh, &validator, &()).await,
        Err(IssuanceV2Error::InvalidOrigin(_))
    ));

    let authorization = host_migration_authorization(&did);
    let reissue =
        IssuanceRequest::reissue_intent(&did, PROFILE, CREDENTIAL_TYPE, authorization.clone())
            .unwrap();
    assert!(matches!(
        dispatcher.authorize_fresh(reissue.clone()),
        Err(IssuanceV2Error::InvalidOrigin(_))
    ));

    let wrong_validator =
        FixedSuccessorValidator::new("credential.other/v1", claims(None, "Alice"), None);
    assert!(matches!(
        dispatcher
            .authorize_reissue(reissue.clone(), &wrong_validator, &())
            .await,
        Err(IssuanceV2Error::ValidatorProfileMismatch { .. })
    ));
    assert_eq!(wrong_validator.calls.load(Ordering::SeqCst), 0);

    // A HostMigrationReissue without its required migration id fails before policy/validator work.
    let bad_authorization = ReissueAuthorization {
        reason: did_sdk::IssuanceReason::HostMigrationReissue,
        predecessor: predecessor(&did),
        authorization_digest: format!("blake2b:{}", "ef".repeat(32)),
        migration_id: None,
        expected_new_host: Some(expected_new_host()),
    };
    let bad_origin = IssuanceOrigin::Reissue {
        authorization: bad_authorization,
    };
    let mut bad_request = reissue;
    bad_request.origin = bad_origin;
    assert!(matches!(
        dispatcher
            .authorize_reissue(bad_request, &validator, &())
            .await,
        Err(IssuanceV2Error::InvalidAuthorization(_))
    ));
    assert_eq!(validator.calls.load(Ordering::SeqCst), 0);
    assert!(policy.contexts().is_empty());
}

#[tokio::test]
async fn missing_unknown_or_denying_policy_fails_closed_and_signing_rechecks_installed_policy() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = sdk(dir.path());
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    let did = sdk.generate_did_key().await.unwrap();
    let issuer = Arc::new(LocalIssuer {
        sdk: sdk.clone(),
        did: did.clone(),
        sign_calls: AtomicUsize::new(0),
    });
    let anchor = TestAnchorProvider::new();
    let request =
        IssuanceRequest::fresh(&did, PROFILE, CREDENTIAL_TYPE, claims(None, "Alice"), None);

    // The convenience Fresh entry point also fails closed (as a policy error) without a registry.
    let fresh_credential_request = ServiceCredentialRequest {
        credential_type: CREDENTIAL_TYPE.into(),
        credential_subject: claims(None, "Alice"),
        disclosable: Vec::new(),
        expiration_date: None,
        credential_status: None,
    };
    let error = sdk
        .issue_fresh_service_vc_v2(
            issuer.clone(),
            fresh_credential_request,
            Some(anchor.clone()),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        DidSdkError::IssuancePolicy(IssuancePolicyError::Unavailable(_))
    ));
    assert_eq!(issuer.sign_calls.load(Ordering::SeqCst), 0);

    // No active policy: v2 has no legacy no-policy allow.
    let empty = Arc::new(IssuancePolicyRegistry::new());
    let empty_dispatcher = ProfileReissueDispatcher::new(empty);
    assert!(matches!(
        empty_dispatcher.authorize_fresh(request.clone()),
        Err(IssuanceV2Error::Policy(IssuancePolicyError::Unavailable(_)))
    ));

    // Active policy points to an unknown/unregistered version.
    let mut unknown = IssuancePolicyRegistry::new();
    unknown.activate(PROFILE, IssuancePolicyRef::new("issuance-v2-policy", 99));
    let unknown_dispatcher = ProfileReissueDispatcher::new(Arc::new(unknown));
    assert!(matches!(
        unknown_dispatcher.authorize_fresh(request.clone()),
        Err(IssuanceV2Error::Policy(IssuancePolicyError::Unavailable(_)))
    ));

    // Policy denial blocks before signing.
    let deny = RecordingPolicy::deny_all("issuance-v2-policy", 1);
    let deny_dispatcher =
        ProfileReissueDispatcher::new(registry(deny.clone(), "issuance-v2-policy", 1));
    assert!(matches!(
        deny_dispatcher.authorize_fresh(request.clone()),
        Err(IssuanceV2Error::Policy(IssuancePolicyError::Denied(_)))
    ));
    assert_eq!(issuer.sign_calls.load(Ordering::SeqCst), 0);

    // Fresh may be allowed while Reissue is denied by the same required policy.
    let fresh_only_policy =
        RecordingPolicy::allowing_fresh_but_denying_reissue("issuance-v2-policy", 1);
    let fresh_only_registry = registry(fresh_only_policy.clone(), "issuance-v2-policy", 1);
    sdk.set_issuance_policy_registry(fresh_only_registry.clone());
    let dispatcher = sdk.issuance_v2_dispatcher().unwrap();
    let validator = FixedSuccessorValidator::new(PROFILE, claims(None, "Alice"), None);
    let authorization = host_migration_authorization(&did);
    let reissue =
        IssuanceRequest::reissue_intent(&did, PROFILE, CREDENTIAL_TYPE, authorization).unwrap();
    assert!(matches!(
        dispatcher.authorize_reissue(reissue, &validator, &()).await,
        Err(IssuanceV2Error::Policy(IssuancePolicyError::Denied(_)))
    ));
    assert_eq!(issuer.sign_calls.load(Ordering::SeqCst), 0);
    assert_eq!(fresh_only_policy.contexts().len(), 1);

    // A token authorized by a permissive registry cannot be signed when the SDK has no installed registry.
    sdk.clear_issuance_policy_registry();
    let permissive = ProfileReissueDispatcher::new(registry(
        RecordingPolicy::allowing("issuance-v2-policy", 1),
        "issuance-v2-policy",
        1,
    ));
    let token = permissive.authorize_fresh(request.clone()).unwrap();
    let error = sdk
        .issue_authorized_v2(issuer.clone(), token, Some(anchor.clone()))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        DidSdkError::IssuancePolicy(IssuancePolicyError::Unavailable(_))
    ));
    assert_eq!(issuer.sign_calls.load(Ordering::SeqCst), 0);

    // A token for one active policy cannot be signed under a different installed policy.
    let installed = registry(
        RecordingPolicy::deny_all("installed-policy", 1),
        "installed-policy",
        1,
    );
    sdk.set_issuance_policy_registry(installed);
    let token = permissive.authorize_fresh(request).unwrap();
    let error = sdk
        .issue_authorized_v2(issuer.clone(), token, Some(anchor.clone()))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        DidSdkError::IssuancePolicy(IssuancePolicyError::Unavailable(_))
    ));
    assert_eq!(issuer.sign_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn claim_upgrade_and_renewal_reasons_share_the_reissue_pipeline_and_receipts() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = sdk(dir.path());
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    let did = sdk.generate_did_key().await.unwrap();
    let issuer = Arc::new(LocalIssuer {
        sdk: sdk.clone(),
        did: did.clone(),
        sign_calls: AtomicUsize::new(0),
    });
    let policy = RecordingPolicy::allowing("issuance-v2-policy", 2);
    sdk.set_issuance_policy_registry(registry(policy.clone(), "issuance-v2-policy", 2));
    let dispatcher = sdk.issuance_v2_dispatcher().unwrap();
    let anchor = TestAnchorProvider::new();
    let validator =
        FixedSuccessorValidator::new(PROFILE, claims(None, "Alice"), Some(1_999_999_999));

    let cases = [
        (
            ReissueAuthorization::claim_upgrade(
                predecessor(&did),
                format!("blake2b:{}", "11".repeat(32)),
            )
            .unwrap(),
            did_sdk::IssuanceReason::ClaimUpgrade,
        ),
        (
            ReissueAuthorization::renewal(
                predecessor(&did),
                format!("blake2b:{}", "22".repeat(32)),
            )
            .unwrap(),
            did_sdk::IssuanceReason::Renewal,
        ),
    ];

    for (authorization, reason) in cases {
        let request =
            IssuanceRequest::reissue_intent(&did, PROFILE, CREDENTIAL_TYPE, authorization.clone())
                .unwrap();
        let authorized = dispatcher
            .authorize_reissue(request, &validator, &())
            .await
            .unwrap();
        assert_eq!(authorized.policy_context().issuance_reason(), reason);
        assert_eq!(
            authorized.policy_context().predecessor(),
            Some(&authorization.predecessor)
        );
        assert!(authorized.policy_context().migration_id().is_none());
        assert_eq!(
            authorized.policy_context().grant_digest(),
            Some(authorization.authorization_digest.as_str())
        );
        assert!(authorized.policy_context().expected_new_host().is_none());

        let result = sdk
            .issue_authorized_v2(issuer.clone(), authorized, Some(anchor.clone()))
            .await
            .unwrap();
        assert_eq!(result.receipt.issuance_reason, reason);
        assert_eq!(
            result.receipt.predecessor.as_ref(),
            Some(&authorization.predecessor)
        );
        assert_eq!(
            result.receipt.authorization_digest.as_deref(),
            Some(authorization.authorization_digest.as_str())
        );
        assert!(result.receipt.migration_id.is_none());
        assert!(result.receipt.expected_new_host.is_none());
        assert!(result.receipt.new_anchor.is_some());
    }

    assert_eq!(issuer.sign_calls.load(Ordering::SeqCst), 2);
    assert_eq!(anchor.create_calls.load(Ordering::SeqCst), 2);
    let contexts = policy.contexts();
    assert_eq!(contexts.len(), 2);
    assert_eq!(
        contexts[0].issuance_reason,
        did_sdk::IssuanceReason::ClaimUpgrade
    );
    assert_eq!(
        contexts[1].issuance_reason,
        did_sdk::IssuanceReason::Renewal
    );
}

#[test]
fn metadata_validation_and_host_migration_grant_digest_are_consistent() {
    assert!(matches!(
        PredecessorCredentialRef::new("not-a-hash", "anchor:old", "did:web:provider.example"),
        Err(IssuanceV2Error::InvalidPredecessor(_))
    ));
    let predecessor =
        PredecessorCredentialRef::new("ab".repeat(32), "anchor:old", "did:web:provider.example")
            .unwrap();
    assert!(ReissueAuthorization::claim_upgrade(predecessor, "not-a-digest").is_err());
    assert!(
        ReissueAuthorization::host_migration(
            PredecessorCredentialRef::new(
                "ab".repeat(32),
                "anchor:old",
                "did:web:provider.example"
            )
            .unwrap(),
            "",
            format!("blake2b:{}", "ef".repeat(32)),
            expected_new_host(),
        )
        .is_err()
    );
    assert!(
        ReissueAuthorization {
            reason: did_sdk::IssuanceReason::Fresh,
            predecessor: PredecessorCredentialRef::new(
                "ab".repeat(32),
                "anchor:old",
                "did:web:provider.example",
            )
            .unwrap(),
            authorization_digest: format!("blake2b:{}", "ef".repeat(32)),
            migration_id: None,
            expected_new_host: None,
        }
        .validate()
        .is_err()
    );

    let person_id = PersonId::parse("person:0123456789abcdef0123456789abcdef").unwrap();
    let binding_hash = format!("blake2b:{}", "cd".repeat(32));
    let grant = PersonHostMigrationGrant::new(
        "migration-digest-1",
        person_id,
        MigrationOldHost {
            host_id: host::host_id_from_key_seed(&[1; 32]),
            host_key_binding_hash: binding_hash.clone(),
            person_authority: host::host_id_from_key_seed(&[2; 32]),
            credential_anchor_refs: Vec::new(),
        },
        MigrationNewHost {
            host_id: host::host_id_from_key_seed(&[3; 32]),
            host_key_binding_hash: binding_hash,
            person_authority: host::host_id_from_key_seed(&[4; 32]),
            host_identity_anchor_id: "anchor:new-host".into(),
        },
        "challenge-1",
        100,
        200,
        [MigrationGrantAction::ProviderIdentityReissue]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let digest = host_migration_grant_digest(&grant).unwrap();
    assert!(digest.starts_with("blake2b:"));
    assert_eq!(digest.len(), "blake2b:".len() + 64);
    assert_eq!(digest, host_migration_grant_digest(&grant).unwrap());

    let authorization = ReissueAuthorization::from_host_migration_grant(
        PredecessorCredentialRef::new(
            "ab".repeat(32),
            "anchor:old",
            host::host_id_from_key_seed(&[5; 32]),
        )
        .unwrap(),
        &grant,
    )
    .unwrap();
    assert_eq!(
        authorization.reason,
        did_sdk::IssuanceReason::HostMigrationReissue
    );
    assert_eq!(
        authorization.migration_id.as_deref(),
        Some("migration-digest-1")
    );
    assert_eq!(authorization.authorization_digest, digest);
    assert_eq!(
        authorization.expected_new_host,
        Some(host::HostRef {
            host_id: grant.new_host.host_id.clone(),
            host_key_binding_hash: grant.new_host.host_key_binding_hash.clone(),
        })
    );
}

#[tokio::test]
async fn fresh_requires_a_new_anchor_and_preserved_mode_is_allowlisted() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = sdk(dir.path());
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    let did = sdk.generate_did_key().await.unwrap();
    let issuer = Arc::new(LocalIssuer {
        sdk: sdk.clone(),
        did: did.clone(),
        sign_calls: AtomicUsize::new(0),
    });
    let policy = RecordingPolicy::allowing("issuance-v2-policy", 1);
    sdk.set_issuance_policy_registry(registry(policy, "issuance-v2-policy", 1));
    let dispatcher = sdk.issuance_v2_dispatcher().unwrap();
    let subject_host = host::host_id_from_key_seed(&[0x54; 32]);

    // Ordinary Fresh issuance still requires a new top-level anchor.
    let fresh_request = ServiceCredentialRequest {
        credential_type: CREDENTIAL_TYPE.into(),
        credential_subject: claims(None, "Alice"),
        disclosable: Vec::new(),
        expiration_date: None,
        credential_status: None,
    };
    let error = sdk
        .issue_fresh_service_vc_v2(issuer.clone(), fresh_request, None)
        .await
        .unwrap_err();
    assert!(matches!(error, DidSdkError::InvalidArgument(_)));
    assert_eq!(issuer.sign_calls.load(Ordering::SeqCst), 0);
    let token = dispatcher
        .authorize_fresh(IssuanceRequest::fresh(
            &did,
            PROFILE,
            CREDENTIAL_TYPE,
            claims(None, "Alice"),
            None,
        ))
        .unwrap();
    let error = sdk
        .issue_authorized_v2(issuer.clone(), token, None)
        .await
        .unwrap_err();
    assert!(matches!(error, DidSdkError::InvalidArgument(_)));

    // Preserved-anchor mode is not a silent exemption for other profiles.
    let mut non_exempt =
        IssuanceRequest::fresh(&did, PROFILE, CREDENTIAL_TYPE, claims(None, "Alice"), None)
            .preserving_existing_anchor();
    non_exempt.credential_status = Some(email_credential_status());
    assert!(matches!(
        dispatcher.authorize_fresh(non_exempt),
        Err(IssuanceV2Error::InvalidAnchorMode(_))
    ));

    // The allowlisted EmailBinding profile still needs the preserved anchor evidence.
    let mut missing_evidence = IssuanceRequest::fresh(
        &did,
        EMAIL_BINDING_VC_PROFILE,
        EMAIL_BINDING_VC_TYPE,
        email_claims(&subject_host),
        Some(1_900_000_000),
    )
    .preserving_existing_anchor();
    missing_evidence.credential_status = Some(json!({"type": "AnchorStatus"}));
    assert!(matches!(
        dispatcher.authorize_fresh(missing_evidence),
        Err(IssuanceV2Error::InvalidAnchorMode(_))
    ));
    assert_eq!(issuer.sign_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn issue_authorized_v2_accepts_anchor_none_for_email_binding_preserved_mode() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = sdk(dir.path());
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    let did = sdk.generate_did_key().await.unwrap();
    let issuer = Arc::new(LocalIssuer {
        sdk: sdk.clone(),
        did: did.clone(),
        sign_calls: AtomicUsize::new(0),
    });
    let policy = RecordingPolicy::allowing("issuance-v2-policy", 1);
    sdk.set_issuance_policy_registry(registry_for_profile(
        policy,
        "issuance-v2-policy",
        1,
        EMAIL_BINDING_VC_PROFILE,
    ));
    let subject_host = host::host_id_from_key_seed(&[0x54; 32]);
    let mut request = IssuanceRequest::fresh(
        &did,
        EMAIL_BINDING_VC_PROFILE,
        EMAIL_BINDING_VC_TYPE,
        email_claims(&subject_host),
        Some(1_900_000_000),
    )
    .preserving_existing_anchor();
    request.credential_status = Some(email_credential_status());
    let authorized = sdk
        .issuance_v2_dispatcher()
        .unwrap()
        .authorize_fresh(request)
        .unwrap();
    let result = sdk
        .issue_authorized_v2(issuer.clone(), authorized, None)
        .await
        .unwrap();
    assert_eq!(issuer.sign_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        result.receipt.issuance_reason,
        did_sdk::IssuanceReason::Fresh
    );
    assert_eq!(result.receipt.policy_id, "issuance-v2-policy");
    assert_eq!(result.receipt.policy_version, 1);
    assert!(result.receipt.new_anchor.is_none());
    assert!(result.issued.credential.anchor_id.is_none());
    assert_eq!(
        result.issued.credential.credential_status,
        Some(email_credential_status())
    );
    assert_eq!(
        result.receipt.new_credential.vc_hash,
        vc_hash(&result.issued.credential).unwrap()
    );

    // Preserved-anchor mode must not also create a new top-level anchor.
    let mut second = IssuanceRequest::fresh(
        &did,
        EMAIL_BINDING_VC_PROFILE,
        EMAIL_BINDING_VC_TYPE,
        email_claims(&subject_host),
        Some(1_900_000_000),
    )
    .preserving_existing_anchor();
    second.credential_status = Some(email_credential_status());
    let authorized = sdk
        .issuance_v2_dispatcher()
        .unwrap()
        .authorize_fresh(second)
        .unwrap();
    let unwanted_anchor = TestAnchorProvider::new();
    let error = sdk
        .issue_authorized_v2(issuer.clone(), authorized, Some(unwanted_anchor.clone()))
        .await
        .unwrap_err();
    assert!(matches!(error, DidSdkError::InvalidArgument(_)));
    assert_eq!(unwanted_anchor.create_calls.load(Ordering::SeqCst), 0);
    assert_eq!(issuer.sign_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn anchored_profile_finalizer_keeps_new_anchor_and_hashes_host_proof() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = sdk(dir.path());
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    let did = sdk.generate_did_key().await.unwrap();
    let issuer = Arc::new(LocalIssuer {
        sdk: sdk.clone(),
        did: did.clone(),
        sign_calls: AtomicUsize::new(0),
    });
    let policy = RecordingPolicy::allowing("issuance-v2-policy", 1);
    sdk.set_issuance_policy_registry(registry(policy, "issuance-v2-policy", 1));
    let token = sdk
        .issuance_v2_dispatcher()
        .unwrap()
        .authorize_fresh(IssuanceRequest::fresh(
            &did,
            PROFILE,
            CREDENTIAL_TYPE,
            claims(None, "Alice"),
            None,
        ))
        .unwrap();
    let anchor = TestAnchorProvider::new();
    let pre_finalizer_hash = Arc::new(Mutex::new(None::<String>));
    let pre_hash = pre_finalizer_hash.clone();
    let result = sdk
        .issue_authorized_v2_profile(issuer.clone(), token, Some(anchor.clone()), move |vc| {
            *pre_hash.lock().unwrap() = Some(vc_hash(vc).unwrap());
            vc.host_proof = Some(email_host_proof());
            Ok(())
        })
        .await
        .unwrap();
    let final_hash = vc_hash(&result.issued.credential).unwrap();
    assert_eq!(anchor.create_calls.load(Ordering::SeqCst), 1);
    assert_eq!(anchor.revoke_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        result
            .receipt
            .new_anchor
            .as_ref()
            .map(|new_anchor| new_anchor.anchor_id.as_str()),
        Some("anchor:v2-new")
    );
    assert_eq!(result.receipt.new_credential.vc_hash, final_hash);
    assert_ne!(
        pre_finalizer_hash.lock().unwrap().as_deref(),
        Some(final_hash.as_str())
    );
}

#[tokio::test]
async fn email_binding_reissue_profile_finalizer_hashes_host_proof_and_keeps_no_new_anchor() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = sdk(dir.path());
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    let did = sdk.generate_did_key().await.unwrap();
    let issuer = Arc::new(LocalIssuer {
        sdk: sdk.clone(),
        did: did.clone(),
        sign_calls: AtomicUsize::new(0),
    });
    let policy = RecordingPolicy::allowing("issuance-v2-policy", 1);
    sdk.set_issuance_policy_registry(registry_for_profile(
        policy,
        "issuance-v2-policy",
        1,
        EMAIL_BINDING_VC_PROFILE,
    ));
    let subject_host = host::host_id_from_key_seed(&[0x54; 32]);
    let predecessor =
        PredecessorCredentialRef::new("ab".repeat(32), EMAIL_ANCHOR_ID, did.clone()).unwrap();
    let expected_predecessor = predecessor.clone();
    let authorization = ReissueAuthorization::host_migration(
        predecessor,
        "migration-email-v2-1",
        format!("blake2b:{}", "ef".repeat(32)),
        host::HostRef {
            host_id: subject_host.clone(),
            host_key_binding_hash: format!("blake2b:{}", "77".repeat(32)),
        },
    )
    .unwrap();
    let request = IssuanceRequest::reissue_intent(
        &did,
        EMAIL_BINDING_VC_PROFILE,
        EMAIL_BINDING_VC_TYPE,
        authorization,
    )
    .unwrap()
    .preserving_existing_anchor();
    let validator = FixedSuccessorValidator::new(
        EMAIL_BINDING_VC_PROFILE,
        email_claims(&subject_host),
        Some(1_900_000_000),
    )
    .with_credential_status(email_credential_status());
    let authorized = sdk
        .issuance_v2_dispatcher()
        .unwrap()
        .authorize_reissue(request, &validator, &())
        .await
        .unwrap();
    let finalizer_calls = Arc::new(AtomicUsize::new(0));
    let calls = finalizer_calls.clone();
    let pre_finalizer_hash = Arc::new(Mutex::new(None::<String>));
    let pre_hash = pre_finalizer_hash.clone();
    let result = sdk
        .issue_authorized_v2_profile(issuer.clone(), authorized, None, move |vc| {
            calls.fetch_add(1, Ordering::SeqCst);
            *pre_hash.lock().unwrap() = Some(vc_hash(vc).unwrap());
            vc.host_proof = Some(email_host_proof());
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(finalizer_calls.load(Ordering::SeqCst), 1);
    assert_eq!(issuer.sign_calls.load(Ordering::SeqCst), 1);
    assert!(result.issued.credential.host_proof.is_some());
    assert!(result.issued.credential.anchor_id.is_none());
    assert!(result.receipt.new_anchor.is_none());
    assert_eq!(
        result.receipt.issuance_reason,
        did_sdk::IssuanceReason::HostMigrationReissue
    );
    assert_eq!(result.receipt.policy_id, "issuance-v2-policy");
    assert_eq!(result.receipt.policy_version, 1);
    assert_eq!(
        result.receipt.predecessor.as_ref(),
        Some(&expected_predecessor)
    );
    assert_eq!(
        result.receipt.migration_id.as_deref(),
        Some("migration-email-v2-1")
    );
    let final_hash = vc_hash(&result.issued.credential).unwrap();
    assert_eq!(result.receipt.new_credential.vc_hash, final_hash);
    assert_ne!(
        pre_finalizer_hash.lock().unwrap().as_deref(),
        Some(final_hash.as_str())
    );
}

#[tokio::test]
async fn fresh_email_binding_profile_helper_finalizes_before_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = sdk(dir.path());
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    let did = sdk.generate_did_key().await.unwrap();
    let issuer = Arc::new(LocalIssuer {
        sdk: sdk.clone(),
        did: did.clone(),
        sign_calls: AtomicUsize::new(0),
    });
    let policy = RecordingPolicy::allowing("issuance-v2-policy", 1);
    sdk.set_issuance_policy_registry(registry_for_profile(
        policy,
        "issuance-v2-policy",
        1,
        EMAIL_BINDING_VC_PROFILE,
    ));
    let subject_host = host::host_id_from_key_seed(&[0x54; 32]);
    let request = ServiceCredentialRequest {
        credential_type: EMAIL_BINDING_VC_TYPE.into(),
        credential_subject: email_claims(&subject_host),
        disclosable: Vec::new(),
        expiration_date: Some("2035-01-01T00:00:00Z".into()),
        credential_status: Some(email_credential_status()),
    };
    let pre_finalizer_hash = Arc::new(Mutex::new(None::<String>));
    let pre_hash = pre_finalizer_hash.clone();
    let result = sdk
        .issue_fresh_service_vc_v2_profile(
            issuer.clone(),
            request,
            IssuanceAnchorMode::PreservedExisting,
            None,
            move |vc| {
                *pre_hash.lock().unwrap() = Some(vc_hash(vc).unwrap());
                vc.host_proof = Some(email_host_proof());
                Ok(())
            },
        )
        .await
        .unwrap();
    assert_eq!(issuer.sign_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        result.receipt.issuance_reason,
        did_sdk::IssuanceReason::Fresh
    );
    assert!(result.receipt.new_anchor.is_none());
    assert!(result.issued.credential.host_proof.is_some());
    let final_hash = vc_hash(&result.issued.credential).unwrap();
    assert_eq!(result.receipt.new_credential.vc_hash, final_hash);
    assert_ne!(
        pre_finalizer_hash.lock().unwrap().as_deref(),
        Some(final_hash.as_str())
    );
}

#[tokio::test]
async fn profile_finalizer_cannot_change_issuer_signed_fields_and_compensates_anchor() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = sdk(dir.path());
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    let did = sdk.generate_did_key().await.unwrap();
    let issuer = Arc::new(LocalIssuer {
        sdk: sdk.clone(),
        did: did.clone(),
        sign_calls: AtomicUsize::new(0),
    });
    let policy = RecordingPolicy::allowing("issuance-v2-policy", 1);
    sdk.set_issuance_policy_registry(registry(policy, "issuance-v2-policy", 1));
    let token = sdk
        .issuance_v2_dispatcher()
        .unwrap()
        .authorize_fresh(IssuanceRequest::fresh(
            &did,
            PROFILE,
            CREDENTIAL_TYPE,
            claims(None, "Alice"),
            None,
        ))
        .unwrap();
    let anchor = TestAnchorProvider::new();
    let error = sdk
        .issue_authorized_v2_profile(issuer.clone(), token, Some(anchor.clone()), |vc| {
            vc.credential_subject["display_name"] = json!("Mallory");
            Ok(())
        })
        .await
        .unwrap_err();
    assert!(
        matches!(error, DidSdkError::VcVerificationFailed(detail) if detail.contains("host_proof"))
    );
    assert_eq!(anchor.create_calls.load(Ordering::SeqCst), 1);
    assert_eq!(anchor.revoke_calls.load(Ordering::SeqCst), 1);
    assert_eq!(issuer.sign_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn anchor_mode_default_is_backward_compatible_and_preserved_roundtrips() {
    let request = IssuanceRequest::fresh(
        "did:web:provider.example",
        PROFILE,
        CREDENTIAL_TYPE,
        claims(None, "Alice"),
        None,
    );
    let value = serde_json::to_value(&request).unwrap();
    assert!(value.get("anchor_mode").is_none());
    let restored: IssuanceRequest = serde_json::from_value(value).unwrap();
    assert_eq!(restored.anchor_mode, IssuanceAnchorMode::NewAnchor);

    let preserved = request.preserving_existing_anchor();
    let value = serde_json::to_value(&preserved).unwrap();
    assert_eq!(value["anchor_mode"], "preserved_existing");
    let restored: IssuanceRequest = serde_json::from_value(value).unwrap();
    assert_eq!(restored, preserved);
}
