//! R0 credential layer: content-hash wallet, credential store extension,
//! service-issued VC and EmailBindingVC conformance.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use did_sdk::host::{HOST_EXECUTION_PROOF_PROFILE, HostExecutionProof, HostRef};
use did_sdk::keyvault_core::MemoryKeystore;
use did_sdk::server_request::{
    AuthorizationRequest, AuthorizationResponse, AutoConfirmHandler, RequestHandler,
    SignatureRequest, SignatureResponse, VcIssueRequest, VpRequest, VpResponse,
};
use did_sdk::{
    AnchorIntent, CredentialAnchorProvider, CredentialIssuer, CredentialStatus,
    CredentialStatusResolver, CredentialStore, DidSdk, DidSdkConfig, DidSdkError,
    EMAIL_BINDING_VC_ISSUE_PURPOSE, EMAIL_BINDING_VC_PROFILE, EMAIL_BINDING_VC_TYPE,
    SelectiveVpRequest, ServiceCredentialRequest, Signature, SigningContext, StoredCredential,
    VerifiableCredential, VerificationReason, build_did_sdk_with_vault,
    build_did_sdk_with_vault_and_credential_store,
};
use secrecy::SecretString;
use serde_json::json;

const ABSENT_VC_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn test_host_ref(seed: &[u8; 32]) -> HostRef {
    let public = did_sdk::crypto::ed25519::public_key_from_seed(seed);
    HostRef {
        host_id: format!("host_{}", "11".repeat(32)),
        host_did: did_sdk::crypto::encode_did_key(&public),
        host_key_binding_hash: format!("blake2b:{}", "22".repeat(32)),
        generation: 1,
    }
}

fn attach_test_host_proof(vc: &mut VerifiableCredential, seed: &[u8; 32]) {
    let host = test_host_ref(seed);
    let subject_did = vc
        .credential_subject
        .get("id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or(&vc.issuer);
    let vc_type = vc.types.last().expect("credential type");
    let hash = did_sdk::vc_hash_without_proof(vc).unwrap();
    let input = did_sdk::keyvault_core::signing_input::issued_vc_v1(
        &vc.issuer,
        subject_did,
        vc_type,
        &hash,
    );
    let mut proof = HostExecutionProof {
        profile: HOST_EXECUTION_PROOF_PROFILE.into(),
        purpose: EMAIL_BINDING_VC_ISSUE_PURPOSE.into(),
        payload_hash: did_sdk::host::proof::payload_hash(&input),
        host_id: host.host_id.clone(),
        host_did: host.host_did.clone(),
        host_key_binding_hash: host.host_key_binding_hash.clone(),
        generation: host.generation,
        issued_at: 1_700_000_000,
        nonce: "ab".repeat(32),
        signature: Vec::new(),
    };
    proof.signature = did_sdk::crypto::ed25519::sign_with_seed(seed, &proof.signing_input());
    vc.host_proof = Some(proof);
}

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

async fn issuer_sdk(dir: &Path) -> (Arc<DidSdk>, String) {
    let sdk = sdk(dir);
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    let did = sdk.generate_did_key().await.unwrap();
    (sdk, did)
}

async fn holder_sdk(dir: &Path) -> (Arc<DidSdk>, String) {
    issuer_sdk(dir).await
}

struct LocalIssuer {
    sdk: Arc<DidSdk>,
    did: String,
}

#[async_trait]
impl CredentialIssuer for LocalIssuer {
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
                    payload_summary: "sign service-issued credential".into(),
                    requestor: None,
                },
            )
            .await
    }
}

struct MockAnchorProvider {
    intent: AnchorIntent,
    fail: bool,
    calls: Mutex<Vec<(AnchorIntent, String)>>,
}

impl Default for MockAnchorProvider {
    fn default() -> Self {
        Self {
            intent: AnchorIntent {
                anchor_type: json!({"kind": "IssuedVc"}),
                valid_until: 0,
                subject: None,
                public_payload: None,
                service_id: None,
                idempotency_key: None,
            },
            fail: false,
            calls: Mutex::new(Vec::new()),
        }
    }
}

impl MockAnchorProvider {
    fn with_intent(intent: AnchorIntent) -> Self {
        Self {
            intent,
            fail: false,
            calls: Mutex::new(Vec::new()),
        }
    }

    fn failing(mut self) -> Self {
        self.fail = true;
        self
    }
}

#[async_trait]
impl CredentialAnchorProvider for MockAnchorProvider {
    fn anchor_intent(&self) -> AnchorIntent {
        self.intent.clone()
    }

    async fn create_anchor(
        &self,
        intent: &AnchorIntent,
        payload_hash: &str,
    ) -> Result<String, DidSdkError> {
        self.calls
            .lock()
            .unwrap()
            .push((intent.clone(), payload_hash.to_string()));
        if self.fail {
            return Err(DidSdkError::InvalidArgument(
                "anchor provider failure".into(),
            ));
        }
        Ok("anchor-test-1".into())
    }
}

struct StaticStatusResolver(CredentialStatus);

#[async_trait]
impl CredentialStatusResolver for StaticStatusResolver {
    async fn resolve(
        &self,
        _vc: &did_sdk::VerifiableCredential,
    ) -> Result<CredentialStatus, DidSdkError> {
        Ok(self.0)
    }
}

#[derive(Clone)]
struct CapturedIssue {
    credential_status: Option<serde_json::Value>,
    anchor_intent: Option<AnchorIntent>,
    anchor_payload_hash: Option<String>,
}

struct IssueCapture {
    approve: bool,
    records: Mutex<Vec<CapturedIssue>>,
}

impl Default for IssueCapture {
    fn default() -> Self {
        Self {
            approve: true,
            records: Mutex::new(Vec::new()),
        }
    }
}

impl IssueCapture {
    fn deny() -> Self {
        Self {
            approve: false,
            records: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl RequestHandler for IssueCapture {
    async fn on_challenge(
        &self,
        _request: &SignatureRequest<'_>,
    ) -> Result<SignatureResponse, DidSdkError> {
        Ok(SignatureResponse {
            approved: true,
            reason: None,
        })
    }

    async fn on_vp_request(&self, _request: &VpRequest<'_>) -> Result<VpResponse, DidSdkError> {
        Ok(VpResponse {
            approved: true,
            reason: None,
        })
    }

    async fn on_authorization_request(
        &self,
        _request: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationResponse, DidSdkError> {
        Ok(AuthorizationResponse {
            approved: true,
            reason: None,
        })
    }

    async fn on_vc_issue(
        &self,
        request: &VcIssueRequest<'_>,
    ) -> Result<AuthorizationResponse, DidSdkError> {
        self.records.lock().unwrap().push(CapturedIssue {
            credential_status: request.credential_status.cloned(),
            anchor_intent: request.anchor_intent.cloned(),
            anchor_payload_hash: request.anchor_payload_hash.map(str::to_owned),
        });
        Ok(AuthorizationResponse {
            approved: self.approve,
            reason: None,
        })
    }
}

#[derive(Default)]
struct MemoryCredentialStore {
    entries: Mutex<HashMap<String, StoredCredential>>,
}

#[async_trait]
impl CredentialStore for MemoryCredentialStore {
    async fn put(&self, key: &str, credential: &StoredCredential) -> Result<(), DidSdkError> {
        self.entries
            .lock()
            .unwrap()
            .insert(key.to_string(), credential.clone());
        Ok(())
    }

    async fn get(&self, key: &str) -> Result<Option<StoredCredential>, DidSdkError> {
        Ok(self.entries.lock().unwrap().get(key).cloned())
    }

    async fn list(&self) -> Result<Vec<StoredCredential>, DidSdkError> {
        Ok(self.entries.lock().unwrap().values().cloned().collect())
    }

    async fn remove(&self, key: &str) -> Result<(), DidSdkError> {
        if self.entries.lock().unwrap().remove(key).is_none() {
            return Err(DidSdkError::VcNotFound(key.to_string()));
        }
        Ok(())
    }
}

#[tokio::test]
async fn email_binding_vc_is_content_addressed_and_credential_status_is_signed() {
    let issuer_dir = tempfile::tempdir().unwrap();
    let (issuer_host, issuer_did) = issuer_sdk(issuer_dir.path()).await;
    let capture = Arc::new(IssueCapture::default());
    issuer_host.set_request_handler(capture.clone());
    let holder_dir = tempfile::tempdir().unwrap();
    let (holder, holder_did) = holder_sdk(holder_dir.path()).await;

    let issuer = Arc::new(LocalIssuer {
        sdk: issuer_host.clone(),
        did: issuer_did.clone(),
    });
    let host_seed = [0x42; 32];
    let issuer_host_ref = test_host_ref(&host_seed);
    let subject_host = format!("host_{}", "33".repeat(32));
    let fact_anchor = "anchor-email-binding-1";
    let request = ServiceCredentialRequest {
        credential_type: EMAIL_BINDING_VC_TYPE.into(),
        credential_subject: json!({
            "id": holder_did,
            "email": "alice@example.com",
            "binding": "email",
            "profile": EMAIL_BINDING_VC_PROFILE,
            "issuer_host": issuer_host_ref,
            "subject_host": subject_host,
        }),
        disclosable: Vec::new(),
        expiration_date: Some("2035-01-01T00:00:00Z".into()),
        credential_status: Some(json!({
            "type": "AnchorCredentialStatus",
            "anchorId": fact_anchor,
        })),
    };

    let mut issued = issuer_host
        .issue_service_vc(issuer, request, None)
        .await
        .unwrap();
    assert_eq!(issued.credential.issuer, issuer_did);
    assert_eq!(
        issued.credential.credential_status,
        Some(json!({
            "type": "AnchorCredentialStatus",
            "anchorId": fact_anchor,
        }))
    );
    assert!(issued.credential.anchor_id.is_none());
    assert!(issued.anchor_id.is_none());
    assert!(issued.credential.proof.is_some());
    let records = capture.records.lock().unwrap().clone();
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].credential_status,
        issued.credential.credential_status
    );
    assert_eq!(records[0].anchor_intent, None);
    assert_eq!(records[0].anchor_payload_hash, None);
    attach_test_host_proof(&mut issued.credential, &host_seed);

    let vc_hash = did_sdk::vc_hash(&issued.credential).unwrap();
    let stored_key = issuer_host
        .store_vc(issued.credential.clone())
        .await
        .unwrap();
    assert_eq!(stored_key, vc_hash);
    let stored_path = config(issuer_dir.path())
        .store_config()
        .scope_dir()
        .join("credentials")
        .join(format!("{vc_hash}.json"));
    assert!(
        stored_path.exists(),
        "content-hash file {} must exist",
        stored_path.display()
    );

    let loaded = issuer_host.get_vc(&vc_hash).await.unwrap().unwrap();
    assert_eq!(loaded, issued.credential);
    let verification = holder.verify_vc(&loaded).await.unwrap();
    assert!(
        verification.verified,
        "host-grounded EmailBindingVC must verify its issuer and Host proofs: {:?}",
        verification.reason
    );
    holder.set_credential_status_resolver(Arc::new(StaticStatusResolver(CredentialStatus::Valid)));
    assert_eq!(
        holder.check_credential_status(&loaded).await.unwrap(),
        Some(CredentialStatus::Valid)
    );
    holder
        .set_credential_status_resolver(Arc::new(StaticStatusResolver(CredentialStatus::Revoked)));
    assert_eq!(
        holder.check_credential_status(&loaded).await.unwrap(),
        Some(CredentialStatus::Revoked)
    );
    holder
        .set_credential_status_resolver(Arc::new(StaticStatusResolver(CredentialStatus::Unknown)));
    assert_eq!(
        holder.check_credential_status(&loaded).await.unwrap(),
        Some(CredentialStatus::Unknown)
    );

    let mut tampered = loaded.clone();
    tampered.credential_status = Some(json!({
        "type": "AnchorCredentialStatus",
        "anchorId": "anchor-other",
    }));
    assert_ne!(did_sdk::vc_hash(&tampered).unwrap(), vc_hash);
    let tampered_result = holder.verify_vc(&tampered).await.unwrap();
    assert!(
        !tampered_result.verified,
        "credentialStatus must be covered by the issuer proof"
    );
}

#[tokio::test]
async fn hostless_email_binding_vc_is_not_a_current_profile() {
    let issuer_dir = tempfile::tempdir().unwrap();
    let (issuer_host, issuer_did) = issuer_sdk(issuer_dir.path()).await;
    let holder_dir = tempfile::tempdir().unwrap();
    let (holder, holder_did) = holder_sdk(holder_dir.path()).await;
    let issuer = Arc::new(LocalIssuer {
        sdk: issuer_host.clone(),
        did: issuer_did,
    });
    let issued = issuer_host
        .issue_service_vc(
            issuer,
            ServiceCredentialRequest {
                credential_type: EMAIL_BINDING_VC_TYPE.into(),
                credential_subject: json!({
                    "id": holder_did,
                    "email": "alice@example.com",
                    "binding": "email",
                }),
                disclosable: Vec::new(),
                expiration_date: None,
                credential_status: None,
            },
            None,
        )
        .await
        .unwrap();
    let verification = holder.verify_vc(&issued.credential).await.unwrap();
    assert!(
        !verification.verified,
        "hostless EmailBindingVC must not pass the current profile verifier"
    );
    assert_eq!(
        verification.reason,
        Some(VerificationReason::CredentialInvalid)
    );
}

#[tokio::test]
async fn service_issued_sd_vc_uses_anchor_provider_and_sd_v2() {
    let issuer_dir = tempfile::tempdir().unwrap();
    let (issuer_host, issuer_did) = issuer_sdk(issuer_dir.path()).await;
    let capture = Arc::new(IssueCapture::default());
    issuer_host.set_request_handler(capture.clone());
    let holder_dir = tempfile::tempdir().unwrap();
    let (holder, holder_did) = holder_sdk(holder_dir.path()).await;

    let provider_intent = AnchorIntent {
        anchor_type: json!({"kind": "IssuedVc"}),
        valid_until: 1_900_000_000,
        subject: Some(json!({"kind": "Email", "value": "alice@example.com"})),
        public_payload: Some(json!({"enc_pub_b64": "AAAA"})),
        service_id: Some("service:base".into()),
        idempotency_key: Some("idempotency-test-1".into()),
    };
    let provider = Arc::new(MockAnchorProvider::with_intent(provider_intent.clone()));
    let request = ServiceCredentialRequest {
        credential_type: "MembershipVC".into(),
        credential_subject: json!({
            "id": holder_did,
            "name": "Alice",
            "role": "member",
        }),
        disclosable: vec!["role".into()],
        expiration_date: Some("2035-01-01T00:00:00Z".into()),
        credential_status: None,
    };
    let issued = issuer_host
        .issue_service_vc(
            Arc::new(LocalIssuer {
                sdk: issuer_host.clone(),
                did: issuer_did.clone(),
            }),
            request,
            Some(provider.clone()),
        )
        .await
        .unwrap();

    assert_eq!(issued.anchor_id.as_deref(), Some("anchor-test-1"));
    assert_eq!(
        issued.credential.anchor_id.as_deref(),
        Some("anchor-test-1")
    );
    assert!(
        issued
            .anchor_payload_hash
            .as_deref()
            .unwrap()
            .starts_with("blake2b:")
    );
    let calls = provider.calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, provider_intent);
    assert_eq!(Some(calls[0].1.clone()), issued.anchor_payload_hash.clone());
    assert_eq!(issued.disclosures.len(), 1);
    let records = capture.records.lock().unwrap().clone();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].credential_status, None);
    assert_eq!(records[0].anchor_intent, Some(provider_intent));
    assert_eq!(records[0].anchor_payload_hash, issued.anchor_payload_hash);
    assert_eq!(
        issued.credential.credential_subject["_sd_alg"],
        json!("sha-256-v2")
    );
    assert!(issued.credential.credential_subject.get("role").is_none());

    let vc_hash = holder
        .store_vc_with_disclosures(issued.credential.clone(), issued.disclosures.clone())
        .await
        .unwrap();
    let vp = holder
        .build_vp_selective(
            vec![SelectiveVpRequest {
                credential: issued.credential.clone(),
                disclose: vec!["role".into()],
            }],
            "challenge",
            "example.com",
        )
        .await
        .unwrap();
    let result = holder.verify_vp(&vp, "challenge").await.unwrap();
    assert!(
        result.verified,
        "service-issued SD VC must verify: {:?}",
        result.reason
    );
    assert_eq!(result.disclosure_count, 1);
    assert!(did_sdk::vc_hash(&issued.credential).unwrap() == vc_hash);
}

#[tokio::test]
async fn lazy_file_credential_store_does_not_initialize_meta_until_used() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path());
    let sdk = build_did_sdk_with_vault(&config, Arc::new(MemoryKeystore::new())).unwrap();
    let root = config.store_config().scope_dir().join("credentials");
    assert!(root.is_dir());
    assert!(!root.join(".vc_meta").exists());
    // First credential operation unlocks/creates the local store.
    let result = sdk.get_vc(ABSENT_VC_HASH).await;
    assert!(result.unwrap().is_none());
    assert!(root.join(".vc_meta").exists());
}

#[tokio::test]
async fn custom_credential_store_can_be_injected() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryCredentialStore::default());
    let sdk = build_did_sdk_with_vault_and_credential_store(
        &config(dir.path()),
        Arc::new(MemoryKeystore::new()),
        store.clone(),
    )
    .unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    sdk.generate_did_key().await.unwrap();
    let vc = sdk
        .issue_self_asserted_vc(json!({"type": "TestCredential", "name": "Alice"}))
        .await
        .unwrap();
    let key = sdk.store_vc(vc.clone()).await.unwrap();
    assert_eq!(key, did_sdk::vc_hash(&vc).unwrap());
    assert!(store.entries.lock().unwrap().contains_key(&key));
    assert_eq!(sdk.get_vc(&key).await.unwrap().unwrap(), vc);
    assert_eq!(sdk.list_vcs().await.unwrap().len(), 1);
    sdk.remove_vc(&key).await.unwrap();
    assert!(sdk.get_vc(&key).await.unwrap().is_none());
}

fn service_request(subject_did: &str) -> ServiceCredentialRequest {
    ServiceCredentialRequest {
        credential_type: "MembershipVC".into(),
        credential_subject: json!({
            "id": subject_did,
            "name": "Alice",
        }),
        disclosable: Vec::new(),
        expiration_date: Some("2035-01-01T00:00:00Z".into()),
        credential_status: None,
    }
}

#[tokio::test]
async fn service_issue_without_handler_never_calls_anchor_provider() {
    let issuer_dir = tempfile::tempdir().unwrap();
    let issuer_host = sdk(issuer_dir.path());
    let issuer_did = issuer_host.generate_did_key().await.unwrap();
    let provider = Arc::new(MockAnchorProvider::default());
    let error = issuer_host
        .issue_service_vc(
            Arc::new(LocalIssuer {
                sdk: issuer_host.clone(),
                did: issuer_did,
            }),
            service_request("did:key:zHolder"),
            Some(provider.clone()),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, DidSdkError::ConfirmationUnavailable));
    assert!(provider.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn rejected_service_issue_never_calls_anchor_provider() {
    let issuer_dir = tempfile::tempdir().unwrap();
    let (issuer_host, issuer_did) = issuer_sdk(issuer_dir.path()).await;
    let capture = Arc::new(IssueCapture::deny());
    issuer_host.set_request_handler(capture.clone());
    let provider = Arc::new(MockAnchorProvider::default());
    let error = issuer_host
        .issue_service_vc(
            Arc::new(LocalIssuer {
                sdk: issuer_host.clone(),
                did: issuer_did,
            }),
            service_request("did:key:zHolder"),
            Some(provider.clone()),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, DidSdkError::UserRejected));
    assert!(provider.calls.lock().unwrap().is_empty());
    assert_eq!(capture.records.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn approved_service_issue_propagates_anchor_provider_failure() {
    let issuer_dir = tempfile::tempdir().unwrap();
    let (issuer_host, issuer_did) = issuer_sdk(issuer_dir.path()).await;
    let capture = Arc::new(IssueCapture::default());
    issuer_host.set_request_handler(capture.clone());
    let provider = Arc::new(MockAnchorProvider::default().failing());
    let error = issuer_host
        .issue_service_vc(
            Arc::new(LocalIssuer {
                sdk: issuer_host.clone(),
                did: issuer_did,
            }),
            service_request("did:key:zHolder"),
            Some(provider.clone()),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, DidSdkError::InvalidArgument(_)));
    assert_eq!(provider.calls.lock().unwrap().len(), 1);
    assert_eq!(capture.records.lock().unwrap().len(), 1);
}
