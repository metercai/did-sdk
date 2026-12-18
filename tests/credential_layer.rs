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
use did_sdk::keyvault_core::MemoryKeystore;
use did_sdk::server_request::{
    AuthorizationRequest, AuthorizationResponse, AutoConfirmHandler, RequestHandler,
    SignatureRequest, SignatureResponse, VcIssueRequest, VpRequest, VpResponse,
};
use did_sdk::{
    CredentialAnchorProvider, CredentialIssuer, CredentialStatus, CredentialStatusResolver,
    CredentialStore, DidSdk, DidSdkConfig, DidSdkError, SelectiveVpRequest,
    ServiceCredentialRequest, Signature, SigningContext, StoredCredential,
    build_did_sdk_with_vault, build_did_sdk_with_vault_and_credential_store,
};
use secrecy::SecretString;
use serde_json::json;

const ABSENT_VC_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn config(dir: &Path) -> DidSdkConfig {
    let mut config = DidSdkConfig::default();
    config.vc_storage_path = dir.join("vc");
    config.key_vault.scheme = "memory-keystore".into();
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

#[derive(Default)]
struct MockAnchorProvider {
    calls: Mutex<Vec<String>>,
}

#[async_trait]
impl CredentialAnchorProvider for MockAnchorProvider {
    async fn create_anchor(&self, payload_hash: &str) -> Result<String, DidSdkError> {
        self.calls.lock().unwrap().push(payload_hash.to_string());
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

#[derive(Default)]
struct IssueCapture {
    records: Mutex<Vec<(Option<serde_json::Value>, Option<String>)>>,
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
        self.records.lock().unwrap().push((
            request.credential_status.cloned(),
            request.anchor_id.map(str::to_owned),
        ));
        Ok(AuthorizationResponse {
            approved: true,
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
    let fact_anchor = "anchor-email-binding-1";
    let request = ServiceCredentialRequest {
        credential_type: "EmailBindingVC".into(),
        credential_subject: json!({
            "id": holder_did,
            "email": "alice@example.com",
            "binding": "email",
        }),
        disclosable: Vec::new(),
        expiration_date: Some("2035-01-01T00:00:00Z".into()),
        credential_status: Some(json!({
            "type": "AnchorCredentialStatus",
            "anchorId": fact_anchor,
        })),
    };

    let issued = issuer_host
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
    assert_eq!(records[0].0, issued.credential.credential_status);
    assert_eq!(records[0].1, None);

    let vc_hash = did_sdk::vc_hash(&issued.credential).unwrap();
    let stored_key = issuer_host
        .store_vc(issued.credential.clone())
        .await
        .unwrap();
    assert_eq!(stored_key, vc_hash);
    let stored_path = issuer_dir.path().join("vc").join(format!("{vc_hash}.json"));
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
        "EmailBindingVC must verify without any chain/anchor lookup: {:?}",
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
async fn service_issued_sd_vc_uses_anchor_provider_and_sd_v2() {
    let issuer_dir = tempfile::tempdir().unwrap();
    let (issuer_host, issuer_did) = issuer_sdk(issuer_dir.path()).await;
    let capture = Arc::new(IssueCapture::default());
    issuer_host.set_request_handler(capture.clone());
    let holder_dir = tempfile::tempdir().unwrap();
    let (holder, holder_did) = holder_sdk(holder_dir.path()).await;

    let provider = Arc::new(MockAnchorProvider::default());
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
    assert_eq!(calls[0], issued.anchor_payload_hash.unwrap());
    assert_eq!(issued.disclosures.len(), 1);
    let records = capture.records.lock().unwrap().clone();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].0, None);
    assert_eq!(records[0].1.as_deref(), Some("anchor-test-1"));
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
async fn lazy_file_credential_store_does_not_touch_disk_until_used() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path());
    let sdk = build_did_sdk_with_vault(&config, Arc::new(MemoryKeystore::new())).unwrap();
    let root = config.vc_storage_path.clone();
    assert!(!root.join(".vc_meta").exists());
    assert!(!root.exists());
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
