//! Confirmation request payload regressions: handlers must see the data they approve.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::path::Path;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use did_sdk::server_request::{
    AuthorizationRequest, AuthorizationResponse, RequestHandler, SignatureRequest,
    SignatureResponse, VcIssueRequest, VpRequest, VpResponse,
};
use did_sdk::{DidSdkConfig, DidSdkError, SelectiveVpRequest, SigningContext, build_did_sdk};
use secrecy::SecretString;
use serde_json::{Value, json};

const HEX_HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const DELEGATION_HASH: &str =
    "blake2b:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const OPERATOR: &str = "5CDvHBym6RLoxTdX9MS1acpaDbNxaFagqM5LpBiFGjWT6o1n";
const DELEGATE_DID: &str = "did:web:identity.example.com:chain-owner";

fn config(dir: &Path) -> DidSdkConfig {
    let mut config = DidSdkConfig::default();
    config.vc_storage_path = dir.join("vc");
    config.key_vault.scheme = "memory-keystore".into();
    config.resolved_password = Some(SecretString::from("test".to_string()));
    config
}

struct RecordingHandler {
    events: Arc<Mutex<Vec<Value>>>,
}

impl RecordingHandler {
    fn record(&self, event: Value) {
        self.events.lock().unwrap().push(event);
    }
}

#[async_trait]
impl RequestHandler for RecordingHandler {
    async fn on_challenge(
        &self,
        request: &SignatureRequest<'_>,
    ) -> Result<SignatureResponse, DidSdkError> {
        self.record(json!({
            "kind": "challenge",
            "signer_did": request.signer_did,
            "purpose": request.purpose,
            "payload_summary": request.payload_summary,
            "message_digest": request.message_digest,
            "message_len": request.message_len,
            "requestor": request.requestor,
        }));
        Ok(SignatureResponse {
            approved: true,
            reason: None,
        })
    }

    async fn on_vp_request(&self, request: &VpRequest<'_>) -> Result<VpResponse, DidSdkError> {
        self.record(json!({
            "kind": "vp_request",
            "holder": request.holder,
            "challenge": request.challenge,
            "domain": request.domain,
            "credential_types": request.credential_types,
            "credentials": serde_json::to_value(request.credentials).unwrap(),
            "disclosures": serde_json::to_value(request.disclosures).unwrap(),
        }));
        Ok(VpResponse {
            approved: true,
            reason: None,
        })
    }

    async fn on_authorization_request(
        &self,
        request: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationResponse, DidSdkError> {
        self.record(json!({
            "kind": "authorization_request",
            "fields": request.fields,
            "purpose": request.purpose,
            "requestor": request.requestor,
            "values": request.values,
        }));
        Ok(AuthorizationResponse {
            approved: true,
            reason: None,
        })
    }

    async fn on_vc_issue(
        &self,
        request: &VcIssueRequest<'_>,
    ) -> Result<AuthorizationResponse, DidSdkError> {
        self.record(json!({
            "kind": "vc_issue",
            "issuer": request.issuer,
            "credential_types": request.credential_types,
            "credential_subject": request.credential_subject,
            "claims": request.claims,
            "disclosures": serde_json::to_value(request.disclosures).unwrap(),
            "anchor_intent": request.anchor_intent,
            "anchor_payload_hash": request.anchor_payload_hash,
        }));
        Ok(AuthorizationResponse {
            approved: true,
            reason: None,
        })
    }
}

#[tokio::test]
async fn handlers_receive_the_complete_signed_or_approved_data() {
    let dir = tempfile::tempdir().unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let sdk = build_did_sdk(&config(dir.path())).unwrap();
    sdk.set_request_handler(Arc::new(RecordingHandler {
        events: events.clone(),
    }));

    let first = sdk.generate_did_key().await.unwrap();
    let self_claims = json!({"type": "TestCredential", "name": "Alice"});
    let self_vc = sdk
        .issue_self_asserted_vc(self_claims.clone())
        .await
        .unwrap();

    let selective_claims = json!({
        "type": "IDCardVC",
        "name": "Alice",
        "gender": "F",
        "idCardNumber": "110101199001011234"
    });
    let (selective_vc, disclosures) = sdk
        .issue_selective_vc(selective_claims.clone(), &["name".into(), "gender".into()])
        .await
        .unwrap();

    let message = b"handler message";
    let digest = hex::encode(did_sdk::crypto::blake2b256(message));
    let context = SigningContext {
        purpose: "mail-sign".into(),
        payload_summary: "sign a mail header".into(),
        requestor: Some("relying-party".into()),
    };
    let signature = sdk
        .sign_with_did_key(message, context.clone())
        .await
        .unwrap();
    assert_eq!(signature.0.len(), 64);

    let second = sdk.generate_did_key().await.unwrap();
    assert_ne!(second, first);
    let explicit_signature = sdk
        .sign_with_did(&first, b"explicit", context)
        .await
        .unwrap();
    assert_eq!(explicit_signature.0.len(), 64);
    sdk.set_active_did(&first).unwrap();

    sdk.store_vc_with_disclosures(selective_vc.clone(), disclosures.clone())
        .await
        .unwrap();
    let _plain_vp = sdk
        .build_vp(vec![self_vc.clone()], "challenge-1", "example.com")
        .await
        .unwrap();
    let _selective_vp = sdk
        .build_vp_selective(
            vec![SelectiveVpRequest {
                credential: selective_vc.clone(),
                disclose: vec!["name".into()],
            }],
            "challenge-2",
            "example.org",
        )
        .await
        .unwrap();

    let issue_signature = sdk
        .sign_issue_authorization(
            "did:web:identity.example.com",
            "TestCredential",
            HEX_HASH,
            1_700_000_000,
        )
        .await
        .unwrap();
    assert_eq!(issue_signature.0.len(), 64);
    let delegation = sdk
        .sign_delegation_authorization(DELEGATION_HASH, DELEGATE_DID, OPERATOR, 1_700_000_001)
        .await
        .unwrap();
    assert_eq!(delegation.signature.len(), 64);

    let events = events.lock().unwrap().clone();
    assert_eq!(
        events
            .iter()
            .map(|event| event["kind"].clone())
            .collect::<Vec<_>>(),
        vec![
            json!("vc_issue"),
            json!("vc_issue"),
            json!("challenge"),
            json!("challenge"),
            json!("vp_request"),
            json!("vp_request"),
            json!("authorization_request"),
            json!("authorization_request"),
        ]
    );

    let self_issue = &events[0];
    assert_eq!(self_issue["issuer"], json!(first));
    assert_eq!(self_issue["claims"], json!(self_claims));
    assert_eq!(
        self_issue["credential_types"],
        json!(["VerifiableCredential", "TestCredential"])
    );
    assert_eq!(
        self_issue["credential_subject"],
        serde_json::to_value(&self_vc.credential_subject).unwrap()
    );
    assert_eq!(self_issue["disclosures"], json!([]));
    assert_eq!(self_issue["anchor_intent"], json!(null));
    assert_eq!(self_issue["anchor_payload_hash"], json!(null));

    let selective_issue = &events[1];
    assert_eq!(selective_issue["issuer"], json!(first));
    assert_eq!(selective_issue["claims"], json!(selective_claims));
    assert_eq!(selective_issue["anchor_intent"], json!(null));
    assert_eq!(selective_issue["anchor_payload_hash"], json!(null));
    assert_eq!(
        selective_issue["credential_types"],
        json!(["VerifiableCredential", "IDCardVC"])
    );
    assert_eq!(
        selective_issue["disclosures"],
        serde_json::to_value(&disclosures).unwrap()
    );
    assert_eq!(
        selective_issue["credential_subject"],
        serde_json::to_value(&selective_vc.credential_subject).unwrap()
    );
    assert!(selective_issue["credential_subject"]["_sd"].is_array());
    assert!(selective_issue["credential_subject"].get("name").is_none());
    assert!(
        selective_issue["credential_subject"]
            .get("gender")
            .is_none()
    );

    let active_challenge = &events[2];
    assert_eq!(active_challenge["signer_did"], json!(first));
    assert_eq!(active_challenge["purpose"], json!("mail-sign"));
    assert_eq!(
        active_challenge["payload_summary"],
        json!("sign a mail header")
    );
    assert_eq!(active_challenge["message_digest"], json!(digest));
    assert_eq!(active_challenge["message_len"], json!(message.len()));
    assert_eq!(active_challenge["requestor"], json!("relying-party"));

    let explicit_challenge = &events[3];
    assert_eq!(explicit_challenge["signer_did"], json!(first));
    assert_eq!(explicit_challenge["purpose"], json!("mail-sign"));
    assert_eq!(
        explicit_challenge["message_digest"],
        json!(hex::encode(did_sdk::crypto::blake2b256(b"explicit")))
    );
    assert_eq!(explicit_challenge["message_len"], json!(8));

    let plain_vp = &events[4];
    assert_eq!(plain_vp["holder"], json!(first));
    assert_eq!(plain_vp["challenge"], json!("challenge-1"));
    assert_eq!(plain_vp["domain"], json!("example.com"));
    assert_eq!(
        plain_vp["credential_types"],
        json!(["TestCredential", "VerifiableCredential"])
    );
    assert_eq!(
        plain_vp["credentials"],
        serde_json::to_value(vec![self_vc]).unwrap()
    );
    assert_eq!(plain_vp["disclosures"], json!([]));

    let selective_vp = &events[5];
    assert_eq!(selective_vp["holder"], json!(first));
    assert_eq!(selective_vp["challenge"], json!("challenge-2"));
    assert_eq!(selective_vp["domain"], json!("example.org"));
    assert_eq!(
        selective_vp["credential_types"],
        json!(["IDCardVC", "VerifiableCredential"])
    );
    assert_eq!(
        selective_vp["credentials"],
        serde_json::to_value(vec![selective_vc]).unwrap()
    );
    assert_eq!(
        selective_vp["disclosures"],
        serde_json::to_value(&disclosures[..1]).unwrap()
    );

    let issue_authorization = &events[6];
    assert_eq!(issue_authorization["fields"], json!(["TestCredential"]));
    assert_eq!(issue_authorization["purpose"], json!("issue-vc"));
    assert_eq!(
        issue_authorization["requestor"],
        json!("did:web:identity.example.com")
    );
    assert_eq!(
        issue_authorization["values"],
        json!({
            "signer_did": first,
            "subject_did": "did:web:identity.example.com",
            "vc_type": "TestCredential",
            "vc_hash": HEX_HASH,
        })
    );

    let delegation_request = &events[7];
    assert_eq!(
        delegation_request["fields"],
        json!(["DelegationAuthorization"])
    );
    assert_eq!(delegation_request["purpose"], json!("delegation"));
    assert_eq!(delegation_request["requestor"], json!(DELEGATE_DID));
    assert_eq!(
        delegation_request["values"],
        json!({
            "version": 1,
            "signer_did": first,
            "vc_hash": DELEGATION_HASH,
            "delegate_did": DELEGATE_DID,
            "delegate_operator": OPERATOR,
            "timestamp": 1_700_000_001u64,
        })
    );
}
