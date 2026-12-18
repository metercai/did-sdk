//! User-confirmation regressions: fail closed without a handler, explicit
//! AutoConfirm, and VC-issuance rejection.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use did_sdk::keyvault_core::{KeyVault, MemoryKeystore};
use did_sdk::server_request::{
    AuthorizationRequest, AuthorizationResponse, AutoConfirmHandler, RequestHandler,
    SignatureRequest, SignatureResponse, VcIssueRequest, VpRequest, VpResponse,
};
use did_sdk::{
    DidSdkConfig, DidSdkError, SelectiveVpRequest, SigningContext, build_did_sdk,
    build_did_sdk_with_vault,
};
use secrecy::SecretString;
use serde_json::json;

const VC_HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const DELEGATION_VC_HASH: &str =
    "blake2b:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const VALID_OPERATOR: &str = "5CDvHBym6RLoxTdX9MS1acpaDbNxaFagqM5LpBiFGjWT6o1n";

fn config(dir: &Path) -> DidSdkConfig {
    let mut config = DidSdkConfig::default();
    config.vc_storage_path = dir.join("vc");
    config.key_vault.scheme = "memory-keystore".into();
    config.resolved_password = Some(SecretString::from("test".to_string()));
    config
}

fn context() -> SigningContext {
    SigningContext {
        purpose: "consent".into(),
        payload_summary: "consent test".into(),
        requestor: Some("test".into()),
    }
}

#[tokio::test]
async fn no_handler_fails_closed_for_sign_and_authorization() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&config(dir.path())).unwrap();
    let did = sdk.generate_did_key().await.unwrap();

    assert!(matches!(
        sdk.sign_with_did_key(b"message", context()).await,
        Err(DidSdkError::ConfirmationUnavailable)
    ));
    assert!(matches!(
        sdk.sign_with_did(&did, b"message", context()).await,
        Err(DidSdkError::ConfirmationUnavailable)
    ));
    assert!(matches!(
        sdk.issue_self_asserted_vc(json!({"type": "TestCredential", "name": "Alice"}))
            .await,
        Err(DidSdkError::ConfirmationUnavailable)
    ));
    assert!(matches!(
        sdk.issue_selective_vc(
            json!({"type": "TestCredential", "name": "Alice", "age": 18}),
            &["age".into()],
        )
        .await,
        Err(DidSdkError::ConfirmationUnavailable)
    ));
    assert!(matches!(
        sdk.sign_issue_authorization(&did, "TestCredential", VC_HASH, 1_700_000_000)
            .await,
        Err(DidSdkError::ConfirmationUnavailable)
    ));
    assert!(matches!(
        sdk.sign_delegation_authorization(
            DELEGATION_VC_HASH,
            "did:web:identity.example.com:chain-owner",
            VALID_OPERATOR,
            1_700_000_000,
        )
        .await,
        Err(DidSdkError::ConfirmationUnavailable)
    ));
}

#[tokio::test]
async fn no_handler_fails_closed_for_vp_construction() {
    let dir = tempfile::tempdir().unwrap();
    let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
    let config = config(dir.path());

    let authoring = build_did_sdk_with_vault(&config, vault.clone()).unwrap();
    authoring.set_request_handler(Arc::new(AutoConfirmHandler));
    authoring.generate_did_key().await.unwrap();
    let vc = authoring
        .issue_self_asserted_vc(json!({"type": "TestCredential"}))
        .await
        .unwrap();
    let (sd_vc, disclosures) = authoring
        .issue_selective_vc(
            json!({"type": "TestCredential", "name": "Alice", "age": 18}),
            &["name".into(), "age".into()],
        )
        .await
        .unwrap();
    authoring
        .store_vc_with_disclosures(sd_vc.clone(), disclosures)
        .await
        .unwrap();

    let without_handler = build_did_sdk_with_vault(&config, vault).unwrap();
    without_handler.generate_did_key().await.unwrap();

    assert!(matches!(
        without_handler
            .build_vp(vec![vc], "challenge", "example.com")
            .await,
        Err(DidSdkError::ConfirmationUnavailable)
    ));
    assert!(matches!(
        without_handler
            .build_vp_selective(
                vec![SelectiveVpRequest {
                    credential: sd_vc,
                    disclose: vec!["name".into()],
                }],
                "challenge",
                "example.com",
            )
            .await,
        Err(DidSdkError::ConfirmationUnavailable)
    ));
}

#[tokio::test]
async fn explicit_auto_confirm_allows_all_signature_paths() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&config(dir.path())).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    let did = sdk.generate_did_key().await.unwrap();

    let signature = sdk.sign_with_did_key(b"message", context()).await.unwrap();
    assert_eq!(signature.0.len(), 64);

    let vc = sdk
        .issue_self_asserted_vc(json!({"type": "TestCredential", "name": "Alice"}))
        .await
        .unwrap();
    assert!(vc.proof.is_some());

    let vp = sdk
        .build_vp(vec![vc], "challenge", "example.com")
        .await
        .unwrap();
    assert!(vp.proof.is_some());
    assert!(sdk.verify_vp(&vp, "challenge").await.unwrap().verified);

    let authorization = sdk
        .sign_issue_authorization(&did, "TestCredential", VC_HASH, 1_700_000_000)
        .await
        .unwrap();
    assert_eq!(authorization.0.len(), 64);

    let delegation = sdk
        .sign_delegation_authorization(
            DELEGATION_VC_HASH,
            "did:web:identity.example.com:chain-owner",
            VALID_OPERATOR,
            1_700_000_000,
        )
        .await
        .unwrap();
    delegation.verify().unwrap();
}

struct RejectVcIssue;

#[async_trait]
impl RequestHandler for RejectVcIssue {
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
        _request: &VcIssueRequest<'_>,
    ) -> Result<AuthorizationResponse, DidSdkError> {
        Ok(AuthorizationResponse {
            approved: false,
            reason: Some("user denied issuance".into()),
        })
    }
}

#[tokio::test]
async fn handler_rejection_blocks_vc_issuance() {
    let dir = tempfile::tempdir().unwrap();
    let sdk = build_did_sdk(&config(dir.path())).unwrap();
    sdk.set_request_handler(Arc::new(RejectVcIssue));
    sdk.generate_did_key().await.unwrap();

    assert!(matches!(
        sdk.issue_self_asserted_vc(json!({"type": "TestCredential", "name": "Alice"}))
            .await,
        Err(DidSdkError::UserRejected)
    ));
    assert!(matches!(
        sdk.issue_selective_vc(
            json!({"type": "TestCredential", "name": "Alice", "age": 18}),
            &["age".into()],
        )
        .await,
        Err(DidSdkError::UserRejected)
    ));
}
