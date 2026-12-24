//! Host-grounded W3C `credential.email-binding-vc/v1` profile helpers.
//!
//! The EmailBindingVC keeps the W3C credential shape. Its credentialSubject carries the exact
//! profile ID, the issuing HostRef and the subject HostID; the issuer proof signs the complete
//! subject/body. A separate top-level `host_proof` signs the same VC issuer signing input.

use std::sync::Arc;

use serde_json::json;
use thiserror::Error;

use crate::anchor_claim::canonical_email;
use crate::host::identity::validate_host_id_shape;
use crate::host::{HostContext, HostRef};
use crate::profile::{CredentialProfileKind, EMAIL_BINDING_VC_PROFILE, ProfileRegistry};
use crate::types::VerifiableCredential;
use crate::vc::vc_signing_input;
use crate::{
    CredentialAnchorProvider, CredentialIssuer, DidSdk, DidSdkError, ServiceCredentialRequest,
    ServiceIssuedCredential,
};

/// W3C credential type used by the EmailBindingVC profile.
pub const EMAIL_BINDING_VC_TYPE: &str = "EmailBindingVC";
/// Host execution proof purpose for EmailBindingVC issuance.
pub const EMAIL_BINDING_VC_ISSUE_PURPOSE: &str = "credential.email-binding-vc.issue";

/// Profile-specific issuance request for an EmailBindingVC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailBindingVcIssueRequest {
    /// Address key DID placed in `credentialSubject.id`.
    pub holder_did: String,
    /// Address principal email (normalized to its canonical lower-case bare addr-spec).
    pub email: String,
    /// Host whose active PrincipalHostBinding covers the target Address.
    pub subject_host: String,
    /// Optional RFC3339 expiration date.
    pub expiration_date: Option<String>,
    /// Optional standard W3C credentialStatus object/array. For a current EmailBinding VC this
    /// references the same EmailBinding anchor v2 (`anchorId`), not a separate key authority.
    pub credential_status: Option<serde_json::Value>,
}

/// EmailBindingVC host-evidence failure.
#[derive(Debug, Error)]
pub enum EmailBindingVcError {
    /// The credential profile is not the expected EmailBindingVC profile.
    #[error("unsupported EmailBindingVC profile: {0}")]
    UnsupportedProfile(String),
    /// A profile-specific field is missing or malformed.
    #[error("invalid EmailBindingVC field {field}: {reason}")]
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Failure reason.
        reason: String,
    },
    /// The Host execution proof is absent.
    #[error("EmailBindingVC issuer Host proof is missing")]
    HostProofMissing,
    /// The Host execution proof is malformed or does not verify.
    #[error("EmailBindingVC issuer Host proof invalid: {0}")]
    HostProofInvalid(String),
    /// The Host execution proof does not match the signed `issuer_host`.
    #[error("EmailBindingVC Host proof does not match issuer_host")]
    IssuerHostMismatch,
    /// Host proof signing failed.
    #[error("EmailBindingVC signing failed: {0}")]
    SigningFailed(String),
    /// The VC issuer signing input could not be built.
    #[error("EmailBindingVC signing input failed: {0}")]
    SigningInputFailed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EmailBindingVcFields {
    issuer_host: HostRef,
}

fn parse_fields(vc: &VerifiableCredential) -> Result<EmailBindingVcFields, EmailBindingVcError> {
    if !vc.types.iter().any(|kind| kind == "VerifiableCredential")
        || vc.types.last().map(String::as_str) != Some(EMAIL_BINDING_VC_TYPE)
    {
        return Err(invalid(
            "type",
            "must contain VerifiableCredential and end with EmailBindingVC",
        ));
    }
    let subject = vc
        .credential_subject
        .as_object()
        .ok_or_else(|| invalid("credentialSubject", "must be an object"))?;
    let profile = subject
        .get("profile")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid("credentialSubject.profile", "must be a string"))?;
    if !ProfileRegistry::CORE.matches(profile, CredentialProfileKind::EmailBindingVc) {
        return Err(EmailBindingVcError::UnsupportedProfile(profile.into()));
    }
    if profile != EMAIL_BINDING_VC_PROFILE {
        return Err(EmailBindingVcError::UnsupportedProfile(profile.into()));
    }
    let issuer_host_value = subject
        .get("issuer_host")
        .cloned()
        .ok_or_else(|| invalid("credentialSubject.issuer_host", "must be present"))?;
    let issuer_host: HostRef = serde_json::from_value(issuer_host_value).map_err(|error| {
        invalid(
            "credentialSubject.issuer_host",
            format!("invalid HostRef: {error}"),
        )
    })?;
    issuer_host
        .validate()
        .map_err(|error| invalid("credentialSubject.issuer_host", error.to_string()))?;
    let subject_host = subject
        .get("subject_host")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid("credentialSubject.subject_host", "must be a HostID string"))?
        .to_string();
    validate_host_id_shape(&subject_host)
        .map_err(|error| invalid("credentialSubject.subject_host", error.to_string()))?;
    let email = subject
        .get("email")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid("credentialSubject.email", "must be a string"))?;
    let canonical = canonical_email(email)
        .map_err(|error| invalid("credentialSubject.email", error.to_string()))?;
    if canonical != email {
        return Err(invalid(
            "credentialSubject.email",
            "must already be the canonical lower-case bare addr-spec",
        ));
    }
    Ok(EmailBindingVcFields { issuer_host })
}

/// Verify the EmailBindingVC profile fields and the separate issuer Host proof.
///
/// The VC issuer proof is checked by the normal VC verification path. Issuer authority, Host-key
/// currentness, the subject Host's active PrincipalHostBinding, and EmailBinding Anchor status are
/// profile/authority verifier responsibilities.
pub fn verify_email_binding_vc_host_evidence(
    vc: &VerifiableCredential,
) -> Result<(), EmailBindingVcError> {
    let fields = parse_fields(vc)?;
    let proof = vc
        .host_proof
        .as_ref()
        .ok_or(EmailBindingVcError::HostProofMissing)?;
    if proof.purpose != EMAIL_BINDING_VC_ISSUE_PURPOSE {
        return Err(EmailBindingVcError::HostProofInvalid(
            "issuer Host proof has the wrong purpose".into(),
        ));
    }
    let input = vc_signing_input(vc)
        .map_err(|error| EmailBindingVcError::SigningInputFailed(error.to_string()))?;
    proof
        .verify_payload(&input)
        .map_err(|error| EmailBindingVcError::HostProofInvalid(error.to_string()))?;
    if proof.host_ref() != fields.issuer_host {
        return Err(EmailBindingVcError::IssuerHostMismatch);
    }
    Ok(())
}

/// Attach the issuer Host execution proof to an already issuer-signed EmailBindingVC.
///
/// The profile fields must already be in `credentialSubject` before the issuer signs the VC. This
/// helper only signs the issuer signing input with the Host context; the issuer signature is
/// unaffected because the top-level `host_proof` is excluded from the VC body hash.
pub fn attach_email_binding_vc_host_proof(
    vc: &mut VerifiableCredential,
    issuer_host: &HostContext,
) -> Result<(), EmailBindingVcError> {
    let fields = parse_fields(vc)?;
    if fields.issuer_host != issuer_host.host_ref() {
        return Err(EmailBindingVcError::IssuerHostMismatch);
    }
    let input = vc_signing_input(vc)
        .map_err(|error| EmailBindingVcError::SigningInputFailed(error.to_string()))?;
    vc.host_proof = Some(
        issuer_host
            .sign_execution(EMAIL_BINDING_VC_ISSUE_PURPOSE, &input)
            .map_err(|error| EmailBindingVcError::SigningFailed(error.to_string()))?,
    );
    verify_email_binding_vc_host_evidence(vc)
}

impl DidSdk {
    /// Issue a host-grounded `credential.email-binding-vc/v1` W3C VC.
    ///
    /// The subject Host context must be the live Host whose referenced `HostRef`/Host proof is
    /// carried by the credential; it is not inferred from the caller's profile home. The ordinary
    /// issuer proof is produced by `issuer` before the separate Host proof is attached. Issuer
    /// authority role, Host-key currentness, the subject Address's active PrincipalHostBinding and
    /// EmailBinding Anchor status remain the caller's/verifier's responsibilities.
    pub async fn issue_email_binding_vc(
        &self,
        issuer_host: &HostContext,
        issuer: Arc<dyn CredentialIssuer>,
        request: EmailBindingVcIssueRequest,
        anchor: Option<Arc<dyn CredentialAnchorProvider>>,
    ) -> Result<ServiceIssuedCredential, DidSdkError> {
        crate::validate_did_field("holder_did", &request.holder_did)?;
        let email = canonical_email(&request.email)
            .map_err(|error| DidSdkError::InvalidArgument(error.to_string()))?;
        validate_host_id_shape(&request.subject_host)?;

        let issuer_host_ref = issuer_host.host_ref();
        let subject = json!({
            "id": request.holder_did,
            "email": email,
            "profile": EMAIL_BINDING_VC_PROFILE,
            "issuer_host": issuer_host_ref,
            "subject_host": request.subject_host,
        });
        let generic_request = ServiceCredentialRequest {
            credential_type: EMAIL_BINDING_VC_TYPE.into(),
            credential_subject: subject,
            disclosable: Vec::new(),
            expiration_date: request.expiration_date,
            credential_status: request.credential_status,
        };
        let mut issued = self
            .issue_service_vc(issuer, generic_request, anchor)
            .await?;
        attach_email_binding_vc_host_proof(&mut issued.credential, issuer_host)
            .map_err(email_binding_issue_error)?;
        Ok(issued)
    }
}

fn email_binding_issue_error(error: EmailBindingVcError) -> DidSdkError {
    match error {
        EmailBindingVcError::HostProofInvalid(message) => DidSdkError::HostProofInvalid(message),
        EmailBindingVcError::HostProofMissing => {
            DidSdkError::VcVerificationFailed(error.to_string())
        }
        EmailBindingVcError::SigningFailed(message) => DidSdkError::SigningFailed(message),
        EmailBindingVcError::SigningInputFailed(message) => DidSdkError::SigningFailed(message),
        _ => DidSdkError::VcVerificationFailed(error.to_string()),
    }
}

fn invalid(field: &'static str, reason: impl Into<String>) -> EmailBindingVcError {
    EmailBindingVcError::InvalidField {
        field,
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::field_reassign_with_default,
        clippy::unwrap_used
    )]

    use async_trait::async_trait;
    use secrecy::SecretString;

    use super::*;
    use crate::host::runtime::test_support::initialize_test_main;
    use crate::keyvault_core::MemoryKeystore;
    use crate::server_request::AutoConfirmHandler;
    use crate::{DidSdkConfig, DidSdkError, SigningContext, build_did_sdk_with_vault};

    struct TestIssuer {
        sdk: Arc<DidSdk>,
        did: String,
    }

    #[async_trait]
    impl CredentialIssuer for TestIssuer {
        fn issuer_did(&self) -> &str {
            &self.did
        }

        async fn sign_credential(
            &self,
            signing_input: &[u8],
        ) -> Result<crate::Signature, DidSdkError> {
            self.sdk
                .sign_with_did(
                    &self.did,
                    signing_input,
                    SigningContext {
                        purpose: "credential-issue".into(),
                        payload_summary: "sign EmailBindingVC".into(),
                        requestor: None,
                    },
                )
                .await
        }
    }

    fn credential(issuer_host: &HostRef) -> VerifiableCredential {
        VerifiableCredential {
            context: vec!["https://www.w3.org/ns/credentials/v2".into()],
            id: "urn:uuid:email-binding-vc".into(),
            types: vec!["VerifiableCredential".into(), EMAIL_BINDING_VC_TYPE.into()],
            issuer: "did:key:z6MkTestIssuer".into(),
            issuance_date: "2026-01-01T00:00:00Z".into(),
            expiration_date: None,
            credential_subject: serde_json::json!({
                "id": "did:key:z6MkTestHolder",
                "email": "alice@example.com",
                "profile": EMAIL_BINDING_VC_PROFILE,
                "issuer_host": issuer_host,
                "subject_host": "host_d9f70bfb2b1d7edfe928d6e20cb4419ddd672032db1a97101f12665efc6d04f8",
            }),
            credential_status: None,
            proof: None,
            anchor_id: None,
            host_proof: None,
        }
    }

    #[tokio::test]
    async fn attached_host_proof_verifies_and_binds_profile_fields() {
        let (runtime, _dir) = initialize_test_main().await;
        let host = runtime.context();
        let mut vc = credential(&host.host_ref());
        attach_email_binding_vc_host_proof(&mut vc, &host).unwrap();
        verify_email_binding_vc_host_evidence(&vc).unwrap();

        let mut missing = vc.clone();
        missing.host_proof = None;
        assert!(matches!(
            verify_email_binding_vc_host_evidence(&missing),
            Err(EmailBindingVcError::HostProofMissing)
        ));

        let mut wrong_purpose = vc.clone();
        wrong_purpose.host_proof.as_mut().unwrap().purpose = "credential.issue".into();
        assert!(matches!(
            verify_email_binding_vc_host_evidence(&wrong_purpose),
            Err(EmailBindingVcError::HostProofInvalid(_))
        ));

        let mut wrong_email = vc.clone();
        wrong_email.credential_subject["email"] =
            serde_json::Value::String("Alice@Example.com".into());
        assert!(matches!(
            verify_email_binding_vc_host_evidence(&wrong_email),
            Err(EmailBindingVcError::InvalidField { .. })
        ));

        let mut wrong_profile = vc.clone();
        wrong_profile.credential_subject["profile"] =
            serde_json::Value::String("credential.email-binding-vc/v2".into());
        assert!(matches!(
            verify_email_binding_vc_host_evidence(&wrong_profile),
            Err(EmailBindingVcError::UnsupportedProfile(_))
        ));
    }

    #[tokio::test]
    async fn attach_rejects_a_different_issuer_host() {
        let (runtime, _dir) = initialize_test_main().await;
        let (other_runtime, _other_dir) = initialize_test_main().await;
        let host = runtime.context();
        let other = other_runtime.context();
        let mut vc = credential(&host.host_ref());
        assert!(matches!(
            attach_email_binding_vc_host_proof(&mut vc, &other),
            Err(EmailBindingVcError::IssuerHostMismatch)
        ));
    }

    #[tokio::test]
    async fn host_context_issuance_builds_and_verifies_email_binding_vc() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = DidSdkConfig::default();
        config.store_root = dir.path().join("store");
        config.key_vault_scheme = "memory-keystore".into();
        config.resolved_password = Some(SecretString::from("test".to_string()));
        let sdk = build_did_sdk_with_vault(&config, Arc::new(MemoryKeystore::new())).unwrap();
        sdk.set_request_handler(Arc::new(AutoConfirmHandler));
        let issuer_did = sdk.generate_did_key().await.unwrap();
        let holder_did = sdk.generate_did_key().await.unwrap();
        let (runtime, _runtime_dir) = initialize_test_main().await;
        let host = runtime.context();
        let anchor_id = "anchor:email-binding-v2";
        let credential_status = json!({
            "id": format!("chain:{anchor_id}"),
            "type": "AnchorStatus",
            "anchorId": anchor_id,
        });
        let request = EmailBindingVcIssueRequest {
            holder_did: holder_did.clone(),
            email: "Alice@Example.com".into(),
            subject_host: format!("host_{}", "33".repeat(32)),
            expiration_date: Some("2035-01-01T00:00:00Z".into()),
            credential_status: Some(credential_status.clone()),
        };
        let issued = sdk
            .issue_email_binding_vc(
                &host,
                Arc::new(TestIssuer {
                    sdk: sdk.clone(),
                    did: issuer_did,
                }),
                request,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            issued.credential.credential_subject["email"],
            serde_json::Value::String("alice@example.com".into())
        );
        assert_eq!(
            issued.credential.credential_subject["profile"],
            serde_json::Value::String(EMAIL_BINDING_VC_PROFILE.into())
        );
        assert_eq!(
            issued.credential.credential_subject["id"],
            serde_json::Value::String(holder_did)
        );
        assert_eq!(
            issued.credential.credential_status,
            Some(credential_status),
            "credentialStatus must point at the same EmailBinding anchor"
        );
        assert!(issued.credential.host_proof.is_some());
        verify_email_binding_vc_host_evidence(&issued.credential).unwrap();
        let verification = sdk.verify_vc(&issued.credential).await.unwrap();
        assert!(
            verification.verified,
            "host-grounded EmailBindingVC must verify: {:?}",
            verification.reason
        );
    }
}
