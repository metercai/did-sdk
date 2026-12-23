//! Host-grounded core Anchor claims.
//!
//! The three Address/Resource Anchor profiles carry a profile ID, an issuer HostRef and a separate
//! issuer Host execution proof. The proof signs the immutable Anchor claim evidence (including the
//! type-level payload hash); the chain-owner G8 envelope signs the complete stored Anchor record.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor::{AnchorRecord, AnchorSubject, AnchorType};
use crate::anchor_claim::{
    AnchorClaimContext, AnchorClaimError, canonical_domain, canonical_email,
    verify_anchor_type_claim_only,
};
use crate::host::HostRef;
use crate::host::identity::validate_host_id_shape;
use crate::profile::{
    CredentialProfileKind, DOMAIN_CONTROL_PROFILE, EMAIL_BINDING_PROFILE, KEY_ENCRYPTION_PROFILE,
    ProfileRegistry,
};

/// Host execution proof purpose for the EmailBinding Anchor profile.
pub const ANCHOR_EMAIL_BINDING_ISSUE_PURPOSE: &str = "anchor.email-binding.issue";
/// Host execution proof purpose for the KeyEncryption Anchor profile.
pub const ANCHOR_KEY_ENCRYPTION_ISSUE_PURPOSE: &str = "anchor.key-encryption.issue";
/// Host execution proof purpose for the DomainControl Anchor profile.
pub const ANCHOR_DOMAIN_CONTROL_ISSUE_PURPOSE: &str = "anchor.domain-control.issue";

/// Failure while verifying a host-grounded Anchor claim.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HostedAnchorClaimError {
    /// The Anchor has no host-grounded profile.
    #[error("anchor profile is missing")]
    ProfileMissing,
    /// The profile is unknown or not registered for this Anchor kind.
    #[error("unsupported anchor profile: {0}")]
    UnsupportedProfile(String),
    /// The profile is registered for a different Anchor kind.
    #[error("anchor profile {actual} does not match expected {expected}")]
    ProfileMismatch {
        /// Expected exact profile.
        expected: &'static str,
        /// Actual exact profile.
        actual: String,
    },
    /// This claim context is not one of the three host-grounded Anchor profiles.
    #[error("anchor type is not host-grounded: {0}")]
    UnsupportedAnchorType(&'static str),
    /// The Anchor has no issuer Host reference.
    #[error("anchor issuer_host is missing")]
    IssuerHostMissing,
    /// The issuer Host reference is malformed.
    #[error("anchor issuer_host is invalid: {0}")]
    IssuerHostInvalid(String),
    /// The Anchor has no issuer Host execution proof.
    #[error("anchor issuer_host_proof is missing")]
    HostProofMissing,
    /// The issuer Host execution proof is invalid.
    #[error("anchor issuer_host_proof is invalid: {0}")]
    HostProofInvalid(String),
    /// The issuer Host execution proof does not match the signed issuer_host.
    #[error("anchor issuer_host_proof does not match issuer_host")]
    IssuerHostMismatch,
    /// The Address-associated Anchor has no subject HostID.
    #[error("anchor subject_host is missing")]
    SubjectHostMissing,
    /// The subject HostID is malformed.
    #[error("anchor subject_host is invalid: {0}")]
    SubjectHostInvalid(String),
    /// The profile forbids a subject HostID.
    #[error("anchor subject_host is forbidden for this profile")]
    SubjectHostForbidden,
    /// The record subject does not match the type-level claim context.
    #[error("anchor subject does not match the claim context")]
    SubjectMismatch,
    /// The immutable Anchor host evidence could not be encoded.
    #[error("anchor Host evidence input is invalid: {0}")]
    InputInvalid(String),
    /// The type-level Anchor claim is invalid.
    #[error("anchor type claim invalid: {0}")]
    Claim(#[from] AnchorClaimError),
}

/// Immutable anchor evidence signed by the issuer Host proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorHostEvidenceClaims {
    /// Anchor type.
    pub anchor_type: AnchorType,
    /// Semantic issuer DID.
    pub issuer_did: String,
    /// Type-level claim payload hash.
    pub payload_hash: String,
    /// Optional typed subject.
    pub subject: Option<AnchorSubject>,
    /// Optional subject HostID.
    pub subject_host: Option<String>,
    /// Optional responsible ServiceID.
    pub service_id: Option<String>,
    /// Optional delegated submitter DID.
    pub delegated_by_did: Option<String>,
    /// Optional public payload.
    pub public_payload: Option<serde_json::Value>,
    /// Host that executed execution/issuance.
    pub issuer_host: HostRef,
}

impl AnchorHostEvidenceClaims {
    /// Build the immutable signing claims from an Anchor record.
    ///
    /// `anchor_id`, `submitter_id`, lifecycle timestamps and revocation state are chain-owner
    /// record metadata, not part of this host-signed evidence. The G8 envelope covers them.
    pub fn from_record(record: &AnchorRecord) -> Result<Self, HostedAnchorClaimError> {
        let issuer_host = record
            .issuer_host
            .clone()
            .ok_or(HostedAnchorClaimError::IssuerHostMissing)?;
        issuer_host
            .validate()
            .map_err(|error| HostedAnchorClaimError::IssuerHostInvalid(error.to_string()))?;
        Ok(Self {
            anchor_type: record.anchor_type.clone(),
            issuer_did: record.issuer_did.clone(),
            payload_hash: record.payload_hash.clone(),
            subject: record.subject.clone(),
            subject_host: record.subject_host.clone(),
            service_id: record.service_id.clone(),
            delegated_by_did: record.delegated_by_did.clone(),
            public_payload: record.public_payload.clone(),
            issuer_host,
        })
    }

    /// Canonical bytes signed by the issuer Host proof for `profile`.
    pub fn signing_input(&self, profile: &str) -> Result<Vec<u8>, HostedAnchorClaimError> {
        if profile.is_empty() || profile.contains(['\r', '\n']) {
            return Err(HostedAnchorClaimError::InputInvalid(
                "profile must be non-empty and single-line".into(),
            ));
        }
        self.issuer_host
            .validate()
            .map_err(|error| HostedAnchorClaimError::IssuerHostInvalid(error.to_string()))?;
        let value = serde_json::to_value(self)
            .map_err(|error| HostedAnchorClaimError::InputInvalid(error.to_string()))?;
        let canonical = crate::keyvault_core::sd::canonical_json(&value);
        let mut input = Vec::new();
        input.extend_from_slice(b"AnchorHostEvidence-v1\n");
        input.extend_from_slice(profile.as_bytes());
        input.push(b'\n');
        input.extend_from_slice(canonical.as_bytes());
        input.push(b'\n');
        Ok(input)
    }
}

/// Verify the Host evidence of one host-grounded core Anchor record.
///
/// The caller must already verify the chain-owner G8 envelope and lifecycle. This function checks
/// the exact profile, immutable evidence, issuer Host proof, profile-specific subject Host rule
/// and record subject. Issuer authority role/currentness, Host-key currentness and Address
/// HostBinding currentness remain the caller/profile verifier responsibilities.
pub(crate) fn verify_host_evidence_only(
    record: &AnchorRecord,
    context: &AnchorClaimContext<'_>,
) -> Result<(), HostedAnchorClaimError> {
    let (expected_profile, kind, purpose) = expected_profile(context)?;
    let actual_profile = record
        .profile
        .as_deref()
        .ok_or(HostedAnchorClaimError::ProfileMissing)?;
    if !ProfileRegistry::CORE.matches(actual_profile, kind) {
        return Err(HostedAnchorClaimError::UnsupportedProfile(
            actual_profile.to_string(),
        ));
    }
    if actual_profile != expected_profile {
        return Err(HostedAnchorClaimError::ProfileMismatch {
            expected: expected_profile,
            actual: actual_profile.to_string(),
        });
    }
    let issuer_host = record
        .issuer_host
        .as_ref()
        .ok_or(HostedAnchorClaimError::IssuerHostMissing)?;
    issuer_host
        .validate()
        .map_err(|error| HostedAnchorClaimError::IssuerHostInvalid(error.to_string()))?;

    match kind {
        CredentialProfileKind::EmailBinding | CredentialProfileKind::KeyEncryption => {
            let subject_host = record
                .subject_host
                .as_deref()
                .ok_or(HostedAnchorClaimError::SubjectHostMissing)?;
            validate_host_id_shape(subject_host)
                .map_err(|error| HostedAnchorClaimError::SubjectHostInvalid(error.to_string()))?;
        }
        CredentialProfileKind::DomainControl => {
            if record.subject_host.is_some() {
                return Err(HostedAnchorClaimError::SubjectHostForbidden);
            }
        }
        _ => {
            return Err(HostedAnchorClaimError::UnsupportedAnchorType("unknown"));
        }
    }

    verify_subject(record, context)?;

    let proof = record
        .issuer_host_proof
        .as_ref()
        .ok_or(HostedAnchorClaimError::HostProofMissing)?;
    if proof.purpose != purpose {
        return Err(HostedAnchorClaimError::HostProofInvalid(
            "issuer Host proof has the wrong purpose".into(),
        ));
    }
    let claims = AnchorHostEvidenceClaims::from_record(record)?;
    let input = claims.signing_input(expected_profile)?;
    proof
        .verify_payload(&input)
        .map_err(|error| HostedAnchorClaimError::HostProofInvalid(error.to_string()))?;
    if proof.host_ref() != *issuer_host {
        return Err(HostedAnchorClaimError::IssuerHostMismatch);
    }
    Ok(())
}

/// Verify one host-grounded core Anchor claim (type-level claim plus Host evidence).
///
/// The caller must already verify the chain-owner G8 envelope and lifecycle. Issuer authority
/// role/currentness, Host-key currentness and Address HostBinding currentness remain the
/// caller/profile verifier responsibilities.
pub fn verify_hosted_anchor_claim(
    record: &AnchorRecord,
    context: &AnchorClaimContext<'_>,
) -> Result<(), HostedAnchorClaimError> {
    verify_host_evidence_only(record, context)?;
    verify_anchor_type_claim_only(record, context)?;
    Ok(())
}

fn expected_profile(
    context: &AnchorClaimContext<'_>,
) -> Result<(&'static str, CredentialProfileKind, &'static str), HostedAnchorClaimError> {
    match context {
        AnchorClaimContext::EmailBinding { .. } => Ok((
            EMAIL_BINDING_PROFILE,
            CredentialProfileKind::EmailBinding,
            ANCHOR_EMAIL_BINDING_ISSUE_PURPOSE,
        )),
        AnchorClaimContext::KeyEncryption { .. } => Ok((
            KEY_ENCRYPTION_PROFILE,
            CredentialProfileKind::KeyEncryption,
            ANCHOR_KEY_ENCRYPTION_ISSUE_PURPOSE,
        )),
        AnchorClaimContext::DomainControl { .. } => Ok((
            DOMAIN_CONTROL_PROFILE,
            CredentialProfileKind::DomainControl,
            ANCHOR_DOMAIN_CONTROL_ISSUE_PURPOSE,
        )),
        AnchorClaimContext::IssuedVc { .. } => {
            Err(HostedAnchorClaimError::UnsupportedAnchorType("IssuedVc"))
        }
        AnchorClaimContext::HostIdentityAnchor { .. } => Err(
            HostedAnchorClaimError::UnsupportedAnchorType("HostIdentityAnchor"),
        ),
    }
}

fn verify_subject(
    record: &AnchorRecord,
    context: &AnchorClaimContext<'_>,
) -> Result<(), HostedAnchorClaimError> {
    match context {
        AnchorClaimContext::EmailBinding { email, .. }
        | AnchorClaimContext::KeyEncryption { email, .. } => {
            let expected = canonical_email(email)
                .map_err(|error| HostedAnchorClaimError::InputInvalid(error.to_string()))?;
            match record.subject.as_ref() {
                Some(AnchorSubject::Email(actual)) => {
                    let actual = canonical_email(actual)
                        .map_err(|error| HostedAnchorClaimError::InputInvalid(error.to_string()))?;
                    if actual != expected {
                        return Err(HostedAnchorClaimError::SubjectMismatch);
                    }
                    Ok(())
                }
                _ => Err(HostedAnchorClaimError::SubjectMismatch),
            }
        }
        AnchorClaimContext::DomainControl { domain, .. } => {
            let expected = canonical_domain(domain)
                .map_err(|error| HostedAnchorClaimError::InputInvalid(error.to_string()))?;
            match record.subject.as_ref() {
                Some(AnchorSubject::Domain(actual)) => {
                    let actual = canonical_domain(actual)
                        .map_err(|error| HostedAnchorClaimError::InputInvalid(error.to_string()))?;
                    if actual != expected {
                        return Err(HostedAnchorClaimError::SubjectMismatch);
                    }
                    Ok(())
                }
                _ => Err(HostedAnchorClaimError::SubjectMismatch),
            }
        }
        AnchorClaimContext::IssuedVc { .. } | AnchorClaimContext::HostIdentityAnchor { .. } => Err(
            HostedAnchorClaimError::UnsupportedAnchorType("non-grounded"),
        ),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::anchor_claim::{
        AnchorClaimContext, domain_control_preimage, domain_control_txt_value,
        email_binding_preimage, key_encryption_preimage, payload_hash,
    };
    use crate::host::runtime::test_support::initialize_test_main;

    const ISSUER: &str = "did:key:z6MkTestIssuer";
    const DID: &str = "did:key:z6MkTestDid";
    const EMAIL: &str = "alice@example.com";
    const SUBJECT_HOST: &str =
        "host_d9f70bfb2b1d7edfe928d6e20cb4419ddd672032db1a97101f12665efc6d04f8";

    fn record(
        profile: &str,
        anchor_type: AnchorType,
        payload_hash: String,
        subject: AnchorSubject,
        subject_host: Option<&str>,
    ) -> AnchorRecord {
        AnchorRecord {
            anchor_id: "anchor-profile-test".into(),
            anchor_type,
            submitter_id: 1,
            issuer_did: ISSUER.into(),
            delegated_by_did: None,
            payload_hash,
            revoked: false,
            created_at: 1,
            valid_until: 0,
            subject: Some(subject),
            public_payload: None,
            service_id: Some("service:test".into()),
            profile: Some(profile.into()),
            issuer_host: None,
            issuer_host_proof: None,
            subject_host: subject_host.map(str::to_string),
        }
    }

    fn sign_host(
        mut record: AnchorRecord,
        profile: &str,
        purpose: &str,
        host: &crate::host::HostContext,
    ) -> AnchorRecord {
        record.issuer_host = Some(host.host_ref());
        let claims = AnchorHostEvidenceClaims::from_record(&record).unwrap();
        let input = claims.signing_input(profile).unwrap();
        record.issuer_host_proof = Some(host.sign_execution(purpose, &input).unwrap());
        record
    }

    fn email_record(profile: &str) -> AnchorRecord {
        let preimage = email_binding_preimage(DID, EMAIL, ISSUER).unwrap();
        record(
            profile,
            AnchorType::EmailBinding,
            payload_hash(&preimage),
            AnchorSubject::Email(EMAIL.into()),
            Some(SUBJECT_HOST),
        )
    }

    #[tokio::test]
    async fn email_and_key_anchor_host_evidence_verify() {
        let (runtime, _dir) = initialize_test_main().await;
        let host = runtime.context();
        let context = AnchorClaimContext::EmailBinding {
            did: DID,
            email: EMAIL,
        };
        let email = sign_host(
            email_record(EMAIL_BINDING_PROFILE),
            EMAIL_BINDING_PROFILE,
            ANCHOR_EMAIL_BINDING_ISSUE_PURPOSE,
            &host,
        );
        verify_hosted_anchor_claim(&email, &context).unwrap();

        let enc_pub_b64 = "AQIDBA==";
        let preimage = key_encryption_preimage(DID, EMAIL, ISSUER, enc_pub_b64).unwrap();
        let key_record = sign_host(
            record(
                KEY_ENCRYPTION_PROFILE,
                AnchorType::KeyEncryption,
                payload_hash(&preimage),
                AnchorSubject::Email(EMAIL.into()),
                Some(SUBJECT_HOST),
            ),
            KEY_ENCRYPTION_PROFILE,
            ANCHOR_KEY_ENCRYPTION_ISSUE_PURPOSE,
            &host,
        );
        verify_hosted_anchor_claim(
            &key_record,
            &AnchorClaimContext::KeyEncryption {
                did: DID,
                email: EMAIL,
                enc_pub_b64,
            },
        )
        .unwrap();
    }

    #[tokio::test]
    async fn domain_anchor_host_evidence_forbids_subject_host() {
        let (runtime, _dir) = initialize_test_main().await;
        let host = runtime.context();
        let domain = "example.com";
        let anchor_id = "anchor-profile-test";
        let preimage = domain_control_preimage(domain, ISSUER).unwrap();
        let record = sign_host(
            record(
                DOMAIN_CONTROL_PROFILE,
                AnchorType::DomainControl,
                payload_hash(&preimage),
                AnchorSubject::Domain(domain.into()),
                None,
            ),
            DOMAIN_CONTROL_PROFILE,
            ANCHOR_DOMAIN_CONTROL_ISSUE_PURPOSE,
            &host,
        );
        let txt_records = vec![domain_control_txt_value(anchor_id)];
        verify_hosted_anchor_claim(
            &record,
            &AnchorClaimContext::DomainControl {
                domain,
                txt_records: &txt_records,
            },
        )
        .unwrap();

        let mut with_subject_host = record;
        with_subject_host.subject_host = Some(SUBJECT_HOST.into());
        assert_eq!(
            verify_hosted_anchor_claim(
                &with_subject_host,
                &AnchorClaimContext::DomainControl {
                    domain,
                    txt_records: &txt_records,
                },
            )
            .unwrap_err(),
            HostedAnchorClaimError::SubjectHostForbidden
        );
    }

    #[tokio::test]
    async fn missing_and_wrong_host_evidence_is_rejected() {
        let (runtime, _dir) = initialize_test_main().await;
        let host = runtime.context();
        let context = AnchorClaimContext::EmailBinding {
            did: DID,
            email: EMAIL,
        };
        let valid = sign_host(
            email_record(EMAIL_BINDING_PROFILE),
            EMAIL_BINDING_PROFILE,
            ANCHOR_EMAIL_BINDING_ISSUE_PURPOSE,
            &host,
        );

        let mut missing_profile = valid.clone();
        missing_profile.profile = None;
        assert_eq!(
            verify_hosted_anchor_claim(&missing_profile, &context).unwrap_err(),
            HostedAnchorClaimError::ProfileMissing
        );

        let mut missing_proof = valid.clone();
        missing_proof.issuer_host_proof = None;
        assert_eq!(
            verify_hosted_anchor_claim(&missing_proof, &context).unwrap_err(),
            HostedAnchorClaimError::HostProofMissing
        );

        let mut wrong_subject = valid.clone();
        wrong_subject.subject = Some(AnchorSubject::Email("bob@example.com".into()));
        assert_eq!(
            verify_hosted_anchor_claim(&wrong_subject, &context).unwrap_err(),
            HostedAnchorClaimError::SubjectMismatch
        );

        let mut wrong_kind = valid;
        wrong_kind.anchor_type = AnchorType::KeyEncryption;
        wrong_kind = sign_host(
            wrong_kind,
            EMAIL_BINDING_PROFILE,
            ANCHOR_EMAIL_BINDING_ISSUE_PURPOSE,
            &host,
        );
        assert!(matches!(
            verify_hosted_anchor_claim(&wrong_kind, &context),
            Err(HostedAnchorClaimError::Claim(_))
        ));
    }

    #[tokio::test]
    async fn type_claim_verifier_enforces_profile_host_evidence() {
        let (runtime, _dir) = initialize_test_main().await;
        let host = runtime.context();
        let context = AnchorClaimContext::EmailBinding {
            did: DID,
            email: EMAIL,
        };
        let valid = sign_host(
            email_record(EMAIL_BINDING_PROFILE),
            EMAIL_BINDING_PROFILE,
            ANCHOR_EMAIL_BINDING_ISSUE_PURPOSE,
            &host,
        );
        crate::anchor_claim::verify_anchor_type_claim(&valid, &context).unwrap();

        let mut missing_proof = valid;
        missing_proof.issuer_host_proof = None;
        assert!(matches!(
            crate::anchor_claim::verify_anchor_type_claim(&missing_proof, &context),
            Err(crate::anchor_claim::AnchorClaimError::HostEvidence(_))
        ));
    }
}
