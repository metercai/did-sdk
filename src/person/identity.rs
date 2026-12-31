//! Typed `credential.person-identity/v1` W3C VC helpers.
//!
//! The credential is a normal W3C VC issued through the existing
//! [`DidSdk::issue_service_vc`] anchored path: the Provider is the `CredentialIssuer`, an
//! [`AnchorIntent`](crate::AnchorIntent) describes the existing `IssuedVc` anchor and the
//! resulting anchor id is written to the VC's top-level `anchor_id`. No new anchor type or
//! special anchor is introduced.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use super::{Person, PersonAssurance, PersonId, validate_text_claim};
use crate::DidSdkError;
use crate::host::identity::validate_host_id_shape;
use crate::profile::PERSON_IDENTITY_CREDENTIAL_PROFILE;
use crate::types::VerifiableCredential;
use crate::{CredentialAnchorProvider, CredentialIssuer, DidSdk, ServiceCredentialRequest};

/// W3C credential type used by the PersonIdentityCredential profile.
pub const PERSON_IDENTITY_CREDENTIAL_TYPE: &str = "PersonIdentityCredential";

const DISPLAY_NAME_MAX_LEN: usize = 256;
const ANCHOR_ID_MAX_LEN: usize = 512;

/// Claims carried by a PersonIdentityCredential's `credentialSubject`.
///
/// The `credentialSubject.profile` member carries
/// [`PERSON_IDENTITY_CREDENTIAL_PROFILE`]; the
/// remaining required claims are `person_id`, `person_authority`, `host_id` and `assurance`, with
/// optional `display_name`, `recovery_authority` and a recovery-transition digest for credentials
/// reissued after a PersonControlState recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonIdentityCredentialClaims {
    /// Stable Person identifier.
    pub person_id: PersonId,
    /// Person authority Ed25519 `did:key`.
    pub person_authority: String,
    /// HostID this credential binds the Person to.
    pub host_id: String,
    /// Provider assurance label.
    pub assurance: PersonAssurance,
    /// Optional human-readable display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Optional recovery authority Ed25519 `did:key`.
    ///
    /// A Provider that signs this claim attests that this independent, backup-able recovery
    /// authority may sign a recovery transition for this Person when the old Host is unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_authority: Option<String>,
    /// Optional digest of the recovery transition that reissued this credential.
    ///
    /// Absent for fresh-enrollment credentials. A Provider that reissues after a recovery binds
    /// the new Host/person/recovery authorities to this exact accepted transition digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_transition_digest: Option<String>,
}

impl PersonIdentityCredentialClaims {
    /// Builds claims from a Person principal, HostID and assurance.
    #[must_use]
    pub fn new(
        person: &Person,
        host_id: impl Into<String>,
        assurance: PersonAssurance,
        display_name: Option<String>,
    ) -> Self {
        Self {
            person_id: person.person_id.clone(),
            person_authority: person.person_authority.clone(),
            host_id: host_id.into(),
            assurance,
            display_name,
            recovery_authority: None,
            recovery_transition_digest: None,
        }
    }

    /// Sets the optional recovery authority claim (Ed25519 did:key).
    #[must_use]
    pub fn with_recovery_authority(mut self, recovery_authority: Option<String>) -> Self {
        self.recovery_authority = recovery_authority;
        self
    }

    /// Sets the optional recovery-transition digest claim.
    #[must_use]
    pub fn with_recovery_transition_digest(mut self, digest: Option<String>) -> Self {
        self.recovery_transition_digest = digest;
        self
    }

    /// Validates all typed claim fields without checking the credential envelope.
    pub fn validate(&self) -> Result<(), PersonIdentityCredentialError> {
        self.person_id
            .validate()
            .map_err(|error| invalid("credentialSubject.person_id", error.to_string()))?;
        crate::keyvault_core::crypto::decode_did_key_pubkey(&self.person_authority).map_err(
            |error| {
                invalid(
                    "credentialSubject.person_authority",
                    format!("must be an Ed25519 did:key: {error}"),
                )
            },
        )?;
        validate_host_id_shape(&self.host_id)
            .map_err(|error| invalid("credentialSubject.host_id", error.to_string()))?;
        self.assurance
            .validate()
            .map_err(|error| invalid("credentialSubject.assurance", error.to_string()))?;
        if self.person_authority == self.host_id {
            return Err(invalid(
                "credentialSubject.person_authority",
                "must differ from host_id",
            ));
        }
        if let Some(display_name) = &self.display_name {
            validate_text_claim(display_name, DISPLAY_NAME_MAX_LEN)
                .map_err(|reason| invalid("credentialSubject.display_name", reason))?;
        }
        if let Some(recovery_authority) = &self.recovery_authority {
            crate::keyvault_core::crypto::decode_did_key_pubkey(recovery_authority).map_err(
                |error| {
                    invalid(
                        "credentialSubject.recovery_authority",
                        format!("must be an Ed25519 did:key: {error}"),
                    )
                },
            )?;
            if recovery_authority == &self.person_authority {
                return Err(invalid(
                    "credentialSubject.recovery_authority",
                    "must differ from person_authority",
                ));
            }
            if recovery_authority == &self.host_id {
                return Err(invalid(
                    "credentialSubject.recovery_authority",
                    "must differ from host_id",
                ));
            }
        }
        if let Some(digest) = &self.recovery_transition_digest {
            crate::validate_blake2b_hash_field(
                "credentialSubject.recovery_transition_digest",
                digest,
            )
            .map_err(|error| {
                invalid(
                    "credentialSubject.recovery_transition_digest",
                    error.to_string(),
                )
            })?;
        }
        Ok(())
    }
}

/// PersonIdentityCredential profile failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PersonIdentityCredentialError {
    /// The credentialSubject profile is not the expected exact profile.
    #[error("unsupported PersonIdentityCredential profile: {0}")]
    UnsupportedProfile(String),
    /// A profile field is missing or malformed.
    #[error("invalid PersonIdentityCredential field {field}: {reason}")]
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Failure reason.
        reason: String,
    },
}

fn invalid(field: &'static str, reason: impl Into<String>) -> PersonIdentityCredentialError {
    PersonIdentityCredentialError::InvalidField {
        field,
        reason: reason.into(),
    }
}

/// Parsed `credential.person-identity/v1` W3C credential.
///
/// The wrapper serializes and deserializes as the underlying [`VerifiableCredential`]. Parsing
/// validates the exact profile, credential type, claim shapes, the required top-level
/// `anchor_id` and that the issuer is not the Person authority or Host. It does not verify the
/// issuer signature, Provider policy or anchor (use
/// [`DidSdk::verify_person_identity_chain`](crate::DidSdk::verify_person_identity_chain)).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "VerifiableCredential", into = "VerifiableCredential")]
pub struct PersonIdentityCredential {
    credential: VerifiableCredential,
    claims: PersonIdentityCredentialClaims,
}

impl PersonIdentityCredential {
    /// Parses and validates the profile shape of an existing W3C credential.
    pub fn try_from_credential(
        credential: VerifiableCredential,
    ) -> Result<Self, PersonIdentityCredentialError> {
        if !credential
            .types
            .iter()
            .any(|kind| kind == "VerifiableCredential")
            || credential.types.last().map(String::as_str) != Some(PERSON_IDENTITY_CREDENTIAL_TYPE)
        {
            return Err(invalid(
                "type",
                "must contain VerifiableCredential and end with PersonIdentityCredential",
            ));
        }
        crate::validate_did_field("issuer", &credential.issuer)
            .map_err(|error| invalid("issuer", error.to_string()))?;
        let subject = credential
            .credential_subject
            .as_object()
            .ok_or_else(|| invalid("credentialSubject", "must be an object"))?;
        let profile = subject
            .get("profile")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("credentialSubject.profile", "must be a string"))?;
        if profile != PERSON_IDENTITY_CREDENTIAL_PROFILE {
            return Err(PersonIdentityCredentialError::UnsupportedProfile(
                profile.into(),
            ));
        }
        let claims = parse_claims(subject)?;
        claims.validate()?;
        if credential.issuer == claims.person_authority || credential.issuer == claims.host_id {
            return Err(invalid(
                "issuer",
                "must be a Provider and must differ from person_authority and host_id",
            ));
        }
        let anchor_id = credential
            .anchor_id
            .as_deref()
            .ok_or_else(|| invalid("anchor_id", "top-level anchor_id is required"))?;
        validate_text_claim(anchor_id, ANCHOR_ID_MAX_LEN)
            .map_err(|reason| invalid("anchor_id", reason))?;
        Ok(Self { credential, claims })
    }

    /// Borrows the underlying W3C credential.
    #[must_use]
    pub fn credential(&self) -> &VerifiableCredential {
        &self.credential
    }

    /// Borrows the typed credentialSubject claims.
    #[must_use]
    pub fn claims(&self) -> &PersonIdentityCredentialClaims {
        &self.claims
    }

    /// Consumes the wrapper and returns the W3C credential.
    #[must_use]
    pub fn into_credential(self) -> VerifiableCredential {
        self.credential
    }

    /// Top-level anchor id (always present after successful parsing).
    #[must_use]
    pub fn anchor_id(&self) -> &str {
        self.credential.anchor_id.as_deref().unwrap_or_default()
    }

    /// Anchor payload hash (`blake2b:...`) bound by the top-level `anchor_id`.
    pub fn anchor_payload_hash(&self) -> Result<String, DidSdkError> {
        crate::anchor_payload_hash(&self.credential)
    }
}

impl TryFrom<VerifiableCredential> for PersonIdentityCredential {
    type Error = PersonIdentityCredentialError;

    fn try_from(credential: VerifiableCredential) -> Result<Self, Self::Error> {
        Self::try_from_credential(credential)
    }
}

impl From<PersonIdentityCredential> for VerifiableCredential {
    fn from(credential: PersonIdentityCredential) -> Self {
        credential.credential
    }
}

fn parse_claims(
    subject: &Map<String, Value>,
) -> Result<PersonIdentityCredentialClaims, PersonIdentityCredentialError> {
    let person_id = subject
        .get("person_id")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("credentialSubject.person_id", "must be a string"))?;
    let person_id = PersonId::parse(person_id)
        .map_err(|error| invalid("credentialSubject.person_id", error.to_string()))?;
    let person_authority = subject
        .get("person_authority")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("credentialSubject.person_authority", "must be a string"))?
        .to_string();
    let host_id = subject
        .get("host_id")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("credentialSubject.host_id", "must be a string"))?
        .to_string();
    let assurance = subject
        .get("assurance")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("credentialSubject.assurance", "must be a string"))?;
    let assurance = PersonAssurance::new(assurance)
        .map_err(|error| invalid("credentialSubject.assurance", error.to_string()))?;
    let display_name = match subject.get("display_name") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => Some(value.clone()),
        Some(_) => {
            return Err(invalid(
                "credentialSubject.display_name",
                "must be a string when present",
            ));
        }
    };
    let recovery_authority = match subject.get("recovery_authority") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => Some(value.clone()),
        Some(_) => {
            return Err(invalid(
                "credentialSubject.recovery_authority",
                "must be a string when present",
            ));
        }
    };
    let recovery_transition_digest = match subject.get("recovery_transition_digest") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => Some(value.clone()),
        Some(_) => {
            return Err(invalid(
                "credentialSubject.recovery_transition_digest",
                "must be a string when present",
            ));
        }
    };
    Ok(PersonIdentityCredentialClaims {
        person_id,
        person_authority,
        host_id,
        assurance,
        display_name,
        recovery_authority,
        recovery_transition_digest,
    })
}

/// Typed inputs for issuing one PersonIdentityCredential through a Provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonIdentityCredentialIssueRequest {
    /// Stable Person identifier.
    pub person_id: PersonId,
    /// Person authority Ed25519 `did:key`.
    pub person_authority: String,
    /// HostID this credential binds the Person to.
    pub host_id: String,
    /// Provider assurance label.
    pub assurance: PersonAssurance,
    /// Optional display name.
    pub display_name: Option<String>,
    /// Optional recovery authority Ed25519 `did:key`.
    pub recovery_authority: Option<String>,
    /// Optional recovery-transition digest for a reissued credential.
    pub recovery_transition_digest: Option<String>,
    /// Optional RFC3339 expiration date of the credential.
    pub expiration_date: Option<String>,
}

impl PersonIdentityCredentialIssueRequest {
    /// Builds the request from a Person principal, HostID, assurance and optional display name.
    #[must_use]
    pub fn new(
        person: &Person,
        host_id: impl Into<String>,
        assurance: PersonAssurance,
        display_name: Option<String>,
    ) -> Self {
        Self {
            person_id: person.person_id.clone(),
            person_authority: person.person_authority.clone(),
            host_id: host_id.into(),
            assurance,
            display_name,
            recovery_authority: None,
            recovery_transition_digest: None,
            expiration_date: None,
        }
    }
}

impl DidSdk {
    /// Issues an anchored `credential.person-identity/v1` W3C VC via the existing
    /// [`DidSdk::issue_service_vc`] path.
    ///
    /// `issuer` is the Provider's signer and `anchor` is required: the provider's
    /// [`CredentialAnchorProvider`] supplies the existing `IssuedVc` anchor intent, and the
    /// returned anchor id is written to the VC's top-level `anchor_id`. The Provider must not be
    /// the Person authority or the Host. The method validates the typed request before the user
    /// confirmation callback and returns a parsed credential.
    pub async fn issue_person_identity_credential(
        &self,
        issuer: Arc<dyn CredentialIssuer>,
        request: PersonIdentityCredentialIssueRequest,
        anchor: Arc<dyn CredentialAnchorProvider>,
    ) -> Result<PersonIdentityCredential, DidSdkError> {
        let claims = PersonIdentityCredentialClaims {
            person_id: request.person_id,
            person_authority: request.person_authority,
            host_id: request.host_id,
            assurance: request.assurance,
            display_name: request.display_name,
            recovery_authority: request.recovery_authority,
            recovery_transition_digest: request.recovery_transition_digest,
        };
        claims
            .validate()
            .map_err(|error| DidSdkError::InvalidArgument(error.to_string()))?;
        let issuer_did = issuer.issuer_did().trim();
        crate::validate_did_field("issuer", issuer_did)?;
        if issuer_did == claims.person_authority || issuer_did == claims.host_id {
            return Err(DidSdkError::InvalidArgument(
                "PersonIdentityCredential issuer must be a Provider and must differ from person_authority and host_id".into(),
            ));
        }
        let mut subject = Map::new();
        subject.insert(
            "profile".into(),
            Value::String(PERSON_IDENTITY_CREDENTIAL_PROFILE.into()),
        );
        subject.insert(
            "person_id".into(),
            Value::String(claims.person_id.as_str().into()),
        );
        subject.insert(
            "person_authority".into(),
            Value::String(claims.person_authority.clone()),
        );
        subject.insert("host_id".into(), Value::String(claims.host_id.clone()));
        subject.insert(
            "assurance".into(),
            Value::String(claims.assurance.as_str().into()),
        );
        if let Some(display_name) = &claims.display_name {
            subject.insert("display_name".into(), Value::String(display_name.clone()));
        }
        if let Some(recovery_authority) = &claims.recovery_authority {
            subject.insert(
                "recovery_authority".into(),
                Value::String(recovery_authority.clone()),
            );
        }
        if let Some(digest) = &claims.recovery_transition_digest {
            subject.insert(
                "recovery_transition_digest".into(),
                Value::String(digest.clone()),
            );
        }
        let generic_request = ServiceCredentialRequest {
            credential_type: PERSON_IDENTITY_CREDENTIAL_TYPE.into(),
            credential_subject: Value::Object(subject),
            disclosable: Vec::new(),
            expiration_date: request.expiration_date,
            credential_status: None,
        };
        let issued = self
            .issue_service_vc(issuer, generic_request, Some(anchor.clone()))
            .await?;
        if issued.anchor_id.is_none() {
            return Err(DidSdkError::VcVerificationFailed(
                "anchored PersonIdentityCredential issuance returned no anchor_id".into(),
            ));
        }
        match PersonIdentityCredential::try_from_credential(issued.credential.clone()) {
            Ok(credential) => Ok(credential),
            Err(error) => {
                let anchor_id = issued.credential.anchor_id.as_deref().unwrap_or_default();
                let original = DidSdkError::VcVerificationFailed(error.to_string());
                Err(crate::vc::compensate_anchor_failure(
                    anchor.as_ref(),
                    &anchor.anchor_intent(),
                    anchor_id,
                    original,
                )
                .await)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    #[test]
    fn claims_serialization_keeps_optional_display_name_absent() {
        let claims = PersonIdentityCredentialClaims {
            person_id: PersonId::parse("person:0123456789abcdef0123456789abcdef").unwrap(),
            person_authority: crate::host::identity::host_id_from_key_seed(&[0x21; 32]),
            host_id: crate::host::identity::host_id_from_key_seed(&[0x22; 32]),
            assurance: PersonAssurance::phase1_simple(),
            display_name: None,
            recovery_authority: None,
            recovery_transition_digest: None,
        };
        let value = serde_json::to_value(&claims).unwrap();
        assert!(value.get("display_name").is_none());
        assert_eq!(value["assurance"], "phase1-simple");
        let decoded: PersonIdentityCredentialClaims = serde_json::from_value(value).unwrap();
        assert_eq!(decoded, claims);
    }

    #[test]
    fn claims_validation_rejects_equal_authority_and_host() {
        let host_id = crate::host::identity::host_id_from_key_seed(&[0x22; 32]);
        let claims = PersonIdentityCredentialClaims {
            person_id: PersonId::parse("person:abc").unwrap(),
            person_authority: host_id.clone(),
            host_id,
            assurance: PersonAssurance::phase1_simple(),
            display_name: None,
            recovery_authority: None,
            recovery_transition_digest: None,
        };
        assert!(matches!(
            claims.validate(),
            Err(PersonIdentityCredentialError::InvalidField {
                field: "credentialSubject.person_authority",
                ..
            })
        ));
    }

    #[test]
    fn recovery_authority_is_optional_and_must_be_a_distinct_did_key() {
        let host_id = crate::host::identity::host_id_from_key_seed(&[0x22; 32]);
        let authority = crate::host::identity::host_id_from_key_seed(&[0x21; 32]);
        let recovery = crate::host::identity::host_id_from_key_seed(&[0x23; 32]);
        let mut claims = PersonIdentityCredentialClaims {
            person_id: PersonId::parse("person:abc").unwrap(),
            person_authority: authority.clone(),
            host_id: host_id.clone(),
            assurance: PersonAssurance::phase1_simple(),
            display_name: None,
            recovery_authority: None,
            recovery_transition_digest: None,
        };
        assert!(
            serde_json::to_value(&claims)
                .unwrap()
                .get("recovery_authority")
                .is_none()
        );
        claims.validate().unwrap();

        claims.recovery_authority = Some(recovery.clone());
        claims.validate().unwrap();
        assert_eq!(
            serde_json::to_value(&claims).unwrap()["recovery_authority"],
            recovery
        );
        for (value, field) in [
            (
                "not-a-did".to_string(),
                "credentialSubject.recovery_authority",
            ),
            (authority, "credentialSubject.recovery_authority"),
            (host_id, "credentialSubject.recovery_authority"),
        ] {
            claims.recovery_authority = Some(value);
            assert!(matches!(
                claims.validate(),
                Err(PersonIdentityCredentialError::InvalidField { field: failed, .. })
                    if failed == field
            ));
        }
    }

    #[test]
    fn recovery_transition_digest_is_optional_and_exactly_a_blake2b_digest() {
        let claims = PersonIdentityCredentialClaims {
            person_id: PersonId::parse("person:abc").unwrap(),
            person_authority: crate::host::identity::host_id_from_key_seed(&[0x21; 32]),
            host_id: crate::host::identity::host_id_from_key_seed(&[0x22; 32]),
            assurance: PersonAssurance::phase1_simple(),
            display_name: None,
            recovery_authority: None,
            recovery_transition_digest: None,
        };
        assert!(
            serde_json::to_value(&claims)
                .unwrap()
                .get("recovery_transition_digest")
                .is_none()
        );
        claims.validate().unwrap();

        let digest = format!("blake2b:{}", "ab".repeat(32));
        let claims = claims.with_recovery_transition_digest(Some(digest.clone()));
        claims.validate().unwrap();
        assert_eq!(
            serde_json::to_value(&claims).unwrap()["recovery_transition_digest"],
            digest
        );
        for invalid in [
            "".to_string(),
            "ab".repeat(32),
            format!("blake2b:{}", "AB".repeat(32)),
            format!("sha256:{}", "ab".repeat(32)),
            format!("blake2b:{}", "ab".repeat(31)),
        ] {
            let claims = claims
                .clone()
                .with_recovery_transition_digest(Some(invalid));
            assert!(matches!(
                claims.validate(),
                Err(PersonIdentityCredentialError::InvalidField {
                    field: "credentialSubject.recovery_transition_digest",
                    ..
                })
            ));
        }
    }
}
