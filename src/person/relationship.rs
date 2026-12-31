//! Typed `credential.person-service-relationship/v1` W3C VC helpers.
//!
//! A ServiceID issues this W3C VC after a successful confirmation. Its top-level `anchor_id`
//! points to the existing `IssuedVc` anchor created through the standard anchored
//! [`DidSdk::issue_service_vc`] path. No relationship-specific AnchorType, AnchorSubject or
//! `credentialStatus.anchorId` is used.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use super::{PersonId, validate_text_claim};
use crate::anchor::AnchorVerificationError;
use crate::anchor_verifier::{AnchorClaimKey, VerifiedAnchor};
use crate::host::identity::validate_host_id_shape;
use crate::profile::PERSON_SERVICE_RELATIONSHIP_PROFILE;
use crate::types::{VcVerificationResult, VerifiableCredential};
use crate::{
    AnchorType, CredentialAnchorProvider, CredentialIssuer, DidSdk, DidSdkError,
    ServiceCredentialRequest,
};

/// W3C credential type used by the PersonServiceRelationshipVC profile.
pub const PERSON_SERVICE_RELATIONSHIP_VC_TYPE: &str = "PersonServiceRelationshipVC";

const RELATIONSHIP_TEXT_MAX_LEN: usize = 512;
const ANCHOR_ID_MAX_LEN: usize = 512;

/// Scope confirmed by the Service relationship.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersonRelationshipScope {
    /// The Service confirmed the Person only.
    Person,
    /// The Service confirmed the Person plus one selected Address.
    Address,
}

/// Claims carried by a PersonServiceRelationshipVC's `credentialSubject`.
///
/// The `credentialSubject.profile` member carries
/// [`PERSON_SERVICE_RELATIONSHIP_PROFILE`]. Address
/// scope may include the selected Address reference/digest in `address`; person scope must not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonServiceRelationshipClaims {
    /// Current active ServiceID that issued the relationship credential.
    pub service_id: String,
    /// Person the Service confirmed.
    pub person_id: PersonId,
    /// Service-defined relationship label.
    pub relationship: String,
    /// Confirmation scope.
    pub scope: PersonRelationshipScope,
    /// Service confirmation request id.
    pub request_id: String,
    /// Hash binding the confirmation response to the Service request.
    pub confirmation_hash: String,
    /// Host that performed the confirmation.
    pub host_id: String,
    /// Unix seconds when the relationship was confirmed.
    pub confirmed_at: u64,
    /// Unix seconds after which the relationship is no longer current.
    pub valid_until: u64,
    /// Optional selected Address reference/digest for address scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Optional Person authority bound by a recovery reissue.
    ///
    /// Fresh/ordinary relationship credentials omit this. A relationship reissued from a
    /// RecoveryTransition receipt binds the receipt's current Person authority here so the signed
    /// credential, not a caller assertion, carries A1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person_authority: Option<String>,
    /// Optional recovery authority bound by a recovery reissue.
    ///
    /// A relationship reissued from a RecoveryTransition receipt binds the receipt's current
    /// recovery authority here so the signed credential carries R1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_authority: Option<String>,
    /// Optional recovery transition digest bound by a recovery reissue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_transition_digest: Option<String>,
}

impl PersonServiceRelationshipClaims {
    /// Validates field shapes and scope/address consistency without checking the VC envelope.
    pub fn validate(&self) -> Result<(), PersonServiceRelationshipError> {
        crate::validate_did_field("service_id", &self.service_id)
            .map_err(|error| invalid("credentialSubject.service_id", error.to_string()))?;
        self.person_id
            .validate()
            .map_err(|error| invalid("credentialSubject.person_id", error.to_string()))?;
        validate_text_claim(&self.relationship, RELATIONSHIP_TEXT_MAX_LEN)
            .map_err(|reason| invalid("credentialSubject.relationship", reason))?;
        validate_text_claim(&self.request_id, RELATIONSHIP_TEXT_MAX_LEN)
            .map_err(|reason| invalid("credentialSubject.request_id", reason))?;
        validate_text_claim(&self.confirmation_hash, RELATIONSHIP_TEXT_MAX_LEN)
            .map_err(|reason| invalid("credentialSubject.confirmation_hash", reason))?;
        validate_host_id_shape(&self.host_id)
            .map_err(|error| invalid("credentialSubject.host_id", error.to_string()))?;
        if self.confirmed_at == 0 {
            return Err(invalid(
                "credentialSubject.confirmed_at",
                "must be greater than zero",
            ));
        }
        if self.valid_until <= self.confirmed_at {
            return Err(invalid(
                "credentialSubject.valid_until",
                "must be after confirmed_at",
            ));
        }
        if let Some(address) = &self.address {
            validate_text_claim(address, RELATIONSHIP_TEXT_MAX_LEN)
                .map_err(|reason| invalid("credentialSubject.address", reason))?;
        }
        if self.scope == PersonRelationshipScope::Person && self.address.is_some() {
            return Err(invalid(
                "credentialSubject.address",
                "must be absent for person scope",
            ));
        }
        if let Some(person_authority) = &self.person_authority {
            crate::keyvault_core::crypto::decode_did_key_pubkey(person_authority).map_err(
                |error| {
                    invalid(
                        "credentialSubject.person_authority",
                        format!("must be an Ed25519 did:key: {error}"),
                    )
                },
            )?;
            if person_authority == &self.host_id {
                return Err(invalid(
                    "credentialSubject.person_authority",
                    "must differ from host_id",
                ));
            }
            if person_authority == &self.service_id {
                return Err(invalid(
                    "credentialSubject.person_authority",
                    "must differ from service_id",
                ));
            }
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
            if recovery_authority == &self.host_id {
                return Err(invalid(
                    "credentialSubject.recovery_authority",
                    "must differ from host_id",
                ));
            }
            if recovery_authority == &self.service_id {
                return Err(invalid(
                    "credentialSubject.recovery_authority",
                    "must differ from service_id",
                ));
            }
            if self
                .person_authority
                .as_deref()
                .is_some_and(|person_authority| person_authority == recovery_authority)
            {
                return Err(invalid(
                    "credentialSubject.recovery_authority",
                    "must differ from person_authority",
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

    /// Whether the relationship is active at `now`.
    ///
    /// The anchor lifecycle independently determines currentness; this is the claim validity
    /// window.
    #[must_use]
    pub fn is_active_at(&self, now: u64) -> bool {
        now >= self.confirmed_at && now < self.valid_until
    }
}

/// PersonServiceRelationshipVC profile failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PersonServiceRelationshipError {
    /// The credentialSubject profile is not the expected exact profile.
    #[error("unsupported PersonServiceRelationshipVC profile: {0}")]
    UnsupportedProfile(String),
    /// A profile field is missing or malformed.
    #[error("invalid PersonServiceRelationshipVC field {field}: {reason}")]
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Failure reason.
        reason: String,
    },
    /// The VC issuer does not equal the ServiceID in the claims.
    #[error("PersonServiceRelationshipVC issuer {issuer} does not equal service_id {service_id}")]
    IssuerMismatch {
        /// VC issuer DID.
        issuer: String,
        /// Claims service_id.
        service_id: String,
    },
}

fn invalid(field: &'static str, reason: impl Into<String>) -> PersonServiceRelationshipError {
    PersonServiceRelationshipError::InvalidField {
        field,
        reason: reason.into(),
    }
}

/// Parsed `credential.person-service-relationship/v1` W3C credential.
///
/// The wrapper serializes and deserializes as the underlying [`VerifiableCredential`]. Parsing
/// validates the exact profile, credential type, claim shapes, the required top-level
/// `anchor_id` and that the issuer equals `service_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "VerifiableCredential", into = "VerifiableCredential")]
pub struct PersonServiceRelationshipVc {
    credential: VerifiableCredential,
    claims: PersonServiceRelationshipClaims,
}

impl PersonServiceRelationshipVc {
    /// Parses and validates the profile shape of an existing W3C credential.
    pub fn try_from_credential(
        credential: VerifiableCredential,
    ) -> Result<Self, PersonServiceRelationshipError> {
        if !credential
            .types
            .iter()
            .any(|kind| kind == "VerifiableCredential")
            || credential.types.last().map(String::as_str)
                != Some(PERSON_SERVICE_RELATIONSHIP_VC_TYPE)
        {
            return Err(invalid(
                "type",
                "must contain VerifiableCredential and end with PersonServiceRelationshipVC",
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
        if profile != PERSON_SERVICE_RELATIONSHIP_PROFILE {
            return Err(PersonServiceRelationshipError::UnsupportedProfile(
                profile.into(),
            ));
        }
        let claims = parse_claims(subject)?;
        claims.validate()?;
        if credential.issuer != claims.service_id {
            return Err(PersonServiceRelationshipError::IssuerMismatch {
                issuer: credential.issuer.clone(),
                service_id: claims.service_id.clone(),
            });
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
    pub fn claims(&self) -> &PersonServiceRelationshipClaims {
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

impl TryFrom<VerifiableCredential> for PersonServiceRelationshipVc {
    type Error = PersonServiceRelationshipError;

    fn try_from(credential: VerifiableCredential) -> Result<Self, Self::Error> {
        Self::try_from_credential(credential)
    }
}

impl From<PersonServiceRelationshipVc> for VerifiableCredential {
    fn from(credential: PersonServiceRelationshipVc) -> Self {
        credential.credential
    }
}

fn parse_claims(
    subject: &Map<String, Value>,
) -> Result<PersonServiceRelationshipClaims, PersonServiceRelationshipError> {
    let required_string =
        |field: &'static str, key: &str| -> Result<String, PersonServiceRelationshipError> {
            subject
                .get(key)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| invalid(field, "must be a string"))
        };
    let service_id = required_string("credentialSubject.service_id", "service_id")?;
    let person_id = required_string("credentialSubject.person_id", "person_id")?;
    let person_id = PersonId::parse(person_id)
        .map_err(|error| invalid("credentialSubject.person_id", error.to_string()))?;
    let relationship = required_string("credentialSubject.relationship", "relationship")?;
    let scope_value = required_string("credentialSubject.scope", "scope")?;
    let scope = match scope_value.as_str() {
        "person" => PersonRelationshipScope::Person,
        "address" => PersonRelationshipScope::Address,
        _ => {
            return Err(invalid(
                "credentialSubject.scope",
                "must be person or address",
            ));
        }
    };
    let request_id = required_string("credentialSubject.request_id", "request_id")?;
    let confirmation_hash =
        required_string("credentialSubject.confirmation_hash", "confirmation_hash")?;
    let host_id = required_string("credentialSubject.host_id", "host_id")?;
    let confirmed_at = subject
        .get("confirmed_at")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            invalid(
                "credentialSubject.confirmed_at",
                "must be an unsigned integer",
            )
        })?;
    let valid_until = subject
        .get("valid_until")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            invalid(
                "credentialSubject.valid_until",
                "must be an unsigned integer",
            )
        })?;
    let address = match subject.get("address") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => Some(value.clone()),
        Some(_) => {
            return Err(invalid(
                "credentialSubject.address",
                "must be a string when present",
            ));
        }
    };
    let optional_string = |key: &str,
                           field: &'static str|
     -> Result<Option<String>, PersonServiceRelationshipError> {
        match subject.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(value)) => Ok(Some(value.clone())),
            Some(_) => Err(invalid(field, "must be a string when present")),
        }
    };
    let person_authority =
        optional_string("person_authority", "credentialSubject.person_authority")?;
    let recovery_authority =
        optional_string("recovery_authority", "credentialSubject.recovery_authority")?;
    let recovery_transition_digest = optional_string(
        "recovery_transition_digest",
        "credentialSubject.recovery_transition_digest",
    )?;
    Ok(PersonServiceRelationshipClaims {
        service_id,
        person_id,
        relationship,
        scope,
        request_id,
        confirmation_hash,
        host_id,
        confirmed_at,
        valid_until,
        address,
        person_authority,
        recovery_authority,
        recovery_transition_digest,
    })
}

impl DidSdk {
    /// Issues an anchored `credential.person-service-relationship/v1` W3C VC through the
    /// existing [`DidSdk::issue_service_vc`] path.
    ///
    /// `issuer` is the current active ServiceID's signer and `claims.service_id` must equal its
    /// DID; `anchor` is required and supplies the existing `IssuedVc` anchor intent. The method
    /// validates the claims before the user confirmation callback and returns a parsed
    /// credential. Caller/Service policy owns request-id idempotency (for example reusing the
    /// same still-active anchor/VC instead of issuing a second pair for the same request id).
    pub async fn issue_person_service_relationship_vc(
        &self,
        issuer: Arc<dyn CredentialIssuer>,
        claims: PersonServiceRelationshipClaims,
        anchor: Arc<dyn CredentialAnchorProvider>,
    ) -> Result<PersonServiceRelationshipVc, DidSdkError> {
        claims
            .validate()
            .map_err(|error| DidSdkError::InvalidArgument(error.to_string()))?;
        let issuer_did = issuer.issuer_did().trim();
        crate::validate_did_field("issuer", issuer_did)?;
        if issuer_did != claims.service_id {
            return Err(DidSdkError::InvalidArgument(
                "PersonServiceRelationshipVC issuer must equal claims.service_id".into(),
            ));
        }
        let mut subject = match serde_json::to_value(&claims) {
            Ok(Value::Object(subject)) => subject,
            Ok(_) => {
                return Err(DidSdkError::InvalidArgument(
                    "PersonServiceRelationship claims must serialize to an object".into(),
                ));
            }
            Err(error) => {
                return Err(DidSdkError::InvalidArgument(format!(
                    "serialize PersonServiceRelationship claims: {error}"
                )));
            }
        };
        subject.insert(
            "profile".into(),
            Value::String(PERSON_SERVICE_RELATIONSHIP_PROFILE.into()),
        );
        let generic_request = ServiceCredentialRequest {
            credential_type: PERSON_SERVICE_RELATIONSHIP_VC_TYPE.into(),
            credential_subject: Value::Object(subject),
            disclosable: Vec::new(),
            expiration_date: None,
            credential_status: None,
        };
        let issued = self
            .issue_service_vc(issuer, generic_request, Some(anchor.clone()))
            .await?;
        if issued.anchor_id.is_none() {
            return Err(DidSdkError::VcVerificationFailed(
                "anchored PersonServiceRelationshipVC issuance returned no anchor_id".into(),
            ));
        }
        match PersonServiceRelationshipVc::try_from_credential(issued.credential.clone()) {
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

/// Verification failure for a PersonServiceRelationshipVC and its `IssuedVc` anchor.
#[derive(Debug, Error)]
pub enum PersonServiceRelationshipVerificationError {
    /// SDK VC verification failed or returned a structural error.
    #[error(transparent)]
    DidSdk(#[from] DidSdkError),
    /// The VC issuer proof or temporal checks failed.
    #[error("PersonServiceRelationshipVC failed VC verification: {0:?}")]
    CredentialRejected(VcVerificationResult),
    /// The anchor binding/lifecycle check failed.
    #[error(transparent)]
    Anchor(#[from] AnchorVerificationError),
    /// The proof-verified anchor was not an IssuedVc claim without a profile.
    #[error("verified anchor claim key {actual:?} is not IssuedVc without a profile")]
    AnchorClaimKeyMismatch {
        /// Actual verified claim key.
        actual: AnchorClaimKey,
    },
    /// The relationship claim validity window does not include the requested time.
    #[error("PersonServiceRelationshipVC is not active at {0}")]
    NotActive(u64),
}

/// Verified PersonServiceRelationshipVC summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedPersonServiceRelationship {
    /// Verified typed claims.
    pub claims: PersonServiceRelationshipClaims,
    /// Verified top-level anchor id.
    pub anchor_id: String,
    /// VC content hash (`vc_hash`).
    pub vc_hash: String,
}

impl DidSdk {
    /// Verifies a PersonServiceRelationshipVC with its proof-verified `IssuedVc` anchor.
    ///
    /// The caller must supply an [`AnchorVerifier`](crate::AnchorVerifier) result whose
    /// `VerifiedAnchor` was produced with the `IssuedVc` claim verifier and the credential as
    /// its `AnchorClaimContext::IssuedVc` context. This method checks the VC issuer proof and
    /// dates, the anchor/VC binding, anchor currentness at `now`, the IssuedVc claim key and the
    /// relationship claim validity window. Service role/Service HostBinding currentness and
    /// one-time request checks remain Service-side responsibilities.
    pub async fn verify_person_service_relationship(
        &self,
        credential: &PersonServiceRelationshipVc,
        anchor: &VerifiedAnchor,
        now: u64,
    ) -> Result<VerifiedPersonServiceRelationship, PersonServiceRelationshipVerificationError> {
        let result = self.verify_vc(credential.credential()).await?;
        if !result.verified {
            return Err(PersonServiceRelationshipVerificationError::CredentialRejected(result));
        }
        let expected_claim_key = AnchorClaimKey::new(AnchorType::IssuedVc, None);
        if anchor.claim_key() != expected_claim_key {
            return Err(
                PersonServiceRelationshipVerificationError::AnchorClaimKeyMismatch {
                    actual: anchor.claim_key(),
                },
            );
        }
        crate::verify_vc_anchor_binding(credential.credential(), anchor.record())?;
        crate::verify_anchor_active(anchor.record(), now)?;
        if !credential.claims().is_active_at(now) {
            return Err(PersonServiceRelationshipVerificationError::NotActive(now));
        }
        Ok(VerifiedPersonServiceRelationship {
            claims: credential.claims().clone(),
            anchor_id: anchor.record().anchor_id.clone(),
            vc_hash: crate::vc_hash(credential.credential())?,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    fn claims() -> PersonServiceRelationshipClaims {
        PersonServiceRelationshipClaims {
            service_id: "did:web:service.example".into(),
            person_id: PersonId::parse("person:abc").unwrap(),
            relationship: "member".into(),
            scope: PersonRelationshipScope::Address,
            request_id: "request-1".into(),
            confirmation_hash: "confirmation-hash-1".into(),
            host_id: crate::host::identity::host_id_from_key_seed(&[0x31; 32]),
            confirmed_at: 100,
            valid_until: 200,
            address: Some("alice@example.com".into()),
            person_authority: Some(crate::host::host_id_from_key_seed(&[0x41; 32])),
            recovery_authority: Some(crate::host::host_id_from_key_seed(&[0x42; 32])),
            recovery_transition_digest: Some(format!("blake2b:{}", "ab".repeat(32))),
        }
    }

    #[test]
    fn claims_scope_and_validity_boundaries_hold() {
        let mut claims = claims();
        claims.validate().unwrap();
        assert!(claims.is_active_at(100));
        assert!(claims.is_active_at(199));
        assert!(!claims.is_active_at(99));
        assert!(!claims.is_active_at(200));

        claims.scope = PersonRelationshipScope::Person;
        assert!(matches!(
            claims.validate(),
            Err(PersonServiceRelationshipError::InvalidField {
                field: "credentialSubject.address",
                ..
            })
        ));
        claims.address = None;
        claims.validate().unwrap();

        claims.valid_until = 100;
        assert!(claims.validate().is_err());
        claims.valid_until = 200;
        claims.confirmed_at = 0;
        assert!(claims.validate().is_err());
    }

    #[test]
    fn recovery_binding_fields_are_optional_validated_and_roundtrip() {
        let claims = claims();
        claims.validate().unwrap();
        let value = serde_json::to_value(&claims).unwrap();
        assert!(value["person_authority"].is_string());
        assert!(value["recovery_authority"].is_string());
        assert_eq!(
            value["recovery_transition_digest"],
            format!("blake2b:{}", "ab".repeat(32))
        );
        let decoded: PersonServiceRelationshipClaims = serde_json::from_value(value).unwrap();
        assert_eq!(decoded, claims);

        let mut optional_none = claims.clone();
        optional_none.person_authority = None;
        optional_none.recovery_authority = None;
        optional_none.recovery_transition_digest = None;
        optional_none.validate().unwrap();
        let value = serde_json::to_value(&optional_none).unwrap();
        assert!(value.get("person_authority").is_none());
        assert!(value.get("recovery_authority").is_none());
        assert!(value.get("recovery_transition_digest").is_none());
        let decoded: PersonServiceRelationshipClaims = serde_json::from_value(value).unwrap();
        assert_eq!(decoded, optional_none);

        let mut bad_digest = claims.clone();
        bad_digest.recovery_transition_digest = Some("blake2b:abc".into());
        assert!(matches!(
            bad_digest.validate(),
            Err(PersonServiceRelationshipError::InvalidField {
                field: "credentialSubject.recovery_transition_digest",
                ..
            })
        ));

        let mut bad_authority = claims.clone();
        bad_authority.person_authority = Some("not-a-did".into());
        assert!(matches!(
            bad_authority.validate(),
            Err(PersonServiceRelationshipError::InvalidField {
                field: "credentialSubject.person_authority",
                ..
            })
        ));

        let mut reused_authority = claims;
        reused_authority.recovery_authority = reused_authority.person_authority.clone();
        assert!(matches!(
            reused_authority.validate(),
            Err(PersonServiceRelationshipError::InvalidField {
                field: "credentialSubject.recovery_authority",
                ..
            })
        ));
    }
}
