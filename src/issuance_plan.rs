//! Anchor-first deterministic pre-anchor plans and finalization for Profile v2.
//!
//! This module owns the pure protocol part of the Revision 2 Provider credential and
//! PersonServiceRelationshipVC v2 flows. A plan is created before any anchor call, fixes the
//! exact VC body and the exact create-anchor fingerprint, and stores the proof-independent
//! `vc_anchor_payload_hash`. Finalization requires an already recovered non-empty `anchor_id`
//! and a caller-supplied active issuer signer. It never regenerates a date, ID, nonce or anchor
//! key. The Profile paths exposed here have no finalization entry point without an anchor.
//!
//! Provider credential plans deliberately do not fix the proof verification method or key: the
//! then-current active `provider_issuer` key signs after the anchor exists. Relationship v2 plans
//! fix both the verification method and the Ed25519 signing key, as required by `03` §9.4 and
//! test 43: a ServiceRole::Issuer rotation/retirement after binding makes the confirmation
//! superseded rather than permitting a signature under a fresh key.
//!
//! Provider credential plans additionally require an actual issuance-v2 policy authorization: an
//! [`AuthorizedIssuance`] produced by the installed
//! [`crate::issuance_v2::ProfileReissueDispatcher`] and the active `IssuancePolicyRegistry` at
//! both prepare and finalize. The plan does not accept a caller-supplied policy id/version; it
//! records the resolved policy reference and applies the policy validity cap. Fresh, Recovery,
//! and Renewal origin rules are enforced by the authorized request plus the Provider issuance
//! kind and predecessor checks.
//!
//! Anchor creation, HTTP, ledgers, authority/currentness checks and state transitions remain
//! Provider-ops/Service responsibilities. The caller must persist:
//! - the canonical plan JSON ([`ProviderIdentityIssuancePlan::canonical_plan_json`] or
//!   [`ServiceRelationshipV2IssuancePlan::canonical_plan_json`]),
//! - the precomputed `vc_anchor_payload_hash`,
//! - the `anchor_idempotency_key`, and
//! - the final signed VC and unprefixed `vc_hash` returned by finalization.
//!
//! The caller must commit the first finalized VC exactly once and must not re-sign or replace
//! any field after `signed` is committed; a later Provider key change requires a new issuance.
//!
//! Each plan also embeds an unkeyed `plan_checksum` over every other plan field. It is a
//! non-security internal checksum that detects accidental corruption of non-VC plan metadata
//! (for example the fixed relationship proof method/key, policy, predecessor or anchor request
//! fields). It is not an authentication/security control: an adversary who can rewrite the plan
//! can recompute it. Provider-ops MUST enforce durable immutability and currentness/signature
//! checks independently. The canonical plan digest is another unkeyed BLAKE2b hash of the
//! complete canonical plan JSON for optional storage checks. Neither introduces a new wire
//! profile or protocol signature/digest domain.

#![allow(missing_docs)]

use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::AnchorSubject;
use crate::AnchorType;
use crate::DidSdkError;
use crate::host::{HostExecutionProof, HostRef};
use crate::issuance_policy::{
    IssuancePolicyError, IssuancePolicyRef, IssuancePolicyRegistry, IssuanceReason,
    effective_valid_until, requested_valid_until_from_rfc3339,
};
use crate::issuance_v2::{
    AuthorizedIssuance, IssuanceAnchorMode, IssuanceAnchorRef, IssuanceOrigin, IssuanceReceipt,
    IssuanceRequest, IssuanceV2Error, IssuedCredentialRef, PredecessorCredentialRef,
    ReissueAuthorization,
};
use crate::keyvault_core::crypto::blake2::blake2b256;
use crate::keyvault_core::crypto::{base58, decode_did_key_pubkey, ed25519};
use crate::keyvault_core::sd::canonical_json;
use crate::person::{
    PERSON_IDENTITY_CREDENTIAL_TYPE, PersonAssurance, PersonId, PersonIdentityCredential,
    PersonIdentityCredentialClaims, PersonIdentityCredentialError, validate_text_claim,
};
use crate::profile::PERSON_IDENTITY_CREDENTIAL_PROFILE;
use crate::service_v2::{
    CredentialIssuanceIdInput, CredentialIssuanceKind, PersonServiceRelationshipV2,
    PersonServiceRelationshipV2Claims, ProviderCredentialReissueAuthorizationInput,
    ProviderCredentialReissueReason, ProviderPcsIdentity, ServiceRelationshipIssuanceIdInput,
    ServiceV2Error, credential_issuance_id, pcs_identity_digest,
    provider_credential_anchor_idempotency_key, provider_credential_reissue_authorization_digest,
    provider_credential_vc_id, service_relationship_anchor_idempotency_key,
    service_relationship_issuance_id, service_relationship_vc_id,
};
use crate::types::{Signature, VerifiableCredential};
use crate::vc_hash;
use crate::{CredentialIssuer, anchor_payload_hash};

/// Exact proof type accepted by both Profile plans.
pub const ISSUED_VC_PROOF_TYPE: &str = "Ed25519Signature2020";
/// Exact W3C context used by the Profile plans.
pub const ISSUED_VC_CONTEXT: &str = "https://www.w3.org/ns/credentials/v2";
/// Maximum Provider credential validity relative to planned issuance: ten 365-day years,
/// matching the existing Phase 1 issuance-v2 policy cap.
pub const PROVIDER_CREDENTIAL_MAX_VALIDITY_SECS: u64 = 10 * 365 * 24 * 60 * 60;
const RELATIONSHIP_V2_TYPES: [&str; 2] = [
    "VerifiableCredential",
    crate::person::PERSON_SERVICE_RELATIONSHIP_VC_TYPE,
];
const PROVIDER_IDENTITY_TYPES: [&str; 2] =
    ["VerifiableCredential", PERSON_IDENTITY_CREDENTIAL_TYPE];
const RELATIONSHIP_V2_PROFILE: &str = "credential.person-service-relationship/v2";

/// Errors from plan preparation, validation, finalization and Provider receipt construction.
#[derive(Debug, Error)]
pub enum IssuancePlanError {
    /// A plan or final credential field is malformed or inconsistent.
    #[error("invalid issuance field {field}: {reason}")]
    InvalidField { field: &'static str, reason: String },
    /// The plan's recorded anchor payload hash does not equal the recomputed payload hash.
    #[error("issuance plan/hash mismatch: {0}")]
    HashMismatch(String),
    /// A finalized proof is missing, malformed or does not verify.
    #[error("invalid finalized issuance proof: {0}")]
    InvalidProof(String),
    /// The caller-supplied signer failed.
    #[error("issuance signer failed: {0}")]
    Signer(String),
    /// A plan or example JSON value could not be serialized.
    #[error("issuance plan serialization failed: {0}")]
    Serialization(String),
    /// Existing PersonIdentityCredential parsing failed.
    #[error(transparent)]
    PersonIdentity(#[from] PersonIdentityCredentialError),
    /// Existing Service v2 validation failed.
    #[error(transparent)]
    ServiceV2(#[from] ServiceV2Error),
    /// Existing issuance-v2 validation failed.
    #[error(transparent)]
    IssuanceV2(#[from] IssuanceV2Error),
    /// Existing issuer-policy resolution/active-reference validation failed.
    #[error(transparent)]
    IssuancePolicy(#[from] IssuancePolicyError),
    /// Existing did-sdk validation or hashing failed.
    #[error(transparent)]
    DidSdk(#[from] DidSdkError),
}

fn invalid(field: &'static str, reason: impl Into<String>) -> IssuancePlanError {
    IssuancePlanError::InvalidField {
        field,
        reason: reason.into(),
    }
}

fn serialization(error: impl ToString) -> IssuancePlanError {
    IssuancePlanError::Serialization(error.to_string())
}

fn unkeyed_plan_hash<T: Serialize>(value: &T) -> Result<String, IssuancePlanError> {
    let value = serde_json::to_value(value).map_err(serialization)?;
    let canonical = canonical_json(&value);
    Ok(format!(
        "blake2b:{}",
        hex::encode(blake2b256(canonical.as_bytes()))
    ))
}

fn deserialize_present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

fn deserialize_present_json<'de, D>(deserializer: D) -> Result<Option<Value>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    if value.is_null() {
        return Err(serde::de::Error::custom(
            "optional field must be omitted rather than null",
        ));
    }
    Ok(Some(value))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanProviderIdentityClaims {
    person_id: PersonId,
    person_authority: String,
    host_id: String,
    assurance: PersonAssurance,
    #[serde(default, deserialize_with = "deserialize_present")]
    display_name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_present")]
    recovery_authority: Option<String>,
    #[serde(default, deserialize_with = "deserialize_present")]
    recovery_transition_digest: Option<String>,
}

impl From<PlanProviderIdentityClaims> for PersonIdentityCredentialClaims {
    fn from(claims: PlanProviderIdentityClaims) -> Self {
        Self {
            person_id: claims.person_id,
            person_authority: claims.person_authority,
            host_id: claims.host_id,
            assurance: claims.assurance,
            display_name: claims.display_name,
            recovery_authority: claims.recovery_authority,
            recovery_transition_digest: claims.recovery_transition_digest,
        }
    }
}

fn deserialize_provider_identity_plan_claims<'de, D>(
    deserializer: D,
) -> Result<PersonIdentityCredentialClaims, D::Error>
where
    D: Deserializer<'de>,
{
    PlanProviderIdentityClaims::deserialize(deserializer).map(Into::into)
}

fn validate_text(
    field: &'static str,
    value: &str,
    max_len: usize,
) -> Result<(), IssuancePlanError> {
    validate_text_claim(value, max_len).map_err(|reason| invalid(field, reason))
}

fn validate_did(field: &'static str, value: &str) -> Result<(), IssuancePlanError> {
    crate::validate_did_field(field, value).map_err(|error| invalid(field, error.to_string()))
}

fn validate_verification_method(field: &'static str, value: &str) -> Result<(), IssuancePlanError> {
    let Some((did, fragment)) = value.split_once('#') else {
        return Err(invalid(field, "must be a DID URL with a fragment"));
    };
    if fragment.is_empty() || value.chars().any(char::is_whitespace) {
        return Err(invalid(field, "must be a DID URL with a fragment"));
    }
    validate_did(field, did)
}

fn validate_issuer_controlled_method_and_key(
    issuer: &str,
    method_field: &'static str,
    verification_method: &str,
    key_field: &'static str,
    signing_key_did: &str,
) -> Result<(), IssuancePlanError> {
    validate_verification_method(method_field, verification_method)?;
    let method_did = verification_method
        .split_once('#')
        .map(|(did, _)| did)
        .ok_or_else(|| invalid(method_field, "must be a DID URL with a fragment"))?;
    if method_did != issuer {
        return Err(invalid(
            method_field,
            "verification method controller DID must equal the credential issuer",
        ));
    }
    let signing_key = decode_signing_key(key_field, signing_key_did)?;
    if method_did.starts_with("did:key:") {
        let method_key = decode_did_key_pubkey(method_did).map_err(|_| {
            invalid(
                method_field,
                "self-certifying verification method must be an Ed25519 did:key",
            )
        })?;
        if method_key != signing_key {
            return Err(invalid(
                key_field,
                "self-certifying did:key method must equal signing_key_did",
            ));
        }
    }
    Ok(())
}

fn decode_signing_key(field: &'static str, value: &str) -> Result<[u8; 32], IssuancePlanError> {
    decode_did_key_pubkey(value).map_err(|_| invalid(field, "must be an Ed25519 did:key"))
}

fn validate_anchor_id(anchor_id: &str) -> Result<(), IssuancePlanError> {
    validate_text("anchor_id", anchor_id, 512)?;
    if anchor_id.chars().any(char::is_whitespace) {
        return Err(invalid("anchor_id", "must not contain whitespace"));
    }
    Ok(())
}

/// Create-anchor fields that enter the chain-owner idempotency fingerprint.
///
/// The plan's `vc_anchor_payload_hash` is the request's `payload_hash` and the plan's
/// `anchor_idempotency_key` is the request's stable idempotency key. Those two fields are
/// intentionally not duplicated here. Optional fields are omitted rather than serialized as
/// null.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedVcAnchorFields {
    /// Exact IssuedVc anchor type (`{"kind":"IssuedVc"}`).
    pub anchor_type: AnchorType,
    /// Anchor validity in Unix seconds; `0` means permanent.
    pub valid_until: u64,
    /// Optional typed anchor subject.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub subject: Option<AnchorSubject>,
    /// Optional public anchor payload.
    #[serde(
        default,
        deserialize_with = "deserialize_present_json",
        skip_serializing_if = "Option::is_none"
    )]
    pub public_payload: Option<Value>,
    /// Optional ServiceID for a scoped anchor.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub service_id: Option<String>,
    /// Optional exact host-grounded Anchor profile ID.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub profile: Option<String>,
    /// Optional Host that executed the issuer's Anchor claim.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub issuer_host: Option<HostRef>,
    /// Optional issuer Host execution proof.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub issuer_host_proof: Option<HostExecutionProof>,
    /// Optional subject HostID for Address-associated Anchor profiles.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub subject_host: Option<String>,
}

impl IssuedVcAnchorFields {
    /// Builds fields for a plain IssuedVc anchor with all optional fingerprint members absent.
    #[must_use]
    pub fn issued_vc(valid_until: u64) -> Self {
        Self {
            anchor_type: AnchorType::IssuedVc,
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

    /// Validates the closed anchor-create fingerprint fields.
    pub fn validate(&self) -> Result<(), IssuancePlanError> {
        if self.anchor_type != AnchorType::IssuedVc {
            return Err(invalid(
                "anchor.anchor_type",
                "must be exactly {\"kind\":\"IssuedVc\"}",
            ));
        }
        if let Some(public_payload) = &self.public_payload
            && public_payload.is_null()
        {
            return Err(invalid(
                "anchor.public_payload",
                "must be omitted rather than null",
            ));
        }
        if let Some(service_id) = &self.service_id {
            validate_did("anchor.service_id", service_id)?;
        }
        if let Some(profile) = &self.profile {
            validate_text("anchor.profile", profile, 512)?;
        }
        if let Some(issuer_host) = &self.issuer_host {
            issuer_host
                .validate()
                .map_err(|error| invalid("anchor.issuer_host", error.to_string()))?;
        }
        if let Some(issuer_host_proof) = &self.issuer_host_proof {
            issuer_host_proof
                .validate_shape()
                .map_err(|error| invalid("anchor.issuer_host_proof", error.to_string()))?;
        }
        if let (Some(issuer_host), Some(issuer_host_proof)) =
            (&self.issuer_host, &self.issuer_host_proof)
            && issuer_host_proof.host_ref() != *issuer_host
        {
            return Err(invalid(
                "anchor.issuer_host_proof",
                "must bind the exact issuer_host",
            ));
        }
        if let Some(subject_host) = &self.subject_host {
            validate_did("anchor.subject_host", subject_host)?;
        }
        Ok(())
    }
}

/// Exact chain-owner create-anchor request fields fixed by a plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedVcAnchorCreateRequest {
    /// Exact IssuedVc anchor type.
    pub anchor_type: AnchorType,
    /// Plan `vc_anchor_payload_hash`.
    pub payload_hash: String,
    /// Plan `anchor.valid_until`.
    pub valid_until: u64,
    /// Optional subject.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub subject: Option<AnchorSubject>,
    /// Optional public payload.
    #[serde(
        default,
        deserialize_with = "deserialize_present_json",
        skip_serializing_if = "Option::is_none"
    )]
    pub public_payload: Option<Value>,
    /// Optional ServiceID.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub service_id: Option<String>,
    /// Stable plan `anchor_idempotency_key`.
    pub idempotency_key: String,
    /// Optional Anchor profile.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub profile: Option<String>,
    /// Optional issuer Host.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub issuer_host: Option<HostRef>,
    /// Optional issuer Host execution proof.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub issuer_host_proof: Option<HostExecutionProof>,
    /// Optional subject HostID.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub subject_host: Option<String>,
}

fn create_anchor_request(
    anchor: &IssuedVcAnchorFields,
    payload_hash: &str,
    idempotency_key: &str,
) -> IssuedVcAnchorCreateRequest {
    IssuedVcAnchorCreateRequest {
        anchor_type: anchor.anchor_type.clone(),
        payload_hash: payload_hash.to_string(),
        valid_until: anchor.valid_until,
        subject: anchor.subject.clone(),
        public_payload: anchor.public_payload.clone(),
        service_id: anchor.service_id.clone(),
        idempotency_key: idempotency_key.to_string(),
        profile: anchor.profile.clone(),
        issuer_host: anchor.issuer_host.clone(),
        issuer_host_proof: anchor.issuer_host_proof.clone(),
        subject_host: anchor.subject_host.clone(),
    }
}

fn reason_for_kind(kind: CredentialIssuanceKind) -> IssuanceReason {
    match kind {
        CredentialIssuanceKind::Enrollment | CredentialIssuanceKind::RecoveryInitial => {
            IssuanceReason::Fresh
        }
        CredentialIssuanceKind::MigrationReissue | CredentialIssuanceKind::ProviderReissue => {
            IssuanceReason::Renewal
        }
    }
}

fn expected_provider_authorization_digest(
    issuance_identity: &CredentialIssuanceIdInput,
    person_id: &str,
    reason: IssuanceReason,
) -> Result<Option<String>, IssuancePlanError> {
    match reason {
        IssuanceReason::Fresh => Ok(None),
        IssuanceReason::Ordinary => Err(invalid(
            "issuance_reason",
            "new Provider credential plans use fresh or renewal, never ordinary",
        )),
        IssuanceReason::Renewal => {
            let reason = match issuance_identity.issuance_kind {
                CredentialIssuanceKind::MigrationReissue => {
                    ProviderCredentialReissueReason::Migration
                }
                CredentialIssuanceKind::ProviderReissue => {
                    ProviderCredentialReissueReason::ProviderCurrentness
                }
                CredentialIssuanceKind::Enrollment | CredentialIssuanceKind::RecoveryInitial => {
                    return Err(invalid(
                        "issuance_kind",
                        "fresh issuance kinds cannot carry renewal receipt evidence",
                    ));
                }
            };
            let previous_credential_vc_hash = issuance_identity
                .previous_credential_vc_hash
                .clone()
                .ok_or_else(|| {
                    invalid(
                        "issuance_identity.previous_credential_vc_hash",
                        "renewal requires the predecessor hash",
                    )
                })?;
            let digest = provider_credential_reissue_authorization_digest(
                &ProviderCredentialReissueAuthorizationInput {
                    provider_id: issuance_identity.provider_id.clone(),
                    person_id: person_id.to_string(),
                    pcs_identity_digest: issuance_identity.pcs_identity_digest.clone(),
                    previous_credential_vc_hash,
                    reason,
                },
            )?;
            Ok(Some(digest))
        }
    }
}

struct ProviderPlanCore {
    issuance_identity: CredentialIssuanceIdInput,
    credential_issuance_id: String,
    planned_vc_id: String,
    issuance_reason: IssuanceReason,
    authorization_digest: Option<String>,
    anchor_idempotency_key: String,
}

fn provider_plan_core(
    input: &ProviderIdentityIssuancePlanInput,
) -> Result<ProviderPlanCore, IssuancePlanError> {
    if let Some(predecessor) = &input.predecessor {
        predecessor.validate()?;
    }
    let pcs_digest = pcs_identity_digest(&input.pcs_identity)?;
    let previous_credential_vc_hash = input
        .predecessor
        .as_ref()
        .map(|predecessor| format!("blake2b:{}", predecessor.vc_hash));
    let issuance_identity = CredentialIssuanceIdInput {
        provider_id: input.provider_id.clone(),
        issuance_kind: input.issuance_kind,
        reservation_id: input.reservation_id.clone(),
        reserved_hia_id: input.reserved_hia_id.clone(),
        pcs_identity_digest: pcs_digest,
        previous_credential_vc_hash,
        credential_profile: PERSON_IDENTITY_CREDENTIAL_PROFILE.to_string(),
    };
    let credential_issuance_id = credential_issuance_id(&issuance_identity)?;
    let planned_vc_id = provider_credential_vc_id(&credential_issuance_id)?;
    let issuance_reason = reason_for_kind(input.issuance_kind);
    let authorization_digest = expected_provider_authorization_digest(
        &issuance_identity,
        input.claims.person_id.as_str(),
        issuance_reason,
    )?;
    let anchor_idempotency_key =
        provider_credential_anchor_idempotency_key(&credential_issuance_id)?;
    Ok(ProviderPlanCore {
        issuance_identity,
        credential_issuance_id,
        planned_vc_id,
        issuance_reason,
        authorization_digest,
        anchor_idempotency_key,
    })
}

fn build_provider_issuance_request(
    issuer: &str,
    claims: Value,
    requested_valid_until: Option<u64>,
    credential_status: Option<&Value>,
    issuance_reason: IssuanceReason,
    predecessor: Option<&PredecessorCredentialRef>,
    authorization_digest: Option<&str>,
) -> Result<IssuanceRequest, IssuancePlanError> {
    let origin = match issuance_reason {
        IssuanceReason::Fresh => IssuanceOrigin::Fresh,
        IssuanceReason::Renewal => {
            let predecessor = predecessor
                .ok_or_else(|| invalid("predecessor", "is required for Provider renewal"))?;
            let authorization_digest = authorization_digest.ok_or_else(|| {
                invalid("authorization_digest", "is required for Provider renewal")
            })?;
            IssuanceOrigin::reissue(ReissueAuthorization {
                reason: IssuanceReason::Renewal,
                predecessor: predecessor.clone(),
                authorization_digest: authorization_digest.to_string(),
            })?
        }
        IssuanceReason::Ordinary => {
            return Err(invalid(
                "issuance_reason",
                "Provider plans never use ordinary issuance",
            ));
        }
    };
    let request = IssuanceRequest {
        issuer: issuer.to_string(),
        profile: PERSON_IDENTITY_CREDENTIAL_PROFILE.to_string(),
        credential_type: PERSON_IDENTITY_CREDENTIAL_TYPE.to_string(),
        claims,
        requested_valid_until,
        origin,
        anchor_mode: IssuanceAnchorMode::NewAnchor,
        disclosable: Vec::new(),
        credential_status: credential_status.map(crate::vc::canonicalize_json_object_keys),
    };
    request.validate()?;
    Ok(request)
}

fn verify_provider_finalization_authorization(
    plan: &ProviderIdentityIssuancePlan,
    authorized: &AuthorizedIssuance,
) -> Result<(), IssuancePlanError> {
    let mut expected = plan.issuance_request()?;
    let authorized_request = authorized.request();
    expected.requested_valid_until = authorized_request.requested_valid_until;
    if &expected != authorized_request {
        return Err(invalid(
            "authorized_issuance",
            "request is not the exact policy-authorized Provider issuance for this plan",
        ));
    }
    if authorized.policy_ref().policy_id != plan.policy_id
        || authorized.policy_ref().version != plan.policy_version
    {
        return Err(invalid(
            "authorized_issuance",
            "policy id/version differs from the plan's authorized policy",
        ));
    }
    let plan_expiration = requested_valid_until_from_rfc3339(&plan.planned_expiration_date)?;
    let effective = effective_valid_until(
        authorized_request.requested_valid_until,
        authorized.max_valid_until(),
    )
    .ok_or_else(|| {
        invalid(
            "authorized_issuance",
            "could not resolve the policy-capped expiration",
        )
    })?;
    if effective != plan_expiration {
        return Err(invalid(
            "authorized_issuance",
            "policy-capped expiration does not equal the planned expiration",
        ));
    }
    Ok(())
}

/// Inputs for a Provider identity credential pre-anchor plan (`03` §4.1/§4.2).
///
/// The plan constructor derives the deterministic PCS/issuance IDs, planned VC ID, dates,
/// issuance reason, receipt authorization digest, anchor idempotency key and anchor payload hash.
/// The resolved policy id/version and validity cap come only from the real
/// [`AuthorizedIssuance`] required by [`ProviderIdentityIssuancePlan::prepare`]; there is no
/// caller-supplied policy id/version input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderIdentityIssuancePlanInput {
    /// Provider id used in the issuance identity and renewal authorization.
    pub provider_id: String,
    /// Provider credential issuance kind.
    pub issuance_kind: CredentialIssuanceKind,
    /// Enrollment reservation id (enrollment only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub reservation_id: Option<String>,
    /// Reserved HIA id (enrollment only).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub reserved_hia_id: Option<String>,
    /// Stable current PCS identity projection; mutable PCS state digest is deliberately absent.
    pub pcs_identity: ProviderPcsIdentity,
    /// Provider service DID embedded as the VC issuer and owner of the signing key.
    pub issuer: String,
    /// Exact PersonIdentityCredential claims (including required recovery authority). Optional
    /// claim members must be omitted when absent; explicit JSON null is rejected.
    #[serde(deserialize_with = "deserialize_provider_identity_plan_claims")]
    pub claims: PersonIdentityCredentialClaims,
    /// Fixed proof creation/planned issuance time in Unix seconds.
    pub proof_created: u64,
    /// Fixed RFC3339 credential expiration.
    pub expiration_date: String,
    /// Fixed optional standard W3C credentialStatus.
    #[serde(
        default,
        deserialize_with = "deserialize_present_json",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential_status: Option<Value>,
    /// Exact predecessor credential for migration/provider-currentness renewal.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub predecessor: Option<PredecessorCredentialRef>,
    /// Exact create-anchor fingerprint fields, except the computed payload hash and idempotency key.
    pub anchor: IssuedVcAnchorFields,
}

impl ProviderIdentityIssuancePlanInput {
    /// Builds the exact issuance-v2 request that must be authorized by a
    /// [`crate::issuance_v2::ProfileReissueDispatcher`] before [`ProviderIdentityIssuancePlan::prepare`].
    ///
    /// Fresh kinds produce `IssuanceOrigin::Fresh`; migration/provider reissues produce a
    /// `Renewal` reissue with the exact predecessor and authorization digest. The returned
    /// request requires a new top-level anchor and no selective disclosure.
    pub fn issuance_request(&self) -> Result<IssuanceRequest, IssuancePlanError> {
        self.claims.validate()?;
        validate_optional_credential_status(&self.credential_status)?;
        let core = provider_plan_core(self)?;
        let requested_valid_until =
            Some(requested_valid_until_from_rfc3339(&self.expiration_date)?);
        build_provider_issuance_request(
            &self.issuer,
            provider_credential_subject(&self.claims),
            requested_valid_until,
            self.credential_status.as_ref(),
            core.issuance_reason,
            self.predecessor.as_ref(),
            core.authorization_digest.as_deref(),
        )
    }
}

/// Immutable pre-anchor plan for one Provider `PersonIdentityCredential`.
///
/// The plan fixes every final VC field except top-level `anchor_id`, `proof.verificationMethod`
/// and `proof.signature`; the proof method/key may be refreshed to the then-current active
/// `provider_issuer` lifetime before the final signed VC is committed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderIdentityIssuancePlan {
    /// Exact profile: `credential.person-identity/v1`.
    pub credential_profile: String,
    /// Deterministic `credential_issuance_id` (`blake2b:<64 hex>`).
    pub credential_issuance_id: String,
    /// Exact validated issuance-id input used to derive the ID.
    pub issuance_identity: CredentialIssuanceIdInput,
    /// Stable PCS identity (includes hia_id; deliberately excludes mutable state digest).
    pub pcs_identity: ProviderPcsIdentity,
    /// Provider service DID embedded as the VC issuer.
    pub issuer: String,
    /// Exact typed claims. Optional claim members must be omitted when absent; explicit JSON null
    /// is rejected by the plan-facing deserializer.
    #[serde(deserialize_with = "deserialize_provider_identity_plan_claims")]
    pub claims: PersonIdentityCredentialClaims,
    /// Stable planned VC id.
    pub planned_vc_id: String,
    /// Fixed RFC3339 issuanceDate.
    pub planned_issuance_date: String,
    /// Fixed RFC3339 expirationDate.
    pub planned_expiration_date: String,
    /// Fixed optional standard W3C credentialStatus.
    #[serde(
        default,
        deserialize_with = "deserialize_present_json",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential_status: Option<Value>,
    /// Fixed proof type (`Ed25519Signature2020`).
    pub proof_type: String,
    /// Fixed proof.created (equal to planned issuance time).
    pub proof_created: u64,
    /// Exact versioned issuance policy id.
    pub policy_id: String,
    /// Exact positive issuance policy version.
    pub policy_version: u64,
    /// Fresh for enrollment/recovery_initial; renewal for migration/provider reissue.
    pub issuance_reason: IssuanceReason,
    /// Exact predecessor credential for renewal; absent for fresh.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub predecessor: Option<PredecessorCredentialRef>,
    /// Exact renewal authorization digest; absent for fresh.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub authorization_digest: Option<String>,
    /// Exact create-anchor fingerprint fields.
    pub anchor: IssuedVcAnchorFields,
    /// Stable anchor idempotency key.
    pub anchor_idempotency_key: String,
    /// Proof-independent payload hash covered by the anchor (`blake2b:<64 hex>`).
    pub vc_anchor_payload_hash: String,
    /// Unkeyed internal checksum of every other plan field, including non-VC metadata that the
    /// anchor payload hash cannot cover (proof identity, policy, predecessor and anchor request).
    /// This is a non-security corruption check, not an authentication control.
    pub plan_checksum: String,
}

impl ProviderIdentityIssuancePlan {
    /// Validates inputs and an actual issuance-v2 policy authorization, then creates the
    /// immutable Provider credential pre-anchor plan.
    ///
    /// `authorized` MUST come from the installed
    /// [`crate::issuance_v2::ProfileReissueDispatcher`] over `policy_registry`; the plan borrows
    /// it only to validate the exact request, resolved policy id/version and validity cap, and
    /// requires that policy reference to still be active and registered. Fresh kinds require a
    /// Fresh authorization and migration/provider reissues require a Renewal authorization
    /// carrying the exact predecessor/authorization digest. The effective expiration is
    /// `min(requested expiration, authorized.max_valid_until)` exactly as existing issuance-v2.
    /// No wall-clock value or RNG is consulted here.
    pub fn prepare(
        input: ProviderIdentityIssuancePlanInput,
        authorized: &AuthorizedIssuance,
        policy_registry: &IssuancePolicyRegistry,
    ) -> Result<Self, IssuancePlanError> {
        let expected_request = input.issuance_request()?;
        if authorized.request() != &expected_request {
            return Err(invalid(
                "authorized_issuance",
                "request is not the exact policy-authorized Provider issuance request",
            ));
        }
        let requested_valid_until = expected_request.requested_valid_until.ok_or_else(|| {
            invalid(
                "expiration_date",
                "Provider issuance requires a requested expiration",
            )
        })?;
        let effective_expiration =
            effective_valid_until(Some(requested_valid_until), authorized.max_valid_until())
                .ok_or_else(|| {
                    invalid(
                        "expiration_date",
                        "could not resolve the policy-capped expiration",
                    )
                })?;
        let core = provider_plan_core(&input)?;
        let policy_ref = authorized.policy_ref();
        policy_registry.verify_active_ref(PERSON_IDENTITY_CREDENTIAL_PROFILE, policy_ref)?;
        let mut plan = Self {
            credential_profile: PERSON_IDENTITY_CREDENTIAL_PROFILE.to_string(),
            credential_issuance_id: core.credential_issuance_id,
            issuance_identity: core.issuance_identity,
            pcs_identity: input.pcs_identity,
            issuer: input.issuer,
            claims: input.claims,
            planned_vc_id: core.planned_vc_id,
            planned_issuance_date: crate::vc::rfc3339_utc(input.proof_created),
            planned_expiration_date: crate::vc::rfc3339_utc(effective_expiration),
            credential_status: input.credential_status,
            proof_type: ISSUED_VC_PROOF_TYPE.to_string(),
            proof_created: input.proof_created,
            policy_id: policy_ref.policy_id.clone(),
            policy_version: policy_ref.version,
            issuance_reason: core.issuance_reason,
            predecessor: input.predecessor,
            authorization_digest: core.authorization_digest,
            anchor: input.anchor,
            anchor_idempotency_key: core.anchor_idempotency_key,
            vc_anchor_payload_hash: String::new(),
            plan_checksum: String::new(),
        };
        let planned = plan.build_planned_credential()?;
        plan.vc_anchor_payload_hash = anchor_payload_hash(&planned)?;
        plan.plan_checksum = plan.compute_plan_checksum()?;
        plan.validate()?;
        Ok(plan)
    }

    /// Decodes and validates a persisted closed plan JSON object.
    pub fn from_plan_json(plan_json: &str) -> Result<Self, IssuancePlanError> {
        let plan: Self = serde_json::from_str(plan_json).map_err(|error| {
            invalid(
                "plan_json",
                format!("does not match the closed plan: {error}"),
            )
        })?;
        plan.validate()?;
        Ok(plan)
    }

    /// Returns the canonical, key-sorted plan JSON suitable for durable storage.
    pub fn canonical_plan_json(&self) -> Result<String, IssuancePlanError> {
        self.validate()?;
        let value = serde_json::to_value(self).map_err(serialization)?;
        Ok(canonical_json(&value))
    }

    /// Returns an unkeyed BLAKE2b hash of the complete canonical plan JSON for optional storage
    /// checks. This is not a signature or security control.
    pub fn canonical_plan_digest(&self) -> Result<String, IssuancePlanError> {
        self.validate()?;
        unkeyed_plan_hash(self)
    }

    fn compute_plan_checksum(&self) -> Result<String, IssuancePlanError> {
        let mut without_checksum = self.clone();
        without_checksum.plan_checksum.clear();
        unkeyed_plan_hash(&without_checksum)
    }

    /// Resolved issuer-policy reference recorded by the authorizing token.
    #[must_use]
    pub fn policy_ref(&self) -> IssuancePolicyRef {
        IssuancePolicyRef::new(self.policy_id.clone(), self.policy_version)
    }

    /// Builds the exact issuance-v2 request corresponding to this plan's final VC content.
    ///
    /// Provider-ops can pass this request to the same installed policy dispatcher to obtain a
    /// fresh [`AuthorizedIssuance`] for finalization after a restart. A Renewal plan still needs
    /// the profile's [`crate::issuance_v2::ReissueValidator`] and its evidence during that
    /// authorization call.
    pub fn issuance_request(&self) -> Result<IssuanceRequest, IssuancePlanError> {
        self.validate()?;
        let planned = self.build_planned_credential()?;
        let requested_valid_until =
            requested_valid_until_from_rfc3339(&self.planned_expiration_date)?;
        build_provider_issuance_request(
            &self.issuer,
            planned.credential_subject,
            Some(requested_valid_until),
            self.credential_status.as_ref(),
            self.issuance_reason,
            self.predecessor.as_ref(),
            self.authorization_digest.as_deref(),
        )
    }

    /// Returns the proof-independent planned VC with `proof` and `anchor_id` absent.
    ///
    /// This is an anchor payload preview, not a final credential: there is deliberately no
    /// method to sign it without an anchor.
    pub fn planned_credential(&self) -> Result<VerifiableCredential, IssuancePlanError> {
        self.validate()?;
        self.build_planned_credential()
    }

    /// Returns the exact cut-down credential used to compute `vc_anchor_payload_hash`.
    fn build_planned_credential(&self) -> Result<VerifiableCredential, IssuancePlanError> {
        let subject = provider_credential_subject(&self.claims);
        Ok(VerifiableCredential {
            context: vec![ISSUED_VC_CONTEXT.to_string()],
            id: self.planned_vc_id.clone(),
            types: PROVIDER_IDENTITY_TYPES
                .iter()
                .map(|type_| (*type_).to_string())
                .collect(),
            issuer: self.issuer.clone(),
            issuance_date: self.planned_issuance_date.clone(),
            expiration_date: Some(self.planned_expiration_date.clone()),
            credential_subject: subject,
            credential_status: self
                .credential_status
                .as_ref()
                .map(crate::vc::canonicalize_json_object_keys),
            proof: None,
            anchor_id: None,
            host_proof: None,
        })
    }

    /// Returns the exact create-anchor request fingerprint, including the computed payload hash
    /// and stable idempotency key.
    pub fn anchor_create_request(&self) -> Result<IssuedVcAnchorCreateRequest, IssuancePlanError> {
        self.validate()?;
        Ok(create_anchor_request(
            &self.anchor,
            &self.vc_anchor_payload_hash,
            &self.anchor_idempotency_key,
        ))
    }

    /// Validates every plan field, recomputing the deterministic IDs and anchor payload hash.
    pub fn validate(&self) -> Result<(), IssuancePlanError> {
        if self.credential_profile != PERSON_IDENTITY_CREDENTIAL_PROFILE {
            return Err(invalid(
                "credential_profile",
                "must be exactly credential.person-identity/v1",
            ));
        }
        validate_did("issuer", &self.issuer)?;
        self.claims.validate()?;
        self.pcs_identity.validate()?;
        if self.claims.person_id.as_str() != self.pcs_identity.person_id {
            return Err(invalid(
                "claims.person_id",
                "must equal pcs_identity.person_id",
            ));
        }
        if self.claims.person_authority != self.pcs_identity.person_authority {
            return Err(invalid(
                "claims.person_authority",
                "must equal pcs_identity.person_authority",
            ));
        }
        if self.claims.host_id != self.pcs_identity.host_id {
            return Err(invalid("claims.host_id", "must equal pcs_identity.host_id"));
        }
        let recovery_authority = self.claims.recovery_authority.as_deref().ok_or_else(|| {
            invalid(
                "claims.recovery_authority",
                "is required for the Provider Profile flow",
            )
        })?;
        if recovery_authority != self.pcs_identity.recovery_authority {
            return Err(invalid(
                "claims.recovery_authority",
                "must equal pcs_identity.recovery_authority",
            ));
        }
        if self.claims.recovery_transition_digest.is_some() {
            return Err(invalid(
                "claims.recovery_transition_digest",
                "must be absent for new v2 Profile credentials",
            ));
        }
        if self.issuer == self.claims.person_authority || self.issuer == self.claims.host_id {
            return Err(invalid(
                "issuer",
                "must be a Provider and must differ from person_authority and host_id",
            ));
        }
        self.issuance_identity.validate()?;
        if self.issuance_identity.credential_profile != self.credential_profile {
            return Err(invalid(
                "issuance_identity.credential_profile",
                "must equal credential_profile",
            ));
        }
        let pcs_digest = pcs_identity_digest(&self.pcs_identity)?;
        if self.issuance_identity.pcs_identity_digest != pcs_digest {
            return Err(invalid(
                "issuance_identity.pcs_identity_digest",
                "must equal the digest of pcs_identity",
            ));
        }
        let expected_issuance_id = credential_issuance_id(&self.issuance_identity)?;
        if self.credential_issuance_id != expected_issuance_id {
            return Err(invalid(
                "credential_issuance_id",
                "must equal the deterministic issuance identity",
            ));
        }
        let expected_vc_id = provider_credential_vc_id(&self.credential_issuance_id)?;
        if self.planned_vc_id != expected_vc_id {
            return Err(invalid(
                "planned_vc_id",
                "must equal urn:aimail:provider-credential:<credential_issuance_id hex>",
            ));
        }
        let expected_reason = reason_for_kind(self.issuance_identity.issuance_kind);
        if self.issuance_reason != expected_reason {
            return Err(invalid("issuance_reason", "must match the issuance kind"));
        }
        if self.issuance_identity.issuance_kind == CredentialIssuanceKind::Enrollment
            && self.issuance_identity.reserved_hia_id.as_deref()
                != Some(self.pcs_identity.hia_id.as_str())
        {
            return Err(invalid(
                "issuance_identity.reserved_hia_id",
                "must equal pcs_identity.hia_id for enrollment",
            ));
        }
        let expected_authorization_digest = expected_provider_authorization_digest(
            &self.issuance_identity,
            self.claims.person_id.as_str(),
            self.issuance_reason,
        )?;
        if self.authorization_digest != expected_authorization_digest {
            return Err(invalid(
                "authorization_digest",
                "must equal the deterministic renewal authorization digest",
            ));
        }
        match self.issuance_reason {
            IssuanceReason::Fresh => {
                if self.predecessor.is_some()
                    || self.authorization_digest.is_some()
                    || self.issuance_identity.previous_credential_vc_hash.is_some()
                {
                    return Err(invalid(
                        "issuance_reason",
                        "fresh issuance must have no predecessor or authorization",
                    ));
                }
            }
            IssuanceReason::Renewal => {
                let predecessor = self
                    .predecessor
                    .as_ref()
                    .ok_or_else(|| invalid("predecessor", "is required for renewal"))?;
                predecessor.validate()?;
                if predecessor.issuer != self.issuer {
                    return Err(invalid(
                        "predecessor.issuer",
                        "must equal the issuing Provider",
                    ));
                }
                let expected_previous_hash = format!("blake2b:{}", predecessor.vc_hash);
                if self
                    .issuance_identity
                    .previous_credential_vc_hash
                    .as_deref()
                    != Some(expected_previous_hash.as_str())
                {
                    return Err(invalid(
                        "issuance_identity.previous_credential_vc_hash",
                        "must equal the prefixed predecessor.vc_hash",
                    ));
                }
                if self.authorization_digest.is_none() {
                    return Err(invalid("authorization_digest", "is required for renewal"));
                }
            }
            IssuanceReason::Ordinary => {
                return Err(invalid(
                    "issuance_reason",
                    "ordinary issuance is not valid for new Provider credential plans",
                ));
            }
        }
        validate_text("policy_id", &self.policy_id, 512)?;
        if self.policy_version == 0 {
            return Err(invalid("policy_version", "must be positive"));
        }
        if self.proof_type != ISSUED_VC_PROOF_TYPE {
            return Err(invalid(
                "proof_type",
                "must be exactly Ed25519Signature2020",
            ));
        }
        if self.proof_created == 0 {
            return Err(invalid("proof_created", "must be non-zero"));
        }
        if self.planned_issuance_date != crate::vc::rfc3339_utc(self.proof_created) {
            return Err(invalid(
                "planned_issuance_date",
                "must equal RFC3339(proof_created)",
            ));
        }
        let expiration_seconds = requested_valid_until_from_rfc3339(&self.planned_expiration_date)?;
        if expiration_seconds <= self.proof_created {
            return Err(invalid(
                "planned_expiration_date",
                "must be later than planned issuance",
            ));
        }
        if expiration_seconds
            > self
                .proof_created
                .saturating_add(PROVIDER_CREDENTIAL_MAX_VALIDITY_SECS)
        {
            return Err(invalid(
                "planned_expiration_date",
                "must be at most planned issuance + 10 years",
            ));
        }
        validate_optional_credential_status(&self.credential_status)?;
        self.anchor.validate()?;
        let expected_anchor_key =
            provider_credential_anchor_idempotency_key(&self.credential_issuance_id)?;
        if self.anchor_idempotency_key != expected_anchor_key {
            return Err(invalid(
                "anchor_idempotency_key",
                "must be the stable key derived from credential_issuance_id",
            ));
        }
        let planned = self.build_planned_credential()?;
        let computed_payload_hash = anchor_payload_hash(&planned)?;
        if computed_payload_hash != self.vc_anchor_payload_hash {
            return Err(IssuancePlanError::HashMismatch(
                "vc_anchor_payload_hash does not match the planned VC".into(),
            ));
        }
        let expected_checksum = self.compute_plan_checksum()?;
        if self.plan_checksum != expected_checksum {
            return Err(IssuancePlanError::HashMismatch(
                "plan_checksum does not match the complete plan".into(),
            ));
        }
        Ok(())
    }

    /// Finalizes the Provider credential from the fixed plan, recovered non-null anchor id, a
    /// real policy-authorized issuance and the caller-supplied active `provider_issuer` signer.
    ///
    /// The signer's declared verification method and Ed25519 key are recorded in the returned
    /// result; they are not fixed by the plan, so a caller may retry finalization with a
    /// refreshed active Provider key before committing `signed`. No time or randomness is
    /// generated here; the signature is deterministic Ed25519 over the fixed `IssuedVc-v1`
    /// signing input. `authorized` is consumed and MUST be an actual
    /// [`AuthorizedIssuance`] for this plan's exact request from the installed
    /// `ProfileReissueDispatcher`; it is checked for the fixed policy id/version, origin,
    /// claims/predecessor/authorization digest and policy validity cap before signing. It can be
    /// the same borrowed token used by `prepare`, a token re-authorized from
    /// [`ProviderIdentityIssuancePlan::issuance_request`], or a policy-capped token whose
    /// effective expiration equals the plan. `policy_registry` must be the same installed
    /// registry used to authorize the token; the plan's policy id/version is required to still
    /// be active and registered before signing. The caller must commit only one finalized
    /// result; after `signed` is durable, no re-signing or proof-key change is permitted through
    /// this helper.
    pub async fn finalize(
        &self,
        anchor_id: &str,
        signer: &dyn IssuanceProofSigner,
        authorized: AuthorizedIssuance,
        policy_registry: &IssuancePolicyRegistry,
    ) -> Result<FinalizedIssuance, IssuancePlanError> {
        self.validate()?;
        policy_registry.verify_active_ref(&self.credential_profile, &self.policy_ref())?;
        verify_provider_finalization_authorization(self, &authorized)?;
        validate_anchor_id(anchor_id)?;
        let planned = self.build_planned_credential()?;
        let verification_method = signer.verification_method();
        let signing_key_did = signer.signing_key_did().to_string();
        validate_issuer_controlled_method_and_key(
            &self.issuer,
            "signer.verification_method",
            &verification_method,
            "signer.signing_key_did",
            &signing_key_did,
        )?;
        let finalized = finalize_with_signer(
            planned,
            &self.vc_anchor_payload_hash,
            self.proof_created,
            verification_method,
            signing_key_did,
            anchor_id,
            signer,
        )
        .await?;
        self.parse_finalized(&finalized)?;
        Ok(finalized)
    }

    /// Validates a finalized VC against this plan and returns the typed credential wrapper.
    pub fn parse_finalized(
        &self,
        finalized: &FinalizedIssuance,
    ) -> Result<PersonIdentityCredential, IssuancePlanError> {
        self.validate()?;
        let planned = self.build_planned_credential()?;
        validate_finalized_envelope(
            &planned,
            finalized,
            &self.vc_anchor_payload_hash,
            &self.proof_type,
            self.proof_created,
            None,
            None,
        )?;
        Ok(PersonIdentityCredential::try_from_credential(
            finalized.credential.clone(),
        )?)
    }

    /// Builds the exact existing nine-field Provider [`IssuanceReceipt`] from the fixed plan and
    /// final signed VC. Fresh receipts serialize `predecessor` and `authorization_digest` as
    /// JSON null; both fields remain present.
    pub fn build_issuance_receipt(
        &self,
        finalized: &FinalizedIssuance,
    ) -> Result<IssuanceReceipt, IssuancePlanError> {
        let credential = self.parse_finalized(finalized)?;
        let credential = credential.credential();
        let credential_type = credential
            .types
            .last()
            .cloned()
            .ok_or_else(|| invalid("credential.type", "issued credential has no type"))?;
        let effective_valid_until = credential
            .expiration_date
            .as_deref()
            .map(requested_valid_until_from_rfc3339)
            .transpose()?
            .ok_or_else(|| invalid("credential.expirationDate", "is required for issuance"))?;
        Ok(IssuanceReceipt {
            profile: self.credential_profile.clone(),
            policy_id: self.policy_id.clone(),
            policy_version: self.policy_version,
            issuance_reason: self.issuance_reason,
            predecessor: self.predecessor.clone(),
            authorization_digest: self.authorization_digest.clone(),
            new_credential: IssuedCredentialRef {
                vc_hash: finalized.vc_hash.clone(),
                issuer: credential.issuer.clone(),
                credential_type,
            },
            new_anchor: Some(IssuanceAnchorRef {
                anchor_id: finalized.anchor_id.clone(),
                payload_hash: Some(self.vc_anchor_payload_hash.clone()),
            }),
            effective_valid_until: Some(effective_valid_until),
        })
    }
}

fn provider_credential_subject(claims: &PersonIdentityCredentialClaims) -> Value {
    let mut subject = Map::new();
    subject.insert(
        "profile".to_string(),
        Value::String(PERSON_IDENTITY_CREDENTIAL_PROFILE.to_string()),
    );
    subject.insert(
        "person_id".to_string(),
        Value::String(claims.person_id.as_str().to_string()),
    );
    subject.insert(
        "person_authority".to_string(),
        Value::String(claims.person_authority.clone()),
    );
    subject.insert("host_id".to_string(), Value::String(claims.host_id.clone()));
    subject.insert(
        "assurance".to_string(),
        Value::String(claims.assurance.as_str().to_string()),
    );
    if let Some(display_name) = &claims.display_name {
        subject.insert(
            "display_name".to_string(),
            Value::String(display_name.clone()),
        );
    }
    if let Some(recovery_authority) = &claims.recovery_authority {
        subject.insert(
            "recovery_authority".to_string(),
            Value::String(recovery_authority.clone()),
        );
    }
    if let Some(recovery_transition_digest) = &claims.recovery_transition_digest {
        subject.insert(
            "recovery_transition_digest".to_string(),
            Value::String(recovery_transition_digest.clone()),
        );
    }
    crate::vc::canonicalize_json_object_keys(&Value::Object(subject))
}

fn validate_optional_credential_status(
    credential_status: &Option<Value>,
) -> Result<(), IssuancePlanError> {
    if let Some(value) = credential_status
        && value.is_null()
    {
        return Err(invalid(
            "credential_status",
            "must be omitted rather than null",
        ));
    }
    Ok(())
}

/// Inputs for a PersonServiceRelationshipVC v2 pre-anchor plan (`03` §9.4/§10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRelationshipV2IssuancePlanInput {
    /// Exact relationship v2 claims derived only from the bound response/consent.
    pub claims: PersonServiceRelationshipV2Claims,
    /// Fixed active ServiceRole::Issuer verification method.
    pub proof_verification_method: String,
    /// Fixed active `service_issuer` Ed25519 did:key behind that method.
    pub proof_signing_key_did: String,
    /// Fixed optional standard W3C credentialStatus.
    #[serde(
        default,
        deserialize_with = "deserialize_present_json",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential_status: Option<Value>,
    /// Exact create-anchor fingerprint fields, except the computed payload hash and idempotency key.
    pub anchor: IssuedVcAnchorFields,
}

/// Immutable pre-anchor plan for one PersonServiceRelationshipVC v2.
///
/// The complete VC body is fixed, including `proof.verificationMethod` and the exact Ed25519
/// signing key as required by `03` §9.4. Only top-level `anchor_id` and `proof.signature` remain
/// for finalization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRelationshipV2IssuancePlan {
    /// Exact profile: `credential.person-service-relationship/v2`.
    pub credential_profile: String,
    /// Deterministic `relationship_issuance_id` (`blake2b:<64 hex>`).
    pub relationship_issuance_id: String,
    /// ServiceID, equal to `claims.service_id` and the VC issuer.
    pub issuer: String,
    /// Exact typed v2 claims including the complete signed Person consent.
    pub claims: PersonServiceRelationshipV2Claims,
    /// Stable planned VC id.
    pub planned_vc_id: String,
    /// Fixed RFC3339 issuanceDate equal to `confirmed_at`.
    pub planned_issuance_date: String,
    /// Fixed RFC3339 expirationDate equal to `valid_until`.
    pub planned_expiration_date: String,
    /// Fixed optional standard W3C credentialStatus.
    #[serde(
        default,
        deserialize_with = "deserialize_present_json",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential_status: Option<Value>,
    /// Fixed proof type (`Ed25519Signature2020`).
    pub proof_type: String,
    /// Fixed proof.created equal to `confirmed_at`.
    pub proof_created: u64,
    /// Fixed active ServiceRole::Issuer verification method.
    pub proof_verification_method: String,
    /// Fixed active `service_issuer` Ed25519 did:key.
    pub proof_signing_key_did: String,
    /// Exact create-anchor fingerprint fields.
    pub anchor: IssuedVcAnchorFields,
    /// Stable anchor idempotency key.
    pub anchor_idempotency_key: String,
    /// Proof-independent payload hash covered by the anchor (`blake2b:<64 hex>`).
    pub vc_anchor_payload_hash: String,
    /// Unkeyed internal checksum of every other plan field, including non-VC metadata that the
    /// anchor payload hash cannot cover (fixed proof identity and anchor request). This is a
    /// non-security corruption check, not an authentication control.
    pub plan_checksum: String,
}

impl ServiceRelationshipV2IssuancePlan {
    /// Validates inputs and creates the immutable relationship v2 pre-anchor plan.
    ///
    /// No wall-clock value or RNG is consulted. The claims/consent, their hashes, dates,
    /// issuance id, anchor key and payload hash are all fixed here.
    pub fn prepare(
        input: ServiceRelationshipV2IssuancePlanInput,
    ) -> Result<Self, IssuancePlanError> {
        let relationship_issuance_id = input.claims.relationship_issuance_id()?;
        let planned_vc_id = service_relationship_vc_id(&relationship_issuance_id)?;
        let planned_issuance_date = crate::vc::rfc3339_utc(input.claims.confirmed_at);
        let planned_expiration_date = crate::vc::rfc3339_utc(input.claims.valid_until);
        let issuer = input.claims.service_id.clone();
        let proof_created = input.claims.confirmed_at;
        let anchor_idempotency_key =
            service_relationship_anchor_idempotency_key(&relationship_issuance_id)?;
        let mut plan = Self {
            credential_profile: RELATIONSHIP_V2_PROFILE.to_string(),
            relationship_issuance_id,
            issuer,
            claims: input.claims,
            planned_vc_id,
            planned_issuance_date,
            planned_expiration_date,
            credential_status: input.credential_status,
            proof_type: ISSUED_VC_PROOF_TYPE.to_string(),
            proof_created,
            proof_verification_method: input.proof_verification_method,
            proof_signing_key_did: input.proof_signing_key_did,
            anchor: input.anchor,
            anchor_idempotency_key,
            vc_anchor_payload_hash: String::new(),
            plan_checksum: String::new(),
        };
        let planned = plan.build_planned_credential()?;
        plan.vc_anchor_payload_hash = anchor_payload_hash(&planned)?;
        plan.plan_checksum = plan.compute_plan_checksum()?;
        plan.validate()?;
        Ok(plan)
    }

    /// Decodes and validates a persisted closed plan JSON object.
    pub fn from_plan_json(plan_json: &str) -> Result<Self, IssuancePlanError> {
        let plan: Self = serde_json::from_str(plan_json).map_err(|error| {
            invalid(
                "plan_json",
                format!("does not match the closed plan: {error}"),
            )
        })?;
        plan.validate()?;
        Ok(plan)
    }

    /// Returns the canonical, key-sorted plan JSON suitable for durable storage.
    pub fn canonical_plan_json(&self) -> Result<String, IssuancePlanError> {
        self.validate()?;
        let value = serde_json::to_value(self).map_err(serialization)?;
        Ok(canonical_json(&value))
    }

    /// Returns an unkeyed BLAKE2b hash of the complete canonical plan JSON for optional storage
    /// checks. This is not a signature or security control.
    pub fn canonical_plan_digest(&self) -> Result<String, IssuancePlanError> {
        self.validate()?;
        unkeyed_plan_hash(self)
    }

    fn compute_plan_checksum(&self) -> Result<String, IssuancePlanError> {
        let mut without_checksum = self.clone();
        without_checksum.plan_checksum.clear();
        unkeyed_plan_hash(&without_checksum)
    }

    /// Returns the proof-independent planned VC with `proof` and `anchor_id` absent.
    ///
    /// This is an anchor payload preview, not a final credential: there is deliberately no
    /// method to sign it without an anchor.
    pub fn planned_credential(&self) -> Result<VerifiableCredential, IssuancePlanError> {
        self.validate()?;
        self.build_planned_credential()
    }

    /// Returns the exact cut-down credential used to compute `vc_anchor_payload_hash`.
    fn build_planned_credential(&self) -> Result<VerifiableCredential, IssuancePlanError> {
        let subject_value = serde_json::to_value(&self.claims).map_err(serialization)?;
        let subject = crate::vc::canonicalize_json_object_keys(&subject_value);
        Ok(VerifiableCredential {
            context: vec![ISSUED_VC_CONTEXT.to_string()],
            id: self.planned_vc_id.clone(),
            types: RELATIONSHIP_V2_TYPES
                .iter()
                .map(|type_| (*type_).to_string())
                .collect(),
            issuer: self.issuer.clone(),
            issuance_date: self.planned_issuance_date.clone(),
            expiration_date: Some(self.planned_expiration_date.clone()),
            credential_subject: subject,
            credential_status: self
                .credential_status
                .as_ref()
                .map(crate::vc::canonicalize_json_object_keys),
            proof: None,
            anchor_id: None,
            host_proof: None,
        })
    }

    /// Returns the exact create-anchor request fingerprint, including the computed payload hash
    /// and stable idempotency key.
    pub fn anchor_create_request(&self) -> Result<IssuedVcAnchorCreateRequest, IssuancePlanError> {
        self.validate()?;
        Ok(create_anchor_request(
            &self.anchor,
            &self.vc_anchor_payload_hash,
            &self.anchor_idempotency_key,
        ))
    }

    /// Validates every plan field, recomputing the deterministic relationship ID and anchor
    /// payload hash and enforcing the fixed proof method/key.
    pub fn validate(&self) -> Result<(), IssuancePlanError> {
        if self.credential_profile != RELATIONSHIP_V2_PROFILE {
            return Err(invalid(
                "credential_profile",
                "must be exactly credential.person-service-relationship/v2",
            ));
        }
        self.claims.validate()?;
        if self.claims.profile != self.credential_profile {
            return Err(invalid("claims.profile", "must equal credential_profile"));
        }
        if self.issuer != self.claims.service_id {
            return Err(invalid("issuer", "must equal claims.service_id"));
        }
        let expected_issuance_id = service_relationship_issuance_id(
            &service_relationship_issuance_id_input(&self.claims)?,
        )?;
        if self.relationship_issuance_id != expected_issuance_id {
            return Err(invalid(
                "relationship_issuance_id",
                "must equal the deterministic relationship issuance identity",
            ));
        }
        let expected_vc_id = service_relationship_vc_id(&self.relationship_issuance_id)?;
        if self.planned_vc_id != expected_vc_id {
            return Err(invalid(
                "planned_vc_id",
                "must equal urn:aimail:service-relationship:<relationship_issuance_id hex>",
            ));
        }
        let expected_issuance_date = crate::vc::rfc3339_utc(self.claims.confirmed_at);
        let expected_expiration_date = crate::vc::rfc3339_utc(self.claims.valid_until);
        if self.planned_issuance_date != expected_issuance_date {
            return Err(invalid(
                "planned_issuance_date",
                "must equal RFC3339(confirmed_at)",
            ));
        }
        if self.planned_expiration_date != expected_expiration_date {
            return Err(invalid(
                "planned_expiration_date",
                "must equal RFC3339(valid_until)",
            ));
        }
        if self.proof_type != ISSUED_VC_PROOF_TYPE {
            return Err(invalid(
                "proof_type",
                "must be exactly Ed25519Signature2020",
            ));
        }
        if self.proof_created != self.claims.confirmed_at {
            return Err(invalid("proof_created", "must equal confirmed_at"));
        }
        validate_issuer_controlled_method_and_key(
            &self.issuer,
            "proof_verification_method",
            &self.proof_verification_method,
            "proof_signing_key_did",
            &self.proof_signing_key_did,
        )?;
        validate_optional_credential_status(&self.credential_status)?;
        self.anchor.validate()?;
        let expected_anchor_key =
            service_relationship_anchor_idempotency_key(&self.relationship_issuance_id)?;
        if self.anchor_idempotency_key != expected_anchor_key {
            return Err(invalid(
                "anchor_idempotency_key",
                "must be the stable key derived from relationship_issuance_id",
            ));
        }
        let planned = self.build_planned_credential()?;
        let computed_payload_hash = anchor_payload_hash(&planned)?;
        if computed_payload_hash != self.vc_anchor_payload_hash {
            return Err(IssuancePlanError::HashMismatch(
                "vc_anchor_payload_hash does not match the planned VC".into(),
            ));
        }
        let expected_checksum = self.compute_plan_checksum()?;
        if self.plan_checksum != expected_checksum {
            return Err(IssuancePlanError::HashMismatch(
                "plan_checksum does not match the complete plan".into(),
            ));
        }
        Ok(())
    }

    /// Finalizes the relationship VC from the fixed plan, recovered non-null anchor id and the
    /// same still-current ServiceRole::Issuer signer (exact verification method and Ed25519 key)
    /// fixed by the plan.
    ///
    /// A different method or key fails closed; it cannot refresh the proof after binding. No
    /// time or randomness is generated here. The caller must commit only one finalized result
    /// and must never re-sign after `signed` is durable.
    pub async fn finalize(
        &self,
        anchor_id: &str,
        signer: &dyn IssuanceProofSigner,
    ) -> Result<FinalizedIssuance, IssuancePlanError> {
        self.validate()?;
        validate_anchor_id(anchor_id)?;
        let planned = self.build_planned_credential()?;
        let verification_method = signer.verification_method();
        let signing_key_did = signer.signing_key_did().to_string();
        if verification_method != self.proof_verification_method {
            return Err(invalid(
                "signer.verification_method",
                "must equal the plan's fixed Service issuer verification method",
            ));
        }
        if signing_key_did != self.proof_signing_key_did {
            return Err(invalid(
                "signer.signing_key_did",
                "must equal the plan's fixed Service issuer Ed25519 key",
            ));
        }
        let finalized = finalize_with_signer(
            planned,
            &self.vc_anchor_payload_hash,
            self.proof_created,
            verification_method,
            signing_key_did,
            anchor_id,
            signer,
        )
        .await?;
        self.parse_finalized(&finalized)?;
        Ok(finalized)
    }

    /// Validates a finalized VC against this plan (including the exact fixed proof method/key)
    /// and returns the typed v2 wrapper.
    pub fn parse_finalized(
        &self,
        finalized: &FinalizedIssuance,
    ) -> Result<PersonServiceRelationshipV2, IssuancePlanError> {
        self.validate()?;
        let planned = self.build_planned_credential()?;
        validate_finalized_envelope(
            &planned,
            finalized,
            &self.vc_anchor_payload_hash,
            &self.proof_type,
            self.proof_created,
            Some(&self.proof_verification_method),
            Some(&self.proof_signing_key_did),
        )?;
        Ok(PersonServiceRelationshipV2::try_from_credential(
            finalized.credential.clone(),
        )?)
    }
}

fn service_relationship_issuance_id_input(
    claims: &PersonServiceRelationshipV2Claims,
) -> Result<ServiceRelationshipIssuanceIdInput, IssuancePlanError> {
    Ok(claims.relationship_issuance_id_input()?)
}

/// Finalized VC plus the exact final hashes/proof identity returned by plan finalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalizedIssuance {
    /// Exact final signed VC, including non-null top-level `anchor_id`.
    pub credential: VerifiableCredential,
    /// Exact existing `did_sdk::vc_hash` (unprefixed 64 lowercase hex) of the full VC.
    pub vc_hash: String,
    /// Recovered non-null top-level anchor id.
    pub anchor_id: String,
    /// Exact proof verification method used.
    pub proof_verification_method: String,
    /// Exact Ed25519 did:key that produced the final proof.
    pub signing_key_did: String,
    /// Recomputed proof-independent payload hash, equal to the plan's stored hash.
    pub vc_anchor_payload_hash: String,
}

impl FinalizedIssuance {
    /// Prefixed `blake2b:<64 hex>` form of `vc_hash` for wire references.
    #[must_use]
    pub fn vc_hash_prefixed(&self) -> String {
        format!("blake2b:{}", self.vc_hash)
    }

    /// Exact deterministic JSON serialization used for the final VC hash.
    pub fn exact_credential_json(&self) -> Result<String, IssuancePlanError> {
        serde_json::to_string(&self.credential).map_err(serialization)
    }
}

/// Minimal object-safe signer for the fixed `IssuedVc-v1` VC signing input.
///
/// Implementations may use a configured raw seed or a KeyVault-backed key. The values returned
/// by `verification_method` and `signing_key_did` must describe the exact active Ed25519 key
/// used by `sign_issuance_input` for this call. The helper verifies the returned signature
/// against that declared key and returns both values; it does not perform authority/currentness
/// or role/lifetime checks.
#[async_trait]
pub trait IssuanceProofSigner: Send + Sync {
    /// Exact verificationMethod embedded in proof.
    fn verification_method(&self) -> String;
    /// Exact Ed25519 `did:key` of the signing key.
    fn signing_key_did(&self) -> &str;
    /// Sign the existing `IssuedVc-v1` signing input and return raw Ed25519 signature bytes.
    async fn sign_issuance_input(&self, signing_input: &[u8]) -> Result<Signature, DidSdkError>;
}

/// Adapter from the existing async [`CredentialIssuer`] trait to [`IssuanceProofSigner`].
///
/// The existing trait does not expose the underlying Ed25519 did:key, so callers supply it;
/// this lets a Seed- or KeyVault-backed `CredentialIssuer` plug into finalization unchanged.
pub struct CredentialIssuerSigner {
    issuer: Arc<dyn CredentialIssuer>,
    verification_method: String,
    signing_key_did: String,
}

impl CredentialIssuerSigner {
    /// Snapshots an existing issuer signer and its exact active Ed25519 did:key.
    pub fn new(
        issuer: Arc<dyn CredentialIssuer>,
        signing_key_did: impl Into<String>,
    ) -> Result<Self, IssuancePlanError> {
        let signing_key_did = signing_key_did.into();
        decode_signing_key("signing_key_did", &signing_key_did)?;
        let verification_method = issuer.verification_method();
        validate_verification_method("verification_method", &verification_method)?;
        Ok(Self {
            issuer,
            verification_method,
            signing_key_did,
        })
    }
}

#[async_trait]
impl IssuanceProofSigner for CredentialIssuerSigner {
    fn verification_method(&self) -> String {
        self.verification_method.clone()
    }

    fn signing_key_did(&self) -> &str {
        &self.signing_key_did
    }

    async fn sign_issuance_input(&self, signing_input: &[u8]) -> Result<Signature, DidSdkError> {
        self.issuer.sign_credential(signing_input).await
    }
}

async fn finalize_with_signer(
    mut credential: VerifiableCredential,
    expected_payload_hash: &str,
    proof_created: u64,
    verification_method: String,
    signing_key_did: String,
    anchor_id: &str,
    signer: &dyn IssuanceProofSigner,
) -> Result<FinalizedIssuance, IssuancePlanError> {
    validate_anchor_id(anchor_id)?;
    validate_issuer_controlled_method_and_key(
        &credential.issuer,
        "signer.verification_method",
        &verification_method,
        "signer.signing_key_did",
        &signing_key_did,
    )?;
    let signing_public_key = decode_signing_key("signer.signing_key_did", &signing_key_did)?;
    if proof_created == 0 {
        return Err(invalid("proof_created", "must be non-zero"));
    }
    if crate::anchor_payload_hash(&credential)? != expected_payload_hash {
        return Err(IssuancePlanError::HashMismatch(
            "planned credential payload hash does not match the plan".into(),
        ));
    }
    credential.anchor_id = Some(anchor_id.to_string());
    let signing_input = crate::vc::vc_signing_input(&credential)?;
    let signature = signer
        .sign_issuance_input(&signing_input)
        .await
        .map_err(|error| IssuancePlanError::Signer(error.to_string()))?;
    if signature.0.len() != 64 {
        return Err(IssuancePlanError::InvalidProof(
            "signer did not return a 64-byte Ed25519 signature".into(),
        ));
    }
    if !ed25519::verify(&signing_public_key, &signing_input, &signature.0) {
        return Err(IssuancePlanError::InvalidProof(
            "signature does not verify under the signer's declared Ed25519 key".into(),
        ));
    }
    credential.proof = Some(crate::vc::proof_for_method(
        &credential.issuer,
        &verification_method,
        proof_created,
        &signature.0,
    ));
    let payload_hash = anchor_payload_hash(&credential)?;
    if payload_hash != expected_payload_hash {
        return Err(IssuancePlanError::HashMismatch(
            "finalized VC payload hash changed after anchoring".into(),
        ));
    }
    let vc_hash = vc_hash(&credential)?;
    Ok(FinalizedIssuance {
        credential,
        vc_hash,
        anchor_id: anchor_id.to_string(),
        proof_verification_method: verification_method,
        signing_key_did,
        vc_anchor_payload_hash: payload_hash,
    })
}

fn validate_finalized_envelope(
    planned: &VerifiableCredential,
    finalized: &FinalizedIssuance,
    expected_payload_hash: &str,
    proof_type: &str,
    proof_created: u64,
    fixed_verification_method: Option<&str>,
    fixed_signing_key_did: Option<&str>,
) -> Result<(), IssuancePlanError> {
    validate_anchor_id(&finalized.anchor_id)?;
    validate_issuer_controlled_method_and_key(
        &planned.issuer,
        "finalized.proof_verification_method",
        &finalized.proof_verification_method,
        "finalized.signing_key_did",
        &finalized.signing_key_did,
    )?;
    let signing_public_key =
        decode_signing_key("finalized.signing_key_did", &finalized.signing_key_did)?;
    let proof =
        finalized.credential.proof.as_ref().ok_or_else(|| {
            IssuancePlanError::InvalidProof("final credential has no proof".into())
        })?;
    let anchor_id = finalized
        .credential
        .anchor_id
        .as_deref()
        .ok_or_else(|| invalid("anchor_id", "final credential has no anchor_id"))?;
    if anchor_id != finalized.anchor_id {
        return Err(invalid(
            "anchor_id",
            "final credential anchor_id does not match the finalized result",
        ));
    }
    if proof.type_ != proof_type {
        return Err(IssuancePlanError::InvalidProof(
            "proof.type does not match the plan".into(),
        ));
    }
    if proof.created != proof_created {
        return Err(IssuancePlanError::InvalidProof(
            "proof.created does not match the plan".into(),
        ));
    }
    if proof.verification_method != finalized.proof_verification_method {
        return Err(IssuancePlanError::InvalidProof(
            "proof.verificationMethod does not match the finalized result".into(),
        ));
    }
    if let Some(fixed_method) = fixed_verification_method
        && proof.verification_method != fixed_method
    {
        return Err(invalid(
            "proof.verificationMethod",
            "must equal the plan's fixed relationship issuer method",
        ));
    }
    if let Some(fixed_key) = fixed_signing_key_did
        && finalized.signing_key_did != fixed_key
    {
        return Err(invalid(
            "signing_key_did",
            "must equal the plan's fixed relationship issuer key",
        ));
    }
    let mut without_proof_or_anchor = finalized.credential.clone();
    without_proof_or_anchor.proof = None;
    without_proof_or_anchor.anchor_id = None;
    if &without_proof_or_anchor != planned {
        return Err(invalid(
            "credential",
            "final VC fields other than anchor_id/proof differ from the plan",
        ));
    }
    let payload_hash = anchor_payload_hash(&finalized.credential)?;
    if payload_hash != expected_payload_hash
        || finalized.vc_anchor_payload_hash != expected_payload_hash
    {
        return Err(IssuancePlanError::HashMismatch(
            "final VC proof-independent payload hash does not equal the plan hash".into(),
        ));
    }
    let expected_vc_hash = vc_hash(&finalized.credential)?;
    if finalized.vc_hash != expected_vc_hash {
        return Err(IssuancePlanError::HashMismatch(
            "finalized vc_hash does not equal vc_hash(final VC)".into(),
        ));
    }
    let signature = base58::decode(&proof.jws)
        .map_err(|_| IssuancePlanError::InvalidProof("proof.jws is not base58".into()))?;
    if signature.len() != 64 {
        return Err(IssuancePlanError::InvalidProof(
            "proof.jws does not decode to a 64-byte Ed25519 signature".into(),
        ));
    }
    let signing_input = crate::vc::vc_signing_input(&finalized.credential)?;
    if !ed25519::verify(&signing_public_key, &signing_input, &signature) {
        return Err(IssuancePlanError::InvalidProof(
            "final VC signature does not verify under signing_key_did".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use std::collections::BTreeSet;
    use std::sync::Arc;

    use async_trait::async_trait;
    use serde_json::json;

    use super::*;
    use crate::host::{HOST_EXECUTION_PROOF_PROFILE, HostRef};
    use crate::issuance_policy::{
        IssuancePolicy, IssuancePolicyContext, IssuancePolicyDecision, IssuancePolicyRegistry,
    };
    use crate::issuance_v2::{ProfileReissueDispatcher, ReissueSuccessor, ReissueValidator};
    use crate::keyvault_core::crypto::ed25519::sign_with_seed;
    use crate::person::{PersonAssurance, PersonId, PersonRelationshipScope};
    use crate::service_v2::{
        CredentialIssuanceKind, SERVICE_CONFIRMATION_PERSON_CONSENT_PROFILE,
        ServiceConfirmationPersonConsentProof, service_relationship_issuance_id,
    };
    use crate::{
        AnchorType, CredentialIssuer, DidSdkError, PERSON_IDENTITY_CREDENTIAL_PROFILE, Signature,
    };

    const PROVIDER_ID: &str = "test-provider";
    const PROVIDER_SERVICE_ID: &str = "did:web:provider.example";
    const SERVICE_ID: &str = "did:web:service.example";
    const SERVICE_METHOD: &str = "did:web:service.example#issuer";
    const PERSON_ID: &str = "person:0123456789abcdef0123456789abcdef";
    const HIA_ID: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const RESERVATION_ID: &str =
        "reservation:1111111111111111111111111111111111111111111111111111111111111111";
    const PROOF_CREATED: u64 = 1_800_000_000;
    const EXPIRATION: &str = "2030-01-01T00:00:00Z";
    const RELATIONSHIP_CONFIRMED_AT: u64 = 1_800_000_000;
    const RELATIONSHIP_VALID_UNTIL: u64 = RELATIONSHIP_CONFIRMED_AT + 86_400;
    const FRESH_ANCHOR_ID: &str = "anchor:provider:fresh";
    const RENEWAL_ANCHOR_ID: &str = "anchor:provider:renewal";
    const RELATIONSHIP_ANCHOR_ID: &str = "anchor:service:relationship";

    const PROVIDER_PLAN_DIGEST: &str =
        "blake2b:212f838865bcd5c9267d8dc28c59e2697e534e66ab5dfcd3a3735504cac12186";
    const PROVIDER_PAYLOAD_HASH: &str =
        "blake2b:73daeb86efd36f66e004679e123c333f3e7033e1524f064bc7b09e1edb1ef879";
    const PROVIDER_FRESH_VC_HASH: &str =
        "5968490b886ee9c0e3f8cc6792ad95cb66c3f211095927177238b2bd830c589f";
    const PROVIDER_RENEWAL_AUTH_DIGEST: &str =
        "blake2b:dd15fa73007da48d2d07f28fd8cf65c0fef27449a579ca25639ee06182338ed0";
    const PROVIDER_RENEWAL_PAYLOAD_HASH: &str =
        "blake2b:9f53b2444bcd38810c772631acbfee1387dd48930748fd939a548f329ff45869";
    const PROVIDER_RENEWAL_VC_HASH: &str =
        "97da74a6c0cee9913fbcbde899e33302272dfd49b09fb32962b6b4ed2fd2936c";
    const PROVIDER_FRESH_RECEIPT_JSON: &str = concat!(
        "{\"profile\":\"credential.person-identity/v1\",",
        "\"policy_id\":\"aimail.phase1.issuance-policy\",\"policy_version\":1,",
        "\"issuance_reason\":\"fresh\",\"predecessor\":null,\"authorization_digest\":null,",
        "\"new_credential\":{\"vc_hash\":\"",
        "5968490b886ee9c0e3f8cc6792ad95cb66c3f211095927177238b2bd830c589f\",",
        "\"issuer\":\"did:web:provider.example\",\"credential_type\":\"PersonIdentityCredential\"},",
        "\"new_anchor\":{\"anchor_id\":\"anchor:provider:fresh\",",
        "\"payload_hash\":\"blake2b:73daeb86efd36f66e004679e123c333f3e7033e1524f064bc7b09e1edb1ef879\"},",
        "\"effective_valid_until\":1893456000}"
    );
    const PROVIDER_RENEWAL_RECEIPT_JSON: &str = concat!(
        "{\"profile\":\"credential.person-identity/v1\",",
        "\"policy_id\":\"aimail.phase1.issuance-policy\",\"policy_version\":1,",
        "\"issuance_reason\":\"renewal\",\"predecessor\":{\"vc_hash\":\"",
        "abababababababababababababababababababababababababababababababab\",",
        "\"anchor_id\":\"anchor:provider:previous\",\"issuer\":\"did:web:provider.example\"},",
        "\"authorization_digest\":\"blake2b:dd15fa73007da48d2d07f28fd8cf65c0fef27449a579ca25639ee06182338ed0\",",
        "\"new_credential\":{\"vc_hash\":\"",
        "97da74a6c0cee9913fbcbde899e33302272dfd49b09fb32962b6b4ed2fd2936c\",",
        "\"issuer\":\"did:web:provider.example\",\"credential_type\":\"PersonIdentityCredential\"},",
        "\"new_anchor\":{\"anchor_id\":\"anchor:provider:renewal\",",
        "\"payload_hash\":\"blake2b:9f53b2444bcd38810c772631acbfee1387dd48930748fd939a548f329ff45869\"},",
        "\"effective_valid_until\":1893456000}"
    );
    const RELATIONSHIP_PLAN_DIGEST: &str =
        "blake2b:fa85e8fd275adb8072669bfcc69eedbf2e1bf8ab1a5d5e369ec316f0967573eb";
    const RELATIONSHIP_PAYLOAD_HASH: &str =
        "blake2b:49320112b2ff078e01de165fa5eb1ca5bc7d0c37b1da6efb0ecb616a88ef0574";
    const RELATIONSHIP_VC_HASH: &str =
        "78f300c7abf7294bf075a52d557a8c6a40add9e5201a9e489b7104c4ad6b49e6";

    const PROVIDER_SIGN_SEED: [u8; 32] = [0x31; 32];
    const PROVIDER_SIGN_SEED_2: [u8; 32] = [0x32; 32];
    const SERVICE_SIGN_SEED: [u8; 32] = [0x41; 32];
    const PERSON_A_SEED: [u8; 32] = [0x21; 32];
    const RECOVERY_SEED: [u8; 32] = [0x22; 32];
    const HOST_SEED: [u8; 32] = [0x23; 32];
    const TEST_POLICY_ID: &str = "aimail.phase1.issuance-policy";
    const TEST_POLICY_VERSION: u64 = 1;

    struct Phase1TestPolicy {
        max_valid_until: Option<u64>,
    }

    impl IssuancePolicy for Phase1TestPolicy {
        fn policy_id(&self) -> &str {
            TEST_POLICY_ID
        }

        fn version(&self) -> u64 {
            TEST_POLICY_VERSION
        }

        fn evaluate(&self, _context: &IssuancePolicyContext) -> IssuancePolicyDecision {
            match self.max_valid_until {
                Some(max_valid_until) => IssuancePolicyDecision::allow_until(max_valid_until),
                None => IssuancePolicyDecision::allow(),
            }
        }
    }

    struct DenyTestPolicy;

    impl IssuancePolicy for DenyTestPolicy {
        fn policy_id(&self) -> &str {
            TEST_POLICY_ID
        }

        fn version(&self) -> u64 {
            TEST_POLICY_VERSION
        }

        fn evaluate(&self, _context: &IssuancePolicyContext) -> IssuancePolicyDecision {
            IssuancePolicyDecision::deny("issuer policy denied test issuance")
        }
    }

    struct ProviderTestReissueValidator;

    #[async_trait]
    impl ReissueValidator for ProviderTestReissueValidator {
        type Evidence = ();

        fn profile(&self) -> &str {
            PERSON_IDENTITY_CREDENTIAL_PROFILE
        }

        async fn validate(
            &self,
            request: &IssuanceRequest,
            _authorization: &ReissueAuthorization,
            _evidence: &(),
        ) -> Result<ReissueSuccessor, IssuanceV2Error> {
            Ok(ReissueSuccessor {
                credential_type: request.credential_type.clone(),
                claims: request.claims.clone(),
                requested_valid_until: request.requested_valid_until,
                disclosable: request.disclosable.clone(),
                credential_status: request.credential_status.clone(),
            })
        }
    }

    struct SeedSigner {
        seed: [u8; 32],
        key_did: String,
        method: String,
    }

    impl SeedSigner {
        fn new(seed: [u8; 32], method: impl Into<String>) -> Self {
            Self {
                seed,
                key_did: crate::host::host_id_from_key_seed(&seed),
                method: method.into(),
            }
        }
    }

    #[async_trait]
    impl IssuanceProofSigner for SeedSigner {
        fn verification_method(&self) -> String {
            self.method.clone()
        }

        fn signing_key_did(&self) -> &str {
            &self.key_did
        }

        async fn sign_issuance_input(
            &self,
            signing_input: &[u8],
        ) -> Result<Signature, DidSdkError> {
            Ok(Signature(sign_with_seed(&self.seed, signing_input)))
        }
    }

    struct SeedCredentialIssuer {
        seed: [u8; 32],
        did: String,
        method: String,
    }

    #[async_trait]
    impl CredentialIssuer for SeedCredentialIssuer {
        fn issuer_did(&self) -> &str {
            &self.did
        }

        fn verification_method(&self) -> String {
            self.method.clone()
        }

        async fn sign_credential(&self, signing_input: &[u8]) -> Result<Signature, DidSdkError> {
            Ok(Signature(sign_with_seed(&self.seed, signing_input)))
        }
    }

    fn digest(byte: u8) -> String {
        format!("blake2b:{}", hex::encode([byte; 32]))
    }

    fn nonce(byte: u8) -> String {
        hex::encode([byte; 32])
    }

    fn key(seed: &[u8; 32]) -> String {
        crate::host::host_id_from_key_seed(seed)
    }

    fn registry_with_policy(policy: Arc<dyn IssuancePolicy>) -> Arc<IssuancePolicyRegistry> {
        let mut registry = IssuancePolicyRegistry::new();
        registry.register(policy).unwrap();
        registry.activate(
            PERSON_IDENTITY_CREDENTIAL_PROFILE,
            crate::issuance_policy::IssuancePolicyRef::new(TEST_POLICY_ID, TEST_POLICY_VERSION),
        );
        registry.require(PERSON_IDENTITY_CREDENTIAL_PROFILE);
        Arc::new(registry)
    }

    fn test_registry(max_valid_until: Option<u64>) -> Arc<IssuancePolicyRegistry> {
        registry_with_policy(Arc::new(Phase1TestPolicy { max_valid_until }))
    }

    fn test_dispatcher(max_valid_until: Option<u64>) -> ProfileReissueDispatcher {
        ProfileReissueDispatcher::new(test_registry(max_valid_until))
    }

    fn deny_dispatcher() -> ProfileReissueDispatcher {
        ProfileReissueDispatcher::new(registry_with_policy(Arc::new(DenyTestPolicy)))
    }

    fn authorize_fresh_input(
        input: &ProviderIdentityIssuancePlanInput,
        max_valid_until: Option<u64>,
    ) -> (AuthorizedIssuance, Arc<IssuancePolicyRegistry>) {
        let registry = test_registry(max_valid_until);
        let authorized = ProfileReissueDispatcher::new(Arc::clone(&registry))
            .authorize_fresh(input.issuance_request().unwrap())
            .unwrap();
        (authorized, registry)
    }

    fn fresh_authorization(
        plan: &ProviderIdentityIssuancePlan,
    ) -> (AuthorizedIssuance, Arc<IssuancePolicyRegistry>) {
        let registry = test_registry(None);
        let authorized = ProfileReissueDispatcher::new(Arc::clone(&registry))
            .authorize_fresh(plan.issuance_request().unwrap())
            .unwrap();
        (authorized, registry)
    }

    async fn renewal_authorization(
        plan: &ProviderIdentityIssuancePlan,
    ) -> (AuthorizedIssuance, Arc<IssuancePolicyRegistry>) {
        let registry = test_registry(None);
        let authorized = ProfileReissueDispatcher::new(Arc::clone(&registry))
            .authorize_reissue(
                plan.issuance_request().unwrap(),
                &ProviderTestReissueValidator,
                &(),
            )
            .await
            .unwrap();
        (authorized, registry)
    }

    async fn finalize_fresh_plan(
        plan: &ProviderIdentityIssuancePlan,
        anchor_id: &str,
        signer: &dyn IssuanceProofSigner,
    ) -> Result<FinalizedIssuance, IssuancePlanError> {
        let (authorized, registry) = fresh_authorization(plan);
        plan.finalize(anchor_id, signer, authorized, registry.as_ref())
            .await
    }

    fn pcs() -> ProviderPcsIdentity {
        ProviderPcsIdentity {
            person_id: PERSON_ID.to_string(),
            pcs_epoch: 1,
            host_id: key(&HOST_SEED),
            host_key_binding_hash: digest(0x51),
            hia_id: HIA_ID.to_string(),
            person_authority: key(&PERSON_A_SEED),
            recovery_authority: key(&RECOVERY_SEED),
        }
    }

    fn identity_claims() -> PersonIdentityCredentialClaims {
        let pcs = pcs();
        PersonIdentityCredentialClaims {
            person_id: PersonId::parse(PERSON_ID).unwrap(),
            person_authority: pcs.person_authority,
            host_id: pcs.host_id,
            assurance: PersonAssurance::phase1_simple(),
            display_name: Some("Ada Lovelace".into()),
            recovery_authority: Some(pcs.recovery_authority),
            recovery_transition_digest: None,
        }
    }

    fn provider_input(kind: CredentialIssuanceKind) -> ProviderIdentityIssuancePlanInput {
        ProviderIdentityIssuancePlanInput {
            provider_id: PROVIDER_ID.into(),
            issuance_kind: kind,
            reservation_id: (kind == CredentialIssuanceKind::Enrollment)
                .then(|| RESERVATION_ID.into()),
            reserved_hia_id: (kind == CredentialIssuanceKind::Enrollment).then(|| HIA_ID.into()),
            pcs_identity: pcs(),
            issuer: PROVIDER_SERVICE_ID.into(),
            claims: identity_claims(),
            proof_created: PROOF_CREATED,
            expiration_date: EXPIRATION.into(),
            credential_status: None,
            predecessor: None,
            anchor: IssuedVcAnchorFields::issued_vc(0),
        }
    }

    fn provider_plan() -> ProviderIdentityIssuancePlan {
        let input = provider_input(CredentialIssuanceKind::Enrollment);
        let (authorized, registry) = authorize_fresh_input(&input, None);
        ProviderIdentityIssuancePlan::prepare(input, &authorized, registry.as_ref()).unwrap()
    }

    fn renewal_input() -> ProviderIdentityIssuancePlanInput {
        let mut input = provider_input(CredentialIssuanceKind::ProviderReissue);
        input.predecessor = Some(PredecessorCredentialRef {
            vc_hash: "ab".repeat(32),
            anchor_id: "anchor:provider:previous".into(),
            issuer: PROVIDER_SERVICE_ID.into(),
        });
        input
    }

    async fn renewal_plan() -> ProviderIdentityIssuancePlan {
        let input = renewal_input();
        let request = input.issuance_request().unwrap();
        let dispatcher = test_dispatcher(None);
        let registry = dispatcher.registry().clone();
        let authorized = dispatcher
            .authorize_reissue(request, &ProviderTestReissueValidator, &())
            .await
            .unwrap();
        ProviderIdentityIssuancePlan::prepare(input, &authorized, registry.as_ref()).unwrap()
    }

    fn provider_signer() -> SeedSigner {
        SeedSigner::new(
            PROVIDER_SIGN_SEED,
            format!("{PROVIDER_SERVICE_ID}#provider-issuer"),
        )
    }

    fn relationship_claims() -> PersonServiceRelationshipV2Claims {
        let person_authority = key(&PERSON_A_SEED);
        let host_id = key(&HOST_SEED);
        let host_key_binding_hash = digest(0x52);
        let provider_credential_anchor_id = "anchor:provider:credential".to_string();
        let mut consent = ServiceConfirmationPersonConsentProof {
            profile: SERVICE_CONFIRMATION_PERSON_CONSENT_PROFILE.to_string(),
            service_id: SERVICE_ID.to_string(),
            request_id: nonce(0x11),
            challenge: nonce(0x12),
            request_hash: digest(0x61),
            scope: PersonRelationshipScope::Person,
            relation: "member".into(),
            person_id: PERSON_ID.to_string(),
            host_ref: HostRef {
                host_id: host_id.clone(),
                host_key_binding_hash: host_key_binding_hash.clone(),
            },
            hia_id: HIA_ID.to_string(),
            person_authority: person_authority.clone(),
            pcs_epoch: 1,
            pcs_state_digest: digest(0x63),
            provider_id: PROVIDER_ID.to_string(),
            provider_credential_profile: PERSON_IDENTITY_CREDENTIAL_PROFILE.to_string(),
            provider_credential_issuer: PROVIDER_SERVICE_ID.to_string(),
            provider_credential_vc_hash: digest(0x64),
            provider_credential_anchor_id,
            person_host_binding_hash: digest(0x65),
            person_host_binding_digest: digest(0x66),
            host_confirmation_hash: digest(0x67),
            confirmed_at: RELATIONSHIP_CONFIRMED_AT,
            valid_until: RELATIONSHIP_VALID_UNTIL,
            consent_nonce: nonce(0x13),
            issued_at: RELATIONSHIP_CONFIRMED_AT - 60,
            expires_at: RELATIONSHIP_CONFIRMED_AT + 240,
            address: None,
            address_evidence_nonce: None,
            address_host_binding_hash: None,
            email_binding_anchor_id: None,
            email_binding_vc_hash: None,
            gateway_service_id: None,
            gateway_address_evidence_hash: None,
            signature: "00".repeat(64),
        };
        consent = consent.sign(&PERSON_A_SEED).unwrap();
        PersonServiceRelationshipV2Claims {
            profile: RELATIONSHIP_V2_PROFILE.to_string(),
            service_id: SERVICE_ID.to_string(),
            person_id: PERSON_ID.to_string(),
            relationship: "member".into(),
            scope: PersonRelationshipScope::Person,
            request_id: consent.request_id.clone(),
            request_hash: consent.request_hash.clone(),
            confirmation_hash: digest(0x68),
            host_confirmation_hash: consent.host_confirmation_hash.clone(),
            provider_id: consent.provider_id.clone(),
            provider_credential_profile: consent.provider_credential_profile.clone(),
            provider_credential_issuer: consent.provider_credential_issuer.clone(),
            provider_credential_vc_hash: consent.provider_credential_vc_hash.clone(),
            provider_credential_anchor_id: consent.provider_credential_anchor_id.clone(),
            person_host_binding_hash: consent.person_host_binding_hash.clone(),
            person_host_binding_digest: consent.person_host_binding_digest.clone(),
            person_authority,
            host_id,
            host_key_binding_hash,
            hia_id: HIA_ID.to_string(),
            pcs_epoch: 1,
            pcs_state_digest: consent.pcs_state_digest.clone(),
            person_consent_hash: consent.consent_hash().unwrap(),
            person_consent: consent,
            confirmed_at: RELATIONSHIP_CONFIRMED_AT,
            valid_until: RELATIONSHIP_VALID_UNTIL,
            address: None,
            address_evidence_nonce: None,
            address_host_binding_hash: None,
            email_binding_anchor_id: None,
            email_binding_vc_hash: None,
            gateway_service_id: None,
            gateway_address_evidence_hash: None,
        }
    }

    fn relationship_input() -> ServiceRelationshipV2IssuancePlanInput {
        ServiceRelationshipV2IssuancePlanInput {
            claims: relationship_claims(),
            proof_verification_method: SERVICE_METHOD.to_string(),
            proof_signing_key_did: key(&SERVICE_SIGN_SEED),
            credential_status: None,
            anchor: IssuedVcAnchorFields::issued_vc(0),
        }
    }

    fn relationship_plan() -> ServiceRelationshipV2IssuancePlan {
        ServiceRelationshipV2IssuancePlan::prepare(relationship_input()).unwrap()
    }

    fn relationship_signer() -> SeedSigner {
        SeedSigner::new(SERVICE_SIGN_SEED, SERVICE_METHOD)
    }

    #[test]
    fn provider_plan_is_deterministic_closed_and_contains_no_final_anchor_or_proof() {
        let first = provider_plan();
        let second = provider_plan();
        assert_eq!(first, second);
        let first_json = first.canonical_plan_json().unwrap();
        let second_json = second.canonical_plan_json().unwrap();
        assert_eq!(first_json, second_json);
        assert_eq!(
            first.canonical_plan_digest().unwrap(),
            second.canonical_plan_digest().unwrap()
        );
        assert_eq!(
            ProviderIdentityIssuancePlan::from_plan_json(&first_json).unwrap(),
            first
        );
        assert!(
            first
                .canonical_plan_digest()
                .unwrap()
                .starts_with("blake2b:")
        );
        assert_eq!(first.canonical_plan_digest().unwrap(), PROVIDER_PLAN_DIGEST);
        assert_eq!(first.vc_anchor_payload_hash, PROVIDER_PAYLOAD_HASH);
        let value: Value = serde_json::from_str(&first_json).unwrap();
        assert!(value.get("anchor_id").is_none());
        assert!(value.get("proof").is_none());
        assert_eq!(
            value["credential_profile"],
            PERSON_IDENTITY_CREDENTIAL_PROFILE
        );
        assert_eq!(value["issuance_reason"], Value::String("fresh".into()));
        assert_eq!(value["anchor"]["anchor_type"], json!({"kind": "IssuedVc"}));
        assert!(value.get("credential_status").is_none());

        let planned = first.planned_credential().unwrap();
        assert!(planned.proof.is_none());
        assert!(planned.anchor_id.is_none());
        assert!(planned.host_proof.is_none());
        assert_eq!(
            anchor_payload_hash(&planned).unwrap(),
            first.vc_anchor_payload_hash
        );
        assert_eq!(
            first.planned_vc_id,
            provider_credential_vc_id(&first.credential_issuance_id).unwrap()
        );
        assert_eq!(
            first.anchor_idempotency_key,
            provider_credential_anchor_idempotency_key(&first.credential_issuance_id).unwrap()
        );
        assert_eq!(
            first.planned_issuance_date,
            crate::vc::rfc3339_utc(PROOF_CREATED)
        );
        assert_eq!(first.proof_created, PROOF_CREATED);
    }

    #[test]
    fn provider_plan_and_receipt_metadata_are_exact() {
        let plan = provider_plan();
        assert_eq!(plan.issuance_identity.provider_id, PROVIDER_ID);
        assert_eq!(
            plan.issuance_identity.issuance_kind,
            CredentialIssuanceKind::Enrollment
        );
        assert_eq!(
            plan.issuance_identity.reservation_id.as_deref(),
            Some(RESERVATION_ID)
        );
        assert_eq!(
            plan.issuance_identity.reserved_hia_id.as_deref(),
            Some(HIA_ID)
        );
        assert_eq!(
            plan.issuance_identity.credential_profile,
            PERSON_IDENTITY_CREDENTIAL_PROFILE
        );
        assert_eq!(plan.pcs_identity, pcs());
        assert_eq!(plan.issuer, PROVIDER_SERVICE_ID);
        assert_eq!(plan.claims, identity_claims());
        assert_eq!(plan.policy_id, "aimail.phase1.issuance-policy");
        assert_eq!(plan.policy_version, 1);
        assert_eq!(plan.issuance_reason, IssuanceReason::Fresh);
        assert!(plan.predecessor.is_none());
        assert!(plan.authorization_digest.is_none());
        assert_eq!(plan.proof_type, ISSUED_VC_PROOF_TYPE);
        assert_eq!(plan.planned_expiration_date, EXPIRATION);

        let request = plan.anchor_create_request().unwrap();
        assert_eq!(request.anchor_type, AnchorType::IssuedVc);
        assert_eq!(request.payload_hash, plan.vc_anchor_payload_hash);
        assert_eq!(request.idempotency_key, plan.anchor_idempotency_key);
        assert_eq!(request.valid_until, 0);
        assert!(request.subject.is_none());
        assert!(request.public_payload.is_none());
        assert!(request.service_id.is_none());
        assert!(request.profile.is_none());
        assert!(request.issuer_host.is_none());
        assert!(request.issuer_host_proof.is_none());
        assert!(request.subject_host.is_none());
        let request_value = serde_json::to_value(&request).unwrap();
        assert_eq!(request_value["anchor_type"], json!({"kind": "IssuedVc"}));
        assert_eq!(request_value["payload_hash"], plan.vc_anchor_payload_hash);
        assert_eq!(
            request_value["idempotency_key"],
            plan.anchor_idempotency_key
        );
        assert!(request_value.get("subject").is_none());
    }

    #[test]
    fn provider_plan_anchor_fingerprint_carries_every_optional_create_field() {
        let host_id = key(&HOST_SEED);
        let host_ref = HostRef {
            host_id: host_id.clone(),
            host_key_binding_hash: digest(0x52),
        };
        let mut host_proof = HostExecutionProof {
            profile: HOST_EXECUTION_PROOF_PROFILE.to_string(),
            purpose: "test.anchor".into(),
            payload_hash: digest(0x69),
            host_id: host_id.clone(),
            host_key_binding_hash: digest(0x52),
            issued_at: PROOF_CREATED,
            nonce: nonce(0x71),
            signature: vec![0; 64],
        };
        host_proof.signature = sign_with_seed(&HOST_SEED, &host_proof.signing_input());
        let mut input = provider_input(CredentialIssuanceKind::Enrollment);
        input.anchor = IssuedVcAnchorFields {
            anchor_type: AnchorType::IssuedVc,
            valid_until: 1_900_000_000,
            subject: Some(AnchorSubject::Host(host_id.clone())),
            public_payload: Some(json!({"public": "value"})),
            service_id: Some(PROVIDER_SERVICE_ID.into()),
            profile: Some("test.anchor-profile".into()),
            issuer_host: Some(host_ref),
            issuer_host_proof: Some(host_proof),
            subject_host: Some(host_id),
        };
        let (authorized, registry) = authorize_fresh_input(&input, None);
        let plan =
            ProviderIdentityIssuancePlan::prepare(input, &authorized, registry.as_ref()).unwrap();
        let request = plan.anchor_create_request().unwrap();
        assert_eq!(request.valid_until, 1_900_000_000);
        assert_eq!(request.subject, Some(AnchorSubject::Host(key(&HOST_SEED))));
        assert_eq!(request.public_payload, Some(json!({"public": "value"})));
        assert_eq!(request.service_id.as_deref(), Some(PROVIDER_SERVICE_ID));
        assert_eq!(request.profile.as_deref(), Some("test.anchor-profile"));
        assert!(request.issuer_host.is_some());
        assert!(request.issuer_host_proof.is_some());
        assert_eq!(
            request.subject_host.as_deref(),
            Some(key(&HOST_SEED).as_str())
        );
        let value: Value = serde_json::from_str(&plan.canonical_plan_json().unwrap()).unwrap();
        for field in [
            "subject",
            "public_payload",
            "service_id",
            "profile",
            "issuer_host",
            "issuer_host_proof",
            "subject_host",
        ] {
            assert!(
                value["anchor"].get(field).is_some(),
                "missing anchor.{field}"
            );
        }
        assert_eq!(value["anchor"]["anchor_type"], json!({"kind": "IssuedVc"}));
    }

    #[test]
    fn provider_plan_closed_json_rejects_unknown_and_null_optionals() {
        let plan = provider_plan();
        let value = serde_json::to_value(&plan).unwrap();
        let mut unknown = value.clone();
        unknown["unexpected"] = json!(true);
        assert!(ProviderIdentityIssuancePlan::from_plan_json(&unknown.to_string()).is_err());
        let mut null_status = value.clone();
        null_status["credential_status"] = Value::Null;
        assert!(ProviderIdentityIssuancePlan::from_plan_json(&null_status.to_string()).is_err());
        let mut null_predecessor = value;
        null_predecessor["predecessor"] = Value::Null;
        assert!(
            ProviderIdentityIssuancePlan::from_plan_json(&null_predecessor.to_string()).is_err()
        );
        let mut bad_anchor_type = serde_json::to_value(&plan).unwrap();
        bad_anchor_type["anchor"]["anchor_type"] = json!({"kind": "HostIdentityAnchor"});
        assert!(
            ProviderIdentityIssuancePlan::from_plan_json(&bad_anchor_type.to_string()).is_err()
        );
        for field in [
            "display_name",
            "recovery_authority",
            "recovery_transition_digest",
        ] {
            let mut with_null_claim = serde_json::to_value(&plan).unwrap();
            with_null_claim["claims"][field] = Value::Null;
            assert!(
                ProviderIdentityIssuancePlan::from_plan_json(&with_null_claim.to_string()).is_err(),
                "plan claims.{field} must reject explicit null"
            );
        }
        let input =
            serde_json::to_value(provider_input(CredentialIssuanceKind::Enrollment)).unwrap();
        for field in [
            "display_name",
            "recovery_authority",
            "recovery_transition_digest",
        ] {
            let mut with_null_claim = input.clone();
            with_null_claim["claims"][field] = Value::Null;
            assert!(
                serde_json::from_value::<ProviderIdentityIssuancePlanInput>(with_null_claim)
                    .is_err(),
                "plan input claims.{field} must reject explicit null"
            );
        }
    }

    #[tokio::test]
    async fn provider_plan_requires_real_policy_authorization_and_applies_validity_cap() {
        let input = provider_input(CredentialIssuanceKind::Enrollment);
        let request = input.issuance_request().unwrap();
        assert!(deny_dispatcher().authorize_fresh(request).is_err());

        let mut other_input = provider_input(CredentialIssuanceKind::Enrollment);
        other_input.issuer = "did:web:other-provider.example".into();
        let (other_authorization, other_registry) = authorize_fresh_input(&other_input, None);
        assert!(
            ProviderIdentityIssuancePlan::prepare(
                input.clone(),
                &other_authorization,
                other_registry.as_ref(),
            )
            .is_err()
        );

        let fresh_input = provider_input(CredentialIssuanceKind::Enrollment);
        let (fresh_token, fresh_registry) = authorize_fresh_input(&fresh_input, None);
        assert!(
            ProviderIdentityIssuancePlan::prepare(
                renewal_input(),
                &fresh_token,
                fresh_registry.as_ref(),
            )
            .is_err()
        );

        let cap = PROOF_CREATED + 1_000;
        let capped_input = provider_input(CredentialIssuanceKind::Enrollment);
        let (capped_authorization, capped_registry) =
            authorize_fresh_input(&capped_input, Some(cap));
        let capped_plan = ProviderIdentityIssuancePlan::prepare(
            capped_input,
            &capped_authorization,
            capped_registry.as_ref(),
        )
        .unwrap();
        assert_eq!(
            capped_plan.planned_expiration_date,
            crate::vc::rfc3339_utc(cap)
        );
        assert_eq!(capped_plan.policy_id, TEST_POLICY_ID);
        assert_eq!(capped_plan.policy_version, TEST_POLICY_VERSION);
        assert_eq!(
            capped_plan
                .issuance_request()
                .unwrap()
                .requested_valid_until,
            Some(cap)
        );
        let capped_finalized = capped_plan
            .finalize(
                FRESH_ANCHOR_ID,
                &provider_signer(),
                capped_authorization,
                capped_registry.as_ref(),
            )
            .await
            .unwrap();
        let capped_receipt = capped_plan
            .build_issuance_receipt(&capped_finalized)
            .unwrap();
        assert_eq!(capped_receipt.effective_valid_until, Some(cap));

        let cap_plan_input = provider_input(CredentialIssuanceKind::Enrollment);
        let (cap_plan_authorization, cap_plan_registry) =
            authorize_fresh_input(&cap_plan_input, Some(PROOF_CREATED + 2_000));
        let cap_plan = ProviderIdentityIssuancePlan::prepare(
            cap_plan_input,
            &cap_plan_authorization,
            cap_plan_registry.as_ref(),
        )
        .unwrap();
        let lower_cap_request = cap_plan.issuance_request().unwrap();
        let lower_cap_registry = test_registry(Some(PROOF_CREATED + 1_000));
        let lower_cap_authorization =
            ProfileReissueDispatcher::new(Arc::clone(&lower_cap_registry))
                .authorize_fresh(lower_cap_request)
                .unwrap();
        assert!(matches!(
            cap_plan
                .finalize(
                    FRESH_ANCHOR_ID,
                    &provider_signer(),
                    lower_cap_authorization,
                    lower_cap_registry.as_ref(),
                )
                .await,
            Err(IssuancePlanError::InvalidField {
                field: "authorized_issuance",
                ..
            })
        ));

        let (wrong_registry_authorization, _) = fresh_authorization(&cap_plan);
        let empty_registry = IssuancePolicyRegistry::new();
        assert!(matches!(
            cap_plan
                .finalize(
                    FRESH_ANCHOR_ID,
                    &provider_signer(),
                    wrong_registry_authorization,
                    &empty_registry,
                )
                .await,
            Err(IssuancePlanError::IssuancePolicy(_))
        ));

        let (prepare_authorization, _) =
            authorize_fresh_input(&provider_input(CredentialIssuanceKind::Enrollment), None);
        assert!(matches!(
            ProviderIdentityIssuancePlan::prepare(
                provider_input(CredentialIssuanceKind::Enrollment),
                &prepare_authorization,
                &empty_registry,
            ),
            Err(IssuancePlanError::IssuancePolicy(_))
        ));

        let recovery_input = provider_input(CredentialIssuanceKind::RecoveryInitial);
        let (recovery_authorization, recovery_registry) =
            authorize_fresh_input(&recovery_input, None);
        assert!(
            ProviderIdentityIssuancePlan::prepare(
                recovery_input,
                &recovery_authorization,
                recovery_registry.as_ref(),
            )
            .is_ok()
        );

        let target_plan = provider_plan();
        let mut other_finalize_input = provider_input(CredentialIssuanceKind::Enrollment);
        other_finalize_input.issuer = "did:web:other-provider.example".into();
        let (other_finalize_authorization, other_finalize_registry) =
            authorize_fresh_input(&other_finalize_input, None);
        assert!(matches!(
            target_plan
                .finalize(
                    FRESH_ANCHOR_ID,
                    &provider_signer(),
                    other_finalize_authorization,
                    other_finalize_registry.as_ref(),
                )
                .await,
            Err(IssuancePlanError::InvalidField {
                field: "authorized_issuance",
                ..
            })
        ));
    }

    #[test]
    fn issuer_controller_binding_rejects_unrelated_methods_and_self_certifying_keys() {
        let issuer = key(&PROVIDER_SIGN_SEED);
        let other_key = key(&PROVIDER_SIGN_SEED_2);
        assert!(
            validate_issuer_controlled_method_and_key(
                &issuer,
                "method",
                &format!("{issuer}#key-1"),
                "key",
                &issuer,
            )
            .is_ok()
        );
        assert!(
            validate_issuer_controlled_method_and_key(
                &issuer,
                "method",
                &format!("{issuer}#key-1"),
                "key",
                &other_key,
            )
            .is_err()
        );
        assert!(
            validate_issuer_controlled_method_and_key(
                PROVIDER_SERVICE_ID,
                "method",
                &format!("{issuer}#key-1"),
                "key",
                &issuer,
            )
            .is_err()
        );
        assert!(
            validate_issuer_controlled_method_and_key(
                PROVIDER_SERVICE_ID,
                "method",
                &format!("{PROVIDER_SERVICE_ID}#issuer"),
                "key",
                &issuer,
            )
            .is_ok()
        );
    }

    #[tokio::test]
    async fn provider_finalization_and_parse_reject_unrelated_signing_methods() {
        let plan = provider_plan();
        let unrelated_signer = SeedSigner::new(
            PROVIDER_SIGN_SEED,
            "did:web:other-provider.example#provider-issuer",
        );
        assert!(matches!(
            finalize_fresh_plan(&plan, FRESH_ANCHOR_ID, &unrelated_signer,).await,
            Err(IssuancePlanError::InvalidField {
                field: "signer.verification_method",
                ..
            })
        ));

        let finalized = finalize_fresh_plan(&plan, FRESH_ANCHOR_ID, &provider_signer())
            .await
            .unwrap();
        let attacker_key = key(&PROVIDER_SIGN_SEED_2);
        let attacker_signer =
            SeedSigner::new(PROVIDER_SIGN_SEED_2, format!("{attacker_key}#key-1"));
        let signing_input = crate::vc::vc_signing_input(&finalized.credential).unwrap();
        let attacker_signature = attacker_signer
            .sign_issuance_input(&signing_input)
            .await
            .unwrap();
        let proof_created = finalized.credential.proof.as_ref().unwrap().created;
        let mut self_certifying = finalized;
        self_certifying.credential.proof = Some(crate::vc::proof_for_method(
            &self_certifying.credential.issuer,
            &attacker_signer.verification_method(),
            proof_created,
            &attacker_signature.0,
        ));
        self_certifying.proof_verification_method = attacker_signer.verification_method();
        self_certifying.signing_key_did = attacker_signer.signing_key_did().to_string();
        assert!(matches!(
            plan.parse_finalized(&self_certifying),
            Err(IssuancePlanError::InvalidField {
                field: "finalized.proof_verification_method",
                ..
            })
        ));

        let mut did_key_input = provider_input(CredentialIssuanceKind::Enrollment);
        did_key_input.issuer = key(&PROVIDER_SIGN_SEED);
        let (did_key_authorization, did_key_registry) = authorize_fresh_input(&did_key_input, None);
        let did_key_plan = ProviderIdentityIssuancePlan::prepare(
            did_key_input,
            &did_key_authorization,
            did_key_registry.as_ref(),
        )
        .unwrap();
        let mismatch_signer = SeedSigner::new(
            PROVIDER_SIGN_SEED_2,
            format!("{}#key-1", did_key_plan.issuer),
        );
        assert!(matches!(
            finalize_fresh_plan(&did_key_plan, FRESH_ANCHOR_ID, &mismatch_signer).await,
            Err(IssuancePlanError::InvalidField {
                field: "signer.signing_key_did",
                ..
            })
        ));
    }

    #[tokio::test]
    async fn provider_finalization_is_byte_deterministic_and_uses_plan_times() {
        let plan = provider_plan();
        let signer = provider_signer();
        let first = finalize_fresh_plan(&plan, FRESH_ANCHOR_ID, &signer)
            .await
            .unwrap();
        let second = finalize_fresh_plan(&plan, FRESH_ANCHOR_ID, &signer)
            .await
            .unwrap();
        assert_eq!(first, second);
        assert_eq!(
            first.exact_credential_json().unwrap(),
            second.exact_credential_json().unwrap()
        );
        assert_eq!(first.anchor_id, FRESH_ANCHOR_ID);
        let proof = first.credential.proof.as_ref().unwrap();
        assert_eq!(proof.created, plan.proof_created);
        assert_eq!(proof.type_, ISSUED_VC_PROOF_TYPE);
        assert_eq!(
            proof.verification_method,
            format!("{PROVIDER_SERVICE_ID}#provider-issuer")
        );
        assert_eq!(first.proof_verification_method, proof.verification_method);
        assert_eq!(first.signing_key_did, signer.signing_key_did());
        assert_eq!(first.vc_anchor_payload_hash, plan.vc_anchor_payload_hash);
        assert!(first.credential.anchor_id.is_some());
        assert_eq!(crate::vc_hash(&first.credential).unwrap(), first.vc_hash);
        assert_eq!(first.vc_hash, PROVIDER_FRESH_VC_HASH);
        assert_eq!(first.vc_hash.len(), 64);
        crate::service_v2::verify_vc_issuer_signature_by_did_key(
            &first.credential,
            signer.signing_key_did(),
        )
        .unwrap();
        let parsed = plan.parse_finalized(&first).unwrap();
        assert_eq!(parsed.claims(), &plan.claims);
        assert_eq!(parsed.anchor_id(), FRESH_ANCHOR_ID);

        assert_eq!(
            anchor_payload_hash(&first.credential).unwrap(),
            plan.vc_anchor_payload_hash
        );
        let mut changed_anchor = first.credential.clone();
        changed_anchor.anchor_id = Some("anchor:different".into());
        assert_eq!(
            anchor_payload_hash(&changed_anchor).unwrap(),
            plan.vc_anchor_payload_hash
        );
        assert_ne!(
            crate::vc_hash_without_proof(&changed_anchor).unwrap(),
            crate::vc_hash_without_proof(&first.credential).unwrap()
        );
        assert_ne!(crate::vc_hash(&changed_anchor).unwrap(), first.vc_hash);
        assert!(
            crate::service_v2::verify_vc_issuer_signature_by_did_key(
                &changed_anchor,
                signer.signing_key_did(),
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn provider_finalization_uses_past_plan_times_without_wall_clock() {
        let mut input = provider_input(CredentialIssuanceKind::RecoveryInitial);
        input.proof_created = 1_700_000_000;
        input.expiration_date = "2024-01-01T00:00:00Z".into();
        let (authorized, registry) = authorize_fresh_input(&input, None);
        let plan =
            ProviderIdentityIssuancePlan::prepare(input, &authorized, registry.as_ref()).unwrap();
        let signer = provider_signer();
        let finalized = plan
            .finalize(
                "anchor:provider:past",
                &signer,
                authorized,
                registry.as_ref(),
            )
            .await
            .unwrap();
        assert_eq!(finalized.credential.issuance_date, "2023-11-14T22:13:20Z");
        assert_eq!(
            finalized.credential.expiration_date.as_deref(),
            Some("2024-01-01T00:00:00Z")
        );
        assert_eq!(
            finalized.credential.proof.as_ref().unwrap().created,
            1_700_000_000
        );
        assert_eq!(
            finalized.vc_anchor_payload_hash,
            plan.vc_anchor_payload_hash
        );
    }

    #[tokio::test]
    async fn provider_key_refresh_changes_only_proof_identity_and_final_hash() {
        let plan = provider_plan();
        let first_signer = provider_signer();
        let second_signer = SeedSigner::new(
            PROVIDER_SIGN_SEED_2,
            format!("{PROVIDER_SERVICE_ID}#provider-issuer-2"),
        );
        let first = finalize_fresh_plan(&plan, FRESH_ANCHOR_ID, &first_signer)
            .await
            .unwrap();
        let second = finalize_fresh_plan(&plan, FRESH_ANCHOR_ID, &second_signer)
            .await
            .unwrap();
        assert_eq!(first.vc_anchor_payload_hash, plan.vc_anchor_payload_hash);
        assert_eq!(second.vc_anchor_payload_hash, plan.vc_anchor_payload_hash);
        assert_eq!(
            anchor_payload_hash(&first.credential).unwrap(),
            anchor_payload_hash(&second.credential).unwrap()
        );
        assert_ne!(first.vc_hash, second.vc_hash);
        assert_ne!(
            first.proof_verification_method,
            second.proof_verification_method
        );
        assert_ne!(first.signing_key_did, second.signing_key_did);
        let mut stripped_first = first.credential.clone();
        stripped_first.proof = None;
        stripped_first.anchor_id = None;
        let mut stripped_second = second.credential.clone();
        stripped_second.proof = None;
        stripped_second.anchor_id = None;
        assert_eq!(stripped_first, stripped_second);
        assert_eq!(stripped_first, plan.planned_credential().unwrap());
    }

    #[tokio::test]
    async fn provider_finalization_rejects_plan_and_hash_mismatches_before_signing() {
        let plan = provider_plan();
        let signer = provider_signer();
        let mut changed_claims = plan.clone();
        changed_claims.claims.display_name = Some("Mallory".into());
        assert!(matches!(
            changed_claims.validate(),
            Err(IssuancePlanError::HashMismatch(_))
        ));
        let mut changed_hash = plan.clone();
        changed_hash.vc_anchor_payload_hash = digest(0xff);
        assert!(changed_hash.validate().is_err());
        let mut changed_metadata = plan.clone();
        changed_metadata.policy_id = "another.policy".into();
        assert!(matches!(
            changed_metadata.validate(),
            Err(IssuancePlanError::HashMismatch(_))
        ));
        let (claims_authorization, claims_registry) = fresh_authorization(&plan);
        let (hash_authorization, hash_registry) = fresh_authorization(&plan);
        let (metadata_authorization, metadata_registry) = fresh_authorization(&plan);
        assert!(
            changed_claims
                .finalize(
                    FRESH_ANCHOR_ID,
                    &signer,
                    claims_authorization,
                    claims_registry.as_ref(),
                )
                .await
                .is_err()
        );
        assert!(
            changed_hash
                .finalize(
                    FRESH_ANCHOR_ID,
                    &signer,
                    hash_authorization,
                    hash_registry.as_ref(),
                )
                .await
                .is_err()
        );
        assert!(
            changed_metadata
                .finalize(
                    FRESH_ANCHOR_ID,
                    &signer,
                    metadata_authorization,
                    metadata_registry.as_ref(),
                )
                .await
                .is_err()
        );
        let (valid_authorized, valid_registry) =
            authorize_fresh_input(&provider_input(CredentialIssuanceKind::Enrollment), None);
        let mut missing_recovery = provider_input(CredentialIssuanceKind::Enrollment);
        missing_recovery.claims.recovery_authority = None;
        assert!(
            ProviderIdentityIssuancePlan::prepare(
                missing_recovery,
                &valid_authorized,
                valid_registry.as_ref(),
            )
            .is_err()
        );
        let mut transition = provider_input(CredentialIssuanceKind::Enrollment);
        transition.claims.recovery_transition_digest = Some(digest(0x77));
        assert!(
            ProviderIdentityIssuancePlan::prepare(
                transition,
                &valid_authorized,
                valid_registry.as_ref(),
            )
            .is_err()
        );
        let mut too_long = provider_input(CredentialIssuanceKind::Enrollment);
        too_long.expiration_date = "2040-01-01T00:00:00Z".into();
        assert!(
            ProviderIdentityIssuancePlan::prepare(
                too_long,
                &valid_authorized,
                valid_registry.as_ref(),
            )
            .is_err()
        );
        let mut zero_created = provider_input(CredentialIssuanceKind::Enrollment);
        zero_created.proof_created = 0;
        assert!(
            ProviderIdentityIssuancePlan::prepare(
                zero_created,
                &valid_authorized,
                valid_registry.as_ref(),
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn provider_finalization_requires_a_valid_non_null_anchor_id() {
        let plan = provider_plan();
        let signer = provider_signer();
        for anchor_id in ["", " ", "anchor with space", &"x".repeat(513)] {
            assert!(matches!(
                finalize_fresh_plan(&plan, anchor_id, &signer).await,
                Err(IssuancePlanError::InvalidField {
                    field: "anchor_id",
                    ..
                })
            ));
        }
        let finalized = finalize_fresh_plan(&plan, FRESH_ANCHOR_ID, &signer)
            .await
            .unwrap();
        let mut missing_anchor = finalized.clone();
        missing_anchor.credential.anchor_id = None;
        assert!(plan.parse_finalized(&missing_anchor).is_err());
        let mut wrong_anchor = finalized;
        wrong_anchor.anchor_id = "anchor:other".into();
        assert!(plan.parse_finalized(&wrong_anchor).is_err());
    }

    #[tokio::test]
    async fn provider_receipt_fresh_and_renewal_preserve_the_exact_nine_field_wire() {
        let fresh_plan = provider_plan();
        let fresh_signer = provider_signer();
        let fresh = finalize_fresh_plan(&fresh_plan, FRESH_ANCHOR_ID, &fresh_signer)
            .await
            .unwrap();
        let fresh_receipt = fresh_plan.build_issuance_receipt(&fresh).unwrap();
        assert_eq!(fresh_receipt.profile, PERSON_IDENTITY_CREDENTIAL_PROFILE);
        assert_eq!(fresh_receipt.policy_id, "aimail.phase1.issuance-policy");
        assert_eq!(fresh_receipt.policy_version, 1);
        assert_eq!(fresh_receipt.issuance_reason, IssuanceReason::Fresh);
        assert!(fresh_receipt.predecessor.is_none());
        assert!(fresh_receipt.authorization_digest.is_none());
        assert_eq!(fresh_receipt.new_credential.vc_hash, fresh.vc_hash);
        assert_eq!(fresh_receipt.new_credential.issuer, PROVIDER_SERVICE_ID);
        assert_eq!(
            fresh_receipt.new_credential.credential_type,
            PERSON_IDENTITY_CREDENTIAL_TYPE
        );
        assert_eq!(
            fresh_receipt.new_anchor,
            Some(IssuanceAnchorRef {
                anchor_id: FRESH_ANCHOR_ID.into(),
                payload_hash: Some(fresh_plan.vc_anchor_payload_hash.clone()),
            })
        );
        assert_eq!(fresh_receipt.effective_valid_until, Some(1_893_456_000));
        let fresh_value = serde_json::to_value(&fresh_receipt).unwrap();
        let fresh_keys: BTreeSet<&str> = fresh_value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            fresh_keys,
            BTreeSet::from([
                "profile",
                "policy_id",
                "policy_version",
                "issuance_reason",
                "predecessor",
                "authorization_digest",
                "new_credential",
                "new_anchor",
                "effective_valid_until",
            ])
        );
        assert_eq!(fresh_value["predecessor"], Value::Null);
        assert_eq!(fresh_value["authorization_digest"], Value::Null);
        assert_eq!(
            fresh_value["issuance_reason"],
            Value::String("fresh".into())
        );
        assert_eq!(fresh_value["new_credential"]["vc_hash"], fresh.vc_hash);
        assert!(
            !fresh_value["new_credential"]["vc_hash"]
                .as_str()
                .unwrap()
                .starts_with("blake2b:")
        );
        assert_eq!(
            fresh_value["new_anchor"]["payload_hash"],
            fresh_plan.vc_anchor_payload_hash
        );
        assert_eq!(
            serde_json::to_string(&fresh_receipt).unwrap(),
            PROVIDER_FRESH_RECEIPT_JSON
        );

        let renewal_plan = renewal_plan().await;
        let (renewal_authorized, renewal_registry) = renewal_authorization(&renewal_plan).await;
        let renewal_signer = provider_signer();
        let renewal = renewal_plan
            .finalize(
                RENEWAL_ANCHOR_ID,
                &renewal_signer,
                renewal_authorized,
                renewal_registry.as_ref(),
            )
            .await
            .unwrap();
        let renewal_receipt = renewal_plan.build_issuance_receipt(&renewal).unwrap();
        assert_eq!(renewal_receipt.issuance_reason, IssuanceReason::Renewal);
        assert_eq!(
            renewal_receipt.predecessor,
            Some(PredecessorCredentialRef {
                vc_hash: "ab".repeat(32),
                anchor_id: "anchor:provider:previous".into(),
                issuer: PROVIDER_SERVICE_ID.into(),
            })
        );
        assert_eq!(
            renewal_receipt.authorization_digest,
            Some(
                provider_credential_reissue_authorization_digest(
                    &ProviderCredentialReissueAuthorizationInput {
                        provider_id: PROVIDER_ID.into(),
                        person_id: PERSON_ID.into(),
                        pcs_identity_digest: pcs_identity_digest(&pcs()).unwrap(),
                        previous_credential_vc_hash: format!("blake2b:{}", "ab".repeat(32)),
                        reason: ProviderCredentialReissueReason::ProviderCurrentness,
                    }
                )
                .unwrap()
            )
        );
        assert_eq!(renewal_receipt.new_credential.vc_hash, renewal.vc_hash);
        assert_eq!(
            renewal_receipt.authorization_digest.as_deref(),
            Some(PROVIDER_RENEWAL_AUTH_DIGEST)
        );
        assert_eq!(
            renewal_plan.vc_anchor_payload_hash,
            PROVIDER_RENEWAL_PAYLOAD_HASH
        );
        assert_eq!(renewal.vc_hash, PROVIDER_RENEWAL_VC_HASH);
        assert_eq!(renewal_receipt.effective_valid_until, Some(1_893_456_000));
        assert_eq!(
            renewal_receipt.new_anchor.as_ref().unwrap().anchor_id,
            RENEWAL_ANCHOR_ID
        );
        let renewal_value = serde_json::to_value(&renewal_receipt).unwrap();
        assert_eq!(
            renewal_value.as_object().unwrap().len(),
            fresh_value.as_object().unwrap().len()
        );
        assert!(renewal_value["predecessor"].is_object());
        assert!(renewal_value["authorization_digest"].is_string());
        assert_eq!(
            serde_json::to_string(&renewal_receipt).unwrap(),
            PROVIDER_RENEWAL_RECEIPT_JSON
        );

        let mut tampered = fresh.clone();
        tampered.credential.credential_subject["display_name"] = json!("Mallory");
        assert!(fresh_plan.build_issuance_receipt(&tampered).is_err());
        let mut no_anchor = fresh;
        no_anchor.credential.anchor_id = None;
        assert!(fresh_plan.build_issuance_receipt(&no_anchor).is_err());
    }

    #[tokio::test]
    async fn credential_issuer_adapter_is_compatible_with_finalization() {
        let plan = provider_plan();
        let signer_key = key(&PROVIDER_SIGN_SEED);
        let adapter = CredentialIssuerSigner::new(
            Arc::new(SeedCredentialIssuer {
                seed: PROVIDER_SIGN_SEED,
                did: PROVIDER_SERVICE_ID.into(),
                method: format!("{PROVIDER_SERVICE_ID}#provider-issuer"),
            }),
            signer_key.clone(),
        )
        .unwrap();
        let finalized = finalize_fresh_plan(&plan, FRESH_ANCHOR_ID, &adapter)
            .await
            .unwrap();
        assert_eq!(finalized.signing_key_did, signer_key);
        assert_eq!(
            finalized.proof_verification_method,
            format!("{PROVIDER_SERVICE_ID}#provider-issuer")
        );
        assert_eq!(
            finalized.vc_anchor_payload_hash,
            plan.vc_anchor_payload_hash
        );
        plan.parse_finalized(&finalized).unwrap();
    }

    #[test]
    fn relationship_plan_is_deterministic_closed_and_fixes_proof_identity() {
        let first = relationship_plan();
        let second = relationship_plan();
        assert_eq!(first, second);
        assert_eq!(
            first.canonical_plan_json().unwrap(),
            second.canonical_plan_json().unwrap()
        );
        assert_eq!(
            first.canonical_plan_digest().unwrap(),
            second.canonical_plan_digest().unwrap()
        );
        assert_eq!(
            first.canonical_plan_digest().unwrap(),
            RELATIONSHIP_PLAN_DIGEST
        );
        assert_eq!(first.vc_anchor_payload_hash, RELATIONSHIP_PAYLOAD_HASH);
        assert_eq!(
            ServiceRelationshipV2IssuancePlan::from_plan_json(
                &first.canonical_plan_json().unwrap()
            )
            .unwrap(),
            first
        );
        let value: Value = serde_json::from_str(&first.canonical_plan_json().unwrap()).unwrap();
        assert!(value.get("anchor_id").is_none());
        assert!(value.get("proof").is_none());
        assert_eq!(value["credential_profile"], RELATIONSHIP_V2_PROFILE);
        assert_eq!(value["proof_verification_method"], SERVICE_METHOD);
        assert_eq!(value["proof_signing_key_did"], key(&SERVICE_SIGN_SEED));
        assert_eq!(value["proof_created"], RELATIONSHIP_CONFIRMED_AT);
        assert_eq!(
            value["planned_issuance_date"],
            crate::vc::rfc3339_utc(RELATIONSHIP_CONFIRMED_AT)
        );
        assert_eq!(
            value["planned_expiration_date"],
            crate::vc::rfc3339_utc(RELATIONSHIP_VALID_UNTIL)
        );
        assert_eq!(
            value["relationship_issuance_id"],
            service_relationship_issuance_id(
                &relationship_claims()
                    .relationship_issuance_id_input()
                    .unwrap()
            )
            .unwrap()
        );
        assert_eq!(
            value["anchor_idempotency_key"],
            service_relationship_anchor_idempotency_key(&first.relationship_issuance_id).unwrap()
        );
        let planned = first.planned_credential().unwrap();
        assert!(planned.proof.is_none());
        assert!(planned.anchor_id.is_none());
        assert!(planned.host_proof.is_none());
        assert_eq!(
            anchor_payload_hash(&planned).unwrap(),
            first.vc_anchor_payload_hash
        );
    }

    #[test]
    fn relationship_plan_closed_json_rejects_unknown_and_null_fields() {
        let plan = relationship_plan();
        let value = serde_json::to_value(&plan).unwrap();
        let mut unknown = value.clone();
        unknown["extra"] = json!("field");
        assert!(ServiceRelationshipV2IssuancePlan::from_plan_json(&unknown.to_string()).is_err());
        let mut null_status = value.clone();
        null_status["credential_status"] = Value::Null;
        assert!(
            ServiceRelationshipV2IssuancePlan::from_plan_json(&null_status.to_string()).is_err()
        );
        let mut null_proof_method = value;
        null_proof_method["proof_verification_method"] = Value::Null;
        assert!(
            ServiceRelationshipV2IssuancePlan::from_plan_json(&null_proof_method.to_string())
                .is_err()
        );
    }

    #[tokio::test]
    async fn relationship_finalization_produces_exact_v2_vc_with_fixed_proof_identity() {
        let plan = relationship_plan();
        let signer = relationship_signer();
        let first = plan
            .finalize(RELATIONSHIP_ANCHOR_ID, &signer)
            .await
            .unwrap();
        let second = plan
            .finalize(RELATIONSHIP_ANCHOR_ID, &signer)
            .await
            .unwrap();
        assert_eq!(first, second);
        assert_eq!(
            first.exact_credential_json().unwrap(),
            second.exact_credential_json().unwrap()
        );
        let typed = plan.parse_finalized(&first).unwrap();
        assert_eq!(typed.claims(), &plan.claims);
        assert_eq!(typed.anchor_id(), RELATIONSHIP_ANCHOR_ID);
        assert_eq!(typed.credential().issuer, SERVICE_ID);
        assert_eq!(
            typed.credential().types.last().unwrap(),
            "PersonServiceRelationshipVC"
        );
        assert_eq!(
            typed.credential().issuance_date,
            crate::vc::rfc3339_utc(RELATIONSHIP_CONFIRMED_AT)
        );
        assert_eq!(
            typed.credential().expiration_date.as_deref(),
            Some(crate::vc::rfc3339_utc(RELATIONSHIP_VALID_UNTIL).as_str())
        );
        let proof = typed.credential().proof.as_ref().unwrap();
        assert_eq!(proof.type_, ISSUED_VC_PROOF_TYPE);
        assert_eq!(proof.created, RELATIONSHIP_CONFIRMED_AT);
        assert_eq!(proof.verification_method, SERVICE_METHOD);
        assert_eq!(first.proof_verification_method, SERVICE_METHOD);
        assert_eq!(first.signing_key_did, key(&SERVICE_SIGN_SEED));
        assert_eq!(first.vc_anchor_payload_hash, plan.vc_anchor_payload_hash);
        assert_eq!(
            typed.anchor_payload_hash().unwrap(),
            plan.vc_anchor_payload_hash
        );
        assert_eq!(first.vc_hash, RELATIONSHIP_VC_HASH);
        assert_eq!(typed.vc_hash_prefixed().unwrap(), first.vc_hash_prefixed());
        typed
            .verify_issuer_proof_signature_by_did_key(&key(&SERVICE_SIGN_SEED))
            .unwrap();
        assert_eq!(
            crate::anchor_payload_hash(typed.credential()).unwrap(),
            plan.vc_anchor_payload_hash
        );

        let mut changed_anchor = typed.credential().clone();
        changed_anchor.anchor_id = Some("anchor:service:different".into());
        assert_ne!(crate::vc_hash(&changed_anchor).unwrap(), first.vc_hash);
        assert_eq!(
            crate::anchor_payload_hash(&changed_anchor).unwrap(),
            plan.vc_anchor_payload_hash
        );
        assert!(
            crate::service_v2::verify_vc_issuer_signature_by_did_key(
                &changed_anchor,
                &key(&SERVICE_SIGN_SEED)
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn relationship_finalization_rejects_rotated_method_or_key() {
        let plan = relationship_plan();
        let attacker = key(&[0x51; 32]);
        let mut unrelated = relationship_input();
        unrelated.proof_verification_method = format!("{attacker}#key-1");
        unrelated.proof_signing_key_did = attacker.clone();
        assert!(ServiceRelationshipV2IssuancePlan::prepare(unrelated).is_err());
        let mut tampered_plan = plan.clone();
        tampered_plan.proof_verification_method = format!("{attacker}#key-1");
        tampered_plan.proof_signing_key_did = attacker;
        tampered_plan.plan_checksum = tampered_plan.compute_plan_checksum().unwrap();
        assert!(tampered_plan.validate().is_err());
        assert!(
            ServiceRelationshipV2IssuancePlan::from_plan_json(
                &serde_json::to_string(&tampered_plan).unwrap()
            )
            .is_err()
        );
        let mut unrelated_controller = relationship_input();
        unrelated_controller.proof_verification_method =
            "did:web:other-service.example#issuer".into();
        assert!(ServiceRelationshipV2IssuancePlan::prepare(unrelated_controller).is_err());
        let wrong_method =
            SeedSigner::new(SERVICE_SIGN_SEED, "did:web:service.example#rotated-issuer");
        assert!(matches!(
            plan.finalize(RELATIONSHIP_ANCHOR_ID, &wrong_method).await,
            Err(IssuancePlanError::InvalidField {
                field: "signer.verification_method",
                ..
            })
        ));
        let wrong_key = SeedSigner::new([0x42; 32], SERVICE_METHOD);
        assert!(matches!(
            plan.finalize(RELATIONSHIP_ANCHOR_ID, &wrong_key).await,
            Err(IssuancePlanError::InvalidField {
                field: "signer.signing_key_did",
                ..
            })
        ));
        assert_eq!(plan.proof_verification_method, SERVICE_METHOD);
        assert_eq!(plan.proof_signing_key_did, key(&SERVICE_SIGN_SEED));
        let mut changed = plan.clone();
        changed.proof_signing_key_did = key(&[0x42; 32]);
        assert!(matches!(
            changed.validate(),
            Err(IssuancePlanError::HashMismatch(_))
        ));
    }

    #[tokio::test]
    async fn relationship_finalization_rejects_plan_hash_tampering() {
        let plan = relationship_plan();
        let signer = relationship_signer();
        let mut changed = plan.clone();
        changed.claims.confirmation_hash = digest(0xaa);
        assert!(matches!(
            changed.validate(),
            Err(IssuancePlanError::HashMismatch(_))
        ));
        assert!(
            changed
                .finalize(RELATIONSHIP_ANCHOR_ID, &signer)
                .await
                .is_err()
        );
        let mut changed_hash = plan.clone();
        changed_hash.vc_anchor_payload_hash = digest(0xee);
        assert!(changed_hash.validate().is_err());
        assert!(
            changed_hash
                .finalize(RELATIONSHIP_ANCHOR_ID, &signer)
                .await
                .is_err()
        );
        assert!(matches!(
            plan.finalize("", &signer).await,
            Err(IssuancePlanError::InvalidField {
                field: "anchor_id",
                ..
            })
        ));
    }

    #[tokio::test]
    async fn relationship_plan_address_scope_claims_and_issuance_id_are_plan_fixed() {
        let mut claims = relationship_claims();
        let address = "user@example.com".to_string();
        let address_nonce = nonce(0x21);
        let address_host_binding_hash = digest(0x91);
        let email_binding_anchor_id = "anchor:email:1".to_string();
        let email_binding_vc_hash = digest(0x92);
        let gateway_service_id = "did:web:gateway.example".to_string();
        let gateway_address_evidence_hash = digest(0x93);
        claims.scope = PersonRelationshipScope::Address;
        claims.address = Some(address.clone());
        claims.address_evidence_nonce = Some(address_nonce.clone());
        claims.address_host_binding_hash = Some(address_host_binding_hash.clone());
        claims.email_binding_anchor_id = Some(email_binding_anchor_id.clone());
        claims.email_binding_vc_hash = Some(email_binding_vc_hash.clone());
        claims.gateway_service_id = Some(gateway_service_id.clone());
        claims.gateway_address_evidence_hash = Some(gateway_address_evidence_hash.clone());
        let mut consent = claims.person_consent.clone();
        consent.scope = PersonRelationshipScope::Address;
        consent.address = Some(address.clone());
        consent.address_evidence_nonce = Some(address_nonce.clone());
        consent.address_host_binding_hash = Some(address_host_binding_hash.clone());
        consent.email_binding_anchor_id = Some(email_binding_anchor_id.clone());
        consent.email_binding_vc_hash = Some(email_binding_vc_hash.clone());
        consent.gateway_service_id = Some(gateway_service_id.clone());
        consent.gateway_address_evidence_hash = Some(gateway_address_evidence_hash.clone());
        consent.signature = "00".repeat(64);
        let consent = consent.sign(&PERSON_A_SEED).unwrap();
        claims.person_consent = consent;
        claims.person_consent_hash = claims.person_consent.consent_hash().unwrap();
        claims.validate().unwrap();

        let plan =
            ServiceRelationshipV2IssuancePlan::prepare(ServiceRelationshipV2IssuancePlanInput {
                claims: claims.clone(),
                proof_verification_method: SERVICE_METHOD.to_string(),
                proof_signing_key_did: key(&SERVICE_SIGN_SEED),
                credential_status: None,
                anchor: IssuedVcAnchorFields::issued_vc(0),
            })
            .unwrap();
        let issuance_input = claims.relationship_issuance_id_input().unwrap();
        assert_eq!(
            issuance_input.address_host_binding_hash.as_deref(),
            Some(address_host_binding_hash.as_str())
        );
        assert_eq!(
            issuance_input.email_binding_anchor_id.as_deref(),
            Some(email_binding_anchor_id.as_str())
        );
        assert_eq!(
            issuance_input.gateway_service_id.as_deref(),
            Some(gateway_service_id.as_str())
        );
        let planned = plan.planned_credential().unwrap();
        let subject = planned.credential_subject.as_object().unwrap();
        assert_eq!(subject["scope"], "address");
        assert_eq!(subject["address"], address);
        assert_eq!(subject["address_evidence_nonce"], address_nonce);
        assert_eq!(
            subject["address_host_binding_hash"],
            address_host_binding_hash
        );
        assert_eq!(subject["email_binding_anchor_id"], email_binding_anchor_id);
        assert_eq!(subject["email_binding_vc_hash"], email_binding_vc_hash);
        assert_eq!(subject["gateway_service_id"], gateway_service_id);
        assert_eq!(
            subject["gateway_address_evidence_hash"],
            gateway_address_evidence_hash
        );
        assert_ne!(
            plan.vc_anchor_payload_hash,
            relationship_plan().vc_anchor_payload_hash
        );

        let finalized = plan
            .finalize(RELATIONSHIP_ANCHOR_ID, &relationship_signer())
            .await
            .unwrap();
        let typed = plan.parse_finalized(&finalized).unwrap();
        assert_eq!(typed.claims(), &claims);
        assert_eq!(typed.claims().scope, PersonRelationshipScope::Address);
        assert_eq!(typed.claims().address.as_deref(), Some(address.as_str()));
    }
}
