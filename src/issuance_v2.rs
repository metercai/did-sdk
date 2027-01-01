//! Unified issuance v2: Fresh and Reissue are one policy-governed issuance path.
//!
//! Reissue is not a recovery side-door. It is ordinary credential issuance whose
//! [`IssuanceOrigin`] is `Reissue` rather than `Fresh`. The same
//! [`IssuancePolicyContextV2`] builder, issuer policy gate, signing mechanics and
//! [`IssuanceReceipt`] apply to both origins. Profile-specific evaluators plug
//! into [`ProfileReissueDispatcher`] through [`ReissueValidator`].
//!
//! This module is additive and deliberately does not replace the legacy
//! `DidSdk::issue_service_vc` API. A v2 issuance can only be performed with an
//! [`AuthorizedIssuance`] produced by a dispatcher after a required, registered
//! issuer policy allowed it.

#![allow(missing_docs)]

use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::host::HostRef;
pub use crate::issuance_policy::IssuanceReason;
use crate::issuance_policy::{
    IssuancePolicyContext, IssuancePolicyError, IssuancePolicyRef, IssuancePolicyRegistry,
    requested_valid_until_from_rfc3339,
};
use crate::keyvault_core::crypto::blake2::blake2b256;
use crate::keyvault_core::sd::canonical_json;
use crate::migration::PersonHostMigrationGrant;
use crate::vc::{ServiceCredentialRequest, ServiceIssuedCredential};
use crate::{
    CredentialAnchorProvider, CredentialFormat, CredentialIssuer, CredentialKind, DidSdk,
    DidSdkError, EMAIL_BINDING_VC_PROFILE, EMAIL_BINDING_VC_TYPE, VerifiableCredential,
};

/// Domain separation for the digest of a complete signed Host-migration grant.
pub const HOST_MIGRATION_GRANT_DIGEST_DOMAIN: &[u8] =
    b"aimail.issuance-v2.host-migration-grant-digest/v1";

/// The predecessor credential replaced by a Reissue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PredecessorCredentialRef {
    /// Full predecessor credential hash (`vc_hash`, 64 lowercase hex characters).
    pub vc_hash: String,
    /// Top-level predecessor anchor id.
    pub anchor_id: String,
    /// Issuer DID of the predecessor credential. Reissue must keep the same issuer.
    pub issuer: String,
}

impl PredecessorCredentialRef {
    /// Builds and validates a predecessor reference.
    pub fn new(
        vc_hash: impl Into<String>,
        anchor_id: impl Into<String>,
        issuer: impl Into<String>,
    ) -> Result<Self, IssuanceV2Error> {
        let value = Self {
            vc_hash: vc_hash.into(),
            anchor_id: anchor_id.into(),
            issuer: issuer.into(),
        };
        value.validate()?;
        Ok(value)
    }

    /// Validates the hash, anchor id and issuer DID shapes.
    pub fn validate(&self) -> Result<(), IssuanceV2Error> {
        crate::validate_hex_hash_field("predecessor.vc_hash", &self.vc_hash)
            .map_err(|error| IssuanceV2Error::InvalidPredecessor(error.to_string()))?;
        crate::validate_field("predecessor.anchor_id", &self.anchor_id)
            .map_err(|error| IssuanceV2Error::InvalidPredecessor(error.to_string()))?;
        crate::validate_did_field("predecessor.issuer", &self.issuer)
            .map_err(|error| IssuanceV2Error::InvalidPredecessor(error.to_string()))?;
        Ok(())
    }
}

/// The authorization and predecessor evidence for a Reissue origin.
///
/// `authorization_digest` binds the complete authorization evidence. For
/// `HostMigrationReissue`, use [`Self::from_host_migration_grant`] (or
/// [`host_migration_grant_digest`]) so it is the domain-separated digest of the
/// complete signed grant and `migration_id`/`expected_new_host` are copied from
/// that grant. `ClaimUpgrade` and `Renewal` use their own evidence digest and
/// must not carry Host-migration-only fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReissueAuthorization {
    /// Why the predecessor is being replaced. Never `Fresh`/legacy `Ordinary`.
    pub reason: IssuanceReason,
    /// Exact predecessor credential and anchor being replaced.
    pub predecessor: PredecessorCredentialRef,
    /// Digest of the complete signed grant or other reason-specific evidence.
    pub authorization_digest: String,
    /// Host-migration grant id. Required exactly for `HostMigrationReissue`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration_id: Option<String>,
    /// New Host target from the Host-migration grant. Required exactly for
    /// `HostMigrationReissue`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_new_host: Option<HostRef>,
}

impl ReissueAuthorization {
    /// Validates reason-specific fields and the evidence digest shape.
    pub fn validate(&self) -> Result<(), IssuanceV2Error> {
        self.predecessor.validate()?;
        crate::validate_blake2b_hash_field(
            "authorization.authorization_digest",
            &self.authorization_digest,
        )
        .map_err(|error| IssuanceV2Error::InvalidAuthorization(error.to_string()))?;
        match self.reason {
            IssuanceReason::HostMigrationReissue => {
                let migration_id = self.migration_id.as_deref().ok_or_else(|| {
                    IssuanceV2Error::InvalidAuthorization(
                        "HostMigrationReissue requires migration_id".into(),
                    )
                })?;
                crate::validate_field("authorization.migration_id", migration_id)
                    .map_err(|error| IssuanceV2Error::InvalidAuthorization(error.to_string()))?;
                let expected_new_host = self.expected_new_host.as_ref().ok_or_else(|| {
                    IssuanceV2Error::InvalidAuthorization(
                        "HostMigrationReissue requires expected_new_host".into(),
                    )
                })?;
                expected_new_host
                    .validate()
                    .map_err(|error| IssuanceV2Error::InvalidAuthorization(error.to_string()))?;
            }
            IssuanceReason::ClaimUpgrade | IssuanceReason::Renewal => {
                if self.migration_id.is_some() || self.expected_new_host.is_some() {
                    return Err(IssuanceV2Error::InvalidAuthorization(
                        "migration_id/expected_new_host are only valid for HostMigrationReissue"
                            .into(),
                    ));
                }
            }
            IssuanceReason::Fresh | IssuanceReason::Ordinary => {
                return Err(IssuanceV2Error::InvalidAuthorization(format!(
                    "reason {:?} is not a reissue reason",
                    self.reason
                )));
            }
        }
        Ok(())
    }

    /// Builds a Host-migration reissue authorization from explicit fields.
    pub fn host_migration(
        predecessor: PredecessorCredentialRef,
        migration_id: impl Into<String>,
        grant_digest: impl Into<String>,
        expected_new_host: HostRef,
    ) -> Result<Self, IssuanceV2Error> {
        let value = Self {
            reason: IssuanceReason::HostMigrationReissue,
            predecessor,
            authorization_digest: grant_digest.into(),
            migration_id: Some(migration_id.into()),
            expected_new_host: Some(expected_new_host),
        };
        value.validate()?;
        Ok(value)
    }

    /// Builds a Host-migration authorization whose digest, migration id and new
    /// Host target are derived from the complete signed grant.
    pub fn from_host_migration_grant(
        predecessor: PredecessorCredentialRef,
        grant: &PersonHostMigrationGrant,
    ) -> Result<Self, IssuanceV2Error> {
        let expected_new_host = HostRef {
            host_id: grant.new_host.host_id.clone(),
            host_key_binding_hash: grant.new_host.host_key_binding_hash.clone(),
        };
        let grant_digest = host_migration_grant_digest(grant)?;
        Self::host_migration(
            predecessor,
            grant.migration_id.clone(),
            grant_digest,
            expected_new_host,
        )
    }

    /// Builds a ClaimUpgrade authorization from its evidence digest.
    pub fn claim_upgrade(
        predecessor: PredecessorCredentialRef,
        evidence_digest: impl Into<String>,
    ) -> Result<Self, IssuanceV2Error> {
        let value = Self {
            reason: IssuanceReason::ClaimUpgrade,
            predecessor,
            authorization_digest: evidence_digest.into(),
            migration_id: None,
            expected_new_host: None,
        };
        value.validate()?;
        Ok(value)
    }

    /// Builds a Renewal authorization from its evidence digest.
    pub fn renewal(
        predecessor: PredecessorCredentialRef,
        evidence_digest: impl Into<String>,
    ) -> Result<Self, IssuanceV2Error> {
        let value = Self {
            reason: IssuanceReason::Renewal,
            predecessor,
            authorization_digest: evidence_digest.into(),
            migration_id: None,
            expected_new_host: None,
        };
        value.validate()?;
        Ok(value)
    }
}

/// Domain-separated digest of a complete Host-migration grant, including its
/// signatures. Callers may persist this value with the issuance receipt.
pub fn host_migration_grant_digest(
    grant: &PersonHostMigrationGrant,
) -> Result<String, IssuanceV2Error> {
    grant
        .validate_structure()
        .map_err(|error| IssuanceV2Error::InvalidAuthorization(error.to_string()))?;
    let value = serde_json::to_value(grant)
        .map_err(|error| IssuanceV2Error::InvalidAuthorization(error.to_string()))?;
    let mut input = Vec::new();
    input.extend_from_slice(HOST_MIGRATION_GRANT_DIGEST_DOMAIN);
    input.push(b'\n');
    input.extend_from_slice(canonical_json(&value).as_bytes());
    input.push(b'\n');
    Ok(format!("blake2b:{}", hex::encode(blake2b256(&input))))
}

/// Why an issuance is happening. `Fresh` is ordinary first issuance; the other
/// variants are Reissue reasons. The legacy `Ordinary` value is kept only for
/// the pre-v2 API; v2 never emits it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IssuanceOrigin {
    /// First issuance of a credential with no predecessor.
    Fresh,
    /// Replacement issuance with standard predecessor and authorization evidence.
    Reissue {
        /// Reason and evidence for replacing the predecessor.
        authorization: ReissueAuthorization,
    },
}

impl IssuanceOrigin {
    /// Builds and validates a Reissue origin.
    pub fn reissue(authorization: ReissueAuthorization) -> Result<Self, IssuanceV2Error> {
        let origin = Self::Reissue { authorization };
        origin.validate()?;
        Ok(origin)
    }

    /// Returns the canonical v2 issuance reason.
    pub fn reason(&self) -> IssuanceReason {
        match self {
            Self::Fresh => IssuanceReason::Fresh,
            Self::Reissue { authorization } => authorization.reason,
        }
    }

    /// Predecessor reference, present exactly for Reissue.
    pub fn predecessor(&self) -> Option<&PredecessorCredentialRef> {
        match self {
            Self::Fresh => None,
            Self::Reissue { authorization } => Some(&authorization.predecessor),
        }
    }

    /// Reissue authorization, present exactly for Reissue.
    pub fn authorization(&self) -> Option<&ReissueAuthorization> {
        match self {
            Self::Fresh => None,
            Self::Reissue { authorization } => Some(authorization),
        }
    }

    /// Whether this is ordinary first issuance.
    pub fn is_fresh(&self) -> bool {
        matches!(self, Self::Fresh)
    }

    /// Whether this is replacement issuance.
    pub fn is_reissue(&self) -> bool {
        !self.is_fresh()
    }

    /// Validates the origin and all predecessor/authorization fields.
    pub fn validate(&self) -> Result<(), IssuanceV2Error> {
        match self {
            Self::Fresh => Ok(()),
            Self::Reissue { authorization } => authorization.validate(),
        }
    }
}

/// How a v2 issuance handles a top-level `anchor_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum IssuanceAnchorMode {
    /// A new top-level credential anchor is required. This is the default for
    /// Fresh and Reissue authorities: callers must supply a
    /// [`CredentialAnchorProvider`] and all non-exempt profiles fail closed
    /// when it is absent.
    #[default]
    NewAnchor,
    /// No new top-level anchor may be created. The credential retains a
    /// host-independent, already-created anchor referenced through
    /// `credentialStatus.anchorId`. This mode is accepted only for an explicit
    /// preserved-anchor allowlist (currently exactly EmailBindingVC).
    PreservedExisting,
}

impl IssuanceAnchorMode {
    /// Whether a new top-level anchor is required.
    #[must_use]
    pub fn is_new_anchor(&self) -> bool {
        matches!(self, Self::NewAnchor)
    }

    /// Whether the issuance preserves an existing profile anchor instead of
    /// creating a new top-level anchor.
    #[must_use]
    pub fn is_preserved_existing(&self) -> bool {
        matches!(self, Self::PreservedExisting)
    }
}

/// Whether a profile is explicitly allowed to use
/// [`IssuanceAnchorMode::PreservedExisting`].
///
/// The allowlist is deliberately narrow: EmailBindingVC points at its
/// host-independent EmailBinding fact anchor through `credentialStatus` and
/// must not acquire a new top-level `IssuedVc` anchor. Adding another profile
/// here is a security-relevant SDK change and must also define the matching
/// credentialStatus evidence check.
#[must_use]
pub fn profile_supports_preserved_anchor(profile: &str, credential_type: &str) -> bool {
    profile == EMAIL_BINDING_VC_PROFILE && credential_type == EMAIL_BINDING_VC_TYPE
}

/// A request to issue one W3C credential through the v2 pipeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuanceRequest {
    /// Issuer DID that must match the signing issuer and predecessor issuer.
    pub issuer: String,
    /// Exact issuer policy profile string.
    pub profile: String,
    /// Credential type (the last W3C VC type).
    pub credential_type: String,
    /// `credentialSubject` claims object. For Reissue intent this may be empty
    /// until the profile-specific validator produces the successor.
    pub claims: Value,
    /// Requested expiry in Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_valid_until: Option<u64>,
    /// Fresh or Reissue origin.
    pub origin: IssuanceOrigin,
    /// Whether to create a new top-level anchor or preserve an existing
    /// profile anchor referenced by `credentialStatus`. Defaults to
    /// [`IssuanceAnchorMode::NewAnchor`].
    #[serde(default, skip_serializing_if = "IssuanceAnchorMode::is_new_anchor")]
    pub anchor_mode: IssuanceAnchorMode,
    /// Selective-disclosure claim names.
    #[serde(default)]
    pub disclosable: Vec<String>,
    /// Optional standard W3C credentialStatus object/array.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_status: Option<Value>,
}

impl IssuanceRequest {
    /// Builds a Fresh request.
    pub fn fresh(
        issuer: impl Into<String>,
        profile: impl Into<String>,
        credential_type: impl Into<String>,
        claims: Value,
        requested_valid_until: Option<u64>,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            profile: profile.into(),
            credential_type: credential_type.into(),
            claims,
            requested_valid_until,
            origin: IssuanceOrigin::Fresh,
            anchor_mode: IssuanceAnchorMode::NewAnchor,
            disclosable: Vec::new(),
            credential_status: None,
        }
    }

    /// Builds an empty Reissue intent. A profile validator supplies the
    /// successor credential type/claims.
    pub fn reissue_intent(
        issuer: impl Into<String>,
        profile: impl Into<String>,
        credential_type: impl Into<String>,
        authorization: ReissueAuthorization,
    ) -> Result<Self, IssuanceV2Error> {
        let value = Self {
            issuer: issuer.into(),
            profile: profile.into(),
            credential_type: credential_type.into(),
            claims: Value::Object(serde_json::Map::new()),
            requested_valid_until: None,
            origin: IssuanceOrigin::reissue(authorization)?,
            anchor_mode: IssuanceAnchorMode::NewAnchor,
            disclosable: Vec::new(),
            credential_status: None,
        };
        value.validate()?;
        Ok(value)
    }

    /// Sets the explicit anchor mode for this request.
    #[must_use]
    pub fn with_anchor_mode(mut self, anchor_mode: IssuanceAnchorMode) -> Self {
        self.anchor_mode = anchor_mode;
        self
    }

    /// Marks this request as preserving its existing profile anchor. The
    /// dispatcher still verifies the profile allowlist and credentialStatus
    /// evidence before authorization.
    #[must_use]
    pub fn preserving_existing_anchor(self) -> Self {
        self.with_anchor_mode(IssuanceAnchorMode::PreservedExisting)
    }

    /// Converts a legacy W3C service credential request into v2 metadata.
    pub fn from_service_credential_request(
        issuer: &str,
        request: ServiceCredentialRequest,
        origin: IssuanceOrigin,
    ) -> Result<Self, IssuanceV2Error> {
        let claims = crate::vc::canonicalize_json_object_keys(&request.credential_subject);
        let credential_status = request
            .credential_status
            .as_ref()
            .map(crate::vc::canonicalize_json_object_keys);
        let profile = claims
            .get("profile")
            .and_then(Value::as_str)
            .unwrap_or(request.credential_type.as_str())
            .to_string();
        let requested_valid_until = request
            .expiration_date
            .as_deref()
            .map(requested_valid_until_from_rfc3339)
            .transpose()
            .map_err(|error| IssuanceV2Error::InvalidRequest(error.to_string()))?;
        let value = Self {
            issuer: issuer.to_string(),
            profile,
            credential_type: request.credential_type,
            claims,
            requested_valid_until,
            origin,
            anchor_mode: IssuanceAnchorMode::NewAnchor,
            disclosable: request.disclosable,
            credential_status,
        };
        value.validate()?;
        Ok(value)
    }
    /// Converts v2 metadata back into the common service issuance request.
    pub fn to_service_credential_request(
        &self,
    ) -> Result<ServiceCredentialRequest, IssuanceV2Error> {
        Ok(ServiceCredentialRequest {
            credential_type: self.credential_type.clone(),
            credential_subject: self.claims.clone(),
            disclosable: self.disclosable.clone(),
            expiration_date: self.requested_valid_until.map(crate::vc::rfc3339_utc),
            credential_status: self.credential_status.clone(),
        })
    }

    /// Validates common request metadata and origin consistency.
    pub fn validate(&self) -> Result<(), IssuanceV2Error> {
        crate::validate_did_field("issuer", &self.issuer)
            .map_err(|error| IssuanceV2Error::InvalidRequest(error.to_string()))?;
        crate::validate_field("profile", &self.profile)
            .map_err(|error| IssuanceV2Error::InvalidRequest(error.to_string()))?;
        crate::validate_field("credential_type", &self.credential_type)
            .map_err(|error| IssuanceV2Error::InvalidRequest(error.to_string()))?;
        if !self.claims.is_object() {
            return Err(IssuanceV2Error::InvalidRequest(
                "claims must be a credentialSubject JSON object".into(),
            ));
        }
        self.origin.validate()?;
        if let Some(authorization) = self.origin.authorization() {
            if authorization.predecessor.issuer != self.issuer {
                return Err(IssuanceV2Error::InvalidAuthorization(format!(
                    "predecessor issuer {} must equal reissue issuer {}",
                    authorization.predecessor.issuer, self.issuer
                )));
            }
        }
        Ok(())
    }

    fn validate_profile_consistency(&self) -> Result<(), IssuanceV2Error> {
        let Some(profile) = self.claims.get("profile") else {
            if self.profile != self.credential_type {
                return Err(IssuanceV2Error::InvalidRequest(format!(
                    "profile {} must equal credential_type {} when claims carry no profile",
                    self.profile, self.credential_type
                )));
            }
            return Ok(());
        };
        if profile.as_str() != Some(self.profile.as_str()) {
            return Err(IssuanceV2Error::InvalidRequest(format!(
                "claims.profile must equal issuance profile {}",
                self.profile
            )));
        }
        Ok(())
    }
}

fn credential_status_anchor_id(status: Option<&Value>) -> Result<Option<&str>, IssuanceV2Error> {
    let invalid = |detail: &str| IssuanceV2Error::InvalidAnchorMode(detail.to_string());
    let Some(status) = status else {
        return Ok(None);
    };
    let entries: Vec<&Value> = match status {
        Value::Object(_) => vec![status],
        Value::Array(items) => items.iter().collect(),
        _ => {
            return Err(invalid(
                "credentialStatus must be a JSON object or array of objects",
            ));
        }
    };
    let mut anchor_ids = Vec::new();
    for entry in entries {
        let object = entry
            .as_object()
            .ok_or_else(|| invalid("credentialStatus entries must be JSON objects"))?;
        match object.get("anchorId") {
            None | Some(Value::Null) => {}
            Some(Value::String(anchor_id)) => {
                crate::validate_field("credentialStatus.anchorId", anchor_id)
                    .map_err(|error| IssuanceV2Error::InvalidAnchorMode(error.to_string()))?;
                anchor_ids.push(anchor_id.as_str());
            }
            Some(_) => {
                return Err(invalid("credentialStatus.anchorId must be a string"));
            }
        }
    }
    match anchor_ids.as_slice() {
        [] => Ok(None),
        [anchor_id] => Ok(Some(*anchor_id)),
        _ => Err(invalid(
            "preserved-anchor mode requires exactly one credentialStatus.anchorId",
        )),
    }
}

/// Validates that the request carries the explicit, allowlisted preserved-anchor evidence.
fn validate_preserved_anchor_request(request: &IssuanceRequest) -> Result<(), IssuanceV2Error> {
    if !profile_supports_preserved_anchor(&request.profile, &request.credential_type) {
        return Err(IssuanceV2Error::InvalidAnchorMode(format!(
            "preserved-anchor mode is not permitted for profile {} / type {}",
            request.profile, request.credential_type
        )));
    }
    if request.claims.get("profile").and_then(Value::as_str) != Some(EMAIL_BINDING_VC_PROFILE) {
        return Err(IssuanceV2Error::InvalidAnchorMode(
            "preserved-anchor mode requires credentialSubject.profile to match the profile".into(),
        ));
    }
    let anchor_id =
        credential_status_anchor_id(request.credential_status.as_ref())?.ok_or_else(|| {
            IssuanceV2Error::InvalidAnchorMode(
                "preserved-anchor mode requires credentialStatus.anchorId".into(),
            )
        })?;
    if let Some(authorization) = request.origin.authorization() {
        if authorization.predecessor.anchor_id != anchor_id {
            return Err(IssuanceV2Error::InvalidAnchorMode(
                "preserved credentialStatus.anchorId must equal the predecessor anchor_id".into(),
            ));
        }
    }
    Ok(())
}

/// Profile-specific successor supplied by a [`ReissueValidator`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReissueSuccessor {
    /// Replacement credential type.
    pub credential_type: String,
    /// Replacement credentialSubject claims, including its profile.
    pub claims: Value,
    /// Requested expiry in Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_valid_until: Option<u64>,
    /// Replacement selective-disclosure claim names.
    #[serde(default)]
    pub disclosable: Vec<String>,
    /// Replacement credentialStatus, when any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_status: Option<Value>,
}

impl ReissueSuccessor {
    /// Builds a plain successor (no selective disclosure or credential status).
    pub fn new(
        credential_type: impl Into<String>,
        claims: Value,
        requested_valid_until: Option<u64>,
    ) -> Self {
        Self {
            credential_type: credential_type.into(),
            claims,
            requested_valid_until,
            disclosable: Vec::new(),
            credential_status: None,
        }
    }
}

/// A profile-specific reissue validator. It consumes typed evidence (stored or
/// supplied as `Evidence`) and returns a fully validated successor. The
/// dispatcher adds the shared origin/predecessor checks and the mandatory
/// issuer-policy evaluation. Validators must not sign or treat an already
/// issued predecessor as a fresh authorization without the caller's replay
/// handling.
#[async_trait]
pub trait ReissueValidator {
    /// Typed evidence needed by this profile (anchors, grants, old bindings...).
    type Evidence;

    /// Exact issuer policy profile served by this validator.
    fn profile(&self) -> &str;

    /// Validates the proposed reissue and produces the successor claims.
    async fn validate(
        &self,
        request: &IssuanceRequest,
        authorization: &ReissueAuthorization,
        evidence: &Self::Evidence,
    ) -> Result<ReissueSuccessor, IssuanceV2Error>;
}

/// The v2 policy context: all legacy issuer policy inputs plus explicit origin,
/// predecessor, migration id, authorization/grant digest and expected new Host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuancePolicyContextV2 {
    policy_context: IssuancePolicyContext,
    origin: IssuanceOrigin,
}

impl IssuancePolicyContextV2 {
    /// Builds the context from explicit inputs and the v2 origin.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        issuer: impl Into<String>,
        profile: impl Into<String>,
        credential_type: impl Into<String>,
        claims: Value,
        requested_valid_until: Option<u64>,
        credential_kind: CredentialKind,
        credential_format: CredentialFormat,
        origin: IssuanceOrigin,
    ) -> Result<Self, IssuanceV2Error> {
        origin.validate()?;
        let mut policy_context = IssuancePolicyContext::new(
            issuer,
            profile,
            credential_type,
            claims,
            requested_valid_until,
            credential_kind,
            credential_format,
        );
        policy_context.issuance_reason = origin.reason();
        policy_context.predecessor = origin.predecessor().cloned();
        if let Some(authorization) = origin.authorization() {
            policy_context.migration_id = authorization.migration_id.clone();
            policy_context.authorization_digest = Some(authorization.authorization_digest.clone());
            policy_context.expected_new_host = authorization.expected_new_host.clone();
        }
        Ok(Self {
            policy_context,
            origin,
        })
    }

    /// Builds a W3C context directly from an issuance request.
    pub fn from_request(request: &IssuanceRequest) -> Result<Self, IssuanceV2Error> {
        Self::new(
            request.issuer.clone(),
            request.profile.clone(),
            request.credential_type.clone(),
            request.claims.clone(),
            request.requested_valid_until,
            CredentialKind::Vc,
            CredentialFormat::W3cVc,
            request.origin.clone(),
        )
    }

    /// The policy context evaluated by the existing issuer-policy registry.
    pub fn policy_context(&self) -> &IssuancePolicyContext {
        &self.policy_context
    }

    /// Consumes the v2 wrapper into its policy input.
    pub fn into_policy_context(self) -> IssuancePolicyContext {
        self.policy_context
    }

    /// V2 origin used to build this context.
    pub fn origin(&self) -> &IssuanceOrigin {
        &self.origin
    }

    /// Canonical v2 issuance reason.
    pub fn issuance_reason(&self) -> IssuanceReason {
        self.origin.reason()
    }

    /// Predecessor reference for Reissue.
    pub fn predecessor(&self) -> Option<&PredecessorCredentialRef> {
        self.policy_context.predecessor.as_ref()
    }

    /// Host-migration grant id for HostMigrationReissue.
    pub fn migration_id(&self) -> Option<&str> {
        self.policy_context.migration_id.as_deref()
    }

    /// Grant or reason-specific evidence digest for Reissue.
    pub fn grant_digest(&self) -> Option<&str> {
        self.policy_context.authorization_digest.as_deref()
    }

    /// Expected new Host for HostMigrationReissue.
    pub fn expected_new_host(&self) -> Option<&HostRef> {
        self.policy_context.expected_new_host.as_ref()
    }
}

/// Reference to a newly issued credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedCredentialRef {
    /// Full issued VC content hash (`vc_hash`, 64 lowercase hex characters).
    pub vc_hash: String,
    /// Issuer DID embedded in the credential.
    pub issuer: String,
    /// Last W3C credential type.
    pub credential_type: String,
}

/// Reference to the newly created anchor paired with a credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuanceAnchorRef {
    /// New anchor id.
    pub anchor_id: String,
    /// Anchor payload hash when the anchor provider supplied one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_hash: Option<String>,
}

/// Audit receipt for one successful v2 issuance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuanceReceipt {
    /// Exact issuer-policy profile.
    pub profile: String,
    /// Active policy id used for this issuance.
    pub policy_id: String,
    /// Active policy version used for this issuance.
    pub policy_version: u64,
    /// Fresh or Reissue reason.
    pub issuance_reason: IssuanceReason,
    /// Replaced predecessor, present exactly for Reissue.
    pub predecessor: Option<PredecessorCredentialRef>,
    /// Host-migration grant id, when applicable.
    pub migration_id: Option<String>,
    /// Grant or other reissue evidence digest, when applicable.
    pub authorization_digest: Option<String>,
    /// New Host target of a Host-migration reissue, when applicable.
    pub expected_new_host: Option<HostRef>,
    /// Newly issued credential reference.
    pub new_credential: IssuedCredentialRef,
    /// Newly created anchor, when the issuance path created one.
    pub new_anchor: Option<IssuanceAnchorRef>,
    /// Effective credential expiry after the policy cap.
    pub effective_valid_until: Option<u64>,
}

impl IssuanceReceipt {
    /// The resolved versioned policy reference.
    pub fn policy_ref(&self) -> IssuancePolicyRef {
        IssuancePolicyRef::new(self.policy_id.clone(), self.policy_version)
    }
}

/// Output of a v2 issuance: the signed credential plus its audit receipt.
#[derive(Debug, Clone)]
pub struct IssuanceResult {
    /// Signed credential, disclosures and anchor output.
    pub issued: ServiceIssuedCredential,
    /// Audit receipt for this issuance.
    pub receipt: IssuanceReceipt,
}

/// An issuance request that a required, registered issuer policy allowed.
///
/// Fields are private so downstream code cannot change claims or policy metadata
/// after evaluation. Create it only through [`ProfileReissueDispatcher`]. The
/// token is intentionally not cloneable: one policy authorization can sign at
/// most one credential unless the caller obtains a fresh authorization.
#[derive(Debug)]
pub struct AuthorizedIssuance {
    request: IssuanceRequest,
    policy_context: IssuancePolicyContextV2,
    policy: IssuancePolicyRef,
    max_valid_until: Option<u64>,
}

impl AuthorizedIssuance {
    /// Policy-authorized issuance request.
    pub fn request(&self) -> &IssuanceRequest {
        &self.request
    }

    /// Evaluated v2 policy context.
    pub fn policy_context(&self) -> &IssuancePolicyContextV2 {
        &self.policy_context
    }

    /// Resolved policy id/version that allowed this issuance.
    pub fn policy_ref(&self) -> &IssuancePolicyRef {
        &self.policy
    }

    /// Policy validity cap, if any.
    pub fn max_valid_until(&self) -> Option<u64> {
        self.max_valid_until
    }

    pub(crate) fn validate_anchor_supply(
        &self,
        has_anchor_provider: bool,
    ) -> Result<(), IssuanceV2Error> {
        match self.request.anchor_mode {
            IssuanceAnchorMode::NewAnchor => {
                if has_anchor_provider {
                    Ok(())
                } else {
                    Err(IssuanceV2Error::InvalidAnchorMode(
                        "new-anchor issuance requires a new credential anchor provider".into(),
                    ))
                }
            }
            IssuanceAnchorMode::PreservedExisting => {
                if has_anchor_provider {
                    return Err(IssuanceV2Error::InvalidAnchorMode(
                        "preserved-anchor issuance must not create a new top-level anchor".into(),
                    ));
                }
                validate_preserved_anchor_request(&self.request)
            }
        }
    }

    pub(crate) fn ensure_matches_service_request(
        &self,
        issuer_did: &str,
        credential_type: &str,
        credential_subject: &Value,
        requested_valid_until: Option<u64>,
        profile: &str,
    ) -> Result<(), IssuanceV2Error> {
        if self.request.issuer != issuer_did
            || self.request.credential_type != credential_type
            || &self.request.claims != credential_subject
            || self.request.requested_valid_until != requested_valid_until
            || self.request.profile != profile
        {
            return Err(IssuanceV2Error::InvalidRequest(
                "signing request does not match the policy-authorized issuance".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn build_receipt(
        &self,
        issued: &ServiceIssuedCredential,
    ) -> Result<IssuanceReceipt, IssuanceV2Error> {
        let credential = &issued.credential;
        let vc_hash = crate::vc::vc_hash(credential)
            .map_err(|error| IssuanceV2Error::Receipt(error.to_string()))?;
        let credential_type = credential
            .types
            .last()
            .cloned()
            .ok_or_else(|| IssuanceV2Error::Receipt("issued VC has no type".into()))?;
        let effective_valid_until = credential
            .expiration_date
            .as_deref()
            .map(requested_valid_until_from_rfc3339)
            .transpose()
            .map_err(|error| IssuanceV2Error::Receipt(error.to_string()))?;
        match self.request.anchor_mode {
            IssuanceAnchorMode::NewAnchor if issued.anchor_id.is_none() => {
                return Err(IssuanceV2Error::Receipt(
                    "new-anchor issuance completed without a top-level anchor".into(),
                ));
            }
            IssuanceAnchorMode::PreservedExisting if issued.anchor_id.is_some() => {
                return Err(IssuanceV2Error::Receipt(
                    "preserved-anchor issuance must not return a new top-level anchor".into(),
                ));
            }
            _ => {}
        }
        let authorization = self.request.origin.authorization();
        Ok(IssuanceReceipt {
            profile: self.request.profile.clone(),
            policy_id: self.policy.policy_id.clone(),
            policy_version: self.policy.version,
            issuance_reason: self.request.origin.reason(),
            predecessor: self.request.origin.predecessor().cloned(),
            migration_id: authorization.and_then(|value| value.migration_id.clone()),
            authorization_digest: authorization.map(|value| value.authorization_digest.clone()),
            expected_new_host: authorization.and_then(|value| value.expected_new_host.clone()),
            new_credential: IssuedCredentialRef {
                vc_hash,
                issuer: credential.issuer.clone(),
                credential_type,
            },
            new_anchor: issued.anchor_id.clone().map(|anchor_id| IssuanceAnchorRef {
                anchor_id,
                payload_hash: issued.anchor_payload_hash.clone(),
            }),
            effective_valid_until,
        })
    }
}

/// Shared dispatcher for Fresh and Reissue v2 issuance.
///
/// It owns the issuer's versioned policy registry. Both `authorize_fresh` and
/// `authorize_reissue` require an active, registered policy for the exact
/// profile; no-policy allow is not part of v2. A Reissue additionally requires
/// a profile-specific [`ReissueValidator`]. The returned opaque
/// [`AuthorizedIssuance`] is the only input accepted by
/// [`DidSdk::issue_authorized_v2`].
#[derive(Clone)]
pub struct ProfileReissueDispatcher {
    registry: Arc<IssuancePolicyRegistry>,
}

impl ProfileReissueDispatcher {
    /// Builds a dispatcher over an issuer policy registry.
    pub fn new(registry: Arc<IssuancePolicyRegistry>) -> Self {
        Self { registry }
    }

    /// Returns the registry used by this dispatcher.
    pub fn registry(&self) -> &Arc<IssuancePolicyRegistry> {
        &self.registry
    }

    /// Runs the shared Fresh pipeline: request validation, exact policy
    /// resolution and required policy evaluation.
    pub fn authorize_fresh(
        &self,
        request: IssuanceRequest,
    ) -> Result<AuthorizedIssuance, IssuanceV2Error> {
        if !request.origin.is_fresh() {
            return Err(IssuanceV2Error::InvalidOrigin(
                "authorize_fresh requires IssuanceOrigin::Fresh".into(),
            ));
        }
        request.validate()?;
        request.validate_profile_consistency()?;
        self.authorize_policy(request)
    }

    /// Runs the shared Reissue pipeline and then the same exact required policy
    /// evaluation as Fresh. The validator profile must exactly equal the
    /// request profile.
    pub async fn authorize_reissue<V: ReissueValidator + Sync>(
        &self,
        request: IssuanceRequest,
        validator: &V,
        evidence: &V::Evidence,
    ) -> Result<AuthorizedIssuance, IssuanceV2Error>
    where
        V::Evidence: Sync,
    {
        let authorization = request
            .origin
            .authorization()
            .ok_or_else(|| {
                IssuanceV2Error::InvalidOrigin(
                    "authorize_reissue requires IssuanceOrigin::Reissue".into(),
                )
            })?
            .clone();
        if validator.profile() != request.profile {
            return Err(IssuanceV2Error::ValidatorProfileMismatch {
                expected: request.profile.clone(),
                actual: validator.profile().to_string(),
            });
        }
        request.validate()?;
        let successor = validator
            .validate(&request, &authorization, evidence)
            .await?;
        let normalized = Self::normalize_successor(request, successor)?;
        self.authorize_policy(normalized)
    }

    fn normalize_successor(
        request: IssuanceRequest,
        successor: ReissueSuccessor,
    ) -> Result<IssuanceRequest, IssuanceV2Error> {
        crate::validate_field("successor.credential_type", &successor.credential_type)
            .map_err(|error| IssuanceV2Error::InvalidSuccessor(error.to_string()))?;
        if !successor.claims.is_object() {
            return Err(IssuanceV2Error::InvalidSuccessor(
                "successor.claims must be a JSON object".into(),
            ));
        }
        let normalized = IssuanceRequest {
            issuer: request.issuer,
            profile: request.profile,
            credential_type: successor.credential_type,
            claims: successor.claims,
            requested_valid_until: successor.requested_valid_until,
            origin: request.origin,
            anchor_mode: request.anchor_mode,
            disclosable: successor.disclosable,
            credential_status: successor.credential_status,
        };
        normalized.validate()?;
        normalized.validate_profile_consistency()?;
        Ok(normalized)
    }

    fn authorize_policy(
        &self,
        mut request: IssuanceRequest,
    ) -> Result<AuthorizedIssuance, IssuanceV2Error> {
        request.claims = crate::vc::canonicalize_json_object_keys(&request.claims);
        request.credential_status = request
            .credential_status
            .as_ref()
            .map(crate::vc::canonicalize_json_object_keys);
        if request.anchor_mode.is_preserved_existing() {
            validate_preserved_anchor_request(&request)?;
        }
        let policy_context = IssuancePolicyContextV2::from_request(&request)?;
        let (policy, max_valid_until) = self
            .registry
            .check_required(policy_context.policy_context())?;
        Ok(AuthorizedIssuance {
            request,
            policy_context,
            policy,
            max_valid_until,
        })
    }
}

/// Shared Host-migration checks used by the built-in profile adapters. The
/// profile evaluator remains authoritative for old credential/anchor facts;
/// this helper pins the v2 authorization and proposed successor identity to the
/// exact grant and predecessor.
#[allow(clippy::too_many_arguments)]
fn validate_host_migration_binding(
    request: &IssuanceRequest,
    authorization: &ReissueAuthorization,
    grant: &PersonHostMigrationGrant,
    old_anchor_id: &str,
    old_vc_hash: &str,
    old_issuer: &str,
    expected_profile: &str,
    expected_credential_type: &str,
    required_action: crate::migration::MigrationGrantAction,
) -> Result<(), IssuanceV2Error> {
    let reject = |detail: String| IssuanceV2Error::ReissueRejected(detail);
    if authorization.reason != IssuanceReason::HostMigrationReissue {
        return Err(reject(
            "Host-migration adapter requires reason HostMigrationReissue".into(),
        ));
    }
    if !grant.scope.contains(&required_action) {
        return Err(reject(format!(
            "migration grant scope does not include {required_action:?}"
        )));
    }
    if request.origin.authorization() != Some(authorization) {
        return Err(reject(
            "request origin does not carry the checked reissue authorization".into(),
        ));
    }
    if request.issuer != old_issuer || authorization.predecessor.issuer != old_issuer {
        return Err(reject(format!(
            "reissue issuer {} must equal predecessor issuer {old_issuer}",
            request.issuer
        )));
    }
    if request.profile != expected_profile || request.credential_type != expected_credential_type {
        return Err(reject(format!(
            "reissue request must be profile {expected_profile} / type {expected_credential_type}"
        )));
    }
    if authorization.predecessor.anchor_id != old_anchor_id {
        return Err(reject(format!(
            "authorization predecessor anchor {} does not match old anchor {old_anchor_id}",
            authorization.predecessor.anchor_id
        )));
    }
    if authorization.predecessor.vc_hash != old_vc_hash {
        return Err(reject(format!(
            "authorization predecessor vc_hash {} does not match old vc_hash {old_vc_hash}",
            authorization.predecessor.vc_hash
        )));
    }
    if authorization.migration_id.as_deref() != Some(grant.migration_id.as_str()) {
        return Err(reject(format!(
            "authorization migration_id does not match grant migration_id {}",
            grant.migration_id
        )));
    }
    let expected_new_host = HostRef {
        host_id: grant.new_host.host_id.clone(),
        host_key_binding_hash: grant.new_host.host_key_binding_hash.clone(),
    };
    if authorization.expected_new_host.as_ref() != Some(&expected_new_host) {
        return Err(reject(
            "authorization expected_new_host does not match grant.new_host".into(),
        ));
    }
    let expected_digest = host_migration_grant_digest(grant)?;
    if authorization.authorization_digest != expected_digest {
        return Err(reject(
            "authorization digest does not match the complete signed migration grant".into(),
        ));
    }
    Ok(())
}

/// Built-in Provider PersonIdentityCredential reissue validator adapter.
///
/// It calls [`DidSdk::evaluate_person_identity_reissue`] and pins the dispatch
/// authorization to that evaluated plan before returning canonical successor
/// claims. Replay (`AlreadyIssued`) is rejected here; the Provider must perform
/// its own ledger replay handling before requesting a new issuance.
pub struct PersonIdentityReissueValidator<'a> {
    sdk: &'a DidSdk,
    input: crate::migration::PersonIdentityReissueInput<'a>,
}

impl<'a> PersonIdentityReissueValidator<'a> {
    /// Wraps one typed Provider identity reissue input.
    pub fn new(sdk: &'a DidSdk, input: crate::migration::PersonIdentityReissueInput<'a>) -> Self {
        Self { sdk, input }
    }
}

#[async_trait]
impl ReissueValidator for PersonIdentityReissueValidator<'_> {
    type Evidence = ();

    fn profile(&self) -> &str {
        crate::profile::PERSON_IDENTITY_CREDENTIAL_PROFILE
    }

    async fn validate(
        &self,
        request: &IssuanceRequest,
        authorization: &ReissueAuthorization,
        _evidence: &Self::Evidence,
    ) -> Result<ReissueSuccessor, IssuanceV2Error> {
        let decision = self
            .sdk
            .evaluate_person_identity_reissue(&self.input)
            .await
            .map_err(|error| IssuanceV2Error::ReissueRejected(error.to_string()))?;
        let plan = match decision {
            crate::migration::PersonIdentityReissueDecision::Issue(plan) => plan,
            crate::migration::PersonIdentityReissueDecision::AlreadyIssued { .. } => {
                return Err(IssuanceV2Error::ReissueRejected(
                    "migration_id was already issued for this Person identity predecessor".into(),
                ));
            }
        };
        let old_issuer = self.input.old_credential.credential().issuer.as_str();
        validate_host_migration_binding(
            request,
            authorization,
            self.input.grant,
            &plan.old_anchor_id,
            &plan.old_vc_hash,
            old_issuer,
            crate::profile::PERSON_IDENTITY_CREDENTIAL_PROFILE,
            crate::PERSON_IDENTITY_CREDENTIAL_TYPE,
            crate::migration::MigrationGrantAction::ProviderIdentityReissue,
        )?;
        let successor_claims = person_identity_successor_claims(&plan.request, self.input.grant)?;
        let requested_valid_until = plan
            .request
            .expiration_date
            .as_deref()
            .map(requested_valid_until_from_rfc3339)
            .transpose()
            .map_err(|error| IssuanceV2Error::InvalidSuccessor(error.to_string()))?;
        Ok(ReissueSuccessor::new(
            crate::PERSON_IDENTITY_CREDENTIAL_TYPE,
            successor_claims,
            requested_valid_until,
        ))
    }
}

fn person_identity_successor_claims(
    request: &crate::PersonIdentityCredentialIssueRequest,
    grant: &PersonHostMigrationGrant,
) -> Result<Value, IssuanceV2Error> {
    let mut subject = serde_json::Map::new();
    subject.insert(
        "profile".into(),
        Value::String(crate::profile::PERSON_IDENTITY_CREDENTIAL_PROFILE.into()),
    );
    subject.insert(
        "person_id".into(),
        Value::String(request.person_id.as_str().to_string()),
    );
    subject.insert(
        "person_authority".into(),
        Value::String(request.person_authority.clone()),
    );
    subject.insert("host_id".into(), Value::String(request.host_id.clone()));
    if request.host_id != grant.new_host.host_id
        || request.person_authority != grant.new_host.person_authority
    {
        return Err(IssuanceV2Error::InvalidSuccessor(
            "Provider reissue plan does not target grant.new_host".into(),
        ));
    }
    subject.insert(
        "assurance".into(),
        Value::String(request.assurance.as_str().into()),
    );
    if let Some(display_name) = &request.display_name {
        subject.insert("display_name".into(), Value::String(display_name.clone()));
    }
    if let Some(recovery_authority) = &request.recovery_authority {
        subject.insert(
            "recovery_authority".into(),
            Value::String(recovery_authority.clone()),
        );
    }
    Ok(Value::Object(subject))
}

/// Built-in Service PersonServiceRelationshipVC reissue validator adapter.
///
/// It calls [`DidSdk::evaluate_person_service_relationship_reissue`] and pins
/// the dispatch authorization to that evaluated plan before returning canonical
/// replacement relationship claims. Replay (`AlreadyIssued`) is rejected here;
/// the Service must perform its own ledger replay handling before requesting a
/// new issuance.
pub struct PersonServiceRelationshipReissueValidator<'a> {
    sdk: &'a DidSdk,
    input: crate::migration::PersonServiceRelationshipReissueInput<'a>,
}

impl<'a> PersonServiceRelationshipReissueValidator<'a> {
    /// Wraps one typed Service relationship reissue input.
    pub fn new(
        sdk: &'a DidSdk,
        input: crate::migration::PersonServiceRelationshipReissueInput<'a>,
    ) -> Self {
        Self { sdk, input }
    }
}

#[async_trait]
impl ReissueValidator for PersonServiceRelationshipReissueValidator<'_> {
    type Evidence = ();

    fn profile(&self) -> &str {
        crate::profile::PERSON_SERVICE_RELATIONSHIP_PROFILE
    }

    async fn validate(
        &self,
        request: &IssuanceRequest,
        authorization: &ReissueAuthorization,
        _evidence: &Self::Evidence,
    ) -> Result<ReissueSuccessor, IssuanceV2Error> {
        let decision = self
            .sdk
            .evaluate_person_service_relationship_reissue(&self.input)
            .await
            .map_err(|error| IssuanceV2Error::ReissueRejected(error.to_string()))?;
        let plan = match decision {
            crate::migration::PersonServiceRelationshipReissueDecision::Issue(plan) => plan,
            crate::migration::PersonServiceRelationshipReissueDecision::AlreadyIssued {
                ..
            } => {
                return Err(IssuanceV2Error::ReissueRejected(
                    "migration_id was already issued for this Service relationship predecessor"
                        .into(),
                ));
            }
        };
        let old_issuer = self.input.old_relationship.credential().issuer.as_str();
        validate_host_migration_binding(
            request,
            authorization,
            self.input.grant,
            &plan.old_anchor_id,
            &plan.old_vc_hash,
            old_issuer,
            crate::profile::PERSON_SERVICE_RELATIONSHIP_PROFILE,
            crate::PERSON_SERVICE_RELATIONSHIP_VC_TYPE,
            crate::migration::MigrationGrantAction::ServiceRelationshipReissue,
        )?;
        let mut claims = serde_json::to_value(&plan.claims)
            .map_err(|error| IssuanceV2Error::InvalidSuccessor(error.to_string()))?;
        let object = claims.as_object_mut().ok_or_else(|| {
            IssuanceV2Error::InvalidSuccessor(
                "relationship claims must serialize to an object".into(),
            )
        })?;
        object.insert(
            "profile".into(),
            Value::String(crate::profile::PERSON_SERVICE_RELATIONSHIP_PROFILE.into()),
        );
        Ok(ReissueSuccessor::new(
            crate::PERSON_SERVICE_RELATIONSHIP_VC_TYPE,
            claims,
            Some(plan.claims.valid_until),
        ))
    }
}

/// Errors from the v2 issuance types, dispatcher and signing gate.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IssuanceV2Error {
    /// Origin shape/kind is not valid for this operation.
    #[error("invalid issuance origin: {0}")]
    InvalidOrigin(String),
    /// Request metadata is malformed.
    #[error("invalid issuance request: {0}")]
    InvalidRequest(String),
    /// The top-level anchor mode is not satisfied by the supplied provider or
    /// is not permitted for this profile.
    #[error("invalid issuance anchor mode: {0}")]
    InvalidAnchorMode(String),
    /// Predecessor credential reference is malformed.
    #[error("invalid predecessor credential reference: {0}")]
    InvalidPredecessor(String),
    /// Reissue authorization is malformed or inconsistent with its reason.
    #[error("invalid reissue authorization: {0}")]
    InvalidAuthorization(String),
    /// The selected validator does not serve the request profile.
    #[error("reissue validator profile mismatch: expected {expected}, got {actual}")]
    ValidatorProfileMismatch {
        /// Request profile.
        expected: String,
        /// Validator profile.
        actual: String,
    },
    /// The profile-specific validator rejected the proposed reissue.
    #[error("reissue rejected by profile validator: {0}")]
    ReissueRejected(String),
    /// The successor returned by the profile-specific validator is malformed.
    #[error("invalid reissue successor: {0}")]
    InvalidSuccessor(String),
    /// No usable policy registry is installed or required policy resolution failed.
    #[error("issuance policy unavailable: {0}")]
    PolicyUnavailable(String),
    /// Versioned issuer policy denied issuance or failed closed.
    #[error(transparent)]
    Policy(#[from] IssuancePolicyError),
    /// A receipt could not be constructed after signing.
    #[error("issuance receipt error: {0}")]
    Receipt(String),
}

impl From<IssuanceV2Error> for DidSdkError {
    fn from(error: IssuanceV2Error) -> Self {
        match error {
            IssuanceV2Error::Policy(error) => DidSdkError::IssuancePolicy(error),
            IssuanceV2Error::PolicyUnavailable(message) => {
                DidSdkError::IssuancePolicy(IssuancePolicyError::Unavailable(message))
            }
            other => DidSdkError::InvalidArgument(other.to_string()),
        }
    }
}

impl DidSdk {
    /// Returns a dispatcher backed by this SDK's installed issuer policy
    /// registry. V2 issuance requires an installed registry.
    pub fn issuance_v2_dispatcher(&self) -> Result<ProfileReissueDispatcher, IssuanceV2Error> {
        let registry = self.issuance_policy_registry().ok_or_else(|| {
            IssuanceV2Error::PolicyUnavailable(
                "no issuer issuance policy registry is installed".into(),
            )
        })?;
        Ok(ProfileReissueDispatcher::new(registry))
    }

    /// Signs and anchors a request that a [`ProfileReissueDispatcher`] already
    /// authorized. This method never reinterprets the origin as Fresh and
    /// rejects tokens whose profile policy is not the one currently installed
    /// on this SDK.
    ///
    /// Anchor mode is explicit in the authorized request: the default
    /// [`IssuanceAnchorMode::NewAnchor`] requires an anchor provider for both
    /// Fresh and Reissue. `anchor: None` is accepted only when the token was
    /// authorized with [`IssuanceAnchorMode::PreservedExisting`], which is
    /// itself restricted to the preserved-anchor allowlist and requires the
    /// profile's credentialStatus anchor evidence.
    pub async fn issue_authorized_v2(
        &self,
        issuer: Arc<dyn CredentialIssuer>,
        authorized: AuthorizedIssuance,
        anchor: Option<Arc<dyn CredentialAnchorProvider>>,
    ) -> Result<IssuanceResult, DidSdkError> {
        self.issue_authorized_v2_profile_impl(
            issuer,
            authorized,
            anchor,
            |_vc: &mut VerifiableCredential| -> Result<(), DidSdkError> { Ok(()) },
        )
        .await
    }

    /// Signs, finalizes and anchors a request that a dispatcher already
    /// authorized. `finalize` runs after issuer signing and anchor creation
    /// but before the audit receipt is built, so profile-specific post-sign
    /// evidence (such as EmailBindingVC's separate `host_proof`) is covered by
    /// the receipt's final `vc_hash`.
    ///
    /// The hook may only attach or replace `host_proof`; changing any
    /// issuer-signed or anchor-covered field is rejected and, if a new anchor
    /// was created, that anchor is compensated. A hook error is returned and
    /// also compensates a newly created anchor. Policy/context metadata and
    /// anchor-mode checks are the same as [`Self::issue_authorized_v2`].
    pub async fn issue_authorized_v2_profile<F>(
        &self,
        issuer: Arc<dyn CredentialIssuer>,
        authorized: AuthorizedIssuance,
        anchor: Option<Arc<dyn CredentialAnchorProvider>>,
        finalize: F,
    ) -> Result<IssuanceResult, DidSdkError>
    where
        F: FnOnce(&mut VerifiableCredential) -> Result<(), DidSdkError> + Send,
    {
        self.issue_authorized_v2_profile_impl(issuer, authorized, anchor, finalize)
            .await
    }

    async fn issue_authorized_v2_profile_impl<F>(
        &self,
        issuer: Arc<dyn CredentialIssuer>,
        authorized: AuthorizedIssuance,
        anchor: Option<Arc<dyn CredentialAnchorProvider>>,
        finalize: F,
    ) -> Result<IssuanceResult, DidSdkError>
    where
        F: FnOnce(&mut VerifiableCredential) -> Result<(), DidSdkError> + Send,
    {
        authorized.validate_anchor_supply(anchor.is_some())?;
        let registry = self.issuance_policy_registry().ok_or_else(|| {
            DidSdkError::IssuancePolicy(IssuancePolicyError::Unavailable(
                "no issuer issuance policy registry is installed".into(),
            ))
        })?;
        registry
            .verify_active_ref(&authorized.request.profile, &authorized.policy)
            .map_err(DidSdkError::IssuancePolicy)?;
        let service_request = authorized.to_service_credential_request()?;
        let (issued, receipt) = self
            .issue_service_vc_inner(issuer, service_request, anchor, Some(&authorized), finalize)
            .await?;
        let receipt = receipt.ok_or_else(|| {
            DidSdkError::InvalidArgument("v2 issuance completed without an audit receipt".into())
        })?;
        Ok(IssuanceResult { issued, receipt })
    }

    /// Convenience for ordinary Fresh issuance through the v2 policy pipeline.
    /// This is the path that returns a receipt with `issuance_reason = Fresh`.
    /// A new top-level anchor is required by default; use
    /// [`Self::issue_fresh_service_vc_v2_profile`] for an explicit anchor mode
    /// or a profile post-sign finalizer.
    pub async fn issue_fresh_service_vc_v2(
        &self,
        issuer: Arc<dyn CredentialIssuer>,
        request: ServiceCredentialRequest,
        anchor: Option<Arc<dyn CredentialAnchorProvider>>,
    ) -> Result<IssuanceResult, DidSdkError> {
        let dispatcher = self.issuance_v2_dispatcher()?;
        let issuance_request = IssuanceRequest::from_service_credential_request(
            issuer.issuer_did(),
            request,
            IssuanceOrigin::Fresh,
        )?;
        let authorized = dispatcher.authorize_fresh(issuance_request)?;
        self.issue_authorized_v2(issuer, authorized, anchor).await
    }

    /// Fresh issuance with an explicit anchor mode and post-sign finalizer.
    /// Preserved-anchor profiles (currently only EmailBindingVC) use
    /// [`IssuanceAnchorMode::PreservedExisting`] with `anchor: None`; the
    /// finalizer may attach the separate host proof before the receipt hash is
    /// computed. All anchor-mode/evidence and finalizer constraints from
    /// [`Self::issue_authorized_v2_profile`] apply.
    pub async fn issue_fresh_service_vc_v2_profile<F>(
        &self,
        issuer: Arc<dyn CredentialIssuer>,
        request: ServiceCredentialRequest,
        anchor_mode: IssuanceAnchorMode,
        anchor: Option<Arc<dyn CredentialAnchorProvider>>,
        finalize: F,
    ) -> Result<IssuanceResult, DidSdkError>
    where
        F: FnOnce(&mut VerifiableCredential) -> Result<(), DidSdkError> + Send,
    {
        let dispatcher = self.issuance_v2_dispatcher()?;
        let mut issuance_request = IssuanceRequest::from_service_credential_request(
            issuer.issuer_did(),
            request,
            IssuanceOrigin::Fresh,
        )?;
        issuance_request.anchor_mode = anchor_mode;
        let authorized = dispatcher.authorize_fresh(issuance_request)?;
        self.issue_authorized_v2_profile_impl(issuer, authorized, anchor, finalize)
            .await
    }
}

impl AuthorizedIssuance {
    fn to_service_credential_request(&self) -> Result<ServiceCredentialRequest, IssuanceV2Error> {
        self.request.to_service_credential_request()
    }
}
