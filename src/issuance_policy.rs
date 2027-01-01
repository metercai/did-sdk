//! Versioned issuer-side VC issuance policy.
//!
//! This is deliberately separate from chain-owner anchor governance and from
//! cryptographic checks. Chain-owner and anchor-authority governance decide
//! whether an anchor may exist; each VC issuer (Provider, Service, Gateway)
//! owns the policy that decides whether it will sign a particular VC. Core
//! structural, proof, authority, anchor and compensation checks are unchanged
//! and remain in the issuance paths around this gate.
//!
//! A registry holds immutable `(policy_id, version)` policy definitions and an
//! active policy reference per credential profile. The active reference is
//! resolved before signing. Absent active policy + not required = legacy
//! allow (no policy); a required profile without an active policy, or an
//! active reference whose definition is not registered, fails closed.
//!
//! Policies are supplied by the issuer side:
//! Provider/Service/Gateway install a registry on their own [`crate::DidSdk`]
//! (see `DidSdk::set_issuance_policy_registry`) for W3C `issue_service_vc`
//! issuance, and authority-signer implementations may return a registry from
//! the `issuance_policy_registry()` default trait hook for native Provider
//! profile issuance. The registry is local to that issuer's process; it is not
//! a chain-owner global registry.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{CredentialFormat, CredentialKind};

/// Why an issuer is evaluating a VC issuance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum IssuanceReason {
    /// Ordinary issuance (legacy default for pre-v2 callers). V2 never emits this value.
    #[default]
    Ordinary,
    /// Ordinary first issuance through the v2 unified pipeline.
    Fresh,
    /// Reissue for renewal with reason-specific evidence.
    Renewal,
}

/// A reference to one immutable `(policy_id, version)` VC issuance policy.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IssuancePolicyRef {
    /// Stable policy family identifier.
    pub policy_id: String,
    /// Version within the family; fixed for a registered definition.
    pub version: u64,
}

impl IssuancePolicyRef {
    /// Build a reference to a registered `(policy_id, version)` policy.
    pub fn new(policy_id: impl Into<String>, version: u64) -> Self {
        Self {
            policy_id: policy_id.into(),
            version,
        }
    }
}

/// VC issuance policy evaluation errors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IssuancePolicyError {
    /// The active policy evaluated the issuance and denied it.
    #[error("VC issuance policy denied: {0}")]
    Denied(String),
    /// A policy was required or an active policy reference could not be resolved.
    #[error("VC issuance policy unavailable: {0}")]
    Unavailable(String),
    /// Invalid registry configuration (duplicate or malformed policy).
    #[error("VC issuance policy configuration: {0}")]
    Configuration(String),
}

/// Evaluation context handed to an [`IssuancePolicy`].
///
/// `claims` is the credential-specific claim object (`credentialSubject` for a
/// W3C VC, or the native provider-profile claims JSON for a Provider VC).
/// `attributes` is a derived, flat string view of top-level scalar claim
/// fields for policies that express simple attribute assertions; it is a
/// convenience view and never replaces `claims`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuancePolicyContext {
    /// Issuer identity: VC issuer DID, or the native provider-profile
    /// authority (did:key / SS58) that is signing.
    pub issuer: String,
    /// Best-effort subject identifier from the claim object: the first present
    /// of `subject_id`, `id`, `person_id`, `service_id`, `host_id`,
    /// `delegate`, `address`, `user_id`.
    pub subject: Option<String>,
    /// Credential profile: W3C `credentialSubject.profile`, fallback the
    /// credential type; or the exact native provider profile string.
    pub profile: String,
    /// The credential-specific claims object being signed.
    pub claims: serde_json::Value,
    /// Flat string view of top-level scalar claim fields (string / number /
    /// boolean), keyed by claim field name.
    pub attributes: BTreeMap<String, String>,
    /// Requested expiry in Unix seconds, when the request/claims carry one.
    pub requested_valid_until: Option<u64>,
    /// `CredentialKind::Vc` (W3C or native Provider VC) for this issuance path.
    pub credential_kind: CredentialKind,
    /// `CredentialFormat::W3cVc` or `CredentialFormat::ProviderVc`.
    pub credential_format: CredentialFormat,
    /// Wire credential type string (for example PersonIdentityCredential) or
    /// the native profile string.
    pub credential_type: String,
    /// Why this issuance is happening. Existing pre-v2 paths default to
    /// [`IssuanceReason::Ordinary`]; v2 Fresh sets [`IssuanceReason::Fresh`], and
    /// v2 reissue paths carry their exact reason (`Renewal`).
    pub issuance_reason: IssuanceReason,
    /// Predecessor credential replaced by a v2 Reissue.
    pub predecessor: Option<crate::issuance_v2::PredecessorCredentialRef>,
    /// Complete authorization/evidence digest for a v2 Reissue.
    pub authorization_digest: Option<String>,
}

impl IssuancePolicyContext {
    /// Build a context, deriving `subject` and `attributes` from `claims`.
    pub fn new(
        issuer: impl Into<String>,
        profile: impl Into<String>,
        credential_type: impl Into<String>,
        claims: serde_json::Value,
        requested_valid_until: Option<u64>,
        credential_kind: CredentialKind,
        credential_format: CredentialFormat,
    ) -> Self {
        let subject = derive_subject(&claims);
        let attributes = derive_attributes(&claims);
        Self {
            issuer: issuer.into(),
            subject,
            profile: profile.into(),
            claims,
            attributes,
            requested_valid_until,
            credential_kind,
            credential_format,
            credential_type: credential_type.into(),
            issuance_reason: IssuanceReason::Ordinary,
            predecessor: None,
            authorization_digest: None,
        }
    }

    /// Sets the issuance reason so issuer policies can distinguish ordinary
    /// issuance from a v2 Fresh or Renewal issuance.
    #[must_use]
    pub fn with_issuance_reason(mut self, issuance_reason: IssuanceReason) -> Self {
        self.issuance_reason = issuance_reason;
        self
    }

    /// Read one derived flat attribute.
    #[must_use]
    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes.get(name).map(String::as_str)
    }
}

fn derive_subject(claims: &serde_json::Value) -> Option<String> {
    let object = claims.as_object()?;
    for key in [
        "subject_id",
        "id",
        "person_id",
        "service_id",
        "host_id",
        "delegate",
        "address",
        "user_id",
    ] {
        if let Some(value) = object.get(key).and_then(serde_json::Value::as_str) {
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn derive_attributes(claims: &serde_json::Value) -> BTreeMap<String, String> {
    let mut attributes = BTreeMap::new();
    let Some(object) = claims.as_object() else {
        return attributes;
    };
    for (name, value) in object {
        match value {
            serde_json::Value::String(text) => {
                attributes.insert(name.clone(), text.clone());
            }
            serde_json::Value::Number(number) => {
                attributes.insert(name.clone(), number.to_string());
            }
            serde_json::Value::Bool(flag) => {
                attributes.insert(name.clone(), flag.to_string());
            }
            _ => {}
        }
    }
    attributes
}

/// Outcome of one issuance policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssuancePolicyDecision {
    /// Allow signing; optionally cap the credential's expiry to this Unix
    /// second (the earlier of the requested expiry and the cap is used).
    Allow {
        /// Absolute maximum Unix-seconds expiry for the issued VC.
        max_valid_until: Option<u64>,
    },
    /// Deny issuance with a reason; the credential is not signed.
    Deny {
        /// Human-readable denial reason.
        reason: String,
    },
}

impl IssuancePolicyDecision {
    /// Allow issuance without changing validity.
    #[must_use]
    pub fn allow() -> Self {
        Self::Allow {
            max_valid_until: None,
        }
    }

    /// Allow issuance and cap its effective expiry.
    #[must_use]
    pub fn allow_until(max_valid_until: u64) -> Self {
        Self::Allow {
            max_valid_until: Some(max_valid_until),
        }
    }

    /// Deny issuance.
    #[must_use]
    pub fn deny(reason: impl Into<String>) -> Self {
        Self::Deny {
            reason: reason.into(),
        }
    }
}

/// One immutable, versioned VC issuance policy supplied by an issuer.
pub trait IssuancePolicy: Send + Sync {
    /// Stable policy family identifier.
    fn policy_id(&self) -> &str;
    /// Version of this immutable definition.
    fn version(&self) -> u64;
    /// Evaluate a proposed VC issuance. A `Deny` or a too-low cap must never
    /// be weakened by the SDK; `Allow` without a cap preserves the request.
    fn evaluate(&self, context: &IssuancePolicyContext) -> IssuancePolicyDecision;
}

/// Issuer-side registry of VC issuance policies and active per-profile selection.
///
/// An active policy is selected by the exact `context.profile` string. If an
/// active reference exists, the definition must be registered and matching
/// `policy_id`/`version` or evaluation fails closed. A profile with no active
/// policy and no [`Self::require`] mark uses the legacy no-policy allow. This
/// registry is in-memory and issuer-process-local; it is not chain-owner
/// anchor governance and has no automatic fallback to a chain-owner policy.
#[derive(Default)]
pub struct IssuancePolicyRegistry {
    definitions: BTreeMap<(String, u64), Arc<dyn IssuancePolicy>>,
    active: BTreeMap<String, IssuancePolicyRef>,
    required: BTreeSet<String>,
}

impl IssuancePolicyRegistry {
    /// Create an empty registry (legacy no-policy allow until a policy is activated).
    pub fn new() -> Self {
        Self::default()
    }

    /// Register one immutable policy definition.
    pub fn register(&mut self, policy: Arc<dyn IssuancePolicy>) -> Result<(), IssuancePolicyError> {
        let policy_id = policy.policy_id().to_string();
        if policy_id.trim().is_empty() || policy_id.contains(['\r', '\n']) {
            return Err(IssuancePolicyError::Configuration(
                "policy_id must be a non-empty single line".into(),
            ));
        }
        if policy.version() == 0 {
            return Err(IssuancePolicyError::Configuration(
                "policy version must be positive".into(),
            ));
        }
        let key = (policy_id, policy.version());
        if self.definitions.contains_key(&key) {
            return Err(IssuancePolicyError::Configuration(format!(
                "duplicate issuance policy {}@{}",
                key.0, key.1
            )));
        }
        self.definitions.insert(key, policy);
        Ok(())
    }

    /// Select the active policy for one credential profile. The reference is
    /// resolved at evaluation time; an unknown version then fails closed.
    pub fn activate(&mut self, profile: impl Into<String>, policy: IssuancePolicyRef) {
        self.active.insert(profile.into(), policy);
    }

    /// Remove an active policy selection for a profile.
    pub fn clear_active(&mut self, profile: &str) {
        self.active.remove(profile);
    }

    /// Require a resolvable active policy for this profile. Without an active
    /// policy, evaluation for that profile returns [`IssuancePolicyError::Unavailable`].
    pub fn require(&mut self, profile: impl Into<String>) {
        self.required.insert(profile.into());
    }

    /// Remove the requirement mark for a profile.
    pub fn clear_requirement(&mut self, profile: &str) {
        self.required.remove(profile);
    }

    /// Active policy reference selected for `profile`, if any.
    #[must_use]
    pub fn active(&self, profile: &str) -> Option<&IssuancePolicyRef> {
        self.active.get(profile)
    }

    /// Evaluate a required active policy for `context.profile` and return its
    /// resolved reference with the optional validity cap. Unlike
    /// [`Self::evaluate`], a profile with no active policy always fails closed;
    /// the legacy no-policy allow is intentionally unavailable to v2 issuance.
    pub fn check_required(
        &self,
        context: &IssuancePolicyContext,
    ) -> Result<(IssuancePolicyRef, Option<u64>), IssuancePolicyError> {
        let profile = context.profile.as_str();
        let reference = self.active.get(profile).cloned().ok_or_else(|| {
            IssuancePolicyError::Unavailable(format!(
                "an issuance policy is required for profile {profile} but none is active"
            ))
        })?;
        let max_valid_until = match self.evaluate(context)? {
            IssuancePolicyDecision::Allow { max_valid_until } => max_valid_until,
            IssuancePolicyDecision::Deny { reason } => {
                return Err(IssuancePolicyError::Denied(reason));
            }
        };
        Ok((reference, max_valid_until))
    }

    /// Verify that the currently active policy for `profile` is exactly
    /// `expected` and that its registered definition exists. This does not
    /// re-evaluate the policy; v2 uses it before signing a previously
    /// authorized issuance so that a changed/absent installed policy cannot be
    /// bypassed after authorization.
    pub fn verify_active_ref(
        &self,
        profile: &str,
        expected: &IssuancePolicyRef,
    ) -> Result<(), IssuancePolicyError> {
        let reference = self.active.get(profile).ok_or_else(|| {
            IssuancePolicyError::Unavailable(format!(
                "an issuance policy is required for profile {profile} but none is active"
            ))
        })?;
        if reference != expected {
            return Err(IssuancePolicyError::Unavailable(format!(
                "active issuance policy for profile {profile} is {}@{} but the authorized issuance used {}@{}",
                reference.policy_id, reference.version, expected.policy_id, expected.version
            )));
        }
        let policy = self
            .definitions
            .get(&(reference.policy_id.clone(), reference.version))
            .ok_or_else(|| {
                IssuancePolicyError::Unavailable(format!(
                    "active issuance policy {}@{} for profile {profile} is not registered",
                    reference.policy_id, reference.version
                ))
            })?;
        if policy.policy_id() != reference.policy_id || policy.version() != reference.version {
            return Err(IssuancePolicyError::Unavailable(format!(
                "active issuance policy {}@{} for profile {profile} has a mismatched definition",
                reference.policy_id, reference.version
            )));
        }
        Ok(())
    }

    /// Evaluate the active policy for `context.profile` (or the legacy
    /// no-policy allow). Fails closed on a missing/unknown active policy or a
    /// policy denial.
    pub fn evaluate(
        &self,
        context: &IssuancePolicyContext,
    ) -> Result<IssuancePolicyDecision, IssuancePolicyError> {
        let profile = context.profile.as_str();
        if let Some(reference) = self.active.get(profile) {
            let Some(policy) = self
                .definitions
                .get(&(reference.policy_id.clone(), reference.version))
            else {
                return Err(IssuancePolicyError::Unavailable(format!(
                    "active issuance policy {}@{} for profile {profile} is not registered",
                    reference.policy_id, reference.version
                )));
            };
            if policy.policy_id() != reference.policy_id || policy.version() != reference.version {
                return Err(IssuancePolicyError::Unavailable(format!(
                    "active issuance policy {}@{} for profile {profile} has a mismatched definition",
                    reference.policy_id, reference.version
                )));
            }
            return Ok(policy.evaluate(context));
        }
        if self.required.contains(profile) {
            return Err(IssuancePolicyError::Unavailable(format!(
                "an issuance policy is required for profile {profile} but none is active"
            )));
        }
        Ok(IssuancePolicyDecision::allow())
    }

    /// Evaluate and turn a decision into an optional validity cap. `Deny`
    /// becomes an error; `Allow` returns its cap.
    pub fn check(
        &self,
        context: &IssuancePolicyContext,
    ) -> Result<Option<u64>, IssuancePolicyError> {
        match self.evaluate(context)? {
            IssuancePolicyDecision::Allow { max_valid_until } => Ok(max_valid_until),
            IssuancePolicyDecision::Deny { reason } => Err(IssuancePolicyError::Denied(reason)),
        }
    }
}

/// Effective expiry after applying a policy cap: earlier of requested and cap.
#[must_use]
pub fn effective_valid_until(
    requested_valid_until: Option<u64>,
    max_valid_until: Option<u64>,
) -> Option<u64> {
    match max_valid_until {
        None => requested_valid_until,
        Some(cap) => Some(
            requested_valid_until
                .map(|requested| requested.min(cap))
                .unwrap_or(cap),
        ),
    }
}

/// Evaluate a policy registry when one is installed. A missing registry is the
/// legacy, explicit no-policy mode (allow with no cap); policy-required
/// semantics are expressed by [`IssuancePolicyRegistry::require`].
pub fn evaluate_optional_registry(
    registry: Option<&IssuancePolicyRegistry>,
    context: &IssuancePolicyContext,
) -> Result<Option<u64>, IssuancePolicyError> {
    match registry {
        Some(registry) => registry.check(context),
        None => Ok(None),
    }
}

/// Convert a W3C RFC3339 `expirationDate` to Unix seconds for policy context.
pub(crate) fn requested_valid_until_from_rfc3339(value: &str) -> Result<u64, crate::DidSdkError> {
    let nanos = crate::vc::parse_rfc3339_nanos(value)?;
    if nanos < 0 {
        return Err(crate::DidSdkError::InvalidArgument(
            "expirationDate is before the Unix epoch".into(),
        ));
    }
    u64::try_from(nanos / 1_000_000_000)
        .map_err(|_| crate::DidSdkError::InvalidArgument("expirationDate is out of range".into()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    struct FixedPolicy {
        id: &'static str,
        version: u64,
        decision: IssuancePolicyDecision,
    }

    impl IssuancePolicy for FixedPolicy {
        fn policy_id(&self) -> &str {
            self.id
        }

        fn version(&self) -> u64 {
            self.version
        }

        fn evaluate(&self, _context: &IssuancePolicyContext) -> IssuancePolicyDecision {
            self.decision.clone()
        }
    }

    fn context() -> IssuancePolicyContext {
        IssuancePolicyContext::new(
            "did:web:provider.example",
            "credential.person-identity/v1",
            "PersonIdentityCredential",
            serde_json::json!({
                "person_id": "person:abc",
                "host_id": "did:key:host",
                "display_name": "Alice",
                "profile": "credential.person-identity/v1"
            }),
            Some(2_000),
            CredentialKind::Vc,
            CredentialFormat::W3cVc,
        )
    }

    fn registry(decision: IssuancePolicyDecision) -> IssuancePolicyRegistry {
        let mut registry = IssuancePolicyRegistry::new();
        registry
            .register(Arc::new(FixedPolicy {
                id: "issuer-default",
                version: 3,
                decision,
            }))
            .unwrap();
        registry.activate(
            "credential.person-identity/v1",
            IssuancePolicyRef::new("issuer-default", 3),
        );
        registry
    }

    #[test]
    fn no_policy_is_legacy_allow_and_required_without_active_fails_closed() {
        let ctx = context();
        let empty = IssuancePolicyRegistry::new();
        assert_eq!(empty.check(&ctx).unwrap(), None);
        assert_eq!(evaluate_optional_registry(None, &ctx).unwrap(), None);
        let mut required = IssuancePolicyRegistry::new();
        required.require("credential.person-identity/v1");
        assert!(matches!(
            required.check(&ctx),
            Err(IssuancePolicyError::Unavailable(_))
        ));
    }

    #[test]
    fn allow_caps_valid_until_and_requested_earlier_value_wins() {
        let ctx = context();
        let reg = registry(IssuancePolicyDecision::allow_until(1_500));
        assert_eq!(reg.check(&ctx).unwrap(), Some(1_500));
        assert_eq!(effective_valid_until(Some(2_000), Some(1_500)), Some(1_500));
        assert_eq!(effective_valid_until(Some(1_000), Some(1_500)), Some(1_000));
        assert_eq!(effective_valid_until(None, Some(1_500)), Some(1_500));
        assert_eq!(effective_valid_until(Some(2_000), None), Some(2_000));
        assert_eq!(effective_valid_until(None, None), None);
    }

    #[test]
    fn deny_is_fail_closed_and_policy_id_version_mismatch_is_unavailable() {
        let ctx = context();
        let deny = registry(IssuancePolicyDecision::deny("account is not eligible"));
        assert!(matches!(
            deny.check(&ctx),
            Err(IssuancePolicyError::Denied(reason)) if reason.contains("not eligible")
        ));

        let mut unknown = IssuancePolicyRegistry::new();
        unknown.activate(
            "credential.person-identity/v1",
            IssuancePolicyRef::new("issuer-default", 99),
        );
        assert!(matches!(
            unknown.check(&ctx),
            Err(IssuancePolicyError::Unavailable(_))
        ));
    }

    #[test]
    fn active_selection_is_per_profile_and_context_has_claim_attributes() {
        let ctx = context();
        assert_eq!(ctx.subject.as_deref(), Some("person:abc"));
        assert_eq!(ctx.attribute("display_name"), Some("Alice"));
        assert_eq!(ctx.attribute("host_id"), Some("did:key:host"));
        assert_eq!(ctx.requested_valid_until, Some(2_000));
        assert_eq!(ctx.credential_kind, CredentialKind::Vc);
        assert_eq!(ctx.credential_format, CredentialFormat::W3cVc);

        let mut reg = registry(IssuancePolicyDecision::allow_until(1_500));
        let other = IssuancePolicyContext::new(
            "did:web:provider.example",
            "credential.email-binding-vc/v1",
            "EmailBindingVC",
            serde_json::json!({"email": "alice@example.test"}),
            None,
            CredentialKind::Vc,
            CredentialFormat::W3cVc,
        );
        assert_eq!(reg.check(&other).unwrap(), None);
        assert_eq!(reg.check(&ctx).unwrap(), Some(1_500));
        reg.clear_active("credential.person-identity/v1");
        assert_eq!(reg.check(&ctx).unwrap(), None);
    }

    #[test]
    fn policy_versions_are_immutable_and_duplicates_are_rejected() {
        let mut reg = IssuancePolicyRegistry::new();
        let policy = Arc::new(FixedPolicy {
            id: "issuer-default",
            version: 1,
            decision: IssuancePolicyDecision::allow(),
        });
        reg.register(policy.clone()).unwrap();
        assert!(matches!(
            reg.register(policy),
            Err(IssuancePolicyError::Configuration(_))
        ));
        assert!(matches!(
            reg.register(Arc::new(FixedPolicy {
                id: "",
                version: 1,
                decision: IssuancePolicyDecision::allow(),
            })),
            Err(IssuancePolicyError::Configuration(_))
        ));
    }

    #[test]
    fn issuance_reason_defaults_to_ordinary_and_can_be_set_for_renewal() {
        let ctx = context();
        assert_eq!(ctx.issuance_reason, IssuanceReason::Ordinary);
        let renewal = ctx.with_issuance_reason(IssuanceReason::Renewal);
        assert_eq!(renewal.issuance_reason, IssuanceReason::Renewal);
    }

    #[test]
    fn removed_legacy_reasons_are_not_accepted_on_the_wire() {
        assert!(matches!(
            serde_json::from_str::<IssuanceReason>("\"ordinary\""),
            Ok(IssuanceReason::Ordinary)
        ));
        assert!(matches!(
            serde_json::from_str::<IssuanceReason>("\"fresh\""),
            Ok(IssuanceReason::Fresh)
        ));
        assert!(matches!(
            serde_json::from_str::<IssuanceReason>("\"renewal\""),
            Ok(IssuanceReason::Renewal)
        ));
        assert!(serde_json::from_str::<IssuanceReason>("\"host_migration_reissue\"").is_err());
        assert!(serde_json::from_str::<IssuanceReason>("\"claim_upgrade\"").is_err());
    }
}
