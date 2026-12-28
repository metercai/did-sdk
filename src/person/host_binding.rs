//! PersonHostBinding: Person authority authorization of one Host.
//!
//! The wire structure is the existing `host.principal-binding/v2` `PrincipalHostBinding` with
//! `subject_kind = "person"`: `issuer` is the Person authority `did:key`, `subject_id` is the
//! Person id, `host_id` is the current HostID and `role`/`scope`/`workspace` are absent. Both
//! Host proofs are produced by the App Host; the `authority_proof` is produced by the Person
//! authority key. This is a did-sdk/App-scoped credential and is never written to chain-owner
//! Host bindings or HostIdentityAnchor.

use std::collections::HashMap;

use async_trait::async_trait;
use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

use super::Person;
use super::identity::PersonIdentityCredentialClaims;
use crate::host::{
    HOST_BINDING_AUTHORITY_DID_KEY_SCHEME, HOST_PRINCIPAL_BINDING_PROFILE,
    HostBindingAuthoritySigner, HostBindingAuthorityVerifier, HostBindingClaims, HostBindingError,
    HostBindingState, HostContext, HostExecutionProof, PrincipalHostBinding,
    accept_principal_host_binding, issue_principal_host_binding,
};
use crate::profile::{CredentialProfileKind, ProfileRegistry};

/// `subject_kind` used by a PersonHostBinding.
pub const PERSON_HOST_BINDING_SUBJECT_KIND: &str = "person";

/// PersonHostBinding validation failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PersonHostBindingError {
    /// Underlying PrincipalHostBinding claim/proof validation failed.
    #[error(transparent)]
    HostBinding(#[from] HostBindingError),
    /// A Person-specific field is malformed.
    #[error("invalid PersonHostBinding field {field}: {reason}")]
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Failure reason.
        reason: String,
    },
    /// The binding does not use `subject_kind = "person"`.
    #[error("PersonHostBinding subject_kind must be `person`, got {0}")]
    WrongSubjectKind(String),
    /// role/scope/workspace must be absent on a PersonHostBinding.
    #[error("PersonHostBinding role, scope and workspace must be absent")]
    ConstraintNotAllowed,
    /// The issuer must be a Person authority did:key distinct from the HostID.
    #[error("PersonHostBinding issuer must be a did:key distinct from the HostID")]
    InvalidPersonAuthority,
    /// issuer_host must reference the bound Host and its HostKeyBinding pin.
    #[error("PersonHostBinding issuer_host must reference the bound Host and HostKeyBinding")]
    IssuerHostMismatch,
    /// The binding does not match the Person identity credential it claims to authorize.
    #[error("PersonHostBinding does not match the Person identity credential: {0}")]
    IdentityMismatch(String),
    /// The binding is not active at the requested time.
    #[error("PersonHostBinding is not active at {0}")]
    NotActive(u64),
    /// More than one active binding exists for the same Person.
    #[error("multiple active PersonHostBindings for person {0}")]
    MultipleActiveHostsForPerson(String),
    /// More than one active binding exists for the same Host.
    #[error("multiple active PersonHostBindings for host {0}")]
    MultipleActivePersonsForHost(String),
}

impl PersonHostBindingError {
    fn invalid(field: &'static str, reason: impl Into<String>) -> Self {
        Self::InvalidField {
            field,
            reason: reason.into(),
        }
    }
}

/// Person authority proof verifier for the existing `did:key-ed25519-v1` scheme.
///
/// It checks only the embedded authority signature. Role/registry policy, Host currentness and
/// the Person/Host uniqueness invariant remain caller checks.
#[derive(Debug, Clone, Copy, Default)]
pub struct PersonAuthorityBindingVerifier;

#[async_trait]
impl HostBindingAuthorityVerifier for PersonAuthorityBindingVerifier {
    async fn verify(
        &self,
        binding: &PrincipalHostBinding,
        claims_input: &[u8],
    ) -> Result<(), HostBindingError> {
        binding.verify_did_key_authority_signature(claims_input)
    }
}

/// Typed PersonHostBinding backed by the existing `host.principal-binding/v2` wire structure.
///
/// The wrapper serializes as the plain [`PrincipalHostBinding`]; deserialization rejects any
/// binding that is not a structurally valid Person binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct PersonHostBinding(PrincipalHostBinding);

impl PersonHostBinding {
    /// Wraps and validates an existing PrincipalHostBinding.
    pub fn from_principal_host_binding(
        binding: PrincipalHostBinding,
    ) -> Result<Self, PersonHostBindingError> {
        let binding = Self(binding);
        binding.validate_shape()?;
        Ok(binding)
    }

    /// Borrows the underlying PrincipalHostBinding.
    #[must_use]
    pub fn as_principal_host_binding(&self) -> &PrincipalHostBinding {
        &self.0
    }

    /// Consumes the wrapper and returns the underlying PrincipalHostBinding.
    #[must_use]
    pub fn into_principal_host_binding(self) -> PrincipalHostBinding {
        self.0
    }

    /// Borrows the shared PrincipalHostBinding claims.
    #[must_use]
    pub fn claims(&self) -> &HostBindingClaims {
        &self.0.claims
    }

    /// Person id (`claims.subject_id`).
    #[must_use]
    pub fn person_id(&self) -> &str {
        &self.0.claims.subject_id
    }

    /// Person authority `did:key` (`claims.issuer`).
    #[must_use]
    pub fn person_authority(&self) -> &str {
        &self.0.claims.issuer
    }

    /// Bound HostID (`claims.host_id`).
    #[must_use]
    pub fn host_id(&self) -> &str {
        &self.0.claims.host_id
    }

    /// HostKeyBinding hash pinned by the binding.
    #[must_use]
    pub fn host_key_binding_hash(&self) -> &str {
        &self.0.claims.initial_host_key_binding_hash
    }

    /// Binding hash of the immutable claim set.
    pub fn binding_hash(&self) -> Result<String, PersonHostBindingError> {
        Ok(self.0.binding_hash()?)
    }

    /// Whether the claims are active at `now` (state, valid_from and valid_until).
    #[must_use]
    pub fn is_active_at(&self, now: u64) -> bool {
        self.0.claims.is_active_at(now)
    }

    /// Validates profile, Person claim shape and Person/Host reference invariant without
    /// verifying signatures.
    pub fn validate_shape(&self) -> Result<(), PersonHostBindingError> {
        if self.0.profile != HOST_PRINCIPAL_BINDING_PROFILE
            || !ProfileRegistry::CORE
                .matches(&self.0.profile, CredentialProfileKind::PrincipalHostBinding)
        {
            return Err(PersonHostBindingError::HostBinding(
                HostBindingError::UnsupportedProfile(self.0.profile.clone()),
            ));
        }
        validate_person_host_binding_claims(&self.0.claims)?;
        if self.0.authority_proof.scheme != HOST_BINDING_AUTHORITY_DID_KEY_SCHEME {
            return Err(PersonHostBindingError::HostBinding(
                HostBindingError::AuthorityRejected(
                    "PersonHostBinding authority proof must be did:key-ed25519-v1".into(),
                ),
            ));
        }
        if !self.0.host_acceptance_matches_initial_hkb() {
            return Err(PersonHostBindingError::IssuerHostMismatch);
        }
        if self.0.host_acceptance.host_id != self.0.claims.host_id {
            return Err(PersonHostBindingError::HostBinding(
                HostBindingError::HostIdMismatch,
            ));
        }
        if self.0.issuer_host_proof.host_ref() != self.0.claims.issuer_host {
            return Err(PersonHostBindingError::IssuerHostMismatch);
        }
        Ok(())
    }

    /// Verifies Person claim shape, both Host execution proofs and the Person authority proof.
    ///
    /// Host-key currentness, HostIdentityAnchor/status and Provider authority remain caller
    /// checks.
    pub async fn verify_claims(&self) -> Result<(), PersonHostBindingError> {
        self.validate_shape()?;
        self.0
            .verify_claims(&PersonAuthorityBindingVerifier)
            .await?;
        Ok(())
    }

    /// Verifies the binding and requires it to be active at `now`.
    pub async fn verify_active(&self, now: u64) -> Result<(), PersonHostBindingError> {
        self.verify_claims().await?;
        if !self.is_active_at(now) {
            return Err(PersonHostBindingError::NotActive(now));
        }
        Ok(())
    }

    /// Requires this binding to name the same Person, authority and Host as `claims`.
    pub fn verify_matches_claims(
        &self,
        claims: &PersonIdentityCredentialClaims,
    ) -> Result<(), PersonHostBindingError> {
        self.validate_shape()?;
        if self.person_id() != claims.person_id.as_str() {
            return Err(PersonHostBindingError::IdentityMismatch("person_id".into()));
        }
        if self.person_authority() != claims.person_authority {
            return Err(PersonHostBindingError::IdentityMismatch(
                "person_authority".into(),
            ));
        }
        if self.host_id() != claims.host_id {
            return Err(PersonHostBindingError::IdentityMismatch("host_id".into()));
        }
        Ok(())
    }
}

impl TryFrom<PrincipalHostBinding> for PersonHostBinding {
    type Error = PersonHostBindingError;

    fn try_from(binding: PrincipalHostBinding) -> Result<Self, Self::Error> {
        Self::from_principal_host_binding(binding)
    }
}

impl From<PersonHostBinding> for PrincipalHostBinding {
    fn from(binding: PersonHostBinding) -> Self {
        binding.0
    }
}

impl<'de> Deserialize<'de> for PersonHostBinding {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let binding = PrincipalHostBinding::deserialize(deserializer)?;
        Self::from_principal_host_binding(binding).map_err(serde::de::Error::custom)
    }
}

/// Validates the Person-specific claim shape of a PrincipalHostBinding claim set.
///
/// This does not verify any signature. It requires `subject_kind = "person"`, absent
/// role/scope/workspace, an Ed25519 `did:key` issuer distinct from the HostID and an
/// `issuer_host` that references the same Host and HostKeyBinding pin.
pub fn validate_person_host_binding_claims(
    claims: &HostBindingClaims,
) -> Result<(), PersonHostBindingError> {
    claims.validate()?;
    if claims.subject_kind != PERSON_HOST_BINDING_SUBJECT_KIND {
        return Err(PersonHostBindingError::WrongSubjectKind(
            claims.subject_kind.clone(),
        ));
    }
    if claims.role.is_some() || claims.scope.is_some() || claims.workspace.is_some() {
        return Err(PersonHostBindingError::ConstraintNotAllowed);
    }
    crate::keyvault_core::crypto::decode_did_key_pubkey(&claims.issuer).map_err(|error| {
        PersonHostBindingError::InvalidField {
            field: "issuer",
            reason: format!("must be an Ed25519 did:key: {error}"),
        }
    })?;
    if claims.issuer == claims.host_id {
        return Err(PersonHostBindingError::InvalidPersonAuthority);
    }
    claims
        .issuer_host
        .validate()
        .map_err(|error| PersonHostBindingError::InvalidField {
            field: "issuer_host",
            reason: error.to_string(),
        })?;
    if claims.issuer_host.host_id != claims.host_id
        || claims.issuer_host.host_key_binding_hash != claims.initial_host_key_binding_hash
    {
        return Err(PersonHostBindingError::IssuerHostMismatch);
    }
    Ok(())
}

/// Builds the claim set for a PersonHostBinding offer.
///
/// The binding uses `subject_kind = "person"`, the current HostID and HostKeyBinding pin, and
/// the App Host's HostRef. The Person authority key must differ from the HostID.
pub fn person_host_binding_claims(
    person: &Person,
    host: &HostContext,
    valid_from: u64,
    valid_until: Option<u64>,
) -> Result<HostBindingClaims, PersonHostBindingError> {
    person
        .validate_for_host(host.host_id())
        .map_err(|error| PersonHostBindingError::invalid("person", error.to_string()))?;
    let claims = HostBindingClaims {
        issuer: person.person_authority.clone(),
        subject_kind: PERSON_HOST_BINDING_SUBJECT_KIND.into(),
        subject_id: person.person_id.as_str().to_string(),
        host_id: host.host_id().to_string(),
        role: None,
        scope: None,
        workspace: None,
        valid_from,
        valid_until,
        binding_state: HostBindingState::Active,
        initial_host_key_binding_hash: host.current_host_key_binding().binding_hash(),
        issuer_host: host.host_ref(),
    };
    validate_person_host_binding_claims(&claims)?;
    Ok(claims)
}

/// Have the bound Host accept a PersonHostBinding claim set.
///
/// The `host_acceptance` proof is signed by the HostKey and pinned to the current HostKeyBinding.
pub fn accept_person_host_binding(
    host: &HostContext,
    claims: &HostBindingClaims,
) -> Result<HostExecutionProof, PersonHostBindingError> {
    validate_person_host_binding_claims(claims)?;
    if claims.issuer_host != host.host_ref()
        || claims.host_id != host.host_id()
        || claims.initial_host_key_binding_hash != host.current_host_key_binding().binding_hash()
    {
        return Err(PersonHostBindingError::IssuerHostMismatch);
    }
    Ok(accept_principal_host_binding(host, claims)?)
}

/// Finish a PersonHostBinding from an accepted claim set and its Host acceptance proof.
///
/// `authority` signs the canonical claim input with the Person authority key. `host` produces
/// the App Host's `issuer_host_proof`; both Host proofs come from the same App Host.
pub async fn issue_person_host_binding_from_claims(
    host: &HostContext,
    authority: &dyn HostBindingAuthoritySigner,
    claims: HostBindingClaims,
    host_acceptance: HostExecutionProof,
) -> Result<PersonHostBinding, PersonHostBindingError> {
    validate_person_host_binding_claims(&claims)?;
    if claims.issuer_host != host.host_ref() || claims.host_id != host.host_id() {
        return Err(PersonHostBindingError::IssuerHostMismatch);
    }
    if claims.issuer != authority.issuer_did() {
        return Err(PersonHostBindingError::HostBinding(
            HostBindingError::AuthorityRejected(
                "issuer claim does not match the Person authority signer".into(),
            ),
        ));
    }
    let binding = issue_principal_host_binding(host, authority, claims, host_acceptance).await?;
    let binding = PersonHostBinding::from_principal_host_binding(binding)?;
    binding.verify_claims().await?;
    Ok(binding)
}

/// Issue a complete PersonHostBinding for the current Host.
///
/// This convenience function builds the claim offer, has the Host accept it and has the Person
/// authority sign it. Other callers can use the offer/accept helpers separately and finish with
/// [`issue_person_host_binding_from_claims`].
pub async fn issue_person_host_binding(
    host: &HostContext,
    authority: &dyn HostBindingAuthoritySigner,
    person: &Person,
    valid_from: u64,
    valid_until: Option<u64>,
) -> Result<PersonHostBinding, PersonHostBindingError> {
    let claims = person_host_binding_claims(person, host, valid_from, valid_until)?;
    let acceptance = accept_person_host_binding(host, &claims)?;
    issue_person_host_binding_from_claims(host, authority, claims, acceptance).await
}

/// Checks the one-active-Host-per-Person and one-active-Person-per-Host invariant over a
/// caller-supplied binding set.
///
/// Only bindings active at `now` count. Every supplied binding's Person shape is validated. The
/// helper cannot see bindings the caller did not supply: did-sdk has no Person registry, so the
/// caller must pass the complete candidate set it relies on (for example the Person's locally
/// stored active binding plus the new offer). Signatures are not verified here; call
/// [`PersonHostBinding::verify_active`] for the binding being used.
pub fn verify_person_host_binding_set<'a, I>(
    bindings: I,
    now: u64,
) -> Result<(), PersonHostBindingError>
where
    I: IntoIterator<Item = &'a PersonHostBinding>,
{
    let mut person_hosts: HashMap<&str, &str> = HashMap::new();
    let mut host_persons: HashMap<&str, &str> = HashMap::new();
    for binding in bindings {
        binding.validate_shape()?;
        if !binding.is_active_at(now) {
            continue;
        }
        let person_id = binding.person_id();
        let host_id = binding.host_id();
        if person_hosts.insert(person_id, host_id).is_some() {
            return Err(PersonHostBindingError::MultipleActiveHostsForPerson(
                person_id.to_string(),
            ));
        }
        if host_persons.insert(host_id, person_id).is_some() {
            return Err(PersonHostBindingError::MultipleActivePersonsForHost(
                host_id.to_string(),
            ));
        }
    }
    Ok(())
}
