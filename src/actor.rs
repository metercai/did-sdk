//! Action actor context.
//!
//! `ActorContext` identifies the Principal, optional Role and executing Host of one state-changing
//! action. The Principal and Role names follow the same stable IDs and constraint fields as
//! [`HostBindingClaims`]. A Host Principal acts as itself and needs no PrincipalHostBinding; a
//! HostedPrincipal must carry a PrincipalHostBinding reference.
//!
//! The types here define the context shape and shape validation. Authority proof/currentness,
//! Host-key currentness, Role registry lookup and action-specific credential checks are performed
//! by the corresponding authority/profile verifiers.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::DidSdkError;
use crate::host::{
    HostBindingAuthorityVerifier, HostBindingClaims, HostBindingError, HostContext, HostRef,
    PrincipalHostBinding,
};

/// Stable Principal reference.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalRef {
    /// Principal kind. Known wire values are `host`, `address`, `service` and `participant`;
    /// authority-defined HostedPrincipal kinds are also allowed.
    pub kind: String,
    /// Stable Principal identifier (HostID, email, ServiceID, participant id, or authority ID).
    pub id: String,
}

impl PrincipalRef {
    /// Host Principal for `host_id`.
    #[must_use]
    pub fn host(host_id: impl Into<String>) -> Self {
        Self {
            kind: "host".into(),
            id: host_id.into(),
        }
    }

    /// Address Principal for a canonical email address.
    #[must_use]
    pub fn address(email: impl Into<String>) -> Self {
        Self {
            kind: "address".into(),
            id: email.into(),
        }
    }

    /// Service Principal for a service id.
    #[must_use]
    pub fn service(service_id: impl Into<String>) -> Self {
        Self {
            kind: "service".into(),
            id: service_id.into(),
        }
    }

    /// Participant Principal for a participant id.
    #[must_use]
    pub fn participant(participant_id: u32) -> Self {
        Self {
            kind: "participant".into(),
            id: participant_id.to_string(),
        }
    }

    /// Authority-defined HostedPrincipal.
    #[must_use]
    pub fn hosted(kind: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            id: id.into(),
        }
    }

    /// Principal named by one PrincipalHostBinding claims set.
    #[must_use]
    pub fn from_binding_claims(claims: &HostBindingClaims) -> Self {
        Self {
            kind: claims.subject_kind.clone(),
            id: claims.subject_id.clone(),
        }
    }

    /// Whether this is a Host Principal.
    #[must_use]
    pub fn is_host(&self) -> bool {
        self.kind == "host"
    }
}

/// Optional Role under which the Principal acts.
///
/// The fields mirror the optional role/scope/workspace constraints of a PrincipalHostBinding.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleRef {
    /// Role identifier, interpreted by the Principal authority's Role registry.
    pub role: String,
    /// Optional role/service scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Optional workspace constraint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
}

impl RoleRef {
    /// Role with no scope or workspace constraint.
    #[must_use]
    pub fn new(role: impl Into<String>) -> Self {
        Self {
            role: role.into(),
            scope: None,
            workspace: None,
        }
    }

    /// Attach a service/role scope.
    #[must_use]
    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// Attach a workspace constraint.
    #[must_use]
    pub fn with_workspace(mut self, workspace: impl Into<String>) -> Self {
        self.workspace = Some(workspace.into());
        self
    }
}

/// Reference to the PrincipalHostBinding authorizing a HostedPrincipal on a Host.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalHostBindingRef {
    /// Immutable PrincipalHostBinding claims hash.
    pub binding_hash: String,
}

impl PrincipalHostBindingRef {
    /// Construct a reference from an existing binding-claims hash.
    #[must_use]
    pub fn new(binding_hash: impl Into<String>) -> Self {
        Self {
            binding_hash: binding_hash.into(),
        }
    }

    /// Derive the reference from a signed PrincipalHostBinding.
    pub fn from_binding(binding: &PrincipalHostBinding) -> Result<Self, HostBindingError> {
        Ok(Self::new(binding.binding_hash()?))
    }
}

/// Failure while verifying an [`ActorContext`] against a live Host and verified binding.
#[derive(Debug, Error)]
pub enum ActorContextError {
    /// The ActorContext shape is invalid.
    #[error(transparent)]
    InvalidShape(#[from] DidSdkError),
    /// `ActorContext.host` differs from the current HostContext HostRef.
    #[error("ActorContext host does not match the live HostContext")]
    HostMismatch,
    /// A Host principal id differs from the live HostID.
    #[error("Host principal id does not match the live Host")]
    HostPrincipalMismatch,
    /// A HostedPrincipal did not carry a PrincipalHostBinding reference.
    #[error("a HostedPrincipal requires a PrincipalHostBinding reference")]
    PrincipalHostBindingRequired,
    /// A PrincipalHostBinding reference was not accompanied by the signed binding.
    #[error("the referenced PrincipalHostBinding was not supplied")]
    PrincipalHostBindingMissing,
    /// A signed binding was supplied for an ActorContext without a binding reference.
    #[error("a PrincipalHostBinding was supplied without an ActorContext reference")]
    PrincipalHostBindingUnexpected,
    /// The PrincipalHostBinding subject differs from the ActorContext principal.
    #[error("the PrincipalHostBinding subject does not match the ActorContext principal")]
    PrincipalMismatch,
    /// The PrincipalHostBinding is for a different HostID than the acting Host.
    #[error("the PrincipalHostBinding host_id does not match the acting Host")]
    HostBindingHostMismatch,
    /// The ActorContext binding reference differs from the signed binding hash.
    #[error("the PrincipalHostBinding hash does not match the ActorContext reference")]
    HostBindingHashMismatch,
    /// The PrincipalHostBinding is not active at the verification time.
    #[error("the PrincipalHostBinding is not active")]
    HostBindingInactive,
    /// The ActorContext role does not satisfy the PrincipalHostBinding constraints.
    #[error(
        "the PrincipalHostBinding role/scope/workspace constraints do not match the ActorContext role"
    )]
    RoleConstraintMismatch,
    /// PrincipalHostBinding proof or authority verification failed.
    #[error(transparent)]
    HostBinding(#[from] HostBindingError),
    /// The Principal's authority/role registry rejected the declared role.
    #[error("role authorization rejected: {0}")]
    RoleRejected(String),
}

/// Authorizes an ActorContext role through the Principal's authority/role registry.
///
/// The SDK verifies the binding role/scope/workspace constraints; this callback supplies the
/// authority-specific registry decision. It runs for Host principals and for HostedPrincipals
/// whose binding has already been verified.
#[async_trait]
pub trait ActorRoleAuthorizer: Send + Sync {
    /// Return `Ok(())` when the principal may act under `role` on `host`.
    async fn authorize(
        &self,
        principal: &PrincipalRef,
        role: Option<&RoleRef>,
        host: &HostRef,
        binding: Option<&HostBindingClaims>,
    ) -> Result<(), DidSdkError>;
}

/// Verified ActorContext and the verified PrincipalHostBinding claims when one applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedActor {
    /// Verified actor context.
    pub actor: ActorContext,
    /// Verified binding claims for a HostedPrincipal or an optional Host self-binding.
    pub principal_host_binding: Option<HostBindingClaims>,
}

/// Actor context of one state-changing action or credential issuance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorContext {
    /// Acting Principal.
    pub principal: PrincipalRef,
    /// Optional Role under which the Principal acts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<RoleRef>,
    /// Host executing the action.
    pub host: HostRef,
    /// PrincipalHostBinding reference. Required for a HostedPrincipal; omitted for a Host
    /// principal acting as itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_host_binding: Option<PrincipalHostBindingRef>,
}

impl ActorContext {
    /// Context for `principal` acting through `host` without a declared Role.
    #[must_use]
    pub fn new(principal: PrincipalRef, host: HostRef) -> Self {
        Self {
            principal,
            role: None,
            host,
            principal_host_binding: None,
        }
    }

    /// Declare the Role under which the Principal acts.
    #[must_use]
    pub fn with_role(mut self, role: RoleRef) -> Self {
        self.role = Some(role);
        self
    }

    /// Attach the PrincipalHostBinding reference for a HostedPrincipal.
    #[must_use]
    pub fn with_principal_host_binding(mut self, binding: PrincipalHostBindingRef) -> Self {
        self.principal_host_binding = Some(binding);
        self
    }

    /// Validate field shapes and the Host/HostedPrincipal binding-ref invariant.
    ///
    /// This does not verify Host-key currentness, the HostBinding authority proof/currentness, the
    /// Role registry, or action-specific credential evidence.
    pub fn validate_shape(&self) -> Result<(), DidSdkError> {
        crate::validate_field("principal.kind", &self.principal.kind)?;
        crate::validate_field("principal.id", &self.principal.id)?;
        self.host.validate()?;
        if let Some(role) = &self.role {
            crate::validate_field("role.role", &role.role)?;
            if let Some(scope) = &role.scope {
                crate::validate_field("role.scope", scope)?;
            }
            if let Some(workspace) = &role.workspace {
                crate::validate_field("role.workspace", workspace)?;
            }
        }
        match &self.principal_host_binding {
            Some(binding) => crate::validate_blake2b_hash_field(
                "principal_host_binding.binding_hash",
                &binding.binding_hash,
            )?,
            None if self.principal.is_host() => {}
            None => {
                return Err(DidSdkError::InvalidArgument(
                    "principal_host_binding is required for a HostedPrincipal".into(),
                ));
            }
        }
        Ok(())
    }

    /// Verify this ActorContext against the live Host and an authority-verified binding.
    ///
    /// This covers HostRef equality, the Host-principal exemption, optional Host self-binding,
    /// HostedPrincipal binding shape/active checks, subject/host/hash matching, binding role
    /// constraints and the authority role callback. `binding_verifier` owns authority proof,
    /// authority lifecycle and registry policy; the caller must separately enforce global Host
    /// currentness (HostIdentityAnchor) and action-specific credential/Anchor evidence.
    pub async fn verify(
        &self,
        host: &HostContext,
        principal_host_binding: Option<&PrincipalHostBinding>,
        binding_verifier: &dyn HostBindingAuthorityVerifier,
        role_authorizer: &dyn ActorRoleAuthorizer,
        now: u64,
    ) -> Result<VerifiedActor, ActorContextError> {
        self.validate_shape()?;
        if self.host != host.host_ref() {
            return Err(ActorContextError::HostMismatch);
        }
        if self.principal.is_host() && self.principal.id != host.host_id() {
            return Err(ActorContextError::HostPrincipalMismatch);
        }

        match (&self.principal_host_binding, principal_host_binding) {
            (None, None) => {
                if !self.principal.is_host() {
                    return Err(ActorContextError::PrincipalHostBindingRequired);
                }
                role_authorizer
                    .authorize(&self.principal, self.role.as_ref(), &self.host, None)
                    .await
                    .map_err(|error| ActorContextError::RoleRejected(error.to_string()))?;
                Ok(VerifiedActor {
                    actor: self.clone(),
                    principal_host_binding: None,
                })
            }
            (None, Some(_)) => Err(ActorContextError::PrincipalHostBindingUnexpected),
            (Some(_), None) => Err(ActorContextError::PrincipalHostBindingMissing),
            (Some(binding_ref), Some(binding)) => {
                binding.verify_claims(binding_verifier).await?;
                if !binding.claims.is_active_at(now) {
                    return Err(ActorContextError::HostBindingInactive);
                }
                if binding.claims.subject_kind != self.principal.kind
                    || binding.claims.subject_id != self.principal.id
                {
                    return Err(ActorContextError::PrincipalMismatch);
                }
                if binding.claims.host_id != host.host_id() {
                    return Err(ActorContextError::HostBindingHostMismatch);
                }
                if binding.binding_hash()? != binding_ref.binding_hash {
                    return Err(ActorContextError::HostBindingHashMismatch);
                }
                if !role_constraints_match(&binding.claims, self.role.as_ref()) {
                    return Err(ActorContextError::RoleConstraintMismatch);
                }
                role_authorizer
                    .authorize(
                        &self.principal,
                        self.role.as_ref(),
                        &self.host,
                        Some(&binding.claims),
                    )
                    .await
                    .map_err(|error| ActorContextError::RoleRejected(error.to_string()))?;
                Ok(VerifiedActor {
                    actor: self.clone(),
                    principal_host_binding: Some(binding.claims.clone()),
                })
            }
        }
    }
}

fn role_constraints_match(claims: &HostBindingClaims, role: Option<&RoleRef>) -> bool {
    if let Some(binding_role) = claims.role.as_deref()
        && role.map(|value| value.role.as_str()) != Some(binding_role)
    {
        return false;
    }
    if let Some(scope) = claims.scope.as_deref()
        && role.and_then(|value| value.scope.as_deref()) != Some(scope)
    {
        return false;
    }
    if let Some(workspace) = claims.workspace.as_deref()
        && role.and_then(|value| value.workspace.as_deref()) != Some(workspace)
    {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::crypto::{ed25519::public_key_from_seed, encode_did_key};
    use crate::host::runtime::test_support::initialize_test_main;
    use crate::host::{
        HostBindingAuthoritySigner, HostBindingState, HostRuntime, accept_principal_host_binding,
        issue_principal_host_binding,
    };
    use async_trait::async_trait;

    struct TestSigner {
        seed: [u8; 32],
        issuer: String,
    }

    impl TestSigner {
        fn new(seed: [u8; 32]) -> Self {
            Self {
                seed,
                issuer: encode_did_key(&public_key_from_seed(&seed)),
            }
        }
    }

    #[async_trait]
    impl HostBindingAuthoritySigner for TestSigner {
        fn issuer_did(&self) -> &str {
            &self.issuer
        }

        async fn sign_host_binding_claims(
            &self,
            claims_input: &[u8],
        ) -> Result<Vec<u8>, DidSdkError> {
            Ok(crate::crypto::ed25519::sign_with_seed(
                &self.seed,
                claims_input,
            ))
        }
    }

    struct DidKeyAuthority {
        expected_issuer: String,
    }

    #[async_trait]
    impl HostBindingAuthorityVerifier for DidKeyAuthority {
        async fn verify(
            &self,
            binding: &PrincipalHostBinding,
            claims_input: &[u8],
        ) -> Result<(), HostBindingError> {
            if binding.claims.issuer != self.expected_issuer {
                return Err(HostBindingError::AuthorityRejected(
                    "unexpected authority issuer".into(),
                ));
            }
            binding.verify_did_key_authority_signature(claims_input)
        }
    }

    struct AllowRoles;

    #[async_trait]
    impl ActorRoleAuthorizer for AllowRoles {
        async fn authorize(
            &self,
            _principal: &PrincipalRef,
            _role: Option<&RoleRef>,
            _host: &HostRef,
            _binding: Option<&HostBindingClaims>,
        ) -> Result<(), DidSdkError> {
            Ok(())
        }
    }

    struct DenyRoles;

    #[async_trait]
    impl ActorRoleAuthorizer for DenyRoles {
        async fn authorize(
            &self,
            _principal: &PrincipalRef,
            _role: Option<&RoleRef>,
            _host: &HostRef,
            _binding: Option<&HostBindingClaims>,
        ) -> Result<(), DidSdkError> {
            Err(DidSdkError::InvalidArgument("role denied".into()))
        }
    }

    fn runtime_claims(
        signer: &TestSigner,
        authority: &HostContext,
        bound: &HostContext,
        subject_kind: &str,
        subject_id: &str,
        role: Option<&str>,
    ) -> HostBindingClaims {
        let binding = bound.current_host_key_binding();
        HostBindingClaims {
            issuer: signer.issuer.clone(),
            subject_kind: subject_kind.into(),
            subject_id: subject_id.into(),
            host_id: bound.host_id().to_string(),
            role: role.map(str::to_string),
            scope: None,
            workspace: None,
            valid_from: 1,
            valid_until: None,
            binding_state: HostBindingState::Active,
            initial_host_key_binding_hash: binding.binding_hash(),
            initial_hkb_generation: binding.generation,
            issuer_host: authority.host_ref(),
        }
    }

    async fn host_binding_fixture(
        subject_kind: &str,
        subject_id: &str,
        role: Option<&str>,
    ) -> (
        HostRuntime,
        HostRuntime,
        TestSigner,
        PrincipalHostBinding,
        DidKeyAuthority,
    ) {
        let (authority_runtime, _authority_dir) = initialize_test_main().await;
        let (bound_runtime, _bound_dir) = initialize_test_main().await;
        let authority = authority_runtime.context();
        let bound = bound_runtime.context();
        let signer = TestSigner::new([0x77; 32]);
        let claims = runtime_claims(&signer, &authority, &bound, subject_kind, subject_id, role);
        let acceptance = accept_principal_host_binding(&bound, &claims).expect("acceptance");
        let binding = issue_principal_host_binding(&authority, &signer, claims, acceptance)
            .await
            .expect("binding");
        let verifier = DidKeyAuthority {
            expected_issuer: signer.issuer.clone(),
        };
        (authority_runtime, bound_runtime, signer, binding, verifier)
    }

    #[tokio::test]
    async fn hosted_principal_verifies_with_live_host_and_binding() {
        let (authority_runtime, bound_runtime, signer, binding, verifier) =
            host_binding_fixture("address", "alice@example.com", None).await;
        let authority = authority_runtime.context();
        let bound = bound_runtime.context();
        let actor = ActorContext::new(PrincipalRef::address("alice@example.com"), bound.host_ref())
            .with_principal_host_binding(PrincipalHostBindingRef::from_binding(&binding).unwrap());

        let verified = actor
            .verify(&bound, Some(&binding), &verifier, &AllowRoles, 1)
            .await
            .expect("verified actor");
        assert_eq!(verified.actor.principal.id, "alice@example.com");
        assert_eq!(
            verified.principal_host_binding.expect("binding").subject_id,
            "alice@example.com"
        );

        let host_actor = ActorContext::new(PrincipalRef::host(bound.host_id()), bound.host_ref());
        let verified = host_actor
            .verify(&bound, None, &verifier, &AllowRoles, 1)
            .await
            .expect("verified host actor");
        assert!(verified.principal_host_binding.is_none());

        let host_binding_actor =
            ActorContext::new(PrincipalRef::host(bound.host_id()), bound.host_ref())
                .with_principal_host_binding(
                    PrincipalHostBindingRef::from_binding(&binding).unwrap(),
                );
        let error = host_binding_actor
            .verify(&bound, Some(&binding), &verifier, &AllowRoles, 1)
            .await
            .expect_err("subject mismatch");
        assert!(matches!(error, ActorContextError::PrincipalMismatch));

        let host_claims =
            runtime_claims(&signer, &authority, &bound, "host", bound.host_id(), None);
        let acceptance = accept_principal_host_binding(&bound, &host_claims).expect("acceptance");
        let host_self_binding =
            issue_principal_host_binding(&authority, &signer, host_claims, acceptance)
                .await
                .expect("host self-binding");
        let self_bound_actor =
            ActorContext::new(PrincipalRef::host(bound.host_id()), bound.host_ref())
                .with_principal_host_binding(
                    PrincipalHostBindingRef::from_binding(&host_self_binding).unwrap(),
                );
        let verified = self_bound_actor
            .verify(&bound, Some(&host_self_binding), &verifier, &AllowRoles, 1)
            .await
            .expect("host self-binding verifies");
        assert_eq!(
            verified
                .principal_host_binding
                .expect("host binding")
                .subject_kind,
            "host"
        );

        let wrong_host_actor = ActorContext::new(
            PrincipalRef::address("alice@example.com"),
            authority.host_ref(),
        )
        .with_principal_host_binding(PrincipalHostBindingRef::from_binding(&binding).unwrap());
        let error = wrong_host_actor
            .verify(&bound, Some(&binding), &verifier, &AllowRoles, 1)
            .await
            .expect_err("host mismatch");
        assert!(matches!(error, ActorContextError::HostMismatch));
    }

    #[tokio::test]
    async fn actor_context_verification_rejects_bad_bindings_and_roles() {
        let (authority_runtime, bound_runtime, _signer, binding, verifier) =
            host_binding_fixture("address", "alice@example.com", None).await;
        let bound = bound_runtime.context();
        let _ = authority_runtime;

        let actor = ActorContext::new(PrincipalRef::address("alice@example.com"), bound.host_ref())
            .with_principal_host_binding(PrincipalHostBindingRef::from_binding(&binding).unwrap());
        let error = actor
            .verify(&bound, Some(&binding), &verifier, &AllowRoles, 0)
            .await
            .expect_err("inactive");
        assert!(matches!(error, ActorContextError::HostBindingInactive));

        let wrong_ref =
            ActorContext::new(PrincipalRef::address("alice@example.com"), bound.host_ref())
                .with_principal_host_binding(PrincipalHostBindingRef::new(format!(
                    "blake2b:{}",
                    "c".repeat(64)
                )));
        let error = wrong_ref
            .verify(&bound, Some(&binding), &verifier, &AllowRoles, 1)
            .await
            .expect_err("hash");
        assert!(matches!(error, ActorContextError::HostBindingHashMismatch));

        let wrong_principal =
            ActorContext::new(PrincipalRef::address("bob@example.com"), bound.host_ref())
                .with_principal_host_binding(
                    PrincipalHostBindingRef::from_binding(&binding).unwrap(),
                );
        let error = wrong_principal
            .verify(&bound, Some(&binding), &verifier, &AllowRoles, 1)
            .await
            .expect_err("principal");
        assert!(matches!(error, ActorContextError::PrincipalMismatch));

        let denied = actor
            .verify(&bound, Some(&binding), &verifier, &DenyRoles, 1)
            .await
            .expect_err("role denied");
        assert!(matches!(denied, ActorContextError::RoleRejected(_)));

        let wrong_verifier = DidKeyAuthority {
            expected_issuer: encode_did_key(&public_key_from_seed(&[0x78; 32])),
        };
        let error = actor
            .verify(&bound, Some(&binding), &wrong_verifier, &AllowRoles, 1)
            .await
            .expect_err("authority");
        assert!(matches!(
            error,
            ActorContextError::HostBinding(HostBindingError::AuthorityRejected(_))
        ));
    }

    #[tokio::test]
    async fn actor_context_role_constraint_must_match_binding() {
        let (authority_runtime, bound_runtime, signer, binding, verifier) =
            host_binding_fixture("address", "alice@example.com", Some("operator")).await;
        let bound = bound_runtime.context();
        let actor = ActorContext::new(PrincipalRef::address("alice@example.com"), bound.host_ref())
            .with_principal_host_binding(PrincipalHostBindingRef::from_binding(&binding).unwrap());

        let error = actor
            .verify(&bound, Some(&binding), &verifier, &AllowRoles, 1)
            .await
            .expect_err("role constraint");
        assert!(matches!(error, ActorContextError::RoleConstraintMismatch));

        let authority = authority_runtime.context();
        let claims = runtime_claims(
            &signer,
            &authority,
            &bound,
            "address",
            "alice@example.com",
            Some("operator"),
        );
        let acceptance = accept_principal_host_binding(&bound, &claims).expect("acceptance");
        let role_binding = issue_principal_host_binding(&authority, &signer, claims, acceptance)
            .await
            .expect("binding");
        let actor = ActorContext::new(PrincipalRef::address("alice@example.com"), bound.host_ref())
            .with_role(RoleRef::new("operator"))
            .with_principal_host_binding(
                PrincipalHostBindingRef::from_binding(&role_binding).unwrap(),
            );
        actor
            .verify(&bound, Some(&role_binding), &verifier, &AllowRoles, 1)
            .await
            .expect("matching role constraint");
    }

    fn host_ref() -> HostRef {
        HostRef {
            host_id: format!("host_{}", "a".repeat(64)),
            host_did: encode_did_key(&public_key_from_seed(&[7u8; 32])),
            host_key_binding_hash: format!("blake2b:{}", "b".repeat(64)),
            generation: 1,
        }
    }

    fn binding_ref() -> PrincipalHostBindingRef {
        PrincipalHostBindingRef::new(format!("blake2b:{}", "c".repeat(64)))
    }

    #[test]
    fn principal_and_role_constructors_use_stable_ids() {
        assert_eq!(PrincipalRef::host("host_a").kind, "host");
        assert!(PrincipalRef::host("host_a").is_host());
        assert_eq!(PrincipalRef::address("a@example.com").kind, "address");
        assert_eq!(PrincipalRef::service("service:a").id, "service:a");
        assert_eq!(PrincipalRef::participant(7).id, "7");
        assert_eq!(PrincipalRef::hosted("custom", "id").kind, "custom");

        let role = RoleRef::new("ChainOwner")
            .with_scope("service:a")
            .with_workspace("/tmp/ws");
        assert_eq!(role.role, "ChainOwner");
        assert_eq!(role.scope.as_deref(), Some("service:a"));
        assert_eq!(role.workspace.as_deref(), Some("/tmp/ws"));
    }

    #[test]
    fn host_context_needs_no_binding_but_hosted_principal_does() {
        let host = host_ref();
        let actor = ActorContext::new(PrincipalRef::host(host.host_id.clone()), host.clone());
        actor.validate_shape().expect("host actor");

        let hosted = ActorContext::new(PrincipalRef::address("a@example.com"), host);
        assert!(hosted.validate_shape().is_err());
        assert!(
            hosted
                .with_principal_host_binding(binding_ref())
                .validate_shape()
                .is_ok()
        );
    }

    #[test]
    fn malformed_shape_fields_are_rejected() {
        let host = host_ref();
        let bad_role = ActorContext::new(PrincipalRef::host(host.host_id.clone()), host.clone())
            .with_role(RoleRef::new(""));
        assert!(bad_role.validate_shape().is_err());

        let bad_binding = ActorContext::new(PrincipalRef::service("service:a"), host)
            .with_principal_host_binding(PrincipalHostBindingRef::new("not-a-hash"));
        assert!(bad_binding.validate_shape().is_err());
    }

    #[test]
    fn actor_context_serializes_stable_fields_without_empty_binding() {
        let host = host_ref();
        let actor = ActorContext::new(PrincipalRef::host(host.host_id.clone()), host);
        let json = serde_json::to_value(&actor).expect("actor json");
        assert_eq!(json["principal"]["kind"], "host");
        assert_eq!(json["principal"]["id"], format!("host_{}", "a".repeat(64)));
        assert!(json.get("principal_host_binding").is_none());
    }
}
