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

use serde::{Deserialize, Serialize};

use crate::DidSdkError;
use crate::host::{HostBindingClaims, HostBindingError, HostRef, PrincipalHostBinding};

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
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::crypto::{ed25519::public_key_from_seed, encode_did_key};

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
