//! Owner-approved Credential profile registry.
//!
//! The final design defines ten core credential profiles. This module is the single place that
//! declares which of those profiles are implemented with the required Host evidence and can
//! therefore be recognized by verifiers. Profiles are registered by their exact wire profile
//! string (including version); unknown profiles are not accepted.
//!
//! All ten owner-approved core profiles are implemented and accepted by [`ProfileRegistry::CORE`]:
//! the three Host profiles, ServiceIdentityBinding, EmailBindingVC, the three host-grounded Anchor
//! profiles, AuthorityDelegation v2, PersonIdentityCredential and PersonServiceRelationshipVC.
//! [`PLANNED_CORE_PROFILES`] is empty.
//! Extension profiles need separate explicit registration and are not accepted by the core
//! registry.

use crate::host::{
    HOST_IDENTITY_ANCHOR_PROFILE, HOST_KEY_BINDING_PROFILE, HOST_PRINCIPAL_BINDING_PROFILE,
};

/// Frozen wire profile for EmailBinding anchor v2 claims.
pub const EMAIL_BINDING_PROFILE: &str = "anchor.email-binding/v2";
/// Frozen wire profile for DomainControl Anchor claims.
pub const DOMAIN_CONTROL_PROFILE: &str = "anchor.domain-control/v1";
/// Frozen wire profile for EmailBindingVC.
pub const EMAIL_BINDING_VC_PROFILE: &str = "credential.email-binding-vc/v1";
/// Frozen wire profile for ServiceIdentityBinding.
pub const SERVICE_IDENTITY_BINDING_PROFILE: &str = "credential.service-identity-binding/v2";
/// Frozen wire profile for the merged AuthorityDelegation v2.
pub const AUTHORITY_DELEGATION_PROFILE: &str = "credential.authority-delegation/v2";
/// Frozen wire profile for PersonIdentityCredential.
pub const PERSON_IDENTITY_CREDENTIAL_PROFILE: &str = "credential.person-identity/v1";
/// Frozen wire profile for PersonServiceRelationshipVC.
pub const PERSON_SERVICE_RELATIONSHIP_PROFILE: &str = "credential.person-service-relationship/v1";

/// Broad credential category.
///
/// The taxonomy is deliberately exhaustive with exactly **two** variants:
///
/// * [`CredentialKind::Anchor`] — an anchor: a public fact registered with an
///   Anchor authority (an `AnchorRecord` / anchor claim).
/// * [`CredentialKind::Vc`] — any verifiable, holder- or subject-facing
///   credential. This includes **both** W3C Verifiable Credentials
///   ([`CredentialFormat::W3cVc`]) and non-W3C/native Provider credentials
///   ([`CredentialFormat::ProviderVc`]). `Vc` does not mean "W3C VC"; inspect
///   [`CredentialFormat`] (or [`CredentialFormat::is_w3c_vc`] /
///   [`CredentialFormat::is_non_w3c_vc`]) for the wire shape.
///
/// There is no third `CredentialKind` for proofs or references.
/// `HostExecutionProof` is a purpose-bound proof, `HostRef` is a reference and
/// `AnchorProof` is an attestation proof; none of them is a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialKind {
    /// A public fact registered with an Anchor authority.
    Anchor,
    /// A verifiable, holder- or subject-facing credential: either a W3C VC
    /// ([`CredentialFormat::W3cVc`]) or a non-W3C/native Provider VC
    /// ([`CredentialFormat::ProviderVc`]).
    Vc,
}

impl CredentialKind {
    /// Whether this is the Anchor category.
    #[must_use]
    pub const fn is_anchor(self) -> bool {
        matches!(self, Self::Anchor)
    }

    /// Whether this is a VC (W3C VC or non-W3C/native Provider VC).
    #[must_use]
    pub const fn is_vc(self) -> bool {
        matches!(self, Self::Vc)
    }
}

/// Credential representation format.
///
/// `W3cVc` and `ProviderVc` are the two forms that live under
/// [`CredentialKind::Vc`]. `ProviderVc` is the non-W3C/native credential form;
/// it is not a separate `CredentialKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialFormat {
    /// Anchor type-level claim payload (under [`CredentialKind::Anchor`]).
    AnchorClaim,
    /// W3C Verifiable Credential JSON (a [`CredentialKind::Vc`] form).
    W3cVc,
    /// Provider-defined (non-W3C/native) credential body plus provider proof
    /// (a [`CredentialKind::Vc`] form).
    ProviderVc,
}

impl CredentialFormat {
    /// Whether this format is a W3C Verifiable Credential.
    #[must_use]
    pub const fn is_w3c_vc(self) -> bool {
        matches!(self, Self::W3cVc)
    }

    /// Whether this format is a non-W3C/native Provider credential.
    #[must_use]
    pub const fn is_non_w3c_vc(self) -> bool {
        matches!(self, Self::ProviderVc)
    }

    /// Whether this format is an Anchor type-level claim payload.
    #[must_use]
    pub const fn is_anchor_claim(self) -> bool {
        matches!(self, Self::AnchorClaim)
    }
}

/// Stable subject kind used by a credential profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialSubjectKind {
    /// The credential subject is a Host.
    Host,
    /// The credential subject is a HostedPrincipal: Address, Service, or Participant.
    HostedPrincipal,
    /// The credential subject is an Address.
    Address,
    /// The credential subject is a Resource such as a Domain.
    Resource,
    /// The credential subject is a Service principal.
    Service,
    /// The credential subject is a Participant principal.
    Participant,
    /// The credential subject is a Person principal.
    Person,
}

/// Kind of authority allowed to issue a credential profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialIssuerAuthority {
    /// The Subject Host signs for itself.
    HostSelf,
    /// The Principal authority that governs the Subject.
    PrincipalAuthority,
    /// A Gateway Service authority.
    GatewayService,
    /// An Advanced Service authority.
    AdvancedService,
    /// A chain-owner root/platform authority or service registry.
    ChainOwnerAuthority,
    /// chain-owner governance authority.
    ChainOwnerGovernance,
    /// A real-world identity Provider registered for Person identity.
    PersonIdentityProvider,
    /// A ServiceID acting as a Service authority.
    Service,
}

/// Rule for a profile's subjectHost.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubjectHostPolicy {
    /// The credential requires a subjectHost; for Host subjects it is the Subject Host itself.
    Required,
    /// The subjectHost must match the Host named by the profile's active HostBinding.
    BoundByHostBinding,
    /// The profile has no subjectHost, for example a Resource subject.
    Forbidden,
    /// The subject can act through any active HostBinding of its principal.
    AnyActiveHostBinding,
    /// The profile binds a required `host_id` claim instead of a `subject_host` field.
    HostIdClaim,
}

/// Semantic identity of one owner-approved core credential profile.
///
/// Having a variant here does not mean the profile is wired into
/// [`ProfileRegistry::CORE`]. Only registered profiles are accepted by verifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialProfileKind {
    /// HostKeyBinding Provider VC.
    HostKeyBinding,
    /// PrincipalHostBinding Provider VC.
    PrincipalHostBinding,
    /// EmailBinding Anchor claim.
    EmailBinding,
    /// DomainControl Anchor claim.
    DomainControl,
    /// HostIdentityAnchor Anchor claim.
    HostIdentityAnchor,
    /// EmailBindingVC W3C VC.
    EmailBindingVc,
    /// ServiceIdentityBinding Provider VC.
    ServiceIdentityBinding,
    /// AuthorityDelegation Provider VC.
    AuthorityDelegation,
    /// PersonIdentityCredential W3C VC.
    PersonIdentityCredential,
    /// PersonServiceRelationshipVC W3C VC.
    PersonServiceRelationship,
}

/// Metadata for one owner-approved core credential profile, implemented or planned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialProfile {
    /// Exact registered profile string, including version.
    pub profile: &'static str,
    /// Semantic core profile represented by this entry.
    pub kind: CredentialProfileKind,
    /// Anchor or VC category.
    pub credential_kind: CredentialKind,
    /// Wire representation format.
    pub format: CredentialFormat,
    /// Subject kind.
    pub subject: CredentialSubjectKind,
    /// Authority allowed to issue this profile.
    pub issuer_authority: CredentialIssuerAuthority,
    /// subjectHost rule.
    pub subject_host: SubjectHostPolicy,
}

static CORE_PROFILES: [CredentialProfile; 10] = [
    CredentialProfile {
        profile: HOST_KEY_BINDING_PROFILE,
        kind: CredentialProfileKind::HostKeyBinding,
        credential_kind: CredentialKind::Vc,
        format: CredentialFormat::ProviderVc,
        subject: CredentialSubjectKind::Host,
        issuer_authority: CredentialIssuerAuthority::HostSelf,
        subject_host: SubjectHostPolicy::Required,
    },
    CredentialProfile {
        profile: HOST_PRINCIPAL_BINDING_PROFILE,
        kind: CredentialProfileKind::PrincipalHostBinding,
        credential_kind: CredentialKind::Vc,
        format: CredentialFormat::ProviderVc,
        subject: CredentialSubjectKind::HostedPrincipal,
        issuer_authority: CredentialIssuerAuthority::PrincipalAuthority,
        subject_host: SubjectHostPolicy::BoundByHostBinding,
    },
    CredentialProfile {
        profile: HOST_IDENTITY_ANCHOR_PROFILE,
        kind: CredentialProfileKind::HostIdentityAnchor,
        credential_kind: CredentialKind::Anchor,
        format: CredentialFormat::AnchorClaim,
        subject: CredentialSubjectKind::Host,
        issuer_authority: CredentialIssuerAuthority::HostSelf,
        subject_host: SubjectHostPolicy::Required,
    },
    CredentialProfile {
        profile: SERVICE_IDENTITY_BINDING_PROFILE,
        kind: CredentialProfileKind::ServiceIdentityBinding,
        credential_kind: CredentialKind::Vc,
        format: CredentialFormat::ProviderVc,
        subject: CredentialSubjectKind::Service,
        issuer_authority: CredentialIssuerAuthority::ChainOwnerAuthority,
        subject_host: SubjectHostPolicy::AnyActiveHostBinding,
    },
    CredentialProfile {
        profile: EMAIL_BINDING_VC_PROFILE,
        kind: CredentialProfileKind::EmailBindingVc,
        credential_kind: CredentialKind::Vc,
        format: CredentialFormat::W3cVc,
        subject: CredentialSubjectKind::Address,
        issuer_authority: CredentialIssuerAuthority::GatewayService,
        subject_host: SubjectHostPolicy::BoundByHostBinding,
    },
    CredentialProfile {
        profile: EMAIL_BINDING_PROFILE,
        kind: CredentialProfileKind::EmailBinding,
        credential_kind: CredentialKind::Anchor,
        format: CredentialFormat::AnchorClaim,
        subject: CredentialSubjectKind::Address,
        issuer_authority: CredentialIssuerAuthority::GatewayService,
        subject_host: SubjectHostPolicy::BoundByHostBinding,
    },
    CredentialProfile {
        profile: DOMAIN_CONTROL_PROFILE,
        kind: CredentialProfileKind::DomainControl,
        credential_kind: CredentialKind::Anchor,
        format: CredentialFormat::AnchorClaim,
        subject: CredentialSubjectKind::Resource,
        issuer_authority: CredentialIssuerAuthority::GatewayService,
        subject_host: SubjectHostPolicy::Forbidden,
    },
    CredentialProfile {
        profile: AUTHORITY_DELEGATION_PROFILE,
        kind: CredentialProfileKind::AuthorityDelegation,
        credential_kind: CredentialKind::Vc,
        format: CredentialFormat::ProviderVc,
        subject: CredentialSubjectKind::HostedPrincipal,
        issuer_authority: CredentialIssuerAuthority::ChainOwnerGovernance,
        subject_host: SubjectHostPolicy::AnyActiveHostBinding,
    },
    CredentialProfile {
        profile: PERSON_IDENTITY_CREDENTIAL_PROFILE,
        kind: CredentialProfileKind::PersonIdentityCredential,
        credential_kind: CredentialKind::Vc,
        format: CredentialFormat::W3cVc,
        subject: CredentialSubjectKind::Person,
        issuer_authority: CredentialIssuerAuthority::PersonIdentityProvider,
        subject_host: SubjectHostPolicy::HostIdClaim,
    },
    CredentialProfile {
        profile: PERSON_SERVICE_RELATIONSHIP_PROFILE,
        kind: CredentialProfileKind::PersonServiceRelationship,
        credential_kind: CredentialKind::Vc,
        format: CredentialFormat::W3cVc,
        subject: CredentialSubjectKind::Person,
        issuer_authority: CredentialIssuerAuthority::Service,
        subject_host: SubjectHostPolicy::HostIdClaim,
    },
];

/// Reserved frozen core profiles that are not accepted yet. All current core profiles are
/// implemented, so this catalogue is empty.
pub static PLANNED_CORE_PROFILES: [CredentialProfile; 0] = [];

/// Statically registered credential profiles.
#[derive(Debug, Clone, Copy)]
pub struct ProfileRegistry {
    profiles: &'static [CredentialProfile],
}

impl CredentialProfile {
    /// Whether this profile is a W3C Verifiable Credential
    /// ([`CredentialKind::Vc`] with [`CredentialFormat::W3cVc`]).
    #[must_use]
    pub const fn is_w3c_vc(&self) -> bool {
        self.credential_kind.is_vc() && self.format.is_w3c_vc()
    }

    /// Whether this profile is a non-W3C/native Provider VC
    /// ([`CredentialKind::Vc`] with [`CredentialFormat::ProviderVc`]).
    #[must_use]
    pub const fn is_non_w3c_vc(&self) -> bool {
        self.credential_kind.is_vc() && self.format.is_non_w3c_vc()
    }
}

impl ProfileRegistry {
    /// Owner-approved core profiles whose host-aware wire forms are implemented.
    pub const CORE: Self = Self {
        profiles: &CORE_PROFILES,
    };

    /// Return every registered profile.
    #[must_use]
    pub const fn profiles(&self) -> &'static [CredentialProfile] {
        self.profiles
    }

    /// Look one profile up by its exact wire profile string, including version.
    #[must_use]
    pub fn lookup(&self, profile: &str) -> Option<&'static CredentialProfile> {
        self.profiles.iter().find(|entry| entry.profile == profile)
    }

    /// Look one semantic profile up by kind.
    #[must_use]
    pub fn for_kind(&self, kind: CredentialProfileKind) -> Option<&'static CredentialProfile> {
        self.profiles.iter().find(|entry| entry.kind == kind)
    }

    /// Whether `profile` is registered as the given semantic kind.
    #[must_use]
    pub fn matches(&self, profile: &str, kind: CredentialProfileKind) -> bool {
        self.lookup(profile).is_some_and(|entry| entry.kind == kind)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use std::collections::HashSet;

    #[test]
    fn core_registry_contains_only_implemented_profiles() {
        let profiles = ProfileRegistry::CORE.profiles();
        assert_eq!(profiles.len(), 10);

        let host_key = ProfileRegistry::CORE
            .lookup(HOST_KEY_BINDING_PROFILE)
            .expect("HostKeyBinding profile");
        assert_eq!(host_key.kind, CredentialProfileKind::HostKeyBinding);
        assert_eq!(host_key.credential_kind, CredentialKind::Vc);
        assert_eq!(host_key.format, CredentialFormat::ProviderVc);
        assert_eq!(host_key.subject, CredentialSubjectKind::Host);
        assert_eq!(
            host_key.issuer_authority,
            CredentialIssuerAuthority::HostSelf
        );
        assert_eq!(host_key.subject_host, SubjectHostPolicy::Required);

        let principal = ProfileRegistry::CORE
            .for_kind(CredentialProfileKind::PrincipalHostBinding)
            .expect("PrincipalHostBinding profile");
        assert_eq!(principal.profile, HOST_PRINCIPAL_BINDING_PROFILE);
        assert_eq!(principal.subject, CredentialSubjectKind::HostedPrincipal);
        assert_eq!(
            principal.subject_host,
            SubjectHostPolicy::BoundByHostBinding
        );

        let anchor = ProfileRegistry::CORE
            .for_kind(CredentialProfileKind::HostIdentityAnchor)
            .expect("HostIdentityAnchor profile");
        assert_eq!(anchor.profile, HOST_IDENTITY_ANCHOR_PROFILE);
        assert_eq!(anchor.credential_kind, CredentialKind::Anchor);
        assert_eq!(anchor.format, CredentialFormat::AnchorClaim);

        let service = ProfileRegistry::CORE
            .for_kind(CredentialProfileKind::ServiceIdentityBinding)
            .expect("ServiceIdentityBinding profile");
        assert_eq!(service.profile, SERVICE_IDENTITY_BINDING_PROFILE);
        assert_eq!(service.credential_kind, CredentialKind::Vc);
        assert_eq!(service.format, CredentialFormat::ProviderVc);
        assert_eq!(service.subject, CredentialSubjectKind::Service);
        assert_eq!(
            service.issuer_authority,
            CredentialIssuerAuthority::ChainOwnerAuthority
        );
        assert_eq!(
            service.subject_host,
            SubjectHostPolicy::AnyActiveHostBinding
        );

        let email_vc = ProfileRegistry::CORE
            .for_kind(CredentialProfileKind::EmailBindingVc)
            .expect("EmailBindingVC profile");
        assert_eq!(email_vc.profile, EMAIL_BINDING_VC_PROFILE);
        assert_eq!(email_vc.credential_kind, CredentialKind::Vc);
        assert_eq!(email_vc.format, CredentialFormat::W3cVc);
        assert_eq!(email_vc.subject, CredentialSubjectKind::Address);
        assert_eq!(
            email_vc.issuer_authority,
            CredentialIssuerAuthority::GatewayService
        );
        assert_eq!(email_vc.subject_host, SubjectHostPolicy::BoundByHostBinding);

        let email_anchor = ProfileRegistry::CORE
            .for_kind(CredentialProfileKind::EmailBinding)
            .expect("EmailBinding profile");
        assert_eq!(email_anchor.profile, EMAIL_BINDING_PROFILE);
        assert_eq!(email_anchor.credential_kind, CredentialKind::Anchor);
        assert_eq!(email_anchor.format, CredentialFormat::AnchorClaim);
        assert_eq!(email_anchor.subject, CredentialSubjectKind::Address);
        assert_eq!(
            email_anchor.issuer_authority,
            CredentialIssuerAuthority::GatewayService
        );
        assert_eq!(
            email_anchor.subject_host,
            SubjectHostPolicy::BoundByHostBinding
        );

        let domain_anchor = ProfileRegistry::CORE
            .for_kind(CredentialProfileKind::DomainControl)
            .expect("DomainControl profile");
        assert_eq!(domain_anchor.profile, DOMAIN_CONTROL_PROFILE);
        assert_eq!(domain_anchor.subject, CredentialSubjectKind::Resource);
        assert_eq!(domain_anchor.subject_host, SubjectHostPolicy::Forbidden);

        let delegation = ProfileRegistry::CORE
            .for_kind(CredentialProfileKind::AuthorityDelegation)
            .expect("AuthorityDelegation profile");
        assert_eq!(delegation.profile, AUTHORITY_DELEGATION_PROFILE);
        assert_eq!(delegation.credential_kind, CredentialKind::Vc);
        assert_eq!(delegation.format, CredentialFormat::ProviderVc);
        assert_eq!(delegation.subject, CredentialSubjectKind::HostedPrincipal);
        assert_eq!(
            delegation.issuer_authority,
            CredentialIssuerAuthority::ChainOwnerGovernance
        );
        assert_eq!(
            delegation.subject_host,
            SubjectHostPolicy::AnyActiveHostBinding
        );

        let person_identity = ProfileRegistry::CORE
            .for_kind(CredentialProfileKind::PersonIdentityCredential)
            .expect("PersonIdentityCredential profile");
        assert_eq!(person_identity.profile, PERSON_IDENTITY_CREDENTIAL_PROFILE);
        assert_eq!(person_identity.credential_kind, CredentialKind::Vc);
        assert_eq!(person_identity.format, CredentialFormat::W3cVc);
        assert_eq!(person_identity.subject, CredentialSubjectKind::Person);
        assert_eq!(
            person_identity.issuer_authority,
            CredentialIssuerAuthority::PersonIdentityProvider
        );
        assert_eq!(person_identity.subject_host, SubjectHostPolicy::HostIdClaim);

        let relationship = ProfileRegistry::CORE
            .for_kind(CredentialProfileKind::PersonServiceRelationship)
            .expect("PersonServiceRelationship profile");
        assert_eq!(relationship.profile, PERSON_SERVICE_RELATIONSHIP_PROFILE);
        assert_eq!(relationship.credential_kind, CredentialKind::Vc);
        assert_eq!(relationship.format, CredentialFormat::W3cVc);
        assert_eq!(relationship.subject, CredentialSubjectKind::Person);
        assert_eq!(
            relationship.issuer_authority,
            CredentialIssuerAuthority::Service
        );
        assert_eq!(relationship.subject_host, SubjectHostPolicy::HostIdClaim);
    }

    #[test]
    fn unknown_profiles_and_wrong_kinds_are_rejected() {
        assert!(
            ProfileRegistry::CORE
                .lookup("host.key-binding/v9")
                .is_none()
        );
        assert!(ProfileRegistry::CORE.lookup("EmailBinding-v1").is_none());
        assert!(!ProfileRegistry::CORE.matches(
            HOST_KEY_BINDING_PROFILE,
            CredentialProfileKind::HostIdentityAnchor
        ));
        assert!(ProfileRegistry::CORE.matches(
            HOST_IDENTITY_ANCHOR_PROFILE,
            CredentialProfileKind::HostIdentityAnchor
        ));
        assert!(
            ProfileRegistry::CORE
                .matches(EMAIL_BINDING_PROFILE, CredentialProfileKind::EmailBinding)
        );
    }

    #[test]
    fn frozen_profile_catalog_has_ten_unique_profiles_and_descriptors() {
        let mut profiles = Vec::new();
        let mut ids = HashSet::new();
        let mut kinds = HashSet::new();

        for entry in ProfileRegistry::CORE
            .profiles()
            .iter()
            .chain(PLANNED_CORE_PROFILES.iter())
        {
            assert!(
                ids.insert(entry.profile),
                "duplicate profile {}",
                entry.profile
            );
            assert!(kinds.insert(entry.kind), "duplicate kind {:?}", entry.kind);
            profiles.push(entry);
        }

        assert_eq!(profiles.len(), 10);
        assert_eq!(ProfileRegistry::CORE.profiles().len(), 10);
        assert_eq!(PLANNED_CORE_PROFILES.len(), 0);

        let expected_kinds = [
            CredentialProfileKind::HostKeyBinding,
            CredentialProfileKind::PrincipalHostBinding,
            CredentialProfileKind::EmailBinding,
            CredentialProfileKind::DomainControl,
            CredentialProfileKind::HostIdentityAnchor,
            CredentialProfileKind::EmailBindingVc,
            CredentialProfileKind::ServiceIdentityBinding,
            CredentialProfileKind::AuthorityDelegation,
            CredentialProfileKind::PersonIdentityCredential,
            CredentialProfileKind::PersonServiceRelationship,
        ];
        for kind in expected_kinds {
            assert!(kinds.contains(&kind), "missing kind {kind:?}");
        }
    }

    #[test]
    fn planned_profiles_are_empty() {
        assert!(PLANNED_CORE_PROFILES.is_empty());
    }

    #[test]
    fn credential_kind_is_exactly_anchor_or_vc_and_vc_covers_both_formats() {
        // The taxonomy has exactly two categories; Vc is not synonymous with W3C VC.
        let kinds = [CredentialKind::Anchor, CredentialKind::Vc];
        assert_eq!(kinds.len(), 2);
        assert!(CredentialKind::Anchor.is_anchor() && !CredentialKind::Anchor.is_vc());
        assert!(CredentialKind::Vc.is_vc() && !CredentialKind::Vc.is_anchor());
        assert!(CredentialFormat::W3cVc.is_w3c_vc());
        assert!(!CredentialFormat::W3cVc.is_non_w3c_vc());
        assert!(CredentialFormat::ProviderVc.is_non_w3c_vc());
        assert!(!CredentialFormat::ProviderVc.is_w3c_vc());
        assert!(CredentialFormat::AnchorClaim.is_anchor_claim());
        assert!(!CredentialFormat::AnchorClaim.is_w3c_vc());
        assert!(!CredentialFormat::AnchorClaim.is_non_w3c_vc());

        let mut w3c_vcs = 0;
        let mut native_vcs = 0;
        for profile in CORE_PROFILES {
            assert!(profile.credential_kind.is_anchor() || profile.credential_kind.is_vc());
            match profile.credential_kind {
                CredentialKind::Anchor => {
                    assert_eq!(profile.format, CredentialFormat::AnchorClaim);
                    assert!(!profile.is_w3c_vc() && !profile.is_non_w3c_vc());
                }
                CredentialKind::Vc => {
                    assert!(profile.format.is_w3c_vc() || profile.format.is_non_w3c_vc());
                    if profile.format.is_w3c_vc() {
                        assert!(profile.is_w3c_vc() && !profile.is_non_w3c_vc());
                        w3c_vcs += 1;
                    } else {
                        assert!(profile.is_non_w3c_vc() && !profile.is_w3c_vc());
                        native_vcs += 1;
                    }
                }
            }
        }
        assert!(w3c_vcs > 0, "Vc must include W3C VCs");
        assert!(
            native_vcs > 0,
            "Vc must include non-W3C/native Provider VCs"
        );
        let host_key = ProfileRegistry::CORE
            .for_kind(CredentialProfileKind::HostKeyBinding)
            .expect("HostKeyBinding profile");
        assert_eq!(host_key.credential_kind, CredentialKind::Vc);
        assert!(host_key.is_non_w3c_vc());
        assert!(!host_key.is_w3c_vc());
        let email_vc = ProfileRegistry::CORE
            .for_kind(CredentialProfileKind::EmailBindingVc)
            .expect("EmailBindingVC profile");
        assert_eq!(email_vc.credential_kind, CredentialKind::Vc);
        assert!(email_vc.is_w3c_vc());
        assert!(!email_vc.is_non_w3c_vc());
    }
}
