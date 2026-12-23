//! Owner-approved Credential profile registry.
//!
//! The final design defines ten core credential profiles. This module is the single place that
//! declares which of those profiles are implemented with the required Host evidence and can
//! therefore be recognized by verifiers. Profiles are registered by their exact wire profile
//! string (including version); unknown profiles are not accepted.
//!
//! The registry currently contains the three Host profiles whose host-aware wire forms are
//! implemented: [`ProfileRegistry::CORE`]. The remaining core profiles are added only when their
//! issuerHost/host-proof wire formats are implemented. Extension profiles need separate explicit
//! registration and are not accepted by the core registry.

use crate::host::{
    HOST_IDENTITY_ANCHOR_PROFILE, HOST_KEY_BINDING_PROFILE, HOST_PRINCIPAL_BINDING_PROFILE,
};

/// Broad credential category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialKind {
    /// A public fact registered with an Anchor authority.
    Anchor,
    /// A verifiable, holder- or subject-facing credential.
    Vc,
}

/// Credential representation format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialFormat {
    /// Anchor type-level claim payload.
    AnchorClaim,
    /// W3C Verifiable Credential JSON.
    W3cVc,
    /// Provider-defined credential body plus provider proof.
    ProviderVc,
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
    /// KeyEncryption Anchor claim.
    KeyEncryption,
    /// DomainControl Anchor claim.
    DomainControl,
    /// HostIdentityAnchor Anchor claim.
    HostIdentityAnchor,
    /// EmailBindingVC W3C VC.
    EmailBindingVc,
    /// HostLicense Provider VC.
    HostLicense,
    /// ServiceIdentityBinding Provider VC.
    ServiceIdentityBinding,
    /// AuthorityDelegation Provider VC.
    AuthorityDelegation,
}

/// Metadata for one implemented credential profile.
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

static CORE_PROFILES: [CredentialProfile; 3] = [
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
];

/// Statically registered credential profiles.
#[derive(Debug, Clone, Copy)]
pub struct ProfileRegistry {
    profiles: &'static [CredentialProfile],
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

    #[test]
    fn core_registry_contains_only_the_implemented_host_profiles() {
        let profiles = ProfileRegistry::CORE.profiles();
        assert_eq!(profiles.len(), 3);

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
    }

    #[test]
    fn unknown_profiles_and_wrong_kinds_are_rejected() {
        assert!(
            ProfileRegistry::CORE
                .lookup("host.key-binding/v2")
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
                .for_kind(CredentialProfileKind::EmailBinding)
                .is_none()
        );
    }
}
