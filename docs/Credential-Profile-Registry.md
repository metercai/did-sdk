# Credential Profile Registry

Status: initial implementation in did-sdk. This document freezes the registry API and the
currently registered profiles; it does not change any existing wire format.

The final Credential/VC design defines ten core profiles. `did_sdk::ProfileRegistry::CORE`
statically registers only profiles whose host-aware wire form and verification are implemented.
Registration is by the exact on-wire profile string, including its version. Unknown and
unregistered profiles are not accepted by a registered-profile verifier.

## Currently registered

| Core profile | Exact profile string | Representation | Subject | Issuer authority | subjectHost |
|---|---|---|---|---|---|
| HostKeyBinding | `host.key-binding/v1` | Provider VC | Host | Host self | Required |
| PrincipalHostBinding | `host.principal-binding/v1` | Provider VC | HostedPrincipal | Principal authority | BoundByHostBinding |
| HostIdentityAnchor | `host.identity-anchor/v1` | Anchor claim | Host | Host self | Required |

Other owner-approved core profiles are not registered yet:

| Core profile | Not registered because |
|---|---|
| EmailBinding | Anchor wire format lacks the required issuerHost/Host proof |
| KeyEncryption | same |
| DomainControl | same |
| EmailBindingVC | VC wire format lacks host evidence/profile version |
| HostLicense | host evidence/issuer-chain upgrade is pending |
| ServiceIdentityBinding | the SelfIdentityBinding-v1 rename/host-aware upgrade is pending |
| AuthorityDelegation | the two legacy PlatformAuthorityDelegation-v1 formats have not been merged into v2 |

Extension profiles (`IssuedVc`, generic host-profile VC, SD/selective VC, self-asserted/VP forms)
are not part of the core registry. They require a separate explicit profile/authority/version
opt-in and are not accepted by default.

## API

- `ProfileRegistry::CORE` — the owner-approved core profiles implemented at this revision.
- `ProfileRegistry::CORE.profiles()` — every registered descriptor.
- `ProfileRegistry::CORE.lookup(profile)` — exact profile/version lookup.
- `ProfileRegistry::CORE.for_kind(kind)` — lookup by `CredentialProfileKind`.
- `ProfileRegistry::CORE.matches(profile, kind)` — exact registration plus semantic-kind check.
- `CredentialProfile` — registered descriptor fields: `profile`, `kind`, `credential_kind`,
  `format`, `subject`, `issuer_authority`, `subject_host`.

The semantic `CredentialProfileKind`, `CredentialKind`, `CredentialFormat`,
`CredentialSubjectKind`, `CredentialIssuerAuthority`, and `SubjectHostPolicy` enums describe the
owner-approved core catalog and Host-association policy. A `CredentialProfileKind` variant does
not imply implementation; only registry entries are accepted.

## Integration

`HostKeyBinding::verify_self`, `PrincipalHostBinding::verify_claims`, and the
`HostIdentityAnchorClaim::validate_shape` path now resolve the expected profile through
`ProfileRegistry::CORE.matches` instead of an independent string comparison. Because
`anchor_claim::verify_anchor_type_claim` reaches `HostIdentityAnchor` claim validation, the
HostIdentityAnchor generic route now depends on the registry registration as well.

This preserves existing behavior: the same three exact profile strings are accepted, and wrong or
unknown profile strings still fail with the existing unsupported-profile errors.

## Pending

- Register the remaining seven core profiles after their host-aware wire formats and issuerHost/
  Host-proof requirements are implemented.
- Define the explicit extension-profile registration/acceptance path.
- General Credential/Anchor/VC/Profile/Proof envelope and issuer/verifier dispatch; the current
  registry is a core-profile catalog plus kind/membership check, not a generic credential engine.
- Universal HostContext gating and ActorContext enforcement (separate work).
