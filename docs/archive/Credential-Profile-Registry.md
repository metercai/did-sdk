# Credential Profile Registry

Status: v8 (2026-12-26). This document freezes the registry API and the currently registered
profiles; it does not change any existing wire format.

The current Credential/VC design defines eight core profiles. `did_sdk::ProfileRegistry::CORE`
statically registers only profiles whose host-aware wire form and verification are implemented.
Registration is by the exact on-wire profile string, including its version. Unknown and
unregistered profiles are not accepted by a registered-profile verifier.

The IDs, versions and descriptors of all eight core profiles are frozen in
[Credential Profile Wire Contract — Initial Freeze](Credential-Profile-Wire-Contract.md). All eight
are now implemented and registered; `PLANNED_CORE_PROFILES` is empty and is not an acceptance
list.

HostLicense is not a did-sdk profile in v8. The current `credential.host-license/v2` and
`credential.host-license-grant/v2` belong to chain-sdk; did-sdk keeps only the recipient
HostKeyAgreement binding (`host.key-agreement/v1`) and delivery envelope
(`host.license-delivery/v1`). Those are Host wire types, not entries in this registry.

## Currently registered

| Core profile | Exact profile string | Representation | Subject | Issuer authority | subjectHost |
|---|---|---|---|---|---|
| HostKeyBinding | `host.key-binding/v2` | Provider VC | Host | Host self | Required |
| PrincipalHostBinding | `host.principal-binding/v2` | Provider VC | HostedPrincipal | Principal authority | BoundByHostBinding |
| HostIdentityAnchor | `host.identity-anchor/v2` | Anchor claim | Host | Host self | Required |
| ServiceIdentityBinding | `credential.service-identity-binding/v2` | Provider VC | Service | ChainOwner authority | AnyActiveHostBinding |
| EmailBindingVC | `credential.email-binding-vc/v1` | W3C VC | Address | Gateway Service | BoundByHostBinding |
| EmailBinding | `anchor.email-binding/v2` | Anchor claim | Address | Gateway Service | BoundByHostBinding |
| DomainControl | `anchor.domain-control/v1` | Anchor claim | Resource | Gateway Service | Forbidden |
| AuthorityDelegation | `credential.authority-delegation/v2` | Provider VC | HostedPrincipal | ChainOwner governance | AnyActiveHostBinding |

No owner-approved core profile remains reserved or unregistered.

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
- `PLANNED_CORE_PROFILES` — currently empty. Any future reserved descriptor would be metadata
  only and not lookup-able through `ProfileRegistry::CORE`.

The semantic `CredentialProfileKind`, `CredentialKind`, `CredentialFormat`,
`CredentialSubjectKind`, `CredentialIssuerAuthority`, and `SubjectHostPolicy` enums describe the
owner-approved core catalog and Host-association policy. A `CredentialProfileKind` variant does
not imply implementation; only registry entries are accepted.

## Integration

`HostKeyBinding::verify_self`, `PrincipalHostBinding::verify_claims`, the
`HostIdentityAnchorClaim::validate_shape` path, and the ServiceIdentityBinding proof verifier
resolve the expected profile through `ProfileRegistry::CORE.matches` instead of an independent
string comparison. The generic `verify_vc` path also enforces the EmailBindingVC profile's Host
evidence, and rejects the old hostless EmailBindingVC shape. The registered `AnchorVerifier`
claim verifiers resolve the three host-grounded Anchor profiles through the registry. Because
the HostIdentityAnchor claim route reaches the same registry validation, it depends on the
registry registration as well. `AuthorityDelegation::validate_shape` resolves the v2 profile
through the registry; its B-upgrade participant/HostBinding currentness is supplied through
`AuthorityDelegationVerificationContext`.

The same exact registered profile strings are accepted, and wrong or unknown profile strings still
fail with the existing unsupported-profile errors.

## Pending

- Adopt AuthorityDelegation v2 B semantics in chain-owner/Advanced: participant↔operator mapping,
  active PrincipalHostBinding and mode currentness inputs.
- Chain-owner/Gateway callers must supply the new `AnchorRecord` host fields and use
  `AnchorVerifier` with the Host's signed `AnchorProofRoots` to produce/consume current
  host-grounded Anchors.
- Define the explicit extension-profile registration/acceptance path.
- General Credential/Anchor/VC/Profile/Proof envelope and issuer/verifier dispatch; the current
  registry is a core-profile catalog plus kind/membership check, not a generic credential engine.
- Universal HostContext gating (separate work).
