# Credential Profile Registry

Status: initial implementation in did-sdk. This document freezes the registry API and the
currently registered profiles; it does not change any existing wire format.

The final Credential/VC design defines ten core profiles. `did_sdk::ProfileRegistry::CORE`
statically registers only profiles whose host-aware wire form and verification are implemented.
Registration is by the exact on-wire profile string, including its version. Unknown and
unregistered profiles are not accepted by a registered-profile verifier.

The IDs, versions and descriptors of all ten core profiles are frozen in
[Credential Profile Wire Contract — Initial Freeze](Credential-Profile-Wire-Contract.md). All ten
are now implemented and registered; `PLANNED_CORE_PROFILES` is empty and is not an acceptance
list.

## Currently registered

| Core profile | Exact profile string | Representation | Subject | Issuer authority | subjectHost |
|---|---|---|---|---|---|
| HostKeyBinding | `host.key-binding/v1` | Provider VC | Host | Host self | Required |
| PrincipalHostBinding | `host.principal-binding/v1` | Provider VC | HostedPrincipal | Principal authority | BoundByHostBinding |
| HostIdentityAnchor | `host.identity-anchor/v1` | Anchor claim | Host | Host self | Required |
| ServiceIdentityBinding | `credential.service-identity-binding/v1` | Provider VC | Service | ChainOwner authority | AnyActiveHostBinding |
| EmailBindingVC | `credential.email-binding-vc/v1` | W3C VC | Address | Gateway Service | BoundByHostBinding |
| EmailBinding | `anchor.email-binding/v1` | Anchor claim | Address | Gateway Service | BoundByHostBinding |
| KeyEncryption | `anchor.key-encryption/v1` | Anchor claim | Address | Gateway Service | BoundByHostBinding |
| DomainControl | `anchor.domain-control/v1` | Anchor claim | Resource | Gateway Service | Forbidden |
| AuthorityDelegation | `credential.authority-delegation/v2` | Provider VC | HostedPrincipal | ChainOwner governance | AnyActiveHostBinding |
| HostLicense | `credential.host-license/v1` | Provider VC | Host | Advanced Service | Required |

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
evidence, and rejects the old hostless EmailBindingVC shape. `verify_hosted_anchor_claim` resolves
the three host-grounded Anchor profiles through the registry; legacy `verify_anchor_type_claim`
remains for historical hostless records. Because
`anchor_claim::verify_anchor_type_claim` reaches
`HostIdentityAnchor` claim validation, the HostIdentityAnchor generic route now depends on the
registry registration as well. `AuthorityDelegation::validate_shape` resolves the v2 profile
through the registry; its B-upgrade participant/HostBinding currentness is supplied through
`AuthorityDelegationVerificationContext`. `HostLicense::validate_shape` resolves the
HostLicense profile through the registry and verifies the Advanced issuer DID proof, licensed
Host proof and embedded SIB/AD proof signatures; root/chain currentness is supplied through
`HostLicenseVerificationContext`.

The same exact registered profile strings are accepted, and wrong or unknown profile strings still
fail with the existing unsupported-profile errors.

## Pending

- Adopt AuthorityDelegation v2 B semantics in chain-owner/Advanced: participant↔operator mapping,
  active PrincipalHostBinding and mode currentness inputs.
- Adopt HostLicense v1 + its SIB/AD issuer chain in Advanced; the did-sdk profile is implemented
  but issuance/consumption integration is still pending.
- Chain-owner/Gateway must adopt the new `AnchorRecord` host fields and call
  `verify_hosted_anchor_claim` before they can produce/consume current host-grounded Anchors.
- Define the explicit extension-profile registration/acceptance path.
- General Credential/Anchor/VC/Profile/Proof envelope and issuer/verifier dispatch; the current
  registry is a core-profile catalog plus kind/membership check, not a generic credential engine.
- Universal HostContext gating and ActorContext enforcement (separate work).
