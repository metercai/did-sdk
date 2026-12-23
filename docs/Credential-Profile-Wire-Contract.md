# Credential Profile Wire Contract — Initial Freeze

Status: initial freeze (2026-12-23). This document is the single canonical catalogue for the
owner-approved core Credential/Anchor profiles. It freezes:

1. the exact wire profile IDs, versions and semantic descriptor of all ten core profiles;
2. the common Host-evidence requirements for the host-grounded profiles;
3. the common Provider VC envelope used by the new Provider-format VCs;
4. the default-deny extension rule.

ServiceIdentityBinding v1, EmailBindingVC v1 and the three host-grounded Anchor profiles are now
implemented and registered (their exact fields are in §3.1, §4.1 and §4.2). The exact
profile-specific claims and authority proof schemes for the remaining two profiles (HostLicense
and AuthorityDelegation) and their test vectors remain to be finalized after the
AuthorityDelegation v2 decision in §7. Anchor producers in chain-owner/Gateway still need to
adopt the new AnchorRecord host fields. Cross-language golden vectors for the
`ProviderCredentialClaims-v1` signing input and the `AnchorHostEvidence-v1` signing input are in
`tests/vectors/signing_vectors.json`.
Until then [`PLANNED_CORE_PROFILES`](../src/profile.rs) reserves their IDs and metadata but they
are not accepted by the registry.

The source of the profile IDs and descriptors is `did_sdk::profile`; this document mirrors that
code. A change to an ID/version or policy is a new profile version, not an edit to an existing
one.

## 1. Frozen core profile catalogue

`format` is AnchorClaim, W3cVc or ProviderVc. `subjectHost` values are:

- **Required** — the signed claims carry a `subject_host`. For a Host subject it is the same Host
  (the claims record `subject_host`, `host_id` and the Host execution proof's HostID must agree).
- **BoundByHostBinding** — the signed claims carry a `subject_host`, and it must match the Host
  named by the subject's active PrincipalHostBinding.
- **AnyActiveHostBinding** — no fixed `subject_host`; the subject is a Service/Participant/
  authority-defined HostedPrincipal and verification requires at least one active
  PrincipalHostBinding for it. The Host executing the specific action is proven by that action's
  Host proof.
- **Forbidden** — no `subject_host`; the subject is a Resource.

| Profile ID (exact) | Semantic kind | Category / format | Subject | Issuer authority | subjectHost | In CORE now |
|---|---|---|---|---|---|---|
| `host.key-binding/v1` | HostKeyBinding | VC / ProviderVc | Host | HostSelf | Required | yes |
| `host.principal-binding/v1` | PrincipalHostBinding | VC / ProviderVc | HostedPrincipal | PrincipalAuthority | BoundByHostBinding | yes |
| `host.identity-anchor/v1` | HostIdentityAnchor | Anchor / AnchorClaim | Host | HostSelf | Required | yes |
| `anchor.email-binding/v1` | EmailBinding | Anchor / AnchorClaim | Address | GatewayService | BoundByHostBinding | yes |
| `anchor.key-encryption/v1` | KeyEncryption | Anchor / AnchorClaim | Address | GatewayService | BoundByHostBinding | yes |
| `anchor.domain-control/v1` | DomainControl | Anchor / AnchorClaim | Resource | GatewayService | Forbidden | yes |
| `credential.email-binding-vc/v1` | EmailBindingVc | VC / W3cVc | Address | GatewayService | BoundByHostBinding | yes |
| `credential.host-license/v1` | HostLicense | VC / ProviderVc | Host | AdvancedService | Required | no |
| `credential.service-identity-binding/v1` | ServiceIdentityBinding | VC / ProviderVc | Service | ChainOwnerAuthority | AnyActiveHostBinding | yes |
| `credential.authority-delegation/v2` | AuthorityDelegation | VC / ProviderVc | HostedPrincipal | ChainOwnerGovernance | AnyActiveHostBinding | no |

The namespaces are part of the frozen IDs: `host.*` for the already-implemented Host profiles,
`anchor.*` for chain-owner Anchor claims, `credential.*` for VCs. There is no alias lookup; a
lookup is exact including the version suffix. Unknown profiles and unregistered planned profiles
are rejected by every verifier.

## 2. Host evidence for every new profile

The host-grounded profiles MUST carry all of the following in their signed content, including the
remaining two profiles that are not implemented yet. A record that only has an unsigned
`issuer_host` field, only a legacy hostless
signature, or a hostless assertion is not this profile and is rejected.

1. **issuerHost** — a `HostRef` `{host_id, host_did, host_key_binding_hash, generation}` in the
   signed claims. The stable HostID is the identity; the HostDID/generation/hash are the execution
   key evidence.
2. **Host execution proof** — a `HostExecutionProof` produced by that issuer Host with:
   - `profile` = `host.execution-proof/v1`;
   - `purpose` = the profile's issue purpose: the profile ID with its `/vN` suffix removed,
     followed by `.issue` (for example `credential.service-identity-binding/v1` becomes
     `credential.service-identity-binding.issue`);
   - `payload_hash` = `blake2b:` + BLAKE2b-256 of the exact profile signing input specified in
     §3 or the corresponding W3C/anchor section;
   - `host_id`/`host_did`/`host_key_binding_hash`/`generation` equal to the signed `issuer_host`;
   - signature verified by the HostDID and the Host key currentness checked by the caller's
     profile/authority validator.
3. **Authority proof** — the profile's authority proof, separate from the Host proof. It signs the
   same complete profile signing input and therefore covers issuerHost and, when present,
   `subject_host`. The authority is never inferred from the Host proof. The issuer authority,
   role, registry and HostBinding checks remain profile-owned; there is no issuer allowlist.
4. **subjectHost** — required, bound, any-active or forbidden exactly as the catalogue says. It
   is a stable HostID and never a HostDID. HostDID belongs only in Host references/proofs.

The issuer authority and the Host proof are independently verified. A valid Host proof does not
make an unauthorized authority valid, and a valid authority signature does not excuse a missing or
stale Host proof.

## 3. Common Provider VC envelope

The new Provider-format VCs (`credential.host-license/v1`,
`credential.service-identity-binding/v1` and `credential.authority-delegation/v2`) use this
envelope. The already frozen `host.key-binding/v1` and `host.principal-binding/v1` keep their
implemented v1 wire forms; they are not rewritten by this document.

```json
{
  "profile": "<exact profile ID/version>",
  "claims": { "...": "profile-specific fields, including issuer_host" },
  "authority_proof": { "scheme": "<profile-defined>", "data": { "...": "profile-defined" } },
  "issuer_host_proof": { "...": "HostExecutionProof" }
}
```

- `profile` MUST equal the exact profile selected by the verifier.
- `claims` is a JSON object containing the profile-specific claims, the signed `issuer_host`
  HostRef, `subject_host` when the profile's policy requires it, the profile's authority/subject
  fields, and all profile lifecycle fields. Unknown fields are rejected, not ignored.
- `authority_proof` is a typed `{scheme, data}` object. The scheme fixes the signature algorithm
  and key decoding; data MUST include the signer reference and the signature. The signer MUST be
  the authority named by the signed claims. The scheme algorithm/signer rules are frozen with the
  profile's claims; the provider verifier owns authority role/currentness lookup.
- `issuer_host_proof` is the HostExecutionProof of §2.

The exact signed bytes for both `authority_proof` and `issuer_host_proof` are:

```text
ProviderCredentialClaims-v1
<exact profile ID/version>
<canonical_json(claims)>
```

The domain line, profile line and canonical claims each end with a single LF. The trailing LF after
the canonical JSON is part of the signed bytes. `canonical_json` is the deterministic canonical
JSON already used by did-sdk's keyvault core (sorted object keys, no insignificant whitespace,
standard JSON string/number encoding, unsigned integers for all numeric fields, no floats). The
proof object fields are not in the signed input. `issuer_host_proof.payload_hash` is
`blake2b:` + lowercase hex of BLAKE2b-256 over exactly these bytes, and its `purpose` is the
profile's issue purpose as defined in §2.

No claim may be added outside this signed input. Fields in `authority_proof.data` or in
`issuer_host_proof` that alter the meaning of the credential are not signed by the authority
proof; only the registered proof scheme and the signed claims may be consulted.

### 3.1 ServiceIdentityBinding v1 (implemented)

Profile: `credential.service-identity-binding/v1`. Purpose:
`credential.service-identity-binding.issue`. Authority proof scheme:
`chain-account-sr25519-v1`, with `data = { "signer": "<SS58>", "signature": "<lowercase hex>" }`.
The signer MUST equal `claims.authority`.

`claims` is exactly:

| Field | Type | Rule |
|---|---|---|
| `binding_id` | string | non-empty single-line binding nonce/id |
| `service_id` | string | non-empty stable ServiceID |
| `subject_did` | string | non-empty ServiceDID or IssuerDID reference |
| `binding_target` | string | `service_did` or `issuer_did` (replaces the legacy ambiguous `subject_kind`) |
| `roles` | array of strings | non-empty, unique, lexicographically sorted, single-line, no commas |
| `scope_kind` | string | `system`, `platform`, or `chain_owner` |
| `scope_id` | string | non-empty single-line scope identifier |
| `authority_kind` | string | must be `chain_account` |
| `authority` | string | SS58 chain-account authority; must equal `authority_proof.data.signer` |
| `issued_at` | unsigned integer | Unix seconds |
| `valid_from` | unsigned integer | Unix seconds; must be greater than zero |
| `valid_until` | unsigned integer, omitted if absent | Unix seconds; omitted or `0` means no expiry |
| `epoch` | unsigned integer | delegation epoch |
| `issuer_host` | HostRef | Host that executed the authority's issuance; must equal `issuer_host_proof` |

Validation and timing: proof verification covers the authority signature and the issuer Host proof
over the claim input. Validity preserves the legacy ServiceIdentityBinding rule: the credential is
active when `valid_from <= now` and `valid_until` is absent, zero, or `now <= valid_until`. The
root/platform authority role, the authority's Host currentness, and the Service's active
PrincipalHostBinding are profile/authority verifier responsibilities, not assumptions of the
built-in proof check. `subject_host` is absent for this profile (`AnyActiveHostBinding`).

The implementation returns the claim fields in canonical JSON under the §3 envelope; the old
`SelfIdentityBinding-v1` line preimage, `signature` field and `subject_kind` field are not accepted
as this profile.

## 4. W3C and Anchor Host evidence

### 4.1 EmailBindingVC v1 (implemented)

Profile: `credential.email-binding-vc/v1`. The credential remains a W3C VC with the normal
`@context`/`id`/`type`/`issuer`/`issuanceDate`/`credentialSubject`/`credentialStatus`/`proof`
fields. Its `type` array MUST contain `VerifiableCredential` and end with `EmailBindingVC`.

The issuer-signed `credentialSubject` object MUST contain:

| Field | Type | Rule |
|---|---|---|
| `profile` | string | exact `credential.email-binding-vc/v1` |
| `issuer_host` | HostRef | Host that executed the Gateway issuer's issuance |
| `subject_host` | string | HostID whose active PrincipalHostBinding covers the subject Address |
| `email` | string | already canonical lower-case bare addr-spec (the Address principal ID) |

Additional subject claims such as the address key `id` and `binding` remain allowed; top-level
`credentialStatus` remains the standard W3C status field. The issuer `proof` covers every
credentialSubject field including the profile/host
evidence and all other signed body fields. The separate top-level VC extension field `host_proof`
carries a `HostExecutionProof`:

- purpose = `credential.email-binding-vc.issue`;
- payload hash = BLAKE2b-256 of `vc_signing_input` (the issuer signing input over the VC body with
  the issuer proof and `host_proof` excluded);
- its HostRef must equal `credentialSubject.issuer_host`;
- `host_proof` is a proof extension and is excluded from the VC body hash and issuer signing input.

The generic `verify_vc` path rejects an `EmailBindingVC` without this host evidence and verifies
the Host proof for a host-grounded one. Issuer authority checks (Gateway Service), Host-key
currentness, the subject Host's active PrincipalHostBinding, and the EmailBinding Anchor's
status/revocation remain the caller/profile verifier responsibilities. The old hostless
`EmailBindingVC` shape is not a current profile.

`DidSdk::issue_email_binding_vc` takes a live issuer `HostContext`, normalizes the email, creates
the profile subject with the current `issuer_host`, issues through the normal service-VC path and
then attaches the separate Host proof. It does not bypass the issuer authority or status checks
listed above.

### 4.2 Anchor profiles (implemented in did-sdk; producer adoption pending)

Profiles and issuer Host proof purposes:

| Profile | Purpose | Subject type | subjectHost |
|---|---|---|---|
| `anchor.email-binding/v1` | `anchor.email-binding.issue` | Address (Email) | required |
| `anchor.key-encryption/v1` | `anchor.key-encryption.issue` | Address (Email) | required |
| `anchor.domain-control/v1` | `anchor.domain-control.issue` | Resource (Domain) | forbidden |

The stored `AnchorRecord` gains optional fields `profile`, `issuer_host`,
`issuer_host_proof` and `subject_host` (serde skips them when absent for old records). Current
records for these three profiles MUST carry `profile`, `issuer_host` and `issuer_host_proof`;
`subject_host` is a valid HostID for EmailBinding/KeyEncryption and absent for DomainControl. The
chain-owner G8 envelope covers the complete stored record, including these fields and lifecycle
state.

The issuer Host proof signs this canonical input:

```text
AnchorHostEvidence-v1
<exact profile ID/version>
<canonical_json(AnchorHostEvidenceClaims)>
```

`AnchorHostEvidenceClaims` is exactly `anchor_type`, `issuer_did`, `payload_hash`, `subject`,
`subject_host`, `service_id`, `delegated_by_did`, `public_payload` and `issuer_host` (optionals
serialize as `null`; all fields are committed). It excludes chain-owner record metadata such as
`anchor_id`, `submitter_id`, creation/validity timestamps and revocation state, which G8 covers.
`issuer_host_proof.payload_hash` is over the canonical input and its HostRef must equal
`issuer_host`.

The type-level EmailBinding/KeyEncryption/DomainControl preimages and payload hash remain
unchanged. The record subject must match the claim context (Email for the two Address profiles,
Domain for DomainControl); Address profiles require a valid `subject_host`, DomainControl forbids
it. `verify_hosted_anchor_claim` verifies the profile, subject rules, Host proof and type-level
claim; the caller first verifies G8 and then issuer authority, Host-key currentness and the
subject Address's active PrincipalHostBinding. The historical `verify_anchor_type_claim` remains
for hostless legacy records; when `record.profile` is present it automatically runs the same Host
evidence checks and fails closed. New current acceptance MUST still use
`verify_hosted_anchor_claim`.
Chain-owner/Gateway must adopt the new `AnchorRecord` fields before they can produce current
profile records.

## 5. Extension rule

The core registry accepts only the ten exact profiles above once each is registered. Extension or
authority-defined profiles are rejected by default. Accepting an extension requires an explicit
registered descriptor with its exact ID/version, authority, format, subjectHost policy and
verifier; no "unknown type" or "registered in chain-owner" fallback is acceptance. Retired
profiles (including generic host-profile VCs, SD/selective VCs, IssuedVc, VP/selective-disclosure,
SelfAssertedCredential and Custom/unknown anchors) are not accepted by the new host-grounded
profiles.

## 6. Registry behavior before implementation

`ProfileRegistry::CORE` currently contains the three implemented Host profiles plus
ServiceIdentityBinding v1, EmailBindingVC v1 and the three host-grounded Anchor profiles. The
other two entries in `PLANNED_CORE_PROFILES` reserve IDs and metadata but are deliberately
to `lookup`, `for_kind` and `matches`. Implementing a profile means adding its claims, signing
input, authority/host verifier, vectors and descriptor to `CORE` together; reserving the ID is not
acceptance and must not be treated as one.

## 7. Open decision — AuthorityDelegation v2 merge

Two incompatible `PlatformAuthorityDelegation-v1` formats exist:

- chain-owner: `version`, `authority` (root governance signer), `operator` (delegated operator
  SS58), `service_kind`, `scope_id`, `signature`; no intrinsic validity, active state is the
  service authority record;
- Advanced: `version`, `delegation_id`, `signed_by` (root signer), `authority` (delegated
  authority SS58), `service_id`, `valid_from`, `valid_until`, `epoch`, `signature`; validity and
  epoch are part of the credential.

`authority` therefore means the issuer in one format and the delegate in the other. The final
design also describes the AuthorityDelegation subject as a HostedPrincipal with an active
HostBinding, while both legacy formats delegate an SS58 role/operator key and do not require that
key to be a PrincipalHostBinding subject. A pure format merge and a stable-participant upgrade
have different issuance and verification semantics.

This decision is required before the v2 fields and verifier are frozen.

**Problem.** Which delegate identity and lifetime/revocation shape does v2 expose while merging
the two v1 formats?

**Impact.** All AuthorityDelegation issuance/verification, the HostLicense issuer chain, root/
governance authority validation, Advanced/chain-owner interoperability, required claims, and
whether legacy operator delegations can be represented.

**Options.**

- **A — pure format merge with an explicit mode.** Freeze `issuer` = root/governance SS58,
  `delegate` = the legacy operator/authority SS58 (an authority-defined HostedPrincipal kind
  `operator`), and a `delegation_mode` of `platform_record` or `validity`. `platform_record`
  requires `service_kind`/`scope_id`; `validity` requires `delegation_id`/`service_id` and
  `valid_from`/`valid_until`/`epoch`. The existing active-record and validity/epoch revocation
  rules are preserved; no new PrincipalHostBinding requirement is placed on the delegate beyond
  the authority's current rules.
- **B — stable participant upgrade.** Same issuer/revocation rules, but v2 requires
  `delegate_participant_id` as the HostedPrincipal subject, verifies that it maps to the delegate
  SS58, and requires an active PrincipalHostBinding. This aligns v2 with the final design's
  stable-Principal surface but changes issuance/validation requirements and how legacy
  delegations are represented.
- **C — keep two profiles.** Keep both v1 formats and do not merge; this contradicts the approved
  single AuthorityDelegation core profile and leaves HostLicense with two issuer-chain formats.

**Trade-off.** A preserves authority/revocation semantics exactly and is the lowest-risk merge; it
does not yet expose a stable participant ID for the delegate. B gives the cleaner long-term
Principal/HostBinding model while creating a semantic upgrade that is not part of a pure format
merge. C avoids the decision but does not meet the approved core-profile merge.

**Recommendation.** A for v2 now (pure format merge, explicit mode, no semantic change), with B
as a later v3 only after the participant↔operator registry mapping and HostBinding requirements
are explicitly approved. The v2 profile ID/version stays reserved and unregistered until this is
settled.

## 8. Remaining work to complete the freeze

- Resolve §7, then write the exact claims and authority-proof schemes for HostLicense and
  AuthorityDelegation v2, including the HostLicense issuer chain over the new Provider VCs.
- Adopt the new AnchorRecord host fields and Host evidence in chain-owner/Gateway producers;
  until then, no current host-grounded Anchor profile can be produced end to end.
- Add deterministic profile-specific test vectors (including example claims, issuerHost, Host
  proof purpose/hash, subjectHost and authority proof) and negative vectors for hostless,
  wrong-profile, wrong-authority and stale-Host-key cases. The Provider-claims and
  Anchor-host-evidence signing inputs now have cross-language golden vectors.
- Keep `ProfileRegistry::CORE` as the only acceptance set; do not publish/tag/version-bump before
  final release approval.
