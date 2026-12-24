# Credential Profile Wire Contract — Initial Freeze

Status: initial freeze (2026-12-23). This document is the single canonical catalogue for the
owner-approved core Credential/Anchor profiles. It freezes:

1. the exact wire profile IDs, versions and semantic descriptor of all ten core profiles;
2. the common Host-evidence requirements for the host-grounded profiles;
3. the common Provider VC envelope used by the new Provider-format VCs;
4. the default-deny extension rule.

ServiceIdentityBinding v1, EmailBindingVC v1, the three host-grounded Anchor profiles,
AuthorityDelegation v2 and HostLicense v1 are now implemented and registered (their exact fields
are in §3.1, §3.2, §3.3, §4.1 and §4.2). Anchor producers in chain-owner/Gateway still need to
adopt the new AnchorRecord host fields. Cross-language golden vectors for the
`ProviderCredentialClaims-v1` signing input and the `AnchorHostEvidence-v1` signing input are in
`tests/vectors/signing_vectors.json`.
[`PLANNED_CORE_PROFILES`](../src/profile.rs) is empty because all ten core profiles are accepted.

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
| `anchor.email-binding/v2` | EmailBinding | Anchor / AnchorClaim | Address | GatewayService | BoundByHostBinding | yes |
| `anchor.domain-control/v1` | DomainControl | Anchor / AnchorClaim | Resource | GatewayService | Forbidden | yes |
| `credential.email-binding-vc/v1` | EmailBindingVc | VC / W3cVc | Address | GatewayService | BoundByHostBinding | yes |
| `credential.host-license/v1` | HostLicense | VC / ProviderVc | Host | AdvancedService | Required | yes |
| `credential.service-identity-binding/v1` | ServiceIdentityBinding | VC / ProviderVc | Service | ChainOwnerAuthority | AnyActiveHostBinding | yes |
| `credential.authority-delegation/v2` | AuthorityDelegation | VC / ProviderVc | HostedPrincipal | ChainOwnerGovernance | AnyActiveHostBinding | yes |

The namespaces are part of the frozen IDs: `host.*` for the already-implemented Host profiles,
`anchor.*` for chain-owner Anchor claims, `credential.*` for VCs. There is no alias lookup; a
lookup is exact including the version suffix. Unknown profiles and unregistered planned profiles
are rejected by every verifier.

## 2. Host evidence for every new profile

Every host-grounded profile MUST carry all of the following in its signed content. A record that only has an unsigned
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

### 3.2 AuthorityDelegation v2 (implemented)

Profile: `credential.authority-delegation/v2`. Purpose:
`credential.authority-delegation.issue`. Authority proof scheme:
`chain-account-sr25519-v1`, with `data = { "signer": "<SS58>", "signature": "<lowercase hex>" }`.
The signer MUST equal `claims.issuer`.

Owner decision B (stable participant upgrade) merges the two legacy
`PlatformAuthorityDelegation-v1` formats. The delegate is a stable chain-owner participant:
`delegate_participant_id` MUST map to the delegate SS58 in the authority's participant registry,
and verification requires an active PrincipalHostBinding for that participant. The profile's
subjectHost policy is `AnyActiveHostBinding`, so there is no fixed `subject_host` in these claims;
the Host executing a particular action is proven by that action's Host proof.

`claims` is exactly:

| Field | Type | Rule |
|---|---|---|
| `issuer` | string | root/governance SS58 authority; must equal `authority_proof.data.signer` |
| `delegate` | string | delegated operator SS58; must be a valid SS58 |
| `delegate_participant_id` | unsigned integer | stable chain-owner participant ID; its operator MUST equal `delegate` |
| `delegation_mode` | string | `platform_record` or `validity` |
| `service_kind` | string, platform_record only | non-empty single-line service kind |
| `scope_id` | string, platform_record only | non-empty single-line platform scope |
| `delegation_id` | string, validity only | non-empty single-line delegation id |
| `service_id` | string, validity only | non-empty single-line ServiceID scope |
| `valid_from` | unsigned integer, validity only | Unix seconds |
| `valid_until` | unsigned integer, validity only | Unix seconds; `0` means no expiry |
| `epoch` | unsigned integer, validity only | delegation epoch |
| `issuer_host` | HostRef | Host that executed the root's issuance; must equal `issuer_host_proof` |

Mode rules:

- `platform_record` requires `service_kind` and `scope_id` and forbids the validity/delegation
  fields. It has no embedded expiry; the authority's platform-authority record active state is the
  revocation/currentness input.
- `validity` requires `delegation_id`, `service_id`, `valid_from`, `valid_until` and `epoch` and
  forbids `service_kind`/`scope_id`. `valid_until` must be `0` or not before `valid_from`.

Proof verification (`verify_proofs`) checks the registered profile, claim shape, root sr25519
signature and issuer Host proof over the §3 signing input. B-upgrade authority currentness is
checked through `AuthorityDelegationVerificationContext`:
`verify_with_context` requires `delegate` to equal the authority-resolved participant operator and
the claims of a verified active PrincipalHostBinding naming the participant (`subject_kind =
participant`, `subject_id = delegate_participant_id`). For `platform_record` the caller supplies the authority
record active flag; for `validity` the time window is checked. The caller must resolve the
participant↔operator mapping, verify the supplied PrincipalHostBinding through the authority's
HostBinding verifier (the context carries those verified claims), and check root/governance
authority role and Host-key currentness.

### 3.3 HostLicense v1 (implemented)

Profile: `credential.host-license/v1`. Purpose: `credential.host-license.issue`. Authority proof
scheme: `did:key-ed25519-v1`, with `data = { "signer": "<did:key>", "signature": "<lowercase hex>" }`.
The signer MUST equal `claims.issuer`, an Ed25519 Advanced Service issuer DID.

HostLicense follows the Required subjectHost policy: the licensed Host co-signs the claims. The
Provider Host proof (`issuer_host_proof`) is produced by the licensed Host; `claims.issuer_host`
MUST equal the stable `host_id`/`subject_host`. The Advanced Service issuer authority is proven by
the same authority proof plus the embedded issuer chain. The stable subject is HostID + the
independent `machine_pubkey`, not the current HostDID. A HostDID rotation therefore does not
require reissuing HostLicense: the historical Host proof remains cryptographically verifiable and
HostLicense verification does not require the licensed Host's current HostDID. Callers may still
apply their own currentness policy for the issuer chain's Advanced/root Host proofs.

`claims` is exactly:

| Field | Type | Rule |
|---|---|---|
| `issuer` | string | Advanced Service issuer Ed25519 did:key; authority proof signer |
| `subject_host` | string | licensed stable HostID |
| `host_id` | string | same licensed HostID |
| `machine_pubkey` | string | independent machine public key; not HostDID |
| `hostname` | string | non-empty single-line hostname |
| `admin_email` | string | non-empty single-line administrative contact |
| `product_id` | string | non-empty single-line product identifier |
| `max_domains`, `max_addresses`, `max_daily_emails`, `max_attachments`, `max_attachment_size`, `max_whitelist_entries`, `max_active_boards` | unsigned integers | preserved HostLicense v3 quotas |
| `archive_retention_days` | optional unsigned integer | preserved HostLicense v3 retention setting |
| `expires_at` | unsigned integer | Unix seconds, inclusive; must be non-zero |
| `hmac_db_context`, `hmac_code_context` | optional strings | optional legacy encryption contexts |
| `issuer_chain` | object | embedded issuer authority chain |
| `issuer_host` | HostRef | MUST equal the licensed Host named by `host_id`/`subject_host` |

`issuer_chain` is exactly:

- `issuer_binding`: a `ServiceIdentityBinding` v1 whose `subject_did` equals the HostLicense
  `issuer`, whose `binding_target` is `issuer_did`, and whose roles include `issuer`;
- `authority_delegation`: optional `AuthorityDelegation` v2. When present its `delegate` MUST
  equal `issuer_binding.authority`, its `issuer` MUST equal the configured root SS58, and its B
  context supplies the participant mapping, verified active PrincipalHostBinding claims and mode
  currentness.
  When absent, `issuer_binding.authority` MUST equal the configured root SS58.

`verify_proofs` validates the claims/profile envelope, the Advanced issuer DID signature, the
licensed Host signature over the common Provider claims input, and the embedded SIB/AD authority
and Host proof signatures. `verify_with_context` additionally checks the HostLicense expiry, the
SIB validity window, root/delegation linkage and the AD `verify_with_context` B-upgrade inputs.
Host-key/authority-role currentness of the embedded SIB/AD Host proofs remains the caller's
authority policy step.

#### 3.3.1 HostLicense grant carrier (implemented)

Profile: `credential.host-license-grant/v1`. This is an **issuance carrier**, not a credential
accepted by verifiers; it is not registered in `ProfileRegistry::CORE`. It exists so the Advanced
Service platform can author the claims and authority proof without receiving the licensed Host
key, and the licensed Host can add its required `issuer_host_proof` later:

| Field | Type | Rule |
|---|---|---|
| `profile` | string | exactly `credential.host-license-grant/v1` |
| `claims` | object | exactly the HostLicense v1 claims described in §3.3 |
| `authority_proof` | object | the same Advanced issuer DID proof that will appear on the HostLicense |

The platform side calls `author_host_license_grant(authority, claims)`, which validates the
claims and issuer chain, signs the common Provider claims input with the configured Ed25519
issuer, and returns the grant JSON. The platform never needs the licensed Host key. The customer
licensed Host calls `complete_host_license_grant(licensed_host, grant)`: it validates the grant
profile and claims, verifies the platform authority proof and embedded SIB/AD proofs, requires
`claims.issuer_host` and `claims.host_id` to name this Host, then signs the same claims input
with purpose `credential.host-license.issue`. The result is a normal
`credential.host-license/v1` HostLicense with the grant's authority proof plus the Host proof.

The grant can be transported as any JSON document/API response; the carrier profile prevents an
incomplete license from being mistaken for a verifiable HostLicense. Root/delegation linkage,
expiry, authority/Host currentness and the final HostLicense verification remain verifier policy
steps. The Rust API is `author_host_license_grant` / `complete_host_license_grant` /
`HostLicenseGrant`; Python and Node expose `author_host_license_grant` /
`authorHostLicenseGrant`, `HostRuntime.complete_host_license_grant` /
`completeHostLicenseGrant`, and `verify_host_license_proofs` / `verifyHostLicenseProofs`.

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
| `anchor.email-binding/v2` | `anchor.email-binding.issue` | Address (Email) | required |
| `anchor.domain-control/v1` | `anchor.domain-control.issue` | Resource (Domain) | forbidden |

The stored `AnchorRecord` gains optional fields `profile`, `issuer_host`,
`issuer_host_proof` and `subject_host` (serde skips them when absent for old records). Current
records for these two profiles MUST carry `profile`, `issuer_host` and `issuer_host_proof`;
`subject_host` is a valid HostID for EmailBinding and absent for DomainControl. The
chain-owner G8 envelope covers the complete stored record, including these fields and lifecycle
state.

EmailBinding anchor v2 carries the `keyAgreementPublicKey` field in `record.public_payload`:

```json
{"did":"did:key:...","keyAgreementPublicKey":"<unpadded base64url of the 32-byte X25519 public key>"}
```

`record.public_payload` must contain exactly these two string fields. The EmailBinding v2
preimage is `EmailBinding-v2\n{did}\n{email}\n{issuer_did}\n{keyAgreementPublicKey}\n`
(`email` canonical lower-case; `keyAgreementPublicKey` canonical unpadded base64url, 43
characters); its BLAKE2b-256 `payload_hash` covers the key. There is no separate address
key-agreement proof type and no `KeyEncryption` claim/profile. EmailBinding v1 is not accepted.
The Host evidence claims include `public_payload` and `payload_hash`, so the issuer Host proof
covers the key as well; the AnchorProof covers the complete stored record.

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

The EmailBinding v2 and DomainControl v1 type-level preimages and payload hash are above. The
record subject must match the claim context (Email for the Address profile, Domain for
DomainControl); the Address profile requires a valid `subject_host`, DomainControl forbids it. `verify_hosted_anchor_claim` verifies the profile, subject rules, Host proof and type-level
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

`ProfileRegistry::CORE` contains all ten implemented owner-approved profiles: the three Host
profiles, ServiceIdentityBinding v1, EmailBindingVC v1, the three host-grounded Anchor profiles,
AuthorityDelegation v2 and HostLicense v1. `PLANNED_CORE_PROFILES` is empty and remains invisible
to `lookup`, `for_kind` and `matches`. Implementing a profile means adding its claims, signing
input, authority/host verifier, vectors and descriptor to `CORE` together; reserving an ID is not
acceptance and must not be treated as one.

## 7. Resolved decision — AuthorityDelegation v2 merge

Owner decision: **B — stable participant upgrade**. The merged v2 profile requires
`delegate_participant_id`, requires that participant ID to map to the delegate SS58 in the
participant registry, and requires an active PrincipalHostBinding for the participant. The
`delegation_mode` field preserves the two legacy issuer/revocation rule sets
(`platform_record` / `validity`). The frozen wire is in §3.2; the legacy
`PlatformAuthorityDelegation-v1` formats remain historical and are not accepted as v2.

## 8. Remaining work to complete the freeze

- Adopt the new AnchorRecord host fields and Host evidence in chain-owner/Gateway producers;
  until then, no current host-grounded Anchor profile can be produced end to end.
- Adopt AuthorityDelegation v2 (B semantics) in chain-owner/Advanced: resolve the
  participant↔operator registry mapping and supply the active PrincipalHostBinding and mode
  currentness inputs to `verify_with_context`.
- Adopt HostLicense v1 and its SIB + AD issuer chain in Advanced; the did-sdk verifier is
  implemented but product issuance/consumption is still pending.
- Add deterministic profile-specific test vectors (including HostLicense and AuthorityDelegation
  authority proofs) and negative vectors for hostless, wrong-profile, wrong-authority and
  stale-Host-key cases. The Provider-claims and Anchor-host-evidence signing inputs now have
  cross-language golden vectors.
- Keep `ProfileRegistry::CORE` as the only acceptance set; do not publish/tag/version-bump before
  final release approval.
