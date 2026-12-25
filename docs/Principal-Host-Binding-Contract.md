# PrincipalHostBinding Contract (did-sdk)

> **v8 correction (2026-12-25).** HostID is now the Host's Ed25519 `did:key` (HostID = HostDID).
> HostKeyBinding is a single self-signed record; generation, rotation, previous-binding chains,
> HostExecutionProof/HostRef/currentness generation pins and update HIA flows are removed.
> For current wire shapes see the v8 remediation plan and `docs/Host-Identity-Contract.md`;
> where this historical contract conflicts with v8, v8 wins.

Status: implementation contract for the PrincipalHostBinding profile.
Related design: `plans/2026-12-22-host-centric-credential-model-design.md` §4.1.
Related contracts: `impl/did-sdk/docs/Host-Identity-Contract.md`,
`impl/did-sdk/docs/Host-Currentness-Contract.md`.

## Profile

`host.principal-binding/v2` is a Provider-format VC representing the authority-granted permission
for a HostedPrincipal to act through a Host.

`PrincipalHostBinding` contains:

```text
profile: host.principal-binding/v2
claims: HostBindingClaims
authority_proof: HostBindingAuthorityProof
issuer_host_proof: HostExecutionProof
host_acceptance: HostExecutionProof
```

`HostBindingClaims`:

| Field | Meaning |
|---|---|
| `issuer` | authority identifier for the binding |
| `subject_kind` / `subject_id` | Address, Service, Participant, or authority-defined HostedPrincipal |
| `host_id` | Host authorized for the principal |
| `role` / `scope` / `workspace` | optional constraints; do not grant a Role by themselves |
| `valid_from` / `valid_until` | Unix-second validity window |
| `binding_state` | `active`, `reserved`, `revoked` |
| `initial_host_key_binding_hash` / `initial_hkb_generation` | initial HostKeyBinding pin for global HostIdentityAnchor trust |
| `issuer_host` | `HostRef` of the Host executing the authority issuance |

The issuer Host proof, authority proof and Host acceptance proof all cover the same canonical
claims bytes. The authority proof is scheme-specific; the other two are standard did-sdk Host
execution proofs.

## Canonical signing input

All three proofs cover exactly:

```text
HostPrincipalBinding-v1
host.principal-binding/v2
{issuer}
{subject_kind}
{subject_id}
{host_id}
{role | -}
{scope | -}
{workspace | -}
{valid_from}
{valid_until | -}
{active|reserved|revoked}
{initial_host_key_binding_hash}
{initial_hkb_generation}
{issuer_host.host_id}
{issuer_host.host_did}
{issuer_host.host_key_binding_hash}
{issuer_host.generation}
```

No trailing newline is added. `HostBindingClaims::signing_input()` is the single implementation of
this construction, and `PrincipalHostBinding::binding_hash()` is
`blake2b:` + BLAKE2b-256 of those bytes.

- `issuer_host_proof` must have purpose `host.principal-binding.issue` and its `HostRef` must
  equal `claims.issuer_host`.
- `host_acceptance` must have purpose `host.principal-binding.accept` and its HostID must equal
  `claims.host_id`.
- Proofs are checked cryptographically by `HostExecutionProof::verify_payload`. Host currentness,
  initial authority/HKB trust and role authorization remain caller responsibilities.
- Role is not granted by this VC. The authority verifier and role registries decide authority
  validity and role rules; clients still enforce the role gate.

## Authority proof boundary

`HostBindingAuthorityProof` contains `{scheme, data}`. The scheme is defined by the issuing
authority (Gateway/address authority, chain-owner service registry, chain-owner governance/root, or
another principal authority). `data` is opaque to did-sdk.

`HostBindingAuthorityVerifier::verify(binding, claims_input)` is an async extension point. It must:

- validate that `issuer` is currently authorized for the subject principal/kind and scope;
- validate the scheme-specific proof over the exact `claims_input`;
- reject revoked/unknown authority state;
- return a `HostBindingError` on any failure.

This is the same boundary as the design's "authority proof"; did-sdk owns claim parsing, Host proof
verification and lifecycle predicates, while the authority domain owns its authority registry and
signature scheme. A host must not accept an unconfigured/unknown verifier or treat the
`authority_proof.data` as self-authenticating.

### Built-in `did:key-ed25519-v1`

For DID-key authorities (for example a Gateway issuer DID), did-sdk provides:

```json
{
  "scheme": "did:key-ed25519-v1",
  "data": {
    "signer": "did:key:...",
    "signature": "<lowercase hex Ed25519 signature over claims_input>"
  }
}
```

`HostBindingAuthorityProof::did_key_ed25519(signer, signature)` constructs it and
`PrincipalHostBinding::verify_did_key_authority_signature(claims_input)` verifies the signature
and requires `claims.issuer == signer`. This still does **not** prove that the signer is the
authorized authority for the subject; a `HostBindingAuthorityVerifier` must wrap this check with
the authority registry/role policy before returning success.

## Issuance and Host acceptance helpers

`HostContext` is the authority Host signing capability (see `Host-Identity-Contract.md`).
did-sdk provides the structural issuance path; the authority still owns claim policy:

- `accept_principal_host_binding(host, claims)` signs the canonical claims input with the bound
  Host's current HostKeyBinding under purpose `host.principal-binding.accept`. It requires
  `claims.host_id == host.host_id()`, rejects an initial pin generation ahead of the current
  generation, and at equal generation requires the initial pin hash to equal the current
  HostKeyBinding hash. Older initial pins are allowed for refreshed acceptance proofs.
- `HostBindingAuthoritySigner` is an async extension point:
  `issuer_did()` plus `sign_host_binding_claims(claims_input)`. The signer must be an Ed25519
  `did:key` authority.
- `issue_principal_host_binding(authority_host, authority, claims, host_acceptance)` requires:
  - `claims.issuer == authority.issuer_did()` and
    `claims.issuer_host == authority_host.host_ref()`;
  - `host_acceptance` has purpose `host.principal-binding.accept`, the claimed HostID and a valid
    payload signature;
  - the initial pin does not point ahead of the acceptance proof's HKB generation, and hashes match
    when the generations are equal;
  - the authority Host signs `issuer_host_proof` with purpose
    `host.principal-binding.issue` and the issuer host reference in the claims;
  - the authority signer signs the canonical claims and the resulting
    `did:key-ed25519-v1` signature verifies.

The helper does not check authority role/registry currentness, the bound Host's global currentness,
role policy, claim validity/state policy, or product storage/revocation. Those remain with the
authority verifier and product lifecycle. Only the `did:key-ed25519-v1` authority scheme is produced
by this helper. Host proof or authority signing failures surface as
`HostBindingError::SigningFailed`; malformed/mismatching evidence surfaces through the specific
HostBinding validation variants.

The Gateway Address authority now uses this issuance/verification contract with authority-side
storage, validity and address-lifecycle revocation; its endpoint and status semantics are
documented in `impl/aimail-gateway/HOST-AUTHORITY.md`.

## Lifecycle

- `is_active_at(now)` requires `binding_state == active`, `valid_from <= now`, and
  `valid_until > now`.
- `HostBindingState::Reserved` and `Revoked` are not active.
- `host_acceptance_matches_initial_hkb()` reports whether the current acceptance proof references
  the initial HKB pin. Initial global HostIdentityAnchor registration uses this check; after
  HostDID rotation, acceptance may be refreshed while the initial pin remains fixed.
- A HostBinding is authority data, not an immutable global registry entry. Its authority must
  serve/maintain it; clients validate the binding and authority current at use time.

## Not yet implemented

- Authority-specific role/registry verifier implementations for authorities other than the
  Gateway Address flow and chain-owner Service/Participant HostBinding flow, plus broader
  HostBinding consumption/gating in product actions.
- The full Credential/Profile engine; `ProfileRegistry::CORE` currently registers the three Host
  profiles (HostKeyBinding, PrincipalHostBinding, HostIdentityAnchor), while the other core
  profiles await their host-aware wire formats.
- Universal HostContext gating and ActorContext enforcement across all state-changing APIs;
  ActorContext value types and shape validation exist, but actions do not yet require them.

## Tests

Unit tests cover valid claim/proof verification, authority rejection, tampered claims, wrong Host
proof purpose, wrong accepting Host, validity/state checks and initial HKB pin comparison. Host
context issuance tests cover did:key authority signing, issuer Host and bound Host acceptance,
wrong-host rejection, and child-context acceptance with the inherited Host key.
