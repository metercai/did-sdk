# HostIdentityAnchor Contract (did-sdk)

> **v8 correction (2026-12-25).** HostID is now the Host's Ed25519 `did:key` (HostID = HostDID).
> HostKeyBinding is a single self-signed record; generation, rotation, previous-binding chains,
> HostExecutionProof/HostRef/currentness generation pins and update HIA flows are removed.
> For current wire shapes see the v8 remediation plan and `docs/Host-Identity-Contract.md`;
> where this historical contract conflicts with v8, v8 wins.

Status: did-sdk type and client/chain-owner verification contract for the HostIdentityAnchor
evidence body. The did-sdk verification primitives and the chain-owner registration/currentness
endpoint now implement the initial-authority, continuity and G8 currentness flow, and chain-sdk
exposes the write/currentness proxy methods. The Gateway exposes authenticated write and public
currentness proxy endpoints. AnchorProof verification and Host currentness use the
`AnchorProofRoots` from the Host's signed `host-trust-roots` document
(`Host-Identity-Contract.md`). The Gateway process now loads its own Host main/home
and Address authority, and issues/stores Address PrincipalHostBindings with lifecycle revocation;
the chain-owner service also loads its own Host main/home and issues/stores Service
PrincipalHostBindings as its service-registry authority. The Gateway can enroll its own Host as
its Service through chain-owner Service HostBindings and register its initial HostIdentityAnchor.
The chain-owner service now also issues and records root-governed Participant HostBindings on the
development/test A/S1 path and validates them as initial HostIdentityAnchor authority. Production
release provisioning of the compiled trust-roots bootstrap bundle, universal Host context
enforcement, type-level Anchor claim integration and broader authority currentness enforcement
remain later implementation phases.

Related design: `plans/2026-12-22-host-centric-credential-model-design.md` §3.7 / §6.3.
Related contracts: `Host-Identity-Contract.md`, `Host-Currentness-Contract.md`,
`Principal-Host-Binding-Contract.md`.

## Profile and body

Profile: `host.identity-anchor/v2`.

```text
HostIdentityAnchor {
  claim: HostIdentityAnchorClaim,
  host_proof: HostExecutionProof
}
```

`HostIdentityAnchorClaim`:

| Field | Meaning |
|---|---|
| `profile` | `host.identity-anchor/v2` |
| `host_key_binding` | current HostKeyBinding (HostID, HostDID, generation/hash, previous HKB link, root scheme/provider) |
| `previous_anchor_id` | previous HostIdentityAnchor id; `None` for initial anchor only |
| `initial_authority_host_bindings` | authority HostBindings; required for initial anchor, empty for subsequent anchors |

The typed body does not include the chain-owner Anchor id, outer AnchorRecord lifecycle fields,
G8 attestation, or current-pointer sequence. Those are chain-owner-owned.

The chain-owner write endpoint returns the new `anchor_id` together with an `AttestedAnchor` G8
proof over the stored record, bound to the authenticated write request nonce. chain-sdk exposes
this as `HostIdentityAnchorRegistration`; the Gateway write proxy returns the same pair.

For an initial anchor, the Gateway write proxy additionally rejects any initial Address
HostBinding known to its Address-authority store as revoked/expired. This is a Gateway-local
authority currentness check; chain-owner still validates authority proof/role and does not query
the Gateway HostBinding status store itself.

## Canonical signing input

The Host proof signs:

```text
HostIdentityAnchorClaim-v1
{profile}
{host_id}
{host_did}
{host_key_binding_hash}
{generation}
{previous_anchor_id | -}
{initial_authority_host_binding_count}
{initial HostBinding signing_input bytes for each binding, each preceded by a newline}
```

- `host_proof` must have purpose `host.identity-anchor` and must reference the same
  HostKeyBinding (HostRef equality).
- The HostKeyBinding self-signature is validated.
- Initial anchors must carry at least one `PrincipalHostBinding`; every supplied initial binding
  must bind the same HostID, pin the current initial HKB hash/generation and have
  `host_acceptance_matches_initial_hkb() == true`.
- Subsequent anchors must have `previous_anchor_id` and must not contain initial authority
  bindings.
- The claim is not itself proof of initial identity. Initial trust is established by verifying the
  authority HostBinding(s) via `HostBindingAuthorityVerifier` and by Host acceptance; chain-owner
  must apply its own authority/registry policy.

## Verification APIs

- `HostIdentityAnchor::verify_host_proof()` — validates the Host proof and HKB self-signature.
- `HostIdentityAnchor::verify_initial(authority_verifier)` — additionally validates every initial
  authority HostBinding, host binding, HKB pin and acceptance proof.
- `HostIdentityAnchor::verify_update(previous_anchor_id, previous_host_key_binding)` — requires
  previous anchor id, consecutive HKB generation, previous hash and previous HostDID continuity.
- `HostIdentityAnchorClaim::signing_input()` / `claim_hash()` — canonical bytes and BLAKE2b claim
  hash for chain-owner storage/commitments.
- `HostIdentityAnchor::signing_input()` — same bytes covered by the Host proof.
- `HostContext::sign_initial_host_identity_anchor(initial_authority_host_bindings)` — signs the
  first anchor with the context's current HostKeyBinding.
- `HostContext::sign_host_identity_anchor_update(previous_anchor_id)` — signs a later anchor for
  the context's current HostKeyBinding.

`HostIdentityAnchor` is registered in `ProfileRegistry::CORE` under
`host.identity-anchor/v2`; its claim shape validation resolves the profile through the registry.
See `Credential-Profile-Registry.md`.

The authority verifier is injected by the authority integration. It is responsible for current
authority role/status and its own proof scheme. Host currentness of the issuer and bound Hosts is
also checked by the caller/authority policy.

## Initial vs update invariants

- The first anchor starts initial trust at the HKB hash/generation pinned by the authority
  HostBinding.
- The host proof is made by that HKB's HostDID.
- A later anchor must point to its previous anchor id and continue HostKeyBinding generation by
  exactly one, including previous_binding_id/previous_host_did matching.
- A later anchor cannot add initial authority bindings.
- Generation/previous anchor validation against chain-owner current pointer and G8 evidence is
  chain-owner's responsibility; this module provides the client-side and reusable claim checks.

## Not yet implemented here

- Production release provisioning of the compiled Host trust-roots bootstrap bundle (the signed
  `host-trust-roots` document and its bootstrap/replace API are implemented; see
  `Host-Identity-Contract.md`).
- Universal HostContext enforcement across all credential/Anchor APIs (HostIdentityAnchor,
  PrincipalHostBinding and HostBinding issuance already accept/use the context).

Initial authority HostBinding proofs/currentness remain a separate authority-layer check, even
though the HostIdentityAnchor profile is registered and its generic claim route uses the registry.
- Chain-owner initial-authority verification of authority HostBinding currentness; the Gateway
  initial-anchor proxy checks only known Address HostBindings from its own authority store.

## Tests

Tests cover valid initial verification, missing initial authority HostBinding, update continuity,
wrong previous anchor id, generation mismatch, tampered Host proof and authority rejection, plus
the generic `anchor_claim` initial/update claim route with required record fields.
