# HostIdentityAnchor Contract (did-sdk)

Status: v8 (2026-12-26). did-sdk type and client/chain-owner verification contract for the
HostIdentityAnchor evidence body. HostIdentityAnchor v2 is initial-only: the v8 Host has one fixed
HostKey, HostID = Ed25519 `did:key`, and there is no previous-anchor, generation or update flow.
AnchorProof verification and Host currentness use the `AnchorProofRoots` from the Host's signed
`host-trust-roots` document (`Host-Identity-Contract.md`).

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
| `host_key_binding` | the Host's single HostKeyBinding v2 (HostID, validity, root scheme/provider, signature) |
| `initial_authority_host_bindings` | initial authority HostBindings; required and non-empty for the initial anchor |

The typed body does not include the chain-owner Anchor id, outer AnchorRecord lifecycle fields,
AnchorProof or a current-pointer sequence. Those are chain-owner-owned. There is no
`previous_anchor_id` field and no update claim.

The chain-owner write endpoint returns the new `anchor_id` together with an `AttestedAnchor`
AnchorProof over the stored record, bound to the authenticated write request nonce. chain-sdk
exposes this as `HostIdentityAnchorRegistration`; the Gateway write proxy returns the same pair.

For an initial anchor, the Gateway write proxy additionally rejects any initial Address
HostBinding known to its Address-authority store as revoked/expired. This is a Gateway-local
authority currentness check; chain-owner still validates authority proof/role and does not query
the Gateway HostBinding status store itself.

## Canonical signing input

The Host proof signs:

```text
HostIdentityAnchorClaim-v2
{profile}
{host_id}
{host_key_binding_hash}
{initial_authority_host_binding_count}
{initial HostBinding signing_input bytes for each binding, each preceded by a newline}
```

- `host_proof` must have purpose `host.identity-anchor` and must reference the same
  HostKeyBinding (HostRef equality).
- The HostKeyBinding self-signature is validated.
- Initial anchors must carry at least one `PrincipalHostBinding`; every supplied initial binding
  must bind the same HostID, pin the current HostKeyBinding hash and have
  `host_acceptance_matches_initial_hkb() == true`.
- The claim is not itself proof of initial identity. Initial trust is established by verifying the
  authority HostBinding(s) via `HostBindingAuthorityVerifier` and by Host acceptance; chain-owner
  must apply its own authority/registry policy.

## Verification APIs

- `HostIdentityAnchorClaim::validate_shape()` — validates the profile, HostKeyBinding and
  initial-authority placement.
- `HostIdentityAnchor::verify_host_proof()` — validates the Host proof and HKB self-signature.
- `HostIdentityAnchor::verify_initial(authority_verifier)` — additionally validates every initial
  authority HostBinding, Host binding, HKB pin and acceptance proof.
- `HostIdentityAnchorClaim::signing_input()` / `claim_hash()` — canonical bytes and BLAKE2b claim
  hash for chain-owner storage/commitments.
- `HostIdentityAnchor::signing_input()` — same bytes covered by the Host proof.
- `HostContext::sign_initial_host_identity_anchor(initial_authority_host_bindings)` — signs the
  first anchor with the context's current HostKeyBinding.

There is no `verify_update` or `sign_host_identity_anchor_update`; those interfaces are retired.

`HostIdentityAnchor` is registered in `ProfileRegistry::CORE` under `host.identity-anchor/v2`;
its claim shape validation resolves the profile through the registry. See
`Credential-Profile-Registry.md`.

The authority verifier is injected by the authority integration. It is responsible for current
authority role/status and its own proof scheme. Host currentness of the issuer and bound Hosts is
also checked by the caller/authority policy.

## Initial-anchor invariants

- The initial anchor starts trust at the HostKeyBinding hash pinned by the initial authority
  HostBinding.
- The Host proof is made by that HostKeyBinding's HostID key (the Ed25519 HostKey).
- An initial anchor must carry the initial authority HostBindings; a later anchor cannot be
  formed from it. A second initial anchor for the same HostID is rejected by chain-owner.
- Replacing the HostKey means a new HostID; there is no old-to-new continuity proof or update
  anchor.
- Host currentness and chain-owner pointer checks remain chain-owner/caller responsibilities; this
  module provides the reusable claim checks.

## Not yet implemented here

- Production release provisioning of the compiled Host trust-roots bootstrap bundle (the signed
  `host-trust-roots` document and its bootstrap/replace API are implemented; see
  `Host-Identity-Contract.md`).
- Universal HostContext enforcement across all credential/Anchor APIs.

Initial authority HostBinding proofs/currentness remain a separate authority-layer check, even
though the HostIdentityAnchor profile is registered and its generic claim route uses the registry.

## Tests

Tests cover valid initial verification, missing initial authority HostBinding, wrong HKB pin,
tampered Host proof and authority rejection. There is no update-anchor test because there is no
update-anchor path in v8.
