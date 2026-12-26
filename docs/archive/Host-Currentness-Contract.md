# Host Currentness Verification Contract (did-sdk)

Status: v8 (2026-12-26). Implementation contract for currentness client verification. A v8 Host
has one fixed HostKey and no generation, so there is no generation pin store. A currentness
status binds to the HostID and the single HostKeyBinding hash.

Related design: `plans/2026-12-22-host-centric-credential-model-design.md` §3.7.1 / §6.4.
Related Host contract: `Host-Identity-Contract.md`.

chain-owner exposes `GET /hosts/{host_id}/identity-status?nonce=...` and signs a fresh
`AttestedHostIdentityStatus` with an AnchorProof signer under the `HostIdentityStatus-v1` domain.
chain-sdk exposes the proxy read/write methods and the Gateway exposes currentness and write
proxy endpoints. did-sdk verifies currentness against the `AnchorProofRoots` read from the
Host's signed `host-trust-roots` document (`Host-Identity-Contract.md`); no source id or
process-provided root string is accepted. Client persistence/default wiring remains an
integration item.

## Goal

A chain-owner-hosted `HostIdentityAnchor` current pointer is not proven fresh by an old
AnchorProof. The client therefore requests a fresh, nonce-bound currentness status and verifies
it locally. The chain-owner signer signs the exact status JSON with a distinct currentness proof
domain; historical Anchor proofs are not accepted as currentness proofs.

This module covers chain-owner-signed status verification. Principal initial trust (authority
HostBinding / initial HKB) is a later implementation phase. There is no per-HostID generation pin.

## Wire types

Provider profile: `host.identity-status/v2`.

```json
{
  "profile": "host.identity-status/v2",
  "host_id": "did:key:...",
  "host_key_binding_hash": "blake2b:...",
  "current_anchor_id": "anchor-id",
  "status": "active",
  "issued_at": 1700000000,
  "valid_until": 1700000060
}
```

`host_id` is the Host's Ed25519 `did:key` (also the HostKey public key). There is no `host_did`
or generation field. `status` is one of `active`, `retired`, `revoked`, `expired`. `valid_until`
is optional; it bounds the validity of a currentness response or cache.

Attested wrapper:

```json
{
  "status_json": "<exact signed UTF-8 JSON>",
  "proof": {
    "version": 1,
    "nonce": "<client nonce>",
    "attested_at": 1700000000,
    "signer": "did:key:...",
    "signature": "<hex Ed25519 signature>"
  }
}
```

Proof signing input:

```text
HostIdentityStatus-v1
{nonce}
{attested_at}
{status_json}
```

- The signature is Ed25519 by the chain-owner AnchorProof signer (`did:key`).
- The signer must be in the `AnchorProofRoots` set read from the Host's signed
  `host-trust-roots` document; any root is accepted (any-of). Empty or untrusted roots fail
  closed. There is no `source_id` selector or source-bound trust store.
- `/health` or a proxy-provided signer value is never used as a trust root.

## Verification API

- `verify_host_identity_status_proof(attested, expected_nonce, expected_host_id, roots)`
  - validates proof version, nonce, trusted signer, signature, exact JSON parse, status field
    shapes and HostID;
  - returns the verified `HostIdentityStatus` without requiring it to be active.
- `verify_current_active_host_identity(attested, expected_nonce, expected_host_id, roots, now)`
  - performs the above verification;
  - requires `status == active` and `valid_until == None || now < valid_until`;
  - returns the active status or a typed error. There is no generation pin step.
- `verify_host_execution_against_status(proof, payload, status, now)`
  - requires an already-authenticated, active/unexpired status;
  - verifies the Host execution proof payload/signature and compares its `HostRef` with the status.
- `verify_current_host_execution(attested_status, expected_nonce, expected_host_id, roots, now, proof, payload)`
  combines currentness proof verification, active check and Host execution
  proof verification in one client-side call.
  Initial authority/HostBinding trust and role authorization remain caller responsibilities.
- `HostCurrentnessError::UntrustedSigner { signer }` reports a signer outside the root set;
  there is no trusted-source id or separate no-signer error.
- `HostIdentityStatus::matches_binding(&HostKeyBinding)` compares HostID and
  `host_key_binding_hash`; callers use it to bind a currentness result to a Host execution proof
  or credential.
- `HostIdentityStatus::host_ref()` returns `{host_id, host_key_binding_hash}` for comparison
  with `HostExecutionProof::host_ref()`.
- `HostIdentityStatus::is_active_at(now)` is a convenience predicate for callers that have already
  verified the proof.

The currentness proof does not itself authorize a Host to act. Callers must check the HostBinding
and credential profile rules.

## No generation pin (v8)

The v8 Host has one fixed HostKey and no generation. The former `HostGenerationPinStore`,
`MemoryHostGenerationPinStore`, `FileHostGenerationPinStore`, rollout pin checks and
`HostCurrentnessError::GenerationRollback` are retired. Revocation status is still authoritative
for the current HostID and HostKeyBinding; a revoked status must not be treated as current.

## Freshness and availability

- The client/did-sdk generates a fresh nonce; chain-owner signs only the current status for that
  request. The proxy may omit, delay or replay responses, but cannot forge chain-owner signatures.
- Nonce mismatch, expired `valid_until`, a mismatched HostID or HostKeyBinding hash, and untrusted
  signers fail closed.
- Currentness depends on chain-owner availability. Offline/cached profiles must apply explicit
  TTL and fail-closed policy; this module does not silently accept stale statuses.
- Any old Anchor/status proof that does not use the currentness proof domain is not accepted.

## Tests

Implemented unit tests cover valid proof, multiple trusted signers (any-of), nonce mismatch,
tampered status, HostID mismatch, inactive status and expired status.
