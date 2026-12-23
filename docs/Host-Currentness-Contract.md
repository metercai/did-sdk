# Host Currentness Verification Contract (did-sdk)

Status: implementation contract for the currentness client verification and local generation pin.
Related design: `plans/2026-12-22-host-centric-credential-model-design.md` §3.7.1 / §6.4.
Related Host contract: `impl/did-sdk/docs/Host-Identity-Contract.md`.

chain-owner now exposes `GET /hosts/{host_id}/identity-status?nonce=...` and signs a fresh
`AttestedHostIdentityStatus` with the G8 signer under the `HostIdentityStatus-v1` domain.
chain-sdk exposes the proxy read/write methods and the Gateway exposes currentness and write
proxy endpoints. did-sdk now provides built-in chain-owner trust domains with preloaded-root
verifiers (`ChainOwner-Trust-Bundle.md`); production roots must be release-injected. Client
persistence/default wiring remains an integration item.

## Goal

A chain-owner-hosted `HostIdentityAnchor` current pointer is not proven fresh by an old Anchor G8
proof. The client therefore requests a fresh, nonce-bound currentness status and verifies it
locally. The chain-owner G8 signer signs the exact status JSON with a distinct currentness proof
domain; historical Anchor attestations are not accepted as currentness proofs.

This module covers chain-owner-signed status verification and the client's per-HostID generation
pin. Principal initial trust (authority HostBinding / initial HKB) is a later implementation phase.

## Wire types

Provider profile: `host.identity-status/v1`.

```json
{
  "profile": "host.identity-status/v1",
  "host_id": "host_...",
  "host_did": "did:key:...",
  "host_key_binding_hash": "blake2b:...",
  "generation": 2,
  "current_anchor_id": "anchor-id",
  "status": "active",
  "issued_at": 1700000000,
  "valid_until": 1700000060
}
```

`status` is one of `active`, `retired`, `revoked`, `expired`. `valid_until` is optional; it bounds
the validity of a currentness response or cache.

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

- The signature is Ed25519 by the chain-owner G8 signer (`did:key`).
- `source_id` selects a trust source in `did_sdk::anchor::TrustAnchorStore`; any configured
  signer for that source is accepted (any-of). The preloaded domain API is defined in
  `ChainOwner-Trust-Bundle.md`; production roots are release-injected, and the primitive itself
  uses only local trust.
- `/health` or a proxy-provided signer value is never used as a trust root.

## Verification API

- Production clients use `PreloadedChainOwnerTrust` from a built-in
  `ChainOwnerTrustDomain` (`ChainOwner-Trust-Bundle.md`); its methods verify currentness without
  accepting an arbitrary runtime trust store. The low-level functions below remain available for
  tests and service adapters.
- `verify_host_identity_status_proof(attested, expected_nonce, expected_host_id, source_id, trust)`
  - validates proof version, nonce, trusted signer, signature, exact JSON parse, status field
    shapes and HostID;
  - returns the verified `HostIdentityStatus` without requiring it to be active.
- `verify_current_active_host_identity(..., now, pins)`
  - performs the above verification;
  - atomically observes the Host generation in `HostGenerationPinStore` (see below);
  - requires `status == active` and `valid_until == None || now < valid_until`;
  - returns the active status or a typed error.
- `verify_host_execution_against_status(proof, payload, status, now)`
  - requires an already-authenticated, active/unexpired status;
  - verifies the Host execution proof payload/signature and compares its `HostRef` with the status.
- `verify_current_host_execution(..., proof, payload)` combines currentness proof verification,
  pin update, active check and Host execution proof verification in one client-side call.
  Initial authority/HostBinding trust and role authorization remain caller responsibilities.
- `HostIdentityStatus::matches_binding(&HostKeyBinding)` compares HostID, HostDID,
  `host_key_binding_hash` and generation; callers use it to bind a currentness result to a Host
  execution proof or credential.
- `HostIdentityStatus::host_ref()` returns the compact `HostRef` for comparison with
  `HostExecutionProof::host_ref()`.
- `HostIdentityStatus::is_active_at(now)` is a convenience predicate for callers that have already
  verified the proof.

The currentness proof does not itself authorize a Host to act. Callers must check the HostBinding
and credential profile rules.

## Generation pin store

`HostGenerationPinStore::observe_generation(host_id, generation)`:

- atomically updates `host_id -> max(previous, generation)`;
- rejects an incoming generation lower than the store pin with
  `HostCurrentnessError::GenerationRollback`;
- returns the effective pin.

The pin is observed for authentic status responses **before** active/expired status checks. This
ensures a revoked/expired higher generation cannot be bypassed by replaying an older active
status.

Implementations:

- `MemoryHostGenerationPinStore` for tests and explicit in-memory clients;
- `FileHostGenerationPinStore` with a private atomic file and an OS lock file; `observe_generation`
  is serialized cross-process. The caller supplies the path.

The default client should persist pins; `FileHostGenerationPinStore` provides the file-backed
implementation. A production host chooses the path and protects it as trust state.

## Freshness and availability

- The client/did-sdk generates a fresh nonce; chain-owner signs only the current status for that
  request. The proxy may omit, delay or replay responses, but cannot forge chain-owner signatures.
- Nonce mismatch, expired `valid_until`, stale generation and untrusted signers fail closed.
- Currentness depends on chain-owner availability. Offline/cached profiles must apply explicit
  TTL and fail-closed policy; this module does not silently accept stale statuses.
- Any old Anchor/status G8 proof that does not use the currentness proof domain is not accepted.

## Tests

Implemented unit tests cover valid proof, multiple trusted signers (any-of), nonce mismatch,
tampered status, HostID mismatch, inactive status, expired status, generation rollback after an
inactive status, and persistent file-pin rollback rejection.
