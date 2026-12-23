# Chain-Owner Trust Bundle (did-sdk)

Status: built-in chain-owner G8 trust domains are implemented. Production root DIDs must be
release-injected before a production release; until then the production domain fails closed.

Related design: `plans/2026-12-22-host-centric-credential-model-design.md` §6.2 and
`plans/2026-12-23-host-credential-open-decisions.md` D8.

## Purpose

These roots are the local trust anchors for chain-owner **G8/Anchor-registry proofs** and
nonce-bound `HostIdentityStatus` currentness proofs. They are not the chain-owner governance/root
controller trust anchor and do not replace HostBinding, Host proof, or authority verification.

The client verifies chain-owner evidence locally; the Gateway/chain-sdk proxy is not a root of
trust. No runtime argument, proxy response, `/health` value, or process environment may supply
roots to the built-in domains.

## Built-in domains

`ChainOwnerTrustDomain` is a static built-in bundle (private fields, no public constructor):

| Domain | Source id | Roots |
|---|---|---|
| `CHAIN_OWNER_PRODUCTION_TRUST_DOMAIN` | `chain-owner.production` | `CHAIN_OWNER_PRODUCTION_ROOT_DIDS` |
| `CHAIN_OWNER_DEVELOPMENT_TRUST_DOMAIN` | `chain-owner.development` | public fixture root, only in tests or explicit development builds |

`CHAIN_OWNER_BUILT_IN_TRUST_DOMAINS` lists the compiled domains and
`built_in_chain_owner_trust_domain(source_id)` resolves one by source id. Unknown ids return
`None`.

### Production roots

Production releases must populate:

```rust
pub const CHAIN_OWNER_PRODUCTION_ROOT_DIDS: &[&str] = &[
    // one or more chain-owner G8 signer did:key values for this release
];
```

An empty list returns `NoTrustedSigner` at preload time (fail closed). Roots are any-of: any
valid root in the domain can verify a proof. There is no threshold/m-of-n in this version.

Root rotation/update is a controlled did-sdk release: update this compiled list, rebuild/redeploy
clients, and do not add a runtime root-injection path. Per-deployment production bundles can be
added as additional named domain constants and entries in `CHAIN_OWNER_BUILT_IN_TRUST_DOMAINS`
without creating a client-writable trust store.

### Development root

The public chain-owner fixture root is:

```text
did:key:z6MktULudTtAsAhRegYPiZ6631RV3viv12qd4GQF8z1xB22S
```

It is compiled only when `cfg(test)` is active for did-sdk unit tests or when the
`development-chain-owner-roots` Cargo feature is explicitly enabled. Production builds must not
enable that feature. chain-sdk forwards the same feature by name for downstream adapters. Without
it, the development domain has no roots and fails closed.

## API

```rust
use did_sdk::trust::{CHAIN_OWNER_PRODUCTION_TRUST_DOMAIN, PreloadedChainOwnerTrust};

let trust = CHAIN_OWNER_PRODUCTION_TRUST_DOMAIN.preload()?;

let record = trust.verify_attested_anchor(&attested_anchor, &anchor_id, &nonce)?;
let anchor = trust.verify_attested_vc_anchor(&attested_anchor, &vc, &nonce, now)?;
let status = trust.verify_host_identity_status_proof(&attested_status, &nonce, &host_id)?;
let active = trust.verify_current_active_host_identity(
    &attested_status,
    &nonce,
    &host_id,
    now,
    &pins,
)?;
```

`PreloadedChainOwnerTrust::verify_current_host_execution` combines currentness verification,
generation pinning, active status check and Host execution proof verification for a Host action.

The existing low-level `TrustAnchorStore` API remains available for tests and service/integration
adapters that perform their own trust policy. Product clients must use the built-in domain
preload path for Anchor and Host currentness verification, not an arbitrary process-provided store.

## Current limits

- `CHAIN_OWNER_PRODUCTION_ROOT_DIDS` is empty in source until final release engineering supplies
  the production G8 root(s); production verification therefore fails closed.
- This version has fixed production/development domains plus the lookup API; additional
  deployment-specific production domain constants must be added by code if the topology needs
  them.
- Threshold/m-of-n root signatures and an old-root signed rotation chain are not implemented;
  updates are via a new did-sdk bundle release.
- G8 root trust does not imply governance-root trust or Host authorization; those are separate
  checks.

## Tests

- Unit tests preload the development domain and verify a nonce-bound `HostIdentityStatus` signed
  by the fixture root.
- The production domain fails closed while its root list is empty.
- Integration tests check compiled-domain lookup and the `development-chain-owner-roots` feature
  isolation (test root unavailable without the feature).
