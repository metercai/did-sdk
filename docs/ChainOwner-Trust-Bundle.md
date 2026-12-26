# Chain-owner AnchorProof Trust Roots (did-sdk)

Status: the former built-in and source-bound chain-owner trust-domain bundle is retired.
AnchorProof verification and Host currentness use one `AnchorProofRoots` set read from the
Host's signed `host-trust-roots` document; see `Host-Identity-Contract.md`.

## Trust-root source

A Host scope has one chain-owner trust domain: one any-of set of Ed25519 `did:key` AnchorProof
signers. There is no `source_id`, domain selector or m-of-n threshold.

- The Host main first-provisions `host-trust-roots/current` from an explicit
  `TrustRootSource::File(path)` or, when no file is specified, the compile-time bundle
  (`TrustRootSource::Compiled`). An explicit file is used exclusively and any failure never falls
  back to the compiled bundle.
- After the first successful write the Host reads only the signed store document. External files
  may be deleted and are never consulted again.
- `HostRuntime::replace_trust_roots` (Host main only) signs and atomically replaces the whole
  set. The Host has one fixed HostKey: there is no HostDID rotation or older-signer fallback.
  The document is signed by the current HostID key over the v2 `host-trust-roots` document.
- An empty, missing, malformed or invalid root set fails closed. Only the Host document can
  change the roots after provisioning.

Clients obtain the verified set with `HostRuntime::trust_roots()` or
`HostContext::trust_roots()` and pass it to `AnchorVerifier::new(roots)` or the Host currentness
functions. The currentness functions take the same `&AnchorProofRoots`; there is no source-bound
store or source id.

## Compiled bootstrap bundle

`TrustRootSource::Compiled` reads the release-build list in `src/host/trust_roots.rs`. It is only
a first-provisioning input, never a runtime trust lookup. Release engineering supplies production
roots before a release; an empty list fails initialization closed.

The public chain-owner fixture root is compiled only for did-sdk unit tests or when the
`development-chain-owner-roots` Cargo feature is explicitly enabled. Production builds must not
enable that feature. chain-sdk forwards the same feature name for downstream test adapters.

## Retired API

The old source-bound trust-domain API and direct-evidence verification entry points are
removed. Product verification starts at `AnchorVerifier` (with `AnchorProofRoots`); the
low-level lifecycle helper `verify_anchor_active` and VC-binding helper
`verify_vc_anchor_binding` remain explicit post-proof checks.

## Current limits

- Production roots are release-injected into the compiled bootstrap list; until then `Compiled`
  initialization fails closed.
- Threshold/m-of-n root signatures and old-root-signed rotation chains are not implemented;
  updates replace the signed root set through `replace_trust_roots`.
- AnchorProof root trust does not imply governance-root trust or Host authorization; those are
  separate checks.
