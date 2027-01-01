> **[简体中文](README_zh.md)**

# did-sdk

`did-sdk` is the base DID, VC-wallet and selective-disclosure SDK for user-facing SDKs and
clients: **DID methods + VC wallet + selective disclosure + anchor evidence verification**.

> Current release: **`0.8.0`**. `did-sdk` is a client-side library; host-profile
> credentials confirm the anchor intent before creating an anchor, and the base exposes the
> shared anchor evidence verification layer.
>
> **v8 highlights:** HostRuntime/HostContext expose one fixed HostKey; HostID is its Ed25519
> `did:key`. HostKeyBinding is `host.key-binding/v2`, HostExecutionProof is
> `host.execution-proof/v2`, HostRef is `{host_id, host_key_binding_hash}`, and
> HostIdentityAnchor is initial-only. HostKeyAgreement (`host.key-agreement/v1`) and the
> `host.license-delivery/v1` envelope carry HostID-targeted HostLicense v2 delivery. The core
> registry has ten profiles, including the Phase 1 Person core profiles; HostLicense v2 is defined
> by chain-sdk, not did-sdk.
>
> **Retired in v8:** Self Identity, ActorContext verification, HostDID generation/rotation, and
> the did-sdk HostLicense v1 / HostLicenseIssuerBinding surfaces. See the
> [interface contract](docs/DidSdk-Interface-Contract.md) for the complete API.

One `DidSdk` type covers local DIDs and keys, VC issuance and holding, selective disclosure and
VC/VP verification. The Rust `did_sdk::host` module provides `HostRuntime` / `HostContext` for
the process Host execution identity: HostID is the Ed25519 `did:key` of one fixed HostKey.
Host-provided capabilities (such as `did:web`, participant/issuer signing, host-profile VC
assembly and chain access) are provided by outside SDKs and are outside this repository.

## Capabilities

- **DIDs**: generate, resolve, sign and verify `did:key` / `did:peer`; non-native DIDs through
  the `DidResolver` extension.
- **did:peer POC**: `did:peer` uses the SDK's simplified proof-of-concept encodings and makes no
  DID Peer standard-compatibility claim. A retained `did:peer:1` document must be the canonical
  single-key document and can be restored with `register_did_document`.
- **Keys and local DIDs**: `keyvault-core` is an internal module exposed at
  `did_sdk::keyvault_core`; hosts inject a `KeyVault` (`FileKeystore` is POC only); one SDK with
  multiple DIDs, explicit signer and attaching existing keys. Bundled vaults seed-derive the
  address X25519 child through `derive_x25519`; platform vaults without access to the Ed25519
  seed may override `ensure_address_key_agreement` to supply a non-exportable X25519 key with a
  stable KeyId/public key and use it through `x25519_agree`.
- **VC wallet**: issue self-asserted/selective VCs, encrypted storage, lookup, removal and VP
  construction.
- **Selective disclosure**: salted-hash attributes, selective presentation and verification.
- **Verification**: VC/VP signatures, expiry, challenge and disclosure checks.
- **Anchor evidence**: verify host-supplied anchored records and AnchorProof evidence with
  `AnchorVerifier` against the `AnchorProofRoots` from the Host-signed `host-trust-roots`
  document; lifecycle and VC-to-anchor checks are explicit, with no fetching or storage. This
  API is **Rust-only**.
- **User confirmation**: signature, VP, authorization and VC issuance requests go through an
  installed `RequestHandler`; without one, operations fail closed.
- **Host execution identity**: HostRuntime/HostContext expose HostID = Ed25519 `did:key` of one
  fixed HostKey, HostKeyBinding v2, HostExecutionProof v2 and initial-only HostIdentityAnchor v2.
  HostKeyAgreement (`host.key-agreement/v1`) and the sealed HostLicense delivery envelope
  (`host.license-delivery/v1`) are provided by the Rust Host API. There is no HostDID generation
  or rotation. Platforms without a built-in fingerprint chain (for example Android) inject
  providers through `HostRuntime::initialize_main_with_app_providers[_and_trust_roots]` and
  `HostRuntime::open_main_with_app_providers`.
- **Credential profiles**: ten core profiles are registered in `ProfileRegistry::CORE`.
  HostLicense v2 is a chain-sdk profile; did-sdk provides only the HostKeyAgreement and delivery
  boundary for it.
- **Person core (Phase 1)**: `did_sdk::person` provides `PersonId`/`Person`, typed
  `credential.person-identity/v1` and `credential.person-service-relationship/v1` W3C VC helpers,
  Provider policy inputs, `PersonHostBinding` over `host.principal-binding/v2`, and the combined
  fail-closed Person identity chain verification helper. `did_sdk::person_control` provides the
  authoritative `PersonControlState`, `RecoveryTransition`/attested receipt, short-lived
  `HostCurrentCredential`, backup-head anchoring, high-risk Host-operation types and the
  HostKey-plus-recovery-authority-signed `PersonDeletion`/attested receipt that permanently
  retires a Person and frees its Host. The concrete Provider and Provider Registry stay outside
  did-sdk.
- **Person backup / recovery**: `did_sdk::recovery_factor` defines the current
  K_unlock-derived collection key schedule (canonical nickname, passphrase, 32-byte CSPRNG
  `K_unlock` and 16-byte catalog salt), the recovery QR and `CollectionKeyMaterial`.
  `did_sdk::backup_v2` provides Person Backup Collections: a signed, append-only catalog with
  required owner/recovery/access authorities and catalog salt; per-Host versioned identity
  snapshots; date+sequence private data blocks as independent AEAD objects; and rollback
  rejection. Recovery reads the identity snapshot first; private blocks can be downloaded later.
  `did_sdk::backup` contains only the current `BackupStoreSnapshot`,
  `BackupKeyVault`/`BackupKeyVaultEntry` export boundary and `BackupError`; snapshots may contain
  exportable key seeds and must be serialized only inside a sealed identity snapshot.
  Recovery of a current Person uses the chain-owner-attested `PersonControlState` and
  `RecoveryTransition` receipt, followed by reissue of the Provider PersonIdentityCredential and
  Service PersonServiceRelationshipVC with the current Person/recovery authorities and transition
  digest. The backup service and App/provider recovery flows remain outside did-sdk.
- **Unified issuance v2**: `did_sdk::issuance_v2` provides the Fresh/Reissue issuance pipeline
  under an active, versioned issuer policy. Current issuance reasons are `Fresh` and `Renewal`
  (`Ordinary` remains the legacy pre-v2 default and is never emitted by v2); receipts have the
  fixed nine fields `profile`, `policy_id`, `policy_version`, `issuance_reason`, `predecessor`,
  `authorization_digest`, `new_credential`, `new_anchor` and `effective_valid_until`. The
  pipeline provides shared policy evaluation, opaque authorization tokens, explicit anchor modes
  and a post-sign finalizer so an EmailBindingVC Host proof is covered by the final credential
  hash. The default mode requires a new anchor; only the explicit EmailBindingVC preserved-anchor
  mode may retain its existing host-independent anchor with no new top-level anchor.

## Confirmation handler

Rust `RequestHandler` callbacks take structured requests:

- `on_challenge(&SignatureRequest)` — `signer_did`, `purpose`, `payload_summary` (an untrusted
  caller-supplied display hint), `message_digest` (BLAKE2b-256 lowercase hex), `message_len` and
  `requestor`.
- `on_vp_request(&VpRequest)` — `holder`, `challenge`, `domain`, `credential_types`, the full
  `credentials` and the selected `disclosures`.
- `on_authorization_request(&AuthorizationRequest)` — `fields`, `purpose`, `requestor` and the
  actual signed `values`.
- `on_vc_issue(&VcIssueRequest)` — `issuer`, `credential_types`, the built `credential_subject`,
  the original `claims`, the derived `disclosures`, and the `anchor_intent` /
  `anchor_payload_hash` that would be committed if approved. `anchor_id` is no longer present.

Binding callbacks receive an event object with a `type` (`challenge`, `vp_request`,
`authorization_request` or `vc_issue`) and the corresponding request fields. Python uses
snake_case keys (`signer_did`, `payload_summary`, `message_digest`, `message_len`,
`credential_types`, `credential_subject`, `anchor_intent`, `anchor_payload_hash`); Node uses
camelCase fields (`signerDid`, `payloadSummary`, `messageDigest`, `messageLen`,
`credentialTypes`, `credentialSubject`, `anchorIntent`, `anchorPayloadHash`).
Node's `messageLen` is a JavaScript number; Python's `message_len` is an integer.
Callbacks return `true`/`false` or `{approved, reason?}`. A valid denial is `UserRejected`, and a
missing handler is `ConfirmationUnavailable`. Callback exceptions and malformed returns are not
user denials: Node reports `SigningFailed` (the operation fails closed without aborting the
process, and callbacks must be synchronous), while Python raises the generic `DidSdkError`. See the
[contract](docs/DidSdk-Interface-Contract.md#request-handler) for every field and error
rule.

## Rust API overview

```rust
let sdk = build_did_sdk(&cfg)?; // or build_did_sdk_with_vault(&cfg, host_vault)
sdk.set_request_handler(Arc::new(AutoConfirmHandler)); // explicit policy for this example

// multiple DIDs / explicit signer / attach an existing key
let did = sdk.generate_did_key_with_label(Some("mail-signing")).await?;
let other = sdk.attach_did_key("did:key:z...", key_id, Some("api-access")).await?;
let sig = sdk.sign_with_did(&other.did, message, ctx).await?;

// VC wallet, selective disclosure and verification
let (vc, disclosures) = sdk.issue_selective_vc(claims, &["name".into()]).await?;
let vc_hash = sdk.store_vc_with_disclosures(vc, disclosures).await?;
let vp = sdk.build_vp_selective(requests, challenge, domain).await?;
let report = sdk.verify_vp(&vp, challenge).await?;

// Host execution identity (Host-scope DidStore; did_sdk::host)
// let host = HostRuntime::open_main_with_store(&host_home, &store).await?;
// let host_ref = host.context().host_ref(); // {host_id, host_key_binding_hash}
```

`AutoConfirmHandler` is an explicit development/test policy. Production hosts should install a
policy handler that implements all four `RequestHandler` callbacks, including `on_vc_issue`.

## Bindings and Rust-only surfaces

The Python and Node bindings expose the DID, VC wallet, selective-disclosure, verification,
authorization and `register_did_document` / `registerDidDocument` APIs, plus handler callbacks.
They also expose `HostRuntime` authority-side issuance for PrincipalHostBinding,
ServiceIdentityBinding v2 and AuthorityDelegation v2, plus proof verification
(`issue_principal_host_binding` / `issuePrincipalHostBinding`,
`issue_service_identity_binding` / `issueServiceIdentityBinding`, and
`issue_authority_delegation` / `issueAuthorityDelegation`). The signer callback receives the
canonical claims bytes (bytes in Python, hex in Node): HostBinding uses an Ed25519 did:key
authority; ServiceIdentityBinding and AuthorityDelegation use an Sr25519 chain-account
authority. These helpers verify the built-in proofs; chain-owner authority lifecycle, registry
role and Host currentness policy remain the caller's responsibility.
`DidSdk.issue_email_binding_vc` / `issueEmailBindingVc` issues a host-grounded
`EmailBindingVC` through an issuer Host handle and issuer signer callback; the installed
request handler must approve the issuance, and an existing EmailBinding anchor is referenced
through `credentialStatus` (no new anchor is created).
`DidSdk.principal_host_binding_hash` / `principalHostBindingHash` supplies the immutable binding
hash of the PrincipalHostBinding claims. HostKeyAgreement binding publication and HostLicense
delivery sealing/opening are **Rust-only**. Custom host `KeyVault` and `DidResolver` injection is
also a Rust-only extension subset; bindings use the built-in keystore selection and built-in DID
resolution.

Python installs a handler with `set_request_handler(callback)` and Node with
`setRequestHandler(callback)`; Node callbacks must return synchronously, and an installed handler
does not keep the Node process alive. The Node package entry point is `wrapper.js`; directly
loading the native `index.js` bypasses handler and error normalization and is not supported.
Unknown TOML fields, unknown Python constructor overrides and unknown Node constructor options
are rejected. Node errors carry stable `err.code` values, including for constructor and
static-helper failures, and Python exposes named exception subclasses. When no signing context is
supplied, both bindings default the signing purpose to `"sign"`.

## Examples

`cargo run --example mini_cli` runs the end-to-end example: KeyVault injection, `did:key`
generation, DID signing and verification, VC issuance and encrypted storage, selective
disclosure and VP verification. See [examples/README.md](examples/README.md).

## Release packages

Each release publishes all three languages for the same four targets:
`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `aarch64-apple-darwin` and
`x86_64-pc-windows-msvc`.

- Rust: `mini-cli-<target>`
- Python: platform wheels (`did_sdk-...whl`)
- Node/TypeScript: one npm tarball per target (`did-sdk-<version>-<target>.tgz`)

## Documentation

- [DidSdk Interface Contract](docs/DidSdk-Interface-Contract.md)
- [Selective Disclosure Interoperability](docs/DidSdk-Interface-Contract.md#selective-disclosure)
- [Person Backup and Recovery Contract](docs/DidSdk-Identity-Backup-Host-Migration-Contract.md) — K_unlock-derived Backup Collection, PersonControlState recovery and unified issuance v2
