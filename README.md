> **[简体中文](README_zh.md)**

# did-sdk

`did-sdk` is the base DID, VC-wallet and selective-disclosure SDK for user-facing SDKs and
clients: **DID methods + VC wallet + selective disclosure**.

One `DidSdk` type covers local DIDs and keys, VC issuance and holding, selective disclosure,
VC/VP verification, and Self Identity process bootstrap. Service-side capabilities (such as
`did:web`, participant/issuer signing, service-side VC assembly and chain access) are provided
by higher-level SDKs and are outside this repository.

## Capabilities

- **DIDs**: generate, resolve, sign and verify `did:key` / `did:peer`; non-native DIDs through
  the `DidResolver` extension.
- **Keys and local DIDs**: `keyvault-core` is an internal module exposed at
  `did_sdk::keyvault_core`; hosts inject a `KeyVault` (`FileKeystore` is POC only); one SDK with
  multiple DIDs, explicit signer and attaching existing keys.
- **VC wallet**: issue self-asserted/selective VCs, encrypted storage, lookup, removal and VP
  construction.
- **Selective disclosure**: salted-hash attributes, selective presentation and verification.
- **Verification**: VC/VP signatures, expiry, challenge and disclosure checks.
- **User confirmation**: signature, VP, authorization and VC issuance requests go through an
  installed `RequestHandler`; without one, operations fail closed.
- **Self Identity**: process identity bootstrap with generate / load / rotate / activate / revoke /
  history / backup / restore and persistent state.

## API overview

```rust
let sdk = build_did_sdk(&cfg)?; // or build_did_sdk_with_vault(&cfg, host_vault)
sdk.set_request_handler(Arc::new(AutoConfirmHandler)); // explicit policy for this example

// multiple DIDs / explicit signer / attach an existing key
let did = sdk.generate_did_key_with_label(Some("mail-signing")).await?;
let other = sdk.attach_did_key("did:key:z...", key_id, Some("api-access")).await?;
let sig = sdk.sign_with_did(&other.did, message, ctx).await?;

// VC wallet, selective disclosure and verification
let (vc, disclosures) = sdk.issue_selective_vc(claims, &["name".into()]).await?;
sdk.store_vc_with_disclosures(vc, disclosures).await?;
let vp = sdk.build_vp_selective(requests, challenge, domain).await?;
let report = sdk.verify_vp(&vp, challenge).await?;

// process identity bootstrap
let manager = SelfIdentityManager::open(
    vault,
    namespace,
    None,
    Arc::new(MemorySelfIdentityStateStore::new()),
).await?;
let identity = manager.generate(Some("mail-service")).await?;
```

`AutoConfirmHandler` is an explicit development/test policy. Production hosts should install a
policy handler that implements `RequestHandler`, including `on_vc_issue`.

## Examples

`cargo run --example mini_cli` runs the end-to-end Self Identity example: KeyVault injection,
DID generation and rotation, DID signing and verification, VC issuance and encrypted storage,
selective disclosure and VP verification. See [examples/README.md](examples/README.md).

## Release packages

Each release publishes all three languages for the same four targets:
`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `aarch64-apple-darwin` and
`x86_64-pc-windows-msvc`.

- Rust: `mini-cli-<target>`
- Python: platform wheels (`did_sdk-...whl`)
- Node/TypeScript: one npm tarball per target (`did-sdk-<version>-<target>.tgz`)

## Documentation

- [DidSdk Interface Contract](docs/DidSdk-Interface-Contract.md)
- [Selective Disclosure Interop](docs/selective-disclosure-interop.md)
