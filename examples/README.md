> **[简体中文](README_zh.md)**

# examples

## `mini_cli`: Self Identity end-to-end example

`mini_cli.rs` shows how a process can bootstrap its identity through Self Identity and use the
base did-sdk capabilities on the same `KeyVault`. This is a Rust example; Self Identity APIs are
not exposed by the Python or Node bindings.

```bash
cargo run --example mini_cli
```

The example covers:

1. **KeyVault**: creates a `MemoryKeystore` and injects it into both `SelfIdentityManager` and
   `DidSdk`. The demo uses an in-memory keystore; a production host should inject its own
   `KeyVault`.
2. **Self Identity**: `generate` creates an identity, `rotate` rotates its DID and `history`
   reads the rotation record. Metadata is persisted with `FileSelfIdentityStateStore`; the
   generated DID comes from an Ed25519 key in the same KeyVault, and state writes use the store's
   revision-checked compare-and-swap.
3. **DIDs**: attaches the Self Identity active DID to `DidSdk` with `attach_did_key`, then signs
   and verifies with `sign_with_did` / `verify_with_did`. The example uses `did:key`; `did:peer`
   is a POC simplified encoding, and a retained `did:peer:1` document must be the canonical
   single-key document and can be restored with `register_did_document`.
4. **VC wallet**: issues a VC with disclosable attributes via `issue_selective_vc`, verifies its
   signature with `verify_vc`, and stores the VC and disclosures in the encrypted wallet with
   `store_vc_with_disclosures`.
5. **Selective disclosure**: `build_vp_selective` discloses only `name`; `verify_vp` checks the
   holder signature, challenge, VCs and disclosure hashes, with `disclosure_count` reporting the
   number of disclosed attributes.
6. **Confirmation policy**: the example explicitly installs `AutoConfirmHandler`; production
   hosts should install their own `RequestHandler`. Rust callbacks receive
   `SignatureRequest`/`VpRequest`/`AuthorizationRequest`/`VcIssueRequest` with the actual signed
   or approved data, including the message digest/length, full VP credentials and disclosures,
   authorization values, and original claims plus derived disclosures. Python/Node binding
   callbacks receive event objects with the corresponding snake_case or camelCase fields.

The example uses a temporary directory for the VC wallet and identity state file and removes it
on exit. It prints the Self Identity `self_id` / `active_did`, DID rotation history count,
KeyVault key count, signature and signature verification results, VC verification result, stored
`vc_hash`, disclosable attributes, and VP verification results.

Related documentation:

- [did-sdk README](../README.md)
- [DidSdk Interface Contract](../docs/DidSdk-Interface-Contract.md)
- [Selective Disclosure Interoperability](../docs/DidSdk-Interface-Contract.md#19-selective-disclosure-interoperability)
- [did-sdk.toml.example](../did-sdk.toml.example)
