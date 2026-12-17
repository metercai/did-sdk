# DidSdk Interface Contract and Implementation Specification

| Item | Value |
|---|---|
| Document | DidSdk interface contract and implementation specification |
| Package | `did-sdk` v0.4.0 |
| Status | **Target contract**: unified base DID SDK for SDKs/clients; single non-generic `DidSdk`, target factories, resolver/VC verification and crypto facade implemented; `Client`/`Server`, `did:web`, legacy config/backends and service artifacts removed; v0.4.0 tag pending; **M3 Self Identity supplement normative addition (2026-12-17)** |
| Audience | Client applications, `aimail-sdk`, `chain-sdk`, binding maintainers |
| Normative | This document is the single source of truth for the DidSdk contract. |
| Legacy contract | [DidSdk Interface Contract v0.3.0 legacy](archive/DidSdk-Interface-Contract-v0.3.0-legacy.md) |

## Related Contracts

| Project | Document |
|---|---|
| did-sdk | [KeyVaultCore Interface Contract](KeyVaultCore-Interface-Contract.md) · [Selective Disclosure Interop](selective-disclosure-interop.md) |
| chain-sdk | [ChainSdk Interface Contract](https://github.com/metercai/chain-sdk/blob/main/docs/ChainSdk-Interface-Contract.md) |

---

## 1. Scope

### 1.1 Purpose

`did-sdk` is the **base DID, VC-wallet and selective-disclosure SDK for user-facing SDKs and
clients**. It is one SDK and one runtime type: there is **no `Client`/`Server` mode split** and no
`did-sdk-client` / `did-sdk-server` product artifact.

`chain-sdk` is the **service-side SDK and a strict superset of did-sdk**: it includes the did-sdk
base and adds the service profile (`did:web`, participant/issuer signing, service VC assembly,
chain/anchor/participant access). DID method `did:web` and the former service profile belong to
`chain-sdk`, not to this crate.

### 1.2 Responsibilities and boundaries

`did-sdk` owns:

- DID methods **`did:key` and `did:peer`** (creation, resolution, signing and verification);
- local DID/key management through the host `KeyVault` (multiple local DIDs, explicit signer,
  attaching existing key ids, user confirmation);
- generic `SelfIdentityManager` ID=DID lifecycle and `SelfIdentityBindingProvider` extension
  point for higher layers (no service/chain semantics);
- VC wallet: issuance (self-asserted and selective), encrypted holding, presentation, and
  **VC/VP verification**, including selective-disclosure proofs;
- a **DID resolver extension point** for non-native methods. did-sdk does not implement
  `did:web`; chain-sdk supplies the `did:web`/chain resolver. The base defaults to
  `did:key`/`did:peer`;
- the DID/VC/SD primitives and wire formats in this contract.

`did-sdk` does **not** own:

- `did:web` resolution/serving; it is a chain-sdk service extension;
- service participant DIDs, service issuance/assembly (`assemble_vc_with_proof`), chain-account/
  issuer signing, or the former `did-sdk-server` profile;
- chain access, anchors, participants, governance, events, or `Substrate`/`subxt`;
- mail bytes or `DID-Signature` (they belong to the mail protocol crate);
- a centralized/service DID backend. `chain-sdk` is the service side.

The former `DidSdk<Client>` / `DidSdk<Server>` modes, `Mock`/`Centralized` backend switching,
`did-sdk-client` / `did-sdk-server` artifacts, and `did:web` support are **legacy** and must be
removed from did-sdk in the v0.3.0 target. Service capabilities move to chain-sdk. See §1.5.

### 1.3 Non-goals

- chain access, anchor records, participant records, governance or HA;
- `did:web`, service participant identity or service VC assembly;
- production HSM/secure-enclave implementation (host `KeyVault` is the integration point);
- BBS+ selective disclosure;
- mail/anchor byte definitions.

### 1.4 Layer contract (normative)

```text
user-facing SDK / client app  -> did-sdk (base: DID methods + VC wallet + SD)
chain-sdk (service-side SDK; superset: did-sdk + did:web/participant/service VC/chain)
                              -> includes did-sdk (base)
chain-owner / chain-owner-sdk -> chain-sdk -> did-sdk
did-sdk                       -> keyvault-core (no chain-sdk/chain-owner dependency)
```

Rules:

1. `did-sdk` is the **base user-side SDK**: no chain access, no chain-account keys, no `did:web`,
   no service participant and no server-only APIs.
2. `chain-sdk` includes the did-sdk base and adds the service side (including `did:web`,
   participant/issuer signing, service VC assembly, chain/anchor access). It must re-export the
   did-sdk/types it exposes. There is no second DID base SDK.
3. For chain-derived DIDs and anchor information, the user-side SDK goes through its host gateway
   (which embeds `chain-sdk`), not directly to chain-owner or a chain node.
4. `did-sdk` must never depend on `chain-sdk`, `chain-owner` or `chain-owner-sdk`.
5. Mail bytes and `DID-Signature` are not part of did-sdk; they belong to the mail protocol.
6. `did-sdk` has no `did-sdk-client`/`did-sdk-server` artifact split; the service artifact is
   provided by chain-sdk.

### 1.5 M3 target and current-code gap

AIMail's M3 decision **D3/D4** is:

- D3: did-sdk is a single base SDK for SDK/client; chain-sdk is the service-side superset;
  `did:web` and service features belong to chain-sdk.
- D4=S3: AIMail's user-side DID/signing/keystore code moves to did-sdk, with SDK-first scenarios;
  AIMail keeps mail/anchor bytes and address policy.

Target changes required before the v0.3.0 tag:

1. remove `DidSdk<Client>`/`DidSdk<Server>` mode types and the `did-sdk-client`/`did-sdk-server`
   artifacts; introduce the single `DidSdk`;
2. remove `did:web`, `Centralized` backend and the server profile from did-sdk; move them to
   chain-sdk; chain-sdk now owns `did:web` resolution and service assembly;
3. make **VC holding + verification** a first-class base capability (`verify_vc`/`verify_vp`), not
   a server-only method; VC verification covers the DID methods did-sdk supports;
4. support multiple local DIDs/keys, explicit signer, `attach_did_key` for existing
   `did/keys/<keyid>` material, and formal host `KeyVault` injection;
5. keep `did:key`/`did:peer` VC/SD wire formats and the KeyVault/VC-encryption formats
   compatible; keep `DelegationAuthorization`/`IssueAuthorization` helpers as user-side signatures;
6. release only one base artifact (`did-sdk`); AIMail user crates use it (with the crypto facade)
   instead of depending on `keyvault-core` directly.
7. expose a DID resolver extension point so chain-sdk can supply `did:web`/chain resolution without
   adding a did:web implementation to the base.

The current working tree has moved past the legacy Client/Server split; the target is frozen
through M3.0a and implemented in M3.0c/M3.0d. Work in progress: target `LocalDid`/`list_local_dids`/
`generate_did_key_with_label`/`attach_did_key`/`set_active_did`/`sign_with_did`/`verify_with_did`
are implemented on the current client path and covered by `tests/local_dids.rs`; base
`verify_vc`/`verify_vp` and the `DidResolver` extension are implemented in the shared path
(`tests/base_verification.rs`). The target `DidSdk` name, `DidSdkConfig` and
`build_did_sdk`/`build_did_sdk_with_vault`/`build_did_sdk_with_vault_and_resolver` are now
available (`tests/base_factories.rs`); `DidSdk` is now a single non-generic struct, and
`Client`/`Server`, `did:web`, and the `did-sdk-client`/`did-sdk-server` artifacts have been removed.
Legacy `ClientConfig`/`DidSdkMode`, Mock/Centralized backends, old `build_client_sdk`
constructors and service bindings have been removed; v0.3.0 tag remains pending. A minimal `crypto` facade (Ed25519 sign/verify/public
derivation, did:key encode/decode, BLAKE2b-256) is available and AIMail's protocol/store/engine
crates have moved off direct `keyvault-core` imports. See AIMail's `aimail-m3-did-sdk-s3-requirements.md` for the SDK-first scenario matrix and
evidence.

---

## 2. Runtime model and capabilities

### 2.1 One base SDK

The crate re-exports `keyvault_core` so host `KeyVault` implementers can use the canonical
trait, `KeyId`, and error types without adding a separate dependency.

`DidSdk` is a single non-generic type. It owns:

- a host-provided `KeyVault` (or the built-in `FileKeystore` POC);
- a local DID/key index and VC wallet storage;
- optional user-confirmation handler.

There is no runtime mode, centralized backend, participant DID, service signer, `did:web`
resolution or chain backend.

### 2.2 Capability matrix

| Capability | did-sdk base | chain-sdk service superset |
|---|---|---|
| did:key generate/resolve/sign/verify | yes | inherited from did-sdk |
| did:peer generate/resolve/sign/verify | yes | inherited |
| did:web resolve/verify/issue | **no** | **yes** |
| DID resolver extension (host/chain-sdk supplied) | yes (generic hook) | supplies did:web/chain resolver |
| local key management / host KeyVault | yes | inherited |
| multi-DID / explicit signer | yes | inherited |
| VC wallet: issue/store/list/present | yes | inherited |
| VC/VP verification | yes (did:key/did:peer) | yes + did:web/chain resolution |
| selective disclosure | yes | inherited + service SD/anchor operations |
| service participant / issuer signing | no | yes |
| service VC assembly (`assemble_vc_with_proof`) | no | yes |
| chain/anchor/participant/governance access | no | chain/anchors; governance in chain-owner-sdk |
| chain-account keys / extrinsics | no | chain-sdk Issuer role (chain-owner-sdk for governance) |

`did:web` is deliberately absent from did-sdk's built-in methods. If a service needs to verify a
VC issued by a `did:web` issuer, chain-sdk supplies the resolver and performs that extension; it
must not be implemented as a hidden did-sdk backend.

### 2.3 Verification scope

- `did-sdk` verifies VCs/VP where the issuer/holder DID method is supported by the built-in
  resolver (`did:key`, `did:peer`) or an injected non-native resolver, and all proofs/disclosures
  validate.
- `chain-sdk` extends verification to `did:web`/chain-resolved DIDs via the resolver extension.
  Anchor/identity-registry
  checks remain chain-sdk/chain-owner concerns; did-sdk's `verify_vc`/`verify_vp` does not read
  anchors.

---

## 3. Public Contract

### 3.1 Unified API (target shape)

Names in this section are the v0.3.0 target. M1/M2 are not production; old mode/API names are removed with no compatibility aliases (bindings are rewritten directly).

```rust
pub struct DidSdk { /* vault, local DID index, VC wallet, handler */ }

pub struct LocalDid {
    pub did: String,
    pub key_id: KeyId,
    pub label: Option<String>,   // host metadata; did-sdk does not interpret email/address
}

impl DidSdk {
    // local DID/key lifecycle
    pub fn list_local_dids(&self) -> Vec<LocalDid>;
    pub fn generate_did_key(&self) -> Result<String, DidSdkError>;
    pub fn generate_did_key_with_label(&self, label: Option<&str>)
        -> Result<LocalDid, DidSdkError>;
    pub fn generate_did_peer(&self, numalgo: PeerNumalgo) -> Result<String, DidSdkError>;
    pub fn attach_did_key(&self, did: &str, key_id: KeyId, label: Option<String>)
        -> Result<LocalDid, DidSdkError>;
    pub fn set_active_did(&self, did: &str) -> Result<(), DidSdkError>;
    pub fn create_did(&self) -> Result<DidRecord, DidSdkError>;

    // resolution / signing
    pub fn resolve_did_key(&self, did: &str) -> Result<Ed25519PublicKey, DidSdkError>;
    pub fn resolve_did_peer(&self, did: &str) -> Result<DidDocument, DidSdkError>;
    pub async fn sign_with_did_key(
        &self, message: &[u8], ctx: SigningContext,
    ) -> Result<Signature, DidSdkError>;
    pub async fn sign_with_did(
        &self, did: &str, message: &[u8], ctx: SigningContext,
    ) -> Result<Signature, DidSdkError>;
    pub async fn verify_with_did(
        &self, did: &str, message: &[u8], signature: &[u8],
    ) -> Result<bool, DidSdkError>;

    // VC wallet + verification
    pub fn issue_self_asserted_vc(&self, claims: serde_json::Value)
        -> Result<VerifiableCredential, DidSdkError>;
    pub fn issue_selective_vc(
        &self, claims: serde_json::Value, disclosable: &[String],
    ) -> Result<(VerifiableCredential, Vec<Disclosure>), DidSdkError>;
    pub async fn store_vc(&self, vc: VerifiableCredential) -> Result<(), DidSdkError>;
    pub async fn get_vc(&self, anchor_id: &str)
        -> Result<Option<VerifiableCredential>, DidSdkError>;
    pub async fn list_vcs(&self) -> Result<Vec<VerifiableCredential>, DidSdkError>;
    pub async fn remove_vc(&self, anchor_id: &str) -> Result<(), DidSdkError>;
    pub async fn build_vp(&self, vcs: Vec<VerifiableCredential>, challenge: &str,
        domain: &str) -> Result<VerifiablePresentation, DidSdkError>;
    pub async fn verify_vc(&self, vc: &VerifiableCredential)
        -> Result<VcVerificationResult, DidSdkError>;
    pub async fn verify_vp(&self, vp: &VerifiablePresentation, expected_challenge: &str)
        -> Result<VpVerificationResult, DidSdkError>;

    // selective disclosure + storage
    pub async fn store_vc_with_disclosures(
        &self, vc: VerifiableCredential, disclosures: Vec<Disclosure>,
    ) -> Result<(), DidSdkError>;
    pub async fn get_vc_with_disclosures(&self, anchor_id: &str)
        -> Result<Option<(VerifiableCredential, Vec<Disclosure>)>, DidSdkError>;
    pub async fn list_disclosable_attributes(&self, anchor_id: &str)
        -> Result<Vec<String>, DidSdkError>;
    pub async fn build_vp_selective(
        &self, requests: Vec<SelectiveVpRequest>, challenge: &str, domain: &str,
    ) -> Result<VerifiablePresentation, DidSdkError>;

    // user-side authorization helpers (holder/issuer; not chain access)
    pub async fn sign_issue_authorization(
        &self, subject_did: &str, vc_type: &str, vc_hash: &str, timestamp: u64,
    ) -> Result<IssueAuthorizationSignature, DidSdkError>;
    pub async fn sign_delegation_authorization(
        &self, vc_hash: &str, delegate_did: &str, delegate_operator: &str, timestamp: u64,
    ) -> Result<DelegationAuthorization, DidSdkError>;

    pub fn set_request_handler(&self, handler: Arc<dyn RequestHandler>);
}
```

Notes:

- `sign_with_did` is the target explicit-signer API; `sign_with_did_key` is an active-DID
  convenience API in the target, not a legacy compatibility alias.
- `IssueAuthorization`/`DelegationAuthorization` are **signing helpers** for user/holder flows;
  they do not submit anchors or access chains.
- `assemble_vc_with_proof`, `resolve_did_web`, `participant_did`, `sign_with_participant_key`,
  `DidSdk<Server>` and `ServerConfig` are **not** did-sdk APIs; they belong to chain-sdk.
- A host/chain-sdk may supply a non-native DID resolver through the target extension point
  (`DidResolver`, shape finalized and implemented in the shared path); the base ships only did:key/did:peer resolution and has
  no built-in did:web.

### 3.2 Data types

| Type | Normative fields |
|---|---|
| `LocalDid` | `did`, `key_id`, `label: Option<String>` |
| `DidResolver` | host-supplied async resolver for non-native DID methods; base ships did:key/did:peer only |
| `SigningContext` | `purpose`, `payload_summary`, `requestor: Option<String>` |
| `Signature` | newtype over `Vec<u8>` |
| `Ed25519PublicKey` | newtype over `[u8; 32]` |
| `IssueAuthorizationSignature` | newtype over `Vec<u8>` |
| `DelegationAuthorization` | `version` (fixed `1`), `vc_hash`, `delegate_did`, `delegate_operator`, `timestamp: u64`, `signer_did`, `signature: Vec<u8>` |
| `DidRecord` | `did`, `method: DidMethod`, `doc_hash` (local did:key/did:peer record) |
| `DidMethod` | `Key`, `Peer` (no `Web`) |
| `PeerNumalgo` | `Zero`, `One`, `Two` |
| `VcVerificationResult` | `verified`, `issuer_resolved`, `reason` |
| `Proof` | `type_`, `created`, `verification_method`, `jws` (base58btc POC) |
| `VerifiableCredential` | W3C fields, `credentialSubject: serde_json::Value`, `proof`, `anchor_id` |
| `VerifiablePresentation` | W3C fields, `holder`, `verifiableCredential`, `challenge`, `domain`, `disclosures`, `proof` |
| `Disclosure` | `salt` (base64url), `name`, `value: serde_json::Value` |
| `SelectiveVpRequest` | `credential: VerifiableCredential`, `disclose: Vec<String>` |
| `VpVerificationResult` | `verified`, `holder_resolved`, `credentials`, `disclosure_count`, `reason` |

### 3.3 Errors

| Group | Variants |
|---|---|
| Key / signing | `KeyGenerationFailed`, `SigningFailed`, `KeyNotFound`, `UserRejected`, `Timeout` |
| VC / DID | `VcNotFound`, `UnsupportedDidMethod`, `DidResolutionFailed`, `VcVerificationFailed` |
| Selective disclosure | `DisclosureHashMismatch`, `DisclosureDuplicate`, `DisclosureMissing`, `SdAlgUnsupported` |
| Input / availability | `InvalidArgument`, `Unsupported`, `ConfigError` |

`UserRejected` is a first-class variant and maps 1:1 to Python `UserRejectedError` and Node
`code === "UserRejected"`.

### 3.4 User request handler

```rust
#[async_trait]
pub trait RequestHandler: Send + Sync {
    async fn on_challenge(&self, challenge: &str, requestor: &str)
        -> Result<SignatureResponse, DidSdkError>;
    async fn on_vp_request(&self, credential_types: &[String], challenge: &str)
        -> Result<VpResponse, DidSdkError>;
    async fn on_authorization_request(&self, fields: &[String], purpose: &str, requestor: &str)
        -> Result<AuthorizationResponse, DidSdkError>;
}
```

`RequestHandler` replaces the legacy `ServerRequestHandler`. Responses contain `approved: bool`
and `reason: Option<String>`; rejection maps to `DidSdkError::UserRejected`.

### 3.5 Signing objects

`did-sdk` produces two authorization declarations. They are not interchangeable.

| Signing object | Produced by | Purpose |
|---|---|---|
| `IssuedVc-v1` → `IssueAuthorizationSignature` | issuer (`DidSdk`) | authorise issuance of a VC |
| `DelegationAuthorization-v1` → `DelegationAuthorization` | holder (`DidSdk`) | authorise a service/chain owner to submit an anchor on the user's behalf |

Byte layouts (UTF-8, `\n` between lines, no trailing newline, built only by
`keyvault_core::signing_input::*`):

```text
IssuedVc-v1
{issuer_did}
{subject_did}
{vc_type}
{vc_hash}
```

`sign_issue_authorization(subject_did, vc_type, vc_hash, timestamp)` uses the active local
`did:key`; the `timestamp` argument is **not** part of `IssuedVc-v1`. Adding time binding requires
`IssuedVc-v2`.

```text
DelegationAuthorization-v1
{vc_hash}
{delegate_did}
{delegate_operator}
{timestamp}
```

`sign_delegation_authorization(vc_hash, delegate_did, delegate_operator, timestamp)`:

- requires a local `did:key`; with `did:peer` returns `Unsupported`;
- validates non-empty fields, `did:`-prefixed `delegate_did`, and `timestamp > 0`;
- goes through `RequestHandler::on_authorization_request`; rejection returns `UserRejected`;
- `DelegationAuthorization` is self-contained (`signer_did` + `signature`); chain-owner verifies
  independently.

JSON envelope (`DelegationAuthorization::to_bytes`, compact `serde_json::to_vec`):

```json
{"version":1,"vc_hash":"blake2b:<hex>","delegate_did":"did:web:...","delegate_operator":"5...","timestamp":1700000000,"signer_did":"did:key:z...","signature":[0,1,...]}
```

The signature covers only the `DelegationAuthorization-v1` bytes, never the JSON envelope.

### 3.6 VC hash functions

Exported at the crate root:

| Function | Drops `proof` | Drops `anchor_id` | Returns |
|---|---|---|---|
| `vc_hash_without_proof` | yes | no | lowercase hex (64 chars, no prefix) |
| `vc_hash` | no | no | lowercase hex (64 chars, no prefix) |
| `anchor_payload_hash` | yes | yes | `blake2b:<lowercase hex>` |

All three hash compact `serde_json::to_vec` with BLAKE2b-256; field order is fixed by the
`VerifiableCredential` struct. `anchor_payload_hash` is byte-identical to chain-sdk's
payload hash; `vc_hash_without_proof`/`vc_hash` match chain-sdk's per-VC hashes.

---

## 4. DID Methods

| Method | Generation / resolution | Offline proof verification | Rotation |
|---|---|---|---|
| `did:key` | local generate; decode Ed25519 key from string | yes | replace DID |
| `did:peer:0/2` | local generate; key embedded | yes | static |
| `did:peer:1` | local generate; document hash + local document | yes, with local document | static |
| `did:web` | **not supported by did-sdk; chain-sdk service extension** | chain-sdk | chain-sdk |

### 4.1 Resolution rules

- did-sdk resolves its local `did:key`/`did:peer` without network access.
- `did:web`, chain-resolved DIDs and their documents are chain-sdk capabilities; did-sdk must not
  silently fetch them.

---

## 5. Key Management

- Private keys remain in the host `KeyVault`; did-sdk never exports seed/private bytes.
- The default `FileKeystore` (Argon2id + ChaCha20-Poly1305, namespace subdirectories) is a POC;
  user-facing hosts should inject their own `KeyVault`.
- AIMail's per-address `did/keys/<keyid>` layout is a host `KeyVault` implementation; did-sdk
  owns the DID/key operations and the injection interface, not the address directory policy.
- A local DID may carry a generic `label`/handle; did-sdk does not interpret email/address.
- Signing is user-confirmed by default; rejection maps to `UserRejected`. The target model is
  `LocalDid` + explicit `sign_with_did`. There is no M1/M2 compatibility alias.

---

## 6. VC Wallet, Verification and Selective Disclosure

### 6.1 VC wallet capabilities

| Capability | did-sdk base |
|---|---|
| `store_vc` / `get_vc` / `list_vcs` / `remove_vc` | yes |
| `build_vp` | yes |
| `assemble_vc_with_proof` | **no** (chain-sdk service) |
| `verify_vc` | yes (methods supported by did-sdk) |
| `store_vc_with_disclosures` / `get_vc_with_disclosures` | yes |
| `list_disclosable_attributes` | yes |
| `build_vp_selective` | yes |
| `verify_vp` | yes (methods supported by did-sdk; anchor checks in chain-sdk) |

### 6.2 Encrypted storage

Each VC file:

```text
DVCS | version | nonce(12) | ciphertext | tag(16)
```

- ChaCha20-Poly1305, AAD `DVCS`;
- key derived from the KeyVault password by default;
- without a KeyVault, `DID_SDK_VC_STORAGE_PASSWORD` or auto-generated `.vc_password` (0600);
- the encrypted envelope contains `{ vc, disclosures }`;
- legacy plaintext VC files are migrated on read.

### 6.3 Selective Disclosure for VCs

#### 6.3.1 VC shape

```json
{
  "credentialSubject": {
    "id": "did:key:zHolder",
    "idCardNumber": "110101...",
    "_sd": ["<hash>", "..."],
    "_sd_alg": "sha-256"
  }
}
```

Mandatory claims stay in plaintext. Disclosable claims are removed from the subject and represented
only by salted hashes in `_sd`.

#### 6.3.2 Hash and disclosure

```text
Disclosure = [salt, name, value]
H = SHA-256( base64url(salt) || base64url(name) || base64url(value) )
```

- 16-byte CSPRNG salt per VC **and** per attribute;
- base64url without padding;
- `_sd` stores base64url(H), `_sd_alg = "sha-256"`;
- disclosures are not part of the VC body; they are stored in the same encrypted envelope.

#### 6.3.3 Issuance

```rust
let (vc, disclosures) =
    sdk.issue_selective_vc(claims, &["name".into(), "gender".into()])?;
sdk.store_vc_with_disclosures(vc, disclosures).await?;
```

#### 6.3.4 Presentation

```rust
let vp = sdk.build_vp_selective(
    vec![SelectiveVpRequest {
        credential: vc,
        disclose: vec!["name".into()], // empty = disclose nothing
    }],
    "challenge",
    "example.com",
).await?;
```

- only selected disclosures are sent; `disclosures` is present (possibly `[]`);
- holder signature uses `vp_sd_v1`:

```text
VP-SD-v1
{holder}
{challenge}
{domain}
{disclosures_hash}
{vc_hash_1}
...
```

`disclosures_hash` is SHA-256 (hex) of the canonical disclosure array; `vc_hash` is SHA-256 (hex)
of the full VC JSON. See `selective-disclosure-interop.md` for the byte-level contract.

#### 6.3.5 Verification

`verify_vp` order:

1. challenge matches;
2. holder proof over `vp_sd_v1`;
3. each VC issuer proof and expiration;
4. each disclosure hash matches an `_sd` entry;
5. reject duplicate names;
6. reject unsupported `_sd_alg`;
7. anchor/revocation/chain resolution is performed separately by chain-sdk.

`verify_vc` verifies issuer proof/expiration/disclosures for DID methods supported by did-sdk.
`did:web` VC verification and chain anchor checks belong to chain-sdk.

### 6.4 Privacy boundaries

- Prevented: hidden claims, forged disclosures, cross-VC linkability, dictionary attacks.
- Not prevented: linkability across presentations of the same VC, colluding verifiers, verifier
  retention of disclosed data.
- BBS+ is not included; it is a future upgrade path for unlinkability and predicates.

### 6.5 Delegated anchoring (user-side helper)

User A issues a VC with `did-sdk` and authorises a chain owner to submit the anchor on the user's
behalf. did-sdk does **not** submit anchors or query chains; it produces the self-contained
authorization that the chain owner carries to `submit_delegated_anchor`.

```rust
let now = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)?
    .as_secs();
let (vc, disclosures) = sdk.issue_selective_vc(claims, &["name".into()])?;
sdk.store_vc_with_disclosures(vc.clone(), disclosures).await?;
let vc_hash = did_sdk::anchor_payload_hash(&vc)?;
let authorization = sdk
    .sign_delegation_authorization(
        &vc_hash,
        "did:web:identity.example.com:chain-owner",
        "5GrwvaEF5zXb26Fz9rcQpDWSZ",
        now,
    )
    .await?;
```

Chain-owner verification (outside did-sdk) recomputes `anchor_payload_hash` and verifies
`signature` with `signer_did`; it never trusts unsigned fields.

---

## 7. Configuration and Construction

### 7.1 Unified config

Target config has no mode, centralized endpoint, participant DID or did:web fields:

```toml
[did_sdk]
vc_storage_path = "./vc_store"

[did_sdk.key_vault]
scheme = "file-keystore"
path = "./identity-keys"
password_env = "DID_SDK_KEYVAULT_PASSWORD"
password_file = "./keyvault.password"
```

Host-supplied Vault implementations are injected through the constructor; the config file only
configures the built-in POC.

### 7.2 Factories

```rust
pub fn build_did_sdk(cfg: &DidSdkConfig) -> Result<Arc<DidSdk>, DidSdkError>;
pub fn build_did_sdk_with_vault(
    cfg: &DidSdkConfig, vault: Arc<dyn KeyVault>,
) -> Result<Arc<DidSdk>, DidSdkError>;
pub fn build_did_sdk_with_vault_and_resolver(
    cfg: &DidSdkConfig, vault: Arc<dyn KeyVault>, resolver: Arc<dyn DidResolver>,
) -> Result<Arc<DidSdk>, DidSdkError>;
```

`DidResolver` is the non-native DID resolver extension point. Its shape is:

```rust
#[async_trait]
pub trait DidResolver: Send + Sync {
    async fn resolve_did(&self, did: &str) -> Result<Option<DidDocument>, DidSdkError>;
}
```

The base does not implement `did:web`; chain-sdk supplies the `did:web`/chain resolver. The
current legacy `Server` path still injects a private transitional HTTP resolver until M3.0c/M3.0d
removes that path. `build_did_sdk`/`build_did_sdk_with_vault` use only built-in did:key/did:peer;
`build_did_sdk_with_vault_and_resolver` takes the host vault and resolver together.

Final factory names: `build_did_sdk`, `build_did_sdk_with_vault`,
`build_did_sdk_with_vault_and_resolver`. They are constructor names only; wire/storage/key formats
are unaffected. Legacy `build_client_sdk`/`build_server_sdk`/`ServerConfig` names are removed with
no compatibility aliases (M1/M2 were not production; bindings are rewritten directly).

### 7.3 Distribution artifacts

- Base SDK: `did-sdk` (Rust), plus base client bindings.
- Service SDK: `chain-sdk` (Rust) provides did:web, participant/service signing, service VC
  assembly and chain access.
- `did-sdk-client` and `did-sdk-server` artifacts are removed with no migration aliases; M1/M2
  were not production. Python/Node bindings are rewritten directly: base bindings in did-sdk,
  service bindings in chain-sdk. The service artifact is owned by chain-sdk.

---

## 8. Security Constraints

| Constraint | Requirement |
|---|---|
| Key isolation | private keys never leave `KeyVault`; no export API |
| User confirmation | user may reject; `UserRejected` |
| Service separation | did-sdk has no participant/server signing and no did:web |
| Chain separation | no chain-account keys, extrinsics, anchors or chain queries |
| VC encryption | `DVCS` ciphertext for VC + disclosures |
| SD signatures | `vp_sd_v1` covers VC hashes and disclosure hash |
| Delegation signatures | `DelegationAuthorization-v1` covers `vc_hash`, `delegate_did`, `delegate_operator`, `timestamp` |
| Multi-DID | signer is selected explicitly; wrong DID/key is rejected |

---

## 9. Acceptance (target)

| ID | Criterion |
|---|---|
| D1 | One `DidSdk` type; no Client/Server modes, no did-sdk-client/server artifacts |
| D2 | Built-in DID methods did:key/did:peer; no did:web implementation in did-sdk (resolver extension may accept chain-sdk-supplied docs) |
| D3 | VC wallet supports issue/store/list/present/verify and SD |
| D4 | `verify_vc`/`verify_vp` available in base for supported methods |
| D5 | did-sdk has no chain access, no subxt, no anchor/participant/governance |
| D6 | Multi-DID, explicit signer, attach existing key id, host KeyVault |
| D7 | User confirmation and `UserRejected` |
| D8 | Chain-sdk is the service superset; it owns did:web and service VC assembly |
| D9 | `cargo tree -p did-sdk` has no chain-sdk/chain-owner/subxt dependency |
| D10 | Existing VC/SD wire formats and VC encryption remain compatible |
| D11 | `DelegationAuthorization`/`IssuedVc-v1` helpers remain user-side and verify against specification |
| D12 | Selective-disclosure wire tests pass (see §6.3 and SD interop) |

### 9.1 Release evidence

- v0.2.1 and earlier evidence remains historical; see the legacy contract archive.
- v0.3.0 target evidence must include the unified-surface ABI tests, VC verification, multi-DID,
  existing-key attach, host KeyVault injection, and the chain-sdk service-superset handoff.
- Current working tree has the fully single `DidSdk`; legacy config/backends are removed
  implementation. The v0.3.0 tag is pending.

---

## 10. Compatibility and Change Control

- v0.2.1 is additive over v0.2.0 (DelegationAuthorization, anchor hash helpers).
- v0.3.0 target is a **breaking restructuring** of the legacy Client/Server split: single base
  SDK; `did:web` and service features move to chain-sdk; VC verification becomes base.
- IDs/types that move to chain-sdk must be defined there and re-exported from did-sdk's base only
  where they are generic; no second copy of the base API.
- Wire formats for existing VC/SD/DelegationAuthorization objects remain unchanged.
- Breaking changes require version decision and updates to this document,
  `KeyVaultCore-Interface-Contract.md`, `selective-disclosure-interop.md` and the chain-sdk
  contract.
- The code is authoritative once implemented; this contract and target tests must be updated in
  the same change.

## 11. M3 Self Identity supplement (normative)

This supplement is part of the M3 target for did-sdk v0.4.0. It adds a generic local self-identity
lifecycle used by AIMail client and, through its extension point, by chain-sdk service identity.
It does not add service/chain semantics to did-sdk.

### 11.1 Scope and non-goals

- `SelfIdentityManager` manages **local process self identities in ID=DID mode** only:
  `self_id == active_did`; key/DID generation, loading, activation, rotation, revocation,
  history, and backup/restore.
- It uses `KeyVault`/keyvault-core for all key material. It must not own a second seed store or
  expose seed bytes.
- It does not implement ServiceID, roles, authority, delegation, chain access, anchor, G8, or
  AIMail membership. Those belong to chain-sdk/chain-owner/AIMail layers.
- Stable-ID + DIDs is an extension using `SelfIdentityBindingProvider`; it is not an ID=DID
  lifecycle mode of this core.
- AIMail's `AimailClientId` remains the client DID; this supplement does not change client wire
  identity or the `clients/<did>/did/keys` path. That path is supplied by a KeyVault backend.

### 11.2 Types

```rust
pub struct SelfIdentity {
    pub self_id: String,       // in ID=DID mode: equals active_did
    pub active_did: String,
    pub key_id: KeyId,
    pub label: Option<String>,
    pub state: SelfIdentityState,
    pub created_at: u64,
    pub updated_at: u64,
}

pub enum SelfIdentityState { Active, Revoked }

pub struct SelfIdentityBindingView {
    pub self_id: String,
    pub did: String,
    pub role: String,          // opaque; interpreted by the provider/higher layer
    pub valid_until: Option<u64>,
    pub epoch: u64,
}

pub struct SelfIdentityBindingVerification {
    pub valid: bool,
    pub reason: Option<String>,
}
```

`SelfIdentityBindingView` is a read-only view supplied by an extension provider; it is not a second
signed credential format. The signed service credential is defined by chain-sdk
(`SelfIdentityBinding-v1`).

### 11.3 `SelfIdentityManager`

```rust
pub struct SelfIdentityManager { /* KeyVault + local index + optional provider */ }

impl SelfIdentityManager {
    pub fn new(
        vault: Arc<dyn KeyVault>,
        namespace: KeyNamespace,
        provider: Option<Arc<dyn SelfIdentityBindingProvider>>,
    ) -> Self;

    pub async fn generate(&self, label: Option<&str>)
        -> Result<SelfIdentity, DidSdkError>;
    pub fn list(&self) -> Vec<SelfIdentity>;
    pub fn load(&self, self_id: &str) -> Result<Option<SelfIdentity>, DidSdkError>;
    pub fn active_did(&self, self_id: &str) -> Result<Option<String>, DidSdkError>;
    pub async fn rotate(&self, self_id: &str) -> Result<SelfIdentity, DidSdkError>;
    pub async fn activate(&self, self_id: &str, did: &str)
        -> Result<SelfIdentity, DidSdkError>;
    pub async fn revoke(&self, self_id: &str, did: &str) -> Result<(), DidSdkError>;
    pub fn history(&self, self_id: &str) -> Result<Vec<SelfIdentity>, DidSdkError>;
    pub async fn backup(&self) -> Result<Vec<u8>, DidSdkError>;
    pub async fn restore(&self, backup: &[u8]) -> Result<(), DidSdkError>;
}
```

Rules:

- `generate` creates a key in the manager's `KeyNamespace`, derives its did:key, and records the
  local identity; the generated `self_id` equals its DID.
- `rotate` creates a new DID while retaining the old DID in local history; only one DID is
  `Active` for the identity. IDs cannot be silently regenerated on key loss.
- `activate` selects an existing DID for the identity; `revoke` removes it from active use while
  retaining history.
- The manager delegates key operations to `KeyVault`; it may use the existing did-sdk local DID
  index, but must not create a separate seed store.
- `backup`/`restore` preserve key metadata and identity history through the injected KeyVault;
  restored identities must be validated against their recorded DID/key binding.
- `SelfIdentityManager` is not a network client and does not verify authority credentials by
  itself.

### 11.4 Binding extension

```rust
#[async_trait]
pub trait SelfIdentityBindingProvider: Send + Sync {
    async fn bindings(&self, self_id: &str)
        -> Result<Vec<SelfIdentityBindingView>, DidSdkError>;

    async fn verify_binding(
        &self,
        self_id: &str,
        did: &str,
        credential: &[u8],
    ) -> Result<SelfIdentityBindingVerification, DidSdkError>;
}
```

- The provider is supplied by the higher layer (chain-sdk); did-sdk supplies no default stable-ID
  authority or registry implementation.
- The provider must call/use `SelfIdentityManager` for key/DID lifecycle operations; it must not
  implement a second key store.
- `verify_binding` takes an opaque credential (the chain-sdk service credential); did-sdk does
  not parse role/service semantics and must not accept a self-asserted binding as verified.
- If no provider is supplied, bindings/verification are unavailable; ID=DID lifecycle remains
  fully functional.

### 11.5 Errors

The following `DidSdkError` variants are added for this supplement:

| Variant | Meaning |
|---|---|
| `SelfIdentityNotFound` | requested local self identity does not exist |
| `SelfIdentityRevoked` | requested identity/DID has been revoked |
| `SelfIdentityBindingUnavailable` | no binding provider/authority is available |
| `SelfIdentityBindingInvalid` | provider/authority returned an invalid binding |

Existing `DidSdkError` variants retain their meanings.

### 11.6 Storage and compatibility

- did-sdk uses `keyvault-core` namespaces; `ClientDid` remains the AIMail client namespace and
  may be backed by a KeyVault backend preserving `clients/<did>/did/keys`.
- The new `ServiceDid`/`IssuerDid`/`Attestation` namespaces are used by chain-sdk/chain-owner,
  not by did-sdk core; did-sdk treats the namespace parameter as an interface value.
- AIMail client migration to this lifecycle (D9) must preserve `AimailClientId = did`, client
  wire/headers/proofs and Host API semantics.
- No chain-sdk, chain-owner, AIMail, service registry or anchor types may appear in did-sdk's
  core API or dependencies.

### 11.7 Acceptance

- ID=DID `SelfIdentityManager` generate/load/rotate/revoke/history/backup/restore tests;
- KeyVault-only key use; no seed exposure and no second key store;
- provider extension tests with missing/invalid/valid credentials and no provider;
- no chain-sdk/AIMail/service dependency in did-sdk;
- AIMail client KeyVault backend path-preservation test;
- wrong namespace/key purpose rejection.
