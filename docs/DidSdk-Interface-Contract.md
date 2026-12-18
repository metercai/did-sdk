# DidSdk Interface Contract and Implementation Specification

> `did-sdk` is the base DID, VC-wallet and selective-disclosure SDK for user-facing SDKs and clients.

| Item | Value |
|---|---|
| Document | `did-sdk` interface contract and implementation specification |
| Package | `did-sdk` |
| Status | Normative |
| Audience | user-facing SDKs, client applications, binding maintainers |
| Normative | This document is the single source of truth for the DidSdk contract. |
| Companion contracts | [Selective Disclosure Interoperability Contract](selective-disclosure-interop.md) |

---

## 1. Position

### 1.1 One spine

`did-sdk` serves the user side of the identity stack: the application or SDK that owns a local
identity, holds credentials and proves claims to a relying party. One SDK and one runtime type,
`DidSdk`, cover one continuous path:

```text
host KeyVault
  └── key
        └── local DID (did:key / did:peer)
              ├── sign / verify bytes
              ├── issue self-asserted or selective VC
              │     └── encrypted wallet (VC + Disclosures)
              │           └── build VP (challenge, domain) ──► verify VC / VP
              └── Self Identity (first application): process identity bootstrap
```

Every responsibility in this contract is a step on that spine: **key → DID → signature →
credential → presentation → verification**, with Self Identity applying the same spine to a
service process's own startup identity. There is no second identity stack, no alternate key store
and no hidden backend behind these steps.

### 1.2 Responsibilities and boundaries

`did-sdk` owns:

- **Local keys and DIDs**: `did:key` and `did:peer` generation, local resolution, signing and
  verification; multiple local DIDs; attaching an existing key; explicit signer selection.
- **VC wallet**: issuing self-asserted and selective credentials, encrypted holding, retrieval,
  listing, removal, and presentation construction.
- **Selective disclosure**: salted attribute hashes, disclosure binding, minimal presentation and
  disclosure verification.
- **Verification**: VC and VP verification for the DID methods the SDK can resolve, including
  proof, expiration, challenge and disclosure checks.
- **Authorization signatures**: user-side issuance authorization and delegated-anchoring
  declarations computed over the canonical signing inputs.
- **Process identity bootstrap**: the Self Identity lifecycle as the first application of the
  base contract.

`did-sdk` does not own:

- **Key storage internals**: private keys live in the host `KeyVault`; the bundled `FileKeystore`
  is a proof-of-concept implementation, not a production HSM.
- **Chain or network access**: no chain queries, anchor records, participants, governance,
  extrinsics or chain-account keys.
- **Service authority**: no service registry, role model, delegation authority or service
  credential semantics. Such semantics belong to the provider or higher layer that supplies them.
- **Built-in non-native DID methods**: remote methods are available only through the injected
  `DidResolver` extension point.
- **Protocol payloads**: mail bytes and protocol-specific signature headers are not part of this
  SDK.
- **Privacy upgrades outside the specified scheme**: BBS+ selective disclosure is not included.

### 1.3 Contract promises

| Promise | Commitment |
|---|---|
| **One surface** | One non-generic `DidSdk` type and one runtime model. There is no mode split or mode-specific feature set. All base capabilities are available on the same instance. |
| **Key custody** | Private keys remain in the host `KeyVault`; there is no seed or private-key export API. Signing passes through the KeyVault namespace and algorithm gates. |
| **Local DID authority** | `did:key` and `did:peer` are generated, resolved, signed with and verified without network access. |
| **Explicit signer** | A process may hold multiple local DIDs. Signing can select a DID explicitly; a mismatched DID/key pair is rejected. |
| **User consent** | Signing, VP presentation and authorization requests pass through the installed `RequestHandler`. Rejection is always `DidSdkError::UserRejected`. |
| **Complete wallet** | A VC can be issued, held encrypted, listed, presented and verified by the base SDK; selective credentials carry their disclosures in the same encrypted envelope. |
| **Minimum disclosure** | Only the disclosures requested for a presentation are revealed. Salted hashes bind every revealed claim to the credential. |
| **Verification semantics** | Verification returns a structured result over deterministic checks. The base performs no network fetch, chain query or anchor lookup. |
| **Stable formats** | Wire, proof and storage formats are normative. Signing inputs and selective-disclosure primitives have one implementation shared with the companion contracts. |
| **Process bootstrap** | Self Identity is the first application of the base contract. A service process can create or load its local identity from the host `KeyVault`, then use it through the same DID/signing spine. |

---

## 2. Runtime model and public API

### 2.1 One runtime instance

`DidSdk` is a single non-generic struct. It owns:

- a host-provided `KeyVault`, or the built-in `FileKeystore` proof of concept;
- a local DID/key handle index;
- encrypted VC wallet storage;
- an optional user-confirmation handler;
- an optional non-native `DidResolver`.

The crate exposes the internal `keyvault_core` module at the crate root so hosts can use the
canonical `KeyVault` trait, `KeyId` and error types without adding a separate dependency.

The active DID is a convenience for the `*_key` and issuance methods. The explicit-signer methods
take the DID as an argument and do not depend on which DID happens to be active.

### 2.2 Public API

```rust
pub struct DidSdk { /* vault, local DID index, VC wallet, handler, resolver */ }

impl DidSdk {
    // DID record lookup
    pub fn resolve_did(&self, did: &str) -> Result<Option<DidRecord>, DidSdkError>;

    // local DID / key lifecycle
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

    // VC wallet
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
    pub async fn store_vc_with_disclosures(
        &self, vc: VerifiableCredential, disclosures: Vec<Disclosure>,
    ) -> Result<(), DidSdkError>;
    pub async fn get_vc_with_disclosures(&self, anchor_id: &str)
        -> Result<Option<(VerifiableCredential, Vec<Disclosure>)>, DidSdkError>;
    pub async fn list_disclosable_attributes(&self, anchor_id: &str)
        -> Result<Vec<String>, DidSdkError>;
    pub async fn build_vp(
        &self, vcs: Vec<VerifiableCredential>, challenge: &str, domain: &str,
    ) -> Result<VerifiablePresentation, DidSdkError>;
    pub async fn build_vp_selective(
        &self, requests: Vec<SelectiveVpRequest>, challenge: &str, domain: &str,
    ) -> Result<VerifiablePresentation, DidSdkError>;

    // verification
    pub async fn verify_vc(&self, vc: &VerifiableCredential)
        -> Result<VcVerificationResult, DidSdkError>;
    pub async fn verify_vp(&self, vp: &VerifiablePresentation, expected_challenge: &str)
        -> Result<VpVerificationResult, DidSdkError>;

    // user-side authorization signatures
    pub async fn sign_issue_authorization(
        &self, subject_did: &str, vc_type: &str, vc_hash: &str, timestamp: u64,
    ) -> Result<IssueAuthorizationSignature, DidSdkError>;
    pub async fn sign_delegation_authorization(
        &self, vc_hash: &str, delegate_did: &str, delegate_operator: &str, timestamp: u64,
    ) -> Result<DelegationAuthorization, DidSdkError>;

    // user interaction
    pub fn set_request_handler(&self, handler: Arc<dyn RequestHandler>);
}
```

Contract notes:

- `generate_did_key`, `generate_did_key_with_label`, `generate_did_peer` and `create_did` make the
  newly created DID active. `attach_did_key` attaches an existing key without changing the active
  DID; `set_active_did` selects an already-attached DID.
- Issuance uses the active DID as issuer. `sign_with_did_key` signs with the active DID;
  `sign_with_did` signs with the named local DID and leaves the active DID unchanged.
- `resolve_did_key` and `resolve_did_peer` are local operations. `verify_vc` and `verify_vp` may
  use the configured `DidResolver` for non-native issuer/holder DIDs.
- A call that needs the user's approval and receives a rejection returns `UserRejected`. The
  rejection reason is not part of the error value.

### 2.3 Data types

| Type | Normative shape |
|---|---|
| `LocalDid` | `did`, `key_id`, `label: Option<String>`; the label is host metadata and is not interpreted by the SDK. |
| `DidResolver` | Host-supplied async resolver for non-native DID methods; `resolve_did` returns `Ok(None)` when the method is not handled. |
| `SigningContext` | `purpose`, `payload_summary`, `requestor: Option<String>`. |
| `Signature` | Newtype over `Vec<u8>`. |
| `Ed25519PublicKey` | Newtype over `[u8; 32]`. |
| `IssueAuthorizationSignature` | Newtype over `Vec<u8>`. |
| `DelegationAuthorization` | `version` (fixed `1`), `vc_hash`, `delegate_did`, `delegate_operator`, `timestamp: u64`, `signer_did`, `signature: Vec<u8>`. |
| `DidRecord` | `did`, `method: DidMethod`, `doc_hash`, `owner`, `block_number`. |
| `DidMethod` | `Key`, `Peer`. |
| `PeerNumalgo` | `Zero`, `One`, `Two`. |
| `DidDocument` | W3C subset: `id`, `also_known_as`, `verification_method`, `authentication`, `assertion_method`, `service`. |
| `Proof` | `type_`, `created`, `verification_method`, `jws` (base58btc proof-of-concept encoding). |
| `VerifiableCredential` | W3C credential fields, `credentialSubject: serde_json::Value`, optional `proof`, optional `anchor_id`. |
| `VerifiablePresentation` | W3C presentation fields, `holder`, `verifiableCredential`, `challenge`, `domain`, optional `disclosures`, optional `proof`. |
| `Disclosure` | `salt` (base64url), `name`, `value: serde_json::Value`. |
| `SelectiveVpRequest` | `credential: VerifiableCredential`, `disclose: Vec<String>`. |
| `VcVerificationResult` | `verified`, `issuer_resolved`, `issuer_registered`, `reason`. |
| `VpVerificationResult` | `verified`, `holder_resolved`, `credentials`, `disclosure_count`, `reason`. |

### 2.4 Errors

| Group | Variants |
|---|---|
| Key / signing | `KeyGenerationFailed`, `SigningFailed`, `KeyNotFound`, `UserRejected`, `Timeout` |
| VC / DID | `VcNotFound`, `UnsupportedDidMethod`, `DidResolutionFailed`, `VcVerificationFailed` |
| Selective disclosure | `DisclosureHashMismatch`, `DisclosureDuplicate`, `DisclosureMissing`, `SdAlgUnsupported` |
| Input / availability | `BackendUnavailable`, `InvalidArgument`, `Unsupported`, `ConfigError` |
| Self Identity | `SelfIdentityNotFound`, `SelfIdentityRevoked`, `SelfIdentityBindingUnavailable`, `SelfIdentityBindingInvalid` |

`UserRejected` maps 1:1 to Python `UserRejectedError` and Node `code === "UserRejected"`.

### 2.5 User request handler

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

Responses contain `approved: bool` and `reason: Option<String>`. `approved == false` maps to
`DidSdkError::UserRejected` by the SDK. A host that has no interactive user may install a policy
handler, but the SDK always routes these decisions through the handler.

---

## 3. KeyVaultCore: internal module contract

`keyvault-core` is the internal key-vault module of `did-sdk`. It is compiled into the `did-sdk`
crate and exposed at `did_sdk::keyvault_core`; it is not a separately published crate or
workspace member. The layering is:

```text
keyvault-core (internal module of did-sdk; did_sdk::keyvault_core)
  └── did-sdk (base)
        └── chain-sdk (service profile)
              └── chain-owner-sdk (governance)
```

Consumers outside did-sdk use the `KeyVault` interface through the module path: `chain-sdk`
through `did_sdk::keyvault_core`, and `chain-owner-sdk` through `chain_sdk::keyvault_core`.
There is no separate `keyvault-core` package, direct dependency or second pin. The module has no
chain or network dependency.

### 3.1 Responsibilities

The `keyvault-core` module owns:

- the `KeyVault` trait and its implementation contract;
- `FileKeystore` and `MemoryKeystore`;
- namespace and algorithm isolation, and the `KeyId` namespace prefix;
- Ed25519 / sr25519, SS58, base58, multibase and BLAKE2 primitives;
- selective-disclosure salt, encoding and hash primitives;
- the single implementation of the signing-input byte layouts.

`did-sdk` owns the DID methods, VC wallet, VP construction and verification built on that key
boundary. Higher layers own chain access, service profiles and governance. Namespace classes are
isolation classes, not an authorization model; each layer still enforces its own role checks.

### 3.2 Namespaces, algorithms and `KeyId`

| Namespace | Prefix | Algorithm | Use |
|---|---|---|---|
| `ChainAccount` | `chain-account/` | Sr25519 only | Chain account / extrinsic signing |
| `ParticipantDid` | `participant-did/` | Ed25519 only | Service participant DID, VC, assertions |
| `ClientDid` | `client-did/` | Ed25519 only | Client DID and VP |
| `ServiceDid` | `service-did/` | Ed25519 only | Service instance identity |
| `IssuerDid` | `issuer-did/` | Ed25519 only | Service anchor issuer |
| `Attestation` | `attestation/` | Ed25519 only | Dedicated attestation signer |

Invalid namespace/algorithm combinations are rejected with `AlgorithmMismatch`.
`ServiceDid`, `IssuerDid` and `Attestation` are independent namespaces: they must not reuse
`ClientDid`, `ParticipantDid` or `ChainAccount` keys, and a key from one namespace cannot be
used through another namespace's signing entry point. A ServiceDID, IssuerDID, attestation key
and chain-account key are distinct keys.

```rust
pub struct KeyId(pub String);
// "{namespace_prefix}{local_id}"
// chain-account/chain-owner-operator
// participant-did/did_web_issuer_example_com
// client-did/did_key_z6Mk...
// service-did/did_key_z6Mk...
// issuer-did/did_key_z6Mk...
// attestation/did_key_z6Mk...
```

`KeyId::namespace()` and `KeyId::local_id()` parse the prefix.

The namespace gate is enforced by `sign_checked`:

| Entry point | Expected namespace | Expected algorithm |
|---|---|---|
| Chain extrinsic | `ChainAccount` | `Sr25519` |
| Participant assertion / VC | `ParticipantDid` | `Ed25519` |
| Client DID signature / VP | `ClientDid` | `Ed25519` |
| Service instance identity signing | `ServiceDid` | `Ed25519` |
| Issuer / anchor assertion signing | `IssuerDid` | `Ed25519` |
| Attestation signing | `Attestation` | `Ed25519` |

### 3.3 `KeyVault` trait

```rust
#[async_trait]
pub trait KeyVault: Send + Sync {
    async fn generate(
        &self,
        namespace: KeyNamespace,
        algorithm: KeyAlgorithm,
    ) -> Result<KeyId, KeyVaultError>;

    async fn load(&self, key_id: &KeyId) -> Result<(), KeyVaultError>;

    async fn sign(
        &self,
        key_id: &KeyId,
        payload: &[u8],
    ) -> Result<Signature, KeyVaultError>;

    async fn public_key(&self, key_id: &KeyId) -> Result<PublicKey, KeyVaultError>;

    async fn list_keys(
        &self,
        namespace: Option<KeyNamespace>,
    ) -> Result<Vec<KeyId>, KeyVaultError>;

    async fn delete(&self, key_id: &KeyId) -> Result<(), KeyVaultError>;

    async fn sign_checked(
        &self,
        key_id: &KeyId,
        payload: &[u8],
        expected_namespace: KeyNamespace,
        expected_algorithm: KeyAlgorithm,
    ) -> Result<Signature, KeyVaultError>;

    /// Derive a domain-separated symmetric secret without exporting the seed.
    async fn derive_key(
        &self,
        key_id: &KeyId,
        expected_namespace: KeyNamespace,
        context: &[u8],
        length: usize,
    ) -> Result<DerivedSecret, KeyVaultError>;
}
```

Semantics:

- `generate` creates a keypair, persists it according to the implementation and returns its
  `KeyId`.
- `sign` uses the stored algorithm and namespace; it never exports the private key.
- `sign_checked` validates the key's namespace and algorithm against the caller's expectation,
  then signs. It is the entry point used by the SDKs for namespace-sensitive signing.
- `derive_key` is the only sanctioned bridge from a signing key to symmetric material. The
  default trait implementation returns `Unsupported`; `FileKeystore` and `MemoryKeystore`
  implement it for `ServiceDid` / Ed25519. It never exports the seed, and `DerivedSecret` is
  opaque, non-serializable and zeroizes on drop.
- `public_key` returns `Ed25519([u8; 32])` or `Sr25519([u8; 32])`.
- `list_keys(None)` returns all keys; `Some(namespace)` filters by namespace. `delete` is
  supported by both bundled implementations.

```rust
pub enum PublicKey {
    Ed25519([u8; 32]),
    Sr25519([u8; 32]),
}

pub enum Keypair {
    Ed25519(ed25519_dalek::SigningKey),
    Sr25519(schnorrkel::SecretKey),
}
```

`Keypair` deliberately implements neither `Clone`, `Serialize` nor `Debug`.

### 3.4 `KeyVaultError`

| Group | Variants |
|---|---|
| Lookup / lifecycle | `KeyNotFound`, `KeyAlreadyExists`, `Locked` |
| Password / crypto | `InvalidPassword`, `DecryptionFailed`, `SigningFailed` |
| Storage / format | `IoError`, `InvalidKeyFormat`, `SerializationError` |
| Derivation | `DerivationFailed(String)` |
| Isolation | `NamespaceViolation`, `AlgorithmMismatch` |
| Other | `Unsupported`, `UserRejected` |

`NamespaceViolation` and `AlgorithmMismatch` are normative isolation errors. Callers must not
degrade them into a generic signing failure. `did-sdk` maps vault failures to its own error
surface without changing these meanings.

### 3.5 `FileKeystore` and `MemoryKeystore`

`FileKeystore` layout:

```text
./keystore/
├── index.json
├── chain-account/
│   └── chain-owner-operator.enc
├── participant-did/
│   └── did_web_issuer_example_com.enc
└── client-did/
    └── did_key_z6Mk....enc
```

- one namespace subdirectory per class and one `.enc` file per key;
- `index.json` is version 2 and records `{ key_id, namespace, algorithm, file, created_at }`;
  `created_at` is Unix seconds;
- file format:

```text
KVLT | version(1 = 0x02) | namespace(1) | algorithm(1) | salt(16) | nonce(12) |
ciphertext | tag(16)
```

- key derivation: Argon2id from the password and per-file salt;
- encryption: ChaCha20-Poly1305; AAD is the 23-byte header
  (`magic | version | namespace | algorithm | salt`);
- private key material is serialized inside the ciphertext;
- writes are atomic and use mode `0600`.

`FileKeystore::new(path, password)` creates the namespace directories and loads the index. Keys
are decrypted lazily on first use. On load:

1. the index record must exist;
2. the file header namespace and algorithm must match the index;
3. decryption must succeed;
4. the Ed25519 public key must match the `did_key_...` local id when applicable.

Any mismatch is `InvalidKeyFormat` or `InvalidPassword`; it is never silently ignored.

Password sources:

- direct secret;
- environment variable;
- password file;
- auto-generated password file (mode `0600`);
- interactive prompt (proof-of-concept stdin prompt).

The password is never written into configuration files or logs. A host backend may preserve an
existing client key path layout; path layout is a backend concern, not a second key lifecycle.

`MemoryKeystore` implements the same `KeyVault` trait over an in-process map. It is intended for
tests and explicit in-memory operation. It does not persist or encrypt keys.

Stored file format and namespace layout are versioned by their own header values; memory
keystore state is not a persistence mechanism. Changes to namespace prefixes, file header,
hash formula or signing-input layout are breaking and update this contract together with the
interoperability contract.

### 3.6 Crypto primitives

```rust
pub mod crypto {
    pub use ed25519_dalek;
    pub use schnorrkel;
    pub mod multibase;
    pub mod base58;
    pub mod blake2;

    pub fn decode_did_key_pubkey(did: &str) -> Result<[u8; 32], KeyVaultError>;
    pub fn encode_did_key(pubkey: &[u8; 32]) -> String;
    pub fn ss58_to_account_id(ss58: &str) -> Result<[u8; 32], KeyVaultError>;
    pub fn account_id_to_ss58(account_id: &[u8; 32], prefix: u16) -> String;
}
```

- `did:key` helpers are Ed25519-only and serve `participant-did/` and `client-did/`.
- SS58 helpers are sr25519-only and serve `chain-account/`.
- BLAKE2b-256 is used for DID/VC hashing and SS58 checksums.
- `did_sdk::crypto` is the user-side facade over the subset hosts should use directly; it
  exposes Ed25519 sign/verify/public-key derivation, `did:key` encode/decode and
  BLAKE2b-256.

### 3.7 Selective-disclosure primitives

```rust
pub mod sd {
    pub const SALT_LENGTH: usize = 16;

    pub fn generate_salt() -> Result<[u8; 16], KeyVaultError>;
    pub fn base64url_encode(data: &[u8]) -> String;
    pub fn base64url_decode(value: &str) -> Result<Vec<u8>, KeyVaultError>;

    pub fn disclosure_hash(
        salt: &[u8],
        name: &str,
        value: &serde_json::Value,
    ) -> Result<[u8; 32], KeyVaultError>;

    pub fn disclosure_hash_b64(
        salt_b64: &str,
        name: &str,
        value: &serde_json::Value,
    ) -> Result<[u8; 32], KeyVaultError>;

    pub fn disclosure_hash_string(
        salt: &[u8],
        name: &str,
        value: &serde_json::Value,
    ) -> Result<String, KeyVaultError>;
}
```

```text
H = SHA-256( base64url(salt) || base64url(name) || base64url(value) )
```

- `base64url` has no padding; strings use their raw UTF-8 bytes and non-string JSON values use
  their JSON serialization;
- salts are 16-byte CSPRNG values, independent per VC and per attribute;
- `Disclosure` and `_sd` construction live in `did-sdk`; the `keyvault-core` module supplies only
  the salt, encoding and hash primitives. This keeps the primitive in one place and the VC/VP
  model in `did-sdk`.

### 3.8 Signing inputs

`did_sdk::keyvault_core::signing_input` is the single implementation of the protocol signing byte
layouts. All functions return the exact bytes to sign; no trailing newline unless stated.

| Function | Purpose | Layout summary |
|---|---|---|
| `issued_vc_v1` | VC issuance and issuer proof | `IssuedVc-v1` + issuer/subject/type/hash |
| `gateway_access_v1` | HTTP gateway auth | `GatewayAccess-v1` + DID/email/challenge |
| `vp_v1` | Ordinary VP | `VP-v1` + holder/challenge/domain/VC hashes |
| `vp_sd_v1` | Selective-disclosure VP | `VP-SD-v1` + holder/challenge/domain/disclosures hash/VC hashes |
| `participant_registration_v1` | Participant registration | `ParticipantRegistration-v1` + fields |
| `operator_rotation_v1` | Operator rotation | `OperatorRotation-v1` + participant/operator/timestamp |
| `controller_did_rotation_v1` | Controller DID rotation | `ControllerDidRotation-v1` + participant/DID/timestamp |
| `delegation_authorization_v1` | Delegated anchoring | `DelegationAuthorization-v1` + VC hash/delegate/operator/timestamp |

No layer re-implements these layouts. Mail-level payloads and protocol-specific signature headers
are not part of this crate; a consuming protocol defines and verifies its own envelope.

### 3.9 Key derivation

`derive_key` is the only API that turns a signing key into symmetric material:

- `expected_namespace` must be `ServiceDid` and the key must be Ed25519;
- derivation uses HKDF-SHA256 over the Ed25519 private seed with the caller's versioned context;
  a signing output is not a KDF;
- the returned `DerivedSecret` is opaque, non-`Clone`, non-`Debug`, non-`Serialize`, and
  zeroizes on drop;
- the seed is never exported and derived material is not persisted as a new `KeyId`;
- the default trait implementation returns `Unsupported`; `FileKeystore` and `MemoryKeystore`
  implement it;
- fixed derivation vectors are part of the test suite.

## 4. Keys, DIDs and signatures

### 4.1 Key custody and local DID handles

- Private keys remain in the host `KeyVault`; `did-sdk` never exposes seed or private-key bytes.
- The built-in `FileKeystore` (encrypted files, Argon2id + ChaCha20-Poly1305, namespace
  subdirectories) is a proof of concept. Production hosts inject their own `KeyVault`.
- Local DID operations use the `ClientDid` namespace and Ed25519 keys. A key from another
  namespace or algorithm cannot be attached or used as a local DID.
- `attach_did_key` validates that the supplied DID encodes the public key of the supplied
  `KeyId`, rejects a DID already bound to a different key, and records the host label.
- The host owns directory and naming policy (for example, how keys are grouped by address or
  purpose). `did-sdk` owns the DID/key operations and the injection interface, not that policy.
- A local DID carries an opaque `label`. `did-sdk` never interprets it as an email address,
  account name or role.

### 4.2 DID methods

| Method | Generation and resolution | Offline proof verification | Rotation |
|---|---|---|---|
| `did:key` | Local generation; the public key is encoded in the DID. | Yes | Replace the DID. |
| `did:peer:0` / `did:peer:2` | Local generation; the key is embedded in the DID. | Yes | Static. |
| `did:peer:1` | Local generation; the DID carries a document hash and the local document is retained. | Yes, with the local document. | Static. |
| Non-native methods | Resolved only through the injected `DidResolver`. | Only after the resolver returns the document. | Determined by the method. |

Resolution rules:

- Built-in `did:key`/`did:peer` resolution is local and does not use the network.
- `did:peer:1` requires its local document to be available; without it the peer document cannot be
  reconstructed.
- `DidResolver::resolve_did` returns `Ok(Some(document))` for a handled DID and `Ok(None)` when it
  does not handle the method. An unhandled method is reported as `UnsupportedDidMethod`.
- The base SDK does not silently fetch a non-native DID. A resolver must be supplied explicitly at
  construction.
- `verify_with_did` uses only built-in `did:key`/`did:peer` resolution. VC/VP verification uses the
  built-in resolver first and the injected resolver for non-native DIDs.

### 4.3 Signing and verification

- `sign_with_did_key(message, ctx)` signs with the active local DID's key.
- `sign_with_did(did, message, ctx)` signs with the selected local DID's key without changing the
  active DID.
- Every signature path first asks the installed handler for confirmation, passing the purpose and
  requestor from `SigningContext`. `UserRejected` and `Timeout` are distinct contract errors.
- `verify_with_did` returns `Ok(true)`/`Ok(false)` for a valid/invalid signature and returns an
  error when the DID cannot be resolved or the input is otherwise invalid.
- A DID and its key are a pair. Using a key that does not belong to the selected DID, or a key
  from an incompatible namespace, is rejected rather than silently substituting another key.

---

## 5. Credential wallet and selective disclosure

### 5.1 VC wallet

| Capability | Contract |
|---|---|
| Issuance | `issue_self_asserted_vc` issues a plain VC; `issue_selective_vc` removes the named claims from the subject and returns the VC plus their `Disclosure` records. |
| Storage | `store_vc`, `store_vc_with_disclosures`, `get_vc`, `get_vc_with_disclosures`, `list_vcs`, `remove_vc` operate on the encrypted wallet keyed by `anchor_id`. |
| Attribute discovery | `list_disclosable_attributes(anchor_id)` returns the sorted unique disclosure names currently bound to the stored VC. |
| Presentation | `build_vp` creates an ordinary VP; `build_vp_selective` selects only the requested disclosures and creates an SD VP. |
| Verification | `verify_vc` and `verify_vp` are base capabilities (see §6). |

`store_vc_with_disclosures` verifies that every supplied disclosure matches an `_sd` entry in the
VC and rejects duplicate or unmatched disclosures before writing the encrypted envelope.

### 5.2 Encrypted storage

Each wallet file is:

```text
DVCS | version | nonce(12) | ciphertext | tag(16)
```

- ChaCha20-Poly1305 with AAD `DVCS`.
- The wallet key is derived by Argon2id from the KeyVault password by default. Without a resolved
  password, `DID_SDK_VC_STORAGE_PASSWORD` or an auto-generated `.vc_password` (mode 0600) is used.
- The encrypted envelope contains `{ vc, disclosures }`; disclosures share the VC's encryption
  boundary.
- A plaintext VC file encountered on read is re-written in the encrypted form before use.

### 5.3 Selective-disclosure VC shape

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

Mandatory claims stay in plaintext. A disclosable claim is removed from the subject and represented
only by a salted hash in `_sd`. `id` is mandatory and cannot be selected for disclosure.

Hash and disclosure:

```text
Disclosure = [salt, name, value]
H = SHA-256( base64url(salt) || base64url(name) || base64url(value) )
```

- Each VC and each attribute gets an independent 16-byte CSPRNG salt.
- `base64url` has no padding.
- `_sd` stores `base64url(H)`; `_sd_alg` is `"sha-256"`.
- Disclosures are not part of the VC body. They are stored in the same encrypted envelope and
  revealed only with the presentation that requests them.

Issuance:

```rust
let (vc, disclosures) =
    sdk.issue_selective_vc(claims, &["name".into(), "gender".into()])?;
sdk.store_vc_with_disclosures(vc, disclosures).await?;
```

Presentation:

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

- Only the selected disclosures are sent. `disclosures` is present on the VP, possibly as `[]`.
- The holder proof signs the `VP-SD-v1` layout:

```text
VP-SD-v1
{holder}
{challenge}
{domain}
{disclosures_hash}
{vc_hash_1}
...
```

`disclosures_hash` is the SHA-256 hex digest of the canonical disclosure array JSON.
`vc_hash` is the SHA-256 hex digest of the full VC JSON. The byte-level contract, including the
order of the VC hashes, is shared with the
[Selective Disclosure Interoperability Contract](selective-disclosure-interop.md).

### 5.4 Privacy boundary

- Prevented: hidden claims appearing in a presentation, forged disclosures, duplicate disclosure
  names, cross-VC disclosure confusion and dictionary attacks against unsalted values.
- Not prevented: linkability across presentations of the same VC, collusion between verifiers, or
  retention of disclosed data by a verifier.
- BBS+ is not part of this contract; it is a separate upgrade path for unlinkability and
  predicates.

---

## 6. Verification

### 6.1 `verify_vc`

`verify_vc`:

1. resolves the issuer DID through the built-in resolver or the injected `DidResolver`;
2. verifies the issuer proof over the canonical VC signing input;
3. checks the expiration date;
4. returns `VcVerificationResult { verified, issuer_resolved, issuer_registered, reason }`.

`verified` is true only when the issuer resolved, the proof verified, and the VC is not expired.
In the base SDK, `issuer_registered` reflects successful issuer resolution; no registry lookup is
performed. Verification does not fetch anchors, query a chain or consult revocation data.

### 6.2 `verify_vp`

`verify_vp(vp, expected_challenge)` performs these checks:

1. `vp.challenge` equals `expected_challenge`;
2. the holder DID resolves and the holder proof verifies over `vp_v1` (no `disclosures` field) or
   `vp_sd_v1` (with `disclosures`);
3. each contained VC passes `verify_vc`;
4. every disclosure hash matches an `_sd` entry in one of the presented VCs;
5. duplicate disclosure names are rejected;
6. when `disclosures` is present, an unsupported or missing `_sd_alg` on a presented VC is
   rejected.

The result reports `verified`, `holder_resolved`, per-credential results, `disclosure_count` and
`reason`. Challenge, holder-proof and credential failures are reported in the result.
Structural disclosure violations (`DisclosureDuplicate`, `DisclosureHashMismatch`,
`SdAlgUnsupported`, related input errors) are returned as `DidSdkError`.

Anchor, revocation and chain-registry checks are outside this contract: `verify_vp` performs none
of them. A host that needs those checks applies them separately to the verified result.

---

## 7. Credential hashes and authorization declarations

### 7.1 VC hash functions

Exported at the crate root:

| Function | Drops `proof` | Drops `anchor_id` | Returns |
|---|---|---|---|
| `vc_hash_without_proof` | yes | no | lowercase hex (64 chars, no prefix) |
| `vc_hash` | no | no | lowercase hex (64 chars, no prefix) |
| `anchor_payload_hash` | yes | yes | `blake2b:<lowercase hex>` |

All three hash compact `serde_json::to_vec` output with BLAKE2b-256. Field order is fixed by the
`VerifiableCredential` struct. `anchor_payload_hash` is the anchor payload hash; the issuer and
holder signatures use the per-VC hashes as specified below.

### 7.2 Issuer proof and `IssuedVc-v1`

The issuer proof and the issuance-authorization signature use the same canonical
`IssuedVc-v1` layout:

```text
IssuedVc-v1
{issuer_did}
{subject_did}
{vc_type}
{vc_hash}
```

- `subject_did` is `credentialSubject.id` when present, otherwise the issuer DID.
- `vc_type` is the credential's last type.
- `vc_hash` is `vc_hash_without_proof`.
- Lines are UTF-8 joined by `\n`, with no trailing newline.

`sign_issue_authorization(subject_did, vc_type, vc_hash, timestamp)` signs this layout with the
active local `did:key` and returns the raw signature. The `timestamp` argument is not part of
`IssuedVc-v1` and is not a replay-binding field. Adding time binding requires a new signing-object
identifier; the existing layout must not be modified in place.

### 7.3 `DelegationAuthorization-v1`

A holder uses `DelegationAuthorization-v1` to authorize a delegate to act on its behalf. The
declaration is self-contained and can be verified without a database:

```text
DelegationAuthorization-v1
{vc_hash}
{delegate_did}
{delegate_operator}
{timestamp}
```

`sign_delegation_authorization(vc_hash, delegate_did, delegate_operator, timestamp)`:

- requires a local `did:key`; a `did:peer` signer returns `Unsupported`;
- validates non-empty `vc_hash`, `delegate_did`, `delegate_operator`, a `did:`-prefixed
  `delegate_did`, and `timestamp > 0`;
- routes confirmation through `RequestHandler::on_authorization_request`; rejection returns
  `UserRejected`;
- returns a `DelegationAuthorization` with `signer_did` and `signature`.

JSON envelope (`DelegationAuthorization::to_bytes`, compact `serde_json::to_vec`):

```json
{"version":1,"vc_hash":"blake2b:<hex>","delegate_did":"did:web:delegate.example.com","delegate_operator":"5...","timestamp":1700000000,"signer_did":"did:key:z...","signature":[0,1,...]}
```

The signature covers only the `DelegationAuthorization-v1` bytes, never the JSON envelope. A
delegate recomputes the signing input from the declared fields, verifies `signature` with the
public key encoded by `signer_did`, and never trusts unsigned fields.

### 7.4 Delegated anchoring helper

The SDK issues and stores the credential and produces the authorization; it does not submit
anchors or query chains.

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
        "did:web:delegate.example.com",
        "5GrwvaEF5zXb26Fz9rcQpDWSZ",
        now,
    )
    .await?;
```

The receiving delegate independently recomputes `anchor_payload_hash` and verifies the signature
with `signer_did`.

---

## 8. Configuration and construction

### 8.1 Configuration

The configuration contains no mode, service-profile or remote-backend fields:

```toml
[did_sdk]
vc_storage_path = "./vc_store"

[did_sdk.key_vault]
scheme = "file-keystore"
path = "./identity-keys"
password_env = "DID_SDK_KEYVAULT_PASSWORD"
password_file = "./keyvault.password"
allow_auto_generate_password = true
password_prompt = false
```

Host-supplied `KeyVault` implementations are injected through the constructors. The configuration
file only configures the built-in proof-of-concept keystore. A complete repository example is
[did-sdk.toml.example](../did-sdk.toml.example).

### 8.2 Factories

```rust
pub fn build_did_sdk(cfg: &DidSdkConfig) -> Result<Arc<DidSdk>, DidSdkError>;
pub fn build_did_sdk_with_vault(
    cfg: &DidSdkConfig, vault: Arc<dyn KeyVault>,
) -> Result<Arc<DidSdk>, DidSdkError>;
pub fn build_did_sdk_with_vault_and_resolver(
    cfg: &DidSdkConfig, vault: Arc<dyn KeyVault>, resolver: Arc<dyn DidResolver>,
) -> Result<Arc<DidSdk>, DidSdkError>;
```

`DidResolver` is the non-native DID resolution extension point:

```rust
#[async_trait]
pub trait DidResolver: Send + Sync {
    async fn resolve_did(&self, did: &str) -> Result<Option<DidDocument>, DidSdkError>;
}
```

`build_did_sdk` uses the built-in keystore and built-in `did:key`/`did:peer` resolution.
`build_did_sdk_with_vault` adds a host `KeyVault`; `build_did_sdk_with_vault_and_resolver` adds a
host resolver for methods the base does not implement. The base never installs an implicit
remote resolver.

### 8.3 Distribution

One base SDK package and its bindings expose the single `DidSdk` surface. There is no
mode-specific runtime or separate client/server capability profile. Bindings preserve the same
semantics and error names as the Rust API.

---

## 9. Security invariants

| Invariant | Requirement |
|---|---|
| Key isolation | Private keys never leave the host `KeyVault`; no export API exists. |
| Namespace and algorithm gate | Local DID signing and key attachment use the expected namespace and Ed25519 algorithm. |
| Service namespaces | `ServiceDid`, `IssuerDid` and `Attestation` are independent and cannot reuse client, participant, chain-account or each other's keys. |
| Vault file integrity | Namespace, algorithm, index record and file header must agree before a key is used. |
| Password handling | Password sources are env, file, auto-generated file or prompt; passwords are never written to configuration or logs. |
| Key derivation | `derive_key` accepts only `ServiceDid` / Ed25519, returns an opaque zeroizing secret and never exports the seed. |
| Signing-input authority | Only `keyvault_core::signing_input` defines the protocol signing byte layouts. |
| User confirmation | Signature, VP and authorization requests are confirmed through the handler; rejection is `UserRejected`. |
| No hidden network | Built-in DID resolution, VC verification and VP verification perform no network or chain access. |
| No chain authority | The SDK holds no chain-account keys, submits no extrinsics and queries no anchors. |
| VC confidentiality | VC and disclosures are held in the same `DVCS` encryption envelope. |
| SD proof binding | `vp_sd_v1` covers the holder, challenge, domain, disclosures hash and every VC hash. |
| Delegation binding | `DelegationAuthorization-v1` covers `vc_hash`, `delegate_did`, `delegate_operator` and `timestamp`. |
| Explicit signer | The signer DID is selected explicitly; a mismatched key or namespace is rejected. |
| Process identity | Self Identity metadata and history use the same `KeyVault`; no second seed store or seed export exists. |

---

## 10. Self Identity: first application of did-sdk

Self Identity is the first application built on the base contract and is specified here as a
normative supplement. It provides **identity bootstrap for a service process that runs
`did-sdk`**: before the process signs, issues, holds or verifies a credential, it can create or
load its own local identity from the host `KeyVault`, select its active DID, and continue along the
same signing and credential spine. It adds no authority or service semantics to the base.

### 10.1 Bootstrap model

```text
service process starts
  └── construct SelfIdentityManager(vault, namespace, optional provider)
        ├── list / load local identity from the KeyVault namespace
        ├── if absent: generate key → did:key → self_id == active_did
        ├── active_did is the process identity made available to DidSdk operations
        ├── rotate / activate / revoke as lifecycle requires; history is retained
        └── backup / restore metadata; key material stays in the KeyVault
```

- The manager manages **local process self identities in ID=DID mode only**: in that mode
  `self_id == active_did`.
- Generated identities use Ed25519 keys in the manager's supplied `KeyNamespace`; the manager
  derives a `did:key` from each public key.
- The manager delegates all key operations to `KeyVault`. It owns no second seed store, never
  exports seed or private-key bytes, and may share the same `KeyVault` as the process's `DidSdk`.
- The manager does not implement service authority, roles, delegation, chain access, anchors or
  membership. Those remain outside the base and are supplied through the binding extension.
- A stable ID with multiple bound DIDs is an extension through
  `SelfIdentityBindingProvider`; it is not an ID=DID lifecycle mode of the core manager.
- The manager is not a network client and does not verify authority credentials by itself.

### 10.2 Types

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

`SelfIdentityBindingView` is a read-only view supplied by an extension provider. It is not a second
signed credential format; the provider defines and verifies the credential it accepts.

### 10.3 `SelfIdentityManager`

```rust
pub struct SelfIdentityManager { /* KeyVault + local index + optional provider */ }

impl SelfIdentityManager {
    pub fn new(
        vault: Arc<dyn KeyVault>,
        namespace: KeyNamespace,
        provider: Option<Arc<dyn SelfIdentityBindingProvider>>,
    ) -> Self;

    pub fn namespace(&self) -> KeyNamespace;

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

    pub async fn bindings(&self, self_id: &str)
        -> Result<Vec<SelfIdentityBindingView>, DidSdkError>;
    pub async fn verify_binding(
        &self, self_id: &str, did: &str, credential: &[u8],
    ) -> Result<SelfIdentityBindingVerification, DidSdkError>;
}
```

Rules:

- `generate` creates a key in the manager's namespace, derives its `did:key`, and records a
  `SelfIdentity` whose `self_id` equals that DID. It does not create a separate key store.
- `list` and `load` reconcile the manager with keys present in its namespace, so an identity that
  already exists in the `KeyVault` is visible after a process restart.
- `rotate` creates a successor DID in the same lineage. The previous DID is marked `Revoked` and
  retained in history; the successor's `self_id` equals its `active_did`. Only one identity in a
  lineage is current at a time. Callers must use the identity returned by `rotate` as the new
  current identity.
- `activate` selects an existing DID in the lineage as active; the previously current DID moves
  into history.
- `revoke` marks the current or a historical DID revoked while retaining history. A revoked
  current identity cannot be rotated (`SelfIdentityRevoked`).
- `history` returns the lineage history excluding the current identity. It is retained across
  rotation and activation.
- `backup` and `restore` handle manager metadata and history only; key material remains in the
  injected `KeyVault`. A restore must be validated against the recorded key/DID binding before a
  restored identity is activated or used.
- The manager does not verify authority credentials, does not contact a network, and does not
  interpret the opaque `role` field.

### 10.4 Binding extension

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

- The provider is supplied by the host or higher layer. `did-sdk` ships no default authority,
  registry or stable-ID binding implementation.
- The provider uses `SelfIdentityManager` for key and DID lifecycle operations and must not
  maintain a second key store.
- `verify_binding` receives an opaque credential defined by the provider. `did-sdk` does not parse
  service roles or authority semantics and must not treat a self-asserted binding as verified.
- If no provider is installed, `bindings` and `verify_binding` return
  `SelfIdentityBindingUnavailable`. The ID=DID lifecycle remains fully functional.

### 10.5 Self Identity errors

| Variant | Meaning |
|---|---|
| `SelfIdentityNotFound` | The requested local self identity does not exist. |
| `SelfIdentityRevoked` | The requested identity or DID has been revoked and cannot be used for this operation. |
| `SelfIdentityBindingUnavailable` | No binding provider is installed. |
| `SelfIdentityBindingInvalid` | The provider or authority returned an invalid binding. |

These variants extend the single `DidSdkError` enum; all other error meanings are unchanged.

### 10.6 Storage and interoperability

- The namespace is supplied to `SelfIdentityManager::new`; `did-sdk` treats it as an interface
  value and assigns no service semantics to it.
- Manager state records `self_id`, `active_did`, `key_id`, label, state and timestamps. Key
  material is read from and written to the injected `KeyVault`; the two are never merged into a
  second seed store.
- Rotating or activating an identity preserves the lineage history. A process can therefore
  restart, load its current identity and retain a record of earlier DIDs without exporting keys.
- No chain, service-registry, anchor or authority type appears in the core Self Identity API or
  adds a dependency to the base SDK.

### 10.7 Acceptance

- ID=DID `SelfIdentityManager` lifecycle: generate, load, list, rotate, activate, revoke, history,
  backup and restore.
- KeyVault-only key use: no seed exposure and no second key store.
- Provider extension: missing, invalid and valid credentials, plus the no-provider case.
- Namespace and key-purpose checks: wrong-namespace or wrong-purpose keys are rejected.
- Dependency isolation: no chain or service dependency is introduced by Self Identity.

---

## 11. Conformance and contract maintenance

Conformance is demonstrated by tests grouped along the contract spine:

- single `DidSdk` surface and factories;
- local `did:key`/`did:peer` generation, resolution, signing and verification;
- multiple local DIDs, attaching an existing key, explicit signer and host `KeyVault` injection;
- user rejection mapping to `UserRejected`;
- VC issuance, encrypted wallet storage, retrieval and removal;
- VP construction, selective disclosure and disclosure verification, including the shared
  interoperability vectors;
- VC hash, `IssuedVc-v1`, `DelegationAuthorization-v1` and `VP-SD-v1` signing inputs;
- `KeyVault` trait behavior, namespace/algorithm rejection, keystore file format, password
  sources, error mapping and `derive_key` vectors;
- crypto and selective-disclosure primitive parity and the single signing-input implementation;
- Self Identity lifecycle, binding provider and KeyVault-only storage;
- dependency isolation: the `keyvault-core` module ships inside `did-sdk`; downstream code uses
  `did_sdk::keyvault_core`, and the base SDK has no chain or service dependency.

This document is the contract as a whole; it is not a changelog. When behavior changes, the
normative text is edited in place and the tests and companion contracts are updated in the same
change. Do not append history sections, incremental notes or version-specific status blocks.
