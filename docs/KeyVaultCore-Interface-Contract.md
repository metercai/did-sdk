# KeyVaultCore Interface Contract and Implementation Specification

| Item | Value |
|---|---|
| Document | `keyvault-core` interface contract and implementation specification |
| Package | `keyvault-core` v0.4.0 |
| Status | Implemented at did-sdk commit `c2c69ce`; v0.4.0 tag pending; **M3 Self Identity supplement normative addition (2026-12-17)** |
| Audience | `did-sdk`, `chain-sdk`, `chain-owner-sdk`, binding maintainers |
| Normative | This document is the single source of truth for the KeyVault contract. |

## Related Contracts

| Project | Document |
|---|---|
| did-sdk | [DidSdk Interface Contract](DidSdk-Interface-Contract.md) · [Selective Disclosure Interop](selective-disclosure-interop.md) |
| chain-sdk | [ChainSdk Interface Contract](https://github.com/metercai/chain-sdk/blob/main/docs/ChainSdk-Interface-Contract.md) |

---

## 1. Scope

### 1.1 Purpose

`keyvault-core` is the shared **private-key management and signing-input contract** used by
`did-sdk`, `chain-sdk` and `chain-owner-sdk`. It provides:

- the `KeyVault` trait;
- `FileKeystore` (encrypted files) and `MemoryKeystore` (tests / mock);
- namespace and algorithm isolation;
- Ed25519 / sr25519, SS58, base58, multibase and BLAKE2 primitives;
- the selective-disclosure salt/hash primitives;
- the single implementation of all protocol signing-input byte layouts.

### 1.2 Responsibilities and boundaries

```text
did-sdk ─────────┐
chain-sdk ───────┼──► keyvault-core
chain-owner-sdk ─┘    KeyVault trait + FileKeystore + namespace + signing_input + sd
```

| Concern | Owner |
|---|---|
| Private-key storage and use | **keyvault-core** |
| Namespace / algorithm enforcement | **keyvault-core** |
| Selective-disclosure salt and salted hash | **keyvault-core** (`sd`) |
| Signing-input byte layout | **keyvault-core** (`signing_input`) |
| DID methods, VC wallet, VP construction | `did-sdk` |
| Anchor queries, chain writes | `chain-sdk` |
| Governance transactions | `chain-owner-sdk` |

`keyvault-core` has no chain access and no network dependency.

---

## 2. Namespaces, Algorithms and Key IDs

### 2.1 Namespace mapping

| Namespace | Prefix | Algorithm | Owner / use |
|---|---|---|---|
| `ChainAccount` | `chain-account/` | `Sr25519` only | chain account / extrinsic |
| `ParticipantDid` | `participant-did/` | `Ed25519` only | server participant DID / VC / assertions |
| `ClientDid` | `client-did/` | `Ed25519` only | client DID / VP（邮件签名头已移出，见 §8） |
| `ServiceDid` | `service-did/` | `Ed25519` only | service instance identity（ServiceDID） |
| `IssuerDid` | `issuer-did/` | `Ed25519` only | service anchor issuer（IssuerDID） |
| `Attestation` | `attestation/` | `Ed25519` only | chain-owner G8 attestation signer（独立于 IssuerDID） |

Invalid namespace × algorithm combinations are rejected with `AlgorithmMismatch`.

### 2.2 `KeyId`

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

### 2.3 Signing entry points

The namespace gate is enforced by `sign_checked`:

| Entry point | Expected namespace | Expected algorithm |
|---|---|---|
| chain extrinsic | `ChainAccount` | `Sr25519` |
| participant assertion / VC | `ParticipantDid` | `Ed25519` |
| client DID signature / VP | `ClientDid` | `Ed25519` |
| service instance identity signing | `ServiceDid` | `Ed25519` |
| issuer / anchor assertion signing | `IssuerDid` | `Ed25519` |
| G8 attestation signing | `Attestation` | `Ed25519` |

A key from one namespace cannot be used through another entry point.

---

## 3. `KeyVault` Trait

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

    /// Derive a domain-separated symmetric secret without exporting the
    /// underlying private key seed.
    async fn derive_key(
        &self,
        key_id: &KeyId,
        expected_namespace: KeyNamespace,
        context: &[u8],
        length: usize,
    ) -> Result<DerivedSecret, KeyVaultError>;
}
```

**Semantics**

- `generate` creates a keypair, persists it according to the implementation and returns its `KeyId`.
- `sign` uses the stored algorithm and namespace; it never exports the private key.
- `sign_checked` validates the key's namespace and algorithm against the caller's expectation,
  then signs. It is the only entry point used by the SDKs for namespace-sensitive signing.
- `derive_key` is the only sanctioned bridge from a signing key to symmetric material.
  The default trait implementation returns `Unsupported` for backends that do not
  provide derivation; FileKeystore/MemoryKeystore implement it for `ServiceDid`/Ed25519.
  It never exports the seed, and `DerivedSecret` is opaque, non-serializable and
  zeroizes on drop.
- `public_key` returns an `Ed25519([u8; 32])` or `Sr25519([u8; 32])` value.
- `list_keys(None)` returns all keys; `Some(namespace)` filters by namespace.
- `delete` is supported by both current implementations.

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

---

## 4. Errors

| Group | Variants |
|---|---|
| Lookup / lifecycle | `KeyNotFound`, `KeyAlreadyExists`, `Locked` |
| Password / crypto | `InvalidPassword`, `DecryptionFailed`, `SigningFailed` |
| Storage / format | `IoError`, `InvalidKeyFormat`, `SerializationError` |
| Derivation | `DerivationFailed(String)` |
| Isolation | `NamespaceViolation { key, actual, expected }`, `AlgorithmMismatch { key, actual, expected }` |
| Other | `Unsupported`, `UserRejected` |

`NamespaceViolation` and `AlgorithmMismatch` are the normative isolation errors. Callers must not
degrade them into a generic signing failure.

---

## 5. `FileKeystore`

### 5.1 Layout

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

- one namespace subdirectory per class;
- one `.enc` file per key;
- `index.json` is version 2 and records:
  `{ key_id, namespace, algorithm, file, created_at }`;
- `created_at` is Unix seconds.

### 5.2 Encrypted file format

```text
KVLT | version(1 = 0x02) | namespace(1) | algorithm(1) | salt(16) | nonce(12) |
ciphertext | tag(16)
```

- key derivation: Argon2id from the password and per-file salt;
- encryption: ChaCha20-Poly1305;
- AAD: the 23-byte header (`magic | version | namespace | algorithm | salt`);
- private key material is serialised inside the ciphertext;
- atomic write, mode `0600`.

### 5.3 Unlock and validation

`FileKeystore::new(path, password)` creates the namespace directories and loads the index.
Keys are decrypted lazily on first use. On load:

1. the index record must exist;
2. the file header namespace and algorithm must match the index;
3. decryption must succeed;
4. the Ed25519 public key must match the `did_key_...` local id when applicable.

Any mismatch is `InvalidKeyFormat` or `InvalidPassword`; it is never silently ignored.

### 5.4 Password sources

`PasswordSource` supports:

- direct secret;
- environment variable;
- password file;
- auto-generated password file (mode `0600`);
- interactive prompt (POC stdin prompt).

The password is never written into configuration files or logs.

### 5.5 `MemoryKeystore`

`MemoryKeystore` implements the same `KeyVault` trait over an in-process map. It is intended for
tests, `Mock` mode and explicit in-memory operation. It does not persist or encrypt keys.

---

## 6. Crypto Primitives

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
- BLAKE2b-256/512 are used for DID/VC hashing and SS58 checksums.

---

## 7. Selective-Disclosure Utilities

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

### 7.1 Hash formula

```text
H = SHA-256( base64url(salt) || base64url(name) || base64url(value) )
```

- `base64url` has no padding;
- strings are encoded as their raw UTF-8 bytes;
- non-string JSON values are encoded from their JSON serialization;
- `_sd` stores `base64url(H)`;
- `salt` must be a 16-byte CSPRNG value, unique per VC and per attribute.

### 7.2 Disclosure

```json
["<salt>", "<name>", <value>]
```

`Disclosure` and `_sd` construction live in `did-sdk`; `keyvault-core` supplies only the salt,
encoding and hash primitives. This keeps the cryptographic primitive in one place and the VC/VP
model in `did-sdk`.

---

## 8. Signing Inputs

`signing_input` is the **single implementation** of the chain/DID protocol signing byte layouts it still ships.
The mail layer (`DID-Signature` header and its six-field object) **was removed in 2026-12-01**: mail bytes belong to
the consumer's protocol crate, which must rebuild the envelope anyway. Do not re-add it here.
All functions return the exact bytes to sign; no trailing newline unless stated.

| Function | Purpose | Layout summary |
|---|---|---|
| `issued_vc_v1` | VC issuance | `IssuedVc-v1` + issuer/subject/type/hash |
| `gateway_access_v1` | HTTP gateway auth | `GatewayAccess-v1` + DID/email/challenge |
| `vp_v1` | ordinary VP | `VP-v1` + holder/challenge/domain/VC hashes |
| `vp_sd_v1` | selective-disclosure VP | `VP-SD-v1` + holder/challenge/domain/disclosures hash/VC hashes |
| `participant_registration_v1` | participant registration | `ParticipantRegistration-v1` + fields |
| `operator_rotation_v1` | operator rotation | `OperatorRotation-v1` + participant/operator/timestamp |
| `controller_did_rotation_v1` | controller DID rotation | `ControllerDidRotation-v1` + participant/DID/timestamp |
| `delegation_authorization_v1` | delegated anchoring | `DelegationAuthorization-v1` + VC hash/delegate/operator/timestamp |

### 8.1 `vp_sd_v1`

```text
VP-SD-v1
{holder}
{challenge}
{domain}
{disclosures_hash}
{vc_hash_1}
{vc_hash_2}
...
```

- `disclosures_hash`: SHA-256 hex of the canonical disclosure array;
- `vc_hash`: SHA-256 hex of the full VC JSON;
- order of `vc_hash` matches `verifiableCredential`;
- no trailing newline.

---

## 9. SDK Integration

### 9.1 `did-sdk`（单一基础 SDK）

- namespace: `client-did/`;
- algorithm: `Ed25519`;
- `sign_with_did` / `sign_with_did_key` → `sign_checked(..., ClientDid, Ed25519)`;
- uses `sd` and `vp_sd_v1` for selective disclosure and VC/VP verification;
- never accesses chain keys.

### 9.2 `chain-sdk` 服务侧扩展

- `did-sdk` 不再有 Server 模式；服务侧由 chain-sdk 作为 did-sdk 超集提供；
- production: no `KeyVault`; external `Proof` injection;
- development/test: optional `FileKeystore` with `participant-did/`;
- `sign_with_participant_key` → `sign_checked(..., ParticipantDid, Ed25519)`
  （chain-sdk 服务侧能力，不是 did-sdk API）。

### 9.3 `chain-sdk` / `chain-owner-sdk`

- namespaces: `chain-account/` (sr25519) + `participant-did/` (ed25519);
- extrinsic signing uses `ChainAccount`;
- participant assertions and VC signing use `ParticipantDid`;
- governance signing uses the corresponding `signing_input` function;
- chain-sdk is the only crate that depends on `subxt`.

---

## 10. Security Constraints

| Constraint | Requirement |
|---|---|
| Private-key export | no API returns a private key |
| Namespace isolation | `sign_checked` rejects mismatches |
| Algorithm isolation | `generate` / load reject invalid combinations |
| File format | header and index must agree before use |
| Password handling | env / file / auto / prompt; never logged |
| Chain account keys | only `chain-account/`, sr25519 |
| SD salt | CSPRNG, 16 bytes, independent per VC/attribute |
| Signing input | only this crate defines byte layouts |

---

## 11. Acceptance

| ID | Criterion |
|---|---|
| K1 | Full `KeyVault` trait (generate / load / sign / sign_checked / public_key / list_keys / delete) |
| K2 | Generation writes the correct namespace directory and `.enc` file |
| K3 | Correct password unlocks; wrong password returns `InvalidPassword` |
| K4 | Signatures verify with the corresponding public key |
| K5 | No private-key export API |
| K6 | Password sources: env, file, auto-generated, prompt |
| K7 | `did:key` and SS58 primitives round-trip |
| K8 | Nine signing-input constructors match the protocol |
| K9 | Shared by `did-sdk` / Python / Node |
| K10 | Namespace and header/index consistency enforced |
| K11 | `sign_checked` rejects wrong namespace / algorithm |
| K12 | Three signing entry points are isolated |
| K13 | Signing-input fields match protocol / chain fields |
| K14 | `derive_key` is deterministic per key/context, rejects non-ServiceDid/Ed25519, and never exposes a seed |

Additional SD tests:

- salt length and uniqueness;
- base64url round-trip without padding;
- hash stability and sensitivity to salt/name/value;
- `vp_sd_v1` exact layout.

---

## 12. Compatibility

- v0.2.0 storage layout is FileKeystore v2; v1 keystores are not compatible and must be regenerated.
- `MemoryKeystore` is not a persistence mechanism.
- Any change to namespace prefixes, header layout, hash formula or signing-input layout is breaking
  and requires a version bump plus updates to this document and
  `selective-disclosure-interop.md`.

## 13. M3 Self Identity supplement (normative)

This supplement is part of the M3 target for did-sdk 0.4.0 and its consumers
(`chain-sdk` v0.3.0, `chain-owner-sdk` v0.3.0, and AIMail gateway/client).

### 13.1 Namespace isolation

- `ServiceDid`, `IssuerDid`, and `Attestation` are independent namespaces; they must not reuse
  `ClientDid`, `ParticipantDid`, or `ChainAccount` keys.
- All four namespaces allow `Ed25519` only; `ChainAccount` remains `Sr25519` only.
- A key from any of these namespaces cannot be used through another signing entry point.
- A ServiceDID, IssuerDID, G8 attestation key, and chain account key are distinct keys. The
  IssuerDID must not be used as a service instance identity or G8 signer.

### 13.2 Client path preservation (D2/D2-path)

- `SelfIdentityManager` and all new service identities use the `KeyVault` interface for key
  generation, loading, signing, history and backup; no second seed storage is introduced.
- For AIMail client compatibility, a KeyVault backend may persist `ClientDid` keys at the
  existing path `AIMail_HOME/clients/<did>/did/keys`; the v0.4.0 target keeps this path and does
  not require a path migration. The path is a backend concern, not a second key lifecycle.
- Backup/restore of these namespaces must preserve the identity/key binding and must not export
  seed material.

### 13.3 G8 attestation key

- The G8 attestation signer uses the `Attestation` namespace.
- It is a dedicated `did:key` attestation identity, independent of `IssuerDid`, `ServiceDid`,
  and `chain-account`.
- The G8 trust root/pin is the attestation signer's did:key; trust-root rotation is explicit.

### 13.4 Acceptance

- namespace/algorithm separation tests for all new namespaces;
- key reuse denied across ClientDid/ServiceDid/IssuerDid/Attestation/ParticipantDid;
- key vault backend path-preservation test for the current client layout;
- no seed export; backup/restore and revoked/old key behavior covered.

### 13.5 ServiceDID key derivation

Advanced/standalone derive DB, Seal, Code, admin and system keys directly from
the ServiceDID. The normative derivation API is:

```rust
async fn derive_key(
    &self,
    key_id: &KeyId,
    expected_namespace: KeyNamespace,
    context: &[u8],
    length: usize,
) -> Result<DerivedSecret, KeyVaultError>;
```

- `expected_namespace` must be `ServiceDid`; the key must be Ed25519.
- The implementation uses HKDF-SHA256 over the Ed25519 private seed with the
  caller's versioned context; a signing output is not a KDF.
- The returned `DerivedSecret` is opaque, non-`Clone`, non-`Debug`, non-`Serialize`,
  and zeroizes on drop.
- The seed is never exported and derived material is not persisted as a new KeyId.
- The default trait implementation returns `Unsupported`; FileKeystore and
  MemoryKeystore implement derivation.
- Fixed vectors (including the three `AIMail:advanced:*:v1` labels) are part of
  the test suite.
