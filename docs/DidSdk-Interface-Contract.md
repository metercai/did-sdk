# DidSdk Interface Contract

> `did-sdk` is the base client-side library for DID, VC-wallet, selective-disclosure and
> credential-profile extensions, and host-supplied anchor evidence verification.

| Item | Value |
|---|---|
| Document | `did-sdk` interface contract |
| Package | `did-sdk` |
| Version | 0.7.0 (v8) |
| Date | 2026-12-26 |
| Status | Normative |
| Audience | user-facing SDKs, client applications, binding maintainers |
| Normative | This document is the single source of truth for the DidSdk contract. |
| Trust model | [Trusted-Service-Environment.md](https://github.com/metercai/chain-owner/blob/main/docs/guides/Trusted-Service-Environment.md) is authoritative for the cross-contract concepts of Principal, Key, Role, Credential, Anchor, VC and Proof. This contract remains authoritative for the did-sdk interface. |
| Merged sub-contracts | Host identity (§12), Host currentness (§13), HostIdentityAnchor (§14), PrincipalHostBinding (§15), credential profile registry (§16), credential-profile wire (§17), Anchor claim verification (§18), selective-disclosure interoperability (§19) and Chain-owner AnchorProof trust roots (§20). The KeyVaultCore contract is §3; the ActorContext retirement note is §10. |

**v8 current shape (2026-12-26).**

| Surface | Current contract |
|---|---|
| HostID | Ed25519 `did:key`; HostID = HostDID = the HostKey public key in `did:key` form. A Host has one fixed HostKey. |
| HostKeyBinding | `host.key-binding/v2`, self-signed by the HostID key; fields `profile`, `host_id`, `issued_at`, `valid_from`, `valid_until`, `host_root_scheme`, `host_fingerprint_provider`, `signature`. There is no generation, rotation or previous-binding chain. |
| HostExecutionProof / HostRef | `host.execution-proof/v2`; HostRef is exactly `{host_id, host_key_binding_hash}`. |
| HostIdentityAnchor | `host.identity-anchor/v2`, initial-only; the claim has `host_key_binding` and `initial_authority_host_bindings`, plus the Host proof. There is no update/previous-anchor flow. |
| Anchor trust roots | The one source is the Host-signed `host-trust-roots` document (`did-ddk/host-trust-roots/v2`); evidence is checked with `AnchorVerifier` against its `AnchorProofRoots`. There is no scalar trust-root configuration. |
| HostKeyAgreement | `host.key-agreement/v1`, the Host-signed X25519 public-key binding. Secret = HKDF-SHA-256(HostKey seed, info = `did-ddk/address-key-agreement/v1`), not an Ed25519→X25519 conversion. |
| HostLicense delivery | `host.license-delivery/v1` envelope; ephemeral X25519 ECDH + HKDF-SHA-256 + ChaCha20-Poly1305; AAD binds recipient HostID, HostKeyBinding hash, agreement key, ephemeral key and nonce. |
| HostLicense | Current wire is `credential.host-license/v2` in chain-sdk. did-sdk defines the recipient HostKeyAgreement binding and delivery envelope only; did-sdk HostLicense v1 is retired. |

Self Identity, ActorContext, the did-sdk HostLicense v1/HostLicenseIssuerBinding families, HostDID
generation/rotation and the scalar `attestation_trust_root` configuration are retired (§10).

**Layer rule.** `did-sdk` is a library, not an external service, server, chain node or network
daemon. It knows only its internal modules and host-supplied extension points; it does not
define, depend on or invoke higher-layer SDKs or services. Chain access, anchor acquisition,
registry data, governance, anchor storage and deployment-specific persistence are host
responsibilities. Out-of-scope wire profiles (for example HostLicense v2, owned by chain-sdk;
§6.6) are named only so callers can see where the contract boundary lies.

**Host extension points.**

| Extension point | Host responsibility |
|---|---|
| `KeyVault` | Key custody, random generation and signing. |
| `DidResolver` | Non-native DID resolution methods. |
| `CredentialStore` | Credential persistence and retrieval. |
| `CredentialIssuer` / `CredentialAnchorProvider` / `CredentialStatusResolver` | Host-profile credential issuance, anchor intent/creation and status resolution. |
| `RequestHandler` | User/policy confirmation for signature, VP, authorization and VC issuance operations. |
| Host-supplied anchor evidence | Acquisition of raw attested anchor records, selection of trusted sources, and fresh nonces. |

`did-sdk` never fetches anchors, queries chain services or invokes registry/governance APIs. It
can verify anchor attestations supplied by the host through the host evidence path. The library
remains a local client library.

**Trust-model position.** A local DID is a key expression, not a Principal identifier. A Host's
stable identifier is its HostID, the Ed25519 `did:key` of its single HostKey. HostedPrincipals
are identified by host/service-provided binding evidence, not by DID syntax. Anchor records are
public minimal Credentials; an AnchorProof is a Proof, not another Credential. `did-sdk` owns
local key/DID, VC/VP, credential-wallet, Host-key and anchor-evidence mechanics, but does not
define Authority, Principal classes or Role assignments; those are supplied by the trust model
and the host/service.

---

## 1. Position

### 1.1 One spine

`did-sdk` serves the client/user side of the identity stack: the application or SDK that owns a local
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
              └── HostRuntime: HostID = did:key of one fixed HostKey
```

Every responsibility in this contract is a step on that spine: **key → DID → signature →
credential → presentation → verification**. The Host execution identity (`HostRuntime` /
`HostContext`, §6.5) uses the same Ed25519 key and proof mechanics; it is not a second identity
stack, key store or backend.

The same credential mechanics are used when a host supplies a host-profile W3C credential
through the `CredentialIssuer` / `CredentialAnchorProvider` extension. The host owns issuer
authority, credential meaning and any anchor/status semantics; `did-sdk` owns the credential
body, proof, wallet and verification machinery. No host semantics are built into the library.

Anchor evidence is handled by a separate explicit verification path. The host supplies the
attested anchor record and a fresh nonce; the only trust input is the `AnchorProofRoots` set
read from the Host-signed `host-trust-roots` document. `did-sdk` performs proof, lifecycle and
VC-binding verification without network access.

### 1.2 Responsibilities and boundaries

`did-sdk` owns:

- **Local keys and DIDs**: `did:key` and `did:peer` generation, local resolution, signing and
  verification; multiple local DIDs; attaching an existing key; explicit signer selection.
- **VC wallet**: issuing self-asserted and selective credentials, encrypted holding, retrieval,
  listing, removal, and presentation construction.
- **Selective disclosure**: domain-separated salted attribute hashes, disclosure binding, minimal
  presentation and disclosure verification.
- **Verification**: VC and VP verification for the DID methods the SDK can resolve, including
  proof, expiration, challenge and disclosure checks.
- **Anchor evidence verification**: verification of host-supplied attested anchor records,
  anchor lifecycle checks and VC-to-anchor binding against `AnchorProofRoots` from the
  Host-signed `host-trust-roots` document. The SDK does not fetch or store anchors.
- **Authorization signatures**: user-side issuance authorization and delegated-anchoring
  declarations computed over the canonical signing inputs.
- **Host execution identity**: the single-key HostID = Ed25519 `did:key`, HostKeyBinding v2,
  HostExecutionProof v2, HostRef, HostIdentityAnchor v2, HostKeyAgreement v1, the Host-signed
  host-trust-roots document and HostLicense delivery envelopes.
- **Credential storage port**: a `CredentialStore` extension point analogous to `KeyVault`,
  with a local encrypted file implementation in the base and no chain/database implementation.
- **Credential status references**: preserve W3C `credentialStatus` and host-supplied
  credential profiles; the base does not fetch or resolve credential status by itself.
- **Credential profiles and SD issuance**: W3C VC construction, selective disclosure, SD hashing
  and issuer proof mechanics for self-asserted, selective and host-profile credentials.
  Issuer authority and issuer-key custody are supplied by the host.

`did-sdk` does not own:

- **Key storage internals**: private keys live in the host `KeyVault`; the bundled `FileKeystore`
  is a local encrypted file store whose supported production boundary is a single host under
  local-file trust; it is not an HSM, a multi-host store or a database. Hosts requiring HA/KMS
  inject a host `KeyVault`.
- **Chain or network access**: no chain queries, anchor acquisition, registries, governance,
  network services or built-in remote DID fetch. Host-selected key namespaces may be used for
  host identity/signing extensions, but the library performs no chain operation.
- **Anchor/credential-status retrieval**: no chain lookup, network anchor acquisition,
  revocation lookup or issuer-authority policy. The base verifies anchor evidence only when
  supplied by the host; acquisition and issuer policy remain host responsibilities.
- **Registry or authority semantics**: no registry, role model, delegation authority or
  registry/credential policy. Such semantics belong to the host or layer that supplies them
  through extension points.
- **HostLicense v2**: `credential.host-license/v2` and its grant belong to chain-sdk's
  ServiceID/ServiceSigner trust path, not to did-sdk. did-sdk does not export, issue or verify
  HostLicense v1.
- **Credential-storage backends other than local files**: the base does not implement chain,
  network or database credential stores. A host that needs one injects its own
  `CredentialStore`.
- **Built-in non-native DID methods**: remote methods are available only through the injected
  `DidResolver` extension point.
- **Application protocol payloads**: application-specific message bytes and protocol headers are
  outside this SDK.
- **Privacy upgrades outside the specified scheme**: BBS+ selective disclosure is not included.

### 1.3 Contract promises

| Promise | Commitment |
|---|---|
| **One surface** | One non-generic `DidSdk` type and one runtime model. There is no mode split or mode-specific feature set. All base capabilities are available on the same instance. |
| **Key custody** | Private keys remain in the host `KeyVault`; there is no seed or private-key export API. Signing passes through the KeyVault namespace and algorithm gates. |
| **Local DID authority** | `did:key` and `did:peer` are generated, resolved, signed with and verified without network access. |
| **Explicit signer** | A process may hold multiple local DIDs. Signing can select a DID explicitly; a mismatched DID/key pair is rejected. |
| **User consent** | Signing, VC issuance, VP presentation and authorization requests pass through the installed `RequestHandler` with structured requests containing the actual signed or approved data. Rejection is always `DidSdkError::UserRejected`. If no handler is installed, the operation fails closed with `DidSdkError::ConfirmationUnavailable`; approval is never assumed. |
| **Complete wallet** | A VC can be issued, held encrypted, listed, presented and verified by the base SDK; selective credentials carry their disclosures in the same encrypted envelope. |
| **Credential-storage extension** | The VC wallet is backed by a `CredentialStore` port. The base provides only a local encrypted file store suitable for clients/SDKs; a host may inject another store without changing credential semantics. |
| **Credential status separation** | The credential body, its storage identity and its anchor/status reference are distinct. The base preserves `credentialStatus` but never treats an anchor reference as proof that a VC exists or is valid; if a host checks status, it uses a host-supplied resolver. The base itself performs no anchor or status retrieval; anchor evidence verification is an explicit separate operation (§6.3). |
| **Anchor evidence** | Host-supplied attested anchor evidence is verified with `AnchorVerifier` against the `AnchorProofRoots` read from the Host-signed `host-trust-roots` document. The base verifies proof, lifecycle and VC binding but never fetches anchors, verifies issuer authorization, or treats unverified evidence as valid. |
| **Minimum disclosure** | Only the disclosures requested for a presentation are revealed. Salted hashes bind every revealed claim to the credential. |
| **Verification semantics** | VC/VP verification returns structured results with a stable `VerificationReason` and, for VPs, per-credential disclosure attribution. The base performs no network fetch or chain query; anchor evidence is verified only on an explicit anchor-verification call. |
| **Stable formats** | Wire, proof and storage formats are normative. Signing inputs and selective-disclosure primitives have one implementation shared with the companion contracts. |
| **Host identity** | HostID is the Ed25519 `did:key` of one fixed HostKey. HostKeyBinding v2 is self-signed and unique; HostExecutionProof v2 is bound to HostRef; HostIdentityAnchor v2 is initial-only. Host trust roots come only from the Host-signed `host-trust-roots` document. |
| **Host license delivery** | HostKeyAgreement v1 publishes a Host-signed X25519 key derived from the HostKey seed; the `host.license-delivery/v1` envelope binds confidentiality and integrity to the recipient HostRef and agreement key. |

---

## 2. Runtime model and public API

### 2.1 One runtime instance

`DidSdk` is a single non-generic struct. It owns:

- a host-provided `KeyVault`, or the built-in `FileKeystore` local file store;
- a local DID/key handle index;
- VC wallet storage behind a credential-store extension port (the base includes a local encrypted
  file store);
- an optional host credential-status/anchor resolver;
- a user-confirmation handler; confirmation-bearing operations require an installed handler and
  fail closed with `ConfirmationUnavailable` until one is installed;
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
    pub async fn generate_did_key(&self) -> Result<String, DidSdkError>;
    pub async fn generate_did_key_with_label(&self, label: Option<&str>)
        -> Result<LocalDid, DidSdkError>;
    pub async fn generate_did_peer(&self, numalgo: PeerNumalgo) -> Result<String, DidSdkError>;
    pub async fn attach_did_key(&self, did: &str, key_id: KeyId, label: Option<String>)
        -> Result<LocalDid, DidSdkError>;
    pub fn set_active_did(&self, did: &str) -> Result<(), DidSdkError>;
    pub async fn create_did(&self) -> Result<DidRecord, DidSdkError>;

    // resolution / signing
    pub fn resolve_did_key(&self, did: &str) -> Result<Ed25519PublicKey, DidSdkError>;
    pub fn resolve_did_peer(&self, did: &str) -> Result<DidDocument, DidSdkError>;
    pub fn register_did_document(&self, document: DidDocument) -> Result<(), DidSdkError>;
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
    pub async fn issue_self_asserted_vc(&self, claims: serde_json::Value)
        -> Result<VerifiableCredential, DidSdkError>;
    pub async fn issue_selective_vc(
        &self, claims: serde_json::Value, disclosable: &[String],
    ) -> Result<(VerifiableCredential, Vec<Disclosure>), DidSdkError>;
    pub async fn issue_service_vc(
        &self,
        issuer: Arc<dyn CredentialIssuer>,
        request: ServiceCredentialRequest,
        anchor: Option<Arc<dyn CredentialAnchorProvider>>,
    ) -> Result<ServiceIssuedCredential, DidSdkError>;
    pub async fn issue_email_binding_vc(
        &self,
        issuer_host: &HostContext,
        issuer: Arc<dyn CredentialIssuer>,
        request: EmailBindingVcIssueRequest,
        anchor: Option<Arc<dyn CredentialAnchorProvider>>,
    ) -> Result<ServiceIssuedCredential, DidSdkError>;
    pub async fn store_vc(&self, vc: VerifiableCredential) -> Result<String, DidSdkError>;
    pub async fn get_vc(&self, vc_hash: &str)
        -> Result<Option<VerifiableCredential>, DidSdkError>;
    pub async fn list_vcs(&self) -> Result<Vec<VerifiableCredential>, DidSdkError>;
    pub async fn remove_vc(&self, vc_hash: &str) -> Result<(), DidSdkError>;
    pub async fn store_vc_with_disclosures(
        &self, vc: VerifiableCredential, disclosures: Vec<Disclosure>,
    ) -> Result<String, DidSdkError>;
    pub async fn get_vc_with_disclosures(&self, vc_hash: &str)
        -> Result<Option<(VerifiableCredential, Vec<Disclosure>)>, DidSdkError>;
    pub async fn list_disclosable_attributes(&self, vc_hash: &str)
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

    // host credential status/anchor resolution
    pub fn set_credential_status_resolver(&self, resolver: Arc<dyn CredentialStatusResolver>);
    pub async fn check_credential_status(
        &self, vc: &VerifiableCredential,
    ) -> Result<Option<CredentialStatus>, DidSdkError>;

    // user interaction
    pub fn set_request_handler(&self, handler: Arc<dyn RequestHandler>);
}
```

**Anchor evidence verification.** The base exposes the two-stage verifier for host-supplied
anchor evidence:

```rust
pub struct AnchorProofRoots { /* any-of did:key AnchorProof signer roots */ }
pub struct AnchorEvidence {
    pub anchor_json: String,
    pub proof: AnchorProof,
}
pub struct Expectation {
    pub anchor_id: String,
    pub nonce: String,
}

pub trait AnchorProofVerifier: Send + Sync { /* version, verify(evidence, expectation, roots) */ }
pub struct AnchorProofV1Verifier;
pub struct AnchorVerifier { /* proof registry + claim registry + AnchorProofRoots */ }
impl AnchorVerifier {
    pub fn new(roots: AnchorProofRoots) -> Self;
    pub fn verify(
        &self,
        evidence: &AnchorEvidence,
        expectation: &Expectation,
        ctx: &AnchorClaimContext<'_>,
        now: u64,
    ) -> Result<VerifiedAnchor, AnchorError>;
}

pub fn verify_anchor_active(
    anchor: &AnchorRecord,
    now: u64,
) -> Result<(), AnchorVerificationError>;

pub fn verify_vc_anchor_binding(
    vc: &VerifiableCredential,
    anchor: &AnchorRecord,
) -> Result<(), AnchorVerificationError>;
```

`AnchorProofRoots` is the any-of set of Ed25519 `did:key` AnchorProof signer roots read from the
Host's signed `host-trust-roots` document (`HostRuntime::trust_roots` /
`HostContext::trust_roots`). Empty or invalid roots fail closed; roots are never selected from
proof data or a network response. The default claim registry accepts only EmailBinding anchor v2,
DomainControl v1 and HostIdentityAnchor v2; `IssuedVc` requires explicit
`IssuedVcClaimVerifier` registration. Unknown proof versions, unknown claim keys and removed or
unknown AnchorType wire kinds fail closed. `verify_anchor_active` and `verify_vc_anchor_binding`
remain explicit post-proof helpers. None of these functions performs I/O; `verify_vc` and
`verify_vp` do not implicitly invoke them.

**Host API.** Host identity is a separate module, not part of `DidSdk`: `did_sdk::host::HostRuntime`
(opened on a Host-scope store) and its `HostContext` expose the v8 Host identity, Host proof
signing, the HostKeyAgreement binding and HostLicense delivery decryption. The main types and
methods are specified in §6.5–§6.6 and §2.3. The verified Host trust roots are read only through
`HostRuntime::trust_roots()` / `HostContext::trust_roots()`.

Contract notes:

- `generate_did_key`, `generate_did_key_with_label`, `generate_did_peer`, `create_did` and
  `attach_did_key` are async because they touch the `KeyVault`. The key-generating calls make the
  newly created DID active. `attach_did_key` attaches an existing key without changing the active
  DID; `set_active_did` selects an already-attached DID.
- `issue_self_asserted_vc` and `issue_selective_vc` are async both because issuance touches the
  `KeyVault` and because signing the issuer proof requires user confirmation. Issuance uses the
  active DID as issuer. `sign_with_did_key` signs with the active DID; `sign_with_did` signs with
  the named local DID and leaves the active DID unchanged.
- `issue_service_vc` uses a host `CredentialIssuer` (issuer DID + Ed25519 signer) and optionally
  a host `CredentialAnchorProvider`. did-sdk builds the VC body and splits selective claims,
  obtains the provider's side-effect-free `AnchorIntent`, computes the anchor payload hash, and
  confirms `VcIssueRequest` **before** creating the anchor. Only after approval does it call
  `create_anchor`, write `anchor_id`, and sign the issuer proof. A rejected/missing handler or
  handler error therefore leaves no anchor; a signer failure after anchor creation still requires
  host cleanup.
- `issue_email_binding_vc` requires the live issuer `HostContext`, normalizes the email, builds the
  `credential.email-binding-vc/v1` subject with the current `issuer_host`, issues and confirms the
  VC through the normal service-VC path, then attaches the separate Host proof. Issuer authority
  role, Host-key currentness, the Address HostBinding and anchor status remain verifier duties.
- VC storage APIs are keyed by the content hash (`vc_hash`, 64 lowercase hex). `store_vc` and
  `store_vc_with_disclosures` return that key. The old `anchor_id`-keyed lookup is not kept.
- `resolve_did_key` and `resolve_did_peer` are local operations. `verify_vc` and `verify_vp` may
  use the configured `DidResolver` for non-native issuer/holder DIDs.
- Every call that needs the user's approval requires an installed `RequestHandler`; without one it
  returns `ConfirmationUnavailable`. A valid denial from the handler returns `UserRejected`; the
  rejection reason is not part of the error value.

**Breaking API surface.** This contract specifies a breaking API revision; there are no
compatibility shims for the following surfaces:

- `RequestHandler` callbacks take `&SignatureRequest`, `&VpRequest`, `&AuthorizationRequest` or
  `&VcIssueRequest` instead of positional arguments;
- `VcIssueRequest` no longer has `anchor_id`; confirmation receives `anchor_intent` and
  `anchor_payload_hash` before anchor creation, and `CredentialAnchorProvider` must implement
  `anchor_intent()` plus `create_anchor(intent, payload_hash)`;
- Host identity is v8 wire: HostID = the Ed25519 `did:key` of one fixed HostKey,
  HostKeyBinding v2, HostExecutionProof v2, HostRef with only `host_id` and
  `host_key_binding_hash`, and an initial-only HostIdentityAnchor v2. Generation, rotation,
  `previous_anchor_id` update anchors and their bindings are removed;
- AnchorProof trust roots come only from the Host-signed `host-trust-roots` document; scalar
  trust-root configuration and source-bound trust selectors are removed;
- the Self Identity and ActorContext interfaces are removed; the did-sdk HostLicense v1 /
  HostLicenseIssuerBinding family is removed (HostLicense v2 is chain-sdk's profile), and
  ServiceIdentityBinding is `credential.service-identity-binding/v2`;
- Python and Node handler events carry structured fields in place of the former minimal event
  payload, and Node handler errors and default signing purposes follow §8.3;
- authorization inputs enforce the DID, hash-form and SS58 validation described in §7.2 and §7.3.
- VC storage is keyed by the content hash (`vc_hash`), not `anchor_id`; `store_vc` and
  `store_vc_with_disclosures` return that key, and the former `anchor_id`-keyed accessors are
  removed;
- `VerifiableCredential` carries optional standard `credentialStatus`; `VcIssueRequest` adds
  `credential_status`, `anchor_intent` and `anchor_payload_hash`; the Python/Node handler events
  include the corresponding fields and no longer include `anchor_id`;
- credential storage and host-profile credential issuance use the extension APIs in §5.5
  (`CredentialStore`, `CredentialIssuer`, `CredentialAnchorProvider`,
  `CredentialStatusResolver`).

### 2.3 Data types

| Type | Normative shape |
|---|---|
| `LocalDid` | `did`, `key_id`, `label: Option<String>`; the label is host metadata and is not interpreted by the SDK. |
| `DidResolver` | Host-supplied async resolver for non-native DID methods; `resolve_did` returns `Ok(None)` when the method is not handled. |
| `SigningContext` | `purpose`, `payload_summary` (caller-supplied, untrusted display hint forwarded to `SignatureRequest`), `requestor: Option<String>`. |
| `Signature` | Newtype over `Vec<u8>`. |
| `Ed25519PublicKey` | Newtype over `[u8; 32]`. |
| `IssueAuthorizationSignature` | Newtype over `Vec<u8>`. |
| `DelegationAuthorization` | `version` (fixed `1`), `vc_hash`, `delegate_did`, `delegate_operator`, `timestamp: u64`, `signer_did`, `signature: Vec<u8>`. |
| `DidRecord` | `did`, `method: DidMethod`, `doc_hash`, `owner`, `block_number`. |
| `DidMethod` | `Key`, `Peer`. |
| `PeerNumalgo` | `Zero`, `One`, `Two`. |
| `DidDocument` | W3C subset: `id`, `also_known_as`, `verification_method`, `authentication`, `assertion_method`, `service`. |
| `Proof` | `type_`, `created` (advisory and not validated), `verification_method`, `jws` (base58btc proof-of-concept encoding). |
| `VerifiableCredential` | W3C credential fields, custom `credentialSubject`, optional `proof`, optional standard `credentialStatus`. The optional top-level `anchor_id` is a host-profile linkage, not the portable credential's identity and not a substitute for `credentialStatus`. The optional top-level `host_proof` is the separate Host execution proof for host-grounded W3C profiles and is excluded from the issuer-signed body. |
| `EmailBindingVcIssueRequest` | `holder_did`, `email`, `subject_host`, optional `expiration_date`, optional `credential_status`. Used by the HostContext-gated EmailBindingVC issuance API. |
| `VerifiablePresentation` | W3C presentation fields, `holder`, `verifiableCredential`, `challenge`, `domain`, optional `disclosures`, optional `proof`. |
| `Disclosure` | `salt` (canonical unpadded base64url of exactly 16 bytes), `name`, `value: serde_json::Value`. |
| `SelectiveVpRequest` | `credential: VerifiableCredential`, `disclose: Vec<String>`. |
| `StoredCredential` | `vc: VerifiableCredential`, `disclosures: Vec<Disclosure>`; the persisted bundle. |
| `CredentialStore` | Host-injectable async port: `put(key, &StoredCredential)`, `get(key)`, `list()`, `remove(key)`; keys are 64 lowercase hex content hashes. |
| `FileCredentialStore` | Built-in lazy local encrypted file implementation of `CredentialStore`; the only implementation shipped by the base. |
| `CredentialIssuer` | Host issuer for host-profile VCs: `issuer_did()`, `verification_method()` (default `<issuer>#key-1`), `sign_credential(signing_input)`. |
| `CredentialAnchorProvider` | Host anchor policy for host-profile VCs: side-effect-free `anchor_intent()` returns `AnchorIntent`, and `create_anchor(intent, payload_hash)` returns the anchor id after confirmation. |
| `AnchorIntent` | Host-defined anchor metadata: `anchor_type: Value`, `valid_until`, optional `subject`, `public_payload`, `service_id`, `idempotency_key`. Opaque to did-sdk. |
| `AnchorType` | `EmailBinding`, `DomainControl`, `IssuedVc`, `HostIdentityAnchor`; JSON `{"kind":"..."}`. Removed legacy kinds and unknown kinds fail to decode. |
| `AnchorProfileClass` | `AnchorType::profile_class()` returns `Core` (`EmailBinding`, `DomainControl`, `HostIdentityAnchor`) or `Extension` (`IssuedVc`); `Removed` is reserved for retired catalog kinds, none of which remain in the enum. Extensions require explicit opt-in and are not default-acceptable. |
| `AnchorSubject` | `Email(String)`, `Domain(String)` or `Host(String)`; JSON `{"kind":"Email","value":"..."}` with kind `Email`, `Domain` or `Host`; Host value is a HostID. |
| `AnchorProof` | `version`, `nonce`, `attested_at`, `signer`, `signature`. |
| `AttestedAnchor` | `anchor_json` (exact signed UTF-8 anchor JSON) and `proof: AnchorProof`. |
| `AnchorRecord` | `anchor_id`, `anchor_type`, `submitter_id`, `issuer_did`, `delegated_by_did`, `payload_hash`, `revoked`, `created_at`, `valid_until`, optional `subject`, `public_payload`, `service_id`, and optional host-grounded profile evidence `profile`; when present, `issuer_host` is a `HostRef`, `issuer_host_proof` is a `HostExecutionProof` and `subject_host` is a HostID. |
| `AnchorProofRoots` | Any-of set of validated Ed25519 `did:key` AnchorProof signer roots, read from the Host's signed `host-trust-roots` document. No source id or threshold; empty roots fail closed. |
| `AnchorVerifier` | Two-stage verifier over the supplied `AnchorProofRoots`: default registry has AnchorProof v1 plus EmailBinding v2, DomainControl v1 and HostIdentityAnchor v2 claim verifiers; `IssuedVc` is explicit opt-in. |
| `AnchorVerificationError` | Lifecycle and VC-binding error enum: anchor-id mismatch, revoked, expired, type/issuer mismatch, missing anchor id, payload hash mismatch and credential hashing. Proof failures are `AnchorProofError` and claim failures are `AnchorClaimError`. |
| `ProfileRegistry` | Static owner-approved core profile catalog. `ProfileRegistry::CORE.profiles()`, `lookup(profile)`, `for_kind(kind)`, `matches(profile, kind)`. Only profiles with implemented host-aware wire forms are registered. |
| `PLANNED_CORE_PROFILES` | Currently empty; future frozen metadata for a core profile not yet implemented would reserve the exact ID/version and policy without acceptance by `ProfileRegistry::CORE`. |
| `CredentialProfile` | Registered profile descriptor: exact `profile` string, `kind`, `credential_kind`, `format`, `subject`, `issuer_authority`, `subject_host`. |
| `CredentialProfileKind` | Core semantic profile identifiers: `HostKeyBinding`, `PrincipalHostBinding`, `EmailBinding`, `DomainControl`, `HostIdentityAnchor`, `EmailBindingVc`, `ServiceIdentityBinding`, `AuthorityDelegation`. A variant does not imply registration. |
| `CredentialKind` / `CredentialFormat` / `CredentialSubjectKind` / `CredentialIssuerAuthority` / `SubjectHostPolicy` | Profile metadata enums used by registered descriptors; see §6.7. |
| `ProviderAuthorityProof` | Typed `{scheme, data}` authority proof used by new Provider-format VCs. The profile fixes the allowed scheme and signer rules. |
| `ServiceIdentityBinding` | Host-grounded `credential.service-identity-binding/v2` Provider VC with typed claims, authority proof and issuer Host proof; `verify_proofs` checks the built-in proofs only. |
| `AuthorityDelegation` | Host-grounded `credential.authority-delegation/v2` Provider VC with owner-selected B semantics: issuer/delegate SS58, `delegate_participant_id`, mode-specific fields, root authority proof and issuer Host proof. `verify_with_context` takes the participant mapping and active PrincipalHostBinding currentness context. |
| `HostKeyBinding` | `host.key-binding/v2`. Fields: `profile`, `host_id` (the Ed25519 `did:key` HostID), `issued_at`, `valid_from`, `valid_until`, `host_root_scheme`, `host_fingerprint_provider`, `signature`. Self-signed by the HostID key; `binding_hash()` is the `blake2b:` hash of its canonical signing input. There is one fixed binding per Host; no generation field or predecessor exists. |
| `HostExecutionProof` | `host.execution-proof/v2`. Fields: `profile`, `purpose`, `payload_hash` (`blake2b:`), `host_id`, `host_key_binding_hash`, `issued_at`, `nonce` (32 random bytes as lowercase hex), `signature`. |
| `HostRef` | Exactly `{host_id, host_key_binding_hash}`; no `host_did`, generation or other field. |
| `HostIdentityAnchor` | `host.identity-anchor/v2`: `{claim: HostIdentityAnchorClaim, host_proof: HostExecutionProof}`. The claim has `profile`, `host_key_binding` and required `initial_authority_host_bindings: Vec<PrincipalHostBinding>`. It is initial-only and has no `previous_anchor_id` or update form. |
| `HostIdentityStatus` | Chain-owner currentness status, `host.identity-status/v2`: `profile`, `host_id`, `host_key_binding_hash`, `current_anchor_id`, `status` (`Active`, `Retired`, `Revoked` or `Expired`), `issued_at`, optional `valid_until`. |
| `HostKeyAgreementBinding` | `host.key-agreement/v1`: Host-signed X25519 public-key binding with `profile`, `host_id`, `host_key_binding_hash`, `key_agreement_public_key` (32 bytes), `issued_at`, optional `valid_until` and `signature`. |
| `HostLicenseDeliveryEnvelope` | `host.license-delivery/v1` HostID-targeted delivery envelope with `profile`, `recipient_host_id`, `recipient_host_key_binding_hash`, `recipient_key_agreement_public_key`, `ephemeral_public_key`, `nonce` and `ciphertext` (all key/nonce/ciphertext fields hex). |
| `HostLicense` v2 (external) | The current HostLicense is chain-sdk's `credential.host-license/v2` Provider VC (grant `credential.host-license-grant/v2`), issued by a ServiceID did:web method with role `issuer` and scope `mail`. did-sdk provides only the HostKeyAgreement and delivery envelope above. The did-sdk v1 `HostLicense` / `HostLicenseIssuerBinding` and its grant helpers are retired. |
| `EmailBindingVC` profile helpers | `attach_email_binding_vc_host_proof`, `verify_email_binding_vc_host_evidence`, `EmailBindingVcError`: W3C EmailBindingVC host evidence and separate `host_proof`; the generic VC verifier enforces it. |
| `AnchorHostEvidenceClaims` | Immutable issuer-Host-signed Anchor claims: `anchor_type`, `issuer_did`, `payload_hash`, `subject`, `subject_host`, `service_id`, `delegated_by_did`, `public_payload`, `issuer_host` (HostRef); `signing_input(profile)` uses `AnchorHostEvidence-v1`. |
| `HostedAnchorClaimError` | Error type for the internal host-grounded claim helpers: exact profile registration, subjectHost rules, Host proof, record subject and type-level claim. Current acceptance goes through `AnchorVerifier`; issuer authority and currentness remain caller steps. |
| `ProviderCredentialError` | Stable error enum for Provider-format credential shape, proof and signing failures. |
| `CredentialStatus` | Host status result: `Valid`, `Revoked`, `Unknown`. |
| `CredentialStatusResolver` | Host async extension `resolve(&VerifiableCredential) -> Result<CredentialStatus, DidSdkError>`; never invoked by base proof verification. |
| `ServiceCredentialRequest` | `credential_type`, `credential_subject`, `disclosable: Vec<String>`, `expiration_date`, `credential_status`. |
| `ServiceIssuedCredential` | `credential`, `disclosures`, `anchor_id: Option<String>`, `anchor_payload_hash: Option<String>`. |
| `SignatureRequest` | `signer_did`, `purpose`, `payload_summary`, `message_digest`, `message_len`, `requestor`; semantics in §2.5. |
| `VpRequest` | `holder`, `challenge`, `domain`, `credential_types`, `credentials`, `disclosures`; semantics in §2.5. |
| `AuthorizationRequest` | `fields`, `purpose`, `requestor`, `values`; semantics in §2.5. |
| `VcIssueRequest` | `issuer`, `credential_types`, `credential_subject`, `claims`, `disclosures`, `credential_status`, `anchor_intent`, `anchor_payload_hash`; semantics in §2.5. |
| `VerificationReason` | Stable snake_case enum: `issuer_unresolved`, `holder_unresolved`, `verification_method_invalid`, `proof_missing`, `proof_type_unsupported`, `proof_encoding_invalid`, `proof_invalid`, `expired`, `expiration_date_invalid`, `issuance_date_invalid`, `not_yet_valid`, `challenge_mismatch`, `credential_invalid`. |
| `VcVerificationResult` | `verified`, `issuer_resolved`, `issuer_registered`, `reason: Option<VerificationReason>`. |
| `VpVerificationResult` | `verified`, `holder_resolved`, `credentials`, `credential_disclosures: Vec<Vec<Disclosure>>`, `disclosure_count`, `reason: Option<VerificationReason>`. |

### 2.4 Errors

| Group | Variants |
|---|---|
| Key / signing | `KeyGenerationFailed`, `SigningFailed`, `KeyNotFound`, `UserRejected`, `Timeout`, `ConfirmationUnavailable` |
| KeyVault access | `InvalidPassword`, `InvalidKeyFormat`, `DecryptionFailed`, `KeystoreLocked` |
| VC / DID | `VcNotFound`, `UnsupportedDidMethod`, `DidResolutionFailed`, `VcVerificationFailed` |
| Selective disclosure | `DisclosureHashMismatch`, `DisclosureDuplicate`, `DisclosureAmbiguous`, `DisclosureMissing`, `SdAlgUnsupported` |
| Anchor evidence | `AnchorProofError` (proof stage), `AnchorClaimError` (claim stage), `AnchorVerificationError` (`AnchorIdMismatch`, `AnchorRevoked`, `AnchorExpired`, `AnchorTypeMismatch`, `IssuerMismatch`, `CredentialAnchorMissing`, `PayloadHashMismatch`, `InvalidCredential`) |
| Input / availability | `BackendUnavailable`, `InvalidArgument`, `Unsupported`, `ConfigError` |
| Host | `HostFingerprintUnavailable`, `HostHomeInUse`, `HostStateInvalid`, `HostSeedUnavailable`, `HostKeyBindingInvalid`, `HostChildSessionInvalid`, `HostTrustRootsInvalid`, `HostTrustRootsNotAllowed`, `HostProofInvalid`; the retained `HostRotationNotAllowed` variant has no rotation operation behind it. |

`ConfirmationUnavailable` means that no handler is installed; it is distinct from `UserRejected`,
which means that an installed handler declined. `UserRejected` maps 1:1 to Python
`UserRejectedError` and Node `code === "UserRejected"`. The Python binding maps
`ConfirmationUnavailable` to `ConfirmationUnavailableError`, and Node exposes it as
`err.code === "ConfirmationUnavailable"`. KeyVault failures preserve their specific password,
format, decryption and lock meanings; the complete mapping is in §3.4.

Host operations fail closed with the specific Host errors above: Host state/seed/key-binding
failures never create or rotate a Host implicitly. Handler callback exceptions and malformed
binding return values are not user denials: Node surfaces them as `SigningFailed`, and Python
raises the generic `DidSdkError` base exception; see §8.3 for the binding error mappings.

### 2.5 User request handler

Each callback takes a borrowed request struct. The structs collect the actual data being authorized,
not just labels supplied by the caller:

```rust
#[derive(Debug, Clone)]
pub struct SignatureRequest<'a> {
    pub signer_did: &'a str,
    pub purpose: &'a str,
    pub payload_summary: &'a str,
    pub message_digest: &'a str,
    pub message_len: usize,
    pub requestor: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct VpRequest<'a> {
    pub holder: &'a str,
    pub challenge: &'a str,
    pub domain: &'a str,
    pub credential_types: &'a [String],
    pub credentials: &'a [VerifiableCredential],
    pub disclosures: &'a [Disclosure],
}

#[derive(Debug, Clone)]
pub struct AuthorizationRequest<'a> {
    pub fields: &'a [String],
    pub purpose: &'a str,
    pub requestor: &'a str,
    pub values: &'a serde_json::Value,
}

#[derive(Debug, Clone)]
pub struct VcIssueRequest<'a> {
    pub issuer: &'a str,
    pub credential_types: &'a [String],
    pub credential_subject: &'a serde_json::Value,
    pub claims: &'a serde_json::Value,
    pub disclosures: &'a [Disclosure],
    pub credential_status: Option<&'a serde_json::Value>,
    pub anchor_intent: Option<&'a AnchorIntent>,
    pub anchor_payload_hash: Option<&'a str>,
}

#[async_trait]
pub trait RequestHandler: Send + Sync {
    async fn on_challenge(&self, request: &SignatureRequest<'_>)
        -> Result<SignatureResponse, DidSdkError>;
    async fn on_vp_request(&self, request: &VpRequest<'_>)
        -> Result<VpResponse, DidSdkError>;
    async fn on_authorization_request(&self, request: &AuthorizationRequest<'_>)
        -> Result<AuthorizationResponse, DidSdkError>;
    async fn on_vc_issue(&self, request: &VcIssueRequest<'_>)
        -> Result<AuthorizationResponse, DidSdkError>;
}
```

Request fields:

- `SignatureRequest` — `signer_did` is the local DID whose key signs; `purpose` and `requestor` come
  from `SigningContext`; `payload_summary` is the caller-supplied summary forwarded from
  `SigningContext` and is an **untrusted display hint**, not a security guarantee; `message_digest`
  is the lowercase hex BLAKE2b-256 digest of the exact message bytes; `message_len` is the message
  length in bytes. The raw message bytes are not included in this request.
- `VpRequest` — `holder`, `challenge`, `domain`, the sorted/deduplicated `credential_types`, the
  full `credentials` in presentation order, and the `disclosures` that will be signed. Both ordinary
  VP construction and selective VP construction call `on_vp_request`; the ordinary builder passes
  an empty `disclosures` slice, while the selective builder passes the selected disclosures.
- `AuthorizationRequest` — `fields` are the signed field names, `purpose` is the operation label,
  `requestor` is the relying party or subject DID, and `values` is the JSON object of actual signed
  values. For `sign_issue_authorization`, `fields = [vc_type]`, `purpose = "issue-vc"`,
  `requestor = subject_did`, and `values` has `{signer_did, subject_did, vc_type, vc_hash}`. For
  `sign_delegation_authorization`, `fields = ["DelegationAuthorization"]`,
  `purpose = "delegation"`, `requestor = delegate_did`, and `values` has
  `{version, signer_did, vc_hash, delegate_did, delegate_operator, timestamp}`.
- `VcIssueRequest` — `issuer`, `credential_types`, the built `credential_subject` (including `_sd`
  commitments and excluding selectively disclosed plaintext), the original caller `claims` before
  selective splitting, and the derived `disclosures`. For a plain VC, `disclosures` is empty. The
  handler can therefore see both the hidden attribute values in `disclosures` and the resulting
  subject commitment. `credential_status` is the standard W3C status object/array when present;
  `anchor_intent` and `anchor_payload_hash` describe the credential anchor that **would** be
  created if this callback approves. They are `None` when no anchor provider is used. The issuer
  proof is signed only after `on_vc_issue` approves, and host-profile issuance creates the credential
  anchor only after approval (see §5.5.3). `anchor_id` is no longer present at confirmation time.

Responses contain `approved: bool` and `reason: Option<String>`. `approved == false` maps to
`DidSdkError::UserRejected` by the SDK. A handler that returns an error propagates that error in
Rust; in the Python and Node bindings, callback exceptions and invalid return shapes are mapped as
described in §8.3 and are not treated as a valid user denial. Handler installation is required for
every operation that obtains consent: signing calls `on_challenge`, VP construction calls
`on_vp_request`, VC issuance calls `on_vc_issue`, and authorization/delegation calls
`on_authorization_request`. If no handler is installed, the operation fails closed with
`DidSdkError::ConfirmationUnavailable`; the SDK does not implicitly approve or skip confirmation.
All four trait methods are mandatory and have no default implementations. The binding event shapes
for these four requests are specified in §8.3.

`AutoConfirmHandler` in `did_sdk::server_request` approves all four callbacks. It is a policy
implementation that a host must install explicitly (`set_request_handler`) and is never installed
by default. A host that has no interactive user may install a policy handler, but every decision
still goes through the handler.

---

## 3. KeyVaultCore: internal module contract

`keyvault-core` is the internal key-vault module of `did-sdk`. It is compiled into the `did-sdk`
crate and exposed at `did_sdk::keyvault_core`; it is not a separately published crate or
workspace member. The layering is:

```text
host extension points
  └── did-sdk (client library)
        └── keyvault-core (internal module; did_sdk::keyvault_core)
```

Hosts use the `KeyVault` interface through `did_sdk::keyvault_core`. There is no separately
published `keyvault-core` crate, external dependency or second pin. The module has no chain or
network dependency.

### 3.1 Responsibilities

The `keyvault-core` module owns:

- the `KeyVault` trait and its implementation contract;
- `FileKeystore` and `MemoryKeystore`;
- namespace and algorithm isolation, and the `KeyId` namespace prefix;
- Ed25519 / sr25519, SS58, base58, multibase and BLAKE2 primitives;
- selective-disclosure salt, encoding and hash primitives;
- the single implementation of the signing-input byte layouts.

`did-sdk` owns the DID methods, VC wallet, VP construction and verification built on that key
boundary. Hosts own chain access, profile policy and authority checks. Namespace classes are
isolation classes, not an authorization model; each host still enforces its own role checks.

### 3.2 Namespaces, algorithms and `KeyId`

| Namespace | Prefix | Algorithm | Use |
|---|---|---|---|
| `ChainAccount` | `chain-account/` | Sr25519 only | Chain account / extrinsic signing |
| `ParticipantDid` | `participant-did/` | Ed25519 only | Service participant DID, VC, assertions |
| `ClientDid` | `client-did/` | Ed25519 only | Client DID and VP |
| `ServiceDid` | `service-did/` | Ed25519 only | Service instance identity |
| `IssuerDid` | `issuer-did/` | Ed25519 only | Service anchor issuer |
| `Attestation` | `attestation/` | Ed25519 only | Dedicated attestation signer |
| `HostRoot` | `host-root/` | Secret only (not a signing namespace) | HostSeed held in the Host-scope KeyVault |

Invalid namespace/algorithm combinations are rejected with `AlgorithmMismatch`.
`ServiceDid`, `IssuerDid` and `Attestation` are independent signing namespaces: they must not
reuse `ClientDid`, `ParticipantDid` or `ChainAccount` keys, and a key from one namespace cannot
be used through another namespace's signing entry point. A ServiceDID, IssuerDID, attestation
key and chain-account key are distinct keys. `HostRoot` is a secret-only namespace: it holds
the HostSeed and cannot sign. `AddressKeyAgreement` is derived-only (below).

```rust
pub struct KeyId(pub String);
// "{namespace_prefix}{local_id}"
// chain-account/<valid SS58 account id>
// participant-did/did_key_<multibase>
// client-did/did_key_<multibase>
// service-did/did_key_<multibase>
// issuer-did/did_key_<multibase>
// attestation/did_key_<multibase>
// host-root/seed
// address-key-agreement/x25519_<lowercase hex public key>
```

`KeyId::namespace()` and `KeyId::local_id()` parse the prefix. `FileKeystore` enforces the local-id
format when loading its index: `ChainAccount` local ids must be valid SS58 accounts, and every
Ed25519 namespace local id must start with `did_key_` followed by a valid `did:key` multibase
public key. `AddressKeyAgreement` local ids are `x25519_` plus 64 hex characters; HostRoot
secret local ids are opaque (the HostStore uses `seed`).

The namespace gate is enforced by `sign_checked`:

| Entry point | Expected namespace | Expected algorithm |
|---|---|---|
| Chain extrinsic | `ChainAccount` | `Sr25519` |
| Participant assertion / VC | `ParticipantDid` | `Ed25519` |
| Client DID signature / VP | `ClientDid` | `Ed25519` |
| Service instance identity signing | `ServiceDid` | `Ed25519` |
| Issuer / anchor assertion signing | `IssuerDid` | `Ed25519` |
| Attestation signing | `Attestation` | `Ed25519` |
| Address X25519 child (derived only) | `AddressKeyAgreement` | `X25519` |

`AddressKeyAgreement` keys exist only as the HKDF-SHA-256 child of a `ClientDid` Ed25519 address
key (`derive_x25519`); `KeyAlgorithm::X25519` cannot sign. `HostRoot` is not a signing namespace:
HostSeed is stored through `store_secret` / `load_secret` under `host-root/seed` and is never
signature material.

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

    /// Derive (and persist) the X25519 child of a ClientDid Ed25519 address key.
    async fn derive_x25519(&self, address_key_id: &KeyId) -> Result<KeyId, KeyVaultError>;

    /// X25519 with a local AddressKeyAgreement key; returns the 32-byte shared secret.
    async fn x25519_agree(
        &self,
        key_id: &KeyId,
        peer_public_key: &[u8; 32],
    ) -> Result<DerivedSecret, KeyVaultError>;

    /// Store an opaque secret item (currently HostRoot / HostSeed only).
    async fn store_secret(
        &self,
        key_id: &KeyId,
        secret: &[u8],
    ) -> Result<(), KeyVaultError>;
    async fn load_secret(&self, key_id: &KeyId) -> Result<Zeroizing<Vec<u8>>, KeyVaultError>;
    async fn delete_secret(&self, key_id: &KeyId) -> Result<(), KeyVaultError>;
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
- `derive_x25519` accepts only a `client-did/` Ed25519 address key, derives
  `HKDF-SHA-256(seed, info = "did-ddk/address-key-agreement/v1")` inside the vault and persists
  the child under `address-key-agreement/` as an `X25519` key. It is idempotent for the same
  address key (stable `KeyId` and public key); the Ed25519 seed never leaves the vault.
- `x25519_agree` accepts only an `address-key-agreement/` X25519 key and returns the 32-byte
  shared secret as `DerivedSecret`. A non-contributory (all-zero) shared secret fails closed with
  `AgreementFailed`.
- `store_secret` / `load_secret` / `delete_secret` serve the secret-only `HostRoot` namespace:
  the HostSeed is stored at `host-root/seed`, never as a signing key. The default trait methods
  return `Unsupported`; the bundled keystores persist only ciphertext, refuse to overwrite an
  existing secret, and return the loaded bytes in a `Zeroizing` buffer.
- `public_key` returns `Ed25519([u8; 32])`, `Sr25519([u8; 32])` or `X25519([u8; 32])`.
- `list_keys(None)` returns all keys; `Some(namespace)` filters by namespace. `delete` is
  supported by both bundled implementations.

```rust
pub enum PublicKey {
    Ed25519([u8; 32]),
    Sr25519([u8; 32]),
    X25519([u8; 32]),
}

pub enum Keypair {
    Ed25519(ed25519_dalek::SigningKey),
    Sr25519(schnorrkel::SecretKey),
    X25519(x25519_dalek::StaticSecret),
}
```

`Keypair` deliberately implements neither `Clone`, `Serialize` nor `Debug`.

### 3.4 `KeyVaultError`

| Group | Variants |
|---|---|
| Lookup / lifecycle | `KeyNotFound`, `KeyAlreadyExists`, `Locked` |
| Password / crypto | `InvalidPassword`, `DecryptionFailed`, `SigningFailed` |
| Storage / format | `IoError`, `InvalidKeyFormat`, `SerializationError` |
| Derivation | `DerivationFailed(String)`, `AgreementFailed(String)` |
| Isolation | `NamespaceViolation`, `AlgorithmMismatch` |
| Other | `Unsupported`, `UserRejected` |

`NamespaceViolation` and `AlgorithmMismatch` are normative isolation errors. Callers must not
degrade them into a generic signing failure. `did-sdk` maps vault failures to its own error
surface as follows; the dedicated password, format, decryption and lock errors remain distinct:

| `KeyVaultError` | `DidSdkError` |
|---|---|
| `KeyNotFound` | `KeyNotFound` |
| `InvalidPassword` | `InvalidPassword` |
| `Locked` | `KeystoreLocked` |
| `InvalidKeyFormat` | `InvalidKeyFormat` |
| `DecryptionFailed` | `DecryptionFailed` |
| `SigningFailed`, `DerivationFailed`, `AgreementFailed` | `SigningFailed` |
| `IoError` | `BackendUnavailable` |
| `SerializationError`, `KeyAlreadyExists`, `NamespaceViolation`, `AlgorithmMismatch` | `InvalidArgument` |
| `Unsupported` | `Unsupported` |
| `UserRejected` | `UserRejected` |

### 3.5 `FileKeystore` and `MemoryKeystore`

`FileKeystore` layout:

```text
./keystore/
├── .index.lock
├── index.json
├── chain-account/
│   └── <SS58-local-id>-<16-hex-suffix>.enc
├── participant-did/
│   └── did_key_<multibase>-<16-hex-suffix>.enc
├── client-did/
│   └── did_key_<multibase>-<16-hex-suffix>.enc
├── service-did/
│   └── did_key_<multibase>-<16-hex-suffix>.enc
├── issuer-did/
│   └── did_key_<multibase>-<16-hex-suffix>.enc
├── attestation/
│   └── did_key_<multibase>-<16-hex-suffix>.enc
├── host-root/
│   └── seed-<16-hex-suffix>.enc
└── address-key-agreement/
    └── x25519_<hex public key>-<16-hex-suffix>.enc
```

- one namespace subdirectory per class and one `.enc` file per key;
- `.index.lock` is a persistent lock file used for OS advisory locking; it is not deleted after an
  operation, and the OS releases the lock when the file handle closes or the process exits;
- `index.json` is version 2 and records `{ key_id, namespace, algorithm, file, created_at }` for
  signing keys and a secret entry for `HostRoot` items; `created_at` is Unix seconds;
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

`FileKeystore::new(path, password)` creates the namespace directories, validates the index under a
shared OS lock before rejecting an empty password with `InvalidPassword`. The index is revalidated
against its on-disk metadata before every key operation (a metadata-invalidated cache with
singleflight reload), so keys generated or deleted by another `FileKeystore` instance become
visible on the next operation. Keys are decrypted lazily on first use. On load:

1. the index record must exist;
2. the file header namespace and algorithm must match the index;
3. decryption must succeed;
4. the Ed25519 public key must match the `did_key_...` local id when applicable.

Any mismatch is `InvalidKeyFormat` or `InvalidPassword`; it is never silently ignored.

Concurrency and cache semantics:

- index reads use a shared OS advisory lock and index modifications use an exclusive lock on
  `.index.lock`. On Unix this is `flock`; on Windows `share_mode(0)` is exclusive, so the shared
  mode is also exclusive. The wait is bounded and does not steal locks based on age: a timed-out
  acquisition returns an I/O error rather than deleting another holder's lock;
- decrypted keys are cached in memory per `KeyId`. `load`, `sign`, `public_key` and `derive_key`
  re-check the on-disk index before using the cache and remove the entry if the key is no longer
  present. `delete` removes the local cache entry, and `list_keys` prunes entries absent from the
  reloaded index. A key deleted by another instance therefore fails with `KeyNotFound` instead of
  remaining usable through a stale cache;
- `generate` inserts the new keypair into the cache after a successful index write; a failed index
  write removes the key file.

These guarantees are implemented by the built-in `FileKeystore`. Its supported production boundary
is a single-host local file store; it is not an HSM or a multi-host/database store. Argon2id,
file I/O and OS-lock waits are offloaded from async workers. The `FileKeystore::new` constructor
remains synchronous and validates the index at startup. Production or server deployments should
use a host `KeyVault` rather than the built-in `FileKeystore`.

Password files use the shared file policy: on Unix a file readable by group or others is rejected,
files larger than 64 KiB are rejected, and empty files are invalid. `FileKeystore::new` rejects an
empty password, including a direct secret. Non-Unicode environment values are errors. The
interactive prompt is a POC convenience and may echo input.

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
selective-disclosure interoperability section (§19).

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
- BLAKE2b is used for VC hashing (BLAKE2b-256), the `did:peer:1` POC generator hash (BLAKE2b-256)
  and SS58 checksums (BLAKE2b-512). Selective-disclosure hashes use SHA-256 with the
  domain-separated input in §3.7; they are not BLAKE2b hashes.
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
    pub fn canonical_base64url_decode(value: &str) -> Result<Vec<u8>, KeyVaultError>;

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
H = SHA-256(
    "did-sdk/sd/v2\0" ||
    u32be(salt_len) || salt(16 raw bytes) ||
    u32be(name_len) || UTF-8(name) ||
    type_tag || u32be(value_len) || value_bytes
)
```

- `u32be` is an unsigned 32-bit big-endian length in bytes; `name_len` and `value_len` are the
  lengths of the following byte strings;
- `type_tag` is `0` for null, `1` for false, `2` for true, `3` for number, `4` for string, `5` for
  array and `6` for object;
- strings use their raw UTF-8 bytes; numbers use their `serde_json` JSON serialization; arrays and
  objects use compact canonical JSON with object keys sorted; null, false and true have an empty
  `value_bytes`;
- salts are 16-byte CSPRNG values, independent per VC and per attribute; a salt that is not exactly
  16 bytes is rejected by the hash primitives;
- `Disclosure` stores the salt as canonical unpadded base64url. Decoding and verification reject
  padding, non-canonical encodings and decoded lengths other than 16 bytes;
- `_sd` stores the canonical unpadded base64url of `H`; `_sd_alg` is `"sha-256-v2"`;
- `Disclosure` and `_sd` construction live in `did-sdk`; the `keyvault-core` module supplies only
  the salt, encoding and hash primitives. This keeps the primitive in one place and the VC/VP
  model in `did-sdk`.

### 3.8 Signing inputs

`did_sdk::keyvault_core::signing_input` is the single implementation of the shared protocol
signing byte layouts; Host and Provider types also own their `signing_input()` methods. All
functions return the exact bytes to sign; no trailing newline unless stated.

| Function | Purpose | Layout summary |
|---|---|---|
| `issued_vc_v1` | VC issuance and issuer proof | `IssuedVc-v1` + issuer/subject/type/hash |
| `gateway_access_v1` | Host access-challenge signature | `GatewayAccess-v1` + DID/email/challenge |
| `vp_v1` | Ordinary VP | `VP-v1` + holder/challenge/domain/VC hashes |
| `vp_sd_v1` | Selective-disclosure VP | `VP-SD-v1` + holder/challenge/domain/disclosures hash/VC hashes |
| `participant_registration_v1` | Participant registration | `ParticipantRegistration-v1` + fields |
| `operator_rotation_v1` | Operator rotation | `OperatorRotation-v1` + participant/operator/timestamp |
| `controller_did_rotation_v1` | Controller DID rotation | `ControllerDidRotation-v1` + participant/DID/timestamp |
| `delegation_authorization_v1` | Delegated anchoring | `DelegationAuthorization-v1` + VC hash/delegate/operator/timestamp |
| `host_key_binding_v2` | HostKeyBinding | `HostKeyBinding-v2` + profile/host_id/issued_at/valid_from/valid_until/host_root_scheme/host_fingerprint_provider |
| `host_execution_proof_v2` | HostExecutionProof | `HostExecutionProof-v2` + profile/purpose/payload_hash/host_id/host_key_binding_hash/issued_at/nonce |
| `host_trust_roots_v2` | Host trust-roots document | `HostTrustRoots-v2` + host_id + each sorted root did:key |
| `host_identity_status_v1` | chain-owner Host currentness proof | `HostIdentityStatus-v1` + nonce/attested_at/exact status_json |

`HostIdentityAnchorClaim::signing_input()` (in `host::identity_anchor`) defines the
`HostIdentityAnchorClaim-v2` layout, and `HostKeyAgreementBinding::signing_input()` defines the
`HostKeyAgreementBinding-v1` layout. Provider-format claims use
`did_sdk::provider::claims_signing_input`. No host re-implements these layouts.
Application-level payloads and protocol-specific signature headers are not part of this crate;
a consuming protocol defines and verifies its own envelope.

### 3.9 Key derivation

`derive_key` is the KeyVault API that turns a `ServiceDid` signing key into caller-selected
symmetric material:

- `expected_namespace` must be `ServiceDid` and the key must be Ed25519;
- derivation uses HKDF-SHA256 over the Ed25519 private seed with the caller's versioned context;
  a signing output is not a KDF;
- the returned `DerivedSecret` is opaque, non-`Clone`, non-`Debug`, non-`Serialize`, and
  zeroizes on drop;
- the seed is never exported and derived material is not persisted as a new `KeyId`;
- the default trait implementation returns `Unsupported`; `FileKeystore` and `MemoryKeystore`
  implement it;
- fixed derivation vectors are part of the test suite.

`HostKeyAgreement` is a separate, fixed derivation in `did_sdk::host`:
`HKDF-SHA-256(HostKey seed, info = "did-ddk/address-key-agreement/v1")`. It is not a
`derive_key` call and is not an Ed25519→X25519 conversion (§6.6). Address X25519 children use
`derive_x25519` from a `ClientDid` seed (§3.2).

## 4. Keys, DIDs and signatures

### 4.1 Key custody and local DID handles

- Private keys remain in the host `KeyVault`; `did-sdk` never exposes seed or private-key bytes.
- The built-in `FileKeystore` (encrypted files, Argon2id + ChaCha20-Poly1305, namespace
  subdirectories) is the supported single-host local-file `KeyVault` under the local-file trust
  boundary described in §3.5. Hosts requiring a KMS/HSM, HA or shared storage inject their own
  `KeyVault`.
- Local DID operations use the `ClientDid` namespace and Ed25519 keys. A key from another
  namespace or algorithm cannot be attached or used as a local DID.
- `attach_did_key` validates that the supplied DID encodes the public key of the supplied
  `KeyId`, rejects a DID already bound to a different key, and records the host label.
- The host owns directory and naming policy (for example, how keys are grouped by address or
  purpose). `did-sdk` owns the DID/key operations and the injection interface, not that policy.
- A local DID carries an opaque `label`. `did-sdk` never interprets it as an email address,
  account name or role.
- The local DID/key index is a process-local cache. The host can rebuild it after restart from
  its persistent host-owned local DID metadata and `KeyVault` by calling `attach_did_key`.
- A local DID is a key expression. Which Principal controls it is established by host-provided
  binding evidence, not by the DID syntax itself.

### 4.2 DID methods

| Method | Generation and resolution | Offline proof verification | Rotation |
|---|---|---|---|
| `did:key` | Local generation; the public key is encoded in the DID. | Yes | Replace the DID. |
| `did:peer:0` / `did:peer:2` | Local generation using the POC simplified encoding; the key is embedded in the DID. | Yes | Static. |
| `did:peer:1` | Local generation using the POC simplified generator hash; the local document is retained in the SDK cache. | Yes, with the local document. | Static. |
| Non-native methods | Resolved only through the injected `DidResolver`. | Only after the resolver returns the document. | Determined by the method. |

Resolution rules:

- Built-in `did:key`/`did:peer` resolution is local and does not use the network.
- `did:peer:1` requires its local document to be available; without it the peer document cannot be
  reconstructed. The retained document must satisfy the canonical single-key and generator-hash
  checks below.
- The `did:peer:1` document cache is process-local. After restart the host can restore a retained
  document with `register_did_document`; the method validates the canonical single-key document
  and generator hash before caching.
- `DidResolver::resolve_did` returns `Ok(Some(document))` for a handled DID and `Ok(None)` when it
  does not handle the method. An unhandled method is reported as `UnsupportedDidMethod`.
- The base SDK does not silently fetch a non-native DID. A resolver must be supplied explicitly at
  construction.
- `verify_with_did` uses only built-in `did:key`/`did:peer` resolution. VC/VP verification uses the
  built-in resolver first and the injected resolver for non-native DIDs.

`did:peer` is a **proof-of-concept simplified format, not a complete implementation of the DID
Peer standard, and this contract makes no standard-compatibility claim**. The formats are:

- numalgo 0 and 2: `did:peer:<n>z<base58btc(0xED01 || Ed25519 public key)>`. Numalgo 2
  deliberately uses the same simplified encoding as numalgo 0 rather than the standard
  numalgo-2 encoding.
- numalgo 1: `did:peer:1z<base58btc(BLAKE2b-256(generator JSON))>`, where the generator bytes are
  the compact JSON `{"publicKeyMultibase":"<multibase>"}`. The DID is generated from a key and the
  accompanying document is retained locally; the hash is over that generator JSON, not over the
  full DID document. Resolving that DID must recompute the generator hash and reject a mismatched
  or tampered document.

For numalgo 1, the retained document must be the canonical single-key document for its DID:

- `id` equals the DID; `also_known_as` and `service` are empty;
- there is exactly one verification method, with id `{did}#key-1`, type
  `Ed25519VerificationKey2020` (the generated form) or `Ed25519VerificationKey2018`, controller
  equal to the DID, a `publicKeyMultibase` value whose generator hash equals the DID suffix, and
  no `publicKeyJwk`;
- `authentication` and `assertion_method` are each exactly `[{did}#key-1]`.

Extra verification methods, alias/service entries, extra authentication/assertion references,
controller changes and public-key changes are rejected by resolution and by
`register_did_document`. `register_did_document` accepts only `did:peer:1` documents and validates
the canonical document before inserting it into the process-local cache.

These encodings are local to this SDK's POC and must not be treated as portable to a
spec-compliant `did:peer` implementation.

### 4.3 Signing and verification

- `sign_with_did_key(message, ctx)` signs with the active local DID's key.
- `sign_with_did(did, message, ctx)` signs with the selected local DID's key without changing the
  active DID.
- Every signature path first asks the installed handler for confirmation through
  `SignatureRequest { signer_did, purpose, payload_summary, message_digest, message_len, requestor }`.
  `payload_summary` is forwarded from `SigningContext` as an untrusted display hint, `message_digest`
  is the lowercase hex BLAKE2b-256 digest of the exact message bytes, and `message_len` is their
  byte length; the raw message is not passed to the handler. Without an installed handler the call
  fails with `ConfirmationUnavailable`. `UserRejected`, `ConfirmationUnavailable` and `Timeout`
  are distinct contract errors.
- `verify_with_did` returns `Ok(true)`/`Ok(false)` for a valid/invalid signature and returns an
  error when the DID cannot be resolved or the input is otherwise invalid.
- A DID and its key are a pair. Using a key that does not belong to the selected DID, or a key
  from an incompatible namespace, is rejected rather than silently substituting another key.
- VC issuance and VP construction also require confirmation; see §2.5 and §5. Service issuance
  confirms the anchor intent/hash before creating the anchor.

---

## 5. Credential wallet and selective disclosure

### 5.1 VC wallet

| Capability | Contract |
|---|---|
| Issuance | `issue_self_asserted_vc` issues a plain VC; `issue_selective_vc` removes the named claims from the subject and returns the VC plus their `Disclosure` records. Both are async, confirm the issuer, types and subject through `RequestHandler::on_vc_issue` with a `VcIssueRequest`, and fail with `ConfirmationUnavailable` when no handler is installed. Host-profile issuance uses `issue_service_vc` (§5.5.3). |
| Storage | `store_vc`, `store_vc_with_disclosures`, `get_vc`, `get_vc_with_disclosures`, `list_vcs`, `remove_vc` operate on the credential store and are keyed by the content hash. Both store methods return the content-hash key. `store_vc` preserves the existing disclosures for the same VC; a different VC has a different content key and cannot silently replace the stored selective bundle. The old `anchor_id`-keyed accessor is removed without a compatibility path. |
| Attribute discovery | `list_disclosable_attributes(vc_hash)` returns the sorted unique disclosure names currently bound to the stored VC. |
| Presentation | `build_vp` creates an ordinary VP; `build_vp_selective` selects only the requested disclosures and creates an SD VP. Both require confirmation through `RequestHandler::on_vp_request` with a `VpRequest`. |
| Verification | `verify_vc` and `verify_vp` are base capabilities (see §6). |

`store_vc_with_disclosures` verifies that every supplied disclosure matches an `_sd` entry in the
VC and rejects duplicate, unmatched or plaintext-overlapping disclosures before writing the
encrypted envelope. A disclosure name that is also present as a top-level plaintext field of
`credentialSubject` is rejected with `InvalidArgument`; a verifier must never accept two different
values for the same attribute.

`build_vp_selective` runs the same disclosure-grouping preflight that `verify_vp` uses before it
asks for confirmation. It therefore rejects unmatched, duplicate, ambiguous or plaintext-overlapping
disclosures at build time rather than constructing a VP that verification will reject.

### 5.2 Encrypted storage

This section describes the built-in local file credential store. Through the unified store it is
opened at `<store_root>/scopes/<scope>/credentials` with the store password (the same password
that unlocks the KeyVault and documents). Hosts can replace the storage port while retaining the
VC/VP semantics; see §5.5. The standalone fallback (`DID_SDK_VC_STORAGE_PASSWORD` or an
auto-generated `.vc_password`) applies only when a `FileCredentialStore` is constructed directly
with no password; the unified store always supplies its resolved password.

Each wallet file is:

```text
DVCS | version(1) | nonce(12) | ciphertext | tag(16)
```

- ChaCha20-Poly1305 with AAD `DVCS`.
- Wallet files are written atomically and use mode `0600` on Unix.
- The wallet key is derived by Argon2id with the `.vc_meta` salt from the store password. A
  standalone `FileCredentialStore` constructed without a password falls back to
  `DID_SDK_VC_STORAGE_PASSWORD` or an auto-generated `.vc_password` (mode 0600).
- The encrypted envelope contains `{ vc, disclosures }`; disclosures share the VC's encryption
  boundary.
- Plaintext VC files are not accepted: storage reads require a valid `DVCS` envelope. Unreadable,
  malformed or undecryptable stored files are reported as errors rather than skipped.
- First-use credential material is created with `create_new` (never overwriting existing files):
  `.vc_meta` is a 21-byte `DVCM`/version/16-byte-salt file, and `.vc_password` is a random
  base58-encoded password when neither the environment nor the KeyVault password is available.
  Both are created with mode `0600` on Unix. When two processes initialize concurrently, one
  creation wins and the other reads the winner's file after a bounded retry.
- `.vc_password` reads require the private-file policy: mode `0600` on Unix, at most 64 KiB, and a
  non-empty value after trimming trailing line endings. A non-empty `DID_SDK_VC_STORAGE_PASSWORD`
  takes precedence; a non-Unicode value fails with `ConfigError` and an empty value is treated as
  unset. Existing `.vc_password` and `.vc_meta` files are never overwritten.
- If existing VC files are present and `.vc_meta` (or the password file when no password source is
  configured) is missing, initialization fails with `ConfigError` and does not create replacement
  credential material. A `.vc_meta` file with the wrong size or header also fails with
  `ConfigError`.
- VC IDs include a 16-byte CSPRNG nonce. CSPRNG failure for VC IDs, salts, nonces, generated
  passwords, wallet files or key material returns an error (for example `SigningFailed` or
  `ConfigError`) instead of falling back to predictable identifiers.
- The automatic `.vc_password` file and the default local store are client/SDK convenience
  mechanisms, not a shared HSM or multi-process database. A host that needs shared persistence
  injects a `CredentialStore`. Wallet initialization is lazy and blocking Argon2id/file/lock work
  is offloaded from async workers; a host should still prepare the password explicitly for
  predictable startup.

### 5.3 Selective-disclosure VC shape

```json
{
  "credentialSubject": {
    "id": "did:key:zHolder",
    "idCardNumber": "110101...",
    "_sd": ["<hash>", "..."],
    "_sd_alg": "sha-256-v2"
  }
}
```

Mandatory claims stay in plaintext. A disclosable claim is removed from the subject and represented
only by a salted hash in `_sd`. `id` is mandatory and cannot be selected for disclosure.
A disclosure name must not also appear as a top-level plaintext property of `credentialSubject`;
storing, building or verifying such a pair is rejected with `InvalidArgument`. This prevents a VC
from asserting one value in plaintext and another value in a disclosure of the same name.

Hash and disclosure:

```text
Disclosure = [salt, name, value]
H = SHA-256(
    "did-sdk/sd/v2\0" ||
    u32be(salt_len) || salt(16 raw bytes) ||
    u32be(name_len) || UTF-8(name) ||
    type_tag || u32be(value_len) || value_bytes
)
```

- Each VC and each attribute gets an independent 16-byte CSPRNG salt.
- The salt field is the canonical unpadded base64url of those 16 bytes. The canonical encoding is
  enforced when disclosures are stored, presented or verified, so alternate encodings (including
  padded forms) and decoded salts of any length other than 16 bytes are rejected.
- `type_tag` is `0` null, `1` false, `2` true, `3` number, `4` string, `5` array, `6` object;
  arrays and objects use compact canonical JSON with keys sorted.
- `_sd` stores the canonical unpadded base64url of `H`; `_sd_alg` is `"sha-256-v2"`.
- `sha-256-v2` is the only accepted `_sd_alg`; values from the earlier format are rejected.
- Disclosures are not part of the VC body. They are stored in the same encrypted envelope and
  revealed only with the presentation that requests them.

Issuance:

```rust
let (vc, disclosures) =
    sdk.issue_selective_vc(claims, &["name".into(), "gender".into()]).await?;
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
- `build_vp_selective` calls the same `sd::group_disclosures` rule used by `verify_vp` before
  requesting confirmation. Each disclosure must hash to exactly one presented VC, a duplicate name
  in that VC is rejected (`DisclosureDuplicate`), a hash matching multiple VC slots is rejected
  (`DisclosureAmbiguous`), and a name that overlaps plaintext `credentialSubject` is rejected
  (`InvalidArgument`). The builder therefore refuses to construct a VP that fails attribution.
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

`disclosures_hash` is the SHA-256 hex digest of the canonical JSON of the disclosure array:
compact JSON with object keys sorted recursively, and disclosures kept as three-element arrays in
presentation order. `vc_hash` is the BLAKE2b-256 hex digest of the full compact VC JSON (including
its proof, `credentialStatus` (when present) and `anchor_id`). The byte-level contract, including
the order of the VC hashes, is specified in §19.

### 5.4 Privacy boundary

- Prevented: hidden claims appearing in a presentation, forged disclosures, duplicate disclosure
  names within one VC, ambiguous attribution of a disclosure hash across VCs, and dictionary
  attacks against unsalted values.
- Not prevented: linkability across presentations of the same VC, collusion between verifiers, or
  retention of disclosed data by a verifier.
- BBS+ is not part of this contract; it is a separate upgrade path for unlinkability and
  predicates.

### 5.5 Credential storage and host-profile credential extension

#### 5.5.1 Ownership and default implementation

`did-sdk` owns the credential semantics and the credential-store port; the host owns the concrete
persistence backend. This mirrors `KeyVault`: the base defines and uses the interface, while a
host may inject a deployment-specific implementation.

- The base exposes a host-injectable `CredentialStore` port for storing and retrieving encrypted
  `{vc, disclosures}` bundles. `FileCredentialStore` is the built-in local encrypted file
  implementation and the only implementation shipped by the base.
- The base does not ship chain, network or database credential stores. A host that needs
  such storage injects its own store; store errors, corruption and unavailable storage must be
  surfaced rather than silently converted to "no credential".
- The built-in local file store is the default local persistence path. It is lazily
  initialized: constructing `DidSdk` performs no VC-directory creation, `.vc_meta`/
  `.vc_password` creation or Argon2 work until a credential operation needs the store.
- Host `CredentialStore` and status-resolver injection are Rust-only extension points; Python and
  Node bindings use the built-in local file store, consistent with the Rust-only
  `KeyVault`/`DidResolver` injection boundary.

#### 5.5.2 Credential body, storage identity and status references

The following are distinct and must not be overloaded:

- the **credential body**: the W3C VC JSON, including its `proof` and any `credentialStatus`;
- the **storage identity/key**: the handle used by the local `CredentialStore` to retrieve the
  encrypted bundle;
- the **status/anchor reference**: a reference such as `credentialStatus.anchorId` inside the VC
  (or a credential anchor such as an `IssuedVc` anchor) that a host may resolve for validity,
  revocation or expiry.

The base preserves and signs `credentialStatus` like any other VC body content, but performs no
anchor lookup, chain query or status resolution. A host may install a
`CredentialStatusResolver` with `set_credential_status_resolver` and call
`check_credential_status` explicitly; any status claim returned by it is host authority, not part
of the base signature/proof verification. The base verifier never invokes the resolver and never
treats a status reference as proof that a VC exists.

The VC body is a Credential held by its holder; an `AnchorRecord` is a separate public minimal
Credential; an AnchorProof is a Proof, not a Credential. `verify_vc` verifies the VC's proof and
date fields but not the AnchorProof; anchor evidence is verified only through the explicit
§6.3/§6.4 path. A DID in `credentialSubject.id` is a key expression. When the business semantics
of a host-profile credential require an accountable Principal, the host must identify that
Principal through stable fields (for example email, service_id or host_id) or through an
established anchor/binding.

The credential key is the **content hash**: BLAKE2b-256 of the canonical full VC JSON,
including its proof and `credentialStatus` (the existing `vc_hash` semantics). The local file
store uses that key as its file identity (`<key>.json` under the configured `did/vc` directory).
Credential identity is therefore independent from anchor/status references. The former
`anchor_id`-keyed wallet accessor is removed without a compatibility path.

For example, a credential with host-defined `credentialStatus.anchorId` and no top-level
`anchor_id` remains storable and retrievable. The local layout uses content-addressed files under
`did/vc/`; storage identity, file name and status/anchor reference remain three distinct values.

#### 5.5.3 Host-profile W3C VC extension

The base supports host-profile W3C VCs in addition to self-asserted
credentials:

- a host defines the issuer authority, credential type/profile, claims and host policy;
- `did-sdk` provides the VC body, proof/canonicalization, wallet storage, VP/SD construction and
  proof verification;
- issuer-key access and the decision to issue are host responsibilities and pass through the
  configured signer/consent boundary; `did-sdk` does not invent issuer authority;
- the status/anchor reference (for example `credentialStatus.anchorId`) is host-defined and is
  not resolved by the base.

The host-profile issuance API is:

```rust
#[async_trait]
pub trait CredentialIssuer: Send + Sync {
    fn issuer_did(&self) -> &str;
    fn verification_method(&self) -> String; // default: "<issuer>#key-1"
    async fn sign_credential(&self, signing_input: &[u8])
        -> Result<Signature, DidSdkError>;
}

#[async_trait]
pub trait CredentialAnchorProvider: Send + Sync {
    fn anchor_intent(&self) -> AnchorIntent;
    async fn create_anchor(
        &self,
        intent: &AnchorIntent,
        payload_hash: &str,
    ) -> Result<String, DidSdkError>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorIntent {
    pub anchor_type: serde_json::Value,
    pub valid_until: u64,
    pub subject: Option<serde_json::Value>,
    pub public_payload: Option<serde_json::Value>,
    pub service_id: Option<String>,
    pub idempotency_key: Option<String>,
}

pub async fn issue_service_vc(
    &self,
    issuer: Arc<dyn CredentialIssuer>,
    request: ServiceCredentialRequest,
    anchor: Option<Arc<dyn CredentialAnchorProvider>>,
) -> Result<ServiceIssuedCredential, DidSdkError>;
```

The names `ServiceCredentialRequest` and `issue_service_vc` identify this host-profile extension
API; they do not turn did-sdk into a network or external service.

`issue_service_vc` (1) validates issuer, type, subject object and expiration format; (2) splits
the named disclosable claims using SD v2; (3) builds the unsigned VC body with optional
`credentialStatus`; (4) if an anchor provider is supplied, computes the anchor payload hash
(without `proof`/`anchor_id`) and obtains its side-effect-free `AnchorIntent`; (5) calls
`RequestHandler::on_vc_issue` with the final VC fields, including `credentialStatus`,
`anchor_intent`, and `anchor_payload_hash`; (6) only after approval calls
`create_anchor(intent, payload_hash)`, writes `anchor_id`; and (7) signs the issuer proof using
the host signer. `create_anchor` receives the same intent the handler approved. A rejected or
missing handler never calls `create_anchor`; if a later step (for example signer failure) fails
after anchor creation, the host must clean up or revoke the anchor.

A host that wants to enforce `credentialStatus` supplies a `CredentialStatusResolver` and
evaluates it after base proof verification; the base verifier never invokes the resolver and
never treats a status reference as proof that a VC exists.

The extension is a host-profile credential mechanism, not a did-sdk network service. The host
selects the profile, issuer authority, anchor/status semantics and confirmation policy. The
did-sdk owns VC body construction, SD v2 hashing, signing input, proof mechanics and the local
credential store. A host must not duplicate those mechanics outside the extension.

Provider-format credentials such as `ServiceIdentityBinding` v2 and `AuthorityDelegation` v2
are verified through their typed profile/proof surface rather than being forced into the W3C
VC wallet. HostLicense v2 is chain-sdk's Provider credential, not a did-sdk profile.

## 6. Verification

### 6.1 `verify_vc`

`verify_vc`:

1. validates the selective-disclosure structure: an `_sd` array requires `_sd_alg` to be exactly
   `"sha-256-v2"`, and `_sd_alg` without `_sd` is rejected; malformed SD structure returns a
   `DidSdkError` rather than a verification result;
2. resolves the issuer DID through the built-in resolver or the injected `DidResolver`; a resolved
   document must have `document.id` equal to the issuer DID;
3. requires `proof` with type `Ed25519Signature2020`, rejects any other proof type, selects the
   exact verification method named by `proof.verificationMethod`, requires its type to be
   `Ed25519VerificationKey2020` or `Ed25519VerificationKey2018`, requires its controller to equal
   the document's `id`, and requires the method ID to be listed in the document's
   `assertion_method`;
4. verifies the issuer proof over the canonical VC signing input;
5. parses `expirationDate` (when present) and `issuanceDate` as RFC3339 and compares them with the
   current time; an expiration at or before the current instant is expired, and an issuance date
   after the current instant is not yet valid;
6. returns `VcVerificationResult { verified, issuer_resolved, issuer_registered, reason }`.

`verified` is true only when the issuer resolved, the proof verified and both time checks passed.
`reason` is the first failure in the check order above as an `Option<VerificationReason>`.
Unresolved issuers, invalid proof method/type/encoding/signature and invalid or out-of-range dates
are reported through `reason`; structural SD errors are returned as `DidSdkError`. In the base
SDK, `issuer_registered` reflects successful issuer resolution; no registry lookup is performed.
Verification does not fetch anchors, query a chain or consult revocation data. Explicit
host-supplied anchor verification is defined in §6.3 and is not implicit in `verify_vc`.

`Proof.created` is advisory metadata and is not validated by `verify_vc` or `verify_vp`. The
issuer's `IssuedVc-v1` signature does not cover VC proof fields, including `created`, so changing
`created` does not invalidate the issuer signature. A VP's own `proof.created` is not part of the
`vp_v1` or `vp_sd_v1` signing inputs. Those VP inputs hash complete VCs, so they transitively cover
a presented VC's proof metadata, but this does not make `created` issuer-authenticated or safe for
security decisions.

### 6.2 `verify_vp`

`verify_vp(vp, expected_challenge)` performs these checks:

Before proof or disclosure processing, `verify_vp` rejects a VP that exceeds any of these bounds:

- more than 256 VCs (`verifiableCredential`);
- more than 8,192 disclosures (`disclosures`);
- a serialized JSON VP larger than 16 MiB (16,777,216 bytes).

Each rejection is `InvalidArgument` and names the exceeded bound. The limits apply to `verify_vp`;
the VP builders do not enforce them. The checks below then run in order:

1. `vp.challenge` equals `expected_challenge`;
2. the holder DID resolves, the holder proof has type `Ed25519Signature2020`, names the exact
   verification method selected from the holder document with controller and `authentication`
   checks, and verifies over `vp_v1` when `disclosures` is absent or `vp_sd_v1` when it is
   present;
3. each contained VC passes `verify_vc`, including its SD-structure, issuer-resolution, proof,
   assertion-method and date checks;
4. when `disclosures` is present, every disclosure matches an `_sd` entry in exactly one presented
   VC using the same grouping rule as `build_vp_selective`; a hash that matches no VC is
   `DisclosureHashMismatch`, a hash that matches more than one VC is `DisclosureAmbiguous`, a
   duplicate name within the matched VC is `DisclosureDuplicate`, and a name that also appears in
   plaintext at the top level of that VC's `credentialSubject` is `InvalidArgument`; the same
   attribute name may be disclosed from different VCs when each hash resolves to its own VC;
5. the result reports `verified`, `holder_resolved`, per-credential results, per-credential
   `credential_disclosures`, `disclosure_count` and `reason`.

`verified` is true only when the challenge matches, the holder proof and resolution succeed and
every presented VC verifies. Challenge, holder-proof, holder-resolution and credential failures
are reported through the result and its `VerificationReason`; unresolved holder, invalid method or
proof and invalid credentials use `holder_unresolved`, `verification_method_invalid`,
`proof_*`, `challenge_mismatch` and `credential_invalid`. When `disclosures` is absent, no
disclosure attribution is performed, `credential_disclosures` contains one empty vector per VC
and `disclosure_count` is zero. `credential_disclosures` always has the same length and order as
`credentials`.

**Domain responsibility.** `vp.domain` is included in the signed input and is checked as a
non-empty, newline-free field, but `verify_vp` accepts only `expected_challenge` and does not
compare `vp.domain` with any caller-chosen expected domain. A valid signature therefore proves
only that the holder signed the domain carried in the VP. Callers must compare `vp.domain` with
the domain they expect as part of their acceptance decision; without that comparison any
non-empty, newline-free domain supplied by the holder is accepted.

Structural disclosure violations (`DisclosureDuplicate`, `DisclosureHashMismatch`,
`DisclosureAmbiguous`, `SdAlgUnsupported`), plaintext/disclosure overlap (`InvalidArgument`) and
related input errors are returned as `DidSdkError`.

Anchor, revocation and chain-registry checks are not part of `verify_vp`. A host that needs them
applies the explicit anchor verification in §6.3 separately to the verified result.

### 6.3 Anchor evidence verification

The anchor verification layer is pure and host-fed. `AnchorVerifier` runs one fixed order:
proof → lifecycle → claim. The proof stage selects an `AnchorProofVerifier` by proof version; the
default registry contains only `AnchorProofV1Verifier`, which checks version, nonce, signer
membership in `AnchorProofRoots`, the exact signed `anchor_json` under
`AnchorProof-v1\n{nonce}\n{attested_at}\n{anchor_json}`, and the expected anchor id. The signed
JSON is never re-serialized. Failures are `AnchorProofError`.

**`verify_anchor_active`.** Rejects a revoked anchor and an anchor whose non-zero `valid_until`
is at or before the supplied `now`; `valid_until == 0` is permanent.

**`verify_vc_anchor_binding`.** Requires an `IssuedVc` anchor, checks that the VC's top-level
`anchor_id` equals the anchor id, checks that the anchor issuer equals the VC issuer, recomputes
`anchor_payload_hash(vc)`, and compares it with the signed anchor payload hash.

**Host-grounded core Anchor profiles.** The EmailBinding anchor v2 and DomainControl profiles
(`anchor.email-binding/v2`, `anchor.domain-control/v1`) carry `profile`, `issuer_host`,
`issuer_host_proof` and (for the Address profile) `subject_host` in `AnchorRecord`.
`AnchorHostEvidenceClaims::signing_input(profile)` defines the Host proof input
(`AnchorHostEvidence-v1`) over the immutable claim evidence. Registered claim verifiers check
the exact registered profile, subjectHost rule, record subject, Host proof and the type-level
claim. EmailBinding v2 additionally requires
`record.public_payload == {"did", "keyAgreementPublicKey"}` and includes the key in the
`EmailBinding-v2` preimage/payload hash; EmailBinding v1 and `KeyEncryption` are not accepted.
The default `AnchorVerifier` claim registry registers EmailBinding v2, DomainControl v1 and
HostIdentityAnchor v2; `IssuedVc` is an extension accepted only after explicit
`IssuedVcClaimVerifier` registration. Unknown proof versions and claim keys fail closed. The
caller then verifies issuer authority, Host-key currentness and Address HostBinding currentness.
The former public direct-evidence entry points are removed; their replacements inside the
registered verifiers are private claim helpers.

A HostIdentityAnchor v2 claim has `profile`, `host_key_binding` and
`initial_authority_host_bindings` inside the Host-execution-proof envelope. It is initial-only:
the first anchor must carry the initial authority HostBindings that pin the current
HostKeyBinding, and a second initial anchor for the same HostID is rejected by chain-owner.
There is no `previous_anchor_id`, update claim or update signing helper.

Callers must verify VC proof and any issuer/service policy separately. A successful anchor
verification means only that the host-supplied anchor evidence is authentic and bound to the VC;
it is not by itself a complete VC acceptance decision.

### 6.4 AnchorProof trust roots

`AnchorProofRoots` is the only AnchorProof trust input: an any-of set of validated Ed25519
`did:key` signer roots with no source id and no threshold. Insertion and deserialization validate
each root; an empty or untrusted set fails verification closed.

Product clients read the set from the Host's signed `host-trust-roots` document with
`HostRuntime::trust_roots()` or `HostContext::trust_roots()` (see §12).
The document is schema `did-ddk/host-trust-roots/v2` with `host_id`, `root_dids` and `signature`;
the HostID key signs `HostTrustRoots-v2\n{host_id}\n{root_did_1}\n...`. Reading verifies the
document against the HostID and its single HostKeyBinding.
The Host main first-provisions the document from an explicit `TrustRootSource::File(path)` or,
when no File is specified, the compile-time bundle; after that only the stored document is read
and `HostRuntime::replace_trust_roots` (Host main only) replaces the whole signed set. The Host
key is fixed: there is no generation or rotation and no predecessor re-sign path. The compiled
bundle is release-engineering input; the public fixture root is compiled only for tests or the
explicit `development-chain-owner-roots` feature. See §20.

Host currentness uses the same `AnchorProofRoots` set, without a source id; its signer check
fails with `HostCurrentnessError::UntrustedSigner { signer }`. The removed source-bound trust
store and built-in trust-domain APIs have no replacement: there is no runtime string root or
source selector. Different proof schemes (for example future distributed-ledger proofs) require
a separate `AnchorProofVerifier` behind the same anchor-record/VC-binding boundary.
`host::currentness` exposes `verify_host_identity_status_proof`,
`verify_current_active_host_identity`, `verify_host_execution_against_status` and
`verify_current_host_execution` over the v2 `HostIdentityStatus` (`host.identity-status/v2`:
`host_id`, `host_key_binding_hash`, `current_anchor_id`, status, issued/valid times). It has no
generation pin.

### 6.5 Host context and HostBinding issuance

`HostRuntime` is the single Host identity implementation. A Host main runtime is created with
`initialize_main_with_store` / `initialize_main_with_store_and_trust_roots` and reopened with
`open_main_with_store`; it uses the Host-scope `DidStore`, persists `HostState` as the
`host-state/current` document (`did-ddk/host-state/v2`: `schema`, `host_id`, one
`host_key_binding`, `host_root_scheme`, optional `host_instance_id`) and stores the HostSeed as
the `HostRoot` secret `host-root/seed`. `host_initialized`, `host_trust_roots` and
`host_current_identity` (each taking `host_home` and the Host-scope store) are read-only helpers. Missing or corrupt
state never creates a Host implicitly.

`HostContext` is the process-level Host signing capability. It is obtained only from
`HostRuntime::context()` and exposes `host_id`, `host_home`, `is_main`,
`current_host_key_binding()`, `host_ref()`, `trust_roots()`, `host_key_agreement_binding()`,
`open_host_license_delivery(envelope)`, `sign_current(payload)` and
`sign_execution(purpose, payload)`. A child context signs with the inherited HostKey and reports
`is_main() == false`; its `trust_roots()` read fails because it has no store. A child session is
issued with `HostRuntime::issue_child_session` / `HostChildSession` and rebuilt with
`HostRuntime::from_child_session`; it carries a HostKey signing seed (never HostSeed) and cannot
read or replace trust roots. `HostContext` never exposes HostSeed or HostState mutation, and
there is no rotation API.

HostIdentityAnchor v2 is initial-only. The Host-signed claim has `profile`,
`host_key_binding` and required `initial_authority_host_bindings`; the Host proof uses purpose
`host.identity-anchor` over the `HostIdentityAnchorClaim-v2` claim bytes.
`HostContext::sign_initial_host_identity_anchor` is the only anchor signing method. There is no
`sign_host_identity_anchor_update`, no previous-anchor continuity and no updated-key anchor.

`accept_principal_host_binding(host, claims)` signs a proposed claim set with the bound Host.
`issue_principal_host_binding(authority_host, authority, claims, host_acceptance)` signs and
assembles a `PrincipalHostBinding` using the built-in `did:key-ed25519-v1` authority proof after
checking issuer/issuerHost, the bound Host acceptance proof and initial-HKB pin structure. Products
still implement `HostBindingAuthoritySigner`, authority role/registry policy, storage and
revocation. See §15 and §12.

### 6.6 HostKeyAgreement and HostLicense v2 delivery

`host.key-agreement/v1` (`HostKeyAgreementBinding`) is a Host-signed publication of the Host's
X25519 agreement public key. Fields: `profile`, `host_id`, `host_key_binding_hash`,
`key_agreement_public_key` (32 bytes), `issued_at`, optional `valid_until` and `signature`.
`verify_self()` checks the Ed25519 signature by the HostID key; `is_valid_at(now)` checks
`issued_at <= now < valid_until` when a validity end is present.

The agreement secret is the 32-byte X25519 secret
`HKDF-SHA-256(HostKey seed, info = "did-ddk/address-key-agreement/v1")`. It is not an
Ed25519→X25519 conversion and does not go through `KeyVault::derive_key`.
`host_key_agreement_secret` / `host_key_agreement_public` expose the derivation;
`sign_host_key_agreement_binding` signs a binding; `HostContext::host_key_agreement_binding()`
publishes the current binding bound to the current HostRef. `HostKeyAgreementBinding::signing_input`
uses the `HostKeyAgreementBinding-v1` layout.

`host.license-delivery/v1` (`HostLicenseDeliveryEnvelope`) is the HostID-targeted encrypted
HostLicense v2 delivery carrier. Fields: `profile`, `recipient_host_id`,
`recipient_host_key_binding_hash`, `recipient_key_agreement_public_key`,
`ephemeral_public_key`, `nonce` (96-bit, hex) and `ciphertext` (hex).
`seal_host_license_delivery(binding, plaintext)` verifies the binding and its validity window,
generates an ephemeral X25519 key, derives the delivery key with HKDF-SHA-256 over the ECDH
shared secret (info `did-ddk/host-license-delivery/v1`), and encrypts with ChaCha20-Poly1305
using the random nonce and an AAD that binds `recipient_host_id`,
`recipient_host_key_binding_hash`, `recipient_key_agreement_public_key`, `ephemeral_public_key`
and `nonce` (domain `HostLicenseDelivery-v1`). `open_host_license_delivery` and
`HostContext::open_host_license_delivery` check `profile`, the recipient HostID and
HostKeyBinding hash, the agreement public key, nonce and ECDH, then decrypt; any mismatch or
authentication failure is `InvalidArgument`.

HostLicense v2 itself is not a did-sdk type: chain-sdk defines and verifies
`credential.host-license/v2` (grant `credential.host-license-grant/v2`) with a ServiceID
did:web issuer method under role `issuer` / scope `mail`. The did-sdk `HostLicense` v1,
`HostLicenseIssuerBinding` and grant families are retired. did-sdk owns only the recipient
`HostKeyAgreementBinding` and `host.license-delivery/v1` boundary.

### 6.7 Credential profile registry

`ProfileRegistry::CORE` is the static catalog of implemented owner-approved core credential
profiles. It currently registers all eight core profiles:

- `host.key-binding/v2` — HostKeyBinding, Provider VC, subject Host, issuer authority Host self,
  subjectHost Required;
- `host.principal-binding/v2` — PrincipalHostBinding, Provider VC, subject HostedPrincipal, issuer
  authority Principal authority, subjectHost BoundByHostBinding;
- `host.identity-anchor/v2` — HostIdentityAnchor, Anchor claim, subject Host, issuer authority Host
  self, subjectHost Required.
- `credential.service-identity-binding/v2` — ServiceIdentityBinding, Provider VC, subject Service,
  issuer authority ChainOwner authority, subjectHost AnyActiveHostBinding.
- `credential.email-binding-vc/v1` — EmailBindingVC, W3C VC, subject Address, issuer authority
  Gateway Service, subjectHost BoundByHostBinding.
- `anchor.email-binding/v2` — EmailBinding anchor v2, Anchor claim, subject Address, issuer
  authority Gateway Service, subjectHost BoundByHostBinding, `public_payload` carries
  `did` + `keyAgreementPublicKey`.
- `anchor.domain-control/v1` — DomainControl, Anchor claim, subject Resource, issuer authority
  Gateway Service, subjectHost Forbidden.
- `credential.authority-delegation/v2` — AuthorityDelegation, Provider VC, subject HostedPrincipal,
  issuer authority ChainOwner governance, subjectHost AnyActiveHostBinding; owner-selected B
  semantics.

Profiles are registered by exact on-wire profile/version string. `lookup`, `for_kind` and
`matches` reject unregistered, wrong-version and wrong-kind profile strings. HostKeyBinding,
PrincipalHostBinding, HostIdentityAnchor, ServiceIdentityBinding, EmailBindingVC and the
registered `AnchorVerifier` claim verifiers check their profile through this registry. The IDs/
versions and metadata of all eight core profiles are frozen in
§17; all eight core profiles are registered and all extension
profiles are not. The AuthorityDelegation v2 merge decision is resolved to option B (stable
participant upgrade) and the wire is frozen in §17. HostLicense v2 is not part of the did-sdk
registry; it is chain-sdk's profile (§6.6). See §16 for the registry API and catalog.

---

## 7. Credential hashes and authorization declarations

### 7.1 VC hash functions

Exported at the crate root:

| Function | Drops `proof` | Drops `anchor_id` | Drops `host_proof` | Returns |
|---|---|---|---|---|
| `vc_hash_without_proof` | yes | no | yes | lowercase hex (64 chars, no prefix) |
| `vc_hash` | no | no | no | lowercase hex (64 chars, no prefix) |
| `anchor_payload_hash` | yes | yes | yes | `blake2b:<lowercase hex>` |

All three hash compact `serde_json::to_vec` output with BLAKE2b-256. Field order is fixed by the
`VerifiableCredential` struct. All three serialize a present `credentialStatus` field; the issuer
proof covers it, and `vc_hash` (including proof and `credentialStatus`) is the credential-store
key described in §5.5. The proof-removal views also omit the optional separate `host_proof`; only
the full `vc_hash` serialization covers it. `anchor_payload_hash` is the anchor payload hash; the issuer and holder
signatures use the per-VC hashes as specified below. These VC and anchor hashes remain
BLAKE2b-256; they are distinct from the selective-disclosure attribute hash, which uses SHA-256
with the domain-separated input in §3.7.

Authorization APIs use distinct hash forms:

- `sign_issue_authorization` accepts only an unprefixed 64-character lowercase hex `vc_hash`;
- `anchor_payload_hash` returns `blake2b:<64 lowercase hex>`, and
  `sign_delegation_authorization` plus `DelegationAuthorization::to_bytes`, `from_bytes` and
  `verify` require that prefixed form;
- malformed lengths, uppercase hex, missing or extra prefixes and newline-containing values are
  rejected with `InvalidArgument`.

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
active local DID's key and returns the raw signature. It requires confirmation through
`RequestHandler::on_authorization_request`; a missing handler returns `ConfirmationUnavailable`
and a rejection returns `UserRejected`. The `timestamp` argument is not part of `IssuedVc-v1` and
is not a replay-binding field. Adding time binding requires a new signing-object identifier; the
existing layout must not be modified in place. `subject_did` must satisfy the DID validation
contract and `vc_hash` must be unprefixed lowercase hex (§7.1).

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
- requires `vc_hash` in `blake2b:<64 lowercase hex>` form;
- requires `delegate_did` to satisfy the DID validation contract, `delegate_operator` to be a
  valid SS58 address, and `timestamp > 0`;
- requires confirmation through `RequestHandler::on_authorization_request`; a missing handler
  returns `ConfirmationUnavailable` and rejection returns `UserRejected`;
- returns a `DelegationAuthorization` with `signer_did` and `signature`.

DID fields validated by the authorization APIs must have the form
`did:<method>:<identifier>`, where `<method>` is one or more lowercase ASCII letters or digits,
`<identifier>` is non-empty and may contain additional `:` separators, and the value contains no
whitespace. These checks are syntactic; DID resolution is a separate operation.
`DelegationAuthorization` applies the same hash, DID and SS58 validation, and additionally requires
`signer_did` to be a `did:key`.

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
let (vc, disclosures) = sdk.issue_selective_vc(claims, &["name".into()]).await?;
sdk.store_vc_with_disclosures(vc.clone(), disclosures).await?;
let vc_hash = did_sdk::anchor_payload_hash(&vc)?;
let authorization = sdk
    .sign_delegation_authorization(
        &vc_hash,
        "did:web:delegate.example.com",
        "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
        now,
    )
    .await?;
```

The receiving delegate independently recomputes `anchor_payload_hash` and verifies the signature
with `signer_did`.

---

## 8. Configuration and construction

### 8.1 Configuration

The configuration contains no deployment mode, profile or remote-backend fields:

```rust
impl DidSdkConfig {
    pub fn from_toml_file(path: impl AsRef<std::path::Path>) -> Result<Self, DidSdkError>;
    pub fn from_toml_str(text: &str) -> Result<Self, DidSdkError>;
}
```

Both loaders expect the top-level `[did_sdk]` table shown below. A missing file, malformed TOML or
missing `[did_sdk]` table returns `DidSdkError::ConfigError`. Unknown fields at the top level or in
`[did_sdk]` are rejected with `DidSdkError::ConfigError` rather than ignored, so misspelled
configuration keys cannot silently fall back to defaults. The old separate `vc_storage_path` field
and `[did_sdk.key_vault]` table are not accepted.

```toml
[did_sdk]
store_root = "./did-store"
# store_scope = "<64 lowercase hex>"   # optional; StoreScope::default_client() otherwise
key_vault_scheme = "file-keystore"     # file-keystore | memory-keystore
password_env = "DID_SDK_STORE_PASSWORD"
password_file = "./store.password"
allow_auto_generate_password = true
password_prompt = false
```

`store_root` plus `store_scope` select one owner scope of the unified store
(`<store_root>/scopes/<scope>/{keys,credentials,documents}`; `DidSdkConfig::store_config()`
returns the `StoreConfig`). One password source unlocks all three ports: `resolved_password` in
code, otherwise `password_prompt` when enabled, then `password_env`, `password_file`, or an
auto-generated password file. `allow_auto_generate_password` never mints a new password when the store
manifest already exists; a missing password for an existing store fails with `ConfigError`.
`key_vault_scheme` selects the built-in file KeyVault (default) or the in-memory
`memory-keystore`; credentials and documents always use the built-in encrypted file ports.
`StoreScope::for_label` derives a stable owner scope from a label; omitted `store_scope` uses
the fixed `StoreScope::default_client()` client scope.

Host-supplied `KeyVault` and `CredentialStore` implementations are injected through the
constructors. The configuration file only configures the built-in local store. A complete
repository example is [did-sdk.toml.example](../did-sdk.toml.example).

### 8.2 Factories

```rust
pub fn build_did_sdk(cfg: &DidSdkConfig) -> Result<Arc<DidSdk>, DidSdkError>;
pub fn build_did_sdk_with_vault(
    cfg: &DidSdkConfig, vault: Arc<dyn KeyVault>,
) -> Result<Arc<DidSdk>, DidSdkError>;
pub fn build_did_sdk_with_vault_and_resolver(
    cfg: &DidSdkConfig, vault: Arc<dyn KeyVault>, resolver: Arc<dyn DidResolver>,
) -> Result<Arc<DidSdk>, DidSdkError>;
pub fn build_did_sdk_with_vault_and_credential_store(
    cfg: &DidSdkConfig,
    vault: Arc<dyn KeyVault>,
    credential_store: Arc<dyn CredentialStore>,
) -> Result<Arc<DidSdk>, DidSdkError>;
pub fn build_did_sdk_with_vault_credential_store_and_resolver(
    cfg: &DidSdkConfig,
    vault: Arc<dyn KeyVault>,
    credential_store: Arc<dyn CredentialStore>,
    resolver: Arc<dyn DidResolver>,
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
remote resolver. The two `credential_store` variants replace the built-in local file credential
port; `build_did_sdk` and the other factories use `FileCredentialStore` at
`<store_root>/scopes/<store_scope>/credentials` with the store password. Every factory opens a
`DidStore` for `store_config()` and loads its `did-document` documents, so did:peer:1 documents
persist through the ordinary builder path as well as through `DidSdk::from_store`.
Credential-status resolvers are installed on the runtime instance with
`set_credential_status_resolver`.

### 8.3 Distribution

One base SDK package and its bindings expose the single `DidSdk` surface. There is no
mode-specific runtime or separate client/server capability profile. Bindings preserve the same
semantics and stable error distinctions as the Rust API.

**Binding scope.** Bindings expose the DID, VC wallet, selective-disclosure, verification,
authorization and retained-document registration APIs: Rust `register_did_document`, Python
`register_did_document`, Node `registerDidDocument`. The following remain **Rust-only** and are not
exposed by either binding:

- host `KeyVault` and `DidResolver` injection. Bindings use the built-in
  `FileKeystore`/`MemoryKeystore` selection and built-in DID resolution; only the configuration
  overrides exposed by each binding apply.
- `issue_service_vc`, `CredentialIssuer`, `CredentialAnchorProvider`, `CredentialStatusResolver`,
  `set_credential_status_resolver` and `check_credential_status`. Bindings expose self-asserted,
  selective and verification APIs, but host-profile issuance and host status resolution are
  Rust-only.
- `AnchorVerifier`, claim-verifier registration and issuer/authority policy. The bindings expose
  the HostRuntime trust-root read/replace methods and explicit lifecycle and VC-binding helpers
  (`verifyAnchorActive` / `verify_vc_anchor_binding`) but no `AnchorVerifier`; no production
  roots are built into the bindings.
- `HostKeyAgreement` binding publication, `seal_host_license_delivery`,
  `open_host_license_delivery` and the `HostContext` agreement/delivery methods. The Rust Host
  and `did_sdk::host` APIs are the only current surface for these.
- host `CredentialStore` injection. Bindings use the built-in local file credential store; only
  the Rust API exposes store injection.

The bindings additionally expose deterministic Host/profile signing-input helpers used by the
cross-language golden vectors: Node `DidSdk.providerCredentialClaimsV1Bytes(profile, claims)` and
`DidSdk.anchorHostEvidenceV1Bytes(profile, claims)`; Python
`DidSdk.provider_credential_claims_v1_bytes(profile, claims)` and
`DidSdk.anchor_host_evidence_v1_bytes(profile, claims)`. They call the Rust canonical signing-input
implementations and authenticate no Host or issuer. Host/profile issuance and verification remain
Rust-only.

The bindings expose the process Host handle with explicit lifecycle: Node
`HostRuntime.initializeMain(hostHome, config?, trustRootsFile?)` /
`HostRuntime.openMain(hostHome, config?)` and
Python `HostRuntime.initialize_main(host_home, trust_roots_file=None, **overrides)` /
`HostRuntime.open_main(host_home, **overrides)`. The optional config opens the Host scope
`DidStore` (storeRoot/password etc.); the Host scope is always derived as
`StoreScope::for_host_home(host_home)`. The optional trust-roots file is a JSON array of Ed25519
`did:key` signer DIDs for first provisioning; without it the compile-time bundle is used. The
returned handle exposes
`hostId`/`host_id`, `hostHome`/`host_home`, `isMain`/`is_main`, `hostRef`, `info`,
`signCurrent`/`sign_current` and `signExecution`/`sign_execution`; the verified Host trust-root
set is exposed as `trustRoots()`/`trust_roots()` and a Host main handle can
`replaceTrustRoots(rootDids)` / `replace_trust_roots(root_dids)` to atomically replace the whole
set with a HostID-signed document. There is no `hostDid`/`host_did`, `rotate()` or generation
surface.
`issueChildSession`/`issue_child_session` returns the sensitive HostKey-seed-bearing
child-session payload and `HostRuntime.fromChildSession`/`from_child_session` constructs an
inheriting child handle (same HostID and HostKeyBinding, `isMain == false`; child handles cannot
read or replace trust roots). Both initial factories return an awaitable; missing/corrupt state
never creates a Host, and no binding constructs a Host implicitly. HostContext-consuming issuance
of PrincipalHostBinding, ServiceIdentityBinding v2 and AuthorityDelegation v2 is exposed through
the HostRuntime handle, and EmailBindingVC issuance is exposed on DidSdk with an issuer Host
handle. HostLicense v2 is not a did-sdk binding surface.

HostRuntime handles also expose the Host-side acceptance and initial-anchor signing:
`acceptPrincipalHostBinding`/`accept_principal_host_binding` signs proposed PrincipalHostBinding
claims; `signInitialHostIdentityAnchor`/`sign_initial_host_identity_anchor` produces an initial
HostIdentityAnchor v2 body. There is no `signHostIdentityAnchorUpdate` or update-anchor flow.
Authority-side HostBinding issuance is exposed through
`issuePrincipalHostBinding`/`issue_principal_host_binding`; authority role/registry checks,
authority lifecycle and chain-owner submission remain caller responsibilities.
`DidSdk.principalHostBindingHash` / `principal_host_binding_hash` returns the immutable
PrincipalHostBinding claims hash.

Anchor lifecycle and VC-binding helpers remain available in the bindings:

- Node `DidSdk.verifyAnchorActive`, `verifyVcAnchorBinding`;
- Python `DidSdk.verify_anchor_active`, `verify_vc_anchor_binding`.

They accept anchor/VC JSON and throw `InvalidArgument` on failure (Node error code
`InvalidArgument`; Python `InvalidArgumentError`). These helpers do not verify AnchorProofs,
or check issuer authority/currentness; `AnchorVerifier` remains Rust-only. The HostRuntime
trust-root accessors read the verified Host document but are not an anchor verifier.

ServiceIdentityBinding provider credentials are verifiable through Node
`DidSdk.verifyServiceIdentityBinding` / `isServiceIdentityBindingActive` and Python
`DidSdk.verify_service_identity_binding` / `is_service_identity_binding_active`. Proof
verification checks shape, authority signature and issuer Host proof; authority role/HostBinding
policy and Host-key currentness remain caller checks, while the active helper applies the claim
validity window only.

For Node/TypeScript, `wrapper.js` is the package entry point and the public API. `package.json`
exports only the package root (and `package.json`), so package-subpath loading of `index.js` is
blocked. Directly loading the native `index.js` by file path still bypasses the safe handler
wrapper and constructor/static error normalization; it is not a supported public surface.

**Confirmation callbacks.** Every binding must expose handlers for all four request events,
including `vc_issue`. Python installs them with `set_request_handler(callback)`; Node installs them
with `setRequestHandler(callback)`. No binding installs `AutoConfirmHandler` or another permissive
default. Without an installed callback, consent-bearing operations fail closed with
`ConfirmationUnavailable` (Python `ConfirmationUnavailableError`, Node `code` is
`"ConfirmationUnavailable"`). Callbacks receive one event object and return `true`/`false` or
`{approved: bool, reason?: string}`. A valid denial (`false` or `approved: false`) is
`UserRejected`; it is distinct from the absence of a handler and from a callback failure.

Handler failures are **not** user denials:

- Node's public wrapper wraps the host callback in a safe synchronous adapter. An exception,
  `undefined`, a Promise/async result, a non-boolean `approved`, a non-null/non-string `reason`, a
  BigInt or another invalid return shape or getter failure is reported as `SigningFailed`
  (`err.code === "SigningFailed"`), never `UserRejected`; `null`/`undefined` `reason` values are
  treated as an omitted reason. The operation fails closed without aborting the process. Node
  callbacks must return synchronously; returning a Promise is not supported. `setRequestHandler`
  unrefs its native callback handle so an installed handler does not keep the Node event loop
  alive after pending SDK calls finish.
- Python invokes the callback synchronously while holding the GIL. An exception or invalid return
  value becomes a generic `DidSdkError` base-class exception, not `UserRejectedError`. Python
  callbacks must not return coroutines, and should not block on futures from the same SDK while
  the callback is running.

When no signing context is supplied, both bindings default the signing purpose to `"sign"` and
`payload_summary` to the empty string. A supplied `payload_summary` is forwarded as the
caller-supplied display hint described in §2.5.

**Binding handler event fields.** Rust callbacks receive the typed request structs; bindings pass
the following flat event objects. Python uses snake_case keys, and an absent signature `requestor`
is serialized as `None`; Node uses camelCase fields and omits absent optional fields. Nested
credential, disclosure and `values` objects retain their serialized field names.

| Event `type` | Python event keys | Node event fields |
|---|---|---|
| `challenge` | `type`, `signer_did`, `purpose`, `payload_summary`, `message_digest`, `message_len`, `requestor` | `type`, `signerDid`, `purpose`, `payloadSummary`, `messageDigest`, `messageLen`, `requestor` |
| `vp_request` | `type`, `holder`, `challenge`, `domain`, `credential_types`, `credentials`, `disclosures` | `type`, `holder`, `challenge`, `domain`, `credentialTypes`, `credentials`, `disclosures` |
| `authorization_request` | `type`, `fields`, `purpose`, `requestor`, `values` | `type`, `fields`, `purpose`, `requestor`, `values` |
| `vc_issue` | `type`, `issuer`, `credential_types`, `credential_subject`, `claims`, `disclosures`, `credential_status`, `anchor_intent`, `anchor_payload_hash` | `type`, `issuer`, `credentialTypes`, `credentialSubject`, `claims`, `disclosures`, `credentialStatus`, `anchorIntent`, `anchorPayloadHash` |

Node `messageLen` is a JavaScript number (the native event field is an `f64`); Python `message_len`
is an integer. The field meanings are those of the corresponding Rust request in §2.5.

**Binding errors.**

- Python exposes `DidSdkError` (base), `UserRejectedError`, `NotFoundError`,
  `ConfirmationUnavailableError`, `InvalidPasswordError`, `InvalidKeyFormatError`,
  `DecryptionFailedError`, `KeystoreLockedError`, `DisclosureHashMismatchError`,
  `DisclosureDuplicateError`, `DisclosureAmbiguousError`, `DisclosureMissingError` and
  `SdAlgUnsupportedError` as subclasses of `DidSdkError`, plus `InvalidArgumentError`, which
  inherits `ValueError` rather than `DidSdkError`. `NotFoundError` covers `KeyNotFound` and
  `VcNotFound`; `InvalidArgumentError` covers `InvalidArgument`,
  `UnsupportedDidMethod` and `DidResolutionFailed`; the remaining variants use their named
  subclasses where present and the `DidSdkError` base otherwise.
- Node exposes stable `err.code` values on instance methods, the constructor and static helpers:
  `UserRejected`, `SigningFailed`, `ConfirmationUnavailable`, `InvalidPassword`, `InvalidKeyFormat`,
  `DecryptionFailed`, `KeystoreLocked`, `NotFound`, `DisclosureHashMismatch`,
  `DisclosureDuplicate`, `DisclosureAmbiguous`, `DisclosureMissing`, `SdAlgUnsupported`,
  `InvalidArgument`, with `DidSdkError` as the fallback. Unknown constructor override keys are
  rejected with a TypeError whose `code` is `"InvalidArgument"`; constructor and static-method
  failures receive the same normalization as instance calls.

The TOML loaders reject unknown fields as described in §8.1; Python already rejects unknown
constructor overrides, and Node rejects them in its public wrapper. The built-in FileKeystore and
local FileCredentialStore are supported single-host local-file components under the boundaries in
§3.5 and §5.2; the remaining POC encodings are those called out separately (for example
`did:peer`).

---

## 9. Security invariants

| Invariant | Requirement |
|---|---|
| Key isolation | Private keys never leave the host `KeyVault`; no export API exists. |
| Namespace and algorithm gate | Local DID signing and key attachment use the expected namespace and Ed25519 algorithm. |
| Extension namespaces | `ServiceDid`, `IssuerDid` and `Attestation` are independent host-selected signing classes and cannot reuse client, participant, chain-account or each other's keys. `HostRoot` is secret-only (HostSeed) and cannot sign; `AddressKeyAgreement` is derived-only. |
| Vault file integrity | Namespace, algorithm, index record and file header must agree before a key is used. |
| Vault concurrency | FileKeystore uses OS advisory locks, reloads the disk index for key operations, and invalidates cached keys removed from disk; no age-based stale lock stealing. |
| Password handling | Password sources are env, file, auto-generated file or prompt; password files enforce private permissions and bounded size, empty KeyVault passwords are rejected, and passwords are never written to configuration or logs. |
| Key derivation | `derive_key` accepts only `ServiceDid` / Ed25519, returns an opaque zeroizing secret and never exports the seed. HostKeyAgreement's fixed HKDF-SHA-256 child of the HostKey seed is not a `derive_key` call and is not an Ed25519→X25519 conversion. |
| Signing-input authority | `keyvault_core::signing_input` and the owning Host/Provider `signing_input()` methods define the protocol signing byte layouts; hosts do not reimplement them. |
| User confirmation | Signature, VC issuance, VP and authorization requests require an installed handler and carry the structured data they approve; a missing handler is `ConfirmationUnavailable`, a valid denial is `UserRejected`, handler failures are not denials, and `AutoConfirmHandler` is explicit opt-in only. |
| Consent data | Signature confirmation includes the signer, message digest and length; VP confirmation includes holder, challenge, domain, full credentials and disclosures; authorization confirmation includes actual signed values; VC-issue confirmation includes original claims, derived disclosures, and the anchor intent/payload hash that would be committed. |
| Proof metadata | `proof.created` is advisory and not checked by verification; VC issuer signatures exclude proof fields and a VP's own `proof.created` is outside its signing input. |
| Verification-method selection | VC and VP proofs must name the exact document verification method and satisfy controller and purpose checks; unknown proof types are rejected. |
| VP domain | The VP domain is signed and must be compared with the expected domain by the caller; `verify_vp` does not enforce an expected domain. |
| VP bounds | `verify_vp` rejects more than 256 VCs, more than 8,192 disclosures or a serialized VP larger than 16 MiB. |
| Disclosure attribution | Each disclosure hash must resolve to exactly one presented VC; a duplicate name within a VC, an ambiguous hash or a name also present in plaintext `credentialSubject` is rejected. |
| SD salt canonicality | Disclosure salts are 16 CSPRNG bytes encoded as canonical unpadded base64url; malformed, non-canonical or wrong-length salts are rejected. |
| Wallet initialization | First-run `.vc_password`/`.vc_meta` creation is create-new, private and race-safe; missing `.vc_meta`, or required `.vc_password` when no other password source exists, fails closed with existing VC files. |
| Entropy | CSPRNG failure is an error; VC IDs, salts, nonces, passwords and keys never fall back to predictable values. |
| No hidden network | Built-in DID resolution, VC verification and VP verification perform no network or chain access. |
| No chain client | The SDK fetches no anchors, submits no extrinsics, hosts no endpoint and provides no chain or network service; it may verify host-supplied anchor evidence. Key namespaces are host-selected. |
| Anchor evidence | A host-supplied `AnchorEvidence` is accepted only after `AnchorVerifier`'s fixed proof → lifecycle → claim sequence against the supplied roots; unknown versions/claims fail closed; no network fetch or implicit execution is involved. |
| Anchor trust roots | `AnchorProofRoots` is the any-of `did:key` set read from the Host's signed `host-trust-roots` document; empty or invalid roots fail closed, and neither proof data nor a network response can select roots. The compiled bundle is first-provisioning input only; production roots are release-injected, test roots require `cfg(test)` or the explicit development feature. |
| Host identity | HostID is the Ed25519 `did:key` of one fixed HostKey. A Host has one self-signed HostKeyBinding v2; HostExecutionProof v2 and HostRef are bound to that HostID and HostKeyBinding hash; HostIdentityAnchor v2 is initial-only. There is no generation, rotation, previous-anchor chain or duplicate host_did field. |
| Host key agreement | `HostKeyAgreementBinding` is signed by the HostID key and binds the HKDF-derived X25519 public key to `host_id` and the current HostKeyBinding hash; the secret derivation uses info `did-ddk/address-key-agreement/v1`, not Ed25519→X25519 conversion. |
| HostLicense delivery | `host.license-delivery/v1` uses ephemeral X25519 ECDH, HKDF-SHA-256 and ChaCha20-Poly1305; the AAD binds recipient HostID, HostKeyBinding hash, agreement key, ephemeral key and nonce. |
| VC confidentiality | VC and disclosures are held in the same `DVCS` encryption envelope. |
| SD proof binding | `vp_sd_v1` covers the holder, challenge, domain, disclosures hash and every VC hash. |
| Delegation binding | `DelegationAuthorization-v1` covers `vc_hash`, `delegate_did`, `delegate_operator` and `timestamp`. |
| Explicit signer | The signer DID is selected explicitly; a mismatched key or namespace is rejected. |

---

## 10. Retired interfaces

The following interfaces are retired and are not part of the current did-sdk contract. They
are named only so existing references can be recognized; no compatibility API is implied.

- **Self Identity**: `SelfIdentity`, `SelfIdentityManager`, `SelfIdentityStateStore`,
  `SelfIdentityBindingProvider`, `SelfIdentityStateConflict` and the other `SelfIdentity*`
  errors. Removed; Host identity is only `HostRuntime` / `HostContext`.
- **ActorContext**: `ActorContext`, `PrincipalRef`, `RoleRef`, `PrincipalHostBindingRef` and
  `ActorRoleAuthorizer`, plus `HostRuntime.verifyActorContext` / `verify_actor_context`.
  Removed.
- **HostDID generation and rotation**: a separate `host_did` field, HostKeyBinding generations,
  `previous_anchor_id`, update HostIdentityAnchor flows, `rotate()` and
  `sign_host_identity_anchor_update`. Removed; HostID is one fixed Ed25519 `did:key` and a Host
  has one HostKeyBinding. Replacing the HostKey means a new HostID, not a continuity proof.
- **Pre-v8 Host wire**: HostKeyBinding v1, HostExecutionProof v1, HostIdentityAnchor v1 update
  anchors and the `HostDid` / `host-did/` key namespace. Replaced by the v2 wire and the
  secret-only HostRoot namespace (§3.2, §6.5).
- **did-sdk HostLicense v1**: `HostLicense`, `HostLicenseIssuerBinding`,
  `HostLicenseGrant`, the v1 grant helpers and the did-sdk FFI for them. Retired; current
  HostLicense is chain-sdk's `credential.host-license/v2` /
  `credential.host-license-grant/v2`, and did-sdk keeps only HostKeyAgreement and
  `host.license-delivery/v1` (§6.6).
- **Scalar trust roots**: `attestation_trust_root` configuration and source-bound trust
  selectors. Removed; the single source is the Host-signed `host-trust-roots` document.

## 11. Contract maintenance

Conformance is enforced by the Rust, Python and Node test suites and the shared protocol vectors.
When public behavior changes, this contract, the tests and the language bindings are updated in
the same change. This document is the contract, not a changelog; do not append history,
incremental notes or version-specific status blocks.

---

## 12. Host identity contract details

This section is the normative Host identity contract. It contains the detailed Host fingerprinting, key derivation, wire, storage and API semantics summarized in §6.4–§6.6.

Status: v8 (2026-12-26). This is the current Host identity contract. HostID is the Ed25519
`did:key` of one fixed HostKey; HostKeyBinding is `host.key-binding/v2`, HostExecutionProof is
`host.execution-proof/v2`, HostRef is exactly `{host_id, host_key_binding_hash}`, and
HostIdentityAnchor is `host.identity-anchor/v2` (initial-only). There is no generation, rotation,
previous-binding chain or update-anchor flow. The summary and the HostKeyAgreement/HostLicense
delivery boundary are in this document (§2.3, §6.4–§6.6).

See §13 (Host currentness), §14 (HostIdentityAnchor) and §15 (PrincipalHostBinding).

### Host fingerprint providers

Outside containers, initial bootstrap tries the platform provider chain in this fixed order. The
first valid provider is selected and recorded; there is no random selection.

| Platform | Order | Provider IDs |
|---|---|---|
| macOS | IOPlatformUUID, system-volume UUID | `darwin.iokit.io-platform-uuid`, `darwin.system-volume-uuid` |
| Windows | SMBIOS Type 1 system UUID, system-volume GUID | `windows.smbios.system-uuid`, `windows.system-volume-guid` |
| Linux | DMI product UUID, device-tree serial, root-filesystem UUID | `linux.dmi.system-uuid`, `linux.devicetree.serial-number`, `linux.root-filesystem-uuid` |
| Container | persisted per-instance ID + host hardware (direct or read-only injection file) | `container.instance-id-host-hardware` |

Implementation notes:

- macOS: `/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice` supplies the IOKit IOPlatformUUID;
  fallback volume UUID uses `diskutil info /System/Volumes/Data` (then `/`).
- Windows primary SMBIOS: `GetSystemFirmwareTable('RSMB')` in the internal
  `did-sdk-host-platform` helper crate; raw SMBIOS Type 1 UUID fields are converted from the
  little-endian PC representation. WMI `Win32_ComputerSystemProduct.UUID` is the fallback within
  the same provider. System volume uses `GetVolumeNameForVolumeMountPointW` (with a PowerShell/WMI
  fallback within the same provider).
- Linux DMI: read `/sys/class/dmi/id/product_uuid`; if unavailable, use systemd-hostnamed
  `GetProductUUID` through `/usr/bin/busctl` or `/bin/busctl`. Device-tree serial is tried only
  when no valid DMI UUID exists. Root-filesystem UUID uses `findmnt -n -o UUID /`.
- UUID values are normalized to lowercase 8-4-4-4-12 hyphenated form. All-zero and all-`ff` UUIDs
  and empty/placeholder device-tree serials are rejected.
- Provider selection is first-valid at `initialize_main_with_store` time.
  `open_main_with_store` resolves only the recorded provider; an unavailable recorded provider
  fails closed and never falls back.
- Container detection uses `/.dockerenv`, `/run/.containerenv`, `/run/systemd/container`,
  `KUBERNETES_SERVICE_HOST`, and `/proc/1/cgroup` markers. When a container is detected the
  default chain is exactly the composite provider; it never falls back to a hardware-only
  provider that every container on the same host could share.
- The composite provider requires both factors:
  - At explicit initialization, HostState contains a generated `host_instance_id`: 32 CSPRNG
    bytes encoded as 64 lowercase hex characters. Reopening reuses the value from the
    `host-state/current` document and never generates a new one. Missing or invalid
    `host_instance_id` for the container provider fails closed. There is no instance-id file.
  - The host-hardware factor uses primary hardware providers (Linux DMI/device-tree, Windows
    SMBIOS, or macOS IOPlatformUUID) or the explicit injection file below. A container root
    filesystem or shared host volume is not a host-hardware fallback; if neither source is
    available, bootstrap and reopen fail closed.
  - Host-hardware files are commonly root-readable only (for example Linux
    `/sys/class/dmi/id/product_uuid` is often `0400 root`). For a container process that cannot
    read them directly, the deployment may mount a read-only host hardware fingerprint file at
    `/run/aimail-host/hardware-fingerprint` (`CONTAINER_HOST_HARDWARE_FILE`). The file contains
    one trimmed value of 1-512 bytes without control characters (for example the host's DMI
    product UUID). When present it takes precedence over direct hardware discovery as provider
    `container.host-hardware-fingerprint`; when absent the primary hardware providers are tried.
    A present but invalid or unreadable file fails closed. The file must be provided by the host
    and mounted read-only; it is a deployment input, not an ambient environment override.
    Adding or removing the file changes the hardware provider ID and therefore the HostID.
    There is still no instance-ID-only, filesystem-volume or environment-only fallback.
  - The normalized composite value is
    `sha256:` + lowercase hex of
    `SHA256("AimailContainerHostHardware-v1" || 0x00 || instance_id || 0x00 || hardware_provider_id || 0x00 || normalized_hardware_value)`.
    The recorded HostKeyBinding provider ID remains `container.instance-id-host-hardware`.
  - The Host scope store (HostState document including `host_instance_id`, plus HostSeed) and
    the host home must be backed up and restored together. Moving the same host home to
    different host hardware changes the HostID; multiple containers sharing one hardware host
    remain distinct through their per-instance IDs.
- Host state created by an older build with a hardware-only provider inside a container fails on
  `open_main` once that build runs in container mode; development/test Host homes must be
  reinitialized. No production container Host migration is provided in this baseline.
- Production paths never read `AIMAIL_HARDWARE_FINGERPRINT` or any other ambient override. Test and
  development adapters may compile the optional `test-host-provider` Cargo feature and use
  `initialize_main_with_providers` / `open_main_with_providers`.
- HostState stores the provider ID and, only for the container provider, the composite
  `host_instance_id`; it stores no raw hardware or volume identifier.

### HostRootHash, HostKeySeed and HostID

All integer encodings below are unsigned big-endian; fields are separated by a single `0x00` byte.
Domain strings are ASCII.

```text
HostFingerprint = SHA-256(
  "AimailHostHardware-v1" || 0x00 || provider_id || 0x00 || normalized_value
)

HostRootHash = SHA-256(
  "AimailHostRoot-v1" || 0x00 || canonical_host_home_utf8 || 0x00 || HostFingerprint
)

HostKeySeed = HKDF-SHA-256(
  ikm = HostSeed, salt = HostRootHash, info = "AimailHostKey-v1", length = 32
)

HostID = did:key(Ed25519 public key of HostKeySeed)
```

- `canonical_host_home_utf8` is the canonical filesystem path of the host home.
- HostID is also the HostDID and the HostKey public key; there is no separate `host_did` field.
- There is no generation, issued-at or nonce input: one Host has one fixed HostKey. Replacing
  the HostKey seed produces a new HostID and invalidates old relations; there is no old-to-new
  continuity proof.
- HostRootHash is a local derivation value and is never included in a public credential.
- Raw host home/fingerprint values are not recorded in HostKeyBinding or HostIdentityAnchor.
- The reference synthetic vector is in `tests/vectors/host_identity_vectors.json`.

### HostSeed and HostKey derivation

HostSeed is 32 CSPRNG bytes generated only by explicit Host initialization. It is stored as the
KeyVault `HostRoot` secret item `host-root/seed` in the Host scope store, is held only by the
Host main runtime, and is never sent to a child process.

The one fixed HostKey seed is derived with the formula in the HostRootHash section above. It is not HostSeed and is never a
new per-generation key. The HostID is the `did:key` of that HostKey. The HostKey signs the
self-issued HostKeyBinding and Host execution proofs. A child session may carry the derived
HostKey signing seed (never HostSeed); it cannot create or rotate a Host identity.

### HostKeyBinding v2

Profile ID: `host.key-binding/v2`.

JSON fields (all signed through the canonical signing input):

| Field | Type | Rules |
|---|---|---|
| `profile` | string | Must equal `host.key-binding/v2` |
| `host_id` | string | HostID as an Ed25519 `did:key`; also the HostKey public key |
| `issued_at` | u64 | Unix seconds, > 0 |
| `valid_from` | optional u64 | Optional validity start |
| `valid_until` | optional u64 | Optional validity end; not before `valid_from` if both set |
| `host_root_scheme` | u32 | Must be 1 |
| `host_fingerprint_provider` | string | Recorded provider ID |
| `signature` | bytes | 64-byte Ed25519 signature by the HostID key |

#### Signing input

```text
HostKeyBinding-v2
{profile}
{host_id}
{issued_at}
{valid_from | -}
{valid_until | -}
{host_root_scheme}
{host_fingerprint_provider}
```

- A missing optional field is rendered as `-`; no trailing newline is added.
- `signature` signs exactly this byte string. `HostKeyBinding::verify_self()` validates the
  field shapes and the signature made by the HostID key itself.
- `HostKeyBinding::binding_hash()` is `blake2b:` plus lowercase hex of
  `BLAKE2b-256(signing_input)`. HostRefs use this hash.
- `HostKeyBinding::is_valid_at(now)` checks the optional validity window; callers still validate
  signatures and currentness separately.
- There is one self-signed HostKeyBinding per Host. It is a signed record, not a chain-owner
  Anchor. Global currentness is supplied by `HostIdentityAnchor` in chain-owner.
- The v8 identity vector (including the binding hash and signature) is in
  `tests/vectors/host_identity_vectors.json`.

### HostExecutionProof v2

Profile: `host.execution-proof/v2`.

Every Host-grounded Credential/Anchor carries a Host execution proof generated from the current
HostKey. The proof binds a purpose, payload digest and HostKeyBinding state:

| Field | Type | Rules |
|---|---|---|
| `profile` | string | `host.execution-proof/v2` |
| `purpose` | string | Non-empty, single-line action/domain name |
| `payload_hash` | string | `blake2b:` + lowercase hex of `BLAKE2b-256(exact payload)` |
| `host_id` | string | HostID = the Ed25519 `did:key` HostKey public key |
| `host_key_binding_hash` | string | Current HostKeyBinding `binding_hash()` |
| `issued_at` | u64 | Unix seconds, > 0 |
| `nonce` | string | 32 random bytes as 64 lowercase hex characters |
| `signature` | bytes | 64-byte Ed25519 signature by the HostID key |

Signing input:

```text
HostExecutionProof-v2
{profile}
{purpose}
{payload_hash}
{host_id}
{host_key_binding_hash}
{issued_at}
{nonce}
```

- `HostContext::sign_execution(purpose, payload)` creates the proof with the context's current
  HostKeyBinding. Direct HostRuntime/HostChildSession signing primitives are crate-internal;
  product code and libraries use `HostContext`.
- `HostExecutionProof::verify(payload, binding)` validates shape, binding self-signature,
  `host_id` and `host_key_binding_hash` equality, payload hash and proof signature. There is no
  chain or generation check because the binding is single.
- `HostExecutionProof::verify_payload(payload)` verifies only shape, payload digest and the
  HostID signature; callers supply currentness/authority evidence separately.
- `HostExecutionProof::host_ref()` returns the compact HostRef
  `{host_id, host_key_binding_hash}`.
- Callers/profiles must separately enforce Host currentness (HostIdentityAnchor for global
  Hosts), issued_at/nonce freshness, replay rules, role/authority, and Anchor/VC lifecycle.
- This proof is independent from HostKeyBinding's own signature. It is not a Principal
  authorization.

#### HostKeyAgreement and HostLicense delivery

`HostKeyAgreementBinding` (`host.key-agreement/v1`) is a Host-signed X25519 public-key binding:
fields `profile`, `host_id`, `host_key_binding_hash`, `key_agreement_public_key` (32 bytes),
`issued_at`, optional `valid_until` and `signature`. The agreement secret is
`HKDF-SHA-256(HostKeySeed, info = "did-ddk/address-key-agreement/v1")`; it is not an
Ed25519→X25519 conversion. `HostContext::host_key_agreement_binding()` creates the binding for the
current HostRef; `verify_self()` checks the HostID signature and `is_valid_at(now)` the validity
window.

`HostLicenseDeliveryEnvelope` (`host.license-delivery/v1`) carries
`profile`, `recipient_host_id`, `recipient_host_key_binding_hash`,
`recipient_key_agreement_public_key`, `ephemeral_public_key`, `nonce` and `ciphertext`.
`seal_host_license_delivery` uses ephemeral X25519 ECDH, HKDF-SHA-256 with info
`did-ddk/host-license-delivery/v1` and ChaCha20-Poly1305; its AAD binds the recipient HostID,
HostKeyBinding hash, agreement public key, ephemeral key and nonce.
`HostContext::open_host_license_delivery` and `open_host_license_delivery` verify the recipient
binding and decrypt. Full rules are in this document §6.6.

HostLicense v2 (`credential.host-license/v2`, grant `credential.host-license-grant/v2`) is
defined and verified by chain-sdk; did-sdk no longer owns HostLicense v1 or
HostLicenseIssuerBinding. did-sdk owns only the recipient HostKeyAgreement and delivery boundary.

### Runtime and storage layout

Default storage below a canonical host home `H`:

```text
H/.did_host/
  home.lock            # exclusive main-process lock (OS file lock)
  sessions/            # child-session lease files

<store_root>/scopes/<host_scope>/
  keys/                # KeyVault, including the HostRoot secret item host-root/seed
  credentials/
  documents/           # encrypted DocumentStore: host-state/current and host-trust-roots/current
```

`<host_scope>` is `StoreScope::for_host_home(canonical_host_home)`. HostRuntime initialization
and open take a `DidStore` opened for that scope and verify the scope again; a store opened for
another scope is rejected. HostState is read/written only through `DocumentStore` and HostSeed
only through the store's KeyVault secret API. There are no host state, seed or instance-id files
below `H/.did_host/`.

- `initialize_main_with_store(H, store)` requires no existing HostState document or HostSeed and
  fails otherwise. `open_main_with_store(H, store)` never creates a Host; missing state/seed
  fails closed. It first-provisions trust roots from the compile-time bundle, which must be
  non-empty. `initialize_main_with_store_and_trust_roots(H, store, source)` selects
  `TrustRootSource::File(path)` or `TrustRootSource::Compiled` explicitly. `host_initialized`
  reports HostState document existence without creating anything.
- `host_instance_id` is required only when the recorded/default chain is the container composite
  provider. It is generated at explicit initialization, stored in HostState, and never written
  as a file. Opening a container Host with the value missing or malformed fails closed.
- Host home lock is acquired before session/state checks. HostState and HostSeed use the unified
  store's atomic write/encryption; the HostSeed is never plaintext in a file.
- On open, state schema/scheme, HostID, provider resolution, current Host fingerprint, the
  HostKeyBinding self-signature and the HostSeed → HostKeySeed → HostID relation are revalidated.
  There is no generation chain or rotation.
- HostState contains only Host identity/key-binding state plus the container instance id; the
  HostSeed is separate in KeyVault. Store AEAD encryption makes the document tamper-evident.
- A Host main lock is not a child-session lease. New main opens check active child leases and fail
  with `HostHomeInUse` while any child is active.

#### HostState document (`host-state/current`)

```json
{
  "schema": "did-ddk/host-state/v2",
  "host_id": "did:key:...",
  "host_root_scheme": 1,
  "host_key_binding": { "...": "the one HostKeyBinding v2" },
  "host_instance_id": null
}
```

`host_instance_id` is `null` for non-container providers and 64 lowercase hex characters for the
container provider. Unknown fields are rejected by the HostState codec; document storage itself
does not interpret the payload. There is no persisted HostKeyBinding chain and no rotation step.

#### Host trust-roots document (`host-trust-roots/current`)

A Host scope has one chain-owner trust domain: one set of AnchorProof trust-root signer Ed25519
`did:key` DIDs (any-of, no threshold). The set is the single store-encrypted
`host-trust-roots/current` document:

```json
{
  "schema": "did-ddk/host-trust-roots/v2",
  "host_id": "did:key:...",
  "root_dids": ["did:key:..."],
  "signature": [0, 0, 0]
}
```

The HostID key signs `HostTrustRoots-v2\n{host_id}` followed by one `\n{root_did}` line per root,
with the root DIDs sorted. There is no `host_did` or generation field and no source_id, domain or
other trust-domain selector.

First provisioning happens only at initialization. `TrustRootSource::File(path)` reads a JSON
array of `did:key` signer DIDs from exactly that file; any read, parse, root-validation, empty-set
or write failure fails initialization and never falls back to `Compiled`. When no File is
specified, the compile-time bundle is used. After the first successful write, only the stored
document is read: an external file may be deleted and reopening never consults a File or
Compiled source. `open_main_with_store` fails closed when the trust-roots document is missing,
empty, malformed, or not signed by the HostID key. Only the Host main runtime can call
`HostRuntime::replace_trust_roots`, which signs the complete new set with the current HostKey and
atomically replaces the one document. Empty replacements are rejected and no automatic root
changes occur. `HostRuntime::trust_roots()` and `host_trust_roots(H, store)` (read-only, no home
lock) return the verified `AnchorProofRoots` for `AnchorVerifier`; HostContext also exposes the
read method (main context only). A Host child runtime has no store access to the trust-roots
document.

#### Child session

`HostRuntime::issue_child_session` creates a child-session payload carrying:

- host home path;
- HostRootHash;
- current HostKeyBinding;
- current HostKey signing seed (not HostSeed);
- unique session lease path under `sessions/`.

`HostRuntime::from_child_session` validates the binding, root/HostID relation, seed/key relation,
and lease path, then acquires the session lease. A child runtime can sign with the inherited
HostKey and cannot change HostState or trust roots. It has no HostSeed or HostState mutation
path. Session transport must be protected by the host process tree; the session payload is a
signing capability, not a public credential. A parent must construct the child runtime before
the parent exits; a new main's lease scan is the authoritative check for active child sessions.

### HostContext

`HostContext` is the process-level capability passed to SDK libraries and product adapters. It
can only be obtained from a live runtime via `HostRuntime::context()`; it has no public
constructor from raw fields. It exposes:

- `host_id`, `host_home`, `is_main`, `current_host_key_binding`, `host_ref`;
- `trust_roots()` for a main context's verified Host trust-root set;
- `host_key_agreement_binding()` and `open_host_license_delivery(envelope)`;
- `sign_current(payload)` and `sign_execution(purpose, payload)` for Host proofs.

The context also signs initial HostIdentityAnchor claims through
`sign_initial_host_identity_anchor` (see §14) and provides the
authority/bound-Host sides of PrincipalHostBinding issuance (see
§15). There is no update-anchor method.

It does not expose `rotate`, HostSeed, or HostState mutation. A context created from a child
runtime signs with the inherited HostKey and reports `is_main() == false`. Libraries receive a
context; they cannot create a Host or manufacture a Host identity without a runtime. Universal
HostContext gating of every credential/Anchor API remains an integration requirement; the
PrincipalHostBinding issuance helpers use the context today.

### Public Host core API (did-sdk)

Implemented in `did_sdk::host`:

- `HostRuntime::initialize_main_with_store(host_home, store)` (compile-time trust-root bundle) /
  `HostRuntime::initialize_main_with_store_and_trust_roots(host_home, store, source)` /
  `HostRuntime::open_main_with_store(host_home, store)`; `host_initialized`,
  `host_trust_roots` and `host_current_identity` read-only helpers.
- `HOST_STATE_DOCUMENT_KIND` (`host-state`), `HOST_STATE_DOCUMENT_ID` (`current`),
  `HOST_TRUST_ROOTS_DOCUMENT_KIND` (`host-trust-roots`), `HOST_TRUST_ROOTS_DOCUMENT_ID`
  (`current`), `HOST_TRUST_ROOTS_SCHEMA`, and `TrustRootSource::{File(PathBuf), Compiled}`;
  a File is a JSON array of Ed25519 `did:key` signer DIDs.
- `HostRuntime::host_id`, `host_home`, `is_main`, `current_host_key_binding`,
  `current_binding_hash`, `host_key_agreement_binding`, `open_host_license_delivery`.
- `HostRuntime::trust_roots().await`, `HostRuntime::replace_trust_roots(roots).await` (Host main
  only; signs with the current HostID key and replaces the whole set atomically).
- `HostRuntime::context()` returning `HostContext`; `HostContext::host_id`, `host_home`,
  `is_main`, `current_host_key_binding`, `host_ref`, `trust_roots`, `host_key_agreement_binding`,
  `open_host_license_delivery`, `sign_current`, `sign_execution`.
- `HostContext::sign_initial_host_identity_anchor` (initial-only); there is no update method.
- `HostExecutionProof::host_ref()`, `verify()`, `verify_payload()`, `validate_shape()`;
  `HostRef::from_binding`, `from_proof`, `matches_binding`, `matches_proof` and `validate`.
- `HostRuntime::issue_child_session()` and `HostRuntime::from_child_session(session)`;
  `HostChildSession::to_bytes()` / `from_bytes()` (explicit, sensitive payload).
- `HostKeyBinding`, `HostExecutionProof`, `HostKeyAgreementBinding`,
  `HostLicenseDeliveryEnvelope`, `HOST_KEY_AGREEMENT_PROFILE` and
  `HOST_LICENSE_DELIVERY_PROFILE`; `host_key_agreement_secret`, `host_key_agreement_public`,
  `sign_host_key_agreement_binding`, `seal_host_license_delivery` and `open_host_license_delivery`.
- with Cargo feature `test-host-provider`: `initialize_main_with_providers` and
  `initialize_main_with_providers_and_trust_roots`, and `open_main_with_providers` (all also take
  the Host scope store).
- `HostFingerprintProvider` with `read`, plus host-home-aware `read_for_host`,
  `read_for_host_with_instance_id`/`requires_host_instance_id` for the HostState instance id, and
  `prepare_for_initialize` hooks (stateless providers inherit the defaults).
- `CONTAINER_INSTANCE_HARDWARE_PROVIDER` and `CONTAINER_HOST_HARDWARE_FILE` exported from
  `did_sdk::host`.

The Node/Python HostRuntime binding surface is listed in this document §8.3. It
does not expose `hostDid`/`host_did`, generation, or a `rotate()` method. HostKeyAgreement
publication, sealing/opening HostLicense delivery and the HostContext agreement/delivery methods
are Rust-only. Host errors are listed in this document §2.4.

### Out of scope of this implementation contract

- Credential/VC profile registration and universal HostContext gating across every
  credential/Anchor API surface.
- Advanced/AIMail product Host process integration,
  chain-owner/proxy authority HostBinding-currentness enforcement beyond the Gateway's local
  proxy/enrollment checks, and release injection of the built-in chain-owner production trust
  roots.
- `HostIdentityAnchor`/`PrincipalHostBinding` protocol details are specified in their own
  contracts; chain-owner currentness and the Gateway/chain-sdk proxy are implemented separately.
- HostLicense v2 and its grant are defined and verified by chain-sdk, not did-sdk.
- Legacy HostDID generation/rotation compatibility: none.

---

## 13. Host currentness verification

This section is the normative Host currentness verification contract.

Status: v8 (2026-12-26). Implementation contract for currentness client verification. A v8 Host
has one fixed HostKey and no generation, so there is no generation pin store. A currentness
status binds to the HostID and the single HostKeyBinding hash.

Host identity contract: §12.

chain-owner exposes `GET /hosts/{host_id}/identity-status?nonce=...` and signs a fresh
`AttestedHostIdentityStatus` with an AnchorProof signer under the `HostIdentityStatus-v1` domain.
chain-sdk exposes the proxy read/write methods and the Gateway exposes currentness and write
proxy endpoints. did-sdk verifies currentness against the `AnchorProofRoots` read from the
Host's signed `host-trust-roots` document (§12); no source id or
process-provided root string is accepted. Client persistence/default wiring remains an
integration item.

### Goal

A chain-owner-hosted `HostIdentityAnchor` current pointer is not proven fresh by an old
AnchorProof. The client therefore requests a fresh, nonce-bound currentness status and verifies
it locally. The chain-owner signer signs the exact status JSON with a distinct currentness proof
domain; historical Anchor proofs are not accepted as currentness proofs.

This module covers chain-owner-signed status verification. Principal initial trust (authority
HostBinding / initial HKB) is a later implementation phase. There is no per-HostID generation pin.

### Wire types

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

### Verification API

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

### No generation pin (v8)

The v8 Host has one fixed HostKey and no generation. The former `HostGenerationPinStore`,
`MemoryHostGenerationPinStore`, `FileHostGenerationPinStore`, rollout pin checks and
`HostCurrentnessError::GenerationRollback` are retired. Revocation status is still authoritative
for the current HostID and HostKeyBinding; a revoked status must not be treated as current.

### Freshness and availability

- The client/did-sdk generates a fresh nonce; chain-owner signs only the current status for that
  request. The proxy may omit, delay or replay responses, but cannot forge chain-owner signatures.
- Nonce mismatch, expired `valid_until`, a mismatched HostID or HostKeyBinding hash, and untrusted
  signers fail closed.
- Currentness depends on chain-owner availability. Offline/cached profiles must apply explicit
  TTL and fail-closed policy; this module does not silently accept stale statuses.
- Any old Anchor/status proof that does not use the currentness proof domain is not accepted.

### Tests

Implemented unit tests cover valid proof, multiple trusted signers (any-of), nonce mismatch,
tampered status, HostID mismatch, inactive status and expired status.

---

## 14. HostIdentityAnchor contract

This section is the normative HostIdentityAnchor contract.

Status: v8 (2026-12-26). did-sdk type and client/chain-owner verification contract for the
HostIdentityAnchor evidence body. HostIdentityAnchor v2 is initial-only: the v8 Host has one fixed
HostKey, HostID = Ed25519 `did:key`, and there is no previous-anchor, generation or update flow.
AnchorProof verification and Host currentness use the `AnchorProofRoots` from the Host's signed
`host-trust-roots` document (§12).

See §12 (Host identity), §13 (Host currentness) and §15 (PrincipalHostBinding).

### Profile and body

Profile: `host.identity-anchor/v2`.

```text
HostIdentityAnchor {
  claim: HostIdentityAnchorClaim,
  host_proof: HostExecutionProof
}
```

`HostIdentityAnchorClaim`:

| Field | Meaning |
|---|---|
| `profile` | `host.identity-anchor/v2` |
| `host_key_binding` | the Host's single HostKeyBinding v2 (HostID, validity, root scheme/provider, signature) |
| `initial_authority_host_bindings` | initial authority HostBindings; required and non-empty for the initial anchor |

The typed body does not include the chain-owner Anchor id, outer AnchorRecord lifecycle fields,
AnchorProof or a current-pointer sequence. Those are chain-owner-owned. There is no
`previous_anchor_id` field and no update claim.

The chain-owner write endpoint returns the new `anchor_id` together with an `AttestedAnchor`
AnchorProof over the stored record, bound to the authenticated write request nonce. chain-sdk
exposes this as `HostIdentityAnchorRegistration`; the Gateway write proxy returns the same pair.

For an initial anchor, the Gateway write proxy additionally rejects any initial Address
HostBinding known to its Address-authority store as revoked/expired. This is a Gateway-local
authority currentness check; chain-owner still validates authority proof/role and does not query
the Gateway HostBinding status store itself.

### Canonical signing input

The Host proof signs:

```text
HostIdentityAnchorClaim-v2
{profile}
{host_id}
{host_key_binding_hash}
{initial_authority_host_binding_count}
{initial HostBinding signing_input bytes for each binding, each preceded by a newline}
```

- `host_proof` must have purpose `host.identity-anchor` and must reference the same
  HostKeyBinding (HostRef equality).
- The HostKeyBinding self-signature is validated.
- Initial anchors must carry at least one `PrincipalHostBinding`; every supplied initial binding
  must bind the same HostID, pin the current HostKeyBinding hash and have
  `host_acceptance_matches_initial_hkb() == true`.
- The claim is not itself proof of initial identity. Initial trust is established by verifying the
  authority HostBinding(s) via `HostBindingAuthorityVerifier` and by Host acceptance; chain-owner
  must apply its own authority/registry policy.

### Verification APIs

- `HostIdentityAnchorClaim::validate_shape()` — validates the profile, HostKeyBinding and
  initial-authority placement.
- `HostIdentityAnchor::verify_host_proof()` — validates the Host proof and HKB self-signature.
- `HostIdentityAnchor::verify_initial(authority_verifier)` — additionally validates every initial
  authority HostBinding, Host binding, HKB pin and acceptance proof.
- `HostIdentityAnchorClaim::signing_input()` / `claim_hash()` — canonical bytes and BLAKE2b claim
  hash for chain-owner storage/commitments.
- `HostIdentityAnchor::signing_input()` — same bytes covered by the Host proof.
- `HostContext::sign_initial_host_identity_anchor(initial_authority_host_bindings)` — signs the
  first anchor with the context's current HostKeyBinding.

There is no `verify_update` or `sign_host_identity_anchor_update`; those interfaces are retired.

`HostIdentityAnchor` is registered in `ProfileRegistry::CORE` under `host.identity-anchor/v2`;
its claim shape validation resolves the profile through the registry. See §16.

The authority verifier is injected by the authority integration. It is responsible for current
authority role/status and its own proof scheme. Host currentness of the issuer and bound Hosts is
also checked by the caller/authority policy.

### Initial-anchor invariants

- The initial anchor starts trust at the HostKeyBinding hash pinned by the initial authority
  HostBinding.
- The Host proof is made by that HostKeyBinding's HostID key (the Ed25519 HostKey).
- An initial anchor must carry the initial authority HostBindings; a later anchor cannot be
  formed from it. A second initial anchor for the same HostID is rejected by chain-owner.
- Replacing the HostKey means a new HostID; there is no old-to-new continuity proof or update
  anchor.
- Host currentness and chain-owner pointer checks remain chain-owner/caller responsibilities; this
  module provides the reusable claim checks.

### Not yet implemented here

- Production release provisioning of the compiled Host trust-roots bootstrap bundle (the signed
  `host-trust-roots` document and its bootstrap/replace API are implemented; see
  §12).
- Universal HostContext enforcement across all credential/Anchor APIs.

Initial authority HostBinding proofs/currentness remain a separate authority-layer check, even
though the HostIdentityAnchor profile is registered and its generic claim route uses the registry.

### Tests

Tests cover valid initial verification, missing initial authority HostBinding, wrong HKB pin,
tampered Host proof and authority rejection. There is no update-anchor test because there is no
update-anchor path in v8.

---

## 15. PrincipalHostBinding contract

This section is the normative PrincipalHostBinding contract.

Status: v8 (2026-12-26). Implementation contract for the PrincipalHostBinding profile.
See §12 (Host identity) and §13 (Host currentness).

### Profile

`host.principal-binding/v2` is a Provider-format VC representing the authority-granted permission
for a HostedPrincipal to act through a Host.

`PrincipalHostBinding` contains:

```text
profile: host.principal-binding/v2
claims: HostBindingClaims
authority_proof: HostBindingAuthorityProof
issuer_host_proof: HostExecutionProof
host_acceptance: HostExecutionProof
```

`HostBindingClaims`:

| Field | Meaning |
|---|---|
| `issuer` | authority identifier for the binding |
| `subject_kind` / `subject_id` | Address, Service, Participant, or authority-defined HostedPrincipal |
| `host_id` | Host authorized for the principal |
| `role` / `scope` / `workspace` | optional constraints; do not grant a Role by themselves |
| `valid_from` / `valid_until` | Unix-second validity window |
| `binding_state` | `active`, `reserved`, `revoked` |
| `initial_host_key_binding_hash` | HostKeyBinding pin for global HostIdentityAnchor trust; must equal the current HostKeyBinding hash |
| `issuer_host` | `HostRef` of the Host executing the authority issuance |

The issuer Host proof, authority proof and Host acceptance proof all cover the same canonical
claims bytes. The authority proof is scheme-specific; the other two are standard did-sdk Host
execution proofs.

### Canonical signing input

All three proofs cover exactly:

```text
HostPrincipalBinding-v2
host.principal-binding/v2
{issuer}
{subject_kind}
{subject_id}
{host_id}
{role | -}
{scope | -}
{workspace | -}
{valid_from}
{valid_until | -}
{active|reserved|revoked}
{initial_host_key_binding_hash}
{issuer_host.host_id}
{issuer_host.host_key_binding_hash}
```

No trailing newline is added. `HostBindingClaims::signing_input()` is the single implementation of
this construction, and `PrincipalHostBinding::binding_hash()` is
`blake2b:` + BLAKE2b-256 of those bytes.

- `issuer_host_proof` must have purpose `host.principal-binding.issue` and its `HostRef` must
  equal `claims.issuer_host`.
- `host_acceptance` must have purpose `host.principal-binding.accept` and its HostID must equal
  `claims.host_id`.
- Proofs are checked cryptographically by `HostExecutionProof::verify_payload`. Host currentness,
  initial authority/HKB trust and role authorization remain caller responsibilities.
- Role is not granted by this VC. The authority verifier and role registries decide authority
  validity and role rules; clients still enforce the role gate.

### Authority proof boundary

`HostBindingAuthorityProof` contains `{scheme, data}`. The scheme is defined by the issuing
authority (Gateway/address authority, chain-owner service registry, chain-owner governance/root, or
another principal authority). `data` is opaque to did-sdk.

`HostBindingAuthorityVerifier::verify(binding, claims_input)` is an async extension point. It must:

- validate that `issuer` is currently authorized for the subject principal/kind and scope;
- validate the scheme-specific proof over the exact `claims_input`;
- reject revoked/unknown authority state;
- return a `HostBindingError` on any failure.

This is the same boundary as the design's "authority proof"; did-sdk owns claim parsing, Host proof
verification and lifecycle predicates, while the authority domain owns its authority registry and
signature scheme. A host must not accept an unconfigured/unknown verifier or treat the
`authority_proof.data` as self-authenticating.

#### Built-in `did:key-ed25519-v1`

For DID-key authorities (for example a Gateway issuer DID), did-sdk provides:

```json
{
  "scheme": "did:key-ed25519-v1",
  "data": {
    "signer": "did:key:...",
    "signature": "<lowercase hex Ed25519 signature over claims_input>"
  }
}
```

`HostBindingAuthorityProof::did_key_ed25519(signer, signature)` constructs it and
`PrincipalHostBinding::verify_did_key_authority_signature(claims_input)` verifies the signature
and requires `claims.issuer == signer`. This still does **not** prove that the signer is the
authorized authority for the subject; a `HostBindingAuthorityVerifier` must wrap this check with
the authority registry/role policy before returning success.

### Issuance and Host acceptance helpers

`HostContext` is the authority Host signing capability (see §12).
did-sdk provides the structural issuance path; the authority still owns claim policy:

- `accept_principal_host_binding(host, claims)` signs the canonical claims input with the bound
  Host's current HostKeyBinding under purpose `host.principal-binding.accept`. It requires
  `claims.host_id == host.host_id()` and requires `claims.initial_host_key_binding_hash` to equal
  the current HostKeyBinding hash exactly. There is no generation or legacy-pin exception.
- `HostBindingAuthoritySigner` is an async extension point:
  `issuer_did()` plus `sign_host_binding_claims(claims_input)`. The signer must be an Ed25519
  `did:key` authority.
- `issue_principal_host_binding(authority_host, authority, claims, host_acceptance)` requires:
  - `claims.issuer == authority.issuer_did()` and
    `claims.issuer_host == authority_host.host_ref()`;
  - `host_acceptance` has purpose `host.principal-binding.accept`, the claimed HostID and a valid
    payload signature;
  - `claims.initial_host_key_binding_hash` equals the acceptance proof's
    `host_key_binding_hash`;
  - the authority Host signs `issuer_host_proof` with purpose
    `host.principal-binding.issue` and the issuer host reference in the claims;
  - the authority signer signs the canonical claims and the resulting
    `did:key-ed25519-v1` signature verifies.

The helper does not check authority role/registry currentness, the bound Host's global currentness,
role policy, claim validity/state policy, or product storage/revocation. Those remain with the
authority verifier and product lifecycle. Only the `did:key-ed25519-v1` authority scheme is produced
by this helper. Host proof or authority signing failures surface as
`HostBindingError::SigningFailed`; malformed/mismatching evidence surfaces through the specific
HostBinding validation variants.

The Gateway Address authority now uses this issuance/verification contract with authority-side
storage, validity and address-lifecycle revocation.

### Lifecycle

- `is_active_at(now)` requires `binding_state == active`, `valid_from <= now`, and either no
  `valid_until` or `now < valid_until`.
- `HostBindingState::Reserved` and `Revoked` are not active.
- `host_acceptance_matches_initial_hkb()` reports whether the current acceptance proof references
  the initial HKB pin (its HostKeyBinding hash equals the claims pin). Initial global
  HostIdentityAnchor registration uses this check; there is no HostKey rotation in v8.
- A HostBinding is authority data, not an immutable global registry entry. Its authority must
  serve/maintain it; clients validate the binding and authority current at use time.

### Not yet implemented

- Authority-specific role/registry verifier implementations for authorities other than the
  Gateway Address flow and chain-owner Service/Participant HostBinding flow, plus broader
  HostBinding consumption/gating in product actions.
- The full Credential/Profile engine; `ProfileRegistry::CORE` registers all eight current core
  profiles (see §16).
- Universal HostContext gating across all state-changing APIs.

### Tests

Unit tests cover valid claim/proof verification, authority rejection, tampered claims, wrong Host
proof purpose, wrong accepting Host, validity/state checks and initial HKB pin comparison. Host
context issuance tests cover did:key authority signing, issuer Host and bound Host acceptance,
wrong-host rejection, and child-context acceptance with the inherited Host key.

---

## 16. Credential profile registry

This section is the normative credential profile registry contract.

Status: v8 (2026-12-26). This document freezes the registry API and the currently registered
profiles; it does not change any existing wire format.

The current Credential/VC design defines eight core profiles. `did_sdk::ProfileRegistry::CORE`
statically registers only profiles whose host-aware wire form and verification are implemented.
Registration is by the exact on-wire profile string, including its version. Unknown and
unregistered profiles are not accepted by a registered-profile verifier.

The IDs, versions and descriptors of all eight core profiles are frozen in
the credential profile wire contract (§17). All eight
are now implemented and registered; `PLANNED_CORE_PROFILES` is empty and is not an acceptance
list.

HostLicense is not a did-sdk profile in v8. The current `credential.host-license/v2` and
`credential.host-license-grant/v2` belong to chain-sdk; did-sdk keeps only the recipient
HostKeyAgreement binding (`host.key-agreement/v1`) and delivery envelope
(`host.license-delivery/v1`). Those are Host wire types, not entries in this registry.

### Currently registered

| Core profile | Exact profile string | Representation | Subject | Issuer authority | subjectHost |
|---|---|---|---|---|---|
| HostKeyBinding | `host.key-binding/v2` | Provider VC | Host | Host self | Required |
| PrincipalHostBinding | `host.principal-binding/v2` | Provider VC | HostedPrincipal | Principal authority | BoundByHostBinding |
| HostIdentityAnchor | `host.identity-anchor/v2` | Anchor claim | Host | Host self | Required |
| ServiceIdentityBinding | `credential.service-identity-binding/v2` | Provider VC | Service | ChainOwner authority | AnyActiveHostBinding |
| EmailBindingVC | `credential.email-binding-vc/v1` | W3C VC | Address | Gateway Service | BoundByHostBinding |
| EmailBinding | `anchor.email-binding/v2` | Anchor claim | Address | Gateway Service | BoundByHostBinding |
| DomainControl | `anchor.domain-control/v1` | Anchor claim | Resource | Gateway Service | Forbidden |
| AuthorityDelegation | `credential.authority-delegation/v2` | Provider VC | HostedPrincipal | ChainOwner governance | AnyActiveHostBinding |

No owner-approved core profile remains reserved or unregistered.

Extension profiles (`IssuedVc`, generic host-profile VC, SD/selective VC, self-asserted/VP forms)
are not part of the core registry. They require a separate explicit profile/authority/version
opt-in and are not accepted by default.

### API

- `ProfileRegistry::CORE` — the owner-approved core profiles implemented at this revision.
- `ProfileRegistry::CORE.profiles()` — every registered descriptor.
- `ProfileRegistry::CORE.lookup(profile)` — exact profile/version lookup.
- `ProfileRegistry::CORE.for_kind(kind)` — lookup by `CredentialProfileKind`.
- `ProfileRegistry::CORE.matches(profile, kind)` — exact registration plus semantic-kind check.
- `CredentialProfile` — registered descriptor fields: `profile`, `kind`, `credential_kind`,
  `format`, `subject`, `issuer_authority`, `subject_host`.
- `PLANNED_CORE_PROFILES` — currently empty. Any future reserved descriptor would be metadata
  only and not lookup-able through `ProfileRegistry::CORE`.

The semantic `CredentialProfileKind`, `CredentialKind`, `CredentialFormat`,
`CredentialSubjectKind`, `CredentialIssuerAuthority`, and `SubjectHostPolicy` enums describe the
owner-approved core catalog and Host-association policy. A `CredentialProfileKind` variant does
not imply implementation; only registry entries are accepted.

### Integration

`HostKeyBinding::verify_self`, `PrincipalHostBinding::verify_claims`, the
`HostIdentityAnchorClaim::validate_shape` path, and the ServiceIdentityBinding proof verifier
resolve the expected profile through `ProfileRegistry::CORE.matches` instead of an independent
string comparison. The generic `verify_vc` path also enforces the EmailBindingVC profile's Host
evidence, and rejects the old hostless EmailBindingVC shape. The registered `AnchorVerifier`
claim verifiers resolve the three host-grounded Anchor profiles through the registry. Because
the HostIdentityAnchor claim route reaches the same registry validation, it depends on the
registry registration as well. `AuthorityDelegation::validate_shape` resolves the v2 profile
through the registry; its B-upgrade participant/HostBinding currentness is supplied through
`AuthorityDelegationVerificationContext`.

The same exact registered profile strings are accepted, and wrong or unknown profile strings still
fail with the existing unsupported-profile errors.

### Pending

- Adopt AuthorityDelegation v2 B semantics in chain-owner/Advanced: participant↔operator mapping,
  active PrincipalHostBinding and mode currentness inputs.
- Chain-owner/Gateway callers must supply the new `AnchorRecord` host fields and use
  `AnchorVerifier` with the Host's signed `AnchorProofRoots` to produce/consume current
  host-grounded Anchors.
- Define the explicit extension-profile registration/acceptance path.
- General Credential/Anchor/VC/Profile/Proof envelope and issuer/verifier dispatch; the current
  registry is a core-profile catalog plus kind/membership check, not a generic credential engine.
- Universal HostContext gating (separate work).

---

## 17. Credential profile wire contract

This section is the normative credential profile wire contract.

Status: v8 (2026-12-26). This document is the single canonical catalogue for the owner-approved
core Credential/Anchor profiles. It freezes:

1. the exact wire profile IDs, versions and semantic descriptor of all eight core profiles;
2. the common Host-evidence requirements for the host-grounded profiles;
3. the common Provider VC envelope used by the new Provider-format VCs;
4. the default-deny extension rule.

ServiceIdentityBinding v2, EmailBindingVC v1, the three host-grounded Anchor profiles,
AuthorityDelegation v2 and the three v8 Host profiles are implemented and registered. The
Provider/W3C/anchor wire shapes are below in this section; the Host profiles are specified in
§12 and §2.3. HostLicense v2 is a chain-sdk
profile, not a did-sdk profile: did-sdk supplies only HostKeyAgreement and the
`host.license-delivery/v1` envelope (see §6.6).
Cross-language golden vectors for the
`ProviderCredentialClaims-v1` signing input and the `AnchorHostEvidence-v1` signing input are in
`tests/vectors/signing_vectors.json`.
[`PLANNED_CORE_PROFILES`](../src/profile.rs) is empty because all eight core profiles are accepted.

The source of the profile IDs and descriptors is `did_sdk::profile`; this document mirrors that
code. A change to an ID/version or policy is a new profile version, not an edit to an existing
one.

### Frozen core profile catalogue

`format` is AnchorClaim, W3cVc or ProviderVc. `subjectHost` values are:

- **Required** — the signed claims carry a `subject_host`. For a Host subject it is the same Host
  (the claims record `subject_host`, `host_id` and the Host execution proof's HostID must agree).
- **BoundByHostBinding** — the signed claims carry a `subject_host`, and it must match the Host
  named by the subject's active PrincipalHostBinding.
- **AnyActiveHostBinding** — no fixed `subject_host`; the subject is a Service/Participant/
  authority-defined HostedPrincipal and verification requires at least one active
  PrincipalHostBinding for it. The Host executing the specific action is proven by that action's
  Host proof.
- **Forbidden** — no `subject_host`; the subject is a Resource.

| Profile ID (exact) | Semantic kind | Category / format | Subject | Issuer authority | subjectHost | In CORE now |
|---|---|---|---|---|---|---|
| `host.key-binding/v2` | HostKeyBinding | VC / ProviderVc | Host | HostSelf | Required | yes |
| `host.principal-binding/v2` | PrincipalHostBinding | VC / ProviderVc | HostedPrincipal | PrincipalAuthority | BoundByHostBinding | yes |
| `host.identity-anchor/v2` | HostIdentityAnchor | Anchor / AnchorClaim | Host | HostSelf | Required | yes |
| `anchor.email-binding/v2` | EmailBinding | Anchor / AnchorClaim | Address | GatewayService | BoundByHostBinding | yes |
| `anchor.domain-control/v1` | DomainControl | Anchor / AnchorClaim | Resource | GatewayService | Forbidden | yes |
| `credential.email-binding-vc/v1` | EmailBindingVc | VC / W3cVc | Address | GatewayService | BoundByHostBinding | yes |
| `credential.service-identity-binding/v2` | ServiceIdentityBinding | VC / ProviderVc | Service | ChainOwnerAuthority | AnyActiveHostBinding | yes |
| `credential.authority-delegation/v2` | AuthorityDelegation | VC / ProviderVc | HostedPrincipal | ChainOwnerGovernance | AnyActiveHostBinding | yes |

The namespaces are part of the frozen IDs: `host.*` for the already-implemented Host profiles,
`anchor.*` for chain-owner Anchor claims, `credential.*` for VCs. There is no alias lookup; a
lookup is exact including the version suffix. Unknown profiles and unregistered planned profiles
are rejected by every verifier.

`credential.host-license/v2` and `credential.host-license-grant/v2` are owned by chain-sdk and are
not did-sdk profiles. `host.key-agreement/v1` and `host.license-delivery/v1` are v8 Host wire
types in did-sdk, not entries in `ProfileRegistry::CORE`.

### Host evidence for Provider-format and host-grounded profiles

The Provider-format profiles in the Provider-format sections below, and the W3C/anchor profiles
that describe their own Host-proof fields below, carry the following evidence. A record that only has an unsigned
`issuer_host` field, only a legacy hostless signature, or a hostless assertion is not this
profile and is rejected.

1. **issuerHost** — a `HostRef` `{host_id, host_key_binding_hash}` in the signed claims. HostID
   is the Host's Ed25519 `did:key` (also its execution key); there is no separate `host_did` or
   generation field.
2. **Host execution proof** — a `HostExecutionProof` produced by that issuer Host with:
   - `profile` = `host.execution-proof/v2`;
   - `purpose` = the profile's issue purpose: the profile ID with its `/vN` suffix removed,
     followed by `.issue` (for example `credential.service-identity-binding/v2` becomes
     `credential.service-identity-binding.issue`);
   - `payload_hash` = `blake2b:` + BLAKE2b-256 of the exact profile signing input specified in
     the Common Provider VC envelope below or the corresponding W3C/anchor section;
   - `host_id` and `host_key_binding_hash` equal to the signed `issuer_host`;
   - `issued_at` and the 32-byte hex `nonce` present, and signature verified by the HostID key;
     Host currentness remains checked by the caller's profile/authority validator.
3. **Authority proof** — the profile's authority proof, separate from the Host proof. It signs the
   same complete profile signing input and therefore covers issuerHost and, when present,
   `subject_host`. The authority is never inferred from the Host proof. The issuer authority,
   role, registry and HostBinding checks remain profile-owned; there is no issuer allowlist.
4. **subjectHost** — required, bound, any-active or forbidden exactly as the catalogue says. It
   is a stable HostID (an Ed25519 `did:key`).

The issuer authority and the Host proof are independently verified. A valid Host proof does not
make an unauthorized authority valid, and a valid authority signature does not excuse a missing or
stale Host proof.

### Common Provider VC envelope

The Provider-format VCs `credential.service-identity-binding/v2` and
`credential.authority-delegation/v2` use this envelope. The v8 Host profiles
`host.key-binding/v2`, `host.principal-binding/v2` and `host.identity-anchor/v2` have their own
wire shapes in §12 and §2.3; they are not
Provider-claims envelopes and are not restated here. `credential.host-license/v2` belongs to
chain-sdk.

```json
{
  "profile": "<exact profile ID/version>",
  "claims": { "...": "profile-specific fields, including issuer_host" },
  "authority_proof": { "scheme": "<profile-defined>", "data": { "...": "profile-defined" } },
  "issuer_host_proof": { "...": "HostExecutionProof" }
}
```

- `profile` MUST equal the exact profile selected by the verifier.
- `claims` is a JSON object containing the profile-specific claims, the signed `issuer_host`
  HostRef, `subject_host` when the profile's policy requires it, the profile's authority/subject
  fields, and all profile lifecycle fields. Unknown fields are rejected, not ignored.
- `authority_proof` is a typed `{scheme, data}` object. The scheme fixes the signature algorithm
  and key decoding; data MUST include the signer reference and the signature. The signer MUST be
  the authority named by the signed claims. The scheme algorithm/signer rules are frozen with the
  profile's claims; the provider verifier owns authority role/currentness lookup.
- `issuer_host_proof` is the HostExecutionProof described in the Host evidence section above.

The exact signed bytes for both `authority_proof` and `issuer_host_proof` are:

```text
ProviderCredentialClaims-v1
<exact profile ID/version>
<canonical_json(claims)>
```

The domain line, profile line and canonical claims each end with a single LF. The trailing LF after
the canonical JSON is part of the signed bytes. `canonical_json` is the deterministic canonical
JSON already used by did-sdk's keyvault core (sorted object keys, no insignificant whitespace,
standard JSON string/number encoding, unsigned integers for all numeric fields, no floats). The
proof object fields are not in the signed input. `issuer_host_proof.payload_hash` is
`blake2b:` + lowercase hex of BLAKE2b-256 over exactly these bytes, and its `purpose` is the
profile's issue purpose as defined in the Host evidence section above.

No claim may be added outside this signed input. Fields in `authority_proof.data` or in
`issuer_host_proof` that alter the meaning of the credential are not signed by the authority
proof; only the registered proof scheme and the signed claims may be consulted.

#### ServiceIdentityBinding v2 (implemented)

Profile: `credential.service-identity-binding/v2`. Purpose:
`credential.service-identity-binding.issue`. Authority proof scheme:
`chain-account-sr25519-v1`, with `data = { "signer": "<SS58>", "signature": "<lowercase hex>" }`.
The signer MUST equal `claims.authority`.

`claims` is exactly:

| Field | Type | Rule |
|---|---|---|
| `binding_id` | string | non-empty single-line binding nonce/id |
| `service_id` | string | canonical did:web ServiceID |
| `verification_method` | string | full verification-method DID URL of this role within the ServiceID document; must belong to `service_id` |
| `role` | string | `service` or `issuer` |
| `scope` | string, issuer role only | required and non-empty for `issuer`; must be absent for `service` |
| `authority_kind` | string | must be `chain_account` |
| `authority` | string | SS58 chain-account authority; must equal `authority_proof.data.signer` |
| `issued_at` | unsigned integer | Unix seconds |
| `valid_from` | unsigned integer | Unix seconds; must be greater than zero |
| `valid_until` | unsigned integer, omitted if absent | Unix seconds; omitted or `0` means no expiry |
| `epoch` | unsigned integer | delegation epoch |
| `issuer_host` | HostRef | Host that executed the authority's issuance; must equal `issuer_host_proof` |

Validation and timing: proof verification covers the authority signature and the issuer Host proof
over the claim input. The credential is active when `valid_from <= now` and `valid_until` is
absent, zero, or `now <= valid_until`. The root/platform authority role, the authority's Host
currentness, and the Service's active PrincipalHostBinding are profile/authority verifier
responsibilities, not assumptions of the built-in proof check. `subject_host` is absent for this
profile (`AnyActiveHostBinding`).

The legacy `subject_did` / `binding_target` / `roles` / `scope_kind` / `scope_id` description and
the old line-based binding preimage are not accepted as this profile; v2 uses the canonical
Provider claims envelope and the fields above.

#### AuthorityDelegation v2 (implemented)

Profile: `credential.authority-delegation/v2`. Purpose:
`credential.authority-delegation.issue`. Authority proof scheme:
`chain-account-sr25519-v1`, with `data = { "signer": "<SS58>", "signature": "<lowercase hex>" }`.
The signer MUST equal `claims.issuer`.

Owner decision B (stable participant upgrade) merges the two legacy
`PlatformAuthorityDelegation-v1` formats. The delegate is a stable chain-owner participant:
`delegate_participant_id` MUST map to the delegate SS58 in the authority's participant registry,
and verification requires an active PrincipalHostBinding for that participant. The profile's
subjectHost policy is `AnyActiveHostBinding`, so there is no fixed `subject_host` in these claims;
the Host executing a particular action is proven by that action's Host proof.

`claims` is exactly:

| Field | Type | Rule |
|---|---|---|
| `issuer` | string | root/governance SS58 authority; must equal `authority_proof.data.signer` |
| `delegate` | string | delegated operator SS58; must be a valid SS58 |
| `delegate_participant_id` | unsigned integer | stable chain-owner participant ID; its operator MUST equal `delegate` |
| `delegation_mode` | string | `platform_record` or `validity` |
| `service_kind` | string, platform_record only | non-empty single-line service kind |
| `scope_id` | string, platform_record only | non-empty single-line platform scope |
| `delegation_id` | string, validity only | non-empty single-line delegation id |
| `service_id` | string, validity only | non-empty single-line ServiceID scope |
| `valid_from` | unsigned integer, validity only | Unix seconds |
| `valid_until` | unsigned integer, validity only | Unix seconds; `0` means no expiry |
| `epoch` | unsigned integer, validity only | delegation epoch |
| `issuer_host` | HostRef | Host that executed the root's issuance; must equal `issuer_host_proof` |

Mode rules:

- `platform_record` requires `service_kind` and `scope_id` and forbids the validity/delegation
  fields. It has no embedded expiry; the authority's platform-authority record active state is the
  revocation/currentness input.
- `validity` requires `delegation_id`, `service_id`, `valid_from`, `valid_until` and `epoch` and
  forbids `service_kind`/`scope_id`. `valid_until` must be `0` or not before `valid_from`.

Proof verification (`verify_proofs`) checks the registered profile, claim shape, root sr25519
signature and issuer Host proof over the canonical Provider claims signing input above. B-upgrade authority currentness is
checked through `AuthorityDelegationVerificationContext`:
`verify_with_context` requires `delegate` to equal the authority-resolved participant operator and
the claims of a verified active PrincipalHostBinding naming the participant (with
`subject_kind = participant`, `subject_id = delegate_participant_id`). For `platform_record` the caller
supplies the authority record active flag; for `validity` the time window is checked. The caller must resolve the
participant↔operator mapping, verify the supplied PrincipalHostBinding through the authority's
HostBinding verifier (the context carries those verified claims), and check root/governance
authority role and Host-key currentness.

#### HostLicense v2 (external to did-sdk)

HostLicense is not a did-sdk credential profile in v8 and is not in `ProfileRegistry::CORE`.
chain-sdk defines and verifies the current `credential.host-license/v2` Provider VC and its
`credential.host-license-grant/v2` issuance carrier. The issuer is a ServiceID did:web
verification method with role `issuer` and scope `mail`; the licensed Host adds a
HostExecutionProof over the same claims. did-sdk supplies only the Host-side recipient material:
the Host-signed HostKeyAgreement binding (`host.key-agreement/v1`) and the
`host.license-delivery/v1` envelope (see §6.6).

The former did-sdk HostLicense v1, HostLicenseIssuerBinding, embedded issuer chain and
`credential.host-license-grant/v1` carrier (including their grant helpers and FFI) are retired.

### W3C and Anchor Host evidence

#### EmailBindingVC v1 (implemented)

Profile: `credential.email-binding-vc/v1`. The credential remains a W3C VC with the normal
`@context`/`id`/`type`/`issuer`/`issuanceDate`/`credentialSubject`/`credentialStatus`/`proof`
fields. Its `type` array MUST contain `VerifiableCredential` and end with `EmailBindingVC`.

The issuer-signed `credentialSubject` object MUST contain:

| Field | Type | Rule |
|---|---|---|
| `profile` | string | exact `credential.email-binding-vc/v1` |
| `issuer_host` | HostRef | Host that executed the Gateway issuer's issuance |
| `subject_host` | string | HostID whose active PrincipalHostBinding covers the subject Address |
| `email` | string | already canonical lower-case bare addr-spec (the Address principal ID) |

Additional subject claims such as the address key `id` and `binding` remain allowed; top-level
`credentialStatus` remains the standard W3C status field. The issuer `proof` covers every
credentialSubject field including the profile/host
evidence and all other signed body fields. The separate top-level VC extension field `host_proof`
carries a `HostExecutionProof`:

- purpose = `credential.email-binding-vc.issue`;
- payload hash = BLAKE2b-256 of `vc_signing_input` (the issuer signing input over the VC body with
  the issuer proof and `host_proof` excluded);
- its HostRef must equal `credentialSubject.issuer_host`;
- `host_proof` is a proof extension and is excluded from the VC body hash and issuer signing input.

The generic `verify_vc` path rejects an `EmailBindingVC` without this host evidence and verifies
the Host proof for a host-grounded one. Issuer authority checks (Gateway Service), Host-key
currentness, the subject Host's active PrincipalHostBinding, and the EmailBinding Anchor's
status/revocation remain the caller/profile verifier responsibilities. The old hostless
`EmailBindingVC` shape is not a current profile.

`DidSdk::issue_email_binding_vc` takes a live issuer `HostContext`, normalizes the email, creates
the profile subject with the current `issuer_host`, issues through the normal service-VC path and
then attaches the separate Host proof. It does not bypass the issuer authority or status checks
listed above.

#### Anchor profiles

Profiles and issuer Host proof purposes:

| Profile | Purpose | Subject type | subjectHost |
|---|---|---|---|
| `anchor.email-binding/v2` | `anchor.email-binding.issue` | Address (Email) | required |
| `anchor.domain-control/v1` | `anchor.domain-control.issue` | Resource (Domain) | forbidden |

The stored `AnchorRecord` gains optional fields `profile`, `issuer_host`,
`issuer_host_proof` and `subject_host` (serde skips them when absent for old records). Current
records for these two profiles MUST carry `profile`, `issuer_host` and `issuer_host_proof`;
`subject_host` is a valid HostID for EmailBinding and absent for DomainControl. The
chain-owner AnchorProof covers the complete stored record, including these fields and lifecycle
state.

EmailBinding anchor v2 carries the `keyAgreementPublicKey` field in `record.public_payload`:

```json
{"did":"did:key:...","keyAgreementPublicKey":"<unpadded base64url of the 32-byte X25519 public key>"}
```

`record.public_payload` must contain exactly these two string fields. The EmailBinding v2
preimage is `EmailBinding-v2\n{did}\n{email}\n{issuer_did}\n{keyAgreementPublicKey}\n`
(`email` canonical lower-case; `keyAgreementPublicKey` canonical unpadded base64url, 43
characters); its BLAKE2b-256 `payload_hash` covers the key. There is no separate address
key-agreement proof type and no `KeyEncryption` claim/profile. EmailBinding v1 is not accepted.
The Host evidence claims include `public_payload` and `payload_hash`, so the issuer Host proof
covers the key as well; the AnchorProof covers the complete stored record.

The issuer Host proof signs this canonical input:

```text
AnchorHostEvidence-v1
<exact profile ID/version>
<canonical_json(AnchorHostEvidenceClaims)>
```

`AnchorHostEvidenceClaims` is exactly `anchor_type`, `issuer_did`, `payload_hash`, `subject`,
`subject_host`, `service_id`, `delegated_by_did`, `public_payload` and `issuer_host` (optionals
serialize as `null`; all fields are committed). It excludes chain-owner record metadata such as
`anchor_id`, `submitter_id`, creation/validity timestamps and revocation state, which the
AnchorProof covers.
`issuer_host_proof.payload_hash` is over the canonical input and its HostRef must equal
`issuer_host`.

The EmailBinding v2 and DomainControl v1 type-level preimages and payload hash are above. The
record subject must match the claim context (Email for the Address profile, Domain for
DomainControl); the Address profile requires a valid `subject_host`, DomainControl forbids it.
Current acceptance goes through `AnchorVerifier` with the `AnchorProofRoots` from the Host-signed
`host-trust-roots` document: the registered claim verifier enforces the profile, subject rules,
Host proof and type-level claim; the caller then verifies issuer authority, Host-key currentness
and the subject Address's active PrincipalHostBinding. The former public direct claim-helper
entry points are removed and remain private claim helpers only.

`HostIdentityAnchor` v2 is the third host-grounded Anchor claim; its initial-only shape is
specified in §14.

### Extension rule

The core registry accepts only the eight exact profiles above. Extension or
authority-defined profiles are rejected by default. Accepting an extension requires an explicit
registered descriptor with its exact ID/version, authority, format, subjectHost policy and
verifier; no "unknown type" or "registered in chain-owner" fallback is acceptance. Retired
profiles (including generic host-profile VCs, SD/selective VCs, IssuedVc, VP/selective-disclosure,
SelfAssertedCredential and Custom/unknown anchors) are not accepted by the new host-grounded
profiles.

### Registry behavior

`ProfileRegistry::CORE` contains all eight implemented owner-approved profiles: the three Host
profiles, ServiceIdentityBinding v2, EmailBindingVC v1, the three host-grounded Anchor profiles
and AuthorityDelegation v2. `PLANNED_CORE_PROFILES` is empty and remains invisible
to `lookup`, `for_kind` and `matches`. Implementing a profile means adding its claims, signing
input, authority/host verifier, vectors and descriptor to `CORE` together; reserving an ID is not
acceptance and must not be treated as one.

### Resolved decision — AuthorityDelegation v2 merge

Owner decision: **B — stable participant upgrade**. The merged v2 profile requires
`delegate_participant_id`, requires that participant ID to map to the delegate SS58 in the
participant registry, and requires an active PrincipalHostBinding for the participant. The
`delegation_mode` field preserves the two legacy issuer/revocation rule sets
(`platform_record` / `validity`). The frozen wire is in the AuthorityDelegation v2 section of
this annex; the legacy
`PlatformAuthorityDelegation-v1` formats remain historical and are not accepted as v2.

### Remaining work to complete the freeze

- Adopt the new AnchorRecord host fields and Host evidence in chain-owner/Gateway producers;
  until then, no current host-grounded Anchor profile can be produced end to end.
- Adopt AuthorityDelegation v2 (B semantics) in chain-owner/Advanced: resolve the
  participant↔operator registry mapping and supply the active PrincipalHostBinding and mode
  currentness inputs to `verify_with_context`.
- Add deterministic profile-specific test vectors (including AuthorityDelegation
  authority proofs) and negative vectors for hostless, wrong-profile, wrong-authority and
  stale-Host-key cases. The Provider-claims and Anchor-host-evidence signing inputs now have
  cross-language golden vectors.
- Keep `ProfileRegistry::CORE` as the only acceptance set; do not publish/tag/version-bump before
  final release approval.

---

## 18. Anchor claim verification

This section is the normative Anchor claim verification contract.

Status: implementation contract for the two-stage Anchor verification layer.
Host identity and trust-root details: §12 and §6.4.

Anchor acceptance runs one fixed sequence owned by `did_sdk::AnchorVerifier`:

1. **Proof stage / AnchorProof-v1**: a registered `AnchorProofVerifier` checks the proof version,
   nonce, trusted signer root, exact signed `anchor_json` (`AnchorProof-v1` domain) and expected
   anchor id. The trusted set is an `AnchorProofRoots` any-of set of Ed25519 `did:key` DIDs read
   from the Host's signed `host-trust-roots` document. Nonce, signer, anchor-id and signature
   failures are `AnchorProofError`; the proof is never re-signed or re-serialized.
2. **Lifecycle**: `verify_anchor_active` rejects revoked or expired records at the caller's `now`.
3. **Claim stage**: an `AnchorClaimVerifier` selected by the exact
   `(AnchorType, Option<profile>)` key rebuilds the type-specific payload hash and verifies any
   host-grounded evidence.

The default registry is frozen to AnchorProof v1 plus:
`EmailBinding` + `anchor.email-binding/v2`, `DomainControl` + `anchor.domain-control/v1`, and
`HostIdentityAnchor` + `host.identity-anchor/v2`. `IssuedVc` is an explicit extension
(`IssuedVcClaimVerifier`) and is not accepted until registered. Removed legacy AnchorType kinds
no longer exist in the enum; unknown wire kinds fail to decode and unknown claim keys fail closed.

The old public evidence entry points and the source-bound trust store are removed. The
type-level and host-grounded claim helpers remain private and are used only by the registered
verifiers.

### API

```rust
use did_sdk::{
    AnchorClaimContext, AnchorEvidence, AnchorProofRoots, AnchorVerifier, Expectation,
};

let roots: AnchorProofRoots = host_context.trust_roots().await?;
let evidence = AnchorEvidence { anchor_json, proof };
let verified = AnchorVerifier::new(roots).verify(
    &evidence,
    &Expectation::new(anchor_id, nonce),
    &AnchorClaimContext::EmailBinding { did, email, key_agreement_public_key },
    now,
)?;
let record = verified.record();
```

The caller supplies the proof roots, expected anchor id/nonce, claim context and `now`. The
verifier performs no I/O. DomainControl TXT evidence and issuer authority/Host-key currentness
and Address HostBinding currentness remain caller checks after a successful claim verification.

#### Claim types

| Anchor type | Evidence | Verification |
|---|---|---|
| `EmailBinding` anchor v2 | `did`, normalized email, `keyAgreementPublicKey` | Rebuild `EmailBinding-v2\n{did}\n{email}\n{issuer_did}\n{keyAgreementPublicKey}\n`, hash with BLAKE2b-256, compare `payload_hash`, and require `record.public_payload` to be exactly `{"did","keyAgreementPublicKey"}` matching the context |
| `DomainControl` | domain, resolved TXT records | Rebuild `DomainControl-v1\n...`, compare `payload_hash`, require `_email-verification.<domain>` = `ev-anchor=chain:<anchor_id>` |
| `IssuedVc` (extension) | VC | Explicit `IssuedVcClaimVerifier` opt-in; reuse the VC anchor binding check (`anchor_id`, type, issuer, payload hash) |
| `HostIdentityAnchor` | full Host-signed initial anchor in `record.public_payload` | Verify the Host proof, rebuild the claim hash, and check the record issuer/subject; the v2 profile is initial-only |

Preimage bytes end in a trailing newline. Email is trimmed/lowercased and must contain exactly one
`@`; domain is trimmed/lowercased. Fields must not contain newlines.

EmailBinding anchor v2 wire form (the only accepted EmailBinding claim):

- profile `anchor.email-binding/v2`, anchor type `EmailBinding`, subject `Email(<email>)`;
- `record.public_payload` is exactly
  `{"did":"<did:key:...>","keyAgreementPublicKey":"<32-byte X25519 public key>"}`;
- `keyAgreementPublicKey` is the canonical **unpadded base64url** encoding of the 32-byte X25519
  public key (43 characters, no `=`); padded, standard-base64, wrong-length and all-zero values
  fail closed;
- `payload_hash` is `blake2b:` + lowercase hex BLAKE2b-256 of the five-line
  `EmailBinding-v2` preimage above. The preimage covers `did`, canonical `email`, the record
  issuer DID and `keyAgreementPublicKey`;
- the Host evidence claims include `public_payload` and `payload_hash`, so the issuer Host proof
  covers the key as well; the complete stored record is covered by the AnchorProof.

EmailBinding v1 and the retired `KeyEncryption` claim/profile are not accepted. There is no
separate address key-agreement proof type: the X25519 key belongs to the EmailBinding anchor v2
claim.

#### Host-grounded core Anchor profiles

`EmailBinding` anchor v2 and `DomainControl` v1 carry `profile`, `issuer_host`,
`issuer_host_proof` and (for the Address profile) `subject_host` in `AnchorRecord`.
`AnchorHostEvidenceClaims::signing_input(profile)` defines the Host proof input
(`AnchorHostEvidence-v1`) over the immutable claim evidence. The registered claim verifiers
require the exact profile, subjectHost rule, record subject, Host proof and type-level claim.
EmailBinding v2 additionally requires the exact `public_payload` and includes the key in the
payload hash; EmailBinding v1 and `KeyEncryption` are not accepted.

The caller first runs `AnchorVerifier` and then verifies issuer authority, Host-key currentness
and Address HostBinding currentness. Typed claim access (`VerifiedAnchor::claim_as`) exposes
the verified claim only after all three stages succeeded.

#### Lifetime / status separation

`AnchorClaimError` covers malformed evidence and claim mismatch; `AnchorProofError` covers proof
version/nonce/roots/signature/anchor-id failures; lifecycle errors are
`AnchorVerificationError::{AnchorRevoked, AnchorExpired}`. None of these includes VC issuer
authorization, service authorization or `credentialStatus`; those remain separate caller checks.

#### DomainControl TXT evidence

DNS resolution is a host/transport concern. The host supplies the TXT strings resolved for the
domain. The claim verifier requires one value equal to
`domain_control_txt_value(anchor.anchor_id)`. The expected DNS name is exposed by
`domain_control_txt_name(domain)` for logging/diagnostics without requiring DNS in the SDK.

#### IssuedVc extension

`IssuedVc` remains an explicit extension, not part of the default core anchor catalog. Callers
that accept it must register `IssuedVcClaimVerifier`; the helper calls the strict VC anchor
binding check and does not verify the VC's own proof or issuer authorization.

#### HostIdentityAnchor evidence

`HostIdentityAnchor` is special because its complete Host-signed claim is carried in
`record.public_payload`. The registered claim verifier parses that field, validates the Host
proof via `HostIdentityAnchor::verify_host_proof`, checks that the record issuer is the HostID
(an Ed25519 `did:key`) and the record subject is `Host(host_id)`, and compares
`record.payload_hash` with the claim hash. `AnchorClaimContext::HostIdentityAnchor` has no
previous-anchor fields.

HostIdentityAnchor v2 is initial-only: the claim has a current `host_key_binding` and required
`initial_authority_host_bindings`; it has no `previous_anchor_id`, generation or update form.
Initial authority HostBinding proof signatures, authority currentness, chain-owner current
pointer, and lifecycle state are not checked by the claim layer. For an initial anchor the caller
must also verify the authority HostBindings with `HostIdentityAnchor::verify_initial` (or the
chain-owner authority verifier) and verify authority currentness; the claim check here only
validates the embedded claim shape and Host proof.

### Ownership boundary

- did-sdk: AnchorProof-v1 proof verification, lifecycle and type-level claim checks, local root
  and claim-registry checks.
- chain-owner: Anchor body/type registry, storage, lifecycle, AnchorProof signer.
- chain-sdk/host: fetch attested evidence and resolve DNS/authority data; must pass the Host's
  signed `AnchorProofRoots` to the did-sdk verifier and must not replace its trust roots or claim
  validation.

AIMail's `aimail-protocol` re-exports the claim preimage builders, DNS TXT challenge helpers,
`payload_hash` and `AnchorType` from did-sdk, and calls the same `AnchorVerifier` primitives.
Product repositories must not reintroduce call-site-specific claim encoders or claim-type
definitions.

### Tests

The Rust implementation tests cover canonical preimages, hash matching, changed evidence,
DomainControl TXT presence/mismatch, type mismatch, IssuedVc extension opt-in,
HostIdentityAnchor initial claims, root validation and proof failures. Integration tests
in `tests/anchor_verifier.rs` cover the fixed two-stage order, exact registry matching, unknown
claim fail-closed behavior and removed AnchorType wire kinds. The lifecycle and VC-binding tests
are in `tests/anchor_verification.rs`.

---

## 19. Selective-disclosure interoperability

This section is the normative selective-disclosure interoperability contract shared with chain-sdk.

This document fixes the byte-level contract between `did-sdk` and `chain-sdk` for VC-native
salted-hash selective disclosure. Both sides must use the same primitives; no independent
implementations are permitted.

Related: [ChainSdk Interface Contract](https://github.com/metercai/chain-sdk/blob/main/docs/ChainSdk-Interface-Contract.md).

---

### Disclosure

JSON array:

```json
["<base64url(salt)>", "<claim_name>", <claim_value>]
```

- `salt`: 16 bytes from a CSPRNG, stored as canonical base64url without padding. The canonical
  spelling is enforced: padding, non-canonical encodings and decoded lengths other than 16 bytes
  are rejected.
- `claim_name`: non-empty UTF-8 string.
- `claim_value`: any JSON value. The hash input distinguishes its type explicitly; see the
  `_sd` Hash section above.

`Disclosure` lives in `did-sdk`; salt and hash primitives live in did-sdk's internal
`did_sdk::keyvault_core::sd` module.

---

### `_sd` Hash

For a disclosure with raw 16-byte salt, UTF-8 name and JSON value:

```text
SHA-256(
    "did-sdk/sd/v2\0" ||
    u32be(salt_len) || salt(16 raw bytes) ||
    u32be(name_len) || UTF-8(name) ||
    type_tag || u32be(value_len) || value_bytes
)
```

- `u32be` is an unsigned 32-bit big-endian length in bytes. `name_len` is the UTF-8 byte length of
  the name, and `value_len` is the byte length of the encoded value.
- `type_tag` is one byte: `0` null, `1` false, `2` true, `3` number, `4` string, `5` array,
  `6` object.
- For `null`, `false` and `true`, `value_len` is `0` and there are no value bytes.
- For numbers, `value_bytes` is the number's JSON serialization as produced by `serde_json`.
- For strings, `value_bytes` is the raw UTF-8 bytes of the string (without JSON quotes).
- For arrays and objects, `value_bytes` is compact canonical JSON with object keys sorted at every
  level and no insignificant whitespace. Arrays preserve element order.
- The domain separator is the literal ASCII bytes `did-sdk/sd/v2` followed by one NUL byte.
- The disclosure's salt string is canonical base64url-decoded first; the hash input includes the
  resulting 16 raw bytes, never the base64url text.
- Salt length is a fixed-length field and must be exactly 16. The hash primitive rejects any other
  salt length.

`H` is the resulting 32-byte SHA-256 digest.

- `_sd` stores the canonical unpadded base64url of `H`;
- `credentialSubject._sd_alg = "sha-256-v2"`;
- each VC and each attribute has an independent 16-byte CSPRNG salt;
- verification rejects a disclosure whose salt is not canonical unpadded base64url or does not
  decode to exactly 16 bytes;
- `sha-256-v2` is the only supported `_sd_alg`.

---

### `vp_sd_v1` Signing Input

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

- `vc_hash`: BLAKE2b-256 **lowercase hex** (64 characters, no `blake2b:` prefix) of the full VC's
  compact JSON (`serde_json::to_vec` representation, including its proof, `credentialStatus`
  (when present) and `anchor_id` fields
  when present);
- `disclosures_hash`: SHA-256 **lowercase hex** (64 characters) of the canonical JSON of the
  disclosure array. The canonical JSON is compact, sorts object keys recursively, preserves
  disclosure order, and keeps each disclosure as the three-element array
  `[salt, name, value]` with the canonical salt string;
- order of `vc_hash` matches `verifiableCredential`;
- no trailing newline.

The only implementation is `did_sdk::keyvault_core::signing_input::vp_sd_v1`; `chain-sdk` calls
it through `did_sdk::keyvault_core`.

---

### VP Shape

```json
{
  "holder": "did:key:...",
  "verifiableCredential": [ ... ],
  "challenge": "...",
  "domain": "...",
  "disclosures": [ ["salt", "name", "value"] ],
  "proof": {
    "type": "Ed25519Signature2020",
    "verificationMethod": "...",
    "jws": "..."
  }
}
```

- if `disclosures` is present (including `[]`), the holder signs with `vp_sd_v1`;
- if `disclosures` is absent, the VP is an ordinary VP signed with `vp_v1` for backward
  compatibility;
- `proof.jws` is base58btc in the POC, consistent with `did-sdk`.
- each disclosure salt is stored in canonical unpadded base64url; a verifier rejects invalid
  encodings or a decoded length other than 16 bytes.

---

### Verification Order and Shared Grouping

Before proof or disclosure processing, `verify_vp` rejects a VP with more than 256 credentials,
more than 8,192 disclosures, or a serialized JSON size above 16 MiB (16,777,216 bytes), and returns
`InvalidArgument`. These bounds are enforced by verification; the VP builders do not apply them.
The holder and each presented VC must still verify within those bounds.

1. `challenge` equals the expected value;
2. the holder DID resolves and the holder proof verifies over `vp_sd_v1` (or `vp_v1` when
   `disclosures` is absent), using the holder document's authentication method;
3. each VC verifies, including its issuer proof, dates, and selective-disclosure structure: an
   `_sd` array requires `_sd_alg = "sha-256-v2"`, and an unsupported or missing `_sd_alg` is
   rejected (`sd_alg_unsupported`);
4. every disclosure hash must match the `_sd` set of exactly one presented VC under the grouping
   rule below;
5. a disclosure hash matching no VC is `disclosure_hash_mismatch`, and one matching more than one
   VC is `disclosure_ambiguous`;
6. a duplicate name within the matched VC is rejected (`disclosure_duplicate`), while the same
   attribute name may be disclosed from different VCs when its hash resolves to each VC
   independently;
7. a disclosure name that also appears as a top-level plaintext property of the matched VC's
   `credentialSubject` is rejected with `InvalidArgument`; this is not a `disclosure_*` code;
8. anchor / revocation checks are performed by `chain-sdk` separately; `did-sdk` performs none.

**Shared grouping rule.** `build_vp_selective` and `verify_vp` invoke the same grouping routine.
The builder runs it before requesting confirmation and signing, so it does not produce a VP that
the verifier rejects for disclosure attribution. For each disclosure:

- its recomputed hash must appear in exactly one presented VC's `_sd` set (matching more than one
  is `disclosure_ambiguous`, matching none is `disclosure_hash_mismatch`);
- a repeated name within that VC is `disclosure_duplicate`;
- a disclosure name present in plaintext at the top level of that VC's `credentialSubject` is
  rejected with `InvalidArgument`.

The same name may be disclosed from different VCs when each disclosure's hash resolves to its own
VC. Repeating the same stored VC in a selective request can make identical `_sd` hashes match
multiple credential slots and is therefore rejected as ambiguous when a disclosure is being
attributed.

`did-sdk` returns matched disclosures per VC in `credential_disclosures`, aligned with the
`credentials` result array. A disclosure hash that matches no VC is `disclosure_hash_mismatch`; a
hash that matches more than one VC is `disclosure_ambiguous`.

The VP `domain` is included in the holder signing input, but `verify_vp` does not accept or check
an expected domain. Callers must compare `vp.domain` with their expected domain as part of
acceptance.

---

### Error Codes

| Code | Meaning |
|---|---|
| `disclosure_hash_mismatch` | recomputed hash is not in `_sd` |
| `disclosure_duplicate` | same attribute disclosed twice within one VC |
| `disclosure_ambiguous` | recomputed hash matches more than one presented VC |
| `disclosure_missing` | requested/required disclosure is absent |
| `sd_alg_unsupported` | `_sd_alg` is missing or not `sha-256-v2` |

Plaintext/disclosure name overlap is rejected by the shared grouping rule as `InvalidArgument`
rather than a disclosure-named code. A missing or unsupported `_sd_alg` is reported as
`sd_alg_unsupported`.

---

### Privacy Boundary

Selective disclosure prevents hidden-claim disclosure, forged claims, cross-VC linkage (distinct salts) and
dictionary attacks. It does **not** prevent linkability across presentations of the same VC,
colluding verifiers reconstructing attributes, or verifier retention of disclosed values.

BBS+ is not part of this contract. Any future upgrade must add a new, explicitly versioned
mechanism and `_sd_alg` value rather than changing the v2 hash input or `vp_sd_v1`.

---

## 20. Chain-owner AnchorProof trust roots

This section is the normative Chain-owner AnchorProof trust-root contract.

Status: the former built-in and source-bound chain-owner trust-domain bundle is retired.
AnchorProof verification and Host currentness use one `AnchorProofRoots` set read from the
Host's signed `host-trust-roots` document; see §12.

### Trust-root source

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

### Compiled bootstrap bundle

`TrustRootSource::Compiled` reads the release-build list in `src/host/trust_roots.rs`. It is only
a first-provisioning input, never a runtime trust lookup. Release engineering supplies production
roots before a release; an empty list fails initialization closed.

The public chain-owner fixture root is compiled only for did-sdk unit tests or when the
`development-chain-owner-roots` Cargo feature is explicitly enabled. Production builds must not
enable that feature. chain-sdk forwards the same feature name for downstream test adapters.

### Retired API

The old source-bound trust-domain API and direct-evidence verification entry points are
removed. Product verification starts at `AnchorVerifier` (with `AnchorProofRoots`); the
low-level lifecycle helper `verify_anchor_active` and VC-binding helper
`verify_vc_anchor_binding` remain explicit post-proof checks.

### Current limits

- Production roots are release-injected into the compiled bootstrap list; until then `Compiled`
  initialization fails closed.
- Threshold/m-of-n root signatures and old-root-signed rotation chains are not implemented;
  updates replace the signed root set through `replace_trust_roots`.
- AnchorProof root trust does not imply governance-root trust or Host authorization; those are
  separate checks.
