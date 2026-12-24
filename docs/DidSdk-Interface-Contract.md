# DidSdk Interface Contract

> `did-sdk` is the base client-side library for DID, VC-wallet, selective-disclosure and
> credential-profile extensions, and host-supplied anchor evidence verification.

| Item | Value |
|---|---|
| Document | `did-sdk` interface contract |
| Package | `did-sdk` |
| Status | Normative |
| Audience | user-facing SDKs, client applications, binding maintainers |
| Normative | This document is the single source of truth for the DidSdk contract. |
| Trust model | [Trusted-Service-Environment.md](https://github.com/metercai/chain-owner/blob/main/docs/guides/Trusted-Service-Environment.md) is authoritative for the cross-contract concepts of Principal, Key, Role, Credential, Anchor, VC and Proof. This contract remains authoritative for the did-sdk interface. |
| Companion contracts | [Selective Disclosure Interoperability Contract](selective-disclosure-interop.md) |

**Layer rule.** `did-sdk` is a library, not an external service, server, chain node or network
daemon. It knows only its internal modules and host-supplied extension points; it does not
define or reference higher-layer SDKs or services. Chain access, anchor acquisition, registry
data, governance, anchor storage and deployment-specific persistence are host responsibilities.

**Host extension points.**

| Extension point | Host responsibility |
|---|---|
| `KeyVault` | Key custody, random generation and signing. |
| `DidResolver` | Non-native DID resolution methods. |
| `CredentialStore` | Credential persistence and retrieval. |
| `CredentialIssuer` / `CredentialAnchorProvider` / `CredentialStatusResolver` | Host-profile credential issuance, anchor intent/creation and status resolution. |
| `RequestHandler` | User/policy confirmation for signature, VP, authorization and VC issuance operations. |
| `SelfIdentityStateStore` / `SelfIdentityBindingProvider` | Host-process identity metadata and optional binding extension. |
| Host-supplied anchor evidence | Acquisition of raw attested anchor records, selection of trusted sources, and fresh nonces. |

`did-sdk` never fetches anchors, queries chain services or invokes registry/governance APIs. It
can verify anchor attestations supplied by the host through the host evidence path. The library
remains a local client library.

**Trust-model position.** A local DID is a key expression, not a Principal identifier. Stable
principal identifiers (for example `SelfIdentity.self_id`) are distinct from the current
`active_did`. Anchor records are public minimal Credentials; the G8 attestation over an anchor
record is a Proof, not another Credential. `did-sdk` owns local key/DID, VC/VP, credential-wallet
and anchor-evidence mechanics, but does not define Authority, Principal classes or Role
assignments; those are supplied by the trust model and the host/service.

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
              └── Self Identity extension: host-process identity bootstrap
```

Every responsibility in this contract is a step on that spine: **key → DID → signature →
credential → presentation → verification**, with Self Identity applying the same spine to a
host process's own startup identity. There is no second identity stack, no alternate key store
and no hidden backend behind these steps.

The same credential mechanics are used when a host supplies a host-profile W3C credential
through the `CredentialIssuer` / `CredentialAnchorProvider` extension. The host owns issuer
authority, credential meaning and any anchor/status semantics; `did-sdk` owns the credential
body, proof, wallet and verification machinery. No host semantics are built into the library.

Anchor evidence is handled by a separate explicit verification path. The host supplies the
attested anchor record, selects the trusted source or signer, and provides the fresh nonce;
`did-sdk` performs proof, lifecycle and VC-binding verification without network access.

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
  anchor lifecycle checks, VC-to-anchor binding, and source-bound multi-root trust configuration.
  The SDK does not fetch or store anchors.
- **Authorization signatures**: user-side issuance authorization and delegated-anchoring
  declarations computed over the canonical signing inputs.
- **Host-process identity bootstrap**: the Self Identity lifecycle as a local extension of the
  base contract.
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
| **Anchor evidence** | Host-supplied attested anchor evidence can be verified against an explicitly selected or source-bound trust root. The base verifies proof, lifecycle and VC binding but never fetches anchors, verifies issuer authorization, or treats unverified evidence as valid. |
| **Minimum disclosure** | Only the disclosures requested for a presentation are revealed. Salted hashes bind every revealed claim to the credential. |
| **Verification semantics** | VC/VP verification returns structured results with a stable `VerificationReason` and, for VPs, per-credential disclosure attribution. The base performs no network fetch or chain query; anchor evidence is verified only on an explicit anchor-verification call. |
| **Stable formats** | Wire, proof and storage formats are normative. Signing inputs and selective-disclosure primitives have one implementation shared with the companion contracts. |
| **Host-process bootstrap** | Self Identity is a local extension of the base contract. A host process can create or load its local identity from the host `KeyVault`, then use it through the same DID/signing spine. |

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

**Anchor evidence verification.** The base exposes a pure verification layer for host-supplied
anchor evidence:

```rust
pub fn verify_attested_anchor(
    attested: &AttestedAnchor,
    expected_anchor_id: &str,
    expected_nonce: &str,
    expected_signer: &str,
) -> Result<AnchorRecord, AnchorVerificationError>;

pub fn verify_anchor_active(
    anchor: &AnchorRecord,
    now: u64,
) -> Result<(), AnchorVerificationError>;

pub fn verify_vc_anchor_binding(
    vc: &VerifiableCredential,
    anchor: &AnchorRecord,
) -> Result<(), AnchorVerificationError>;

pub fn verify_attested_vc_anchor(
    attested: &AttestedAnchor,
    vc: &VerifiableCredential,
    expected_nonce: &str,
    expected_signer: &str,
    now: u64,
) -> Result<AnchorRecord, AnchorVerificationError>;

pub struct TrustAnchorStore { /* source_id -> trusted signer DIDs */ }

impl TrustAnchorStore {
    pub fn insert_signer(
        &mut self,
        source_id: &str,
        signer_did: &str,
    ) -> Result<(), AnchorVerificationError>;
    pub fn remove_signer(&mut self, source_id: &str, signer_did: &str) -> bool;
    pub fn signers(&self, source_id: &str) -> Option<&BTreeSet<String>>;
    pub fn verify_attested_anchor(
        &self,
        source_id: &str,
        attested: &AttestedAnchor,
        expected_anchor_id: &str,
        expected_nonce: &str,
    ) -> Result<AnchorRecord, AnchorVerificationError>;
    pub fn verify_attested_anchor_with_signer(
        &self,
        source_id: &str,
        expected_signer: &str,
        attested: &AttestedAnchor,
        expected_anchor_id: &str,
        expected_nonce: &str,
    ) -> Result<AnchorRecord, AnchorVerificationError>;
    pub fn verify_attested_vc_anchor(
        &self,
        source_id: &str,
        attested: &AttestedAnchor,
        vc: &VerifiableCredential,
        expected_nonce: &str,
        now: u64,
    ) -> Result<AnchorRecord, AnchorVerificationError>;
}
```

None of these functions performs I/O. `verify_vc` and `verify_vp` do not implicitly invoke them.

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
- `SelfIdentityStateStore::save` takes `expected_revision` and state bytes, and manager reads use
  the refresh/revision rules in §10;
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
| `AnchorType` | `EmailBinding`, `DomainControl`, `HostIdentityAnchor`, `DidDocument`, `Warrant`, `Delegation`, `OrgMembership`, `IssuedVc`, `GatewayAccess`, `Custom(String)`; JSON `{"kind":"..."}` or `{"kind":"Custom","name":"..."}`. |
| `AnchorProfileClass` | `AnchorType::profile_class()` returns `Core` (`EmailBinding`, `DomainControl`, `HostIdentityAnchor`), `Extension` (`IssuedVc`), or `Removed` (`DidDocument`, `Warrant`, `Delegation`, `OrgMembership`, `GatewayAccess`, `Custom`). Removed types remain decodable for historical records but are not issuable or default-acceptable. |
| `AnchorSubject` | `Email(String)`, `Domain(String)` or `Host(String)`; JSON `{"kind":"Email|Domain|Host","value":"..."}`; Host value is a HostID. |
| `AnchorProof` | `version`, `nonce`, `attested_at`, `signer`, `signature`. |
| `AttestedAnchor` | `anchor_json` (exact signed UTF-8 anchor JSON) and `proof: AnchorProof`. |
| `AnchorRecord` | `anchor_id`, `anchor_type`, `submitter_id`, `issuer_did`, `delegated_by_did`, `payload_hash`, `revoked`, `created_at`, `valid_until`, optional `subject`, `public_payload`, `service_id`, and optional host-grounded profile evidence `profile`, `issuer_host`, `issuer_host_proof`, `subject_host`. |
| `TrustAnchorStore` | Source-bound map of trusted attestation signer `did:key` values; multiple signers per source; low-level store remains caller-populated for tests/adapters. |
| `ChainOwnerTrustDomain` | Built-in immutable chain-owner G8 trust domain (source id + root did:keys); production and development constants; no public constructor. |
| `PreloadedChainOwnerTrust` | Trusted verifier built from a built-in domain; Anchor/VC-anchor/currentness verification wrappers use only those compiled roots. |
| `AnchorVerificationError` | Stable error enum for proof, nonce, signer, anchor-id, lifecycle, VC-binding, credential and trust-store failures. |
| `ProfileRegistry` | Static owner-approved core profile catalog. `ProfileRegistry::CORE.profiles()`, `lookup(profile)`, `for_kind(kind)`, `matches(profile, kind)`. Only profiles with implemented host-aware wire forms are registered. |
| `PLANNED_CORE_PROFILES` | Currently empty; future frozen metadata for a core profile not yet implemented would reserve the exact ID/version and policy without acceptance by `ProfileRegistry::CORE`. |
| `CredentialProfile` | Registered profile descriptor: exact `profile` string, `kind`, `credential_kind`, `format`, `subject`, `issuer_authority`, `subject_host`. |
| `CredentialProfileKind` | Core semantic profile identifiers: `HostKeyBinding`, `PrincipalHostBinding`, `EmailBinding`, `DomainControl`, `HostIdentityAnchor`, `EmailBindingVc`, `HostLicense`, `ServiceIdentityBinding`, `AuthorityDelegation`. A variant does not imply registration. |
| `CredentialKind` / `CredentialFormat` / `CredentialSubjectKind` / `CredentialIssuerAuthority` / `SubjectHostPolicy` | Profile metadata enums used by registered descriptors; see §6.6. |
| `ProviderAuthorityProof` | Typed `{scheme, data}` authority proof used by new Provider-format VCs. The profile fixes the allowed scheme and signer rules. |
| `ServiceIdentityBinding` | Host-grounded `credential.service-identity-binding/v1` Provider VC with typed claims, authority proof and issuer Host proof; `verify_proofs` checks the built-in proofs only. |
| `AuthorityDelegation` | Host-grounded `credential.authority-delegation/v2` Provider VC with owner-selected B semantics: issuer/delegate SS58, `delegate_participant_id`, mode-specific fields, root authority proof and issuer Host proof. `verify_with_context` takes the participant mapping and active PrincipalHostBinding currentness context. |
| `HostLicense` | Host-grounded `credential.host-license/v1` Provider VC with stable HostID + machine key, HostLicense v3 quotas/expiry, Advanced issuer DID proof, licensed Host co-signature, and embedded ServiceIdentityBinding v1 + optional AuthorityDelegation v2 issuer chain. `verify_with_context` checks root/delegation linkage, SIB/AD currentness and expiry. |
| `HostLicenseIssuerChain` / `HostLicenseIssuerSigner` | Embedded SIB + optional AD issuer chain and Advanced issuer DID signer/issuance helper. |
| `HostLicenseGrant` / grant helpers | Transferable `credential.host-license-grant/v1` carrier (claims + platform authority proof, not a verifier-accepted credential). `author_host_license_grant` signs the platform side; `complete_host_license_grant` verifies the grant and adds the licensed Host proof. Python/Node expose the same grant author/complete functions and proof-only HostLicense verification. |
| `EmailBindingVC` profile helpers | `attach_email_binding_vc_host_proof`, `verify_email_binding_vc_host_evidence`, `EmailBindingVcError`: W3C EmailBindingVC host evidence and separate `host_proof`; the generic VC verifier enforces it. |
| `AnchorHostEvidenceClaims` | Immutable issuer-Host-signed Anchor claims: `anchor_type`, `issuer_did`, `payload_hash`, `subject`, `subject_host`, `service_id`, `delegated_by_did`, `public_payload`, `issuer_host`; `signing_input(profile)` uses `AnchorHostEvidence-v1`. |
| `verify_hosted_anchor_claim` / `HostedAnchorClaimError` | Verifies the three host-grounded Anchor profiles: exact profile registration, subjectHost rules, Host proof, record subject and type-level claim. G8, issuer authority and currentness remain caller steps. |
| `ProviderCredentialError` | Stable error enum for Provider-format credential shape, proof and signing failures. |
| `ActorContext` | Action context: `principal: PrincipalRef`, optional `role: RoleRef`, `host: HostRef`, optional `principal_host_binding: PrincipalHostBindingRef`; shape validation plus the `verify` helper with supplied authority/role callbacks. |
| `PrincipalRef` | Stable Principal reference: `kind`, `id`; Host principals use `host`, HostedPrincipals use address/service/participant or an authority-defined kind. |
| `RoleRef` | `role`, optional `scope`, optional `workspace`; mirrors HostBindingClaims constraints. |
| `PrincipalHostBindingRef` | `binding_hash`, the immutable PrincipalHostBinding claims hash. |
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
| Anchor evidence | `AnchorVerificationError` (`UnsupportedVersion`, `NonceMismatch`, `SignerMismatch`, `UntrustedSigner`, `InvalidProof`, `InvalidAnchorJson`, `AnchorIdMismatch`, `AnchorRevoked`, `AnchorExpired`, `AnchorTypeMismatch`, `IssuerMismatch`, `CredentialAnchorMissing`, `PayloadHashMismatch`, `InvalidTrustAnchor`, `NoTrustedSigner`, `InvalidCredential`) |
| Input / availability | `BackendUnavailable`, `InvalidArgument`, `Unsupported`, `ConfigError` |
| Self Identity | `SelfIdentityNotFound`, `SelfIdentityRevoked`, `SelfIdentityBindingUnavailable`, `SelfIdentityBindingInvalid`, `SelfIdentityStateConflict` |

`ConfirmationUnavailable` means that no handler is installed; it is distinct from `UserRejected`,
which means that an installed handler declined. `UserRejected` maps 1:1 to Python
`UserRejectedError` and Node `code === "UserRejected"`. The Python binding maps
`ConfirmationUnavailable` to `ConfirmationUnavailableError`, and Node exposes it as
`err.code === "ConfirmationUnavailable"`. KeyVault failures preserve their specific password,
format, decryption and lock meanings; the complete mapping is in §3.4.

`SelfIdentityStateConflict` is returned when Self Identity state revisions conflict or when the
store is behind the manager's in-memory revision. Handler callback exceptions and malformed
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
| `HostDid` | `host-did/` | Ed25519 only | Local Host identity key, e.g. Gateway Host |
| `ServiceDid` | `service-did/` | Ed25519 only | Service instance identity |
| `IssuerDid` | `issuer-did/` | Ed25519 only | Service anchor issuer |
| `Attestation` | `attestation/` | Ed25519 only | Dedicated attestation signer |

Invalid namespace/algorithm combinations are rejected with `AlgorithmMismatch`.
`HostDid`, `ServiceDid`, `IssuerDid` and `Attestation` are independent namespaces: they must not reuse
`ClientDid`, `ParticipantDid` or `ChainAccount` keys, and a key from one namespace cannot be
used through another namespace's signing entry point. A ServiceDID, IssuerDID, attestation key
and chain-account key are distinct keys.

```rust
pub struct KeyId(pub String);
// "{namespace_prefix}{local_id}"
// chain-account/<valid SS58 account id>
// participant-did/did_key_<multibase>
// client-did/did_key_<multibase>
// host-did/did_key_<multibase>
// service-did/did_key_<multibase>
// issuer-did/did_key_<multibase>
// attestation/did_key_<multibase>
// address-key-agreement/x25519_<lowercase hex public key>
```

`KeyId::namespace()` and `KeyId::local_id()` parse the prefix. `FileKeystore` enforces the local-id
format when loading its index: `ChainAccount` local ids must be valid SS58 accounts, and every
Ed25519 namespace local id must start with `did_key_` followed by a valid `did:key` multibase
public key.

The namespace gate is enforced by `sign_checked`:

| Entry point | Expected namespace | Expected algorithm |
|---|---|---|
| Chain extrinsic | `ChainAccount` | `Sr25519` |
| Participant assertion / VC | `ParticipantDid` | `Ed25519` |
| Client DID signature / VP | `ClientDid` | `Ed25519` |
| Local Host identity key | `HostDid` | `Ed25519` |
| Service instance identity signing | `ServiceDid` | `Ed25519` |
| Issuer / anchor assertion signing | `IssuerDid` | `Ed25519` |
| Attestation signing | `Attestation` | `Ed25519` |
| Address X25519 child (derived only) | `AddressKeyAgreement` | `X25519` |

`AddressKeyAgreement` keys exist only as the HKDF-SHA-256 child of a `ClientDid` Ed25519 address
key (`derive_x25519`); `KeyAlgorithm::X25519` cannot sign.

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
└── address-key-agreement/
    └── x25519_<hex public key>-<16-hex-suffix>.enc
```

- one namespace subdirectory per class and one `.enc` file per key;
- `.index.lock` is a persistent lock file used for OS advisory locking; it is not deleted after an
  operation, and the OS releases the lock when the file handle closes or the process exits;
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

`FileKeystore::new(path, password)` creates the namespace directories, validates the index under a
shared OS lock, and rejects an empty password with `InvalidPassword`. The index is not cached:
every key operation reloads it from disk while holding the OS lock, so keys generated or deleted by
another `FileKeystore` instance become visible on the next operation. Keys are decrypted lazily on
first use. On load:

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
file I/O and OS-lock waits are offloaded from async workers, and reads use a
metadata-invalidated index cache with singleflight reload. The
`FileKeystore::new` constructor remains synchronous and validates the index at startup.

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

`did_sdk::keyvault_core::signing_input` is the single implementation of the protocol signing byte
layouts. All functions return the exact bytes to sign; no trailing newline unless stated.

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

No host re-implements these layouts. Application-level payloads and protocol-specific signature
headers are not part of this crate; a consuming protocol defines and verifies its own envelope.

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
  its persistent Self Identity metadata and `KeyVault` by calling `attach_did_key`.
- A local DID is a key expression. Which Principal controls it is established by the host's
  SelfIdentity state or other host-provided binding evidence, not by the DID syntax itself.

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
the order of the VC hashes, is
shared with the
[Selective Disclosure Interoperability Contract](selective-disclosure-interop.md).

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
Credential; a G8 attestation is a Proof, not a Credential. `verify_vc` verifies the VC's proof and
date fields but not the G8 proof; anchor evidence is verified only through the explicit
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

Non-W3C credentials such as `SelfIdentityBinding-v1` remain provider-extension credentials
(`SelfIdentityBindingProvider`) rather than being forced into the W3C VC wallet. A generic
credential extension may expose a common read/verification surface, but its domain verification
semantics remain host-defined.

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

The anchor verification layer is pure and host-fed. It is exported from `did_sdk` and
`did_sdk::anchor`.

**`verify_attested_anchor`.** Given an `AttestedAnchor`, the expected anchor id, the expected
nonce and an explicitly selected attestation signer, it:

1. requires proof version 1;
2. requires the proof nonce to equal the expected nonce;
3. requires the proof signer to equal the selected `did:key`;
4. parses `anchor_json` as `AnchorRecord`;
5. requires the record's `anchor_id` to equal the expected anchor id;
6. verifies the Ed25519 signature over:

   ```text
   AnchorAttestation-v1\n{nonce}\n{attested_at}\n{anchor_json}
   ```

   where `{anchor_json}` is the exact signed JSON text.

The signed JSON is not re-serialized before verification. Malformed JSON, unsupported version,
nonce/signer/anchor-id mismatch, invalid trust anchor and signature failure return
`AnchorVerificationError`; the function performs no I/O.

**`verify_anchor_active`.** Rejects a revoked anchor and an anchor whose non-zero `valid_until`
is at or before the supplied `now`; `valid_until == 0` is permanent.

**`verify_vc_anchor_binding`.** Requires an `IssuedVc` anchor, checks that the VC's top-level
`anchor_id` equals the anchor id, checks that the anchor issuer equals the VC issuer, recomputes
`anchor_payload_hash(vc)`, and compares it with the signed anchor payload hash.

**`verify_attested_vc_anchor`.** Composes proof verification, lifecycle check and VC binding for
an `AttestedAnchor` and VC at a caller-supplied Unix time. It does not verify the VC proof,
issuer-participant authorization, service authorization or `credentialStatus`.

**Host-grounded core Anchor profiles.** The EmailBinding anchor v2 and DomainControl profiles
(`anchor.email-binding/v2`, `anchor.domain-control/v1`) carry `profile`, `issuer_host`,
`issuer_host_proof` and (for the Address profile) `subject_host` in `AnchorRecord`.
`AnchorHostEvidenceClaims::signing_input(profile)` defines the Host proof input
(`AnchorHostEvidence-v1`) over the immutable claim evidence. `verify_hosted_anchor_claim`
verifies the exact registered profile, subjectHost rule, record subject, Host proof and the
type-level claim. EmailBinding v2 additionally requires
`record.public_payload == {"did", "keyAgreementPublicKey"}` and includes the key in the
`EmailBinding-v2` preimage/payload hash; EmailBinding v1 and `KeyEncryption` are not accepted.
The default `AnchorVerifier` claim registry registers EmailBinding v2, DomainControl v1 and
HostIdentityAnchor v1. The caller first verifies G8 with `verify_attested_anchor`, then verifies
issuer authority, Host-key currentness and Address HostBinding currentness. Existing hostless
legacy records are verified by `verify_anchor_type_claim`; current acceptance must use
`verify_hosted_anchor_claim` and must not downgrade to the legacy function. For profile-bearing
records, `verify_anchor_type_claim` also automatically enforces the profile Host evidence and
fails closed, so the legacy path cannot bypass it.

Callers must verify VC proof and any issuer/service policy separately. A successful anchor
verification means only that the host-supplied anchor evidence is authentic and bound to the VC;
it is not by itself a complete VC acceptance decision.

### 6.4 Trust anchor store

`TrustAnchorStore` provides source-bound, multi-root trust configuration:

- the map key is a host-defined `source_id`; the host selects the source from local trusted
  configuration, never from untrusted evidence;
- each source may contain multiple Ed25519 `did:key` attestation signers, allowing rotation and
  multiple accepted signers;
- signer insertion validates the Ed25519 `did:key` and rejects an empty source id;
- an unknown source, an empty store and an untrusted signer fail closed;
- `signers()` exposes the trusted signer set for a source;
- `verify_attested_anchor` accepts any trusted signer for the selected source;
- `verify_attested_anchor_with_signer` additionally pins one signer for the selected source,
  enabling explicit root selection;
- `verify_attested_vc_anchor` performs proof, lifecycle and VC-binding checks for a source.

The low-level store is populated by the trusted host or deployment for tests and service
adapters. Product clients use the built-in `ChainOwnerTrustDomain` preload API:

- `CHAIN_OWNER_PRODUCTION_TRUST_DOMAIN` (`chain-owner.production`) reads
  `CHAIN_OWNER_PRODUCTION_ROOT_DIDS`, which release engineering must populate; an empty list
  fails closed.
- `CHAIN_OWNER_DEVELOPMENT_TRUST_DOMAIN` (`chain-owner.development`) has no roots unless the
  public fixture root is compiled under `cfg(test)` or the explicit
  `development-chain-owner-roots` Cargo feature. Production builds must not enable that feature.
- `built_in_chain_owner_trust_domain(source_id)` resolves only compiled built-in domains; there is
  no arbitrary root constructor on the preloaded path.
- `PreloadedChainOwnerTrust` verifies G8 Anchor/VC-anchor/currentness proofs against the compiled
  roots with any-of semantics. See `ChainOwner-Trust-Bundle.md`.

A source is a host-defined trust-domain label; the store does not discover it from network
responses. The current profile verifies the G8/`AnchorAttestation-v1` attestation scheme;
different trust proof schemes (for example future distributed-ledger proofs) require a separate
verifier behind the same anchor-record/VC-binding boundary.

### 6.5 Host context and HostBinding issuance

`HostContext` is the process-level Host signing capability. It is obtained only from
`HostRuntime::context()` and exposes the current HostID/HostDID/HostKeyBinding identity, `host_ref`
and Host execution-proof signing. It does not expose HostSeed, rotation or HostState mutation; a
context built from a child runtime signs with the inherited key and reports `is_main() == false`.
It signs initial/update HostIdentityAnchor claims through
`sign_initial_host_identity_anchor` and `sign_host_identity_anchor_update`.

`accept_principal_host_binding(host, claims)` signs a proposed claim set with the bound Host.
`issue_principal_host_binding(authority_host, authority, claims, host_acceptance)` signs and
assembles a `PrincipalHostBinding` using the built-in `did:key-ed25519-v1` authority proof after
checking issuer/issuerHost, the bound Host acceptance proof and initial-HKB pin structure. Products
still implement `HostBindingAuthoritySigner`, authority role/registry policy, storage and
revocation. See `Principal-Host-Binding-Contract.md` and `Host-Identity-Contract.md`.

### 6.6 Credential profile registry

`ProfileRegistry::CORE` is the static catalog of implemented owner-approved core credential
profiles. It currently registers all ten core profiles:

- `host.key-binding/v1` — HostKeyBinding, Provider VC, subject Host, issuer authority Host self,
  subjectHost Required;
- `host.principal-binding/v1` — PrincipalHostBinding, Provider VC, subject HostedPrincipal, issuer
  authority Principal authority, subjectHost BoundByHostBinding;
- `host.identity-anchor/v1` — HostIdentityAnchor, Anchor claim, subject Host, issuer authority Host
  self, subjectHost Required.
- `credential.service-identity-binding/v1` — ServiceIdentityBinding, Provider VC, subject Service,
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
- `credential.host-license/v1` — HostLicense, Provider VC, subject Host, issuer authority Advanced
  Service, subjectHost Required; embedded SIB + optional AD issuer chain and licensed Host
  co-signature.

Profiles are registered by exact on-wire profile/version string. `lookup`, `for_kind` and
`matches` reject unregistered, wrong-version and wrong-kind profile strings. HostKeyBinding,
PrincipalHostBinding, HostIdentityAnchor, ServiceIdentityBinding, EmailBindingVC and
`verify_hosted_anchor_claim` now check their profile through this registry. The IDs/versions and
metadata of all ten core
profiles are frozen in
`Credential-Profile-Wire-Contract.md`; all ten core profiles are registered and all extension
profiles are not. The AuthorityDelegation v2 merge decision is resolved to option B (stable
participant upgrade) and the wire is frozen in §3.2; the HostLicense wire is frozen in §3.3. See
`Credential-Profile-Registry.md` for the catalog and pending product integration work.

### 6.7 Actor context

`ActorContext` carries `principal`, optional `role`, `host` and optional
`principal_host_binding`. `PrincipalRef` uses the stable `kind`/`id` pair from HostBindingClaims;
Host principals may omit the binding ref, while HostedPrincipals must carry one. The SDK provides
value types, shape validation and `ActorContext::verify`, which checks live HostRef equality,
binding subject/host/hash/active/role constraints through a supplied
`HostBindingAuthorityVerifier`, and calls an `ActorRoleAuthorizer`. Global Host currentness,
authority lifecycle policy, product action-entry enforcement and action-specific evidence remain
caller/product responsibilities. See `Actor-Context-Contract.md`.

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
`VerifiableCredential` struct. All three serialize a present `credentialStatus` field; the issuer
proof covers it, and `vc_hash` (including proof and `credentialStatus`) is the credential-store
key described in §5.5. `anchor_payload_hash` is the anchor payload hash; the issuer and holder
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

- `SelfIdentityManager`, `SelfIdentityStateStore`, `SelfIdentityBindingProvider` and the Self
  Identity lifecycle. Bindings cannot create, persist, rotate, activate, revoke or restore local
  self identities.
- host `KeyVault` and `DidResolver` injection. Bindings use the built-in
  `FileKeystore`/`MemoryKeystore` selection and built-in DID resolution; only the configuration
  overrides exposed by each binding apply.
- `issue_service_vc`, `CredentialIssuer`, `CredentialAnchorProvider`, `CredentialStatusResolver`,
  `set_credential_status_resolver` and `check_credential_status`. Bindings expose self-asserted,
  selective and verification APIs, but host-profile issuance and host status resolution are
  Rust-only.
- prebuilt production trust domains and issuer/authority policy. Bindings expose stateless
  signer-pinned verification helpers and a caller-configured `TrustAnchorStore` (multiple signers
  per source, any-of verification); no production roots are built into the bindings.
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
`hostId`/`host_id`, `hostDid`/`host_did`, `hostHome`/`host_home`, `isMain`/`is_main`,
`hostRef`/`host_ref`, `info`, `signCurrent`/`sign_current` and
`signExecution`/`sign_execution`; the verified Host trust-root set is exposed as
`trustRoots()`/`trust_roots()` and a Host main handle can `replaceTrustRoots(rootDids)` /
`replace_trust_roots(root_dids)` to atomically replace the whole set with a HostDID-signed
document. A Host main handle can also `await rotate()` to advance the HostKeyBinding generation;
rotation does not re-sign the trust-roots document.
`issueChildSession`/`issue_child_session` returns the sensitive
HostDID-seed-bearing child-session payload and `HostRuntime.fromChildSession`/`from_child_session`
constructs an inheriting child handle (child handles cannot rotate). Both initial factories return
an awaitable; missing/corrupt state never creates a Host, and no binding constructs a Host
implicitly. HostContext-consuming issuance of PrincipalHostBinding, ServiceIdentityBinding v1
and AuthorityDelegation v2 is exposed through the HostRuntime handle, and EmailBindingVC
issuance is exposed on DidSdk with an issuer Host handle; HostLicense v1 issuance remains
Rust-only.

HostRuntime handles also expose the Host-side acceptance and currentness proofs:
`acceptPrincipalHostBinding`/`accept_principal_host_binding` signs proposed PrincipalHostBinding
claims; `signInitialHostIdentityAnchor`/`sign_initial_host_identity_anchor` and
`signHostIdentityAnchorUpdate`/`sign_host_identity_anchor_update` produce HostIdentityAnchor
bodies. Authority-side HostBinding issuance is exposed through
`issuePrincipalHostBinding`/`issue_principal_host_binding`; authority role/registry checks,
authority lifecycle and chain-owner submission remain caller responsibilities. ActorContext
verification is exposed through `HostRuntime.verifyActorContext` /
`verify_actor_context` with a live Host handle and a role callback, and
`DidSdk.principalHostBindingHash` / `principal_host_binding_hash` returns the immutable binding
hash used by the ActorContext reference.

Anchor verification is available as signer-pinned helpers:

- Node `DidSdk.verifyAttestedAnchor`, `verifyAnchorActive`, `verifyVcAnchorBinding`,
  `verifyAttestedVcAnchor`, `verifyHostedAnchorClaim`;
- Python `DidSdk.verify_attested_anchor`, `verify_anchor_active`, `verify_vc_anchor_binding`,
  `verify_attested_vc_anchor`, `verify_hosted_anchor_claim`.

They accept anchor/attestation/VC JSON and, for `verifyHostedAnchorClaim`, a context object:
`{"kind":"EmailBinding","did":"...","email":"...","key_agreement_public_key":"..."}`
(`keyAgreementPublicKey` is also accepted as the key field name) or
`{"kind":"DomainControl","domain":"...","txt_records":[...]}`. Verification failure throws
`InvalidArgument` (Node error code `InvalidArgument`; Python `InvalidArgumentError`). These helpers
do not manage trust roots, issuer authority/currentness or lifecycle receipts on behalf of the
caller; the caller supplies the expected signer and checks currentness.

Both bindings also expose `TrustAnchorStore` (`new TrustAnchorStore()` /
`TrustAnchorStore()`): `insertSigner`/`insert_signer`, `removeSigner`/`remove_signer`,
`signers`, `verifyAttestedAnchor`/`verify_attested_anchor`,
`verifyAttestedAnchorWithSigner`/`verify_attested_anchor_with_signer` and
`verifyAttestedVcAnchor`/`verify_attested_vc_anchor`. Sources and signers are caller-configured;
the bindings build in no production roots and still do not perform issuer/lifecycle policy.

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
`ConfirmationUnavailable` (Python `ConfirmationUnavailableError`, Node `code ===
"ConfirmationUnavailable"`). Callbacks receive one event object and return `true`/`false` or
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
  inherits `ValueError` rather than `DidSdkError`. `NotFoundError` covers `KeyNotFound`, `VcNotFound`
  and `SelfIdentityNotFound`; `InvalidArgumentError` covers `InvalidArgument`,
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
| Extension namespaces | `HostDid`, `ServiceDid`, `IssuerDid` and `Attestation` are independent host-selected key classes and cannot reuse client, participant, chain-account or each other's keys. |
| Vault file integrity | Namespace, algorithm, index record and file header must agree before a key is used. |
| Vault concurrency | FileKeystore uses OS advisory locks, reloads the disk index for key operations, and invalidates cached keys removed from disk; no age-based stale lock stealing. |
| Password handling | Password sources are env, file, auto-generated file or prompt; password files enforce private permissions and bounded size, empty KeyVault passwords are rejected, and passwords are never written to configuration or logs. |
| Key derivation | `derive_key` accepts only `ServiceDid` / Ed25519, returns an opaque zeroizing secret and never exports the seed. |
| Signing-input authority | Only `keyvault_core::signing_input` defines the protocol signing byte layouts. |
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
| Anchor evidence | An `AttestedAnchor` is accepted only after proof, nonce, signer, anchor-id and anchored-JSON verification; lifecycle and VC binding are separate explicit checks; no network fetch or implicit execution is involved. |
| Anchor trust roots | Production clients use the compiled built-in chain-owner trust domains; production roots are release-injected, test roots require `cfg(test)`/the explicit development feature, and neither the proof nor a network response can select its own trusted root. The low-level source-bound `TrustAnchorStore` remains for tests/service adapters. |
| VC confidentiality | VC and disclosures are held in the same `DVCS` encryption envelope. |
| SD proof binding | `vp_sd_v1` covers the holder, challenge, domain, disclosures hash and every VC hash. |
| Delegation binding | `DelegationAuthorization-v1` covers `vc_hash`, `delegate_did`, `delegate_operator` and `timestamp`. |
| Explicit signer | The signer DID is selected explicitly; a mismatched key or namespace is rejected. |
| Host-process identity | Self Identity metadata and history persist through a revision-checked `SelfIdentityStateStore` while key material stays in the `KeyVault`; managers reload committed state, unknown keys require explicit `adopt_key`, restore validates keys/DIDs and cannot revive revocations. |

---

## 10. Self Identity extension

Self Identity is a local extension built on the base contract and is specified here as a
normative supplement. It provides **identity bootstrap for a host process that runs
`did-sdk`**: before the process signs, issues, holds or verifies a credential, it can create or
load its own local identity from the host `KeyVault`, select its active DID, and continue along the
same signing and credential spine. It adds no authority or registry semantics to the base.

### 10.1 Bootstrap model

```text
host process starts
  └── open SelfIdentityManager(vault, namespace, optional provider, state store)
        ├── load persisted schema-v2 metadata; reject old schemas
        ├── reconcile recorded identities with the KeyVault (missing/invalid keys become Revoked)
        ├── list / load current identities; unknown KeyVault keys are not auto-adopted
        ├── create / ensure a key for the caller's stable self_id
        ├── rotate / activate / revoke as lifecycle requires; history is retained by self_id
        └── backup / restore metadata; key material stays in the KeyVault
```

- `self_id` is a **caller-provided stable identifier**. It is not generated from the key and is
  not required to equal `active_did`. Hosts typically pass a stable HostID; service layers pass a
  stable ServiceID.
- In trust-model terms, `self_id` is the stable Principal identifier and `active_did` is the
  current Key expression. Rotation changes the Key, not the Principal.
- The manager does not define a separate HostIdentity type. Host identity uses the same
  `SelfIdentity` / `SelfIdentityManager` implementation as any other stable local identity.
- `active_did` is the current rotation point. Each key generation creates an Ed25519 key in the
  manager's supplied `KeyNamespace` and derives a `did:key` from its public key.
- The manager delegates all key operations to `KeyVault`. It owns no second seed store, never
  exports seed or private-key bytes, and may share the same `KeyVault` as the process's `DidSdk`.
- Metadata and DID history are persisted through the supplied `SelfIdentityStateStore` with
  revision compare-and-swap. Each successful mutation is saved before it is treated as current.
  Keys remain only in the `KeyVault`; the state store holds metadata, not key material.
- Keys already present in the manager's namespace are not imported implicitly. A host that wants
  to adopt one explicitly calls `adopt_key(self_id, key_id, label)`.
- The manager does not implement host/registry authority, roles, delegation, chain access, anchors
  or membership. Those remain outside the base and are supplied through the binding extension.
- The manager is not a network client and does not verify authority credentials by itself.

### 10.2 Stable HostID helpers

Host ID derivation is a small generic did-sdk helper; it does not add a new identity type or a
new manager. The helpers are exported from `did_sdk::host_id` (and re-exported at crate root):

```rust
pub fn canonical_host_home(path: impl AsRef<Path>) -> Result<String, DidSdkError>;
pub fn machine_fingerprint() -> Result<String, DidSdkError>;
pub fn derive_host_self_id(
    canonical_host_home: &str,
    machine_fingerprint: &str,
) -> Result<String, DidSdkError>;
```

Rules:

- `canonical_host_home` requires an existing Host home and returns its canonical UTF-8 path.
- `machine_fingerprint` uses `AIMAIL_HARDWARE_FINGERPRINT` when non-empty; otherwise it hashes a
  stable platform machine identifier (Linux machine-id, macOS IOPlatformUUID, Windows
  MachineGuid) under `AIMailMachine-v1`. It does not use the current hostname, MAC address or a
  removable-disk identifier.
- `derive_host_self_id` returns `host_` followed by 64 lowercase hex characters:
  `lowerhex(SHA256("AIMailHostID-v1" || NUL || canonical_host_home || NUL || machine_fingerprint))`.
- The helpers do not perform authentication, chain registration or license verification.

### 10.3 Types

```rust
pub struct SelfIdentity {
    pub self_id: String,       // caller-provided stable identifier
    pub active_did: String,    // current rotatable did:key
    pub key_id: KeyId,
    pub label: Option<String>,
    pub state: SelfIdentityState,
    pub created_at: u64,
    pub updated_at: u64,
}

pub enum SelfIdentityState {
    Active,    // current identity
    Inactive,  // historical identity that may be activated again
    Revoked,   // current or historical identity that cannot be activated or rotated
}

pub trait SelfIdentityStateStore: Send + Sync {
    async fn load(&self) -> Result<Option<Vec<u8>>, DidSdkError>;
    async fn save(&self, expected_revision: u64, state: &[u8]) -> Result<(), DidSdkError>;
}

pub struct FileSelfIdentityStateStore { /* path */ }
pub struct MemorySelfIdentityStateStore { /* state */ }

impl FileSelfIdentityStateStore {
    pub fn new(path: impl Into<PathBuf>) -> Self;
}

impl MemorySelfIdentityStateStore {
    pub fn new() -> Self;
}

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

`SelfIdentityStateStore::save` is a compare-and-swap: `expected_revision` is the revision the
caller believes is current (`0` when no state exists), and `state` must be JSON with top-level
`revision = expected_revision + 1`. A store must reject a mismatch with
`DidSdkError::SelfIdentityStateConflict` without writing.

The persisted `ManagerState` schema is version 2 and contains `schema_version`, `identities`,
`history` and `revision`:

```text
ManagerState {
  schema_version: 2,
  identities: { <stable self_id>: SelfIdentity },
  history: { <stable self_id>: [SelfIdentity] },
  revision: 3
}
```

`identities` has one current record per stable `self_id`; `history` is keyed by the same stable
`self_id` and contains prior active DID records with the same `self_id`. Every current and
historical `(key_id, active_did)` pair must be unique. Old ID=DID state files are rejected and are
not migrated.

`FileSelfIdentityStateStore` persists manager metadata as a 0600 atomic JSON write and serializes
saves with an exclusive OS lock on `<state-file-name>.lock` as well as the revision check.
`MemorySelfIdentityStateStore` performs the same revision check in memory and keeps state only for
the lifetime of the process. State files and backups are plain JSON: they are neither encrypted nor
authenticated, and restore relies on structural, key-binding and revocation checks rather than
provenance. The manager commits every mutation through the store before it becomes the in-memory
current state. Current records may be `Active` or `Revoked`; `Inactive` records live in history.

The built-in `FileSelfIdentityStateStore` provides no MAC/authentication; hosts needing integrity
against a local-writer adversary inject an authenticated `SelfIdentityStateStore`.

### 10.4 `SelfIdentityManager`

```rust
pub struct SelfIdentityManager {
    /* KeyVault + persisted state store + optional binding provider */
}

impl SelfIdentityManager {
    pub async fn open(
        vault: Arc<dyn KeyVault>,
        namespace: KeyNamespace,
        provider: Option<Arc<dyn SelfIdentityBindingProvider>>,
        store: Arc<dyn SelfIdentityStateStore>,
    ) -> Result<Self, DidSdkError>;

    pub fn namespace(&self) -> KeyNamespace;

    pub async fn create(&self, self_id: &str, label: Option<&str>)
        -> Result<SelfIdentity, DidSdkError>;
    pub async fn ensure(&self, self_id: &str, label: Option<&str>)
        -> Result<SelfIdentity, DidSdkError>;
    pub async fn rekey(&self, self_id: &str, label: Option<&str>)
        -> Result<SelfIdentity, DidSdkError>;
    pub async fn adopt_key(
        &self, self_id: &str, key_id: &KeyId, label: Option<&str>,
    ) -> Result<SelfIdentity, DidSdkError>;

    pub async fn list(&self) -> Result<Vec<SelfIdentity>, DidSdkError>;
    pub async fn load(&self, self_id: &str)
        -> Result<Option<SelfIdentity>, DidSdkError>;
    pub async fn active_did(&self, self_id: &str)
        -> Result<Option<String>, DidSdkError>;
    pub async fn rotate(&self, self_id: &str) -> Result<SelfIdentity, DidSdkError>;
    pub async fn activate(&self, self_id: &str, did: &str)
        -> Result<SelfIdentity, DidSdkError>;
    pub async fn revoke(&self, self_id: &str, did: &str) -> Result<(), DidSdkError>;
    pub async fn history(&self, self_id: &str)
        -> Result<Vec<SelfIdentity>, DidSdkError>;
    pub async fn refresh(&self) -> Result<(), DidSdkError>;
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

- `open` loads the state store when it contains state, validates schema version 2 and its
  structure (unique `(self_id, key_id, active_did)` records, current/history consistency and no
  orphan history without a current identity), and immediately reconciles every recorded key/DID
  pair with the `KeyVault`. A recorded identity whose key is missing or no longer derives the
  recorded DID is marked `Revoked`. Existing keys that are absent from stored state are not scanned
  into new identities. An empty store starts with no identities.
- `create` creates a key in the manager's namespace, derives its `did:key`, and records an
  `Active` identity under the caller's stable `self_id`. A stable ID that already has a current or
  historical record is rejected. If derivation or the state-store save fails, the newly generated
  key is deleted from the `KeyVault` before the error is returned.
- `ensure` returns the existing Active current identity or creates one if absent. A current revoked
  identity returns `SelfIdentityRevoked`; it is never silently replaced. A rejected/missing key
  must be repaired with `rekey`.
- `rekey` creates a new key/DID under the same stable `self_id`, moves the previous current record
  to history (Active becomes Inactive; a revoked record remains Revoked), and makes the new record
  current Active. It is a local key-recovery operation only: it does not restore any remote,
  Gateway, address or license authorization.
- `adopt_key` explicitly adopts an existing key into a stable self identity when no current record
  exists. The key must be Ed25519 in the manager's namespace, derive an unused DID and not already
  be recorded. It does not accept implicit key import.
- The legacy `generate(label)` and automatic `import_existing_keys()` surfaces are removed; callers
  must supply stable IDs.
- Read operations (`list`, `load`, `active_did`, `history` and `backup`) use a 5-second refresh TTL.
  Within that interval they use the in-memory state; once it expires, they reload the store and
  reconcile all known identities against the `KeyVault` under the mutation lock. `refresh()`
  forces reload/reconciliation immediately. Reconcile does not scan unknown vault keys into
  identities. `list` returns current entries sorted by `self_id`; `load` returns `None` for an
  unknown identity. `active_did` returns `Some(did)` only while the current identity is `Active`;
  `history` returns the stored historical records for `self_id`.
- `create`, `ensure`, `rekey`, `adopt_key`, `rotate`, `activate`, `revoke` and `refresh()` run under
  the manager's mutation lock and reload the state store before proceeding. If the stored revision
  is greater than the in-memory revision, the manager validates and adopts it; if lower, the call
  fails with `SelfIdentityStateConflict`; if the store has disappeared while the manager still
  holds identities or history, the call fails with `BackendUnavailable`. The manager then
  reconciles the `KeyVault` and commits changes with compare-and-swap. A concurrent writer that
  commits between reload and save makes the loser return `SelfIdentityStateConflict` without
  replacing committed state. A failed `create`, `ensure`, `rekey` or `rotate` removes its newly
  generated key. `restore` runs under the same mutation lock, reloads the store before validating
  the supplied backup and commits with compare-and-swap against the current revision.
- `rotate` creates a successor DID under the same stable `self_id`. The previous current DID is
  marked `Inactive`, moved into history, and removed as the current entry; the successor retains
  the same `self_id` and its `created_at` is its own creation time. Only one identity in a stable
  ID's lifecycle is current at a time. Callers use the identity returned by `rotate` as the new
  current identity. Rotating a revoked current identity returns `SelfIdentityRevoked`.
- `activate` selects an existing historical DID for the same stable `self_id`, rejects a `Revoked`
  target with `SelfIdentityRevoked`, removes it from history, and replaces the current identity.
  The previously current DID becomes `Inactive` in history. The current identity must be `Active`;
  selecting the current DID is a no-op, and only a non-revoked historical target may become current.
- `revoke` marks the named current or historical DID `Revoked` while retaining it. Revoking a
  revoked record is idempotent. A revoked current identity remains recorded but has no active DID
  and cannot be rotated (`SelfIdentityRevoked`); a revoked historical DID cannot be activated.
- `backup` returns manager metadata and history, including the schema version and revision, as plain
  JSON; key material remains in the injected `KeyVault`. `restore` validates schema v2, structure
  and every recorded key/DID binding (key exists in the manager's namespace, is Ed25519 and derives
  the recorded `did:key`) and rejects a backup that would revive a revocation: every currently
  `Revoked` record must still be present as `Revoked` in the backup (matched by stable `self_id`
  and DID). Any invalid record rejects the whole restore and leaves current state unchanged. The
  accepted state is written as the next revision of the manager's current in-memory state, so a
  concurrent writer still wins via the store's compare-and-swap or restore returns
  `SelfIdentityStateConflict`.
- The manager does not verify authority credentials, does not contact a network, and does not
  interpret the opaque `role` field.

### 10.5 Binding extension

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
  host/registry roles or authority semantics and must not treat a self-asserted binding as verified.
- If no provider is installed, `bindings` and `verify_binding` return
  `SelfIdentityBindingUnavailable`. The stable-ID lifecycle remains fully functional.

### 10.6 Self Identity errors

| Variant | Meaning |
|---|---|
| `SelfIdentityNotFound` | The requested local self identity or DID does not exist. |
| `SelfIdentityRevoked` | The requested identity or DID has been revoked and cannot be used for this operation. |
| `SelfIdentityBindingUnavailable` | No binding provider is installed. |
| `SelfIdentityBindingInvalid` | The provider or authority returned an invalid binding, or a restored record's key/DID binding is invalid. |
| `SelfIdentityStateConflict` | The state store or manager revision is stale, or a compare-and-swap save lost to another writer. |

`open` and `restore` return `InvalidArgument` for structurally invalid state, including old schema
versions, duplicate keys/DIDs, malformed history and history without a current identity. `restore`
returns `InvalidArgument` when a backup would revive a revoked identity and
`SelfIdentityBindingInvalid` for a missing, wrong-namespace, wrong-algorithm or mismatched key/DID
binding; it rejects the entire backup before changing current state. A revision conflict, or a save
that loses a compare-and-swap race, is `SelfIdentityStateConflict`. These variants extend the
single `DidSdkError` enum; all other error meanings are unchanged.

### 10.7 Storage and interoperability

- The namespace is supplied to `SelfIdentityManager::open`; `did-sdk` treats it as an interface
  value and assigns no host/registry semantics to it. `HostDid` is an available local Host-key
  namespace; callers still own the policy for which identity uses which namespace.
- Manager state records `schema_version=2`, stable `self_id`, current/history records (each with
  `active_did`, `key_id`, label, state and timestamps) and the revision. Key material is read from
  and written to the injected `KeyVault`; metadata and history are persisted through the supplied
  `SelfIdentityStateStore`. The store never contains seed or private-key material. Metadata and
  backups are plain JSON and are not authenticated or encrypted.
- `FileSelfIdentityStateStore` stores one JSON state file, writes it atomically with mode `0600`,
  and serializes saves with an exclusive OS lock on `<state-file>.lock`. It enforces
  `expected_revision`; a store file that disappears while a manager still has state is treated as
  an error rather than an empty wallet.
- Reconciliation is O(number of recorded current and historical identities) and may call
  `KeyVault::public_key` for each entry; mutations, `refresh()` and `restore` reload the store
  first. The 5-second read TTL reduces frequency but does not remove that work. The file store
  offloads file I/O and OS-lock waits from async manager calls; it remains an unauthenticated
  local-file store accepted under the local-file trust boundary.
- Rotating, activating or rekeying an identity preserves the stable-ID DID history. A process can
  restart, open the manager with the same store, load its current identity and retain earlier DIDs
  without exporting keys. Keys remain discoverable only when recorded in metadata; adopting an
  unrecorded vault key requires explicit `adopt_key`.
- The manager does not auto-import namespace keys on open or refresh, and it validates restored
  metadata against the vault's keys and derived DIDs.
- Self Identity manager, state-store and provider APIs are Rust-only and are not exposed by the
  Python or Node bindings (§8.3).
- No chain client, registry, anchor or authority type appears in the core Self Identity API or
  adds a dependency to the base SDK. The HostID helper is a pure local derivation and adds no chain
  or authority semantics.

## 11. Contract maintenance

Conformance is enforced by the Rust, Python and Node test suites and the shared protocol vectors.
When public behavior changes, this contract, the tests and the language bindings are updated in
the same change. This document is the contract, not a changelog; do not append history,
incremental notes or version-specific status blocks.
