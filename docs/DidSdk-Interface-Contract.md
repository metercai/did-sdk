# DidSdk Interface Contract

**English** · [简体中文](DidSdk-Interface-Contract.zh-CN.md)

`did-sdk` 0.8.0 (v8) · Normative · 2026-12-28 · core did-sdk interface contract, including
the Phase 1 Person core amendment. See also: [Identity Backup and Host Migration Contract](DidSdk-Identity-Backup-Host-Migration-Contract.md).

`did-sdk` is a client-side trust engine for DID, VC-wallet, selective-disclosure and Anchor
evidence verification. It is a library, not a server, chain node, network daemon or registry client.

## 1. Scope and trust boundary

`did-sdk` owns the cryptographic and data-model layer:

- local `did:key` / `did:peer` handles, signing, verification and the `DidSdk` wallet;
- W3C VC issuance, holdings, VP construction and verification, including selective disclosure;
- Host execution identity: HostID and HostKey, HostKeyBinding, HostExecutionProof, HostRef,
  HostState, HostSeed, host trust roots, HostIdentityAnchor and Host currentness verification;
- HostKeyAgreement and encrypted HostLicense delivery envelopes;
- `AnchorVerifier` for host-supplied Anchor evidence, credential-profile definitions and
  credential hashing;
- the Phase 1 Person core: stable `PersonId` / Person authority, `PersonIdentityCredential`,
  Provider verification/selection inputs and policy, `PersonHostBinding`, and
  `PersonServiceRelationshipVC`;
- the `KeyVault` and credential-store boundaries.

Hosts supply key custody, credential storage, non-native DID resolution, credential-status
resolution and user confirmation through the extension points defined in this contract.
Authority, role and registry policy, chain-owner currentness, anchor acquisition, DNS lookup and
network access are never provided by did-sdk. A verification helper that succeeds does not by
itself authorize a Principal; callers perform the authority, lifecycle and currentness checks
that this contract leaves to them.

There is no chain, network or remote DID access. Non-native DIDs resolve only through an injected `DidResolver`; no function fetches Anchors, resolves `did:web` or checks revocation over a network.

The current HostLicense v2 (`credential.host-license/v2`, grant
`credential.host-license-grant/v2`) belongs to chain-sdk. did-sdk owns only the recipient-side
HostKeyAgreement binding and `host.license-delivery/v1` envelope; HostLicense v1,
HostLicenseIssuerBinding and its grant helpers do not exist in the current contract.

## 2. Normative model

### 2.1 HostID, HostKey and HostKeyBinding

HostID is the Ed25519 `did:key` of the Host's one fixed HostKey. HostID is also called the
HostDID and is the HostKey public key in `did:key` form. There is exactly one HostKey and one
self-signed HostKeyBinding per Host; generation, rotation, previous-binding chains and update
HostIdentityAnchors do not exist. Replacing the HostKey produces a new HostID; no continuity
proof exists.

HostSeed is 32 CSPRNG bytes, generated only by explicit Host initialization, stored as the
KeyVault `HostRoot` secret at `host-root/seed`, and held only by the Host main runtime. It is
never sent to a child. The one HostKeySeed is derived from HostSeed, and HostID is the `did:key`
of its Ed25519 public key:

```text
HostFingerprint = SHA-256("AimailHostHardware-v1" || 0x00 || provider_id || 0x00 || value)
HostRootHash    = SHA-256("AimailHostRoot-v1" || 0x00 || canonical_host_home || 0x00 || HostFingerprint)
HostKeySeed     = HKDF-SHA-256(ikm = HostSeed, salt = HostRootHash, info = "AimailHostKey-v1")
HostID          = did:key(Ed25519 public key of HostKeySeed)
```

`host_fingerprint_provider` records the selected `HostFingerprintProvider`. A container Host
uses its persisted `host_instance_id` plus the host-hardware fingerprint; missing or malformed
state fails closed. HostRootHash is local derivation material and is never placed in a public
credential.

`HostKeyBinding` has profile `host.key-binding/v2` and fields `profile`, `host_id`, `issued_at`,
optional `valid_from`/`valid_until`, `host_root_scheme` (must be 1), `host_fingerprint_provider` and
`signature`. Its signing input is:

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

A missing optional field is written as `-`; there is no trailing newline. `binding_hash()` is
`blake2b:` followed by lowercase hex of BLAKE2b-256 over that signing input. `verify_self()`
checks the profile and signature; `is_valid_at(now)` checks the optional validity window.

`HostExecutionProof` has profile `host.execution-proof/v2` and fields `profile`, `purpose`,
`payload_hash`, `host_id`, `host_key_binding_hash`, `issued_at`, `nonce` and `signature`.
`payload_hash` is `blake2b:` plus lowercase hex of BLAKE2b-256 of the exact payload; `nonce` is 32
random bytes as 64 lowercase hex characters. Its signing input is:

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

The signature is by the HostID key. `verify_payload(payload)` checks the payload hash and
signature; `verify(payload, binding)` additionally checks the single HostKeyBinding.
`HostExecutionProof::host_ref()` returns the compact reference.

`HostRef` is exactly `{host_id, host_key_binding_hash}`. It has no `host_did`, generation or
other field. Host proofs and Host-bound claims compare this value directly.

### 2.2 HostState, HostSeed and host trust roots

A Host runs from one canonical Host home and a `DidStore` opened for
`StoreScope::for_host_home(host_home)`. HostState is the `host-state/current` document with
schema `did-ddk/host-state/v2`, fields `schema`, `host_id`, `host_root_scheme`, one
`host_key_binding`, and optional `host_instance_id`. There is no HostKeyBinding chain. HostSeed
is the separate `HostRoot` secret `host-root/seed`; it is never in HostState.

`HostStateIdentity` is the read-only summary `{host_id, host_home, host_key_binding_hash}`.
`host_initialized`, `host_trust_roots` and `host_current_identity` are read-only helpers:

- `HostRuntime::initialize_main_with_store(host_home, store)` generates the HostSeed and HostKey
  only when no state exists; a second initialization fails closed.
- `initialize_main_with_store_and_trust_roots(host_home, store, source)` selects
  `TrustRootSource::File(path)` or `TrustRootSource::Compiled` explicitly for first provisioning.
  An explicit file is used exclusively and any failure does not fall back to the compiled bundle.
- `HostRuntime::open_main_with_store(host_home, store)` never creates or repairs a Host.

The default store entry points above keep using the platform-built `default_provider_chain()` on
macOS, Linux and Windows (the container hardware provider when containerized); that default-path
behavior is unchanged. Platforms that must inject their own Host fingerprint provider (for
example Android) use these always-compiled production entry points:

```text
HostRuntime::initialize_main_with_app_providers(host_home, providers, store)
HostRuntime::initialize_main_with_app_providers_and_trust_roots(host_home, providers, store, source)
HostRuntime::open_main_with_app_providers(host_home, providers, store)
```

where `providers: Vec<Arc<dyn HostFingerprintProvider>>`. Providers are tried in the supplied
order for first bootstrap only; the selected provider id and fingerprint are recorded in
HostKeyBinding and a later open must supply that recorded provider (there is no fallback to the
platform default or to another provider). An empty list, all failing providers or a missing
recorded provider fails closed with `HostFingerprintUnavailable`. These App-injected entry
points do not consult `default_provider_chain()`, do not require the `test-host-provider`
feature, and the `_and_trust_roots` form keeps the explicit `TrustRootSource::File` /
`TrustRootSource::Compiled` first-provisioning semantics. The `test-host-provider` provider
entry points are test/development aliases only and are not for production App use.

The Host-signed `host-trust-roots/current` document (`did-ddk/host-trust-roots/v2`) has fields
`host_id`, `root_dids` and `signature`. The HostID key signs `HostTrustRoots-v2\n{host_id}`
followed by one `\n{root_did}` line per sorted root DID. This document is the single source of
`AnchorProofRoots`; there is no scalar trust-root setting, source selector or threshold. Empty,
missing, malformed or untrusted roots fail closed. After first provisioning only the store
document is read; only the Host main runtime can call `HostRuntime::replace_trust_roots`, which
atomically replaces the whole set. Child runtimes have no store access and cannot change roots.

### 2.3 HostIdentityAnchor and Host currentness

`HostIdentityAnchor` is profile `host.identity-anchor/v2` and consists of
`{claim, host_proof}`. The claim has `profile`, `host_key_binding` and
`initial_authority_host_bindings`; the Host proof has purpose `host.identity-anchor`. The signed
claim input is:

```text
HostIdentityAnchorClaim-v2
{profile}
{host_id}
{host_key_binding_hash}
{initial_authority_host_binding_count}
(one newline followed by each initial PrincipalHostBinding signing_input)
```

An anchor is initial-only. The claim must carry at least one initial authority
`PrincipalHostBinding`; each must name the same HostID, pin the current HostKeyBinding hash, and
have a Host acceptance proof matching that binding. `verify_initial(verifier)` checks the Host
proof and all initial authority bindings. A second initial anchor for the same HostID is rejected
by chain-owner. There is no `previous_anchor_id`, `verify_update` or
`sign_host_identity_anchor_update`.

`HostIdentityStatus` has profile `host.identity-status/v2` and fields `profile`, `host_id`,
`host_key_binding_hash`, `current_anchor_id`, `status` (`active`, `retired`, `revoked`,
`expired`), `issued_at` and optional `valid_until`. A chain-owner signer signs the exact status
JSON with `HostIdentityStatus-v1\n{nonce}\n{attested_at}\n{status_json}`. The signer must be in
`AnchorProofRoots` (any-of); nonce, HostID, status and validity are checked. `verify_current_active_host_identity`
requires active and unexpired status. Verification helpers are listed in §3.2. There is no
generation pin and no generation rollback state.

### 2.4 HostKeyAgreement and HostLicense delivery

`HostKeyAgreementBinding` has profile `host.key-agreement/v1` and fields `profile`, `host_id`,
`host_key_binding_hash`, `key_agreement_public_key` (32 bytes), `issued_at`, optional
`valid_until` and `signature`. It is signed by the HostID key. Its signing domain is
`HostKeyAgreementBinding-v1`.

The agreement secret is the 32-byte X25519 secret
`HKDF-SHA-256(HostKeySeed, info = "did-ddk/address-key-agreement/v1")`. It is a direct HKDF child
of the HostKey seed, not an Ed25519→X25519 conversion. `host_key_agreement_secret`,
`host_key_agreement_public` and `sign_host_key_agreement_binding` expose the derivation and
publication; `HostContext::host_key_agreement_binding()` publishes a binding for the current
HostRef.

`HostLicenseDeliveryEnvelope` has profile `host.license-delivery/v1` and fields `profile`,
`recipient_host_id`, `recipient_host_key_binding_hash`, `recipient_key_agreement_public_key`,
`ephemeral_public_key`, `nonce` and `ciphertext`. `seal_host_license_delivery` checks the
HostKeyAgreement binding and its validity, generates an ephemeral X25519 key, derives the
ChaCha20-Poly1305 key from the ECDH shared secret with HKDF-SHA-256 and info
`did-ddk/host-license-delivery/v1`, and encrypts with a random 96-bit nonce. Its AAD binds
`profile`, `recipient_host_id`, `recipient_host_key_binding_hash`,
`recipient_key_agreement_public_key`, `ephemeral_public_key` and `nonce` under the
`HostLicenseDelivery-v1` domain. `open_host_license_delivery` and
`HostContext::open_host_license_delivery` check the recipient, agreement key and binding hash,
then decrypt; any mismatch or authentication failure is `InvalidArgument`.

### 2.5 Credentials, Anchors, proofs and hashes

A `VerifiableCredential` is the W3C credential shape with custom `credentialSubject`, optional
`proof`, optional standard `credentialStatus`, optional top-level `anchor_id` linkage and
optional top-level `host_proof`. `host_proof` is the separate HostExecutionProof for
host-grounded W3C profiles; it is excluded from the issuer-signed body. An `AnchorRecord` is a
public minimal Credential with lifecycle fields and optional host-grounded evidence `profile`,
`issuer_host` (HostRef), `issuer_host_proof` (HostExecutionProof) and `subject_host` (HostID).
An `AnchorProof` over an AnchorRecord is a Proof, not another Credential.

**Credential taxonomy (normative).** `CredentialKind` is an exhaustive two-variant enum:
`Anchor` (a public fact registered with an Anchor authority) and `Vc` (a verifiable, holder- or
subject-facing credential). `Vc` includes both W3C Verifiable Credentials
(`CredentialFormat::W3cVc`) and non-W3C/native Provider credentials
(`CredentialFormat::ProviderVc`); `CredentialKind::Vc` alone never implies the W3C wire shape.
Use `CredentialFormat` / `CredentialProfile.format`, or the helpers
`CredentialFormat::is_w3c_vc()` / `is_non_w3c_vc()` and `CredentialProfile::is_w3c_vc()` /
`is_non_w3c_vc()`, to distinguish them. There is no third `CredentialKind` for proofs or
references: `HostExecutionProof` is a purpose-bound proof, `AnchorProof` is an attestation proof,
and `HostRef` is a reference — none is a credential. The “Kind” column in the §3.4 table is the
semantic `CredentialProfileKind`, not `CredentialKind`.

`AnchorType` is `EmailBinding`, `DomainControl`, `IssuedVc` or `HostIdentityAnchor`.
`AnchorType::profile_class()` returns `Core` for EmailBinding, DomainControl and
HostIdentityAnchor, and `Extension` for IssuedVc. `AnchorProfileClass::Removed` is reserved;
no removed type remains decodable. Unknown kinds fail closed.

Hashes use compact `serde_json::to_vec` bytes and BLAKE2b-256:

- `vc_hash` hashes the full VC (proof, `credentialStatus`, `anchor_id`, `host_proof`);
- `vc_hash_without_proof` drops `proof` and `host_proof`, keeps `anchor_id`; it is the
  `IssuedVc-v1` and issuer-proof hash;
- `anchor_payload_hash` drops `proof`, `host_proof` and `anchor_id` and returns
  `blake2b:<lowercase hex>`.

`vc_signing_input` is `IssuedVc-v1\n{issuer_did}\n{subject_did}\n{vc_type}\n{vc_hash_without_proof}`.
`vp_v1` is `VP-v1\n{holder}\n{challenge}\n{domain}` followed by one `\n{vc_hash}` per
presentation VC. `vp_sd_v1` is the same with a `{disclosures_hash}` line before the VC hashes.
`DelegationAuthorization-v1` signs its `vc_hash`, delegate DID, operator and timestamp; issuance
authorization uses `IssuedVc-v1`.

Selective disclosure uses the v2 salted-hash input:

```text
SHA-256("did-sdk/sd/v2\0" ||
        u32be(salt_len) || salt(16 raw bytes) ||
        u32be(name_len) || UTF-8(name) ||
        type_tag || u32be(value_len) || value_bytes)
```

Salts are 16 CSPRNG bytes stored as canonical unpadded base64url. Type tags are 0 null, 1 false,
2 true, 3 number, 4 string, 5 array, 6 object. Strings use raw UTF-8, numbers use `serde_json`
JSON, and arrays/objects use compact canonical JSON with sorted object keys (arrays keep order).
`_sd` stores the base64url of the digest; `_sd_alg` must be `sha-256-v2`; other values fail
closed. The disclosure array is the canonical JSON used for `disclosures_hash` (SHA-256 hex).

### 2.6 Person identity, Provider policy and PersonHostBinding

`did_sdk::person` is the Phase 1 Person core. `PersonId::generate()` creates a random
`person:<32 lowercase hex>` identifier from 16 CSPRNG bytes; the App persists it and reuses it
across Hosts, Addresses and Providers. The id is opaque, never Provider-scoped, never a document
number and introduces no new cryptographic primitive. `Person` is
`{person_id, person_authority}`; `person_authority` is an Ed25519 `did:key` and must differ from
the HostID. Replacing the HostKey or Person authority key does not create a new Person id.

`PersonIdentityCredential` is the W3C VC profile `credential.person-identity/v1` with credential
type `PersonIdentityCredential`. Its `credentialSubject` has `profile` and the required
`person_id`, `person_authority` (did:key), `host_id` and `assurance`, plus optional
`display_name`; extra Provider attributes are allowed. The issuer is the real-name Provider and
must differ from both `person_authority` and `host_id` (the App never self-issues it). The VC
must have top-level `anchor_id` on the existing `IssuedVc` anchor with the existing
`anchor_payload_hash` binding; no new AnchorType or AnchorSubject is introduced.
`DidSdk::issue_person_identity_credential` requires a host-supplied `CredentialAnchorProvider`
and uses the standard `issue_service_vc(..., anchor: Some(...))` confirmation/anchor/sign
sequence. The typed wrapper preserves extra subject claims. Multiple credentials for the same
Person/Host may coexist and are verified independently. For the backup/migration extension, an
optional Provider-signed `credentialSubject.recovery_authority` (an Ed25519 did:key, distinct
from the Person authority and HostID) binds a backup-able recovery authority used only for
`PersonHostMigrationGrant` and by the independent Person Backup Service. Missing claim = that
credential cannot use the lost-device recovery path; the offline old-Host path is unaffected.
See [identity backup and Host migration](DidSdk-Identity-Backup-Host-Migration-Contract.md).

`PersonIdentityProvider` is the App-side Provider interface supplying metadata only
(`provider_id`, `issuer_did`, `assurance`). The concrete Provider (including the Phase 1 Simple
Provider with `assurance = "phase1-simple"`) belongs outside did-sdk, and did-sdk never signs
with a Provider key. `PersonProviderIdentity` is the caller-resolved Provider
verification/selection input `{provider_id, issuer_did, assurance}`. `PersonProviderPolicy` is
the independent Service policy `{accepted_provider_ids, minimum_assurance}`;
`evaluate(provider)`, `evaluate_provider(provider_id, assurance)` and
`accepts(&dyn PersonIdentityProvider)` require an accepted provider id and an assurance at least
the minimum. The Phase 1 assurance scale recognizes only
`phase1-simple` (rank 1); every other label has no rank and fails closed. Provider Registry
lookup and Provider role currentness are never performed by did-sdk.

Typed `PersonIdentityCredential` validation (`try_from_credential` and serde) checks the exact
profile, credential type, claim shapes, required `anchor_id`, non-self-issuance and
authority/HostID inequality. `DidSdk::verify_person_identity_chain` is the combined fail-closed
check over the typed credential, a proof-verified `VerifiedAnchor`, the resolved
`PersonProviderIdentity`, the `PersonProviderPolicy`, a `PersonHostBinding`, optional expected
HostRef and `now`. It checks the VC proof/dates, the `IssuedVc` claim key,
`verify_vc_anchor_binding`, anchor currentness at `now`, Provider policy, credential/Provider
issuer and assurance equality, then the full PersonHostBinding and its equality with the
credential's `person_id`/`person_authority`/`host_id`. Callers must register
`IssuedVcClaimVerifier` on `AnchorVerifier` and use `AnchorClaimContext::IssuedVc` with the
credential before passing the `VerifiedAnchor`. Host-key currentness (HostIdentityAnchor or
status), Provider Registry currentness and global uniqueness remain caller checks.

`PersonHostBinding` reuses the exact `host.principal-binding/v2` wire structure and
`HostPrincipalBinding-v2` signing input with `subject_kind = "person"`: `issuer` is the Person
authority did:key, `subject_id` is the Person id, `host_id` is the current HostID, and
`role`/`scope`/`workspace` are absent; `initial_host_key_binding_hash` pins HostKeyBinding;
`issuer_host` is the App Host's HostRef; `authority_proof` is signed by the Person authority
key; and `issuer_host_proof` plus `host_acceptance` are both signed by the App HostKey using
`did:key-ed25519-v1`, HostExecutionProof v2 and the existing
`host.principal-binding.issue`/`host.principal-binding.accept` purposes.
`person_host_binding_claims` is the offer, `accept_person_host_binding` is Host acceptance,
`issue_person_host_binding` / `issue_person_host_binding_from_claims` finishes it, and
`verify_claims`/`verify_active`/`verify_matches_claims` validate it. The wrapper also requires
`issuer_host` to name the same Host and HostKeyBinding pin. It is did-sdk/App-scoped: no did-sdk
API writes it to chain-owner host_bindings or HostIdentityAnchor, and AddressHostBinding or
HostLicense never substitute for it. did-sdk has no Person registry;
`verify_person_host_binding_set` enforces at most one active binding per Person and per Host
over the complete candidate set supplied by the caller (inactive bindings do not conflict).

`PersonServiceRelationshipVc` is the W3C VC profile
`credential.person-service-relationship/v1` with credential type `PersonServiceRelationshipVC`.
Its issuer is the current active ServiceID and must equal `claims.service_id`. The subject claims
are `service_id`, `person_id`, `relationship`, `scope` (`person` or `address`), `request_id`,
`confirmation_hash`, `host_id`, `confirmed_at`, `valid_until`, and optional `address`
(selected Address reference/digest, forbidden for person scope). It has top-level `anchor_id`
pointing to the existing `IssuedVc` anchor and never uses a relationship-specific AnchorType or
`credentialStatus.anchorId`. `DidSdk::issue_person_service_relationship_vc` requires a
`CredentialAnchorProvider` and uses the standard anchored service-VC path.
`DidSdk::verify_person_service_relationship` checks the VC proof/dates, the `IssuedVc` claim key,
anchor/VC binding, anchor currentness and the claim validity window at `now`. Service role and
Service HostBinding currentness, request once-ness and `request_id` idempotency are Service-side
duties; did-sdk performs no deduplication.

Anchor compensation: `CredentialAnchorProvider::revoke_anchor(intent, anchor_id)` is the
compensation hook (the default fails closed with `Unsupported`). If `create_anchor` succeeded
but issuer signing or a subsequent step failed, `issue_service_vc` calls it and never returns
success; if compensation succeeds the original error is returned, otherwise
`DidSdkError::AnchorCompensationFailed`. The typed Person wrappers likewise compensate after a
post-issuance typed validation failure. Anchor-creating Providers must implement compensation.

## 3. Public contract by purpose

### 3.1 DidSdk: DIDs, credentials, presentations and verification

`DidSdk` is the single runtime for local DIDs and keys, a content-addressed VC wallet,
selective disclosure, VP construction and VC/VP verification. It is built over a host
`KeyVault`, a `CredentialStore`, an optional `DidResolver`, an optional credential-status
resolver and an installed `RequestHandler`.

Local DID methods:

- `generate_did_key`, `generate_did_key_with_label`, `generate_did_peer`, `attach_did_key`,
  `set_active_did`, `list_local_dids`, `create_did`, `resolve_did`, `resolve_did_key`,
  `resolve_did_peer`, `register_did_document`, `sign_with_did_key`, `sign_with_did`,
  `verify_with_did`.
- A local DID uses the `ClientDid` namespace and Ed25519. `attach_did_key` requires the supplied
  key to encode the supplied DID and is explicit; signing with a mismatched DID/key is rejected.
- `did:key`, `did:peer:0` and `did:peer:2` are local. The `did:peer` encodings are a POC
  simplified format and make no DID Peer standard-compatibility claim. `did:peer:1` is the
  BLAKE2b-256 generator-hash form whose canonical single-key document is retained in the
  DidStore and must be restored with `register_did_document` after restart.
- Non-native methods resolve only through `DidResolver::resolve_did`; `Ok(None)` means the
  method is not handled, and an unhandled method is `UnsupportedDidMethod`.

VC and VP methods: `issue_self_asserted_vc`, `issue_selective_vc`, `issue_service_vc`,
`issue_email_binding_vc`, `store_vc`, `store_vc_with_disclosures`, `get_vc`,
`get_vc_with_disclosures`, `list_vcs`, `remove_vc`, `list_disclosable_attributes`, `build_vp`,
`build_vp_selective`, `verify_vc`, `verify_vp`, `sign_issue_authorization` and
`sign_delegation_authorization`. VC store keys are `vc_hash` (64 lowercase hex); the old
`anchor_id`-keyed lookup does not exist. Storing disclosures validates every disclosure against
`_sd`, rejects duplicates, unmatched or plaintext-overlapping names, and keeps the VC and
disclosures in one `CredentialStore` bundle. Every `issue_*` entry point runs the issuer-side,
versioned VC issuance policy gate before signing (§3.6); the gate is separate from and never
replaces proof, signature, anchor or status checks.

`issue_service_vc` uses a host `CredentialIssuer` and optional `CredentialAnchorProvider`:
it confirms the request through `on_vc_issue` (including `anchor_intent` and
`anchor_payload_hash`) before calling `create_anchor`; `anchor_id` is written only afterward.
After `create_anchor`, a signing or post-create failure calls
`CredentialAnchorProvider::revoke_anchor`; failed compensation is reported as
`AnchorCompensationFailed` and never returns success. A denied or missing handler therefore
creates no anchor. `issue_email_binding_vc` requires a live issuer `HostContext` and attaches
the Host evidence later. `CredentialStatusResolver` is
invoked only by the explicit `check_credential_status` call, never by `verify_vc`; `credentialStatus`
is preserved and signed but is not a proof that a VC exists.

#### Request handler

```rust
pub trait RequestHandler: Send + Sync {
    async fn on_challenge(&self, &SignatureRequest<'_>) -> Result<SignatureResponse, DidSdkError>;
    async fn on_vp_request(&self, &VpRequest<'_>) -> Result<VpResponse, DidSdkError>;
    async fn on_authorization_request(&self, &AuthorizationRequest<'_>) -> Result<AuthorizationResponse, DidSdkError>;
    async fn on_vc_issue(&self, &VcIssueRequest<'_>) -> Result<AuthorizationResponse, DidSdkError>;
}
```

Request data: `SignatureRequest` carries `signer_did`, `purpose`, untrusted `payload_summary`,
`message_digest`, `message_len` and `requestor`; `VpRequest` carries `holder`, `challenge`,
`domain`, `credential_types`, full `credentials` and `disclosures`; `AuthorizationRequest`
carries `fields`, `purpose`, `requestor` and the actual signed `values`; `VcIssueRequest`
carries `issuer`, `credential_types`, `credential_subject`, original `claims`, `disclosures`,
`credential_status`, `anchor_intent` and `anchor_payload_hash` (no `anchor_id`).
`message_digest` is the lowercase BLAKE2b-256 digest of the exact message bytes, which are not
provided to the callback. All four callbacks are mandatory.

No handler means `ConfirmationUnavailable`; an explicit valid denial means `UserRejected`; a
callback error or malformed response is not a denial (Node reports `SigningFailed`, Python raises
the base `DidSdkError`). `AutoConfirmHandler` is an explicit policy that a host must install;
none is installed by default.

#### Selective disclosure

`issue_selective_vc` removes the named claims from `credentialSubject` and returns them as
`Disclosure { salt, name, value }`. `build_vp_selective` and `verify_vp` share the same
disclosure-grouping rule: each disclosure must match exactly one presented VC, a duplicate name
within that VC is `DisclosureDuplicate`, a hash matching several VCs is `DisclosureAmbiguous`, a
hash matching none is `DisclosureHashMismatch`, and a name also present in plaintext in that
VC's top-level subject is `InvalidArgument`. The builder runs the check before confirmation.
Only selected disclosures are included. `_sd`/`_sd_alg` structure errors are structural
`DidSdkError`s; unsupported or missing `_sd_alg` is `SdAlgUnsupported`.

### 3.2 HostRuntime, HostContext and the Host API

Host identity lives in `did_sdk::host` and is independent of `DidSdk`. Construction and read
helpers are:

```text
HostRuntime::initialize_main_with_store(host_home, &store)
HostRuntime::initialize_main_with_store_and_trust_roots(host_home, &store, source)
HostRuntime::open_main_with_store(host_home, &store)
HostRuntime::initialize_main_with_app_providers(host_home, providers, &store)
HostRuntime::initialize_main_with_app_providers_and_trust_roots(host_home, providers, &store, source)
HostRuntime::open_main_with_app_providers(host_home, providers, &store)
host_initialized(host_home, &store)
host_trust_roots(host_home, &store)
host_current_identity(host_home, &store)
```

(`providers: Vec<Arc<dyn HostFingerprintProvider>>`.) `initialize_main_with_store` and
`open_main_with_store` keep the platform default provider chain; the App-injected forms use only
the supplied providers and fail closed on an empty list. See §2.2.

`HostRuntime` exposes `host_id`, `host_home`, `is_main`, `current_host_key_binding`,
`current_binding_hash`, `context`, `trust_roots().await`, `replace_trust_roots(roots).await`,
`host_key_agreement_binding`, `open_host_license_delivery`, `issue_child_session` and
`from_child_session`. `HostContext` is obtained only from `HostRuntime::context()` and exposes
`host_id`, `host_home`, `is_main`, `current_host_key_binding`, `host_ref`, `trust_roots`,
`host_key_agreement_binding`, `open_host_license_delivery`, `sign_current`,
`sign_execution` and `sign_initial_host_identity_anchor`. It does not expose HostSeed or
HostState mutation, and there is no rotate operation. A context from a child signs with the
inherited HostKey and has `is_main() == false`; `trust_roots()` and trust-root replacement
require the Host main runtime. A child session carries the HostKey signing seed, never HostSeed.

The Host API also exposes `HostKeyBinding::verify_self`, `binding_hash`, `is_valid_at`;
`HostExecutionProof::verify`, `verify_payload`, `host_ref`; `HostRef::from_binding`, `from_proof`,
`matches_binding`, `matches_proof`; `HostIdentityAnchor::verify_host_proof`, `verify_initial`
and `HostIdentityAnchorClaim::signing_input` / `claim_hash`;
Host currentness verification (`verify_host_identity_status_proof`,
`verify_current_active_host_identity`, `verify_host_execution_against_status`,
`verify_current_host_execution`); and the HostKeyAgreement functions named in §2.4.
`HostChildSession::to_bytes` / `from_bytes` carry this sensitive payload explicitly.

The Python and Node bindings expose the DidSdk surface, the HostRuntime lifecycle and identity
accessors (notably `host_id`, `host_ref`, `sign_current`, `sign_execution`, trust-root access,
child sessions and HostRuntime-side issuance of PrincipalHostBinding, ServiceIdentityBinding v2
and AuthorityDelegation v2), and initial HostIdentityAnchor signing. HostKeyAgreement binding
publication, HostLicense delivery sealing/opening, HostContext agreement/delivery methods,
`AnchorVerifier`, host `KeyVault` / `DidResolver` / `CredentialStore` injection, `issue_service_vc`,
host issuer/status-resolver injection and credential-status resolution are Rust-only. Node's
package entry point is `wrapper.js`; direct loading of the native entry bypasses handler/error normalization.

### 3.3 AnchorVerifier and AnchorProof trust roots

`AnchorProofRoots` is an any-of set of validated Ed25519 `did:key` AnchorProof signer roots with
no source id and no threshold. It is produced only from the Host-signed `host-trust-roots`
document (`§2.2`). Empty or untrusted roots fail closed. `AnchorProof` carries `version`, `nonce`,
`attested_at`, `signer` and `signature`; the proof is over the exact `anchor_json` under
`AnchorProof-v1\n{nonce}\n{attested_at}\n{anchor_json}`. The signed JSON is never re-serialized.

`AnchorVerifier::new(roots)` verifies `AnchorEvidence` with `Expectation { anchor_id, nonce }` and
an `AnchorClaimContext` in fixed order: **proof → lifecycle → claim**. Unknown
proof versions, unknown claim keys and removed AnchorType wire kinds fail closed. The default
claim registry accepts EmailBinding anchor v2, DomainControl v1 and HostIdentityAnchor v2;
`IssuedVc` is accepted only after explicit `IssuedVcClaimVerifier` registration. Claim failures
are `AnchorClaimError`, proof failures `AnchorProofError`; `AnchorVerificationError` covers
lifecycle and VC binding. `verify_anchor_active` rejects revoked anchors and a non-zero
`valid_until <= now`; `verify_vc_anchor_binding` requires an `IssuedVc` anchor, the same
`anchor_id` and issuer, and a matching recomputed `anchor_payload_hash`.

Claim contexts are `EmailBinding` (did, email, key_agreement_public_key), `DomainControl` (domain,
txt_records), `IssuedVc` (vc) and `HostIdentityAnchor`. The EmailBinding anchor
v2 preimage is `EmailBinding-v2\n{did}\n{email}\n{issuer_did}\n{keyAgreementPublicKey}\n`; its
`public_payload` is exactly `{"did", "keyAgreementPublicKey"}` with the canonical unpadded
base64url 43-character X25519 key. DomainControl uses `DomainControl-v1\n{domain}\n{issuer_did}\n`
and the TXT value `ev-anchor=chain:<anchor_id>` at `_email-verification.<domain>`.
Host-grounded Anchors carry the fields and Host execution proof in `AnchorRecord`; Host evidence
signing input is `AnchorHostEvidence-v1\n{profile}\n{canonical_json(AnchorHostEvidenceClaims)}`,
with claims `anchor_type`, `issuer_did`, `payload_hash`, `subject`, `subject_host`, `service_id`,
`delegated_by_did`, `public_payload` and `issuer_host`. EmailBinding v2 and DomainControl use
purposes `anchor.email-binding.issue` and `anchor.domain-control.issue`. Anchor acceptance never
includes issuer authority, Host currentness or Address HostBinding currentness; callers check
those after a successful result.

### 3.4 Credential profile registry and profile wire invariants

`ProfileRegistry::CORE` is the exact-match catalog of ten core profiles. `profiles()`,
`lookup(profile)`, `for_kind(kind)` and `matches(profile, kind)` reject unregistered,
wrong-version and wrong-kind strings; `PLANNED_CORE_PROFILES` is empty. Extension profiles need
an explicit registered descriptor and verifier; there is no fallback for unknown profiles.

Every core profile obeys the §2.5 taxonomy: `CredentialKind::Anchor` profiles use
`CredentialFormat::AnchorClaim`, while `CredentialKind::Vc` profiles use either
`CredentialFormat::W3cVc` or `CredentialFormat::ProviderVc` (the non-W3C/native form). Both VC
formats are represented in the core catalog. Use `CredentialProfile::is_w3c_vc()` /
`is_non_w3c_vc()` (or the `CredentialFormat` helpers) when the wire shape matters.

| Exact profile | Kind | Format / subject | Issuer authority | subjectHost |
|---|---|---|---|---|
| `host.key-binding/v2` | HostKeyBinding | ProviderVc / Host | HostSelf | Required |
| `host.principal-binding/v2` | PrincipalHostBinding | ProviderVc / HostedPrincipal | PrincipalAuthority | BoundByHostBinding |
| `host.identity-anchor/v2` | HostIdentityAnchor | AnchorClaim / Host | HostSelf | Required |
| `credential.service-identity-binding/v2` | ServiceIdentityBinding | ProviderVc / Service | ChainOwnerAuthority | AnyActiveHostBinding |
| `credential.email-binding-vc/v1` | EmailBindingVc | W3cVc / Address | GatewayService | BoundByHostBinding |
| `anchor.email-binding/v2` | EmailBinding | AnchorClaim / Address | GatewayService | BoundByHostBinding |
| `anchor.domain-control/v1` | DomainControl | AnchorClaim / Resource | GatewayService | Forbidden |
| `credential.authority-delegation/v2` | AuthorityDelegation | ProviderVc / HostedPrincipal | ChainOwnerGovernance | AnyActiveHostBinding |
| `credential.person-identity/v1` | PersonIdentityCredential | W3cVc / Person | PersonIdentityProvider | HostIdClaim |
| `credential.person-service-relationship/v1` | PersonServiceRelationship | W3cVc / Person | Service | HostIdClaim |

Provider-format VCs (`ServiceIdentityBinding`, `AuthorityDelegation`) use the common envelope
`{profile, claims, authority_proof, issuer_host_proof}`. Both the authority proof and the Host
execution proof sign the exact bytes:

```text
ProviderCredentialClaims-v1
<exact profile ID/version>
<canonical_json(claims)>
```

Each line ends with LF, including the canonical claims line. Host-grounded claims carry
`issuer_host` as a HostRef and `subject_host` where the profile requires it. The Host proof
purpose is the profile ID without `/vN` plus `.issue`; `proof.payload_hash` is the `blake2b:`
digest of these bytes. The issuer authority is never inferred from the Host proof.

`PrincipalHostBinding` has profile `host.principal-binding/v2`, claims `issuer`,
`subject_kind`, `subject_id`, `host_id`, optional `role`/`scope`/`workspace`, `valid_from`,
optional `valid_until`, `binding_state`, `initial_host_key_binding_hash` and `issuer_host`, plus
`authority_proof`, `issuer_host_proof` and `host_acceptance`. Its signing input is:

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

The issuer Host proof has purpose `host.principal-binding.issue`; `host_acceptance` has purpose
`host.principal-binding.accept`. The built-in authority scheme is `did:key-ed25519-v1`; the
authority, role and Host currentness policies remain caller duties.
`accept_principal_host_binding` requires the initial pin hash to equal the current HostKeyBinding
hash; `issue_principal_host_binding` requires the acceptance proof to pin that same hash.

`ServiceIdentityBinding` v2 has purpose `credential.service-identity-binding.issue`, authority
scheme `chain-account-sr25519-v1`, and claims exactly `binding_id`, `service_id` (canonical
did:web), `verification_method` (a method belonging to that ServiceID document), `role`
(`service` or `issuer`), `scope` (absent for the service role, required for the issuer role),
`authority_kind` (`chain_account`), `authority` (SS58), `issued_at`, `valid_from`,
`valid_until`, `epoch` and `issuer_host`. The authority signer must equal `claims.authority`.
`AuthorityDelegation` v2 has purpose `credential.authority-delegation.issue`, the same authority
scheme, and claims `issuer`, `delegate`, `delegate_participant_id`, `delegation_mode`
(`platform_record` or `validity`), the mode-specific `service_kind`/`scope_id` or
`delegation_id`/service/validity/epoch fields, and `issuer_host`. It requires the participant
mapping and an active PrincipalHostBinding through `verify_with_context`.

`EmailBindingVC` v1 is a W3C VC whose subject carries `profile` =
`credential.email-binding-vc/v1`, `issuer_host`, `subject_host` and `email`; its top-level
`host_proof` has purpose `credential.email-binding-vc.issue` over the issuer signing input.
The two host-grounded Anchor profiles are defined in §3.3. `HostLicense` is not a did-sdk
profile: `credential.host-license/v2` and its grant are chain-sdk types.

The two Person profiles are W3C VCs, not Provider-format envelopes. `HostIdClaim` means the
profile binds a required `host_id` claim rather than a `subject_host` field. `Person` is the
new `CredentialSubjectKind`; `PersonIdentityProvider` and `Service` are the new
`CredentialIssuerAuthority` values. Their wire and verification rules are in §2.6; the
`ProfileRegistry` entry is metadata, not an authority or currentness check.

### 3.5 KeyVaultCore and the storage boundary

`did_sdk::keyvault_core` is an internal module, not a separate crate. The `KeyVault` trait owns
`generate`, `load`, `sign`, `public_key`, `list_keys`, `delete`, `sign_checked`, `derive_key`,
`derive_x25519`, `ensure_address_key_agreement`, `x25519_agree`, `store_secret`, `load_secret`
and `delete_secret`. Bundled implementations are `FileKeystore` and `MemoryKeystore`.

Namespaces and key-id prefixes are: `ChainAccount` (`chain-account/`, Sr25519),
`ParticipantDid`, `ClientDid`, `ServiceDid`, `IssuerDid`, `Attestation` (all Ed25519),
`HostRoot` (secret only) and `AddressKeyAgreement` (X25519; seed-derived in the bundled vaults
or supplied by a platform vault). `HostRoot` is not a
signing namespace: HostSeed is stored only through the secret API at `host-root/seed`. The
removed `HostDid` namespace does not exist. `sign_checked` enforces the expected namespace and
algorithm; a key never crosses namespaces, and X25519 keys cannot sign.

`derive_key` accepts only `ServiceDid`/Ed25519 and HKDF-SHA-256 derives from that seed with the
caller's context. `derive_x25519` derives the `address-key-agreement/x25519_<hex>` child of a
`ClientDid` key with info `did-ddk/address-key-agreement/v1`; `x25519_agree` rejects a
non-contributory shared secret. The HostKeyAgreement secret (§2.4) is a separate fixed
derivation from the HostKey seed, not an Ed25519→X25519 conversion. `DerivedSecret` is opaque,
non-serializable and zeroizes.

`KeyVault::ensure_address_key_agreement(address_key_id)` is the platform-compatible address
agreement entry point. It returns a validated `AddressKeyAgreementKey` carrying the stable
`KeyId` (in the `address-key-agreement/` namespace) and the 32-byte non-zero X25519 public key
(`key_id()` / `public_key()`); it returns public data only and no seed or private key. The
default implementation calls `derive_x25519(address_key_id)` and `public_key(&key_id)`, so
bundled FileKeystore/MemoryKeystore behavior is unchanged. An embedded platform KeyVault that
cannot export or derive from a non-exportable Ed25519 seed (for example Android Keystore, where
the platform can create a non-exportable X25519 key with `PURPOSE_AGREE_KEY`) overrides only
`ensure_address_key_agreement` to create/load an X25519 key bound to the address key and return
its stable KeyId/public key. It must return the same pair for repeated calls for the same
`address_key_id`, accept that KeyId in `x25519_agree`, keep the private key inside the platform
vault, and preserve the non-contributory, zeroization and fail-closed rules. A platform vault
that cannot seed-derive may leave `derive_x25519` returning `Unsupported`.
`AddressKeyAgreementKey::new` validates the namespace and rejects an all-zero public key.

`FileKeystore` is a single-host local-file store with Argon2id + ChaCha20-Poly1305 files, a
persistent `.index.lock` (bounded OS advisory locking), a metadata-invalidated index cache and
an in-memory decrypted-key cache that is revalidated against the index. Sensitive values are
never plaintext in files. `CredentialStore` is the host-injectable port (`put`, `get`, `list`,
`remove`) for `{vc, disclosures}` bundles; `FileCredentialStore` is the bundled local encrypted
implementation. The bundled stores are opened through the unified `DidStore` owner scope (`StoreScope`).
`did_sdk::store` defines `DocumentStore`, `DocumentKey`, `DocumentKind`, `StoreConfig`, `StoreScope`
and the scope-scoped `DidStore`; HostState and the trust-roots document are document-store
entries.

### 3.6 VC issuance policy gate (issuer-side)

did-sdk has a generic, versioned **VC issuance policy** extension point owned by the VC issuer.
It is separate from chain-owner anchor issuance governance (which governs anchors) and from core
signature/proof/anchor checks; chain-owner is not a global VC policy authority. No concrete policy
is active by default: a missing registry/active policy is the legacy allow unless the issuer marks
the profile as requiring a policy.

`did_sdk::issuance_policy` (re-exported at the crate root):

- `IssuancePolicyRef { policy_id, version }` — immutable `(policy_id, version)` policy reference.
- `IssuancePolicyContext { issuer, subject, profile, claims, attributes, requested_valid_until,
  credential_kind, credential_format, credential_type, issuance_reason }`. `issuance_reason` is
  `IssuanceReason::Ordinary` (default, all existing issuance paths) or
  `IssuanceReason::HostMigrationReissue` via `with_issuance_reason`; `profile` is the W3C
  `credentialSubject.profile` (fallback: credential type), or the exact native provider profile.
  `claims` is the credential-specific claim object; `subject` is derived from the first present
  of `subject_id`, `id`, `person_id`, `service_id`, `host_id`, `delegate`, `address`, `user_id`;
  `attributes` is a flat `BTreeMap<String, String>` view of top-level string/number/bool claim
  fields. Issued W3C VCs use `CredentialKind::Vc` and `CredentialFormat::W3cVc`; native Provider
  VCs use `CredentialKind::Vc` and `CredentialFormat::ProviderVc`.
- `IssuancePolicy` trait: `policy_id()`, `version()`, and
  `evaluate(&IssuancePolicyContext) -> IssuancePolicyDecision`.
- `IssuancePolicyDecision`: `Allow { max_valid_until: Option<u64> }` or
  `Deny { reason: String }`. An allow cap produces effective expiry
  `min(requested_valid_until, max_valid_until)` (or the cap when the request has no expiry); the
  capped value is what gets signed and included in anchor payload hashing.
- `IssuancePolicyRegistry`: `register(Arc<dyn IssuancePolicy>)` (`policy_id` non-empty, positive
  version, duplicates rejected), `activate(profile, IssuancePolicyRef)`, `clear_active`,
  `require(profile)`, `clear_requirement`, `active`, `evaluate`, and `check` (Allow → optional cap,
  Deny → error). Active selection is per exact `context.profile`. An active reference whose
  definition is unregistered or whose policy id/version does not match fails closed
  (`IssuancePolicyError::Unavailable`); a `require`-marked profile with no active policy also
  fails closed; a policy `Deny` is `IssuancePolicyError::Denied`. Policy errors surface as
  `DidSdkError::IssuancePolicy` (native provider-profile errors wrap the same error type).

Wiring (all call the common gate after structural validation and before signing):

- `DidSdk::issue_service_vc` (which also backs `issue_email_binding_vc`,
  `issue_person_identity_credential` and `issue_person_service_relationship_vc`) and
  `issue_self_asserted_vc` / `issue_selective_vc`: install the issuer-side registry with
  `DidSdk::set_issuance_policy_registry(Arc<IssuancePolicyRegistry>)`; inspect or
  `clear_issuance_policy_registry` to return to legacy no-policy. The W3C `expirationDate` is
  capped **before** user confirmation, anchor-intent/payload hashing and signing.
- `issue_principal_host_binding` (also `issue_person_host_binding` and
  `issue_person_host_binding_from_claims` via `HostBindingAuthoritySigner`),
  `issue_service_identity_binding` (`ServiceIdentityBindingAuthoritySigner`) and
  `issue_authority_delegation` (`AuthorityDelegationAuthoritySigner`): a signer returns an
  optional registry from the default trait method `issuance_policy_registry()`. Its default
  `None` preserves legacy no-policy behavior. `ServiceIdentityBinding` and `AuthorityDelegation`
  validity caps rewrite `claims.valid_until` before signing; Principal/Person HostBindings already
  have a Host acceptance proof over the exact claims, so a cap that would change `valid_until`
  fails closed — the issuer must apply the cap before Host acceptance.
- Provider, Service and Gateway issuers supply their own in-process registry: register policy
  definitions for their exact profiles (for example `credential.person-identity/v1`,
  `credential.email-binding-vc/v1`, `credential.person-service-relationship/v1`,
  `host.principal-binding/v2`, `credential.service-identity-binding/v2`,
  `credential.authority-delegation/v2`, or their credential-type profile for generic service VCs),
  activate the desired version, mark `require` where mandatory, and install it on their issuer
  `DidSdk` / return it from their authority signer. It is issuer-side and process-local; no
  chain-owner global VC registry is implied. Defaults (no registry or no active policy for a
  profile) preserve all previous issuance behavior.

### 3.7 Identity backup and Host migration core

The normative backup/migration model is the
[DidSdk Identity Backup and Host Migration Contract](DidSdk-Identity-Backup-Host-Migration-Contract.md).
This revision implements its did-sdk P1/P2 core in `did_sdk::backup` and `did_sdk::migration`
(re-exported at the crate root).

- `BackupScope::{Identity, Full}` defaults to `Identity`. `RecoveryPassphrase` is a memory-only
  zeroizing type with no `Debug`, `Display`, serde or `Clone`; `new`/`from_bytes` require at
  least 16 bytes and non-whitespace-only input. `PersonBackupEnvelope` has profile
  `did-ddk.person-backup-envelope/v1`, backup_id, revision, RFC3339 created_at, scope, Argon2id
  `kdf` (`BackupKdfParams`: random 16-byte salt; defaults 65536/3/1; safe lower bounds are
  enforced on open), XChaCha20-Poly1305 `aead` (`BackupAeadParams`: single nonce or
  nonce_prefix/chunk_size/chunk_count), `ciphertext` (identity) or ordered `chunks` (full),
  a `blake2b:` digest and optional
  `owner_authority`/`recovery_authority`/`backup_access_authority`/`owner_signature`.
  `owner_authority`, a present `recovery_authority` and a present `backup_access_authority` are
  Ed25519 did:keys and must all differ; a missing optional authority is valid for old envelopes.
  The owner signing input is the `PersonBackupEnvelope-v1-owner\n` domain followed by profile,
  backup_id, revision, scope, digest, owner_authority, then LF-terminated
  `recovery_authority`-or-`-` and `backup_access_authority`-or-`-` lines; the exact digest and
  signing-input definitions are in backup contract §5.3.
- `PersonBackupEnvelope::seal` uses one single AEAD for identity and chunked AEAD for full
  (default 1 MiB chunks). `seal_full_chunked`, `open`, `header_digest`, `verify_digest`,
  `validate_structure`, `owner_signing_input`, `set_owner_signature`,
  `verify_owner_signature` (owner-only), `verify_owner_signature_with`,
  `verify_recovery_authority_signature` and `verify_owner_or_recovery_signature` are provided
  (the last three verify the same owner signing input for a recovery-authority signature).
  `BackupAccessAuthority::derive(&passphrase, backup_id)` returns the passphrase-derived,
  read-only Ed25519 access authority (`.did()`, `.sign()`, `.sign_hex()`, `.verify()`);
  `backup_access_salt` and `verify_backup_access_signature` are also exported. Salt is
  `SHA-256("aimail.person-backup.access/v1\0" || backup_id-UTF8)`; seed is Argon2id(passphrase bytes,
  salt, m=65536 KiB, t=3, p=1, output=32 bytes, v0x13); DID is Ed25519 did:key. `PersonBackupEnvelope::seal`,
  `FullBackupSealer::new` and payload seal set the public `backup_access_authority` automatically.
  The authority signs GET/list only and is never accepted for PUT/DELETE/retire or owner
  signatures; the Service pins it from the first owner-signed envelope. The private seed is
  zeroizing and is not serialized or logged. `FullBackupSealer`/`FullBackupOpener` expose ordered
  streaming chunks with chunk_count/chunk_size fixed in the header. Identity must be single
  with one nonce/ciphertext; full must be chunked with exact 0..chunk_count chunk indices.
  AAD binds the envelope profile, header digest, backup_id, revision, scope and
  chunk_index/chunk_count. Missing, duplicated, reordered or truncated chunks and
  full→identity switches fail closed. `open` verifies structure, digest and a present owner
  signature before decryption.
- `PersonBackupPayloadV1` (profile `did-ddk.person-backup-payload/v1`) carries person_id,
  scope, created_at, person_authority, optional recovery_authority, `BackupStoreSnapshot` and
  optional `other_private_data` (identity scope forbids it). `seal`/`open_payload` bind
  envelope and payload scope/created_at.
- `BackupKeyVault` is a separate opt-in export/import extension and does not change existing
  `KeyVault` implementors. `export_backup_entries()` returns `BackupKeyVaultEntry`s: exportable
  keys carry namespace/algorithm/public key/base64url secret; non-exportable hardware keys
  carry `exportable=false`, metadata and a reason, never a fabricated secret. Default
  `import_backup_entry` is `Unsupported`. MemoryKeystore/FileKeystore implement it.
  `DidSdk::export_backup_snapshot(&dyn BackupKeyVault)` exports KeyVault entries,
  content-addressed credential bundles, all DocumentStore documents via the opt-in
  `DocumentStore::list_all` default extension (FileDocumentStore implements it), DID documents,
  local DID records/handles and active identity. `BackupStoreSnapshot` (profile
  `did-ddk.person-backup-store-snapshot/v1`) validation checks uniqueness, credential content
  hashes and secret/public-key consistency; non-exportable entries remain metadata-only.
  `RecoveryContext::open`/`from_payload` validates and exposes only immutable views; it never
  writes to or attaches to active DidSdk/Host state.
- `did_sdk::migration` defines `PersonHostMigrationGrant` (profile
  `did-ddk.person-host-migration-grant/v1`) with migration_id, person_id, old_host/new_host,
  challenge, issued_at, expires_at, sorted `MigrationGrantAction` scope and role signatures.
  `signing_input` is domain-separated
  `PersonHostMigrationGrant-v1\n<canonical_json(all fields except signatures)>\n`;
  `set_signature`, per-role verify helpers, `verify_authorized(recovery_authority)` (old Person
  authority or Provider-attested recovery authority; required new HostKey acceptance; optional
  old HostKey) and `verify_active(now, ...)` are provided. `new_host_binding_digest` binds
  migration_id to one new Host tuple for caller-side replay storage; did-sdk is stateless and
  does not store migration ids, challenges or a worklist. `IssuancePolicyContext.issuance_reason`
  is `IssuanceReason::{Ordinary, HostMigrationReissue}` (default `Ordinary`) via
  `with_issuance_reason`; existing issuance paths remain ordinary.
- `DidSdk::evaluate_person_identity_reissue(&PersonIdentityReissueInput)` is the Provider-side
  Host-migration reissue validator (`did_sdk::migration::reissue`). It matches
  `grant.person_id` and `old_host` (`host_id`, `host_key_binding_hash`, `person_authority`) to the
  old credential and `PersonHostBinding`, requires a distinct new HostID/new Person authority,
  requires a grant recovery-authority signature to match the old credential's
  `recovery_authority` claim, verifies grant signatures/expiry at `now`, and calls
  `verify_person_identity_chain` for the old VC proof, `IssuedVc` anchor binding/currentness,
  Provider policy and old PersonHostBinding. The caller-supplied
  `recorded_new_host_binding_digest` makes retries idempotent (`AlreadyIssued`) or detects
  conflicts. It returns `PersonIdentityReissueDecision::Issue(PersonIdentityReissuePlan {
  request, old_anchor_id, old_vc_hash, new_host_binding_digest, ... })`; it does not revoke,
  sign, issue or call any network. The request preserves `person_id`, `assurance`,
  `display_name` and the optional `recovery_authority`, uses the new host/authority, and caps
  `expiration_date` to the old remaining expiry and the optional `expiration_date_cap`.
- `DidSdk::evaluate_person_service_relationship_reissue(&PersonServiceRelationshipReissueInput)`
  is the Service-side relationship reissue validator (`did_sdk::migration::service_reissue`).
  It checks the old relationship and its `IssuedVc` anchor via
  `verify_person_service_relationship`, matches the grant person_id/old host and old
  PersonHostBinding, validates grant signatures/expiry (using the optional old
  PersonIdentityCredential's `recovery_authority` claim for a recovery-signed grant), checks the
  current ServiceID and optional ServiceIdentityBinding, and calls `verify_person_identity_chain`
  for the new PersonIdentityCredential, anchor, Provider policy and new PersonHostBinding. It
  returns `PersonServiceRelationshipReissueDecision::Issue(PersonServiceRelationshipReissuePlan {
  claims, ... })` or `AlreadyIssued` from the caller-supplied replay digest. `claims` preserves
  the old ServiceID, Person, relationship, scope, address, request_id/confirmation_hash and
  confirmed_at by default, changes host_id to the new Host, optionally accepts
  `new_request_id`/`new_confirmation_hash`, and caps `valid_until` to the old remaining lifetime
  and optional `valid_until_cap`. It does not revoke, sign, issue, call the Service endpoint or
  decide `needs_user` policy.
- The Person Backup Service, Provider/Gateway/Service migration endpoints, MigrationWorklist and
  App orchestration are outside did-sdk and are not implemented here.

## 4. Verification, security invariants and fail-closed rules

`verify_vc` validates the `_sd` structure and `_sd_alg`, resolves the issuer (built-in or host
`DidResolver`), requires `Ed25519Signature2020` and the exactly named assertion verification
method on the issuer document, verifies the issuer proof over the canonical signing input, and
checks RFC3339 expiry/issuance dates. It returns
`VcVerificationResult { verified, issuer_resolved, issuer_registered, reason }`; the base
performs no registry lookup, anchor check, chain query or status resolution.

`verify_vp(vp, expected_challenge)` first rejects more than 256 VCs, more than 8,192
disclosures or a serialized VP larger than 16 MiB with `InvalidArgument`. It then checks the
challenge, the holder's `Ed25519Signature2020` proof over `vp_sd_v1` (disclosures present) or
`vp_v1` (absent), every contained VC, and disclosure attribution using the shared grouping rule.
It returns per-credential results and `credential_disclosures` aligned with `credentials`.
`vp.domain` is signed but is not compared with an expected domain; the caller must do that.
Anchor, revocation and chain-registry checks are separate.

`AnchorVerifier` always runs proof → lifecycle → claim. A Host-supplied `AnchorProof` is accepted
only against the supplied `AnchorProofRoots`; missing roots, untrusted signers, wrong nonce or
Anchor id, unknown proof versions/claims and removed Anchor types fail closed. Verification
functions do no I/O and never fetch or re-serialize the signed anchor JSON.

The following invariants are normative:

- No API exports private keys or HostSeed; HostSeed is read only by the Host main runtime. `DerivedSecret`
  and the HostKeyAgreement secret are zeroizing and non-serializable.
- `sign_checked`, namespace and algorithm checks are enforceable gates. A namespace violation,
  algorithm mismatch, malformed key or invalid signature fails closed; it is never silently
  downgraded.
- Signing, VC issuance, VP construction and authorization requests require an installed
  `RequestHandler`; the actual signed data is in the request. A missing handler is
  `ConfirmationUnavailable`, an explicit denial is `UserRejected`, and a handler exception is not
  a denial. Confirmation precedes any anchor creation.
- `proof.created` is advisory and not validated. The VC issuer signature excludes proof fields.
  A VP's own proof does not cover its `created` field.
- Only the exact verification method named by a VC/VP proof is accepted, with controller and
  purpose checks. Unknown proof types fail closed.
- SD verification rejects malformed/non-canonical salts, duplicate disclosures, ambiguous
  attribution and plaintext/disclosure name overlap. The VP builders do not enforce the
  verification size bounds; the verifier does.
- Host IDs are self-certifying did:key values. A valid signature proves only possession of the
  HostKey; Host currentness, authority and the HostIdentityAnchor pointer remain caller checks.
  There is no HostDID generation chain or rotation-based trust.
- There is no hidden network or chain access and no implicit credential-status lookup. Any use
  of `check_credential_status` is an explicit host call; `verify_vc`/`verify_vp` never invoke it.
- Entropy failures, corrupt storage, missing state and malformed encodings are errors rather
  than silent fallback. Unknown or retired profile identifiers are rejected.
- Every `AnchorProof` and Claim failure is typed; callers must not treat an unverified or
  partially verified evidence object as accepted.
- `PersonId` is generated once by did-sdk/App and is never Provider-scoped, document-number
  based or derived from an Address/Host. The Person authority must be a `did:key` distinct from
  the HostID. did-sdk keeps no Person registry or Provider Registry and adds no cryptographic
  primitive for Person.
- A `PersonIdentityCredential` is issued only by a Provider and only through the existing
  anchored service-VC path with top-level `anchor_id` and an `IssuedVc` anchor. Unknown Provider
  ids or assurance labels fail closed. `verify_vc` still does not check anchors;
  `verify_person_identity_chain` re-checks anchor binding/currentness and the complete
  PersonIdentityCredential → Provider policy → anchor → PersonHostBinding chain.
- `PersonHostBinding` is never written to chain-owner host bindings or HostIdentityAnchor and
  cannot be replaced by AddressHostBinding or HostLicense. A valid Host proof never by itself
  derives a Person. One active Host per Person and one active Person per Host are checked over
  the caller-supplied complete candidate set; inactive bindings do not conflict.
- A `PersonServiceRelationshipVC` always has top-level `anchor_id` on an existing `IssuedVc`
  anchor; no relationship-specific AnchorType, AnchorSubject or `credentialStatus.anchorId` is
  accepted as that pairing. The Service owns request once-ness and `request_id` idempotency.
- Anchor creation that is followed by a failed signing or post-issuance validation step must be
  compensated through `CredentialAnchorProvider::revoke_anchor`; the call never returns success
  without a completed credential, and uncompensated failures surface
  `DidSdkError::AnchorCompensationFailed`.
- Platform address key agreement must not weaken key isolation: `ensure_address_key_agreement`
  returns only public data, a platform override must bind its stable X25519 KeyId to the address
  key without exporting private material, and `x25519_agree` must keep rejecting
  non-contributory shared secrets and zeroize returned `DerivedSecret` bytes. Bundled
  seed-derived `derive_x25519` behavior is unchanged.

## 5. Configuration and distribution

`DidSdkConfig::from_toml_file` and `from_toml_str` accept a `[did_sdk]` table with
`store_root`, optional `store_scope`, `key_vault_scheme` (`file-keystore` or `memory-keystore`),
`password_env`, `password_file`, `allow_auto_generate_password` and `password_prompt`. Unknown
fields are `ConfigError`. One password unlocks the unified store scope at
`<store_root>/scopes/<scope>/{keys,credentials,documents}`; missing state for an existing store
never generates a new password. `StoreScope::for_label` and `StoreScope::default_client()` select
scopes. `DidSdk::from_store` and the `build_did_sdk*` factories open the store; the factory
suffixes add a host `KeyVault`, resolver and/or `CredentialStore` (`build_did_sdk`,
`build_did_sdk_with_vault`, `build_did_sdk_with_vault_and_resolver`,
`build_did_sdk_with_vault_and_credential_store`,
`build_did_sdk_with_vault_credential_store_and_resolver`). A repository example is
`did-sdk.toml.example`.

One implementation per language exists: Rust, Python and Node. Node's public entry point is
`wrapper.js`; the native entry is not a supported public surface. Bindings expose the DID/VC/
wallet/SD/verification/authorization operations, structured confirmation callbacks and a subset
of HostRuntime described in §3.2. The following are Rust-only: host key, resolver and credential
store injection, `AnchorVerifier` and claim registration, `issue_service_vc`, host
issuer/status-resolver injection and credential-status resolution, HostKeyAgreement/delivery APIs
and HostContext methods not surfaced by the HostRuntime bindings. The Phase 1 Person core API
(`did_sdk::person`, including Person identity issuance/verification, `PersonHostBinding` and
`PersonServiceRelationshipVc`) is also Rust-only in this revision, as is App-injected Host
fingerprint provider injection. Node errors carry a stable
`err.code`; Python exposes named `DidSdkError` subclasses. `ConfirmationUnavailable` is distinct from `UserRejected`, and
`NotFound`, `InvalidArgument`, `SigningFailed` and disclosure errors retain their named
semantics across bindings.

## 6. Retired interfaces

The following are removed and have no compatibility path:

- **Self Identity** (`SelfIdentityManager`, state store, binding provider and lifecycle).
  Host identity is only `HostRuntime` / `HostContext`.
- **ActorContext** and its `PrincipalRef`, `RoleRef`, `PrincipalHostBindingRef`,
  `ActorRoleAuthorizer`, verification helper and FFI entry points.
- **HostDID generation and rotation**: `generation`, `previous_anchor_id`, previous-binding
  chains, `rotate()`, `sign_host_identity_anchor_update` and the `HostDid`/`host-did/` key
  namespace. HostID is one fixed Ed25519 `did:key`; HostRef has only two fields.
- **did-sdk HostLicense v1 / HostLicenseIssuerBinding / HostLicenseGrant** and their grant
  helpers and FFI. Current HostLicense v2 and its grant are chain-sdk profiles; did-sdk keeps
  only HostKeyAgreement and `host.license-delivery/v1`.
- **Scalar trust roots** (`attestation_trust_root`) and source-bound trust selectors. The only
  source is the Host-signed `host-trust-roots` document.

## 7. References

The did-sdk contract is one member of the six-document core trust loop. Cross-document concepts
(Principal, Key, Role, Credential, Anchor, VC and Proof) are defined there; this document is
authoritative for the did-sdk interface:

- [Trusted-Service-Environment.en.md](https://github.com/metercai/chain-owner/blob/main/docs/guides/Trusted-Service-Environment.en.md)
- [CentralizedChain-Service-Contract.md](https://github.com/metercai/chain-owner/blob/main/docs/CentralizedChain-Service-Contract.md)
- [ChainOwnerSdk-Interface-Contract.md](https://github.com/metercai/chain-owner/blob/main/docs/ChainOwnerSdk-Interface-Contract.md)
- [ChainSdk-Interface-Contract.md](https://github.com/metercai/chain-sdk/blob/main/docs/ChainSdk-Interface-Contract.md)
- [DidSdk-Identity-Backup-Host-Migration-Contract.md](DidSdk-Identity-Backup-Host-Migration-Contract.md)
- this `DidSdk-Interface-Contract.md`

Baseline provenance: `2026-12-24-did-sdk-store-and-verification-foundation.md` (its v8 amendments).
Archived copies of older did-sdk sub-documents are historical and non-normative.
