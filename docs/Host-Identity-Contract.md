# Host Identity Implementation Contract (v1)

> **v8 correction (2026-12-25).** HostID is now the Host's Ed25519 `did:key` (HostID = HostDID).
> HostKeyBinding is a single self-signed record; generation, rotation, previous-binding chains,
> HostExecutionProof/HostRef/currentness generation pins and update HIA flows are removed.
> For current wire shapes see the v8 remediation plan and `docs/Host-Identity-Contract.md`;
> where this historical contract conflicts with v8, v8 wins.

Status: implementation baseline for the approved Host identity design.
Related design: `plans/2026-12-22-host-centric-credential-model-design.md`.
Related plan: `plans/2026-12-23-host-credential-implementation-plan.md`.
Related currentness contract: `impl/did-sdk/docs/Host-Currentness-Contract.md`.
Production targets and deployment configuration:
`plans/2026-12-23-host-production-targets-and-configuration.md`.

This document freezes the byte-level and runtime contracts already implemented or required by the
Host identity core. It is not a profile/VC contract for the later Credential engine phase except
where `HostKeyBinding` is specified.

## 1. Host fingerprint providers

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
    bytes encoded as 64 lowercase hex characters. Reopening and rotation reuse the value from the
    `host-state/current` document and never generate a new one. Missing or invalid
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

## 2. HostRootHash and HostID

All integer encodings below are unsigned big-endian; fields are separated by a single `0x00` byte.
Domain strings are ASCII.

```text
HostFingerprint = SHA-256(
  "AimailHostHardware-v1" || 0x00 || provider_id || 0x00 || normalized_value
)

HostRootHash = SHA-256(
  "AimailHostRoot-v1" || 0x00 || canonical_host_home_utf8 || 0x00 || HostFingerprint
)

HostID = "host_" || lowercase_hex(
  SHA-256("AimailHostID-v1" || 0x00 || HostRootHash)
)
```

- `canonical_host_home_utf8` is the canonical filesystem path of the host home.
- HostRootHash is a local derivation value and is never included in a public credential.
- Raw host home/fingerprint values are not recorded in HostKeyBinding or HostIdentityAnchor.
- The reference synthetic vector is in `tests/vectors/host_identity_vectors.json`.

## 3. HostSeed and HostDID derivation

HostSeed is 32 CSPRNG bytes generated only by explicit Host initialization. It is stored as the
KeyVault `HostRoot` secret item `host-root/seed` in the Host scope store, is held only by the
Host main runtime, and is never sent to a child process.

```text
HostDID_seed(generation) = HKDF-SHA256(
  ikm  = HostSeed,
  salt = HostRootHash,
  info = "AimailHostDID-v1" || 0x00 || HostID || 0x00 ||
         generation_u64_be || 0x00 || issued_at_u64_be || 0x00 || key_nonce_32B
)

HostDID = did:key(Ed25519 public key of HostDID_seed)
```

- `generation >= 1`; generation 1 is the initial HostDID.
- `key_nonce` is 32 public random bytes, encoded as 64 lowercase hex characters in
  HostKeyBinding.
- The local HostDID private seed is derived in memory and can be handed to a Host child inside a
protected Host process-tree channel. It is never derived from HostRootHash alone.
- A vector is frozen in `tests/vectors/host_identity_vectors.json`.

## 4. HostKeyBinding v1

Profile ID: `host.key-binding/v2`.

JSON fields (all are signed through the canonical signing input):

| Field | Type | Rules |
|---|---|---|
| `profile` | string | Must equal `host.key-binding/v2` |
| `host_id` | string | `host_` + 64 lowercase hex characters |
| `host_did` | string | did:key for the current HostDID |
| `generation` | u64 | Starts at 1; increases by exactly 1 |
| `previous_binding_id` | optional string | BLAKE2b hash reference; required after generation 1 |
| `previous_host_did` | optional string | previous generation did:key; required after generation 1 |
| `issued_at` | u64 | Unix seconds, > 0 |
| `valid_from` | optional u64 | Not before `valid_until` if both set |
| `valid_until` | optional u64 | Optional |
| `key_nonce` | string | 64 lowercase hex characters |
| `host_root_scheme` | u32 | Must be 1 |
| `host_fingerprint_provider` | string | Recorded provider ID |
| `signature` | bytes | 64-byte Ed25519 signature by current HostDID |
| `rotation_signature` | optional bytes | 64-byte Ed25519 signature by previous HostDID; required after generation 1 |

### Signing input

```text
HostKeyBinding-v1
{profile}
{host_id}
{host_did}
{generation}
{previous_binding_id | -}
{previous_host_did | -}
{issued_at}
{valid_from | -}
{valid_until | -}
{key_nonce}
{host_root_scheme}
{host_fingerprint_provider}
```

- `signature` and `rotation_signature` sign this same byte string. No trailing newline is added.
- `previous_binding_id` is `blake2b:` followed by lowercase hex of
  `BLAKE2b-256(signing_input)` of the previous HostKeyBinding.
- A generation-1 binding has no previous fields and no rotation signature.
- A chain is valid only if it starts at generation 1, has consecutive generations, preserves
  `host_id`, `host_root_scheme` and `host_fingerprint_provider`, matches each
  `previous_host_did`/`previous_binding_id`, and both proofs verify.
- `HostKeyBinding::is_valid_at(now)` checks the optional validity window; callers still validate
  signatures, chain continuity and currentness separately.
- `HostKeyBinding` is a signed record, not a chain-owner Anchor. Global currentness is supplied by
  `HostIdentityAnchor` in chain-owner.
- Signing input and an initial-binding vector are in
  `tests/vectors/signing_vectors.json` (`host_key_binding_v1`).

## 5. Host execution proof v1

Profile: `host.execution-proof/v2`.

Every new Host-grounded Credential/Anchor carries a Host execution proof generated from the
current HostDID. The proof binds a purpose, payload digest and HostKeyBinding state:

| Field | Type | Rules |
|---|---|---|
| `profile` | string | `host.execution-proof/v2` |
| `purpose` | string | Non-empty, single-line action/domain name |
| `payload_hash` | string | `blake2b:` + lowercase hex of `BLAKE2b-256(exact payload)` |
| `host_id` | string | HostID |
| `host_did` | string | Current HostDID (must match HostKeyBinding) |
| `host_key_binding_hash` | string | Current HostKeyBinding `binding_hash()` |
| `generation` | u64 | Must match HostKeyBinding generation |
| `issued_at` | u64 | Unix seconds, > 0 |
| `nonce` | string | 32 random bytes as 64 lowercase hex characters |
| `signature` | bytes | 64-byte Ed25519 signature by the HostDID |

Signing input:

```text
HostExecutionProof-v1
{profile}
{purpose}
{payload_hash}
{host_id}
{host_did}
{host_key_binding_hash}
{generation}
{issued_at}
{nonce}
```

- `HostContext::sign_execution(purpose, payload)` creates the proof with the context's current
  HostKeyBinding and current/inherited HostDID. Direct HostRuntime/HostChildSession signing
  primitives are crate-internal; product code and libraries must use `HostContext`.
- `HostExecutionProof::verify(payload, binding)` validates field shapes, binding signature,
  HostID/DID/hash/generation equality, payload hash and proof signature. It does not verify the
  full HostKeyBinding history beyond the binding itself.
- `HostExecutionProof::verify_payload(payload)` verifies only shape, payload digest and HostDID
  signature; callers supply currentness/authority evidence separately.
- `HostExecutionProof::verify_with_chain(payload, chain)` also verifies a full
  HostKeyBinding chain and checks the proof against its current member.
- `HostExecutionProof::host_ref()` returns the compact `HostRef` (HostID, HostDID,
  HostKeyBinding hash, generation) used by issuerHost/subjectHost and ActorContext fields.
- Callers/profiles must separately enforce Host currentness (HostIdentityAnchor for global
  Hosts), issued_at/nonce freshness, replay rules, role/authority, and Anchor/VC lifecycle.
- This proof is independent from HostKeyBinding's own issuer/rotation signatures. It is not a
  Principal authorization.

## 6. Runtime and storage layout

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
  `TrustRootSource::File(path)` or `TrustRootSource::Compiled` explicitly. `host_initialized(H,
  store)` reports HostState document existence without creating anything.
- `host_instance_id` is required only when the recorded/default chain is the container composite
  provider. It is generated at explicit initialization, stored in HostState, and never written
  as a file. Opening a container Host with the value missing or malformed fails closed.
- Host home lock is acquired before session/state checks. HostState and HostSeed use the unified
  store's atomic write/encryption; the HostSeed is never plaintext in a file.
- On open, state schema/scheme, HostID, provider resolution, current Host fingerprint,
  HostKeyBinding chain, per-generation HostDID derivation, and current key for these HostSeed
  values are revalidated.
- HostState contains only Host identity/key-binding state plus the container instance id; the
  HostSeed is separate in KeyVault. Store AEAD encryption makes the document tamper-evident.
- A Host main lock is not a child-session lease. New main opens check active child leases and fail
  with `HostHomeInUse` while any child is active.

### HostState document (`host-state/current`)

```json
{
  "schema": "did-ddk/host-state/v1",
  "host_id": "host_...",
  "host_root_scheme": 1,
  "host_key_bindings": ["...serialized HostKeyBinding chain..."],
  "host_instance_id": null
}
```

`host_instance_id` is `null` for non-container providers and 64 lowercase hex characters for the
container provider. Unknown fields are rejected by the HostState codec; document storage itself
does not interpret the payload. Rotation persists the next HostState document before switching
the in-memory current HostDID key.

### Host trust-roots document (`host-trust-roots/current`)

A Host scope has one chain-owner trust domain: one set of AnchorProof trust-root signer Ed25519
`did:key` DIDs (any-of, no threshold). The set is the single store-encrypted
`host-trust-roots/current` document:

```json
{
  "schema": "did-ddk/host-trust-roots/v1",
  "host_id": "host_...",
  "host_did": "did:key:...",
  "generation": 1,
  "root_dids": ["did:key:..."],
  "signature": [0, 0, 0]
}
```

`host_did` and `generation` identify the signing HostKeyBinding in the HostState HKB chain. The
current HostDID signs `HostTrustRoots-v1\n{host_id}\n{host_did}\n{generation}` followed by one
`\n{root_did}` line per root, with the root DIDs sorted. The document has no `source_id`, domain
or other trust-domain selector.

First provisioning happens only at initialization. `TrustRootSource::File(path)` reads a JSON
array of `did:key` signer DIDs from exactly that file; any read, parse, root-validation, empty-set
or write failure fails initialization and never falls back to `Compiled`. When no File is
specified, the compile-time bundle is used. After the first successful write, only the stored
document is read: an external file may be deleted and reopening never consults a File or
Compiled source. `open_main_with_store` fails closed when the trust-roots document is missing,
empty, malformed, or not signed by a HostDID in the HostState HKB chain. HostDID rotation does
not re-sign the document; its older signature remains valid through the matching older
HostKeyBinding. Only the Host main runtime can call `HostRuntime::replace_trust_roots`, which signs
the complete new set with the current HostDID and atomically replaces the one document. Empty
replacements are rejected and no automatic root changes occur. `HostRuntime::trust_roots()` and
`host_trust_roots(H, store)` (read-only, no home lock) return the verified `AnchorProofRoots` for
`AnchorVerifier`; HostContext also exposes the read method. A Host child runtime has no store
access to the trust-roots document.

### Child session

`HostRuntime::issue_child_session` creates a child-session payload carrying:

- host home path;
- HostRootHash;
- current HostKeyBinding;
- current HostDID signing seed;
- unique session lease path under `sessions/`.

`HostRuntime::from_child_session` validates the binding, root/HostID relation, seed/key relation,
and lease path, then acquires the session lease. A child runtime can sign with the inherited
HostDID and cannot rotate. It has no HostSeed and no HostState mutation path. Session transport must
be protected by the host process tree; the session payload is a signing capability, not a public
credential. A parent must construct the child runtime before the parent exits; a new main's lease
scan is the authoritative check for active child sessions.

## 6.1 HostContext

`HostContext` is the process-level capability passed to SDK libraries and product adapters. It can
only be obtained from a live runtime via `HostRuntime::context()`; it has no public constructor from
raw fields. It exposes:

- `host_id`, `host_home`, `is_main`, `current_host_key_binding`, `current_generation`, `host_did`;
- `host_ref` derived from the current HostKeyBinding;
- `trust_roots()` for a main context's verified Host trust-root set;
- `sign_current(payload)` and `sign_execution(purpose, payload)` for Host proofs.

The context also signs HostIdentityAnchor claims through
`sign_initial_host_identity_anchor` and `sign_host_identity_anchor_update` (see
`Host-Identity-Anchor-Contract.md`) and provides the authority/bound-Host sides of
PrincipalHostBinding issuance (see `Principal-Host-Binding-Contract.md`).

It does not expose `rotate`, HostSeed, or HostState mutation. A context created from a child runtime
signs with the inherited HostDID and reports `is_main() == false`. Libraries receive a context;
they cannot create a Host or manufacture a Host identity without a runtime. Universal HostContext
gating of every credential/Anchor API is still an integration requirement; the PrincipalHostBinding
issuance helpers use the context today.

AIMail's former `aimail_host::HostContext` (now `aimail_host::CarrierContext`) is a transport/carrier
introspection context and is not this did-sdk process Host identity context; the AIMail Host-identity
migration must not merge their semantics.

## 7. Public Host core API (did-sdk)

Implemented in `did_sdk::host`:

- `HostRuntime::initialize_main_with_store(host_home, store)` (compile-time trust-root bundle) /
  `HostRuntime::initialize_main_with_store_and_trust_roots(host_home, store, source)` /
  `HostRuntime::open_main_with_store(host_home, store)` /
  `host_initialized(host_home, store)` / `host_trust_roots(host_home, store)` (also re-exported at
  the crate root)
- `HOST_STATE_DOCUMENT_KIND` (`host-state`) and `HOST_STATE_DOCUMENT_ID` (`current`)
- `HOST_TRUST_ROOTS_DOCUMENT_KIND` (`host-trust-roots`),
  `HOST_TRUST_ROOTS_DOCUMENT_ID` (`current`), `HOST_TRUST_ROOTS_SCHEMA`, and
  `TrustRootSource::{File(PathBuf), Compiled}`; a `File` is a JSON array of Ed25519 `did:key`
  signer DIDs
- `HostRuntime::host_id`, `host_home`, `is_main`, `current_host_key_binding`,
  `current_generation`, `host_did`, `host_key_binding_chain`, `current_binding_hash`
- `HostRuntime::trust_roots().await`, `HostRuntime::replace_trust_roots(roots).await` (Host main
  only; signs with the current HostDID and replaces the whole set atomically)
- `HostRuntime::context()` returning `HostContext`; `HostContext::host_id`, `host_home`, `is_main`,
  `current_host_key_binding`, `current_generation`, `host_did`, `host_ref`, `trust_roots`,
  `sign_current`, `sign_execution`
- `HostExecutionProof::host_ref()` / `HostRef::from_binding`, `from_proof`, `matches_binding`,
  `matches_proof`
- `HostRuntime::rotate().await` (async because HostState persistence is async)
- `HostRuntime::issue_child_session()` and `HostRuntime::from_child_session(session)`
- Node/Python bindings expose the explicit `HostRuntime.initialize_main` / `open_main` lifecycle
  (opening the Host scope store from optional store config overrides), identity getters,
  `host_ref`, `info`, `sign_current` and `sign_execution` for Host main processes, plus Host main
  `rotate()` (awaitable) and sensitive child-session
  (`issue_child_session` / `from_child_session`) inheritance. The bindings expose Host-side
  PrincipalHostBinding acceptance, authority-side PrincipalHostBinding issuance
  (`issue_principal_host_binding` / `issuePrincipalHostBinding`), and initial/update
  HostIdentityAnchor signing; PrincipalHostBinding proof verification is also exposed
  (`verify_principal_host_binding` / `verifyPrincipalHostBinding`). These helper checks do not
  replace chain-owner authority lifecycle or Host currentness policy. Authority-side
  ServiceIdentityBinding v1 and AuthorityDelegation v2 issuance are also exposed through
  `HostRuntime` with Sr25519 chain-account signer callbacks, and `EmailBindingVC` issuance is
  exposed through `DidSdk` with an issuer Host handle and issuer signer callback. HostLicense v1
  issuance remains Rust-only.
- `HostChildSession::to_bytes()` / `from_bytes()` (explicit, sensitive payload)
- with Cargo feature `test-host-provider`: `initialize_main_with_providers` and
  `initialize_main_with_providers_and_trust_roots`, and `open_main_with_providers` (all also take
  the Host scope store).
- `HostFingerprintProvider` with `read`, plus host-home-aware `read_for_host`,
  `read_for_host_with_instance_id`/`requires_host_instance_id` for the HostState instance id, and
  `prepare_for_initialize` hooks (stateless providers inherit the defaults).
- `CONTAINER_INSTANCE_HARDWARE_PROVIDER` and `CONTAINER_HOST_HARDWARE_FILE` exported from
  `did_sdk::host`.

Errors are additive `DidSdkError` variants for Host fingerprint, home-in-use, state, seed,
HostKeyBinding, child session, rotation-not-allowed, trust-roots-invalid, and
trust-roots-not-allowed states.

## 8. Out of scope of this implementation contract

- Credential/VC profile registration, ActorContext product action-entry enforcement and universal
  HostContext gating across every credential/Anchor API surface.
- Advanced/AIMail product Host process integration,
  chain-owner/proxy authority HostBinding-currentness enforcement beyond the Gateway's local
  proxy/enrollment checks, and release injection of the built-in chain-owner production trust
  roots.
- `HostIdentityAnchor`/`PrincipalHostBinding` protocol details are specified in their own
  contracts; chain-owner currentness and the Gateway/chain-sdk proxy are implemented separately.
- Legacy HostID/HostDID compatibility: none.
