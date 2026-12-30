# Track A — Backup v2 core

> **Historical / superseded.** This Track A design note is retained for implementation history
> only. The current normative design is the [DidSdk Identity Backup and Host Migration Contract](DidSdk-Identity-Backup-Host-Migration-Contract.md).
> Do not use this track note as the contract.

Status: implemented core library only (Track A). Proposal:
`aimail-app/docs/aimail-identity-backup-v2-and-issuance-v2-proposal.md` §§1.3–1.7.
This document intentionally does not rewrite the overall trust model / migration contract.
**No v1 compatibility path is implemented:** v1 envelopes are never read, converted or re-sealed.

## Public module

`did_sdk::backup_v2` (new, independent from `did_sdk::backup`):

- `BackupCatalog`, `IdentitySnapshotRef`, `PrivateDataBlockRef`, `IdentitySnapshot`,
  `IdentitySnapshotPayload`, `PrivateDataBlock`, `PrivateDataBlockPayload`, `BackupV2KdfParams`,
  `BackupCatalogRevisionGuard`, `BackupV2Error`.
- Helpers: `identity_snapshot_ref`, `private_data_block_ref`, `private_data_block_id`.
- `BackupAccessAuthority` is reused from `did_sdk::backup` for the read credential.

## Catalog model

`BackupCatalog` (profile `did-ddk.person-backup-catalog/v2`) contains:

- `backup_set_id`, `person_id`, monotonic `catalog_revision`, `created_at`, `updated_at`;
- `identity`: all immutable `IdentitySnapshotRef { host_id, identity_version, parent_version,
  created_at, snapshot_ref, digest, size, catalog_revision }`;
- `identity_latest`: `host_id -> latest identity_version`;
- `private_blocks`: all immutable `PrivateDataBlockRef { block_id, date, timezone, sequence,
  created_at, block_ref, digest, size, catalog_revision }`;
- `owner_authority`, optional `recovery_authority`, deterministic
  `backup_access_authority`, `kdf` (per-collection salt/params), `previous_catalog_digest`,
  optional `owner_signature`.

It is authenticated as **signed canonical bytes** (not encrypted). Catalog metadata
(`host_id`s, dates, digests) is therefore visible to the storage backend; protecting the
catalog's confidentiality is deferred. Every object read still verifies the signed catalog.

Object references are canonical and deterministic:

- `identity/{backup_set_id}/{host_id}/{identity_version}`
- `private/{backup_set_id}/{date}/{sequence}`
- `block_id = private:{date}:{sequence}`

## Catalog append / publish semantics

`BackupCatalog::build(passphrase, backup_set_id, person_id, owner_authority,
recovery_authority, created_at)` creates revision 1 with empty collections and a fresh
per-collection KDF salt. `backup_access_authority` is set to
`BackupAccessAuthority::derive(passphrase, backup_set_id).did()` (the existing helper's
derivation is reused with `backup_set_id` as its input; its domain stays
`aimail.person-backup.access/v1\0`).

- `seal_identity_snapshot(&catalog, passphrase, host_id, identity_version, parent_version,
  created_at, snapshot)` seals at `catalog_revision + 1`.
- `append_identity_snapshot(&catalog, snapshot) -> new unsigned catalog` requires the previous
  catalog to have a valid owner/recovery signature and requires:
  - snapshot revision == previous + 1 and matching backup_set_id/person_id;
  - `identity_version == latest_for_host + 1`; first version must be 1 with
    `parent_version = None`; later versions must name the previous version as parent.
  - It appends the ref, updates `identity_latest`, increments `catalog_revision`, sets
    `updated_at` from the snapshot and sets `previous_catalog_digest` to the old catalog digest.
- `seal_private_block(...)` seals at `catalog_revision + 1`;
  `append_private_block(&catalog, block)` requires signed previous catalog, matching
  collection/person/revision, a strictly increasing sequence for a date, and one timezone per
  date.
- An append always returns an **unsigned** catalog; the caller signs it with
  `BackupCatalog::seal(authority, signature)` with the pinned owner or registered recovery
  authority (it verifies immediately). Old revisions are not mutated and refs are never replaced.
- `BackupCatalog::open(bytes)` parses, validates structure and verifies the owner or recovery
  signature.
- `BackupCatalogRevisionGuard::observe(&catalog)` verifies signature then accepts only the same
  or a higher revision: equal revision only with the same digest, lower revision returns
  `BackupV2Error::CatalogRollback { seen, received }`, higher revision must carry the previous
  accepted digest in `previous_catalog_digest`. Same-revision different digest is rejected.

### Catalog signing input (exact)

`catalog_digest = "blake2b:" + lowercase_hex(BLAKE2b-256(canonical_json(catalog with
owner_signature removed)))`. `canonical_json` sorts object keys and removes whitespace.
`owner_signing_input` is UTF-8, every line LF-terminated including the last:

```text
PersonBackupCatalog-v2-owner
{backup_set_id}
{catalog_revision}
{catalog_digest}
{owner_authority}
```

`owner_signature` is Ed25519 over those bytes, 128 lowercase hex chars. It may be produced by
`owner_authority` or the registered `recovery_authority`; `verify_owner_signature()` is
owner-only, `verify_owner_or_recovery_signature()` accepts either.

## Collection KDF and per-object keys

Per-collection KDF params are `alg = "argon2id"`, random 16-byte salt (canonical base64url),
default `m_cost = 65536` KiB, `t_cost = 3`, `p_cost = 1`; open validates safe bounds.

```text
root_key = Argon2id(
    RecoveryPassphrase raw bytes,
    kdf.salt decoded to 16 bytes,
    m_cost = 65536, t_cost = 3, p_cost = 1, output = 32 bytes,
    Argon2id v0x13
)
```

Every object has its own context and key:

```text
context = UTF8(canonical_json({
  "profile": "did-ddk.person-backup-object/v2",
  "object_type": "identity_snapshot" | "private_data_block",
  "backup_set_id": <string>,
  "person_id": <string>,
  "host_id": <string|null>,
  "identity_version": <u64|null>,
  "parent_version": <u64|null>,
  "date": <string|null>,
  "timezone": <string|null>,
  "sequence": <u64|null>,
  "catalog_revision": <u64>,
  "digest": <"blake2b:..." string>,
  "nonce": <base64url string>,
  "size": <u64>
}))

aad = ASCII("aimail.person-backup-v2.object-aad/v1\0") || context
object_key = HKDF-SHA256(
    ikm = root_key,
    salt = empty (None),
    info = ASCII("aimail.person-backup-v2.object-key/v1\0") || context,
    length = 32
)
```

Absent type-specific fields are JSON `null`; all 15 fields above are always present. Thus
changing object type, host, identity version/parent, date, timezone, sequence, catalog revision,
digest, nonce or size changes both key selection and AEAD AAD.

Plaintext bytes are canonical JSON (`canonical_json`) of the typed payload. The object digests
are content digests: `digest = "blake2b:" + lowercase_hex(BLAKE2b-256(plaintext_bytes))` and
`size = len(plaintext_bytes)`. The nonce is a fresh random 24-byte XChaCha20-Poly1305 nonce
(canonical base64url); ciphertext with tag is canonical base64url. Catalog refs bind digest,
size, created_at, parent_version, catalog_revision and canonical ref.

## Object APIs

- `BackupCatalog::seal_identity_snapshot(...)` -> `IdentitySnapshot` (object envelope with
  profile, collection/person/host ids, identity_version, parent_version, catalog_revision,
  created_at, digest, size, nonce, ciphertext).
- `IdentitySnapshot::open(passphrase, catalog) -> IdentitySnapshotPayload`: validates structure,
  requires a valid signed catalog, looks up exactly `(host_id, identity_version)`, and requires
  ref digest/size/created_at/parent/revision/ref equality before AEAD. It then verifies plaintext
  digest/size, payload profile and that payload identity fields equal the envelope. The payload
  holds `backup_set_id`, `person_id`, `host_id`, `identity_version`, `parent_version`,
  `created_at`, and the complete did-sdk `BackupStoreSnapshot`.
- `BackupCatalog::seal_private_block(...)` -> `PrivateDataBlock` (profile, collection/person,
  date, timezone, sequence, catalog_revision, created_at, digest, size, nonce, ciphertext).
- `PrivateDataBlock::open(passphrase, catalog) -> PrivateDataBlockPayload`: same signed-catalog
  and exact date/sequence ref checks; payload holds date/timezone/sequence/created_at and the
  App's private JSON `data`.
- Objects are independent: an identity snapshot opens with only its own envelope + signed
  catalog (no private blocks), and a private block opens without any identity snapshot.
- `IdentitySnapshot`/`PrivateDataBlock` validate structure standalone; tampering ciphertext,
  digest, host, version, date, sequence or timezone fails lookup, AEAD key/AAD authentication, or
  digest comparison. Wrong passphrase fails AEAD decryption. A conflicting catalog ref fails
  before decryption.
- `BackupCatalog::open` verifies a signed catalog; mutated catalog bytes fail signature.

Tests (`tests/backup_v2.rs`) cover the independent snapshot open, independent private block
open, wrong host/version/digest/date/sequence/timezone, wrong passphrase, tampered catalog
signature, snapshot still addressable through later catalog revisions, and revision rollback.

## Out of scope (this track/core)

- HTTP/Person Backup Service endpoints, storage, upload/download auth headers and owner/recovery
  request signatures for PUT/DELETE/retire.
- App UI, migration execution, RecoveryContext integration, backup selection.
- Confidential catalog encryption, object retire/tombstone storage, multi-entry batch
  revisions (this core publishes one object per catalog revision), and server-side retention.
- Issuance v2 / Track B, migration contracts and the overall trust model rewrite.
