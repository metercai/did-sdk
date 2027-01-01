# DidSdk Person Backup and Recovery Contract

**English** · [简体中文](DidSdk-Identity-Backup-Host-Migration-Contract.zh-CN.md)

`did-sdk` 0.8.0 · Normative · 2026-12-30 · **Current design**

> Status. This is the current consolidated contract for Person backup and recovery. `did-sdk`
> provides the K_unlock-derived Person Backup Collection core, chain-owner-attested
> `PersonControlState` recovery transitions, current-Host credentials, backup-head anchoring and
> the unified issuance v2 pipeline. The independent Person Backup Service, Provider/Service HTTP
> endpoints and App orchestration remain outside did-sdk. All backup data uses the single current
> K_unlock-derived format.
>
> Removed surfaces: `did_sdk::migration`, `PersonHostMigrationGrant`, the
> `HostMigrationReissue`/`ClaimUpgrade` issuance reasons and validators,
> `migration_id`/`expected_new_host` fields, grant helpers and the old v1 backup-envelope APIs are
> not part of this contract and MUST NOT be used. Recovery is governed by the
> PersonControlState/RecoveryTransition receipt described here.

## 1. Normative language and scope

**MUST**, **MUST NOT**, **SHOULD** and **MAY** have their RFC 2119 meanings.

Scope:

- Person Backup Collection: authenticated catalog, per-Host versioned identity snapshots,
  date-and-sequence private data blocks, independent object retrieval, the K_unlock-derived
  collection key schedule, recovery QR and read-access authority;
- PersonControlState as the single current-Host authority; RecoveryTransition and its
  chain-owner-attested receipt; short-lived HostCurrentCredential; backup-head anchoring and
  high-risk Host-operation verification;
- recovery-driven reissue of the Provider PersonIdentityCredential and Service
  PersonServiceRelationshipVC using the attested recovery receipt;
- unified issuance v2: Fresh and Renewal issuance under a required active versioned policy,
  opaque authorization, explicit anchor modes and the fixed nine-field receipt;
- the boundary of the independently operated Person Backup Service.

Non-goals:

- no legacy Host-migration grant, recovery-claim upgrade, removed issuance reason or old backup
  envelope is read, converted, served or used as a fallback;
- no client-rebind and no reuse of a retired HostKey/HostID as the current Host;
- no global Person ledger, Person data registry or chain-owner global issuance-policy registry;
- no object retirement/tombstone API or service retention policy in this revision;
- ordinary mail/document sync is outside this contract; the App owns private-block contents.

## 2. Terms

- **Person** is an immutable `person_id`. A recovery replaces the current Host and Person
  authority while preserving `person_id`.
- **Current Host / recovery Host**: each HostID is the Ed25519 `did:key` of that Host's one fixed
  HostKey. A recovery Host MUST generate a new HostSeed, HostKey, HostID, HostIdentityAnchor and
  Person authority. The retired HostKey/HostID MUST NOT be installed as the current Host.
- **K_unlock**: the 32-byte CSPRNG collection secret. Collection handle, access authority and
  root key require canonical nickname, passphrase, `K_unlock` and catalog salt together.
- **Recovery QR**: the single encrypted recovery format defined by `did_sdk::recovery_factor`. It
  carries the Person ID hint, `K_unlock`, recovery key id and generation, and requires the
  passphrase to open.
- **PersonControlState**: the chain-owner-attested record of one Person's epoch, exact current
  Host/HIA/HostKeyBinding/Person authority, current recovery authority, active backup-set id and
  current backup head. It is the sole authority for Person currentness and the active collection.
- **RecoveryTransition**: the R0-signed, H1-accepted and R1-proof-of-possession transition that
  atomically replaces the current-Host authority at the next epoch. Its chain-owner-attested
  **RecoveryTransitionReceipt** records the previous and current state.
- **PersonDeletion**: the current-HostKey- and current-recovery-authority-signed object
  `PersonDeletion { body, host_key_signature, recovery_authority_signature }` with body
  `{ person_id, previous_epoch, previous_state_digest, nonce, issued_at }`. It is the only
  protocol object that permanently retires a Person without migrating it. Its chain-owner-attested
  **PersonDeletionReceipt** records the retired Person, epoch, state digest, freed Host, time and
  deletion digest. Chain-owner keeps the accepted deletion and receipt in a durable tombstone.
- **Person recovery authority** (`recovery_authority`): an independent Ed25519 did:key used to
  sign a RecoveryTransition from the current state. Its seed is backed up in the encrypted
  identity snapshot under the collection key schedule. Its public key is bound by the optional
  Provider-issued `credentialSubject.recovery_authority` claim; current enrollment and recovery
  issuance carry it.
- **Backup Collection (`backup_set_id`)**: one Person backup set shared by its Host identity
  snapshots and private data blocks. It has one canonical nickname/passphrase/`K_unlock`/
  `catalog_salt` key schedule, one read-only access authority and one owner/recovery authority
  pair.
- **Backup Catalog**: the authenticated, append-only index of the collection's identity snapshots
  and private data blocks. Its profile is `aimail.person-backup.catalog`.
- **Identity Snapshot**: an independently encrypted object for exactly one
  `(host_id, identity_version)`, containing the complete did-sdk store snapshot for that Host.
- **Private Data Block**: an independently encrypted object for exactly one `(date, sequence)` in
  the collection's private-data namespace.
- **Owner authority**: the collection owner Ed25519 did:key pinned at collection creation,
  normally the current Person authority. It is not changed in place by a recovery.
- **Collection read-access authority**: the Ed25519 did:key of the access seed from the collection
  key schedule, used only for authenticated reads/lists.
- **Recovery-driven reissue**: Provider PersonIdentityCredential or Service
  PersonServiceRelationshipVC issuance after an accepted RecoveryTransition. The new claims bind
  the receipt's current Person/recovery authorities and transition digest.

## 3. Invariants

1. `PersonControlState` is the only authority for the current Host/HIA/HostKeyBinding/Person
   authority, current recovery authority and active backup collection/head. A retired Host MUST
   NOT pass currentness even while its old credential and anchor remain valid.
2. A RecoveryTransition MUST increment the epoch, bind the exact previous state digest, and name
   a new Host/HIA/HostKeyBinding/Person authority and new recovery authority distinct from the
   previous values. R0, H1 and R1 signatures are all required under distinct domains.
3. Chain-owner applies an accepted transition atomically and attests the receipt containing the
   previous and current state. Consumers MUST verify the attestation under pinned roots and match
   the receipt to a fresh attested PersonControlState before treating A1/R1 as current.
4. Only the current Host may anchor a backup head or perform high-risk Person operations.
   Ordinary operations require a short-lived HostCurrentCredential paired with a matching
   HostExecutionProof; a credential alone is not a bearer token. High-risk operations require
   fresh online chain-owner Host-operation verification.
5. Backup objects are immutable; accepted catalog revisions are append-only and linked by
   `previous_catalog_digest`; catalog rollback and object substitution MUST fail.
6. Identity recovery MUST require only one selected identity snapshot. Private blocks MUST NOT be
   required to establish the new Host or complete recovery; they may be downloaded later.
7. Collection handle, access authority and root key MUST be derived only through the fixed
   schedule from canonical nickname, passphrase, `K_unlock` and catalog salt. There is no
   passphrase-only or `K_unlock`-only entry point and no catalog/request-supplied KDF parameters.
8. Recovery-driven Provider/Service reissues MUST bind the receipt's current Person authority,
   recovery authority and transition digest in the signed credential. They use the current
   anchored issuance path and issuer-local policy gate; they do not invent a removed issuance
   reason or a second credential format.
9. Unified issuance v2 uses only `Fresh` and `Renewal`; `Ordinary` is the legacy pre-v2 default
   and is never emitted by v2. Every successful v2 issuance has the fixed nine-field receipt.
10. The source collection is retained as an archive and is not retroactively revoked. The new
    generation uses a fresh collection; old holders may still decrypt the old collection with its
    old keys, passphrase and K_unlock.
11. A Host can host at most one non-deleted Person at a time. Initial registration MUST reject a
    Host already active for another Person, and a RecoveryTransition MUST reject an occupied
    target Host. An exact replay of the same Person's registration, or of the last accepted
    transition, remains idempotent and is checked before this occupancy rule. A transition
    frees its old Host atomically; deletion frees its Host immediately.
12. Deletion MUST be authorized by both the current HostKey and the current recovery authority
    under distinct deletion-specific domains. It MUST require the exact current Person, epoch
    and state digest, current Host-level evidence and `issued_at` freshness at first acceptance.
    A tombstoned PersonID MUST be rejected by registration and MUST NOT be recoverable or able
    to obtain credentials, operations or backup-head writes. An exact replay of the accepted
    signed deletion returns the stored receipt; any different deletion for that Person
    conflicts. Tombstones and active-Host uniqueness are part of chain-owner canonical state,
    snapshots and restores.

## 4. Backup Collection and Catalog

### 4.1 Catalog model

The signed catalog has profile `aimail.person-backup.catalog` and these fields:

```text
backup_set_id
person_id
catalog_revision              monotonic, starts at 1
created_at, updated_at        RFC 3339
identity                      [IdentitySnapshotRef]
identity_latest               { host_id -> latest identity_version }
private_blocks                [PrivateDataBlockRef]
owner_authority               Ed25519 did:key
recovery_authority            required Ed25519 did:key, distinct from owner_authority
backup_access_authority       read-only Ed25519 did:key from the collection access seed
catalog_salt                  canonical unpadded base64url of exactly 16 bytes
previous_catalog_digest?      blake2b:… digest; absent only at revision 1
owner_signature?              128 lowercase hex Ed25519 signature
```

`IdentitySnapshotRef` has `host_id`, `identity_version`, optional `parent_version`, `created_at`,
canonical `snapshot_ref`, `digest`, plaintext `size` and the publishing `catalog_revision`.
`PrivateDataBlockRef` has canonical `block_id`, `date`, `timezone`, positive `sequence`,
`created_at`, canonical `block_ref`, `digest`, plaintext `size` and `catalog_revision`.

The catalog is **authenticated canonical bytes, not an encrypted object**. Its Host IDs, dates,
sizes, digests, revisions and authorities are visible to the storage service and MUST be treated
as sensitive metadata, not as secret.

`owner_authority`, `recovery_authority` and `backup_access_authority` MUST be distinct Ed25519
did:keys. The catalog stores the `backup_set_id` and access authority derived by the collection
key material unchanged; `recovery_authority` is mandatory. Collection authorities,
`backup_set_id`, `person_id` and `catalog_salt` are pinned for the collection's lifetime; a later
revision MUST NOT change them. The catalog carries no KDF algorithm or cost parameters: Argon2id
costs are fixed in code and MUST NOT be supplied by a catalog, request or QR.

### 4.2 Catalog authentication, revisions and rollback

`catalog_digest` is `blake2b:` followed by lowercase hex of BLAKE2b-256 over
`canonical_json(catalog with owner_signature omitted)`. `owner_signing_input` is UTF-8 with every
line, including the last, LF-terminated:

```text
aimail.person-backup.catalog-signature
{backup_set_id}
{catalog_revision}
{catalog_digest}
{owner_authority}
```

`owner_signature` is the 64-byte Ed25519 signature, encoded as 128 lowercase hex characters,
over those bytes. Despite the field name, it may be produced by `owner_authority` or by the
collection's required `recovery_authority`; a recovery-signed revision does not replace
`owner_authority`.

- The first accepted catalog revision MUST be revision 1, owner-signed, empty (`identity=[]`,
  `private_blocks=[]`) and have no `previous_catalog_digest`. This owner signature is the
  collection-creation trust bootstrap.
- Later catalog revisions MUST be signed by owner or required recovery authority and MUST have
  `catalog_revision = previous + 1`, `previous_catalog_digest` equal to the previous catalog's
  digest and the same pinned authorities and `catalog_salt`.
- Each revision introduces exactly one new immutable object. Appending an object increments the
  revision, records the object's `catalog_revision`, updates `identity_latest` when applicable and
  sets `previous_catalog_digest` to the old catalog digest. Old revisions and old object refs are
  never mutated or replaced.
- A client MUST retain the highest accepted `(catalog_revision, digest)` per collection and reject
  a lower revision, an equal revision with a different digest, or a higher revision whose
  `previous_catalog_digest` does not match the accepted digest. A service MUST enforce the same
  rollback rejection on its accepted collection head.
- A valid signed catalog is required before any object is opened. Later catalog revisions retain
  all earlier identity snapshots; an old `(host_id, identity_version)` remains addressable.

### 4.3 Identity Snapshots

The canonical reference is
`identity/{backup_set_id}/{host_id}/{identity_version}`. Snapshot profile:
`aimail.person-backup.object` (envelope) and
`aimail.person-backup.identity-snapshot` (plaintext payload).

- `identity_version` is per Host, positive and starts at 1. Version 1 has no parent; each later
  version for the same Host MUST be the previous latest + 1 and MUST name that version as
  `parent_version`. Versions form an unbroken per-Host chain; `identity_latest[host_id]` MUST name
  the latest published version.
- A snapshot is the complete did-sdk store state for that Host plus the current Person/recovery
  material needed for recovery. It includes exportable KeyVault material, credential store
  entries, DID/document records, anchor evidence and Host/Person/Address records. For
  non-exportable hardware keys only metadata is present; private keys MUST NOT be fabricated.
- The snapshot plaintext payload contains `backup_set_id`, `person_id`, `host_id`,
  `identity_version`, `parent_version`, `created_at` and the complete store snapshot. Its object
  is one atomic AEAD ciphertext; the format does not define inner snapshot chunks.
- A snapshot is independent: opening it requires only the signed catalog and the collection key
  material derived from canonical nickname, passphrase, `K_unlock` and the catalog's
  `catalog_salt`, never any private data block. The material's backup-set id and access authority
  MUST equal the catalog's. A missing/truncated snapshot fails AEAD/digest verification and MUST
  NOT be replaced by another version without failing catalog checks.
- Retired Host snapshots remain history in the source collection. A new Host starts its own
  chain at `(new_host_id, identity_version=1, parent_version=None)`.
- Other private data is never part of an identity snapshot.

### 4.4 Private Data Blocks

The canonical reference is `private/{backup_set_id}/{date}/{sequence}` and
`block_id = "private:{date}:{sequence}"`. Block profile:
`aimail.person-backup.object` (envelope) and `aimail.person-backup.private-block` (plaintext
payload).

- `date` is a user-local natural day in `YYYY-MM-DD`; `timezone` is an IANA timezone recorded
  with the block. All blocks under one date MUST use the same timezone. Cross-timezone writes
  MUST choose the date explicitly and MUST NOT share a date key with another timezone.
- `sequence` is positive and strictly increases per date; gaps are allowed. Every `(date,
  sequence)` is unique. A block's payload contains its collection/person ids, date, timezone,
  sequence, `created_at` and the App's `data` JSON object/value; the App owns that private data
  schema.
- Each block is one atomic, independently authenticated AEAD object. Opening it requires only the
  signed catalog and the collection key material matching that catalog, never an identity
  snapshot. A block may be downloaded or published independently of other dates and of identity
  snapshots.
- The catalog has no completeness marker for private dates. A "complete" backup is an
  application-level statement that all desired identity snapshots and date blocks were included;
  absence of one block is not an identity-recovery failure.
- Private data is never included in an identity snapshot. Snapshot and block opens remain
  independently possible; no cross-object plaintext reference or shared chunk is permitted.

## 5. Collection key schedule, passphrase and object authentication

### 5.1 Passphrase, K_unlock and recovery QR

The passphrase is collection-specific and MUST NOT be persisted. It is entered for collection
creation, object creation/reading, recovery and recovery-QR generation. It is unrelated to
chain-owner login, a backup-service account, device lock or mailbox credentials. No component may
write the passphrase or a derived key to disk, KeyVault, preferences, logs, clipboard or autofill;
it MUST NOT appear in requests, errors or crash reports. `P` is used as exact ASCII bytes with no
trimming or normalization. New collections, passphrase rotation and new recovery-QR generation
apply the current new-Profile policy; opening existing data uses the typed existing-passphrase
path and MUST NOT reapply the new-creation strength gate. Derived keys MUST be zeroized.

The 32-byte `K_unlock` MUST be generated from the operating system CSPRNG. It MUST NOT be derived
from the passphrase, nickname or any previous-generation `K_unlock`. For normal use the current
Host stores it only in device-bound secure storage; backup copies are carried only inside the
encrypted Recovery QR. It MUST NOT be exported through `BackupKeyVault` or ordinary app backups.
`did_sdk::recovery_factor` defines the single Recovery QR format with fixed XChaCha20-Poly1305 and
Argon2id parameters, a fixed short header, canonical unpadded base64url and a hard length limit.
Strict parsing authenticates the plaintext (`person_id` hint, key id, generation and `K_unlock`).
The QR is encrypted under the passphrase and MUST NOT be treated as a URL, sent to a service or
logged.

### 5.2 Collection key schedule

The catalog salt is a fresh random 16-byte value per collection, stored in the catalog as
canonical unpadded base64url. The schedule is fixed in `did_sdk::recovery_factor`:

```text
ctx = "aimail.person-backup.key-schedule\0"
      || u16_be(nickname_utf8.len()) || nickname_utf8 || K_unlock
kdf_salt = SHA-256("aimail.person-backup.kdf-salt\0" || ctx)
M = Argon2id(P_ascii, kdf_salt, v0x13, m=65536 KiB, t=3, p=1, 32 bytes)
handle = HKDF-SHA256(ikm=M, salt=empty,
                     info="aimail.person-backup.handle\0" || ctx, 32 bytes)
access_seed = HKDF-SHA256(ikm=M, salt=handle,
                          info="aimail.person-backup.access\0" || handle, 32 bytes)
root_key = HKDF-SHA256(ikm=M, salt=catalog_salt,
                       info="aimail.person-backup.root\0" || handle, 32 bytes)
backup_set_id = unpadded base64url(handle)
access_authority = Ed25519 did:key for access_seed
```

The Argon2id costs, output length and domain labels are fixed in code. The catalog, a request or
a QR MUST NOT supply alternate costs; changing the schedule requires a separate review and MUST
NOT introduce a second parameter set or compatibility branch. `CollectionKeyMaterial` is the
only production entry point. New collections require a validated new-profile passphrase; existing
data requires the typed existing passphrase. Both additionally require the canonical nickname,
`K_unlock` and the catalog salt and expose only the derived handle/backup-set id, access
authority/seed and root key. The root key is bound to `catalog_salt`; handle and access authority
are not. The material has no serialization or clone implementation, redacts secrets in `Debug`,
and MUST NOT be persisted.

### 5.3 Object key, AAD and digest

Every identity snapshot and private data block has its own fresh 24-byte XChaCha20-Poly1305
nonce (canonical base64url). Its object key and AAD are derived from canonical JSON containing
exactly these 14 fields (absent type-specific values are JSON `null`):

```text
context = canonical_json({
  "profile": "aimail.person-backup.object",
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
  "digest": <"blake2b:" + 64 lowercase hex>,
  "nonce": <base64url>,
  "size": <u64>
})
aad = ASCII("aimail.person-backup.object-aad\0") || context
object_key = HKDF-SHA256(ikm = root_key, salt = None, info =
    ASCII("aimail.person-backup.object-key\0") || context, length = 32)
```

Plaintext is the compact canonical JSON of the typed payload. `digest` is `blake2b:` plus
lowercase hex BLAKE2b-256 of those plaintext bytes; `size` is their byte length. The nonce is a
fresh random value, never reused for an object key. The fields that the signed catalog binds
(collection/person ids, object type/list, Host/identity version/parent or date/timezone/sequence,
catalog revision, digest, size and canonical ref) MUST equal the corresponding catalog entry. The
nonce is not a catalog field; it is bound into the object key/AAD context. Changing any bound
field changes key selection, AAD or the signed catalog reference and MUST fail before useful
plaintext is returned. Ciphertext with its tag is canonical base64url.

Every object seal/open takes only `&CollectionKeyMaterial`. Before sealing or opening it MUST
verify that the material's `backup_set_id` and access authority exactly equal the catalog's, and
it derives the object key from that material's root key; there is no passphrase-only or
`K_unlock`-only object API. Wrong material, wrong passphrase, wrong object, wrong
Host/version/parent/date/timezone/sequence, changed digest/size/nonce/ciphertext or a catalog
without the exact immutable ref MUST fail closed. Plaintext digest/size and payload
profile/identity fields MUST be rechecked after decryption. Each object is one AEAD object; the
format does not define snapshot/block inner chunk lists.

### 5.4 Collection read-access authority

`backup_access_authority` is the Ed25519 did:key of the `access_seed` derived in §5.2; it is not
separately derived from the passphrase and `backup_set_id`. `CollectionKeyMaterial` exposes the
derived authority and signs read requests with its access seed through
`sign_access_request` / `sign_access_request_hex`.

The private seeds are zeroizing, MUST NOT be serialized or logged, and are not the Person
authority. The collection owner/recovery authorities and read-access authority MUST all differ.
The authority may sign GET/list authentication only; it MUST NOT be accepted for PUT/publish,
recovery or owner signatures. The catalog stores the access authority; the service pins it from
the first owner-signed catalog revision. Every read/list request MUST be authenticated, for
example by a read-access-authority signature over request nonce, time, operation, collection id
and object ref/revision. Anonymous downloads are forbidden; an unguessable `backup_set_id` is not
authentication.

## 6. Person Backup Service

The Person Backup Service is an independently deployed ciphertext/objects store. It is not part of
chain-owner state, anchor governance or anchor audit. It stores signed catalogs and encrypted
objects and MUST NOT decrypt, log secrets or infer VC content. Its API is addressed by
`backup_set_id`:

```text
GET  /person-backups/{backup_set_id}/catalog
GET  /person-backups/{backup_set_id}/identity/{host_id}?version=latest|N
GET  /person-backups/{backup_set_id}/private/{date}?sequence=N
PUT  /person-backups/{backup_set_id}/identity/{host_id}/{version}
PUT  /person-backups/{backup_set_id}/private/{date}/{sequence}
POST /person-backups/{backup_set_id}/catalog/publish
```

- **Collection creation:** revision 1 MUST be owner-signed and empty. The service MUST verify the
  catalog signature and structure, then pin `owner_authority`, `recovery_authority`, the read
  access authority, collection id/person and `catalog_salt`. It MUST reject a conflicting
  collection.
- **Catalog revisions:** the service MUST verify owner or registered-recovery signatures, exact
  revision increment, previous-digest linkage, unchanged authorities/`catalog_salt`, and that each
  referenced object's public binding fields match the catalog entry. It MUST reject rollback and
  same-revision/different-digest catalogs. Each new catalog revision introduces exactly one new
  object.
- **High-risk writes and head changes:** PUT/publish and backup-head-affecting operations require
  the current Host to sign a HostOperation and a fresh chain-owner current-Host verification; the
  service MUST NOT trust an old HIA/anchor, a HostCurrentCredential alone or cached state. It
  remains stateless about chain-owner databases and stores no head authority.
- **Reads/lists:** GET/list requires authentication by the pinned read-access authority (owner or
  recovery authority may also authenticate reads if the service supports it). Anonymous reads are
  forbidden. Read access MUST NOT authorize PUT/publish. The service verifies catalog and
  object-envelope fields but cannot verify plaintext content and MUST NOT treat a valid access
  signature as proof of plaintext.
- The service sees catalog metadata (Host IDs, dates, sizes, digests) and ciphertext. It MUST NOT
  log keys, attempt decryption, require the passphrase or `K_unlock`, or request a derived key. It
  MUST reject unknown catalog/object profiles and versions.
- Operational limits (maximum sizes, retention, rate limits) are configurable and are not trust
  roots; exceeding them fails the request.
- No object retirement/tombstone semantics are defined. A missing catalog ref is not authorization
  to delete or replace an old revision/object.

## 7. PersonControlState and recovery transitions

`did_sdk::person_control` defines the shared contract for Person current-Host authority:

- `PersonControlState` contains `person_id`, `canonical_nickname`, `epoch`, `active_host`
  (`host_id`, `hia_id`, `host_key_binding_hash`, `person_authority`), `recovery_authority`,
  optional `active_backup_set_id`, optional `backup_head` (`revision`, `digest`, `anchored_at`),
  optional `previous_state_digest` and `state_digest`. Epoch 1 is established by initial
  registration; only a recovery transition increments it.
- The chain-owner-attested state is the sole source of current Host, HIA, HostKeyBinding, Person
  authority, recovery authority and active backup set/head. Consumers MUST verify the attestation
  under pinned chain-owner roots and reject stale epochs, mismatched state digests, wrong
  Person/Host and forged receipts.
- `RecoveryTransition` carries a body with `person_id`, `previous_epoch`,
  `previous_state_digest`, the complete new `active_host` (H1/HIA1/A1), `new_recovery_authority`
  (R1), `nonce` and `issued_at`. It requires the old recovery authority R0 signature, the new
  HostKey H1 acceptance and the new recovery authority R1 proof of possession over distinct
  domains. Chain-owner verifies the exact previous state, validates Host-level evidence, applies
  the transition atomically and emits/attests a `RecoveryTransitionReceipt`.
- The receipt contains `person_id`, `transition_digest`, previous/current epochs, previous/current
  state digests, previous/current `active_host` and previous/current recovery authorities. It is
  the authoritative proof that A1/R1 replaced A0/R0; consumers MUST match it to a fresh PCS before
  reissuing credentials or anchoring a new collection. Old Host/HIA/A0/R0 are not current after
  acceptance.
- `HostCurrentCredential` is a short-lived chain-owner-issued credential (fixed TTL and clock-skew
  bounds) for ordinary Person operations. It MUST be paired with a matching HostKey execution
  proof over the request; it is not a bearer token. High-risk operations MUST use a fresh online
  chain-owner Host-operation verification bound to the exact operation/nonce/person/collection.
- `BackupHeadAnchor` is signed by the active HostKey over `person_id`, `backup_set_id`,
  `revision`, `digest`, `nonce` and `issued_at`. Chain-owner verifies the current Host and PCS,
  updates the active head for the same collection monotonically, and atomically replaces the
  active collection/head when a new collection is anchored.
- A Service relationship recovery reissue binds `person_authority`, `recovery_authority` and
  `recovery_transition_digest` in its claims. These three fields are required for the recovery
  path, not optional caller assertions.
- `PersonDeletion` carries `body { person_id, previous_epoch, previous_state_digest, nonce,
  issued_at }`, a current HostKey signature under
  `aimail.person-control.person-deletion.host-key` and a current recovery authority signature
  under `aimail.person-control.person-deletion.recovery-authority`; the body digest uses
  `aimail.person-control.person-deletion`. `verify_for_state` binds the exact current state and
  both current authorities. Chain-owner also revalidates HIA/HostKeyBinding evidence and limits
  `issued_at` to ±300 seconds on first acceptance. The response is a chain-owner-attested
  `PersonDeletionReceipt { person_id, previous_epoch, previous_state_digest, host_id,
  retired_at, deletion_digest }` under
  `aimail.person-control.person-deletion-receipt.attestation`; it is durable and exact replay is
  idempotent. Failed, stale, differently signed or differently bodied deletion requests MUST NOT
  remove the PCS. The chain-owner tombstone is keyed by PersonID, stores the accepted signed
  deletion, prior recovery authority and receipt, and prevents resurrection, recovery,
  credentials, operations and head writes for that Person while leaving its former Host free.

## 8. Recovery and backup order

1. The user scans or provides the current Recovery QR and enters the canonical nickname and
   passphrase. The client decrypts the QR to obtain the `person_id` hint, `K_unlock` and
   generation, derives `backup_set_id` and the read-access authority, and uses authenticated
   reads to fetch the attested `PersonControlState` and signed catalog. The catalog's
   `catalog_salt` is required to derive the collection root key.
2. Verify the PCS attestation, catalog signature and rollback guard, and confirm the active
   backup-set id/head match the PCS. Select the current Host's latest published identity version
   (or an explicitly selected valid version), verify catalog ref, digest/size, object AAD and
   plaintext integrity, and open it only with matching `CollectionKeyMaterial` into an isolated
   value. Never import recovered state directly into the active Host store/runtime.
3. When the current Host is lost, H1 establishes its new Host identity and generates A1/R1. The
   recovery flow constructs `RecoveryTransition` signed by R0, H1 and R1, submits it to
   chain-owner, verifies the attested `RecoveryTransitionReceipt`, and only then treats A1/R1 and
   H1 as current. A failed or replayed transition MUST NOT partially replace local current
   authority.
4. Reissue the Provider PersonIdentityCredential and Service PersonServiceRelationshipVC through
   their current anchored issuance paths and issuer-local policy gates. The new credentials bind
   the receipt's A1, R1 and transition digest. Old Host credential anchors are revoked according
   to Provider policy; Service relationship recovery revokes the old relationship anchor and does
   not revoke the old Person credential anchor. The transition receipt, not a removed grant, is
   the authority proof.
5. After identity recovery/credential reissue, download any required private blocks by date and
   sequence, selectively or in whole. Private blocks MUST NOT be a prerequisite for identity
   recovery, Host activation or receipt validation.
6. The new generation MUST create a fresh collection with a fresh CSPRNG `K_unlock`, fresh
   `catalog_salt`, owner A1, recovery authority R1 and first identity snapshot
   `(new_host_id, identity_version=1, parent_version=None)`. The passphrase MAY be reused only if
   it passes the current new-Profile policy; `K_unlock` and `catalog_salt` MUST NOT be reused. It
   MUST NOT copy old encrypted objects, private blocks or obsolete recovery seeds; the snapshot
   carries the current Host identity and current recovery seed/evidence. A new Recovery QR is
   generated only after the new collection/head is established.
7. The source collection remains an archive. It is not retroactively revoked, deleted or made
   read-only: holders of its old owner/recovery keys, old passphrase and old `K_unlock` may still
   decrypt old data. The new collection isolates future backups.

## 9. Unified issuance v2 and observability

`did_sdk::issuance_v2` is the unified Fresh/Reissue pipeline under an active registered issuer
policy.

- `IssuanceReason` is exactly `Ordinary`, `Fresh` or `Renewal`. `Ordinary` is the legacy pre-v2
  default and is never emitted by v2. `IssuanceOrigin` is `Fresh` or
  `Reissue { authorization }`; a reissue carries `ReissueAuthorization { reason, predecessor,
  authorization_digest }` with `reason = Renewal` and an exact `PredecessorCredentialRef
  { vc_hash, anchor_id, issuer }`. `ReissueAuthorization::renewal` constructs it. There is no
  migration/recovery-claim reason and no migration-id or expected-new-Host request field.
- `IssuancePolicyContext` includes issuer, subject, profile, claims, scalar attributes, requested
  validity, credential kind/format/type, `issuance_reason`, `predecessor` and
  `authorization_digest`. `IssuancePolicyRegistry::check_required` has no no-policy allow and
  `verify_active_ref` rechecks the active policy at signing.
- `ProfileReissueDispatcher::authorize_fresh` and `authorize_reissue` enforce request/origin
  validation, exact profile policy resolution/evaluation and the validity cap. `authorize_reissue`
  takes a caller-supplied `ReissueValidator` and evidence; did-sdk defines the trait and
  `ReissueSuccessor` but supplies no built-in Person/Service/Gateway validators. The returned
  `AuthorizedIssuance` is opaque, non-cloneable and binds the request, policy context, policy
  reference and cap.
- `IssuanceReceipt` has exactly nine fields: `profile`, `policy_id`, `policy_version`,
  `issuance_reason`, `predecessor`, `authorization_digest`, `new_credential`, `new_anchor` and
  `effective_valid_until`. `predecessor`/`authorization_digest` are present for Renewal;
  `new_anchor` is absent only for an explicit preserved-anchor issuance. Receipts are built after
  signing and finalization and must be persisted/replayed by the issuer ledger.
- `IssuanceAnchorMode::NewAnchor` is the default for Fresh and Renewal and requires a
  credential-anchor provider. `PreservedExisting` is accepted only for the explicit allowlist
  (currently EmailBindingVC) with its `credentialStatus.anchorId` evidence; only that mode allows
  `anchor: None`, creates no top-level anchor and records `new_anchor: None`.
- The `_profile` services accept a finalizer that runs after issuer signing/anchor creation and
  before receipt construction. It may only attach or replace `host_proof`; a failure or forbidden
  issuer-signed-field change compensates a new anchor. The receipt therefore covers the final
  Host proof hash for EmailBindingVC.
- Pre-v2 anchored helpers (`issue_service_vc`, typed `issue_person_identity_credential`,
  `issue_person_service_relationship_vc` and `issue_email_binding_vc`) retain optional-policy
  behavior and carry `Ordinary`. Provider/Service recovery reissues use these paths with their
  purpose-specific issuer-local policy gates and the PCS receipt; they do not emit a v2
  `IssuanceReceipt`. They are not a bypass for v2 Fresh/Renewal issuance.

## 10. Recovery-driven reissue

- **Provider PersonIdentityCredential recovery reissue.** The Provider verifies the attested
  `RecoveryTransitionReceipt` and fresh `PersonControlState`, the old credential, old
  `PersonHostBinding` and old `IssuedVc` anchor against the receipt's previous state. It issues
  a replacement with the same `person_id`, Provider issuer, assurance and display name, binding
  A1 (`person_authority`), H1 (`host_id`), R1 (`recovery_authority`) and
  `recovery_transition_digest`. The old Person anchor is revoked before the new anchor is
  verified; the replacement uses the anchored Provider path and its issuer-local recovery policy
  gate. No v2 issuance receipt is produced on that legacy path.
- **Service PersonServiceRelationshipVC recovery reissue.** The Service verifies the same
  receipt/PCS, the old Person evidence and the old relationship credential/anchor and its Service
  issuance record. It keeps Service, Person, relationship label, request id, confirmation hash,
  confirmed timestamps and validity, always uses person scope, sets H1 and binds A1, R1 and the
  transition digest. The old relationship anchor is revoked before the new anchor is verified;
  the old Person credential anchor is not revoked by the Service. It uses the anchored Service
  relationship path and its issuer-local recovery policy gate, with no v2 issuance receipt.
- Both paths are idempotent per `(service_id, transition_digest)` and predecessor anchor, must
  reject conflicting old credential/anchor/PHB or Service/Provider identities, and must resume or
  replay only stored exact results. Chain-owner/PCS unavailability or stale state fails closed
  before ledger or anchor mutation. The removed Host-migration grant, ClaimUpgrade and old
  backup-envelope paths are not alternatives.

## 11. Security, failure and lifecycle

- Person currentness and the active collection/head come only from a verified attested
  PersonControlState; stale epochs, state digests, receipts, wrong Person/Host and old Host
  authority fail closed.
- RecoveryTransition signatures, exact previous state digest, new Host/HIA/HKB/A1/R1 and R1 proof
  of possession are mandatory. Receipts must be verified under pinned chain-owner roots and
  matched to fresh PCS before any reissue or new collection.
- AEAD integrity, per-object key derivation, catalog signatures, object/catalog cross-binding,
  rollback guards, immutable published objects, access-authority read-only enforcement and
  current-Host verification on writes all apply.
- A backup service MUST NOT decrypt, log keys, receive the passphrase or `K_unlock`, or act as a
  Person/chain-authority ledger. Clients MUST verify catalog signature/revision/ref/digest/AAD
  before use.
- No removed Host-migration grant, ClaimUpgrade, expected-new-Host or old backup envelope path is
  accepted as a fallback. Old source collections remain readable with their old keys and are not
  retroactively revoked.
- Failed issuance/finalization MUST NOT return a receipt or success; a finalizer failure or
  forbidden mutation compensates a new anchor. The issuer ledger owns persistence/replay of the
  exact receipt.

## 12. Conformance checklist

- [ ] PCS is the sole current-Host/authority source; stale/wrong/forked PCS and old Host
      credentials fail closed.
- [ ] RecoveryTransition increments epoch, binds the exact previous state digest, has R0/H1/R1
      signatures and yields an attested receipt with matching previous/current state.
- [ ] Recovery reissues bind A1/R1/transition digest and use current anchored policy gates; no
      removed grant/reason/migration fields are used.
- [ ] Backup catalog uses `aimail.person-backup.catalog`, required distinct authorities,
      `catalog_salt`, no KDF parameters, pinned authorities, owner initial signature, monotonic
      revisions, previous-digest linkage and rollback rejection.
- [ ] Identity/private objects use the current unversioned profiles and domains; identity snapshots
      and private blocks are independent AEAD objects with catalog cross-binding and digest/size
      checks.
- [ ] K_unlock-derived collection material requires canonical nickname, passphrase, K_unlock and
      catalog salt; fixed KDF costs; no passphrase-only/K-only entry point; seed/passphrase
      zeroization.
- [ ] All reads/lists are authenticated by the read-access authority; writes require current-Host
      verification and owner/recovery authority; anonymous reads and old-format fallback are
      rejected.
- [ ] V2 issuance uses Fresh/Renewal only, an active policy and the fixed nine-field receipt;
      Ordinary remains pre-v2-only; recovery reissues use the anchored PCS-receipt paths and
      issuer-local policy gates.
- [ ] Old Host anchors are revoked according to Provider/Service recovery policy; source
      collections remain archived and are not mutated by the new generation.
