# DidSdk Identity Backup and Host Migration Contract

**English** · [简体中文](DidSdk-Identity-Backup-Host-Migration-Contract.zh-CN.md)

`did-sdk` 0.8.0 · Normative · 2026-12-30 · **Current design**

> Status. This is the current consolidated design. `did-sdk` provides the Person Backup Collection
> core, migration grants and profile evaluators, and the unified issuance v2 dispatcher, signing
> and audit receipts. The independent Person Backup Service, issuer HTTP endpoints,
> MigrationWorklist execution and App UI remain outside did-sdk. All backup data uses the single
> current K_unlock-derived Person Backup Collection format.

This contract is authoritative for Person backup, Host migration and unified issuance v2. Where
it conflicts with the [DidSdk Interface Contract](DidSdk-Interface-Contract.md) on those
subjects, this contract prevails.

## 1. Normative language and scope

**MUST**, **MUST NOT**, **SHOULD** and **MAY** have their RFC 2119 meanings.

Scope:

- Person Backup Collection: authenticated catalog, per-Host versioned identity snapshots,
  date-and-sequence private data blocks, independent object retrieval, the K_unlock-derived
  collection key schedule, recovery QR and read-access authority;
- migration of one stable `person_id` between Hosts for the old-Host-online and old-Host-lost
  paths, with a new HostKey/HostID and a new Person authority key;
- reissue of still-valid old-Host credentials and their anchors through unified issuance v2,
  including policy, shared validation, anchor mode, receipts and audit observability;
- the boundary of the independently operated Person Backup Service;
- post-migration recovery-authority rotation and creation of a fresh backup collection under the
  new Person authority, rotated recovery authority, fresh `K_unlock` and fresh catalog salt; the
  passphrase may be reused only after passing the current new-Profile policy.

Non-goals:

- no client-rebind; the old HostKey/HostID MUST NOT become the new Host's current identity;
- no global Person ledger, Person data registry or chain-owner global issuance-policy registry;
- no change to Provider, Service or Gateway trust policies outside their own versioned policies;
- this revision does not define object retirement/tombstone APIs or service retention policy;
- ordinary mail/document sync is outside this contract; the App owns the contents of private
  blocks.

## 2. Terms and credential model

- **Person** is an immutable `person_id`; it does not change across Hosts. A Host migration
  creates a new Person authority key while preserving `person_id`.
- **Old Host / New Host**: each HostID is the Ed25519 `did:key` of that Host's one fixed
  HostKey and HostSeed. The new Host MUST generate its own HostSeed, HostKey, HostID and new
  Person authority key. The old HostSeed/HostKey MUST NOT be installed as the new current Host.
- **Migration snapshot**: an identity snapshot opened through `backup_v2` as an isolated
  `IdentitySnapshotPayload`. It is used only for confirmation, signatures and recovery; it MUST
  NOT be used as the current HostRuntime or as a new-Host credential.
- **Migration session**: one lifecycle identified by `migration_id`.
- **Issuer**: the Provider, Service or Gateway/address authority that signs a VC. chain-owner
  governs anchors; it is not a VC issuer. Each issuer owns its in-process versioned issuance
  policies.
- **Person recovery authority** (`recovery_authority`): an independent Ed25519 did:key generated
  for recovery/migration. It MUST be backup-able, and its seed is protected by the recovery
  collection's encrypted identity snapshot under the K_unlock-derived key schedule. Its public key
  is bound through the optional
  `credentialSubject.recovery_authority` claim in a Provider-issued PersonIdentityCredential. It
  may sign `PersonHostMigrationGrant` and collection-authority operations, never ordinary Person
  operations. A lost-old-Host migration accepts it only through the Provider's versioned recovery
  policy; the new Host's credential carries it or rotates it by policy.
- **Credential taxonomy**: `CredentialKind` has exactly `Anchor` and `Vc`. A VC is W3C
  (`W3cVc`) or non-W3C/native (`ProviderVc`). HostExecutionProof, HostRef, anchor ids and VC
  hashes are references/evidence, not credentials.
- **Backup Collection (`backup_set_id`)**: one Person backup set shared by all its Host identity
  snapshots and private data blocks. It has one canonical nickname/passphrase/`K_unlock`/
  `catalog_salt` key schedule, one read-only access authority and one owner/recovery authority
  pair.
- **Backup Catalog**: the authenticated, append-only index of the collection's identity snapshots
  and private data blocks. Its profile is `aimail.person-backup.catalog`.
- **Identity Snapshot**: an independently encrypted object for exactly one
  `(host_id, identity_version)`. It contains the complete did-sdk store snapshot for that Host.
- **Private Data Block**: an independently encrypted object for exactly one `(date, sequence)`
  in the collection's private-data namespace.
- **K_unlock**: the 32-byte CSPRNG collection secret. The handle, access authority and root key
  require canonical nickname, passphrase, `K_unlock` and catalog salt together.
- **Recovery QR**: the single encrypted recovery format defined by `did_sdk::recovery_factor`. It
  carries the Person ID hint, `K_unlock`, recovery key id and generation, and requires the
  passphrase to open.
- **Owner authority**: the collection owner Ed25519 did:key pinned at collection creation,
  normally the Person authority. It is not automatically replaced when a Host migration changes
  the Person authority.
- **Collection read-access authority**: the Ed25519 did:key of the access seed from the current
  collection key schedule, used only for authenticated reads/lists.

## 3. Invariants

1. One Person has at most one valid Host at a time. All old-Host PersonIdentityCredential
   anchors MUST be revoked before (or atomically with) issuing the new Host credential.
   Host-independent anchors preserved by profile policy (for example the EmailBinding anchor
   referenced by EmailBindingVC) are not old-Host credential anchors and are not revoked merely
   because the Host changed.
2. The new Host MUST have a new HostKey, HostID, HostIdentityAnchor and new Person authority key.
   Old HostSeed/HostKey MUST NOT be imported as the current Host.
3. Old Host credentials, bindings and anchors are history only after reissue; they MUST NOT pass
   as current new-Host credentials. A preserved host-independent anchor keeps only its
   host-independent role.
4. Migration MUST be authorized by the old Person authority, the old HostKey where required, or
   a Provider-attested `recovery_authority`. Knowing `person_id` is never sufficient.
5. Evidence used for reissue MUST be active, unrevoked, unexpired and tied to the old Host at
   migration time.
6. Migration MUST NOT extend lifetime: the new validity MUST NOT exceed the old remaining
   validity or the issuer's applicable policy cap.
7. Migration MUST be idempotent, one-time and auditable: one `migration_id` maps to one target
   new Host and cannot be replayed to another target or another predecessor.
8. Backup objects are immutable; accepted catalog revisions are append-only and linked by
   `previous_catalog_digest`; catalog rollback and object substitution MUST fail.
9. Identity migration MUST require only one selected identity snapshot. Private blocks MUST NOT
   be required to establish the new Host identity; they may be downloaded later, selectively or
   in whole.
10. Every unified-v2 issuance/reissue MUST be authorized by an active registered versioned
    policy and MUST produce the policy-bound receipt defined in §9. A policy-required path with a
    missing, unknown or denied policy fails closed.
11. Collection handle, access authority and root key MUST be derived only through the current
    fixed schedule from canonical nickname, passphrase, `K_unlock` and catalog salt. No
    passphrase-only or `K_unlock`-only entry point and no catalog/request-supplied KDF parameters
    are permitted.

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
as sensitive metadata, not as secret. Object payloads are encrypted; only the required
object-envelope binding fields and catalog metadata are visible.

`owner_authority`, `recovery_authority` and `backup_access_authority` MUST be distinct Ed25519
did:keys. The catalog stores the `backup_set_id` and access authority derived by the collection
key material unchanged; `recovery_authority` is mandatory. Collection authorities,
`backup_set_id`, `person_id` and `catalog_salt` are pinned for the collection's lifetime; a later
revision MUST NOT change them. Changing an authority or creating a collection with a different
authority requires a new collection. The catalog carries no KDF algorithm or cost parameters:
Argon2id costs are fixed in code and MUST NOT be supplied by a catalog, request or QR.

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
collection's registered `recovery_authority`; a recovery-signed revision does not replace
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
- A snapshot is the complete did-sdk store state for that Host plus the Person root/authority and
  recovery material needed for recovery. It includes exportable KeyVault material, credential
  store entries, DID/document records, anchor evidence and Host/Person/Address records. For
  non-exportable hardware keys only metadata is present; private keys MUST NOT be fabricated.
- The snapshot plaintext payload contains `backup_set_id`, `person_id`, `host_id`,
  `identity_version`, `parent_version`, `created_at` and the complete store snapshot. Its object
  is one atomic AEAD ciphertext; this revision does not define inner snapshot chunks.
- A snapshot is independent: opening it requires only the signed catalog and the collection
  key material derived from canonical nickname, passphrase, `K_unlock` and the catalog's
  `catalog_salt`, never any private data block. The material's backup-set id and access authority
  MUST equal the catalog's. A missing/truncated snapshot fails AEAD/digest verification and MUST
  NOT be replaced by another version without failing catalog checks.
- Old Host snapshots remain history and are retained after migration. A new Host starts its own
  chain at `(new_host_id, identity_version=1, parent_version=None)`.
- Other private data is never part of an identity snapshot.

### 4.4 Private Data Blocks

The canonical reference is `private/{backup_set_id}/{date}/{sequence}` and
`block_id = "private:{date}:{sequence}"`. Block profile:
`aimail.person-backup.object` (envelope) and
`aimail.person-backup.private-block` (plaintext payload).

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
  absence of one block is not an identity-migration failure.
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

## 6. Person Backup Service (independent service)

The Person Backup Service is an independently deployed ciphertext/objects store. It is not part of
chain-owner, chain state, anchor governance or anchor audit, and does not read anchor records. It
stores signed catalogs and encrypted objects and MUST NOT decrypt, log secrets or infer VC
content. Its API is addressed by `backup_set_id`:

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
- **Objects:** PUT requires owner/recovery authority authentication and creates immutable object
  bytes at the canonical ref. Reusing a ref with different bytes MUST be rejected. An object is
  active only after its catalog revision is accepted; the publish step MUST be atomic with making
  that revision the collection head. Clients MUST recheck object/catalog consistency after
  download.
- **Reads/lists:** GET/list requires authentication by the pinned read-access authority (owner or
  recovery authority may also authenticate reads if the service supports it). Anonymous reads are
  forbidden. Read access MUST NOT authorize PUT/publish. The service MUST verify catalog
  signatures and the object-envelope fields it can see; it cannot verify plaintext content and
  MUST NOT treat a valid access signature as proof of object plaintext.
- The service sees catalog metadata (Host IDs, dates, sizes, digests) and ciphertext. It MUST NOT
  log keys, attempt decryption, require the passphrase or `K_unlock`, or request a derived key. It
  MUST reject unknown catalog/object profiles and versions.
- Operational limits (for example maximum catalog/object sizes, revision retention and rate
  limits) are configurable and are not trust roots; exceeding them fails the request.
- This revision defines no object retirement/tombstone semantics. A missing catalog ref is not
  authorization to delete or replace an old revision/object.

## 7. Migration authorization

After the new Host has initialized its new HostSeed/HostKey/HostID, HostIdentityAnchor and new
Person authority public key, it creates an offer. When the old Host is online, the old Person
authority signs the one-time grant. When the old Host is lost, a recovery authority whose public
key is bound by the Provider in a current PersonIdentityCredential claim signs it; a
non-exportable hardware Person authority cannot be used for that path.

```text
profile = "did-ddk.person-host-migration-grant/v1"
migration_id
person_id
old_host = { host_id, host_key_binding_hash, person_authority, credential_anchor_refs[] }
new_host = { host_id, host_key_binding_hash, person_authority, host_identity_anchor_id }
challenge
issued_at, expires_at
scope = allowed migration actions
signatures = (old_person_authority | recovery_authority), optional old_host_key, new_host_key
```

Signatures MUST cover all fields under the grant's dedicated signature domain. The grant MUST be
signed by the old Person authority or Provider-attested recovery authority; the new HostKey MUST
sign acceptance; old HostKey retirement confirmation is optional per Provider policy. Each
issuer MUST still verify its own anchor records, currentness and versioned issuance policy. A
`migration_id` maps to one new Host and MUST be single-use/replay-protected by the issuer's
ledger. Grants expire and concurrent migrations MUST be mutually exclusive. The grant MUST NOT
contain the recovery passphrase.

## 8. Backup recovery and migration order

The following order is mandatory when migration uses a Person Backup Collection:

1. The new Host is initialized with new HostSeed/HostKey/HostID, new Person authority and its own
   HostIdentityAnchor. The user scans or provides the recovery QR and enters the canonical
   nickname and passphrase. The client decrypts the QR to obtain the `person_id` hint, `K_unlock`
   and generation, derives `backup_set_id` and the read-access authority with the current key
   schedule, and uses authenticated reads to fetch the signed catalog. The catalog's
   `catalog_salt` is required to derive the collection root key.
2. Fetch and verify the signed catalog, enforce the rollback guard, and select the old Host's
   latest published identity version (or an explicitly selected valid identity version). Verify
   that the corresponding catalog entry is immutable and correctly referenced.
3. Download **only that identity snapshot** and verify catalog ref, digest/size, object AAD and
   plaintext integrity. Open it only through `backup_v2` with matching `CollectionKeyMaterial`
   into an isolated `IdentitySnapshotPayload`, never into the active new Host store/runtime. This
   snapshot supplies the old Person/Host credentials, anchors and recovery material needed for
   the grant.
4. Construct and validate the grant, run unified issuance v2 for the required Provider, Service
   and Gateway profiles, and establish the new Host's PersonIdentityCredential, PersonHostBinding,
   HostIdentityAnchor and other required new credentials. Old Host credential anchors MUST be
   revoked before or atomically with the new issuance; preserved host-independent anchors follow
   the profile rules in §9.4 and §10.
5. **Only after identity migration succeeds**, download any required private data blocks by date
   and sequence, selectively or in whole. Private blocks MUST NOT be a prerequisite for identity
   migration, new Host activation or recovery-authority grant validation.
6. The new Host MUST NOT append its own identity snapshot, or any catalog revision, to the
   source collection. The source collection's owner/recovery authorities remain bound to the old
   Host, so continuing to use that collection cannot isolate the migrated Host. After identity
   migration the new Host MUST establish the new generation's owner/recovery authorities and
   complete all required Provider/Service credential reissues before a backup is declared
   recovery-ready. Every recovery-capable current-generation active Provider credential MUST
   attest the same current recovery authority; incomplete coverage MUST remain pending/degraded
   and MUST NOT fall back to an old recovery key.
7. The new Host MUST create a fresh collection with a fresh CSPRNG `K_unlock` and fresh
   `catalog_salt`. Its owner MUST be the new Person authority, its recovery authority MUST be the
   current recovery authority, and its first identity snapshot MUST be
   `(new_host_id, identity_version=1, parent_version=None)` in the new collection. The passphrase
   MAY be reused only if it passes the current new-Profile policy; `K_unlock` and `catalog_salt`
   MUST NOT be reused. It MUST NOT copy old encrypted objects, private blocks or obsolete
   recovery seeds. The new snapshot MUST contain the current Host identity and current recovery
   seed/evidence; old catalog states and obsolete migration evidence SHOULD be excluded. Creating
   this snapshot MUST NOT wait for private data blocks. A new recovery QR MUST be generated only
   after the new collection/head is established, and an old QR MUST NOT open the new collection.
8. The source collection is abandoned and MAY be retained as an archive, but it is NOT
   retroactively revoked, deleted or made read-only for the old Host: the old Host retains its
   old collection owner/recovery keys, and its old passphrase and old `K_unlock` continue to
   decrypt old data. The fresh collection isolates future backups; it does not revoke old-Host
   access to the old collection, old ciphertext or old private data blocks.

The old-Host-online path MAY obtain the complete old identity state from the authenticated old
Host instead of the Backup Service, but it MUST use an equivalent isolated snapshot and MUST
preserve the same identity-first/private-later boundary. Without an identity snapshot (or an
authenticated online old-Host equivalent) and without a valid grant/recovery proof, migration
MUST NOT rely on `person_id` alone; only an explicit Provider recovery policy applies.


### 8.1 ClaimUpgrade and recovery-authority rotation

`ClaimUpgrade` is a standard Reissue origin (`IssuanceReason::ClaimUpgrade`), distinct from
`HostMigrationReissue`. It changes only the `recovery_authority` claim of the current
`PersonIdentityCredential`; it MUST NOT change `person_id`, `person_authority`, `host_id`,
assurance, display name, profile or other Provider-defined claims, and it MUST NOT extend
credential expiry. The Provider MUST verify the current Host's HIA currentness, the old
credential/anchor and PersonHostBinding chain, a current Person-authority authorization and
proof of possession of the new recovery key; it MUST revoke the predecessor credential anchor and
issue the replacement through unified issuance v2 with a `ClaimUpgrade` receipt containing the
predecessor evidence and no Host-migration fields. A predecessor anchor MUST have at most one
successor across ClaimUpgrade and HostMigration: a durable Provider ledger MUST reject a second,
different operation for the same predecessor. Completed replay returns the stored receipt;
resuming an owned pending row MUST NOT reuse a now-revoked anchor as fresh evidence. Legacy
credentials without a recovery claim remain unrecoverable if the old Host is already lost; they
MAY be upgraded only while an authorized current Host/Person authority is available.

## 9. Unified issuance v2 and observability

### 9.1 One issuance model for Fresh and Reissue

All new issuance and every Host-migration reissue under this contract MUST use unified issuance
v2. Fresh and Reissue are origin values of the same operation; there MUST NOT be a separate
recovery path/endpoint that bypasses versioned policy, shared validation, signing or the receipt.

- `IssuanceOrigin::Fresh`: no predecessor.
- `IssuanceOrigin::Reissue { authorization: ReissueAuthorization }`:
  - `reason`: `HostMigrationReissue`, `ClaimUpgrade` or `Renewal`;
  - `predecessor`: `{ vc_hash, anchor_id, issuer }` with the full 64-character lowercase
    `vc_hash`, top-level predecessor anchor id and predecessor issuer DID;
  - `authorization_digest`: `blake2b:` plus 64 lowercase hex of the complete grant/evidence;
  - `migration_id` and `expected_new_host`: required for `HostMigrationReissue` and forbidden
    for ClaimUpgrade/Renewal, where a separate evidence digest is used.
- The v2 reasons are `Fresh`, `HostMigrationReissue`, `ClaimUpgrade` and `Renewal`. The pre-v2
  `Ordinary` reason and optional-policy issuance helpers are not a compatibility path for
  migration reissue or new unified-v2 issuance.
- `IssuanceRequest` carries issuer, policy profile, credential type, claims, requested expiry,
  origin, optional selective-disclosure/credentialStatus data and an explicit anchor mode. For
  Reissue, claims are produced/validated by the profile validator; the resulting request is the
  exact object policy-evaluated and signed.

For `HostMigrationReissue`, `authorization_digest` MUST be the digest of the complete signed grant
(including signatures):

```text
domain = "aimail.issuance-v2.host-migration-grant-digest/v1"
input  = domain || "\n" || canonical_json(complete_signed_grant_json) || "\n"
digest = "blake2b:" || lowercase_hex(BLAKE2b-256(input))
```

`migration_id` and `expected_new_host` MUST be copied from or checked against that grant. The
issuer, profile, credential type and stable Person/Service/relationship scope proof MUST remain
unchanged for the same predecessor; the predecessor must be current and active at validation
time and revoked as part of migration.

### 9.2 Shared validation and profile validators

The shared issuance-v2 dispatcher/validator surface MUST perform the common checks:

- required active, registered versioned issuer policy for the exact profile, for both Fresh and
  Reissue (v2 has no no-policy allow);
- origin/authorization structure and predecessor/issuer/profile consistency;
- grant/evidence signature, time bounds, scope and `migration_id`/new-Host target;
- predecessor VC proof, anchor evidence, old-anchor currentness and anchor↔VC binding;
- old/new Host, Person, HostKeyBinding and HostIdentityAnchor/currentness consistency;
- stable-field preservation and host-bound-field switching;
- `valid_until` non-extension and the issuer policy cap;
- replay/idempotency checks against the issuer's ledger.

Profile validators MAY add only profile-specific checks and MUST return the complete successor
claims. They MUST NOT skip the common checks or the policy gate. The PersonIdentityCredential and
PersonServiceRelationshipVC evaluators
(`evaluate_person_identity_reissue`, `evaluate_person_service_relationship_reissue`) are
profile-validation layers under this dispatcher, not independent signing/revocation/issuance
paths. Gateway supplies the EmailBinding/address profile validator. Profile validators are async
where evidence verification requires it, and are invoked under the same dispatcher as Fresh
issuance.

The dispatcher MUST evaluate the required policy once and return an opaque policy-authorized
token carrying the normalized request, evaluated context, policy reference and validity cap.
Signing MUST use that token; it MUST NOT reinterpret an unauthorized request as Fresh or replace
claims/cap. The installed active policy MUST still match the token before signing. A replay of an
already issued predecessor/migration MUST return the issuer's stored result/receipt or conflict;
it MUST NOT issue a second successor.

### 9.3 Policy and receipt observability

Each issuer installs its own immutable, versioned policies. Policy evaluation MUST see the v2
context with issuer, profile, claims, requested validity, issuance origin/reason, predecessor,
migration id, authorization digest and expected new Host. Unknown/missing/denied policy, an
unknown policy version, or a policy required but not active MUST fail closed before confirmation,
anchor creation or signing. No chain-owner global issuance-policy registry exists.

Every successful v2 issuance MUST return and allow persistence of an `IssuanceReceipt` containing:

```text
profile, policy_id, policy_version,
issuance_reason (Fresh or the exact reissue reason),
predecessor (Reissue; vc_hash, anchor_id, issuer),
migration_id, authorization_digest, expected_new_host (when applicable),
new_credential { vc_hash, issuer, credential_type },
new_anchor { anchor_id, payload_hash } (only when a new anchor was created),
effective_valid_until
```

`new_credential.vc_hash` is the final full VC hash after issuer proof, anchor id and optional
post-sign finalizer. The receipt is audit output, not a VC. Successful Provider/Service/Gateway
issuance and every successful migration worklist item MUST persist the receipt with its ledger
record; the worklist entry MUST record `policy_id`, `policy_version`, reason, predecessor,
old/new references and result. Completed migration replay MUST return the stored receipt, not
recompute or reissue it. A successful migration/reissue without its receipt is incomplete.

### 9.4 Anchor mode, preserved anchors and post-sign finalizer

The request's explicit anchor mode controls top-level anchoring:

- **NewAnchor (default):** both Fresh and Reissue require a credential-anchor provider. The new
  credential has a top-level `anchor_id` and the receipt has `new_anchor`. Missing provider fails
  closed; this applies even for Fresh issuance.
- **PreservedExisting:** no new top-level anchor may be created and the provider MUST be absent.
  It is accepted only for the explicit allowlist currently containing exactly
  `credential.email-binding-vc/v1` with credential type `EmailBindingVC`. The credential MUST
  carry exactly one `credentialStatus.anchorId`; on Reissue it MUST equal the predecessor anchor
  id. The credential keeps its host-independent EmailBinding anchor reference, has no top-level
  `anchor_id`, and its receipt has `new_anchor: None`. No other profile is silently exempt.
- For EmailBindingVC, the Host-independent EmailBinding anchor stays across migration. Only the
  host-bound EmailBindingVC is reissued with the new `subject_host`; no new top-level anchor is
  created and the Host proof is attached through the finalizer.
- A profile post-sign finalizer runs after issuer proof and anchor creation but before the
  receipt is built. It MAY attach/replace only the separate top-level `host_proof`. It MUST NOT
  change issuer-signed or anchor-covered fields. Receipt hashing MUST use the finalized VC, so
  `new_credential.vc_hash` covers the Host proof. A finalizer error or forbidden mutation MUST
  fail and MUST compensate any newly created anchor. `host_proof` is excluded from the issuer
  signing input and anchor payload hash, so attaching it after anchor creation does not invalidate
  that anchor.

## 10. MigrationWorklist and reissue classes

The App/issuer side enumerates active objects in the old identity snapshot and checks current
anchor state. Each worklist entry records `object_ref`, issuer, state
(`auto`/`needs_user`/`expired`/`unavailable`/`not_migratable`), `policy_id`, `policy_version`,
`old_ref`, `new_ref`, receipt reference and result. Dependency order is new-Host
HostIdentityAnchor → Provider PersonIdentityCredential → new PersonHostBinding → Address
re-binding / Service relationship reissue. Private data is not a dependency.

### 10.1 Locally derived (automatic)

- **HostIdentityAnchor**: the new Host creates its own HIA using its new HostKey; it never
  reuses the old HIA.
- **PersonHostBinding**: after the new PersonIdentityCredential arrives, the new HostKey and new
  Person authority create and accept it automatically.

### 10.2 Provider PersonIdentityCredential

Submit the signed grant, old credential/anchor, old/new Host and authority and new Host proof to
the old credential's Provider. It MUST validate the old IssuedVc anchor/old PersonHostBinding and
Provider evidence through `PersonIdentityReissueValidator` and unified issuance v2, and MUST
revoke all old-Host PersonIdentityCredential anchors issued by that Provider before or atomically
with issuing the new credential/anchor. The new credential preserves `person_id`, assurance,
display name and the recovery claim (or rotates it by versioned policy), uses the new Host and
new Person authority, has a new anchor, and cannot extend validity.

Multiple Providers each revoke their own old credentials; the new Host needs at least one new
credential accepted by a Service. Idempotency is per `migration_id` and predecessor; it MUST NOT
be issued to another new Host. The result receipt records the policy id/version, reason,
predecessor and new credential/anchor.

### 10.3 Gateway / address authority

- The host-independent **EmailBinding anchor** stays if active and allowed by policy. The
  host-bound **EmailBindingVC** is reissued with `subject_host = new_host_id` through unified
  issuance v2 in preserved-anchor mode, with its Host proof attached by the post-sign finalizer.
  It keeps the same EmailBinding anchor via credentialStatus, creates no new top-level anchor and
  does not require a new mailbox challenge when policy permits. The new receipt has
  `new_anchor: None` and the final host-proof-inclusive VC hash.
- The address authority revokes the old active **AddressHostBinding** and signs a new one for
  the new HostID. Address identity reuse (email, mail-signing DID, key agreement) is governed by
  `address-migration-policy@vN`. If the old binding is invalid/expired/insufficient or policy
  says `needs_user`, only that item falls back to the normal external binding flow.
- The App MUST NOT self-sign these items; Gateway/address authority must perform the reissue.

### 10.4 Service relationship

Service validates the old relationship VC/anchor currentness, old PersonHostBinding/grant and new
Host PersonIdentityCredential/PHB through
`PersonServiceRelationshipReissueValidator` and unified issuance v2. If its policy allows, it
reissues the new-Host PersonServiceRelationshipVC with a new IssuedVc anchor without another
Service QR confirmation. If policy marks the item `needs_user`, only that item falls back to
manual confirmation. Lifetime MUST NOT be extended. The receipt and old relationship are kept as
history.

### 10.5 No reissue / non-migratable

Host-independent facts (for example an active EmailBinding anchor or DomainControl anchor) need no
reissue and remain usable only within their profile's host-independent semantics. Old
HostIdentityAnchor, PersonHostBinding, AddressHostBinding, EmailBindingVC, PersonServiceRelationshipVC and
old IssuedVc anchors are history only after successful reissue and MUST NOT pass new-Host current
validation. Items that cannot be reissued are recorded as `not_migratable` or `unavailable`; they
MUST NOT be reported as success.

### 10.6 User participation

The user confirms once at the start of migration and provides the recovery QR and passphrase
needed to obtain `K_unlock`. After that, automatic worklist items run through unified v2 with no
per-item recovery endpoint. Only policies explicitly marked `needs_user` prompt per item. Failures
do not block unrelated successful items but MUST be recorded truthfully and MUST NOT be reported
as success.

## 11. Security, failure and lifecycle

Threats include object/ciphertext theft, offline passphrase or `K_unlock` guessing, catalog/object
substitution, catalog revision rollback, metadata inference (Host IDs, dates, sizes and digests),
grant replay, old-Host reactivation, duplicate issuance and backup-service compromise.

Requirements:

- AEAD integrity, per-object key derivation, catalog signatures, object/catalog cross-binding,
  rollback guards, one-time challenges, grant expiry, idempotent `migration_id` and predecessor
  replay protection, new-Host proofs, isolated recovery snapshots, rate/size limits, and
  revoke-before-or-atomically-with-issue;
- no anonymous backup read/list; every read/list authenticated; access authority read-only;
  owner/recovery authority required for writes and catalog publication;
- catalog metadata is sensitive (not secret) and visible to the service; the service MUST NOT
  decrypt, log keys, request the passphrase or `K_unlock`, or act as a global Person/anchor
  ledger;
- every object referenced by a published catalog is immutable and bound to its signed catalog
  revision; an authenticated owner/recovery write MAY replace an unreferenced orphan object at
  the same path only while no published catalog references it, atomically with catalog
  validation. Clients MUST verify catalog signature/revision/ref/digest/AAD before use;
- failed issuance/finalization MUST NOT return a receipt or success; a finalizer failure or
  forbidden mutation MUST compensate any new anchor; failures are retried with the same
  migration/predecessor idempotency while preserving truthful partial state;
- after success, old Provider credentials are revoked, the new Host has its new HIA/PHB and active
  credentials, the source collection is an abandoned archive and future backups use a fresh
  collection with a fresh `K_unlock` and `catalog_salt` under the new Person authority and the
  rotated recovery authority. Old snapshots remain retained in the source collection. A migration
  MUST NOT be reported complete while any enumerated old-Host PersonIdentityCredential anchor
  remains active; the one-current-Host invariant is conditional on complete Provider enumeration
  and verifier policy, not on a global Person ledger;
- the source collection's owner/recovery keys are not revoked by migration. Isolation relies on
  the fresh collection, a fresh `K_unlock`/`catalog_salt`, and a rotated recovery authority; old
  collection data remains readable to holders of its old keys, passphrase or `K_unlock`;
- no server-side decryption backdoor and no fallback to `person_id` alone for migration.

## 12. Conformance checklist

- [ ] Collection catalog has profile `aimail.person-backup.catalog`, required owner/recovery/access
      authorities, `catalog_salt`, no KDF parameters, signed canonical bytes, an owner signature
      on the initial revision, monotonic `catalog_revision`, `previous_catalog_digest`, and
      rollback rejection.
- [ ] Identity snapshots are per `(host_id, identity_version)` with unbroken parent chains;
      private blocks are per `(date, sequence)` with one timezone per date and independent AEAD.
- [ ] The fixed collection key schedule uses canonical nickname, passphrase, `K_unlock` and
      `catalog_salt`; KDF costs are fixed in code; no passphrase-only or `K_unlock`-only entry
      point exists. Per-object key/AAD/digest rules, passphrase and seed zeroization, and
      distinct collection authorities hold; every read/list is authenticated and anonymous
      access is forbidden.
- [ ] Catalog signature and rollback guard are verified by clients; service rejects stale,
      conflicting or non-chained catalogs and overwritten referenced object refs; only an
      unreferenced orphan may be replaced by an authenticated owner/recovery PUT before a catalog
      references it.
- [ ] Migration downloads one selected identity snapshot first and only later private blocks;
      missing private blocks never block identity migration or Host activation.
- [ ] New Host has new HostSeed/HostKey/HostID, new Person authority and new HIA; old HostKey is
      never imported as current; old snapshots remain in the source archive.
- [ ] After migration the new Host establishes the current-generation recovery authority and
      creates a fresh collection (fresh `K_unlock`, fresh `catalog_salt`, new Person authority as
      owner, current recovery authority); the passphrase may be reused only after the current
      new-Profile policy. A new recovery QR is generated only for the new collection. It never
      appends to the source collection; the source collection is recorded as abandoned, not
      revoked.
- [ ] ClaimUpgrade uses unified issuance v2, changes only `recovery_authority`, does not extend
      expiry, revokes its predecessor anchor, returns a ClaimUpgrade receipt with no migration
      fields, and is predecessor-atomic with HostMigration.
- [ ] Migration grant signatures/expiry/challenge/action scope and one-target replay rules hold;
      recovery path uses the Provider-attested recovery authority.
- [ ] All new issuance and migration reissues use v2 Fresh/Reissue origin and exact reasons;
      shared dispatcher/common checks and profile validators are used; pre-v2 Ordinary/optional
      policy is not a migration bypass.
- [ ] Active registered policy is required and fail-closed; policy context carries reason,
      predecessor, migration/digest and new Host; receipt records policy id/version, reason,
      predecessor, final VC hash and new anchor; replay returns the stored receipt.
- [ ] Preserved-anchor mode is EmailBindingVC-only with credentialStatus evidence and
      `new_anchor: None`; finalizer runs before receipt, only attaches `host_proof`, and
      compensates a new anchor on failure/mutation.
- [ ] Provider/Gateway/Service reissue classes preserve stable/host-bound field rules, old-anchor
      revocation or preservation boundaries, validity caps, and truthful worklist states.
