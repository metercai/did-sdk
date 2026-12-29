# DidSdk Identity Backup and Host Migration Contract

**English** · [简体中文](DidSdk-Identity-Backup-Host-Migration-Contract.zh-CN.md)

`did-sdk` 0.8.0 · Normative draft · 2026-12-29 · **did-sdk P1/P2 core implemented; App/service flows pending**

This contract specifies Person-level encrypted backup, migration of a `person_id` to a
new Host, and automatic reissuance of still-valid old-Host VCs and anchors. It is
self-contained; where it conflicts with [DidSdk Interface Contract](DidSdk-Interface-Contract.md)
on backup or migration, this contract prevails. The fields and operations named here
are normative targets. The did-sdk P1/P2 core (backup envelope/crypto, store snapshot and
recovery context, the `recovery_authority` claim, `PersonHostMigrationGrant` and the issuance
reason) is implemented in `src/backup` and `src/migration`; the independent Person Backup
Service, Provider/Gateway/Service migration endpoints, MigrationWorklist execution and App
orchestration remain outside this crate.

## 1. Normative language and scope

**MUST**, **MUST NOT** and **SHOULD** have their usual RFC 2119 meanings.

Scope: migration of one `person_id` from an old Host to a new Host (new HostKey/HostID
and new Person authority key); old Host online and old Host lost cases; encrypted Person
backup with two scopes; reissue/re-binding of old-Host VCs and anchors; the independent
Person backup service boundary.

Non-goals: no client-rebind; never install the old HostKey as the new current Host; no
global Person ledger; no change to Provider/Service/Gateway trust policies. Ordinary
mail/document sync is outside this contract; `full` only defines the data set that an
encrypted backup includes.

## 2. Terms and credential model

- **Person** is an immutable `person_id`; it does not change across Hosts.
- **Old Host / New Host**: each HostID is the Ed25519 `did:key` of that Host's single
  fixed HostKey. A new Host MUST generate its own HostSeed, HostKey, HostID and a new
  **Person authority key**; the old HostSeed/HostKey MUST NOT become the new current
  Host key.
- **Migration snapshot**: old did-sdk store data decrypted from a backup. It MUST stay
  in an isolated recovery context, used only for confirmation/signatures, never as the
  current HostRuntime or as a new-Host credential.
- **Migration session**: one lifecycle identified by `migration_id`.
- **Issuer**: the Provider, Service or Gateway/address authority that signs a VC.
  chain-owner governs anchor issuance; it is not a VC issuer.
- **Person recovery authority**: an independent Ed25519 did:key generated at Person
  initialization for recovery/migration only, called `recovery_authority`. It MUST be
  backup-able (not a non-exportable Android Keystore/StrongBox key) and its private seed
  is protected only by the recovery passphrase. Its public key is bound to the Person via
  the optional `credentialSubject.recovery_authority` claim in a Provider-issued
  PersonIdentityCredential. It may sign only `PersonHostMigrationGrant` and backup-service
  authorization, never ordinary Person operations. For a lost old Host, the Provider
  verifies this claim under its versioned recovery policy and accepts the grant it signs;
  the new Host's credential MUST carry this claim too (or rotate it by policy).
- **Credential taxonomy**: `CredentialKind` has exactly two values, `Anchor` and `Vc`.
  A VC is either W3C VC (`W3cVc`) or non-W3C/native VC (`ProviderVc`). Proofs and
  references (HostExecutionProof, HostRef, anchor IDs, VC hashes) are not credentials
  and are not a third CredentialKind.

## 3. Invariants

1. One Person has at most one valid Host at a time. All old-Host
   PersonIdentityCredential anchors MUST be revoked before (or atomically with) issuing
   the new Host credential.
2. The new Host MUST have a new HostKey, HostID and HostIdentityAnchor, plus a new
   Person authority key. Old HostSeed/HostKey MUST NOT be imported as the current Host.
3. Old PersonHostBinding, AddressHostBinding, EmailBindingVC, PersonServiceRelationshipVC
   and their anchors are history only; they MUST NOT pass as current new-Host credentials.
4. Migration MUST be authorized by the old Person authority, old HostKey (where the
   scenario requires it), or a `recovery_authority` that is bound by a Provider-issued
   credential claim. Knowing `person_id` alone is never enough.
5. A credential/anchor used as reissue evidence MUST be active, unrevoked, unexpired
   and tied to the old Host at migration time.
6. Migration MUST NOT extend lifetime: new `valid_until` <= old remaining validity and
   the issuer's migration policy cap.
7. Migration MUST be idempotent, one-time and auditable: one `migration_id` maps to one
   target new Host; it cannot be replayed.

## 4. Backup scopes: two levels and one switch

`identity` is one whole single-AEAD ciphertext, never chunked. `full` uses chunked AEAD
inside the same envelope; it is never split into multiple backups and never references
plaintext from another backup. The user selects `BackupScope`:

- `identity` (default): Layer 1 + Layer 2;
- `full` (opt-in, the complete set): Layer 1 + Layer 2 + Layer 3.

### 4.1 Layer 1: Person Recovery Root

`person_id`; Person authority DID and any exportable authority-key record; the Person
recovery authority seed (encrypted by the recovery passphrase); Provider/issuer
references; old HostID and old credential/anchor references.

### 4.2 Layer 2: complete did-sdk store snapshot (required by both scopes)

The complete store state for the Person, including all historical Hosts:

- **KeyVault**: all exportable HostSeed, HostKey, Person authority key, Address
  mail-signing/key-agreement key, DID keys and records. For non-exportable hardware keys
  (Android Keystore/StrongBox) save only key id, public key, algorithm and metadata and
  mark `exportable=false`; never invent missing private keys;
- the **Person recovery authority** seed and binding material (§2);
- **Credential store**: PersonIdentityCredential, EmailBindingVC,
  PersonServiceRelationshipVC, receipts;
- **DID/document store**: DID documents, local DID records, active identity pointers;
- **Anchor evidence**: HostIdentityAnchor, EmailBinding, IssuedVc anchor references,
  AnchorProof/attestation and verification snapshots;
- **Host/Person/Address store**: PersonRecord, PersonHostBinding, AddressHostBinding,
  HostRef, HostKeyBinding, Address records.

All old-Host VCs and anchor evidence are encrypted because they are the basis for
migration confirmation, revocation and audit. Including them does not make them current
new-Host credentials (§3).

### 4.3 Layer 3: Person's “other private data” (only with `full`)

Mail bodies/attachments/drafts/cache; mail passwords/authorization codes; other service
tokens and account credentials; unrelated local files; original identity photos/scans;
all other local user data outside the did-sdk store.

`full` MUST be a strict superset (`identity ⊂ full`). Selecting it MUST warn that it
includes mail plaintext, account credentials and files and MAY require a second
confirmation. `backup_scope` MUST be inside the ciphertext. Sensitive data MUST NOT be
plaintext in any scope.

## 5. Recovery passphrase, encryption and envelope

### 5.1 Recovery Passphrase

The Recovery Passphrase is a Person-specific secret. **It MUST NOT be persisted; it is
entered only for backup creation and migration/recovery.** It is unrelated to
chain-owner login, any backup-service account, the device lock or mailbox credentials.

No component may write the passphrase or a derived key to disk, KeyVault,
SharedPreferences, logs, clipboard or autofill; it MUST NOT appear in requests, errors
or crash reports. It is used only in memory and the derived key MUST be zeroized
after use. There is no "remember me". The Person Backup Service, chain-owner and any other component
MUST NOT request or store the passphrase or derived key. If it is lost, only an explicit Provider re-verification
policy can recover; no server-side decryption backdoor exists.

### 5.2 Encryption

Use a fresh random salt per backup and Argon2id for KDF; use AEAD (recommended
XChaCha20-Poly1305). AAD MUST cover protocol version, `scope`, `backup_id`, revision and
other unencrypted header fields. Unknown versions or scopes MUST be rejected. Weak
passphrases MUST be rejected or steered to a high-entropy recovery code.

### 5.3 `PersonBackupEnvelope` fields

```text
profile = "did-ddk.person-backup-envelope/v1"
backup_id = opaque unguessable identifier
revision = monotonic integer per backup_id
created_at = RFC 3339
scope = "identity" | "full"
kdf = { alg: "argon2id", salt, m_cost, t_cost, p_cost }
aead = { alg, mode: "single"|"chunked", nonce | nonce_prefix, chunk_size?, chunk_count? }
ciphertext = canonical base64url single AEAD ciphertext (identity; null/absent for full)
chunks = ordered [{ index, ciphertext }] AEAD chunks (full; [] for identity)
digest = "blake2b:" + lowercase hex BLAKE2b-256(canonical digest input)
owner_authority = optional Ed25519 did:key that produced owner_signature
recovery_authority = optional Ed25519 did:key, distinct from owner_authority
backup_access_authority = optional passphrase-derived read-only access Ed25519 did:key, distinct from owner_authority and recovery_authority
owner_signature = optional 64-byte Ed25519 signature (lowercase hex) over owner_signing_input
```

**Digest algorithm.** `canonical_json` is compact JSON with object keys sorted by Unicode code
point and no insignificant whitespace (array order is preserved). `header_digest` is
`blake2b:` + lowercase hex of BLAKE2b-256 over `canonical_json(header)` where `header` has
exactly `profile`, `backup_id`, `revision` (number), `created_at`, `scope` (`identity` or
`full`), `kdf` and `aead`; optional absent AEAD members are omitted. `digest` is `blake2b:` +
lowercase hex of BLAKE2b-256 over the canonical JSON of
`{ "header_digest": <header_digest string>, "ciphertext": <string or null>, "chunks": [ { "index": <u32>, "ciphertext": <string> }, ... ] }`.
Both `ciphertext` and `chunks` are always present in this digest input (`chunks` is `[]` for
identity and `ciphertext` is `null` for full). `recovery_authority` and
`backup_access_authority` are optional in JSON; when either is absent its corresponding
signing-input line is `-`.

**Owner signing input.** The exact UTF-8 bytes (keeping the domain line's existing trailing LF):

```text
PersonBackupEnvelope-v1-owner
{profile}
{backup_id}
{revision}
{scope}
{digest}
{owner_authority}
{recovery_authority | -}
{backup_access_authority | -}
```

Each line, including the final one, ends with LF. `owner_authority`, a present
`recovery_authority` and a present `backup_access_authority` are Ed25519 did:key values and MUST
all differ. The last two lines are `-` for each absent optional authority. `owner_signature` is
an Ed25519 signature over these exact bytes by `owner_authority` (or the registered recovery
authority) encoded as 64 lowercase hex characters. The digest, KDF/AEAD parameters, nonces/chunk
data and owner/recovery/access authorities are therefore all bound without decrypting the
payload; the independent service verifies digest and signature before any decryption.
`owner_authority` and `owner_signature` are set together or both absent.

**Read-only backup access authority.** `backup_access_authority` is the public DID of a
deterministic Ed25519 read credential derived from the recovery passphrase and `backup_id`:

```text
salt = SHA-256("aimail.person-backup.access/v1\0" || backup_id-UTF8)
seed = Argon2id(passphrase-raw-bytes, salt, m_cost=65536 KiB, t_cost=3, p_cost=1, output=32 bytes, Argon2id v0x13)
did:key = Ed25519 public key derived from seed
```

The same passphrase and `backup_id` reproduce the same DID; a different `backup_id` produces a
different key. The private seed is zeroizing, MUST NOT be serialized or logged and is not the
Person authority. `PersonBackupEnvelope::seal`, `FullBackupSealer::new` and payload seal derive
and set the public field automatically; did-sdk exposes `BackupAccessAuthority::derive`,
`.did()`, `.sign()`/`.sign_hex()`, `backup_access_salt` and
`verify_backup_access_signature`. The access authority may sign GET/list authentication only; it
MUST NOT be accepted for PUT/DELETE/retire or as `owner_signature`. The Service pins it from the
first owner-signed envelope, and that first owner signature covers it; later revisions MUST
preserve the pinned value. Envelopes may omit the field; its signing-input line is then `-` and
no read authority is pinned. The owner signing input is now canonical including that final line:
owner signatures produced over the earlier shorter input do not verify and must be re-signed.

`owner_signature` may be made by either `owner_authority` or the envelope's distinct
`recovery_authority`. For a recovery-signed revision, `owner_authority` remains the pinned Person
authority (it is NOT replaced by the recovery signer) and both keys verify the same
`owner_signing_input(owner_authority)` bytes above. did-sdk's `verify_owner_signature()` is
owner-only; `verify_owner_signature_with(authority)`,
`verify_recovery_authority_signature()` and `verify_owner_or_recovery_signature()` verify the
recovery-capable cases, and `open` accepts either signature.

`identity` uses single AEAD with one nonce and one ciphertext and MUST NOT be chunked.
`full` MUST use chunked AEAD under the same envelope/root key: chunks of `chunk_size`,
each with its own AEAD tag. Each chunk's AAD binds protocol version, `backup_id`,
revision, scope, `chunk_index`, `chunk_count` and the header digest. Missing, reordered,
duplicated or truncated chunks MUST be rejected; `full` MUST NOT downgrade to `identity`
or skip chunks. Chunking is not multiple backups and there is only one recovery passphrase.

The encrypted `PersonBackupPayload` MUST contain `person_id`, `scope`, `created_at`,
`person_authority` and the did-sdk store snapshot; for `full` it also contains Layer 3.
The server MUST NOT decrypt, parse or index VC plaintext.

## 6. Person Backup Service (independent service)

The Person Backup Service is an independently deployed ciphertext-storage service. It is
not part of the chain-owner service, is not chain state/hash/snapshot/anchor audit, and
does not read or depend on anchor records. It does not change anchor governance. It
stores only opaque ciphertext and the necessary transport metadata.

- `PUT /person-backups/{backup_id}` uploads a revision;
- `GET /person-backups/{backup_id}` returns the envelope and revision metadata;
- `DELETE /person-backups/{backup_id}` or `retire` (optional history retention);
- revision lists may be queried per Person with an opaque handle or blinded index; the
  service SHOULD NOT require plaintext `person_id` as the only lookup key.

- **First upload** MUST verify the Person authority signature over `backup_id`, revision,
  scope, digest and the optional `recovery_authority` and `backup_access_authority` public keys;
  after verification the Person authority is pinned as `owner_authority` and the optional
  `backup_access_authority` is pinned for read authentication. The service has no Person ledger
  and does not query anchors; owner trust comes from first signature plus record pinning.
- **Subsequent revisions** MUST be signed by the same `owner_authority`, or by the
  `recovery_authority` registered on first upload (and carried as a claim in a
  Provider-issued PersonIdentityCredential). The signature MUST bind `backup_id`,
  revision, digest, scope and request nonce/time. The service MUST verify it; the owner
  cannot change.
- **Every read/list MUST be authenticated**, for example with a signature by the pinned
  `backup_access_authority` over request nonce/time/backup_id. **Anonymous downloads are
  forbidden**; a random backup_id is not authentication. `backup_access_authority` is read-only:
  it MUST NOT be accepted for PUT/DELETE/retire (those remain owner/recovery-authority
  authenticated) or as an `owner_signature`. For a legacy envelope without a pinned access
  authority, the existing owner/recovery authentication path applies.
- The service sees only ciphertext and minimum transport metadata (length/time/version);
  it MUST NOT log keys or attempt decryption. Encrypted-layer protections carry the
  server-side access risk.
- It MUST verify envelope digest/signature; the downloader MUST also verify before
  decryption.
- Operational defaults (configurable): `max_identity_bytes`, `max_full_bytes`,
  `max_revisions_per_backup`, `revision_retention`, etc.; oversized requests are rejected.
  Config is not a trust root and does not alter the encryption scheme.

## 7. `PersonHostMigrationGrant`

After the new Host is initialized (new HostKey/HostID, new HostIdentityAnchor, new
Person authority public key), it creates an offer. When the old Host is online, the old
Person authority signs the one-time grant. When it is lost, the recovered
`recovery_authority` signs (its public key is bound by the Provider in a currently valid
PersonIdentityCredential claim); non-exportable hardware Person authority keys MUST NOT be
pretended to be recoverable.

```text
profile = "did-ddk.person-host-migration-grant/v1"
migration_id
person_id
old_host = { host_id, host_key_binding_hash, person_authority, credential_anchor_refs[] }
new_host = { host_id, host_key_binding_hash, person_authority, host_identity_anchor_id }
challenge
issued_at, expires_at
scope = allowed migration actions (at least provider/address/service reissue)
signatures = (old_person_authority | recovery_authority), optional old_host_key, new_host_key
```

Signatures MUST cover all fields with a dedicated signature domain. The grant is signed
by the old Person authority or by the Provider-attested recovery_authority; where the old
Host is online the old HostKey's retirement confirmation is optional per Provider policy.
The new HostKey MUST sign acceptance. The grant only authorizes migration confirmation; every issuer MUST still check its own anchor records,
active status and versioned issuance policy. A migration_id maps to one new Host;
grants expire; concurrent migrations MUST be mutually exclusive. The grant never
contains the recovery passphrase.

## 8. Migration paths

**Old Host available:** New Host initializes new HostSeed/HostKey/HostID, new HIA and
new Person authority. It creates an offer (challenge, old/new hosts and authorities,
grant fields); the old Host verifies it and the user confirms; the old authority signs
the grant and the old HostKey may sign retirement confirmation. The new Host signs
acceptance and runs the MigrationWorklist (§9).

**Old Host lost:** New Host performs the same initialization. The user enters the
recovery passphrase, downloads and decrypts the envelope, and puts the old snapshot in
an isolated recovery context. The `recovery_authority` seed decrypted with the passphrase
signs the grant (with the old HostKey if needed); an old Person authority in a
non-exportable hardware vault cannot be used for this path. The same worklist runs.
Provider may require additional recovery verification/cooldown/notification under its
versioned migration policy.
Without a backup and without proof of the old/recovery authority, migration MUST NOT
rely on `person_id` alone; only an explicit Provider recovery policy applies.

## 9. MigrationWorklist and reissue classes

The App enumerates active objects in the old snapshot and checks current anchor state.
Each worklist entry records object_ref, issuer, state (`auto|needs_user|expired|unavailable|
not_migratable`), policy_id, policy_version, old_ref, new_ref, result. Dependency order:
new-Host HIA → Provider PersonIdentityCredential → new PersonHostBinding → Address
re-binding / Service relationship reissue.

### 9.1 Locally derived (always automatic)

- **HostIdentityAnchor**: new Host creates its own HIA with its new HostKey; never reuse.
- **PersonHostBinding**: after the new PersonIdentityCredential arrives, the new
  HostKey + new Person authority create and accept it automatically.

### 9.2 Provider: PersonIdentityCredential reissue

Submit grant, old credential/anchor id, old/new host/authority and new HKB to the old
credential's Provider. It MUST verify the old IssuedVc anchor was active at migration
time, the old Person authority's grant (or that the grant signer equals the old
credential's `credentialSubject.recovery_authority`) and new Host proof. In one transaction
it revokes all old-Host PersonIdentityCredential anchors issued by this Provider and
issues a new credential/anchor bound to the same `person_id`, `new_host_id`,
`new_person_authority`. The new credential MUST carry the same `recovery_authority` claim
(or rotate it by versioned policy).
`valid_until <= min(old remaining lifetime, Provider migration policy cap)`. Multiple
Providers each revoke their own old credentials; the new Host needs at least one new
credential accepted by a Service. Idempotent per migration_id; never issued to another
new Host.

### 9.3 Gateway / address authority

The host-independent **EmailBinding anchor** stays if active. The host-bound
**EmailBindingVC** is reissued with `subject_host = new_host_id` after Gateway verifies
old anchor/VC + grant + new Host proof; no new mailbox challenge. It may reference the
same anchor when the payload is unchanged or create a new anchor per Gateway version
policy, but never two active relations. The address authority revokes the old active
**AddressHostBinding** and signs a new one for new_host_id. Address identity (email,
mail-signing DID, keyAgreement) reuse is governed by `address-migration-policy@vN`.
Only if the old binding is invalid/expired/insufficient, or policy says `needs_user`,
fall back to the normal external binding flow (email challenge, header secret, confirm).
App MUST NOT self-sign these; Gateway must provide `address-migration-reissue`.

### 9.4 Service relationship reissue

Service verifies the old relationship VC/anchor was active at migration time, the old
authority grant, and the new Host credential/PHB. If its migration/issuance policy
allows, it reissues a new-host_id PersonServiceRelationshipVC with a new IssuedVc anchor
without another Service QR confirmation. If marked `needs_user`, only that item falls
back to manual confirmation. Lifetime may not be extended.

### 9.5 No reissue / non-Migratable

Host-independent facts (active EmailBinding anchor, DomainControl anchor) need no
reissue. Old HostIdentityAnchor, PHB, AddressHostBinding, EmailBindingVC,
PersonServiceRelationshipVC and old IssuedVc anchor references are history only and
MUST NOT pass current new-Host validation.

### 9.6 User participation boundary

The user confirms once at the start of migration and enters the recovery passphrase.
After that the worklist runs automatically. Only issuer policies explicitly marked
`needs_user` prompt per item. Failures do not block other successful items but MUST be
recorded truthfully and never reported as success.

## 10. Issuance governance and versions

chain-owner anchor policy governs anchor issuance; issuer-side VC issuance policy
governs Provider/Service/Gateway VCs. Each migration reissue MUST be evaluated with
its IssuancePolicyContext and record policy_id and policy_version; result is allow
(with optional `max_valid_until`) or deny. Unknown/retired/required-but-unavailable
policy fails closed. Old valid credentials are not a policy bypass. New-Host anchors
still follow chain-owner's currently active anchor policy.

## 11. Security, failure and lifecycle

Threats include ciphertext theft, offline passphrase guessing, grant replay, old Host
reactivation, duplicate issuance, old-backup rollback and Person Backup Service compromise.
Requirements: AEAD integrity, one-time challenge, expiry, idempotent migration_id,
audit records, rate limits, revoke before issue, new-Host proof and snapshot isolation.
Backup revisions are immutable; recovery verifies digest/signature and chooses the
correct revision. After success old Provider credentials are revoked, new Host has a
new PHB and the old snapshot is retired. If the old Host still has any unrevoked old
Provider credential, migration is not complete. Failures/partial success remain
retryable; two valid Hosts must never coexist.

## 12. Conformance checklist

- [ ] Both `identity` and `full` save the exportable did-sdk store incl. KeyVault and all old Hosts; non-exportable keys store metadata only and use the recovery-authority design;
- [ ] `full` is a strict superset, switch is explicit, scope is inside the ciphertext; identity is single AEAD and full is chunked AEAD;
- [ ] passphrase is never persisted; KDF/AEAD/AAD/zeroize requirements hold;
- [ ] independent backup service stores ciphertext only; revisions immutable; first/revision/all downloads verify signatures and anonymous downloads are rejected;
- [ ] new Host never imports old HostKey as current; old snapshot is recovery context only;
- [ ] old anchors revoked before new credential; migration_id is idempotent;
- [ ] Provider/Gateway/Service reissue classes match §9;
- [ ] host-independent anchors and host-bound VCs behave differently;
- [ ] no new CredentialKind; proofs/references are not credentials;
- [ ] every policy decision records policy id/version and has fail-closed tests;
- [ ] recovery_authority Provider claim, grant signing and backup authorization paths follow §2/§7/§8;
- [ ] truncated/reordered/missing chunks and full→identity downgrade are tested.

## 13. did-sdk implementation status (P1/P2)

Implemented in this revision:

- optional Provider-issued `credentialSubject.recovery_authority` on
  `PersonIdentityCredential` (`PersonIdentityCredentialClaims`, typed serde and issuance request);
  it must be an Ed25519 did:key distinct from `person_authority` and `host_id`, and a missing
  claim stays valid;
- `did_sdk::backup`: `BackupScope`, `RecoveryPassphrase`, `PersonBackupEnvelope`
  (`seal`/`seal_full_chunked`/`open`, header/digest and owner-signature helpers),
  `FullBackupSealer`/`FullBackupOpener`, `PersonBackupPayloadV1`, `BackupStoreSnapshot`,
  `BackupKeyVault` export/import extension (`MemoryKeystore`/`FileKeystore` implement it),
  `DidSdk::export_backup_snapshot`, and the read-only `RecoveryContext`;
- `did_sdk::migration`: `PersonHostMigrationGrant`, old/new Host types, action scope,
  signature/expiry/new-host-binding verification helpers;
- `IssuancePolicyContext.issuance_reason` (`Ordinary` default or `HostMigrationReissue`).
- `DidSdk::evaluate_person_identity_reissue` validates the old PersonIdentityCredential,
  `IssuedVc` anchor, Provider policy, old PersonHostBinding and grant bindings/signatures/
  recovery-authority claim/expiry/replay and returns a typed
  `PersonIdentityReissueDecision::Issue(PersonIdentityReissuePlan { request, ... })` (or
  `AlreadyIssued`) without revoking, signing or issuing.
- `DidSdk::evaluate_person_service_relationship_reissue` checks the old relationship VC/anchor,
  old Host/PHB/grant and new PersonIdentityCredential/PHB/Provider evidence, and returns
  `PersonServiceRelationshipReissueDecision::Issue(PersonServiceRelationshipReissuePlan { claims,
  ... })` (or `AlreadyIssued`) with old scope/address and capped `valid_until`; no signing,
  revocation, endpoint or UI orchestration.

Concrete wire notes: `identity` uses `ciphertext` with one XChaCha20-Poly1305 AEAD; `full`
uses ordered `chunks` entries `{index, ciphertext}` with `nonce_prefix`, `chunk_size` and
`chunk_count`. `owner_authority` (Ed25519 did:key), optional `recovery_authority` (Ed25519
did:key, distinct from owner_authority), optional `backup_access_authority` (passphrase-derived
read-only Ed25519 did:key, distinct from both) and `owner_signature` (lowercase hex) are
optional metadata; the owner signing input ends with the `recovery_authority`-or-`-` line then
the `backup_access_authority`-or-`-` line; `open` verifies a present signature. The access
authority is for GET/list authentication only, not writes or owner signatures. `BackupKeyVault` is separate from
`KeyVault`; its default import is `Unsupported`. `DocumentStore::list_all` is an opt-in
default-`Unsupported` extension implemented by `FileDocumentStore` for exporting all documents.

Not implemented in this crate (follow-up): the independent Person Backup Service endpoints,
revision/auth policy and server signature checks; Provider/Gateway/Service migration reissue
endpoints and issuance policies; MigrationWorklist execution; App UI/orchestration and the App
Android KeyVault backup implementation. did-sdk is stateless: the caller must persist
`migration_id` replay bindings, one-time challenges and revision ordering.
