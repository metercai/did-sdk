# DidSdk Identity Backup and Host Migration Contract

**English** · [简体中文](DidSdk-Identity-Backup-Host-Migration-Contract.zh-CN.md)

`did-sdk` 0.8.0 · Normative draft · 2026-12-29 · **For review; not implemented**

This contract specifies Person-level encrypted backup, migration of a `person_id` to a
new Host, and automatic reissuance of still-valid old-Host VCs and anchors. It is
self-contained; where it conflicts with [DidSdk Interface Contract](DidSdk-Interface-Contract.md)
on backup or migration, this contract prevails. The fields and operations named here
are normative targets; the current code does not yet implement them.

## 1. Normative language and scope

**MUST**, **MUST NOT** and **SHOULD** have their usual RFC 2119 meanings.

Scope: migration of one `person_id` from an old Host to a new Host (new HostKey/HostID
and new Person authority key); old Host online and old Host lost cases; encrypted Person
backup with two scopes; reissue/re-binding of old-Host VCs and anchors; the chain-owner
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
   scenario requires it), or an explicit recovery authority. Knowing `person_id` alone
   is never enough.
5. A credential/anchor used as reissue evidence MUST be active, unrevoked, unexpired
   and tied to the old Host at migration time.
6. Migration MUST NOT extend lifetime: new `valid_until` <= old remaining validity and
   the issuer's migration policy cap.
7. Migration MUST be idempotent, one-time and auditable: one `migration_id` maps to one
   target new Host; it cannot be replayed.

## 4. Backup scopes: two levels and one switch

A backup is one whole AEAD ciphertext; it is never split into several ciphertexts or
references to another backup. The user selects `BackupScope`:

- `identity` (default): Layer 1 + Layer 2;
- `full` (opt-in, the complete set): Layer 1 + Layer 2 + Layer 3.

### 4.1 Layer 1: Person Recovery Root

`person_id`; Person authority DID and private key (or recovery authority); Provider/issuer
references; old HostID and old credential/anchor references.

### 4.2 Layer 2: complete did-sdk store snapshot (required by both scopes)

The complete store state for the Person, including all historical Hosts:

- **KeyVault**: HostSeed, HostKey, Person authority key, Address mail-signing/key-agreement
  key, DID keys and records;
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
chain-owner login, the device lock or mailbox credentials.

No component may write the passphrase or a derived key to disk, KeyVault,
SharedPreferences, logs, clipboard or autofill; it MUST NOT appear in requests, errors
or crash reports. It is used only in memory and the derived key MUST be zeroized
after use. There is no "remember me". chain-owner MUST NOT request or store the
passphrase or derived key. If it is lost, only an explicit Provider re-verification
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
aead = { alg, nonce }
ciphertext = encrypted canonical payload
digest = hash over header/ciphertext
owner_signature = by current Person authority or recovery authority
```

The encrypted `PersonBackupPayload` MUST contain `person_id`, `scope`, `created_at`,
`person_authority` and the did-sdk store snapshot; for `full` it also contains Layer 3.
The server MUST NOT decrypt, parse or index VC plaintext.

## 6. chain-owner Person backup service

The service stores opaque ciphertext only. It is not consensus state and does not change
anchor governance.

- `PUT /person-backups/{backup_id}` uploads a revision;
- `GET /person-backups/{backup_id}` returns the envelope and revision metadata;
- `DELETE /person-backups/{backup_id}` or `retire` (optional history retention);
- revision lists may be queried per Person with an opaque handle or blinded index; the
  service SHOULD NOT require plaintext `person_id` as the only lookup key.

Revisions MUST be immutable. Writes/deletes MUST be signed by the current Person
authority or recovery authority, bound to backup_id, revision, digest and scope; the
service verifies the signature. The service sees only ciphertext and minimum transport
metadata, never derived keys, and MUST NOT log or attempt decryption. Downloads MUST
verify digest and signature before decryption.

## 7. `PersonHostMigrationGrant`

After the new Host is initialized (new HostKey/HostID, new HostIdentityAnchor, new
Person authority public key), it creates an offer. The old Person authority signs a
one-time grant; with an old-device loss the same key comes from the isolated recovered
snapshot.

```text
profile = "did-ddk.person-host-migration-grant/v1"
migration_id
person_id
old_host = { host_id, host_key_binding_hash, person_authority, credential_anchor_refs[] }
new_host = { host_id, host_key_binding_hash, person_authority, host_identity_anchor_id }
challenge
issued_at, expires_at
scope = allowed migration actions (at least provider/address/service reissue)
signatures = old_person_authority, optional old_host_key, new_host_key
```

Signatures MUST cover all fields with a dedicated signature domain. The grant only
authorizes migration confirmation; every issuer MUST still check its own anchor records,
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
an isolated recovery context. The snapshot's old Person authority (and old HostKey if
needed) signs the grant. The same worklist runs. Provider may require additional
recovery verification/cooldown/notification under its versioned migration policy.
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
time, the old Person authority's grant and new Host proof. In one transaction it revokes
all old-Host PersonIdentityCredential anchors issued by this Provider and issues a new
credential/anchor bound to the same `person_id`, `new_host_id`, `new_person_authority`.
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
reactivation, duplicate issuance, old-backup rollback and chain-owner compromise.
Requirements: AEAD integrity, one-time challenge, expiry, idempotent migration_id,
audit records, rate limits, revoke before issue, new-Host proof and snapshot isolation.
Backup revisions are immutable; recovery verifies digest/signature and chooses the
correct revision. After success old Provider credentials are revoked, new Host has a
new PHB and the old snapshot is retired. If the old Host still has any unrevoked old
Provider credential, migration is not complete. Failures/partial success remain
retryable; two valid Hosts must never coexist.

## 12. Conformance checklist

- [ ] Both `identity` and `full` save the full did-sdk store incl. KeyVault and all old Hosts;
- [ ] `full` is a strict superset, switch is explicit, scope is inside the ciphertext;
- [ ] passphrase is never persisted; KDF/AEAD/AAD/zeroize requirements hold;
- [ ] backup service stores ciphertext only, revisions immutable, signatures verified;
- [ ] new Host never imports old HostKey as current; old snapshot is recovery context only;
- [ ] old anchors revoked before new credential; migration_id is idempotent;
- [ ] Provider/Gateway/Service reissue classes match §9;
- [ ] host-independent anchors and host-bound VCs behave differently;
- [ ] no new CredentialKind; proofs/references are not credentials;
- [ ] every policy decision records policy id/version and has fail-closed tests.
