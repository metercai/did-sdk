# Track B — Unified issuance v2 core

> **Historical / superseded.** This Track B design note is retained for implementation history
> only. The current normative design is the [DidSdk Identity Backup and Host Migration Contract](DidSdk-Identity-Backup-Host-Migration-Contract.md).
> Do not use this track note as the contract.

Status: implemented in remote `did-sdk` `aimail-phase1`. Proposal:
`aimail-app/docs/aimail-identity-backup-v2-and-issuance-v2-proposal.md` §2.

Scope is the did-sdk issuance core and its preserved-anchor/finalizer extension. Service
adoption is recorded in each service track (for example Provider-ops README); this document
does not rewrite the six overall trust/migration/implementation/acceptance contracts. Track A is
untouched.

## Public module

`did_sdk::issuance_v2` is additive. Existing `DidSdk::issue_service_vc`,
`issue_person_identity_credential`, `issue_person_service_relationship_vc`,
`issue_email_binding_vc` and their pre-v2 `IssuanceReason::Ordinary` behavior remain available.

New public API:

- `IssuanceReason` (re-export of the additively extended policy enum):
  `Fresh`, `HostMigrationReissue`, `ClaimUpgrade`, `Renewal`, plus legacy `Ordinary`.
- `IssuanceOrigin::{Fresh, Reissue { authorization }}` and
  `IssuanceReason` from `origin.reason()`.
- `PredecessorCredentialRef { vc_hash, anchor_id, issuer }`.
- `ReissueAuthorization { reason, predecessor, authorization_digest, migration_id,
  expected_new_host }`; constructors `host_migration`, `from_host_migration_grant`,
  `claim_upgrade`, `renewal`; `validate()`.
- `IssuanceAnchorMode::{NewAnchor, PreservedExisting}` (default `NewAnchor`);
  `profile_supports_preserved_anchor(profile, credential_type)`; `IssuanceRequest.anchor_mode`
  with `with_anchor_mode` / `preserving_existing_anchor` builders.
- `IssuanceRequest` with `issuer`, `profile`, `credential_type`, `claims`,
  `requested_valid_until`, `origin`, `anchor_mode`, optional
  `disclosable`/`credential_status`; constructors `fresh`, `reissue_intent`, conversion
  to/from `ServiceCredentialRequest`.
- `IssuancePolicyContextV2` (wraps the extended v2 policy input; getters for reason,
  predecessor, migration id, grant digest/new Host and the underlying policy context).
- `ReissueSuccessor`.
- `ReissueValidator` async trait (`profile`, async `validate`, associated `Evidence`).
- `ProfileReissueDispatcher`: `new(registry: Arc<IssuancePolicyRegistry>)`,
  `authorize_fresh(request)`, `authorize_reissue(request, validator, evidence)`.
- `AuthorizedIssuance` (opaque, non-cloneable policy authorization token) with accessors
  `request()`, `policy_context()`, `policy_ref()`, `max_valid_until()`.
- `IssuanceReceipt` / `IssuedCredentialRef` / `IssuanceAnchorRef`.
- `IssuanceResult { issued, receipt }`.
- `host_migration_grant_digest(&grant)`.
- `IssuanceV2Error`.
- Built-in adapters `PersonIdentityReissueValidator` and
  `PersonServiceRelationshipReissueValidator`.
- On `DidSdk`: `issuance_v2_dispatcher()`, async
  `issue_authorized_v2(issuer, authorized, anchor)`, async
  `issue_authorized_v2_profile(issuer, authorized, anchor, finalize)`, async
  `issue_fresh_service_vc_v2(issuer, ServiceCredentialRequest, anchor)`, and async
  `issue_fresh_service_vc_v2_profile(issuer, ServiceCredentialRequest, anchor_mode, anchor,
  finalize)`.

## Origin and reason

Fresh ordinary issuance is `IssuanceOrigin::Fresh`, reason `IssuanceReason::Fresh`.
Reissue is the same issuance pipeline with an explicit origin:

```text
IssuanceOrigin::Reissue {
  authorization: ReissueAuthorization {
    reason: HostMigrationReissue | ClaimUpgrade | Renewal,
    predecessor: { vc_hash, anchor_id, issuer },
    authorization_digest,
    migration_id: Some(...) only for HostMigrationReissue,
    expected_new_host: Some(...) only for HostMigrationReissue,
  }
}
```

`HostMigrationReissue` requires `migration_id` and `expected_new_host`; `ClaimUpgrade` and
`Renewal` require their own evidence digest and must not carry Host-migration fields. `Fresh`
and legacy `Ordinary` are rejected as a `ReissueAuthorization.reason`. `authorization_digest`
must be `blake2b:` plus 64 lowercase hex characters. `predecessor.vc_hash` is the 64-character
lowercase `vc_hash`; `anchor_id` is non-empty and single-line; `issuer` is a DID and must equal
the issuance issuer.

### Complete signed Host-migration grant digest

```text
domain = "aimail.issuance-v2.host-migration-grant-digest/v1"
input  = domain || "\n" || canonical_json(serde_json::to_value(complete_grant)) || "\n"
digest = "blake2b:" || lowercase_hex(BLAKE2b-256(input))
```

`canonical_json` is the existing key-sorted, whitespace-free JSON encoder. `complete_grant`
includes all grant fields and `signatures`, so compute the digest after the grant is fully
signed. `ReissueAuthorization::from_host_migration_grant` performs this derivation and copies
`migration_id` and `expected_new_host` from the grant.

## Shared policy context and required-policy rule

`IssuancePolicyContext` was additively extended with public v2 fields:

```text
predecessor: Option<PredecessorCredentialRef>
migration_id: Option<String>
authorization_digest: Option<String>
expected_new_host: Option<HostRef>
```

`issuance_reason` now additionally has `Fresh`, `ClaimUpgrade`, `Renewal`. The legacy default
is still `Ordinary` for pre-v2 paths. `IssuancePolicyContextV2::new` builds the normal policy
context, sets the origin reason and fills the predecessor/migration/digest/Host fields. Fresh
and Reissue therefore reach issuer `IssuancePolicy::evaluate` through the same context type.

V2 has no no-policy allow. `IssuancePolicyRegistry::check_required` resolves the active policy
for the exact `profile`, fails closed when none is active or its definition/version is unknown,
runs the policy once, and returns the resolved policy reference plus its optional cap.
`verify_active_ref` additionally checks, before signing, that the SDK-installed registry still
has the same active id/version and its registered definition. Legacy
`DidSdk::issue_service_vc` retains its old optional-policy behavior.

Policy bypass protections:

1. `ProfileReissueDispatcher` returns the only type accepted by `issue_authorized_v2`; its token
   fields are private and the token is not cloneable.
2. Both dispatcher entry points require the active registered policy for the exact profile.
3. The token stores the request, evaluated context, policy id/version and cap; signing cannot
   replace claims or the cap with different values.
4. `issue_authorized_v2` rechecks that this SDK's installed active policy is exactly the token's
   policy before signing. It does not trust a request-supplied reason or a Fresh fallback.
5. The default `IssuanceAnchorMode::NewAnchor` requires a new anchor provider for **both**
   Fresh and Reissue. `anchor: None` is accepted only when the authorized request explicitly
   uses `IssuanceAnchorMode::PreservedExisting`, which is itself restricted to the
   preserved-anchor allowlist and requires credentialStatus anchor evidence. A missing/denied/
   unknown policy never reaches anchor creation, confirmation or signing.
6. `ReissueAuthorization` cannot be constructed through the Fresh path; `authorize_fresh`
   rejects Reissue and `authorize_reissue` rejects Fresh.

`issue_authorized_v2` does not re-run `evaluate`; policy definitions with the same id/version
are assumed immutable, as required by the registry. The dispatcher evaluated the policy exactly
once for the token.

## Fresh vs Reissue dispatcher flow

Fresh:

1. Build `IssuanceRequest::fresh` or convert a `ServiceCredentialRequest`.
2. `authorize_fresh` validates request metadata, checks claims.profile equals the policy profile
   (or the no-profile fallback equals credential type), resolves the required policy, evaluates
   it and returns an `AuthorizedIssuance` with reason `Fresh`.
3. `issue_authorized_v2` signs/anchors using the common issuance body and returns a receipt with
   reason `Fresh` and no predecessor. The default `NewAnchor` mode requires a new anchor
   provider; ordinary Fresh issuance with `anchor: None` now fails closed. EmailBindingVC may
   use `PreservedExisting` explicitly (see below).

Reissue:

1. Call the existing profile evaluator through a `ReissueValidator`; the built-in adapters
   call `evaluate_person_identity_reissue` and
   `evaluate_person_service_relationship_reissue`.
2. Build a `ReissueAuthorization` from the complete signed grant (or reason-specific evidence)
   and an empty `IssuanceRequest::reissue_intent` for the same issuer/profile/type.
3. `authorize_reissue` checks validator profile, common origin/request rules, awaits the
   validator, validates the returned successor claims/profile, then runs the same required
   policy gate and returns `AuthorizedIssuance`.
4. `issue_authorized_v2` signs/anchors and returns the receipt with predecessor, reason,
   authorization digest, migration id/new Host when applicable, new credential ref and anchor.
   Reissue also requires a new anchor by default; `PreservedExisting` is the explicit exception
   for allowlisted profiles. `issue_authorized_v2_profile` adds the post-sign finalizer.

`ReissueValidator::validate` is async because the existing profile evaluators verify chains and
anchors asynchronously. A validator returns `ReissueSuccessor { credential_type, claims,
requested_valid_until, disclosable, credential_status }`; the dispatcher uses this as the exact
claims evaluated by policy. The validator must not sign or bypass caller replay handling.
Built-in adapters fail closed on `AlreadyIssued`; callers must return their stored receipt for
same-predecessor replay instead of requesting a new issuance.

### Built-in profile adapters

`PersonIdentityReissueValidator::new(&sdk, PersonIdentityReissueInput)` serves
`credential.person-identity/v1`. It validates the exact grant digest, ProviderIdentityReissue
scope, old predecessor issuer/vc_hash/anchor, migration id and new Host target against the
evaluated plan, then returns canonical Provider Person identity claims and the plan's requested
expiry.

`PersonServiceRelationshipReissueValidator::new(&sdk, PersonServiceRelationshipReissueInput)`
serves `credential.person-service-relationship/v1`. It performs the analogous
ServiceRelationshipReissue checks and returns canonical replacement relationship claims with
the profile member and `requested_valid_until = plan.claims.valid_until`.

## Preserved-anchor mode and profile finalizer

`IssuanceAnchorMode` is part of the authorized request and is serialized only when it is not
the default:

- `NewAnchor` (default): **both** Fresh and Reissue require a credential anchor provider; the
  resulting credential has a new top-level `anchor_id`, and the receipt has `new_anchor`.
- `PreservedExisting`: no new top-level anchor may be created; `anchor` must be `None`. It is
  accepted only for the explicit allowlist `profile_supports_preserved_anchor` currently
  returns true for exactly `credential.email-binding-vc/v1` + `EmailBindingVC`. The request
  must carry exactly one `credentialStatus.anchorId`; on Reissue it must equal
  `authorization.predecessor.anchor_id`. The credential keeps `anchor_id: None` and the
  receipt has `new_anchor: None`. Any other profile/type is rejected with
  `IssuanceV2Error::InvalidAnchorMode`; this is not a general "skip anchor" option.

Signing-side methods:

```text
DidSdk::issue_authorized_v2(issuer, authorized, anchor)
DidSdk::issue_authorized_v2_profile(issuer, authorized, anchor, finalize)
DidSdk::issue_fresh_service_vc_v2_profile(
    issuer, ServiceCredentialRequest, anchor_mode, anchor, finalize)
```

`issue_authorized_v2` and `issue_authorized_v2_profile` share the same anchor-mode checks and
policy-installed-registry recheck. The existing `issue_fresh_service_vc_v2` now requires a new
anchor by default; `issue_fresh_service_vc_v2_profile` accepts the explicit anchor mode and
finalizer for Fresh-EmailBinding flows.

The finalizer signature is
`FnOnce(&mut VerifiableCredential) -> Result<(), DidSdkError> + Send`. It runs after issuer
proof and anchor creation but before `IssuanceReceipt` is built. Therefore:

1. issuer proof is already present;
2. the profile may attach/replace only the separate top-level `host_proof`; changing any
   issuer-signed or anchor-covered field (issuer, types, subject, status, expiry, proof,
   anchor_id, etc.) is rejected;
3. the receipt's `new_credential.vc_hash` is the final full VC hash including `host_proof`;
4. finalizer or immutability failure returns an error and invokes anchor compensation when a
   new anchor was created (preserved-anchor/no-anchor issuance has nothing to compensate).

`host_proof` is excluded from the issuer's signing input and anchor payload hash, so attaching
it after anchor creation does not change `anchor_id`/anchor payload validity, while the final
receipt hash changes as required. The hook does not independently verify a profile's proof;
the profile finalizer must do so (Gateway's EmailBinding attach helper verifies host evidence).
Callers that attach host proof outside the finalizer will get a receipt whose hash does not
cover it.

## Receipt

`IssuanceReceipt` records:

```text
profile, policy_id, policy_version,
issuance_reason,
predecessor { vc_hash, anchor_id, issuer } (Reissue only),
migration_id, authorization_digest, expected_new_host (when applicable),
new_credential { vc_hash, issuer, credential_type },
new_anchor { anchor_id, payload_hash } (when an anchor was created),
effective_valid_until
```

`new_credential.vc_hash` is the final credential's full `vc_hash`, computed after issuer proof
and anchor id are attached, after the optional profile finalizer has run, and before the receipt
is returned. With `PreservedExisting` the receipt always has `new_anchor: None`; with
`NewAnchor` it records the new anchor. The receipt is returned only after successful issuance.
It is audit output, not itself a signed credential. `effective_valid_until` is the earlier of
the requested expiry and the policy cap; whenever the policy cap is present the common signing
body applies it to `expirationDate` before confirmation/anchor/signing.

## Service adoption path (next step, not done here)

Provider-ops, Service and Gateway must each install an issuer-local registry:

```rust
let mut registry = IssuancePolicyRegistry::new();
registry.register(policy)?; // policy_id/version must be immutable
registry.activate(profile, IssuancePolicyRef::new(policy_id, version));
sdk.set_issuance_policy_registry(Arc::new(registry));
```

For Provider-ops Person identity reissue:

1. Keep the existing `(migration_id, old_anchor_id)` Provider ledger and old-anchor revoke
   transaction.
2. Verify new-Host `HostIdentityAnchor` currentness and any recovery-authority/old-chain evidence
   as today; the v2 binding helper only pins the grant's `new_host`/old anchor fields, it does
   not replace those Provider checks.
3. Get the old verified anchor id and `vc_hash`, build `PredecessorCredentialRef`, then
   `ReissueAuthorization::from_host_migration_grant(predecessor, &signed_grant)`.
4. Build `IssuanceRequest::reissue_intent(provider_did, PERSON_IDENTITY_CREDENTIAL_PROFILE,
   PERSON_IDENTITY_CREDENTIAL_TYPE, authorization)`.
5. Wrap the existing `PersonIdentityReissueInput` in `PersonIdentityReissueValidator`, call
   `sdk.issuance_v2_dispatcher()?.authorize_reissue(intent, &validator, &()).await?`.
6. Only after a token exists, perform the Provider's revoke/ledger side effects, then call
   `sdk.issue_authorized_v2(provider_issuer, authorized, Some(provider_anchor_provider)).await`.
7. Persist/return `result.receipt` (including `new_credential.vc_hash` and new anchor) and the
   new credential. Same predecessor replay returns the stored receipt; a different predecessor
   is a new ledger row. Fresh enrollment should use `issue_fresh_service_vc_v2` (or an adapter
   that calls it) so the same required policy context records reason `Fresh`.

For Service relationship reissue:

1. Install an active policy for `credential.person-service-relationship/v1`.
2. Keep old-anchor history/revocation and the existing composite Service ledger.
3. Build the authorization from the signed grant and predecessor relationship
   (`old_relationship.anchor_id()`, its `vc_hash`, and its issuer), use the existing
   `PersonServiceRelationshipReissueInput`, wrap it in
   `PersonServiceRelationshipReissueValidator`, and authorize through the dispatcher.
4. Perform Service-specific confirmation if required, revoke/history the old anchor, then call
   `issue_authorized_v2` with the Service issuer and a new anchor provider.
5. Persist the returned receipt. Keep the existing `valid_until_cap`/new-Host HIA and recovery
   credential checks. The adapter's requested expiry is the plan claim `valid_until`; the
   policy cap is applied to the credential `expirationDate` by the common issuance body.

For Gateway EmailBindingVC (call the new APIs; Gateway code itself was not changed by this
did-sdk commit):

- Build Fresh requests as `IssuanceRequest::fresh(...)` or via
  `issue_fresh_service_vc_v2_profile(..., IssuanceAnchorMode::PreservedExisting, None,
  finalize)`. The finalizer should attach the Host proof with
  `attach_email_binding_vc_host_proof` (mapping its error to `DidSdkError`). The returned
  receipt has reason `Fresh`, policy fields, final VC hash and `new_anchor: None`.
- For HostMigrationReissue, build `IssuanceRequest::reissue_intent(...).preserving_existing_anchor()`
  and return `credential_status: Some(status_with_anchorId)` from the profile validator. After
  `authorize_reissue`, call
  `issue_authorized_v2_profile(issuer, authorized, None, finalize)`, with the finalizer
  attaching/verifying the separate Host proof. Do not clear the installed issuance-policy
  registry and do not fall back to legacy `issue_service_vc`.
- Keep the existing Gateway-specific checks (EmailBinding anchor, issuer-host binding, old/new
  Host evidence, policy). The SDK now enforces allowlist + `credentialStatus.anchorId` evidence
  and the finalizer-before-receipt ordering.

## Remaining scope / limits

- Provider-ops adoption (including registries, receipts and ledger resume) is recorded in that
  crate's README. Gateway still needs its own code update to call the APIs above; this Track B
  did-sdk commit did not modify Gateway. No overall six-document contract was edited.
- Existing typed issuance helpers still go through the legacy optional-policy path and return
  no receipt. They remain for compatibility; adopting services should move their issuance calls
  to the v2 path.
- Legacy/outer identity backup and Track A are untouched.
- V2 token signing uses the existing W3C service-issuance body. The post-sign profile hook is
  deliberately limited to the separate `host_proof` field; it cannot mutate issuer-signed or
  anchor-covered content. Calls that need broader post-sign document mutation need a separate
  profile-specific API.
- Old anchors are not revoked by did-sdk; Provider/Service transaction ownership is unchanged.
- Built-in adapters exercise the existing profile evaluators, but Provider-ops/Service must
  still supply all typed evidence, current Host/Provider authority facts and replay ledgers.

## Tests and checks

`tests/issuance_v2.rs` covers fresh receipt/context, reissue receipt/context and predecessor
binding, dispatcher Fresh/Reissue separation and validator-profile rejection, missing/unknown/
denied policy fail-closed, installed-policy recheck at signing, ClaimUpgrade/Renewal reasons,
receipt serialization, metadata validation, and Host-migration grant digest consistency. It
also covers strict Fresh anchoring, preserved-anchor allowlist/evidence rejection, anchor: None
issuance for EmailBindingVC with `new_anchor: None`, the finalizer running before the receipt
(host-proof-inclusive final `vc_hash`), the Fresh profile helper, and rejection/compensation when
a finalizer mutates issuer-signed fields.
The existing Provider reissue and Service relationship reissue test fixtures each also run an
end-to-end built-in-adapter test through the dispatcher, required policy, authorized signing and
receipt. Full remote `cargo test`, `cargo fmt --all -- --check`, `cargo clippy --all-targets` and
`cargo doc --no-deps` are run before the Track B commit.
