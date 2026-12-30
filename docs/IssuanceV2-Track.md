# Track B — Unified issuance v2 core

Status: implemented in remote `did-sdk` `aimail-phase1`. Proposal:
`aimail-app/docs/aimail-identity-backup-v2-and-issuance-v2-proposal.md` §2.

Scope is the did-sdk issuance core only. No Provider/Service/Gateway HTTP endpoint was changed,
no runtime policy registry was installed in any service, and none of the six overall
trust/migration/implementation/acceptance documents was rewritten. Track A is untouched.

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
- `IssuanceRequest` with `issuer`, `profile`, `credential_type`, `claims`,
  `requested_valid_until`, `origin`, optional `disclosable`/`credential_status`; constructors
  `fresh`, `reissue_intent`, conversion to/from `ServiceCredentialRequest`.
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
  `issue_authorized_v2(issuer, authorized, anchor)`, and async
  `issue_fresh_service_vc_v2(issuer, ServiceCredentialRequest, anchor)`.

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
5. A Reissue requires a new anchor provider. A missing/denied/unknown policy never reaches
   anchor creation, confirmation or signing.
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
   reason `Fresh` and no predecessor.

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

`new_credential.vc_hash` is the final credential's full `vc_hash`, computed after proof and
anchor id are attached. The receipt is returned only after successful issuance. It is audit
output, not itself a signed credential. `effective_valid_until` is the earlier of the requested
expiry and the policy cap; whenever the policy cap is present the common signing body applies
it to `expirationDate` before confirmation/anchor/signing.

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

For Gateway:

- Implement `ReissueValidator` for the EmailBinding/address profile with the existing Gateway
  verification, and use a policy registry/profile active for `credential.email-binding-vc/v1`.
  Fresh Gateway issuance can call `issue_fresh_service_vc_v2` with the same claims.
- Important remaining gap: EmailBinding issuance currently attaches a separate Host proof after
  issuer signing (`attach_email_binding_vc_host_proof`). The generic v2 method returns its
  receipt immediately after issuer signing and has no post-sign profile hook, so attaching that
  proof afterward would stale `receipt.new_credential.vc_hash`. Gateway EmailBinding adoption
  should wait for a profile post-sign hook (or a profile-specific v2 entry point) that attaches
  Host proof before the receipt is finalized. This is outside the minimal Track B core.

## Remaining scope / limits

- No Provider-ops, Gateway or Service HTTP endpoint was changed; no service has installed a
  production issuance-policy registry yet.
- Existing typed issuance helpers still go through the legacy optional-policy path and return
  no receipt. They remain for compatibility; adopting services should move their issuance calls
  to the v2 path.
- Legacy/outer identity backup and Track A are untouched. No six-document contract was edited.
- V2 token signing uses the existing W3C service-issuance body. Calls that need extra post-sign
  document mutation (notably EmailBinding Host proof) need a profile-specific hook.
- Old anchors are not revoked by did-sdk; Provider/Service transaction ownership is unchanged.
- Built-in adapters exercise the existing profile evaluators, but Provider-ops/Service must
  still supply all typed evidence, current Host/Provider authority facts and replay ledgers.

## Tests and checks

`tests/issuance_v2.rs` covers fresh receipt/context, reissue receipt/context and predecessor
binding, dispatcher Fresh/Reissue separation and validator-profile rejection, missing/unknown/
denied policy fail-closed, installed-policy recheck at signing, ClaimUpgrade/Renewal reasons,
receipt serialization, metadata validation, and Host-migration grant digest consistency.
The existing Provider reissue and Service relationship reissue test fixtures each also run an
end-to-end built-in-adapter test through the dispatcher, required policy, authorized signing and
receipt. Full remote `cargo test`, `cargo fmt --all -- --check`, `cargo clippy --all-targets` and
`cargo doc --no-deps` are run before the Track B commit.
