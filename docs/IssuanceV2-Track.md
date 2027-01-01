# Track B — Unified issuance v2 core

Status: current implementation note. The normative design is the [DidSdk Person Backup and
Recovery Contract](DidSdk-Identity-Backup-Host-Migration-Contract.md) (whose Person recovery scope
is described there). This note records the did-sdk issuance-core details and is subordinate to
that contract.

The did-sdk issuance core does not operate the Provider, Service or Gateway trust policies. Each
issuer supplies its own in-process policy registry and any profile-specific Reissue validator.

## Reasons and origins

- `IssuanceReason` has exactly `Ordinary`, `Fresh` and `Renewal`. `Ordinary` remains the default
  for pre-v2 callers; v2 emits only `Fresh` or `Renewal`.
- `IssuanceOrigin` is `Fresh` or `Reissue { authorization }`. A reissue carries
  `ReissueAuthorization { reason, predecessor, authorization_digest }`; its only accepted reason
  is `Renewal`. `ReissueAuthorization::renewal(predecessor, evidence_digest)` constructs one.
- `PredecessorCredentialRef` is the exact `{ vc_hash, anchor_id, issuer }` being replaced.
- There is no Host-migration or recovery-claim issuance reason and no migration-id or expected-new-
  Host field in the current request, policy context, authorization or receipt.

## Policy

`did_sdk::issuance_policy` supplies:

- `IssuancePolicyRef { policy_id, version }`, `IssuancePolicyDecision::{Allow { max_valid_until },
  Deny}` and `IssuancePolicy` evaluation.
- `IssuancePolicyContext` with issuer, best-effort subject, profile, claims, scalar attributes,
  requested validity, credential kind/format/type, `issuance_reason`, `predecessor` and
  `authorization_digest`.
- `IssuancePolicyRegistry` with exact-profile selection, active/required policy handling,
  `check_required` (no legacy no-policy allow) and `verify_active_ref` (rechecked immediately
  before signing).

Unified issuance v2 requires an active registered policy for the exact profile and fails closed
when it is missing, unknown or denied. Pre-v2 helpers retain optional-policy behavior where they
are still used; they are not a v2 bypass.

## Requests, authorization and receipts

- `IssuanceRequest` carries issuer, profile, credential type, claims, requested expiry, origin,
  anchor mode, optional selective-disclosure names and optional `credentialStatus`; constructors
  are `fresh` and `reissue_intent`, with `with_anchor_mode` and `preserving_existing_anchor`.
- `ProfileReissueDispatcher::authorize_fresh` and `authorize_reissue` run request validation,
  exact policy resolution/evaluation and required-policy checks. `authorize_reissue` takes a
  caller-supplied `ReissueValidator` and evidence, then normalizes the `ReissueSuccessor`.
  did-sdk defines the validator trait but supplies no built-in Person, Service or Gateway
  validators; the corresponding issuer/profile owner supplies them.
- `AuthorizedIssuance` is opaque, non-cloneable and binds the request, policy context, resolved
  policy reference and validity cap. It cannot be reinterpreted as Fresh or have claims/cap
  substituted before signing.
- `IssuanceReceipt` has exactly nine fields: `profile`, `policy_id`, `policy_version`,
  `issuance_reason`, `predecessor`, `authorization_digest`, `new_credential`, `new_anchor` and
  `effective_valid_until`. `predecessor` and `authorization_digest` are present for Renewal;
  `new_anchor` is absent only for an explicit preserved-anchor issuance. Receipts are built after
  signing and finalization, and the issuer/service ledger is responsible for persisting and
  replaying them.
- `IssuanceResult` pairs the `ServiceIssuedCredential` with its receipt.

## Anchor modes and finalizers

- `IssuanceAnchorMode::NewAnchor` is the default for Fresh and Renewal and requires a
  `CredentialAnchorProvider`. It creates a top-level `IssuedVc` anchor and records it in the
  receipt.
- `IssuanceAnchorMode::PreservedExisting` is accepted only for the explicit allowlist (currently
  EmailBindingVC) with the required `credentialStatus.anchorId` evidence. Only this mode permits
  `anchor: None`, creates no top-level anchor and records `new_anchor: None`.
- `DidSdk::issue_fresh_service_vc_v2`, `issue_authorized_v2` and their `_profile` variants run the
  pipeline. The `_profile` finalizer runs after issuer signing/anchor creation and before receipt
  construction; it may only attach or replace the separate `host_proof`. A failed finalizer or a
  forbidden issuer-signed-field change compensates a new anchor. The receipt therefore covers the
  final Host proof hash for EmailBindingVC.

## Pre-v2 anchored paths

The generic anchored helpers (`issue_service_vc`, `issue_person_identity_credential`,
`issue_person_service_relationship_vc` and `issue_email_binding_vc`) still drive legacy or
service-specific issuance and carry `IssuanceReason::Ordinary`. Provider and Service
recovery-driven reissues use these anchored paths with purpose-specific issuer-local policy gates
and the chain-owner-attested RecoveryTransition receipt; they do not emit a v2 `IssuanceReceipt`.
The current Person recovery flow and the receipt-bound Service relationship recovery are defined
in the normative contract.
