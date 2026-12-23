# ActorContext Contract

Status: value types, shape validation and an async did-sdk verification helper are implemented.
Authority proof/lifecycle policy and role-registry decisions are supplied by the authority through
traits; requiring ActorContext at business-action entry points is still product integration work.

`ActorContext` is the action context for one state-changing action or credential issuance. It
carries the acting Principal, optional Role, executing Host and (for a HostedPrincipal) the
PrincipalHostBinding reference.

## Types

| Type | Shape |
|---|---|
| `PrincipalRef` | `kind`, `id`. Known wire kinds are `host`, `address`, `service`, `participant`; authority-defined HostedPrincipal kinds are allowed. |
| `RoleRef` | `role`, optional `scope`, optional `workspace`; mirrors the optional constraints in `HostBindingClaims`. |
| `PrincipalHostBindingRef` | `binding_hash` (immutable PrincipalHostBinding claims hash). |
| `ActorContext` | `principal`, optional `role`, `host: HostRef`, optional `principal_host_binding`. |

JSON uses snake_case field names; absent optional fields are omitted.

## Shape invariants

- `PrincipalRef.kind`, `PrincipalRef.id`, `RoleRef` fields and the binding hash must be non-empty
  and single-line; the binding hash must be `blake2b:` plus 64 lowercase hex characters.
- `HostRef` is validated by `HostRef::validate`.
- A Host principal (`kind = "host"`) acts as itself and may omit `principal_host_binding`.
- Any other kind is a HostedPrincipal and must carry `principal_host_binding`.

## Verification helper

`ActorContext::verify(host, principal_host_binding, binding_verifier, role_authorizer, now)` returns
`VerifiedActor { actor, principal_host_binding }` or an `ActorContextError`. It performs:

- shape validation and `ActorContext.host == live HostContext.host_ref()`;
- Host-principal id equality and the no-binding Host path;
- optional Host self-binding and HostedPrincipal binding verification through the supplied
  `HostBindingAuthorityVerifier`;
- active/time-window checks, subject and HostID matching, binding-hash reference matching, and
  PrincipalHostBinding role/scope/workspace constraints;
- the authority/role callback through `ActorRoleAuthorizer`.

The action still has to require the ActorContext, verify global Host currentness through
HostIdentityAnchor, and verify action-specific credential/Anchor evidence. The helper does not
authorize HostBinding authority lifecycle or a Role registry by itself.

## Still outside this helper

- Authority HostBinding proof/lifecycle, registry policy and role-registry decisions are delegated
  to the supplied verifier/authorizer.
- Global Host currentness (HostIdentityAnchor) and action-specific credentials/Anchors are caller
  duties.
- Requiring `ActorContext` at product and authority action entry points.

## Bindings

Python and Node expose the same verification helper as
`HostRuntime.verify_actor_context(actor, binding, authority_did, role_authorizer)` and
`HostRuntime.verifyActorContext(actor, binding, authorityDid, roleAuthorizer)`. The role callback
receives `{principal, role, host, binding}` and returns a boolean (Node also accepts
`{approved}`). The binding authority is checked as an Ed25519 did:key; chain-owner authority
lifecycle, registry policy and global Host currentness remain outside this helper. The bindings
also expose `DidSdk.principal_host_binding_hash` / `principalHostBindingHash` for the ActorContext
binding reference.
