# ActorContext Contract

Status: initial implementation in did-sdk. The context value types and shape validation exist;
authority/Role verification and enforcement at business-action entry points are not yet wired.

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

## Not yet implemented here

- HostContext/HostRef equality checks.
- PrincipalHostBinding proof/authority currentness, active/expiry checks and role/scope matching.
- Role registry authorization.
- Requiring `ActorContext` at product and authority action entry points.

Those belong to authority/profile verifiers and the action integration work.
