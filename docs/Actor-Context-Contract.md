# ActorContext Contract (retired)

Status: retired (v8, 2026-12-26). The ActorContext module, types and verification helper have
been removed from did-sdk. There is no `ActorContext`, `ActorRoleAuthorizer`,
`HostRuntime.verifyActorContext` / `verify_actor_context`, `PrincipalHostBindingRef` or related
binding surface in the current contract.

Authority and role policy, binding lifecycle and action-entry enforcement remain host/product
responsibilities. Host binding policy is described by `Principal-Host-Binding-Contract.md`; the
current v8 Host execution identity is in `DidSdk-Interface-Contract.md` (§6.5–§6.6) and
`Host-Identity-Contract.md`.

This file is kept only to redirect legacy references.
