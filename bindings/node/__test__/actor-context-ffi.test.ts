import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, test } from "vitest";

import { trustRootsFile } from "./trust-roots.js";

import { DidSdk, HostRuntime } from "../wrapper.js";

const SEED = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const AUTHORITY_DID = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd";

function seedSigner(inputHex: string): string {
  return DidSdk.ed25519SignWithSeed(SEED, Buffer.from(inputHex, "hex")).toString("hex");
}

async function newHost(prefix: string): Promise<HostRuntime> {
  return HostRuntime.initializeMain(mkdtempSync(join(tmpdir(), prefix)), { storeRoot: mkdtempSync(join(tmpdir(), "did-sdk-host-store-")), password: "did-sdk-host-store-password" }, trustRootsFile());
}

async function bindingFixture() {
  const authority = await newHost("did-sdk-actor-authority-");
  const bound = await newHost("did-sdk-actor-bound-");
  const boundRef = bound.hostRef();
  const claims = {
    issuer: AUTHORITY_DID,
    subject_kind: "address",
    subject_id: "alice@example.com",
    host_id: bound.hostId,
    role: "operator",
    scope: "mail",
    workspace: null,
    valid_from: 1_700_000_000,
    valid_until: null,
    binding_state: "active",
    initial_host_key_binding_hash: boundRef.host_key_binding_hash,
    initial_hkb_generation: boundRef.generation,
    issuer_host: authority.hostRef(),
  };
  const acceptance = bound.acceptPrincipalHostBinding(claims);
  const binding = await authority.issuePrincipalHostBinding(
    AUTHORITY_DID,
    claims,
    acceptance,
    seedSigner
  );
  return { authority, bound, binding };
}

describe("live Host ActorContext verification FFI", () => {
  test("verifies hosted and Host principal contexts with a role callback", async () => {
    const { bound, binding } = await bindingFixture();
    const bindingHash = DidSdk.principalHostBindingHash(binding);
    const actor = {
      principal: { kind: "address", id: "alice@example.com" },
      role: { role: "operator", scope: "mail" },
      host: bound.hostRef(),
      principal_host_binding: { binding_hash: bindingHash },
    };
    const seen: any[] = [];
    const verified = await bound.verifyActorContext(
      actor,
      binding,
      AUTHORITY_DID,
      (event: any) => {
        seen.push(event);
        return true;
      }
    );
    expect(verified.actor.principal.id).toBe("alice@example.com");
    expect(verified.principal_host_binding.subject_id).toBe("alice@example.com");
    expect(seen[0].principal.kind).toBe("address");
    expect(seen[0].host.host_id).toBe(bound.hostId);

    const hostActor = {
      principal: { kind: "host", id: bound.hostId },
      host: bound.hostRef(),
    };
    const hostVerified = await bound.verifyActorContext(
      hostActor,
      null,
      AUTHORITY_DID,
      () => true
    );
    expect(hostVerified.principal_host_binding).toBeNull();

    await expect(
      bound.verifyActorContext(actor, binding, AUTHORITY_DID, () => false)
    ).rejects.toThrow();
    await expect(
      bound.verifyActorContext(
        actor,
        binding,
        "did:key:z6MkTestOtherAuthority",
        () => true
      )
    ).rejects.toThrow();
  });

  test("binding hash is stable", async () => {
    const { binding } = await bindingFixture();
    const hash = DidSdk.principalHostBindingHash(binding);
    expect(hash).toMatch(/^blake2b:[0-9a-f]{64}$/);
    expect(DidSdk.principalHostBindingHash(binding)).toBe(hash);
  });
});
