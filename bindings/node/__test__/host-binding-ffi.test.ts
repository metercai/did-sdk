import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, test } from "vitest";

import { trustRootsFile } from "./trust-roots.js";

import { DidSdk, HostRuntime } from "../wrapper.js";

const SEED = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const AUTHORITY_DID = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd";
const OTHER_DID = "did:key:z6MkTestOtherAuthority";

function newHost(prefix: string): Promise<HostRuntime> {
  return HostRuntime.initializeMain(mkdtempSync(join(tmpdir(), prefix)), { storeRoot: mkdtempSync(join(tmpdir(), "did-sdk-host-store-")), password: "did-sdk-host-store-password" }, trustRootsFile());
}

function bindingClaims(authority: HostRuntime, bound: HostRuntime) {
  const boundRef = bound.hostRef();
  return {
    issuer: AUTHORITY_DID,
    subject_kind: "participant",
    subject_id: "participant:1",
    host_id: bound.hostId,
    role: "operator",
    scope: null,
    workspace: null,
    valid_from: 1_700_000_000,
    valid_until: null,
    binding_state: "active",
    initial_host_key_binding_hash: boundRef.host_key_binding_hash,
    initial_hkb_generation: boundRef.generation,
    issuer_host: authority.hostRef(),
  };
}

function seedSigner(inputHex: string): string {
  return DidSdk.ed25519SignWithSeed(SEED, Buffer.from(inputHex, "hex")).toString("hex");
}

describe("authority-side PrincipalHostBinding FFI", () => {
  test("authority Host issues and verifies a PrincipalHostBinding", async () => {
    const authority = await newHost("did-sdk-authority-host-");
    const bound = await newHost("did-sdk-bound-host-");
    const claims = bindingClaims(authority, bound);
    const acceptance = bound.acceptPrincipalHostBinding(claims);

    const binding = await authority.issuePrincipalHostBinding(
      AUTHORITY_DID,
      claims,
      acceptance,
      seedSigner
    );

    expect(binding.profile).toBe("host.principal-binding/v1");
    expect(binding.claims.issuer).toBe(AUTHORITY_DID);
    expect(binding.claims.host_id).toBe(bound.hostId);
    expect(binding.claims.issuer_host).toEqual(authority.hostRef());
    expect(binding.issuer_host_proof.host_id).toBe(authority.hostId);
    expect(binding.host_acceptance.host_id).toBe(bound.hostId);

    await DidSdk.verifyPrincipalHostBinding(binding, AUTHORITY_DID);
    await expect(
      DidSdk.verifyPrincipalHostBinding(binding, OTHER_DID)
    ).rejects.toThrow();

    const tampered = {
      ...binding,
      claims: { ...binding.claims, role: "admin" },
    };
    await expect(
      DidSdk.verifyPrincipalHostBinding(tampered, AUTHORITY_DID)
    ).rejects.toThrow();
  });

  test("signer may return an object and wrong signatures are rejected", async () => {
    const authority = await newHost("did-sdk-authority-host-");
    const bound = await newHost("did-sdk-bound-host-");
    const claims = bindingClaims(authority, bound);
    const acceptance = bound.acceptPrincipalHostBinding(claims);

    const binding = await authority.issuePrincipalHostBinding(
      AUTHORITY_DID,
      claims,
      acceptance,
      (inputHex: string) => ({ signatureHex: seedSigner(inputHex) })
    );
    await DidSdk.verifyPrincipalHostBinding(binding, AUTHORITY_DID);

    await expect(
      authority.issuePrincipalHostBinding(
        AUTHORITY_DID,
        claims,
        acceptance,
        () => "00"
      )
    ).rejects.toThrow();
  });
});
