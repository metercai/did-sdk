import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, test } from "vitest";

import { trustRootsFile } from "./trust-roots.js";

import { DidSdk, HostRuntime } from "../wrapper.js";

const SR25519_SEED =
  "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const AUTHORITY_SS58 = "5HB7kpn92RS7uF9uWn8bXSvPVKFPg8kPUFDd5sbveGjX6Dbi";
const DELEGATE_SS58 = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";
const OTHER_SS58 = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty";

function newHost(prefix: string): Promise<HostRuntime> {
  return HostRuntime.initializeMain(mkdtempSync(join(tmpdir(), prefix)), { storeRoot: mkdtempSync(join(tmpdir(), "did-sdk-host-store-")), password: "did-sdk-host-store-password" }, trustRootsFile());
}

function seedSigner(inputHex: string): string {
  return DidSdk.sr25519SignWithSeed(
    SR25519_SEED,
    Buffer.from(inputHex, "hex")
  ).toString("hex");
}

function sibClaims(authority: HostRuntime) {
  return {
    binding_id: "ffi-sib-1",
    service_id: "service:ffi",
    subject_did: "did:key:z6MkTestService",
    binding_target: "service_did",
    roles: ["service"],
    scope_kind: "system",
    scope_id: "service:ffi",
    authority_kind: "chain_account",
    authority: AUTHORITY_SS58,
    issued_at: 1_700_000_000,
    valid_from: 1_700_000_000,
    epoch: 1,
    issuer_host: authority.hostRef(),
  };
}

function adClaims(authority: HostRuntime) {
  return {
    issuer: AUTHORITY_SS58,
    delegate: DELEGATE_SS58,
    delegate_participant_id: 1,
    delegation_mode: "platform_record",
    service_kind: "base_gateway",
    scope_id: "system:ffi",
    issuer_host: authority.hostRef(),
  };
}

describe("HostContext-consuming SIB/AD issuance FFI", () => {
  test("authority Host issues and verifies a ServiceIdentityBinding", async () => {
    const authority = await newHost("did-sdk-authority-host-");
    const claims = sibClaims(authority);
    const binding = await authority.issueServiceIdentityBinding(
      AUTHORITY_SS58,
      claims,
      seedSigner
    );

    DidSdk.verifyServiceIdentityBinding(binding);
    expect(binding.claims.binding_id).toBe("ffi-sib-1");
    expect(binding.claims.issuer_host).toEqual(authority.hostRef());
    expect(binding.authority_proof.data.signer).toBe(AUTHORITY_SS58);

    const tampered = {
      ...binding,
      claims: { ...binding.claims, roles: ["service", "issuer"] },
    };
    expect(() => DidSdk.verifyServiceIdentityBinding(tampered)).toThrow();

    await expect(
      authority.issueServiceIdentityBinding(OTHER_SS58, claims, seedSigner)
    ).rejects.toThrow();
    await expect(
      authority.issueServiceIdentityBinding(AUTHORITY_SS58, claims, () => "00")
    ).rejects.toThrow();
  });

  test("authority Host issues and verifies an AuthorityDelegation", async () => {
    const authority = await newHost("did-sdk-authority-host-");
    const claims = adClaims(authority);
    const binding = await authority.issueAuthorityDelegation(
      AUTHORITY_SS58,
      claims,
      seedSigner
    );

    DidSdk.verifyAuthorityDelegationProofs(binding);
    expect(binding.claims.delegate).toBe(DELEGATE_SS58);
    expect(binding.claims.delegation_mode).toBe("platform_record");
    expect(binding.claims.issuer_host).toEqual(authority.hostRef());
    expect(binding.authority_proof.data.signer).toBe(AUTHORITY_SS58);

    const tampered = {
      ...binding,
      claims: { ...binding.claims, delegate_participant_id: 2 },
    };
    expect(() => DidSdk.verifyAuthorityDelegationProofs(tampered)).toThrow();

    await expect(
      authority.issueAuthorityDelegation(OTHER_SS58, claims, seedSigner)
    ).rejects.toThrow();
  });
});
