import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, test } from "vitest";

import { trustRootsFile } from "./trust-roots.js";

import { DidSdk, HostRuntime } from "../wrapper.js";

const SR25519_SEED =
  "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const ED25519_SEED =
  "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const ISSUER_DID = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd";
const OTHER_DID = "did:key:z6MkiDEo4PaWoNPpymWpDMhwcjdovzcAMfn4QhefoSyxxhLc";
const AUTHORITY_SS58 = "5HB7kpn92RS7uF9uWn8bXSvPVKFPg8kPUFDd5sbveGjX6Dbi";

function newHost(prefix: string): Promise<HostRuntime> {
  return HostRuntime.initializeMain(mkdtempSync(join(tmpdir(), prefix)), { storeRoot: mkdtempSync(join(tmpdir(), "did-sdk-host-store-")), password: "did-sdk-host-store-password" }, trustRootsFile());
}

function srSigner(inputHex: string): string {
  return DidSdk.sr25519SignWithSeed(
    SR25519_SEED,
    Buffer.from(inputHex, "hex")
  ).toString("hex");
}

function edSigner(inputHex: string): string {
  return DidSdk.ed25519SignWithSeed(
    ED25519_SEED,
    Buffer.from(inputHex, "hex")
  ).toString("hex");
}

function sibClaims(authority: HostRuntime) {
  return {
    binding_id: "ffi-license-sib-1",
    service_id: "service:advanced",
    subject_did: ISSUER_DID,
    binding_target: "issuer_did",
    roles: ["issuer"],
    scope_kind: "platform",
    scope_id: "service:advanced",
    authority_kind: "chain_account",
    authority: AUTHORITY_SS58,
    issued_at: 1_700_000_000,
    valid_from: 1_700_000_000,
    epoch: 1,
    issuer_host: authority.hostRef(),
  };
}

function licenseClaims(licensed: HostRuntime, sib: any) {
  const ref = licensed.hostRef();
  return {
    issuer: ISSUER_DID,
    subject_host: ref.host_id,
    host_id: ref.host_id,
    machine_pubkey: "machine-key-1",
    hostname: "advanced.example.test",
    admin_email: "admin@example.test",
    product_id: "aimail-advanced",
    max_domains: 10,
    max_addresses: 100,
    max_daily_emails: 1000,
    max_attachments: 10,
    max_attachment_size: 25_000_000,
    max_whitelist_entries: 50,
    max_active_boards: 5,
    archive_retention_days: 30,
    expires_at: 4_000_000_000,
    issuer_chain: { issuer_binding: sib },
    issuer_host: ref,
  };
}

describe("HostLicense v1 grant FFI", () => {
  test("platform authors a grant and the licensed Host completes it", async () => {
    const authority = await newHost("did-sdk-license-authority-");
    const licensed = await newHost("did-sdk-license-host-");
    const other = await newHost("did-sdk-license-other-");
    const sib = await authority.issueHostLicenseIssuerBinding(
      AUTHORITY_SS58,
      sibClaims(authority),
      srSigner
    );
    const claims = licenseClaims(licensed, sib);
    const grant = await DidSdk.authorHostLicenseGrant(
      ISSUER_DID,
      claims,
      edSigner
    );

    expect(grant.profile).toBe("credential.host-license-grant/v1");
    expect(grant.claims.issuer_host).toEqual(licensed.hostRef());
    expect(grant.authority_proof.data.signer).toBe(ISSUER_DID);

    const license = licensed.completeHostLicenseGrant(grant);
    expect(license.profile).toBe("credential.host-license/v1");
    expect(license.claims).toEqual(grant.claims);
    expect(license.authority_proof).toEqual(grant.authority_proof);
    expect(license.issuer_host_proof.purpose).toBe(
      "credential.host-license.issue"
    );
    DidSdk.verifyHostLicenseProofs(license);

    const tampered = {
      ...grant,
      claims: { ...grant.claims, hostname: "other.example.test" },
    };
    expect(() => licensed.completeHostLicenseGrant(tampered)).toThrow();
    expect(() => other.completeHostLicenseGrant(grant)).toThrow();
    await expect(
      DidSdk.authorHostLicenseGrant(OTHER_DID, claims, edSigner)
    ).rejects.toThrow();
    expect(() =>
      licensed.completeHostLicenseGrant({
        ...grant,
        profile: "credential.host-license/v1",
      })
    ).toThrow();
  });
});
