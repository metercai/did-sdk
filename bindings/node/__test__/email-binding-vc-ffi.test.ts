import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, test } from "vitest";

import { trustRootsFile } from "./trust-roots.js";

import { DidSdk, HostRuntime } from "../wrapper.js";

const SEED = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const ISSUER_DID = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd";
const HOLDER_DID = "did:key:z6MkTestHolder";

function seedSigner(inputHex: string): string {
  return DidSdk.ed25519SignWithSeed(SEED, Buffer.from(inputHex, "hex")).toString("hex");
}

function newSdk(): DidSdk {
  return new DidSdk({
    keyVaultScheme: "memory-keystore",
    password: "p",
    storeRoot: mkdtempSync(join(tmpdir(), "did-sdk-email-vc-")),
  });
}

function newIssuer(): Promise<HostRuntime> {
  return HostRuntime.initializeMain(
    mkdtempSync(join(tmpdir(), "did-sdk-email-issuer-host-")),
    { storeRoot: mkdtempSync(join(tmpdir(), "did-sdk-host-store-")), password: "did-sdk-host-store-password" },
    trustRootsFile()
  );
}

describe("HostContext-consuming EmailBindingVC FFI", () => {
  test("issuer Host issues and verifies an EmailBindingVC", async () => {
    const sdk = newSdk();
    sdk.setRequestHandler(() => true);
    const issuer = await newIssuer();
    const request = {
      holderDid: HOLDER_DID,
      email: "alice@example.com",
      subjectHost: issuer.hostId,
    };
    const issued = await sdk.issueEmailBindingVc(
      issuer,
      ISSUER_DID,
      request,
      seedSigner
    );

    const credential = issued.credential;
    expect(credential.credentialSubject.profile).toBe(
      "credential.email-binding-vc/v1"
    );
    expect(credential.credentialSubject.issuer_host).toEqual(issuer.hostRef());
    expect(credential.credentialSubject.subject_host).toBe(issuer.hostId);
    expect(credential.host_proof.host_id).toBe(issuer.hostId);
    expect(credential.host_proof.profile).toBe("host.execution-proof/v2");
    expect(credential.host_proof.host_key_binding_hash).toBe(
      issuer.hostRef().host_key_binding_hash
    );
    expect(credential.host_proof.host_did).toBeUndefined();

    const verification = await sdk.verifyVc(credential);
    expect(verification.verified).toBe(true);
  });

  test("requires confirmation and rejects an invalid issuer signature", async () => {
    const sdk = newSdk();
    const issuer = await newIssuer();
    const request = {
      holderDid: HOLDER_DID,
      email: "alice@example.com",
      subjectHost: issuer.hostId,
    };
    await expect(
      sdk.issueEmailBindingVc(issuer, ISSUER_DID, request, seedSigner)
    ).rejects.toThrow();

    sdk.setRequestHandler(() => true);
    const issued = await sdk.issueEmailBindingVc(
      issuer,
      ISSUER_DID,
      request,
      () => "00".repeat(64)
    );
    const verification = await sdk.verifyVc(issued.credential);
    expect(verification.verified).toBe(false);
  });
});
