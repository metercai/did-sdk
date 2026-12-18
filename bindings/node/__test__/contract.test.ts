import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, test } from "vitest";

import { DidSdk } from "../wrapper.js";

const VC_HASH = "blake2b:" + "a".repeat(64);

const tempDirs: string[] = [];
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "did-sdk-node-handler-"));
  tempDirs.push(dir);
  return dir;
}

function newSdk(): DidSdk {
  return new DidSdk({
    keyVaultScheme: "memory-keystore",
    keyVaultPassword: "p",
    vcStoragePath: tempDir(),
  });
}

afterAll(() => {
  for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true });
});

describe("request handler and verification APIs", () => {
  test("sync handler events, verify APIs and delegation", async () => {
    const sdk = newSdk();
    const events: any[] = [];
    sdk.setRequestHandler((event: any) => {
      events.push(event);
      if (event.type === "vc_issue") return { approved: true, reason: "ok" };
      if (event.type === "authorization_request") return { approved: true };
      return true;
    });

    const did = await sdk.generateDidKey();
    const vc = await sdk.issueSelfAssertedVc({
      type: "TestCredential",
      name: "Alice",
    });
    const vcResult = await sdk.verifyVc(vc);
    expect(vcResult.verified).toBe(true);
    expect(vcResult.reason).toBeNull();

    const malformed = structuredClone(vc);
    malformed.credentialSubject.claims.name = "Mallory";
    const badResult = await sdk.verifyVc(malformed);
    expect(badResult.verified).toBe(false);
    expect(badResult.reason).toBe("proof_invalid");

    const signature = await sdk.signWithDidKey(Buffer.from("hello"), {
      purpose: "challenge-demo",
      requestor: "relying-party",
    });
    expect(
      await sdk.verifyWithDid(did, Buffer.from("hello"), signature)
    ).toBe(true);

    const vp = await sdk.buildVp([vc], "challenge-1", "example.com");
    const vpResult = await sdk.verifyVp(vp, "challenge-1");
    expect(vpResult.verified).toBe(true);
    expect(vpResult.reason).toBeNull();
    expect(vpResult.credential_disclosures).toEqual([[]]);
    expect(vpResult.disclosure_count).toBe(0);

    const wrongChallenge = await sdk.verifyVp(vp, "other");
    expect(wrongChallenge.verified).toBe(false);
    expect(wrongChallenge.reason).toBe("challenge_mismatch");

    const timestamp = (1n << 32n) + 7n;
    const authorization = await sdk.signDelegationAuthorization(
      VC_HASH,
      "did:web:delegate.example.com",
      "5Operator",
      timestamp
    );
    expect(authorization.version).toBe(1);
    expect(authorization.timestamp).toBe(Number(timestamp));
    expect(authorization.signer_did).toBe(did);
    expect(authorization.signature).toHaveLength(64);

    expect(events.map((event) => event.type)).toEqual([
      "vc_issue",
      "challenge",
      "vp_request",
      "authorization_request",
    ]);
    expect(events[0].issuer).toBe(did);
    expect(events[0].credentialTypes).toContain("TestCredential");
    expect(events[0].credentialSubject.claims.name).toBe("Alice");
    expect(events[1].challenge).toBe("challenge-demo");
    expect(events[1].requestor).toBe("relying-party");
    expect(events[2].challenge).toBe("challenge-1");
    expect(events[2].credentialTypes).toEqual([
      "TestCredential",
      "VerifiableCredential",
    ]);
    expect(events[3].fields).toEqual(["DelegationAuthorization"]);
    expect(events[3].purpose).toBe("delegation");
    expect(events[3].requestor).toBe("did:web:delegate.example.com");
  });

  test("missing handler fails closed with ConfirmationUnavailable", async () => {
    const sdk = newSdk();
    await sdk.generateDidKey();
    await expect(
      sdk.issueSelfAssertedVc({ type: "TestCredential", name: "Alice" })
    ).rejects.toMatchObject({ code: "ConfirmationUnavailable" });
    await expect(
      sdk.signWithDidKey(Buffer.from("x"), { purpose: "test" })
    ).rejects.toMatchObject({ code: "ConfirmationUnavailable" });
  });

  test("handler rejection maps to UserRejected for both return forms", async () => {
    const sdk = newSdk();
    await sdk.generateDidKey();
    sdk.setRequestHandler(() => ({ approved: false, reason: "no" }));
    await expect(
      sdk.signWithDidKey(Buffer.from("x"), { purpose: "test" })
    ).rejects.toMatchObject({ code: "UserRejected" });
    sdk.setRequestHandler(() => false);
    await expect(
      sdk.issueSelfAssertedVc({ type: "TestCredential", name: "Alice" })
    ).rejects.toMatchObject({ code: "UserRejected" });
    sdk.setRequestHandler(() => true);
    expect(
      (await sdk.signWithDidKey(Buffer.from("x"), { purpose: "test" })).length
    ).toBe(64);
  });

  test("missing DID key maps to NotFound", async () => {
    const sdk = newSdk();
    sdk.setRequestHandler(() => true);
    await expect(
      sdk.signWithDid("did:key:zMissing", Buffer.from("x"), {
        purpose: "test",
      })
    ).rejects.toMatchObject({ code: "NotFound" });
  });

  test("u64 timestamps are accepted beyond u32", async () => {
    const timestamp = (1n << 32n) + 9n;
    expect(
      DidSdk.delegationAuthorizationV1Bytes(
        "blake2b:abc",
        "did:web:delegate.example.com",
        "5Operator",
        timestamp
      ).toString("utf8")
    ).toBe(
      "DelegationAuthorization-v1\n" +
        "blake2b:abc\n" +
        "did:web:delegate.example.com\n" +
        "5Operator\n" +
        `${timestamp}`
    );
    const sdk = newSdk();
    sdk.setRequestHandler(() => true);
    const did = await sdk.generateDidKey();
    const signature = await sdk.signIssueAuthorization(
      did,
      "TestCredential",
      "a".repeat(64),
      timestamp
    );
    expect(signature).toHaveLength(64);
    expect(() =>
      DidSdk.delegationAuthorizationV1Bytes(
        "blake2b:abc",
        "did:web:delegate.example.com",
        "5Operator",
        -1n
      )
    ).toThrow(/InvalidArgument/);
  });

  test("disclosure errors keep their stable code", async () => {
    const sdk = newSdk();
    sdk.setRequestHandler(() => true);
    await sdk.generateDidKey();
    const issued = await sdk.issueSelectiveVc(
      { type: "IDCardVC", name: "Alice", gender: "F" },
      ["name", "gender"]
    );
    await sdk.storeVcWithDisclosures(issued.vc, issued.disclosures);
    await expect(
      sdk.buildVpSelective(
        [{ credential: issued.vc, disclose: ["missing"] }],
        "challenge",
        "example.com"
      )
    ).rejects.toMatchObject({ code: "DisclosureMissing" });
  });
});
