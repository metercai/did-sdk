import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, test } from "vitest";

import { DidSdk } from "../wrapper.js";

const VC_HASH = "blake2b:" + "a".repeat(64);
const VALID_OPERATOR = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";
const WRAPPER_PATH = fileURLToPath(new URL("../wrapper.js", import.meta.url));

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
      VALID_OPERATOR,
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
    expect(events[0].claims.name).toBe("Alice");
    expect(events[0].disclosures).toEqual([]);
    expect(events[0].anchorId).toBeUndefined();
    expect(events[0].anchorIntent).toBeUndefined();
    expect(events[0].anchorPayloadHash).toBeUndefined();
    expect(events[1].challenge).toBeUndefined();
    expect(events[1].signerDid).toBe(did);
    expect(events[1].purpose).toBe("challenge-demo");
    expect(events[1].payloadSummary).toBe("");
    expect(events[1].messageDigest).toBe(
      "324dcf027dd4a30a932c441f365a25e86b173defa4b8e58948253471b81b72cf"
    );
    expect(events[1].messageLen).toBe(5);
    expect(events[1].requestor).toBe("relying-party");
    expect(events[2].holder).toBe(did);
    expect(events[2].challenge).toBe("challenge-1");
    expect(events[2].domain).toBe("example.com");
    expect(events[2].credentialTypes).toEqual([
      "TestCredential",
      "VerifiableCredential",
    ]);
    expect(events[2].credentials[0].id).toBe(vc.id);
    expect(events[2].disclosures).toEqual([]);
    expect(events[3].fields).toEqual(["DelegationAuthorization"]);
    expect(events[3].purpose).toBe("delegation");
    expect(events[3].requestor).toBe("did:web:delegate.example.com");
    expect(events[3].values).toEqual({
      version: 1,
      signer_did: did,
      vc_hash: VC_HASH,
      delegate_did: "did:web:delegate.example.com",
      delegate_operator: VALID_OPERATOR,
      timestamp: Number(timestamp),
    });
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

  test("handler exceptions and invalid returns reject without aborting", async () => {
    const sdk = newSdk();
    await sdk.generateDidKey();
    const handlers: any[] = [
      () => {
        throw new Error("boom");
      },
      () => undefined,
      () => Promise.resolve(true),
      () => 1n,
      () => ({ approved: "yes" }),
      () => ({ approved: true, reason: 1n }),
      () => ({
        get approved() {
          throw new Error("getter");
        },
      }),
    ];
    for (const handler of handlers) {
      sdk.setRequestHandler(handler);
      await expect(
        sdk.signWithDidKey(Buffer.from("x"), { purpose: "failure-test" })
      ).rejects.toMatchObject({ code: "SigningFailed" });
    }

    // A valid decision with an explicitly absent reason is still accepted.
    sdk.setRequestHandler((() => ({ approved: true, reason: null })) as any);
    expect(
      (
        await sdk.signWithDidKey(Buffer.from("x"), {
          purpose: "null-reason",
        })
      ).length
    ).toBe(64);
  });

  test("default signing purpose is sign and request carries data", async () => {
    const sdk = newSdk();
    const events: any[] = [];
    sdk.setRequestHandler((event: any) => {
      events.push(event);
      return true;
    });
    const did = await sdk.generateDidKey();

    await sdk.signWithDidKey(Buffer.from("x"));
    expect(events).toHaveLength(1);
    expect(events[0].type).toBe("challenge");
    expect(events[0].signerDid).toBe(did);
    expect(events[0].purpose).toBe("sign");
    expect(events[0].payloadSummary).toBe("");
    expect(events[0].messageDigest).toBe(
      "d161d71145abeec5ef15abcf0459cec60a27321e2f0ac0ef7ace5254f5944476"
    );
    expect(events[0].messageLen).toBe(1);
    expect(events[0].requestor ?? null).toBeNull();
    expect(events[0].challenge).toBeUndefined();
  });

  test("registerDidDocument restores did:peer:1 document cache", async () => {
    const sdk = newSdk();
    const peer = await sdk.generateDidPeer("1");
    const document = sdk.resolveDidPeer(peer);

    const fresh = newSdk();
    expect(() => fresh.resolveDidPeer(peer)).toThrow();
    fresh.registerDidDocument(document);
    expect(fresh.resolveDidPeer(peer).id).toBe(peer);
  });

  test("constructor, overrides and static methods have stable error codes", () => {
    let unknownError: any;
    try {
      new DidSdk({ keyVaultPasswrod: "x" } as any);
    } catch (error) {
      unknownError = error;
    }
    expect(unknownError?.code).toBe("InvalidArgument");
    expect(String(unknownError?.message)).toContain("unknown DidSdk override");

    let constructorError: any;
    try {
      new DidSdk({
        keyVaultScheme: "bogus",
        keyVaultPassword: "p",
        vcStoragePath: tempDir(),
      });
    } catch (error) {
      constructorError = error;
    }
    expect(constructorError?.code).toBe("DidSdkError");

    let staticError: any;
    try {
      DidSdk.ed25519SignWithSeed("zz", Buffer.from("x"));
    } catch (error) {
      staticError = error;
    }
    expect(staticError?.code).toBe("InvalidArgument");
  });

  test("wrapper preserves constructor identity and subclassing", () => {
    const sdk = newSdk();
    expect(sdk.constructor).toBe(DidSdk);
    expect(sdk).toBeInstanceOf(DidSdk);

    class SubSdk extends DidSdk {}
    const sub = new SubSdk({
      keyVaultScheme: "memory-keystore",
      keyVaultPassword: "p",
      vcStoragePath: tempDir(),
    });
    expect(sub).toBeInstanceOf(SubSdk);
    expect(sub).toBeInstanceOf(DidSdk);
    expect(sub.constructor).toBe(SubSdk);
    expect(typeof sub.generateDidKey).toBe("function");
  });

  test("an installed handler does not keep the Node event loop alive", () => {
    const dir = tempDir();
    const script = join(dir, "handler-exit.cjs");
    writeFileSync(
      script,
      `
const { DidSdk } = require(${JSON.stringify(WRAPPER_PATH)});
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "did-sdk-exit-"));
  const sdk = new DidSdk({
    keyVaultScheme: "memory-keystore",
    keyVaultPassword: "p",
    vcStoragePath: dir,
  });
  sdk.setRequestHandler(() => true);
  await sdk.generateDidKey();
  await sdk.signWithDidKey(Buffer.from("x"), { purpose: "exit-test" });
  fs.rmSync(dir, { recursive: true, force: true });
  console.log("handler-exit-ok");
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
`
    );
    const result = spawnSync(process.execPath, [script], {
      encoding: "utf8",
      timeout: 15000,
    });
    expect(result.error).toBeUndefined();
    expect(result.status).toBe(0);
    expect(result.stdout).toContain("handler-exit-ok");
  });
});
