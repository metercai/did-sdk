import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, test } from "vitest";

import { DidSdk } from "../wrapper.js";

const VECTORS = JSON.parse(
  readFileSync(
    new URL("../../../tests/vectors/signing_vectors.json", import.meta.url),
    "utf8"
  )
);

const tempDirs: string[] = [];
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "did-sdk-node-"));
  tempDirs.push(dir);
  return dir;
}

afterAll(() => {
  for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true });
});

describe("golden vectors", () => {
  test("issued_vc_v1", () => {
    for (const vector of VECTORS.issued_vc_v1) {
      const input = vector.input;
      const output = DidSdk.issuedVcV1Bytes(
        input.issuer_did,
        input.subject_did,
        input.vc_type,
        input.vc_hash
      );
      expect(output.toString("utf8")).toBe(vector.expected_bytes_utf8);
    }
  });

  test("vp_v1", () => {
    for (const vector of VECTORS.vp_v1) {
      const input = vector.input;
      const output = DidSdk.vpV1Bytes(
        input.holder,
        input.challenge,
        input.domain,
        input.vc_hashes
      );
      expect(output.toString("utf8")).toBe(vector.expected_bytes_utf8);
    }
  });

  test("gateway_access_v1", () => {
    for (const vector of VECTORS.gateway_access_v1) {
      const input = vector.input;
      const output = DidSdk.gatewayAccessV1Bytes(
        input.did,
        input.agent_email,
        input.challenge
      );
      expect(output.toString("utf8")).toBe(vector.expected_bytes_utf8);
    }
  });

  test("provider_credential_claims_v1", () => {
    for (const vector of VECTORS.provider_credential_claims_v1) {
      const output = DidSdk.providerCredentialClaimsV1Bytes(
        vector.input.profile,
        vector.input.claims
      );
      expect(output.toString("utf8")).toBe(vector.expected_bytes_utf8);
    }
  });

  test("anchor_host_evidence_v1", () => {
    for (const vector of VECTORS.anchor_host_evidence_v1) {
      const output = DidSdk.anchorHostEvidenceV1Bytes(
        vector.input.profile,
        vector.input.claims
      );
      expect(output.toString("utf8")).toBe(vector.expected_bytes_utf8);
    }
  });

  test("vp_sd_v1", () => {
    for (const vector of VECTORS.vp_sd_v1) {
      const input = vector.input;
      const output = DidSdk.vpSdV1Bytes(
        input.holder,
        input.challenge,
        input.domain,
        input.disclosures_hash,
        input.vc_hashes
      );
      expect(output.toString("utf8")).toBe(vector.expected_bytes_utf8);
    }
  });

  test("governance signing inputs", () => {
    expect(
      DidSdk.participantRegistrationV1Bytes(
        7,
        "did:web:issuer.example.com",
        "5Operator",
        "Issuer",
        ["EmailGateway", "Warrant"],
        ["example.com"]
      ).toString("utf8")
    ).toBe(
      "ParticipantRegistration-v1\n7\ndid:web:issuer.example.com\n" +
        "5Operator\nIssuer\nEmailGateway,Warrant\nexample.com"
    );
    expect(DidSdk.operatorRotationV1Bytes(7, "5New", 9n).toString("utf8")).toBe(
      "OperatorRotation-v1\n7\n5New\n9"
    );
    expect(
      DidSdk.controllerDidRotationV1Bytes(7, "did:web:new", 9n).toString("utf8")
    ).toBe("ControllerDidRotation-v1\n7\ndid:web:new\n9");
    expect(
      DidSdk.delegationAuthorizationV1Bytes("h", "did:key:z", "op", 9n).toString(
        "utf8"
      )
    ).toBe("DelegationAuthorization-v1\nh\ndid:key:z\nop\n9");
  });

  test("fixed seed signature", () => {
    for (const vector of VECTORS.fixed_seed_signature) {
      const output = DidSdk.ed25519SignWithSeed(
        vector.seed_hex,
        Buffer.from(vector.payload_utf8, "utf8")
      );
      expect(output.toString("hex")).toBe(vector.expected_signature_hex);
    }
  });
});

describe("SDK roundtrip", () => {
  test("selective disclosure issue/store/VP", async () => {
    const sdk = new DidSdk({
      keyVaultScheme: "memory-keystore",
      keyVaultPassword: "p",
      vcStoragePath: tempDir(),
    });
    sdk.setRequestHandler(() => ({ approved: true }));
    await sdk.generateDidKey();
    const issued = await sdk.issueSelectiveVc(
      {
        type: "IDCardVC",
        idCardNumber: "123",
        name: "Alice",
        gender: "F",
        birthday: "1990-01-01",
      },
      ["name", "gender", "birthday"]
    );
    expect(issued.vc.credentialSubject._sd_alg).toBe("sha-256-v2");
    expect(issued.vc.credentialSubject.name).toBeUndefined();
    expect(issued.disclosures.length).toBe(3);
    const vcHash = await sdk.storeVcWithDisclosures(issued.vc, issued.disclosures);
    const bundle = await sdk.getVcWithDisclosures(vcHash);
    expect(bundle.disclosures.length).toBe(3);
    expect(await sdk.listDisclosableAttributes(vcHash)).toEqual([
      "birthday",
      "gender",
      "name",
    ]);
    const vp = await sdk.buildVpSelective(
      [{ credential: issued.vc, disclose: ["name"] }],
      "challenge",
      "example.com"
    );
    expect(vp.disclosures.length).toBe(1);
    expect(vp.disclosures[0][1]).toBe("name");
    expect(vp.proof.jws).toBeTruthy();
    const vpResult = await sdk.verifyVp(vp, "challenge");
    expect(vpResult.verified).toBe(true);
    expect(vpResult.disclosure_count).toBe(1);
    expect(vpResult.credential_disclosures[0][0][1]).toBe("name");
  });

  test("async API and local VC/VP flow", async () => {
    const sdk = new DidSdk({
      keyVaultScheme: "memory-keystore",
      keyVaultPassword: "test-password",
      vcStoragePath: tempDir(),
    });
    sdk.setRequestHandler(() => ({ approved: true }));
    expect(sdk.resolvedConfig().key_vault.scheme).toBe("memory-keystore");

    const did = await sdk.generateDidKey();
    expect(did.startsWith("did:key:z")).toBe(true);
    expect(sdk.resolveDidKey(did).length).toBe(32);

    const peer = await sdk.generateDidPeer("0");
    expect(peer.startsWith("did:peer:0")).toBe(true);
    expect(sdk.resolveDidPeer(peer).id).toBe(peer);

    const signature = await sdk.signWithDidKey(Buffer.from("hello"), {
      purpose: "test",
    });
    expect(signature.length).toBe(64);

    const record = await sdk.createDid();
    expect(record.did.startsWith("did:key:z")).toBe(true);
    expect(record.method).toBe("key");
    expect(sdk.resolveDid(record.did)?.did).toBe(record.did);

    const vc = await sdk.issueSelfAssertedVc({
      name: "Alice",
      type: "TestCredential",
    });
    expect(vc.issuer).toBe(record.did);
    expect(vc.proof).toBeTruthy();
    const vcHash = await sdk.storeVc(vc);
    expect((await sdk.getVc(vcHash))?.id).toBe(vc.id);
    expect((await sdk.listVcs()).length).toBe(1);

    const vp = await sdk.buildVp([vc], "challenge-1", "example.com");
    expect(vp.holder).toBe(record.did);
    expect(vp.proof.jws).toBeTruthy();

    const authorization = await sdk.signIssueAuthorization(
      record.did,
      "TestCredential",
      "a".repeat(64),
      1700000000n
    );
    expect(authorization.length).toBe(64);

    await sdk.removeVc(vcHash);
    expect(await sdk.getVc(vcHash)).toBeNull();
  });

  test("invalid VC maps to InvalidArgument", async () => {
    const sdk = new DidSdk({
      keyVaultScheme: "memory-keystore",
      keyVaultPassword: "test-password",
      vcStoragePath: tempDir(),
    });
    await expect(sdk.storeVc({ id: "nope" })).rejects.toMatchObject({
      code: "InvalidArgument",
    });
  });
});
