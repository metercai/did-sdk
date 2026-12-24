import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, test } from "vitest";

import { trustRootsFile } from "./trust-roots.js";

import { DidSdk, HostRuntime, TrustAnchorStore } from "../wrapper.js";

const SEED = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const SIGNER_DID = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd";
const EMAIL = "alice@example.com";
const DID = "did:key:z6MkTestDid";
const ISSUER_DID = "did:key:z6MkTestIssuer";
const EMAIL_BINDING_PROFILE = "anchor.email-binding/v2";
const KEY_AGREEMENT_PUBLIC_KEY =
  "foWHoS3zKhJZPeXs5xtCqo157CAUMFqFKcMatb_uuhg";
const EMAIL_BINDING_PAYLOAD_HASH =
  "blake2b:458cca605f7cd490bed7707f79c839f9c1adcb423e4ce21c9f90b88901d99310";

function anchorRecord(): Record<string, unknown> {
  return {
    anchor_id: "anchor:ffi-g8",
    anchor_type: { kind: "IssuedVc" },
    submitter_id: 1,
    issuer_did: "did:web:issuer.example",
    delegated_by_did: null,
    payload_hash: "blake2b:abc",
    revoked: false,
    created_at: 1,
    valid_until: 0,
    subject: null,
    public_payload: null,
    service_id: null,
    profile: null,
    issuer_host: null,
    issuer_host_proof: null,
    subject_host: null,
  };
}

function g8Fixture() {
  const anchor = anchorRecord();
  const anchorJson = JSON.stringify(anchor);
  const nonce = "bm9uY2U";
  const attestedAt = 1_700_000_000;
  const input = `AnchorAttestation-v1\n${nonce}\n${attestedAt}\n${anchorJson}`;
  const signature = DidSdk.ed25519SignWithSeed(SEED, Buffer.from(input));
  const attested = {
    anchor_json: anchorJson,
    proof: {
      version: 1,
      nonce,
      attested_at: attestedAt,
      signer: SIGNER_DID,
      signature: signature.toString("hex"),
    },
  };
  return { attested, nonce };
}

describe("anchor verification helpers", () => {
  test("verifies a signer-pinned G8 attestation", () => {
    const { attested, nonce } = g8Fixture();

    const record = DidSdk.verifyAttestedAnchor(
      attested,
      "anchor:ffi-g8",
      nonce,
      SIGNER_DID
    );
    expect(record.anchor_id).toBe("anchor:ffi-g8");
    expect(() =>
      DidSdk.verifyAttestedAnchor(attested, "anchor:ffi-g8", "other", SIGNER_DID)
    ).toThrow();
  });

  test("TrustAnchorStore verifies by source and supports removals", () => {
    const { attested, nonce } = g8Fixture();
    const store = new TrustAnchorStore();
    store.insertSigner("source-a", SIGNER_DID);
    expect(store.signers("source-a")).toEqual([SIGNER_DID]);

    const record = store.verifyAttestedAnchor(
      "source-a",
      attested,
      "anchor:ffi-g8",
      nonce
    );
    expect(record.anchor_id).toBe("anchor:ffi-g8");
    expect(
      store.verifyAttestedAnchorWithSigner(
        "source-a",
        SIGNER_DID,
        attested,
        "anchor:ffi-g8",
        nonce
      ).anchor_id
    ).toBe("anchor:ffi-g8");

    expect(store.removeSigner("source-a", SIGNER_DID)).toBe(true);
    expect(() =>
      store.verifyAttestedAnchor("source-a", attested, "anchor:ffi-g8", nonce)
    ).toThrow();
  });

  test("verifies an EmailBinding hosted-anchor claim", async () => {
    const host = await HostRuntime.initializeMain(
      mkdtempSync(join(tmpdir(), "did-sdk-anchor-")),
      { storeRoot: mkdtempSync(join(tmpdir(), "did-sdk-host-store-")), password: "did-sdk-host-store-password" },
      trustRootsFile()
    );
    const issuerHost = host.hostRef();
    const claims = {
      anchor_type: { kind: "EmailBinding" },
      issuer_did: ISSUER_DID,
      payload_hash: EMAIL_BINDING_PAYLOAD_HASH,
      subject: { kind: "Email", value: EMAIL },
      subject_host: host.hostId,
      service_id: "service:test",
      delegated_by_did: null,
      public_payload: {
        did: DID,
        keyAgreementPublicKey: KEY_AGREEMENT_PUBLIC_KEY,
      },
      issuer_host: issuerHost,
    };
    const input = DidSdk.anchorHostEvidenceV1Bytes(
      EMAIL_BINDING_PROFILE,
      claims
    );
    const proof = host.signExecution("anchor.email-binding.issue", input);
    const anchor = {
      ...anchorRecord(),
      anchor_id: "anchor:hosted-ffi",
      anchor_type: { kind: "EmailBinding" },
      issuer_did: ISSUER_DID,
      payload_hash: EMAIL_BINDING_PAYLOAD_HASH,
      subject: { kind: "Email", value: EMAIL },
      service_id: "service:test",
      profile: EMAIL_BINDING_PROFILE,
      public_payload: {
        did: DID,
        keyAgreementPublicKey: KEY_AGREEMENT_PUBLIC_KEY,
      },
      issuer_host: issuerHost,
      issuer_host_proof: proof,
      subject_host: host.hostId,
    };
    const context = {
      kind: "EmailBinding",
      did: DID,
      email: EMAIL,
      key_agreement_public_key: KEY_AGREEMENT_PUBLIC_KEY,
    };

    DidSdk.verifyHostedAnchorClaim(anchor, context);
    expect(() =>
      DidSdk.verifyHostedAnchorClaim(
        { ...anchor, issuer_host_proof: null },
        context
      )
    ).toThrow();
  });
});
