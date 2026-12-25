import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, test } from "vitest";

import { TEST_TRUST_ROOT_DID, trustRootsFile } from "./trust-roots.js";

import { HostRuntime } from "../wrapper.js";

function hostHome(): string {
  return mkdtempSync(join(tmpdir(), "did-sdk-host-"));
}

describe("HostRuntime", () => {
  test("initializes an explicit Host and exposes signing helpers", async () => {
    const runtime = await HostRuntime.initializeMain(hostHome(), { storeRoot: mkdtempSync(join(tmpdir(), "did-sdk-host-store-")), password: "did-sdk-host-store-password" }, trustRootsFile());

    expect(runtime.hostId).toMatch(/^did:key:z6Mk/);
    expect(runtime.hostHome.length).toBeGreaterThan(0);
    expect(runtime.isMain).toBe(true);
    expect((runtime as any).hostDid).toBeUndefined();
    expect((runtime as any).rotate).toBeUndefined();

    const hostRef = runtime.hostRef();
    expect(Object.keys(hostRef).sort()).toEqual(["host_id", "host_key_binding_hash"]);
    expect(hostRef.host_id).toBe(runtime.hostId);

    const info = runtime.info();
    expect(info.host_id).toBe(runtime.hostId);
    expect(info.host_ref).toEqual(hostRef);
    expect(info.is_main).toBe(true);

    expect(runtime.signCurrent(Buffer.from("hello")).length).toBe(64);

    const proof = runtime.signExecution(
      "test.execution",
      Buffer.from("payload")
    );
    expect(proof.profile).toBe("host.execution-proof/v2");
    expect(proof.purpose).toBe("test.execution");
    expect(proof.host_id).toBe(runtime.hostId);
    expect(proof.host_key_binding_hash).toBe(hostRef.host_key_binding_hash);
    expect(proof.host_did).toBeUndefined();
    expect(proof.generation).toBeUndefined();
  });

  test("opening a missing Host home fails instead of creating a Host", async () => {
    await expect(
      HostRuntime.openMain(join(tmpdir(), `missing-host-${process.pid}`))
    ).rejects.toMatchObject({ code: "DidSdkError" });
  });

  test("has no HostKeyBinding rotation API", async () => {
    const runtime = await HostRuntime.initializeMain(hostHome(), { storeRoot: mkdtempSync(join(tmpdir(), "did-sdk-host-store-")), password: "did-sdk-host-store-password" }, trustRootsFile());
    expect((runtime as any).rotate).toBeUndefined();
    expect(runtime.hostId).toBe(runtime.hostRef().host_id);
  });

  test("child sessions inherit identity without main rotation rights", async () => {
    const parent = await HostRuntime.initializeMain(hostHome(), { storeRoot: mkdtempSync(join(tmpdir(), "did-sdk-host-store-")), password: "did-sdk-host-store-password" }, trustRootsFile());
    const session = parent.issueChildSession();
    expect(Buffer.isBuffer(session)).toBe(true);

    const child = HostRuntime.fromChildSession(session);
    expect(child.hostId).toBe(parent.hostId);
    expect(child.hostRef()).toEqual(parent.hostRef());
    expect(child.isMain).toBe(false);

    const proof = child.signExecution(
      "test.child",
      Buffer.from("payload")
    );
    expect(proof.host_id).toBe(parent.hostId);
    expect((child as any).rotate).toBeUndefined();
  });

  test("accepts HostBinding claims and signs HostIdentityAnchor claims", async () => {
    const host = await HostRuntime.initializeMain(hostHome(), { storeRoot: mkdtempSync(join(tmpdir(), "did-sdk-host-store-")), password: "did-sdk-host-store-password" }, trustRootsFile());
    const hostRef = host.hostRef();
    const claims = {
      issuer: "did:key:z6MkTestAuthority",
      subject_kind: "address",
      subject_id: "alice@example.com",
      host_id: host.hostId,
      role: null,
      scope: null,
      workspace: null,
      valid_from: 1_700_000_000,
      valid_until: null,
      binding_state: "active",
      initial_host_key_binding_hash: hostRef.host_key_binding_hash,
      issuer_host: hostRef,
    };

    const acceptance = host.acceptPrincipalHostBinding(claims);
    expect(acceptance.purpose).toBe("host.principal-binding.accept");
    expect(acceptance.host_id).toBe(host.hostId);
    expect(acceptance.host_key_binding_hash).toBe(
      hostRef.host_key_binding_hash
    );
    expect(acceptance.host_did).toBeUndefined();
    expect(acceptance.generation).toBeUndefined();
    expect((host as any).signHostIdentityAnchorUpdate).toBeUndefined();
    expect(() => host.signInitialHostIdentityAnchor([])).toThrow();
  });

  test("reads and replaces the Host trust-root set", async () => {
    const runtime = await HostRuntime.initializeMain(
      hostHome(),
      {
        storeRoot: mkdtempSync(join(tmpdir(), "did-sdk-host-store-")),
        password: "did-sdk-host-store-password",
      },
      trustRootsFile()
    );
    expect(await runtime.trustRoots()).toEqual([TEST_TRUST_ROOT_DID]);

    const replacement =
      "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd";
    await runtime.replaceTrustRoots([replacement]);
    expect(await runtime.trustRoots()).toEqual([replacement]);
  });
});
