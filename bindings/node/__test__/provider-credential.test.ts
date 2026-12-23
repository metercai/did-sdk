import { readFileSync } from "node:fs";

import { describe, expect, test } from "vitest";

import { DidSdk } from "../wrapper.js";

const FIXTURE = JSON.parse(
  readFileSync(
    new URL(
      "../../../tests/vectors/service_identity_binding_fixture.json",
      import.meta.url
    ),
    "utf8"
  )
);

describe("provider credential verification", () => {
  test("verifies a ServiceIdentityBinding fixture and its validity window", () => {
    DidSdk.verifyServiceIdentityBinding(FIXTURE);
    expect(DidSdk.isServiceIdentityBindingActive(FIXTURE, 1_700_000_001n)).toBe(
      true
    );
    expect(DidSdk.isServiceIdentityBindingActive(FIXTURE, 1_800_000_001n)).toBe(
      false
    );
  });

  test("rejects tampered ServiceIdentityBinding claims", () => {
    const tampered = {
      ...FIXTURE,
      claims: { ...FIXTURE.claims, binding_id: "binding-tampered" },
    };
    expect(() => DidSdk.verifyServiceIdentityBinding(tampered)).toThrow();
  });
});
