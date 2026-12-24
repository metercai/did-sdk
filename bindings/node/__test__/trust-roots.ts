import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/** Public chain-owner fixture root used only to first-provision test Hosts. */
export const TEST_TRUST_ROOT_DID =
  "did:key:z6MktULudTtAsAhRegYPiZ6631RV3viv12qd4GQF8z1xB22S";

/** Create a dedicated first-provisioning trust-roots file with one valid test root. */
export function trustRootsFile(): string {
  const path = join(
    mkdtempSync(join(tmpdir(), "did-sdk-host-trust-roots-")),
    "trust-roots.json"
  );
  writeFileSync(path, JSON.stringify([TEST_TRUST_ROOT_DID]));
  return path;
}
