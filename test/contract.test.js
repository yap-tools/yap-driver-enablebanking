// Loads the driver definition through yap-core's own structural validator,
// the check `yap driver add` and server boot run. Dev-only: the driver never
// imports yap-core. Point YAP_CORE_DIR at a built yap-core checkout (default
// ../yap-core); the test is skipped when none is found.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import def from "../index.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const coreDir = process.env.YAP_CORE_DIR ?? path.resolve(here, "../../yap-core");
const registry = path.join(coreDir, "dist/core/drivers/registry.js");

test("driver definition passes yap-core structural validation", { skip: !existsSync(registry) && `no yap-core build at ${coreDir}` }, async () => {
  const { validateDriverDefinition } = await import(registry);
  const d = validateDriverDefinition(def);
  assert.equal(d.name, "enablebanking");
  assert.equal(d.api, 1);
  assert.equal(d.egress, true);
  assert.deepEqual(d.writes, { files: true });
  assert.deepEqual(Object.keys(d.actions).sort(), ["aspsps", "balances", "create_session", "session", "start_auth", "transactions"]);
});

test("package.json declares driverApi 1", async () => {
  const { readFile } = await import("node:fs/promises");
  const pkg = JSON.parse(await readFile(path.resolve(here, "../package.json"), "utf8"));
  assert.equal(pkg.yap.driverApi, 1);
  assert.equal(pkg.type, "module");
});
