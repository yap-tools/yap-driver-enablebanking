import test from "node:test";
import assert from "node:assert/strict";
import def from "../index.js";
import { CONFIG, fakeEgress } from "./helpers.js";

test("accepts a full config and the MCP-authoring placeholder for the key", () => {
  def.validateConfig(CONFIG);
  def.validateConfig({ app_id: "abc", private_key: "placeholder" });
});

test("refuses missing fields and any field beyond app_id and private_key", () => {
  assert.throws(() => def.validateConfig(null), /object/);
  assert.throws(() => def.validateConfig({ private_key: "x" }), /app_id/);
  assert.throws(() => def.validateConfig({ app_id: "a" }), /private_key/);
  assert.throws(() => def.validateConfig({ ...CONFIG, api_base: "https://evil.example" }), /api_base/);
});

test("validation errors never echo the key", () => {
  try {
    def.validateConfig({ app_id: "", private_key: "SECRETKEY" });
  } catch (err) {
    assert.ok(!err.message.includes("SECRETKEY"));
  }
});

test("schema examples pass validateConfig and the secret is bound to app_id", () => {
  for (const example of def.configSchema.jsonSchema.examples) def.validateConfig(example);
  assert.deepEqual(def.configSchema.secrets.map((s) => s.path), ["private_key"]);
  assert.deepEqual(def.configSchema.secrets[0].boundTo, ["app_id"]);
});

test("validateConfigOnline calls GET /application with a signed JWT", async () => {
  const egress = fakeEgress([["GET", "/application", () => ({ body: { name: "app" } })]]);
  await def.validateConfigOnline(CONFIG, egress);
  assert.equal(egress.calls[0].url.origin, "https://api.enablebanking.com");
  assert.match(egress.calls[0].init.headers.Authorization, /^Bearer [\w-]+\.[\w-]+\.[\w-]+$/);
});

test("validateConfigOnline reports a refused key without the key", async () => {
  const egress = fakeEgress([["GET", "/application", () => ({ status: 401, body: { message: "bad jwt" } })]]);
  await assert.rejects(def.validateConfigOnline(CONFIG, egress), (err) => /refused/.test(err.message) && !err.message.includes("PRIVATE"));
  await assert.rejects(def.validateConfigOnline({ app_id: "a", private_key: "nope" }, egress), /private_key is not a readable PEM/);
});
