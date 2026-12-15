import test from "node:test";
import assert from "node:assert/strict";
import { createVerify, generateKeyPairSync } from "node:crypto";
import { loadPrivateKey, signAppJwt } from "../lib/jwt.js";
import { APP_ID, PRIVATE_KEY, PUBLIC_KEY } from "./helpers.js";

const decode = (part) => JSON.parse(Buffer.from(part, "base64url").toString("utf8"));

test("signs an RS256 JWT with the Enable Banking claims", () => {
  const jwt = signAppJwt({ appId: APP_ID, privateKey: PRIVATE_KEY, now: 1_800_000_000 });
  const [h, b, s] = jwt.split(".");
  assert.deepEqual(decode(h), { typ: "JWT", alg: "RS256", kid: APP_ID });
  assert.deepEqual(decode(b), { iss: "enablebanking.com", aud: "api.enablebanking.com", iat: 1_800_000_000, exp: 1_800_003_600 });
  const ok = createVerify("RSA-SHA256").update(`${h}.${b}`).verify(PUBLIC_KEY, Buffer.from(s, "base64url"));
  assert.equal(ok, true);
});

test("exp is at most an hour after iat", () => {
  const { iat, exp } = decode(signAppJwt({ appId: APP_ID, privateKey: PRIVATE_KEY }).split(".")[1]);
  assert.ok(exp - iat <= 3600 && exp > iat);
});

test("loadPrivateKey refuses garbage and non-RSA keys without echoing them", () => {
  assert.throws(() => loadPrivateKey("not a key s3cret"), (err) => !err.message.includes("s3cret") && /private_key/.test(err.message));
  const ec = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ type: "pkcs8", format: "pem" });
  assert.throws(() => loadPrivateKey(ec), /RSA/);
});
