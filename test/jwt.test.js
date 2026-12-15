import test from "node:test";
import assert from "node:assert/strict";
import { createVerify, generateKeyPairSync } from "node:crypto";
import { loadPrivateKey, signAppJwt } from "../lib/jwt.js";
import { APP_ID, PRIVATE_KEY, PRIVATE_KEY_OBJ, PUBLIC_KEY } from "./helpers.js";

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

// Yap's secret form is a single-line input: a pasted PEM can arrive with its
// line breaks removed, turned into spaces, or as CRLF.
const pemVariants = {
  original: PRIVATE_KEY,
  "newlines removed": PRIVATE_KEY.replace(/\n/g, ""),
  "newlines as spaces": PRIVATE_KEY.replace(/\n/g, " ").trim(),
  CRLF: PRIVATE_KEY.replace(/\n/g, "\r\n"),
  "stray whitespace": `  \n\t${PRIVATE_KEY}\n \n`,
};

for (const [name, pem] of Object.entries(pemVariants)) {
  test(`loadPrivateKey reads a PEM with ${name}`, () => {
    const key = loadPrivateKey(pem);
    assert.equal(key.asymmetricKeyType, "rsa");
    assert.ok(key.equals(PRIVATE_KEY_OBJ));
  });
}

test("loadPrivateKey reads a PKCS#1 (RSA PRIVATE KEY) PEM on one line", () => {
  const pkcs1 = PRIVATE_KEY_OBJ.export({ type: "pkcs1", format: "pem" });
  assert.match(pkcs1, /BEGIN RSA PRIVATE KEY/);
  assert.ok(loadPrivateKey(pkcs1.replace(/\n/g, " ")).equals(PRIVATE_KEY_OBJ));
});

test("loadPrivateKey reads a bare base64 PKCS#8 body without markers", () => {
  const body = PRIVATE_KEY.split("\n").filter((l) => l && !l.startsWith("-----")).join("");
  assert.ok(loadPrivateKey(body).equals(PRIVATE_KEY_OBJ));
});

test("loadPrivateKey refuses a public key, with or without line breaks", () => {
  const pub = PUBLIC_KEY.export({ type: "spki", format: "pem" });
  for (const pem of [pub, pub.replace(/\n/g, "")]) {
    assert.throws(() => loadPrivateKey(pem), /^Error: private_key is not a readable PEM private key$/);
  }
});

test("loadPrivateKey refuses a one-line non-RSA key as non-RSA", () => {
  const ec = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ type: "pkcs8", format: "pem" });
  assert.throws(() => loadPrivateKey(ec.replace(/\n/g, "")), /must be an RSA key/);
});

test("loadPrivateKey refuses garbage between markers without echoing it", () => {
  const junk = "-----BEGIN PRIVATE KEY----- s3cretjunk -----END PRIVATE KEY-----";
  assert.throws(() => loadPrivateKey(junk), (err) => !err.message.includes("s3cret") && /not a readable PEM/.test(err.message));
});

test("loadPrivateKey picks the private-key block when a public key is pasted before it", () => {
  const pub = PUBLIC_KEY.export({ type: "spki", format: "pem" });
  assert.ok(loadPrivateKey(`${pub}${PRIVATE_KEY}`.replace(/\n/g, " ")).equals(PRIVATE_KEY_OBJ));
});

test("loadPrivateKey refuses oversized input quickly", () => {
  const started = Date.now();
  assert.throws(() => loadPrivateKey("-----BEGIN PRIVATE KEY-----".repeat(20_000)), /not a readable PEM/);
  assert.ok(Date.now() - started < 1000);
});
