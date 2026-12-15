// The application JWT Enable Banking expects on every request: RS256, signed
// with the application's private key, `kid` set to the application id.
// https://enablebanking.com/docs/api/reference/#authentication

import { createPrivateKey, createSign } from "node:crypto";

export const JWT_ISSUER = "enablebanking.com";
export const JWT_AUDIENCE = "api.enablebanking.com";
/** Lifetime of one token: one hour, well within what the API accepts and longer than any run. */
export const JWT_TTL_SECONDS = 3600;

const b64url = (input) => Buffer.from(input).toString("base64url");

const PEM_BLOCK = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;
/** A 4096-bit RSA key in PEM is about 3.3 KB. Longer input is not searched for markers, which keeps the regex cheap. */
const MAX_PEM_LENGTH = 16 * 1024;

/**
 * Rebuilds a PEM whose line breaks were lost or changed on the way in (a
 * single-line input strips them on paste, or turns them into spaces). Takes
 * the body between the BEGIN/END markers, drops all whitespace, re-wraps the
 * base64 at 64 characters and puts each marker on its own line, keeping the
 * label as given. When several blocks are pasted, the private-key block is
 * used. A bare base64 body with no markers is read as PKCS#8
 * (PRIVATE KEY). Anything else is returned trimmed, for the parser to refuse.
 */
export function normalisePem(input) {
  const text = String(input);
  if (text.length > MAX_PEM_LENGTH) return text.trim();
  // Prefer a private-key block when several are pasted (a certificate too, say).
  const blocks = [...text.matchAll(PEM_BLOCK)];
  const match = blocks.find((b) => b[1].endsWith("PRIVATE KEY")) ?? blocks[0];
  let label;
  let body;
  if (match) {
    [, label, body] = match;
  } else {
    body = text;
    label = "PRIVATE KEY";
  }
  body = body.replace(/\s+/g, "");
  if (!match && !BASE64.test(body)) return text.trim();
  const lines = body.match(/.{1,64}/g) ?? [];
  return [`-----BEGIN ${label}-----`, ...lines, `-----END ${label}-----`, ""].join("\n");
}

/**
 * Parses a PEM private key and checks it is RSA. Line breaks in the PEM do
 * not matter (see normalisePem). Throws an Error that names the field and
 * never the value.
 */
export function loadPrivateKey(pem) {
  let key;
  try {
    key = createPrivateKey({ key: normalisePem(pem), format: "pem" });
  } catch {
    throw new Error("private_key is not a readable PEM private key");
  }
  if (key.asymmetricKeyType !== "rsa") {
    throw new Error("private_key must be an RSA key (RS256)");
  }
  return key;
}

/**
 * Signs a fresh application JWT. `now` is in seconds since the epoch
 * (injectable for tests).
 */
export function signAppJwt({ appId, privateKey, now = Math.floor(Date.now() / 1000) }) {
  const key = typeof privateKey === "string" ? loadPrivateKey(privateKey) : privateKey;
  const header = { typ: "JWT", alg: "RS256", kid: appId };
  const body = { iss: JWT_ISSUER, aud: JWT_AUDIENCE, iat: now, exp: now + JWT_TTL_SECONDS };
  const signingInput = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(body))}`;
  const signature = createSign("RSA-SHA256").update(signingInput).sign(key).toString("base64url");
  return `${signingInput}.${signature}`;
}
