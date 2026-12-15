// The application JWT Enable Banking expects on every request: RS256, signed
// with the application's private key, `kid` set to the application id.
// https://enablebanking.com/docs/api/reference/#authentication

import { createPrivateKey, createSign } from "node:crypto";

export const JWT_ISSUER = "enablebanking.com";
export const JWT_AUDIENCE = "api.enablebanking.com";
/** Lifetime of one token: one hour, well within what the API accepts and longer than any run. */
export const JWT_TTL_SECONDS = 3600;

const b64url = (input) => Buffer.from(input).toString("base64url");

/**
 * Parses a PEM private key and checks it is RSA. Throws an Error that names
 * the field and never the value.
 */
export function loadPrivateKey(pem) {
  let key;
  try {
    key = createPrivateKey({ key: pem, format: "pem" });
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
