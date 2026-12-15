// Test doubles: an RSA key, a scripted egress that records every request,
// and a RunContext shaped like Yap's. No real network anywhere.

import { generateKeyPairSync } from "node:crypto";

export const { privateKey: PRIVATE_KEY_OBJ, publicKey: PUBLIC_KEY } = generateKeyPairSync("rsa", { modulusLength: 2048 });
export const PRIVATE_KEY = PRIVATE_KEY_OBJ.export({ type: "pkcs8", format: "pem" });
export const APP_ID = "11111111-2222-3333-4444-555555555555";
export const CONFIG = { app_id: APP_ID, private_key: PRIVATE_KEY };

/**
 * routes: array of [method, pathname, handler] where handler(url, init)
 * returns { status?, body } (body an object, serialized as JSON).
 */
export function fakeEgress(routes) {
  const calls = [];
  const egress = {
    calls,
    async fetch(url, init) {
      const u = new URL(url);
      calls.push({ url: u, init });
      const route = routes.find(([method, path]) => method === init.method && (path instanceof RegExp ? path.test(u.pathname) : path === u.pathname));
      if (!route) throw new Error(`unexpected request ${init.method} ${u.pathname}`);
      const { status = 200, body = {} } = await route[2](u, init);
      const text = typeof body === "string" ? body : JSON.stringify(body);
      return { status, headers: { get: () => null }, body: null, text: async () => text };
    },
    async connect() {
      throw new Error("connect not expected");
    },
    async assertPublic() {},
    async dispose() {},
  };
  return egress;
}

export class FailError extends Error {
  constructor(message, code = "invalid_request") {
    super(message);
    this.code = code;
  }
}

export function fakeCtx({ action, params = {}, egress, config = CONFIG }) {
  const logs = [];
  const files = [];
  const ctx = {
    config,
    action,
    params,
    egress,
    reader: null,
    writer: {
      async writeFile({ name, mimeType, bytes }) {
        const text = typeof bytes === "string" ? bytes : Buffer.from(bytes).toString("utf8");
        const id = `file-${files.length + 1}`;
        files.push({ id, name, mimeType, text });
        return { id, ref: `file://${id}`, name, mimeType, size: Buffer.byteLength(text), status: "ready", createdAt: new Date().toISOString() };
      },
      async createItems() {
        throw new Error("not expected");
      },
      async updateItems() {
        throw new Error("not expected");
      },
    },
    pinned: [],
    signal: new AbortController().signal,
    log: (m) => logs.push(m),
    fail: (message, code) => new FailError(message, code),
  };
  return { ctx, logs, files };
}

/** True when `value`, serialized, contains any secret material. */
export function leaksSecret(value, egress) {
  const text = typeof value === "string" ? value : JSON.stringify(value);
  const jwts = (egress?.calls ?? []).map((c) => c.init.headers.Authorization.replace("Bearer ", ""));
  const keyBody = PRIVATE_KEY.split("\n")[1];
  return text.includes(keyBody) || jwts.some((jwt) => text.includes(jwt) || text.includes(jwt.split(".")[2]));
}
