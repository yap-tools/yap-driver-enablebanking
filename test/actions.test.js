import test from "node:test";
import assert from "node:assert/strict";
import def, { INLINE_MAX_BYTES, INLINE_MAX_POSTINGS, bookingDate, compactTimestamp, shortUid, summarizeTransaction, validDate } from "../index.js";
import { FailError, fakeCtx, fakeEgress, leaksSecret } from "./helpers.js";

const run = (action, params, routes) => {
  const egress = fakeEgress(routes);
  const { ctx, logs, files } = fakeCtx({ action, params, egress });
  return { egress, logs, files, result: def.run(ctx) };
};

const ACCOUNT = "07a5f1d2-8c3b-4e1a-9f00-aaaaaaaaaaaa";

test("every request goes to the pinned API base with a Bearer JWT", async () => {
  const { egress, result } = run("aspsps", { country: "dk" }, [
    ["GET", "/aspsps", () => ({ body: { aspsps: [{ name: "Danske Bank", country: "DK", maximum_consent_validity: 15552000, psu_types: ["business", "personal"] }] } })],
  ]);
  const out = await result;
  assert.deepEqual(out, {
    count: 1,
    aspsps: [{ name: "Danske Bank", country: "DK", psu_types: ["business", "personal"], maximum_consent_validity_days: 180 }],
  });
  const { url, init } = egress.calls[0];
  assert.equal(url.origin, "https://api.enablebanking.com");
  assert.equal(url.searchParams.get("country"), "DK");
  assert.match(init.headers.Authorization, /^Bearer /);
  assert.ok(!leaksSecret(out, egress));
});

test("start_auth posts the consent with a random state and the bank's maximum validity", async () => {
  let posted;
  const before = Date.now();
  const { egress, result } = run(
    "start_auth",
    { aspsp_name: "Danske Bank", aspsp_country: "DK", redirect_url: "https://example.com/cb" },
    [
      ["GET", "/aspsps", () => ({ body: { aspsps: [{ name: "Danske Bank", country: "DK", maximum_consent_validity: 15552000 }] } })],
      ["POST", "/auth", (_u, init) => {
        posted = JSON.parse(init.body);
        return { body: { url: "https://bank.example/consent", authorization_id: "auth-1", psu_id_hash: "h" } };
      }],
    ],
  );
  const out = await result;
  assert.equal(out.url, "https://bank.example/consent");
  assert.equal(out.authorization_id, "auth-1");
  assert.match(out.state, /^[0-9a-f-]{36}$/);
  assert.equal(posted.state, out.state);
  assert.deepEqual(posted.aspsp, { name: "Danske Bank", country: "DK" });
  assert.equal(posted.psu_type, "business");
  assert.equal(posted.redirect_url, "https://example.com/cb");
  const validMs = Date.parse(posted.access.valid_until) - before;
  assert.ok(validMs > 179 * 86400_000 && validMs <= 180 * 86400_000, `valid_until ${posted.access.valid_until}`);
  assert.equal(out.valid_until, posted.access.valid_until);
  assert.equal(egress.calls[1].init.headers["Content-Type"], "application/json");
});

test("start_auth takes an explicit valid_until and psu_type without looking up the bank", async () => {
  let posted;
  const { egress, result } = run(
    "start_auth",
    { aspsp_name: "Nordea", aspsp_country: "DK", redirect_url: "https://example.com/cb", valid_until: "2027-03-01", psu_type: "personal" },
    [["POST", "/auth", (_u, init) => ((posted = JSON.parse(init.body)), { body: { url: "u", authorization_id: "a" } })]],
  );
  await result;
  assert.equal(egress.calls.length, 1);
  assert.equal(posted.access.valid_until, "2027-03-01T23:59:59.000Z");
  assert.equal(posted.psu_type, "personal");
});

test("start_auth refuses bad params as agent-visible failures", async () => {
  const base = { aspsp_name: "X", aspsp_country: "DK", redirect_url: "https://e.com" };
  for (const [params, re] of [
    [{ ...base, aspsp_country: "DNK" }, /two-letter/],
    [{ ...base, redirect_url: "nope" }, /redirect_url/],
    [{ ...base, psu_type: "robot" }, /psu_type/],
    [{ ...base, valid_until: "soon" }, /valid_until/],
    [{ aspsp_country: "DK", redirect_url: "https://e.com" }, /aspsp_name is required/],
  ]) {
    await assert.rejects(run("start_auth", params, []).result, (err) => err instanceof FailError && re.test(err.message));
  }
  await assert.rejects(
    run("start_auth", base, [["GET", "/aspsps", () => ({ body: { aspsps: [] } })]]).result,
    (err) => err instanceof FailError && err.code === "not_found",
  );
});

test("create_session returns session, expiry and account summaries only", async () => {
  let posted;
  const { egress, result } = run("create_session", { code: "abc123" }, [
    ["POST", "/sessions", (_u, init) => {
      posted = JSON.parse(init.body);
      return {
        body: {
          session_id: "sess-1",
          access: { valid_until: "2027-06-01T00:00:00Z" },
          aspsp: { name: "Danske Bank", country: "DK" },
          psu_type: "business",
          accounts: [
            { uid: ACCOUNT, account_id: { iban: "DK5000400440116243" }, name: "Erhverv", currency: "DKK", identification_hash: "x" },
            { uid: "u2", account_id: { other: { identification: "1234", scheme_name: "BBAN" } }, currency: "EUR" },
          ],
        },
      };
    }],
  ]);
  const out = await result;
  assert.deepEqual(posted, { code: "abc123" });
  assert.deepEqual(out, {
    session_id: "sess-1",
    valid_until: "2027-06-01T00:00:00Z",
    aspsp: { name: "Danske Bank", country: "DK" },
    accounts: [
      { uid: ACCOUNT, iban: "DK5000400440116243", name: "Erhverv", currency: "DKK" },
      { uid: "u2", identification: "1234", scheme_name: "BBAN", currency: "EUR" },
    ],
  });
  assert.ok(!leaksSecret(out, egress));
});

test("create_session understands the older uid list + accounts_data shape", async () => {
  const out = await run("create_session", { code: "c" }, [
    ["POST", "/sessions", () => ({
      body: { session_id: "s", access: { valid_until: "v" }, accounts: ["u1"], accounts_data: [{ uid: "u1", account_id: { iban: "DK1" }, currency: "DKK" }] },
    })],
  ]).result;
  assert.deepEqual(out.accounts, [{ uid: "u1", iban: "DK1", currency: "DKK" }]);
});

test("session and balances hit the right paths, uids URL-encoded", async () => {
  const s = run("session", { session_id: "a/b" }, [
    ["GET", /^\/sessions\//, () => ({ body: { status: "AUTHORIZED", access: { valid_until: "2027-01-01" }, accounts: ["u1"] } })],
  ]);
  assert.deepEqual(await s.result, { status: "AUTHORIZED", valid_until: "2027-01-01", accounts: ["u1"] });
  assert.equal(s.egress.calls[0].url.pathname, "/sessions/a%2Fb");

  const b = run("balances", { account_uid: ACCOUNT }, [
    ["GET", `/accounts/${ACCOUNT}/balances`, () => ({ body: { balances: [{ balance_type: "CLBD", balance_amount: { amount: "10.00", currency: "DKK" } }] } })],
  ]);
  assert.deepEqual(await b.result, { balances: [{ balance_type: "CLBD", balance_amount: { amount: "10.00", currency: "DKK" } }] });
});

test("transactions follows continuation keys and stores one merged raw file", async () => {
  const pages = {
    "": { transactions: [{ entry_reference: "1", booking_date: "2026-11-03" }, { entry_reference: "2", booking_date: "2026-11-01" }], continuation_key: "k1" },
    k1: { transactions: [{ entry_reference: "3", value_date: "2026-11-30" }], continuation_key: "k2" },
    k2: { transactions: [], continuation_key: null },
  };
  const { egress, files, result } = run("transactions", { account_uid: ACCOUNT, date_from: "2026-11-01", date_to: "2026-11-30" }, [
    ["GET", `/accounts/${ACCOUNT}/transactions`, (u) => ({ body: pages[u.searchParams.get("continuation_key") ?? ""] })],
  ]);
  const out = await result;
  assert.equal(egress.calls.length, 3);
  for (const call of egress.calls) {
    assert.equal(call.url.searchParams.get("date_from"), "2026-11-01");
    assert.equal(call.url.searchParams.get("date_to"), "2026-11-30");
  }
  assert.equal(files.length, 1);
  assert.match(files[0].name, /^enablebanking-07a5f1d2-2026-11-01_2026-11-30-\d{8}T\d{6}Z\.json$/);
  assert.equal(files[0].mimeType, "application/json");
  const stored = JSON.parse(files[0].text);
  assert.equal(stored.account_uid, ACCOUNT);
  assert.equal(stored.pages, 3);
  assert.deepEqual(stored.transactions.map((t) => t.entry_reference), ["1", "2", "3"]);
  assert.deepEqual(out, {
    file: { id: "file-1", ref: "file://file-1", name: files[0].name, size: Buffer.byteLength(files[0].text) },
    count: 3,
    pages: 3,
    date_from: "2026-11-01",
    date_to: "2026-11-30",
    first_booking_date: "2026-11-01",
    last_booking_date: "2026-11-30",
    inline_truncated: false,
    transactions: stored.transactions.map(summarizeTransaction),
  });
  assert.ok(!leaksSecret(out, egress) && !leaksSecret(files[0].text, egress));
});

test("transactions defaults date_to to today and validates dates", async () => {
  const today = new Date().toISOString().slice(0, 10);
  const { files, result } = run("transactions", { account_uid: "u", date_from: "2026-01-01" }, [
    ["GET", "/accounts/u/transactions", () => ({ body: { transactions: [] } })],
  ]);
  const out = await result;
  assert.equal(out.date_to, today);
  assert.equal(out.first_booking_date, null);
  assert.match(files[0].name, new RegExp(`-2026-01-01_${today}-\\d{8}T\\d{6}Z\\.json$`));
  for (const params of [
    { account_uid: "u", date_from: "2026-02-30" },
    { account_uid: "u", date_from: "2026-02-01", date_to: "2026-01-01" },
  ]) {
    await assert.rejects(run("transactions", params, []).result, FailError);
  }
});

const RAW_CREDIT = {
  entry_reference: "E1",
  transaction_id: "T1",
  status: "BOOK",
  booking_date: "2026-12-02",
  value_date: "2026-12-02",
  transaction_date: "2026-12-01",
  transaction_amount: { amount: "1250.00", currency: "DKK" },
  credit_debit_indicator: "CRDT",
  remittance_information: ["Invoice 1042", "Thanks"],
  creditor: { name: "Our Company ApS" },
  creditor_account: { iban: "DK0000000000000001" },
  debtor: { name: "A Customer A/S", postal_address: { country: "DK" } },
  debtor_account: { iban: "DK0000000000000002" },
  bank_transaction_code: { code: "PMNT" },
  balance_after_transaction: { amount: "9000.00", currency: "DKK" },
};
const RAW_DEBIT = {
  entry_reference: "E2",
  status: "PDNG",
  booking_date: "2026-12-03",
  transaction_amount: { amount: "99.5", currency: "EUR" },
  credit_debit_indicator: "DBIT",
  creditor: { name: "A Supplier" },
  creditor_account: { other: { identification: "12345678", scheme_name: "BBAN" } },
  debtor_account: { iban: "DK0000000000000001" },
};

const fetchTx = (params, transactions) =>
  run("transactions", { account_uid: ACCOUNT, date_from: "2026-12-01", date_to: "2026-12-15", ...params }, [
    ["GET", `/accounts/${ACCOUNT}/transactions`, () => ({ body: { transactions } })],
  ]);

test("transactions returns each posting inline with only the listed fields", async () => {
  const { files, result } = fetchTx({}, [RAW_CREDIT, RAW_DEBIT]);
  const out = await result;
  assert.equal(out.inline_truncated, false);
  assert.deepEqual(out.transactions, [
    {
      entry_reference: "E1",
      transaction_id: "T1",
      status: "BOOK",
      booking_date: "2026-12-02",
      value_date: "2026-12-02",
      transaction_date: "2026-12-01",
      amount: "1250.00",
      currency: "DKK",
      credit_debit_indicator: "CRDT",
      remittance_information: ["Invoice 1042", "Thanks"],
      creditor_name: "Our Company ApS",
      debtor_name: "A Customer A/S",
      counterparty_account: { iban: "DK0000000000000002" },
    },
    {
      entry_reference: "E2",
      transaction_id: null,
      status: "PDNG",
      booking_date: "2026-12-03",
      value_date: null,
      transaction_date: null,
      amount: "99.5",
      currency: "EUR",
      credit_debit_indicator: "DBIT",
      remittance_information: [],
      creditor_name: "A Supplier",
      debtor_name: null,
      counterparty_account: { identification: "12345678", scheme_name: "BBAN" },
    },
  ]);
  // The file still holds the full raw record.
  assert.deepEqual(JSON.parse(files[0].text).transactions, [RAW_CREDIT, RAW_DEBIT]);
});

test("transactions with inline false returns the summary only", async () => {
  const out = await fetchTx({ inline: "false" }, [RAW_CREDIT]).result;
  assert.equal(out.count, 1);
  assert.ok(!("transactions" in out));
  assert.ok(!("inline_truncated" in out));
  assert.ok("transactions" in (await fetchTx({ inline: " true " }, []).result));
  await assert.rejects(fetchTx({ inline: "maybe" }, []).result, (err) => err instanceof FailError && /inline/.test(err.message));
});

test("transactions over the posting cap leaves them out and says so", async () => {
  const many = Array.from({ length: INLINE_MAX_POSTINGS + 1 }, (_, i) => ({ ...RAW_DEBIT, entry_reference: `E${i}` }));
  const { files, result } = fetchTx({}, many);
  const out = await result;
  assert.equal(out.count, INLINE_MAX_POSTINGS + 1);
  assert.equal(out.inline_truncated, true);
  assert.ok(!("transactions" in out));
  assert.match(out.inline_note, /date range/);
  assert.equal(JSON.parse(files[0].text).transactions.length, INLINE_MAX_POSTINGS + 1);
});

test("transactions over the size cap leaves them out", async () => {
  const long = "x".repeat(Math.ceil(INLINE_MAX_BYTES / 10));
  const big = Array.from({ length: 11 }, (_, i) => ({ ...RAW_CREDIT, entry_reference: `E${i}`, remittance_information: [long] }));
  const out = await fetchTx({}, big).result;
  assert.equal(out.inline_truncated, true);
  assert.ok(!("transactions" in out));
});

test("two fetches of the same range get different file names", async () => {
  // Stand-in clock: a bare new Date() reads `now`, anything else is unchanged.
  const RealDate = globalThis.Date;
  let now = "2026-12-15T09:00:00.000Z";
  globalThis.Date = class extends RealDate {
    constructor(...args) {
      super(...(args.length ? args : [now]));
    }
  };
  try {
    const first = await fetchTx({}, []);
    now = "2026-12-15T09:00:01.000Z";
    const second = await fetchTx({}, []);
    const [a, b] = [await first.result, await second.result];
    assert.equal(a.file.name, "enablebanking-07a5f1d2-2026-12-01_2026-12-15-20261215T090000Z.json");
    assert.equal(b.file.name, "enablebanking-07a5f1d2-2026-12-01_2026-12-15-20261215T090001Z.json");
    assert.equal(JSON.parse(second.files[0].text).fetched_at, now);
  } finally {
    globalThis.Date = RealDate;
  }
});

test("transactions stops on a repeated continuation key", async () => {
  await assert.rejects(
    run("transactions", { account_uid: "u", date_from: "2026-01-01", date_to: "2026-01-02" }, [
      ["GET", "/accounts/u/transactions", () => ({ body: { transactions: [], continuation_key: "same" } })],
    ]).result,
    (err) => err instanceof FailError && /repeated/.test(err.message),
  );
});

test("API errors become agent-visible failures with status and text, no secrets", async () => {
  const { egress, result } = run("balances", { account_uid: "gone" }, [
    ["GET", "/accounts/gone/balances", () => ({ status: 404, body: { error: "ACCOUNT_DOES_NOT_EXIST", message: "Account not found" } })],
  ]);
  await assert.rejects(result, (err) => {
    assert.ok(err instanceof FailError);
    assert.equal(err.code, "not_found");
    assert.match(err.message, /404: ACCOUNT_DOES_NOT_EXIST — Account not found/);
    assert.ok(!leaksSecret(err.message, egress));
    return true;
  });
});

test("a broken key fails the run without echoing it, and nothing reaches the network", async () => {
  const egress = fakeEgress([]);
  const { ctx } = fakeCtx({ action: "aspsps", egress, config: { app_id: "a", private_key: "-----BEGIN PRIVATE KEY-----\nSECRETSTUFF\n-----END PRIVATE KEY-----" } });
  await assert.rejects(def.run(ctx), (err) => err instanceof FailError && !err.message.includes("SECRETSTUFF"));
  assert.equal(egress.calls.length, 0);
});

test("network failures are logged for the operator without secrets", async () => {
  const egress = fakeEgress([]);
  egress.fetch = async () => {
    throw new Error("ECONNRESET");
  };
  const { ctx, logs } = fakeCtx({ action: "aspsps", egress });
  await assert.rejects(def.run(ctx), /ECONNRESET/);
  assert.equal(logs.length, 1);
  assert.ok(!logs[0].includes("PRIVATE"));
});

test("unknown action fails cleanly", async () => {
  await assert.rejects(run("delete_everything", {}, []).result, FailError);
});

test("helpers", () => {
  assert.equal(shortUid(ACCOUNT), "07a5f1d2");
  assert.equal(shortUid("--"), "account");
  assert.equal(validDate("2024-02-29"), true);
  assert.equal(validDate("2026-13-01"), false);
  assert.equal(bookingDate({ transaction_date: "2026-01-02" }), "2026-01-02");
  assert.equal(bookingDate({}), null);
  assert.equal(compactTimestamp("2026-12-15T09:08:07.654Z"), "20261215T090807Z");
  assert.ok(!("counterparty_account" in summarizeTransaction({ credit_debit_indicator: "CRDT" })));
  assert.equal(summarizeTransaction({ transaction_amount: { amount: 12.5 } }).amount, "12.5");
});
