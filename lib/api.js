// A minimal Enable Banking API client over Yap's egress handle. It holds the
// signed JWT for one run only; nothing outlives the run.

export const API_BASE = "https://api.enablebanking.com";

/** An API answer other than 2xx. Its message is safe to show an agent: it
 * carries the status and the API's own error text, never request headers. */
export class ApiError extends Error {
  constructor(status, detail) {
    super(`Enable Banking API answered ${status}${detail ? `: ${detail}` : ""}`);
    this.status = status;
  }
}

const MAX_DETAIL = 300;

function errorDetail(text) {
  let detail = "";
  try {
    const json = JSON.parse(text);
    const parts = [json.error, json.message, typeof json.detail === "string" ? json.detail : undefined].filter(
      (part) => typeof part === "string" && part !== "",
    );
    detail = [...new Set(parts)].join(" — ");
  } catch {
    detail = "";
  }
  return detail.length > MAX_DETAIL ? `${detail.slice(0, MAX_DETAIL)}…` : detail;
}

export class EnableBankingClient {
  /**
   * @param {{ egress: object, jwt: string, signal?: AbortSignal }} opts egress is Yap's RunContext.egress
   */
  constructor({ egress, jwt, signal }) {
    this.egress = egress;
    this.jwt = jwt;
    this.signal = signal;
  }

  async request(method, path, { query, body } = {}) {
    const url = new URL(path, API_BASE);
    for (const [key, value] of Object.entries(query ?? {})) {
      if (value !== undefined && value !== null && value !== "") url.searchParams.set(key, String(value));
    }
    const headers = { Authorization: `Bearer ${this.jwt}`, Accept: "application/json" };
    const init = { method, headers, signal: this.signal };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(body);
    }
    const res = await this.egress.fetch(url.toString(), init);
    const text = await res.text();
    if (res.status < 200 || res.status >= 300) throw new ApiError(res.status, errorDetail(text));
    if (text === "") return {};
    try {
      return JSON.parse(text);
    } catch {
      throw new ApiError(res.status, "response was not JSON");
    }
  }

  application() {
    return this.request("GET", "/application");
  }

  aspsps(country) {
    return this.request("GET", "/aspsps", { query: { country } });
  }

  startAuth(body) {
    return this.request("POST", "/auth", { body });
  }

  createSession(code) {
    return this.request("POST", "/sessions", { body: { code } });
  }

  session(sessionId) {
    return this.request("GET", `/sessions/${encodeURIComponent(sessionId)}`);
  }

  balances(accountUid) {
    return this.request("GET", `/accounts/${encodeURIComponent(accountUid)}/balances`);
  }

  transactionsPage(accountUid, { dateFrom, dateTo, continuationKey }) {
    return this.request("GET", `/accounts/${encodeURIComponent(accountUid)}/transactions`, {
      query: { date_from: dateFrom, date_to: dateTo, continuation_key: continuationKey },
    });
  }
}
