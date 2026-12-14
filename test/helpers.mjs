import { createWorker } from "../src/index.ts";
import { createHash, randomBytes } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
export const digest = (name) =>
  createHash("sha256")
    .update(name + "/")
    .digest("base64");
export const clear = () => Response.json({ cacheDuration: "300s" });
export const flagged = (host, attrs = [], fullHash = digest(host)) =>
  Response.json({
    fullHashes: [
      {
        fullHash,
        fullHashDetails: [
          { threatType: "SOCIAL_ENGINEERING", attributes: attrs },
        ],
      },
    ],
    cacheDuration: "300s",
  });

export function setup(handler = clear, overrides = {}) {
  const calls = [],
    work = [];
  const token = randomBytes(32).toString("hex");
  const env = {
    AUTH_MODE: "local",
    AEGIS_TOKEN: token,
    GOOGLE_API_KEY: "mock-key",
    BITLY_TOKEN: "fake",
    LIMITER: { limit: async () => ({ success: true }) },
    ...overrides,
  };
  const worker = createWorker(async (url, init) => {
    calls.push({ url, init });
    return handler(url, init);
  });
  async function run(input, opts = {}) {
    const { path = "/v1/check", method = "POST", headers = {}, raw } = opts;
    const req = new Request("https://worker.example" + path, {
      method,
      headers: {
        "content-type": "application/json",
        authorization: "Bearer " + token,
        ...headers,
      },
      body: method === "GET" ? undefined : (raw ?? JSON.stringify(input)),
    });
    const res = await worker.fetch(req, env, {
      waitUntil: (promise) => work.push(promise),
    });
    await Promise.all(work);
    return { status: res.status, headers: res.headers, data: await res.json() };
  }
  return { run, calls };
}

export function createMemoryThreatDb() {
  const sqlite = new DatabaseSync(":memory:");
  const wrap = (sql, params = []) => ({
    bind: (...next) => wrap(sql, next),
    run: async () => {
      const res = sqlite.prepare(sql).run(...params);
      return { success: true, meta: { changes: res.changes } };
    },
    first: async (col) => {
      const row = sqlite.prepare(sql).get(...params);
      if (!row) return null;
      return col ? row[col] : row;
    },
    all: async () => ({
      results: sqlite.prepare(sql).all(...params),
      success: true,
    }),
  });
  return {
    prepare: (sql) => wrap(sql),
    batch: async (stmts) => {
      sqlite.exec("BEGIN");
      try {
        const out = [];
        for (const s of stmts) out.push(await s.all());
        sqlite.exec("COMMIT");
        return out;
      } catch (e) {
        sqlite.exec("ROLLBACK");
        throw e;
      }
    },
    exec: async (sql) => {
      sqlite.exec(sql);
      return { count: 1, duration: 0 };
    },
    rawDb: sqlite,
  };
}
