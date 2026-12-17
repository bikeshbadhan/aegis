import { readFileSync } from "node:fs";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { unstable_splitSqlQuery } from "wrangler";

export const migrations = [
  "migrations/0001_threat_feeds.sql",
  "migrations/0002_indicator_scope.sql",
  "migrations/0003_normalize_threats.sql",
  "rollback/0003_to_0002.sql",
];
export function statements(file) {
  return unstable_splitSqlQuery(
    readFileSync(new URL("../" + file, import.meta.url), "utf8"),
  );
}
export async function migrate(db, index) {
  return db.batch(statements(migrations[index]).map((s) => db.prepare(s)));
}
export async function localD1(fn) {
  const mf = new Miniflare(
    convertV4MiniflareOptions({
      host: "127.0.0.1",
      port: 0,
      modules: true,
      script: "export default {fetch(){return new Response(null)}}",
      compatibilityDate: "2026-12-01",
      d1Databases: ["DB"],
    }),
  );
  try {
    await fn(await mf.getD1Database("DB"));
  } finally {
    await mf.dispose();
  }
}
