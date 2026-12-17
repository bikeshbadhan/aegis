import assert from "node:assert/strict";
import { localD1, migrate } from "./d1-local.mjs";
import {
  buildUrlIndicator,
  buildHostIndicator,
  upsertIndicators,
} from "../src/threat-db.ts";

await localD1(async (db) => {
  await migrate(db, 0);
  await migrate(db, 1);
  const now = 1800000000000;
  const opts = { lastSeenMs: now, expiresAtMs: now + 10000 };
  const root = await buildUrlIndicator("https://example.org/", "MALWARE", opts);
  const host = await buildHostIndicator(
    "example.org",
    "SOCIAL_ENGINEERING",
    opts,
  );
  const binding = () => ({
    prepare: (q) => db.prepare(q),
    batch: (ss) => db.batch(ss),
  });
  await upsertIndicators(binding(), "internal", [root, host], now);
  const snapshot = async () =>
    Promise.all(
      [
        "SELECT * FROM threat_indicators ORDER BY indicator_type,source",
        "SELECT * FROM feed_runs ORDER BY source",
      ].map((q) => db.prepare(q).raw()),
    );
  const before = await snapshot();
  await db.prepare("UPDATE threat_indicators SET sb_prefix='AAAAAA=='").run();
  await assert.rejects(migrate(db, 2));
  assert.equal(
    (
      await db
        .prepare(
          "SELECT count(*) AS n FROM sqlite_schema WHERE name IN ('threat_hosts','audit_guard')",
        )
        .first()
    ).n,
    0,
  );
  await db
    .prepare("UPDATE threat_indicators SET sb_prefix=?")
    .bind(root.sbPrefix)
    .run();
  assert.deepEqual(await snapshot(), before);
  await migrate(db, 2);
  assert.deepEqual(await snapshot(), before);
  await upsertIndicators(binding(), "urlhaus", [root], now);
  const after = await snapshot();
  assert.equal(after[0].length, 3);
  await migrate(db, 3);
  assert.deepEqual(await snapshot(), after);
  await migrate(db, 2);
  await upsertIndicators(binding(), "internal", [], opts.expiresAtMs);
  await upsertIndicators(binding(), "urlhaus", [], opts.expiresAtMs);
  for (const table of [
    "threat_hosts",
    "threat_expressions",
    "threat_observations",
  ])
    assert.equal(
      (await db.prepare("SELECT count(*) AS n FROM " + table).first()).n,
      0,
    );
  assert.deepEqual(
    (await db.prepare("PRAGMA foreign_key_check").all()).results,
    [],
  );
  assert.equal(
    (await db.prepare("PRAGMA quick_check").first()).quick_check,
    "ok",
  );
  console.log(
    "PASS • local D1 abort, round trip, live mutation preservation and orphan cleanup",
  );
});
