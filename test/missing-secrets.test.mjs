import assert from "node:assert/strict";
import { test } from "node:test";
import { syncMissing } from "../scripts/missing-secrets.mjs";

const config = { name: "test-worker", vars: { INTEL_MONTHLY_LIMIT: "60" } };
const contents = [
  'GOOGLE_API_KEY="existing-local-value"',
  'INTEL_MONTHLY_LIMIT = "10"',
  'CLERK_SECRET_KEY="backend-only"',
  'UNKNOWN_KEY="ignore-me"',
  'BITLY_TOKEN=""',
  'SCANNER_TOKEN="..."',
  'ABUSECH_AUTH_KEY="dummy#with=punctuation"',
  "RADAR_TOKEN = dummy-radar",
].join("\n");

test("preview, bulk upload, verification and repeat run expose names only", () => {
  const remote = new Set(["GOOGLE_API_KEY", "CACHE_SECRET"]);
  const calls = [];
  const messages = [];
  function run(name, op, input) {
    assert.equal(name, config.name);
    calls.push(op);
    if (op === "list") {
      assert.equal(input, undefined);
      return JSON.stringify(
        [...remote].map((name) => ({ name, type: "secret_text" })),
      );
    }
    assert.equal(op, "bulk");
    const batch = JSON.parse(input);
    assert.deepEqual(batch, {
      ABUSECH_AUTH_KEY: "dummy#with=punctuation",
      RADAR_TOKEN: "dummy-radar",
    });
    for (const key of Object.keys(batch)) remote.add(key);
  }
  const sync = (apply) =>
    syncMissing(config, contents, apply, run, (line) => messages.push(line));
  sync(false);
  assert.deepEqual(calls, ["list"]);
  sync(true);
  sync(true);
  assert.deepEqual(calls, ["list", "list", "bulk", "list", "list"]);
  assert.doesNotMatch(
    messages.join("\n"),
    /dummy|existing-local-value|backend-only|ignore-me/,
  );
});

test("a regular variable is skipped even when its name is on the allowed list", () => {
  syncMissing(
    { ...config, vars: { RADAR_TOKEN: "bound" } },
    "RADAR_TOKEN=dummy",
    true,
    (_, op) => {
      assert.equal(op, "list");
      return "[]";
    },
    () => {},
  );
});

test("a malformed or failed inventory never triggers a write", () => {
  for (const output of ["", "not json", "{}", "[{}]", "[null]"]) {
    const calls = [];
    assert.throws(
      () =>
        syncMissing(config, contents, true, (_, op) => {
          calls.push(op);
          return output;
        }),
      /secret list/,
    );
    assert.deepEqual(calls, ["list"]);
  }
  assert.throws(
    () =>
      syncMissing(config, contents, true, () => {
        throw Error("offline");
      }),
    /offline/,
  );
});

test("a missing name after upload fails verification", () => {
  assert.throws(
    () =>
      syncMissing(
        config,
        contents,
        true,
        () => "[]",
        () => {},
      ),
    /Still missing after upload/,
  );
});

test("cf bulk-edit uses named secret objects and never requests deletion", async () => {
  const { bulkArgs } = await import("../scripts/cf-bulk.mjs");
  const args = bulkArgs("test-worker", { RADAR_TOKEN: "dummy" });
  assert.deepEqual(args.slice(0, -1), [
    "workers",
    "secrets",
    "bulk-edit",
    "--worker",
    "test-worker",
    "--body",
  ]);
  assert.deepEqual(JSON.parse(args.at(-1)), {
    secrets: {
      RADAR_TOKEN: { name: "RADAR_TOKEN", type: "secret_text", text: "dummy" },
    },
  });
  for (const invalid of [{}, null, { RADAR_TOKEN: null }, { RADAR_TOKEN: "" }])
    assert.throws(() => bulkArgs("test-worker", invalid));
});

test("cf bulk helper refuses preview flags before reading a secret body", async () => {
  const { spawnSync } = await import("node:child_process");
  const result = spawnSync(
    process.execPath,
    ["scripts/cf-bulk.mjs", "test-worker", "--dry-run"],
    { input: '{"RADAR_TOKEN":"dummy"}', encoding: "utf8" },
  );
  assert.equal(result.status, 1);
  assert.equal(result.stdout, "");
  assert.equal(result.stderr, "");
});
