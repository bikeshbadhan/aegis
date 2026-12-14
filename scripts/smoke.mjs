import { readFileSync } from "node:fs";
import { parseEnv } from "node:util";
import assert from "node:assert/strict";
const { AEGIS_TOKEN } = parseEnv(readFileSync(".dev.vars", "utf8"));
const base = "http://127.0.0.1:8787";
const health = await fetch(base + "/health");
assert.equal(health.status, 200);
const res = await fetch(base + "/v1/check", {
  method: "POST",
  redirect: "error",
  headers: {
    Authorization: "Bearer " + AEGIS_TOKEN,
    "Content-Type": "application/json",
  },
  body: JSON.stringify({ domain: "example.org" }),
});
const data = await res.json();
console.log(data);
assert.equal(res.status, 200);
assert.equal(data.scope, "HOST_ONLY");
