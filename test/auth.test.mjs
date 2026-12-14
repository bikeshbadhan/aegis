import { test } from "node:test";
import assert from "node:assert/strict";
import { setup, clear } from "./helpers.mjs";
import { sessionFixture } from "./session.mjs";

const { token, bindings } = sessionFixture();
const request = (jwt) => ({ headers: { authorization: "Bearer " + jwt } });
const host = { domain: "example.org" };

test("hosted requests reject local credentials and invalid sessions before contacting providers", async () => {
  const { run, calls } = setup(clear, bindings);
  assert.equal((await run(host)).status, 401);
  const now = Math.floor(Date.now() / 1000);
  for (const jwt of [
    "not-a-token",
    token({ exp: now - 1 }),
    token({ nbf: now + 300 }),
    token({ iat: now + 300 }),
    token({ exp: undefined }),
    token({ sub: "" }),
    token({ sid: undefined }),
    token({ sts: "pending" }),
    token({ iss: "https://other.clerk.accounts.dev" }),
    token({ azp: "https://other.example.org" }),
    token({}, { alg: "none" }),
    token({}, { typ: "at+jwt" }),
    sessionFixture().token(),
  ]) {
    assert.equal((await run(host, request(jwt))).status, 401);
  }
  assert.equal(calls.length, 0);
  for (const patch of [
    { CLERK_JWT_KEY: undefined },
    { CLERK_JWT_KEY: "invalid" },
    { AUTH_MODE: undefined },
  ]) {
    assert.equal(
      (
        await setup(clear, { ...bindings, ...patch }).run(
          host,
          request(token()),
        )
      ).status,
      503,
    );
  }
});

test("Clerk identity selects the per-user budget and gates operator status", async () => {
  const seen = [];
  const { run, calls } = setup(clear, {
    ...bindings,
    LIMITER: {
      limit: async ({ key }) => {
        seen.push(key);
        return { success: seen.filter((k) => k === key).length <= 1 };
      },
    },
  });
  const user = request(token({ sub: "user_One" }));
  assert.equal((await run(host, user)).status, 200);
  assert.equal(
    (await run(host, request(token({ sub: "user_One", sid: "sess_Other" }))))
      .status,
    429,
  );
  assert.equal(
    (await run(host, request(token({ sub: "user_Two" })))).status,
    200,
  );
  assert.deepEqual(seen, [
    "clerk:user_One",
    "clerk:user_One",
    "clerk:user_Two",
  ]);
  assert(!JSON.stringify(calls).includes("user_One"));
  const status = { method: "GET", path: "/v1/status" };
  assert.equal((await run(null, { ...status, ...user })).status, 403);
  assert.equal(
    (await run(null, { ...status, ...request(token()) })).status,
    200,
  );
});
