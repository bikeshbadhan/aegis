# AEGIS · PS05 backend 0.2.0

The Android client keeps the message, the original URL and the final navigation decision. This Cloudflare Worker supplies a host reputation verdict, returns Google Safe Browsing hash candidates for full URL checks and can look up a Bitly destination after an explicit tap. Ordinary checks do not open a submitted website. An explicit public scan asks Cloudflare to visit and publish the selected HTTPS root or, with separate consent, a full URL.

**Read [Cloudflare setup and public scan disclosure](docs/cloudflare.md) before enabling live providers.** Default local development requires no account or paid service.

## Run in five minutes

Use Node.js 24.22 or later in the 24.x series with npm. Open a terminal in the extracted project directory.

```sh
npm ci
npm run demo
npm run check
npm run setup
npm run dev
```

- The demo runs entirely against synthetic provider answers. It illustrates a clear host, a look-alike, an unresolved short link, a simulated threat and a rejected raw URL. These examples say nothing about the real sites.
- The check command runs TypeScript, the unit tests, a local `cf build` and a Workers runtime test with simulated upstreams. It does not publish anything.
- Setup generates a random local team token and keeps any existing .dev.vars file. The dev command starts the compiled Worker in Miniflare on 127.0.0.1 port 8787. Restart it after edits.
- In a second terminal, run `npm run smoke`. This checks liveness and submits the hostname example.org. Without a Google API key the expected answer is UNABLE_TO_VERIFY with PROVIDER_NOT_CONFIGURED. This is the correct behavior for missing evidence.

## Connect Android

See [OpenAPI 3.1](docs/openapi.yaml) for request schemas and response fields. Use HTTPS on a deployed endpoint. For local development on an Android emulator, the host's loopback address is reachable through 10.0.2.2. A USB-connected test phone can use `adb reverse tcp:8787 tcp:8787` and access 127.0.0.1 port 8787. Scope any cleartext HTTP allowance to a debug build and local testing only.

The regular authenticated endpoint is `POST /v1/check`. For the hosted prototype, sign in with the AEGIS Clerk development instance and attach a current session token as `Authorization: Bearer <JWT>`. The publishable key initializes the Android SDK. Only the session token authorizes a request. Use JSON with exactly one of these shapes.

```json
{"domain":"accounts.example.org"}
```

```json
{"bitlyCode":"ExampleOnly","userInitiated":true}
```

The second example is illustrative. Test with a link you control. Send only the case-sensitive code from a plain bit.ly link with a single path segment, no credentials, query, custom port or fragment. Never send a token-bearing URL as a code. The flag states client intent and cannot prove a tap occurred.

A sample successful host reputation response follows.

```json
{
  "scope": "HOST_ONLY",
  "domain": "accounts.example.org",
  "verdict": "LOW_RISK",
  "action": "CONTINUE_CHECKS",
  "reasons": ["NO_HOST_MATCH"],
  "evidence": {"google":"NO_MATCH","dns":"DISABLED","radar":"DISABLED","intel":"DISABLED","threatdb":"DISABLED"},
  "reputation": "NO_MATCH",
  "ttlSeconds": 298
}
```

| Action | Android behavior |
| --- | --- |
| CONTINUE_CHECKS | Finish local URL, TLS, redirects and navigation checks. No known host match is insufficient to open a page automatically. |
| WARN | Show the reasons, destination and a prominent option to go back. |
| BLOCK | Stop navigation. For a Google match, display the supplied attribution label and link with a qualified warning such as “This site may be deceptive.” |
| HOLD | Explain what could not be verified. Keep the page closed by default. Treat errors, invalid responses and timeouts the same way. |

An existing local block takes priority over more permissive remote evidence. A failed provider plus suspicious local indicators can return WARN with both reasons. Keep failure information visible.

1. Parse the URL on the device. Keep SMS, notification text, sender, path, query and fragment local. For routine host checks submit the full ASCII hostname including subdomains. Convert internationalized hostnames to validated IDNA form. If the hostname itself contains account identifiers or private data, skip cloud submission or deliberately reduce scope on the device. Never use a parent-domain result as clearance for a child.
2. For a reset or sign-in link, avoid automatic visits and expansions. A short code can itself be a credential. Only offer Bitly expansion after an explicit user request. If a known shortener remains unresolved, hold navigation. Other services need a trusted adapter or separate client-side handling. The shortener list is finite.
3. Cache only domain evidence locally, indexed by a device-keyed digest of the normalized hostname. Start the TTL at request time. Skip entries with zero TTL. Expire old entries and invalidate on rule changes. Keep any exact-link cache separate. Recheck changed destinations and every applicable navigation. Never cache an approval for a short code.
4. Regular provider requests time out individually after 2.5 seconds. Expansion, DNS comparison and selective intelligence can add up to 10 seconds in sequence. Public scan API calls have a separate six-second timeout. Allow network overhead when setting the client timeout. Respect Retry-After on HTTP 429. Avoid repeatedly retrying background scans.

## Full URL lookup

Keep the raw URL on the client. For a public HTTP(S) link, generate [Safe Browsing URL expressions](https://developers.google.com/safe-browsing/reference/URLs.and.Hashing) for the hostname and its applicable suffixes, the normalized path with and without the query, and directory prefixes. Omit fragments. Compute SHA-256 for each expression and retain the full digests locally.

Send the first four bytes of each digest as padded standard Base64 to authenticated `POST /v1/url-hashes`. Use a JSON body such as `{"prefixes":["AQIDBA=="]}` with 1–30 distinct prefixes. This endpoint requires a configured Google key and shares the per-user rate limit. The response contains `scope: URL_HASHES`, `prefixCount`, `ttlSeconds` and a `matches` array of candidate objects with `full` and `threat` fields.

Verify that all prefixes were processed and compare the full 32-byte candidate digests with the local digests. A prefix collision alone is insufficient to block. Block an exact match with Google attribution. Treat incomplete checks as unverified. Preserve any hostname warnings, blocks or unresolved destinations from the separate `/v1/check` request. Neither lookup fetches the URL or follows redirects.

For D1 threat indicators, submit the same prefix batch separately to `POST /v1/threat-hashes`. Compare the returned digests locally. On HTTP 503 with `THREAT_FEEDS_UNAVAILABLE`, the Worker may include candidates from unexpired records. An exact match can still block. Otherwise hold navigation and discard the result. Never interpret a failed or partial lookup as a negative result.

## Operational checks

`GET /health` is public and confirms only that the Worker is running. For an operational check use authenticated `GET /v1/status`. Hosted access requires a Clerk user ID listed in `CLERK_ADMIN_IDS`. It shares the per-user rate limit. Inspect the JSON body even on HTTP 200.

- `status: ok` means the checked configuration and local dependencies passed. The endpoint makes no external requests. It cannot validate provider credentials or prove live coverage.
- `status: degraded` includes an `issues` list. Check the Google key configuration, D1 availability, enabled feed snapshots, Radar freshness and budget binding as indicated. A missing Google key is expected in offline development.
- `database.healthy` reports database access. `database.coverage` lists each enabled external source, its freshness deadline in Unix milliseconds (zero without a usable snapshot), and whether its latest attempt failed. Counts exclude expired indicators. An empty coverage list means no external feeds are enabled.

Feed and Radar snapshots are updated only by an explicit operator request to `POST /v1/refresh`. See [manual refresh commands and freshness rules](docs/cloudflare.md#feed-refresh-behavior).

## Enable live providers

Append secrets to .dev.vars for local testing. See the [Cloudflare settings](docs/cloudflare.md) for additional providers. Keep distinct credentials for your local and remote environments.

| Setting | Purpose |
| --- | --- |
| AEGIS_TOKEN | Local emulator only. Use a random bearer token with at least 32 characters. |
| GOOGLE_API_KEY | Optional key for Google Safe Browsing v5. Enable the API in an eligible noncommercial project and restrict the key to that API. |
| BITLY_TOKEN | Optional Bitly access token with permission to expand the relevant links. |
| CACHE_SECRET | Independent random secret of at least 32 characters for HMAC keys. Shared Google prefix caching needs ENABLE_GOOGLE_KV=true and the REPUTATION binding. The hosted prototype keeps it off. |

Check provider eligibility, terms, quotas and charges before enabling external services. Use test links you control. Verify real responses against an authorized test account before demonstrating live protection. The included tests use deterministic substitutes for external APIs.

## What leaves the device

| Recipient | Information and limits |
| --- | --- |
| Worker | Routine requests accept a hostname, hash prefixes or a Bitly code and consent flag, plus authentication and normal connection metadata. They reject raw URLs and limit bodies to 1024 bytes. Explicit URL Intelligence and public scan routes accept up to 4096 bytes and can receive full URLs, including any fragments the client sends. Strip fragments on the device. This cannot prevent an incorrect client from transmitting sensitive text in the first place. |
| Bitly | The short identifier goes to its official expansion API. The Worker briefly receives the expanded URL, extracts the hostname and HTTP indicator and discards the other components. No request goes to that destination. |
| Google | Four-byte SHA-256 prefixes for hostname roots or URL expressions. The Worker filters out frame-only and non-enforcing records. Full hashes are compared in the Worker for host checks and on the client for URL checks. Common URLs can be guessed from prefixes. |
| Cloudflare | When enabled, DNS and selective domain intelligence receive the hostname. Explicit-consent `/v1/url-intel` sends the full URL (fragments stripped). The manual Radar download sends no submitted hostname. Public scanning is separate and discloses the selected target and report publicly. See the Cloudflare guide for quotas and limitations. |
| D1 Threat Feeds | Stores hashed threat feed indicators (`urlhaus`, `threatfox`, `openphish`, `phishtank`, `internal`), timestamps, and expiration metadata. Checked locally via host hashes or 4-byte URL prefixes (`/v1/threat-hashes`) without storing user queries or browsing history. |
| Cache | A bounded 512-entry in-memory prefix cache. For host checks, optional KV holds keyed prefix identifiers, provider match digests, threat types and expiry times. Both positive and negative answers use provider expiry. Android gets at most 900 seconds and zero for short-code results or incomplete checks. |

The Worker creates no application request logs, per-user database, raw URL history, analytics or R2. Cloudflare and providers can still process network metadata. Review platform logs, traces and retention settings before handling real traffic. Do not put user data in query parameters or enable body logging.

## Local D1 audit

Run `npm run db:benchmark` for the [benchmark](docs/d1-benchmark.md). All three db scripts are local. The [schema review](docs/d1-normalization.md) includes both ER diagrams. The database migration and the CLI migration are independent.

## Cloudflare deployment checklist

The project pins Cloudflare CLI 1.1.0. [Cloudflare’s migration guide](https://developers.cloudflare.com/cf/wrangler/migrate/) describes its separate login and bundler selection. The project uses cf commands and `cloudflare.config.ts`. Wrangler remains a build dependency for this plain Worker and provides the SQL splitter used in local tests. Build output and emulator state live under `.cloudflare/`. No account is needed for the offline demonstration. Verify the existing REPUTATION namespace and required secret names before any future publishing. Avoid provisioning a replacement KV namespace.

1. Run `npx cf auth login --device --no-browser` and confirm the correct account with `npx cf auth whoami`. Review the Worker name and resource IDs in `cloudflare.config.ts` before deploying. The prototype allows approximately 30 authenticated requests per minute per Clerk user per Cloudflare location.
2. Run `npm run check`, `npm run db:verify` and `npm run db:local`. Read the [D1 normalization audit and rollback plan](docs/d1-normalization.md) before a separately approved schema change. The database on 0002 can continue using the dual-schema Worker. An old Worker cannot write to 0003.
3. For first setup, put the AEGIS development instance PEM public key in `CLERK_JWT_KEY` and the Safe Browsing key in `GOOGLE_API_KEY` in .dev.vars. Run `node scripts/deploy.mjs --check` to verify the public key against Clerk. Run `node scripts/deploy.mjs --publish` only for first deployment or an intentional credential refresh. It also uploads configured Bitly, Radar, Intelligence and admin ID settings and generates a new cache secret. The Clerk secret, public scanner credentials, local team token and diagnostic flags are excluded. For routine code updates use `npx cf deploy`.
4. To grant an operator access to `/v1/status` and `/v1/refresh`, run `npx cf workers secrets update CLERK_ADMIN_IDS --worker aegis-ps05` and enter the comma-separated Clerk user IDs. An empty list denies all hosted status requests. The admin list is independent of sign-up restrictions.
5. Check public `GET /health`, a protected request without a token (401), a signed-in host request (200), and operator status. Invite testers from the AEGIS Clerk dashboard. Configure the Android application in Clerk before mobile sign-in. Offline verification accepts a valid session until its token expires. After a Clerk signing key rotation, replace the public key and revalidate. This deployment uses Clerk development credentials. Switch issuer, verification key and Android publishable key together for a production instance.

### Add missing Worker secrets

Place the desired `KEY="VALUE"` entries in the ignored `.worker-secrets` file at the project root. Keep flags and quota limits in `cloudflare.config.ts`. Use the same cf login as the deployment.

```sh
npm run secrets:missing
npm run secrets:missing -- --apply
```

The first command previews names. The second reads the remote list again, sends missing entries in one batch using a private stdin pipe to the cf subprocess and verifies the names afterward. It skips existing names, blank values, literal `...`, regular variables and keys outside the allowlist in `scripts/missing-secrets.mjs`. It does not generate a cache key or publish local source code. Cloudflare activates the secret changes immediately.

Run one updater at a time. The cf bulk-edit operation can replace a secret if another process creates that same name between the list and upload requests.

## Scope and references

The example look-alike rules are deliberately narrow. More advanced Unicode analysis, TLS checks, other redirect chains and page-level inspection belong to the client or a future service. The Worker validates hostname syntax against a public suffix list. Optional DNS checks use an A record and do not establish public reachability. A clean host can serve a malicious path. Never display a guarantee of safety.

- [Bitly expansion API](https://dev.bitly.com/api-reference/#expandBitlink)
- [Google Safe Browsing hash search](https://developers.google.com/safe-browsing/reference/rest/v5/hashes/search)
- [Google usage and warning requirements](https://developers.google.com/safe-browsing/v4/usage-limits)
- [Cloudflare rate limiting](https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/)
- [Cloudflare Worker secrets](https://developers.cloudflare.com/workers/configuration/secrets/)
