# AEGIS · PS05 backend 0.2.0

The Android client keeps the message, the original URL and the final navigation decision. This Cloudflare Worker supplies a host reputation verdict, returns Google Safe Browsing hash candidates for full URL checks and can look up a Bitly destination after an explicit tap. Ordinary checks do not open a submitted website. An explicit public scan asks Cloudflare to visit a public HTTPS root.

**Read [Cloudflare setup and public scan disclosure](docs/cloudflare.md) before enabling live providers.** Default local development requires no account or paid service.

## Run in five minutes

Use Node.js 24 LTS with npm. Open a terminal in the extracted project directory.

```sh
npm ci
npm run demo
npm run check
npm run setup
npm run dev
```

- The demo runs entirely against synthetic provider answers. It illustrates a clear host, a look-alike, an unresolved short link, a simulated threat and a rejected raw URL. These examples say nothing about the real sites.
- The check command runs TypeScript, the unit tests, Wrangler's dry build and a Workers runtime test with simulated upstreams. It does not publish anything.
- Setup generates a random local team token and keeps any existing .dev.vars file. The dev command starts the compiled Worker in Miniflare on 127.0.0.1 port 8787. Restart it after edits.
- In a second terminal, run `npm run smoke`. This checks liveness and submits the hostname example.org. Without a Google API key the expected answer is UNABLE_TO_VERIFY with PROVIDER_NOT_CONFIGURED. This is the correct behavior for missing evidence.

## Connect Android

See [OpenAPI 3.1](docs/openapi.yaml) for request schemas and response fields. Use HTTPS on a deployed endpoint. For local development on an Android emulator, the host's loopback address is reachable through 10.0.2.2. A USB-connected test phone can use `adb reverse tcp:8787 tcp:8787` and access 127.0.0.1 port 8787. Scope any cleartext HTTP allowance to a debug build and local testing only.

The regular authenticated endpoint is `POST /v1/check`. Use a bearer token supplied to a private test build and JSON with exactly one of these shapes.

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
  "evidence": {"google":"NO_MATCH","dns":"DISABLED","radar":"DISABLED","intel":"DISABLED"},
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

Send the first four bytes of each digest as padded standard Base64 to authenticated `POST /v1/url-hashes`. Use a JSON body such as `{"prefixes":["AQIDBA=="]}` with 1–30 distinct prefixes. This endpoint requires a configured Google key and shares the team rate limit. The response contains `scope: URL_HASHES`, `prefixCount`, `ttlSeconds` and a `matches` array of candidate objects with `full` and `threat` fields.

Verify that all prefixes were processed and compare the full 32-byte candidate digests with the local digests. A prefix collision alone is insufficient to block. Block an exact match with Google attribution. Treat incomplete checks as unverified. Preserve any hostname warnings, blocks or unresolved destinations from the separate `/v1/check` request. Neither lookup fetches the URL or follows redirects.

## Enable live providers

Append secrets to .dev.vars for local testing. See [.dev.vars.example](.dev.vars.example). Keep distinct credentials for your local and remote environments.

| Setting | Purpose |
| --- | --- |
| AEGIS_TOKEN | Required random bearer token with at least 32 characters. Prototype access only. |
| GOOGLE_API_KEY | Optional key for Google Safe Browsing v5. Enable the API in an eligible noncommercial project and restrict the key to that API. |
| BITLY_TOKEN | Optional Bitly access token with permission to expand the relevant links. |
| CACHE_SECRET | Independent random secret of at least 32 characters to enable HMAC keys with the optional REPUTATION KV binding. |

Check provider eligibility, terms, quotas and charges before enabling external services. Use test links you control. Verify real responses against an authorized test account before demonstrating live protection. The included tests use deterministic substitutes for external APIs.

## What leaves the device

| Recipient | Information and limits |
| --- | --- |
| Worker | A hostname, a batch of URL hash prefixes or a Bitly code and consent flag, plus authentication and normal connection metadata. POST payloads are capped at 1024 bytes. Unsupported fields and raw URLs are rejected. This cannot prevent an incorrect client from transmitting sensitive text in the first place. |
| Bitly | The short identifier goes to its official expansion API. The Worker briefly receives the expanded URL, extracts the hostname and HTTP indicator and discards the other components. No request goes to that destination. |
| Google | Four-byte SHA-256 prefixes for hostname roots or URL expressions. The Worker filters out frame-only and non-enforcing records. Full hashes are compared in the Worker for host checks and on the client for URL checks. Common URLs can be guessed from prefixes. |
| Cloudflare | When enabled, DNS and selective domain intelligence receive the hostname. The scheduled Radar download sends no submitted hostname. Public scanning is separate and discloses the selected root and report publicly. See the Cloudflare guide for quotas and limitations. |
| Cache | A bounded 512-entry in-memory prefix cache. For host checks, optional KV holds keyed prefix identifiers, provider match digests, threat types and expiry times. Both positive and negative answers use provider expiry. Android gets at most 900 seconds and zero for short-code results or incomplete checks. |

The Worker creates no application request logs, per-user database, raw URL history, analytics, D1 or R2. Cloudflare and providers can still process network metadata. Review platform logs, traces and retention settings before handling real traffic. Do not put user data in query parameters or enable body logging.

## Cloudflare deployment checklist

The project runs locally without a Cloudflare account. No deployment is needed for the offline demonstration.

1. Review the Worker name, rate-limit namespace and account plan in wrangler.jsonc. The prototype allows 30 authenticated requests per minute per Cloudflare location for the team combined. This is an approximate local control, not a global spending cap.
2. For Radar, create a KV namespace named REPUTATION and configure its ID using the commented example. KV adds operations per prefix. Without this binding, Radar is disabled. The isolate cache still works.
3. Sign in with `npx wrangler login`, confirm the intended account with `npx wrangler whoami` and run `npm run check`.
4. When ready to publish a private prototype, run `npx wrangler deploy`. The check route returns 503 until the team secret is configured. The liveness endpoint remains public. Set remote secrets interactively with `npx wrangler secret put AEGIS_TOKEN` and repeat for each provider or cache secret you intend to enable. Local .dev.vars values are for development only.
5. Test with one clean controlled host, one provider-sanctioned test match, an unsupported shortener and an expired or revoked test credential. Inspect client behavior for HOLD, WARN and BLOCK.
6. Before distributing an APK, replace the shared prototype token with short-lived, individually revocable credentials and per-client limits. Never bundle provider keys, the KV secret or a shared long-lived bearer in a production APK.

## Scope and references

The example look-alike rules are deliberately narrow. More advanced Unicode analysis, TLS checks, other redirect chains and page-level inspection belong to the client or a future service. The Worker validates hostname syntax against a public suffix list. Optional DNS checks use an A record and do not establish public reachability. A clean host can serve a malicious path. Never display a guarantee of safety.

- [Bitly expansion API](https://dev.bitly.com/api-reference/#expandBitlink)
- [Google Safe Browsing hash search](https://developers.google.com/safe-browsing/reference/rest/v5/hashes/search)
- [Google usage and warning requirements](https://developers.google.com/safe-browsing/v4/usage-limits)
- [Cloudflare rate limiting](https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/)
- [Cloudflare Worker secrets](https://developers.cloudflare.com/workers/configuration/secrets/)
