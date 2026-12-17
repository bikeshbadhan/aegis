# Cloudflare integrations · free-plan setup

Run `npm ci`, then `npm run demo` for a simulated example of every integration. The tests and demo make no public submissions. The backend can run without keys. Without Google Safe Browsing it withholds a low-risk verdict even if DNS succeeds. Positive intelligence can still cause a block.

## Enable only what you need

Use a Workers Free account for this prototype. No billing upgrades, paid fallback, Queues, R2, or AI inference are needed. D1 (`THREAT_DB`) and Workers KV (`REPUTATION`) are declared in `cloudflare.config.ts` alongside the Durable Object (`PROVIDER_BUDGET`). The application cannot see the account's plan or usage in other projects. Confirm Free status and available quotas before deploying. For strictly offline use, leave the provider variables unset.

Run `npm run setup` for local development. Add selected settings from the table below to .dev.vars and restart the local process after changes. When deployed, put non-secret flags and limits in cloudflare.config.ts and store each token or account identifier using `npx cf workers secrets update NAME --worker aegis-ps05`. Avoid any global API key. The optional account IDs are 32 hexadecimal characters and can identify the same Cloudflare account.

| Feature | Configuration | Behavior |
| --- | --- | --- |
| DNS over HTTPS | Set ENABLE_DNS to the string true after accepting hostname disclosure | Maps the filtered 1.1.1.1 for Families resolver to security.cloudflare-dns.com. A zero A record triggers a second query to the standard resolver. A difference warns. Resolver errors, an empty IPv4 response or an ambiguous result prevent automatic clearance. |
| Radar | Configure RADAR_TOKEN with User Details Read, bind REPUTATION to a Workers KV namespace | Manual operator refresh. Fetch up to 100 popular domain names, cache the list for 48 hours and compare normalized names locally. No ranking lookup per incoming URL. Local dev also requires an explicit refresh. |
| Threat Intelligence (Domain & URL) | INTEL_ACCOUNT_ID, INTEL_TOKEN with Intel Read, INTEL_MONTHLY_LIMIT | Domain Intelligence runs only for an existing warning without a Google match. Optional URL Intelligence (`/v1/url-intel`) requires explicit consent (`userInitiated` + `sendFullUrl`) because it transmits the full URL (fragments stripped) to Cloudflare. Both endpoints share the monthly reservation counter (default 60, upper bound 100). A direct phishing or malware category blocks; other or inherited categories warn. |
| URL Scanner | SCANNER_ACCOUNT_ID, SCANNER_TOKEN with URL Scanner Edit, SCAN_MONTHLY_LIMIT | Only `/v1/public-scan` submits scans. Default 100 scan attempts per UTC calendar month, upper bound 5,000. Supports registrable domain roots by default and explicit full-URL scans when `scanFullUrl: true` is confirmed. Free allowance covers public scans only. |
| D1 Threat Feeds | `THREAT_DB` in `cloudflare.config.ts`, `ABUSECH_AUTH_KEY`, `ENABLE_OPENPHISH`, `ENABLE_PHISHTANK` / `PHISHTANK_APP_KEY` | On 0003 this name is a read-only view over the normalized tables. Stores SHA-256 indicator hashes (`urlhaus`, `threatfox`, `openphish`, `phishtank`, `internal`) with expiration timestamps and feed run metadata (`feed_runs`). Refreshed only on request, respecting per-feed intervals. Queried by `/v1/check` (host indicators) and `/v1/threat-hashes` (4-byte URL expression prefixes) without sending user URLs to feed providers or storing user history. |
| Quota counter | PROVIDER_BUDGET in cloudflare.config.ts | SQLite-backed Durable Object stores aggregate counts, month and last operation time. Each attempted submission or intel lookup reserves a slot before the upstream call. A slot stays used on failure. No hostnames, scan IDs or user identities enter these counters. |

The existing SQLite class is declared in `worker.exports` in cloudflare.config.ts. The [D1 audit](d1-normalization.md) describes the independent SQL migrations. The local emulator uses temporary storage. Restarting the emulator resets its counters. Local and deployed quota counters are independent. Use simulated responses during development to avoid consuming account-wide quotas. Shared quotas can run out before an app cap. Credentials may also require specific account roles. Set a cap to zero or remove the relevant token to stop new submissions or intelligence calls.

Radar is supplemental. Listed domains can still be dangerous. Unlisted domains receive no penalty. A narrow look-alike rule flags digit substitutions or inserted hyphens. If the feed is missing or stale, ordinary checks continue and the evidence field records the missing source. The domain list is processed from [Cloudflare Radar](https://radar.cloudflare.com/) under [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/). Credit Cloudflare Radar and identify the normalization and comparison steps when displaying or redistributing derived ranking data. This prototype assumes noncommercial use.

## Free plan usage

The hosted prototype keeps Google prefix results in a 512-entry memory cache. Cold starts may require fresh Google requests. Leave `ENABLE_GOOGLE_KV` false to reserve KV for the public Radar list. A successful manual Radar refresh writes one key. Each warm Worker can reuse the list for five minutes and a missing result for one minute. Cold Workers, operator status requests and separate locations can still add reads.

With no external feeds enabled, a manual feed request reports disabled. Host and prefix checks still query indexed indicators. Operator status counts all active indicators, so use `/health` for liveness polling. Before enabling feeds, budget for updates, deletions and indexes across the entire account. A batch reduces round trips and still counts all affected rows. Check [D1 pricing](https://developers.cloudflare.com/d1/platform/pricing/) and [KV pricing](https://developers.cloudflare.com/kv/platform/pricing/) before changing the configuration.

## Feed refresh behavior

There are no scheduled updates. Starting the Worker, starting the local console, checking an address and polling status never refresh feeds or Radar. To request an update, send `POST /v1/refresh` with exactly one target. Use `feeds` for the enabled D1 sources, `radar` for the popularity snapshot or `all` for both. All requests require a current Clerk session whose user ID is listed in `CLERK_ADMIN_IDS` on the hosted Worker. An unset list denies refresh and status access. To set it, run `npx cf workers secrets update CLERK_ADMIN_IDS --worker aegis-ps05` and enter the intended user IDs. The local emulator uses its local bearer token.

With a current operator session JWT in the shell variable `JWT`, this example requests only the D1 feeds. It sends the authorization header over stdin. Do not share session tokens.

```sh
printf 'Authorization: Bearer %s\n' "$JWT" |
  curl -sS -H @- -H 'Content-Type: application/json' \
    --data '{"target":"feeds"}' \
    https://aegis-ps05.bikesh.workers.dev/v1/refresh | jq .
```

The response reports each feed's status and count. A skipped feed is still within its minimum interval (URLhaus 5 min, ThreatFox 15 min, PhishTank 1 h, OpenPhish 6 h). No retry is scheduled. A zero count on a skipped feed does not mean that its previous data was erased. Check `GET /v1/status` for live counts and freshness. Concurrent feed requests share one ingestion job. A failure in one source does not undo other successful updates. An unrequested component is null.

A failed refresh marks operational status as degraded immediately. The last successful snapshot can support a negative result for up to three hours from ingestion, or nine hours for OpenPhish. Negative results stay on hold when required coverage is missing or stale. Unexpired exact matches still block. They measure time since successful ingestion. An upstream provider can still publish old or incomplete data.

- Missing or stale ThreatFox coverage prevents a low-risk host verdict when that feed is enabled. A known match still blocks. URL-only feeds have no effect on host coverage.
- Missing or stale coverage from any enabled feed makes `/v1/threat-hashes` return HTTP 503 with zero cache lifetime. Existing exact matches remain actionable. A response with more than 1024 candidates fails with HTTP 502 to prevent silent truncation.
- The ingestion limits are 500 recent records each for URLhaus and ThreatFox, and up to 1000 accepted records each for OpenPhish and PhishTank. Check feed size, D1 usage and refresh performance under real traffic before rollout.

## Android flow for a public scan

Keep automatic SMS, notification, QR, share and tap intake on `POST /v1/check`. Never chain a public submission automatically. The Android interface must display the exact proposed root and ask for confirmation. Suggested text follows.

> Publish a scan of https://example.org/ on Cloudflare Radar? Anyone may find the address, redirects, screenshots and report. The site will be visited by Cloudflare. Your message and sender details stay on this device.

Offer **Cancel** and **Publish public scan**. Omit the action for personal or private sites, links containing credentials, resets, invitations, login links and short codes. Only submit a public registrable domain the user has explicitly chosen. The backend cannot verify that the UI showed the prompt. Do not assume anonymity. The domain itself may identify an organization, and a root page can redirect or display private information.

1. After confirmation, POST JSON to `/v1/public-scan` using the same authorization header as the regular check.

```json
{"domain":"example.org","userInitiated":true,"publishPublicly":true}
```

For this root-only request the input must be an ASCII registrable domain. No paths, fragments, query strings, subdomains, known shorteners, IP addresses or private-suffix tenants are accepted. The request to Cloudflare contains only the HTTPS root and the public visibility setting. The service can still record account and request metadata. No client headers, custom cookies, message contents, tags or sender identifiers are forwarded.

The separate full-URL mode requires `url`, `userInitiated: true`, `publishPublicly: true` and `scanFullUrl: true`. Display the complete proposed URL before confirmation. The path and query will become public. The Worker strips the fragment before forwarding. Poll with the same `url` and ticket. Root and URL tickets are scoped separately.

2. HTTP 202 returns a signed ticket. Wait 20 seconds. POST the same hostname and the ticket to `/v1/public-scan/result`.

```json
{"domain":"example.org","ticket":"replace-with-the-returned-ticket"}
```

3. On 202, wait again and poll for up to ten minutes. The application spaces scanner API calls across all users by at least ten seconds. On 429, respect Retry-After for polls. A timeout after submission may mean a report already exists. Never resubmit automatically. All errors keep the action on hold. The ticket's expiry has no effect on the lifetime of a public report.
4. A completed report yields BLOCK or CONTINUE_CHECKS after verifying `task.success === true`, `verdicts.overall.hasVerdicts === true`, the returned task ID, and the exact submitted URL. Failed or verdict-less scans hold (`HOLD` / HTTP 502) rather than clearing. The Worker rejects oversized reports above 4 MiB, mismatches and malformed responses. A negative report does not clear a different path, a different hostname or an earlier warning.

## Provider documentation

- [Radar API and licensing](https://developers.cloudflare.com/radar/) · [Popular domains](https://developers.cloudflare.com/api/radar/ranking/methods/top/)
- [DNS filtering](https://developers.cloudflare.com/1.1.1.1/setup/) · [Domain Intelligence](https://developers.cloudflare.com/api/intel/domains/methods/get/)
- [Threat Intelligence limits](https://developers.cloudflare.com/security-center/intel-apis/limits/) · [URL Scanner limits](https://developers.cloudflare.com/security-center/investigate/scan-limits/)
- [Workers KV pricing](https://developers.cloudflare.com/kv/platform/pricing/) · [Durable Objects free allowances](https://developers.cloudflare.com/durable-objects/platform/pricing/) · [Workers limits](https://developers.cloudflare.com/workers/platform/limits/)
