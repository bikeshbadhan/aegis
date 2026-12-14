# Cloudflare integrations · free-plan setup

Run `npm ci`, then `npm run demo` for a simulated example of every integration. The tests and demo make no public submissions. The backend can run without keys. Without Google Safe Browsing it withholds a low-risk verdict even if DNS succeeds. Positive intelligence can still cause a block.

## Enable only what you need

Use a Workers Free account for this prototype. No billing upgrades, paid fallback, Queues, R2, D1 or AI inference are needed. The application cannot see the account's plan or usage in other projects. Confirm Free status and available quotas before deploying. For strictly offline use, leave the provider variables unset.

Run `npm run setup` for local development. Add selected settings from .dev.vars.example to .dev.vars and restart the local process after changes. When deployed, put non-secret flags and limits in wrangler.jsonc and store each token or account identifier using `npx wrangler secret put NAME`. Avoid any global API key. The optional account IDs are 32 hexadecimal characters and can identify the same Cloudflare account.

| Feature | Configuration | Behavior |
| --- | --- | --- |
| DNS over HTTPS | Set ENABLE_DNS to the string true after accepting hostname disclosure | Maps the filtered 1.1.1.1 for Families resolver to security.cloudflare-dns.com. A zero A record triggers a second query to the standard resolver. A difference warns. Resolver errors, an empty IPv4 response or an ambiguous result prevent automatic clearance. |
| Radar | Configure RADAR_TOKEN with User Details Read, bind REPUTATION to a Workers KV namespace | One daily Cron Trigger at 03:17 UTC, or 08:47 India time. Fetch up to 100 popular domain names, cache the list for 48 hours and compare normalized names locally. No ranking lookup per incoming URL. Local dev simulates one refresh at startup with a configured token. |
| Threat Intelligence | INTEL_ACCOUNT_ID, INTEL_TOKEN with Intel Read, INTEL_MONTHLY_LIMIT | Call only for an existing warning without a Google match. Default 60 reservations per UTC calendar month, upper bound 100. A direct phishing or malware category blocks. Other or inherited categories leave the warning in place. |
| URL Scanner | SCANNER_ACCOUNT_ID, SCANNER_TOKEN with URL Scanner Edit, SCAN_MONTHLY_LIMIT | Only the separate public-scan route can submit. Default 100 scan attempts per UTC calendar month, upper bound 5,000. The free allowance covers public scans only. |
| Quota counter | PROVIDER_BUDGET in wrangler.jsonc | SQLite-backed Durable Object stores aggregate counts, month and last operation time. Each attempted submission or intel lookup reserves a slot before the upstream call. A slot stays used on failure. No hostnames, scan IDs or user identities enter these counters. |

The production namespace and migration are declared in wrangler.jsonc. The local emulator uses temporary storage. Restarting the emulator resets its counters. Local and deployed quota counters are independent. Use simulated responses during development to avoid consuming account-wide quotas. Shared quotas can run out before an app cap. Credentials may also require specific account roles. Set a cap to zero or remove the relevant token to stop new submissions or intelligence calls.

Radar is supplemental. Listed domains can still be dangerous. Unlisted domains receive no penalty. A narrow look-alike rule flags digit substitutions or inserted hyphens. If the feed is missing or stale, ordinary checks continue and the evidence field records the missing source. The domain list is processed from [Cloudflare Radar](https://radar.cloudflare.com/) under [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/). Credit Cloudflare Radar and identify the normalization and comparison steps when displaying or redistributing derived ranking data. This prototype assumes noncommercial use.

## Android flow for a public scan

Keep automatic SMS, notification, QR, share and tap intake on `POST /v1/check`. Never chain a public submission automatically. The Android interface must display the exact proposed root and ask for confirmation. Suggested text follows.

> Publish a scan of https://example.org/ on Cloudflare Radar? Anyone may find the address, redirects, screenshots and report. The site will be visited by Cloudflare. Your message and sender details stay on this device.

Offer **Cancel** and **Publish public scan**. Omit the action for personal or private sites, links containing credentials, resets, invitations, login links and short codes. Only submit a public registrable domain the user has explicitly chosen. The backend cannot verify that the UI showed the prompt. Do not assume anonymity. The domain itself may identify an organization, and a root page can redirect or display private information.

1. After confirmation, POST JSON to `/v1/public-scan` using the same authorization header as the regular check.

```json
{"domain":"example.org","userInitiated":true,"publishPublicly":true}
```

The input must be an ASCII registrable domain. No paths, fragments, query strings, subdomains, known shorteners, IP addresses or private-suffix tenants are accepted. The request to Cloudflare contains only the HTTPS root and the public visibility setting. The service can still record account and request metadata. No client headers, custom cookies, message contents, tags or sender identifiers are forwarded.

2. HTTP 202 returns a signed ticket. Wait 20 seconds. POST the same hostname and the ticket to `/v1/public-scan/result`.

```json
{"domain":"example.org","ticket":"replace-with-the-returned-ticket"}
```

3. On 202, wait again and poll for up to ten minutes. The application spaces scanner API calls across all users by at least ten seconds. On 429, respect Retry-After for polls. A timeout after submission may mean a report already exists. Never resubmit automatically. All errors keep the action on hold. The ticket's expiry has no effect on the lifetime of a public report.
4. A completed report yields BLOCK or CONTINUE_CHECKS. The Worker extracts only the overall malicious flag after checking the returned task ID and exact submitted URL. It rejects oversized reports above 4 MiB, mismatches and malformed responses. A negative report does not clear a path, a different hostname or an earlier warning.

## Provider documentation

- [Radar API and licensing](https://developers.cloudflare.com/radar/) · [Popular domains](https://developers.cloudflare.com/api/radar/ranking/methods/top/)
- [DNS filtering](https://developers.cloudflare.com/1.1.1.1/setup/) · [Domain Intelligence](https://developers.cloudflare.com/api/intel/domains/methods/get/)
- [Threat Intelligence limits](https://developers.cloudflare.com/security-center/intel-apis/limits/) · [URL Scanner limits](https://developers.cloudflare.com/security-center/investigate/scan-limits/)
- [Workers KV pricing](https://developers.cloudflare.com/kv/platform/pricing/) · [Durable Objects free allowances](https://developers.cloudflare.com/durable-objects/platform/pricing/) · [Workers limits](https://developers.cloudflare.com/workers/platform/limits/)
