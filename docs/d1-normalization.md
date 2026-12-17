# AEGIS D1 normalization audit

16 December 2026 · `aegis-threats` · **production schema 0003**

## Production release following the audit

The operator approved a single rollout with manual-only feed and Radar refreshes. Worker version `92eb1e3e-48da-4b85-84cf-cbaf50710853` replaced `2b3050a9-3215-4fde-bffc-cfb17f99d901` at 100% traffic. The live endpoint is [aegis-ps05.bikesh.workers.dev](https://aegis-ps05.bikesh.workers.dev/health). All ten existing secret names and the D1, KV, rate limiter and SQLite Durable Object bindings were retained. The deployed schedule list was explicitly cleared through the [schedules API](https://developers.cloudflare.com/api/workers/scripts/schedules/methods/update/) and verified empty. An empty cf trigger array alone left the old registrations in place. Administrator access remains disabled pending operator configuration of `CLERK_ADMIN_IDS`. See [manual refresh instructions](cloudflare.md#feed-refresh-behavior).

Only 0003 was pending. The [D1 Time Travel](https://developers.cloudflare.com/d1/reference/time-travel/) bookmark immediately before migration was `00000031-00000000-00005143-d4ab82fa7c86704c92b4b1ffe05c3333`. It is subject to plan retention. A point-in-time restore would discard later updates and must be coordinated separately. Restore the database to v2 before ever reverting to a v2-only Worker.

| Cutover invariant | Before | After |
|---|---:|---:|
| Observations | 7,014 | 7,014 |
| Distinct hosts | 697 | 697 |
| Expressions | 6,974 | 6,974 |
| Scoped identities | 7,005 | 7,005 |
| URLhaus URLs | 6,157 | 6,157 |
| ThreatFox hosts / URLs | 532 / 325 | 532 / 325 |
| Foreign key violations | 0 | 0 |

The earlier audit snapshot below was taken several refreshes before this release. Post-migration quick check returned ok. Both lookup probes matched, 31 expressions had both scopes, and there were zero orphaned expressions and zero prefixes of invalid length. D1 reported 1,765,376 bytes. Last successful feed timestamps stayed at 15:07:15 UTC. The operator requested no refresh. The preflight reported 45,588 writes and a cardinality-matched local rehearsal estimated about 43,400 additional writes. Account analytics can lag. Recheck usage before a bulk update or an inverse migration.

## Original audit on 0002

**Original audit recommendation.** Keep production on 0002 pending a separate rollout decision. The normalized design prevents prefix and host mapping drift, saves 31.7% of local database space, and cuts repeat-update writes. It costs more for new hosts and positive prefix queries. [Measurements and free-tier model](d1-benchmark.md) include the migration and recovery budget. The 500-new-host scenario would use 107.6% of the daily write allowance before other applications. No production writes, deployments, provider calls or secret changes were part of this audit.

## Evidence and scope

Read-only D1 schema, ledger and grouped SELECTs on 2026-12-16 at 10:35 UTC reported zero writes. The measurements are a point-in-time sample across queries, without a lock on production. See [repeatable inventory queries](d1-inventory.sql). The audit examined SQL, the deployed schema, Worker and local bootstrap, ingestion, query plans, health, API, browser hashing and tests. KV, rate limiting, and the SQLite-backed ProviderBudget Durable Object are independent of D1. No customer identity, submitted URL or lookup history is needed.

| Feed | Scope | Rows | Active | Distinct hosts | Distinct expressions | Distinct prefixes |
|---|---|---:|---:|---:|---:|---:|
| URLhaus | URL | 6,625 | 6,625 | 54 | 6,625 | 6,625 |
| ThreatFox | host | 418 | 418 | 418 | 418 | 418 |
| ThreatFox | URL | 191 | 191 | 152 | 191 | 191 |

Both last succeeded at 10:07:15 UTC. OpenPhish and PhishTank were disabled. There were 7,234 observations, 561 distinct host digests, 7,187 expression digests, 7,218 scoped identities and two contributing sources. **31 expression digests occurred in both scopes**, and there were 16 additional source observations of existing scoped identities. The live snapshot had no expression mapped to multiple hosts or prefixes, no host mapped to multiple host-scope expressions, no incorrectly shaped digests, prefix mismatches, confidence violations, nonpositive observation lifetimes or reversed first/last times. Cardinalities are evidence, never proof of a business key.

### Why one URLhaus host dominates

6,402 / 6,625 = **96.6340%**. The earlier 96.56% could refer to a different refresh window. The database retains the most recent state, so the earlier numerator cannot be reconstructed. The largest group equals the SHA-256 of the exact text `raw.githubusercontent.com` using an independent Node crypto calculation. A second group of 148 equals `github.com`. No URLhaus host matched common empty, null, undefined or object placeholders. The top group alone spans 6,402 distinct expressions, 6,402 prefixes and 1,101 different first-seen timestamps. The source spanned 26 last-seen timestamps. This is consistent with many different URLs under a shared file-serving hostname. A single-host block would have a large false-positive cost.

Reproduce the hostname hypothesis locally without contacting that host.

```sh
node -e 'console.log(require("node:crypto").createHash("sha256").update("raw.githubusercontent.com","utf8").digest("base64"))'
```

1. [URLhaus ingestion](../src/feeds.ts) consumes each row's URL, independent of a supplied host field. It samples at most 500 recent rows per attempt, skips offline rows, and drops unsupported IP literals and invalid hosts. This selection and the rolling TTL can amplify concentration. These counts do not estimate the global distribution of URLhaus.
2. [Canonicalization](../src/threat-db.ts) strips control whitespace and parses HTTP(S) authority with the URL parser, which handles lowercase, ports, IDNA and userinfo. It normalizes dots and checks [public hostname syntax](../src/input.ts) with tldts. It retains the exact hostname including subdomains. Paths are repeatedly percent-decoded, dot segments and repeated slashes normalized, and bytes re-escaped. Query text participates, fragments and ports do not. URL input is bounded at 2,048 characters. Host feed entries use stricter direct ASCII hostname validation.
3. The digest of UTF-8 hostname alone is H. The digest of hostname + canonical path + query is D. A host observation hashes hostname + "/" for D, sharing the root URL expression. Prefix P is standard padded Base64 of the **first four digest bytes**. String truncation of Base64 would be incorrect. The [Safe Browsing specification](https://developers.google.com/safe-browsing/reference/URLs.and.Hashing) describes the underlying expression model. AEGIS deliberately restricts input to supported public domain names. The browser rejects userinfo and allows longer URL input than ingestion. The feed parser discards userinfo and uses the real authority. No canonicalization changes were applied.
4. [Regression vectors](../test/normalization.test.mjs) independently specify expected hosts and expressions and compare Web Crypto with Node crypto. They cover host-like strings outside the authority, encoded and internationalized names, dot normalization, fragments, ports, repeated escapes, IP and invalid input. A simulated 500-row URLhaus response exercises the real loader with 483 same-host entries. Offline, IP and duplicate rows leave 497 distinct observations on 15 hosts. That shared host remains unblocked at host scope.

The evidence identifies the stored host and rules out a general constant-host or prefix bug in the exercised path. D1 stores one-way digests. Without the historical raw feed one cannot independently rederive the original hostname for every observed expression, identify each path, or infer a particular campaign. No raw feed credentials were used. Digest matching of a guessed public hostname also demonstrates that hashes are pseudonymous, not confidential.

## Before 0003

```mermaid
erDiagram
  THREAT_INDICATORS {
    text indicator_hash PK
    text source PK
    text indicator_type PK
    text sb_prefix
    text host_hash
    text threat_type
    integer confidence
    integer first_seen_ms
    integer last_seen_ms
    integer expires_at_ms
  }
  FEED_RUNS {
    text source PK
    integer last_attempt_ms
    integer last_success_ms
    text status
    integer indicator_count
    text error_code
  }
  FEED_RUNS o|..o{ THREAT_INDICATORS : "logical source match only"
```

- [0001](../migrations/0001_threat_feeds.sql) used (D,S). Two entries from one source for a hostname and its root overwrote one another. [0002](../migrations/0002_indicator_scope.sql) rebuilt with (D,S,T), copied every surviving row and rebuilt the three secondary indexes. It could not reconstruct previously overwritten data. Both applied on December 14 at 09:41:53 UTC. Existing tables match the migration definitions. No custom triggers, views or foreign keys were present in production.
- The rowid indicator table requires all ten fields. Scope and threat type have enumeration checks. Confidence defaults to 100. No SQL digest, prefix correspondence, timestamp, confidence range or source validity checks existed. The primary key has a unique autoindex. Secondary indexes are `idx_threat_indicators_prefix_exp(P,expires_at_ms)`, `idx_threat_indicators_host_exp(H,T,expires_at_ms)` and `idx_threat_indicators_source_exp(S,expires_at_ms)`.
- Feed state is one row per source, not a run log. It has a source autoindex, required attempt, status and count, a three-value status check, default count zero, nullable last success and nullable error. SQLite's ordinary rowid TEXT PRIMARY KEY permits null without an explicit NOT NULL. The legacy writer supplies S. The new migration rejects nulls.
- Runtime bootstrap on an empty binding creates v2. Explicit migrations own upgrades. An installed v1 produces a schema error and a held verdict. The updated Worker recognizes v2 tables and the v3 view with the expected observation primary key. The release caches schema detection on the binding for at most one minute. Keep writers paused through that window.

## Functional dependencies and normal forms

D denotes full expression digest, H host digest, P prefix, S source, T scope and A the five observation fields (threat, confidence, first seen, last seen, expiry). E and B denote expression ID and host ID. Keys below are minimal domain keys, ignoring SQLite row locators. The audit assumes collision-resistant hashing, a deterministic canonicalizer and one current observation per scoped expression and source. A digest collision violating D → H aborts migration. Hashes and opaque BLOBs are atomic for this application.

| Relation | Candidate keys and minimal nontrivial dependencies | 1NF | 2NF | 3NF | BCNF |
|---|---|:---:|:---:|:---:|:---:|
| 0001 indicators, historical | DS → T,A under its restrictive key. D → P,H | Yes | No | No | No |
| 0002 indicators | DST → A. D → P,H | Yes | No | No | No |
| 0002 feed_runs | S → attempt, success, status, count, error under the non-null domain | Yes | Yes* | Yes* | Yes* |
| 0003 threat_sources | S alone, no nontrivial FD | Yes | Yes | Yes | Yes |
| 0003 threat_hosts | B and H. B → H and H → B | Yes | Yes | Yes | Yes |
| 0003 threat_expressions | E and D. E → D, D → E,B,P | Yes | Yes | Yes | Yes |
| 0003 threat_observations | ETS → A | Yes | Yes | Yes | Yes |
| 0003 feed_runs | S → attempt, success, status, count, error | Yes | Yes | Yes | Yes |
| d1_migrations, managed | id → name, applied_at. Non-null names also identify rows by UNIQUE | Yes | Yes* | Yes* | Yes* |
| _cf_KV, managed | key → value, WITHOUT ROWID | Yes | Yes | Yes | Yes |
| sqlite_sequence, engine-maintained | Intended table name → sequence counter. No declared unique key | Yes | Yes* | Yes* | Yes* |

\* Logical evaluation under the managed/non-null key invariant. SQLite allows null migration names and multiple nulls in the v2 source column, so those names alone are not unconditional SQL candidate keys. For sqlite_sequence the engine maintains one counter per autoincrement table in ordinary use. Arbitrary manual edits could violate that invariant. No system table was altered. The migration ledger is AUTOINCREMENT with a unique name index and required timestamp default. Transient staging tables inherit the target FDs. The single-column guard is discarded within the transaction.

**Partial dependencies.** D is a proper subset of DS and DST and determines two non-prime fields. This violates 2NF and independently breaks the determinant tests for 3NF and BCNF. Neither source, scope nor prefix determines a threat or lifetime across the model. P is collision-prone. H cannot determine D for URLs. In the host-only restriction H and D identify each other, so HS is an alternate key for that restricted subset. It is not a key of the combined relation.

**Transitive dependencies.** DST → D → H,P has a trivial first projection and is the partial dependency above. There is no additional established non-key-to-non-key dependency inside v2. In a flattened join, DST → S → feed state and E → B → H would duplicate independently changing facts. V3 separates these. E → D → P in expressions is benign because both E and D are candidate keys. Status does not specify the error or time. Provider-specific TTL defaults and confidence constants are policy, not schema-wide FDs. The count at the last attempt and the current active count describe different instants. Only the former is stored.

## After 0003

```mermaid
erDiagram
  THREAT_HOSTS ||--o{ THREAT_EXPRESSIONS : owns
  THREAT_EXPRESSIONS ||--o{ THREAT_OBSERVATIONS : identifies
  THREAT_SOURCES ||--o{ THREAT_OBSERVATIONS : supplies
  THREAT_SOURCES ||--o| FEED_RUNS : reports
  THREAT_HOSTS {
    integer host_id PK
    text host_hash UK
  }
  THREAT_EXPRESSIONS {
    integer expr_id PK
    text indicator_hash UK
    integer host_id FK
    text sb_prefix "generated virtual"
  }
  THREAT_OBSERVATIONS {
    integer expr_id PK,FK
    text indicator_type PK
    text source PK,FK
    text threat_type
    integer confidence
    integer first_seen_ms
    integer last_seen_ms
    integer expires_at_ms
  }
  THREAT_SOURCES {
    text source PK
  }
  FEED_RUNS {
    text source PK,FK
    integer last_attempt_ms
    integer last_success_ms
    text status
    integer indicator_count
    text error_code
  }
```

[0003](../migrations/0003_normalize_threats.sql) uses integer host and expression keys with unique canonical Base64 SHA-256 digests. The five permitted source names form a controlled vocabulary. Sources can have state without entries or entries before the first success. An indicator is (E,T), represented by the projection of observations. A separate indicator table would contain only that pair without independent attributes. The scope stays in the observation key, so identical expression digests can have independent scope, source, threat, confidence and expiry.

Two expression indexes support prefix probes and the host foreign key/last-reference check. The prefix is virtual and indexed. Its sixth Base64 symbol is derived from the two high bits of the original sixth symbol. Observations use a WITHOUT ROWID composite primary key and a source/expiry index. Sources and feed status are WITHOUT ROWID. The migration adds digest alphabet, length, padding, integer timestamp, positive lifetime, confidence 0–100, source FK and nonnegative count constraints. Original classifications and status checks remain. First seen is provider time and can reflect clock skew. No ordering constraint against local last seen is imposed. Cleanup triggers remove the expression and host only after their final reference disappears. A read-only view projects the old ten columns. It is not a writable API.

**Losslessness.** Split R(D,S,T,P,H,A) into X(D,P,H) and O(D,S,T,A). Their intersection D determines X. Each observation joins to exactly one X with no spurious tuples. Replacing H and D by B and E is bijective on the referenced domains through UNIQUE NOT NULL and enforced references. Each source has one dictionary entry. Feed state is migrated independently, never inner-joined into the assertion set. This preserves disabled or empty sources. Equality is checked by counts and bidirectional EXCEPT before removal of the originals. The inverse reconstructs both v2 tables from their current contents. New IDs are implementation details.

**Preservation.** All unconditional domain FDs are preserved. The expression row enforces D → P,B and the host row B → H. D ↔ E and ETS → A imply DST → A. Feed state still depends only on S. No BCNF split sacrifices an unconditional FD. The conditional host-only H → D rule is checked during migration and follows from the canonical host builder. It is not independently enforceable by the observation PK on arbitrary SQL writes. SQL cannot reconstruct the original hostname to prove that D hashes its root. Direct inserts must use the builders. V3 host lookup relies on this invariant. The flat compatibility view has the old partial dependencies but stores no duplicate facts.

## Ingestion and lookup contract

| Writer | Processed inputs | Refresh floor | Lifetime | Freshness window |
|---|---|---:|---:|---:|
| URLhaus | First 500 rows, accepted HTTP(S) URLs excluding offline, confidence 95 | 5 min | 24 h | 3 h |
| ThreatFox | One-day query, first 500 rows, URL/domain, confidence at least 50, missing defaults to 75 | 15 min | 48 h | 3 h |
| OpenPhish | Opt-in text feed, up to 1,000 accepted URLs, confidence 90 | 6 h | 24 h | 9 h |
| PhishTank | Opt-in verified and online URLs, up to 1,000, confidence 95 | 1 h | 24 h | 3 h |
| Internal | One host or URL per helper call, confidence defaults to 100 | on demand | 7 d default, 60 s floor | none |

- The two abuse.ch adapters classify phishing tags or threat strings as social engineering and otherwise use malware. The phishing feeds use social engineering. No host evidence is inferred from URL-only entries. At audit time the scheduled job ran hourly and daily, with first-use background initialization. The subsequent manual-only release removes both paths. Only an explicit operator request can refresh snapshots. The coordinator merges simultaneous feed requests. The [feed state machine](../src/feed-health.ts) reads the last successful snapshot even after an error until it expires. The cooldown reads the last attempt and status by S.
- Within a source, expired inputs are skipped and (T,D) duplicates prefer later expiry then higher confidence. Across refreshes an upsert preserves the original first seen and replaces the current metadata and TTL, even if shorter. V3 uses three statements per 100-row chunk to intern hosts, intern expressions and upsert observations. A conflicting mapping violates NOT NULL and rolls back that batch. Full feed refreshes remain multi-batch. A later error can leave partial positives, without advancing the last successful snapshot. Never interpret a failed refresh as an empty healthy feed.
- A successful refresh deletes rows for that source with expiry ≤ now, counts active observations, then writes status. Error or disabled status records a count and preserves previous success time. An expired row from an inactive source can remain stored until its next successful prune. Every serving query filters on expiry > now. Internal cleanup remains write-driven. `/v1/status` groups active counts by source, reads the feed rows and replaces the historical count in its response.
- `/v1/check` considers the exact host and bounded suffixes down to the registrable domain when present in that range, including private suffix rules. V2 probes H and T. V3 computes each candidate's D for its root and probes the unique expression index plus **T = host**. It avoids traversing thousands of URLs on a shared host. Highest confidence then latest last seen wins. Exact ties have no guaranteed order in either version. A root URL by itself never causes an inherited host block.
- `/v1/threat-hashes` accepts 1–30 distinct four-byte prefixes. Both scopes remain eligible. Rows are ordered by confidence and recency. More than 1,024 candidates fail closed using a 1,025-row probe. The response retains full candidate digest, threat and source without adding scope or exposing host associations. A client compares full hashes locally. TTL is bounded by 300 seconds, earliest returned expiry and coverage. Missing, failed or stale coverage yields 503 with zero TTL and still-valid candidates, preserving blocking evidence. Only ThreatFox affects negative host coverage. The original `/v1/url-hashes` Google path, authentication, quotas, user consent, and external API schemas are unchanged.
- Storage contains no raw URLs, plaintext hosts, path or query fields, user tokens or client identifiers. No reverse dictionary or lookup log was added. Full URLs are sent to outside services only through existing explicit paths. Prefixes are not unique, and guessed public targets can be hashed offline. Avoid printing digests, including in migration error reports.

## Local tests and operational runbook

Use Node 24.22+ in the 24.x series. The project pins cf 1.1.0. Its [Wrangler migration guide](https://developers.cloudflare.com/cf/wrangler/migrate/) describes selection of the build backend. The project now uses `cloudflare.config.ts`, `cf build`, `cf workers secrets` and `cf d1 migrations`. The Wrangler package supplies the bundler and the trigger-aware SQL splitter for the local harness. Project scripts do not invoke its CLI. The Worker name, D1 ID, quota namespace, SQLite export and named Durable Object binding are retained. The manual-only release pins the existing REPUTATION namespace and clears the schedules. The cf CLI has separate authentication. No remote login, publication, secret update or schema cutover is part of these commands.

```sh
npm ci
npm run check
npm run db:verify
npm run db:local
npm run db:benchmark
npm run db:benchmark -- --reverse
```

`db:local` applies numbered migrations to local cf state only. The runtime and benchmark use separate throwaway Miniflare databases. The installed cf local explorer returned 404 for `cf d1 query --local`. Do not remove the local flag to work around that. Check the disposable migration ledger and indexes with read-only SQLite, or use the D1 binding in `db:verify`. The tests verify malformed-prefix abort, lossless upgrade, post-upgrade mutation, rollback, new upgrade, expiry, orphan cleanup, foreign keys, partial evidence, scope independence, API behavior, and collisions in overfull prefix buckets. Run `npm --prefix ui test` where the local console is present.

### Future cutover, subject to separate approval

1. Confirm account and database identity, existing 0001/0002 ledger, live schema, fresh feed runs, active counts, capacity and a tested point-in-time recovery option. Use [inventory SQL](d1-inventory.sql) on the selected DB. Check for custom dependencies on either v2 table, unexpected sources, malformed rows, nulls and conflicting mappings. Investigate anomalies before proceeding. Never merge conflicting observations by selecting an arbitrary group representative.
2. Deploy the dual-version reader/writer first under a separate change. Verify on v2. Pause cron, background initialization, internal writers and traffic during schema switch. Drain stale instances. Old code issues table/index DDL and UPSERT against the former table. It cannot operate on the v3 view.
3. Use one [D1 migration](https://developers.cloudflare.com/d1/reference/migrations/) for the entire numbered file. Never paste fragments or split trigger bodies on semicolons. In local simulation the harness uses one [atomic batch](https://developers.cloudflare.com/d1/worker-api/d1-database/) per file with [foreign keys enforced](https://developers.cloudflare.com/d1/sql-api/foreign-keys/). There is no foreign key disable step. Keep the ledger managed by the migration runner.
4. Verify both comparison directions, active counts at a common timestamp, source statuses, expiry, host and root canaries, prefix response, query plan, zero foreign key violations and a successful integrity check. Allow the one-minute schema cache to expire before the next operator write. Monitor manual refresh outcomes and account-wide read/write headroom. No ordinary request should execute migration SQL.

### Rollback

If a guard or statement aborts the transactional upgrade, inspect the ledger and v2 data before retrying. A failed migration does not need an inverse script. After a successful upgrade, stop writers and traffic again. Use [the compensating SQL](../rollback/0003_to_0002.sql) as the **next unused forward migration**. The following rehearsal is only for a disposable copy whose last applied file is 0003.

```sh
cp rollback/0003_to_0002.sql migrations/0004_restore_v2.sql
npm run db:local
# Optional rehearsal of a later upgrade after verifying the restored state
cp migrations/0003_normalize_threats.sql migrations/0005_restore_v3.sql
npm run db:local
```

The inverse rebuilds the v2 primary key, checks, three secondary indexes and feed state from the current v3 projection, including new observations. It verifies both directions and drops dependent triggers and tables in child-first order. Never delete ledger rows or copy the inverse into the normal migration stream in advance. Verify both data sets, ledger, FK and integrity checks before restarting the dual-version Worker on v2. Only then consider a previous Worker release. A point-in-time restore is a last resort because it can discard writes after the restore point. Rollback to 0001 would collapse scopes and is deliberately excluded.
