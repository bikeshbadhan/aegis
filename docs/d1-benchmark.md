# D1 benchmark and capacity review

**Recommendation · defer production migration until the write budget is verified.** On this fixture v3 saves 31.70% of database space and reduces writes by 60% on repeated URLhaus rows. It increases writes for first-time hosts. Neither a general lookup speedup nor a guarantee of fitting the free tier follows from the results.

## Method

Run `npm run db:benchmark` and `npm run db:benchmark -- --reverse`. Both use fresh, ephemeral Miniflare D1 instances, synthetic inputs and the real TypeScript storage functions. No IP, domain, raw URL, secret or digest from production was imported. [Forward measurements](d1-benchmark-forward.json) and [reverse measurements](d1-benchmark-reverse.json) include the full data. Node 24.22.1, Miniflare 5.20261208.1, compatibility date 2026-12-01.

The initial 7,234 observations span 561 hosts, 7,187 expression hashes, 7,218 scoped identities, 6,625 URLhaus URLs including 6,402 on one host, 418 ThreatFox hosts and 191 ThreatFox URLs. There are 31 dual-scope hashes and 16 shared scoped indicators. The fixture reproduces cardinalities and skew. It uses controlled expiry and inputs, independent of actual feed content.

The instrumented binding sums D1 [return metadata](https://developers.cloudflare.com/d1/worker-api/return-object/) per operation, counting one call per batch, using `all()` and taking the first row for single-row SQL. Latency measures wall time through the local binding including serialization, scheduling, host hashing where applicable and assertions. Excludes HTTP, Clerk, provider network and cold schema detection. Miniflare bridge overhead, especially for large arrays of prepared statements, can dominate. These results cannot predict deployed latency or billing. Workloads run serially with five warmups and 60 samples for each lookup. Timings below are median / p95 milliseconds in the forward run. The second run reversed schema order.

| Operation | v2 ms | v3 ms | v2 → v3 rows read | Calls |
|---|---:|---:|---:|---:|
| Inherited host hit | 2.845 / 3.397 | 2.763 / 3.258 | 8 → 7 | 1 |
| Shared host miss | 4.975 / 5.395 | 4.921 / 8.146 | 9 → 7 | 2 |
| One prefix hit | 4.781 / 5.170 | 4.776 / 6.857 | 7 → 9 | 2 |
| One prefix miss | 4.707 / 5.676 | 4.669 / 5.888 | 6 → 5 | 2 |
| 30 matching prefixes | 4.639 / 5.580 | 4.884 / 7.009 | 124 → 184 | 2 |
| Active counts and feed health | 4.356 / 4.726 | 4.464 / 5.488 | 7,238 → 7,238 | 2 |

Every lookup wrote zero rows. In reverse order host-hit medians were 2.512 → 3.014 ms and one-prefix hit medians 4.428 → 5.007 ms. The v3 tail was generally slower. A status poll every minute alone would read about 10.42 million rows/day at this size. Use the public liveness route for frequent monitoring.

SQLite query plans use v2 prefix/expiry or host/type/expiry indexes. V3 seeks the prefix index or covering expression digest index and then the observation primary key. Both versions use a temporary sort for confidence and recency. Expiry moved to the observation side, so matching expired candidates may cost extra reads. Source pruning and counts retain the source/expiry range index. Health groups active observations without joining hosts.

## Writes and storage

| Operation | v2 → v3 median ms | v2 → v3 reads | v2 → v3 writes | Calls each |
|---|---:|---:|---:|---:|
| Initial population, once | 8,197.677 → 677.322 | 14,477 → 65,117 | 36,178 → 44,342 | 84 |
| URLhaus, 500 repeats, 7 runs | 584.122 → 48.235 | 8,129 → 10,629 | 2,501 → 1,001 | 8 |
| URLhaus, 300 new URLs on existing hosts, 200 repeats, 300 pruned, once | 558.294 → 65.212 | 7,829 → 12,127 | 2,801 → 2,800 | 8 |
| ThreatFox storage, 150 existing hosts, 5 runs | 174.352 → 20.201 | 1,064 → 1,814 | 751 → 301 | 5 |
| Two disabled feed updates, once | 9.883 → 10.063 | 8 → 6 | 2 → 2 | 4 |
| URLhaus stress, 500 new URLs on 500 new hosts, once | 578.992 → 66.275 | 7,629 → 11,129 | 2,501 → 4,001 | 8 |

The URLhaus samples include parsing a stubbed response, URL canonicalization, hashing, deduplication, SQL, cleanup and status. The ThreatFox sample isolates storage. v2 submits 100 prepared statements per full chunk. v3 submits three set-based statements using JSON input per chunk. The gain includes that batching change. Seed is a harness operation across multiple loaders, too large for a single free Worker invocation. After mixed churn the script compares every projected observation across both versions. The novelty sample runs separately after the round trip.

| Local D1 storage metric | Bytes |
|---|---:|
| v2 fresh population | 2,584,576 |
| v3 fresh population | 1,765,376 |
| v2 / v3 after updates, before round trip | 2,609,152 / 1,802,240 |
| v2 → v3 peak reported / final | 4,415,488 / 1,806,336 |
| v3 → v2 peak reported / final | 3,448,832 / 2,453,504 |

Peak is the largest statement-level `size_after`, excluding unreported temporary storage. Local upgrade took 73.38 ms with 167,585 reads and 44,400 writes. Rollback took 45.85 ms with 173,932 reads and 36,200 writes. Reverse-run costs were 85.38 and 49.03 ms. These numbers include integrity guards, exclude the CLI ledger and can change with data. The independent live v2 size reported during the audit was 2,637,824 bytes.

## Free-plan implications

[Cloudflare pricing](https://developers.cloudflare.com/d1/platform/pricing/) gives 5 million rows read and 100,000 written daily, with 5 GB shared storage. [D1 limits](https://developers.cloudflare.com/d1/platform/limits/) give 500 MB per free database and 50 D1 calls per free Worker invocation. A batch counts once toward the invocation limit. Index maintenance contributes writes. The measured seed footprint is under 0.6% of one free database for both designs.

The following projections model the former automatic schedule. The manual-only release runs zero refreshes until explicitly requested. For that release, multiply per-cycle cost by the number of operator requests that actually run.

Model 25 successful refreshes/day (24 hourly plus the daily Radar job also refreshes feeds), one indicated URLhaus sample, 150 existing ThreatFox observations, two disabled feeds each time. Values multiply measured per-cycle costs by 25. These are scenarios at the measured cardinality, not a simulation of a growing database. Excludes cooldown probes, schema detection, application traffic, retries, other databases and migration. Hourly and daily timing can affect skips. The two enabled sources add two cooldown calls per cycle. The illustrative repeat cycle uses 8 + 5 + 4 + 2 = 19 D1 calls before cold detection. Two 500-entry and two 1,000-entry loaders could need 46 calls before cold detection. Recheck ceilings as optional feeds change.

| URLhaus mix | v2 reads / writes per day | v3 reads / writes per day | v3 free writes |
|---|---:|---:|---:|
| Repeats | 230,025 / 81,350 | 311,225 / 32,600 | 32.6% |
| Mixed and pruning | 222,525 / 88,850 | 348,675 / 77,575 | 77.6% |
| All new hosts | 217,525 / 81,350 | 323,725 / 107,600 | 107.6% |

At mixed churn, adding one upgrade to ordinary traffic projects 121,975 writes. Upgrade and rollback alone use about 80,600. Check **account-wide** headroom and allow for recovery before scheduling a change. If headroom is insufficient, defer the change. Avoid silently reducing feed frequency or dropping observations. The workload-dependent cost does not justify materializing a duplicate flat lookup table or a second mutable prefix. The virtual prefix has one index. The source count is an attempt-time snapshot required for historical round trips. Live health recomputes it because expiry can change counts between attempts.
