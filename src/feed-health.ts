import type { Env } from "./providers.ts";
import type { FeedStatusRow, ThreatSource } from "./threat-db.ts";

export type ExternalFeed = Exclude<ThreatSource, "internal">;
const hour = 3_600_000;

// Freshness is independent of how often an operator refreshes the snapshot.
// Only ThreatFox supplies host-level indicators.
const maxAgeMs = {
  urlhaus: 3 * hour,
  threatfox: 3 * hour,
  openphish: 9 * hour,
  phishtank: 3 * hour,
};

export function enabledFeeds(env: Env): ExternalFeed[] {
  const sources: ExternalFeed[] = [];
  if (env.ABUSECH_AUTH_KEY?.trim()) sources.push("urlhaus", "threatfox");
  if (env.ENABLE_OPENPHISH === "true") sources.push("openphish");
  if (env.ENABLE_PHISHTANK === "true" || env.PHISHTANK_APP_KEY?.trim())
    sources.push("phishtank");
  return sources;
}

export function feedHealth(
  sources: ExternalFeed[],
  runs: FeedStatusRow[],
  nowMs: number,
) {
  return sources.map((source) => {
    const run = runs.find((row) => row.source === source);
    const last = run?.lastSuccessMs;
    const freshUntilMs =
      run?.status !== "disabled" && last != null && last <= nowMs
        ? last + maxAgeMs[source]
        : 0;
    return {
      source,
      freshUntilMs,
      fresh: freshUntilMs > nowMs,
      failed: run?.status === "error",
    };
  });
}
