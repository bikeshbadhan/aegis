-- Privacy-preserving threat intelligence storage.
-- Stores only hashed/normalized threat indicators from external feeds or internal blocklists.
-- Never stores user queries, browsing history, or client identifiers.

CREATE TABLE IF NOT EXISTS threat_indicators (
  indicator_hash TEXT NOT NULL,
  sb_prefix TEXT NOT NULL,
  indicator_type TEXT NOT NULL CHECK (indicator_type IN ('url', 'host')),
  host_hash TEXT NOT NULL,
  source TEXT NOT NULL,
  threat_type TEXT NOT NULL CHECK (
    threat_type IN ('MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE')
  ),
  confidence INTEGER NOT NULL DEFAULT 100,
  first_seen_ms INTEGER NOT NULL,
  last_seen_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  PRIMARY KEY (indicator_hash, source)
);

CREATE INDEX IF NOT EXISTS idx_threat_indicators_prefix_exp
  ON threat_indicators (sb_prefix, expires_at_ms);

CREATE INDEX IF NOT EXISTS idx_threat_indicators_host_exp
  ON threat_indicators (host_hash, indicator_type, expires_at_ms);

CREATE INDEX IF NOT EXISTS idx_threat_indicators_source_exp
  ON threat_indicators (source, expires_at_ms);

CREATE TABLE IF NOT EXISTS feed_runs (
  source TEXT PRIMARY KEY,
  last_attempt_ms INTEGER NOT NULL,
  last_success_ms INTEGER,
  status TEXT NOT NULL CHECK (status IN ('ok', 'error', 'disabled')),
  indicator_count INTEGER NOT NULL DEFAULT 0,
  error_code TEXT
);
