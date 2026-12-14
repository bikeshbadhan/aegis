-- Preserve each scope independently when the same source reports both
-- a hostname and its root URL. Both produce the same expression digest.
CREATE TABLE threat_indicators_v2 (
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
  PRIMARY KEY (indicator_hash, source, indicator_type)
);

INSERT INTO threat_indicators_v2 (
  indicator_hash, sb_prefix, indicator_type, host_hash, source, threat_type,
  confidence, first_seen_ms, last_seen_ms, expires_at_ms
)
SELECT indicator_hash, sb_prefix, indicator_type, host_hash, source, threat_type,
       confidence, first_seen_ms, last_seen_ms, expires_at_ms
FROM threat_indicators;

DROP TABLE threat_indicators;
ALTER TABLE threat_indicators_v2 RENAME TO threat_indicators;

CREATE INDEX IF NOT EXISTS idx_threat_indicators_prefix_exp
  ON threat_indicators (sb_prefix, expires_at_ms);

CREATE INDEX IF NOT EXISTS idx_threat_indicators_host_exp
  ON threat_indicators (host_hash, indicator_type, expires_at_ms);

CREATE INDEX IF NOT EXISTS idx_threat_indicators_source_exp
  ON threat_indicators (source, expires_at_ms);
