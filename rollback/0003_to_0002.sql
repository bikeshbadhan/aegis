-- Compensating migration. Run in a single transaction with writers paused.
-- Rebuild v2 from CURRENT rows, including changes made since the upgrade.
CREATE TABLE audit_guard (ok INTEGER NOT NULL CHECK (ok=1));
CREATE TABLE indicators_v2 (
  indicator_hash TEXT NOT NULL,
  sb_prefix TEXT NOT NULL,
  indicator_type TEXT NOT NULL CHECK (indicator_type IN ('url','host')),
  host_hash TEXT NOT NULL,
  source TEXT NOT NULL,
  threat_type TEXT NOT NULL CHECK (threat_type IN ('MALWARE','SOCIAL_ENGINEERING','UNWANTED_SOFTWARE')),
  confidence INTEGER NOT NULL DEFAULT 100,
  first_seen_ms INTEGER NOT NULL,
  last_seen_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  PRIMARY KEY (indicator_hash,source,indicator_type)
);
CREATE TABLE feed_runs_v2 (
  source TEXT PRIMARY KEY,
  last_attempt_ms INTEGER NOT NULL,
  last_success_ms INTEGER,
  status TEXT NOT NULL CHECK (status IN ('ok','error','disabled')),
  indicator_count INTEGER NOT NULL DEFAULT 0,
  error_code TEXT
);
INSERT INTO indicators_v2 SELECT * FROM threat_indicators;
INSERT INTO feed_runs_v2 SELECT * FROM feed_runs;
INSERT INTO audit_guard SELECT
  (SELECT count(*) FROM indicators_v2)=(SELECT count(*) FROM threat_observations)
  AND NOT EXISTS (SELECT * FROM indicators_v2 EXCEPT SELECT * FROM threat_indicators)
  AND NOT EXISTS (SELECT * FROM threat_indicators EXCEPT SELECT * FROM indicators_v2)
  AND NOT EXISTS (SELECT * FROM feed_runs EXCEPT SELECT * FROM feed_runs_v2)
  AND NOT EXISTS (SELECT * FROM feed_runs_v2 EXCEPT SELECT * FROM feed_runs)
  AND NOT EXISTS (SELECT * FROM pragma_foreign_key_check);
DROP VIEW threat_indicators;
DROP TRIGGER prune_expression;
DROP TRIGGER prune_host;
DROP TABLE threat_observations;
DROP TABLE threat_expressions;
DROP TABLE threat_hosts;
DROP TABLE feed_runs;
DROP TABLE threat_sources;
ALTER TABLE indicators_v2 RENAME TO threat_indicators;
ALTER TABLE feed_runs_v2 RENAME TO feed_runs;
CREATE INDEX idx_threat_indicators_prefix_exp ON threat_indicators(sb_prefix,expires_at_ms);
CREATE INDEX idx_threat_indicators_host_exp ON threat_indicators(host_hash,indicator_type,expires_at_ms);
CREATE INDEX idx_threat_indicators_source_exp ON threat_indicators(source,expires_at_ms);
DROP TABLE audit_guard;
