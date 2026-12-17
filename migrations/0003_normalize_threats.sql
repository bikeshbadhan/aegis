-- Apply as one transactional D1 migration after 0002. Never run statement by statement.
-- Abort before removing either source table if any projection would lose information.
CREATE TABLE audit_guard (ok INTEGER NOT NULL CHECK (ok = 1));
INSERT INTO audit_guard SELECT count(*) FROM pragma_table_info('threat_indicators')
 WHERE name='indicator_type' AND pk=3;

CREATE TABLE threat_sources (
  source TEXT PRIMARY KEY NOT NULL CHECK(source IN
    ('urlhaus','threatfox','openphish','phishtank','internal'))
) WITHOUT ROWID;
INSERT INTO threat_sources VALUES ('urlhaus'),('threatfox'),('openphish'),('phishtank'),('internal');

CREATE TABLE threat_hosts (
  host_id INTEGER PRIMARY KEY,
  host_hash TEXT NOT NULL UNIQUE CHECK (
    length(host_hash)=44 AND host_hash GLOB '*[AEIMQUYcgkosw048]='
    AND substr(host_hash,1,43) NOT GLOB '*[^A-Za-z0-9+/]*')
);
CREATE TABLE threat_expressions (
  expr_id INTEGER PRIMARY KEY,
  indicator_hash TEXT NOT NULL UNIQUE CHECK (
    length(indicator_hash)=44 AND indicator_hash GLOB '*[AEIMQUYcgkosw048]='
    AND substr(indicator_hash,1,43) NOT GLOB '*[^A-Za-z0-9+/]*'),
  host_id INTEGER NOT NULL REFERENCES threat_hosts(host_id),
  -- Four raw bytes encode to five whole Base64 characters plus two bits and padding.
  sb_prefix TEXT GENERATED ALWAYS AS (
    substr(indicator_hash,1,5) ||
    substr('AQgw',1+(instr('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/',
      substr(indicator_hash,6,1))-1)/16,1) || '=='
  ) VIRTUAL
);
CREATE INDEX idx_expression_prefix ON threat_expressions(sb_prefix);
CREATE INDEX idx_expression_host ON threat_expressions(host_id);

CREATE TABLE threat_observations (
  expr_id INTEGER NOT NULL REFERENCES threat_expressions(expr_id),
  indicator_type TEXT NOT NULL CHECK (indicator_type IN ('url','host')),
  source TEXT NOT NULL REFERENCES threat_sources(source),
  threat_type TEXT NOT NULL CHECK (threat_type IN
    ('MALWARE','SOCIAL_ENGINEERING','UNWANTED_SOFTWARE')),
  confidence INTEGER NOT NULL DEFAULT 100 CHECK (
    typeof(confidence)='integer' AND confidence BETWEEN 0 AND 100),
  first_seen_ms INTEGER NOT NULL CHECK(typeof(first_seen_ms)='integer'),
  last_seen_ms INTEGER NOT NULL CHECK(typeof(last_seen_ms)='integer'),
  expires_at_ms INTEGER NOT NULL CHECK(typeof(expires_at_ms)='integer' AND expires_at_ms>last_seen_ms),
  PRIMARY KEY (expr_id,indicator_type,source)
) WITHOUT ROWID;
CREATE INDEX idx_observation_source_exp ON threat_observations(source,expires_at_ms);

CREATE TABLE feed_runs_v3 (
  source TEXT NOT NULL PRIMARY KEY REFERENCES threat_sources(source),
  last_attempt_ms INTEGER NOT NULL CHECK(typeof(last_attempt_ms)='integer'),
  last_success_ms INTEGER CHECK(last_success_ms IS NULL OR typeof(last_success_ms)='integer'),
  status TEXT NOT NULL CHECK(status IN ('ok','error','disabled')),
  indicator_count INTEGER NOT NULL DEFAULT 0 CHECK(typeof(indicator_count)='integer' AND indicator_count>=0),
  error_code TEXT
) WITHOUT ROWID;

INSERT INTO threat_hosts(host_hash) SELECT DISTINCT host_hash FROM threat_indicators;
-- Conflicting host mappings violate the unique digest constraint.
INSERT INTO threat_expressions(indicator_hash,host_id)
  SELECT DISTINCT i.indicator_hash,h.host_id FROM threat_indicators i
  JOIN threat_hosts h USING(host_hash);
INSERT INTO threat_observations
  SELECT e.expr_id,i.indicator_type,i.source,i.threat_type,i.confidence,
    i.first_seen_ms,i.last_seen_ms,i.expires_at_ms
  FROM threat_indicators i JOIN threat_expressions e USING(indicator_hash);
INSERT INTO feed_runs_v3 SELECT * FROM feed_runs;

ALTER TABLE threat_indicators RENAME TO indicators_v2;
CREATE VIEW threat_indicators AS
  SELECT e.indicator_hash,e.sb_prefix,o.indicator_type,h.host_hash,o.source,
    o.threat_type,o.confidence,o.first_seen_ms,o.last_seen_ms,o.expires_at_ms
  FROM threat_observations o JOIN threat_expressions e USING(expr_id)
  JOIN threat_hosts h USING(host_id);

INSERT INTO audit_guard SELECT
  (SELECT count(*) FROM indicators_v2)=(SELECT count(*) FROM threat_observations)
  AND NOT EXISTS (SELECT * FROM indicators_v2 EXCEPT SELECT * FROM threat_indicators)
  AND NOT EXISTS (SELECT * FROM threat_indicators EXCEPT SELECT * FROM indicators_v2)
  AND NOT EXISTS (SELECT * FROM feed_runs EXCEPT SELECT * FROM feed_runs_v3)
  AND NOT EXISTS (SELECT * FROM feed_runs_v3 EXCEPT SELECT * FROM feed_runs)
  AND NOT EXISTS (SELECT host_hash FROM threat_indicators WHERE indicator_type='host'
                  GROUP BY host_hash HAVING count(DISTINCT indicator_hash)>1)
  AND NOT EXISTS (SELECT * FROM pragma_foreign_key_check);

-- Remove only dimensions whose last observation disappeared, including internal entries.
CREATE TRIGGER prune_expression AFTER DELETE ON threat_observations
BEGIN
  DELETE FROM threat_expressions WHERE expr_id=OLD.expr_id
    AND NOT EXISTS (SELECT 1 FROM threat_observations WHERE expr_id=OLD.expr_id);
END;
CREATE TRIGGER prune_host AFTER DELETE ON threat_expressions
BEGIN
  DELETE FROM threat_hosts WHERE host_id=OLD.host_id
    AND NOT EXISTS (SELECT 1 FROM threat_expressions WHERE host_id=OLD.host_id);
END;
DROP TABLE indicators_v2;
DROP TABLE feed_runs;
ALTER TABLE feed_runs_v3 RENAME TO feed_runs;
DROP TABLE audit_guard;
