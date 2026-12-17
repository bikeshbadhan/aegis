-- Read-only v2/v3 inspection. No raw rows or digest values in results.
SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name;
SELECT name,applied_at FROM d1_migrations ORDER BY id;
SELECT source,status,indicator_count,datetime(last_success_ms/1000,'unixepoch') AS last_ok FROM feed_runs;
SELECT source,indicator_type,count(*) AS n,sum(expires_at_ms>unixepoch()*1000) AS active,
  count(DISTINCT indicator_hash) AS hashes,count(DISTINCT host_hash) AS hosts,
  count(DISTINCT sb_prefix) AS prefixes FROM threat_indicators GROUP BY source,indicator_type;
SELECT count(*) AS n,count(DISTINCT host_hash) AS hosts,
  count(DISTINCT indicator_hash) AS expressions,
  count(DISTINCT indicator_type||indicator_hash) AS scoped FROM threat_indicators;
WITH groups_by_host AS (
 SELECT host_hash,count(*) AS n,count(DISTINCT indicator_hash) AS hashes,
 count(DISTINCT sb_prefix) AS prefixes,count(DISTINCT first_seen_ms) AS times_seen
 FROM threat_indicators WHERE source='urlhaus' GROUP BY host_hash
)
SELECT n,round(100.0*n/sum(n) OVER (),4) AS pct,hashes,prefixes,times_seen,
  host_hash='H2uqSjWdANpo5WruPeqge3d36WZiuwXs2c2h0wMTYCM=' AS is_raw_github
  FROM groups_by_host ORDER BY n DESC LIMIT 5;
SELECT count(*) AS conflicting_expressions FROM (
 SELECT indicator_hash FROM threat_indicators GROUP BY indicator_hash
 HAVING count(DISTINCT host_hash)>1 OR count(DISTINCT sb_prefix)>1
);
SELECT count(*) AS both_scopes FROM (
 SELECT indicator_hash FROM threat_indicators GROUP BY indicator_hash HAVING count(DISTINCT indicator_type)>1
);
SELECT count(*) AS ambiguous_host_scopes FROM (
 SELECT host_hash FROM threat_indicators WHERE indicator_type='host'
 GROUP BY host_hash HAVING count(DISTINCT indicator_hash)>1
);
SELECT count(*) AS malformed FROM threat_indicators
 WHERE length(indicator_hash)<>44 OR length(host_hash)<>44
 OR substr(indicator_hash,1,43) GLOB '*[^A-Za-z0-9+/]*'
 OR substr(host_hash,1,43) GLOB '*[^A-Za-z0-9+/]*'
 OR indicator_hash NOT GLOB '*[AEIMQUYcgkosw048]=' OR host_hash NOT GLOB '*[AEIMQUYcgkosw048]='
 OR confidence NOT BETWEEN 0 AND 100 OR typeof(confidence)<>'integer'
 OR expires_at_ms<=last_seen_ms OR sb_prefix <> (substr(indicator_hash,1,5) ||
 substr('AQgw',1+((instr('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/',
 substr(indicator_hash,6,1))-1)/16),1) || '==');
