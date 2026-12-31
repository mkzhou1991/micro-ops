-- M2b: process snapshots and threat detection support.
--
-- Hard guarantee that the periodic port-exposure detector records at most one
-- exposed_port threat per (host, related port) across ALL statuses (open /
-- acked / false_positive), even if multiple server instances scan at once.
-- The application also checks NOT EXISTS and ON CONFLICT DO NOTHING; this
-- partial unique index makes the dedupe rule a database invariant.
CREATE UNIQUE INDEX IF NOT EXISTS threat_alerts_exposed_port_uniq
    ON config.threat_alerts (host_id, related_port)
    WHERE type = 'exposed_port' AND related_port IS NOT NULL;
