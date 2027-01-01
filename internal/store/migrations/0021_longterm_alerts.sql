-- Long-term alert history query support. Indexes are additive and safe to run
-- online; BRIN complements B-tree range scans for append-heavy large tables.
CREATE INDEX IF NOT EXISTS alert_instances_last_seen_idx
    ON config.alert_instances(last_seen_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS alert_instances_host_started_idx
    ON config.alert_instances(host_id, started_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS alert_instances_resolved_idx
    ON config.alert_instances(resolved_at DESC)
    WHERE resolved_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS alert_instances_started_brin
    ON config.alert_instances USING brin (started_at);
CREATE INDEX IF NOT EXISTS alert_events_ts_idx
    ON config.alert_events(ts DESC, id DESC);
CREATE INDEX IF NOT EXISTS alert_events_ts_brin
    ON config.alert_events USING brin (ts);
