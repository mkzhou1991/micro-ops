-- Unified timeline reads threats and jobs by activity time in addition to the
-- already indexed audit and alert-event tables.
CREATE INDEX IF NOT EXISTS threat_alerts_ts_idx
    ON config.threat_alerts(ts DESC, id DESC);
CREATE INDEX IF NOT EXISTS threat_alerts_host_ts_idx
    ON config.threat_alerts(host_id, ts DESC, id DESC);
CREATE INDEX IF NOT EXISTS jobs_activity_ts_idx
    ON jobs.jobs ((COALESCE(finished_at, started_at, created_at)) DESC, id DESC);
CREATE INDEX IF NOT EXISTS job_targets_host_idx
    ON jobs.job_targets(host_id, job_id);
