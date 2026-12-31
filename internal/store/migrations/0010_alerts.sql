-- Alert notification outbox needs the event kind, immutable payload and retry
-- scheduling metadata so the delivery worker can survive restarts and retry
-- exactly the intended message. All statements are additive and idempotent.
ALTER TABLE config.notification_deliveries
    ADD COLUMN IF NOT EXISTS event_type text NOT NULL DEFAULT '';
ALTER TABLE config.notification_deliveries
    ADD COLUMN IF NOT EXISTS payload_json jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE config.notification_deliveries
    ADD COLUMN IF NOT EXISTS next_attempt_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE config.notification_deliveries
    ADD COLUMN IF NOT EXISTS sent_at timestamptz;

CREATE INDEX IF NOT EXISTS notification_deliveries_pending_idx
    ON config.notification_deliveries(status, next_attempt_at, created_at);
CREATE INDEX IF NOT EXISTS notification_deliveries_channel_idx
    ON config.notification_deliveries(channel_id, created_at DESC);
CREATE INDEX IF NOT EXISTS alert_events_alert_idx
    ON config.alert_events(alert_id, ts ASC, id ASC);
