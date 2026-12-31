ALTER TABLE config.users
    ADD COLUMN IF NOT EXISTS last_totp_step bigint NOT NULL DEFAULT 0;

ALTER TABLE config.auth_challenges
    ADD COLUMN IF NOT EXISTS attempts integer NOT NULL DEFAULT 0;

DROP TRIGGER IF EXISTS audit_events_no_truncate ON audit.audit_events;
CREATE TRIGGER audit_events_no_truncate
    BEFORE TRUNCATE ON audit.audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit.prevent_mutation();
