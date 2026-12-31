CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE SCHEMA IF NOT EXISTS config;
CREATE SCHEMA IF NOT EXISTS jobs;
CREATE SCHEMA IF NOT EXISTS audit;
CREATE SCHEMA IF NOT EXISTS ai;

CREATE TABLE IF NOT EXISTS public.schema_migrations (
    version text PRIMARY KEY,
    applied_at timestamptz NOT NULL DEFAULT now()
);

-- ============================== config ==============================
CREATE TABLE IF NOT EXISTS config.host_groups (
    id text PRIMARY KEY,
    name text NOT NULL UNIQUE,
    parent_id text REFERENCES config.host_groups(id) ON DELETE SET NULL,
    env text NOT NULL DEFAULT 'prod',
    description text NOT NULL DEFAULT '',
    builtin boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO config.host_groups (id, name, env, description, builtin) VALUES
    ('grp_prod_core', '生产·核心', 'prod', '核心生产主机', true),
    ('grp_prod_app', '生产·应用', 'prod', '应用与网关', true),
    ('grp_prod_data', '生产·数据', 'prod', '数据库与缓存', true),
    ('grp_prod_edge', '生产·边缘', 'prod', '边缘接入节点', true),
    ('grp_staging', '预发·共享', 'staging', '预发验证', true),
    ('grp_qa', '测试·验证', 'qa', '测试环境', true)
ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS config.users (
    id text PRIMARY KEY,
    username text NOT NULL UNIQUE,
    email text NOT NULL DEFAULT '',
    display_name text NOT NULL DEFAULT '',
    password_hash text NOT NULL,
    role text NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
    totp_secret_enc text,
    totp_enabled boolean NOT NULL DEFAULT false,
    recovery_codes_hash jsonb NOT NULL DEFAULT '[]'::jsonb,
    must_change_password boolean NOT NULL DEFAULT false,
    disabled boolean NOT NULL DEFAULT false,
    scope_groups jsonb NOT NULL DEFAULT '[]'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_login_at timestamptz,
    permission_version integer NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS config.sessions (
    token_hash text PRIMARY KEY,
    user_id text NOT NULL REFERENCES config.users(id) ON DELETE CASCADE,
    csrf_token text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    ip text NOT NULL DEFAULT '',
    user_agent text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON config.sessions(user_id);

CREATE TABLE IF NOT EXISTS config.auth_challenges (
    token_hash text PRIMARY KEY,
    user_id text NOT NULL REFERENCES config.users(id) ON DELETE CASCADE,
    purpose text NOT NULL,
    expires_at timestamptz NOT NULL,
    meta jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS config.api_tokens (
    id text PRIMARY KEY,
    user_id text NOT NULL REFERENCES config.users(id) ON DELETE CASCADE,
    name text NOT NULL,
    prefix text NOT NULL,
    token_hash text NOT NULL UNIQUE,
    scopes jsonb NOT NULL DEFAULT '[]'::jsonb,
    expires_at timestamptz,
    revoked_at timestamptz,
    last_used_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS config.hosts (
    id text PRIMARY KEY,
    name text NOT NULL,
    display_name text NOT NULL DEFAULT '',
    role text NOT NULL DEFAULT '',
    group_id text REFERENCES config.host_groups(id) ON DELETE SET NULL,
    env text NOT NULL DEFAULT 'prod',
    os text NOT NULL DEFAULT '',
    kernel text NOT NULL DEFAULT '',
    arch text NOT NULL DEFAULT '',
    cpu_cores integer NOT NULL DEFAULT 0,
    mem_bytes bigint NOT NULL DEFAULT 0,
    ip_list jsonb NOT NULL DEFAULT '[]'::jsonb,
    agent_version text NOT NULL DEFAULT '',
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'online', 'offline', 'rejected', 'revoked')),
    last_seen_at timestamptz,
    last_heartbeat_at timestamptz,
    last_scrape_at timestamptz,
    last_scrape_ok boolean,
    last_scrape_error text NOT NULL DEFAULT '',
    approved_by text,
    approved_at timestamptz,
    maintenance_until timestamptz,
    note text NOT NULL DEFAULT '',
    host_info jsonb NOT NULL DEFAULT '{}'::jsonb,
    cert_serial text,
    cert_fingerprint text,
    remote_addr text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS hosts_status_idx ON config.hosts(status);
CREATE INDEX IF NOT EXISTS hosts_group_idx ON config.hosts(group_id);
CREATE INDEX IF NOT EXISTS hosts_seen_idx ON config.hosts(last_seen_at);
CREATE INDEX IF NOT EXISTS hosts_name_idx ON config.hosts(name);

CREATE TABLE IF NOT EXISTS config.host_capabilities (
    host_id text NOT NULL REFERENCES config.hosts(id) ON DELETE CASCADE,
    capability text NOT NULL,
    enabled boolean NOT NULL DEFAULT false,
    updated_by text,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (host_id, capability)
);

CREATE TABLE IF NOT EXISTS config.enrollment_tokens (
    id text PRIMARY KEY,
    token_hash text NOT NULL UNIQUE,
    prefix text NOT NULL,
    group_id text REFERENCES config.host_groups(id) ON DELETE SET NULL,
    env text NOT NULL DEFAULT 'prod',
    note text NOT NULL DEFAULT '',
    created_by text,
    expires_at timestamptz NOT NULL,
    max_uses integer NOT NULL DEFAULT 1,
    used_count integer NOT NULL DEFAULT 0,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS config.agent_certs (
    id text PRIMARY KEY,
    host_id text NOT NULL REFERENCES config.hosts(id) ON DELETE CASCADE,
    serial text NOT NULL UNIQUE,
    fingerprint text NOT NULL,
    not_before timestamptz NOT NULL,
    not_after timestamptz NOT NULL,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS config.revoked_serials (
    serial text PRIMARY KEY,
    revoked_at timestamptz NOT NULL DEFAULT now(),
    reason text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS config.host_metrics_latest (
    host_id text PRIMARY KEY REFERENCES config.hosts(id) ON DELETE CASCADE,
    cpu_percent double precision,
    memory_percent double precision,
    disk_percent double precision,
    load1 double precision,
    load5 double precision,
    load15 double precision,
    net_rx_bps double precision,
    net_tx_bps double precision,
    uptime_seconds double precision,
    sampled_at timestamptz,
    raw jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS config.settings (
    key text PRIMARY KEY,
    value_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS config.alert_rules (
    id text PRIMARY KEY,
    name text NOT NULL UNIQUE,
    type text NOT NULL CHECK (type IN ('metric', 'offline', 'probe', 'cert', 'platform', 'backup')),
    target_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    condition_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    for_seconds integer NOT NULL DEFAULT 0,
    interval_seconds integer NOT NULL DEFAULT 10,
    severity text NOT NULL CHECK (severity IN ('critical', 'warning', 'info')),
    channels_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    enabled boolean NOT NULL DEFAULT true,
    is_builtin boolean NOT NULL DEFAULT false,
    created_by text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS config.alert_instances (
    id text PRIMARY KEY,
    rule_id text NOT NULL REFERENCES config.alert_rules(id) ON DELETE CASCADE,
    host_id text REFERENCES config.hosts(id) ON DELETE CASCADE,
    status text NOT NULL CHECK (status IN ('pending', 'firing', 'acked', 'resolved')),
    severity text NOT NULL,
    summary text NOT NULL DEFAULT '',
    labels_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    value double precision,
    threshold double precision,
    started_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    last_notified_at timestamptz,
    acked_by text,
    acked_at timestamptz,
    resolved_at timestamptz,
    silence_until timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS alert_instances_active_uniq
    ON config.alert_instances(rule_id, COALESCE(host_id, ''))
    WHERE status IN ('pending', 'firing', 'acked');
CREATE INDEX IF NOT EXISTS alert_instances_status_idx ON config.alert_instances(status, host_id);
CREATE INDEX IF NOT EXISTS alert_instances_started_idx ON config.alert_instances(started_at DESC);

CREATE TABLE IF NOT EXISTS config.alert_events (
    id bigserial PRIMARY KEY,
    alert_id text NOT NULL REFERENCES config.alert_instances(id) ON DELETE CASCADE,
    ts timestamptz NOT NULL DEFAULT now(),
    type text NOT NULL,
    message text NOT NULL DEFAULT '',
    actor text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS config.silences (
    id text PRIMARY KEY,
    target_type text NOT NULL CHECK (target_type IN ('alert', 'host', 'rule', 'group')),
    target_id text NOT NULL,
    starts_at timestamptz NOT NULL DEFAULT now(),
    ends_at timestamptz NOT NULL,
    reason text NOT NULL,
    created_by text NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS config.notification_channels (
    id text PRIMARY KEY,
    name text NOT NULL,
    type text NOT NULL CHECK (type IN ('webhook', 'feishu', 'smtp')),
    config_enc text NOT NULL DEFAULT '',
    enabled boolean NOT NULL DEFAULT true,
    created_by text,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_test_at timestamptz,
    last_test_error text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS config.notification_deliveries (
    id text PRIMARY KEY,
    channel_id text NOT NULL REFERENCES config.notification_channels(id) ON DELETE CASCADE,
    alert_id text,
    status text NOT NULL DEFAULT 'pending',
    attempts integer NOT NULL DEFAULT 0,
    last_error text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS notification_deliveries_created_idx ON config.notification_deliveries(created_at DESC);

CREATE TABLE IF NOT EXISTS config.probes (
    id text PRIMARY KEY,
    name text NOT NULL,
    type text NOT NULL CHECK (type IN ('http', 'tcp', 'tls')),
    target text NOT NULL,
    interval_seconds integer NOT NULL DEFAULT 60,
    timeout_seconds integer NOT NULL DEFAULT 5,
    config_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    enabled boolean NOT NULL DEFAULT true,
    created_by text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS config.probe_results (
    id bigserial PRIMARY KEY,
    probe_id text NOT NULL REFERENCES config.probes(id) ON DELETE CASCADE,
    checked_at timestamptz NOT NULL DEFAULT now(),
    success boolean NOT NULL,
    latency_ms double precision NOT NULL DEFAULT 0,
    status_code integer,
    cert_not_after timestamptz,
    cert_fingerprint text,
    message text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS probe_results_probe_idx ON config.probe_results(probe_id, checked_at DESC);

CREATE TABLE IF NOT EXISTS config.certificates (
    id text PRIMARY KEY,
    probe_id text NOT NULL REFERENCES config.probes(id) ON DELETE CASCADE,
    host_id text REFERENCES config.hosts(id) ON DELETE SET NULL,
    domain text NOT NULL,
    port integer NOT NULL DEFAULT 443,
    issuer text NOT NULL DEFAULT '',
    not_before timestamptz,
    not_after timestamptz,
    fingerprint text NOT NULL DEFAULT '',
    last_checked_at timestamptz NOT NULL DEFAULT now(),
    auto_renew_status text,
    source text NOT NULL DEFAULT 'probe',
    UNIQUE (probe_id, domain, port)
);

CREATE TABLE IF NOT EXISTS config.runbooks (
    id text PRIMARY KEY,
    name text NOT NULL UNIQUE,
    version integer NOT NULL DEFAULT 1,
    builtin boolean NOT NULL DEFAULT false,
    risk_level text NOT NULL DEFAULT 'L1',
    description text NOT NULL DEFAULT '',
    params_schema_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    steps_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    enabled boolean NOT NULL DEFAULT true,
    created_by text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS config.backup_runs (
    id text PRIMARY KEY,
    kind text NOT NULL DEFAULT 'platform',
    trigger text NOT NULL DEFAULT 'manual',
    status text NOT NULL CHECK (status IN ('running', 'success', 'failed')),
    started_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    size_bytes bigint NOT NULL DEFAULT 0,
    sha256 text NOT NULL DEFAULT '',
    encrypted boolean NOT NULL DEFAULT true,
    manifest_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    error text NOT NULL DEFAULT '',
    created_by text,
    storage_path text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS config.restore_drills (
    id text PRIMARY KEY,
    backup_id text NOT NULL REFERENCES config.backup_runs(id) ON DELETE CASCADE,
    started_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    status text NOT NULL DEFAULT 'running',
    steps_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    performed_by text,
    notes text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS config.host_ports (
    id text PRIMARY KEY,
    host_id text NOT NULL REFERENCES config.hosts(id) ON DELETE CASCADE,
    proto text NOT NULL DEFAULT 'tcp',
    bind_addr text NOT NULL DEFAULT '0.0.0.0',
    port integer NOT NULL,
    process_name text NOT NULL DEFAULT '',
    pid integer,
    container_id text NOT NULL DEFAULT '',
    exposed boolean NOT NULL DEFAULT false,
    present boolean NOT NULL DEFAULT true,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    baseline boolean NOT NULL DEFAULT false,
    baseline_reason text NOT NULL DEFAULT '',
    baseline_by text,
    baseline_at timestamptz,
    UNIQUE (host_id, proto, bind_addr, port)
);
CREATE INDEX IF NOT EXISTS host_ports_host_idx ON config.host_ports(host_id, last_seen_at DESC);

CREATE TABLE IF NOT EXISTS config.port_baseline_events (
    id text PRIMARY KEY,
    host_id text NOT NULL REFERENCES config.hosts(id) ON DELETE CASCADE,
    proto text NOT NULL,
    port integer NOT NULL,
    event_type text NOT NULL,
    detail_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    actor text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS config.acl_groups (
    id text PRIMARY KEY,
    name text NOT NULL UNIQUE,
    kind text NOT NULL CHECK (kind IN ('ip', 'host')),
    cidrs_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    host_ids_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    host_group_id text REFERENCES config.host_groups(id) ON DELETE SET NULL,
    builtin boolean NOT NULL DEFAULT false,
    created_by text,
    created_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO config.acl_groups (id, name, kind, cidrs_json, builtin) VALUES
    ('acl_ops_workstation', '运维工作站', 'ip', '["10.0.10.0/24"]'::jsonb, true),
    ('acl_office', '办公网', 'ip', '["10.20.0.0/16"]'::jsonb, true),
    ('acl_monitor', '监控/控制端', 'ip', '["10.30.0.0/24"]'::jsonb, true),
    ('acl_partner', '合作方/外网', 'ip', '["203.0.113.0/24"]'::jsonb, true)
ON CONFLICT (id) DO NOTHING;

INSERT INTO config.acl_groups (id, name, kind, host_group_id, builtin) VALUES
    ('acl_host_prod_core', '生产·核心主机组', 'host', 'grp_prod_core', true),
    ('acl_host_prod_app', '生产·应用主机组', 'host', 'grp_prod_app', true),
    ('acl_host_prod_data', '生产·数据主机组', 'host', 'grp_prod_data', true),
    ('acl_host_prod_edge', '生产·边缘主机组', 'host', 'grp_prod_edge', true)
ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS config.port_acl_policies (
    port_id text PRIMARY KEY REFERENCES config.host_ports(id) ON DELETE CASCADE,
    host_id text NOT NULL REFERENCES config.hosts(id) ON DELETE CASCADE,
    mode text NOT NULL DEFAULT 'open' CHECK (mode IN ('open', 'local_only', 'allowlist', 'denylist')),
    allow_group_ids_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    deny_group_ids_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    version integer NOT NULL DEFAULT 1,
    needs_reapply boolean NOT NULL DEFAULT false,
    reason text NOT NULL DEFAULT '',
    updated_by text,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS config.port_acl_revisions (
    id text PRIMARY KEY,
    port_id text NOT NULL REFERENCES config.host_ports(id) ON DELETE CASCADE,
    host_id text NOT NULL REFERENCES config.hosts(id) ON DELETE CASCADE,
    version integer NOT NULL,
    policy_json jsonb NOT NULL,
    job_id text,
    result text NOT NULL DEFAULT 'applied',
    created_at timestamptz NOT NULL DEFAULT now(),
    actor text
);

CREATE TABLE IF NOT EXISTS config.host_process_snapshots (
    host_id text PRIMARY KEY REFERENCES config.hosts(id) ON DELETE CASCADE,
    sampled_at timestamptz NOT NULL DEFAULT now(),
    process_count integer NOT NULL DEFAULT 0,
    thread_count integer NOT NULL DEFAULT 0,
    zombie_count integer NOT NULL DEFAULT 0,
    payload_json jsonb NOT NULL DEFAULT '[]'::jsonb
);

CREATE TABLE IF NOT EXISTS config.threat_alerts (
    id text PRIMARY KEY,
    ts timestamptz NOT NULL DEFAULT now(),
    severity text NOT NULL CHECK (severity IN ('critical', 'high', 'medium')),
    type text NOT NULL,
    title text NOT NULL,
    host_id text NOT NULL REFERENCES config.hosts(id) ON DELETE CASCADE,
    status text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acked', 'false_positive')),
    source text NOT NULL DEFAULT '',
    confidence integer NOT NULL DEFAULT 80,
    intel text NOT NULL DEFAULT '',
    description text NOT NULL DEFAULT '',
    indicators_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    evidence_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    advice_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    related_port text REFERENCES config.host_ports(id) ON DELETE SET NULL,
    ack_by text,
    ack_at timestamptz,
    fp_reason text NOT NULL DEFAULT '',
    fp_by text,
    fp_at timestamptz,
    intel_sync_id text,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS threat_alerts_status_idx ON config.threat_alerts(status, ts DESC);
CREATE INDEX IF NOT EXISTS threat_alerts_host_idx ON config.threat_alerts(host_id, ts DESC);

CREATE TABLE IF NOT EXISTS config.threat_intel_entries (
    id text PRIMARY KEY,
    kind text NOT NULL CHECK (kind IN ('ip', 'domain', 'hash', 'rule', 'cve')),
    value text NOT NULL,
    tags_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    confidence integer NOT NULL DEFAULT 80,
    source text NOT NULL DEFAULT 'builtin',
    enabled boolean NOT NULL DEFAULT true,
    updated_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz,
    UNIQUE (kind, value)
);

CREATE TABLE IF NOT EXISTS config.threat_rule_configs (
    id text PRIMARY KEY,
    rule_key text NOT NULL UNIQUE,
    enabled boolean NOT NULL DEFAULT true,
    params_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    updated_by text,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS config.intel_sync_runs (
    id text PRIMARY KEY,
    started_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    source text NOT NULL DEFAULT 'local',
    added_count integer NOT NULL DEFAULT 0,
    updated_count integer NOT NULL DEFAULT 0,
    status text NOT NULL DEFAULT 'success',
    operator text NOT NULL DEFAULT '',
    detail_json jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS config.terminal_sessions (
    id text PRIMARY KEY,
    host_id text NOT NULL REFERENCES config.hosts(id) ON DELETE CASCADE,
    user_id text NOT NULL REFERENCES config.users(id) ON DELETE CASCADE,
    os_user text NOT NULL DEFAULT 'root',
    reason text NOT NULL,
    started_at timestamptz NOT NULL DEFAULT now(),
    ended_at timestamptz,
    status text NOT NULL DEFAULT 'active',
    bytes integer NOT NULL DEFAULT 0,
    recording_path text NOT NULL DEFAULT '',
    encrypted boolean NOT NULL DEFAULT true,
    error text NOT NULL DEFAULT ''
);

-- ============================== jobs ==============================
CREATE TABLE IF NOT EXISTS jobs.jobs (
    id text PRIMARY KEY,
    type text NOT NULL,
    title text NOT NULL DEFAULT '',
    risk_level text NOT NULL DEFAULT 'L2',
    requested_by text NOT NULL,
    idempotency_key text NOT NULL,
    params_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    params_hash text NOT NULL DEFAULT '',
    reason text NOT NULL DEFAULT '',
    status text NOT NULL DEFAULT 'queued',
    target_count integer NOT NULL DEFAULT 0,
    success_count integer NOT NULL DEFAULT 0,
    failed_count integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    finished_at timestamptz,
    cancel_requested boolean NOT NULL DEFAULT false,
    summary text NOT NULL DEFAULT '',
    runbook_id text,
    parent_job_id text,
    UNIQUE (requested_by, idempotency_key)
);
CREATE INDEX IF NOT EXISTS jobs_created_idx ON jobs.jobs(created_at DESC);
CREATE INDEX IF NOT EXISTS jobs_status_idx ON jobs.jobs(status);

CREATE TABLE IF NOT EXISTS jobs.job_targets (
    job_id text NOT NULL REFERENCES jobs.jobs(id) ON DELETE CASCADE,
    host_id text NOT NULL REFERENCES config.hosts(id) ON DELETE CASCADE,
    status text NOT NULL DEFAULT 'queued',
    attempt integer NOT NULL DEFAULT 0,
    dispatched_at timestamptz,
    started_at timestamptz,
    finished_at timestamptz,
    exit_code integer,
    error_code text NOT NULL DEFAULT '',
    error_message text NOT NULL DEFAULT '',
    result_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (job_id, host_id)
);
CREATE INDEX IF NOT EXISTS job_targets_status_idx ON jobs.job_targets(status, host_id);

CREATE TABLE IF NOT EXISTS jobs.job_target_outputs (
    job_id text NOT NULL REFERENCES jobs.jobs(id) ON DELETE CASCADE,
    host_id text NOT NULL,
    seq integer NOT NULL,
    ts timestamptz NOT NULL DEFAULT now(),
    stream text NOT NULL DEFAULT 'stdout',
    chunk text NOT NULL DEFAULT '',
    PRIMARY KEY (job_id, host_id, seq)
);

CREATE TABLE IF NOT EXISTS jobs.preview_tokens (
    id text PRIMARY KEY,
    user_id text NOT NULL REFERENCES config.users(id) ON DELETE CASCADE,
    action_type text NOT NULL,
    targets_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    params_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    params_hash text NOT NULL,
    summary text NOT NULL DEFAULT '',
    risk_level text NOT NULL DEFAULT 'L2',
    confirmation_phrase text NOT NULL DEFAULT '',
    reason text NOT NULL DEFAULT '',
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- ============================== audit ==============================
CREATE TABLE IF NOT EXISTS audit.audit_events (
    seq bigserial PRIMARY KEY,
    ts timestamptz NOT NULL,
    actor_id text NOT NULL DEFAULT '',
    actor_name text NOT NULL DEFAULT '',
    actor_type text NOT NULL DEFAULT 'user',
    source_ip text NOT NULL DEFAULT '',
    action text NOT NULL,
    target_type text NOT NULL DEFAULT '',
    target_id text NOT NULL DEFAULT '',
    host_id text NOT NULL DEFAULT '',
    params_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    result text NOT NULL DEFAULT 'success',
    result_code text NOT NULL DEFAULT '',
    duration_ms bigint NOT NULL DEFAULT 0,
    job_id text NOT NULL DEFAULT '',
    request_id text NOT NULL DEFAULT '',
    prev_hash text NOT NULL,
    hash text NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_events_ts_idx ON audit.audit_events(ts DESC);
CREATE INDEX IF NOT EXISTS audit_events_actor_idx ON audit.audit_events(actor_id, ts DESC);
CREATE INDEX IF NOT EXISTS audit_events_host_idx ON audit.audit_events(host_id, ts DESC);
CREATE INDEX IF NOT EXISTS audit_events_action_idx ON audit.audit_events(action, ts DESC);
CREATE INDEX IF NOT EXISTS audit_events_job_idx ON audit.audit_events(job_id);

CREATE OR REPLACE FUNCTION audit.prevent_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit events are append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS audit_events_immutable ON audit.audit_events;
CREATE TRIGGER audit_events_immutable
    BEFORE UPDATE OR DELETE ON audit.audit_events
    FOR EACH ROW EXECUTE FUNCTION audit.prevent_mutation();

CREATE TABLE IF NOT EXISTS audit.anchors (
    day text PRIMARY KEY,
    first_seq bigint NOT NULL,
    last_seq bigint NOT NULL,
    base_hash text NOT NULL,
    head_hash text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by text NOT NULL DEFAULT '',
    exported_at timestamptz,
    external_ref text NOT NULL DEFAULT ''
);

-- ============================== ai ==============================
CREATE TABLE IF NOT EXISTS ai.providers (
    id text PRIMARY KEY,
    name text NOT NULL,
    base_url text NOT NULL,
    model text NOT NULL,
    api_key_enc text NOT NULL DEFAULT '',
    egress_class text NOT NULL DEFAULT 'external' CHECK (egress_class IN ('external', 'internal')),
    enabled boolean NOT NULL DEFAULT true,
    supports_tools boolean NOT NULL DEFAULT true,
    timeout_seconds integer NOT NULL DEFAULT 90,
    created_by text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ai.settings (
    key text PRIMARY KEY,
    value_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ai.conversations (
    id text PRIMARY KEY,
    user_id text NOT NULL REFERENCES config.users(id) ON DELETE CASCADE,
    title text NOT NULL DEFAULT '新会话',
    context_type text NOT NULL DEFAULT 'chat',
    context_ref text NOT NULL DEFAULT '',
    model text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    deleted_at timestamptz
);

CREATE TABLE IF NOT EXISTS ai.messages (
    id text PRIMARY KEY,
    conversation_id text NOT NULL REFERENCES ai.conversations(id) ON DELETE CASCADE,
    seq integer NOT NULL,
    role text NOT NULL CHECK (role IN ('system', 'user', 'assistant', 'tool')),
    content_enc text NOT NULL DEFAULT '',
    citations_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    token_in integer NOT NULL DEFAULT 0,
    token_out integer NOT NULL DEFAULT 0,
    cost_est double precision NOT NULL DEFAULT 0,
    error_code text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (conversation_id, seq)
);

CREATE TABLE IF NOT EXISTS ai.tool_calls (
    id text PRIMARY KEY,
    conversation_id text NOT NULL REFERENCES ai.conversations(id) ON DELETE CASCADE,
    message_id text NOT NULL DEFAULT '',
    tool_name text NOT NULL,
    args_json_redacted jsonb NOT NULL DEFAULT '{}'::jsonb,
    result_meta_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    duration_ms bigint NOT NULL DEFAULT 0,
    truncated boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ai.feedback (
    id text PRIMARY KEY,
    message_id text NOT NULL REFERENCES ai.messages(id) ON DELETE CASCADE,
    user_id text NOT NULL REFERENCES config.users(id) ON DELETE CASCADE,
    rating text NOT NULL CHECK (rating IN ('helpful', 'not_helpful', 'wrong')),
    comment text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ai.usage_daily (
    day date NOT NULL,
    user_id text NOT NULL,
    model text NOT NULL DEFAULT '',
    tokens_in bigint NOT NULL DEFAULT 0,
    tokens_out bigint NOT NULL DEFAULT 0,
    cost_est double precision NOT NULL DEFAULT 0,
    requests integer NOT NULL DEFAULT 0,
    PRIMARY KEY (day, user_id, model)
);

CREATE TABLE IF NOT EXISTS ai.knowledge_docs (
    id text PRIMARY KEY,
    title text NOT NULL,
    source_type text NOT NULL DEFAULT 'upload',
    version integer NOT NULL DEFAULT 1,
    enabled boolean NOT NULL DEFAULT true,
    checksum text NOT NULL DEFAULT '',
    created_by text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ai.knowledge_chunks (
    id text PRIMARY KEY,
    doc_id text NOT NULL REFERENCES ai.knowledge_docs(id) ON DELETE CASCADE,
    seq integer NOT NULL,
    text text NOT NULL,
    section_ref text NOT NULL DEFAULT '',
    UNIQUE (doc_id, seq)
);
CREATE INDEX IF NOT EXISTS knowledge_chunks_trgm_idx ON ai.knowledge_chunks USING gin (text gin_trgm_ops);

CREATE TABLE IF NOT EXISTS ai.eval_runs (
    id text PRIMARY KEY,
    started_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    passed boolean NOT NULL DEFAULT false,
    metrics_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    notes text NOT NULL DEFAULT ''
);
