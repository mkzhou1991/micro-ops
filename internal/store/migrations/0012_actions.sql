-- Actions / Jobs / Runbooks support for the controlled action pipeline.
-- Jobs need the preview token binding for idempotency conflicts and targets
-- need a cancellation flag for running work.

ALTER TABLE jobs.jobs ADD COLUMN IF NOT EXISTS preview_id text NOT NULL DEFAULT '';
ALTER TABLE jobs.job_targets ADD COLUMN IF NOT EXISTS cancel_requested boolean NOT NULL DEFAULT false;

CREATE INDEX IF NOT EXISTS jobs_preview_idx ON jobs.jobs(preview_id) WHERE preview_id <> '';
CREATE INDEX IF NOT EXISTS job_targets_host_active_idx ON jobs.job_targets(host_id, status);

-- Remaining builtin runbooks for the closed action registry. The three earlier
-- builtin runbooks are seeded by internal/store (rb_diagnostic_collect,
-- rb_service_restart, rb_safe_cleanup).
INSERT INTO config.runbooks (id, name, version, builtin, risk_level, description, params_schema_json, steps_json) VALUES
(
    'rb_container_restart',
    '重启受控容器',
    1,
    true,
    'L2',
    '仅重启指定的本地受控容器；helper 校验容器 ID 与本地策略，执行后由审计记录结果。',
    '{"type":"object","properties":{"container_id":{"type":"string","pattern":"^[a-f0-9]{12,64}$","description":"容器 ID（12-64 位小写十六进制）"}},"required":["container_id"],"additionalProperties":false}'::jsonb,
    '[{"action_type":"container.restart","label":"重启受控容器"}]'::jsonb
),
(
    'rb_process_signal',
    '向受控进程发送 SIGTERM',
    1,
    true,
    'L2',
    '仅发送 SIGTERM；helper 校验 PID + start_time 与保护名单，不终止进程组、不自动升级信号。',
    '{"type":"object","properties":{"pid":{"type":"integer","minimum":2,"description":"进程 PID（必须大于 1）"},"start_time":{"type":"integer","minimum":1,"description":"/proc/<pid>/stat 启动时间（start_ticks）"}},"required":["pid","start_time"],"additionalProperties":false}'::jsonb,
    '[{"action_type":"process.signal","label":"向受控进程发送 SIGTERM"}]'::jsonb
),
(
    'rb_port_acl_apply',
    '端口访问策略（仅 drop）',
    1,
    true,
    'L2',
    '按端口配置访问限制（open / local_only / allowlist / denylist）；仅向 nftables 专用表 inet micromgr_port_acl 原子替换 drop 规则，不放宽现有防火墙、不改服务绑定。',
    '{"type":"object","properties":{"port_id":{"type":"string","description":"host_ports.id，必须属于目标主机"},"mode":{"type":"string","enum":["open","local_only","allowlist","denylist"]},"allow_group_ids":{"type":"array","items":{"type":"string"},"description":"白名单组 ID（allowlist 必填）"},"deny_group_ids":{"type":"array","items":{"type":"string"},"description":"拒绝组 ID（denylist 必填）"},"reason":{"type":"string","minLength":2,"description":"操作原因，必填"}},"required":["port_id","mode","reason"],"additionalProperties":false}'::jsonb,
    '[{"action_type":"port.acl.apply","label":"应用端口访问策略（仅 drop）"}]'::jsonb
)
ON CONFLICT DO NOTHING;
