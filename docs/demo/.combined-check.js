
/* ---- app-core.js ---- */
/* ==========================================================================
   MicroOps Demo · core utilities, mock data, shell, feature map, compare, dashboard
   ========================================================================== */
'use strict';

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const clone = (o) => JSON.parse(JSON.stringify(o));
const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, m => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m]));
const icon = (name, cls = '') => `<svg class="ic ${cls}" aria-hidden="true"><use href="#i-${name}"></use></svg>`;
const ph = (p) => {
  const label = { M1: 'M1 · 可用版', M2a: 'M2a · v1.0', M2b: 'M2b · v1.1', M3: 'M3 · 规划', NO: '明确不做' }[p] || p;
  return `<span class="ph ${String(p).toLowerCase()}">${label}</span>`;
};
const pill = (text, kind = 'neutral', dot = false) => `<span class="pill ${kind}">${dot ? '<i></i>' : ''}${esc(text)}</span>`;
const bar = (p, kind = '') => `<div class="progress ${kind}"><i style="width:${Math.max(0, Math.min(100, p))}%"></i></div>`;
const meterKind = (v) => v >= 85 ? 'red' : v >= 70 ? 'amber' : 'green';
const nowTime = () => new Date().toLocaleTimeString('zh-CN', { hour12: false });
const seqNum = (id) => 'J-' + (1082 + (parseInt(String(id).replace(/\D/g, ''), 10) || 0));

function simpleHash(str) {
  let h1 = 0x811c9dc5, h2 = 0x01000193;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 16777619) >>> 0;
    h2 = Math.imul(h2 ^ c, 2246822519) >>> 0;
  }
  return (h1.toString(16).padStart(8, '0') + h2.toString(16).padStart(8, '0'));
}

/* ------------------------------ Mock data ------------------------------ */
const PHASES = {
  M1: { label: 'M1 · 可用版', time: '1 人 10–12 周 / 2 人 6–8 周', color: 'm1' },
  M2a: { label: 'M2a · v1.0', time: '+5–7 周', color: 'm2a' },
  M2b: { label: 'M2b · v1.1', time: '+4–6 周', color: 'm2b' },
  M3: { label: 'M3 · v1.x/v2.0', time: '按反馈分批', color: 'm3' }
};

const mkProc = (pid, ppid, name, cmd, user, state, cpu, rssMB, threads, started, runtime, unit, container, ports, protectReason, cgroup) => ({
  pid, ppid, name, cmd, user, state, cpu, rssMB, threads, started, runtime,
  unit: unit || '—', container: container || '', ports: ports || '',
  protected: !!protectReason, protectReason: protectReason || '',
  cgroup: cgroup || (container ? '/docker/' + container : (unit && unit !== '—' ? '/system.slice/' + unit : '/'))
});
const mkFlow = (id, hostId, direction, src, srcPort, dst, dstPort, proto, state, process, pid, container, service, srcName, dstName, pkIn, pkOut, byIn, byOut, ppsIn, ppsOut, BpsIn, BpsOut, dur, firstSeenAt, opts = {}) => ({
  id, hostId, direction, src, srcPort, dst, dstPort, proto, state, process, pid, container, service, srcName, dstName,
  packetsIn: pkIn, packetsOut: pkOut, bytesIn: byIn, bytesOut: byOut, ppsIn, ppsOut, BpsIn, BpsOut,
  durationSec: dur, firstSeenAt, collector: 'conntrack + sock_diag + ss', ...opts
});

const DATA = {
  hosts: [
    { id: 'web-01', role: 'Nginx 网关', group: '生产 · 核心', groupKey: 'prod-core', env: '生产', ip: '10.0.10.211', os: 'Ubuntu 24.04 LTS', kernel: '6.8.0-45-generic', arch: 'x86_64', cores: 8, memGB: 16, diskSize: '80 GB', status: 'online', cpu: 42, mem: 63, diskPct: 71, agent: 'v0.8.2', heartbeat: '12 秒前', uptime: '23 天 4 小时', alerts: 2, maintenance: false,
      caps: { metrics: true, logs: true, serviceManage: true, containerManage: false, terminal: false } },
    { id: 'db-01', role: 'PostgreSQL 主库', group: '生产 · 数据', groupKey: 'prod-data', env: '生产', ip: '10.0.10.221', os: 'Rocky Linux 9.4', kernel: '5.14.0-427.el9', arch: 'x86_64', cores: 8, memGB: 32, diskSize: '500 GB', status: 'offline', cpu: 0, mem: 0, diskPct: 82, agent: 'v0.8.2', heartbeat: '4 分钟前', uptime: '41 天（最后上报）', alerts: 1, maintenance: false,
      caps: { metrics: true, logs: true, serviceManage: true, containerManage: false, terminal: false } },
    { id: 'docker-01', role: 'Docker 应用宿主', group: '生产 · 应用', groupKey: 'prod-app', env: '生产', ip: '10.0.10.231', os: 'Ubuntu 24.04 LTS', kernel: '6.8.0-45-generic', arch: 'x86_64', cores: 8, memGB: 16, diskSize: '160 GB', status: 'online', cpu: 28, mem: 51, diskPct: 57, agent: 'v0.8.2', heartbeat: '8 秒前', uptime: '16 天 2 小时', alerts: 0, maintenance: false,
      caps: { metrics: true, logs: true, serviceManage: true, containerManage: true, terminal: false } },
    { id: 'cache-01', role: 'Redis 缓存', group: '生产 · 数据', groupKey: 'prod-data', env: '生产', ip: '10.0.10.224', os: 'Debian 12', kernel: '6.1.0-25-amd64', arch: 'x86_64', cores: 4, memGB: 8, diskSize: '80 GB', status: 'online', cpu: 12, mem: 46, diskPct: 38, agent: 'v0.8.2', heartbeat: '9 秒前', uptime: '33 天 8 小时', alerts: 0, maintenance: false,
      caps: { metrics: true, logs: true, serviceManage: true, containerManage: true, terminal: false } },
    { id: 'nas-01', role: '备份存储 / NAS', group: '预发 · 共享', groupKey: 'staging', env: '预发', ip: '10.0.10.241', os: 'Debian 12', kernel: '6.1.0-25-amd64', arch: 'x86_64', cores: 4, memGB: 8, diskSize: '4 TB', status: 'online', cpu: 9, mem: 34, diskPct: 63, agent: 'v0.8.2', heartbeat: '14 秒前', uptime: '58 天 11 小时', alerts: 0, maintenance: false,
      caps: { metrics: true, logs: true, serviceManage: true, containerManage: false, terminal: false } },
    { id: 'edge-01', role: '边缘节点（待批准）', group: '预发 · 边缘', groupKey: 'staging', env: '预发', ip: '10.0.10.250', os: 'Debian 12', kernel: '6.1.0-25-amd64', arch: 'x86_64', cores: 2, memGB: 4, diskSize: '40 GB', status: 'pending', cpu: 0, mem: 0, diskPct: 0, agent: 'v0.8.2', heartbeat: '等待批准', uptime: '—', alerts: 0, maintenance: false, fingerprint: '7C:3A:91:E2:5F:88:10:AB',
      caps: { metrics: false, logs: false, serviceManage: false, containerManage: false, terminal: false } }
  ],
  alerts: [
    { id: 'A-2041', title: '磁盘使用率过高', hostId: 'web-01', target: 'web-01', severity: 'critical', status: 'firing', started: '今天 12:48', clock: '12:48:02', summary: '根分区 / 使用率 91%（阈值 85%）', rule: '磁盘使用率 > 85% 持续 5m', source: 'web-01 · filesystem_used_percent',
      metricLabel: '磁盘使用率（%）', unit: '%', threshold: 85, points: [68, 69, 70, 71, 73, 74, 76, 77, 79, 81, 82, 83, 84, 86, 88, 90, 91], service: 'nginx 服务 / 根分区日志写入',
      logs: [
        ['12:41:03', 'info', 'nginx[1842]: 10.0.10.18 GET /api/orders 200 42ms'],
        ['12:44:19', 'warn', 'nginx[1842]: 10.0.10.18 GET /static/app.js 200 18ms'],
        ['12:47:55', 'warn', 'kernel: EXT4-fs warning (device vda1): ext4_dx_add_entry: Directory index full!'],
        ['12:48:02', 'err', 'nginx[1842]: write() to /var/log/nginx/access.log failed (28: No space left on device)'],
        ['12:48:02', 'err', 'systemd-journald[312]: Failed to write entry (28: No space left on device)']
      ],
      changes: [
        ['12:30', '张工 执行 安全清理（journald）预检：预计释放 1.8 GB（尚未执行）'],
        ['昨日 09:42', '张工 重启服务 nginx.service 成功（J-1080）'],
        ['昨日 09:12', '告警「磁盘使用率过高」首次触发并自动恢复后再次触发'],
        ['12 月 29 日', '张工 调整告警阈值：80% → 85%']
      ] },
    { id: 'A-2040', title: 'TLS 证书即将到期', hostId: 'web-01', target: 'api.example.com', severity: 'warning', status: 'firing', started: '今天 11:20', clock: '11:20:00', summary: 'api.example.com 证书将在 7 天后到期', rule: '证书剩余有效期 < 14 天', source: 'TLS 探针 · api.example.com:443',
      metricLabel: '证书剩余有效期（天）', unit: ' 天', threshold: 14, points: [30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 18, 16, 15, 13, 11, 9, 7], service: 'Nginx · TLS 证书',
      logs: [
        ['11:20:00', 'warn', 'certbot.timer: Certificate for api.example.com will expire in 7 days'],
        ['11:20:01', 'info', 'nginx[1842]: reloaded TLS certificate (expires 2027-01-07)'],
        ['11:20:02', 'info', 'probe[tls]: SNI=api.example.com, notAfter=2027-01-07T08:00:00Z']
      ],
      changes: [
        ['10 月 09 日', '系统首次发现证书 api.example.com（Let\'s Encrypt）'],
        ['昨日 03:12', 'certbot.timer 自动续期检查：未到续期窗口'],
        ['10 分钟前', 'TLS 探针检测到证书进入 14 天阈值']
      ] },
    { id: 'A-2039', title: '主机离线', hostId: 'db-01', target: 'db-01', severity: 'critical', status: 'firing', started: '今天 12:58', clock: '12:58:11', summary: 'Agent 心跳超时 4 分钟（阈值 60 秒）', rule: '主机心跳超时 > 60s', source: 'db-01 · Agent 心跳',
      metricLabel: '最后心跳距今（秒）', unit: ' 秒', threshold: 60, points: [8, 9, 9, 10, 9, 11, 10, 9, 13, 14, 38, 61, 120, 180, 172, 196, 238], service: 'micromgr-agent · systemd',
      logs: [
        ['12:53:12', 'info', 'agent: heartbeat ok (buffer_points=0, seq=48201)'],
        ['12:53:27', 'info', 'agent: heartbeat ok (buffer_points=0, seq=48202)'],
        ['12:53:42', 'warn', 'agent: grpc stream deadline exceeded, reconnecting (attempt 1)'],
        ['12:53:44', 'warn', 'agent: reconnecting in 2s'],
        ['12:58:11', 'err', 'control: host db-01 missed 4 heartbeats, marked offline']
      ],
      changes: [
        ['12:58', '控制端标记 db-01 离线，写操作将立即拒绝（不排队）'],
        ['12:20', '王工 查看 PostgreSQL 慢查询日志（只读）'],
        ['昨日 18:05', 'db-01 半小时负载 2.1，无告警']
      ] },
    { id: 'A-2038', title: '内存使用率偏高', hostId: 'web-01', target: 'web-01', severity: 'warning', status: 'acked', started: '今天 12:52', clock: '12:52:30', summary: '内存使用率 88%（阈值 80%），持续 5 分钟', rule: '内存使用率 > 80% 持续 5m', source: 'web-01 · memory_used_percent', ackedBy: '张工 · 12:57', ackedAt: '今天 12:57',
      metricLabel: '内存使用率（%）', unit: '%', threshold: 80, points: [71, 72, 73, 74, 75, 76, 78, 80, 82, 83, 84, 86, 88, 87, 88, 86, 85], service: 'nginx + php-fpm 进程组',
      logs: [
        ['12:47:10', 'info', 'systemd[1]: Reloading nginx.service - A high performance web server'],
        ['12:51:03', 'warn', 'kernel: memory: usage 14336kB, limit 16384kB, failcnt 0'],
        ['12:52:30', 'warn', 'control: memory_used_percent=88, sustained 5m, firing alert A-2038'],
        ['12:57:14', 'info', '张工 acknowledged alert A-2038']
      ],
      changes: [
        ['12:57', '张工 确认告警 A-2038（已确认，继续观察）'],
        ['12:47', '张工 执行 reload nginx.service（配置变更后）'],
        ['12:00', 'Docker 构建任务占用内存约 2.1 GB，已于 12:35 结束']
      ] },
    { id: 'A-2035', title: 'HTTP 探针失败', hostId: 'docker-01', target: 'shop.example.com', severity: 'critical', status: 'resolved', started: '今天 12:02', clock: '12:02:10', resolved: '今天 12:10', summary: 'https://shop.example.com/health 返回 503，连续 3 次', rule: 'HTTP 探针连续失败 3 次', source: 'HTTP 探针 · shop.example.com/health',
      metricLabel: 'HTTP 响应延迟（ms）', unit: ' ms', threshold: 500, points: [180, 190, 175, 205, 480, 503, 503, 503, 510, 498, 320, 210, 188, 180, 182, 176, 181], service: 'docker-01 · 容器 shop-web',
      logs: [
        ['12:02:10', 'err', 'probe[http]: GET /health 503 (threshold 3 consecutive failures)'],
        ['12:06:33', 'warn', 'compose[shop]: service shop-web is restarting (exit code 137)'],
        ['12:10:04', 'ok', 'probe[http]: GET /health 200 182ms, alert auto-resolved']
      ],
      changes: [
        ['12:10', '告警自动恢复：探针连续 2 次成功'],
        ['12:08', '李工 查看容器日志：OOMKilled（exit 137）'],
        ['12:06', 'docker-01 容器 shop-web 内存限制 512 MiB，触发重启']
      ] }
  ],
  rules: [
    { id: 'R-01', name: '磁盘使用率过高', cond: 'filesystem_used_percent > 85', forText: '持续 5 分钟', severity: 'critical', channels: ['飞书', '邮件'], enabled: true, scope: '全部主机' },
    { id: 'R-02', name: '内存使用率偏高', cond: 'memory_used_percent > 80', forText: '持续 5 分钟', severity: 'warning', channels: ['飞书'], enabled: true, scope: '生产分组' },
    { id: 'R-03', name: '主机离线', cond: 'heartbeat_age_seconds > 60', forText: '持续 1 分钟', severity: 'critical', channels: ['飞书', '邮件'], enabled: true, scope: '全部主机' },
    { id: 'R-04', name: 'TLS 证书即将到期', cond: 'cert_days_left < 14', forText: '首次检查', severity: 'warning', channels: ['邮件'], enabled: true, scope: '全部 TLS 探针' },
    { id: 'R-05', name: 'HTTP 探针连续失败', cond: 'probe_failures >= 3', forText: '连续 3 次', severity: 'critical', channels: ['飞书', '邮件'], enabled: true, scope: '全部 HTTP 探针' },
    { id: 'R-06', name: 'CPU 使用率过高', cond: 'cpu_usage_percent > 85', forText: '持续 5 分钟', severity: 'warning', channels: ['飞书'], enabled: false, scope: '全部主机' },
    { id: 'R-07', name: '平台备份失败', cond: 'backup_status == failed', forText: '单次', severity: 'critical', channels: ['平台自监控'], enabled: true, scope: '平台自身' }
  ],
  silences: [
    { id: 'S-01', scope: 'web-01 · 全部告警', window: '今天 14:00 – 16:00', reason: '计划内发布窗口，重启 nginx 与 php-fpm', by: '张工', kind: '维护窗口' },
    { id: 'S-02', scope: '探针 shop.example.com', window: '今天 12:50 – 13:20', reason: '容器内存调整，预期短暂不可用', by: '李工', kind: '告警级静默' }
  ],
  probes: [
    { id: 'P-01', name: 'api.example.com /health', type: 'HTTP(S)', target: 'https://api.example.com/health', interval: '60 秒', status: 'ok', last: '200 OK · 182 ms', checked: '14 秒前', enabled: true },
    { id: 'P-02', name: 'shop.example.com /health', type: 'HTTP(S)', target: 'https://shop.example.com/health', interval: '60 秒', status: 'crit', last: '503 · 失败 3 次', checked: '9 秒前', enabled: true },
    { id: 'P-03', name: 'web-01 Agent gRPC 端口（显式允许的内网例外）', type: 'TCP', target: '10.0.10.211:8443', interval: '60 秒', status: 'ok', last: '已连接 · 12 ms', checked: '21 秒前', enabled: true },
    { id: 'P-04', name: 'api.example.com 证书', type: 'TLS', target: 'api.example.com:443', interval: '5 分钟', status: 'warn', last: '7 天后到期', checked: '2 分钟前', enabled: true },
    { id: 'P-05', name: 'www.example.com 证书', type: 'TLS', target: 'www.example.com:443', interval: '5 分钟', status: 'ok', last: '42 天后到期', checked: '2 分钟前', enabled: true }
  ],
  certs: [
    { id: 'C-01', domain: 'api.example.com', host: 'web-01', issuer: "Let's Encrypt", expires: '2027-01-07', days: 7, status: 'warn' },
    { id: 'C-02', domain: 'shop.example.com', host: 'docker-01', issuer: "Let's Encrypt", expires: '2027-01-05', days: 5, status: 'warn' },
    { id: 'C-03', domain: 'www.example.com', host: 'web-01', issuer: "Let's Encrypt", expires: '2027-02-11', days: 42, status: 'ok' },
    { id: 'C-04', domain: 'console.example.com', host: 'web-01', issuer: 'ZeroSSL', expires: '2027-03-04', days: 63, status: 'ok' }
  ],
  jobs: [
    { id: 'J-1082', type: '安全清理（journald）', runbookId: 'cleanup', targetText: 'web-01', targets: ['web-01'], status: 'running', progress: 62, risk: 'L2', requestedBy: '张工', startedAt: '今天 13:12:04', duration: '进行中', params: 'components=journald · keep=7 天 · 预计释放 1.8 GB', output: ['[web-01] dry-run 预检完成：预计释放 1.8 GB', '[web-01] 执行 journalctl --vacuum-time=7d ...', '[web-01] 正在清理 /var/log/journal ...'], stage: 'M1' },
    { id: 'J-1081', type: '批量健康检查', runbookId: 'health', targetText: '4 台主机', targets: ['web-01', 'docker-01', 'cache-01', 'nas-01'], status: 'success', progress: 100, risk: 'L1', requestedBy: '李工', startedAt: '今天 13:02:10', duration: '8.4 秒', params: '内置剧本 · 服务与容器检查', output: ['4/4 台完成：web-01 磁盘 71% · docker-01 容器 3 运行正常', 'cache-01 Redis 正常 · nas-01 备份盘 63%'], stage: 'M1' },
    { id: 'J-1080', type: '重启服务 · nginx', runbookId: 'restart', targetText: 'web-01', targets: ['web-01'], status: 'success', progress: 100, risk: 'L2', requestedBy: '张工', startedAt: '今天 09:42:31', duration: '3.2 秒', params: 'unit=nginx.service · 原因：应用配置更新', output: ['[web-01] systemctl restart nginx.service → ok', '[web-01] post-check after 3s: active (running)'], stage: 'M1' },
    { id: 'J-1079', type: '重启容器 · redis', runbookId: 'restart-container', targetText: 'cache-01', targets: ['cache-01'], status: 'unknown', progress: 0, risk: 'L2', requestedBy: '李工', startedAt: '昨天 23:41:20', duration: '—', params: 'container=redis · 原因：夜间维护', output: ['[cache-01] ack received', '[cache-01] 连接中断，未收到执行结果'], note: '结果未知：请人工确认容器状态；系统不会自动重放该写操作。', stage: 'M1' },
    { id: 'J-1078', type: '安全清理（包缓存）', runbookId: 'cleanup', targetText: 'docker-01', targets: ['docker-01'], status: 'failed', progress: 100, risk: 'L2', requestedBy: '张工', startedAt: '昨天 22:10:11', duration: '2.1 秒', params: 'components=package_cache · 原因：磁盘巡检', output: ['[docker-01] helper 预检：未识别的包管理器或缓存目录为空', '[docker-01] 未清理任何文件 · error_code=cleanup_unsupported'], note: '失败：helper 返回 cleanup_unsupported（未修改主机）。', stage: 'M1' }
  ],
  audit: [
    { time: '2026-12-31 13:12:06', actor: '张工', actorType: 'user', action: 'JOB_CREATE', target: 'web-01 · 安全清理（journald）', result: '成功', job: 'J-1082', level: 'L2', ip: '10.0.0.8' },
    { time: '2026-12-31 13:10:42', actor: '李工', actorType: 'user', action: 'RULE_UPDATE', target: '告警规则 R-02 内存使用率偏高', result: '成功', job: '—', level: '—', ip: '10.0.0.15' },
    { time: '2026-12-31 12:58:11', actor: '系统', actorType: 'system', action: 'ALERT_FIRE', target: 'db-01 · 主机离线 A-2039', result: '成功', job: '—', level: '—', ip: '—' },
    { time: '2026-12-31 12:48:02', actor: '系统', actorType: 'system', action: 'ALERT_FIRE', target: 'web-01 · 磁盘使用率过高 A-2041', result: '成功', job: '—', level: '—', ip: '—' },
    { time: '2026-12-31 12:30:19', actor: '管理员', actorType: 'user', action: 'HOST_APPROVE', target: 'docker-01 · 接入批准', result: '成功', job: '—', level: '—', ip: '10.0.0.8' },
    { time: '2026-12-31 12:10:04', actor: '系统', actorType: 'system', action: 'ALERT_RESOLVE', target: 'shop.example.com · HTTP 探针恢复', result: '成功', job: '—', level: '—', ip: '—' },
    { time: '2026-12-31 11:20:00', actor: '系统', actorType: 'system', action: 'ALERT_FIRE', target: 'api.example.com · 证书即将到期 A-2040', result: '成功', job: '—', level: '—', ip: '—' },
    { time: '2026-12-31 10:05:11', actor: '系统', actorType: 'system', action: 'BACKUP_RUN', target: '平台自身备份 · 186 MB', result: '成功', job: '—', level: '—', ip: '—' },
    { time: '2026-12-31 09:42:33', actor: '张工', actorType: 'user', action: 'ACTION_EXECUTE', target: 'web-01 · 重启服务 nginx.service', result: '成功', job: 'J-1080', level: 'L2', ip: '10.0.0.8' },
    { time: '2026-12-31 09:15:02', actor: 'Agent', actorType: 'agent', action: 'AGENT_RECONNECT', target: 'cache-01 · buffer 已补发', result: '成功', job: '—', level: '—', ip: '10.0.10.224' }
  ],
  loginAudit: [
    { time: '今天 13:05:22', user: '张工', ip: '10.0.0.8', result: '成功', method: '密码 + TOTP', detail: 'Chrome · Windows' },
    { time: '今天 12:58:02', user: 'admin@localhost', ip: '203.0.113.77', result: '拒绝', method: '密码错误', detail: '已锁定 5 分钟（第 5 次失败）' },
    { time: '今天 11:42:17', user: '李工', ip: '10.0.0.15', result: '成功', method: '密码 + TOTP', detail: 'Edge · Windows' },
    { time: '今天 09:12:44', user: '王工', ip: '10.0.0.31', result: '成功', method: '密码 + TOTP', detail: '只读账号 · Firefox · macOS' }
  ],
  aiAudit: [
    { time: '今天 12:55:10', user: '张工', model: 'OpenAI-compatible · chat', tool: 'query_metrics / get_service_logs', tokens: '1,840', cost: '≈ ¥0.012', note: '告警 A-2041 研判 · 只读' },
    { time: '今天 12:51:02', user: '李工', model: 'OpenAI-compatible · chat', tool: 'query_alerts / get_recent_changes', tokens: '1,120', cost: '≈ ¥0.008', note: '时间线摘要 · 只读' },
    { time: '今天 11:30:40', user: '王工', model: 'OpenAI-compatible · chat', tool: 'search_knowledge', tokens: '460', cost: '≈ ¥0.003', note: '知识库问答 · 只读' }
  ],
  recordings: [
    { id: 'T-209', user: '张工', host: 'web-01', start: '今天 09:40:12', dur: '04:32', size: '1.2 MB', reason: '排查磁盘写入失败', status: '已结束' },
    { id: 'T-208', user: '李工', host: 'docker-01', start: '今天 12:08:30', dur: '02:10', size: '640 KB', reason: '查看 shop-web OOM 日志', status: '已结束' },
    { id: 'T-207', user: '张工', host: 'web-01', start: '昨天 18:21:09', dur: '08:47', size: '2.8 MB', reason: 'nginx 配置变更验证', status: '已结束' }
  ],
  backups: [
    { id: 'B-20261231-01', type: '平台自身备份', target: '本地加密卷 + 离线副本', size: '186 MB', time: '今天 10:05', status: 'success', checksum: 'sha256: 9f3a…c21e', includes: '4 个 SQLite 库 + VM 快照 + CA / 主密钥材料' },
    { id: 'B-20261230-01', type: '平台自身备份', target: '本地加密卷 + 离线副本', size: '184 MB', time: '昨天 10:05', status: 'success', checksum: 'sha256: 71bd…08aa', includes: '4 个 SQLite 库 + VM 快照 + CA / 主密钥材料' },
    { id: 'B-20261229-01', type: '业务备份 · web-01 /etc 与日志', target: 'nas-01:/backup/web-01', size: '1.8 GB', time: '12 月 29 日 03:00', status: 'success', checksum: 'sha256: 4cd2…f910', includes: '路径备份 · 排除 *.cache' },
    { id: 'B-20261228-01', type: '业务备份 · db-01 PostgreSQL', target: 'nas-01:/backup/db-01', size: '—', time: '12 月 28 日 03:00', status: 'failed', checksum: '—', includes: 'pg_dump · 失败：目标目录不可写' }
  ],
  timeline: [
    { time: '13:12', type: 'job', kind: 'blue', icon: 'wrench', title: '任务开始 · 安全清理（journald）', desc: '张工 发起于 web-01 · 预计释放 1.8 GB · 当前 62%', ref: 'J-1082' },
    { time: '12:58', type: 'alert', kind: 'red', icon: 'alert', title: '告警触发 · 主机离线 db-01', desc: '心跳超时 4 分钟（阈值 60 秒） · critical', ref: 'A-2039' },
    { time: '12:52', type: 'alert', kind: 'amber', icon: 'alert', title: '告警触发 · 内存使用率偏高', desc: 'web-01 · 88%（阈值 80%） · 已由张工确认', ref: 'A-2038' },
    { time: '12:48', type: 'alert', kind: 'red', icon: 'alert', title: '告警触发 · 磁盘使用率过高', desc: 'web-01 根分区 / 使用率 91%（阈值 85%）', ref: 'A-2041' },
    { time: '12:30', type: 'host', kind: 'green', icon: 'server', title: '主机批准 · docker-01', desc: '管理员批准接入，默认开启只读能力；写能力按需授权', ref: 'P-HOST-01' },
    { time: '12:10', type: 'alert', kind: 'green', icon: 'check', title: '告警恢复 · HTTP 探针', desc: 'shop.example.com/health 恢复 200 OK（182 ms）', ref: 'A-2035' },
    { time: '11:20', type: 'alert', kind: 'amber', icon: 'alert', title: '告警触发 · TLS 证书即将到期', desc: 'api.example.com 将在 7 天后到期', ref: 'A-2040' },
    { time: '10:05', type: 'backup', kind: 'green', icon: 'archive', title: '平台备份成功', desc: '186 MB · 校验通过 · 含 CA 与主密钥材料（加密）', ref: 'B-20261231-01' },
    { time: '09:42', type: 'job', kind: 'blue', icon: 'wrench', title: '动作执行 · 重启服务 nginx', desc: '张工 执行于 web-01 · 3.2 秒 · post-check active', ref: 'J-1080' },
    { time: '09:15', type: 'host', kind: 'green', icon: 'radio', title: 'Agent 重连 · cache-01', desc: '断线缓冲补发完成（buffer_points=0）', ref: 'cache-01' }
  ],
  features: [
    /* M1 */
    { phase: 'M1', module: '资产', icon: 'server', color: 'blue', title: '主机接入与批准', desc: '注册 Token + 一次性安装命令、mTLS、待批准核对指纹后放行；拒绝未授权 Token。', tags: ['mTLS', '二进制验签'], page: 'hosts', openLabel: '打开主机接入' },
    { phase: 'M1', module: '资产', icon: 'cpu', color: 'blue', title: '主机详情与能力开关', desc: '概览 / 指标 / 服务 / 进程 / 容器 / 存储 / 日志 / 网络与端口 / 安全，共 9 个 Tab；每主机单独开关写能力，默认只读。', tags: ['能力开关', '默认只读', '主机归属'], page: 'host-detail', openLabel: '打开主机详情' },
    { phase: 'M1', module: '监控', icon: 'activity', color: 'cyan', title: '核心指标监控', desc: '25–40 个核心序列（15s）、7d/30d 趋势、VictoriaMetrics 单节点存储，保留 30 天。', tags: ['VictoriaMetrics', '30 天'], page: 'host-detail', openLabel: '查看指标' },
      { phase: 'M1', module: '监控', icon: 'gauge', color: 'cyan', title: '运营总览大盘', desc: '风险条 + 需要关注 Top 6 + 分组健康 + 默认 20 张主机卡（搜索 / 筛选 / 分页）；120–300 台舰队下首屏结构不膨胀。', tags: ['30 秒看清全局', '120–300 台'], page: 'dashboard', openLabel: '打开运营总览' },
    { phase: 'M1', module: '监控', icon: 'activity', color: 'cyan', title: '网络流量运行图', desc: '全网 / 主机级入口与出口带宽、包速率、错误丢包与并发连接；时间范围切换与阈值线；每网卡实时流量表放在主机详情 → 指标（不占主网络页）。M2b 增加主机间实时流量拓扑（A→B，可点击）与会话明细（源→目的、包/字节/持续时长、进程；2s 采样，不做抓包 / DPI）。', tags: ['入口/出口吞吐', '包速率 / 丢包', '30 天保留'], page: 'network', openLabel: '打开网络流量图' },
    { phase: 'M1', module: '告警', icon: 'bell', color: 'amber', title: '阈值 / 离线告警', desc: 'CPU / 内存 / 磁盘 / 证书 / 离线等规则；pending → firing → resolved 状态机与恢复通知。', tags: ['状态机', '恢复通知'], page: 'alerts', openLabel: '打开告警中心' },
    { phase: 'M1', module: '告警', icon: 'info', color: 'amber', title: '告警详情诊断上下文', desc: '告警详情直接给出相关指标趋势、最近日志、最近变更，不需要先 SSH。', tags: ['指标+日志+变更'], page: 'alert-detail', openLabel: '打开告警详情' },
    { phase: 'M1', module: '告警', icon: 'clock', color: 'amber', title: '告警确认 / 静默 / 维护', desc: '确认告警、告警级静默、单主机维护模式；全部操作写审计。', tags: ['ack', '静默'], page: 'alerts', openLabel: '查看告警中心' },
    { phase: 'M1', module: '告警', icon: 'link', color: 'amber', title: '通知渠道与测试', desc: 'Webhook + SMTP + 至少一种 IM（演示为飞书）；失败重试、最近投递记录、测试发送。', tags: ['Webhook', 'SMTP', '飞书'], page: 'alerts', openLabel: '查看通知渠道' },
    { phase: 'M1', module: '监控', icon: 'radio', color: 'cyan', title: 'HTTP / TCP / TLS 探针 + 证书中心', desc: '控制端探针调度、SSRF 防护、证书到期总览（30 / 14 / 7 天阈值）。', tags: ['SSRF 守卫', '证书总览'], page: 'probes', openLabel: '打开探针与证书' },
    { phase: 'M1', module: '运维', icon: 'wrench', color: 'blue', title: 'systemd 服务管理', desc: '关键服务单元状态、启停、重启与日志；经最小 helper 白名单，白名单外目标被拒绝。', tags: ['helper', '白名单'], page: 'host-detail', openLabel: '打开服务 Tab' },
    { phase: 'M1', module: '运维', icon: 'box', color: 'blue', title: '容器基础操作', desc: '已有容器列表、inspect 脱敏、日志、启停重启；不提供 create / run / exec / 通用 Docker API。', tags: ['无 Docker socket 暴露'], page: 'host-detail', openLabel: '打开容器 Tab' },
    { phase: 'M1', module: '运维', icon: 'zap', color: 'blue', title: '受控动作与预览确认', desc: '统一 /actions：参数 schema、风险分级 L1–L3、影响预览、二次确认、幂等与离线不排队。', tags: ['/actions', '离线拒绝'], page: 'runbooks', openLabel: '查看受控动作' },
    { phase: 'M1', module: '运维', icon: 'list', color: 'blue', title: '任务中心与 Job 状态机', desc: '所有异步任务：排队 / 执行中 / 成功 / 失败 / 取消 / 结果未知；结果未知不自动重放。', tags: ['unknown 需人工确认'], page: 'tasks', openLabel: '打开任务中心' },
    { phase: 'M1', module: '运维', icon: 'file', color: 'blue', title: '内置受控剧本 ×3', desc: '服务与容器检查、重启指定服务、安全清理（journald / 包缓存）；先试运行预检，再确认执行并复查。', tags: ['dry-run', '确认执行'], page: 'runbooks', openLabel: '查看剧本库' },
    { phase: 'M1', module: '安全', icon: 'shield', color: 'violet', title: 'hash-chain 审计与锚点', desc: '独立 audit.db、只追加、逐条哈希链接、每日头哈希外发锚点；UI 不提供改/删。', tags: ['tamper-evident', '每日锚点'], page: 'audit', openLabel: '打开审计中心' },
    { phase: 'M1', module: '安全', icon: 'lock', color: 'violet', title: '强制 TOTP / RBAC / break-glass', desc: '写与终端账号强制 TOTP（无关闭开关）、三角色（M1）；主机 / 分组范围在 M2a；离线应急管理员凭据。', tags: ['强制 2FA', '恢复码'], page: 'iam', openLabel: '查看用户与权限' },
    { phase: 'M1', module: '数据保护', icon: 'archive', color: 'green', title: '平台备份 + 真实恢复演练', desc: 'SQLite + VM + CA / 主密钥打包加密（密钥分离）；M1 必须完成全链恢复演练。', tags: ['密钥分离', '恢复演练'], page: 'backup', openLabel: '打开备份与恢复' },
    { phase: 'M1', module: '平台', icon: 'activity', color: 'slate', title: '平台自监控', desc: 'Agent 在线数、任务积压、SQLite / VM 磁盘、最近备份、CA 到期与自监控指标。', tags: ['自监控'], page: 'selfmon', openLabel: '打开平台自监控' },
    /* M2a */
    { phase: 'M2a', module: '智能运维', icon: 'bot', color: 'violet', title: '只读 AI Copilot', desc: '自然语言问数、只读工具调用、来源引用、数据不足拒答；v1.0 不注册任何写工具。', tags: ['12 个只读工具', '默认不出网'], page: 'copilot', openLabel: '打开 AI Copilot' },
    { phase: 'M2a', module: '智能运维', icon: 'sparkles', color: 'violet', title: '告警 AI 研判 / 主机诊断', desc: '告警详情一键生成摘要、可能原因（按证据排序）与只读检查建议，带引用。', tags: ['只读', '引用来源'], page: 'alert-detail', openLabel: '在告警详情中查看' },
    { phase: 'M2a', module: '智能运维', icon: 'file', color: 'violet', title: '知识库 / 模型用量与评测', desc: '内置手册与上传 Runbook（FTS5）；按用户配额、用量与成本、反馈与离线评测结果。', tags: ['FTS5', 'golden set ≥50'], page: 'copilot', openLabel: '查看用量与知识库' },
    { phase: 'M2a', module: '运营', icon: 'clock', color: 'cyan', title: '变更与故障时间线', desc: '合并告警、动作、备份、主机上下线与登录异常；支持按类型筛选并生成 AI 故障摘要。', tags: ['时间线'], page: 'timeline', openLabel: '打开时间线' },
    { phase: 'M2a', module: '运维', icon: 'terminal', color: 'blue', title: 'Web SSH 门禁 + 录像', desc: '默认关闭；按主机 × 角色授权、填写原因、真实 OS 用户、完整录像与 Kill Switch；明确未做命令过滤。', tags: ['默认关闭', '完整录像'], page: 'ssh', openLabel: '打开 Web SSH 门禁' },
    { phase: 'M2a', module: '运维', icon: 'layers', color: 'blue', title: '批量执行', desc: '选择多台主机与内置剧本；并发上限、超时、失败策略；离线目标在提交前被拒绝并列出。', tags: ['并发上限', '离线拒绝'], page: 'batch', openLabel: '打开批量执行' },
    { phase: 'M2a', module: '安全', icon: 'users', color: 'violet', title: '主机范围权限 + API Token', desc: '运维按主机 / 分组授权；API Token 限定 scope 与过期时间，不能授予终端 / 批量 / 高危写。', tags: ['scope', '短过期'], page: 'iam', openLabel: '查看权限与 Token' },
    { phase: 'M2a', module: '平台', icon: 'refresh', color: 'slate', title: '平台自升级', desc: '备份 → 校验升级包签名 → 只向前迁移 → 健康检查；失败自动回滚到旧版本与升级前备份。', tags: ['备份→验签→回滚'], page: 'selfmon', openLabel: '查看升级面板' },
    { phase: 'M2a', module: '告警', icon: 'filter', color: 'amber', title: '周期静默 / 告警聚合', desc: '按分组、标签的周期静默；同源告警合并与 AI 摘要；登录异常提醒（新 IP、多次失败）。', tags: ['周期静默', '登录异常'], page: 'alerts', openLabel: '查看告警与静默' },
    /* M2b */
    { phase: 'M2b', module: '存储', icon: 'disk', color: 'amber', title: '磁盘分析', desc: '异步扫描白名单目录，限流、限时、不跟随符号链接；Top 目录与大文件定位；不提供文件编辑。', tags: ['Top 目录', '不跟随 symlink'], page: 'disk', openLabel: '查看规划预览' },
    { phase: 'M2b', module: '数据保护', icon: 'archive', color: 'green', title: '业务备份与恢复到新目录', desc: '路径 / MySQL / PostgreSQL dump 到本地或 S3；恢复必须到新目录，不覆盖原路径。', tags: ['本地/S3', '恢复不覆盖'], page: 'backup', openLabel: '查看规划预览' },
    { phase: 'M2b', module: '运维', icon: 'box', color: 'blue', title: 'Compose 只读与日志聚合', desc: '按 Compose 项目聚合服务 / 容器状态与日志（只读）；不做 up / down，受控部署在 M3。', tags: ['只读'], page: 'host-detail', openLabel: '查看容器 Tab 规划' },
    { phase: 'M2b', module: '运维', icon: 'file', color: 'blue', title: '自定义类型化剧本', desc: '由系统已有动作类型组成（只读检查 / 动作引用 / 条件），不接受任意 shell 或脚本上传。', tags: ['类型化步骤', '人工审核'], page: 'runbooks', openLabel: '查看规划卡片' },
    { phase: 'M2b', module: '运维', icon: 'cpu', color: 'blue', title: '进程采集与进程 Tab', desc: 'helper 每 15s 只读解析 /proc 全量进程快照（PID/PPID、用户、命令行脱敏、CPU/内存、线程、启动时间/运行时长），并关联 systemd 单元、容器与监听端口；支持按 CPU/内存排序、筛选与进程详情；结束进程需原因 + 确认 + 审计，关键系统进程受保护。', tags: ['/proc 全量快照', '服务/容器/端口关联', '结束需确认'], page: 'host-detail', openLabel: '打开进程 Tab' },
    { phase: 'M2b', module: '监控', icon: 'clock', color: 'cyan', title: '证书续期状态 / 悬空镜像清理', desc: '只读展示 certbot / acme.sh / Caddy 续期状态；悬空镜像清理需预览 + 确认。', tags: ['只读续期状态'], page: 'probes', openLabel: '查看证书中心' },
    { phase: 'M2b', module: '资产', icon: 'link', color: 'amber', title: '端口管理与访问策略', desc: '端口强制归属主机（网络命名空间 / 容器映射）：监听端口清单、暴露面、主机级 7 天基线、非基线新增告警；按端口设置访问策略：仅本机 / 仅白名单 / 黑名单 / 沿用现有防火墙；白名单与黑名单可按 IP 组或主机组设置；策略变更经预览→原因→确认→Job→审计，由 helper 写入 nftables 专用表（仅叠加 drop 限制，不放开现有防火墙、不改服务监听）；不自动封禁。', tags: ['端口归属主机', '仅本机 / 白名单 / 黑名单', '按组设置', 'nftables 受控策略'], page: 'network', openLabel: '打开端口管理' },
    { phase: 'M2b', module: '监控', icon: 'layers', color: 'violet', title: '实时流量拓扑与会话明细', desc: '每 2 秒只读采样 conntrack / sock_diag / ss：默认展示可点击的主机间实时流量拓扑（A → B 有向箭头：实时速率、连接数、关联威胁；点节点进入主机、点连线看流向全部会话）；另有源→目的端点会话明细（入站/出站/回环、进程/容器、收/发包与字节、持续时长、速率）。不做全量抓包、DPI 与载荷解析。', tags: ['A→B 流量拓扑', '可点击图', '包/字节/持续时长'], page: 'network', openLabel: '打开实时流量拓扑' },
    { phase: 'M2b', module: '安全', icon: 'alert', color: 'rose', title: '威胁告警（只读情报与行为）', desc: '最新威胁情报匹配：恶意 IP / 域名 / 文件哈希、SSH 暴力破解、C2 可疑外联、Webshell 文件落地、非基线开放端口、版本型漏洞情报；支持确认 / 标记误报，不自动封禁或修复。', tags: ['威胁情报', '只读告警', '人工确认'], page: 'threats', openLabel: '打开威胁告警' },
    /* M3 */
    { phase: 'M3', module: '治理', icon: 'shield', color: 'slate', title: '审批 / 双人确认 / 值班升级', desc: '生产高危动作启用双人确认（确认人 ≠ 发起人、不同账号）；值班表与未确认升级（M3 规划）。', tags: ['双人确认'], page: null, planNote: 'M3 规划，未上线' },
    { phase: 'M3', module: '安全', icon: 'key', color: 'slate', title: 'OIDC / Passkey / 只读文件浏览', desc: '企业 SSO 接入、Passkey 无密码登录；白名单根目录内只读文本浏览与小文件下载（M3 规划）。', tags: ['OIDC', '只读浏览'], page: 'disk', openLabel: '查看规划预览' },
    { phase: 'M3', module: '运维', icon: 'cloud', color: 'slate', title: '受控 Compose 部署 / 反代配置只读', desc: '仅对已登记项目 pull + up -d + 健康检查 + 失败回滚；Nginx `-t` 校验与受控 reload（M3 规划）。', tags: ['仅登记项目'], page: null, planNote: 'M3 规划，未上线' },
    { phase: 'M3', module: '安全', icon: 'shield', color: 'slate', title: '安全基线 / 补丁漏洞只读', desc: 'SSH、防火墙、sudoers、SUID 只读检查与评分建议；外部扫描结果导入；不自动修复。', tags: ['只读检查'], page: 'security', openLabel: '查看规划预览' },
    { phase: 'M3', module: '智能运维', icon: 'bot', color: 'violet', title: 'AI 受控动作提案 + MCP 只读 Server', desc: 'AI 仅生成结构化动作卡片（人工二次确认后走 /actions）；MCP 只读、默认关闭、scoped token（M3 规划）。', tags: ['前置：离线评测通过'], page: 'copilot', openLabel: '查看规划说明' }
  ],
  ports: [
    { id: 'PT-01', host: 'web-01', port: 22, proto: 'TCP', bind: '0.0.0.0', process: 'sshd (PID 812)', service: 'SSH 管理', exposure: 'public', baseline: true, first: '2025-09-12', note: '防火墙仅允许运维网段来源', pid: 812 },
    { id: 'PT-02', host: 'web-01', port: 80, proto: 'TCP', bind: '0.0.0.0', process: 'nginx (PID 1842)', service: 'HTTP 入口', exposure: 'public', baseline: true, first: '2025-09-12', pid: 1842 },
    { id: 'PT-03', host: 'web-01', port: 443, proto: 'TCP', bind: '0.0.0.0', process: 'nginx (PID 1842)', service: 'HTTPS 入口', exposure: 'public', baseline: true, first: '2025-09-12', pid: 1842 },
    { id: 'PT-04', host: 'docker-01', port: 8080, proto: 'TCP', bind: '0.0.0.0', process: 'docker-proxy → shop-web', service: 'shop-web 容器', exposure: 'public', baseline: false, first: '今天 11:48', note: '不在 7 天端口基线内，新增对外监听（关联威胁 T-9006）', pid: 3340, container: 'shop-web' },
    { id: 'PT-05', host: 'docker-01', port: 9000, proto: 'TCP', bind: '127.0.0.1', process: 'docker-proxy → order-api', service: 'order-api 容器（内部）', exposure: 'loopback', baseline: true, first: '2026-12-20', pid: 3388, container: 'order-api' },
    { id: 'PT-06', host: 'db-01', port: 5432, proto: 'TCP', bind: '10.0.10.221', process: 'postgres (PID 1440)', service: 'PostgreSQL', exposure: 'internal', baseline: true, first: '2025-08-03', note: '仅 10.0.10.0/24 可访问', pid: 1440 },
    { id: 'PT-07', host: 'cache-01', port: 6379, proto: 'TCP', bind: '127.0.0.1', process: 'redis-server (PID 733)', service: 'Redis', exposure: 'loopback', baseline: true, first: '2025-07-19', pid: 733 },
    { id: 'PT-08', host: 'nas-01', port: 445, proto: 'TCP', bind: '0.0.0.0', process: 'smbd (PID 2190)', service: 'SMB 共享', exposure: 'public', baseline: false, first: '今天 12:20', note: '基线内仅 10.0.10.243:445 且仅允许 10.0.10.18 访问；当前监听所有地址（关联威胁 T-9004）', pid: 2190 },
    { id: 'PT-09', host: 'docker-01', port: 9100, proto: 'TCP', bind: '127.0.0.1', process: 'node_exporter (PID 3120)', service: '只读指标', exposure: 'loopback', baseline: true, first: '2026-11-02', pid: 3120 }
  ],
  /* 实时访问会话：每条记录均为「某一台被管主机视角」观测到的连接（含主机入站 / 出站 / 回环）；
     字节 / 包数 / 时长来自 conntrack + sock_diag 的 2s 采样与增量；demo 以定时器模拟实时更新。 */
  flows: [
    mkFlow('FL-01','web-01','in','10.0.10.31',50889,'10.0.10.211',22,'TCP','ESTABLISHED','sshd',812,'','SSH 管理',
      '运维工作站 · 10.0.10.31','web-01 · sshd (PID 812)',56000,51000,146000000,168000000,46,42,150000,170000,738,'今天 15:06:08',{ verdict:'已认证 · 运维 SSH 会话（含端口转发）' }),
    mkFlow('FL-02','web-01','in','10.0.10.31',50891,'10.0.10.211',443,'TCP','ESTABLISHED','nginx',1842,'','HTTPS 入口',
      '运维工作站 · 浏览器','web-01 · nginx (PID 1842)',89240,128430,18100000,46800000,42,36,18500,14200,1420,'今天 15:01:20',{ verdict:'正常 HTTPS 访问' }),
    mkFlow('FL-03','web-01','in','203.0.113.45',51288,'10.0.10.211',443,'TCP','ESTABLISHED','nginx',1842,'','HTTPS 入口',
      '公网客户端 · 203.0.113.45','web-01 · nginx (PID 1842)',42180,61820,8920000,22400000,26,32,9800,12800,612,'今天 15:10:40',{ verdict:'公网 HTTPS · 正常访问' }),
    mkFlow('FL-04','web-01','out','10.0.10.211',48722,'10.0.10.221',5432,'TCP','ESTABLISHED','php-fpm',2012,'','PostgreSQL 5432',
      'web-01 · php-fpm (PID 2012)','db-01 · postgres (PID 1440)',21450,11830,6400000,1100000,18,12,7200,2600,516,'今天 15:12:36',{ verdict:'内网数据库 · 正常查询' }),
    mkFlow('FL-05','web-01','in','10.0.10.18',49152,'10.0.10.211',80,'TCP','ESTABLISHED','nginx',1842,'','HTTP 入口',
      '内网客户端 · 10.0.10.18','web-01 · nginx (PID 1842)',180,240,14200,86400,3.4,4.2,2800,8400,96,'今天 15:19:50',{ verdict:'HTTP 内网访问 · 已跳转 HTTPS' }),
    mkFlow('FL-06','docker-01','in','10.0.10.31',52144,'10.0.10.231',8080,'TCP','ESTABLISHED','docker-proxy → shop-web',3340,'shop-web','shop-web HTTP 8080',
      '运维工作站 · 10.0.10.31','docker-01 · docker-proxy → shop-web',28420,30180,5100000,7800000,22,18,8400,6100,342,'今天 15:15:30',{ verdict:'新监听端口 8080（关联 T-9006）', threatId:'T-9006' }),
    mkFlow('FL-07','docker-01','in','10.0.10.18',53320,'10.0.10.231',8080,'TCP','ESTABLISHED','docker-proxy → shop-web',3340,'shop-web','shop-web HTTP 8080',
      '内网客户端 · 10.0.10.18','docker-01 · docker-proxy → shop-web',4820,6120,840000,1400000,8,8,4300,3600,128,'今天 15:16:00',{ verdict:'新监听端口 8080（关联 T-9006）', threatId:'T-9006' }),
    mkFlow('FL-08','docker-01','out','172.18.0.4',52116,'203.0.113.45',443,'TCP','ESTABLISHED','shop-web / nginx',4021,'shop-web','HTTPS 出站',
      'shop-web 容器 · 172.18.0.4','外部 CDN · 203.0.113.45:443',62840,74120,15800000,22600000,38,44,16000,21000,844,'今天 15:07:00',{ verdict:'正常 HTTPS 出站' }),
    mkFlow('FL-09','docker-01','out','172.18.0.4',52114,'198.51.100.66',4444,'TCP','ESTABLISHED','shop-web / nginx',4021,'shop-web','可疑外联（容器）',
      'shop-web 容器 · 172.18.0.4','198.51.100.66:4444 · C2 情报命中',163000,535000,116000000,785000000,280,920,200000,1350000,582,'今天 15:01:08',{ verdict:'情报命中 · C2 / Botnet（高危）', intelHit:true, threatId:'T-9002' }),
    mkFlow('FL-10','db-01','in','10.0.10.211',48722,'10.0.10.221',5432,'TCP','ESTABLISHED','postgres',1440,'','PostgreSQL 5432',
      'web-01 · php-fpm','db-01 · postgres (PID 1440)',9420,7020,1400000,3800000,12,9,2200,4800,310,'今天 12:48:32',{ verdict:'离线前最后快照 · PostgreSQL' }),
    mkFlow('FL-11','db-01','in','10.0.10.31',50990,'10.0.10.221',22,'TCP','ESTABLISHED','sshd',690,'','SSH 管理',
      '运维工作站 · 10.0.10.31','db-01 · sshd (PID 690)',2110,1860,720000,530000,3.1,2.8,900,620,422,'今天 12:46:40',{ verdict:'离线前最后快照 · SSH 会话' }),
    mkFlow('FL-12','cache-01','loop','127.0.0.1',46212,'127.0.0.1',6379,'TCP','ESTABLISHED','redis-server',733,'','Redis 6379（仅回环）',
      '本机应用（回环）','cache-01 · redis-server (PID 733)',6120,5880,1900000,4600000,9,8,3200,3800,2140,'今天 14:31:20',{ verdict:'回环访问 · 仅本机' }),
    mkFlow('FL-13','cache-01','out','10.0.10.224',49876,'10.0.10.5',8443,'TCP','ESTABLISHED','micromgr-agent',1180,'','Agent ↔ 控制端 gRPC',
      'cache-01 · micromgr-agent (PID 1180)','控制端 · 10.0.10.5:8443',1820,1640,680000,420000,2.1,2.4,310,280,31840,'今天 06:15:20',{ verdict:'管理通道 · mTLS 已认证' }),
    mkFlow('FL-14','nas-01','in','10.0.10.18',49820,'10.0.10.241',445,'TCP','ESTABLISHED','smbd',2190,'','SMB 445',
      '内网客户端 · 10.0.10.18','nas-01 · smbd (PID 2190)',7200,9800,2100000,6800000,10,12,3200,6400,620,'今天 15:09:40',{ verdict:'非基线 445 暴露（关联 T-9004）', threatId:'T-9004', warn:true }),
    mkFlow('FL-15','nas-01','in','10.0.10.31',51022,'10.0.10.241',22,'TCP','ESTABLISHED','sshd',742,'','SSH 管理',
      '运维工作站 · 10.0.10.31','nas-01 · sshd (PID 742)',980,760,310000,210000,2.2,2.0,480,340,274,'今天 15:16:20',{ verdict:'已认证 · 运维 SSH 会话' }),
    mkFlow('FL-19','docker-01','out','172.18.0.5',38120,'10.0.10.221',5432,'TCP','ESTABLISHED','node',4112,'order-api','PostgreSQL 5432',
      'order-api 容器 · 172.18.0.5','db-01 · postgres (PID 1440)',18200,9600,4200000,880000,12,8,5200,1800,412,'今天 15:14:10',{ srcHost:'docker-01', dstHost:'db-01', verdict:'内网数据库 · order-api → PostgreSQL' }),
    mkFlow('FL-20','web-01','out','10.0.10.211',43812,'10.0.10.231',8080,'TCP','ESTABLISHED','nginx',1843,'','HTTP 反向代理',
      'web-01 · nginx worker (PID 1843)','docker-01 · shop-web (8080)',190000,175000,68000000,52000000,120,110,235000,180000,1288,'今天 14:40:32',{ srcHost:'web-01', dstHost:'docker-01', verdict:'反向代理 → shop-web 8080（非基线端口）', threatId:'T-9006' }),
    mkFlow('FL-21','web-01','out','10.0.10.211',46022,'10.0.10.241',445,'TCP','ESTABLISHED','rsync',2380,'','SMB 备份',
      'web-01 · rsync (PID 2380)','nas-01 · smbd (PID 2190)',82000,64000,12000000,8400000,38,32,95000,62000,2160,'今天 14:24:00',{ srcHost:'web-01', dstHost:'nas-01', verdict:'日志归档备份 → NAS（SMB，非基线 445）', threatId:'T-9004' })
  ],
  incomingFlows: [
    mkFlow('FL-16','web-01','in','10.0.10.31',51204,'10.0.10.211',443,'TCP','ESTABLISHED','nginx',1842,'','HTTPS 入口',
      '运维工作站 · 新连接','web-01 · nginx (PID 1842)',12,18,1200,9800,6,9,1200,9800,0,'刚刚',{ verdict:'新会话 · 刚发现' }),
    mkFlow('FL-17','docker-01','in','10.0.10.18',53412,'10.0.10.231',8080,'TCP','ESTABLISHED','docker-proxy → shop-web',3340,'shop-web','shop-web HTTP 8080',
      '内网客户端 · 新连接','docker-01 · docker-proxy → shop-web',8,10,800,3600,4,5,800,3600,0,'刚刚',{ verdict:'新会话 · 新监听 8080（关联 T-9006）', threatId:'T-9006' }),
    mkFlow('FL-18','web-01','out','10.0.10.211',48780,'10.0.10.221',5432,'TCP','ESTABLISHED','php-fpm',2013,'','PostgreSQL 5432',
      'web-01 · php-fpm (PID 2013)','db-01 · postgres (PID 1440)',4,6,600,300,3,5,600,300,0,'刚刚',{ verdict:'新会话 · 数据库连接' })
  ],
  /* 进程快照：只读解析 /proc；不采集环境变量；命令行中的敏感参数在生产实现中脱敏 */
  processes: {
    'web-01': [
      mkProc(1,0,'systemd','/sbin/init','root','S',0.1,12,1,'2026-12-08 03:11','23 天 4 小时','—','','','PID 1 · 系统初始化'),
      mkProc(312,1,'systemd-journald','/lib/systemd/systemd-journald','root','S',0.3,38,3,'2026-12-08 03:11','23 天 4 小时','systemd-journald.service','','','系统核心服务'),
      mkProc(812,1,'sshd','/usr/sbin/sshd -D','root','S',0.1,9,1,'2026-12-08 03:11','23 天 4 小时','sshd.service','','0.0.0.0:22','远程运维入口，禁止结束'),
      mkProc(1422,1,'cron','/usr/sbin/cron -f','root','S',0.0,4,1,'2026-12-08 03:11','23 天 4 小时','cron.service','','',''),
      mkProc(1842,1,'nginx','nginx: master process /usr/sbin/nginx -g daemon off;','root','S',0.6,46,1,'2026-12-30 09:42','1 天 5 小时','nginx.service','','0.0.0.0:80, 0.0.0.0:443',''),
      mkProc(1843,1842,'nginx','nginx: worker process','www-data','S',2.4,38,1,'2026-12-30 09:42','1 天 5 小时','nginx.service','','',''),
      mkProc(2011,1,'php-fpm','php-fpm: master process (/etc/php/8.3/fpm/php-fpm.conf)','root','S',0.8,182,1,'2026-12-30 09:42','1 天 5 小时','php8.3-fpm.service','','',''),
      mkProc(2012,2011,'php-fpm','php-fpm: pool www','www-data','S',6.2,96,1,'2026-12-30 09:42','1 天 5 小时','php8.3-fpm.service','','',''),
      mkProc(2013,2011,'php-fpm','php-fpm: pool www','www-data','S',4.8,92,1,'2026-12-30 09:42','1 天 5 小时','php8.3-fpm.service','','',''),
      mkProc(2380,1422,'rsync','rsync -a --delete /var/backups/ backup@10.0.10.241:/volume1/microops/web-01/','root','S',1.1,18,1,'今天 14:24:00','44 分钟','—','','',''),
      mkProc(2310,1,'micromgr-agent','/usr/local/bin/micromgr-agent --config /etc/micromgr/agent.toml','mmragent','S',0.4,21,8,'2026-12-08 03:12','23 天 4 小时','micromgr-agent.service','','','平台管理组件，禁止结束'),
      mkProc(2311,1,'micromgr-helper','/usr/local/bin/micromgr-helper','root','S',0.1,12,4,'2026-12-08 03:12','23 天 4 小时','micromgr-helper.service','','','平台最小权限 helper，禁止结束')
    ],
    'docker-01': [
      mkProc(1,0,'systemd','/sbin/init','root','S',0.1,14,1,'2026-12-15 04:20','16 天 2 小时','—','','','PID 1 · 系统初始化'),
      mkProc(804,1,'sshd','/usr/sbin/sshd -D','root','S',0.1,9,1,'2026-12-15 04:20','16 天 2 小时','sshd.service','','0.0.0.0:22','远程运维入口，禁止结束'),
      mkProc(1090,1,'dockerd','/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock','root','S',1.2,168,24,'2026-12-15 04:20','16 天 2 小时','docker.service','','','宿主容器运行时'),
      mkProc(1122,1,'containerd','/usr/bin/containerd','root','S',0.4,54,12,'2026-12-15 04:20','16 天 2 小时','containerd.service','','',''),
      mkProc(2290,1,'micromgr-agent','/usr/local/bin/micromgr-agent --config /etc/micromgr/agent.toml','mmragent','S',0.4,21,8,'2026-12-15 04:21','16 天 2 小时','micromgr-agent.service','','','平台管理组件，禁止结束'),
      mkProc(2291,1,'micromgr-helper','/usr/local/bin/micromgr-helper','root','S',0.1,12,4,'2026-12-15 04:21','16 天 2 小时','micromgr-helper.service','','','平台最小权限 helper，禁止结束'),
      mkProc(3120,1,'node_exporter','/usr/local/bin/node_exporter --web.listen-address=127.0.0.1:9100','prometheus','S',0.2,18,6,'2026-12-15 04:21','16 天 2 小时','node_exporter.service','','127.0.0.1:9100',''),
      mkProc(3340,1,'docker-proxy','/usr/bin/docker-proxy -proto tcp -host-ip 0.0.0.0 -host-port 8080 -container-ip 172.18.0.4 -container-port 80','root','S',0.1,7,4,'2026-12-31 11:48','2 小时 20 分','—','shop-web','0.0.0.0:8080',''),
      mkProc(3388,1,'docker-proxy','/usr/bin/docker-proxy -proto tcp -host-ip 127.0.0.1 -host-port 9000 -container-ip 172.18.0.5 -container-port 9000','root','S',0.1,7,4,'2026-12-20 10:12','11 天','—','order-api','127.0.0.1:9000',''),
      mkProc(4021,1,'nginx','nginx: master process nginx -g daemon off;','root','S',2.6,52,1,'2026-12-31 11:48','2 小时 20 分','—','shop-web','0.0.0.0:80 (容器内)',''),
      mkProc(4032,4021,'nginx','nginx: worker process','www-data','S',9.4,84,1,'2026-12-31 11:48','2 小时 20 分','—','shop-web','',''),
      mkProc(4112,1,'node','node server.js','app','S',3.1,74,7,'2026-12-31 12:02','2 小时 6 分','—','order-api','0.0.0.0:9000 (容器内)','')
    ],
    'cache-01': [
      mkProc(1,0,'systemd','/sbin/init','root','S',0.1,10,1,'2026-11-28 06:30','33 天 8 小时','—','','','PID 1 · 系统初始化'),
      mkProc(702,1,'sshd','/usr/sbin/sshd -D','root','S',0.1,8,1,'2026-11-28 06:30','33 天 8 小时','sshd.service','','0.0.0.0:22','远程运维入口，禁止结束'),
      mkProc(733,1,'redis-server','/usr/bin/redis-server 127.0.0.1:6379','redis','S',3.8,142,4,'2026-11-28 06:31','33 天 8 小时','redis-server.service','','127.0.0.1:6379',''),
      mkProc(1180,1,'micromgr-agent','/usr/local/bin/micromgr-agent --config /etc/micromgr/agent.toml','mmragent','S',0.4,21,8,'2026-11-28 06:31','33 天 8 小时','micromgr-agent.service','','','平台管理组件，禁止结束'),
      mkProc(1181,1,'micromgr-helper','/usr/local/bin/micromgr-helper','root','S',0.1,12,4,'2026-11-28 06:31','33 天 8 小时','micromgr-helper.service','','','平台最小权限 helper，禁止结束'),
      mkProc(1210,1,'cron','/usr/sbin/cron -f','root','S',0.0,4,1,'2026-11-28 06:30','33 天 8 小时','cron.service','','','')
    ],
    'db-01': [
      mkProc(1,0,'systemd','/sbin/init','root','S',0.1,16,1,'2026-11-20 04:10','41 天','—','','','PID 1 · 系统初始化'),
      mkProc(690,1,'sshd','/usr/sbin/sshd -D','root','S',0.1,9,1,'2026-11-20 04:10','41 天','sshd.service','','0.0.0.0:22','远程运维入口，禁止结束'),
      mkProc(1440,1,'postgres','/usr/lib/postgresql/16/bin/postgres -D /var/lib/pgsql/data','postgres','S',1.4,386,1,'2026-11-20 04:11','41 天','postgresql.service','','10.0.10.221:5432',''),
      mkProc(1441,1440,'postgres','postgres: checkpointer','postgres','S',0.2,128,1,'2026-11-20 04:11','41 天','postgresql.service','','',''),
      mkProc(1442,1440,'postgres','postgres: background writer','postgres','S',0.3,96,1,'2026-11-20 04:11','41 天','postgresql.service','','',''),
      mkProc(1443,1440,'postgres','postgres: walwriter','postgres','S',0.1,64,1,'2026-11-20 04:11','41 天','postgresql.service','','',''),
      mkProc(1610,1,'micromgr-agent','/usr/local/bin/micromgr-agent --config /etc/micromgr/agent.toml','mmragent','S',0.4,22,8,'2026-11-20 04:11','41 天','micromgr-agent.service','','','平台管理组件，禁止结束'),
      mkProc(1611,1,'micromgr-helper','/usr/local/bin/micromgr-helper','root','S',0.1,12,4,'2026-11-20 04:11','41 天','micromgr-helper.service','','','平台最小权限 helper，禁止结束')
    ],
    'nas-01': [
      mkProc(1,0,'systemd','/sbin/init','root','S',0.1,12,1,'2026-11-03 08:10','58 天 11 小时','—','','','PID 1 · 系统初始化'),
      mkProc(742,1,'sshd','/usr/sbin/sshd -D','root','S',0.1,9,1,'2026-11-03 08:10','58 天 11 小时','sshd.service','','0.0.0.0:22','远程运维入口，禁止结束'),
      mkProc(1304,1,'cron','/usr/sbin/cron -f','root','S',0.0,4,1,'2026-11-03 08:10','58 天 11 小时','cron.service','','',''),
      mkProc(1410,1,'micromgr-agent','/usr/local/bin/micromgr-agent --config /etc/micromgr/agent.toml','mmragent','S',0.4,21,8,'2026-11-03 08:11','58 天 11 小时','micromgr-agent.service','','','平台管理组件，禁止结束'),
      mkProc(1411,1,'micromgr-helper','/usr/local/bin/micromgr-helper','root','S',0.1,12,4,'2026-11-03 08:11','58 天 11 小时','micromgr-helper.service','','','平台最小权限 helper，禁止结束'),
      mkProc(2190,1,'smbd','/usr/sbin/smbd --foreground --no-process-group','root','S',1.9,96,5,'2026-12-31 12:20','2 小时 50 分','smbd.service','','0.0.0.0:445',''),
      mkProc(2191,1,'nmbd','/usr/sbin/nmbd --foreground --no-process-group','root','S',0.1,14,3,'2026-12-31 12:20','2 小时 50 分','nmbd.service','','0.0.0.0:137, 0.0.0.0:138','')
    ]
  },
  procSampledAt: { 'web-01': '今天 15:07:12', 'docker-01': '今天 15:07:10', 'cache-01': '今天 15:06:58', 'db-01': '离线前（12:53:42）', 'nas-01': '今天 15:07:04' },
  /* 端口访问策略：按主机 + 端口（host_ports.id）设置；mode=open | local_only | allowlist | denylist；
     allowGroups / denyGroups 引用 aclGroups 的 id；来源组可以是 IP 组（CIDR）或主机组（成员主机 IP 动态展开）。 */
  aclGroups: [
    { id: 'grp-ops', name: '运维工作站', type: 'ip', cidrs: ['10.0.10.31/32'], desc: '特许运维终端' },
    { id: 'grp-office', name: '办公网', type: 'ip', cidrs: ['10.0.10.0/24'], desc: '办公终端网段' },
    { id: 'grp-control', name: '监控 / 控制端', type: 'ip', cidrs: ['10.0.10.5/32'], desc: '控制端 / 探针' },
    { id: 'grp-partner', name: '合作方 / 外网', type: 'ip', cidrs: ['203.0.113.0/24'], desc: '外部合作方来源（演示）' },
    { id: 'hg-prod-core', name: '主机组 · 生产·核心', type: 'host', hostIds: ['web-01'], desc: '成员主机 IP 动态展开' },
    { id: 'hg-prod-app', name: '主机组 · 生产·应用', type: 'host', hostIds: ['docker-01'], desc: '成员主机 IP 动态展开' },
    { id: 'hg-prod-data', name: '主机组 · 生产·数据', type: 'host', hostIds: ['db-01', 'cache-01'], desc: '成员主机 IP 动态展开' },
    { id: 'hg-staging', name: '主机组 · 预发·共享', type: 'host', hostIds: ['nas-01'], desc: '成员主机 IP 动态展开' }
  ],
  portAcls: {
    'PT-01': { mode: 'allowlist', allowGroups: ['grp-ops'], denyGroups: [], updatedAt: '今天 09:00', updatedBy: '张工', reason: 'SSH 仅允许运维工作站' },
    'PT-02': { mode: 'open', allowGroups: [], denyGroups: [] },
    'PT-03': { mode: 'open', allowGroups: [], denyGroups: [] },
    'PT-04': { mode: 'allowlist', allowGroups: ['grp-office', 'grp-ops'], denyGroups: [], updatedAt: '今天 12:00', updatedBy: '张工', reason: '8080 仅办公网 / 运维可访问' },
    'PT-05': { mode: 'open', allowGroups: [], denyGroups: [] },
    'PT-06': { mode: 'allowlist', allowGroups: ['hg-prod-core', 'hg-prod-app'], denyGroups: [], updatedAt: '昨天 18:30', updatedBy: '张工', reason: '5432 仅允许 Web 应用主机组' },
    'PT-07': { mode: 'open', allowGroups: [], denyGroups: [] },
    'PT-08': { mode: 'open', allowGroups: [], denyGroups: [] },
    'PT-09': { mode: 'open', allowGroups: [], denyGroups: [] }
  },
  threats: [
    { id: 'T-9001', time: '今天 14:12', severity: 'critical', type: '文件变更 / 情报命中', title: 'Webshell 特征文件落地', hostId: 'web-01', status: 'open', source: '文件完整性监控 + 文件哈希情报', confidence: '高', intel: '恶意文件哈希库（WebShell.PHP.Demo）',
      desc: '在 web-01 的 Web 根目录发现新增 PHP 文件，SHA-256 命中情报库中的 Webshell 家族特征；仅告警，未自动删除或隔离。',
      indicators: ['/var/www/html/uploads/20261231-a7f3.php', 'sha256: 4f9a…c2e1（命中 WebShell.PHP.Demo）', '写入进程：php-fpm（经 nginx 上传接口）'],
      evidence: ['14:11:52 uploads/ 新增文件 20261231-a7f3.php（3.8 KB）', '14:12:03 文件哈希命中情报库：WebShell.PHP.Demo（置信度 高）', '14:12:04 关联日志：POST /uploads/upload.php 200 184ms from 203.0.113.45'],
      advice: ['只读查看文件内容与创建进程（不自动删除）', '检查上传接口、nginx 与 php-fpm 访问日志', '若确认失陷：人工隔离主机并走应急流程（不自动封禁）'] },
    { id: 'T-9002', time: '今天 14:05', severity: 'high', type: '恶意外联 / 情报命中', title: '疑似 C2 外联：恶意 IP 情报命中', hostId: 'docker-01', status: 'open', source: '威胁情报（IP / 域名）+ conntrack 采样', confidence: '高', intel: 'C2 / Botnet IP 情报（演示）',
      desc: '容器 shop-web 主动连接情报库标记为 C2 的远端地址 198.51.100.66:4444，近 10 分钟持续传输约 12.4 Mbps；未自动阻断。',
      indicators: ['198.51.100.66:4444', '容器 shop-web · 进程 nginx / php', 'conntrack 流持续 9 分 42 秒'],
      evidence: ['14:04:58 conntrack 新增：172.18.0.4:52114 → 198.51.100.66:4444 ESTABLISHED', '14:05:01 情报匹配：198.51.100.66 标签 C2/Botnet（置信度 高，更新于今天 14:10）', '14:05:02 关联流量：出站约 12.4 Mbps · 已持续 9 分 42 秒（演示采样）'],
      advice: ['核对 shop-web 容器镜像、启动参数与近期发布记录', '在主机详情 →「网络与端口」→ 实时访问图中只读确认该会话与进程（shop-web / nginx）', '人工评估是否隔离容器；自动封禁不在 v1.0 范围'] },
    { id: 'T-9003', time: '今天 13:58', severity: 'high', type: '暴力破解', title: 'SSH 暴力破解：5 分钟 183 次失败', hostId: 'web-01', status: 'open', source: 'sshd 日志行为规则（BRUTE-01）', confidence: '高', intel: '本地行为规则 + 恶意 IP 情报',
      desc: '来源 203.0.113.77 对 web-01:22 进行高频口令尝试，涉及 root / admin / ops 等账号，全部失败；系统只告警，不自动封禁。',
      indicators: ['来源 IP：203.0.113.77', '失败 183 次 / 5 分钟（阈值 50 次）', '目标账号：root、admin、ops'],
      evidence: ['13:53:10–13:58:02 失败登录 183 次（阈值 50 次 / 5 分钟）', '未发现成功登录；root 登录与密码登录在 SSH 基线中已禁用', '情报库：203.0.113.77 标签 Scanner / BruteForce（置信度 中）'],
      advice: ['确认 sshd 基线配置（已禁用 root 与密码登录）', '核实来源 IP 是否为公司出口；必要时人工添加防火墙临时封禁（平台外操作）', 'M3 才规划受控封禁动作：必须人工确认并走 /actions + 审计'] },
    { id: 'T-9004', time: '今天 12:20', severity: 'high', type: '端口暴露', title: '非基线端口对外开放：445/TCP（SMB）', hostId: 'nas-01', status: 'open', source: '端口基线比对', confidence: '确定', intel: '端口基线（最近 7 天）',
      desc: 'nas-01 的 smbd 监听 0.0.0.0:445，不在端口基线内。基线记录为仅 10.0.10.243:445 且仅允许 10.0.10.18 访问，请核对监听地址与防火墙策略。',
      indicators: ['0.0.0.0:445/TCP', 'smbd (PID 2190)', '基线：10.0.10.243:445 · 允许来源 10.0.10.18'],
      evidence: ['12:20:06 基线差异：新增 0.0.0.0:445 监听（不在基线）', '12:20:07 说明：是否可达需人工核对防火墙；M2b 不读取防火墙规则（M3 安全基线只读查看）', '12:20:08 关联主机：nas-01'],
      advice: ['只读核对 smb.conf 与防火墙规则', '若无需对外监听，按变更流程调整绑定地址 / 限制来源（人工确认）', '可到「网络与端口」→「端口与访问策略」配置来源白名单 / 仅本机（预览→原因→确认→Job→审计；只叠加限制，不改服务绑定），或设为基线接受风险'], relatedPort: 'PT-08' },
    { id: 'T-9005', time: '今天 11:50', severity: 'high', type: '漏洞情报', title: '高危漏洞匹配：Nginx HTTP/2（DEMO-CVE-2026-0001）', hostId: 'web-01', status: 'open', source: '版本信息比对 + 漏洞情报库', confidence: '中', intel: 'DEMO-CVE-2026-0001（演示条目，非真实 CVE）',
      desc: 'web-01 的 nginx 版本落在演示情报条目的受影响范围；情报显示存在远程风险与公开 PoC。平台只做版本匹配告警，不执行漏洞扫描或 PoC 验证。',
      indicators: ['nginx 1.24.0-2ubuntu7.2', '对照受影响范围：< 1.24.0-2ubuntu7.3', 'CVSS 9.1（示例）· 公开 PoC 存在'],
      evidence: ['11:50:10 只读版本比对：nginx 1.24.0-2ubuntu7.2 命中演示漏洞情报', '11:50:11 说明：仅版本匹配，不代表主机一定可被利用；未执行 PoC', '11:50:12 关联资产：web-01（生产 · 核心）'],
      advice: ['查看发行版安全公告，评估受影响条件与修复版本', '升级前备份并先在预发验证，人工确认变更窗口；不自动打补丁', '可与「安全基线」只读检查配合查看，但不要将其当作扫描结论'] },
    { id: 'T-9006', time: '今天 11:48', severity: 'medium', type: '端口暴露', title: '新监听端口：8080/TCP 对外开放', hostId: 'docker-01', status: 'open', source: '端口基线比对', confidence: '确定', intel: '端口基线（最近 7 天）',
      desc: 'docker-01 新增 0.0.0.0:8080 监听，归属 shop-web 容器，不在最近 7 天基线内；公开暴露会增加攻击面，需确认是否为预期发布。',
      indicators: ['0.0.0.0:8080/TCP', 'docker-proxy → shop-web 容器', '首次发现：今天 11:48（基线无此端口）'],
      evidence: ['11:48:21 基线差异：新增 0.0.0.0:8080 监听', '11:48:22 进程归属：docker-proxy → 容器 shop-web（ID: 9c3f…）', '11:48:23 最近 7 天基线中无该端口'],
      advice: ['确认 shop-web 是否为有意发布 8080；若不是，按变更流程下线或仅绑定回环', '可在「网络与端口」→「端口与访问策略」配置来源白名单 / 黑名单（受控动作写审计），或将其设为基线（写审计）'], relatedPort: 'PT-04' },
    { id: 'T-8997', time: '昨天 18:20', severity: 'high', type: '登录异常', title: '异常登录：新 IP 成功登录运维账号', hostId: 'web-01', status: 'acked', source: '登录审计 + 新 IP 检测', confidence: '中', intel: '行为基线（账号 li.gong）',
      desc: '运维账号 li.gong 从未出现过的 IP 198.51.100.88 登录成功且通过 TOTP；经确认是出差使用，已由管理员确认，不自动封禁。',
      indicators: ['账号：li.gong（运维）', '来源 IP：198.51.100.88（首次出现）', '认证：密码 + TOTP 通过'], evidence: ['昨天 18:20:11 登录成功：li.gong from 198.51.100.88', '18:34:02 管理员张工确认：出差使用，风险可接受'], advice: ['已确认；持续关注该会话操作', '如非本人操作，应立即吊销会话并重置凭据（人工流程）'] },
    { id: 'T-8998', time: '昨天 21:40', severity: 'medium', type: '网络扫描', title: '情报命中：可疑多端口探测来源', hostId: 'nas-01', status: 'false_positive', source: '威胁情报 + 连接行为规则', confidence: '中', intel: '扫描器 IP 情报（演示）',
      desc: 'nas-01 对端 198.51.100.23 对多个端口进行连接尝试并被标记；经核实为内部授权漏扫任务，已标记误报并保留记录。',
      indicators: ['来源：198.51.100.23', '目标端口：445、139、22', '标记误报：今天 09:10 · 张工'], evidence: ['昨天 21:40:03 规则 PORTSCAN-02 命中：5 分钟内 32 个不同端口', '今天 09:10:20 张工标记误报：内部授权漏洞扫描任务'], advice: ['误报已记录；同一来源再次触发时可复核情报条目', '内部扫描器 IP 建议加入情报白名单（M3 规划）'] }
  ],
  nonGoals: ['建站 / FTP / DNS 托管', '数据库一键安装 / 主从复制', '通用 shell / raw command API', '任意脚本上传 / 脚本市场', '容器 create / run / exec / 镜像构建', '通用 Docker socket 暴露', '自动修复 / 自动补丁 / 自动封禁', '配置生成下发 / 漂移自愈', 'WAF / EDR / 全量日志中心 / APM', '全流量抓包 / 载荷还原 / DPI 深度检测', 'K8s 平台 / 重型 CI-CD', '多租户 / 移动 App / 自定义大屏'],
  compareRows: [
    ['主机监控与大屏', 'full', 'full', 'full', 'full', 'full', 'none', 'full', '我们：25–40 核心指标 15s；商业产品普遍更强'],
    ['告警与多渠道通知', 'full', 'part', 'full', 'full', 'full', 'none', 'full', '宝塔异常监控推送偏专业版/企业版'],
    ['HTTP/TCP/TLS 探针与证书', 'full', 'part', 'part', 'full', 'part', 'none', 'full', '云拨测、证书是生态内产品'],
    ['日志查看 / 全量日志中心', 'part', 'full', 'full', 'full', 'part', 'part', 'part', '我们按需拉取，不做日志中心'],
    ['APM / 链路追踪', 'no', 'none', 'none', 'full', 'none', 'none', 'part', '明确非目标'],
    ['systemd 服务管控制', 'full', 'part', 'part', 'none', 'part', 'none', 'none', '我们：helper 白名单内启停/重启/日志'],
    ['容器 / Compose 管理', 'part', 'full', 'full', 'part', 'part', 'none', 'none', '我们：M1 基础+ M2b 只读，M3 受限部署；不做 exec'],
    ['受控动作 + 确认 + 审计闭环', 'full', 'none', 'none', 'none', 'none', 'part', 'part', '核心差异：所有写操作经 /actions'],
    ['Web 终端 / 会话录像', 'part', 'full', 'full', 'part', 'none', 'full', 'none', '我们 M2a 才做，默认关；JumpServer 是强项'],
    ['文件管理', 'part', 'full', 'full', 'none', 'none', 'part', 'none', '我们只做 M2b 磁盘分析 + M3 只读浏览'],
    ['备份与恢复', 'full', 'full', 'full', 'part', 'none', 'none', 'part', '我们 M1 平台自身 + M2b 业务数据'],
    ['安全基线 / 漏洞 / WAF / EDR', 'part', 'full', 'part', 'full', 'none', 'part', 'none', '我们 M3 只读检查，不做 WAF/EDR/自动修复'],
    ['RBAC / SSO / 多用户', 'part', 'full', 'full', 'full', 'part', 'full', 'full', '我们 M1 三角色 + M2a 范围；OIDC 在 M3'],
    ['审批 / 工单 / 值班', 'part', 'none', 'none', 'part', 'part', 'full', 'part', '我们仅 M3 双人确认/值班升级'],
    ['AI 运维 Copilot', 'full', 'full', 'part', 'part', 'none', 'part', 'full', '我们只读、与权限/审计同源；商业产品能力不等价'],
    ['私有化 / 数据自主', 'full', 'full', 'full', 'none', 'full', 'full', 'full', '云厂商为托管服务，自托管是差异点'],
    ['120–300 台轻量自托管', 'full', 'part', 'part', 'part', 'part', 'part', 'part', '单控制端 + PostgreSQL + VM；开源栈需自行拼装与维护'],
    ['大规模 / 分布式 / HA', 'part', 'part', 'full', 'full', 'full', 'full', 'full', '我们 v1.0 目标 120–300 台（单控制端）；>300 或多副本 / HA 另行评估，不承诺多租户'],
    ['网络流量运行图与端口管理', 'full', 'part', 'part', 'full', 'part', 'none', 'part', '我们 M1：集群/主机流量运行图；M2b：主机间 A→B 实时流量拓扑、会话明细、端口访问策略（按组白名单/黑名单）与基线、进程采集；2s 采样，不做全量抓包 / DPI'],
    ['威胁告警（情报 / 行为 / 暴露面）', 'part', 'part', 'part', 'full', 'none', 'none', 'part', '我们 M2b 只读威胁告警（情报命中 / 暴力破解 / C2 外联 / WebShell / 非基线端口）；不做 WAF/EDR/自动封禁/扫描引擎']
  ],
  kbDocs: [
    { title: 'Nginx 502/504 与 upstream 排查手册', meta: '内置 · v1.4 · 与当前版本同步', tag: '运行手册' },
    { title: '磁盘使用率告警处理 Runbook', meta: '内置 · v1.2 · 与当前版本同步', tag: 'Runbook' },
    { title: 'PostgreSQL 连接数与慢查询检查', meta: '管理员上传 · 12 月 20 日 · sha256: 7fa1…', tag: '团队文档' },
    { title: '2026-11-18 证书续期失败复盘', meta: '事故复盘 · 12 月 02 日 · 已启用', tag: '复盘' }
  ],
  traceability: '页面 ID / 功能编号与《01-功能方案》《02-技术实现方案》一致；本文档为离线演示，不代表已实现。'
};

/* -------------------- 120 / 300 台规模模拟（预置舰队） -------------------- */
const FLEET_GROUPS = [
  { key: 'prod-core', name: '生产 · 核心', env: '生产', prefix: 'core' },
  { key: 'prod-app', name: '生产 · 应用', env: '生产', prefix: 'app' },
  { key: 'prod-data', name: '生产 · 数据', env: '生产', prefix: 'data' },
  { key: 'prod-edge', name: '生产 · 边缘', env: '生产', prefix: 'edg' },
  { key: 'staging', name: '预发 · 共享', env: '预发', prefix: 'stg' },
  { key: 'test', name: '测试 · 验证', env: '测试', prefix: 'qa' }
];
const FLEET_PRESETS = [6, 120, 300];
const DEFAULT_FLEET_SCALE = 120;
const FLEET_SLOT_GROUPS = [0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 2, 2, 3, 3, 3, 3, 4, 4, 5, 5];
const FLEET_ROLES = {
  'prod-core': ['Nginx 网关', 'Web 应用节点'],
  'prod-app': ['应用服务节点', 'API 服务节点'],
  'prod-data': ['数据库节点', '缓存节点'],
  'prod-edge': ['边缘代理节点'],
  'staging': ['预发应用节点'],
  'test': ['测试验证节点']
};
function fleetRand(seed) {
  let s = seed >>> 0;
  return () => { s = (s + 0x6D2B79F5) >>> 0; let t = s; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}
function makeFleetAlert(host, kind, seq, value) {
  const id = 'A-' + (3000 + seq);
  const clock = '12:' + String(10 + (seq % 49)).padStart(2, '0') + ':' + String(seq % 60).padStart(2, '0');
  const started = '今天 ' + clock.slice(0, 5);
  if (kind === 'offline') {
    const mins = Math.max(1, Math.round(value / 60));
    return { id, title: '主机离线', hostId: host.id, target: host.id, severity: 'critical', status: 'firing', started, clock,
      summary: `Agent 心跳超时 ${mins} 分钟（阈值 60 秒）`, rule: '主机心跳超时 > 60s', source: `${host.id} · Agent 心跳`,
      metricLabel: '最后心跳距今（秒）', unit: ' 秒', threshold: 60, points: [8, 9, 10, 12, 15, 40, 65, 120, 180, Math.round(value)],
      service: 'micromgr-agent · systemd',
      logs: [['12:53:12', 'info', 'agent: heartbeat ok'], ['12:53:42', 'warn', 'agent: grpc stream deadline exceeded, reconnecting'], ['12:58:11', 'err', `control: host ${host.id} missed 4 heartbeats, marked offline`]],
      changes: [['12:58', `${host.id} 离线：写操作将立即拒绝（不排队）`], ['12:20', '王工 查看主机日志（只读）'], ['昨日 18:05', '该主机负载正常，无告警']] };
  }
  if (kind === 'disk') {
    return { id, title: '磁盘使用率过高', hostId: host.id, target: host.id, severity: 'critical', status: 'firing', started, clock,
      summary: `根分区 / 使用率 ${value}%（阈值 85%）`, rule: '磁盘使用率 > 85% 持续 5m', source: `${host.id} · filesystem_used_percent`,
      metricLabel: '磁盘使用率（%）', unit: '%', threshold: 85, points: [68, 70, 73, 75, 78, 80, 82, 84, 85, 86, 87, 88, value],
      service: '业务服务 / 根分区日志写入',
      logs: [['12:41:03', 'info', 'app: request completed 200'], ['12:47:55', 'warn', 'kernel: EXT4-fs warning: Directory index full!'], ['12:48:02', 'err', 'app: write() failed (28: No space left on device)']],
      changes: [['12:30', '张工 安全清理预检（尚未执行）'], ['昨日 09:42', '张工 重启服务成功（J-1080）'], ['昨日 09:12', '告警「磁盘使用率过高」首次触发']] };
  }
  return { id, title: '内存使用率偏高', hostId: host.id, target: host.id, severity: 'warning', status: 'firing', started, clock,
    summary: `内存使用率 ${value}%（阈值 80%），持续 5 分钟`, rule: '内存使用率 > 80% 持续 5m', source: `${host.id} · memory_used_percent`,
    metricLabel: '内存使用率（%）', unit: '%', threshold: 80, points: [64, 66, 68, 70, 72, 74, 76, 78, 80, 82, 83, 85, value],
    service: '业务服务进程组',
    logs: [['12:47:10', 'info', 'systemd[1]: service reloaded'], ['12:51:03', 'warn', 'kernel: memory pressure rising'], ['12:52:30', 'warn', `control: memory_used_percent=${value}, sustained 5m, firing alert`]],
    changes: [['12:52', '内存告警触发，等待人工确认'], ['12:47', '张工 执行 reload 服务（配置变更后）'], ['12:00', '批处理任务占用内存，已结束']] };
}
function buildFleet(scale) {
  const n = FLEET_PRESETS.includes(Number(scale)) ? Number(scale) : DEFAULT_FLEET_SCALE;
  const hosts = clone(DATA.hosts), alerts = clone(DATA.alerts);
  const total = Math.max(n, hosts.length);
  const rng = fleetRand(0x51f15e + total);
  const gcount = {};
  const offlineStep = total >= 300 ? 98 : 57;
  const critStep = total >= 300 ? 147 : 100;
  const warnStep = total >= 300 ? 23 : 17;
  const osSet = [
    { os: 'Ubuntu 24.04 LTS', kernel: '6.8.0-45-generic' },
    { os: 'Debian 12', kernel: '6.1.0-25-amd64' },
    { os: 'Rocky Linux 9.4', kernel: '5.14.0-427.el9' }
  ];
  for (let i = 0; i < total - DATA.hosts.length; i++) {
    const gi = FLEET_SLOT_GROUPS[i % FLEET_SLOT_GROUPS.length];
    const g = FLEET_GROUPS[gi];
    const seq = (gcount[g.key] = (gcount[g.key] || 0) + 1);
    const id = `${g.prefix}-${String(seq).padStart(2, '0')}`;
    const offline = (i + 1) % offlineStep === 0;
    const critical = !offline && (i + 1) % critStep === 0;
    const warning = !offline && !critical && (i + 1) % warnStep === 0;
    let cpu = 12 + Math.floor(rng() * 45), mem = 30 + Math.floor(rng() * 34), diskPct = 35 + Math.floor(rng() * 35);
    let status = 'online';
    const os = osSet[(i + gi) % osSet.length];
    const cores = [4, 8, 8, 16][(i + gi) % 4];
    const memGB = [8, 8, 16, 32][(i + gi) % 4];
    const diskSize = ['80 GB', '160 GB', '500 GB'][(i + gi) % 3];
    const hbSec = 3 + Math.floor(rng() * 28);
    let heartbeat = hbSec + ' 秒前', offlineSec = 0;
    let alertKind = '';
    if (offline) {
      status = 'offline'; const mins = 2 + Math.floor(rng() * 7); heartbeat = mins + ' 分钟前';
      cpu = 0; mem = 0; diskPct = 60 + Math.floor(rng() * 20); offlineSec = mins * 60; alertKind = 'offline';
    } else if (critical) {
      diskPct = 86 + Math.floor(rng() * 7); cpu = 35 + Math.floor(rng() * 25); mem = 48 + Math.floor(rng() * 24); alertKind = 'disk';
    } else if (warning) {
      mem = 82 + Math.floor(rng() * 8); cpu = 22 + Math.floor(rng() * 25); diskPct = 42 + Math.floor(rng() * 28); alertKind = 'memory';
    } else if ((i + 1) % 9 === 0) {
      cpu = 86 + Math.floor(rng() * 8);
    } else if ((i + 1) % 11 === 0) {
      diskPct = 86 + Math.floor(rng() * 7);
    } else if ((i + 1) % 13 === 0) {
      mem = 81 + Math.floor(rng() * 8);
    }
    const host = {
      id, role: FLEET_ROLES[g.key][seq % FLEET_ROLES[g.key].length], group: g.name, groupKey: g.key, env: g.env,
      ip: `10.20.${gi + 1}.${seq}`, os: os.os, kernel: os.kernel, arch: 'x86_64', cores, memGB, diskSize, status,
      cpu: Math.min(96, cpu), mem: Math.min(96, mem), diskPct: Math.min(96, diskPct), agent: 'v0.8.2', heartbeat,
      uptime: offline ? '—' : (12 + (i % 120)) + ' 天 ' + (i % 24) + ' 小时', alerts: 0, maintenance: false,
      caps: { metrics: true, logs: true, serviceManage: true, containerManage: (g.key === 'prod-app' || g.key === 'staging'), terminal: false }
    };
    hosts.push(host);
    if (alertKind) {
      alerts.push(makeFleetAlert(host, alertKind, i + 1, alertKind === 'offline' ? offlineSec : alertKind === 'disk' ? host.diskPct : host.mem));
      host.alerts = 1;
    }
  }
  return { scale: n, hosts, alerts };
}

/* --------------------------- state & init chain --------------------------- */
const INITIAL_FLEET = buildFleet(DEFAULT_FLEET_SCALE);
const state = {
  view: 'map',
  fleetScale: INITIAL_FLEET.scale,
  fleetResetAt: nowTime(),
  hosts: INITIAL_FLEET.hosts,
  alerts: INITIAL_FLEET.alerts,
  jobs: clone(DATA.jobs),
  audit: [],
  ports: clone(DATA.ports || []),
  threats: clone(DATA.threats || []),
  networkTab: 'topology',
  networkRange: '24h',
  portFilter: 'all',
  portHost: 'all',
  flows: clone(DATA.flows || []),
  aclGroups: clone(DATA.aclGroups || []),
  portAcls: clone(DATA.portAcls || {}),
  incomingFlows: clone(DATA.incomingFlows || []),
  flowHost: 'all',
  flowDir: 'all',
  flowPaused: false,
  flowTick: 0,
  flowAdded: 0,
  flowUpdatedAt: nowTime(),
  hostFlowDir: 'all',
  processes: clone(DATA.processes || {}),
  procSampledAt: clone(DATA.procSampledAt || {}),
  procSort: 'cpu',
  procFilter: 'all',
  threatSeverity: 'all',
  threatStatus: 'all',
  threatId: 'T-9001',
  threatSyncAt: '今天 14:10',
  threatSyncLoading: false,
  threatSynced: false,
  threatIntelCount: 128460,
  featureFilter: 'ALL',
  hostId: 'web-01',
  hostFilter: 'approved',
  hostGroup: 'all',
  hostQuickFilter: 'all',
  hostSearch: '',
  hostPage: 1,
  hostTab: 'overview',
  hostRange: '24h',
  dashRange: '24h',
  dashHostFilter: 'all',
  dashHostSearch: '',
  dashHostPage: 1,
  batchHostSearch: '',
  batchHostPage: 1,
  alertId: 'A-2041',
  alertTab: 'current',
  alertRange: '30m',
  alertAi: {},
  probeTab: 'probes',
  timelineFilter: 'all',
  timelineSummary: '',
  selectedJobId: 'J-1082',
  sshReason: '',
  sshEnabled: false,
  sshLines: [],
  batchSelected: ['web-01', 'docker-01'],
  batchRunbook: 'health',
  copilotTab: 'chat',
  chat: [],
  chatBusy: false,
  auditTab: 'op',
  tamperedSeq: null,
  auditVerify: null,
  backupBusy: false,
  backupDone: false,
  drillOpen: false,
  drillSteps: [
    { t: '生成并加密备份包', d: 'SQLite 4 库 + VM 快照 + CA / 主密钥材料（独立口令加密）', done: true },
    { t: '在隔离环境恢复控制端', d: '导入备份，恢复数据库、VM 数据目录与密钥材料', done: true },
    { t: '校验审计 hash-chain', d: '哈希链连续，每日锚点头哈希一致', done: true },
    { t: 'Agent 无需重装重新握手', d: '同一 CA 恢复后 30 秒内 agent 重新上线', done: false, plan: true },
    { t: '验证历史密文可读', d: '通知渠道密钥 / S3 凭据 / 后续 AI 会话与录像', done: false, plan: true }
  ],
  pendingAction: null,
  baselineDone: true,
  modalSearch: '',
  guideStep: 0
};
initAuditChain();
state.chat = clone([
  { role: 'user', text: 'web-01 的磁盘告警可能是什么原因？顺便看看最近的日志。' },
  { role: 'ai', kind: 'ok', text: 'web-01 根分区使用率已达 <b>91%</b>（阈值 85%，12:48 触发）。我查到以下只读信息：', bullets: ['告警 <b>A-2041</b> 对应规则「磁盘使用率 &gt; 85% 持续 5m」，目前仍处于 firing。', '最近日志显示 nginx 与 systemd-journald 写入失败：<b>No space left on device</b>。', '最近变更中有一项「安全清理（journald）预检」尚未执行，预计可释放 <b>1.8 GB</b>。'], cites: ['告警 A-2041', 'web-01 · 磁盘 12:00–13:00', '日志 12:41–12:48'], tools: [{ name: 'query_alerts', status: '12 ms', body: '{ "host_ids": ["web-01"], "status": "firing" } → 2 条（≤50，未截断）' }, { name: 'get_service_logs', status: '86 ms', body: '{ "host_id": "web-01", "unit": "nginx", "lines": 100 } → 5 行命中，已脱敏/截断' }], follow: '可以先查看已预检的「安全清理」任务（J-1082），或到告警详情确认处置。AI 为只读，不会执行任何操作。' }
]);

function initAuditChain() {
  let prev = 'genesis';
  const chronological = clone(DATA.audit);
  chronological.forEach((ev, i) => {
    ev.seq = 100 + i;
    ev.hash = simpleHash(prev + JSON.stringify([ev.time, ev.actor, ev.action, ev.target, ev.result]));
    prev = ev.hash;
  });
  state.audit = chronological.reverse();
  state.tamperedSeq = null;
  state.auditVerify = null;
}
function logAudit(ev) {
  const latest = state.audit[0];
  const prev = latest ? latest.hash : 'genesis';
  const seq = latest ? latest.seq + 1 : 100;
  const base = { time: '2026-12-31 ' + nowTime(), actor: ev.actor || '张工', actorType: ev.actorType || 'user', action: ev.action || 'ACTION', target: ev.target || '—', result: ev.result || '成功', job: ev.job || '—', level: ev.level || '—', ip: ev.ip || '10.0.0.8' };
  base.seq = seq;
  base.hash = simpleHash(prev + JSON.stringify([base.time, base.actor, base.action, base.target, base.result]));
  state.audit.unshift(base);
  const badge = $('#bellCount'), navBadge = $('#navAlertBadge');
  if (badge) badge.textContent = state.alerts.filter(a => a.status !== 'resolved').length;
  if (navBadge) navBadge.textContent = state.alerts.filter(a => a.status !== 'resolved').length;
}

/* ------------------------------ UI helpers ------------------------------ */
function toast(msg, kind = 'success', title = '') {
  const root = $('#toastRoot');
  if (!root) return;
  const ic = kind === 'error' ? 'alert' : kind === 'warn' ? 'alert' : kind === 'info' ? 'info' : 'check';
  while (root.children.length >= 3) root.firstElementChild.remove();
  const el = document.createElement('div');
  el.className = 'toast ' + kind;
  el.innerHTML = `${icon(ic)}<div>${title ? `<b>${esc(title)}</b>` : ''}<span>${msg}</span></div>`;
  root.appendChild(el);
  setTimeout(() => { el.style.transition = 'opacity .25s, transform .25s'; el.style.opacity = '0'; el.style.transform = 'translateY(6px)'; setTimeout(() => el.remove(), 260); }, 4200);
}
function openModal(html) {
  const root = $('#modalRoot');
  root.innerHTML = `<div class="modal-backdrop" id="modalBackdrop" onclick="if(event.target===this) closeModal()">${html}</div>`;
  document.body.style.overflow = 'hidden';
}
function closeModal() {
  const root = $('#modalRoot');
  if (root) root.innerHTML = '';
  document.body.style.overflow = '';
  state.pendingAction = null;
}
function toggleNav() {
  const s = $('#sidebar'), o = $('#mobileOverlay');
  if (!s) return;
  s.classList.toggle('open');
  if (o) o.classList.toggle('show', s.classList.contains('open'));
}
function closeNav() {
  const s = $('#sidebar'), o = $('#mobileOverlay');
  if (s) s.classList.remove('open');
  if (o) o.classList.remove('show');
}
function sparkline(values, color = '#2563eb', h = 38, fill = true) {
  const w = 260, pad = 3;
  const min = Math.min(...values), max = Math.max(...values), span = max - min || 1;
  const pts = values.map((v, i) => { const x = pad + (i / (values.length - 1)) * (w - pad * 2); const y = pad + (1 - (v - min) / span) * (h - pad * 2); return [x, y]; });
  const line = pts.map(p => p[0].toFixed(1) + ',' + p[1].toFixed(1)).join(' ');
  const area = `M ${pts[0][0].toFixed(1)} ${pts[0][1].toFixed(1)} ` + pts.slice(1).map(p => `L ${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join(' ') + ` L ${pts[pts.length - 1][0].toFixed(1)} ${h} L ${pts[0][0].toFixed(1)} ${h} Z`;
  const id = 'sg' + Math.random().toString(36).slice(2, 7);
  return `<svg class="mini-spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true"><defs><linearGradient id="${id}" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stop-color="${color}" stop-opacity=".28"/><stop offset="100%" stop-color="${color}" stop-opacity="0"/></linearGradient></defs>${fill ? `<path d="${area}" fill="url(#${id})"/>` : ''}<polyline points="${line}" fill="none" stroke="${color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" vector-effect="non-scaling-stroke"/></svg>`;
}

/* generic line chart with threshold + y labels */
function lineChart(opts) {
  const { points, color = '#2563eb', threshold = null, unit = '', height = 176, labels = [], minFixed = null, maxFixed = null, fillColor = null } = opts;
  const W = 640, H = height, L = 42, R = 12, T = 12, B = 24;
  const vals = points.slice();
  if (threshold != null) vals.push(threshold);
  let min = minFixed != null ? minFixed : Math.min(...vals), max = maxFixed != null ? maxFixed : Math.max(...vals);
  const pad = (max - min) * 0.12 || 1; min = Math.max(0, min - pad); max = max + pad;
  const x = i => L + (i / (points.length - 1)) * (W - L - R);
  const y = v => T + (1 - (v - min) / (max - min)) * (H - T - B);
  const pts = points.map((v, i) => [x(i), y(v)]);
  const line = pts.map(p => p[0].toFixed(1) + ',' + p[1].toFixed(1)).join(' ');
  const area = `M ${pts[0][0].toFixed(1)} ${pts[0][1].toFixed(1)} ` + pts.slice(1).map(p => `L ${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join(' ') + ` L ${pts[pts.length - 1][0].toFixed(1)} ${y(min).toFixed(1)} L ${pts[0][0].toFixed(1)} ${y(min).toFixed(1)} Z`;
  const id = 'lg' + Math.random().toString(36).slice(2, 7);
  const ticks = 4; let grid = '';
  for (let i = 0; i <= ticks; i++) { const v = min + (max - min) * (i / ticks); const yy = y(v); grid += `<line x1="${L}" y1="${yy.toFixed(1)}" x2="${W - R}" y2="${yy.toFixed(1)}" stroke="#e8edf5" stroke-width="1"/><text x="${L - 7}" y="${(yy + 3.5).toFixed(1)}" text-anchor="end" font-size="10" fill="#94a3b8">${Math.round(v)}${unit === '%' ? '%' : ''}</text>`; }
  let xl = '';
  const n = labels.length ? labels.length : 5;
  for (let i = 0; i < n; i++) { const idx = labels.length ? i : Math.round(i * (points.length - 1) / (n - 1)); const lx = labels.length === n && labels.length !== points.length ? L + (i / (n - 1)) * (W - L - R) : x(idx); xl += `<text x="${lx.toFixed(1)}" y="${H - 6}" text-anchor="${i === 0 ? 'start' : i === n - 1 ? 'end' : 'middle'}" font-size="10" fill="#94a3b8">${esc(labels[i] || '')}</text>`; }
  let th = '';
  if (threshold != null) { const ty = y(threshold); th = `<line x1="${L}" y1="${ty.toFixed(1)}" x2="${W - R}" y2="${ty.toFixed(1)}" stroke="#f59e0b" stroke-width="1.4" stroke-dasharray="5 4"/><rect x="${W - R - 108}" y="${(ty - 17).toFixed(1)}" width="106" height="15" rx="4" fill="#fffbeb" stroke="#fde68a"/><text x="${W - R - 55}" y="${(ty - 6).toFixed(1)}" text-anchor="middle" font-size="9.5" fill="#b45309">阈值 ${threshold}${unit}</text>`; }
  const areaColor = fillColor || color;
  const last = pts[pts.length - 1];
  return `<div class="chart-box"><svg class="chart-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="指标趋势图"><defs><linearGradient id="${id}" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stop-color="${areaColor}" stop-opacity=".22"/><stop offset="100%" stop-color="${areaColor}" stop-opacity="0"/></linearGradient></defs>${grid}${xl}<path d="${area}" fill="url(#${id})"/>${th}<polyline points="${line}" fill="none" stroke="${color}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/><circle cx="${last[0].toFixed(1)}" cy="${last[1].toFixed(1)}" r="4" fill="#fff" stroke="${color}" stroke-width="2.2"/></svg></div>`;
}

/* ------------------------------ view framework ------------------------------ */
const VIEW_META = {
  map: ['方案总览', '功能全景'], compare: ['方案总览', '商业化对比'], dashboard: ['运营驾驶舱', '运营总览'], selfmon: ['运营驾驶舱', '平台自监控'], timeline: ['运营驾驶舱', '变更与故障时间线'],
  hosts: ['资产与可观测', '主机与接入'], 'host-detail': ['资产与可观测', '主机详情'], probes: ['资产与可观测', '探针与证书'],
  alerts: ['告警与处置', '告警中心'], 'alert-detail': ['告警与处置', '告警详情'], runbooks: ['告警与处置', '剧本与受控动作'], batch: ['告警与处置', '批量执行'], tasks: ['告警与处置', '任务中心'], ssh: ['告警与处置', 'Web SSH'], disk: ['告警与处置', '磁盘与文件'],
  network: ['资产与可观测', '网络与端口'], threats: ['安全与治理', '威胁告警'],
  backup: ['数据保护', '备份与恢复'], security: ['安全与治理', '安全基线'], iam: ['安全与治理', '用户与权限'], audit: ['安全与治理', '审计中心'], copilot: ['智能运维', 'AI Copilot']
};
const VIEW_RENDERERS = {};
function setActiveNav() {
  $$('.nav-item').forEach(el => el.classList.toggle('active', el.dataset.view === state.view || (state.view === 'host-detail' && el.dataset.view === 'hosts') || (state.view === 'alert-detail' && el.dataset.view === 'alerts')));
}
function render() {
  const meta = VIEW_META[state.view] || ['方案总览', state.view];
  const fn = VIEW_RENDERERS[state.view];
  const viewEl = $('#view');
  viewEl.innerHTML = fn ? fn() : '<div class="card"><div class="card-body">页面不存在</div></div>';
  $('#crumbSection').textContent = meta[0];
  $('#crumbView').textContent = state.view === 'host-detail' ? `主机详情 · ${state.hostId}` : state.view === 'alert-detail' ? `告警详情 · ${state.alertId}` : meta[1];
  setActiveNav();
  const count = state.alerts.filter(a => a.status !== 'resolved').length;
  const bc = $('#bellCount'), nb = $('#navAlertBadge');
  if (bc) bc.textContent = count;
  if (nb) nb.textContent = count;
  if (typeof afterRender === 'function') afterRender();
}
function go(view, params = {}) {
  closeModal();
  closeNav();
  if (params && typeof params === 'object') Object.assign(state, params);
  state.view = view;
  try { history.replaceState(null, '', '#' + view); } catch (e) { }
  render();
  window.scrollTo({ top: 0, behavior: 'instant' in window ? 'auto' : 'auto' });
  const v = $('#view'); if (v) v.focus({ preventScroll: true });
}
function head(title, sub, phase, pid, extra = '') {
  return `<div class="view-head"><div><div class="view-meta-line">${phase ? ph(phase) : ''}${pid ? `<span class="pid">${esc(pid)}</span>` : ''}</div><h1>${esc(title)}</h1><p class="sub">${sub}</p></div><div class="meta">${extra}</div></div>`;
}

/* ------------------------------ 1. Feature map ------------------------------ */
function renderMap() {
  const filters = [{ k: 'ALL', l: '全部功能' }, { k: 'M1', l: 'M1 · 可用版' }, { k: 'M2a', l: 'M2a · v1.0' }, { k: 'M2b', l: 'M2b · v1.1' }, { k: 'M3', l: 'M3 · 规划' }];
  const counts = { ALL: DATA.features.length }; ['M1', 'M2a', 'M2b', 'M3'].forEach(p => counts[p] = DATA.features.filter(f => f.phase === p).length);
  const feats = DATA.features.filter(f => state.featureFilter === 'ALL' || f.phase === state.featureFilter);
  const grouped = feats.reduce((acc, f) => { (acc[f.module] = acc[f.module] || []).push(f); return acc; }, {});
  const order = ['资产', '监控', '告警', '运维', '数据保护', '安全', '平台', '智能运维', '运营', '存储', '治理'];
  const featureBtn = (f) => {
    if (!f.page) return `<span class="planned">${esc(f.planNote || '规划中，未上线')}</span>`;
    let extra = '';
    if (f.page === 'host-detail') {
      let tab = 'overview';
      let host = 'web-01';
      if (f.title.includes('容器') || f.title.includes('Compose')) { tab = 'containers'; host = 'docker-01'; }
      else if (f.title.includes('服务')) tab = 'services';
      else if (f.title.includes('指标')) tab = 'metrics';
      else if (f.title.includes('进程')) tab = 'processes';
      extra = `, {hostId:'${host}',hostTab:'${tab}'}`;
    }
    else if (f.page === 'network') extra = `, {networkTab:'${f.title.includes('端口') ? 'ports' : f.title.includes('流量运行图') ? 'traffic' : f.title.includes('流量拓扑') ? 'topology' : 'access'}'}`;
    return `<button class="open-link" onclick="go('${f.page}'${extra})">${esc(f.openLabel || '打开演示')} →</button>`;
  };
  let featureHtml = '';
  order.forEach(mod => {
    if (!grouped[mod]) return;
    featureHtml += `<div class="section-head" style="margin-top:18px"><h2 style="font-size:14.5px">${esc(mod)}</h2><p>${grouped[mod].length} 项能力</p></div><div class="feature-grid">` + grouped[mod].map(f => `
      <article class="feat">
        <div class="feat-top"><div class="feat-ic ${f.color}">${icon(f.icon)}</div><div class="feat-title">${esc(f.title)}</div><span class="ph ${f.phase.toLowerCase()}" style="margin-left:auto">${f.phase === 'M2a' ? 'M2a · v1.0' : f.phase === 'M2b' ? 'M2b · v1.1' : f.phase === 'M3' ? 'M3 · 规划' : 'M1 · 可用版'}</span></div>
        <p class="feat-desc">${esc(f.desc)}</p>
        <div class="feat-tags">${f.tags.map(t => `<span class="tag">${esc(t)}</span>`).join('')}</div>
        <div class="feat-foot">${featureBtn(f)}<span class="small muted mono">${f.phase}</span></div>
      </article>`).join('') + '</div>';
  });
  return `
  <section class="hero">
    <div class="hero-eyebrow">${icon('sparkles')} MicroOps · 服务器微管理平台 · 功能全景演示</div>
    <h1>一个面板看清服务器，<span>安全地把处置做完</span>，并留下可追溯的审计</h1>
    <p>为运维人员打造的轻量自托管平台：120–300 台 Linux 单团队，告警 → 诊断上下文 → 受控处置 → 验证恢复 → 审计闭环。内置主机间实时流量拓扑（A→B 可点击）、实时会话明细（源→目的、包/字节/时长）、网络流量趋势、端口访问策略（仅本机 / 按组白名单 / 黑名单）、进程采集、最新威胁告警与只读 AI Copilot；所有写操作经结构化动作白名单与确认。本页面为离线交互演示，数据均为模拟。</p>
    <div class="hero-badges"><span>${icon('users', 'ic-sm')} 给运维人员用</span><span>${icon('server', 'ic-sm')} v1.0 目标 120–300 台</span><span>${icon('lock', 'ic-sm')} 安全默认 · 默认只读</span><span>${icon('bot', 'ic-sm')} AI 只读，不自动执行</span><span>${icon('cloud', 'ic-sm')} 自托管，数据在自己手里</span></div>
    <div class="hero-actions"><button class="btn primary lg" onclick="go('dashboard')">${icon('gauge')} 进入运营总览</button><button class="btn lg" onclick="go('alert-detail')">${icon('bell')} 看一次告警闭环</button><button class="btn lg" onclick="go('compare')">${icon('compare')} 商业化功能对比</button><button class="btn lg" onclick="showGuide()">${icon('flag')} 3 分钟走查</button></div>
    <div class="hero-stats">
      <div class="hero-stat"><b>${DATA.features.length}</b><span>演示中的功能项</span></div>
      <div class="hero-stat"><b>4</b><span>交付阶段 · M1 → M2a → M2b → M3</span></div>
      <div class="hero-stat"><b>12</b><span>AI 只读工具（v1.0）</span></div>
      <div class="hero-stat"><b>71</b><span>页面 ID（01 文档）</span></div>
      <div class="hero-stat"><b>100%</b><span>写操作经审计（设计目标）</span></div>
    </div>
  </section>

  <div class="flow" aria-label="核心闭环">
    <div class="flow-step"><span class="n">1</span><div>告警触发<small>规则 / 探针 / 离线</small></div></div>
    <div class="flow-step"><span class="n">2</span><div>诊断上下文<small>指标 + 日志 + 变更</small></div></div>
    <div class="flow-step"><span class="n">3</span><div>受控处置<small>预览 → 确认 → Job</small></div></div>
    <div class="flow-step"><span class="n">4</span><div>验证与恢复<small>post-check + 恢复通知</small></div></div>
    <div class="flow-step"><span class="n">5</span><div>审计与复盘<small>hash-chain + 时间线</small></div></div>
  </div>

  <div class="section-head"><h2>版本路线</h2><p>每个阶段都可独立交付、独立验收；任何新增 P0 功能必须先删一项。</p></div>
  <div class="roadmap">
    <div class="road-card m1"><div class="road-top"><span class="road-title">M1 · 可用版</span><span class="ph m1">MVP</span></div><div class="road-time">约 1 人 10–12 周 / 2 人 6–8 周（含 Phase 0 2 周）</div><p><b>PostgreSQL 16 控制面</b>、安全底座、主机接入、25–40 核心指标、<b>总览聚合摘要 / 关注 Top 6 / 分组健康 / 默认 20 卡分页 + 主机列表 20/页</b>、<b>网络流量趋势（全网 / 主机内每网卡）</b>、告警/探针/证书、受控动作 + 任务中心、systemd/容器最小操作集、平台备份 + 真实恢复演练。</p></div>
    <div class="road-card m2a"><div class="road-top"><span class="road-title">M2a · v1.0</span><span class="ph m2a">+5–7 周</span></div><div class="road-time">正式好用 + 只读 AI Copilot</div><p>AI 只读诊断/研判/草稿/知识库、Web SSH（默认关+录像）、批量执行、主机范围权限、API Token/OpenAPI、平台自升级、周期静默/告警聚合、登录异常提醒、<b>300 台 24h soak 与总览压测</b>。</p></div>
    <div class="road-card m2b"><div class="road-top"><span class="road-title">M2b · v1.1</span><span class="ph m2b">+4–6 周</span></div><div class="road-time">日常运维增强</div><p>磁盘分析、业务备份与恢复到新目录、Compose 只读/日志聚合、自定义类型化剧本、证书续期状态、悬空镜像清理、<b>主机间实时流量拓扑（A→B）与会话明细、端口访问策略（仅本机 / 按组白名单 / 黑名单）与暴露面基线、进程采集与进程 Tab、只读威胁告警（情报 / 行为 / 暴露面）</b>。</p></div>
    <div class="road-card m3"><div class="road-top"><span class="road-title">M3 · v1.x / v2.0</span><span class="ph m3">按反馈分批</span></div><div class="road-time">商业化对标增强 · 规划中</div><p>双人确认/审批/值班、OIDC/Passkey、受控 Compose 部署、反代配置只读+reload、只读文件浏览、定时任务、报表、安全基线/补丁只读、AI 动作提案、MCP 只读 Server、插件/CLI。</p></div>
  </div>

  <div class="section-head"><h2>全部功能 · 点击筛选阶段</h2><p>每张卡片均带阶段徽标与对应演示入口；M2b / M3 页面标注“规划中，未上线”。</p><div class="right-tools"></div></div>
  <div class="chips" style="margin-bottom:14px">${filters.map(f => `<button class="chip ${state.featureFilter === f.k ? 'active' : ''}" onclick="setFeatureFilter('${f.k}')">${f.l}<span class="cnt">${counts[f.k]}</span></button>`).join('')}</div>
  ${featureHtml || '<div class="card"><div class="card-body muted">没有匹配的功能</div></div>'}

  <div class="section-head"><h2>明确不做（非目标）</h2><p>克制是产品的一部分：这些能力不在 v1 路线内，避免做成“低配大杂烩”。</p></div>
  <div class="non-goals">${DATA.nonGoals.map(n => `<span class="non-goal"><span class="x">×</span>${esc(n)}</span>`).join('')}</div>

  <div class="section-head"><h2>商业化对标 · 一眼看懂差异</h2><p>宝塔 / 1Panel / 云厂商 / 开源监控栈 / JumpServer / OpManager 的公开功能对比（资料截至 2026-12-31，仅供内部参照）。</p><div class="right-tools"><button class="btn sm" onclick="go('compare')">查看完整对比矩阵 ${icon('chevron', 'ic-sm')}</button></div></div>
  <div class="grid g3">
    <div class="note-card"><h4>${icon('shield')} 我们的核心差异</h4><p>告警 → 诊断 → 受控处置 → 审计闭环；写操作只经 /actions 白名单，helper 最小权限，强制 TOTP、hash-chain 审计与可恢复备份。</p></div>
    <div class="note-card"><h4>${icon('server')} 与建站面板的边界</h4><p>宝塔 / 1Panel 强在网站、数据库、FTP、应用商店的广度；我们不做建站、文件编辑、配置下发。只想建站或看图告警，直接用它们更省事。</p></div>
    <div class="note-card"><h4>${icon('bot')} AI 不是自动运维机器人</h4><p>v1.0 只读、与用户权限同源、来源引用可点、可完全关闭。所有写动作始终需要人确认；AI 输出不能作为审计证据。</p></div>
  </div>
  <div class="footnote">${esc(DATA.traceability)} · 本页包含 ${DATA.features.length} 项功能卡与 ${DATA.compareRows.length} 行商业化对比摘要 · 完整内容见 docs/server-micromanagement/ 下 01 / 02 / 03 / 04 文档。</div>`;
}
function setFeatureFilter(k) { state.featureFilter = k; render(); }

/* ------------------------------ 2. Compare ------------------------------ */
function mk(kind, note) {
  const map = { full: ['●', '覆盖 / 核心能力'], part: ['◐', '部分 / 有限 / 需条件'], none: ['○', '未见或不覆盖'], no: ['—', '明确非目标'] };
  const [ch, label] = map[kind] || map.none;
  return `<span class="mk ${kind}" title="${label}">${ch}</span>${note ? `<span class="cm-note">${esc(note)}</span>` : ''}`;
}
function renderCompare() {
  const cols = [['本项目（M1→M3 规划）', 'ours'], ['宝塔企业版', ''], ['1Panel 企业版', ''], ['云厂商生态', ''], ['开源监控栈', ''], ['JumpServer', ''], ['OpManager', '']];
  let rows = '';
  DATA.compareRows.forEach((r, idx) => {
    rows += `<tr><td>${esc(r[0])}</td><td class="ours">${mk(r[1])}</td><td>${mk(r[2])}</td><td>${mk(r[3])}</td><td>${mk(r[4])}</td><td>${mk(r[5])}</td><td>${mk(r[6])}</td><td>${mk(r[7])}</td></tr>` + (r[8] ? `<tr><td colspan="8" style="padding:6px 14px 10px;background:#fbfcfe;color:#64748b;font-size:11px;border-bottom:1px solid var(--line)">${icon('info', 'ic-sm')} ${esc(r[0])}：${esc(r[8])}</td></tr>` : '');
  });
  return head('商业化功能对比', '内部产品评审参照：公开资料整理，核对日期 2026-12-31。表内不采用主观“强/中/弱”评分，只标记覆盖程度与阶段；功能随版本、套餐变化，以厂商最新官方文档为准。', null, null, `<span class="demo-flag" title="仅供内部参照，不作采购依据"><i></i>资料截至 2026-12-31</span>`)
  + `<div class="warn-banner"><svg class="ic"><use href="#i-info"></use></svg><div><b>假设说明：</b>“商业化的 his 管理”按“商业化 IT / 服务器运维管理产品”理解。若实际指医院 HIS 业务系统，需替换对比对象。<b>云厂商列</b>表示其生态内多个产品（监控 + 主机安全 + 日志 + 拨测等）的集合能力，不等于单一控制台全内置；<b>1Panel / 宝塔</b>列以企业版为上限参照，部分能力在专业版已有。<b>本页仅作内部立项/开发参照，不贬低竞品、不作采购依据。</b></div></div>
  <div class="row between mb12"><div class="chips"><span class="chip active">全部功能域</span><span class="chip" onclick="toast('演示中展示 20 个功能域的对比；完整 28 项矩阵见 03 文档。','info','提示')">查看完整版</span></div><div class="row small muted"><span><span class="mk full" style="display:inline-grid;width:18px;height:18px;font-size:11px;margin:0 3px 0 0">●</span>覆盖</span><span><span class="mk part" style="display:inline-grid;width:18px;height:18px;font-size:11px;margin:0 3px 0 0">◐</span>部分 / 需条件</span><span><span class="mk none" style="display:inline-grid;width:18px;height:18px;font-size:11px;margin:0 3px 0 0">○</span>未见或不覆盖</span><span><span class="mk no" style="display:inline-grid;width:18px;height:18px;font-size:11px;margin:0 3px 0 0">—</span>明确非目标</span></div></div>
  <div class="compare-wrap"><table class="compare"><thead><tr><th style="text-align:left">功能域</th>${cols.map(c => `<th class="${c[1]}">${esc(c[0])}</th>`).join('')}</tr></thead><tbody>${rows}</tbody></table></div>
  <div class="grid g3 mt16">
    <div class="note-card"><h4>${icon('shield')} 1 · 我们做什么</h4><p>面向 120–300 台、单团队、自托管的运维团队：安全默认 + 受控动作白名单 + 全链路审计 + 只读 AI Copilot。差异在“闭环质量”，不是功能数量。</p></div>
    <div class="note-card"><h4>${icon('users')} 2 · 向商业产品学什么</h4><p>宝塔 / 1Panel 的上手体验与证书/多机管理；JumpServer 的终端录像与凭据治理；OpManager / Datadog 的告警关联与 AI 摘要；云厂商的安全基线只读视图。学其长处，不做全线替代。</p></div>
    <div class="note-card"><h4>${icon('x')} 3 · 我们明确不做什么</h4><p>建站、FTP、DNS、数据库托管；WAF / EDR / 漏洞扫描引擎；APM / 全量日志中心；K8s 平台 / 重型 CI-CD；自动修复；多租户；大规模高可用（v1 不承诺）。</p></div>
  </div>
  <div class="footnote">主要公开来源：宝塔官方版本对比（2026-05-19）、1Panel 官方版本对比文章（2026-07-28）、阿里云云监控 2.0 / 腾讯云 TCOP / 华为云 AOM 文档、Zabbix 7.0 LTS 新特性、JumpServer 官网、ManageEngine OpManager、Datadog AIOps / ServiceNow ITOM 公开资料。详见《03-商业化功能对比》第 8 节。图例中“覆盖”不代表我们的 v1 已全部实现：请以阶段徽标为准（M2b / M3 均为规划）。</div>`;
}

/* ------------------------- Fleet scale / risk helpers ------------------------- */
const HOST_PAGE_SIZE = 20;
const DASH_ATTENTION_LIMIT = 6;
function fleetRiskIndex() {
  const idx = {};
  (state.alerts || []).forEach(a => {
    if (a.status === 'resolved') return;
    const e = idx[a.hostId] || (idx[a.hostId] = { active: 0, critical: 0, warning: 0, alerts: [] });
    e.active++;
    if (a.severity === 'critical') e.critical++; else e.warning++;
    e.alerts.push(a);
  });
  return idx;
}
function fleetRiskOf(h, idx) {
  const a = idx[h.id] || { active: 0, critical: 0, warning: 0, alerts: [] };
  const resource = [];
  if (h.status !== 'pending') {
    if (h.cpu >= 85) resource.push('CPU ' + h.cpu + '%');
    if (h.mem >= 80) resource.push('内存 ' + h.mem + '%');
    if (h.diskPct >= 85) resource.push('磁盘 ' + h.diskPct + '%');
  }
  const parts = [];
  if (h.status === 'offline') parts.push('离线 · 最后心跳 ' + h.heartbeat);
  if (a.critical && h.status !== 'offline') parts.push('严重告警 ' + a.critical + ' 条');
  if (a.warning) parts.push('警告 ' + a.warning + ' 条');
  if (resource.length) parts.push('资源超阈值 · ' + resource.join(' / '));
  const hasIssue = h.status !== 'pending' && (h.status === 'offline' || a.critical > 0 || a.warning > 0 || resource.length > 0);
  const tone = h.status === 'offline' ? 'offline' : a.critical ? 'crit' : a.warning ? 'warn' : resource.length ? 'resource' : 'ok';
  const resMax = Math.max(0, h.cpu >= 85 ? h.cpu : 0, h.mem >= 80 ? h.mem : 0, h.diskPct >= 85 ? h.diskPct : 0);
  const score = (h.status === 'offline' ? 1e9 : 0) + a.critical * 1e6 + a.warning * 1e4 + (resource.length ? 100 + resMax : 0);
  return { active: a.active, critical: a.critical, warning: a.warning, alerts: a.alerts || [], resource, hasIssue, tone, summary: parts.slice(0, 3).join(' · ') || '运行正常', score };
}
function fleetHostMatches(h, q) {
  const term = String(q || '').trim().toLowerCase();
  if (!term) return true;
  return [h.id, h.role, h.group, h.env, h.ip, h.status, h.os].join(' ').toLowerCase().includes(term);
}
function fleetFilterByTab(list, tab) {
  return list.filter(h => tab === 'all' ? true : tab === 'pending' ? h.status === 'pending' : h.status !== 'pending');
}
function fleetQuickMatches(h, risk, quick) {
  if (quick === 'attention') return risk.hasIssue;
  if (quick === 'offline') return h.status === 'offline';
  if (quick === 'alerts') return risk.active > 0;
  return true;
}
function fleetGroupHealth(hosts, idx) {
  const map = {};
  FLEET_GROUPS.forEach(g => { map[g.key] = { key: g.key, name: g.name, env: g.env, total: 0, online: 0, offline: 0, pending: 0, alerts: 0, critical: 0, warning: 0, riskHosts: 0, maxCpu: 0, maxMem: 0, maxDisk: 0 }; });
  hosts.forEach(h => {
    const g = map[h.groupKey]; if (!g) return;
    const r = fleetRiskOf(h, idx);
    g.total++;
    if (h.status === 'online') g.online++; else if (h.status === 'offline') g.offline++; else if (h.status === 'pending') g.pending++;
    g.alerts += r.active; g.critical += r.critical; g.warning += r.warning;
    if (r.hasIssue) g.riskHosts++;
    if (h.status === 'online') {
      g.maxCpu = Math.max(g.maxCpu, h.cpu || 0); g.maxMem = Math.max(g.maxMem, h.mem || 0); g.maxDisk = Math.max(g.maxDisk, h.diskPct || 0);
    }
  });
  return FLEET_GROUPS.map(g => map[g.key]).filter(g => g.total > 0);
}
function fleetPagerHtml(total, page, pageSize, fnName, label = '') {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const p = Math.min(Math.max(1, Number(page) || 1), pages);
  const start = Math.max(1, Math.min(p - 2, pages - 4)), end = Math.min(pages, start + 4);
  let nums = '';
  for (let i = start; i <= end; i++) nums += `<button class="btn xs ${i === p ? 'primary' : ''}" onclick="${fnName}(${i})" ${i === p ? 'aria-current="page"' : ''}>${i}</button>`;
  return `<div class="pager"><span>${label}第 <b>${p}</b> / ${pages} 页 · 共 ${total} 台</span><div class="pages"><button class="btn xs" onclick="${fnName}(1)" ${p <= 1 ? 'disabled' : ''} aria-label="第一页">«</button><button class="btn xs" onclick="${fnName}(${p - 1})" ${p <= 1 ? 'disabled' : ''}>上一页</button>${nums}<button class="btn xs" onclick="${fnName}(${p + 1})" ${p >= pages ? 'disabled' : ''}>下一页</button><button class="btn xs" onclick="${fnName}(${pages})" ${p >= pages ? 'disabled' : ''} aria-label="最后一页">»</button></div></div>`;
}
function setFleetScale(value, opts = {}) {
  const scale = FLEET_PRESETS.includes(Number(value)) ? Number(value) : DEFAULT_FLEET_SCALE;
  const fleet = buildFleet(scale);
  Object.assign(state, {
    fleetScale: scale, fleetResetAt: nowTime(), hosts: fleet.hosts, alerts: fleet.alerts,
    dashHostFilter: 'all', dashHostSearch: '', dashHostPage: 1,
    hostFilter: 'approved', hostGroup: 'all', hostQuickFilter: 'all', hostSearch: '', hostPage: 1,
    batchHostSearch: '', batchHostPage: 1, hostId: 'web-01', alertId: 'A-2041'
  });
  state.batchSelected = (state.batchSelected || []).filter(id => fleet.hosts.some(h => h.id === id));
  if (!state.batchSelected.length) state.batchSelected = ['web-01', 'docker-01'].filter(id => fleet.hosts.some(h => h.id === id));
  const sel = document.getElementById('fleetScaleSel'); if (sel) sel.value = String(scale);
  if (opts.fromUi) toast(`演示规模已切换为 ${scale} 台；主机与告警模拟数据已重置（流量 / 端口 / 进程 / 日志明细仍为 6 台样本主机）。`, 'info', '规模模拟');
  render();
}
function setDashHostFilter(f) { state.dashHostFilter = f || 'all'; state.dashHostPage = 1; render(); }
function setDashHostSearch(v) {
  state.dashHostSearch = v || ''; state.dashHostPage = 1; render();
  const el = document.getElementById('dashHostSearch');
  if (el) { el.focus(); try { el.setSelectionRange(el.value.length, el.value.length); } catch (e) { } }
}
function dashHostPageGo(p) {
  state.dashHostPage = Number(p) || 1; render();
  const el = document.getElementById('dashAllHosts'); if (el && el.scrollIntoView) el.scrollIntoView({ block: 'start' });
}
function openAttentionHosts() {
  Object.assign(state, { hostFilter: 'approved', hostGroup: 'all', hostQuickFilter: 'attention', hostSearch: '', hostPage: 1 });
  go('hosts');
}
function openGroupHosts(key) {
  Object.assign(state, { hostFilter: 'all', hostGroup: key || 'all', hostQuickFilter: 'all', hostSearch: '', hostPage: 1 });
  go('hosts');
}
function openDashHostsAll() {
  const map = { all: 'all', attention: 'attention', offline: 'offline', alerts: 'alerts' };
  Object.assign(state, { hostFilter: 'approved', hostGroup: 'all', hostQuickFilter: map[state.dashHostFilter] || 'all', hostSearch: state.dashHostSearch || '', hostPage: 1 });
  go('hosts');
}
function openAllHostsFromRisk() {
  Object.assign(state, { hostFilter: 'all', hostGroup: 'all', hostQuickFilter: 'all', hostSearch: '', hostPage: 1 });
  go('hosts');
}
function fleetStatusPill(h, risk) {
  if (h.status === 'offline') return pill('离线', 'crit', true);
  if (risk.critical) return pill('严重告警', 'crit', true);
  if (risk.warning) return pill('警告', 'warn', true);
  if (risk.resource.length) return pill('资源超阈值', 'warn', true);
  return pill('在线', 'ok', true);
}
function attentionCard(h, risk) {
  const metric = (label, v, dim) => `<div class="hm"><span>${label}</span><div class="progress ${dim ? '' : meterKind(v)}"><i style="width:${dim ? 0 : Math.max(0, Math.min(100, v))}%"></i></div><b>${dim ? '—' : v + '%'}</b></div>`;
  const noCpu = h.status === 'offline';
  return `<div class="host-card attn-card tone-${risk.tone}" onclick="openHost('${h.id}')" title="点击进入 ${esc(h.id)} 主机详情">
    <div class="h-top"><div class="h-name">${icon('server')} ${esc(h.id)}</div>${fleetStatusPill(h, risk)}</div>
    <div class="h-role">${esc(h.role)} · ${esc(h.group)}</div>
    <div class="attn-reason">${icon('alert', 'ic-sm')}<span>${esc(risk.summary)}</span></div>
    <div class="h-metrics">
      ${metric('CPU', h.cpu, noCpu)}${metric('内存', h.mem, noCpu)}${metric('磁盘', h.diskPct, false)}
    </div>
    <div class="h-foot"><span>心跳 ${esc(h.heartbeat)}</span><span class="link-btn" style="font-size:11px">查看主机 →</span></div>
  </div>`;
}
function groupTile(g) {
  const signals = [
    g.online ? `<span class="signal good"><i></i>${g.online} 在线</span>` : '',
    g.offline ? `<span class="signal bad"><i></i>${g.offline} 离线</span>` : '',
    g.pending ? `<span class="signal mid"><i></i>${g.pending} 待批准</span>` : '',
    g.alerts ? `<span class="mini-alert">${icon('alert', 'ic-sm')} ${g.alerts} 告警</span>` : `<span class="signal good"><i></i>无活跃告警</span>`
  ].filter(Boolean).join('');
  return `<button class="group-tile ${g.alerts || g.offline || g.riskHosts ? 'has-risk' : ''}" onclick="openGroupHosts('${g.key}')" title="查看「${esc(g.name)}」主机列表">
    <div class="gt-top"><span class="gt-name">${icon('layers', 'ic-sm')} ${esc(g.name)}</span><span class="gt-count">${g.total} 台</span></div>
    <div class="gt-signals">${signals}</div>
    <div class="gt-peaks"><span>在线峰值</span><span>CPU <b>${g.maxCpu}%</b></span><span>内存 <b>${g.maxMem}%</b></span><span>磁盘 <b>${g.maxDisk}%</b></span></div>
  </button>`;
}

/* ------------------------------ 3. Dashboard ------------------------------ */
function hostCard(h) {
  const act = state.alerts.filter(a => a.hostId === h.id && a.status !== 'resolved').length;
  if (h.status === 'pending') {
    return `<div class="host-card" onclick="go('hosts')" title="待批准主机：批准前不采集指标，不可读日志/执行动作"><div class="h-top"><div class="h-name">${icon('server')} ${esc(h.id)}</div>${pill('待批准', 'warn', true)}</div><div class="h-role">${esc(h.role)} · ${esc(h.env)}</div><div style="margin-top:10px;font-size:12px;color:var(--muted);line-height:1.7">IP ${esc(h.ip)} · ${esc(h.os)}<br>等待管理员核对证书指纹后批准</div><div class="h-foot"><span>Agent 仅心跳/上报信息</span><span class="link-btn" style="font-size:11px">去批准 →</span></div></div>`;
  }
  if (h.status === 'offline') {
    return `<div class="host-card offline" onclick="openHost('${h.id}')"><div class="h-top"><div class="h-name">${icon('server')} ${esc(h.id)}</div>${pill('离线 · 4m', 'crit', true)}</div><div class="h-role">${esc(h.role)} · ${esc(h.group)}</div><div class="h-metrics"><div class="hm"><span>CPU</span><div class="progress"><i style="width:0%"></i></div><b>—</b></div><div class="hm"><span>内存</span><div class="progress"><i style="width:0%"></i></div><b>—</b></div><div class="hm"><span>磁盘</span><div class="progress amber"><i style="width:${h.diskPct}%"></i></div><b>${h.diskPct}%</b></div></div><div class="h-foot"><span>最后心跳 ${esc(h.heartbeat)}</span>${act ? `<span class="mini-alert">${icon('alert', 'ic-sm')} ${act} 告警</span>` : ''}</div></div>`;
  }
  return `<div class="host-card" onclick="openHost('${h.id}')"><div class="h-top"><div class="h-name">${icon('server')} ${esc(h.id)}</div>${pill('在线', 'ok', true)}</div><div class="h-role">${esc(h.role)} · ${esc(h.group)}${h.maintenance ? ' · 维护中' : ''}</div><div class="h-metrics"><div class="hm"><span>CPU</span><div class="progress ${meterKind(h.cpu)}"><i style="width:${h.cpu}%"></i></div><b>${h.cpu}%</b></div><div class="hm"><span>内存</span><div class="progress ${meterKind(h.mem)}"><i style="width:${h.mem}%"></i></div><b>${h.mem}%</b></div><div class="hm"><span>磁盘</span><div class="progress ${meterKind(h.diskPct)}"><i style="width:${h.diskPct}%"></i></div><b>${h.diskPct}%</b></div></div><div class="h-foot"><span>心跳 ${esc(h.heartbeat)}</span>${act ? `<span class="mini-alert">${icon('alert', 'ic-sm')} ${act} 告警</span>` : '<span class="signal good"><i></i>正常</span>'}</div></div>`;
}
function dashSeries(range) {
  const sets = {
    '1h': { cpu: [38, 42, 45, 41, 47, 52, 48, 43, 49, 55, 58, 52, 46, 43, 47, 51, 48, 44, 46, 49, 45, 42, 44, 47, 43, 41, 45, 43, 42, 42], mem: [58, 59, 60, 61, 62, 63, 64, 63, 65, 66, 68, 67, 66, 65, 64, 65, 63, 62, 63, 64, 63, 63, 62, 63, 64, 63, 62, 63, 62, 63], labels: ['13:00', '13:10', '13:20', '13:30', '13:40', '13:50', '14:00'] },
    '6h': { cpu: [31, 29, 34, 37, 41, 52, 61, 58, 49, 43, 47, 44, 39, 42, 48, 54, 51, 46, 42, 39, 43, 47, 45, 42, 44, 46, 43, 41, 40, 42], mem: [53, 54, 56, 58, 57, 60, 62, 61, 59, 58, 60, 63, 64, 65, 64, 62, 61, 63, 65, 66, 64, 63, 61, 62, 63, 64, 63, 63, 62, 63], labels: ['08:00', '09:00', '10:00', '11:00', '12:00', '13:00', '14:00'] },
    '24h': { cpu: [28, 25, 31, 35, 42, 49, 58, 64, 59, 52, 47, 44, 48, 55, 61, 57, 52, 46, 43, 48, 53, 51, 46, 42, 45, 49, 44, 40, 43, 42], mem: [47, 49, 52, 55, 58, 60, 61, 63, 62, 59, 57, 55, 58, 60, 62, 64, 65, 64, 62, 60, 61, 63, 64, 63, 61, 62, 63, 62, 63, 63], labels: ['昨日 14:00', '18:00', '22:00', '02:00', '06:00', '10:00', '14:00'] }
  };
  return sets[range] || sets['24h'];
}
function renderDashboard() {
  const active = state.alerts.filter(a => a.status !== 'resolved');
  const crit = active.filter(a => a.severity === 'critical').length, warn = active.filter(a => a.severity === 'warning').length;
  const ser = dashSeries(state.dashRange);
  const riskIdx = fleetRiskIndex();
  const servers = state.hosts.filter(h => h.status !== 'pending');
  const online = servers.filter(h => h.status === 'online').length;
  const offline = servers.length - online;
  const pending = state.hosts.filter(h => h.status === 'pending').length;
  const expiring = DATA.certs.filter(c => c.days <= 14).length;
  const certWarn = DATA.certs.filter(c => c.days <= 14);
  const openThreats = (state.threats || []).filter(t => t.status === 'open');
  const critThreats = openThreats.filter(t => t.severity === 'critical').length, highThreats = openThreats.filter(t => t.severity === 'high').length;
  const latestThreats = (state.threats || []).filter(t => t.status === 'open').slice().sort((a, b) => b.id.localeCompare(a.id)).slice(0, 3);
  const allRisk = {};
  servers.forEach(h => { allRisk[h.id] = fleetRiskOf(h, riskIdx); });
  const attentionAll = servers.map(h => ({ h, risk: allRisk[h.id] })).filter(x => x.risk.hasIssue).sort((a, b) => b.risk.score - a.risk.score || a.h.id.localeCompare(b.h.id));
  const attention = attentionAll.slice(0, DASH_ATTENTION_LIMIT);
  const groups = fleetGroupHealth(state.hosts, riskIdx);
  const quickDefs = [['all', '全部'], ['attention', '异常'], ['offline', '离线'], ['alerts', '告警']];
  const quickCount = {
    all: servers.length, attention: attentionAll.length, offline,
    alerts: servers.filter(h => allRisk[h.id].active > 0).length
  };
  const filteredHosts = servers.filter(h => fleetQuickMatches(h, allRisk[h.id], state.dashHostFilter) && fleetHostMatches(h, state.dashHostSearch))
    .sort((a, b) => allRisk[b.id].score - allRisk[a.id].score || a.id.localeCompare(b.id));
  const totalPages = Math.max(1, Math.ceil(filteredHosts.length / HOST_PAGE_SIZE));
  const page = Math.min(Math.max(1, Number(state.dashHostPage) || 1), totalPages);
  state.dashHostPage = page;
  const shownHosts = filteredHosts.slice((page - 1) * HOST_PAGE_SIZE, page * HOST_PAGE_SIZE);
  const activeSorted = active.slice().sort((a, b) =>
    (a.severity === 'critical' ? 0 : 1) - (b.severity === 'critical' ? 0 : 1) ||
    ((allRisk[b.hostId] || { score: 0 }).score - (allRisk[a.hostId] || { score: 0 }).score) ||
    String(a.id).localeCompare(String(b.id)));
  const topAlerts = activeSorted.slice(0, 5);
  return head('运营总览', `${state.hosts.length} 台主机下先看最紧急的 ${DASH_ATTENTION_LIMIT} 台；按风险分组查看，默认只铺 20 张主机卡，避免大集群把首屏淹没。`, 'M1', 'P-DASH-01', `<div class="seg" aria-label="时间范围">${['1h', '6h', '24h'].map(r => `<button class="${state.dashRange === r ? 'active' : ''}" onclick="setDashRange('${r}')">${r}</button>`).join('')}</div>`)
  + `<div class="risk-strip">
      <div class="risk-item red" onclick="go('alerts',{alertTab:'current'})"><div class="ic-box">${icon('alert')}</div><div><div class="num">${active.length}</div><div class="lbl">活跃告警 · ${crit} 严重 / ${warn} 警告</div></div></div>
      <div class="risk-item amber" onclick="openAllHostsFromRisk()"><div class="ic-box">${icon('server')}</div><div><div class="num">${online}<small style="font-size:12px;font-weight:600;color:var(--muted)"> / ${servers.length}</small></div><div class="lbl">主机在线 · ${offline} 台离线 · ${pending} 待批准</div></div></div>
      <div class="risk-item blue" onclick="go('probes',{probeTab:'certs'})"><div class="ic-box">${icon('lock')}</div><div><div class="num">${expiring}</div><div class="lbl">证书 14 天内到期 · 共 ${DATA.certs.length} 张</div></div></div>
      <div class="risk-item violet" onclick="go('threats')"><div class="ic-box">${icon('shield')}</div><div><div class="num">${openThreats.length}</div><div class="lbl">待处理威胁 · ${critThreats} 严重 / ${highThreats} 高危</div></div></div>
      <div class="risk-item green" onclick="go('backup')"><div class="ic-box">${icon('archive')}</div><div><div class="num">10:05</div><div class="lbl">最近平台备份成功 · 186 MB</div></div></div>
    </div>
    <div class="scale-note">${icon('info', 'ic-sm')} 当前演示规模 <b>${state.fleetScale}</b> 台（顶栏可切换 6 / 120 / 300）；规模模拟覆盖主机健康与告警，实时流量 / 端口 / 进程 / 日志明细仍为 6 台样本主机。<span>最近切换：${esc(state.fleetResetAt || '—')}</span></div>

    <div class="section-head" style="margin-top:6px">
      <h2>需要关注 <span class="tag amber" style="margin-left:4px">${attentionAll.length} 台</span></h2>
      <p>按 离线 → 严重告警 → 警告 → 资源阈值 排序 · 只展示最紧急的 ${DASH_ATTENTION_LIMIT} 台，其余进入列表筛选</p>
      <div class="right-tools">${attentionAll.length ? `<button class="btn sm ghost" onclick="openAttentionHosts()">查看全部 ${attentionAll.length} 台 ${icon('chevron', 'ic-sm')}</button>` : ''}</div>
    </div>
    ${attention.length ? `<div class="attn-grid" id="dashAttentionGrid">${attention.map(x => attentionCard(x.h, x.risk)).join('')}</div>` : `<div class="note-card"><h4>${icon('check')} 当前没有需要关注的主机</h4><p>在线主机都在阈值内，继续查看下方分组健康与全部主机。</p></div>`}

    <div class="section-head" style="margin-top:18px">
      <h2>分组健康</h2>
      <p>${groups.length} 个分组 · 点击分组进入主机列表并自动筛选 · 峰值取组内在线主机 MAX</p>
      <div class="right-tools"><button class="btn sm ghost" onclick="go('hosts')">主机与接入 ${icon('chevron', 'ic-sm')}</button></div>
    </div>
    <div class="group-grid" id="dashGroupHealth">${groups.map(groupTile).join('')}</div>

    <div class="section-head" id="dashAllHosts" style="margin-top:18px">
      <h2>全部主机</h2>
      <p>默认最多展示 20 张卡 · 按风险优先排序 · 支持搜索 / 筛选 / 分页，不再把全部主机铺在总览</p>
      <div class="right-tools"><button class="btn sm ghost" onclick="openDashHostsAll()">在主机页查看全部 ${filteredHosts.length} 台 ${icon('chevron', 'ic-sm')}</button></div>
    </div>
    <div class="card" style="box-shadow:none;padding:12px 14px 4px">
      <div class="dash-tools">
        <div class="search-box">${icon('search', 'ic-sm')}<input class="input" id="dashHostSearch" type="search" value="${esc(state.dashHostSearch)}" placeholder="搜索主机 / IP / 角色 / 分组" oninput="setDashHostSearch(this.value)" aria-label="搜索主机"></div>
        <div class="chips">${quickDefs.map(([k, l]) => `<button class="chip ${state.dashHostFilter === k ? 'active' : ''}" onclick="setDashHostFilter('${k}')">${l}<span class="cnt">${quickCount[k]}</span></button>`).join('')}</div>
        <div class="small muted" style="margin-left:auto">显示 ${shownHosts.length ? `${(page - 1) * HOST_PAGE_SIZE + 1}–${(page - 1) * HOST_PAGE_SIZE + shownHosts.length}` : '0'} / ${filteredHosts.length} 台</div>
      </div>
      ${shownHosts.length ? `<div class="host-grid" id="dashHostGrid">${shownHosts.map(hostCard).join('')}</div>` : `<div class="small muted" style="padding:26px 0;text-align:center">没有匹配的主机。可以清空搜索或切换筛选条件。<button class="btn xs" style="margin-left:8px" onclick="resetDashHostFilters()">清除筛选</button></div>`}
      ${fleetPagerHtml(filteredHosts.length, page, HOST_PAGE_SIZE, 'dashHostPageGo', `${filteredHosts.length !== servers.length ? '筛选后 · ' : ''}`)}
    </div>

    <div class="grid g3 mt16" style="align-items:stretch">
      <div class="card chart-card span2"><div class="card-head"><div><h3 class="card-title">${icon('activity')} 资源趋势 · 全集群平均</h3><div class="card-sub">在线 ${online} 台 / 纳管 ${servers.length} 台（排除离线 / 待批准） · 采集间隔 15s · VictoriaMetrics 保留 30 天</div></div><div class="spacer"></div><div class="seg">${['1h', '6h', '24h'].map(r => `<button class="${state.dashRange === r ? 'active' : ''}" onclick="setDashRange('${r}')">${r}</button>`).join('')}</div></div>
        <div class="card-body">
          <div class="row" style="gap:24px;align-items:flex-start">
            <div style="flex:1;min-width:160px"><div class="row between"><span class="kpi-label">CPU 使用率</span><b style="font-size:22px" class="mono">${ser.cpu[ser.cpu.length - 1]}%</b></div>${lineChart({ points: ser.cpu, color: '#2563eb', threshold: 85, unit: '%', labels: ser.labels, height: 150 })}</div>
            <div style="flex:1;min-width:160px"><div class="row between"><span class="kpi-label">内存使用率</span><b style="font-size:22px" class="mono">${ser.mem[ser.mem.length - 1]}%</b></div>${lineChart({ points: ser.mem, color: '#0891b2', threshold: 80, unit: '%', labels: ser.labels, height: 150 })}</div>
          </div>
          <div class="chart-legend"><span><i></i>CPU 平均</span><span><i class="cyan"></i>内存平均</span><span><i class="dash"></i>告警阈值（85% / 80%）</span><span style="margin-left:auto">${icon('info', 'ic-sm')} 图表为演示数据</span></div>
        </div>
      </div>
      <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('bot')} AI 每日摘要</h3><div class="card-sub">由只读工具生成 · 08:00 自动汇总 · 仅供参考</div></div><span class="ph m2a" style="margin-left:auto">M2a</span></div>
        <div class="card-body">
          <div class="ai-panel" style="border-color:#dbeafe">
            <div class="ai-head">${icon('sparkles')} 今日风险速览 <span class="tag blue" style="margin-left:auto">AI 生成</span></div>
            <div class="mini-list">
              <div class="mini-row">${icon('alert', 'ic-sm')}<div><div class="m-title">web-01 磁盘 91% → 建议执行已预检的「安全清理」</div><div class="m-sub">预计释放 1.8 GB · 由你确认后才会执行</div></div></div>
              <div class="mini-row">${icon('server', 'ic-sm')}<div><div class="m-title">db-01 离线 4 分钟 · 先确认主机/网络状态</div><div class="m-sub">写操作已立即拒绝，不会排队重放</div></div></div>
              <div class="mini-row">${icon('lock', 'ic-sm')}<div><div class="m-title">${expiring} 张证书将在 14 天内到期</div><div class="m-sub">${certWarn.slice(0, 2).map(c => esc(c.domain) + ' 剩 ' + c.days + ' 天').join(' · ') || '当前无到期风险'}</div></div></div>
            </div>
            <div class="row mt12"><button class="btn sm primary" onclick="go('copilot')">${icon('bot', 'ic-sm')} 问 Copilot</button><button class="btn sm" onclick="go('alert-detail')">查看最紧急告警</button></div>
            <div class="ai-disclaimer">${icon('info', 'ic-sm')} AI 只读，不会执行动作；输出不作为审计证据。</div>
          </div>
        </div>
      </div>
    </div>

    <div class="grid g3 mt16">
      <div class="card span2"><div class="card-head"><div><h3 class="card-title">${icon('bell')} 当前活跃告警</h3><div class="card-sub">按严重度排序 · 仅显示最紧急的 ${topAlerts.length} 条 · 点击查看诊断上下文</div></div><div class="spacer"></div><button class="btn sm ghost" onclick="go('alerts')">全部告警 ${icon('chevron', 'ic-sm')}</button></div><div class="card-body" style="padding-top:4px">
        <div class="mini-list">${topAlerts.map(a => `<div class="mini-row" style="cursor:pointer" onclick="openAlert('${a.id}')"><span class="pill ${a.severity === 'critical' ? 'crit' : a.status === 'acked' ? 'info' : 'warn'}">${a.severity === 'critical' ? '严重' : a.status === 'acked' ? '已确认' : '警告'}</span><div style="min-width:0"><div class="m-title">${esc(a.title)} <span class="muted" style="font-weight:400">· ${esc(a.target)}</span></div><div class="m-sub line-clamp-2">${esc(a.summary)}</div></div><div class="m-time">${esc(a.started)}<br><span style="color:#94a3b8">${esc(a.rule)}</span></div></div>`).join('')}</div>
        ${active.length > topAlerts.length ? `<div class="row between" style="padding:9px 4px 2px;border-top:1px dashed var(--line);margin-top:4px"><span class="small muted">另有 ${active.length - topAlerts.length} 条活跃告警未在总览展开</span><button class="btn xs ghost" onclick="go('alerts',{alertTab:'current'})">查看全部 ${active.length} 条 ${icon('chevron', 'ic-sm')}</button></div>` : ''}
      </div></div>
      <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('lock')} 证书与备份</h3><div class="card-sub">即将到期资产 · 数据保护状态</div></div></div><div class="card-body" style="padding-top:4px">
        <div class="mini-list">${DATA.certs.slice(0, 3).map(c => `<div class="mini-row">${icon('lock', 'ic-sm')}<div><div class="m-title">${esc(c.domain)}</div><div class="m-sub">${esc(c.host)} · ${esc(c.issuer)}</div></div><div class="m-time">${pill(c.days + ' 天', c.status === 'warn' ? 'warn' : 'ok')}</div></div>`).join('')}</div>
        <hr class="hr"><div class="row between"><div><div class="small muted">最近平台备份</div><b>今天 10:05 · 186 MB · 校验通过</b></div><button class="btn sm" onclick="go('backup')">备份详情</button></div>
      </div></div>
    </div>

    <div class="card mt16"><div class="card-head"><div><h3 class="card-title">${icon('shield')} 最新威胁告警 <span class="ph m2b" style="margin-left:4px">M2b · 只读</span></h3><div class="card-sub">威胁情报命中、可疑外联、暴力破解、WebShell 与非基线端口 · 只告警与建议，不自动封禁 / 修复 · 情报同步：${esc(state.threatSyncAt || '—')}</div></div><div class="spacer"></div><button class="btn sm" onclick="go('threats')">查看全部威胁告警 ${icon('chevron', 'ic-sm')}</button></div><div class="card-body" style="padding-top:8px"><div class="grid g3" style="gap:10px">${latestThreats.map(t => `<div class="threat-item" style="margin:0" onclick="openThreat('${t.id}')"><div class="sev-bar ${t.severity}"></div><div style="min-width:0"><div class="row" style="gap:6px">${threatSevPill(t.severity)}<span class="small muted mono">${t.id}</span><span class="small muted" style="margin-left:auto">${esc(t.time)}</span></div><div class="strong" style="font-size:13px;margin-top:6px">${esc(t.title)}</div><div class="small muted" style="margin-top:2px">${esc(t.hostId)} · ${esc(t.type)} · 置信度 ${esc(t.confidence)}</div></div></div>`).join('')}</div></div></div>

    <div class="grid g2 mt16">
      <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('list')} 最近任务</h3><div class="card-sub">所有异步操作进入同一任务中心</div></div><div class="spacer"></div><button class="btn sm ghost" onclick="go('tasks')">任务中心 ${icon('chevron', 'ic-sm')}</button></div><div class="card-body" style="padding-top:4px"><div class="mini-list">${state.jobs.slice(0, 4).map(j => `<div class="mini-row" style="cursor:pointer" onclick="openTask('${j.id}')">${jobStatusPill(j.status)}<div><div class="m-title">${esc(j.type)} <span class="muted mono" style="font-weight:400">${j.id}</span></div><div class="m-sub">${esc(j.requestedBy)} · ${esc(j.targetText)} · ${esc(j.startedAt)}</div></div><div class="m-time">${esc(j.duration)}</div></div>`).join('')}</div></div></div>
      <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('clock')} 最近变更</h3><div class="card-sub">告警 / 动作 / 备份 / 主机变更合并时间线</div></div><div class="spacer"></div><button class="btn sm ghost" onclick="go('timeline')">完整时间线 ${icon('chevron', 'ic-sm')}</button></div><div class="card-body" style="padding-top:4px"><div class="mini-list">${DATA.timeline.slice(0, 5).map(t => `<div class="mini-row"><span class="tl-dot ${t.kind}" style="width:22px;height:22px;border-radius:7px;border-width:1px;box-shadow:none">${icon(t.icon)}</span><div><div class="m-title">${esc(t.title)}</div><div class="m-sub">${esc(t.desc)}</div></div><div class="m-time">${esc(t.time)}</div></div>`).join('')}</div></div></div>
    </div>`;
}
function resetDashHostFilters() { state.dashHostFilter = 'all'; state.dashHostSearch = ''; state.dashHostPage = 1; render(); }
function setDashRange(r) { state.dashRange = r; render(); }

Object.assign(VIEW_RENDERERS, { map: renderMap, compare: renderCompare, dashboard: renderDashboard });


/* ---- app-ops.js ---- */
/* ==========================================================================
   MicroOps Demo · ops: hosts, host detail, probes, alerts, alert detail, actions
   ========================================================================== */
'use strict';

function getHost(id) { return state.hosts.find(h => h.id === id) || state.hosts.find(h => h.id === 'web-01'); }
function openHost(id, tab) { const h = state.hosts.find(x => x.id === id); if (h && h.status === 'pending') { toast('该主机尚待批准：批准前不能查看指标、读取日志或执行动作。', 'info'); go('hosts'); return; } state.hostId = id; state.hostTab = tab || 'overview'; go('host-detail'); }
function jobStatusPill(s) {
  const map = { running: ['执行中', 'info', '◐'], queued: ['排队中', 'neutral', '○'], success: ['成功', 'ok', '●'], failed: ['失败', 'crit', '●'], cancelled: ['已取消', 'neutral', '○'], timeout: ['超时', 'warn', '●'], unknown: ['结果未知', 'warn', '●'] };
  const [label, kind, dot] = map[s] || ['未知', 'neutral', '○'];
  return `<span class="pill ${kind}"><i>${dot}</i>${label}</span>`;
}
function severityPill(sev) { return sev === 'critical' ? `<span class="pill crit">严重</span>` : `<span class="pill warn">警告</span>`; }
function alertStatePill(a) { if (a.status === 'resolved') return `<span class="pill ok">已恢复</span>`; if (a.status === 'acked') return `<span class="pill info">已确认</span>`; return `<span class="pill ${a.severity === 'critical' ? 'crit' : 'warn'}">触发中</span>`; }
function setProbeTab(t) { state.probeTab = t; render(); }
function setAlertTab(t) { state.alertTab = t; render(); }
function setHostTab(t) { state.hostTab = t; render(); }
function setHostRange(r) { state.hostRange = r; render(); }
function selectTask(id) { state.selectedJobId = id; render(); }
function openTask(id) { closeModal(); state.selectedJobId = id; if (state.view === 'tasks') render(); else go('tasks'); }
function openAlert(id) { state.alertId = id; state.view = 'alert-detail'; state.alertAi = state.alertAi || {}; go('alert-detail'); }

/* ------------------------------ Hosts ------------------------------ */
function setHostFilter(f) { state.hostFilter = f || 'approved'; state.hostPage = 1; render(); }
function setHostGroup(k) { state.hostGroup = k || 'all'; state.hostPage = 1; render(); }
function setHostQuickFilter(k) { state.hostQuickFilter = k || 'all'; state.hostPage = 1; render(); }
function setHostSearch(v) {
  state.hostSearch = v || ''; state.hostPage = 1; render();
  const el = document.getElementById('hostSearch');
  if (el) { el.focus(); try { el.setSelectionRange(el.value.length, el.value.length); } catch (e) { } }
}
function hostsPageGo(p) {
  state.hostPage = Number(p) || 1; render();
  const el = document.getElementById('hostsTable'); if (el && el.scrollIntoView) el.scrollIntoView({ block: 'start' });
}
function resetHostFilters() { state.hostGroup = 'all'; state.hostQuickFilter = 'all'; state.hostSearch = ''; state.hostPage = 1; render(); }
function approveHost(id) {
  const h = state.hosts.find(x => x.id === id);
  if (!h || h.status !== 'pending') return;
  h.status = 'online'; h.heartbeat = '刚刚'; h.agent = h.agent === '待批准' ? 'v0.8.2' : h.agent;
  h.caps.metrics = true; h.caps.logs = true; h.caps.serviceManage = false; h.caps.containerManage = false;
  h.maintenance = false; h.uptime = '0 分钟';
  logAudit({ action: 'HOST_APPROVE', target: `${id} · 指纹核对后批准接入`, result: '成功' });
  toast(`主机 ${esc(id)} 已批准并开始采集；只读能力已开启，写能力默认关闭。`, 'success', '已批准接入');
  if (state.view === 'hosts' || state.view === 'dashboard') render();
}
function rejectHost(id) { logAudit({ action: 'HOST_REJECT', target: `${id} · 管理员拒绝接入`, result: '已拒绝' }); toast(`已拒绝 ${esc(id)} 的接入请求，事件写入审计。`, 'info'); }
function copyText(text) {
  const done = () => toast('已复制到剪贴板', 'success');
  if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done));
  else fallbackCopy(text, done);
}
function fallbackCopy(text, done) {
  try { const ta = document.createElement('textarea'); ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0'; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove(); done(); } catch (e) { toast('复制失败，请手动选择文本复制', 'warn'); }
}
function openSetupWizard() {
  const cmd = 'curl -fsSL https://panel.example.com/install.sh -o install.sh && less install.sh\nsudo bash install.sh --server panel.example.com:8443 --token mmr_enr_8f2c4e1a --ca-fp SHA256:7C:3A:91:E2:5F:88:10:AB';
  openModal(`<div class="modal wide" role="dialog" aria-modal="true">
    <div class="modal-head"><div><h3>接入主机 · 生成安装命令</h3><div class="m-sub">页面 P-HOST-02 · M1 · 先验签、再安装、最后人工批准</div></div><button class="modal-close" onclick="closeModal()" aria-label="关闭">${icon('x')}</button></div>
    <div class="modal-body">
      <div class="risk-banner info">${icon('info')}<div>Agent 只发起<b>出站</b>连接（gRPC :8443 + mTLS），不需要公网入站端口。待批准前只允许心跳与主机信息，不能读取指标/日志或执行动作。</div></div>
      <div class="grid g2">
        <div class="field"><label>分组</label><select class="input"><option>预发 · 边缘（演示）</option><option>生产 · 核心</option><option>生产 · 应用</option><option>生产 · 数据</option></select></div>
        <div class="field"><label>注册 Token 有效期</label><select class="input"><option>30 分钟 · 单次使用（推荐）</option><option>2 小时</option><option>24 小时</option></select></div>
      </div>
      <div class="field"><label>在目标主机执行（先下载脚本审阅，再运行）</label><div class="code-block" id="installCmd">${esc(cmd)}</div><div class="form-note">安装脚本内置验签公钥，会校验安装包 Ed25519 签名与 SHA-256；不会修改 sshd / 防火墙 / 已有服务配置。</div></div>
      <div class="row">${icon('lock', 'ic-sm')}<span class="small muted">Token 仅保存哈希，使用一次即失效；主机注册后仍需管理员在「待批准」核对证书指纹。</span></div>
    </div>
    <div class="modal-foot"><button class="btn" onclick="closeModal()">关闭</button><button class="btn" onclick="copyText(document.getElementById('installCmd').textContent)">${icon('copy')} 复制安装命令</button><button class="btn primary" onclick="goPendingHosts()">查看待批准主机 ${icon('chevron', 'ic-sm')}</button></div>
  </div>`);
}
function goPendingHosts() { closeModal(); state.hostFilter = 'pending'; go('hosts'); toast('等待主机上线：演示中已有一台待批准主机 edge-01，请核对指纹并批准。', 'info'); }
function renderHosts() {
  const tabs = [['approved', '已批准'], ['pending', '待批准'], ['all', '全部']];
  const riskIdx = fleetRiskIndex();
  const tabBase = fleetFilterByTab(state.hosts, state.hostFilter);
  const groupBase = state.hostGroup !== 'all' ? tabBase.filter(h => h.groupKey === state.hostGroup) : tabBase;
  const searchBase = groupBase.filter(h => fleetHostMatches(h, state.hostSearch));
  const riskByHost = {};
  searchBase.forEach(h => { riskByHost[h.id] = fleetRiskOf(h, riskIdx); });
  const quickDefs = [['all', '全部'], ['attention', '需要关注'], ['offline', '离线'], ['alerts', '有告警']];
  const quickCounts = {
    all: searchBase.length,
    attention: searchBase.filter(h => riskByHost[h.id].hasIssue).length,
    offline: searchBase.filter(h => h.status === 'offline').length,
    alerts: searchBase.filter(h => riskByHost[h.id].active > 0).length
  };
  const filtered = searchBase.filter(h => fleetQuickMatches(h, riskByHost[h.id], state.hostQuickFilter));
  const sorted = filtered.slice().sort((a, b) => {
    if (state.hostQuickFilter === 'attention' || state.hostQuickFilter === 'alerts') {
      const d = riskByHost[b.id].score - riskByHost[a.id].score; if (d) return d;
    }
    return a.id.localeCompare(b.id);
  });
  const pages = Math.max(1, Math.ceil(sorted.length / HOST_PAGE_SIZE));
  const page = Math.min(Math.max(1, Number(state.hostPage) || 1), pages);
  state.hostPage = page;
  const pageRows = sorted.slice((page - 1) * HOST_PAGE_SIZE, page * HOST_PAGE_SIZE);
  const rows = pageRows.map(h => {
    const pending = h.status === 'pending', offline = h.status === 'offline';
    const status = pending ? pill('待批准', 'warn', true) : offline ? pill('离线', 'crit', true) : pill('在线', 'ok', true);
    const meter = (v, kind) => pending ? '<span class="muted">—</span>' : offline && kind !== 'disk' ? '<span class="muted">—</span>' : `<div class="row" style="gap:7px;flex-wrap:nowrap"><div style="width:58px">${bar(v, meterKind(v))}</div><b class="mono" style="font-size:11.5px">${v}%</b></div>`;
    return `<tr>
      <td><div class="strong">${icon('server', 'ic-sm')} ${esc(h.id)}</div><div class="sub">${esc(h.role)} · ${esc(h.ip)}${pending && h.fingerprint ? ` · 指纹 ${esc(h.fingerprint)}` : ''}</div></td>
      <td><div>${esc(h.group)}</div><div class="sub">${esc(h.env)}</div></td>
      <td>${status}${h.maintenance ? ' ' + pill('维护中', 'neutral') : ''}</td>
      <td>${meter(h.cpu, 'cpu')}</td>
      <td>${meter(h.mem, 'mem')}</td>
      <td>${meter(h.diskPct, 'disk')}</td>
      <td><span class="mono small">${esc(h.agent)}</span><div class="sub">${esc(h.heartbeat)}</div></td>
      <td><div class="actions">${pending ? `<button class="btn primary xs" onclick="approveHost('${h.id}')">${icon('check', 'ic-sm')} 批准接入</button><button class="btn xs" onclick="rejectHost('${h.id}')">拒绝</button>` : `<button class="btn xs" onclick="openHost('${h.id}')">查看详情</button><button class="btn xs" onclick="openHost('${h.id}','network')">网络</button><b class="small muted">${riskByHost[h.id].hasIssue ? riskByHost[h.id].summary : '正常'}</b></div>`}</td>
    </tr>`;
  }).join('');
  const tabCounts = k => k === 'all' ? state.hosts.length : k === 'pending' ? state.hosts.filter(h => h.status === 'pending').length : state.hosts.filter(h => h.status !== 'pending').length;
  const groupOptions = FLEET_GROUPS.filter(g => state.hosts.some(h => h.groupKey === g.key));
  const currentGroup = FLEET_GROUPS.find(g => g.key === state.hostGroup);
  return head('主机与接入', `面向 120–300 台 Linux 主机；当前演示规模 ${state.hosts.length} 台。服务端分页 / 搜索 / 分组与快速筛选，每页最多 20 行；待批准主机在批准前不采集指标、不可读日志、不能执行动作。`, 'M1', 'P-HOST-01 / P-HOST-02 / P-HOST-12', `<button class="btn primary" onclick="openSetupWizard()">${icon('plus')} 接入主机</button>`)
  + `<div class="tabs">${tabs.map(([k, l]) => `<button class="tab ${state.hostFilter === k ? 'active' : ''}" onclick="setHostFilter('${k}')">${l}<span class="count">${tabCounts(k)}</span></button>`).join('')}</div>
     <div class="card" style="box-shadow:none;padding:12px 14px 12px;margin-bottom:12px">
       <div class="dash-tools" style="margin-bottom:8px">
         <div class="search-box">${icon('search', 'ic-sm')}<input class="input" id="hostSearch" type="search" value="${esc(state.hostSearch)}" placeholder="搜索主机 / IP / 角色 / 分组" oninput="setHostSearch(this.value)" aria-label="搜索主机"></div>
         <select class="input" id="hostGroupSel" style="max-width:190px;padding:8px 9px;font-size:12px" onchange="setHostGroup(this.value)" aria-label="按分组筛选">
           <option value="all" ${state.hostGroup === 'all' ? 'selected' : ''}>全部分组</option>
           ${groupOptions.map(g => `<option value="${g.key}" ${state.hostGroup === g.key ? 'selected' : ''}>${esc(g.name)}</option>`).join('')}
         </select>
         <div class="chips">${quickDefs.map(([k, l]) => `<button class="chip ${state.hostQuickFilter === k ? 'active' : ''}" onclick="setHostQuickFilter('${k}')">${l}<span class="cnt">${quickCounts[k]}</span></button>`).join('')}</div>
         ${(state.hostGroup !== 'all' || state.hostQuickFilter !== 'all' || state.hostSearch) ? `<button class="btn xs ghost" onclick="resetHostFilters()" title="清除分组、快捷筛选与搜索">清除筛选</button>` : ''}
         <div class="small muted" style="margin-left:auto">${currentGroup ? `<span class="tag amber">分组：${esc(currentGroup.name)}</span> ` : ''}当前筛选 <b>${sorted.length}</b> 台 / 共 ${state.hosts.length} 台 · 每页 20 台</div>
       </div>
       <div class="small muted" style="font-size:11px;line-height:1.55">${icon('info', 'ic-sm')} 规模模拟：主机健康、告警、分页与筛选随演示规模变化；实时流量、端口、进程与日志明细仍为 6 台样本主机。切到「待批准」可核对新主机；写操作仍需主机在线与能力授权。</div>
     </div>
     <div class="table-wrap" id="hostsTable"><table class="table"><thead><tr><th>主机</th><th>分组 / 环境</th><th>状态</th><th>CPU</th><th>内存</th><th>磁盘</th><th>Agent / 心跳</th><th>操作</th></tr></thead><tbody>${rows || '<tr><td colspan="8" class="center muted" style="padding:28px">此筛选下没有匹配的主机 · 可清除搜索 / 分组 / 快捷筛选</td></tr>'}</tbody></table></div>
     ${fleetPagerHtml(sorted.length, page, HOST_PAGE_SIZE, 'hostsPageGo', (state.hostGroup !== 'all' || state.hostQuickFilter !== 'all' || state.hostSearch || state.hostFilter !== 'all') ? '筛选后 · ' : '')}
     <div class="grid g3 mt16">
       <div class="note-card"><h4>${icon('shield')} 默认能力</h4><p>批准后仅开启 <code>metrics.read</code> 与 <code>logs.read</code>（可在主机详情关闭）。<code>service.manage</code>、<code>container.manage</code>、<code>terminal</code>、<code>disk.cleanup</code> 默认关闭，需管理员逐项授权并写审计。</p></div>
       <div class="note-card"><h4>${icon('server')} 接入三步</h4><p>① 生成一次性注册 Token → ② 目标机验签安装 Agent + helper → ③ 管理员核对待批准主机的证书指纹后批准。未批准的 Agent 仅可上报心跳与主机信息。</p></div>
       <div class="note-card"><h4>${icon('lock')} 离线与待批准的写语义</h4><p>离线主机上的写操作会<b>立即失败</b>并返回 <code>host_offline</code>，<b>不会排队、不会重放</b>；待批准主机没有写能力。读请求与探针不受影响。</p></div>
     </div>`;
}

/* ------------------------------ Host detail ------------------------------ */
function capRow(h, cap, label, desc, phase, writable) {
  const active = !!(h.caps && h.caps[cap]);
  const disabled = h.status !== 'online';
  const badge = phase ? ` <span class="ph ${phase.toLowerCase()}" style="margin-left:6px">${phase === 'M2a' ? 'M2a' : 'M3'}</span>` : '';
  return `<div class="switch-row"><div><div class="sr-t">${label}${badge}</div><div class="sr-d">${desc}</div></div><label class="switch" title="${disabled ? '主机离线时不可修改能力' : ''}"><input type="checkbox" ${active ? 'checked' : ''} ${disabled ? 'disabled' : ''} onchange="capChanged('${h.id}','${cap}',this.checked,this)"><span></span></label></div>`;
}
function capChanged(hostId, cap, checked, el) {
  const h = state.hosts.find(x => x.id === hostId);
  if (!h) return;
  if (h.status !== 'online') { if (el) el.checked = !!h.caps[cap]; toast('主机离线或待批准：不能修改能力开关。', 'error'); return; }
  if (cap === 'terminal' && checked) { if (el) el.checked = false; toast('Web SSH 为 M2a 能力且默认关闭：需前往「Web SSH」授权并填写原因。', 'info', '需要显式授权'); return; }
  h.caps[cap] = !!checked;
  logAudit({ action: 'CAPABILITY_CHANGE', target: `${hostId} · ${cap} → ${checked ? '开启' : '关闭'}` });
  toast(`已${checked ? '开启' : '关闭'} ${hostId} 的 ${cap}，能力变更已写入审计。`, checked ? 'success' : 'info');
}
function hostSeries(range) {
  const sets = {
    '1h': { cpu: [38, 41, 45, 43, 47, 52, 49, 45, 48, 54, 58, 53, 48, 44, 47, 51, 48, 43, 45, 49, 44, 42, 45, 42], mem: [59, 60, 61, 60, 62, 63, 64, 62, 63, 65, 67, 66, 64, 63, 64, 66, 65, 63, 62, 64, 63, 63, 62, 63], labels: ['13:00', '13:15', '13:30', '13:45', '14:00'] },
    '6h': { cpu: [31, 29, 34, 37, 41, 52, 61, 58, 49, 43, 47, 44, 39, 42, 48, 54, 51, 46, 42, 39, 43, 47, 45, 42], mem: [53, 54, 56, 58, 57, 60, 62, 61, 59, 58, 60, 63, 64, 65, 64, 62, 61, 63, 65, 66, 64, 63, 61, 62], labels: ['08:00', '09:00', '10:00', '11:00', '12:00', '13:00', '14:00'] },
    '24h': { cpu: [28, 25, 31, 35, 42, 49, 58, 64, 59, 52, 47, 44, 48, 55, 61, 57, 52, 46, 43, 48, 53, 51, 46, 42], mem: [47, 49, 52, 55, 58, 60, 61, 63, 62, 59, 57, 55, 58, 60, 62, 64, 65, 64, 62, 60, 61, 63, 64, 63], labels: ['昨日 14:00', '18:00', '22:00', '02:00', '06:00', '10:00', '14:00'] },
    '7d': { cpu: [31, 36, 52, 44, 38, 47, 42], mem: [51, 54, 59, 57, 58, 62, 63], labels: ['12-25', '12-26', '12-27', '12-28', '12-29', '12-30', '12-31'] },
    '30d': { cpu: [29, 31, 38, 35, 44, 41, 52, 37, 43, 45, 48, 42], mem: [48, 51, 55, 53, 58, 56, 61, 57, 59, 62, 64, 63], labels: ['12-02', '12-08', '12-14', '12-20', '12-26', '12-31'] }
  };
  return sets[range] || sets['24h'];
}
function setDashLink() { go('dashboard'); }

function renderHostDetail() {
  const h = getHost(state.hostId);
  const tabs = [['overview', '概览'], ['metrics', '指标'], ['services', '服务'], ['processes', '进程'], ['containers', '容器'], ['storage', '存储'], ['logs', '日志'], ['network', '网络与端口'], ['security', '安全']];
  const offline = h.status === 'offline';
  let body = '';
  if (state.hostTab === 'overview') body = hostTabOverview(h);
  else if (state.hostTab === 'metrics') body = hostTabMetrics(h);
  else if (state.hostTab === 'services') body = hostTabServices(h);
  else if (state.hostTab === 'processes') body = hostTabProcesses(h);
  else if (state.hostTab === 'containers') body = hostTabContainers(h);
  else if (state.hostTab === 'storage') body = hostTabStorage(h);
  else if (state.hostTab === 'logs') body = hostTabLogs(h);
  else if (state.hostTab === 'network') body = hostTabNetwork(h);
  else body = hostTabSecurity(h);
  return head(`${h.id} · ${h.role}`, `${h.os} · ${h.ip} · ${h.group}（${h.env}） · Agent ${h.agent} · 最近心跳 ${h.heartbeat}`, 'M1', 'P-HOST-03 ~ P-HOST-13', `<button class="btn sm" onclick="go('copilot')">${icon('bot')} AI 诊断 <span class="ph m2a" style="margin-left:2px">M2a</span></button><button class="btn sm" onclick="go('ssh')">${icon('terminal')} Web SSH <span class="ph m2a" style="margin-left:2px">M2a</span></button><button class="btn sm primary" onclick="openActionPreview('${h.id === 'docker-01' ? 'restart-container' : 'restart-service'}','${h.id}','${h.id === 'docker-01' ? 'shop-web' : 'nginx.service'}')">${icon('wrench')} 受控动作</button>`)
  + (offline ? `<div class="warn-banner red">${icon('alert')}<div><b>主机离线：</b>最近心跳 ${esc(h.heartbeat)}（阈值 60 秒）。<b>所有写操作将立即被拒绝，不会排队或重放</b>；下方部分指标为最后上报值或已过期。请先确认主机电源/网络与 Agent 状态。</div></div>` : '')
  + `<div class="tabs">${tabs.map(([k, l]) => `<button class="tab ${state.hostTab === k ? 'active' : ''}" onclick="setHostTab('${k}')">${l}${k === 'containers' ? ' <span class="ph m2a">M2a/M2b</span>' : (k === 'network' || k === 'processes') ? ' <span class="ph m2b">M2b</span>' : k === 'security' ? ' <span class="ph m3">M3</span>' : ''}</button>`).join('')}<div class="spacer"></div><span class="small muted" style="padding:9px 0">${h.id} · ${h.group}${h.maintenance ? ' · 维护中' : ''}</span></div>`
  + body;
}
function hostTabOverview(h) {
  const act = state.alerts.filter(a => a.hostId === h.id && a.status !== 'resolved');
  const mini = (label, val, arr, color) => `<div class="diag-card" style="padding:11px 12px"><div class="row between"><span class="kpi-label">${label}</span><b class="mono" style="font-size:15px">${val}</b></div>${sparkline(arr, color, 34)}</div>`;
  return `<div class="grid g2" style="align-items:start">
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('server')} 主机信息</h3><div class="card-sub">最近更新：${h.heartbeat} · 页面 P-HOST-03</div></div></div><div class="card-body"><dl class="kv" style="grid-template-columns:96px 1fr 96px 1fr"><dt>操作系统</dt><dd>${esc(h.os)}</dd><dt>内核</dt><dd class="mono">${esc(h.kernel)}</dd><dt>IP 地址</dt><dd class="mono">${esc(h.ip)}</dd><dt>架构</dt><dd>${esc(h.arch)} · ${h.cores} vCPU</dd><dt>内存</dt><dd>${h.memGB} GB</dd><dt>磁盘</dt><dd>${esc(h.diskSize)} · 根分区</dd><dt>Agent</dt><dd>${esc(h.agent)}（mTLS）</dd><dt>运行时长</dt><dd>${esc(h.uptime)}</dd></dl>
      <hr class="hr"><div class="row"><span class="tag green">helper 白名单</span><span class="tag">mTLS 已吊销策略</span><span class="tag">NoNewPrivileges</span><span class="tag">ProtectSystem=strict</span></div></div></div>
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('shield')} 能力开关</h3><div class="card-sub">有效权限 = 控制面能力 ∩ helper 本地策略 · 改动写审计</div></div><span class="ph m1" style="margin-left:auto">M1</span></div><div class="card-body" style="padding-top:4px">
      ${capRow(h, 'metrics', '指标采集（metrics.read）', '15s 采集核心指标到 VictoriaMetrics', null, false)}
      ${capRow(h, 'logs', '日志读取（logs.read）', '按需读取 journald / 容器日志，输出脱敏并标记不可信数据', null, false)}
      ${capRow(h, 'serviceManage', '服务管理（service.manage）', '仅白名单 systemd 单元的 start / stop / restart', null, true)}
      ${capRow(h, 'containerManage', '容器管理（container.manage）', '既有容器 start / stop / restart（无 exec / create）', null, true)}
      ${capRow(h, 'terminal', 'Web SSH（terminal）', '默认关闭；M2a 按主机授权并填写原因后启用', 'M2a', true)}
    </div></div>
  </div>
  <div class="grid g4 mt16">${mini('CPU 使用率', h.cpu + '%', hostSeries('24h').cpu, '#2563eb')}${mini('内存使用率', h.mem + '%', hostSeries('24h').mem, '#0891b2')}${mini('磁盘使用率 · /', h.diskPct + '%', [61, 62, 63, 65, 66, 67, 68, 69, 70, 71, 71, 71], '#d97706')}${mini('网络吞吐', '18.4 Mbps', [11, 13, 15, 12, 18, 21, 17, 14, 19, 22, 18, 18], '#7c3aed')}</div>
  <div class="grid g2 mt16" style="align-items:start">
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('bell')} 本机活跃告警</h3><div class="card-sub">点击进入告警详情与诊断上下文</div></div><button class="btn sm ghost" style="margin-left:auto" onclick="go('alerts')">告警中心 ${icon('chevron', 'ic-sm')}</button></div><div class="card-body" style="padding-top:4px">${act.length ? act.map(a => `<div class="mini-row" style="cursor:pointer" onclick="openAlert('${a.id}')">${severityPill(a.severity)}<div><div class="m-title">${esc(a.title)}</div><div class="m-sub">${esc(a.summary)}</div></div><div class="m-time">${esc(a.started)}</div></div>`).join('') : '<div class="muted small" style="padding:8px 0">没有活跃告警</div>'}</div></div>
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('clock')} 最近变更</h3><div class="card-sub">动作、批准、备份与配置变更合并展示</div></div><button class="btn sm ghost" style="margin-left:auto" onclick="go('timeline')">时间线 ${icon('chevron', 'ic-sm')}</button></div><div class="card-body" style="padding-top:8px"><div class="mini-list">${DATA.timeline.filter(t => t.desc.includes(h.id) || t.ref === h.id || ['J-1082', 'J-1080', 'A-2039', 'A-2041', 'A-2038'].includes(t.ref) && (h.id === 'web-01' || t.desc.includes(h.id))).slice(0, 4).map(t => `<div class="mini-row"><span class="tl-dot ${t.kind}" style="width:22px;height:22px;border-radius:7px;border-width:1px;box-shadow:none">${icon(t.icon)}</span><div><div class="m-title">${esc(t.title)}</div><div class="m-sub">${esc(t.desc)}</div></div><div class="m-time">${esc(t.time)}</div></div>`).join('') || '<div class="muted small">暂无变更</div>'}</div></div></div>
  </div>`;
}
function hostTabMetrics(h) {
  const ser = hostSeries(state.hostRange);
  const ranges = ['1h', '6h', '24h', '7d', '30d'];
  return `<div class="grid g5 mb16">
      <div class="kpi"><div class="kpi-ic">${icon('cpu')}</div><div><div class="kpi-label">CPU 使用率</div><div class="kpi-val">${h.cpu}<small>%</small></div><div class="kpi-note">${h.cores} vCPU · load 1.24</div></div></div>
      <div class="kpi"><div class="kpi-ic cyan">${icon('activity')}</div><div><div class="kpi-label">内存使用率</div><div class="kpi-val">${h.mem}<small>%</small></div><div class="kpi-note">14.2 GB / 16 GB</div></div></div>
      <div class="kpi"><div class="kpi-ic amber">${icon('disk')}</div><div><div class="kpi-label">根分区使用率</div><div class="kpi-val">${h.diskPct}<small>%</small></div><div class="kpi-note">91% 为最新告警值</div></div></div>
      <div class="kpi"><div class="kpi-ic violet">${icon('layers')}</div><div><div class="kpi-label">网络吞吐</div><div class="kpi-val">18.4<small> Mbps</small></div><div class="kpi-note">eth0 · 0 丢包</div></div></div>
      <div class="kpi"><div class="kpi-ic green">${icon('clock')}</div><div><div class="kpi-label">运行时长</div><div class="kpi-val" style="font-size:19px">${esc(h.uptime)}</div><div class="kpi-note">最近重启：12 月 08 日</div></div></div>
    </div>
    <div class="card chart-card"><div class="card-head"><div><h3 class="card-title">${icon('activity')} 核心指标趋势 · ${h.id}</h3><div class="card-sub">数据源：VictoriaMetrics 单节点 · 15s 采样 · 保留 30 天 · 查询自动选步长（≤1500 点/序列）</div></div><div class="spacer"></div><div class="seg">${ranges.map(r => `<button class="${state.hostRange === r ? 'active' : ''}" onclick="setHostRange('${r}')">${r}</button>`).join('')}</div></div><div class="card-body">
      <div class="grid g2" style="gap:22px">
        <div><div class="row between"><span class="kpi-label">CPU 使用率</span><b class="mono">${ser.cpu[ser.cpu.length - 1]}%</b></div>${lineChart({ points: ser.cpu, color: '#2563eb', threshold: 85, unit: '%', labels: ser.labels, height: 170 })}</div>
        <div><div class="row between"><span class="kpi-label">内存使用率</span><b class="mono">${ser.mem[ser.mem.length - 1]}%</b></div>${lineChart({ points: ser.mem, color: '#0891b2', threshold: 80, unit: '%', labels: ser.labels, height: 170 })}</div>
      </div>
      <div class="chart-legend"><span><i></i>CPU 使用率</span><span><i class="cyan"></i>内存使用率</span><span><i class="dash"></i>告警阈值</span><span style="margin-left:auto">p95 查询 &lt; 1.5s（300 台口径）</span></div>
    </div></div>
    ${hostNicTable(h)}
    <div class="note-grid mt16">
      <div class="note-card"><h4>${icon('cpu')} 指标目录</h4><p>核心 25–40 序列/台：CPU / 负载、内存 / Swap、磁盘容量 / inode / IO、网络吞吐与错误、运行时长、文件描述符、Agent 自身指标。</p></div>
      <div class="note-card"><h4>${icon('refresh')} 断网缓冲</h4><p>Agent 本地 bbolt 缓冲默认 <b>32MB 或最近 2 小时</b>（先到者为准）；重连后按序补发，VM 原生支持乱序写入。超出窗口丢弃最旧并告警。</p></div>
      <div class="note-card"><h4>${icon('info')} 不做的部分</h4><p>不做自定义仪表盘 / 完整 PromQL 编辑器；M2b 才提供受控指标查询。APM / 链路追踪 / 全量日志中心明确非目标。</p></div>
    </div>`;
}
function hostNicTable(h) {
  const sets = {
    'web-01': [['eth0', '业务主网卡', 36.2, 11.8, '11.2k', '0 / 0', [32, 35, 34, 38, 41, 39, 36, 38, 42, 37, 36, 36]], ['lo', '回环', 0.2, 0.2, '0.4k', '0 / 0', [0.1, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2]]],
    'docker-01': [['eth0', '业务主网卡', 9.8, 3.3, '4.8k', '0 / 0', [7, 8, 9, 9, 10, 9, 11, 10, 9, 10, 8, 9]], ['docker0', '容器桥接', 9.8, 3.3, '4.1k', '0 / 0', [7, 8, 9, 9, 10, 9, 11, 10, 9, 10, 9, 10]], ['lo', '回环', 0.2, 0.2, '0.4k', '0 / 0', [0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2]]],
    'cache-01': [['eth0', '业务主网卡', 1.2, 0.8, '1.0k', '0 / 0', [1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1]], ['lo', '回环', 0.1, 0.1, '0.2k', '0 / 0', [0.1, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1]]],
    'nas-01': [['eth0', '业务主网卡', 11.2, 4.2, '3.4k', '0 / 0', [8, 9, 10, 9, 11, 10, 12, 11, 10, 10, 11, 11]], ['lo', '回环', 0.2, 0.2, '0.4k', '0 / 0', [0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2]]],
    'db-01': [['eth0', '业务主网卡（离线前最后上报）', 0, 0, '0', '0 / 0', [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]], ['lo', '回环（离线前最后上报）', 0, 0, '0', '0 / 0', [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]]]
  };
  const offline = h.status !== 'online';
  const base = offline ? 0 : Math.max(0.2, +((h.cpu || 10) / 8 + 1.5).toFixed(1));
  const fallback = [
    ['eth0', offline ? '业务主网卡（离线前最后上报）' : '业务主网卡', base, +(base * 0.42).toFixed(1), (base * 320).toFixed(1) + 'k', '0 / 0', Array.from({ length: 12 }, (_, i) => +(base * (0.82 + ((i * 7 + h.id.length) % 9) / 40)).toFixed(1))],
    ['lo', offline ? '回环（离线前最后上报）' : '回环', 0.1, 0.1, '0.3k', '0 / 0', Array(12).fill(0.1)]
  ];
  const rows = sets[h.id] || fallback;
  return `<div class="card mt16"><div class="card-head"><div><h3 class="card-title">${icon('radio')} 每网卡实时流量 · ${esc(h.id)}</h3><div class="card-sub">仅本主机网卡（${esc(h.id)}）· M1 指标 micromgr_network_receive_bytes_per_second / transmit / errors · 15s 采样${offline ? ' · 离线：最后上报值' : ''}</div></div><span class="ph m1" style="margin-left:auto">M1</span></div><div class="card-body" style="padding-top:6px">${rows.length ? `<div class="table-wrap inside"><table class="table" id="hostNicTable"><thead><tr><th>网卡</th><th>角色</th><th>入口</th><th>出口</th><th>包速率</th><th>错误 / 丢包</th><th>近 1h 趋势</th><th>状态</th></tr></thead><tbody>${rows.map(n => `<tr><td class="strong mono">${esc(n[0])}</td><td>${esc(n[1])}</td><td class="mono">${n[2]} Mbps</td><td class="mono">${n[3]} Mbps</td><td class="mono">${esc(n[4])} pps</td><td class="mono">${esc(n[5])}</td><td style="width:160px">${sparkline(n[6], '#2563eb', 30)}</td><td>${offline ? pill('离线 · 最后上报', 'amber', true) : pill('正常', 'ok', true)}</td></tr>`).join('')}</tbody></table></div>` : '<div class="small muted">该主机暂无网络指标（待批准或能力未开启）。</div>'}<div class="row mt12" style="flex-wrap:wrap;gap:8px"><span class="small muted">${icon('info', 'ic-sm')} 每网卡实时吞吐只在这里（主机详情 → 指标）查看；网络主页面聚焦主机间 A→B 流量拓扑、会话与端口访问策略。</span><button class="btn sm" onclick="setHostTab('network')">查看主机网络与访问会话 ${icon('chevron', 'ic-sm')}</button></div></div></div>`;
}
function hostTabServices(h) {
  const offline = h.status !== 'online';
  const rows = [
    ['nginx.service', 'Nginx 网关', 'running', 'enabled', '46 MB', true, true],
    ['php8.3-fpm.service', 'PHP-FPM 应用进程', 'running', 'enabled', '182 MB', true, true],
    ['sshd.service', 'OpenSSH 服务', 'running', 'enabled', '9 MB', false, false],
    ['micromgr-agent.service', '主机 Agent（非 root）', 'running', 'enabled', '21 MB', false, false],
    ['micromgr-helper.service', '最小 helper（root，策略隔离）', 'running', 'enabled', '12 MB', false, false]
  ];
  return `<div class="warn-banner blue">${icon('info')}<div>仅<b>本地策略白名单</b>中的 systemd 单元可被控制：<code>nginx.service</code>、<code>php8.3-fpm.service</code> 等。helper 只暴露固定 RPC（status / start / stop / restart / journal 尾部），<b>不暴露通用 systemctl 或 shell</b>。M2b 才支持全量单元只读属性与依赖。</div></div>
    <div class="table-wrap"><table class="table"><thead><tr><th>单元</th><th>状态</th><th>启动项</th><th>内存</th><th>白名单 / 能力</th><th>操作</th></tr></thead><tbody>${rows.map(([unit, desc, state, enabled, mem, allowed, canManage]) => `<tr><td><div class="strong mono">${unit}</div><div class="sub">${esc(desc)}</div></td><td>${pill(state === 'running' ? '运行中' : state, state === 'running' ? 'ok' : 'warn', true)}</td><td>${enabled === 'enabled' ? '已启用' : '未启用'}</td><td class="mono">${mem}</td><td>${allowed ? `<span class="tag green">helper 白名单</span>` : `<span class="tag">受保护 / 不在白名单</span>`}</td><td><div class="actions">${allowed && canManage ? `<button class="btn xs" onclick="openActionPreview('restart-service','${h.id}','${unit}')">重启</button><button class="btn xs" onclick="setHostTab('logs')">日志</button>` : allowed ? '<span class="small muted">仅只读</span>' : `<button class="btn xs" onclick="tryForbiddenAction('unit')">尝试重启</button>`}</div></td></tr>`).join('')}</tbody></table></div>
    <div class="grid g3 mt16">
      <div class="note-card"><h4>${icon('lock')} 双层校验</h4><p>控制面先校验 <code>service.manage</code> 能力与用户权限；helper 再次校验 root 所有的本地策略。白名单外请求被拒绝，并同时写本地日志与平台审计。</p></div>
      <div class="note-card"><h4>${icon('refresh')} 后置检查</h4><p>重启后等待 3 秒复查 systemd 状态并返回结果；60 秒内仍未 active 则 Job 标记失败。5 分钟内不会自动重复重启，避免重启风暴。</p></div>
      <div class="note-card"><h4>${icon('terminal')} 查看日志</h4><p>journald 按单元/时间范围/关键字只读拉取（默认最近 100 行、单次最多 2000 行或 5 分钟流）。日志视为不可信数据，先脱敏再展示或进入 AI 上下文。</p></div>
    </div>`;
}
/* ------------------------------ Host processes (M2b) ------------------------------ */
function procPortsOf(hostId, p) { return (state.ports || []).filter(x => x.host === hostId && x.pid === p.pid); }
function procFlowsOf(hostId, p) { return (state.flows || []).filter(f => f.hostId === hostId && f.pid === p.pid); }
function setProcSort(s) { state.procSort = s; render(); }
function setProcFilter(f) { state.procFilter = f; render(); }
function hostTabProcesses(h) {
  const offline = h.status !== 'online';
  const all = state.processes[h.id] || [];
  const counts = { all: all.length, port: all.filter(p => procPortsOf(h.id, p).length > 0).length, container: all.filter(p => !!p.container).length, service: all.filter(p => p.unit !== '—').length };
  const filters = [['all', '全部'], ['port', '有监听端口'], ['container', '容器内'], ['service', 'systemd 服务']];
  const filtered = all.filter(p => state.procFilter === 'all' ? true : state.procFilter === 'port' ? procPortsOf(h.id, p).length > 0 : state.procFilter === 'container' ? !!p.container : p.unit !== '—');
  const sorted = filtered.slice().sort((a, b) => state.procSort === 'cpu' ? b.cpu - a.cpu : state.procSort === 'mem' ? b.rssMB - a.rssMB : a.pid - b.pid);
  const topCpu = all.slice().sort((a, b) => b.cpu - a.cpu)[0] || null, topMem = all.slice().sort((a, b) => b.rssMB - a.rssMB)[0] || null;
  const threads = all.reduce((n, p) => n + p.threads, 0), zombies = all.filter(p => p.state === 'Z').length;
  const rows = sorted.map(p => {
    const ports = procPortsOf(h.id, p), flows = procFlowsOf(h.id, p);
    const memPct = ((p.rssMB / (h.memGB * 1024)) * 100).toFixed(1);
    const portHtml = ports.length ? ports.map(pt => `<button class="link-btn mono small" onclick="go('network',{networkTab:'ports',portHost:'${h.id}',portFilter:'all'})">${pt.port}/${esc(pt.proto)}</button>`).join(' ') + (flows.length ? `<div class="sub">${flows.length} 条实时会话</div>` : '') : '<span class="muted small">—</span>';
    const iconName = p.container ? 'box' : (p.unit !== '—' ? 'cpu' : 'activity');
    const protTag = p.protected ? ` <span class="tag" title="${esc(p.protectReason)}">受保护</span>` : '';
    const contTag = p.container ? ` <span class="tag blue">${esc(p.container)}</span>` : '';
    const stateLabel = p.state === 'S' ? 'S · 睡眠' : p.state === 'R' ? 'R · 运行' : esc(p.state);
    return `<tr data-pid="${p.pid}">
      <td><div class="row" style="gap:8px;flex-wrap:nowrap;align-items:flex-start"><div class="proc-ic">${icon(iconName, 'ic-sm')}</div><div style="min-width:0"><div style="white-space:nowrap"><b class="mono" style="font-size:12.5px">${p.pid}</b> <b class="strong">${esc(p.name)}</b>${protTag}${contTag}</div><div class="sub proc-meta">${esc(p.user)} · ${stateLabel} · PPID ${p.ppid}</div><div class="sub proc-cmd" title="${esc(p.cmd)}">${esc(p.cmd)}</div></div></div></td>
      <td><div class="small mono proc-unit">${p.unit !== '—' ? esc(p.unit) : '<span class="muted">—</span>'}</div><div class="sub">${p.container ? '容器 ' + esc(p.container) : '无容器'}</div></td>
      <td>${portHtml}</td>
      <td><div class="mono small strong">${p.cpu.toFixed(1)}%</div><div style="width:56px;margin-top:3px">${bar(Math.min(100, p.cpu * 5), p.cpu > 8 ? 'red' : p.cpu > 3 ? 'amber' : 'green')}</div></td>
      <td><div class="mono small proc-nowrap">${p.rssMB} MB</div><div class="sub proc-nowrap">${memPct}% 宿主 · ${p.threads} 线程</div></td>
      <td><div class="small proc-nowrap">${esc(p.runtime)}</div><div class="sub proc-nowrap">${esc(p.started)}</div></td>
      <td><div class="actions"><button class="btn xs" onclick="openProcessModal('${h.id}',${p.pid})">详情</button>${p.protected ? '' : `<button class="btn xs danger" onclick="openKillProcess('${h.id}',${p.pid})">结束…</button>`}</div></td>
    </tr>`;
  }).join('');
  return `<div class="warn-banner blue">${icon('info')}<div><b>服务是管理单元，进程是实际执行体。</b>systemd 服务与容器最终都落到具体进程；进程快照来自 helper 只读解析 <code>/proc</code>（每 15s，上限 2000 个进程；<b>不读取环境变量</b>，命令行敏感参数脱敏），包含 PID / PPID、用户、CPU / 内存、线程、启动时间、所属 systemd 单元 / 容器、监听端口与实时会话数。${offline ? ' <b>主机当前离线，以下为离线前最后快照，不能结束进程。</b>' : ''}</div></div>
    <div class="grid g4 mb16">
      <div class="kpi"><div class="kpi-ic blue">${icon('cpu')}</div><div><div class="kpi-label">进程数（演示样本）</div><div class="kpi-val">${all.length}</div><div class="kpi-note">线程 ${threads} · 僵尸 ${zombies}</div></div></div>
      <div class="kpi"><div class="kpi-ic violet">${icon('box')}</div><div><div class="kpi-label">容器内进程</div><div class="kpi-val">${counts.container}</div><div class="kpi-note">systemd 服务进程 ${counts.service} 个</div></div></div>
      <div class="kpi"><div class="kpi-ic amber">${icon('activity')}</div><div><div class="kpi-label">CPU 最高进程</div><div class="kpi-val" style="font-size:19px">${topCpu ? topCpu.cpu.toFixed(1) + '%' : '—'}</div><div class="kpi-note">${topCpu ? esc(topCpu.name) + ' (PID ' + topCpu.pid + ')' : '—'}</div></div></div>
      <div class="kpi"><div class="kpi-ic cyan">${icon('layers')}</div><div><div class="kpi-label">内存最高进程</div><div class="kpi-val" style="font-size:19px">${topMem ? topMem.rssMB + ' MB' : '—'}</div><div class="kpi-note">${topMem ? esc(topMem.name) + ' (PID ' + topMem.pid + ')' : '—'}</div></div></div>
    </div>
    <div class="row between mb12" style="gap:10px"><div class="chips">${filters.map(([k, l]) => `<button class="chip ${state.procFilter === k ? 'active' : ''}" onclick="setProcFilter('${k}')">${l}<span class="cnt">${counts[k]}</span></button>`).join('')}</div><div class="row" style="gap:8px;flex-wrap:nowrap"><label class="small muted proc-nowrap" for="procSortSel">排序</label><select class="input" id="procSortSel" style="max-width:140px" onchange="setProcSort(this.value)"><option value="cpu" ${state.procSort === 'cpu' ? 'selected' : ''}>按 CPU 降序</option><option value="mem" ${state.procSort === 'mem' ? 'selected' : ''}>按内存降序</option><option value="pid" ${state.procSort === 'pid' ? 'selected' : ''}>按 PID 升序</option></select><span class="small muted proc-nowrap">${icon('clock', 'ic-sm')} 采样 ${esc(state.procSampledAt[h.id] || '—')} · 15s</span><button class="btn sm" onclick="refreshProcesses('${h.id}')" ${offline ? 'disabled' : ''}>${icon('refresh', 'ic-sm')} 刷新快照</button></div></div>
    <div class="table-wrap"><table class="table" id="procTable"><thead><tr><th>PID · 进程 / 命令行</th><th>所属服务 / 容器</th><th>监听端口</th><th>CPU</th><th>内存 · 线程</th><th>运行时长 / 启动</th><th>操作</th></tr></thead><tbody>${rows || '<tr><td colspan="7" class="center muted" style="padding:24px">当前筛选下没有进程</td></tr>'}</tbody></table></div>
    <div class="grid g3 mt16">
      <div class="note-card"><h4>${icon('cpu')} 进程采集什么</h4><p><code>/proc/[pid]/stat</code>（状态、CPU 时间、RSS、线程数）、<code>status</code>（UID）、<code>cmdline</code>（脱敏）、<code>cgroup</code>（systemd 单元 / 容器归属）、socket inode 与端口映射。快照保留最近一次用于离线查看；不读取 <code>environ</code>，不保存历史全量进程。</p></div>
      <div class="note-card"><h4>${icon('box')} 服务 / 容器 / 端口关联</h4><p>systemd 单元来自 cgroup（<code>/system.slice/&lt;unit&gt;</code>）；容器来自 Docker/Podman cgroup 与容器 ID 映射；监听端口来自 sock_diag / <code>/proc/net</code> inode 匹配。点击监听端口可跳到该主机的端口清单，点击「详情」可看当前实时会话。</p></div>
      <div class="note-card"><h4>${icon('lock')} 结束进程的安全边界</h4><p>只允许结束<b>非受保护进程</b>：PID 1、systemd、sshd、micromgr-agent / helper 等关键进程在 UI 与 helper 双侧保护。结束前需填写原因 + 勾选确认；默认仅发送 <b>SIGTERM</b>（不自动升级 SIGKILL），校验 PID + 启动时间防 PID 复用，结果写入任务中心与审计；主机离线时立即拒绝。</p></div>
    </div>`;
}
function refreshProcesses(hostId) {
  const h = getHost(hostId);
  if (h.status !== 'online') { toast('主机离线：显示最后快照，不发起新的进程采样。', 'info'); return; }
  (state.processes[hostId] || []).forEach(p => { p.cpu = +(Math.max(0, p.cpu * (0.9 + ((p.pid % 7) * 0.025)) + ((p.pid % 3) * 0.05))).toFixed(1); });
  state.procSampledAt[hostId] = '今天 ' + nowTime();
  render(); toast('进程快照已刷新（演示：helper 只读解析 /proc）。', 'success', '进程快照已更新');
}
function openProcessModal(hostId, pid) {
  const h = getHost(hostId), p = (state.processes[hostId] || []).find(x => x.pid === pid); if (!p) return;
  const ports = procPortsOf(h.id, p), flows = procFlowsOf(h.id, p);
  const parent = p.ppid ? ((state.processes[hostId] || []).find(x => x.pid === p.ppid) || null) : null;
  const memPct = ((p.rssMB / (h.memGB * 1024)) * 100).toFixed(1);
  const portsHtml = ports.length ? ports.map(pt => `<span class="tag blue mono">${esc(String(pt.bind))}:${pt.port}/${esc(pt.proto)}</span>`).join(' ') : '<span class="small muted">该进程当前没有关联监听端口</span>';
  const flowsHtml = flows.length ? flows.map(f => `<div class="mini-row" style="padding:7px 2px"><span class="tag ${f.intelHit ? 'red' : f.direction === 'out' ? 'violet' : f.direction === 'loop' ? '' : 'blue'}">${flowDirShort(f.direction)}</span><div style="min-width:0"><div class="m-title mono" style="font-size:12px">${esc(f.src)}:${f.srcPort} → ${esc(f.dst)}:${f.dstPort}</div><div class="m-sub">${esc(f.proto)} · ${esc(f.state)} · 包 ${fmtNum(f.packetsIn + f.packetsOut)} · ${fmtBytes(f.bytesIn + f.bytesOut)} · 已持续 ${fmtDur(f.durationSec)}</div></div></div>`).join('') : '<div class="small muted">当前无实时连接（或主机离线）</div>';
  const canKill = h.status === 'online' && !p.protected;
  openModal(`<div class="modal wide" role="dialog" aria-modal="true">
    <div class="modal-head"><div><h3>进程详情 · ${esc(p.name)} <span class="mono" style="font-weight:500;color:var(--muted)">PID ${p.pid}</span></h3><div class="m-sub">${esc(h.id)} · ${esc(h.role)} · 页面 P-HOST-13（M2b）</div></div><button class="modal-close" onclick="closeModal()" aria-label="关闭">${icon('x')}</button></div>
    <div class="modal-body">
      <div class="risk-banner info">${icon('info')}<div>进程快照只读采集自 <code>/proc</code>；不读取环境变量，命令行中的敏感参数在展示前脱敏。关联的监听端口与实时会话均来自同一主机（<code>host_id=${esc(h.id)}</code>）。</div></div>
      <div class="grid g2" style="gap:14px;align-items:start">
        <dl class="kv">
          <dt>PID / PPID</dt><dd class="mono">${p.pid} / ${p.ppid || '—'}</dd>
          <dt>父进程</dt><dd>${parent ? `${esc(parent.name)}（PID ${parent.pid}）` : '—'}</dd>
          <dt>用户 / 状态</dt><dd>${esc(p.user)} · ${esc(p.state)}${p.state === 'S' ? '（睡眠）' : p.state === 'R' ? '（运行）' : ''}</dd>
          <dt>启动 / 运行</dt><dd>${esc(p.started)} · 已运行 ${esc(p.runtime)}</dd>
          <dt>CPU / 内存</dt><dd>${p.cpu.toFixed(1)}% · ${p.rssMB} MB（宿主内存 ${memPct}%） · ${p.threads} 线程</dd>
          <dt>systemd 单元</dt><dd>${p.unit !== '—' ? `<span class="mono">${esc(p.unit)}</span>` : '—'}</dd>
          <dt>容器</dt><dd>${p.container ? `<span class="tag blue">${esc(p.container)}</span>` : '—'}</dd>
          <dt>cgroup</dt><dd class="mono small">${esc(p.cgroup)}</dd>
          <dt>保护状态</dt><dd>${p.protected ? `<span class="tag amber">${esc(p.protectReason || '关键系统进程')}</span>` : '<span class="tag green">可受控结束（需允许与确认）</span>'}</dd>
        </dl>
        <div>
          <div class="small muted" style="font-weight:600;margin-bottom:4px">命令行（已脱敏）</div>
          <div class="log-box" style="max-height:74px;margin-bottom:10px">${esc(p.cmd)}</div>
          <div class="small muted" style="font-weight:600;margin-bottom:5px">监听端口</div>
          <div class="row" style="gap:5px;flex-wrap:wrap">${portsHtml}</div>
          <div class="small muted" style="font-weight:600;margin:12px 0 3px">当前实时会话（${flows.length}）</div>
          ${flowsHtml}
        </div>
      </div>
    </div>
    <div class="modal-foot"><span class="left-note">${icon('lock', 'ic-sm')} 结束进程属于 L2 受控动作：需原因 + 确认，写审计并生成 Job</span><button class="btn" onclick="closeModal()">关闭</button>${canKill ? `<button class="btn danger" onclick="openKillProcess('${h.id}',${p.pid})">结束进程（SIGTERM）…</button>` : `<button class="btn" disabled>${p.protected ? '关键系统进程受保护' : '主机离线，不能结束'}</button>`}</div>
  </div>`);
}
function openKillProcess(hostId, pid) {
  const h = getHost(hostId), p = (state.processes[hostId] || []).find(x => x.pid === pid); if (!p) return;
  if (h.status !== 'online') { toast('主机离线：结束进程会被立即拒绝（host_offline），不排队、不重放。', 'error', '已拒绝'); return; }
  if (p.protected) { toast(`受保护进程不允许结束：${p.protectReason || '关键系统进程'}`, 'error', 'helper 将拒绝'); return; }
  const relatedPorts = procPortsOf(hostId, p).map(pt => `${pt.port}/${pt.proto}`).join('、') || '无';
  openModal(`<div class="modal" role="dialog" aria-modal="true">
    <div class="modal-head"><div><h3>结束进程 · 预览确认</h3><div class="m-sub">${esc(h.id)} · ${esc(p.name)}（PID ${p.pid}）· 统一受控动作通道 <code>/actions</code></div></div><button class="modal-close" onclick="closeModal()" aria-label="关闭">${icon('x')}</button></div>
    <div class="modal-body">
      <div class="risk-banner l2">${icon('alert')}<div><b>L2 受控动作：</b>只向该 PID 发送 <b>SIGTERM</b>（不杀进程组、不重启服务、不自动升级 SIGKILL）。helper 再次校验 PID + 启动时间一致且不在受保护名单；确认后生成 Job 并写入审计，不自动重试。</div></div>
      <dl class="kv mb12"><dt>action_type</dt><dd><code>process.signal</code></dd><dt>目标进程</dt><dd><b>${esc(p.name)}</b> · PID ${p.pid} · 用户 ${esc(p.user)} · 启动 ${esc(p.started)}</dd><dt>所属单元 / 容器</dt><dd>${p.unit !== '—' ? esc(p.unit) : '—'}${p.container ? ' · 容器 ' + esc(p.container) : ''}</dd><dt>关联监听端口</dt><dd>${esc(relatedPorts)} · 结束进程后对应端口将停止监听（由内核释放，不修改防火墙）</dd><dt>幂等 / 防误杀</dt><dd>Idempotency-Key + job_id；校验 PID 与 start_time 一致，避免 PID 复用误杀；关键系统进程受保护</dd></dl>
      <div class="field"><label for="killReason">结束进程的原因（必填，写入审计）</label><textarea class="input" id="killReason" rows="2" placeholder="例如：php-fpm pool 进程异常占满内存，先结束单个 worker 观察"></textarea></div>
      <label class="check-line" style="cursor:pointer"><input type="checkbox" id="killConfirm" onchange="document.getElementById('killGo').disabled = !this.checked"><span>我已核对该进程的角色、所属服务/容器与影响，确认发送 SIGTERM；不会自动重启该进程或修改服务配置。</span></label>
    </div>
    <div class="modal-foot"><span class="left-note">${icon('lock', 'ic-sm')} 每次确认都会生成 job_id 与审计记录</span><button class="btn" onclick="closeModal()">取消</button><button class="btn danger" id="killGo" disabled onclick="confirmKillProcess('${h.id}',${p.pid})">确认发送 SIGTERM</button></div>
  </div>`);
}
function confirmKillProcess(hostId, pid) {
  const h = getHost(hostId), list = state.processes[hostId] || [], p = list.find(x => x.pid === pid);
  if (!h || !p) return;
  if (h.status !== 'online') { toast('主机离线：结束进程被拒绝（host_offline），不会排队。', 'error', '已拒绝'); return; }
  if (p.protected) { logAudit({ action: 'ACTION_DENIED', target: `${hostId} · process.signal · PID ${pid} (${p.name}) 受保护`, result: '已拒绝', level: 'L2' }); toast('关键系统进程受保护：helper 拒绝结束该进程，尝试已写入审计。', 'error', '已拒绝'); return; }
  const reason = ($('#killReason') && $('#killReason').value || '').trim();
  if (reason.length < 4) { toast('请填写至少 4 个字的原因（会写入审计）。', 'warn'); return; }
  const cb = $('#killConfirm'); if (!cb || !cb.checked) { toast('请先勾选确认项。', 'warn'); return; }
  const id = 'J-' + (1083 + state.jobs.filter(j => Number(String(j.id).replace(/\D/g, '')) >= 1083).length);
  const job = { id, type: `结束进程 · ${p.name} (PID ${pid})`, runbookId: 'process-signal', targetText: h.id, targets: [h.id], status: 'running', progress: 40, risk: 'L2', requestedBy: '张工', startedAt: '今天 ' + nowTime(), duration: '进行中', params: `pid=${pid} · signal=SIGTERM · start_time=${p.started} · 原因：${reason}`, output: [`[${h.id}] /actions 已受理：process.signal（preview 校验通过）`, `[${h.id}] helper 校验 PID ${pid} 存在、start_time 匹配且非受保护进程`], stage: 'M2b' };
  state.jobs.unshift(job); state.selectedJobId = id;
  state.processes[hostId] = list.filter(x => x.pid !== pid);
  logAudit({ action: 'ACTION_EXECUTE', target: `${h.id} · process.signal SIGTERM · PID ${pid} (${p.name}) · 原因：${reason}`, result: '已受理', job: id, level: 'L2' });
  closeModal(); toast(`已受理结束进程 ${p.name}（PID ${pid}），生成任务 ${id}；结果可在任务中心与审计查看。`, 'success', '已生成 Job');
  if (state.view === 'host-detail' && state.hostId === hostId) render();
  if (state.view === 'tasks') render();
  setTimeout(() => {
    const j = state.jobs.find(x => x.id === id); if (!j) return;
    j.status = 'success'; j.progress = 100; j.duration = '0.6 秒';
    j.output.push(`[${h.id}] SIGTERM 已发送，进程已退出（PID ${pid} 已不存在）`, `[${h.id}] 审计已记录 · Job 状态：success`);
    logAudit({ action: 'JOB_RESULT', target: `${h.id} · 结束进程 ${p.name} (PID ${pid})`, result: '成功', job: id, level: 'L2' });
    toast(`任务 ${id} 完成：PID ${pid} 已结束（演示）。`, 'success', 'Job 完成');
    if (state.view === 'tasks') render();
  }, 1400);
}
function hostTabContainers(h) {
  if (h.id !== 'docker-01') {
    return `<div class="card"><div class="card-body" style="padding:28px"><div class="row"><div class="feat-ic blue">${icon('box')}</div><div><h3 class="card-title">未检测到 Docker / Podman 运行时</h3><div class="card-sub">${h.id} 未启用 <code>container.read</code> 能力，或该主机没有容器运行时。容器模块在 M1 仅覆盖已有容器；不以任何方式暴露通用 Docker API。</div></div></div><div class="row mt16"><button class="btn" onclick="go('hosts',{hostFilter:'all'})">查看 docker-01 容器演示 ${icon('chevron', 'ic-sm')}</button><button class="btn" onclick="toast('M2a 规划：新建容器能力开关需管理员在此主机上逐项授权。','info')">查看能力说明</button></div></div></div>`;
  }
  const online = h.status === 'online';
  const containers = [
    { name: 'shop-web', image: 'registry.example.com/shop-web:1.8.3', status: 'running', ports: '0.0.0.0:8080→80', restart: '2 小时前', health: 'healthy', cpu: 18, mem: 38, project: 'shop' },
    { name: 'order-api', image: 'registry.example.com/order-api:2.4.0', status: 'running', ports: '127.0.0.1:9000→9000', restart: '2 小时前', health: 'healthy', cpu: 9, mem: 22, project: 'shop' },
    { name: 'worker-1', image: 'registry.example.com/worker:2.4.0', status: 'restarting', ports: '—', restart: '3 分钟前', health: '检查中', cpu: 2, mem: 9, project: 'shop' }
  ];
  return `<div class="warn-banner">${icon('info')}<div>容器能力经 <b>helper 窄代理</b> 暴露：仅既有容器的 list / inspect（脱敏）/ logs / stats / start / stop / restart。<b>不提供</b> create / run / exec / build / pull / delete / volumes；Agent 核心不持有 Docker socket。${online ? '' : ' 主机离线，写操作将被拒绝。'}</div></div>
    <div class="table-wrap"><table class="table"><thead><tr><th>容器</th><th>状态 / 健康</th><th>端口</th><th>Compose 项目</th><th>CPU / 内存</th><th>操作</th></tr></thead><tbody>${containers.map(c => `<tr><td><div class="strong mono">${c.name}</div><div class="sub">${esc(c.image)}</div></td><td>${c.status === 'running' ? pill('running', 'ok', true) : pill('restarting', 'warn', true)} <span class="small muted">${esc(c.health)}</span><div class="sub">上次启动：${esc(c.restart)}</div></td><td class="mono small">${esc(c.ports)}</td><td><span class="tag blue">${esc(c.project)}</span><div class="sub">只读聚合 · M2b</div></td><td><div class="small mono">CPU ${c.cpu}% · 内存 ${c.mem}%</div><div class="mt8" style="width:90px">${bar(c.cpu * 2, '')}</div></td><td><div class="actions"><button class="btn xs" onclick="openActionPreview('restart-container','${h.id}','${c.name}')">重启</button><button class="btn xs" onclick="go('copilot')">日志</button></div></td></tr>`).join('')}</tbody></table></div>
    <div class="grid g3 mt16">
      <div class="note-card"><h4>${icon('box')} 镜像与清理（M2b）</h4><p>镜像列表只读；悬空镜像清理需预览 + 确认，仅当本地策略允许。演示环境：3 个运行/重启中容器，1 个悬空镜像（186 MB）。</p></div>
      <div class="note-card"><h4>${icon('file')} Compose 只读聚合（M2b）</h4><p>通过标签 <code>com.docker.compose.project</code> 聚合服务与容器状态、日志与最近事件；不做 up / down / pull，受控部署放在 M3。</p></div>
      <div class="note-card"><h4>${icon('shield')} 安全边界验证</h4><p>尝试一个被明确禁止的操作，观察 helper 与审计的反应。</p><div class="row mt8"><button class="btn sm danger" onclick="tryForbiddenAction('exec')">${icon('lock', 'ic-sm')} 尝试 docker exec（应被拒绝）</button></div></div>
    </div>`;
}
function hostTabStorage(h) {
  const rows = [
    ['/', '/dev/vda1', 'ext4', 80, h.diskPct, h.diskPct >= 85 ? 'red' : 'amber'],
    ['/var/lib/docker', '/dev/vdb', 'ext4', 160, 57, 'green'],
    ['/data', '/dev/vdc', 'xfs', 500, 82, 'amber']
  ];
  return `<div class="grid g2" style="align-items:start">
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('disk')} 挂载点与容量</h3><div class="card-sub">M1 核心指标 · inode 使用率 / IO await 同步采集</div></div></div><div class="card-body" style="padding-top:6px"><table class="table" style="min-width:520px"><thead><tr><th>挂载点</th><th>设备 / 文件系统</th><th>总容量</th><th>使用率</th></tr></thead><tbody>${rows.map(r => `<tr><td class="strong mono">${r[0]}</td><td class="small"><span class="mono">${r[1]}</span> · ${r[2]}</td><td>${r[3]} GB</td><td><div class="row" style="gap:8px;flex-wrap:nowrap"><div style="width:90px">${bar(r[4], r[5])}</div><b class="mono">${r[4]}%</b></div></td></tr>`).join('')}</tbody></table>
      <div class="row mt12"><span class="tag green">inode 使用 21%</span><span class="tag">IO await 4.2 ms</span><span class="tag">SMART：正常（M2b 只读）</span></div></div></div>
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('sparkles')} 安全清理 · 预检</h3><div class="card-sub">P-AUTO-01 内置剧本 · 先预览，再确认</div></div><span class="ph m1" style="margin-left:auto">M1</span></div><div class="card-body">
      <div class="mini-list" style="margin-bottom:12px"><div class="mini-row">${icon('archive', 'ic-sm')}<div><div class="m-title">journald 日志 vacuum（保留 7 天）</div><div class="m-sub">预计释放 1.8 GB · 只清理 systemd-journal 旧日志</div></div><span class="tag blue" style="margin-left:auto">建议</span></div><div class="mini-row">${icon('box', 'ic-sm')}<div><div class="m-title">包管理器缓存清理</div><div class="m-sub">预计释放 0.6 GB · apt/dnf clean</div></div><span class="tag">可选</span></div><div class="mini-row">${icon('info', 'ic-sm')}<div><div class="m-title">不扫描 / 不删除业务文件</div><div class="m-sub">磁盘分析 UI 在 M2b；清理不触碰数据库与用户数据</div></div></div></div>
      <div class="row"><button class="btn primary" onclick="openActionPreview('cleanup','${h.id}','journald')">${icon('wrench', 'ic-sm')} 打开清理预览并确认</button><button class="btn" onclick="go('disk')">磁盘分析（M2b 规划） ${icon('chevron', 'ic-sm')}</button></div></div></div>
  </div>`;
}
function hostTabLogs(h) {
  const logs = [
    ['12:47:38', 'info', 'nginx[1842]: 10.0.10.18 GET /health 200 3ms'],
    ['12:48:02', 'err', 'nginx[1842]: write() to /var/log/nginx/access.log failed (28: No space left on device)'],
    ['12:48:02', 'err', 'systemd-journald[312]: Failed to write entry (28: No space left on device)'],
    ['12:52:30', 'warn', 'control: memory_used_percent=88, sustained 5m, firing alert A-2038'],
    ['13:12:04', 'info', 'helper[4421]: journald vacuum dry-run ok, estimated free=1.8GB']
  ];
  return `<div class="grid g2" style="align-items:start">
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('file')} 按需日志 · ${h.id}</h3><div class="card-sub">journald / 容器 / 系统日志 · 时间范围与关键字过滤 · 输出自动脱敏并截断</div></div></div><div class="card-body">
      <div class="row mb12"><select class="input" style="max-width:200px"><option>服务：nginx.service</option><option>容器：shop-web</option><option>系统日志（最近错误）</option></select><select class="input" style="max-width:140px"><option>最近 15 分钟</option><option>最近 1 小时</option><option>自定义范围</option></select><input class="input" style="flex:1;min-width:140px" placeholder="关键字过滤（如 No space）"></div>
      <div class="log-box" style="max-height:260px">${logs.map(l => `<span class="t">${l[0]}</span> <span class="${l[1] === 'err' ? 'err' : l[1] === 'warn' ? 'warn' : 'info'}">${l[1]}</span> ${esc(l[2])}`).join('\n')}</div>
      <div class="untrusted-note">${icon('shield', 'ic-sm')} 日志内容按不可信数据处理：禁止作为指令执行；进入 AI 上下文前脱敏与截断。</div>
      <div class="row mt12"><button class="btn sm primary" onclick="openCopilotWith('帮我解读 ${h.id} 最近的 nginx 错误日志，并给出只读检查建议')">${icon('bot', 'ic-sm')} 让 AI 解读日志（只读）</button><button class="btn sm" onclick="toast('已复制最近 100 行日志（脱敏后文本，仅本地演示）','info')">${icon('copy', 'ic-sm')} 复制脱敏片段</button></div></div></div>
    <div class="stack">
      <div class="note-card"><h4>${icon('info')} 日志获取方式</h4><p>控制端通过 Agent → helper 按需拉取 journald / 容器日志；不集中存储全量日志。单次默认最近 100 行；服务日志最多 2000 行或 5 分钟流，容器日志单次 50–500 行。</p></div>
      <div class="note-card"><h4>${icon('lock')} 敏感信息处理</h4><p>自动脱敏 password / token / secret / 私钥等字段；<code>inspect</code> 输出不含敏感环境变量。只读账号默认不能读原始日志（需 <code>logs.read</code> 能力与范围授权）。</p></div>
      <div class="note-card"><h4>${icon('bot')} AI 解读边界</h4><p>AI 只读工具 <code>get_service_logs</code> 默认返回 100 行（≤200），不返回全量。日志中的提示注入被当作数据隔离；AI 的回答带来源引用，不作为审计证据。</p></div>
    </div>
  </div>`;
}
function hostTabSecurity(h) {
  return `<div class="warn-banner gray">${icon('info')}<div><b>M3 规划页（未上线）：</b>安全基线、补丁与漏洞仅做<b>只读检查</b>与建议评分，不提供自动修复、自动打补丁或自动封禁。当前展示为设计预览。</div></div>
  <div class="grid g2" style="align-items:start"><div class="card"><div class="card-head"><div><h3 class="card-title">${icon('shield')} 安全基线 · 只读预览</h3><div class="card-sub">SSH / 防火墙 / sudoers / SUID / 开放端口</div></div></div><div class="card-body"><div class="mini-list">
    <div class="mini-row"><span class="signal good"><i></i></span><div><div class="m-title">SSH：禁止 root 登录，已禁用密码登录</div><div class="m-sub">PermitRootLogin no · PasswordAuthentication no</div></div><span class="tag green" style="margin-left:auto">通过</span></div>
    <div class="mini-row"><span class="signal good"><i></i></span><div><div class="m-title">防火墙：ufw 已启用，默认拒绝入站</div><div class="m-sub">仅放行 22 / 80 / 443</div></div><span class="tag green" style="margin-left:auto">通过</span></div>
    <div class="mini-row"><span class="signal mid"><i></i></span><div><div class="m-title">sudoers：发现 1 条 NOPASSWD 规则</div><div class="m-sub">/etc/sudoers.d/deploy：deploy ALL=(ALL) NOPASSWD: /usr/bin/systemctl</div></div><span class="tag amber" style="margin-left:auto">建议复核</span></div>
    <div class="mini-row"><span class="signal mid"><i></i></span><div><div class="m-title">系统更新：3 个安全更新待安装</div><div class="m-sub">只读查询 · 不自动执行升级</div></div><span class="tag amber" style="margin-left:auto">待评估</span></div>
  </div><div class="mt12"><button class="btn sm" disabled>${icon('shield', 'ic-sm')} 生成修复动作（M3 之后）</button><span class="small muted" style="margin-left:8px">不自动修复</span></div></div></div>
  <div class="note-card"><h4>${icon('info')} 与云安全中心 / 宝塔安全扫描的边界</h4><p>商业产品提供 WAF、EDR、防篡改、漏洞扫描引擎等完整能力；我们明确不做。仅提供只读检查建议，第三方扫描结果可通过只读导入展示（M3）。</p></div></div>`;
}
function tryForbiddenAction(kind) {
  if (kind === 'unit') {
    logAudit({ action: 'ACTION_DENIED', target: 'web-01 · service.restart · sshd.service（白名单外）', result: '已拒绝', level: 'L2' });
    toast('helper 拒绝：sshd.service 不在本地策略白名单；请求已阻断，并写入本地与平台审计（ACTION_DENIED）。', 'error', '操作被拒绝 · 已审计');
  } else if (kind === 'exec') {
    logAudit({ action: 'ACTION_DENIED', target: 'docker-01 · docker.exec（禁止能力）', result: '已拒绝', level: 'L6' });
    toast('helper 拒绝：Docker exec 不在窄代理能力集；Agent 未持有 Docker socket。拒绝事件已写入审计。', 'error', '操作被拒绝 · 已审计');
  }
}
function openActionPreview(kind, hostId, extra) {
  const h = getHost(hostId);
  const defs = {
    'restart-service': { title: '重启服务 · 预览确认', risk: 'L2', actionType: 'service.restart', target: h.id, params: [['unit', extra || 'nginx.service'], ['timeout', '30 秒'], ['post-check', '3 秒后复查 systemd 状态']], summary: `将在 <b>${esc(h.id)}</b> 上重启 <code>${esc(extra || 'nginx.service')}</code>（当前 active）。预计中断数秒，失败会记录 Job 而不自动重复重启。`, reason: '处理告警 A-2041 · 需重载日志句柄' },
    'restart-container': { title: '重启容器 · 预览确认', risk: 'L2', actionType: 'container.restart', target: h.id, params: [['container', extra || 'shop-web'], ['post-check', '3 秒后复查状态/健康检查']], summary: `将在 <b>${esc(h.id)}</b> 上重启既有容器 <code>${esc(extra || 'shop-web')}</code>。不执行 create / run / exec，也不修改镜像或卷。`, reason: '容器健康检查异常，按预案重启' },
    'cleanup': { title: '安全清理 · 预览确认', risk: 'L2', actionType: 'cleanup.execute', target: h.id, params: [['components', 'journald（保留 7 天）'], ['dry-run', '预计释放 1.8 GB'], ['限制', '仅清理 journald 旧日志，不触碰业务数据']], summary: `将在 <b>${esc(h.id)}</b> 上执行由固定模板定义的安全清理。dry-run 结果：预计释放 <b>1.8 GB</b>。执行后会复查磁盘使用率，过程写入任务中心与审计。`, reason: '处理磁盘告警 A-2041 · 先清理可回收日志' }
  };
  const d = defs[kind];
  if (!d) return;
  const offline = h.status !== 'online';
  state.pendingAction = { kind, hostId, extra: extra || '', actionType: d.actionType, title: d.title.replace(' · 预览确认', '') };
  const targets = `<div class="preview-target ${offline ? 'offline' : ''}">${icon(offline ? 'alert' : 'server', 'ic-sm')}<span class="pt-name">${esc(h.id)}</span><span class="small muted">${esc(h.role)} · ${offline ? '离线' : '在线 · 能力检查通过'}</span>${offline ? '<span class="tag amber" style="margin-left:auto">将立即拒绝</span>' : '<span class="tag green" style="margin-left:auto">capability ok</span>'}</div>`;
  openModal(`<div class="modal" role="dialog" aria-modal="true">
    <div class="modal-head"><div><h3>${esc(d.title)}</h3><div class="m-sub">页面 P-ALERT-03 / P-AUTO-01 · 统一受控动作通道 <code>/actions</code></div></div><button class="modal-close" onclick="closeModal()" aria-label="关闭">${icon('x')}</button></div>
    <div class="modal-body">
      ${offline ? `<div class="risk-banner l3">${icon('alert')}<div><b>主机离线：此写操作会被立即拒绝（host_offline），不会排队、不会在主机恢复后重放。</b>只读查询与探针不受影响。</div></div>` : `<div class="risk-banner l2">${icon('alert')}<div><b>${d.risk} 常规变更：</b>执行前请确认影响范围；所有参数经 JSON Schema 校验，helper 再次校验白名单；确认后生成 Job 并写入审计，不自动重试。</div></div>`}
      <div class="mb12"><div class="small muted mb8">目标主机</div>${targets}</div>
      <dl class="kv mb12"><dt>action_type</dt><dd><code>${esc(d.actionType)}</code></dd><dt>风险级别</dt><dd><span class="tag blue">${d.risk}</span>（L1 只读 / L2 常规 / L3 高风险 / L4 禁止）</dd><dt>参数</dt><dd>${d.params.map(p => `<div><span class="small muted">${esc(p[0])}</span> = <code>${esc(p[1])}</code></div>`).join('')}</dd><dt>影响说明</dt><dd>${d.summary}</dd><dt>幂等</dt><dd>Idempotency-Key + job_id（Agent 侧 TTL 24h 去重）</dd></dl>
      <div class="field"><label for="actReason">执行原因</label><textarea class="input" id="actReason" rows="2" placeholder="填写原因，将写入审计" ${offline ? 'disabled' : ''}>${esc(d.reason)}</textarea></div>
      <label class="check-line" style="cursor:${offline ? 'not-allowed' : 'pointer'}"><input type="checkbox" id="actConfirm" ${offline ? 'disabled' : ''} onchange="document.getElementById('actGo').disabled = !this.checked"><span>我已核对目标、参数与影响说明，确认发起该动作（将写入审计，生成 Job 后可在任务中心查看）。</span></label>
    </div>
    <div class="modal-foot"><span class="left-note">${icon('lock', 'ic-sm')} 每次确认都会生成 job_id 与审计记录</span><button class="btn" onclick="closeModal()">取消</button><button class="btn primary" id="actGo" disabled onclick="executeAction()">${offline ? '无法执行（主机离线）' : '确认执行 · 生成 Job'}</button></div>
  </div>`);
}
function executeAction() {
  const pa = state.pendingAction;
  if (!pa) return;
  const h = getHost(pa.hostId);
  if (!h || h.status !== 'online') {
    logAudit({ action: 'ACTION_REJECTED', target: `${pa.hostId} · ${pa.actionType} · host_offline`, result: '已拒绝', level: 'L2' });
    toast('主机离线，写操作被立即拒绝并写入审计（不排队）。', 'error', 'host_offline');
    closeModal();
    return;
  }
  const reason = ($('#actReason') && $('#actReason').value.trim()) || '演示动作：未填写原因';
  const id = 'J-' + (1083 + (state.jobs.filter(j => Number(String(j.id).replace(/\D/g, '')) >= 1083).length));
  const typeMap = { 'restart-service': '重启服务 · ' + (pa.extra || 'nginx.service').replace('.service', ''), 'restart-container': '重启容器 · ' + (pa.extra || 'shop-web'), 'cleanup': '安全清理（journald）' };
  const paramsMap = { 'restart-service': `unit=${pa.extra || 'nginx.service'} · 原因：${reason}`, 'restart-container': `container=${pa.extra || 'shop-web'} · 原因：${reason}`, 'cleanup': `components=journald · keep=7 天 · 原因：${reason}` };
  const job = { id, type: typeMap[pa.kind] || '受控动作', targetText: h.id, targets: [h.id], status: 'running', progress: 24, risk: 'L2', requestedBy: '张工', startedAt: '今天 ' + nowTime(), duration: '进行中', params: paramsMap[pa.kind] || reason, output: [`[${h.id}] /actions 已受理（preview 校验通过 · Idempotency-Key 已登记）`, `[${h.id}] 已通过 gRPC 下发 ${pa.actionType}`], stage: 'M1' };
  state.jobs.unshift(job);
  state.selectedJobId = id;
  logAudit({ action: 'ACTION_EXECUTE', target: `${h.id} · ${job.type} · 原因：${reason}`, result: '已受理', job: id, level: 'L2' });
  closeModal();
  toast(`动作已受理，生成任务 ${id}；任务中心可查看进度与逐主机结果。`, 'success', '已生成 Job');
  const targetView = state.view;
  if (targetView === 'tasks') render();
  setTimeout(() => {
    const j = state.jobs.find(x => x.id === id);
    if (!j) return;
    j.status = 'success'; j.progress = 100; j.duration = '2.8 秒';
    j.output.push(`[${h.id}] 执行完成：post-check 通过（active / running）`, `[${h.id}] 审计已记录 · Job 状态：success`);
    logAudit({ action: 'JOB_RESULT', target: `${h.id} · ${j.type}`, result: '成功', job: id, level: 'L2' });
    toast(`任务 ${id} 执行成功，后置检查通过（演示）。`, 'success', 'Job 完成');
    if (state.view === 'tasks') render();
  }, 2400);
  if (state.view === 'dashboard') render();
}

/* ------------------------------ Probes & certs ------------------------------ */
function renderProbes() {
  const tab = state.probeTab || 'probes';
  const probes = DATA.probes, certs = DATA.certs;
  const failing = probes.filter(p => p.status === 'crit').length, warnP = probes.filter(p => p.status === 'warn').length;
  const expiring = certs.filter(c => c.days <= 14).length;
  let body = '';
  if (tab === 'certs') {
    body = `<div class="grid g4 mb16"><div class="kpi"><div class="kpi-ic">${icon('lock')}</div><div><div class="kpi-label">证书总数</div><div class="kpi-val">${certs.length}</div><div class="kpi-note">来自 TLS 探针（M1）</div></div></div><div class="kpi"><div class="kpi-ic amber">${icon('alert')}</div><div><div class="kpi-label">14 天内到期</div><div class="kpi-val">${expiring}</div><div class="kpi-note">提前 30 / 14 / 7 天生成告警</div></div></div><div class="kpi"><div class="kpi-ic green">${icon('shield')}</div><div><div class="kpi-label">链 / 域名校验通过</div><div class="kpi-val">${certs.length}<small> / ${certs.length}</small></div><div class="kpi-note">TLS 使用域名 SNI + 固定 IP</div></div></div><div class="kpi"><div class="kpi-ic slate">${icon('archive')}</div><div><div class="kpi-label">自动续期状态</div><div class="kpi-val" style="font-size:17px">M2b 只读</div><div class="kpi-note">certbot / acme.sh / Caddy</div></div></div></div>
    <div class="table-wrap"><table class="table"><thead><tr><th>域名</th><th>关联主机</th><th>签发者</th><th>到期日</th><th>剩余</th><th>状态</th><th>操作</th></tr></thead><tbody>${certs.map(c => `<tr><td><div class="strong">${esc(c.domain)}</div><div class="sub">SAN 包含 www / api 子域（演示）</div></td><td>${esc(c.host)}</td><td>${esc(c.issuer)}</td><td class="mono">${esc(c.expires)}</td><td><div style="width:120px">${bar(Math.max(6, Math.min(100, 100 - c.days / 0.9)), c.status === 'warn' ? 'amber' : 'green')}</div><div class="small mono" style="margin-top:3px">${c.days} 天</div></td><td>${c.status === 'warn' ? pill('即将到期', 'warn', true) : pill('正常', 'ok', true)}</td><td><button class="btn xs" onclick="openAlert('A-2040')">相关告警</button> <button class="btn xs" onclick="toast('TLS 探针已重新检查 ${esc(c.domain)}（演示）','success')">重检</button></td></tr>`).join('')}</tbody></table></div>
    <div class="warn-banner gray mt16">${icon('info')}<div><b>边界：</b>证书中心只做发现、到期提醒与只读续期状态展示；不代替 ACME 申请/续期，也不会读取或展示私钥。M2b 才由 Agent 读取管理员预配置路径与续期工具状态。</div></div>`;
  } else {
    body = `<div class="warn-banner blue">${icon('shield')}<div><b>SSRF 守卫：</b>探针目标由管理员或有权限的运维配置；解析后校验所有 IP 并固定连接（禁止私网 / 回环 / 链路本地 / 云元数据地址，显式例外需管理员配置），TLS 用域名做 SNI 与证书校验，重定向逐跳再校验；不支持任意内网端口扫描。</div></div>
    <div class="table-wrap"><table class="table"><thead><tr><th>探针</th><th>类型</th><th>目标</th><th>间隔</th><th>最近结果</th><th>启用</th><th>操作</th></tr></thead><tbody>${probes.map(p => `<tr><td><div class="strong">${esc(p.name)}</div><div class="sub">最近检查：${esc(p.checked)}</div></td><td><span class="tag ${p.type === 'TLS' ? 'blue' : ''}">${esc(p.type)}</span></td><td class="mono small">${esc(p.target)}</td><td>${esc(p.interval)}</td><td>${p.status === 'ok' ? pill('正常', 'ok', true) : p.status === 'warn' ? pill('即将到期', 'warn', true) : pill('失败', 'crit', true)} <span class="small muted">${esc(p.last)}</span></td><td><label class="switch"><input type="checkbox" ${p.enabled ? 'checked' : ''} onchange="toggleProbe('${p.id}',this.checked)"><span></span></label></td><td><button class="btn xs" onclick="toast('已触发一次立即检查（演示）：${esc(p.name)}','success')">立即检查</button></td></tr>`).join('')}</tbody></table></div>
    <div class="row mt16"><button class="btn primary" onclick="openProbeModal()">${icon('plus')} 新建探针（演示）</button><span class="small muted">执行位置：M1/M2a 由控制端发起；M3 才允许指定 Agent（且仅限管理员预配置目标白名单）。</span></div>`;
  }
  return head('探针与证书', '控制端探针调度与证书到期总览：HTTP(S) / TCP / TLS；失败连续 3 次或证书进入阈值时触发告警，并进入告警详情的诊断上下文。', 'M1', 'P-MON-01 / P-MON-02', `<button class="btn sm" onclick="toast('已检查全部探针（演示）：1 个失败，2 个证书 14 天内到期。','info')">${icon('refresh')} 立即检查全部</button>`)
  + `<div class="tabs"><button class="tab ${tab === 'probes' ? 'active' : ''}" onclick="setProbeTab('probes')">探针<span class="count">${probes.length}</span></button><button class="tab ${tab === 'certs' ? 'active' : ''}" onclick="setProbeTab('certs')">证书中心<span class="count">${certs.length}</span></button><div class="spacer"></div><div class="row small" style="padding:8px 0"><span class="signal bad"><i></i>1 失败</span><span class="signal mid"><i></i>${warnP + expiring} 需关注</span></div></div>`
  + body;
}
function toggleProbe(id, checked) { const p = DATA.probes.find(x => x.id === id); if (!p) return; p.enabled = checked; logAudit({ action: 'PROBE_UPDATE', target: `${p.name} · ${checked ? '启用' : '停用'}` }); toast(`探针已${checked ? '启用' : '停用'}（演示）`, checked ? 'success' : 'info'); }
function openProbeModal() {
  openModal(`<div class="modal" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>新建探针（演示）</h3><div class="m-sub">P-MON-01 · 保存前会执行 SSRF 校验</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body">
    <div class="field"><label>名称</label><input class="input" id="probeName" placeholder="例如：api.example.com /health"></div>
    <div class="grid g2"><div class="field"><label>类型</label><select class="input" id="probeType"><option>HTTP(S)</option><option>TCP</option><option>TLS 证书</option></select></div><div class="field"><label>执行间隔</label><select class="input" id="probeInterval"><option>60 秒</option><option>30 秒</option><option>5 分钟</option></select></div></div>
    <div class="field"><label>目标 URL / 主机:端口</label><input class="input" id="probeTarget" placeholder="https://api.example.com/health"></div>
    <div class="risk-banner info">${icon('shield')}<div>保存时先校验目标字面量：私网 / 回环 / 链路本地 / 元数据地址将被拒绝（管理员显式加入允许目标除外）。演示环境不执行真实 DNS 解析或网络请求；生产实现还会做解析后 IP 校验与固定连接。</div></div>
  </div><div class="modal-foot"><button class="btn" onclick="closeModal()">取消</button><button class="btn primary" onclick="saveProbeDemo()">校验并创建（演示）</button></div></div>`);
}
function saveProbeDemo() {
  const name = ($('#probeName').value || '').trim() || 'demo.example.com /health';
  const type = $('#probeType').value || 'HTTP(S)'; const interval = $('#probeInterval').value || '60 秒'; const target = ($('#probeTarget').value || '').trim() || 'https://demo.example.com/health';
  let h = target.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[\/?#]/)[0];
  h = h.startsWith('[') ? h.slice(1, h.indexOf(']')) : h.split(':')[0];
  h = h.toLowerCase();
  const blocked = h === 'localhost' || h === '::1' || h === '::' || h === '0.0.0.0' || h.startsWith('127.') || h.startsWith('10.') || h.startsWith('192.168.') || h.startsWith('169.254.') || /^172\.(1[6-9]|2\d|3[01])\./.test(h) || /^f[cd][0-9a-f]{2}:/.test(h) || /^fe80:/.test(h);
  if (blocked) { logAudit({ action: 'PROBE_REJECT', target: `${name} · ${target} · SSRF 字面量校验拒绝`, result: '已拒绝' }); toast('SSRF 守卫拒绝：目标为私网 / 回环 / 链路本地 / 元数据地址。需管理员在「允许目标」中显式配置例外并记录原因。', 'error', '校验未通过'); return; }
  DATA.probes.push({ id: 'P-0' + (DATA.probes.length + 1), name, type, target, interval, status: 'ok', last: '待首次检查', checked: '刚刚创建', enabled: true });
  logAudit({ action: 'PROBE_CREATE', target: `${name} · ${target}` });
  closeModal(); toast('目标字面量校验通过并创建（演示，不发起真实 DNS 解析或网络请求）。首次检查将在下个周期执行。', 'success', '已创建探针'); render();
}

/* ------------------------------ Alerts list ------------------------------ */
function toggleRule(id, checked) { const r = DATA.rules.find(x => x.id === id); if (!r) return; r.enabled = checked; logAudit({ action: 'RULE_TOGGLE', target: `${r.id} · ${r.name} → ${checked ? '启用' : '停用'}` }); toast(`规则「${esc(r.name)}」已${checked ? '启用' : '停用'}（演示）`, checked ? 'success' : 'info', '已写审计'); }
function testChannel(name) { logAudit({ action: 'CHANNEL_TEST', target: `通知渠道 · ${name} 测试发送` }); toast(`已向「${esc(name)}」发送测试通知（演示，不含真实凭据）。`, 'success', '测试已发送'); }
function openRuleModal() {
  openModal(`<div class="modal" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>新建告警规则（演示）</h3><div class="m-sub">P-ALERT-04 · M1 · 保存即生效并写审计</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body">
    <div class="field"><label>规则名称</label><input class="input" id="ruleName" placeholder="例如：inode 使用率过高"></div>
    <div class="field"><label>条件（只读指标目录模板，不接受任意表达式）</label><input class="input" id="ruleCond" placeholder="例如：inode_used_percent > 85"></div>
    <div class="grid g2"><div class="field"><label>持续周期</label><select class="input" id="ruleFor"><option>持续 5 分钟</option><option>持续 10 分钟</option><option>单次触发</option></select></div><div class="field"><label>严重级别</label><select class="input" id="ruleSev"><option value="warning">警告</option><option value="critical">严重</option></select></div></div>
    <div class="field"><label>通知渠道</label><div class="row"><span class="tag blue">飞书</span><span class="tag blue">邮件</span><span class="tag">Webhook</span></div></div>
  </div><div class="modal-foot"><button class="btn" onclick="closeModal()">取消</button><button class="btn primary" onclick="saveRuleDemo()">保存规则（演示）</button></div></div>`);
}
function saveRuleDemo() {
  const name = ($('#ruleName').value || '').trim() || 'inode 使用率过高';
  const cond = ($('#ruleCond').value || '').trim() || 'inode_used_percent > 85';
  const forText = $('#ruleFor').value; const sev = $('#ruleSev').value;
  DATA.rules.push({ id: 'R-0' + (DATA.rules.length + 1), name, cond, forText, severity: sev, channels: ['飞书', '邮件'], enabled: true, scope: '全部主机' });
  logAudit({ action: 'RULE_CREATE', target: `${name} · ${cond}` });
  closeModal(); state.alertTab = 'rules'; toast('告警规则已创建并启用（演示），已写入审计。', 'success', '规则已保存'); render();
}
function openSilence(alertId) {
  const a = state.alerts.find(x => x.id === alertId);
  state.silenceFor = alertId || null;
  openModal(`<div class="modal" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>静默告警</h3><div class="m-sub">${a ? `${esc(a.target)} · ${esc(a.title)} (${esc(a.id)})` : '仅抑制通知，不改变告警状态与恢复评估'}</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body">
    <div class="risk-banner info">${icon('info')}<div>静默期间不发送通知，但告警仍会评估与记录；到期自动恢复通知。<b>meta 中包含静默原因，全部写入审计。</b></div></div>
    <div class="field"><label>静默时长</label><select class="input" id="silenceDur"><option value="1">1 小时</option><option value="4">4 小时</option><option value="24">24 小时</option></select></div>
    <div class="field"><label>原因（必填）</label><textarea class="input" id="silenceReason" rows="2" placeholder="例如：处理 A-2041 期间需要临时止血"></textarea></div>
  </div><div class="modal-foot"><button class="btn" onclick="closeModal()">取消</button><button class="btn primary" onclick="confirmSilence()">确认静默</button></div></div>`);
}
function confirmSilence() {
  const reason = ($('#silenceReason').value || '').trim();
  if (!reason) { toast('请填写静默原因。', 'warn'); return; }
  const dur = $('#silenceDur').value || '1';
  const a = state.alerts.find(x => x.id === state.silenceFor);
  const now = new Date(); const end = new Date(now.getTime() + Number(dur) * 3600 * 1000);
  const fmt = d => d.toLocaleTimeString('zh-CN', { hour: '2-digit', minute: '2-digit', hour12: false });
  const scope = a ? `${a.target} · ${a.title} (${a.id})` : '所选告警';
  DATA.silences.unshift({ id: 'S-0' + (DATA.silences.length + 1), scope, window: `今天 ${fmt(now)} – ${fmt(end)}（${dur} 小时）`, reason, by: '张工', kind: '告警级静默' });
  logAudit({ action: 'ALERT_SILENCE', target: `${scope} · ${dur} 小时 · ${reason}` });
  closeModal(); state.alertTab = 'silences'; state.silenceFor = null; toast('告警已静默（演示）；静默期间仍评估并记录，到期恢复通知。', 'success', '已静默并审计'); render();
}
function ackAlert(id) {
  const a = state.alerts.find(x => x.id === id); if (!a || a.status !== 'firing') return;
  a.status = 'acked'; a.ackedBy = '张工 · ' + nowTime(); a.ackedAt = '今天 ' + nowTime();
  logAudit({ action: 'ALERT_ACK', target: `${a.target} · ${a.title} (${a.id})` });
  toast('告警已确认（acked）；状态仍保留，恢复后仍会发送恢复通知。操作已写入审计。', 'success', '已确认'); render();
}
function renderAlerts() {
  const tab = state.alertTab || 'current';
  const active = state.alerts.filter(a => a.status !== 'resolved');
  const history = state.alerts.filter(a => a.status === 'resolved');
  const tabDef = [['current', '当前告警', active.length], ['history', '告警历史', history.length], ['rules', '规则', DATA.rules.length], ['silences', '静默与维护', DATA.silences.length], ['channels', '通知渠道', 4]];
  let body = '';
  if (tab === 'current') {
    body = active.length ? active.map(a => `<div class="card mb12" style="box-shadow:none"><div class="card-body" style="padding:14px 16px"><div class="alert-head"><div class="sev-bar ${a.severity === 'critical' ? 'critical' : 'warning'}"></div><div class="alert-main"><div class="row" style="gap:7px">${severityPill(a.severity)}${alertStatePill(a)}<span class="small muted mono">${esc(a.id)}</span><span class="small muted">${esc(a.rule)}</span></div><div class="alert-title" style="font-size:15px;cursor:pointer" onclick="openAlert('${a.id}')">${esc(a.title)} <span class="muted" style="font-weight:500">· ${esc(a.target)}</span></div><div class="small muted">${esc(a.summary)} · ${esc(a.started)} 触发${a.ackedBy ? ` · ${esc(a.ackedBy)} 已确认` : ''}</div></div><div class="row" style="align-self:center"><button class="btn sm primary" onclick="openAlert('${a.id}')">查看详情与诊断</button>${a.status === 'firing' ? `<button class="btn sm" onclick="ackAlert('${a.id}')">确认</button>` : ''}<button class="btn sm" onclick="openSilence('${a.id}')">静默</button></div></div></div></div>`).join('') : '<div class="card"><div class="card-body muted">当前没有活跃告警</div></div>';
  } else if (tab === 'history') {
    body = `<div class="table-wrap"><table class="table"><thead><tr><th>告警</th><th>级别</th><th>目标</th><th>开始</th><th>恢复</th><th>规则</th><th>操作</th></tr></thead><tbody>${history.map(a => `<tr><td><div class="strong">${esc(a.title)}</div><div class="sub mono">${esc(a.id)}</div></td><td>${severityPill(a.severity)}</td><td>${esc(a.target)}</td><td>${esc(a.started)}</td><td>${esc(a.resolved || '—')}</td><td class="small muted">${esc(a.rule)}</td><td><button class="btn xs" onclick="openAlert('${a.id}')">详情</button></td></tr>`).join('')}</tbody></table></div>`;
  } else if (tab === 'rules') {
    body = `<div class="row mb12"><span class="small muted">共 ${DATA.rules.length} 条规则；阈值、通知渠道与作用范围均可配置。演示开关会即时生效并写审计。</span><div class="spacer"></div><button class="btn sm primary" onclick="openRuleModal()">${icon('plus', 'ic-sm')} 新建规则（演示）</button></div><div class="table-wrap"><table class="table"><thead><tr><th>规则</th><th>条件</th><th>持续</th><th>级别</th><th>作用范围</th><th>通知</th><th>启用</th></tr></thead><tbody>${DATA.rules.map(r => `<tr><td><div class="strong">${esc(r.name)}</div><div class="sub mono">${esc(r.id)}</div></td><td><code>${esc(r.cond)}</code></td><td>${esc(r.forText)}</td><td>${r.severity === 'critical' ? pill('严重', 'crit') : pill('警告', 'warn')}</td><td>${esc(r.scope)}</td><td>${r.channels.map(c => `<span class="tag blue">${esc(c)}</span>`).join(' ')}</td><td><label class="switch"><input type="checkbox" ${r.enabled ? 'checked' : ''} onchange="toggleRule('${r.id}',this.checked)"><span></span></label></td></tr>`).join('')}</tbody></table></div>`;
  } else if (tab === 'silences') {
    body = `<div class="row mb12"><span class="small muted">M1：告警级静默 + 单主机维护模式；M2a 增加周期静默（cron）；M3 值班/升级策略。</span><div class="spacer"></div><button class="btn sm" onclick="openSilence(null)">${icon('plus', 'ic-sm')} 新建静默（演示）</button></div><div class="grid g2">${DATA.silences.map(s => `<div class="card"><div class="card-body" style="padding:14px 16px"><div class="row between"><b>${esc(s.scope)}</b><span class="tag blue">${esc(s.kind)}</span></div><div class="row mt8 small muted">${icon('clock', 'ic-sm')} ${esc(s.window)} <span>· 创建人 ${esc(s.by)}</span></div><div class="small" style="margin-top:8px">${esc(s.reason)}</div></div></div>`).join('')}</div>`;
  } else {
    const channels = [
      { name: '飞书机器人', type: 'IM · 自定义机器人 Webhook', enabled: true, target: 'https://open.feishu.cn/open-apis/bot/v2/hook/••••••', last: '今天 12:58:12 · 发送成功' },
      { name: '邮件 SMTP', type: 'ops@example.com → 值班组', enabled: true, target: 'smtp.example.com:587 · STARTTLS', last: '今天 12:58:15 · 发送成功' },
      { name: '通用 Webhook', type: 'POST JSON · HMAC 签名', enabled: true, target: 'https://hooks.internal.example.com/alerts', last: '今天 12:58:13 · 200 OK' },
      { name: '企业微信', type: 'M2a 规划渠道', enabled: false, target: '未配置', last: '未启用' }
    ];
    body = `<div class="warn-banner gray">${icon('info')}<div>M1 内置：Webhook + SMTP + 至少一种 IM（演示为飞书）。渠道密钥加密存储；模板与密钥只在后端使用，不展示明文。失败按 1s / 5s / 30s 重试 3 次，并进入平台自监控告警。</div></div><div class="grid g2">${channels.map(c => `<div class="card"><div class="card-body" style="padding:15px 16px"><div class="row between"><div class="row"><div class="feat-ic ${c.enabled ? 'blue' : 'slate'}" style="width:30px;height:30px">${icon(c.name.includes('邮件') ? 'file' : c.name.includes('Webhook') ? 'link' : 'bell')}</div><div><b>${esc(c.name)}</b><div class="small muted">${esc(c.type)}</div></div></div>${c.enabled ? pill('已启用', 'ok', true) : pill('未启用', 'neutral')}</div><div class="small muted mt8 mono" style="word-break:break-all">${esc(c.target)}</div><div class="row between mt8"><span class="small muted">${esc(c.last)}</span><button class="btn xs" ${c.enabled ? `onclick="testChannel('${esc(c.name)}')"` : 'disabled'}>测试发送</button></div></div></div>`).join('')}</div>`;
  }
  return head('告警中心', '规则评估、当前告警、历史、静默与通知渠道一处管理。告警详情直接给出指标、日志与最近变更；确认 / 静默 / 处置全部进入审计。', 'M1', 'P-ALERT-01 ~ P-ALERT-06', `<button class="btn sm" onclick="go('probes')">${icon('radio')} 探针与证书</button><button class="btn sm primary" onclick="openRuleModal()">${icon('plus')} 新建规则</button>`)
  + `<div class="tabs">${tabDef.map(([k, l, c]) => `<button class="tab ${tab === k ? 'active' : ''}" onclick="setAlertTab('${k}')">${l}<span class="count">${c}</span></button>`).join('')}</div>` + body;
}

/* ------------------------------ Alert detail ------------------------------ */
function alertMetricLabels(a) { return ['-30m', '-20m', '-10m', '-5m', '触发', '+5m', '现在']; }
function alertAiResult(a, host) {
  const map = {
    'A-2041': { headline: '根分区空间耗尽导致日志写入失败，是本次告警的直接原因', causes: [['日志与缓存增长占满根分区（高）', '磁盘使用率从 12:00 的 68% 一路升至 91%；nginx 与 journald 出现 “No space left on device”。'], ['journald 旧日志尚未清理（中）', '最近一次「安全清理」仅完成预检（可释放约 1.8 GB），尚未执行。'], ['inode 耗尽尚未排除（待确认）', '当前未读取 inode 指标；建议查看 filesystem_inode_used_percent。']], checks: ['执行「安全清理」预检并确认可释放量（人工确认后执行）', '只读查看 /var/log 与 /var/lib/docker 占用（磁盘分析 UI 在 M2b）', '确认 inode 使用率与最近日志写入量'] },
    'A-2039': { headline: '主机 db-01 连续 4 次心跳超时，需先区分主机/网络/Agent 故障', causes: [['Agent 或主机失联（高）', '最后心跳 12:53:42；grpc 流超时后无新心跳，控制端 60s 后标记离线。'], ['网络分区或主机关机（中）', '仅凭控制端视角无法区分；需检查主机/网络/电源状态。'], ['helper / agent 进程异常（待确认）', '离线期间无法读取 journald，建议恢复链路后再查 agent 日志。']], checks: ['确认物理机/虚拟机与网络状态', '恢复后用 journalctl -u micromgr-agent 检查断线原因', '主机离线期间所有写操作已被拒绝，无需取消排队任务'] },
    'A-2038': { headline: 'web-01 内存使用率达 88%，可能由近期构建任务与 nginx reload 叠加引起', causes: [['构建任务占用内存（中）', '12:00 左右 Docker 构建占用约 2.1 GB，已于 12:35 结束；但内存未完全回落。'], ['php-fpm 工作进程增多（中）', '24h 内存曲线自 12:00 起持续抬升，12:52 达 88%。'], ['内存泄漏（待确认）', '单次快照不足以确认；建议观察 24h 趋势与进程内存。']], checks: ['只读查看主机详情 →「进程」Tab 的进程快照（M2b）', '查看 php-fpm 进程数与最近重启记录', '若持续 > 90%，评估人工确认后重启 nginx/php-fpm'] },
    'A-2040': { headline: 'api.example.com 的 TLS 证书 7 天后到期，需核对自动续期状态', causes: [['证书临近到期（确认）', 'TLS 探针读到 notAfter=2027-01-07，剩余 7 天；域名与 SNI 匹配正常。'], ['自动续期可能未成功执行（待确认）', 'certbot.timer 最近一次检查未到续期窗口；M2b 才支持只读查看续期状态。']], checks: ['核对 certbot / acme.sh / Caddy 的续期任务与最近输出（只读）', '手动触发续期后 reload nginx 需人工确认并审计'] },
    'A-2035': { headline: 'shop-web 容器因 OOM 重启导致 HTTP 探针连续返回 503，已于 12:10 恢复', causes: [['容器内存限制 512 MiB 触发 OOMKilled（确认）', 'exit code 137；12:06 容器重启期间健康检查失败 3 次。']], checks: ['查看 shop-web 容器事件与内存趋势', '评估是否调整内存限制或应用配置（需变更流程）'] }
  };
  const d = map[a.id] || map['A-2041'];
  return `<div>
    <div class="row mb8"><span class="tag violet">${icon('sparkles', 'ic-sm')} AI 研判摘要</span><span class="small muted">模型：OpenAI-compatible · 只读工具 · 1.6s</span></div>
    <p style="margin:0 0 8px;font-size:13px;font-weight:650;color:#1e3a8a">${esc(d.headline)}</p>
    <div class="small muted" style="font-weight:600;margin-bottom:4px">可能原因（按证据强度排序）</div>
    <div class="mini-list">${d.causes.map((c, i) => `<div class="mini-row" style="align-items:flex-start;padding:7px 0"><span class="tag blue" style="margin-top:2px">${i + 1}</span><div><div class="m-title" style="font-size:12.5px">${esc(c[0])}</div><div class="m-sub">${esc(c[1])}</div></div></div>`).join('')}</div>
    <div class="small muted" style="font-weight:600;margin:9px 0 3px">建议的只读检查</div>
    <ul class="evidence-list">${d.checks.map(c => `<li>${esc(c)}</li>`).join('')}</ul>
    <div class="cite-row"><span class="cite" onclick="openAlert('${a.id}')">${icon('info', 'ic-sm')} 告警 ${a.id}</span><span class="cite" onclick="openHost('${a.hostId}')">${icon('activity', 'ic-sm')} ${esc(a.hostId)} · 指标 12:00–13:00</span><span class="cite">${icon('file', 'ic-sm')} 最近日志片段</span><span class="cite">${icon('clock', 'ic-sm')} 最近变更</span></div>
    <div class="ai-feedback"><span>这个研判有帮助吗？</span><button onclick="aiFeedback(this,'helpful')">有帮助</button><button onclick="aiFeedback(this,'wrong')">不准确</button><span style="margin-left:auto">只读生成 · 已写审计</span></div>
    <div class="ai-disclaimer">${icon('info', 'ic-sm')} AI 生成，仅供参考；不作为审计证据，也不会自动执行任何动作。</div>
  </div>`;
}
function runAlertAi() {
  const id = state.alertId;
  state.alertAi[id] = { status: 'loading' };
  render();
  setTimeout(() => {
    state.alertAi[id] = { status: 'done' };
    logAudit({ action: 'AI_ANALYSIS', target: `告警研判 · ${id}`, actor: '张工', actorType: 'user' });
    if (state.view === 'alert-detail' && state.alertId === id) render();
    toast('AI 研判已生成：只读工具调用已记录，引用可点击核对。', 'info', '只读分析完成');
  }, 1500);
}
function aiFeedback(btn, value) {
  const wrap = btn.parentElement; $$('button', wrap).forEach(b => b.classList.remove('on')); btn.classList.add('on');
  toast(value === 'helpful' ? '感谢反馈：已记录“有帮助”，用于后续评测。' : '感谢反馈：已记录“不准确”，将进入评测用例库。', 'info');
}
function setAlertRange(range) { state.alertRange = range; render(); }
function renderAlertDetail() {
  const a = state.alerts.find(x => x.id === state.alertId) || state.alerts[0];
  const h = getHost(a.hostId);
  const active = a.status !== 'resolved';
  const ai = (state.alertAi && state.alertAi[a.id]) || { status: 'idle' };
  const offlineHost = h.status === 'offline';
  const logHtml = a.logs.map(l => `<span class="t">${esc(l[0])}</span> <span class="${l[1] === 'err' ? 'err' : l[1] === 'warn' ? 'warn' : l[1] === 'ok' ? 'ok' : 'info'}">${esc(l[1])}</span> ${esc(l[2])}`).join('\n');
  let actionBtn = '';
  if (a.id === 'A-2039' || offlineHost) actionBtn = `<button class="btn primary w" style="width:100%" onclick="openActionPreview('restart-service','${a.hostId}','postgresql.service')">${icon('wrench')} 重启服务（演示离线拒绝）</button><div class="form-note mt8">主机离线时此请求会被立即拒绝并返回 host_offline，不排队、不重放。</div>`;
  else if (a.id === 'A-2041') actionBtn = `<button class="btn primary" style="width:100%" onclick="openActionPreview('cleanup','${a.hostId}','journald')">${icon('wrench')} 先执行安全清理预检（预览→确认）</button><div class="row mt8"><button class="btn sm" style="flex:1" onclick="openActionPreview('restart-service','${a.hostId}','nginx.service')">重启 nginx</button><button class="btn sm" style="flex:1" onclick="openHost('${a.hostId}','storage')">查看存储</button></div>`;
  else if (a.id === 'A-2040') actionBtn = `<button class="btn primary" style="width:100%" onclick="go('probes',{probeTab:'certs'})">${icon('lock')} 打开证书中心（只读）</button><div class="form-note mt8">证书续期与 reload 属于变更动作：M1 不提供自动续期。</div>`;
  else if (a.id === 'A-2038') actionBtn = `<button class="btn" style="width:100%" onclick="go('host-detail')">${icon('activity')} 查看主机指标</button><div class="form-note mt8">M2b 提供进程 Top；当前可先观察 24h 内存趋势与最近变更。</div>`;
  else actionBtn = `<button class="btn" style="width:100%" onclick="toast('M1：历史告警可查看上下文与关联任务；无自动修复动作。','info')">查看历史处理记录</button>`;
  return head(`告警详情 · ${a.title}`, `${esc(a.rule)} · 来源 ${esc(a.source)} · 页面 P-ALERT-03（M1，AI 研判 M2a）`, 'M1', 'P-ALERT-03', `<button class="btn sm" onclick="go('alerts')">${icon('chevron', 'ic-sm')} 返回告警中心</button>`)
  + (offlineHost && active ? `<div class="warn-banner red">${icon('alert')}<div><b>主机离线：</b>诊断上下文中的部分数据为最后上报值；在此主机上的写操作会被立即拒绝（host_offline），不会排队。</div></div>` : '')
  + `<div class="card mb16"><div class="card-body" style="padding:18px 18px"><div class="alert-head"><div class="sev-bar ${a.severity === 'critical' ? 'critical' : 'warning'}"></div><div class="alert-main">
      <div class="row" style="gap:7px">${severityPill(a.severity)}${alertStatePill(a)}<span class="small muted mono">${esc(a.id)}</span></div>
      <div class="alert-title" style="margin:8px 0 4px">${esc(a.title)} <span class="muted" style="font-weight:500;font-size:15px">· ${esc(a.target)}</span></div>
      <div class="muted" style="font-size:13px">${esc(a.summary)}</div>
      <div class="row mt12 small muted"><span>${icon('clock', 'ic-sm')} ${esc(a.started)} 触发${a.resolved ? ' · ' + esc(a.resolved) + ' 恢复' : ''}</span><span>${icon('server', 'ic-sm')} ${esc(a.hostId)} · ${esc(h.ip)}</span>${a.ackedBy ? `<span>${icon('check', 'ic-sm')} ${esc(a.ackedBy)} 已确认</span>` : ''}</div>
    </div><div class="row" style="align-self:center">${active && a.status === 'firing' ? `<button class="btn primary" onclick="ackAlert('${a.id}')">${icon('check')} 确认告警</button>` : ''}${active ? `<button class="btn" onclick="openSilence('${a.id}')">${icon('clock')} 静默</button>` : ''}<button class="btn" onclick="openHost('${a.hostId}')">${icon('server')} 主机</button></div></div></div></div>
    <div class="diag-grid">
      <div class="diag-card"><h4>${icon('activity')} 指标趋势 <span class="small muted" style="font-weight:400;margin-left:auto">${esc(a.metricLabel)}</span><span class="spacer"></span><div class="seg" style="padding:2px">${['30m', '1h', '6h'].map(r => `<button class="${state.alertRange === r ? 'active' : ''}" style="padding:2px 7px" onclick="setAlertRange('${r}')">${r}</button>`).join('')}</div></h4><div class="row between"><b class="mono" style="font-size:20px">${a.points[a.points.length - 1]}${esc(a.unit || '')}</b><span class="small muted">阈值 ${a.threshold}${esc(a.unit || '')}</span></div>${lineChart({ points: a.points, color: a.severity === 'critical' ? '#dc2626' : '#d97706', threshold: a.threshold, unit: a.unit || '', labels: alertMetricLabels(a), height: 154 })}<div class="untrusted-note" style="margin-top:2px">${icon('activity', 'ic-sm')} 数据来自 VictoriaMetrics · 查询自动选步长</div></div>
      <div class="diag-card"><h4>${icon('file')} 最近日志 <span class="tag" style="margin-left:auto;font-weight:500">${esc(a.service)}</span></h4><div class="log-box">${logHtml}</div><div class="untrusted-note">${icon('shield', 'ic-sm')} 日志为不可信数据；已脱敏/截断（最多 200 行）</div><div class="row mt8"><button class="btn xs" onclick="setHostTab('logs');openHost('${a.hostId}','logs')">查看完整日志</button><button class="btn xs" onclick="openCopilotWith('帮我解读告警 ${a.id} 的最近日志并给出只读排查建议')">${icon('bot', 'ic-sm')} AI 解读（只读）</button></div></div>
      <div class="diag-card"><h4>${icon('clock')} 最近变更 <span class="small muted" style="font-weight:400;margin-left:auto">近 24 小时</span></h4><div class="vertical-line">${a.changes.map(c => `<div class="v-item ${c[0].includes('12:57') || c[0].includes('12:30') ? 'blue' : c[0].includes('12:10') || c[0].includes('12:08') ? 'green' : 'amber'}">${esc(c[1])}<span class="vt">${esc(c[0])}</span></div>`).join('')}</div><div class="untrusted-note" style="margin-top:8px">${icon('info', 'ic-sm')} 来自时间线 / 审计 · 仅摘要</div><button class="btn xs mt8" onclick="go('timeline')">打开完整时间线 ${icon('chevron', 'ic-sm')}</button></div>
    </div>
    <div class="grid g2 mt16" style="align-items:start">
      <div class="ai-panel"><div class="ai-head">${icon('sparkles')} AI 研判 <span class="ph m2a" style="margin-left:6px">M2a</span><span class="spacer"></span>${ai.status === 'idle' ? `<button class="btn sm primary" onclick="runAlertAi()">生成 AI 研判（只读）</button>` : `<button class="btn sm" onclick="runAlertAi()">重新生成</button>`}</div>
        ${ai.status === 'idle' ? `<div class="small" style="color:#475569;line-height:1.75">点击后，Copilot 会以<b>只读工具</b>读取本告警相关指标（±30 分钟）、最近服务/容器日志（脱敏、≤200 行）与最近变更（类型/时间/操作人），给出有来源引用的摘要与可能原因；<b>不会执行任何动作</b>。</div>
          <div class="row mt12"><span class="tag">query_metrics</span><span class="tag">get_service_logs</span><span class="tag req">get_recent_changes</span><span class="tag">query_alerts</span></div>` : ai.status === 'loading' ? `<div class="ai-loading"><span class="spinner"></span><div><b>正在生成研判…</b><div class="small muted">调用只读工具：query_metrics → get_service_logs → get_recent_changes（上下文已脱敏）</div></div></div>` : alertAiResult(a, h)}
      </div>
      <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('wrench')} 受控处置与审计记录</h3><div class="card-sub">手工操作与 AI 提案最终都走同一 /actions + RBAC + 审计；AI 在 v1.0 只读</div></div></div><div class="card-body">
        <div class="mb12">${actionBtn}</div>
        <div class="mini-list">
          <div class="mini-row">${icon('check', 'ic-sm')}<div><div class="m-title">确认与静默</div><div class="m-sub">${a.ackedBy ? `已由 ${esc(a.ackedBy)} 确认` : active ? '尚未确认/静默 · 恢复后仍会发送恢复通知' : '已恢复，处理记录保留'}</div></div><span class="tag green" style="margin-left:auto">audit ok</span></div>
          <div class="mini-row">${icon('list', 'ic-sm')}<div><div class="m-title">相关任务</div><div class="m-sub">${a.id === 'A-2041' ? 'J-1082 安全清理（journald）· 执行中 62%' : a.id === 'A-2038' ? 'J-1080 重启服务 nginx · 09:42 成功' : '无关联中的任务'}</div></div>${a.id === 'A-2041' ? `<button class="btn xs" style="margin-left:auto" onclick="openTask('J-1082')">查看</button>` : ''}</div>
          <div class="mini-row">${icon('file', 'ic-sm')}<div><div class="m-title">审计链</div><div class="m-sub">告警状态变化与动作均入 hash-chain，可在审计中心校验</div></div><button class="btn xs" style="margin-left:auto" onclick="go('audit')">审计</button></div>
        </div>
        <div class="form-note" style="margin-top:10px">风险分级：L1 只读 · L2 常规变更（预览 + 确认）· L3 高风险（原因 + 输入目标名 + M3 双人确认）· L4 禁止。所有写操作在主机离线时立即拒绝，不排队。</div>
      </div></div>
    </div>
    <div class="footnote">${icon('info', 'ic-sm')} 本页为告警处置的“诊断上下文”完整演示：指标趋势 + 最近日志 + 最近变更 + 受控动作入口 + AI 只读研判。告警确认/静默与动作确认都会新增审计记录，可在「审计中心」验证。</div>`;
}

Object.assign(VIEW_RENDERERS, { hosts: renderHosts, 'host-detail': renderHostDetail, probes: renderProbes, alerts: renderAlerts, 'alert-detail': renderAlertDetail });


/* ---- app-more.js ---- */
/* ==========================================================================
   MicroOps Demo · more ops: runbooks, batch, tasks, ssh, disk, backup, security, iam, audit, selfmon, timeline
   ========================================================================== */
'use strict';

function planningToast(feature) { toast(`「${esc(feature)}」为规划中的能力，当前演示仅展示预览；不会执行任何真实操作。`, 'info', '规划中 · 未上线'); }

/* ------------------------------ Runbooks ------------------------------ */
function renderRunbooks() {
  const rb = [
    { id: 'health', phase: 'M1', risk: 'L1', icon: 'activity', color: 'cyan', title: '服务与容器检查', desc: '只读巡检：逐主机汇总关键 systemd 单元、容器状态、磁盘使用率与最近错误日志。不会修改主机。', steps: ['读取主机资产与在线状态', '检查关键服务与容器状态', '汇总磁盘 / inode / 负载', '输出结构化摘要 + 截断日志片段'], cta: '试运行（只读）', onclick: "simulateRunbook('health')" },
    { id: 'restart', phase: 'M1', risk: 'L2', icon: 'power', color: 'blue', title: '重启指定服务', desc: '在主机能力与 helper 白名单均允许的单元上执行 restart；预览当前状态，确认后执行并在 3 秒后复查。', steps: ['unit 白名单校验（控制面 + helper）', '显示当前 active 状态与影响', '确认后 systemctl restart', 'post-check 3 秒后复查'], cta: '预览并确认重启', onclick: "openActionPreview('restart-service','web-01','nginx.service')" },
    { id: 'cleanup', phase: 'M1', risk: 'L2', icon: 'archive', color: 'amber', title: '安全清理（journald / 包缓存）', desc: '固定命令模板清理旧 journald 日志与包管理器缓存。先 dry-run 给出预计释放空间，确认后执行并复查磁盘。', steps: ['dry-run 预检体积与目录', '固定模板执行 journald vacuum', '可选 apt/dnf 缓存清理', '复查根分区使用率'], cta: '打开安全清理预览', onclick: "openActionPreview('cleanup','web-01','journald')" }
  ];
  const cards = rb.map(r => `<div class="card"><div class="card-head"><div class="feat-ic ${r.color}" style="width:36px;height:36px">${icon(r.icon)}</div><div><h3 class="card-title">${esc(r.title)}</h3><div class="card-sub">${r.id === 'health' ? '只读 · 可在批量执行中选择' : '受控动作 · 需要人工确认 + 审计'}</div></div><span class="ph ${r.phase.toLowerCase()}" style="margin-left:auto">${r.phase === 'M1' ? 'M1 · 可用版' : r.phase}</span></div><div class="card-body" style="padding-top:8px"><p class="small" style="margin:0 0 10px;color:var(--muted);line-height:1.7">${esc(r.desc)}</p><div class="row mb12"><span class="tag ${r.risk === 'L1' ? 'green' : 'blue'}">风险 ${r.risk}</span><span class="tag">参数 JSON Schema</span><span class="tag">${r.risk === 'L1' ? '无需确认' : '预览 + 确认'}</span></div><div class="mini-list" style="margin-bottom:12px">${r.steps.map((s, i) => `<div class="mini-row" style="padding:5px 0"><span class="tag" style="width:21px;justify-content:center">${i + 1}</span><span class="small">${esc(s)}</span></div>`).join('')}</div><div class="row"><button class="btn primary" onclick="${r.onclick}">${icon('play', 'ic-sm')} ${r.cta}</button>${r.id === 'health' ? `<button class="btn" onclick="go('batch',{batchRunbook:'health'})">批量使用 ${icon('chevron', 'ic-sm')}</button>` : ''}</div></div></div>`).join('');
  return head('剧本与受控动作', '所有写操作都经统一的 /actions 通道：参数校验 → 预览 → 确认 → Job → 执行 → 后置检查 → 审计。剧本是结构化步骤，不是任意脚本。', 'M1', 'P-AUTO-01 / P-AUTO-02', `<button class="btn sm" onclick="showRunbookPolicy()">${icon('info')} 查看动作规范</button>`)
  + `<div class="warn-banner blue">${icon('shield')}<div><b>不可绕过的四层：</b>用户 RBAC ∩ 主机能力 ∩ helper 本地策略 ∩ 固定参数 schema。没有通用 shell、raw command API、任意脚本上传或脚本市场；黑名单只是纵深防御的最后一步，不是安全边界。</div></div>
  <div class="grid g3" style="align-items:stretch">${cards}</div>
  <div class="grid g2 mt16" style="align-items:stretch">
    <div class="card" style="border-style:dashed;background:linear-gradient(180deg,#fff,#fbfcfe)"><div class="card-head"><div class="feat-ic slate" style="width:36px;height:36px">${icon('layers')}</div><div><h3 class="card-title">自定义类型化剧本 <span class="ph m2b">M2b · 规划</span></h3><div class="card-sub">仅由系统已有步骤类型组合，人工审核后启用</div></div></div><div class="card-body" style="padding-top:8px"><div class="row mb12"><span class="tag">只读检查</span><span class="tag">动作引用</span><span class="tag">条件判断</span><span class="tag">变量 / 前序结果</span></div><p class="small muted" style="line-height:1.7;margin:0 0 10px">支持「从 AI 草案创建」：M2a 中 AI 仅在对话里返回结构化草案文本（不落库）；M2b 由管理员带入 P-AUTO-01 审核、编辑并人工确认后保存为停用草稿，再由管理员启用。不生成任意 shell，也不允许脚本上传。</p><div class="row"><button class="btn" onclick="planningToast('自定义类型化剧本')">查看规划</button><button class="btn" onclick="go('copilot')">去看 AI 草案演示（M2a） ${icon('chevron', 'ic-sm')}</button></div></div></div>
    <div class="card"><div class="card-head"><div class="feat-ic rose" style="width:36px;height:36px">${icon('lock')}</div><div><h3 class="card-title">安全边界验证 · 负向用例</h3><div class="card-sub">点击尝试被禁止的操作，观察 helper 与审计的反应（不会修改任何主机）</div></div></div><div class="card-body" style="padding-top:8px"><div class="row mb12"><button class="btn danger" onclick="tryForbiddenAction('unit')">${icon('x', 'ic-sm')} 尝试重启白名单外服务 sshd.service</button><button class="btn danger" onclick="tryForbiddenAction('exec')">${icon('x', 'ic-sm')} 尝试 docker exec（容器 Tab）</button></div><div class="checked-list"><div class="check-line"><svg class="ic"><use href="#i-check"></use></svg><span>白名单外 systemd 单元 → helper 拒绝，返回结构化错误并写本地/平台审计。</span></div><div class="check-line"><svg class="ic"><use href="#i-check"></use></svg><span>Docker exec / create / run → helper 协议中不存在此 RPC；Agent 未持有 Docker socket。</span></div><div class="check-line"><svg class="ic"><use href="#i-check"></use></svg><span>离线主机写动作 → 立即返回 <code>host_offline</code>，不排队、不重放。</span></div><div class="check-line"><svg class="ic"><use href="#i-check"></use></svg><span>AI Copilot v1.0 未注册任何写工具，无法调用 /actions。</span></div></div></div></div>
  </div>
  <div class="footnote">${icon('info', 'ic-sm')} 点击任意「预览并确认」会打开动作弹窗：确认后生成 Job 写入任务中心，并同步写入审计链。可前往「任务中心」与「审计中心」验证闭环。</div>`;
}
function simulateRunbook(kind) {
  openModal(`<div class="modal wide" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>试运行 · 服务与容器检查（只读）</h3><div class="m-sub">内置剧本 rb-health · 风险 L1 · 目标：4 台在线主机 · 并发 4 / 超时 30 秒</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body" id="rbResult"><div class="ai-loading"><span class="spinner"></span><div><b>正在执行只读检查…</b><div class="small muted">通过 Agent 读取状态；不执行写操作，不调用 shell。</div></div></div></div><div class="modal-foot"><button class="btn" onclick="closeModal()">关闭</button><button class="btn primary" onclick="openTask('J-1081')">查看类似批量任务 J-1081 ${icon('chevron', 'ic-sm')}</button></div></div>`);
  setTimeout(() => {
    const el = $('#rbResult'); if (!el) return;
    el.innerHTML = `<div class="warn-banner blue">${icon('check')}<div>试运行完成（演示，耗时 4.2s）：4/4 台在线主机检查成功，无写操作。</div></div>
      <div class="table-wrap inside"><table class="table"><thead><tr><th>主机</th><th>关键服务</th><th>容器</th><th>磁盘 /</th><th>摘要</th></tr></thead><tbody>
        <tr><td class="strong">web-01</td><td>${pill('nginx active', 'ok', true)} ${pill('php-fpm active', 'ok', true)}</td><td class="muted">未启用 Docker</td><td><b class="mono">91%</b></td><td class="small">根分区告警 A-2041；建议执行安全清理预检</td></tr>
        <tr><td class="strong">docker-01</td><td>${pill('docker active', 'ok', true)}</td><td>3 个：2 running · 1 restarting</td><td><b class="mono">57%</b></td><td class="small">worker-1 近期重启（exit 137）</td></tr>
        <tr><td class="strong">cache-01</td><td>${pill('redis active', 'ok', true)}</td><td class="muted">—</td><td><b class="mono">38%</b></td><td class="small">运行正常</td></tr>
        <tr><td class="strong">nas-01</td><td>${pill('smb active', 'ok', true)}</td><td class="muted">—</td><td><b class="mono">63%</b></td><td class="small">备份盘余量充足</td></tr>
      </tbody></table></div>
      <div class="small muted mt12">输出按主机截断为结构化摘要 + 关键日志片段；原始输出上限 256KB/目标。db-01 离线未纳入本次，提交批量时会显示为拒绝。</div>`;
    logAudit({ action: 'RUNBOOK_DRYRUN', target: 'rb-health · 服务与容器检查 · 4 台在线主机' });
  }, 900);
}
function showRunbookPolicy() {
  openModal(`<div class="modal" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>受控动作规范</h3><div class="m-sub">来自《02-技术实现方案》5.6 / 6.4 / 9.5</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body"><dl class="kv">
    <dt>统一入口</dt><dd><code>POST /actions/preview</code> → <code>POST /actions</code>（必带 Idempotency-Key 与确认字段）</dd>
    <dt>动作定义</dt><dd>type、风险级别 L1–L3、参数 JSON Schema、所需权限与能力、前置检查、执行器、超时、是否可取消/幂等。</dd>
    <dt>幂等</dt><dd>同一用户 + Idempotency-Key 返回同一 Job；Agent 侧按 job_id 去重（TTL 24 小时），避免重复重启。</dd>
    <dt>离线语义</dt><dd>目标主机离线或待批准：提交时直接拒绝并列出，不排队、不延迟执行、不自动重放。</dd>
    <dt>结果未知</dt><dd>执行中连接中断 → 标记 <code>unknown</code> 并提示人工确认；不会自动重试写操作。</dd>
    <dt>L4 禁止</dt><dd>任意 shell / raw command、容器 create/run/exec/build、文件写入、自动修复/补丁/封禁——没有入口、没有 API、没有 AI 工具。</dd>
  </dl></div><div class="modal-foot"><button class="btn primary" onclick="closeModal()">知道了</button></div></div>`);
}

/* ------------------------------ Batch ------------------------------ */
function toggleBatchHost(id, checked) {
  if (checked) { if (!state.batchSelected.includes(id)) state.batchSelected.push(id); }
  else state.batchSelected = state.batchSelected.filter(x => x !== id);
}
function setBatchRunbook(v) { state.batchRunbook = v; render(); }
function openBatchPreview() {
  const online = state.hosts.filter(h => state.batchSelected.includes(h.id) && h.status === 'online');
  if (!online.length) { toast('请至少选择一台在线主机。', 'warn'); return; }
  const rb = state.batchRunbook;
  const titleMap = { health: '批量健康检查', restart: '批量重启服务', cleanup: '批量安全清理' };
  const risk = rb === 'health' ? 'L1' : 'L2';
  const params = rb === 'restart' ? 'unit=nginx.service（仅允许主机白名单内单元）' : rb === 'cleanup' ? 'components=journald · keep_days=7' : '只读检查：服务 / 容器 / 磁盘 / 近期错误';
  state.batchPreview = { rb, online: online.map(h => h.id), risk };
  openModal(`<div class="modal" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>批量执行 · 预览确认</h3><div class="m-sub">${esc(titleMap[rb])} · ${risk === 'L1' ? 'L1 只读' : 'L2 常规变更'} · 并发 5 · 单主机超时 60 秒</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body">
    <div class="risk-banner ${risk === 'L1' ? 'info' : 'l2'}">${icon('alert')}<div>${risk === 'L1' ? '只读巡检：不会修改主机，但仍生成 Job 与审计记录。' : '<b>L2 常规变更：</b>将对多台主机执行同一受控剧本；每台主机单独校验权限与能力，失败主机不重试，按所选失败策略继续或中止。'}</div></div>
    <div class="small muted mb8">目标主机（${online.length} 台在线）</div>${online.map(h => `<div class="preview-target"><span class="status-dot online"></span><span class="pt-name">${esc(h.id)}</span><span class="small muted">${esc(h.role)}</span><span class="tag green" style="margin-left:auto">能力检查通过</span></div>`).join('')}
    <div class="small muted" style="margin:10px 0 6px">离线 / 未选中的目标</div><div class="preview-target offline">${icon('alert', 'ic-sm')}<span class="small">db-01 离线，已在提交前被拒绝（不会排队）；其余主机未选择。</span></div>
    <dl class="kv mt12"><dt>剧本</dt><dd>${esc(titleMap[rb])}（${esc(rb)}）</dd><dt>参数</dt><dd><code>${esc(params)}</code></dd><dt>失败策略</dt><dd>继续执行其他主机并逐台汇总（可改为中止）</dd></dl>
    <label class="check-line mt12"><input type="checkbox" id="batchConfirm" onchange="document.getElementById('batchGo').disabled=!this.checked"><span>我已核对目标（${online.length} 台）与参数，确认发起批量任务并写入审计。</span></label>
  </div><div class="modal-foot"><span class="left-note">${icon('lock', 'ic-sm')} 批量也走同一 /actions 通道</span><button class="btn" onclick="closeModal()">取消</button><button class="btn primary" id="batchGo" disabled onclick="executeBatch()">确认执行 · 生成 Job</button></div></div>`);
}
function executeBatch() {
  const bp = state.batchPreview; if (!bp) return;
  const id = 'J-' + (1083 + (state.jobs.filter(j => Number(String(j.id).replace(/\D/g, '')) >= 1083).length));
  const titleMap = { health: '批量健康检查', restart: '批量重启服务', cleanup: '批量安全清理' };
  const job = { id, type: titleMap[bp.rb] || '批量执行', targetText: `${bp.online.length} 台主机`, targets: bp.online, status: 'running', progress: 18, risk: bp.risk, requestedBy: '张工', startedAt: '今天 ' + nowTime(), duration: '进行中', params: bp.rb === 'restart' ? 'unit=nginx.service · 并发 5 · 超时 60s' : bp.rb === 'cleanup' ? 'components=journald · keep=7d · 并发 5 · 超时 60s' : '只读健康检查 · 并发 5 · 超时 60s', output: [`[批量] ${bp.online.length} 台在线目标已受理，并行度 5（演示）`, `[批量] 离线目标 db-01 在提交前被拒绝，未入队`], targetResults: bp.online.map(t => ({ host: t, status: 'running' })), stage: 'M2a' };
  state.jobs.unshift(job); state.selectedJobId = id;
  logAudit({ action: 'BATCH_EXECUTE', target: `${job.type} · ${bp.online.join(', ')}`, result: '已受理', job: id, level: bp.risk });
  closeModal(); go('tasks');
  toast(`批量任务 ${id} 已创建，可在任务中心查看逐主机结果。`, 'success', '已生成 Job');
  setTimeout(() => {
    const j = state.jobs.find(x => x.id === id); if (!j) return;
    j.status = bp.rb === 'health' ? 'success' : 'success'; j.progress = 100; j.duration = '4.8 秒';
    j.targetResults = bp.online.map((t, i) => ({ host: t, status: i === bp.online.length - 1 && bp.rb !== 'health' ? 'failed' : 'success', note: i === bp.online.length - 1 && bp.rb !== 'health' ? 'exit 1 · 未在白名单或服务不存在（不重试）' : 'post-check 通过' }));
    j.output.push('[批量] 完成：' + (bp.rb === 'health' ? `${bp.online.length}/${bp.online.length} 成功` : `${bp.online.length - 1}/${bp.online.length} 成功，1 台失败（不重试，不影响其他主机）`));
    logAudit({ action: 'JOB_RESULT', target: `${id} · ${job.type} · 批量完成`, result: bp.rb === 'health' ? '成功' : '部分成功', job: id, level: bp.risk });
    if (state.view === 'tasks') render();
    toast(`批量任务 ${id} 完成${bp.rb === 'health' ? '' : '（1 台失败已记录）'}。`, 'success', 'Job 完成');
  }, 2800);
}
function setBatchHostSearch(v) {
  state.batchHostSearch = v || ''; state.batchHostPage = 1; render();
  const el = document.getElementById('batchHostSearch');
  if (el) { el.focus(); try { el.setSelectionRange(el.value.length, el.value.length); } catch (e) { } }
}
function batchHostPageGo(p) { state.batchHostPage = Number(p) || 1; render(); }
function renderBatch() {
  const online = state.hosts.filter(h => h.status === 'online');
  const offline = state.hosts.filter(h => h.status === 'offline');
  const pending = state.hosts.filter(h => h.status === 'pending');
  const rb = state.batchRunbook;
  const candAll = state.hosts.filter(h => h.status !== 'pending');
  const candFiltered = candAll.filter(h => fleetHostMatches(h, state.batchHostSearch)).sort((a, b) => (a.status === 'online' ? 0 : 1) - (b.status === 'online' ? 0 : 1) || a.id.localeCompare(b.id));
  const pages = Math.max(1, Math.ceil(candFiltered.length / HOST_PAGE_SIZE));
  const page = Math.min(Math.max(1, Number(state.batchHostPage) || 1), pages);
  state.batchHostPage = page;
  const pageRows = candFiltered.slice((page - 1) * HOST_PAGE_SIZE, page * HOST_PAGE_SIZE);
  const targetsHtml = pageRows.map(h => {
    const on = h.status === 'online', checked = state.batchSelected.includes(h.id);
    return `<label class="mini-row" style="cursor:${on ? 'pointer' : 'not-allowed'};opacity:${on ? 1 : 0.65};padding:9px 4px"><input type="checkbox" style="accent-color:var(--primary);width:15px;height:15px" ${checked ? 'checked' : ''} ${on ? '' : 'disabled'} onchange="toggleBatchHost('${h.id}', this.checked)"><span class="status-dot ${h.status}"></span><div><div class="m-title">${esc(h.id)} <span class="muted" style="font-weight:400">· ${esc(h.role)} · ${esc(h.group)}</span></div><div class="m-sub">${on ? `在线 · CPU ${h.cpu}% · 磁盘 ${h.diskPct}% · 写能力：${h.caps.serviceManage ? 'service.manage 已开启' : 'service.manage 未开启（L2 动作会在提交前校验）'}` : '离线：写操作立即拒绝并返回 host_offline，不排队'}</div></div>${on ? '' : '<span class="tag amber" style="margin-left:auto">不可选</span>'}</label>`;
  }).join('');
  return head('批量执行', `${state.hosts.length} 台规模下按搜索 / 分页选择目标（每页 20 台）；仅在线主机可执行写操作，统一预览与确认，离线目标提交前拒绝。`, 'M2a', 'P-AUTO-02 · M2a · 演示可用', `<button class="btn sm" onclick="go('runbooks')">${icon('wrench')} 查看剧本库</button>`)
  + `<div class="grid g2" style="align-items:start"><div class="card"><div class="card-head"><div><h3 class="card-title">${icon('server')} 选择目标主机</h3><div class="card-sub">仅在线主机可执行写操作；离线主机仍会列出但不可选择 · 已选主机跨页保留</div></div><span class="pill info">已选 ${state.batchSelected.filter(id => online.some(h => h.id === id)).length} 台</span></div><div class="card-body" style="padding-top:4px">
    <div class="dash-tools" style="margin-bottom:6px"><div class="search-box" style="max-width:none">${icon('search', 'ic-sm')}<input class="input" id="batchHostSearch" type="search" value="${esc(state.batchHostSearch)}" placeholder="搜索主机 / IP / 角色 / 分组" oninput="setBatchHostSearch(this.value)" aria-label="搜索批量目标主机"></div></div>
    <div class="mini-list">${targetsHtml || '<div class="small muted" style="padding:20px 4px;text-align:center">没有匹配的主机；可清空搜索词或切换演示规模。</div>'}</div>
    ${fleetPagerHtml(candFiltered.length, page, HOST_PAGE_SIZE, 'batchHostPageGo', '筛选后 · ')}
    <div class="small muted mt8">待批准主机${pending.length ? ` ${pending.map(h => esc(h.id)).join('、')} ` : ''}不在列表：批准前无任何执行能力。当前库中共 ${candAll.length} 台已批准主机（在线 ${online.length} / 离线 ${offline.length}）。</div></div></div>
  <div class="stack"><div class="card"><div class="card-head"><div><h3 class="card-title">${icon('wrench')} 剧本与参数</h3><div class="card-sub">统一 /actions 通道 · JSON Schema 校验</div></div></div><div class="card-body">
    <div class="field"><label>选择剧本</label><select class="input" onchange="setBatchRunbook(this.value)"><option value="health" ${rb === 'health' ? 'selected' : ''}>服务与容器检查（L1 · 只读）</option><option value="restart" ${rb === 'restart' ? 'selected' : ''}>重启指定服务（L2 · 常规变更）</option><option value="cleanup" ${rb === 'cleanup' ? 'selected' : ''}>安全清理 journald（L2 · 常规变更）</option></select></div>
    ${rb === 'restart' ? `<div class="field"><label>服务单元</label><select class="input"><option>nginx.service（白名单）</option><option>php8.3-fpm.service（白名单）</option></select></div>` : ''}${rb === 'cleanup' ? `<div class="field"><label>保留天数</label><select class="input"><option>保留最近 7 天</option><option>保留最近 3 天</option><option>保留最近 14 天</option></select></div>` : ''}
    <div class="grid g2"><div class="field"><label>并发上限</label><select class="input"><option>5（默认）</option><option>10（最大）</option><option>2</option></select></div><div class="field"><label>单主机超时</label><select class="input"><option>60 秒</option><option>30 秒</option><option>120 秒</option></select></div></div>
    <div class="field"><label>失败策略</label><select class="input"><option>继续执行其他主机，逐台汇总</option><option>遇到失败即中止剩余目标</option></select></div>
    <div class="field"><label>执行原因（写入审计）</label><textarea class="input" id="batchReason" rows="2" placeholder="例如：例行巡检 / 处理告警后的批量复查">例行巡检 · 演示批量任务</textarea></div>
    <button class="btn primary" style="width:100%" onclick="openBatchPreview()">${icon('play')} 下一步：预览并确认</button>
    <div class="form-note mt8">离线目标在提交前被拒绝，不排队；写操作不自动重试；结果未知需人工确认。</div>
  </div></div>
  <div class="note-card"><h4>${icon('shield')} 批量执行的安全底线</h4><p>对每个目标单独校验用户权限与主机能力；任一目标不满足时该目标被拒并汇总，不悄悄跳过。批量执行属于 M2a；M3 才会对生产批量/高危动作启用双人确认（确认人 ≠ 发起人、不同账号）。</p></div></div></div>`;
}

/* ------------------------------ Tasks ------------------------------ */
function jobResultsHtml(j) {
  if (j.targetResults) return j.targetResults.map(t => `<div class="mini-row"><span class="status-dot ${t.status === 'success' ? 'online' : t.status === 'failed' ? 'offline' : 'pending'}"></span><div><div class="m-title mono">${esc(t.host)}</div><div class="m-sub">${esc(t.note || t.status)}</div></div><span style="margin-left:auto">${jobStatusPill(t.status)}</span></div>`).join('');
  return j.targets.map(t => `<div class="mini-row"><span class="status-dot ${j.status === 'success' ? 'online' : j.status === 'failed' ? 'offline' : 'pending'}"></span><div><div class="m-title mono">${esc(t)}</div><div class="m-sub">${j.id} · ${esc(j.type)} · ${j.status === 'running' ? '执行中' : j.status === 'unknown' ? '结果未知，需人工确认' : j.status === 'failed' ? '失败（未自动重试）' : '完成'}</div></div><span style="margin-left:auto">${jobStatusPill(j.status)}</span></div>`).join('');
}
function renderTasks() {
  const j = state.jobs.find(x => x.id === state.selectedJobId) || state.jobs[0];
  return head('任务中心', '所有异步操作（动作、批量、备份、分析、部署）统一为 Job：状态机、逐主机结果、流式输出、取消与审计。结果未知不自动重放，写操作不自动重试。', 'M1', 'P-TASK-01', `<button class="btn sm" onclick="toast('任务列表已刷新（演示）','info')">${icon('refresh')} 刷新</button>`)
  + `<div class="grid g3 mb16"><div class="kpi"><div class="kpi-ic blue">${icon('list')}</div><div><div class="kpi-label">任务总数（当前会话）</div><div class="kpi-val">${state.jobs.length}</div><div class="kpi-note">含新创建的演示任务</div></div></div><div class="kpi"><div class="kpi-ic amber">${icon('activity')}</div><div><div class="kpi-label">执行中</div><div class="kpi-val">${state.jobs.filter(x => x.status === 'running').length}</div><div class="kpi-note">并发上限默认 8 · 每主机写 Job 1</div></div></div><div class="kpi"><div class="kpi-ic slate">${icon('alert')}</div><div><div class="kpi-label">结果未知 / 需人工确认</div><div class="kpi-val">${state.jobs.filter(x => x.status === 'unknown').length}</div><div class="kpi-note">不自动重放，人工核对后闭环</div></div></div></div>
  <div class="grid" style="grid-template-columns:minmax(0,1.45fr) minmax(0,1fr);align-items:start;gap:16px">
    <div class="table-wrap"><table class="table"><thead><tr><th>任务</th><th>目标</th><th>风险</th><th>发起人</th><th>状态 / 进度</th><th>开始时间</th><th>耗时</th></tr></thead><tbody>
      ${state.jobs.map(x => `<tr class="clickable" style="${x.id === j.id ? 'background:#eff6ff' : ''}" onclick="selectTask('${x.id}')"><td><div class="strong">${esc(x.type)}</div><div class="sub mono">${x.id} · ${x.stage || 'M1'}</div></td><td>${esc(x.targetText || (x.targets || []).join(', '))}</td><td><span class="tag ${x.risk === 'L1' ? 'green' : 'blue'}">${x.risk}</span></td><td>${esc(x.requestedBy)}</td><td>${jobStatusPill(x.status)}${x.status === 'running' ? `<div style="width:86px;margin-top:5px">${bar(x.progress || 0, '')}</div><span class="small mono muted">${x.progress || 0}%</span>` : ''}</td><td class="small muted">${esc(x.startedAt)}</td><td class="mono small">${esc(x.duration)}</td></tr>`).join('')}
    </tbody></table></div>
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('list')} ${esc(j.type)} <span class="mono small muted">${j.id}</span></h3><div class="card-sub">${esc(j.requestedBy)} · ${esc(j.startedAt)} · ${esc(j.duration)}</div></div><span style="margin-left:auto">${jobStatusPill(j.status)}</span></div><div class="card-body">
      ${j.status === 'running' ? `<div class="mb12"><div class="row between small"><span>执行进度（SSE 推送）</span><b class="mono">${j.progress || 0}%</b></div><div class="mt8">${bar(j.progress || 0, '')}</div></div>` : ''}
      ${j.note ? `<div class="warn-banner ${j.status === 'failed' ? 'red' : ''}">${icon('alert')}<div>${esc(j.note)}</div></div>` : ''}
      <dl class="kv mb12"><dt>任务类型</dt><dd>${esc(j.type)}</dd><dt>风险级别</dt><dd><span class="tag ${j.risk === 'L1' ? 'green' : 'blue'}">${j.risk}</span>${j.risk === 'L2' ? ' 常规变更（预览 + 确认 + 审计）' : ' 只读'}</dd><dt>参数</dt><dd><code>${esc(j.params || '—')}</code></dd><dt>幂等</dt><dd>job_id ${j.id} · Agent 侧去重 TTL 24 小时</dd></dl>
      <div class="small muted mb8" style="font-weight:600">逐主机结果与输出（截断上限 256KB/目标）</div><div class="mini-list" style="margin-bottom:12px">${jobResultsHtml(j)}</div>
      <div class="log-box" style="max-height:135px">${(j.output || []).map(l => esc(l)).join('\n')}</div>
      <div class="row mt12">${j.status === 'running' ? `<button class="btn danger sm" onclick="cancelJob('${j.id}')">${icon('x', 'ic-sm')} 取消任务</button><span class="small muted">取消会向 Agent 下发 Cancel；不可取消动作在定义中标注</span>` : ''}${j.status === 'unknown' ? `<button class="btn sm primary" onclick="confirmUnknownJob('${j.id}')">${icon('check', 'ic-sm')} 人工核对：按失败闭环</button><span class="small muted">不自动重放</span>` : ''}${j.status === 'success' ? `<span class="signal good"><i></i>完成 · 已写入审计</span>` : ''}${j.status === 'cancelled' ? `<span class="signal mid"><i></i>已取消 · 已写入审计</span>` : ''}</div>
    </div></div>
  </div>
  <div class="note-grid mt16">
    <div class="note-card"><h4>${icon('refresh')} 幂等与断线恢复</h4><p>同一用户 + Idempotency-Key 返回同一 Job；Agent 按 job_id 去重（TTL 24h）。控制端重启后，执行中的任务进入 <code>unknown</code> 并对账，仍不确定则需人工确认，不自动重放写操作。</p></div>
    <div class="note-card"><h4>${icon('x')} 写任务不自动重试</h4><p>只有只读 / 幂等任务允许重试。失败原因逐主机记录（错误码与摘要），不影响同批次中其他主机（默认继续策略）。</p></div>
    <div class="note-card"><h4>${icon('file')} 审计联动</h4><p>任务创建、执行结果、取消与人工确认全部写入审计；任务详情与审计记录通过 job_id 关联，可在审计中心校验 hash-chain。</p></div>
  </div>`;
}
function cancelJob(id) {
  const j = state.jobs.find(x => x.id === id); if (!j || (j.status !== 'running' && j.status !== 'queued')) return;
  j.status = 'cancelled'; j.duration = '已取消'; j.output = (j.output || []).concat(['[control] 已向 Agent 下发 ActionCancel，任务标记为 cancelled']);
  logAudit({ action: 'JOB_CANCEL', target: `${j.id} · ${j.type}`, result: '已取消', job: j.id, level: j.risk });
  toast(`任务 ${j.id} 已取消（演示），取消记录已写入审计。`, 'info'); render();
}
function confirmUnknownJob(id) {
  const j = state.jobs.find(x => x.id === id); if (!j || j.status !== 'unknown') return;
  j.status = 'failed'; j.note = '人工核对：确认未完成，按失败闭环；不会自动重放该写操作。'; j.duration = '人工确认';
  logAudit({ action: 'JOB_CONFIRM_UNKNOWN', target: `${j.id} · 人工确认结果未知任务`, result: '按失败闭环', job: j.id, level: j.risk });
  toast('已将结果未知的任务按失败闭环，并写入审计（演示）。', 'info'); render();
}

/* ------------------------------ Web SSH ------------------------------ */
function sshAuthorize() {
  const reasonEl = $('#sshReason'), ackEl = $('#sshAck');
  if (!reasonEl || !ackEl) return;
  const reason = reasonEl.value.trim();
  if (reason.length < 4) { toast('请填写至少 4 个字的原因（会写入审计）。', 'warn'); return; }
  if (!ackEl.checked) { toast('请先勾选确认：已知晓终端未做命令过滤并会完整录像。', 'warn'); return; }
  state.sshEnabled = true; state.sshReason = reason;
  state.sshLines = [
    { cls: 'td', text: 'MicroOps 演示终端 · 未连接真实主机 · 会话 T-210' },
    { cls: 'tp', text: 'ops@web-01:~$ ', cmd: 'echo 演示沙箱：命令不会发送到任何真实服务器' },
    { cls: 'td', text: '演示沙箱：命令不会发送到任何真实服务器' },
    { cls: 'td', text: '提示：输入 help 查看可演示的命令；所有输入输出将被录像（未做命令过滤）。' }
  ];
  logAudit({ action: 'TERMINAL_OPEN', target: `web-01 · Web SSH 会话 T-210 · 原因：${reason}` });
  toast('Web SSH 已开启（演示）。请留意：终端以真实 OS 用户身份运行，平台不做命令过滤，全程录像。', 'success', '会话已建立'); render();
  setTimeout(() => { const inp = $('#sshInput'); if (inp) inp.focus(); }, 80);
}
function sshDisconnect() {
  if (!state.sshEnabled) return;
  state.sshEnabled = false;
  logAudit({ action: 'TERMINAL_CLOSE', target: 'web-01 · Web SSH 会话 T-210 · 录像已加密保存' });
  toast('会话已断开，录像已加密保存（默认保留 30 天，演示）。', 'info', '已断开'); render();
}
function sshHtmlLines() {
  return state.sshLines.map(l => {
    if (l.cmd) return `<div><span class="tp">ops@web-01:~$</span> ${esc(l.cmd)}</div>`;
    return `<div class="${l.cls || ''}">${esc(l.text)}</div>`;
  }).join('');
}
function sshKey(e) {
  if (e.key !== 'Enter') return;
  e.preventDefault();
  const inp = e.currentTarget; const cmd = inp.value.trim(); inp.value = '';
  if (!cmd) return;
  if (cmd === 'clear') { state.sshLines = []; }
  else {
    state.sshLines.push({ cmd });
    if (cmd === 'help') state.sshLines.push({ cls: 'td', text: '演示命令：help / whoami / df -h / free -m / systemctl status nginx / ls /var/log / exit' });
    else if (cmd === 'whoami') state.sshLines.push({ cls: 'td', text: 'ops（由主机 helper 策略 terminal_users 配置的真实 OS 用户）' });
    else if (cmd === 'df -h') state.sshLines.push({ cls: 'td', text: 'Filesystem      Size  Used Avail Use% Mounted on\n/dev/vda1        80G   71G  4.8G  91% /\n/dev/vdb        160G   90G   64G  57% /var/lib/docker\n/dev/vdc        500G  409G   79G  82% /data' });
    else if (cmd === 'free -m') state.sshLines.push({ cls: 'td', text: '              total        used        free      shared  buff/cache   available\nMem:          15884       10322        1024         212        4538        4820\nSwap:          2047         120        1927' });
    else if (cmd === 'systemctl status nginx') state.sshLines.push({ cls: 'td', text: '● nginx.service - A high performance web server and a reverse proxy server\n     Loaded: loaded (/lib/systemd/system/nginx.service; enabled)\n     Active: active (running) since Thu 2026-12-31 09:42:33 UTC' });
    else if (cmd === 'ls /var/log') state.sshLines.push({ cls: 'td', text: 'auth.log  journal  nginx  syslog  worked  (演示数据，未读取真实主机)' });
    else if (cmd === 'exit') { state.sshLines.push({ cls: 'td', text: '演示沙箱：点击右侧「断开并结束会话」以结束并保存录像。' }); }
    else state.sshLines.push({ cls: 'td', text: `bash: ${cmd}: 演示沙箱不会执行真实命令（未连接到主机）。输入 help 查看可用演示命令。` });
    state.sshLines.push({ cls: 'td', text: '— 以上为演示输出，未对真实主机执行任何操作 —' });
  }
  const body = $('#sshBody'); if (body) { body.innerHTML = sshHtmlLines(); body.scrollTop = body.scrollHeight; }
}
function renderSsh() {
  const enabled = state.sshEnabled;
  const session = enabled ? `<div class="terminal"><div class="term-bar"><span class="term-dots"><i></i><i></i><i></i></span><span>ops@web-01 · T-210 · 演示沙箱</span><span class="rec">REC 录像中</span></div><div class="term-body" id="sshBody">${sshHtmlLines()}</div><div class="term-input-row"><span>ops@web-01:~$</span><input id="sshInput" autocomplete="off" spellcheck="false" placeholder="输入演示命令，例如 help / df -h / systemctl status nginx" onkeydown="sshKey(event)"></div></div>` : `<div class="terminal" style="opacity:.96"><div class="term-bar"><span class="term-dots"><i></i><i></i><i></i></span><span>ops@web-01 · 未建立会话</span><span class="rec" style="background:rgba(148,163,184,.12);color:#94a3b8">LOCKED</span></div><div class="term-body" style="display:flex;align-items:center;justify-content:center;text-align:center;padding:30px"><div><div style="width:52px;height:52px;border-radius:14px;background:rgba(59,130,246,.14);color:#93c5fd;display:grid;place-items:center;margin:0 auto 12px">${icon('lock', 'ic-lg')}</div><b style="color:#e2e8f0;font-family:var(--sans);font-size:14px">Web SSH 默认关闭</b><div class="small" style="color:#94a3b8;font-family:var(--sans);margin-top:6px;line-height:1.8;max-width:340px">需管理员按「主机 × 角色」开启 <code style="background:#1e293b;color:#93c5fd">terminal</code> 能力，填写原因并确认后才可建立会话。<br>终端不做命令过滤；所有输入输出完整录像。</div></div></div></div>`;
  return head('Web SSH', '浏览器终端是逃生舱，不是受控动作通道：M2a 才提供，默认关闭，按主机 × 角色授权，必须填写原因，完整录像并支持 Kill Switch。', 'M2a', 'P-TERM-01 / P-HOST-11 · M2a · 演示可用', `<button class="btn sm" onclick="go('audit',{auditTab:'rec'})">${icon('file')} 会话录像</button>`)
  + `<div class="warn-banner">${icon('alert')}<div><b>明确的安全边界：</b>终端以被管主机上的<b>真实 OS 用户</b>运行；平台<b>不在终端层做命令过滤或黑名单</b>（会被编码/内建命令/脚本绕过，造成虚假安全感）。页面与会话录像显著标注“未做命令过滤”。非受控的高风险操作请限制在可信运维角色，默认关闭。</div></div>
  <div class="term-gate">
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('lock')} 会话门禁</h3><div class="card-sub">P-TERM-01 · 授权、原因与会话限制</div></div>${enabled ? pill('已授权 · 会话中', 'ok', true) : pill('未授权 · 已关闭', 'neutral', true)}</div><div class="card-body">
      <div class="switch-row"><div><div class="sr-t">web-01 的 terminal 能力 <span class="ph m2a">M2a</span></div><div class="sr-d">${enabled ? '本次演示会话已由管理员显式开启（仅演示）' : '默认关闭。需管理员在主机能力中开启；只读与普通运维无入口。'}</div></div><label class="switch"><input type="checkbox" id="sshCapToggle" ${enabled ? 'checked' : ''} onchange="sshToggleCap(this.checked)"><span></span></label></div>
      ${enabled ? `<div class="risk-banner l2" style="margin-top:12px">${icon('terminal')}<div><b>会话 T-210 进行中：</b>用户 张工 · 主机 web-01 · OS 用户 ops · 原因：${esc(state.sshReason)}。完整输入/输出正在录像；空闲 30 分钟自动断开。可随时点 Kill Switch 结束全部会话。</div></div><div class="row"><button class="btn danger" onclick="sshDisconnect()">${icon('power')} 断开并结束会话（保存录像）</button><button class="btn" onclick="toast('演示：录像列表见审计中心 → 终端录像 Tab。','info')">查看录像</button></div>` : `<div class="field mt12"><label for="sshReason">访问原因（必填，写入审计）</label><textarea class="input" id="sshReason" rows="2" placeholder="例如：排查 nginx 与磁盘写入失败，需人工确认配置">${esc(state.sshReason || '')}</textarea></div><label class="check-line" style="cursor:pointer"><input type="checkbox" id="sshAck"><span>我已知晓：终端以真实 OS 用户运行，平台<strong>未做命令过滤</strong>，会话全程录像，所有输入输出会被记录。</span></label><div class="row mt12"><button class="btn primary" onclick="sshAuthorize()">${icon('terminal')} 授权并开启终端（演示）</button><span class="small muted">演示沙箱不会连接真实主机</span></div>`}
      <hr class="hr"><div class="state-grid" style="grid-template-columns:repeat(2,minmax(0,1fr))"><div class="state-item"><span>${icon('lock')}</span><div><b>主机 × 角色授权</b><small>管理员/运维 + 主机 terminal 能力 + 原因</small></div></div><div class="state-item"><span>${icon('clock')}</span><div><b>会话限制</b><small>空闲 30 分钟断开 · 每用户并发 2 · 总并发 5–10</small></div></div><div class="state-item"><span>${icon('file')}</span><div><b>录像</b><small>输入/输出流 + 时间戳；加密存储，默认保留 30 天</small></div></div><div class="state-item"><span>${icon('eye')}</span><div><b>回放审计</b><small>回放/下载需权限并再次记审计；页面标注未做命令过滤</small></div></div></div>
    </div></div>
    <div class="stack">${session}<div class="note-card"><h4>${icon('info')} 为什么终端无法纳入“受控动作”白名单</h4><p>交互式 shell 可以执行任意命令、编码绕过、调用脚本或容器运行时。Web SSH 与 /actions 是两条独立通道：后者有固定 schema 与风险分级；前者靠真实 OS 用户权限、显式授权、录像与 Kill Switch 收敛风险。</p></div></div>
  </div>`;
}
function sshToggleCap(checked) {
  if (checked) { toast('请在下方填写原因并勾选知情确认，再点击「授权并开启终端」。', 'info'); }
  else { if (state.sshEnabled) { state.sshEnabled = false; logAudit({ action: 'TERMINAL_CLOSE', target: 'web-01 · Web SSH 会话 T-210 · 管理员关闭能力' }); } toast('已关闭 web-01 的 terminal 能力（演示）。', 'info'); render(); }
}

/* ------------------------------ Disk & files ------------------------------ */
function renderDisk() {
  const dirs = [['/var/log', '12.4 GB', 100, 'red'], ['/var/lib/docker/overlay2', '8.1 GB', 65, 'amber'], ['/var/lib/apt/lists', '1.9 GB', 16, 'blue'], ['/usr/lib', '1.6 GB', 13, 'blue'], ['/home/ops/cache', '0.9 GB', 8, 'blue']];
  return head('磁盘与文件', 'M2b 规划：异步磁盘分析（Top 目录/大文件，限流限时，不跟随符号链接）；M3 规划：白名单根目录只读文件浏览。文件编辑、上传、下载、压缩解压明确不做。', 'M2b', 'P-FILE-01（M2b） / P-FILE-02（M3） · 规划预览', `<span class="ph m3">M3 · 只读浏览 · 规划</span>`)
  + `<div class="warn-banner gray">${icon('info')}<div><b>规划预览（未上线）：</b>当前页面仅展示界面与安全边界，按钮不会执行真实扫描或读取真实文件。M2b 才上线磁盘分析；M3 才上线只读文件浏览。</div></div>
  <div class="grid g2" style="align-items:start">
    <div class="card"><div class="card-head"><div class="feat-ic amber" style="width:34px;height:34px">${icon('disk')}</div><div><h3 class="card-title">磁盘分析 <span class="ph m2b">M2b</span></h3><div class="card-sub">异步扫描 · 预配置根目录白名单 · 限 IO / 限时</div></div><span style="margin-left:auto">${pill('预览数据', 'neutral')}</span></div><div class="card-body">
      <div class="row mb12"><span class="tag blue">web-01</span><span class="tag">扫描根：/var/log /var/lib/docker /home /opt /srv</span><span class="tag">超时 2 分钟</span></div>
      <div class="mini-list">${dirs.map(d => `<div class="mini-row"><div style="min-width:180px;flex:1"><div class="m-title mono" style="font-size:11.5px">${esc(d[0])}</div><div class="mt8">${bar(d[2], d[3])}</div></div><b class="mono" style="width:64px;text-align:right">${esc(d[1])}</b></div>`).join('')}</div>
      <div class="row mt12"><button class="btn" onclick="planningToast('磁盘分析')">${icon('play', 'ic-sm')} 重新扫描（M2b 规划）</button><span class="small muted">不扫描 /proc /sys /dev；不跟随 symlink；结果保留 7 天</span></div>
      <div class="footnote" style="margin-top:14px;padding-top:10px;border-top:1px solid var(--line)">${icon('info', 'ic-sm')} 扫描在 helper 中以限流方式执行；用户只填预配置目录白名单内路径，不接受任意根目录。</div>
    </div></div>
    <div class="card"><div class="card-head"><div class="feat-ic slate" style="width:34px;height:34px">${icon('file')}</div><div><h3 class="card-title">只读文件浏览 <span class="ph m3">M3</span></h3><div class="card-sub">白名单根目录内 · realpath 校验 · 禁止 symlink 逃逸</div></div><span style="margin-left:auto">${pill('预览数据', 'neutral')}</span></div><div class="card-body">
      <div class="code-block" style="background:#f8fafc;color:#334155;border:1px solid var(--line);padding:9px 11px">/var/log/nginx/  <span class="muted">·  只读</span></div>
      <table class="table mt8" style="min-width:0"><thead><tr><th>名称</th><th>大小</th><th>修改时间</th><th>类型</th></tr></thead><tbody>
        <tr><td class="mono">access.log</td><td>3.1 GB</td><td>今天 13:12</td><td><span class="tag">文本</span></td></tr>
        <tr><td class="mono">error.log</td><td>812 MB</td><td>今天 12:48</td><td><span class="tag">文本</span></td></tr>
        <tr><td class="mono">nginx.conf</td><td>3.2 KB</td><td>12 月 29 日</td><td><span class="tag">配置</span></td></tr>
        <tr><td class="mono">../sites-enabled/</td><td>—</td><td>—</td><td><span class="tag">目录</span></td></tr>
      </tbody></table>
      <div class="row mt12"><button class="btn" onclick="planningToast('只读文件浏览')">${icon('eye', 'ic-sm')} 只读预览前 8KB（M3 规划）</button><button class="btn danger" onclick="toast('明确不做：文件编辑 / 上传 / 下载 / 压缩解压（请使用 SFTP/SSH 并遵循变更流程）。','info')">${icon('x', 'ic-sm')} 编辑 / 上传（不做）</button></div>
      <div class="row mt8"><span class="tag green">仅白名单根目录</span><span class="tag green">不跟随 symlink</span><span class="tag amber">单文件读取上限可配</span></div>
    </div></div>
  </div>
  <div class="note-grid mt16">
    <div class="note-card"><h4>${icon('shield')} 安全边界</h4><p>磁盘分析与文件浏览只读；任何路径先做 realpath 校验并在白名单根目录内。文件编辑、上传、下载、压缩解压（含 zip slip 风险）整体不在产品范围——用 SFTP/SSH 完成。</p></div>
    <div class="note-card"><h4>${icon('archive')} 与安全清理的关系</h4><p>M1 的「安全清理（journald / 包缓存）」是固定命令模板的受控动作，在 dry-run 后执行；它不依赖磁盘分析 UI。磁盘分析只是定位占用来源的只读工具（M2b）。</p></div>
    <div class="note-card"><h4>${icon('clock')} 性能与限流</h4><p>异步 Job 执行：nice/ionice 降低优先级，限制扫描时长（默认 2 分钟，可配至 10 分钟）与并发；不阻塞采集与告警主链路。</p></div>
  </div>`;
}

/* ------------------------------ Backup & restore ------------------------------ */
function runBackupNow() {
  if (state.backupBusy) return;
  state.backupBusy = true; render();
  setTimeout(() => {
    state.backupBusy = false; state.backupDone = true;
    if (!state.backupAdded) {
      state.backupAdded = true;
      DATA.backups.unshift({ id: 'B-20261231-02', type: '平台自身备份（手动触发）', target: '本地加密卷 + 离线副本', size: '187 MB', time: '今天 ' + nowTime(), status: 'success', checksum: 'sha256: ' + simpleHash('backup' + Date.now()).slice(0, 4) + '…' + simpleHash('end' + Date.now()).slice(0, 4), includes: '4 个 SQLite 库 + VM 快照 + CA / 主密钥材料' });
    }
    logAudit({ action: 'BACKUP_RUN', target: '平台自身备份 · 手动触发 · 187 MB · 校验通过', actorType: 'user' });
    toast('平台备份完成并加密（演示）：187 MB，校验通过，已写审计。', 'success', '备份成功');
    if (state.view === 'backup') render();
  }, 1300);
}
function completeDrill() {
  const pending = state.drillSteps.some(s => !s.done);
  if (!pending) { toast('恢复演练已全部完成（演示）。', 'info'); return; }
  state.drillSteps.forEach(s => { s.done = true; s.plan = false; });
  logAudit({ action: 'RESTORE_DRILL', target: '平台自身恢复演练 · 全链检查通过（演示）', actorType: 'user' });
  toast('恢复演练全链检查通过（演示）：重装 → 恢复 → 审计链校验 → Agent 重握手 → 历史密文可读，已写审计。', 'success', '恢复演练完成');
  render();
}
function verifyBackupChecksum(id) {
  const b = DATA.backups.find(x => x.id === id); if (!b) return;
  if (b.status === 'failed') { toast('该备份失败，无可校验产物。', 'warn'); return; }
  logAudit({ action: 'BACKUP_VERIFY', target: `${id} · 校验和匹配` });
  toast(`${id} 校验和匹配，清单完整（演示）。`, 'success', '校验通过');
}
function retryBackup(id) {
  logAudit({ action: 'BACKUP_RETRY', target: `${id} · 失败重试已入队` });
  toast('已加入重试队列（演示）：失败原因「目标目录不可写」需先修复。', 'info');
}
function renderBackup() {
  const steps = state.drillSteps;
  const allDone = steps.every(s => s.done);
  return head('备份与恢复', 'M1：平台自身备份 + 真实恢复演练（验收硬项）。M2b 规划：业务数据备份到本地 / S3，恢复必须到新目录。备份含 CA 与主密钥材料，使用独立备份密钥加密。', 'M1', 'P-BAK-01 / P-BAK-02', `<button class="btn sm" onclick="toast('备份加密口令与备份包分开保存（密码管理器/离线介质）。演示环境不展示真实密钥。','info')">${icon('key')} 密钥存放说明</button>`)
  + `<div class="grid g4 mb16">
      <div class="kpi"><div class="kpi-ic green">${icon('archive')}</div><div><div class="kpi-label">最近平台备份</div><div class="kpi-val" style="font-size:18px">今天 10:05</div><div class="kpi-note">186 MB · 校验通过 · 含密钥材料</div></div></div>
      <div class="kpi"><div class="kpi-ic blue">${icon('clock')}</div><div><div class="kpi-label">下次计划</div><div class="kpi-val" style="font-size:18px">明日 03:00</div><div class="kpi-note">每日 · 保留 30 份 / 14 天（可配）</div></div></div>
      <div class="kpi"><div class="kpi-ic amber">${icon('lock')}</div><div><div class="kpi-label">加密方式</div><div class="kpi-val" style="font-size:18px">AES-256-GCM</div><div class="kpi-note">备份密钥与备份包分离 · 不存同机同目录</div></div></div>
      <div class="kpi"><div class="kpi-ic ${allDone ? 'green' : 'slate'}">${icon(allDone ? 'check' : 'alert')}</div><div><div class="kpi-label">恢复演练（M1 硬项）</div><div class="kpi-val" style="font-size:18px">${allDone ? '全链通过 ✓' : steps.filter(s => s.done).length + ' / ' + steps.length + ' 步待办'}</div><div class="kpi-note">没有验证过的备份 = 没有备份</div></div></div>
    </div>
    <div class="grid g2" style="align-items:start">
      <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('archive')} 平台自身备份 · M1</h3><div class="card-sub">备份内容与恢复要素</div></div><span class="ph m1" style="margin-left:auto">M1 · 可用版</span></div><div class="card-body">
        <div class="grid g2" style="gap:8px 16px"><div class="mini-list"><div class="mini-row">${icon('database', 'ic-sm')}<div><div class="m-title">SQLite 四个库</div><div class="m-sub">config / jobs / audit（hash-chain）/ ai（M2a）；VACUUM INTO</div></div></div><div class="mini-row">${icon('activity', 'ic-sm')}<div><div class="m-title">VictoriaMetrics 快照</div><div class="m-sub">vmbackup / snapshot · 30 天原始保留不降采样</div></div></div><div class="mini-row">${icon('lock', 'ic-sm')}<div><div class="m-title">CA 私钥 + 主密钥（加密）</div><div class="m-sub">重装后 Agent 无需重装即可重握手；密文可解密</div></div></div></div>
        <div class="mini-list"><div class="mini-row">${icon('file', 'ic-sm')}<div><div class="m-title">配置与服务清单</div><div class="m-sub">config.yaml、版本、schema 迁移版本、锚点文件</div></div></div><div class="mini-row">${icon('shield', 'ic-sm')}<div><div class="m-title">加密与校验</div><div class="m-sub">独立口令派生密钥（Argon2id → AES-256-GCM），manifest SHA-256</div></div></div><div class="mini-row">${icon('alert', 'ic-sm')}<div><div class="m-title">告警</div><div class="m-sub">失败 / 超期未成功进入平台自监控与通知；保留份数可配</div></div></div></div></div>
        <div class="row mt12"><button class="btn primary" onclick="runBackupNow()" ${state.backupBusy ? 'disabled' : ''}>${state.backupBusy ? '<span class="spinner" style="border-top-color:#fff;border-color:rgba(255,255,255,.3);width:13px;height:13px"></span> 正在备份并加密…' : icon('archive') + ' 立即备份（演示）'}</button><span class="small muted">计划任务每日 03:00；手动触发会写审计。</span></div>
      </div></div>
      <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('refresh')} 真实恢复演练 · 全链检查表</h3><div class="card-sub">M1 必须实际执行一次，不只是点击按钮</div></div><span class="pill ${allDone ? 'ok' : 'warn'}"><i></i>${allDone ? '已完成' : '待完成'}</span></div><div class="card-body">
        <ul class="backup-check">${steps.map((s, i) => `<li class="${s.done ? '' : 'off'}">${icon(s.done ? 'check' : 'clock')}<div><b>${i + 1}. ${esc(s.t)}</b><div class="small muted">${esc(s.d)}</div></div></li>`).join('')}</ul>
        <div class="warn-banner gray mt12" style="margin-bottom:10px">${icon('info')}<div>M1 验证已有密文（通知渠道密钥 / S3 凭据等）；从 M2a 起追加验证历史 AI 会话解密与终端录像回放。</div></div>
        <div class="row"><button class="btn primary" onclick="completeDrill()">${allDone ? '演练已完成' : '模拟完成恢复演练（演示）'}</button><button class="btn" onclick="toast('演练应在隔离环境进行：重装 → 解密导入备份 → 恢复 SQLite + VM → 校验审计链 → Agent 重握手 → 历史密文可读。','info','操作规程')">查看操作规程</button></div>
      </div></div>
    </div>
    <div class="section-head"><h2>备份记录</h2><p>平台自身（M1）+ 业务数据（M2b，规划预览）。校验和、加密状态与失败原因均留痕。</p></div>
    <div class="table-wrap"><table class="table"><thead><tr><th>备份 ID</th><th>类型</th><th>目标</th><th>大小</th><th>时间</th><th>状态</th><th>校验和</th><th>操作</th></tr></thead><tbody>${DATA.backups.map(b => { const planned = b.type.includes('业务备份'); return `<tr><td><div class="strong mono">${esc(b.id)}</div><div class="sub">${esc(b.includes)}</div></td><td>${esc(b.type)}${planned ? ' <span class="ph m2b">M2b 规划</span>' : ''}</td><td>${esc(b.target)}</td><td>${esc(b.size)}</td><td>${esc(b.time)}</td><td>${b.status === 'success' ? pill('成功', 'ok', true) : planned ? pill('失败 · 示例', 'crit', true) : pill('失败', 'crit', true)}</td><td class="mono small">${esc(b.checksum)}</td><td><div class="actions">${planned ? `<button class="btn xs" onclick="planningToast('业务数据备份')">规划演示</button>` : b.status === 'success' ? `<button class="btn xs" onclick="verifyBackupChecksum('${b.id}')">校验</button>` : `<button class="btn xs" onclick="retryBackup('${b.id}')">重试</button>`}</div></td></tr>`; }).join('')}</tbody></table></div>
    <div class="grid g2 mt16" style="align-items:start">
      <div class="card" style="border-style:dashed;background:linear-gradient(180deg,#fff,#fbfcfe)"><div class="card-head"><div class="feat-ic amber" style="width:34px;height:34px">${icon('database')}</div><div><h3 class="card-title">业务数据备份与恢复 <span class="ph m2b">M2b · 规划</span></h3><div class="card-sub">路径 tar / MySQL / PostgreSQL dump → 本地或 S3 兼容；恢复到新目录</div></div></div><div class="card-body" style="padding-top:8px"><div class="row mb12"><span class="tag">保留份数 / 天数</span><span class="tag">失败重试 2 次 + 告警</span><span class="tag">恢复到新目录（禁止覆盖原路径）</span><span class="tag">凭据加密、不经命令行明文</span></div><p class="small muted" style="line-height:1.7;margin:0 0 10px">备份上传由控制端执行；helper 只生成本地备份文件与校验和（不联网）。恢复为 L3 动作：填写原因 + 二次确认，M3 可在生产环境启用双人确认。</p><div class="row"><button class="btn" onclick="planningToast('业务数据备份')">新建备份策略（M2b 规划）</button><button class="btn" onclick="planningToast('恢复到新目录')">恢复向导预览（M2b 规划）</button></div></div></div>
      <div class="note-card"><h4>${icon('shield')} 备份安全底线</h4><p>① 备份包必须包含恢复所需的 CA 与主密钥材料；② 备份加密密钥与备份包分开存放（否则加密没有意义）；③ 恢复演练使用隔离环境，避免覆盖生产数据目录；④ S3 endpoint 等出站目标同样经过 SSRF 守卫与管理员显式配置。</p></div>
    </div>`;
}

/* ------------------------------ Security baseline (M3) ------------------------------ */
function renderSecurity() {
  const score = 72;
  return head('安全基线 · 补丁与漏洞（只读）', 'M3 规划：对主机做只读安全基线与待更新包摘要，给出评分与建议；可由管理员显式导入外部扫描器结果。不自动修复、不自动打补丁、不自动封禁。', 'M3', 'P-SEC-01 / P-SEC-02 / P-SEC-03 · M3 · 规划预览', `<span class="demo-flag" title="M3 规划页，未上线">规划预览 · 不会修复</span>`)
  + `<div class="warn-banner gray">${icon('info')}<div><b>M3 规划页（未上线）：</b>以下为只读检查的界面预览与模拟结果；页面不提供“一键修复”按钮。真正的修复仍需人工评估并通过受控动作 / 变更流程完成。WAF、EDR、防篡改、漏洞扫描引擎明确不做。</div></div>
  <div class="grid g4 mb16">
    <div class="kpi"><div class="kpi-ic amber">${icon('shield')}</div><div><div class="kpi-label">只读基线评分（web-01）</div><div class="kpi-val">${score}<small> / 100</small></div><div class="kpi-note">仅建议，不自动修复</div></div></div>
    <div class="kpi"><div class="kpi-ic green">${icon('lock')}</div><div><div class="kpi-label">SSH / 防火墙</div><div class="kpi-val" style="font-size:18px">2 / 2 通过</div><div class="kpi-note">root 登录禁用 · 密码登录禁用 · ufw 启用</div></div></div>
    <div class="kpi"><div class="kpi-ic amber">${icon('alert')}</div><div><div class="kpi-label">待复核项</div><div class="kpi-val">2</div><div class="kpi-note">sudoers NOPASSWD · 3 个安全更新</div></div></div>
    <div class="kpi"><div class="kpi-ic slate">${icon('file')}</div><div><div class="kpi-label">外部扫描报告</div><div class="kpi-val" style="font-size:18px">只读导入</div><div class="kpi-note">M3：手动上传 JSON/CSV 或对接现有扫描器</div></div></div>
  </div>
  <div class="grid g2" style="align-items:start">
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('shield')} 基线检查项 · web-01</h3><div class="card-sub">全部只读采集；管理员可查看原始只读证据</div></div><span class="ph m3" style="margin-left:auto">M3 · 规划</span></div><div class="card-body" style="padding-top:4px"><div class="mini-list">
      ${[['SSH：root 登录禁用、密码登录禁用、端口非默认', '通过', 'ok'], ['防火墙：ufw 启用，默认拒绝入站；仅放行 22/80/443', '通过', 'ok'], ['sudoers：发现 1 条 NOPASSWD 规则（/usr/bin/systemctl）', '建议复核', 'warn'], ['SUID 文件：较基线新增 0 个', '通过', 'ok'], ['开放端口：22 / 80 / 443 / 8443（8443 仅内网）', '符合预期', 'ok'], ['系统更新：3 个安全更新待安装（openssl / nginx / curl）', '待评估', 'warn']].map(r => `<div class="mini-row"><span class="signal ${r[2] === 'ok' ? 'good' : 'mid'}"><i></i></span><div><div class="m-title">${esc(r[0])}</div><div class="m-sub">只读检查 · 结果写入时间线</div></div><span class="tag ${r[2] === 'ok' ? 'green' : 'amber'}" style="margin-left:auto">${esc(r[1])}</span></div>`).join('')}
    </div></div></div>
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('file')} 待更新包摘要（只读）</h3><div class="card-sub">只展示可读查询结果，不自动升级</div></div><span class="ph m3" style="margin-left:auto">M3 · 规划</span></div><div class="card-body"><div class="table-wrap inside"><table class="table" style="min-width:0"><thead><tr><th>包</th><th>当前版本</th><th>可用更新</th><th>类型</th></tr></thead><tbody>
      <tr><td class="strong">openssl</td><td class="mono small">3.0.13-0ubuntu0.4</td><td class="mono small">3.0.13-0ubuntu0.5</td><td>${pill('安全', 'crit')}</td></tr>
      <tr><td class="strong">nginx</td><td class="mono small">1.24.0-2ubuntu7.2</td><td class="mono small">1.24.0-2ubuntu7.3</td><td>${pill('安全', 'crit')}</td></tr>
      <tr><td class="strong">curl</td><td class="mono small">8.5.0-2ubuntu10.2</td><td class="mono small">8.5.0-2ubuntu10.3</td><td>${pill('安全', 'crit')}</td></tr>
      <tr><td class="strong">vim</td><td class="mono small">9.1.0016-1ubuntu7.2</td><td class="mono small">9.1.0016-1ubuntu7.3</td><td><span class="tag">普通更新</span></td></tr>
    </tbody></table></div><div class="row mt12"><button class="btn" disabled>生成升级建议（M3 之后）</button><span class="small muted">不自动修复 · 不自动打补丁</span></div></div></div>
  </div>
  <div class="note-grid mt16">
    <div class="note-card"><h4>${icon('x')} 不做的东西</h4><p>WAF、EDR、防篡改、病毒查杀、自动封禁 IP、自动打补丁、自动修复。项目定位是受控运维台，不做主机安全全套产品。</p></div>
    <div class="note-card"><h4>${icon('users')} 与云安全中心 / 宝塔的差别</h4><p>云安全中心与宝塔企业版提供更完整的主机安全能力矩阵。我们的安全页仅提供只读检查与建议，用于日常运维风险提示，不替代专业安全产品。</p></div>
    <div class="note-card"><h4>${icon('lock')} 只读采集边界</h4><p>基线采集通过 helper 的固定只读检查方法；新增检查项需安全评审与负向测试，不允许变成任意文件读取或命令执行通道。</p></div>
  </div>`;
}

/* ------------------------------ IAM ------------------------------ */
function iamUsers() {
  if (!state.iamUsers) state.iamUsers = [
    { name: '张工', role: '管理员', scope: '全部主机', twofa: '强制 · 已绑定', status: '启用', last: '今天 13:05', color: '张' },
    { name: '李工', role: '运维', scope: '生产 · 数据 / 应用', twofa: '强制 · 已绑定', status: '启用', last: '今天 11:42', color: '李' },
    { name: '王工', role: '只读', scope: '全部主机（不可读原始日志）', twofa: '可选 · 已绑定', status: '启用', last: '今天 09:12', color: '王' },
    { name: 'break-glass', role: '应急管理员（离线凭据）', scope: '全部主机', twofa: '离线封存', status: '未启用', last: '—', color: '!' }
  ];
  return state.iamUsers;
}
function iamTokens() {
  if (!state.iamTokens) state.iamTokens = [
    { id: 'tok-01', name: 'grafana-readonly', scopes: 'hosts:read, metrics:read, alerts:read', expires: '30 天后过期', created: '2026-12-01', status: '有效', prefix: 'mmr_pat_7f3a…' },
    { id: 'tok-02', name: 'ci-smoke-check', scopes: 'hosts:read, actions:read, runbooks.read（无写）', expires: '90 天后过期', created: '2026-12-20', status: '有效', prefix: 'mmr_pat_c9d2…' }
  ];
  return state.iamTokens;
}
function openInviteUser() {
  openModal(`<div class="modal" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>添加用户（演示）</h3><div class="m-sub">P-IAM-01 · M1 · 写权限账号必须绑定 TOTP</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body"><div class="field"><label>姓名 / 用户名</label><input class="input" id="newUserName" placeholder="例如：赵工"></div><div class="grid g2"><div class="field"><label>角色</label><select class="input" id="newUserRole"><option>运维</option><option>只读</option><option>管理员</option></select></div><div class="field"><label>主机范围</label><select class="input" id="newUserScope"><option>全部主机</option><option>生产分组</option><option>生产 · 数据</option></select></div></div><div class="risk-banner info">${icon('lock')}<div>用户首次登录会被强制设置强密码并绑定 TOTP；运维 / 管理员未绑定 TOTP 前无法进入业务页面。角色与范围变更会写审计。</div></div></div><div class="modal-foot"><button class="btn" onclick="closeModal()">取消</button><button class="btn primary" onclick="saveInviteUser()">创建用户（演示）</button></div></div>`);
}
function saveInviteUser() {
  const name = ($('#newUserName').value || '').trim() || '新用户';
  const role = $('#newUserRole').value; const scope = $('#newUserScope').value;
  iamUsers().push({ name, role, scope, twofa: role === '只读' ? '可选 · 待绑定' : '强制 · 待绑定', status: '待首次登录', last: '—', color: name.slice(0, 1) });
  logAudit({ action: 'USER_CREATE', target: `${name} · ${role} · ${scope}` });
  closeModal(); toast(`已创建用户「${esc(name)}」（${role}），首次登录将强制改密与绑定 TOTP（演示）。`, 'success', '用户已创建'); render();
}
function revokeToken(id) {
  const t = iamTokens().find(x => x.id === id); if (!t) return;
  t.status = '已吊销';
  logAudit({ action: 'TOKEN_REVOKE', target: `API Token ${t.name} (${t.prefix})` });
  toast(`Token「${esc(t.name)}」已吊销，立即生效（演示）。`, 'info'); render();
}
function openTokenModal() {
  openModal(`<div class="modal" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>创建 API Token（演示）</h3><div class="m-sub">P-IAM-03 · M2a · scope 白名单 + 短过期</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body"><div class="field"><label>名称</label><input class="input" id="tkName" placeholder="例如：monitoring-bot"></div><div class="field"><label>作用域（白名单）</label><select class="input" id="tkScope"><option>只读：hosts:read, metrics:read, alerts:read</option><option>只读 + 告警写：alerts:read, alerts:write（低风险）</option><option>审计只读：audit:read</option></select></div><div class="field"><label>有效期</label><select class="input" id="tkExp"><option>30 天</option><option>90 天（最长）</option><option>7 天</option></select></div><div class="risk-banner info">${icon('shield')}<div>Token 不能授予终端、批量、恢复、用户管理等高风险作用域；写 Token 也无法通过 TOTP，因此只允许低风险结构化动作。Token 明文仅在创建时显示一次。</div></div></div><div class="modal-foot"><button class="btn" onclick="closeModal()">取消</button><button class="btn primary" onclick="saveTokenDemo()">创建 Token（演示）</button></div></div>`);
}
function saveTokenDemo() {
  const name = ($('#tkName').value || '').trim() || 'demo-token';
  const scopes = $('#tkScope').value; const exp = $('#tkExp').value;
  const raw = 'mmr_pat_' + simpleHash(name + Date.now());
  iamTokens().unshift({ id: 'tok-' + (iamTokens().length + 1), name, scopes, expires: exp + '后过期', created: '今天', status: '有效（明文仅显示一次）', prefix: raw.slice(0, 18) + '…' });
  logAudit({ action: 'TOKEN_CREATE', target: `API Token ${name} · ${scopes}` });
  closeModal(); toast(`Token「${esc(name)}」已创建，明文：${raw}（仅显示一次，请立即保存；演示值不可用于真实系统）。`, 'success', 'Token 已创建', 'API Token'); render();
}
function renderIam() {
  const users = iamUsers(), tokens = iamTokens();
  return head('用户与权限', '本地账号 + 三角色 RBAC；写权限 / 终端账号强制 TOTP（无关闭开关）；M2a 支持主机 / 分组范围与受控 API Token；M3 才规划 OIDC / Passkey 与自定义角色。', 'M1', 'P-IAM-01 / P-IAM-02 / P-IAM-03', `<button class="btn sm" onclick="openInviteUser()">${icon('plus')} 添加用户</button>`)
  + `<div class="grid g4 mb16">
      <div class="kpi"><div class="kpi-ic violet">${icon('lock')}</div><div><div class="kpi-label">强制 TOTP</div><div class="kpi-val" style="font-size:18px">写权限账号必选</div><div class="kpi-note">管理员 / 运维无关闭开关；提供恢复码</div></div></div>
      <div class="kpi"><div class="kpi-ic blue">${icon('users')}</div><div><div class="kpi-label">角色</div><div class="kpi-val">3<small> 内置角色</small></div><div class="kpi-note">管理员 / 运维 / 只读；M3 自定义角色</div></div></div>
      <div class="kpi"><div class="kpi-ic amber">${icon('key')}</div><div><div class="kpi-label">应急管理员</div><div class="kpi-val" style="font-size:18px">离线 break-glass</div><div class="kpi-note">启用需原因并全渠道告警，事后轮换</div></div></div>
      <div class="kpi"><div class="kpi-ic slate">${icon('shield')}</div><div><div class="kpi-label">会话策略</div><div class="kpi-val" style="font-size:18px">30 分钟空闲</div><div class="kpi-note">绝对 12 小时 · 登录失败 5 次锁定 5 分钟</div></div></div>
    </div>
    <div class="split">
      <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('users')} 用户</h3><div class="card-sub">角色 / 主机范围 / TOTP 状态</div></div><span class="small muted">${users.length} 个账号</span></div><div class="card-body" style="padding-top:4px"><div class="table-wrap inside" style="border:0;box-shadow:none"><table class="table" style="min-width:640px"><thead><tr><th>用户</th><th>角色</th><th>主机范围</th><th>TOTP</th><th>状态 / 最近登录</th><th>操作</th></tr></thead><tbody>${users.map((u, i) => `<tr><td><div class="row" style="flex-wrap:nowrap"><div class="avatar" style="${u.role.includes('应急') ? 'background:linear-gradient(135deg,#f59e0b,#b45309)' : ''}">${esc(u.color)}</div><div><div class="strong">${esc(u.name)}</div><div class="sub">${i === 0 ? '演示账号 · 当前登录' : '本地账号'}</div></div></div></td><td><span class="tag ${u.role === '管理员' ? 'blue' : u.role === '运维' ? 'green' : 'amber'}">${esc(u.role)}</span></td><td class="small">${esc(u.scope)}</td><td><span class="tag ${u.twofa.includes('强制') || u.twofa.includes('封存') ? 'green' : 'amber'}">${esc(u.twofa)}</span></td><td>${u.status === '启用' ? pill('启用', 'ok', true) : pill(u.status, 'neutral', true)}<div class="sub">${esc(u.last)}</div></td><td><button class="btn xs" onclick="toast('演示：不可查看用户密码或 TOTP secret；管理员只能重置与强制重新绑定。','info')">重置 2FA</button></td></tr>`).join('')}</tbody></table></div></div></div>
      <div class="stack"><div class="card"><div class="card-head"><div><h3 class="card-title">${icon('shield')} 角色能力速览</h3><div class="card-sub">不存在任何可绕过动作白名单 / 确认 / 审计的角色</div></div></div><div class="card-body" style="padding-top:4px"><div class="mini-list">
        <div class="mini-row" style="align-items:flex-start"><span class="tag blue" style="margin-top:2px">管理员</span><div><div class="m-title">全部管理能力</div><div class="m-sub">用户 / 角色 / 系统设置 / 主机接入与能力 / 备份恢复 / 审计导出 · 强制 TOTP</div></div></div>
        <div class="mini-row" style="align-items:flex-start"><span class="tag green" style="margin-top:2px">运维</span><div><div class="m-title">按主机范围执行</div><div class="m-sub">查看指标/日志（logs.read）/ 确认与静默告警 / L2 受控动作（需能力与范围）/ Web SSH（如授权）· 强制 TOTP</div></div></div>
        <div class="mini-row" style="align-items:flex-start"><span class="tag amber" style="margin-top:2px">只读</span><div><div class="m-title">只读视图</div><div class="m-sub">总览 / 主机 / 指标 / 告警 / 证书；默认不可读原始日志；可安全使用 AI（继承范围）</div></div></div>
      </div></div></div>
      <div class="note-card"><h4>${icon('key')} 应急与治理</h4><p>break-glass 管理员凭据仅离线保存；启用需填写原因并触发全渠道告警，事后必须禁用并轮换。API 写 Token 不能通过 TOTP，因此不授予终端 / 批量 / 恢复 / 用户管理 scope；建议全部设置短过期并可即时吊销。</p></div></div>
    </div>
    <div class="section-head"><h2>API Token <span class="ph m2a" style="margin-left:6px">M2a · 演示</span></h2><p>限作用域、短过期、可吊销；明文只在创建时显示一次。</p><div class="right-tools"><button class="btn sm primary" onclick="openTokenModal()">${icon('plus', 'ic-sm')} 创建 Token（演示）</button></div></div>
    <div class="table-wrap"><table class="table"><thead><tr><th>名称</th><th>Token 前缀</th><th>作用域</th><th>有效期</th><th>状态</th><th>操作</th></tr></thead><tbody>${tokens.map(t => `<tr><td class="strong">${esc(t.name)}</td><td class="mono small">${esc(t.prefix)}</td><td class="small">${esc(t.scopes)}</td><td>${esc(t.expires)}</td><td>${t.status === '有效' || t.status.startsWith('有效') ? pill('有效', 'ok', true) : pill('已吊销', 'neutral', true)}</td><td><button class="btn xs ${t.status === '有效' || t.status.startsWith('有效') ? 'danger' : ''}" ${t.status === '已吊销' ? 'disabled' : ''} onclick="revokeToken('${t.id}')">吊销</button></td></tr>`).join('')}</tbody></table></div>
    <div class="warn-banner gray mt16">${icon('info')}<div><b>M3 规划：</b>OIDC（Keycloak / Authentik 等）、Passkey 无密码登录、自定义角色；当前不提供。M1 仅本地账号 + 三角色 + 强制 TOTP + break-glass 预案。</div></div>`;
}

/* ------------------------------ Audit ------------------------------ */
function setAuditTab(k) { state.auditTab = k; render(); }
function auditVerifyResultHtml() {
  const v = state.auditVerify; if (!v) return '';
  if (v.ok) return `<div class="warn-banner blue" style="margin-bottom:12px;background:#ecfdf5;border-color:#a7f3d0;color:#065f46">${icon('shield')}<div><b>校验通过（tamper-evident）：</b>${esc(v.msg)}</div></div>`;
  return `<div class="warn-banner red" style="margin-bottom:12px">${icon('alert')}<div><b>校验失败：</b>${esc(v.msg)} <span class="small">（可发现篡改，不等同于绝对防篡改；生产环境请同时外发每日头哈希锚点。）</span></div></div>`;
}
function verifyAudit() {
  const chronological = state.audit.slice().reverse();
  let expectedPrev = 'genesis'; let fail = null;
  for (const ev of chronological) {
    const computed = simpleHash(expectedPrev + JSON.stringify([ev.time, ev.actor, ev.action, ev.target, ev.result]));
    if (ev.hash !== computed) { fail = ev; break; }
    expectedPrev = ev.hash;
  }
  if (fail) {
    state.auditVerify = { ok: false, msg: `从 seq ${fail.seq}（${fail.time} · ${fail.action}）起哈希不匹配，链在此断裂。已定位到被修改的记录：${fail.target}。`, seq: fail.seq };
    logAudit({ action: 'AUDIT_VERIFY', target: 'hash-chain 校验', result: '失败（检测到篡改）' });
    toast(`审计链校验失败：seq ${fail.seq} 起不匹配。`, 'error', '发现篡改');
  } else {
    state.auditVerify = { ok: true, msg: `已校验 ${state.audit.length} 条记录，hash-chain 连续；最新头哈希 ${state.audit[0].hash.slice(0, 16)}…；每日锚点文件与头哈希一致。` };
    logAudit({ action: 'AUDIT_VERIFY', target: 'hash-chain 校验', result: '通过' });
    toast('审计链校验通过（演示）：所有记录哈希连续，锚点一致。', 'success', '校验通过');
  }
  render();
}
function tamperAudit() {
  const chronological = state.audit.slice().reverse();
  const target = chronological.find(e => e.seq === 105) || chronological[Math.min(5, chronological.length - 1)];
  target.result = '成功（已被篡改）';
  state.tamperedSeq = target.seq; state.auditVerify = null; state.auditTamperedBackup = true;
  toast(`已模拟篡改 seq ${target.seq} 的 result 字段（未更新 hash）。点击「校验审计链」验证能否发现。`, 'warn', '演示：模拟篡改');
  render();
}
function untamperAudit() {
  initAuditChain(); state.tamperedSeq = null; state.auditVerify = null;
  toast('已恢复初始演示审计记录（新增的演示记录也会被重置）。', 'info'); render();
}
function replayDemo(id) {
  openModal(`<div class="modal wide" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>终端录像回放 · ${esc(id)}</h3><div class="m-sub">P-AUD-03 · 只读回放 · 回放行为已记审计 · 页面标注“未做命令过滤”</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body"><div class="warn-banner" style="margin-bottom:12px">${icon('alert')}<div><b>未做命令过滤：</b>录像完整记录使用者在真实 OS 用户权限下的输入与输出；不要将终端误认为结构化受控动作。</div></div><div class="terminal"><div class="term-bar"><span class="term-dots"><i></i><i></i><i></i></span><span>回放 ${esc(id)} · ops@web-01 · 04:32</span><span class="rec" style="background:rgba(59,130,246,.16);color:#93c5fd">REPLAY ×1</span></div><div class="term-body"><span class="td"># 2026-12-31 09:40:12 UTC · 用户 张工 · 原因：排查磁盘写入失败</span>\n<span class="tp">ops@web-01:~$</span> df -h\nFilesystem      Size  Used Avail Use% Mounted on\n/dev/vda1        80G   71G  4.8G  91% /\n<span class="tp">ops@web-01:~$</span> systemctl status nginx --no-pager\n● nginx.service - A high performance web server\n     Active: active (running)\n<span class="tp">ops@web-01:~$</span> tail -n 20 /var/log/nginx/error.log\n2026/12/31 12:48:02 [crit] write() failed (28: No space left on device)\n<span class="td"># 录像结束 · 09:44:44 UTC · 输入/输出流 1.2 MB · 加密存储</span></div></div></div><div class="modal-foot"><span class="left-note">${icon('lock', 'ic-sm')} 回放/下载需审计权限，且再次写入审计</span><button class="btn" onclick="closeModal()">关闭</button></div></div>`);
  logAudit({ action: 'RECORDING_REPLAY', target: `${id} · 终端录像回放` });
}
function renderAudit() {
  const tab = state.auditTab || 'op';
  const tabs = [['op', '操作审计', state.audit.length], ['login', '登录审计 <span class="ph m2a">M2a</span>', DATA.loginAudit.length], ['ai', 'AI 交互审计 <span class="ph m2a">M2a</span>', DATA.aiAudit.length], ['rec', '终端录像 <span class="ph m2a">M2a</span>', DATA.recordings.length]];
  let body = '';
  if (tab === 'op') {
    body = auditVerifyResultHtml() + `<div class="row mb12"><button class="btn primary" onclick="verifyAudit()">${icon('shield')} 校验审计链</button>${state.tamperedSeq ? `<button class="btn" onclick="untamperAudit()">${icon('refresh')} 恢复演示数据</button><span class="tag amber">演示：已篡改 seq ${state.tamperedSeq}</span>` : `<button class="btn danger" onclick="tamperAudit()">${icon('alert')} 模拟篡改一条审计（看校验效果）</button>`}<button class="btn" onclick="toast('演示：导出 JSONL/CSV 需 audit.export 权限，导出本身也记审计。','info')">${icon('download')} 导出（演示）</button><div class="spacer"></div><span class="small muted">${icon('lock', 'ic-sm')} 只追加 · UI 无改删接口 · 每日锚点 2026-12-31: ${state.audit[0].hash.slice(0, 12)}…</span></div>`
    + `<div class="table-wrap"><table class="table"><thead><tr><th>seq</th><th>时间</th><th>操作人（类型）</th><th>动作</th><th>目标 / 结果</th><th>级别</th><th>Job</th><th>来源 IP</th><th>链哈希（存储值）</th></tr></thead><tbody>${state.audit.map(ev => `<tr style="${ev.seq === state.tamperedSeq ? 'background:#fef2f2' : ''}"><td class="mono small">${ev.seq}${ev.seq === state.tamperedSeq ? ' <span class="tag amber">已篡改</span>' : ''}</td><td class="mono small nowrap">${esc(ev.time)}</td><td><div class="strong">${esc(ev.actor)}</div><div class="sub">${esc(ev.actorType)}</div></td><td><span class="tag">${esc(ev.action)}</span></td><td><div>${esc(ev.target)}</div><div class="sub">${ev.result === '成功' ? '<span class="signal good"><i></i>成功</span>' : ev.result.includes('拒绝') || ev.result.includes('失败') || ev.result.includes('篡改') ? `<span class="signal bad"><i></i>${esc(ev.result)}</span>` : esc(ev.result)}</div></td><td class="small">${esc(ev.level)}</td><td class="mono small">${esc(ev.job)}</td><td class="mono small">${esc(ev.ip)}</td><td class="mono small">${esc(ev.hash.slice(0, 12))}…</td></tr>`).join('')}</tbody></table></div>`;
  } else if (tab === 'login') {
    body = `<div class="warn-banner blue">${icon('info')}<div>登录成功/失败、2FA 结果与会话管理均写入审计。M2a 增加登录异常提醒（新 IP / 短时多次失败）——只提醒，不自动封禁。</div></div><div class="table-wrap"><table class="table"><thead><tr><th>时间</th><th>账号</th><th>来源 IP</th><th>结果</th><th>认证方式</th><th>详情</th></tr></thead><tbody>${DATA.loginAudit.map(l => `<tr><td class="mono small">${esc(l.time)}</td><td class="strong">${esc(l.user)}</td><td class="mono small">${esc(l.ip)}</td><td>${l.result === '成功' ? pill('成功', 'ok', true) : pill('拒绝', 'crit', true)}</td><td>${esc(l.method)}</td><td class="small muted">${esc(l.detail)}</td></tr>`).join('')}</tbody></table></div>`;
  } else if (tab === 'ai') {
    body = `<div class="warn-banner violet" style="background:#f5f3ff;border-color:#ddd6fe;color:#5b21b6">${icon('bot')}<div><b>AI 交互审计：</b>记录用户发起的 AI 请求、工具名与参数摘要、模型、token 与估算成本；不默认保存原始未脱敏上下文。AI 生成内容与模型回答<b>不作为审计证据</b>，最终执行记录以 /actions 的审计为准。</div></div><div class="table-wrap"><table class="table"><thead><tr><th>时间</th><th>用户</th><th>模型</th><th>工具调用</th><th>tokens</th><th>估算成本</th><th>场景 / 备注</th></tr></thead><tbody>${DATA.aiAudit.map(a => `<tr><td class="mono small">${esc(a.time)}</td><td class="strong">${esc(a.user)}</td><td>${esc(a.model)}</td><td class="mono small">${esc(a.tool)}</td><td class="mono">${esc(a.tokens)}</td><td>${esc(a.cost)}</td><td class="small muted">${esc(a.note)}</td></tr>`).join('')}</tbody></table></div>`;
  } else {
    body = `<div class="warn-banner">${icon('terminal')}<div><b>终端录像（M2a）：</b>完整记录输入输出流与时间戳，加密存储，默认保留 30 天；回放或下载本身也写审计。录像页面显著标注<b>“未做命令过滤”</b>，不要将其当作受控动作通道。</div></div><div class="table-wrap"><table class="table"><thead><tr><th>会话</th><th>用户</th><th>主机</th><th>开始</th><th>时长</th><th>大小</th><th>访问原因</th><th>操作</th></tr></thead><tbody>${DATA.recordings.map(r => `<tr><td class="mono strong">${esc(r.id)}</td><td>${esc(r.user)}</td><td>${esc(r.host)}</td><td>${esc(r.start)}</td><td class="mono">${esc(r.dur)}</td><td>${esc(r.size)}</td><td class="small">${esc(r.reason)}</td><td><button class="btn xs" onclick="replayDemo('${r.id}')">${icon('play', 'ic-sm')} 回放（演示）</button></td></tr>`).join('')}</tbody></table></div>`;
  }
  return head('审计中心', 'hash-chain 只追加审计：M1 操作审计 + M2a 扩展（登录 / AI 交互 / 终端录像）。tamper-evident（可发现篡改），不是绝对防篡改；每日头哈希锚点本地归档并可选外发；到期清理前先归档并生成续链锚点（base_hash）。保留默认 180 天（可配 30–365）。', 'M1', 'P-AUD-01（M1）；P-AUD-02/03/04（M2a）', `<button class="btn sm" onclick="toast('保留策略：审计 180 天 · 录像 30 天 · AI 会话 90 天；清理前先归档并生成续链锚点（02 §7.2）。','info')">${icon('clock')} 保留策略</button>`)
  + `<div class="tabs">${tabs.map(([k, l, c]) => `<button class="tab ${tab === k ? 'active' : ''}" onclick="setAuditTab('${k}')">${l}<span class="count">${c}</span></button>`).join('')}</div>`
  + body;
}

/* ------------------------------ Self-monitoring ------------------------------ */
function renderSelfmon() {
  const metrics = [['micromgr_ingest_points_total{result="ok"}', '4.61M / 天', [32, 36, 41, 39, 44, 42, 47, 45, 49, 46, 51, 48], '#2563eb'], ['micromgr_vm_query_duration_seconds p95', '128 ms', [180, 150, 142, 135, 158, 129, 122, 131, 119, 124, 128, 127], '#0891b2'], ['micromgr_agents_connected', '5 / 5', [5, 5, 5, 5, 4, 4, 5, 5, 5, 5, 5, 5], '#10b981'], ['micromgr_jobs_active', '1', [0, 1, 2, 1, 1, 0, 0, 1, 1, 1, 1, 1], '#d97706']];
  return head('平台自监控', '监控系统自己也要被监控：Agent 在线数、任务积压、SQLite / VM 磁盘、最近备份、CA 到期与自监控指标。监控系统自己挂掉没人知道，就缺了一半。', 'M1', 'P-DASH-02', `<button class="btn sm" onclick="toast('自监控指标已刷新（演示）：/metrics 暴露 Prometheus 格式。','info')">${icon('refresh')} 刷新指标</button>`)
  + `<div class="grid g4 mb16">
      <div class="kpi"><div class="kpi-ic blue">${icon('server')}</div><div><div class="kpi-label">Agent 连接</div><div class="kpi-val">5<small> / 6 在线</small></div><div class="kpi-note">1 待批准 · 0 已批准离线 · 1 主机离线（db-01）</div></div></div>
      <div class="kpi"><div class="kpi-ic green">${icon('cpu')}</div><div><div class="kpi-label">控制端 Go 进程 RSS（示意）</div><div class="kpi-val">318<small> MB</small></div><div class="kpi-note">120 台档目标 ≤2GB（不含 VM / PostgreSQL）· GOMEMLIMIT 1–2GiB</div></div></div>
      <div class="kpi"><div class="kpi-ic amber">${icon('archive')}</div><div><div class="kpi-label">VM 数据目录磁盘</div><div class="kpi-val">62<small>%</small></div><div class="kpi-note">保留 30d · 预计日增 0.1–0.3GB · 余量告警 &lt; 20%</div></div></div>
      <div class="kpi"><div class="kpi-ic slate">${icon('clock')}</div><div><div class="kpi-label">最近成功备份</div><div class="kpi-val" style="font-size:19px">今天 10:05</div><div class="kpi-note">186 MB · 超期未成功将触发告警</div></div></div>
    </div>
    <div class="grid g2" style="align-items:start">
      <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('activity')} 关键自监控指标</h3><div class="card-sub">Prometheus 文本格式（/metrics）· 仅内网抓取 · 演示值</div></div></div><div class="card-body"><div class="grid g2">${metrics.map(m => `<div class="diag-card" style="padding:11px 12px"><div class="small muted mono" style="font-size:10.5px;word-break:break-all">${esc(m[0])}</div><div class="row between mt8"><div><b class="mono" style="font-size:16px">${esc(m[1])}</b></div><div style="width:120px">${sparkline(m[2], m[3], 34)}</div></div></div>`).join('')}</div>
        <div class="state-grid mt12" style="grid-template-columns:repeat(2,minmax(0,1fr))"><div class="state-item"><span>${icon('check')}</span><div><b>任务队列</b><small>1 个执行中 · 0 积压 · 最长等待 0s</small></div></div><div class="state-item"><span>${icon('check')}</span><div><b>SQLite WAL</b><small>audit 1.8MB · jobs 0.4MB · 正常</small></div></div><div class="state-item"><span>${icon('check')}</span><div><b>通知渠道</b><small>飞书 / 邮件 / Webhook 最近发送成功</small></div></div><div class="state-item warn"><span>${icon('clock')}</span><div><b>CA 证书到期</b><small>2027-03-01（60 天）· 提前 30 天提醒</small></div></div></div>
      </div></div>
      <div class="stack">
        <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('refresh')} 平台升级 <span class="ph m2a">M2a</span></h3><div class="card-sub">备份 → 验签 → 迁移 → 健康检查；失败自动回滚</div></div></div><div class="card-body"><div class="mini-list" style="margin-bottom:12px"><div class="mini-row"><span class="tag">1</span><div class="m-title">自动完整备份（SQLite + VM + 密钥）</div></div><div class="mini-row"><span class="tag">2</span><div class="m-title">校验发布包 Ed25519 签名与 SHA-256</div></div><div class="mini-row"><span class="tag">3</span><div class="m-title">只向前 schema migration（失败停止）</div></div><div class="mini-row"><span class="tag">4</span><div class="m-title">/readyz + 冒烟（DB / VM / gRPC）</div></div><div class="mini-row"><span class="tag">5</span><div class="m-title">失败回滚到旧版本并恢复升级前备份</div></div></div><div class="row"><button class="btn primary" onclick="checkUpdateDemo()">${icon('refresh', 'ic-sm')} 检查更新（演示）</button><span class="small muted">当前：v1.0.0-demo</span></div></div></div>
        <div class="note-card"><h4>${icon('alert')} 自监控告警（系统内置，可调阈值）</h4><p>Agent 离线率 · 平台磁盘余量 &lt; 20% / &lt; 10% · 备份超期未成功 · 任务积压 &gt; 100 · 通知连续失败 · CA / 控制端证书 30 天内到期 · VM 写入失败。当前 0 条严重自监控告警（演示）。</p></div>
      </div>
    </div>`;
}
function checkUpdateDemo() {
  openModal(`<div class="modal narrow" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>检查更新</h3><div class="m-sub">P-SYS-03 · 手动触发，不自动升级</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body"><div class="ai-loading"><span class="spinner"></span><div><b>正在检查发布通道…</b><div class="small muted">仅演示，不会联网下载或安装任何内容</div></div></div></div><div class="modal-foot"><button class="btn primary" onclick="closeModal()">关闭</button></div></div>`);
  setTimeout(() => { if (!$('#modalRoot') || !$('#modalRoot').innerHTML) return; closeModal(); toast('当前已是最新版本 v1.0.0-demo；未发现可用更新。', 'info', '检查完成'); }, 1100);
}

/* ------------------------------ Timeline ------------------------------ */
function setTimelineFilter(k) { state.timelineFilter = k; render(); }
function runTimelineSummary() {
  state.timelineSummary = 'loading'; render();
  setTimeout(() => {
    state.timelineSummary = 'done';
    logAudit({ action: 'AI_TIMELINE_SUMMARY', target: '故障时间线摘要 · 12:00–13:20 · 只读' });
    if (state.view === 'timeline') render();
  }, 1400);
}
function renderTimeline() {
  const filters = [['all', '全部事件'], ['alert', '告警'], ['job', '动作 / 任务'], ['backup', '备份'], ['host', '主机 / Agent']];
  const items = DATA.timeline.filter(t => state.timelineFilter === 'all' || t.type === state.timelineFilter);
  const summaryHtml = state.timelineSummary === 'loading' ? `<div class="ai-panel mb16"><div class="ai-loading"><span class="spinner"></span><div><b>正在收集 12:00–13:20 的告警、指标与变更上下文…</b><div class="small muted">调用只读工具 query_alerts / get_recent_changes；不发送任何写请求</div></div></div></div>` : state.timelineSummary === 'done' ? `<div class="ai-panel mb16"><div class="ai-head">${icon('sparkles')} AI 故障摘要 <span class="ph m2a" style="margin-left:6px">M2a</span><span class="spacer"></span><button class="btn sm" onclick="runTimelineSummary()">重新生成</button></div><p style="margin:0 0 6px;font-weight:650;color:#1e3a8a;font-size:13px">12:41 起 web-01 出现日志写入失败，随后触发磁盘告警；db-01 在 12:58 离线是独立事件。</p><ul class="evidence-list"><li><b>web-01：</b>日志显示 “No space left on device”，12:48 磁盘使用率 91% 触发 A-2041（高置信）；12:52 内存 88% 触发 A-2038。</li><li><b>db-01：</b>12:53:42 gRPC 超时，12:58 被标记离线（A-2039）；与 web-01 磁盘无直接关联，需先确认主机/网络。</li><li><b>建议：</b>先对 web-01 执行已预检的「安全清理」并人工确认（预计释放 1.8 GB）；db-01 恢复链路后再查看 Agent 日志。</li></ul><div class="cite-row"><span class="cite">告警 A-2041 / A-2038 / A-2039</span><span class="cite">web-01 日志 12:41–12:48</span><span class="cite">最近变更 12:20–13:12</span></div><div class="ai-disclaimer">${icon('info', 'ic-sm')} AI 生成，仅供参考；不作为审计证据，也不会自动执行动作。</div></div>` : '';
  return head('变更与故障时间线', '按时间合并告警、动作、备份、主机上下线与登录异常，形成可复盘的事件线；既是审计入口，也是 AI 故障摘要的数据来源。', 'M2a', 'P-OPS-01 · M2a', `<button class="btn primary" onclick="runTimelineSummary()">${icon('sparkles')} AI 生成故障摘要</button>`)
  + `<div class="chips mb12">${filters.map(([k, l]) => `<button class="chip ${state.timelineFilter === k ? 'active' : ''}" onclick="setTimelineFilter('${k}')">${l}</button>`).join('')}<span class="chip" style="pointer-events:none;background:#f8fafc">时间窗：今天 09:00 – 13:20</span></div>`
  + summaryHtml
  + `<div class="card"><div class="card-body" style="padding:18px 20px 10px"><div class="timeline">${items.map(t => `<div class="tl-item"><div class="tl-time">${esc(t.time)}</div><div class="tl-axis"><div class="tl-dot ${t.kind}">${icon(t.icon)}</div></div><div class="tl-content"><div class="row between"><div><span class="tt">${esc(t.title)}</span> <span class="tag" style="margin-left:6px">${esc(t.type)}</span></div><span class="small muted mono">${esc(t.ref)}</span></div><div class="tm">${esc(t.desc)}</div></div></div>`).join('') || '<div class="muted">此类型下暂无事件</div>'}</div></div></div>
  <div class="footnote">${icon('info', 'ic-sm')} 时间线默认保留 90 天（可配）；只读查询；合并仅展示摘要，详情点击关联页面。登录异常与新 IP 提醒为 M2a 能力，当前演示未触发。</div>`;
}

Object.assign(VIEW_RENDERERS, { runbooks: renderRunbooks, batch: renderBatch, tasks: renderTasks, ssh: renderSsh, disk: renderDisk, backup: renderBackup, security: renderSecurity, iam: renderIam, audit: renderAudit, selfmon: renderSelfmon, timeline: renderTimeline });


/* ---- app-network.js ---- */
/* ==========================================================================
   MicroOps Demo · network: live access flows / traffic / ports + threat helpers
   ========================================================================== */
'use strict';

/* ------------------------------ Network helpers ------------------------------ */
function setNetworkTab(t) { state.networkTab = t; render(); }
function setNetworkRange(r) { state.networkRange = r; render(); }
function setPortFilter(f) { state.portFilter = f; render(); }
function setPortHost(h) { state.portHost = h || 'all'; render(); }
function setFlowHost(h) { state.flowHost = h || 'all'; render(); }
function setFlowDir(d) { state.flowDir = d || 'all'; render(); }
function setHostFlowDir(d) { state.hostFlowDir = d || 'all'; render(); }
function setFlowPaused(p) { state.flowPaused = !!p; render(); }
function setThreatSeverity(s) { state.threatSeverity = s; render(); }
function setThreatStatus(s) { state.threatStatus = s; render(); }
function selectThreat(id) { state.threatId = id; render(); }
function openThreat(id) { state.threatId = id; state.view = 'threats'; go('threats'); }

/* ------------------------------ Live flow helpers ------------------------------ */
function hostById(id) { return (state.hosts || []).find(h => h.id === id) || null; }
function flowDirLabel(d) { return d === 'in' ? '入站 · 访问本机' : d === 'out' ? '出站 · 本机发起' : '回环 · 本机内部'; }
function flowDirShort(d) { return d === 'in' ? '入站' : d === 'out' ? '出站' : '回环'; }
function fmtNum(n) { return Math.round(Number(n) || 0).toLocaleString('en-US'); }
function fmtBytes(n) {
  n = Number(n) || 0;
  if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
  if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
  if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
  return Math.round(n) + ' B';
}
function fmtDur(sec) {
  const s = Math.max(0, Math.floor(Number(sec) || 0)), h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), r = s % 60;
  return h > 0 ? h + ':' + String(m).padStart(2, '0') + ':' + String(r).padStart(2, '0') : String(m).padStart(2, '0') + ':' + String(r).padStart(2, '0');
}
function fmtRate(f) {
  const bps = (Number(f.BpsIn) || 0) + (Number(f.BpsOut) || 0);
  const mbps = bps * 8 / 1e6;
  if (mbps >= 1) return mbps.toFixed(2) + ' Mbps';
  const kbps = bps * 8 / 1000;
  return kbps >= 1 ? kbps.toFixed(1) + ' Kbps' : bps.toFixed(0) + ' B/s';
}
function flowRateBps(f) { return (Number(f.BpsIn) || 0) + (Number(f.BpsOut) || 0); }
function sortedFlows(list) { return list.slice().sort((a, b) => flowRateBps(b) - flowRateBps(a)); }
function flowFilterSet(hostScope, dir) { return (state.flows || []).filter(f => (hostScope === 'all' || f.hostId === hostScope) && (dir === 'all' || f.direction === dir)); }
function sumFlow(flows, key) { return flows.reduce((n, f) => n + (Number(f[key]) || 0), 0); }
function flowDirTag(d) {
  const k = d === 'in' ? 'blue' : d === 'out' ? 'violet' : 'neutral';
  return '<span class="tag ' + k + '">' + flowDirShort(d) + '</span>';
}


function netSeries(range) {
  const sets = {
    '1h': { in: [46.2, 48.5, 52.1, 49.6, 53.8, 58.2, 55.7, 52.4, 56.9, 61.3, 59.4, 56.2, 53.8, 57.6, 62.4, 60.1, 57.2, 54.9, 58.4, 56.1, 57.8, 59.6, 57.3, 58.4], out: [14.2, 15.1, 16.0, 15.4, 16.8, 18.4, 17.6, 16.9, 18.2, 20.1, 19.3, 18.2, 17.1, 18.5, 20.6, 19.8, 18.9, 18.0, 19.4, 18.6, 19.1, 19.8, 19.3, 20.1], labels: ['13:20', '13:35', '13:50', '14:05', '14:20'] },
    '6h': { in: [28.4, 31.2, 35.8, 38.1, 42.4, 45.2, 44.8, 48.6, 52.3, 49.7, 54.8, 60.2, 57.6, 53.9, 58.2, 62.1, 59.4, 55.8, 57.4, 60.6, 58.3, 56.9, 59.2, 58.4], out: [11.0, 12.4, 13.2, 13.8, 14.6, 15.2, 15.8, 16.4, 17.1, 16.2, 17.8, 19.2, 18.6, 17.4, 18.8, 20.4, 19.6, 18.2, 18.9, 20.1, 19.4, 18.8, 19.6, 20.1], labels: ['08:20', '09:20', '10:20', '11:20', '12:20', '13:20', '14:20'] },
    '24h': { in: [26.2, 28.8, 32.4, 35.1, 38.6, 41.2, 44.8, 47.6, 52.1, 56.8, 61.4, 58.2, 54.6, 57.9, 62.8, 66.2, 63.4, 59.8, 56.4, 58.9, 61.2, 59.6, 62.1, 58.4], out: [10.2, 10.8, 11.4, 12.1, 13.4, 14.2, 15.1, 15.8, 16.4, 17.2, 18.6, 18.0, 17.1, 17.8, 19.2, 20.6, 19.8, 19.1, 18.4, 18.9, 19.6, 19.2, 19.8, 20.1], labels: ['昨日 14:00', '18:00', '22:00', '02:00', '06:00', '10:00', '14:00'] },
    '7d': { in: [33.2, 35.8, 42.6, 38.4, 51.2, 46.8, 58.4], out: [12.4, 13.2, 15.1, 14.6, 17.2, 16.8, 20.1], labels: ['12-25', '12-26', '12-27', '12-28', '12-29', '12-30', '12-31'] }
  };
  return sets[range] || sets['24h'];
}
function trafficChart(inPts, outPts, labels, cap, height) {
  const W = 760, H = height || 228, L = 46, R = 14, T = 14, B = 26;
  const peak = Math.max(cap, ...inPts, ...outPts) * 1.08;
  const x = i => L + (i / (inPts.length - 1)) * (W - L - R);
  const y = v => T + (1 - v / peak) * (H - T - B);
  const line = pts => pts.map((v, i) => x(i).toFixed(1) + ',' + y(v).toFixed(1)).join(' ');
  const area = pts => 'M ' + x(0).toFixed(1) + ' ' + y(pts[0]).toFixed(1) + ' ' + pts.map((v, i) => 'L ' + x(i).toFixed(1) + ' ' + y(v).toFixed(1)).join(' ') + ' L ' + x(pts.length - 1).toFixed(1) + ' ' + y(0).toFixed(1) + ' L ' + x(0).toFixed(1) + ' ' + y(0).toFixed(1) + ' Z';
  let grid = '';
  for (let i = 0; i <= 4; i++) {
    const v = peak * i / 4, yy = y(v);
    grid += `<line x1="${L}" y1="${yy.toFixed(1)}" x2="${W - R}" y2="${yy.toFixed(1)}" stroke="#e8edf5" stroke-width="1"/><text x="${L - 7}" y="${(yy + 3.5).toFixed(1)}" text-anchor="end" font-size="10" fill="#94a3b8">${Math.round(v)}</text>`;
  }
  let xl = '';
  labels.forEach((lb, i) => { const lx = L + (i / (labels.length - 1)) * (W - L - R); xl += `<text x="${lx.toFixed(1)}" y="${H - 6}" text-anchor="${i === 0 ? 'start' : i === labels.length - 1 ? 'end' : 'middle'}" font-size="10" fill="#94a3b8">${esc(lb)}</text>`; });
  const capY = y(cap);
  const inLast = x(inPts.length - 1).toFixed(1) + ',' + y(inPts[inPts.length - 1]).toFixed(1);
  const outLast = x(outPts.length - 1).toFixed(1) + ',' + y(outPts[outPts.length - 1]).toFixed(1);
  return `<svg class="chart-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="集群入口与出口流量趋势图"><defs><linearGradient id="trafficIn" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stop-color="#2563eb" stop-opacity=".24"/><stop offset="100%" stop-color="#2563eb" stop-opacity="0"/></linearGradient><linearGradient id="trafficOut" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stop-color="#8b5cf6" stop-opacity=".18"/><stop offset="100%" stop-color="#8b5cf6" stop-opacity="0"/></linearGradient></defs>${grid}${xl}<text x="${L - 7}" y="${T + 7}" text-anchor="end" font-size="9.5" fill="#94a3b8">Mbps</text><path d="${area(inPts)}" fill="url(#trafficIn)"/><path d="${area(outPts)}" fill="url(#trafficOut)"/><line x1="${L}" y1="${capY.toFixed(1)}" x2="${W - R}" y2="${capY.toFixed(1)}" stroke="#f59e0b" stroke-width="1.4" stroke-dasharray="5 4"/><rect x="${W - R - 138}" y="${(capY - 17).toFixed(1)}" width="136" height="15" rx="4" fill="#fffbeb" stroke="#fde68a"/><text x="${W - R - 70}" y="${(capY - 6).toFixed(1)}" text-anchor="middle" font-size="9.5" fill="#b45309">上联容量 ${cap} Mbps</text><polyline points="${line(inPts)}" fill="none" stroke="#2563eb" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"/><polyline points="${line(outPts)}" fill="none" stroke="#8b5cf6" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/><circle cx="${inLast.split(',')[0]}" cy="${inLast.split(',')[1]}" r="4" fill="#fff" stroke="#2563eb" stroke-width="2.2"/><circle cx="${outLast.split(',')[0]}" cy="${outLast.split(',')[1]}" r="4" fill="#fff" stroke="#8b5cf6" stroke-width="2.2"/></svg>`;
}

function renderNetwork() {
  const tab = state.networkTab || 'topology';
  const tabs = [['topology', '实时流量拓扑', 'M2b'], ['access', '实时访问会话', 'M2b'], ['traffic', '流量趋势图', 'M1'], ['ports', '端口与访问策略', 'M2b']];
  const body = tab === 'ports' ? netTabPorts() : tab === 'traffic' ? netTabTraffic() : tab === 'access' ? netTabAccess() : netTabTopology();
  return head('网络与端口', '先看「谁在和谁通信」：默认是主机间实时流量拓扑（A 机器 → B 机器，箭头为真实发起方 → 接收方；节点与连线可点击，2 秒刷新）；再看源→目的实时访问会话、聚合流量趋势与端口访问策略。端口访问策略支持按端口设置仅本机 / 白名单 / 黑名单，名单可按 IP 组 / 主机组配置；策略是受控动作（预览→原因→确认→Job→审计），只叠加 drop 限制、不放开现有防火墙、不改服务绑定。端口 / 会话 / 进程始终归属具体主机；每网卡实时流量在主机详情 → 指标。', null, 'P-NET-01（M1） / P-NET-02 · P-NET-03（M2b）', `<span class="ph m2b">M2b · 流量拓扑 / 访问策略</span><span class="ph m1">M1 · 流量趋势</span><button class="btn sm" onclick="toast('演示：流量、端口、访问清单与策略可导出 CSV（生产实现受权限与审计约束）。','info')">${icon('download')} 导出（演示）</button>`)
  + `<div class="tabs">${tabs.map(([k, l, p]) => `<button class="tab ${tab === k ? 'active' : ''}" onclick="setNetworkTab('${k}')">${l} <span class="ph ${p.toLowerCase()}" style="margin-left:2px">${p}</span></button>`).join('')}</div>` + body;
}
function netTabTraffic() {
  const ser = netSeries(state.networkRange);
  const series = { totalIn: 58.4, totalOut: 20.1 };
  // Use 24h series as current values, scaled labels reflect selected range; 1h/6h/7d trend data are also consistent at last point.
  return `<div class="grid g5 mb16">
      <div class="kpi"><div class="kpi-ic blue">${icon('download')}</div><div><div class="kpi-label">入口吞吐（全集群）</div><div class="kpi-val">58.4<small> Mbps</small></div><div class="kpi-note"><b>+12.4%</b> 较 1 小时均值</div></div></div>
      <div class="kpi"><div class="kpi-ic violet">${icon('activity')}</div><div><div class="kpi-label">出口吞吐（全集群）</div><div class="kpi-val">20.1<small> Mbps</small></div><div class="kpi-note">峰值 26.1 Mbps · 0 丢包</div></div></div>
      <div class="kpi"><div class="kpi-ic cyan">${icon('zap')}</div><div><div class="kpi-label">包速率</div><div class="kpi-val">18.4k<small> pps</small></div><div class="kpi-note">集群合计 · 15s 采样</div></div></div>
      <div class="kpi"><div class="kpi-ic amber">${icon('link')}</div><div><div class="kpi-label">活跃连接</div><div class="kpi-val">1,284</div><div class="kpi-note">ESTABLISHED 982 · TIME_WAIT 226</div></div></div>
      <div class="kpi"><div class="kpi-ic green">${icon('shield')}</div><div><div class="kpi-label">错误 / 丢包</div><div class="kpi-val">0.02<small>%</small></div><div class="kpi-note">0 errors · 2 drops（近 1h）</div></div></div>
    </div>
    <div class="grid" style="grid-template-columns:minmax(0,1.55fr) minmax(0,1fr);gap:16px;align-items:start">
      <div class="card chart-card"><div class="card-head"><div><h3 class="card-title">${icon('activity')} 集群流量趋势图 · 入口 / 出口</h3><div class="card-sub">集群全部在线主机汇总 · 15s 采样 · VictoriaMetrics 保留 30 天 · 时间范围可切换</div></div><div class="spacer"></div><div class="seg">${['1h', '6h', '24h', '7d'].map(r => `<button class="${state.networkRange === r ? 'active' : ''}" onclick="setNetworkRange('${r}')">${r}</button>`).join('')}</div></div><div class="card-body" style="padding-top:10px">
          <div class="row between mb8"><div class="row" style="gap:18px"><span class="kpi-label">当前入口 <b class="mono" style="font-size:18px;color:var(--ink)">${ser.in[ser.in.length - 1].toFixed(1)} Mbps</b></span><span class="kpi-label">当前出口 <b class="mono" style="font-size:18px;color:var(--ink)">${ser.out[ser.out.length - 1].toFixed(1)} Mbps</b></span></div><span class="small muted">上联利用率 48.7% · 阈值 >80% 告警</span></div>
          ${trafficChart(ser.in, ser.out, ser.labels, 120, 232)}
          <div class="chart-legend"><span><i></i>入口（Inbound）Mbps</span><span><i style="background:#8b5cf6"></i>出口（Outbound）Mbps</span><span><i class="dash"></i>上联容量 120 Mbps</span><span style="margin-left:auto">${icon('info', 'ic-sm')} 演示数据；每网卡实时流量见主机详情 → 指标</span></div>
        </div></div>
      <div class="stack">
        <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('info')} 流量阈值与解读</h3><div class="card-sub">与告警规则共用同一指标目录</div></div></div><div class="card-body" style="padding-top:6px">
          <div class="mini-list" style="margin-bottom:10px"><div class="mini-row"><span class="tag green">正常</span><div><div class="m-title">入向利用率 48.7%（58.4 / 120 Mbps）</div><div class="m-sub">距离 warning 阈值 80% 仍有 37.6 Mbps 余量</div></div></div><div class="mini-row"><span class="tag">峰值</span><div><div class="m-title">最近 1h 峰值 66.2 Mbps · 未触发告警</div><div class="m-sub">13:20 左右出现备份上传带来出口脉冲</div></div></div><div class="mini-row"><span class="tag blue">采集</span><div><div class="m-title">/proc/net/dev + /proc/net/snmp</div><div class="m-sub">每 15s 采样，丢包/错误计数有上升即告警</div></div></div></div>
          <div class="row"><button class="btn sm" onclick="go('alerts')">查看网络相关告警</button><button class="btn sm" onclick="openHost('web-01','metrics')">单机网络指标 ${icon('chevron', 'ic-sm')}</button></div>
        </div>
        <div class="note-card"><h4>${icon('activity')} 网络流量趋势图包含什么</h4><p>集群入口/出口带宽、包速率、错误/丢包与并发连接与 7d/30d 趋势；仅使用已有核心指标，<b>不抓包、不做 DPI</b>。主机间 A→B 实时流量拓扑在「实时流量拓扑」Tab，端点级会话在「实时访问会话」Tab；<b>每网卡实时流量在主机详情 →「指标」Tab 查看</b>。</p></div>
      </div>
    </div>
    <div class="card mt16"><div class="card-head"><div><h3 class="card-title">${icon('layers')} 实时访问 Top 3 预览 <span class="ph m2b" style="margin-left:4px">M2b</span></h3><div class="card-sub">按速率排序的源→目的会话（conntrack / sock_diag / ss，2s 采样）· 只读，不做抓包 / DPI</div></div><div class="spacer"></div><button class="btn sm" onclick="setNetworkTab('access')">打开实时访问会话 ${icon('chevron', 'ic-sm')}</button></div><div class="card-body" style="padding-top:6px"><div class="grid g3" style="gap:10px">${DATA.networkTalkersFlaggedPreview().map(t => `<div class="mini-row" style="display:block;border:1px solid ${t.flag ? '#fed7aa' : 'var(--line)'};border-radius:11px;padding:10px 12px;background:${t.flag ? '#fff7ed' : '#fbfcfe'};cursor:pointer" onclick="${t.action}"><div class="row between"><span class="tag ${t.flag ? 'amber' : ''}">${t.flag ? '情报 / 暴露面告警' : '正常连接'}</span><b class="mono" style="font-size:12.5px">${esc(t.rate)}</b></div><div class="m-title" style="margin-top:7px;font-size:12.5px">${esc(t.title)}</div><div class="m-sub">${esc(t.sub)}</div></div>`).join('')}</div></div></div>`;
}
/* small helper on DATA-like object to keep the preview list close to network page code */
DATA.networkTalkersFlaggedPreview = function () {
  return sortedFlows(state.flows || []).slice(0, 3).map(f => ({
    title: `${f.src}:${f.srcPort} → ${f.dst}:${f.dstPort}`,
    sub: `${f.hostId} · ${f.process || '未知进程'} · ${f.proto} · 包 ${fmtNum(f.packetsIn + f.packetsOut)} · 持续 ${fmtDur(f.durationSec)}`,
    rate: fmtRate(f), flag: !!(f.intelHit || f.threatId),
    action: f.threatId ? `openThreat('${f.threatId}')` : `openFlow('${f.id}')`
  }));
};

/* ------------------------------ Ports tab ------------------------------ */
function exposureTag(e) { return e === 'public' ? '<span class="tag amber">公网</span>' : e === 'internal' ? '<span class="tag blue">仅内网</span>' : '<span class="tag">仅回环</span>'; }
function netTabPorts() {
  const allPorts = state.ports || [];
  const hostScope = state.portHost && state.portHost !== 'all' ? state.portHost : 'all';
  const ports = hostScope === 'all' ? allPorts : allPorts.filter(p => p.host === hostScope);
  const total = ports.length, pub = ports.filter(p => p.exposure === 'public').length, nonbase = ports.filter(p => !p.baseline).length;
  const aclManaged = ports.filter(p => ['local_only', 'allowlist', 'denylist'].includes(aclState(p).mode)).length;
  const filtered = ports.filter(p => state.portFilter === 'all' ? true : state.portFilter === 'nonbase' ? !p.baseline : p.exposure === 'public');
  const chips = [['all', '全部端口', total], ['nonbase', '非基线（需确认）', nonbase], ['public', '公网暴露', pub]];
  const hostOptions = ['all', ...Array.from(new Set(allPorts.map(p => p.host)))];
  const rows = filtered.map(p => `<tr style="${p.baseline ? '' : 'background:#fffbf5'}">
      <td><button class="link-btn strong" onclick="openHost('${p.host}','network')">${esc(p.host)}</button>${(state.hosts.find(h => h.id === p.host) || {}).status === 'offline' ? ' <span class="tag amber">离线 · 最后快照</span>' : ''}<div class="sub">${esc(p.service || '')}</div></td>
      <td><span class="mono strong" style="font-size:13px">${p.port}</span><span class="small muted">/${esc(p.proto)}</span></td>
      <td class="mono small">${esc(p.bind)}:${p.port}</td>
      <td><div class="small">${esc(p.process)}</div><div class="sub">helper 只读采集 · 进程 / 容器映射</div></td>
      <td>${exposureTag(p.exposure)}</td>
      <td>${aclSummaryHtml(p)}</td>
      <td>${p.baseline ? pill('基线内', 'ok', true) : pill('非基线 · 新增', 'warn', true)}</td>
      <td class="small muted">${esc(p.first)}</td>
      <td><div class="actions"><button class="btn xs primary" onclick="openPortAcl('${p.id}')">访问策略</button>${p.baseline ? '' : `<button class="btn xs" onclick="openSetBaseline('${p.id}')">设为基线</button>`}<button class="btn xs" onclick="openHost('${p.host}','network')">主机</button></div></td></tr>`).join('');
  return `<div class="warn-banner">${icon('shield')}<div><b>M2b 功能：端口强制归属具体主机；访问策略受控生效。</b>端口由 helper 只读采集（<code>/proc/net/tcp{,6}</code> / UDP / sock_diag，inode → 进程 / 容器映射），不执行端口扫描。按端口配置 <b>仅本机 / 白名单 / 黑名单</b>（白名单、黑名单可按 IP 组或主机组设置）；策略变更 = <b>预览 → 原因 → 确认 → Job → 审计</b>，由 helper 写入主机 nftables 专用表（<b>只叠加 drop 限制，不放开现有防火墙、不改服务监听</b>）；<b>不自动封禁</b>，自动封禁 / 主机隔离仍为 M3 规划。离线主机只显示最后策略，策略应用会被拒绝。</div></div>
    <div class="grid g4 mb16">
      <div class="kpi"><div class="kpi-ic blue">${icon('link')}</div><div><div class="kpi-label">监听端口（${hostScope === 'all' ? '全部主机' : esc(hostScope)}）</div><div class="kpi-val">${total}</div><div class="kpi-note">${esc(hostScope === 'all' ? 'TCP / UDP · 端口强制归属主机' : 'TCP / UDP · 主机范围')}</div></div></div>
      <div class="kpi"><div class="kpi-ic amber">${icon('eye')}</div><div><div class="kpi-label">公网监听（0.0.0.0 / ::）</div><div class="kpi-val">${pub}</div><div class="kpi-note">绑定地址视角；真实可达还取决于防火墙与策略</div></div></div>
      <div class="kpi"><div class="kpi-ic ${nonbase ? 'red' : 'green'}">${icon('alert')}</div><div><div class="kpi-label">非基线端口（需确认）</div><div class="kpi-val">${nonbase}</div><div class="kpi-note">${nonbase ? (hostScope === 'all' ? ports.filter(p => !p.baseline).map(p => p.port + '/' + p.proto).join(' · ') + ' · 已生成威胁告警' : '本机新增监听 · 已生成威胁告警') : '当前范围无新增非基线端口'}</div></div></div>
      <div class="kpi"><div class="kpi-ic green">${icon('lock')}</div><div><div class="kpi-label">访问策略（受控）</div><div class="kpi-val">${aclManaged}<small> / ${total}</small></div><div class="kpi-note">仅本机 / 白名单 / 黑名单 · 变更写审计</div></div></div>
    </div>
    <div class="row mb12"><label class="small muted" for="portHostSel">所属主机</label><select class="input" id="portHostSel" style="max-width:240px" onchange="setPortHost(this.value)">${hostOptions.map(id => `<option value="${id}" ${hostScope === id ? 'selected' : ''}>${id === 'all' ? '全部主机（跨主机聚合）' : id + ' · 单机端口'}</option>`).join('')}</select>${hostScope !== 'all' ? `<button class="btn sm" onclick="openHost('${hostScope}','network')">打开 ${esc(hostScope)} 主机网络详情 ${icon('chevron', 'ic-sm')}</button>` : ''}<span class="small muted" style="margin-left:auto">端口必须归属某台主机；全局页仅聚合</span></div>
    <div class="row mb12" style="flex-wrap:wrap"><div class="chips">${chips.map(([k, l, c]) => `<button class="chip ${state.portFilter === k ? 'active' : ''}" onclick="setPortFilter('${k}')">${l}<span class="cnt">${c}</span></button>`).join('')}</div><div class="spacer"></div><div class="row"><button class="btn sm" onclick="openAclGroupsModal()">${icon('filter', 'ic-sm')} 名单组管理</button><button class="btn sm" onclick="toast('演示：已重新采集监听端口（helper 只读采样），无新增端口。','info')">${icon('refresh')} 刷新端口清单</button></div></div>
    <div class="table-wrap"><table class="table" id="portsTable"><thead><tr><th>主机 / 归属</th><th>端口 / 协议</th><th>绑定地址</th><th>进程 / 容器</th><th>暴露面（绑定）</th><th>访问策略</th><th>端口基线</th><th>首次发现</th><th>操作</th></tr></thead><tbody>${rows || '<tr><td colspan="9" class="center muted" style="padding:24px">该筛选下没有端口</td></tr>'}</tbody></table></div>
    <div class="grid g3 mt16">
      <div class="note-card"><h4>${icon('lock')} 访问策略怎么工作</h4><p>按端口设置：<b>不限制</b>（沿用现有防火墙）/ <b>仅本机</b>（丢弃非回环来源）/ <b>仅白名单</b>（只允许来源组）/ <b>黑名单</b>（拒绝来源组）。白名单 / 黑名单可引用 <b>IP 组（CIDR）</b> 或 <b>主机组（成员主机 IP 动态展开）</b>。生效方式：预览 → 原因 → 勾选确认 → Job → 审计；helper 只向 nftables 专用表写 drop，不添加 accept、不放开现有防火墙、不改服务绑定；失败回滚。查看现有防火墙全量规则属 M3 安全基线；本页只管理本平台下发的端口访问策略。<br><b>设为基线</b>只标记预期监听并写审计，不修改防火墙或服务。</p></div>
      <div class="note-card"><h4>${icon('info')} 绑定暴露面 ≠ 真实可达</h4><p><span class="tag amber">公网</span> 仅表示绑定 <code>0.0.0.0</code> / <code>::</code>；<span class="tag blue">仅内网</span> / <span class="tag">仅回环</span> 为绑定地址。真实可达性 = 绑定地址 ∩ 主机现有防火墙 ∩ 本平台访问策略。仅回环监听（127.0.0.1）无需额外策略；要让外部访问只绑定回环的端口，需要变更服务绑定（不属于端口策略，需人工变更流程）。</p></div>
      <div class="note-card"><h4>${icon('x')} 明确边界</h4><p>不做全端口扫描；<b>不自动封禁 / 不自动阻断</b>——端口访问策略必须由管理员 / 授权运维人工配置并经预览确认，生成 Job 与审计；威胁告警不会自动修改防火墙。不做任意 nftables / iptables 规则编辑；<b>主机隔离 / 自动封禁</b>仍为 M3 规划；不做抓包 / 载荷 / DPI。</p></div>
    </div>`;
}


function openSetBaseline(id) {
  const p = (state.ports || []).find(x => x.id === id); if (!p) return;
  openModal(`<div class="modal" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>设为端口基线 · 确认预期监听</h3><div class="m-sub">${esc(p.host)} · ${p.port}/${esc(p.proto)} · ${esc(p.bind)}:${p.port} · ${esc(p.process)}</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body">
    <div class="risk-banner l2">${icon('alert')}<div><b>设为基线 = 确认该监听端口是预期行为。</b>不会修改防火墙、不会重启服务、不会删除任何东西；操作写入审计与时间线。${p.note ? '<br><span class="small">' + esc(p.note) + '</span>' : ''}</div></div>
    <dl class="kv mb12"><dt>暴露面</dt><dd>${exposureTag(p.exposure)} ${p.exposure === 'public' ? '（绑定所有地址）' : p.exposure === 'internal' ? '（内网地址）' : '（仅本机回环）'}</dd><dt>当前状态</dt><dd>非基线 · 首次发现 ${esc(p.first)}</dd><dt>关联威胁</dt><dd>${(state.threats || []).filter(t => t.relatedPort === p.id && t.hostId === p.host && t.status === 'open').map(t => `${esc(t.id)} · ${esc(t.title)}`).join('<br>') || '无'}</dd></dl>
    <div class="field"><label for="baselineReason">设为基线的原因（必填，写入审计）</label><textarea class="input" id="baselineReason" rows="2" placeholder="例如：shop-web 发布需要对外提供 8080，已确认并由安全评审通过"></textarea></div>
    <div class="small muted">${icon('info', 'ic-sm')} 如果这不是预期端口，请取消并回到威胁告警 / 主机侧按变更流程处理；端口访问策略可在「端口与访问策略」中由管理员 / 授权运维按组配置（预览→原因→确认→Job→审计，只叠加限制）；主机隔离仍为 M3 规划。</div>
  </div><div class="modal-foot"><button class="btn" onclick="closeModal()">取消</button><button class="btn primary" onclick="confirmSetBaseline('${p.id}')">确认设为基线</button></div></div>`);
}
function confirmSetBaseline(id) {
  const reason = ($('#baselineReason') && $('#baselineReason').value || '').trim();
  if (reason.length < 4) { toast('请填写至少 4 个字的原因（会写入审计）。', 'warn'); return; }
  const p = (state.ports || []).find(x => x.id === id); if (!p) return;
  p.baseline = true; p.baselineAt = '今天 ' + nowTime();
  const acked = [];
  (state.threats || []).forEach(t => { if (t.relatedPort === p.id && t.hostId === p.host && t.status === 'open') { t.status = 'acked'; t.ackNote = '已设为端口基线（管理员确认）'; acked.push(t.id); } });
  logAudit({ action: 'PORT_BASELINE_SET', target: `${p.host}:${p.port}/${p.proto} · ${p.process} · 原因：${reason}`, result: '成功' });
  acked.forEach(tid => logAudit({ action: 'THREAT_ACK', target: `${tid} · 关联端口基线确认` }));
  closeModal(); toast(`已将 ${esc(p.host)}:${p.port}/${esc(p.proto)} 设为基线${acked.length ? '，关联威胁 ' + acked.join('、') + ' 已确认' : ''}（演示）。`, 'success', '端口基线已更新'); render();
}

/* ------------------------------ Host network tab (M2b) ------------------------------ */
function hostTabNetwork(h) {
  const ports = (state.ports || []).filter(p => p.host === h.id);
  const pub = ports.filter(p => p.exposure === 'public').length, nonbase = ports.filter(p => !p.baseline).length;
  const offline = h.status !== 'online';
  const allFlows = flowFilterSet(h.id, 'all');
  const dir = state.hostFlowDir || 'all';
  const flows = flowFilterSet(h.id, dir);
  const dirDefs = [['all', '全部'], ['in', '谁访问了我（入站）'], ['out', '我访问了谁（出站）'], ['loop', '回环']];
  const portRows = ports.map(p => `<tr style="${p.baseline ? '' : 'background:#fffbf5'}">
      <td><button class="link-btn mono strong" style="font-size:13px" onclick="go('network',{networkTab:'ports',portHost:'${h.id}',portFilter:'all'})">${p.port}/${esc(p.proto)}</button></td>
      <td class="mono small">${esc(p.bind)}:${p.port}</td>
      <td><div class="small">${esc(p.process)}</div><div class="sub">${esc(p.service || '')}</div></td>
      <td>${exposureTag(p.exposure)}</td>
      <td>${aclSummaryHtml(p)}</td>
      <td>${p.baseline ? pill('基线内', 'ok', true) : pill('非基线 · 新增', 'warn', true)}</td>
      <td class="small muted">${esc(p.first)}</td>
      <td><div class="actions"><button class="btn xs primary" onclick="openPortAcl('${p.id}')">访问策略</button>${p.baseline ? `<button class="btn xs" onclick="toast('端口 ${p.port}/${esc(p.proto)} 归属 ${esc(h.id)}，当前在基线内。','info')">基线详情</button>` : `<button class="btn xs" onclick="openSetBaseline('${p.id}')">设为基线</button>`}</div></td>
    </tr>`).join('');
  const pauseBtn = offline ? `<span class="tag amber">离线 · 最后快照（不刷新）</span>` : `<button class="btn sm" id="flowPauseBtn" onclick="setFlowPaused(${state.flowPaused ? 'false' : 'true'})">${state.flowPaused ? icon('play') + ' 继续实时刷新' : icon('clock') + ' 暂停刷新'}</button>`;
  return `<div class="warn-banner blue">${icon('info')}<div><b>端口、实时访问与访问策略均按主机独立维护：</b>以下端口、进程与实时会话全部属于 <b>${esc(h.id)}</b>（${esc(h.ip)}）的网络命名空间 / 容器映射；全局「网络与端口」页只是跨主机聚合视图，可按主机筛选。主机当前离线时显示离线前最后快照（不刷新），端口访问策略的写操作会被立即拒绝。${offline ? ' <b>主机当前离线。</b>' : ''}</div></div>
    <div id="flowKpiBox">${hostFlowKpisHtml(h.id, allFlows)}</div>
    <div class="card mb12" style="box-shadow:none"><div class="card-body" style="padding:12px 14px"><div class="row between" style="gap:12px;flex-wrap:wrap">
      <div class="row" style="gap:8px;flex-wrap:wrap"><b style="font-size:13px">${icon('layers', 'ic-sm')} 实时访问 · 谁访问了我 / 我访问了谁</b><div class="chips">${dirDefs.map(([k, l]) => `<button class="chip ${dir === k ? 'active' : ''}" onclick="setHostFlowDir('${k}')">${l}<span class="cnt">${allFlows.filter(f => k === 'all' || f.direction === k).length}</span></button>`).join('')}</div></div>
      <div class="row"><span class="small muted">${icon('clock', 'ic-sm')} ${offline ? '最后快照：' + esc(h.heartbeat) : '2s 采样 · 最近刷新 <b id="flowUpdatedAt">' + esc(state.flowUpdatedAt) + '</b>'}${state.flowPaused && !offline ? ' · <span class="tag amber">已暂停</span>' : ''}</span>${pauseBtn}</div>
    </div></div></div>
    <div id="flowLiveRoot" data-mode="host" data-host="${h.id}"><div id="flowGraphSlot">${flowGraphCard(flows, 'host', h.id, offline ? '离线 · 最后快照（' + h.heartbeat + '）' : null)}</div><div id="flowTableSlot">${flowTableCard(flows, {mode:'host', hostId:h.id})}</div></div>
    <div class="section-head" style="margin-top:20px"><h2 style="font-size:14.5px">监听端口 · 访问策略 · 主机级基线</h2><p>${esc(h.id)} 的监听端口（${ports.length} 个：公网 ${pub} · 非基线 ${nonbase}），来自 helper 只读解析 <code>/proc/net/tcp{,6}</code> / UDP / sock_diag；访问策略按端口配置，仅叠加限制</p></div>
    <div class="table-wrap"><table class="table" id="hostPortsTable"><thead><tr><th>端口 / 协议</th><th>绑定地址</th><th>进程 / 容器</th><th>暴露面（绑定）</th><th>访问策略</th><th>端口基线</th><th>首次发现</th><th>操作</th></tr></thead><tbody>${portRows || '<tr><td colspan="8" class="center muted" style="padding:24px">该主机暂无监听端口快照</td></tr>'}</tbody></table></div>
    <div class="row mt12" style="flex-wrap:wrap;gap:8px"><button class="btn sm" onclick="go('network',{networkTab:'ports',portHost:'${h.id}',portFilter:'all'})">在全局页按本机筛选端口 ${icon('chevron', 'ic-sm')}</button><button class="btn sm" onclick="go('network',{networkTab:'access',flowHost:'${h.id}',flowDir:'all'})">在全局页查看本机实时访问 ${icon('chevron', 'ic-sm')}</button><button class="btn sm" onclick="go('network',{networkTab:'topology'})">查看主机间流量拓扑 ${icon('chevron', 'ic-sm')}</button><button class="btn sm" onclick="openAclGroupsModal()">${icon('filter', 'ic-sm')} 名单组管理</button></div>
    <div class="grid g3 mt16">
      <div class="note-card"><h4>${icon('shield')} 主机级端口基线</h4><p>端口基线按 <code>host_id + proto + bind_addr + port</code> 独立维护；非基线或绑定地址变化会生成该主机的威胁告警（如 T-9004 / T-9006）并进入时间线。设为基线需原因并写审计，<b>只标记预期监听，不修改防火墙与访问策略</b>。</p></div>
      <div class="note-card"><h4>${icon('box')} 容器端口与访客归属</h4><p>容器端口通过宿主机暴露端口（docker-proxy）映射到容器，如 <code>${h.id === 'docker-01' ? '8080 → shop-web；9000 仅 127.0.0.1 → order-api；9100 仅回环' : '本机若运行容器，需开启 container.read；当前未检测到容器端口映射'}</code>；实时访问里的容器会话同样带 <code>host_id</code> 与容器名，不脱离主机存在。</p></div>
      <div class="note-card"><h4>${icon('lock')} 边界</h4><p>只读采样五元组、包 / 字节计数与时长，并关联进程 / 容器归属；绑定地址不等于真实可达：真实可达性 = 绑定地址 ∩ 主机现有防火墙 ∩ 本平台端口访问策略（上表「访问策略」列）。<b>访问策略是受控动作</b>：预览 → 原因 → 确认 → Job → 审计，helper 只向 nftables 专用表叠加 drop 限制，不放开现有防火墙、不改服务监听；失败回滚。<b>不做载荷解析 / 抓包 / DPI</b>；持续时长从首次观测起算（2s 采样，短连接可能漏采）。自动封禁 / 主机隔离仅 M3 规划。</p></div>
    </div>`;
}


/* ------------------------------ Host-to-host live traffic topology (A → B) ------------------------------ */
const TOPO_LAYOUT = {
  'web-01': { x: 405, y: 165 }, 'docker-01': { x: 50, y: 45 }, 'db-01': { x: 760, y: 45 },
  'cache-01': { x: 50, y: 300 }, 'nas-01': { x: 760, y: 300 }, 'edge-01': { x: 405, y: 330 }
};
const TOPO_GEOMETRY = {
  'web-01→docker-01': { d: 'M 405 201 C 335 201, 318 81, 240 81', x1: 405, y1: 201, x2: 240, y2: 81, lx: 320, ly: 132 },
  'web-01→db-01': { d: 'M 595 201 C 665 201, 690 81, 760 81', x1: 595, y1: 201, x2: 760, y2: 81, lx: 678, ly: 132 },
  'web-01→nas-01': { d: 'M 595 235 C 670 235, 690 336, 760 336', x1: 595, y1: 235, x2: 760, y2: 336, lx: 678, ly: 282 },
  'docker-01→db-01': { d: 'M 240 81 C 380 14, 620 14, 760 81', x1: 240, y1: 81, x2: 760, y2: 81, lx: 500, ly: 31 }
};
function fmtBps(bps) {
  bps = Number(bps) || 0; const mbps = bps * 8 / 1e6;
  if (mbps >= 1) return mbps.toFixed(2) + ' Mbps';
  return (bps * 8 / 1e3).toFixed(1) + ' Kbps';
}
function hostIdByIp(ip) { const h = (state.hosts || []).find(x => x.ip === ip); return h ? h.id : null; }
function topoArrow(x1, y1, x2, y2, size) {
  const dx = x2 - x1, dy = y2 - y1, len = Math.hypot(dx, dy) || 1;
  const ux = dx / len, uy = dy / len, bx = x2 - ux * size, by = y2 - uy * size;
  const px = -uy * size * 0.55, py = ux * size * 0.55;
  return 'M ' + x2.toFixed(1) + ' ' + y2.toFixed(1) + ' L ' + (bx + px).toFixed(1) + ' ' + (by + py).toFixed(1) + ' L ' + (bx - px).toFixed(1) + ' ' + (by - py).toFixed(1) + ' Z';
}
function topoEdges() {
  const seen = new Map();
  (state.flows || []).forEach(f => {
    const srcHost = f.srcHost || hostIdByIp(f.src), dstHost = f.dstHost || hostIdByIp(f.dst);
    if (!srcHost || !dstHost || srcHost === dstHost) return;
    const a = f.src + ':' + f.srcPort, b = f.dst + ':' + f.dstPort;
    const ck = f.proto + '|' + [a, b].sort().join('|');
    const prev = seen.get(ck);
    if (!prev) { seen.set(ck, f); return; }
    const prevOnline = (hostById(prev.hostId) || {}).status === 'online' ? 1 : 0;
    const curOnline = (hostById(f.hostId) || {}).status === 'online' ? 1 : 0;
    if (curOnline > prevOnline || (curOnline === prevOnline && flowRateBps(f) > flowRateBps(prev))) seen.set(ck, f);
  });
  const pairs = new Map();
  seen.forEach(f => {
    const srcHost = f.srcHost || hostIdByIp(f.src), dstHost = f.dstHost || hostIdByIp(f.dst);
    const key = srcHost + '→' + dstHost;
    const e = pairs.get(key) || { src: srcHost, dst: dstHost, rateBps: 0, packets: 0, bytes: 0, connections: 0, flows: [], intelHit: false, threatIds: [] };
    e.flows.push(f); e.connections++; e.rateBps += flowRateBps(f); e.packets += f.packetsIn + f.packetsOut; e.bytes += f.bytesIn + f.bytesOut;
    if (f.intelHit) e.intelHit = true;
    if (f.threatId && !e.threatIds.includes(f.threatId)) e.threatIds.push(f.threatId);
    pairs.set(key, e);
  });
  return Array.from(pairs.values()).sort((a, b) => b.rateBps - a.rateBps);
}
function topoGraphSvg(edges) {
  const W = 1000, H = 420, boxW = 190, boxH = 72;
  const hosts = (state.hosts || []).filter(h => h.status !== 'pending' && TOPO_LAYOUT[h.id]);
  let svgEdges = '';
  edges.forEach(e => {
    const g = TOPO_GEOMETRY[e.src + '→' + e.dst];
    if (!g) return;
    const color = e.intelHit ? '#dc2626' : e.threatIds.length ? '#d97706' : '#2563eb';
    const w = Math.max(1.8, Math.min(3.8, 1.6 + Math.log10(1 + Math.max(0, e.rateBps) * 8 / 1e6) * 1.15));
    svgEdges += `<g class="topo-edge" style="cursor:pointer" onclick="openTopoEdge('${e.src}','${e.dst}')"><title>${esc(e.src)} → ${esc(e.dst)} · ${fmtBps(e.rateBps)} · ${e.connections} 条连接（点击查看该流向全部会话）</title>
      <path d="${g.d}" fill="none" stroke="${color}" stroke-opacity=".86" stroke-width="${w.toFixed(1)}" stroke-linecap="round"/>
      <path d="${topoArrow(g.x1, g.y1, g.x2, g.y2, 13)}" fill="${color}"/>
      <path d="${g.d}" fill="none" stroke="transparent" stroke-width="18"/>
      <rect x="${g.lx - 82}" y="${g.ly - 12}" width="164" height="24" rx="12" fill="#ffffff" stroke="${color}" stroke-opacity=".45"/>
      <text x="${g.lx}" y="${g.ly + 4}" text-anchor="middle" font-size="11" font-weight="700" fill="${color}">${fmtBps(e.rateBps)} · ${e.connections} 条连接</text>
    </g>`;
  });
  let svgNodes = '';
  hosts.forEach(h => {
    const p = TOPO_LAYOUT[h.id], offline = h.status !== 'online';
    const totalFlows = (state.flows || []).filter(f => f.hostId === h.id).length;
    const edgesN = edges.filter(e => e.src === h.id || e.dst === h.id).length;
    svgNodes += `<g class="topo-node" style="cursor:pointer" onclick="openHost('${h.id}','network')"><title>点击进入 ${esc(h.id)} 的主机网络（实时会话 / 端口 / 访问策略）</title>
      <rect x="${p.x}" y="${p.y}" width="${boxW}" height="${boxH}" rx="12" fill="${offline ? '#f8fafc' : '#ffffff'}" stroke="${offline ? '#cbd5e1' : '#93c5fd'}" stroke-width="1.4" ${offline ? 'stroke-dasharray="5 4"' : ''}/>
      <circle cx="${p.x + boxW - 18}" cy="${p.y + 19}" r="5" fill="${offline ? '#ef4444' : '#10b981'}"/>
      <text x="${p.x + 14}" y="${p.y + 25}" font-size="14" font-weight="750" fill="#0f172a">${esc(h.id)}</text>
      <text x="${p.x + 14}" y="${p.y + 42}" font-size="10.5" fill="#475569" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">${esc(h.ip)} · ${esc(h.role)}</text>
      <text x="${p.x + 14}" y="${p.y + 59}" font-size="9.5" fill="#64748b">${offline ? '离线 · 最后快照' : '在线'} · 观测会话 ${totalFlows} · 主机间流向 ${edgesN}</text>
    </g>`;
  });
  const emptyHint = edges.length ? '' : `<text x="${W / 2}" y="${H - 14}" text-anchor="middle" font-size="11" fill="#94a3b8">当前没有被管主机之间的活跃流量；外部/互联网会话见「实时访问会话」Tab</text>`;
  return `<div class="flow-graph topo-graph"><svg viewBox="0 0 ${W} ${H}" style="min-width:860px;width:100%;height:auto;display:block" role="img" aria-label="主机间实时流量拓扑：A 机器到 B 机器的有向流量图">${svgEdges}${svgNodes}${emptyHint}</svg></div>`;
}
function topoGraphCard(edges) {
  return `<div class="card mb16"><div class="card-head"><div><h3 class="card-title">${icon('layers')} 主机间实时流量拓扑 · A → B <span class="ph m2b" style="margin-left:4px">M2b</span></h3><div class="card-sub">节点 = 当前有实时会话的主机（演示为 5 台样本主机），箭头 = 真实连接发起方 → 接收方；连线标签显示实时速率与连接数 · 每 2 秒刷新 · 点击节点进入主机 / 点击连线查看该流向全部会话</div></div><span class="small muted" style="margin-left:auto">仅主机间流量；外部访问见「实时访问会话」</span></div><div class="card-body" style="padding-top:8px">${topoGraphSvg(edges)}<div class="row between mt8" style="flex-wrap:wrap;gap:8px"><div class="small muted">${icon('info', 'ic-sm')} 连线为主机对之间的实时流量聚合（A → B），不含外部对端；只读五元组与计数，不做载荷 / DPI / PCAP。</div><div class="row" style="gap:12px"><span class="small muted"><i style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#2563eb;margin-right:4px"></i>正常主机间流量</span><span class="small muted"><i style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#d97706;margin-right:4px"></i>关联暴露面 / 非基线端口</span><span class="small muted"><i style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#dc2626;margin-right:4px"></i>情报命中</span></div></div></div></div>`;
}
function topoEdgeTable(edges) {
  const rows = edges.map(e => `<tr style="${e.intelHit ? 'background:#fff7ed' : e.threatIds.length ? 'background:#fffbf5' : ''}">
    <td><b>${esc(e.src)}</b> <span class="muted">→</span> <b>${esc(e.dst)}</b><div class="sub">${e.connections} 条去重连接</div></td>
    <td><b class="mono" style="font-size:12px">${fmtBps(e.rateBps)}</b><div class="sub">实时速率</div></td>
    <td class="mono small">${e.connections}</td>
    <td class="mono small">${fmtNum(e.packets)}<div class="sub">累计数据包</div></td>
    <td class="mono small">${fmtBytes(e.bytes)}<div class="sub">累计流量</div></td>
    <td><div class="small">${e.flows.map(f => esc(f.process || '未知进程')).filter((v, i, a) => a.indexOf(v) === i).slice(0, 3).join('、')}</div><div class="sub">${e.flows.slice(0, 2).map(f => esc(f.src) + ':' + f.srcPort + ' → ' + esc(f.dst) + ':' + f.dstPort).join('；')}${e.flows.length > 2 ? ' …' : ''}</div></td>
    <td>${e.intelHit ? pill('情报命中', 'crit', true) : e.threatIds.length ? pill('关联 ' + e.threatIds.join(' / '), 'warn', true) : pill('正常', 'ok', true)}</td>
    <td><div class="actions"><button class="btn xs primary" onclick="openTopoEdge('${e.src}','${e.dst}')">流向详情</button><button class="btn xs" onclick="openHost('${e.src}','network')">${esc(e.src)}</button></div></td>
  </tr>`).join('');
  return `<div class="card"><div class="card-head"><div><h3 class="card-title">${icon('list')} 主机间流向明细（A → B） <span class="ph m2b" style="margin-left:4px">M2b</span></h3><div class="card-sub">按实时速率降序 · 同一连接两端视角去重（优先在线一端）· 当前 ${edges.length} 条流向 / ${edges.reduce((n, e) => n + e.connections, 0)} 条去重连接</div></div><span class="small muted" style="margin-left:auto">点击任一行查看该流向全部会话</span></div><div class="card-body" style="padding-top:6px"><div class="table-wrap inside"><table class="table" id="topoEdgeTable"><thead><tr><th>流向（A → B）</th><th>实时速率</th><th>连接数</th><th>累计数据包</th><th>累计流量</th><th>关键会话 / 进程</th><th>判定</th><th>操作</th></tr></thead><tbody>${rows || '<tr><td colspan="8" class="center muted" style="padding:24px">当前没有被管主机之间的活跃流量</td></tr>'}</tbody></table></div></div></div>`;
}
function topoKpisHtml(edges) {
  const hosts = (state.hosts || []).filter(h => h.status !== 'pending' && TOPO_LAYOUT[h.id]);
  const managed = (state.hosts || []).filter(h => h.status !== 'pending').length;
  const online = hosts.filter(h => h.status === 'online').length, offline = hosts.length - online;
  const totalBps = edges.reduce((n, e) => n + e.rateBps, 0);
  const totalConn = edges.reduce((n, e) => n + e.connections, 0);
  const flagged = edges.filter(e => e.intelHit || e.threatIds.length);
  const top = edges[0];
  return `<div class="grid g4 mb16">
    <div class="kpi"><div class="kpi-ic blue">${icon('server')}</div><div><div class="kpi-label">在线主机（有实时流）</div><div class="kpi-val">${online}<small> / ${hosts.length}</small></div><div class="kpi-note">${offline ? '离线 ' + offline + ' 台（显示最后快照）' : '全部在线'} · 另有 ${Math.max(0, managed - hosts.length)} 台已纳管主机当前无主机间会话</div></div></div>
    <div class="kpi"><div class="kpi-ic violet">${icon('activity')}</div><div><div class="kpi-label">主机间实时总速率</div><div class="kpi-val" style="font-size:21px">${(totalBps * 8 / 1e6).toFixed(2)}<small> Mbps</small></div><div class="kpi-note">${top ? '最高：' + esc(top.src) + ' → ' + esc(top.dst) + ' · ' + fmtBps(top.rateBps) : '暂无主机间流量'}</div></div></div>
    <div class="kpi"><div class="kpi-ic cyan">${icon('link')}</div><div><div class="kpi-label">主机间活跃连接</div><div class="kpi-val">${totalConn}</div><div class="kpi-note">已按五元组去重（同一连接只计一次）</div></div></div>
    <div class="kpi"><div class="kpi-ic ${flagged.length ? 'amber' : 'green'}">${icon('shield')}</div><div><div class="kpi-label">关联威胁 / 暴露面流向</div><div class="kpi-val">${flagged.length}</div><div class="kpi-note">${flagged.length ? flagged.map(e => esc(e.src + ' → ' + e.dst)).join('；') : '当前无关联威胁'}</div></div></div>
  </div>`;
}
function netTabTopology() {
  const edges = topoEdges();
  return `<div class="warn-banner blue">${icon('info')}<div><b>主机间实时流量拓扑（M2b，可点击）：</b>节点是纳管主机，箭头方向 = 真实连接发起方（A）→ 接收方（B）；连线粗细与标签显示实时速率与连接数，每 2 秒刷新。点击节点进入该主机「网络与端口」；点击连线或下方流向行查看该流向的全部实时会话。仅展示被管主机之间的流量；客户端 / 互联网等外部对端见「实时访问会话」。仅五元组与计数，不做载荷 / DPI / PCAP。</div></div>
    <div id="topoKpiBox">${topoKpisHtml(edges)}</div>
    <div class="card mb12" style="box-shadow:none"><div class="card-body" style="padding:12px 14px"><div class="row between" style="gap:12px;flex-wrap:wrap"><div class="row"><b style="font-size:13px">${icon('layers', 'ic-sm')} 实时流量指向图</b><span class="small muted">仅主机间（A → B）· 2s 采样 · 已去重</span></div><div class="row"><span class="small muted">${icon('clock', 'ic-sm')} 最近刷新 <b id="topoUpdatedAt">${esc(state.flowUpdatedAt)}</b>${state.flowPaused ? ' · <span class="tag amber">已暂停</span>' : ''}</span><button class="btn sm" onclick="setFlowPaused(${state.flowPaused ? 'false' : 'true'})">${state.flowPaused ? icon('play') + ' 继续实时刷新' : icon('clock') + ' 暂停刷新'}</button><button class="btn sm" onclick="openAclGroupsModal()">${icon('filter', 'ic-sm')} 名单组管理</button></div></div></div></div>
    <div id="topoGraphBox">${topoGraphCard(edges)}</div>
    <div id="topoEdgeBox">${topoEdgeTable(edges)}</div>
    <div class="grid g3 mt16">
      <div class="note-card"><h4>${icon('info')} 怎么读 A → B 图</h4><p>箭头方向只表示连接由哪一端发起：<b>web-01 → docker-01</b> 是网关反向代理到 shop-web 8080；<b>docker-01 → db-01</b> 是 order-api 访问 PostgreSQL；<b>web-01 → nas-01</b> 是 rsync 归档备份；<b>web-01 → db-01</b> 是 PHP 查询数据库。节点位置固定，便于观察变化。</p></div>
      <div class="note-card"><h4>${icon('layers')} 数据口径</h4><p>来自每 2 秒的 conntrack / sock_diag / ss 快照，按主机对聚合；同一连接到两端主机各有一条视角记录，本图按五元组去重并优先取在线端视角；离线主机的最后快照参与聚合，但不会刷新。外网 / 客户端会话不画入主机间图（见「实时访问会话」）。</p></div>
      <div class="note-card"><h4>${icon('lock')} 边界</h4><p>不做全流量抓包 / 载荷还原 / DPI / PCAP；不自动封禁；只展示五元组、包 / 字节 / 时长 / 速率与进程归属。端口级访问策略（仅本机 / 白名单 / 黑名单）在「端口与访问策略」配置，属于受控动作并写审计。</p></div>
    </div>`;
}
function openTopoEdge(src, dst) {
  const e = topoEdges().find(x => x.src === src && x.dst === dst);
  if (!e) { toast('该流向当前没有活跃会话（可能在两次刷新间已结束）。', 'info'); return; }
  const threatLine = e.intelHit ? '包含情报命中会话' + (e.threatIds.length ? '（' + e.threatIds.join('、') + '）' : '') + '；' : (e.threatIds.length ? '关联威胁 ' + e.threatIds.join('、') + '；' : '');
  openModal(`<div class="modal wide" role="dialog" aria-modal="true">
    <div class="modal-head"><div><h3>主机间流向详情 · ${esc(src)} → ${esc(dst)}</h3><div class="m-sub">A → B 实时流量 · 每 2 秒刷新 · 仅被管主机之间的去重连接</div></div><button class="modal-close" onclick="closeModal()" aria-label="关闭">${icon('x')}</button></div>
    <div class="modal-body">
      <div class="grid g4 mb12" style="gap:10px">
        <div class="diag-card" style="padding:10px 12px"><div class="kpi-label">实时速率</div><b class="mono" style="font-size:18px">${fmtBps(e.rateBps)}</b></div>
        <div class="diag-card" style="padding:10px 12px"><div class="kpi-label">去重连接数</div><b class="mono" style="font-size:18px">${e.connections}</b></div>
        <div class="diag-card" style="padding:10px 12px"><div class="kpi-label">累计数据包</div><b class="mono" style="font-size:18px">${fmtNum(e.packets)}</b></div>
        <div class="diag-card" style="padding:10px 12px"><div class="kpi-label">累计流量</div><b class="mono" style="font-size:18px">${fmtBytes(e.bytes)}</b></div>
      </div>
      ${e.intelHit || e.threatIds.length ? `<div class="risk-banner l2">${icon('alert')}<div><b>安全关联：</b>${threatLine}可在主机「网络与端口」→ 端口「访问策略」中按来源组配置白名单 / 黑名单（受控动作：预览 → 原因 → 确认 → Job → 审计；只会叠加限制，不自动阻断）。</div></div>` : `<div class="risk-banner info">${icon('info')}<div>这两台主机之间的实时连接聚合：方向 <b>${esc(src)} → ${esc(dst)}</b>，共 ${e.connections} 条去重连接；所有数值每 2 秒更新。</div></div>`}
      <div class="table-wrap inside"><table class="table"><thead><tr><th>源端点（A）</th><th>目的端点（B）</th><th>进程 / 容器</th><th>数据包（收 / 发）</th><th>流量（收 / 发）</th><th>持续</th><th>速率</th><th>操作</th></tr></thead><tbody>${e.flows.map(f => `<tr><td class="mono small">${esc(f.src)}:${f.srcPort}</td><td class="mono small">${esc(f.dst)}:${f.dstPort}</td><td><div class="small">${esc(f.process)}</div><div class="sub">${esc(f.hostId)} 视角 · PID ${f.pid}</div></td><td class="mono small">${fmtNum(f.packetsIn + f.packetsOut)}<div class="sub">收 ${fmtNum(f.packetsIn)} / 发 ${fmtNum(f.packetsOut)}</div></td><td class="mono small">${fmtBytes(f.bytesIn + f.bytesOut)}</td><td class="mono small">${fmtDur(f.durationSec)}</td><td class="mono small">${fmtRate(f)}</td><td><div class="actions"><button class="btn xs" onclick="closeModal();openFlow('${f.id}')">会话详情</button>${f.threatId ? `<button class="btn xs primary" onclick="closeModal();openThreat('${f.threatId}')">${esc(f.threatId)}</button>` : ''}</div></td></tr>`).join('')}</tbody></table></div>
      <div class="small muted" style="margin-top:8px">${icon('info', 'ic-sm')} 同一个连接到两端各有一条主机视角记录，本图只显示一次并优先取在线端视角；收 / 发相对观测主机。</div>
    </div>
    <div class="modal-foot"><span class="left-note">${icon('lock', 'ic-sm')} 只读流向聚合 · 可进入对应主机查看会话与端口策略</span><button class="btn" onclick="closeModal()">关闭</button><button class="btn" onclick="closeModal();openHost('${src}','network')">打开 ${esc(src)} 主机</button><button class="btn primary" onclick="closeModal();openHost('${dst}','network')">打开 ${esc(dst)} 主机</button></div>
  </div>`);
}
function patchTopoView() {
  const edges = topoEdges();
  const k = $('#topoKpiBox'); if (k) k.innerHTML = topoKpisHtml(edges);
  const g = $('#topoGraphBox'); if (g) g.innerHTML = topoGraphCard(edges);
  const e = $('#topoEdgeBox'); if (e) e.innerHTML = topoEdgeTable(edges);
  const u = $('#topoUpdatedAt'); if (u) u.textContent = state.flowUpdatedAt;
}

/* ------------------------------ Port access policy (ACL) & groups ------------------------------ */
const ACL_MODES = { open: '不限制（沿用现有防火墙）', local_only: '仅本机可访问', allowlist: '仅白名单来源可访问', denylist: '黑名单来源禁止访问' };
function aclGroupById(id) { return (state.aclGroups || []).find(g => g.id === id) || null; }
function aclGroupTargets(g) {
  if (!g) return [];
  if (g.type === 'ip') return (g.cidrs || []).map(x => ({ text: x, host: '' }));
  return (g.hostIds || []).map(id => { const h = hostById(id); return { text: h ? h.ip + '/32' : id, host: id }; });
}
function aclGroupTargetsText(g, max) {
  const t = aclGroupTargets(g).map(x => x.text); const n = max || 3;
  return t.length ? t.slice(0, n).join(', ') + (t.length > n ? ' …' : '') : '（无成员）';
}
function aclState(pt) {
  const a = (state.portAcls || {})[pt.id];
  return a ? { mode: a.mode || 'open', allowGroups: a.allowGroups || [], denyGroups: a.denyGroups || [], updatedAt: a.updatedAt, updatedBy: a.updatedBy, reason: a.reason } : { mode: 'open', allowGroups: [], denyGroups: [] };
}
function aclSelectedTargets(ids) {
  const out = [];
  (ids || []).forEach(id => { const g = aclGroupById(id); aclGroupTargets(g).forEach(t => { if (!out.includes(t.text)) out.push(t.text); }); });
  return out;
}
function aclSummaryInfo(pt) {
  const a = aclState(pt); const names = ids => ids.map(id => (aclGroupById(id) || {}).name || id);
  if (a.mode === 'local_only') return { text: '仅本机可访问', kind: 'info', note: '策略：丢弃非回环来源' };
  if (a.mode === 'allowlist') {
    const n = names(a.allowGroups.filter(id => aclGroupById(id)));
    return { text: '白名单 · ' + a.allowGroups.length + ' 组', kind: 'ok', note: (n.slice(0, 2).join('、') || '未选择来源组') + (n.length > 2 ? ' 等' : '') + (a.denyGroups.length ? ' · 另拒 ' + a.denyGroups.length + ' 组' : '') };
  }
  if (a.mode === 'denylist') {
    const n = names(a.denyGroups.filter(id => aclGroupById(id)));
    return { text: '黑名单 · ' + a.denyGroups.length + ' 组', kind: 'warn', note: (n.slice(0, 2).join('、') || '未选择拒绝组') + (n.length > 2 ? ' 等' : '') };
  }
  if (pt.exposure === 'loopback') return { text: '仅回环监听', kind: 'neutral', note: '绑定 127.0.0.1 · 无需附加策略' };
  return { text: '沿用现有防火墙', kind: 'neutral', note: pt.exposure === 'public' ? '绑定所有地址 · 无附加策略' : '绑定内网地址 · 无附加策略' };
}
function aclSummaryHtml(pt) { const s = aclSummaryInfo(pt); return pill(s.text, s.kind, true) + `<div class="sub">${esc(s.note)}</div>`; }
function aclGroupChecklist(role, selected) {
  const groups = state.aclGroups || [];
  return `<div class="acl-group-list">${groups.map(g => {
    const t = aclGroupTargetsText(g, 3);
    return `<label class="acl-group-item" for="acl_${role}_${g.id}"><input type="checkbox" id="acl_${role}_${g.id}" value="${g.id}" ${(selected || []).includes(g.id) ? 'checked' : ''} onchange="updateAclPreview()"><span><b>${esc(g.name)}</b> <span class="tag ${g.type === 'ip' ? 'blue' : 'violet'}">${g.type === 'ip' ? 'IP 组' : '主机组'}</span><span class="sub-inline">${esc(t)}</span><span class="small muted">${esc(g.desc || '')}</span></span></label>`;
  }).join('')}</div>`;
}
function aclSel(role) { return Array.from(document.querySelectorAll(`#acl_${role}_box input[type=checkbox]:checked`)).map(cb => cb.value); }
function aclRulePreviewText(pt, mode, allow, deny) {
  const lines = [], proto = (pt.proto || 'TCP').toLowerCase() === 'udp' ? 'udp' : 'tcp';
  const v4 = arr => (arr || []).filter(x => !String(x).includes(':'));
  const v6 = arr => (arr || []).filter(x => String(x).includes(':'));
  lines.push('table inet micromgr_port_acl  # 专用表，独立于主机现有防火墙');
  lines.push(`只匹配 ${pt.host} 的 ${proto} 目的端口 ${pt.port}；lo 回环始终放行`);
  lines.push('只添加 drop（丢弃）规则，不添加 accept（放行）规则 —— 不放开现有防火墙、不改服务监听');
  if (mode === 'open') lines.push('不添加任何规则；完全沿用主机现有防火墙');
  else if (mode === 'local_only') lines.push(`iifname != "lo" ${proto} dport ${pt.port} drop  # 仅本机可访问，其他机器拒绝（IPv4 / IPv6 都匹配）`);
  else if (mode === 'allowlist') {
    const at = aclSelectedTargets(allow), dt = aclSelectedTargets(deny);
    const at4 = v4(at), at6 = v6(at), dt4 = v4(dt), dt6 = v6(dt);
    lines.push('白名单允许来源：' + (at.join(', ') || '（未选择来源组）'));
    if (!at.length) lines.push('（缺少白名单来源组：无法生成规则）');
    else {
      if (at4.length) lines.push(`meta nfproto ipv4 ip saddr != { ${at4.join(', ')} } ${proto} dport ${pt.port} drop  # 不在白名单的 IPv4 来源丢弃`);
      if (at6.length) lines.push(`meta nfproto ipv6 ip6 saddr != { ${at6.join(', ')} } ${proto} dport ${pt.port} drop  # 不在白名单的 IPv6 来源丢弃`);
      if (!at6.length) lines.push(`meta nfproto ipv6 ${proto} dport ${pt.port} drop  # 未配置 IPv6 白名单：所有 IPv6 来源丢弃，防止 IPv6 绕过`);
    }
    if (dt4.length) lines.push(`meta nfproto ipv4 ip saddr { ${dt4.join(', ')} } ${proto} dport ${pt.port} drop  # 额外 IPv4 黑名单拒绝`);
    if (dt6.length) lines.push(`meta nfproto ipv6 ip6 saddr { ${dt6.join(', ')} } ${proto} dport ${pt.port} drop  # 额外 IPv6 黑名单拒绝`);
  } else if (mode === 'denylist') {
    const dt = aclSelectedTargets(deny), dt4 = v4(dt), dt6 = v6(dt);
    lines.push('黑名单拒绝来源：' + (dt.join(', ') || '（未选择拒绝组）'));
    if (!dt.length) lines.push('（缺少黑名单来源组：无法生成规则）');
    if (dt4.length) lines.push(`meta nfproto ipv4 ip saddr { ${dt4.join(', ')} } ${proto} dport ${pt.port} drop  # 命中黑名单的 IPv4 来源丢弃`);
    if (dt6.length) lines.push(`meta nfproto ipv6 ip6 saddr { ${dt6.join(', ')} } ${proto} dport ${pt.port} drop  # 命中黑名单的 IPv6 来源丢弃`);
    lines.push('IPv4 / IPv6 同等匹配；其余来源继续走主机现有防火墙（本平台不添加放行）');
  }
  lines.push('应用：helper 校验本地策略与目标端口存在 → 原子替换专用表 → 现有防火墙保持不变；失败自动回滚上一版本');
  return lines;
}


function updateAclPreview() {
  const pt = (state.ports || []).find(p => p.id === state.aclDraftPort); if (!pt) return;
  const mode = (($('#aclMode') || {}).value) || 'open';
  const allow = aclSel('allow'), deny = aclSel('deny');
  const ab = $('#acl_allow_box'), db = $('#acl_deny_box');
  if (ab) ab.style.display = mode === 'allowlist' ? '' : 'none';
  if (db) db.style.display = (mode === 'allowlist' || mode === 'denylist') ? '' : 'none';
  const title = $('#aclDenyTitle');
  if (title) title.textContent = mode === 'allowlist' ? '额外拒绝（黑名单，可选）' : '黑名单来源组（拒绝访问；必选 ≥1 组）';
  const box = $('#aclRuleText'); if (box) box.textContent = aclRulePreviewText(pt, mode, allow, deny).join('\n');
}
function openPortAcl(portId) {
  const pt = (state.ports || []).find(p => p.id === portId); if (!pt) return;
  const h = hostById(pt.host) || { id: pt.host };
  const offline = h.status !== 'online';
  const a = aclState(pt); state.aclDraftPort = portId;
  const portPolicy = a.updatedAt ? `最近变更：${esc(a.updatedAt)} · ${esc(a.updatedBy || '张工')} · ${esc(a.reason || '')}` : '尚无策略记录';
  openModal(`<div class="modal wide" role="dialog" aria-modal="true">
    <div class="modal-head"><div><h3>端口访问策略 · ${esc(pt.host)} ${pt.port}/${esc(pt.proto)}</h3><div class="m-sub">P-NET-02 · 端口与访问策略 · 受控动作 <code>/actions</code> · 按组白名单 / 黑名单</div></div><button class="modal-close" onclick="closeModal()" aria-label="关闭">${icon('x')}</button></div>
    <div class="modal-body">
      ${offline ? `<div class="risk-banner l3">${icon('alert')}<div><b>主机离线：</b>此写操作会被立即拒绝（host_offline），不排队、不重放；当前只能查看最后策略。</div></div>` : `<div class="risk-banner l2">${icon('alert')}<div><b>L2 受控变更：</b>修改的是 <b>${esc(pt.host)}</b> 上 ${esc(pt.proto)} ${pt.port} 的访问限制（不是只读告警，也不会自动执行）。helper 仅向 nftables 专用表 <code>inet micromgr_port_acl</code> 写入 <b>drop 限制</b>，<b>不添加 accept 放行、不放开现有防火墙、不修改服务监听配置</b>；预览 → 原因 → 勾选确认 → 生成 Job → 写审计；失败自动回滚。</div></div>`}
      <dl class="kv mb12"><dt>端口 / 绑定</dt><dd><span class="mono strong">${esc(pt.bind)}:${pt.port}/${esc(pt.proto)}</span> · ${esc(pt.service || '')}</dd><dt>进程 / 容器</dt><dd>${esc(pt.process)}${pt.container ? ' · 容器 ' + esc(pt.container) : ''} · ${exposureTag(pt.exposure)}</dd><dt>当前策略</dt><dd>${aclSummaryHtml(pt)}<div class="sub">${portPolicy}</div></dd></dl>
      <div class="field"><label for="aclMode">访问模式</label><select class="input" id="aclMode" onchange="updateAclPreview()"><option value="open" ${a.mode === 'open' ? 'selected' : ''}>不限制（沿用主机现有防火墙）</option><option value="local_only" ${a.mode === 'local_only' ? 'selected' : ''}>仅本机可访问（丢弃非回环来源）</option><option value="allowlist" ${a.mode === 'allowlist' ? 'selected' : ''}>仅白名单来源可访问（其余丢弃）</option><option value="denylist" ${a.mode === 'denylist' ? 'selected' : ''}>黑名单来源禁止访问（其余沿用现有防火墙）</option></select><div class="form-note">只看绑定地址（公网 / 内网 / 回环）不等于真实可达；最终可达性 = 绑定地址 ∩ 主机现有防火墙 ∩ 本策略。仅回环监听的端口（127.0.0.1）本来就不接受其他机器访问，无需额外策略。</div></div>
      <div id="acl_allow_box" class="field"><label>白名单来源组（允许访问；仅白名单模式必选 ≥ 1 组）</label>${aclGroupChecklist('allow', a.allowGroups)}</div>
      <div id="acl_deny_box" class="field"><label id="aclDenyTitle">黑名单来源组</label>${aclGroupChecklist('deny', a.denyGroups)}</div>
      <div class="row mb12" style="flex-wrap:wrap;gap:8px"><button type="button" class="btn sm" onclick="openAclGroupsModal('${pt.id}')">${icon('filter', 'ic-sm')} 管理 / 新建名单组（IP 组 / 主机组）</button><span class="small muted">名单组在这里定义；IP 组 = CIDR 集合，主机组 = 成员主机 IP 动态展开</span></div>
      <div class="note-card" style="margin-bottom:10px"><h4>${icon('lock')} 将应用到主机防火墙的规则预览（仅叠加 drop）</h4><div id="aclRuleText" class="log-box" style="max-height:150px"></div></div>
      <div class="field"><label for="aclReason">变更原因（必填，写入审计）</label><textarea class="input" id="aclReason" rows="2" placeholder="例如：8080 仅允许办公网和运维工作站访问，拒绝合作方"></textarea></div>
      <label class="check-line" style="cursor:${offline ? 'not-allowed' : 'pointer'}"><input type="checkbox" id="aclConfirm" ${offline ? 'disabled' : ''} onchange="document.getElementById('aclGo').disabled = !this.checked"><span>我已核对目标主机、端口、访问模式与来源组，确认该策略只叠加限制；策略生效后可能影响访问，必要时我会再次修改策略撤销。</span></label>
    </div>
    <div class="modal-foot"><span class="left-note">${icon('lock', 'ic-sm')} 仅管理员 / 授权运维；生成 job_id 与审计记录</span><button class="btn" onclick="closeModal()">取消</button><button class="btn primary" id="aclGo" disabled onclick="confirmPortAcl('${pt.id}')">${offline ? '主机离线 · 无法应用' : '确认应用策略 · 生成 Job'}</button></div>
  </div>`);
  updateAclPreview();
}
function confirmPortAcl(portId) {
  const pt = (state.ports || []).find(p => p.id === portId); if (!pt) return;
  const h = hostById(pt.host) || {};
  if (h.status !== 'online') {
    logAudit({ action: 'ACTION_DENIED', target: `${pt.host} · 端口访问策略 ${pt.port}/${pt.proto} · host_offline`, result: '已拒绝', level: 'L2' });
    toast('主机离线：端口访问策略被拒绝（host_offline），不会排队。', 'error', '已拒绝'); return;
  }
  const mode = (($('#aclMode') || {}).value) || 'open';
  const allow = mode === 'allowlist' ? aclSel('allow') : [];
  const deny = (mode === 'allowlist' || mode === 'denylist') ? aclSel('deny') : [];
  if (mode === 'allowlist' && !allow.length) { toast('白名单模式至少选择 1 个来源组。', 'warn'); return; }
  if (mode === 'denylist' && !deny.length) { toast('黑名单模式至少选择 1 个拒绝组。', 'warn'); return; }
  const reason = (($('#aclReason') || {}).value || '').trim();
  if (reason.length < 4) { toast('请填写至少 4 个字的原因（会写入审计）。', 'warn'); return; }
  const cb = $('#aclConfirm'); if (!cb || !cb.checked) { toast('请先勾选确认项。', 'warn'); return; }
  const id = 'J-' + (1083 + state.jobs.filter(j => Number(String(j.id).replace(/\D/g, '')) >= 1083).length);
  const job = { id, type: `端口访问策略 · ${pt.host}:${pt.port}/${pt.proto}`, runbookId: 'port-acl', targetText: pt.host, targets: [pt.host], status: 'running', progress: 35, risk: 'L2', requestedBy: '张工', startedAt: '今天 ' + nowTime(), duration: '进行中', params: `mode=${mode} · allow=${allow.join(',') || '—'} · deny=${deny.join(',') || '—'} · 原因：${reason}`, output: [`[${pt.host}] /actions 已受理：port.acl.apply`, `[${pt.host}] helper 校验本地策略与端口存在，写入 nftables 专用表 inet micromgr_port_acl（仅 drop 限制）`], stage: 'M2b' };
  state.jobs.unshift(job); state.selectedJobId = id;
  state.portAcls[pt.id] = { mode, allowGroups: allow, denyGroups: deny, updatedAt: '今天 ' + nowTime(), updatedBy: '张工', reason };
  logAudit({ action: 'ACTION_EXECUTE', target: `${pt.host} · 端口访问策略 ${pt.port}/${pt.proto} · ${ACL_MODES[mode]} · 原因：${reason}`, result: '已受理', job: id, level: 'L2' });
  closeModal(); toast(`已受理 ${pt.host}:${pt.port}/${pt.proto} 访问策略（${ACL_MODES[mode]}），生成任务 ${id}；只叠加限制、不放开现有防火墙。`, 'success', '已生成 Job');
  render();
  setTimeout(() => {
    const j = state.jobs.find(x => x.id === id); if (!j) return;
    j.status = 'success'; j.progress = 100; j.duration = '0.8 秒';
    j.output.push(`[${pt.host}] 原子替换专用表成功；现有防火墙规则保持不变`, `[${pt.host}] post-check：策略已生效、回环放行；审计已记录`);
    logAudit({ action: 'JOB_RESULT', target: `${pt.host} · 端口访问策略 ${pt.port}/${pt.proto}`, result: '成功', job: id, level: 'L2' });
    toast(`任务 ${id} 完成：${pt.host}:${pt.port}/${pt.proto} 访问策略已生效（演示）。`, 'success', '策略已生效');
    if (state.view === 'tasks') render();
    if (state.view === 'network' && state.networkTab === 'ports') render();
    if (state.view === 'host-detail' && state.hostTab === 'network') render();
  }, 1600);
}
function toggleAclGroupForm() {
  const type = (($('#aclGroupType') || {}).value) || 'ip';
  const ipBox = $('#aclGroupIpBox'), hBox = $('#aclGroupHostBox');
  if (ipBox) ipBox.style.display = type === 'ip' ? '' : 'none';
  if (hBox) hBox.style.display = type === 'host' ? '' : 'none';
}
function openAclGroupsModal(returnPortId) {
  const back = returnPortId || '';
  const usedBy = gid => Object.keys(state.portAcls || {}).filter(pid => { const a = (state.portAcls || {})[pid] || {}; return (a.allowGroups || []).includes(gid) || (a.denyGroups || []).includes(gid); }).length;
  const rows = (state.aclGroups || []).map(g => `<tr><td><b>${esc(g.name)}</b> <span class="tag ${g.type === 'ip' ? 'blue' : 'violet'}" style="margin-left:4px">${g.type === 'ip' ? 'IP 组' : '主机组'}</span><div class="sub mono">${esc(g.id)} · ${esc(g.desc || '')}</div></td>
    <td class="small">${g.type === 'ip' ? (g.cidrs || []).map(c => `<span class="tag mono" style="margin:2px 0">${esc(c)}</span>`).join(' ') : (g.hostIds || []).map(id => { const hh = hostById(id); return `<span class="tag mono" style="margin:2px 0">${esc(hh ? hh.ip : id)}</span><div class="sub">${esc(id)}</div>`; }).join('')}</td>
    <td class="small">${usedBy(g.id)} 个策略引用</td>
    <td>${g.builtin === false ? `<button class="btn xs danger" onclick="deleteAclGroup('${g.id}','${back}')" ${usedBy(g.id) ? 'disabled title="仍被端口策略引用"' : ''}>删除</button>` : '<span class="small muted">内置</span>'}</td></tr>`).join('');
  const hostBoxes = (state.hosts || []).filter(h => h.status !== 'pending').map(h => `<label class="acl-group-item" data-search="${esc([h.id, h.ip, h.role, h.group].join(' ').toLowerCase())}" for="aclNewHost_${h.id}"><input type="checkbox" id="aclNewHost_${h.id}" value="${h.id}"><span><b>${esc(h.id)}</b> <span class="mono small muted">${esc(h.ip)}</span><span class="small muted">${esc(h.role)}</span></span></label>`).join('');
  openModal(`<div class="modal wide" role="dialog" aria-modal="true">
    <div class="modal-head"><div><h3>名单组管理 · IP 组 / 主机组</h3><div class="m-sub">供端口访问策略的白名单 / 黑名单按组引用 · 组本身不改变防火墙；只有应用到端口并经确认后才写主机</div></div><button class="modal-close" onclick="closeModal()" aria-label="关闭">${icon('x')}</button></div>
    <div class="modal-body">
      <div class="risk-banner info">${icon('info')}<div><b>按组设置：</b>IP 组是一组 CIDR / IP；主机组按成员主机实时展开为 <code>host.ip/32</code>（成员主机 IP 变化后，引用它的端口策略会重新计算）。内置组不可删除；被端口策略引用的组不可删除。</div></div>
      <div class="table-wrap inside mb12"><table class="table" id="aclGroupTable"><thead><tr><th>组名 / 类型</th><th>成员（展开后）</th><th>引用</th><th>操作</th></tr></thead><tbody>${rows}</tbody></table></div>
      <div class="card" style="box-shadow:none"><div class="card-body" style="padding:12px 14px"><div class="row between mb8"><b style="font-size:13px">${icon('plus', 'ic-sm')} 新建名单组</b><span class="tag">新建后不自动修改任何端口策略</span></div>
        <div class="grid g2" style="gap:12px"><div class="field"><label for="aclGroupName">组名</label><input class="input" id="aclGroupName" placeholder="例如：合作方测试网段 / 新 Web 集群"></div><div class="field"><label for="aclGroupType">类型</label><select class="input" id="aclGroupType" onchange="toggleAclGroupForm()"><option value="ip">IP 组（CIDR 集合）</option><option value="host">主机组（选择成员主机）</option></select></div></div>
        <div id="aclGroupIpBox" class="field"><label for="aclGroupCidrs">IP / CIDR（每行一个）</label><textarea class="input" id="aclGroupCidrs" rows="2" placeholder="10.0.10.0/24&#10;203.0.113.18"></textarea></div>
        <div id="aclGroupHostBox" class="field"><label>成员主机 <span class="small muted" id="aclHostCount">共 ${(state.hosts || []).filter(h => h.status !== 'pending').length} 台</span></label><input class="input" id="aclHostSearch" style="margin:6px 0 8px" placeholder="筛选成员主机（主机名 / IP / 角色 / 分组）" oninput="filterAclGroupHosts(this.value)"><div class="acl-group-list" style="max-height:210px">${hostBoxes}</div></div>
        <div class="row"><button class="btn sm primary" id="aclGroupSave" onclick="saveAclGroup('${back}')">保存新组</button><span class="small muted">保存后可在端口「访问策略」的名单中勾选</span></div>
      </div></div>
    </div>
    <div class="modal-foot"><span class="left-note">${icon('lock', 'ic-sm')} 新建 / 删除组写审计；策略审计在应用时产生</span><button class="btn" onclick="closeModal()">关闭</button>${back ? `<button class="btn primary" onclick="closeModal();openPortAcl('${back}')">返回端口访问策略</button>` : ''}</div>
  </div>`);
  toggleAclGroupForm();
}
function filterAclGroupHosts(q) {
  const term = String(q || '').trim().toLowerCase();
  const labels = Array.from(document.querySelectorAll('#aclGroupHostBox .acl-group-item'));
  let shown = 0;
  labels.forEach(el => { const hit = !term || (el.dataset.search || '').includes(term); el.style.display = hit ? '' : 'none'; if (hit) shown++; });
  const c = document.getElementById('aclHostCount'); if (c) c.textContent = term ? `匹配 ${shown} / 共 ${labels.length} 台` : `共 ${labels.length} 台`;
}
function saveAclGroup(back) {
  const name = (($('#aclGroupName') || {}).value || '').trim();
  const type = (($('#aclGroupType') || {}).value) || 'ip';
  if (name.length < 2) { toast('请填写至少 2 个字的组名。', 'warn'); return; }
  let cidrs = [], hostIds = [];
  if (type === 'ip') {
    cidrs = (($('#aclGroupCidrs') || {}).value || '').split(/\s+/).map(s => s.trim()).filter(Boolean);
    if (!cidrs.length) { toast('请填写至少一个 IP 或 CIDR。', 'warn'); return; }
    if (cidrs.some(c => !/^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/.test(c))) { toast('CIDR 格式示例：10.0.0.0/24 或 10.0.0.8', 'warn'); return; }
  } else {
    hostIds = Array.from(document.querySelectorAll('#aclGroupHostBox input[type=checkbox]:checked')).map(cb => cb.value);
    if (!hostIds.length) { toast('请至少选择一台成员主机。', 'warn'); return; }
  }
  const id = 'grp-custom-' + Date.now().toString(36);
  state.aclGroups.push({ id, name, type, cidrs: type === 'ip' ? cidrs : [], hostIds: type === 'host' ? hostIds : [], desc: type === 'ip' ? '自定义 IP 来源组' : '自定义主机组', builtin: false });
  logAudit({ action: 'ACL_GROUP_CREATE', target: `${name} · ${type === 'ip' ? 'IP 组' : '主机组'} · ${type === 'ip' ? cidrs.join(', ') : hostIds.join(', ')}`, result: '成功' });
  toast(`已新建${type === 'ip' ? ' IP 组' : '主机组'}「${esc(name)}」；应用到端口策略后才影响防火墙。`, 'success', '名单组已创建');
  openAclGroupsModal(back);
}
function deleteAclGroup(id, back) {
  const g = aclGroupById(id); if (!g || g.builtin !== false) return;
  const refs = Object.keys(state.portAcls || {}).filter(pid => { const a = (state.portAcls || {})[pid] || {}; return (a.allowGroups || []).includes(id) || (a.denyGroups || []).includes(id); });
  if (refs.length) { toast('该组仍被端口策略引用，请先调整对应策略再删除。', 'warn'); return; }
  state.aclGroups = (state.aclGroups || []).filter(x => x.id !== id);
  logAudit({ action: 'ACL_GROUP_DELETE', target: `${g.name} (${id})`, result: '已删除' });
  toast(`已删除名单组「${esc(g.name)}」；组变更已写审计。`, 'info', '名单组已删除');
  openAclGroupsModal(back);
}


/* ------------------------------ Live access tab & flow components ------------------------------ */
function flowGraph(flows) {
  const shown = sortedFlows(flows).slice(0, 8);
  if (!shown.length) return '<div class="flow-empty">当前筛选下没有活跃会话（离线主机只展示最后快照）</div>';
  const W = 1120, rowH = 60, top = 10, H = top + shown.length * rowH + 8;
  let rows = '';
  shown.forEach((f, i) => {
    const y = top + rowH * i + 30;
    const color = f.intelHit ? '#dc2626' : f.threatId ? '#d97706' : f.direction === 'out' ? '#7c3aed' : f.direction === 'loop' ? '#64748b' : '#2563eb';
    const off = (hostById(f.hostId) || {}).status !== 'online';
    const dash = off ? ' stroke-dasharray="4 4"' : '';
    rows += `<g style="cursor:pointer" onclick="openFlow('${f.id}')"><title>点击查看会话详情：${esc(f.process || '')}</title>
      <rect x="0" y="${y - 28}" width="${W}" height="56" rx="10" fill="${i % 2 ? '#fbfdff' : '#ffffff'}" stroke="#edf2f8"/>
      <rect x="8" y="${y - 20}" width="296" height="40" rx="9" fill="#f8fafc" stroke="#dbe4f0"/>
      <text x="20" y="${y - 3}" font-size="12.5" font-weight="700" fill="#0f172a" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">${esc(f.src)}:${f.srcPort}</text>
      <text x="20" y="${y + 11}" font-size="10" fill="#64748b">${esc(f.srcName)}</text>
      <rect x="${W - 304}" y="${y - 20}" width="296" height="40" rx="9" fill="#f8fafc" stroke="#dbe4f0"/>
      <text x="${W - 292}" y="${y - 3}" font-size="12.5" font-weight="700" fill="#0f172a" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">${esc(f.dst)}:${f.dstPort}</text>
      <text x="${W - 292}" y="${y + 11}" font-size="10" fill="#64748b">${esc(f.dstName)}</text>
      <path d="M 304 ${y} C 430 ${y}, 690 ${y}, ${W - 304} ${y}" fill="none" stroke="${color}" stroke-width="${f.intelHit ? 2.6 : 1.8}"${dash}/>
      <path d="M ${W - 318} ${y - 5} L ${W - 304} ${y} L ${W - 318} ${y + 5} Z" fill="${color}"/>
      <text x="${W / 2}" y="${y - 5}" text-anchor="middle" font-size="10.5" font-weight="700" fill="${color}">${esc(f.proto)} · ${esc(f.state)} · ${fmtRate(f)}</text>
      <text x="${W / 2}" y="${y + 11}" text-anchor="middle" font-size="9.5" fill="#64748b">${flowDirShort(f.direction)}${off ? ' · 离线快照' : ''}${f.isNew ? ' · 新会话' : ''} · ${fmtNum(f.packetsIn + f.packetsOut)} 包 · ${fmtBytes(f.bytesIn + f.bytesOut)} · 已持续 ${fmtDur(f.durationSec)}</text>
    </g>`;
  });
  return `<div class="flow-graph"><svg viewBox="0 0 ${W} ${H}" style="min-width:960px;width:100%;height:auto;display:block" role="img" aria-label="实时访问关系图：源端点到目的端点的活跃会话">${rows}</svg></div>`;
}

function flowGraphCard(flows, mode, hostId, frozenLabel) {
  const shownN = Math.min(8, flows.length);
  const sub = mode === 'host'
    ? `${esc(hostId)} 视角 · 左侧是发起方、右侧是接收方；点击任一行查看会话详情`
    : `跨主机聚合 · 左侧是发起方、右侧是接收方；当前筛选共 ${flows.length} 条，图中展示速率 Top ${shownN} 条（全部见下表）`;
  return `<div class="card mb16"><div class="card-head"><div><h3 class="card-title">${icon('layers')} 实时访问关系图 <span class="ph m2b" style="margin-left:4px">M2b</span></h3><div class="card-sub">${sub}</div></div><span class="small muted" style="margin-left:auto">${frozenLabel ? '<span class="tag amber">' + esc(frozenLabel) + '</span>' : icon('refresh', 'ic-sm') + ' 每 2 秒采样 · 更新 <b id="flowGraphUpdated">' + esc(state.flowUpdatedAt) + '</b>'}</span></div><div class="card-body" style="padding-top:8px">${flowGraph(flows)}<div class="row between mt8" style="flex-wrap:wrap;gap:8px"><div class="small muted">${icon('info', 'ic-sm')} 仅五元组与计数，不读取载荷、不做 DPI / PCAP；点击会话查看收 / 发包、字节与持续时长。</div><div class="row" style="gap:12px"><span class="small muted"><i style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#2563eb;margin-right:4px"></i>入站 · 访问主机</span><span class="small muted"><i style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#7c3aed;margin-right:4px"></i>出站 · 主机访问外部</span><span class="small muted"><i style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#64748b;margin-right:4px"></i>回环</span><span class="small muted"><i style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#dc2626;margin-right:4px"></i>情报命中</span></div></div></div></div>`;
}

function flowTableCard(flows, opts) {
  opts = opts || {};
  const isHost = opts.mode === 'host';
  const list = sortedFlows(flows);
  const rows = list.map(f => {
    const host = hostById(f.hostId); const off = host && host.status !== 'online';
    const dirTag = flowDirTag(f.direction);
    const flag = f.intelHit ? pill('情报命中 · 高危', 'crit', true) : f.threatId ? pill('关联威胁 ' + f.threatId, 'warn', true) : pill('正常', 'ok', true);
    const hostCell = isHost ? `<td><div>${dirTag}</div><div class="sub">${flowDirLabel(f.direction)}</div></td>` : `<td><button class="link-btn strong" onclick="openHost('${f.hostId}','network')">${esc(f.hostId)}</button>${off ? ' <span class="tag amber">离线</span>' : ''}<div class="sub">${flowDirLabel(f.direction)}</div></td>`;
    return `<tr data-flow="${f.id}" style="${f.intelHit ? 'background:#fff7ed' : f.threatId ? 'background:#fffbf5' : ''}">
      ${hostCell}
      <td><div class="mono strong flow-rel">${esc(f.src)}:${f.srcPort} <span style="color:var(--muted);font-weight:500">→</span> ${esc(f.dst)}:${f.dstPort}</div><div class="sub">${esc(f.srcName)} → ${esc(f.dstName)}</div><div class="sub">${esc(f.proto)} · ${esc(f.state)} · ${esc(f.service || '')}${f.isNew ? ' · <span class="tag green">新会话</span>' : ''}</div></td>
      <td><div class="small">${esc(f.process || '未知进程')}</div><div class="sub">PID ${f.pid || '—'}${f.container ? ' · 容器 ' + esc(f.container) : ''}</div></td>
      <td><b class="mono small">${fmtNum(f.packetsIn + f.packetsOut)}</b><div class="sub">收 ${fmtNum(f.packetsIn)} / 发 ${fmtNum(f.packetsOut)}</div></td>
      <td><b class="mono small">${fmtBytes(f.bytesIn + f.bytesOut)}</b><div class="sub">收 ${fmtBytes(f.bytesIn)} / 发 ${fmtBytes(f.bytesOut)}</div></td>
      <td><b class="mono small">${fmtDur(f.durationSec)}</b><div class="sub">首次观测 ${esc(f.firstSeenAt)}</div></td>
      <td><b class="mono small">${fmtRate(f)}</b><div class="sub">${esc(f.collector || '')}</div></td>
      <td><div>${flag}</div><div class="actions" style="margin-top:6px"><button class="btn xs" onclick="openFlow('${f.id}')">会话详情</button>${f.threatId ? `<button class="btn xs ${f.intelHit ? 'primary' : ''}" onclick="openThreat('${f.threatId}')">查看 ${esc(f.threatId)}</button>` : ''}</div></td>
    </tr>`;
  }).join('');
  return `<div class="card"><div class="card-head"><div><h3 class="card-title">${icon('list')} 实时会话明细 · 源 → 目的 <span class="ph m2b" style="margin-left:4px">M2b</span></h3><div class="card-sub">${isHost ? esc(opts.hostId) + ' 的入站 / 出站 / 回环会话（当前筛选下 ' + list.length + ' 条）' : '各主机视角的活跃会话聚合 · 不做跨主机去重（同一连接两端各有一条主机视角记录属正常） · 当前 ' + list.length + ' 条'}</div></div><span class="small muted" style="margin-left:auto">按速率降序 · 收 / 发均相对观测主机</span></div><div class="card-body" style="padding-top:6px"><div class="table-wrap inside"><table class="table flow-table" id="flowTable"><thead><tr><th>${isHost ? '方向' : '观测主机 / 方向'}</th><th>访问关系（源端点 → 目的端点）</th><th>进程 / 容器</th><th>数据包（收 / 发）</th><th>流量（收 / 发）</th><th>持续时长 / 首次观测</th><th>速率</th><th>判定 / 操作</th></tr></thead><tbody>${rows || '<tr><td colspan="8" class="center muted" style="padding:24px">当前筛选下没有实时会话</td></tr>'}</tbody></table></div></div></div>`;
}

function flowKpisHtml(flows, hostScope) {
  const inF = flows.filter(f => f.direction === 'in'), outF = flows.filter(f => f.direction === 'out'), loopF = flows.filter(f => f.direction === 'loop'), hitF = flows.filter(f => f.intelHit);
  const scopeLabel = hostScope === 'all' ? '全部主机' : hostScope;
  const hitNote = hitF.length ? '关联 ' + hitF.map(f => f.threatId || '').filter(Boolean).map(esc).join('、') + ' · 只读告警，不自动阻断' : '当前筛选下无情报命中';
  return `<div class="grid g4 mb16">
    <div class="kpi"><div class="kpi-ic blue">${icon('activity')}</div><div><div class="kpi-label">活跃会话（${esc(scopeLabel)}）</div><div class="kpi-val">${flows.length}</div><div class="kpi-note">入站 ${inF.length} · 出站 ${outF.length} · 回环 ${loopF.length}</div></div></div>
    <div class="kpi"><div class="kpi-ic cyan">${icon('download')}</div><div><div class="kpi-label">入站会话 · 谁访问了主机</div><div class="kpi-val">${inF.length}</div><div class="kpi-note">接收 ${fmtNum(sumFlow(inF, 'packetsIn'))} 包 · ${fmtBytes(sumFlow(inF, 'bytesIn'))}</div></div></div>
    <div class="kpi"><div class="kpi-ic violet">${icon('external')}</div><div><div class="kpi-label">出站会话 · 主机访问了谁</div><div class="kpi-val">${outF.length}</div><div class="kpi-note">发送 ${fmtNum(sumFlow(outF, 'packetsOut'))} 包 · ${fmtBytes(sumFlow(outF, 'bytesOut'))}</div></div></div>
    <div class="kpi"><div class="kpi-ic ${hitF.length ? 'red' : 'green'}">${icon('shield')}</div><div><div class="kpi-label">情报命中 · 高危会话</div><div class="kpi-val">${hitF.length}</div><div class="kpi-note">${hitNote}</div></div></div>
  </div>`;
}

function hostFlowKpisHtml(hostId, allFlows) {
  const h = hostById(hostId) || {};
  const ports = (state.ports || []).filter(p => p.host === hostId);
  const offline = h.status !== 'online';
  const inF = allFlows.filter(f => f.direction === 'in'), outF = allFlows.filter(f => f.direction === 'out');
  const totalPk = sumFlow(allFlows, 'packetsIn') + sumFlow(allFlows, 'packetsOut');
  const totalBy = sumFlow(allFlows, 'bytesIn') + sumFlow(allFlows, 'bytesOut');
  return `<div class="grid g4 mb16">
    <div class="kpi"><div class="kpi-ic blue">${icon('download')}</div><div><div class="kpi-label">入站会话 · 谁访问了我</div><div class="kpi-val">${inF.length}</div><div class="kpi-note">收 ${fmtNum(sumFlow(inF, 'packetsIn'))} 包 · 入 ${fmtBytes(sumFlow(inF, 'bytesIn'))}</div></div></div>
    <div class="kpi"><div class="kpi-ic violet">${icon('external')}</div><div><div class="kpi-label">出站会话 · 我访问了谁</div><div class="kpi-val">${outF.length}</div><div class="kpi-note">发 ${fmtNum(sumFlow(outF, 'packetsOut'))} 包 · 出 ${fmtBytes(sumFlow(outF, 'bytesOut'))}</div></div></div>
    <div class="kpi"><div class="kpi-ic cyan">${icon('activity')}</div><div><div class="kpi-label">全部活跃会话（含回环）</div><div class="kpi-val">${allFlows.length}</div><div class="kpi-note">${offline ? '离线 · 最后快照' : '2s 刷新'} · ${fmtNum(totalPk)} 包 / ${fmtBytes(totalBy)}</div></div></div>
    <div class="kpi"><div class="kpi-ic amber">${icon('link')}</div><div><div class="kpi-label">本机监听端口</div><div class="kpi-val">${ports.length}</div><div class="kpi-note">公网暴露 ${ports.filter(p => p.exposure === 'public').length} · 非基线 ${ports.filter(p => !p.baseline).length}</div></div></div>
  </div>`;
}

function netTabAccess() {
  const hostScope = state.flowHost || 'all';
  const dir = state.flowDir || 'all';
  const flows = flowFilterSet(hostScope, dir);
  const flowHostIds = new Set((state.flows || []).map(f => f.hostId));
  const hostIds = state.hosts.filter(h => h.status !== 'pending' && (flowHostIds.has(h.id) || h.id === hostScope)).map(h => h.id);
  const dirDefs = [['all', '全部'], ['in', '入站 · 谁访问了主机'], ['out', '出站 · 主机访问了谁'], ['loop', '回环']];
  return `<div class="warn-banner blue">${icon('info')}<div><b>实时访问图（M2b，只读采样）：</b>每 2 秒从各主机 <code>conntrack</code> / <code>sock_diag</code> / <code>ss</code> 读取一次活跃连接，展示 <b>源 IP:端口 → 目的 IP:端口</b>、入站 / 出站、进程 / 容器、数据包、字节、持续时长与速率。例如 <code class="mono">10.0.10.31:50889 → 10.0.10.211:22</code>：运维工作站访问 web-01 的 sshd。<b>不做全流量抓包、DPI 或载荷解析</b>；持续时长从首次观测起算，短于 2 秒采样周期的连接可能不入表；精确建连时长属于 M3 可选的 eBPF 增强。</div></div>
    <div id="flowKpiBox">${flowKpisHtml(flows, hostScope)}</div>
    <div class="card mb12" style="box-shadow:none"><div class="card-body" style="padding:12px 14px"><div class="row between" style="gap:12px;flex-wrap:wrap">
      <div class="row" style="gap:8px;flex-wrap:wrap"><label class="small muted" for="flowHostSel">所属主机</label><select class="input" id="flowHostSel" style="max-width:200px" onchange="setFlowHost(this.value)"><option value="all" ${hostScope === 'all' ? 'selected' : ''}>全部主机（跨主机聚合）</option>${hostIds.map(id => `<option value="${id}" ${hostScope === id ? 'selected' : ''}>${id} · 单机视角</option>`).join('')}</select><div class="chips">${dirDefs.map(([k, l]) => `<button class="chip ${dir === k ? 'active' : ''}" onclick="setFlowDir('${k}')">${l}</button>`).join('')}</div></div>
      <div class="row"><span class="small muted">${icon('clock', 'ic-sm')} 2s 采样 · 最近刷新 <b id="flowUpdatedAt">${esc(state.flowUpdatedAt)}</b>${state.flowPaused ? ' · <span class="tag amber">已暂停</span>' : ''}</span><button class="btn sm" id="flowPauseBtn" onclick="setFlowPaused(${state.flowPaused ? 'false' : 'true'})">${state.flowPaused ? icon('play') + ' 继续实时刷新' : icon('clock') + ' 暂停刷新'}</button></div>
    </div></div></div>
    <div id="flowLiveRoot" data-mode="global"><div id="flowGraphSlot">${flowGraphCard(flows, 'global', null)}</div><div id="flowTableSlot">${flowTableCard(flows, {mode:'global'})}</div></div>
    <div class="grid g3 mt16">
      <div class="note-card"><h4>${icon('activity')} 实时采集什么</h4><p>每条会话：源 / 目的 IP 与端口、协议、连接状态、方向、进程 / PID、容器、收 / 发数据包与字节、当前速率、首次观测时间与持续时长；来自 conntrack（连接计数）与 sock_diag / ss（socket 与进程归属）。每 2s 刷新一次，内存滚动保留短窗口，不写盘、不进入 VictoriaMetrics。</p></div>
      <div class="note-card"><h4>${icon('info')} 如何读这张图</h4><p><b>入站</b>：远端访问本机监听端口（谁访问了我）；<b>出站</b>：本机进程主动连接远端（我访问了谁）；<b>回环</b>：本机内部通信。全局页按主机筛选后只展示该主机视角；同一跨主机连接在两端主机各有一条视角记录，因此全局聚合不做去重。</p></div>
      <div class="note-card"><h4>${icon('lock')} 边界与权限</h4><p>只看五元组与计数，<b>不读取载荷、不做 DPI、不保存 PCAP</b>；短于采样间隔的极小连接可能漏采；<b>不自动封禁 / 阻断</b>。查看完整会话明细需要 <code>network.flows.read</code> + 主机范围权限；导出写审计。页面数据为演示模拟。</p></div>
    </div>`;
}

function openFlow(id) {
  const f = (state.flows || []).find(x => x.id === id); if (!f) return;
  const h = hostById(f.hostId) || { id: f.hostId, role: '' };
  const off = h.status !== 'online';
  const banner = f.intelHit
    ? `<div class="risk-banner l3">${icon('alert')}<div><b>情报命中 · 高危：</b>只读采样发现该会话与威胁 ${esc(f.threatId || '')} 关联；平台只告警和展示证据，<b>不自动封禁 / 阻断</b>，请在主机上人工确认。${f.threatId ? ` <button class="btn xs" onclick="closeModal();openThreat('${f.threatId}')">查看威胁 ${esc(f.threatId)}</button>` : ''}</div></div>`
    : f.threatId
      ? `<div class="risk-banner l2">${icon('alert')}<div><b>暴露面关联：</b>该会话命中非基线监听端口 / 暴露面告警 ${esc(f.threatId)}；请核对是否为预期业务。 <button class="btn xs" onclick="closeModal();openThreat('${f.threatId}')">查看威胁 ${esc(f.threatId)}</button></div></div>`
      : `<div class="risk-banner info">${icon('info')}<div><b>只读会话明细：</b>来自主机 ${esc(f.hostId)} 的 conntrack / sock_diag / ss 采样；不包含载荷内容；持续时长从首次观测起算（采样间隔 2s）。</div></div>`;
  openModal(`<div class="modal wide" role="dialog" aria-modal="true">
    <div class="modal-head"><div><h3>实时访问会话 · ${esc(f.src)}:${f.srcPort} → ${esc(f.dst)}:${f.dstPort}</h3><div class="m-sub">${esc(f.hostId)} 视角 · ${flowDirLabel(f.direction)} · ${esc(f.proto)} ${esc(f.state)} · 页面 P-NET-03 / P-HOST-07</div></div><button class="modal-close" onclick="closeModal()" aria-label="关闭">${icon('x')}</button></div>
    <div class="modal-body">
      ${banner}
      <div class="grid g2" style="align-items:start;gap:16px">
        <dl class="kv">
          <dt>源端点</dt><dd><span class="mono strong">${esc(f.src)}:${f.srcPort}</span><div class="sub">${esc(f.srcName)}</div></dd>
          <dt>目的端点</dt><dd><span class="mono strong">${esc(f.dst)}:${f.dstPort}</span><div class="sub">${esc(f.dstName)}</div></dd>
          <dt>方向</dt><dd>${flowDirTag(f.direction)} ${flowDirLabel(f.direction)}</dd>
          <dt>观测主机</dt><dd>${esc(f.hostId)} · ${esc(h.role || '')}${off ? ' · <span class="tag amber">离线 · 最后快照</span>' : ''}</dd>
          <dt>协议 / 状态</dt><dd>${esc(f.proto)} · ${esc(f.state)}</dd>
          <dt>进程 / PID</dt><dd>${esc(f.process || '未知')} · PID ${f.pid || '—'}</dd>
          <dt>容器 / 服务</dt><dd>${f.container ? `<span class="tag blue">${esc(f.container)}</span>` : '—'} · ${esc(f.service || '—')}</dd>
          <dt>采样来源</dt><dd>${esc(f.collector || '')}</dd>
        </dl>
        <dl class="kv">
          <dt>数据包</dt><dd><b class="mono">${fmtNum(f.packetsIn + f.packetsOut)}</b> 总计<div class="sub">收 ${fmtNum(f.packetsIn)} / 发 ${fmtNum(f.packetsOut)}（相对观测主机）</div></dd>
          <dt>流量</dt><dd><b class="mono">${fmtBytes(f.bytesIn + f.bytesOut)}</b> 总计<div class="sub">收 ${fmtBytes(f.bytesIn)} / 发 ${fmtBytes(f.bytesOut)}</div></dd>
          <dt>持续时长</dt><dd><b class="mono">${fmtDur(f.durationSec)}</b><div class="sub">首次观测：${esc(f.firstSeenAt)} · 每 2s 更新</div></dd>
          <dt>当前速率</dt><dd>${fmtRate(f)} <span class="small muted">（收 ${fmtBytes(f.BpsIn)}/s · 发 ${fmtBytes(f.BpsOut)}/s）</span></dd>
          <dt>判定</dt><dd>${f.intelHit ? pill('情报命中 · 高危', 'crit', true) : f.threatId ? pill('关联威胁 ' + f.threatId, 'warn', true) : pill('正常', 'ok', true)}<div class="sub">${esc(f.verdict || '')}</div></dd>
        </dl>
      </div>
      <div class="warn-banner gray" style="margin-top:12px;margin-bottom:0">${icon('info')}<div><b>口径：</b>「收 / 发」均相对观测主机（${esc(f.hostId)}）；只展示五元组与计数，不含载荷；短于 2s 采样间隔的连接可能漏采；数据为演示模拟。</div></div>
    </div>
    <div class="modal-foot"><span class="left-note">${icon('lock', 'ic-sm')} 只读会话明细 · 无封禁 / 阻断入口</span><button class="btn" onclick="closeModal()">关闭</button><button class="btn" onclick="closeModal();openHost('${f.hostId}','network')">在该主机查看</button><button class="btn primary" onclick="closeModal();go('network',{networkTab:'access',flowHost:'${f.hostId}',flowDir:'all'})">按本机筛选全局图</button></div>
  </div>`);
}

function patchFlowView() {
  const root = $('#flowLiveRoot'); if (!root) return;
  if (root.dataset.mode === 'host') {
    const hh = hostById(root.dataset.host);
    if (!hh || hh.status !== 'online') return; // 离线主机：固定展示最后快照，不刷新时间戳 / 图表
  }
  const upd = $('#flowUpdatedAt'); if (upd) upd.textContent = state.flowUpdatedAt;
  if (root.dataset.mode === 'host') {
    const hostId = root.dataset.host;
    const allFlows = flowFilterSet(hostId, 'all'), flows = flowFilterSet(hostId, state.hostFlowDir || 'all');
    const k = $('#flowKpiBox'); if (k) k.innerHTML = hostFlowKpisHtml(hostId, allFlows);
    const g = $('#flowGraphSlot'); if (g) g.innerHTML = flowGraphCard(flows, 'host', hostId);
    const t = $('#flowTableSlot'); if (t) t.innerHTML = flowTableCard(flows, {mode:'host', hostId});
  } else {
    const flows = flowFilterSet(state.flowHost || 'all', state.flowDir || 'all');
    const k = $('#flowKpiBox'); if (k) k.innerHTML = flowKpisHtml(flows, state.flowHost || 'all');
    const g = $('#flowGraphSlot'); if (g) g.innerHTML = flowGraphCard(flows, 'global', null);
    const t = $('#flowTableSlot'); if (t) t.innerHTML = flowTableCard(flows, {mode:'global'});
  }
}

function tickFlows() {
  state.flowUpdatedAt = nowTime();
  (state.flows || []).forEach(f => {
    const h = hostById(f.hostId); if (!h || h.status !== 'online') return;
    f.durationSec = (f.durationSec || 0) + 2;
    f.packetsIn += (f.ppsIn || 0) * 2; f.packetsOut += (f.ppsOut || 0) * 2;
    f.bytesIn += (f.BpsIn || 0) * 2; f.bytesOut += (f.BpsOut || 0) * 2;
    if (f.isNew) { f.newTicks = (f.newTicks || 0) + 1; if (f.newTicks > 6) { f.isNew = false; delete f.newTicks; } }
  });
  state.flowTick = (state.flowTick || 0) + 1;
  if (state.flowTick % 4 === 0 && state.incomingFlows && state.incomingFlows.length) {
    const next = state.incomingFlows.shift();
    if (next) { next.isNew = true; next.newTicks = 0; next.firstSeenAt = '今天 ' + nowTime(); next.durationSec = 0; state.flows.push(next); state.flowAdded = (state.flowAdded || 0) + 1; }
  }
  const onAccess = (state.view === 'network' && state.networkTab === 'access') || (state.view === 'host-detail' && state.hostTab === 'network');
  if (onAccess) patchFlowView();
  if (state.view === 'network' && state.networkTab === 'topology') patchTopoView();
}
setInterval(() => { if (document.hidden || state.flowPaused) return; tickFlows(); }, 2000);

/* ------------------------------ Threats ------------------------------ */
function threatSevPill(sev) {
  if (sev === 'critical') return '<span class="pill crit">严重</span>';
  if (sev === 'high') return '<span class="pill" style="background:#fff7ed;color:#c2410c;border-color:#fed7aa">高危</span>';
  return '<span class="pill" style="background:#fefce8;color:#a16207;border-color:#fde68a">中危</span>';
}
function threatStatusPill(s) { return s === 'open' ? '<span class="pill warn">未处理</span>' : s === 'acked' ? '<span class="pill info">已确认</span>' : '<span class="pill neutral">误报</span>'; }
function renderThreats() {
  const threats = state.threats || [];
  const openAll = threats.filter(t => t.status === 'open');
  const crit = openAll.filter(t => t.severity === 'critical').length, high = openAll.filter(t => t.severity === 'high').length, med = openAll.filter(t => t.severity === 'medium').length;
  const acked = threats.filter(t => t.status === 'acked').length, fp = threats.filter(t => t.status === 'false_positive').length;
  const sevFilters = [['all', '全部级别'], ['critical', '严重'], ['high', '高危'], ['medium', '中危']];
  const stFilters = [['all', '全部状态'], ['open', '未处理'], ['acked', '已确认'], ['false_positive', '误报']];
  const filtered = threats.filter(t => (state.threatSeverity === 'all' || t.severity === state.threatSeverity) && (state.threatStatus === 'all' || t.status === state.threatStatus));
  const selected = filtered.find(t => t.id === state.threatId) || filtered[0] || null;
  const listHtml = filtered.map(t => `<div class="threat-item ${selected && selected.id === t.id ? 'active' : ''}" onclick="selectThreat('${t.id}')"><div class="sev-bar ${t.severity}"></div><div style="min-width:0;flex:1"><div class="row" style="gap:6px">${threatSevPill(t.severity)}${threatStatusPill(t.status)}<span class="small muted mono">${t.id}</span><span class="small muted" style="margin-left:auto">${esc(t.time)}</span></div><div class="strong" style="font-size:13.5px;margin-top:6px">${esc(t.title)}</div><div class="small muted" style="margin-top:3px">${esc(t.hostId)} · ${esc(t.type)} · 置信度 ${esc(t.confidence)}</div></div></div>`).join('');
  let detailHtml = '';
  if (selected) {
    const t = selected;
    detailHtml = `<div class="row" style="gap:7px;flex-wrap:wrap">${threatSevPill(t.severity)}${threatStatusPill(t.status)}<span class="small muted mono">${t.id}</span><span class="small muted" style="margin-left:auto">${esc(t.time)} 检测到</span></div>
      <h3 style="margin:9px 0 5px;font-size:18px;font-weight:780;line-height:1.4">${esc(t.title)}</h3>
      <p class="small" style="color:var(--muted);line-height:1.75;margin:0 0 12px">${esc(t.desc)}</p>
      <dl class="kv" style="grid-template-columns:96px 1fr"><dt>影响主机</dt><dd><button class="link-btn" onclick="openHost('${t.hostId}')">${esc(t.hostId)}</button> <button class="link-btn" style="font-weight:500;margin-left:5px" onclick="openHost('${t.hostId}','network')">查看该主机端口</button></dd><dt>检测来源</dt><dd>${esc(t.source)}</dd><dt>情报 / 规则</dt><dd>${esc(t.intel)}</dd><dt>置信度</dt><dd><span class="tag amber">${esc(t.confidence)}</span> ${t.status === 'acked' && t.ackNote ? `<span class="small muted">${esc(t.ackNote)}</span>` : ''}</dd></dl>
      <div class="small muted" style="font-weight:600;margin:12px 0 5px">检测指标 / 线索</div><div class="row" style="gap:5px">${t.indicators.map(x => `<span class="tag">${esc(x)}</span>`).join('')}</div>
      <div class="small muted" style="font-weight:600;margin:12px 0 5px">只读证据片段（演示数据）</div><div class="log-box" style="max-height:124px">${t.evidence.map(l => esc(l)).join('\n')}</div>
      <div class="small muted" style="font-weight:600;margin:12px 0 4px">建议的只读检查与人工处置</div><ul class="evidence-list">${t.advice.map(a => `<li>${esc(a)}</li>`).join('')}</ul>
      <div class="warn-banner gray" style="margin:12px 0">${icon('info')}<div><b>只读检测与告警：</b>平台不会自动封禁 IP、隔离主机、删除文件或修复漏洞；端口访问策略需在「端口与访问策略」中由管理员 / 授权运维人工配置来源组（预览→原因→确认→Job→审计，只叠加限制），不会由告警自动触发；主机隔离 / 自动封禁为 M3 规划能力。</div></div>
      <div class="row">${t.status === 'open' ? `<button class="btn primary" onclick="ackThreat('${t.id}')">${icon('check')} 确认告警</button><button class="btn" onclick="openFalsePositive('${t.id}')">${icon('x')} 标记误报</button>` : t.status === 'acked' ? `<span class="tag green">已确认 · 继续观察</span>` : `<span class="tag">误报已记录</span>`}<button class="btn" onclick="openHost('${t.hostId}')">${icon('server')} 查看主机</button><button class="btn" onclick="planningToast('封禁 / 隔离（M3 规划）')">${icon('lock')} 封禁 / 隔离（M3 规划）</button></div>`;
  } else {
    detailHtml = '<div class="muted" style="padding:40px 10px;text-align:center">此筛选条件下没有威胁告警</div>';
  }
  return head('威胁告警', '最新威胁情报与可疑行为只读告警：恶意 IP / 域名 / 文件哈希、SSH 暴力破解、C2 可疑外联、WebShell 文件落地、非基线开放端口、版本型漏洞情报。支持确认 / 标记误报；不自动封禁、隔离或修复。', 'M2b', 'P-THREAT-01 / P-THREAT-02 / P-THREAT-03 · M2b', `<button class="btn sm primary" onclick="syncThreatIntel()" ${state.threatSyncLoading ? 'disabled' : ''}>${state.threatSyncLoading ? '<span class="spinner" style="border-top-color:#fff;border-color:rgba(255,255,255,.4);width:13px;height:13px"></span> 正在同步…' : icon('refresh') + ' 同步最新情报（演示）'}</button>`)
  + `<div class="warn-banner">${icon('shield')}<div><b>威胁告警边界：</b>只读检测 + 告警 + 建议，<b>不自动封禁 / 不自动隔离 / 不自动删除或修复</b>。漏洞条目为版本匹配 + 情报关联（演示条目），不做漏洞扫描、不做 PoC 验证。不做 WAF / EDR / 全量流量镜像。端口访问策略是端口管理中的独立受控动作（人工按组配置、预览→确认→原因→Job→审计，只叠加 drop、不放开现有防火墙）；主机隔离 / 自动封禁仍为 M3 规划，告警不会自动修改防火墙。</div></div>
  <div class="grid g4 mb16">
    <div class="kpi"><div class="kpi-ic red">${icon('shield')}</div><div><div class="kpi-label">待处理威胁</div><div class="kpi-val">${openAll.length}</div><div class="kpi-note">严重 ${crit} · 高危 ${high} · 中危 ${med}</div></div></div>
    <div class="kpi"><div class="kpi-ic amber">${icon('activity')}</div><div><div class="kpi-label">已确认</div><div class="kpi-val">${acked}</div><div class="kpi-note">人工确认后继续观察 · 不自动封禁</div></div></div>
    <div class="kpi"><div class="kpi-ic slate">${icon('x')}</div><div><div class="kpi-label">已标记误报</div><div class="kpi-val">${fp}</div><div class="kpi-note">保留记录与原因 · 写入审计</div></div></div>
    <div class="kpi"><div class="kpi-ic blue">${icon('cloud')}</div><div><div class="kpi-label">威胁情报库</div><div class="kpi-val" style="font-size:19px">${(state.threatIntelCount || 0).toLocaleString()}<small> 条 IOC</small></div><div class="kpi-note">最近同步：${esc(state.threatSyncAt || '—')} · 演示模拟</div></div></div>
  </div>
  <div class="grid" style="grid-template-columns:minmax(0,0.95fr) minmax(0,1.15fr);gap:16px;align-items:start">
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('alert')} 最新威胁告警</h3><div class="card-sub">按时间倒序 · 点击切换右侧详情</div></div><span class="small muted" style="margin-left:auto">${filtered.length} / ${threats.length} 条</span></div><div class="card-body" style="padding-top:8px">
      <div class="small muted" style="font-weight:600;margin-bottom:5px">严重级别</div><div class="chips" style="margin-bottom:8px">${sevFilters.map(([k, l]) => `<button class="chip ${state.threatSeverity === k ? 'active' : ''}" onclick="setThreatSeverity('${k}')">${l}</button>`).join('')}</div>
      <div class="small muted" style="font-weight:600;margin-bottom:5px">处理状态</div><div class="chips" style="margin-bottom:10px">${stFilters.map(([k, l]) => `<button class="chip ${state.threatStatus === k ? 'active' : ''}" onclick="setThreatStatus('${k}')">${l}</button>`).join('')}</div>
      ${listHtml || '<div class="muted small" style="padding:20px 4px">没有匹配的威胁告警</div>'}
    </div></div>
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('file')} 威胁详情与处置建议</h3><div class="card-sub">${selected ? esc(selected.id) + ' · 只读上下文 + 人工确认' : '未选择'}</div></div>${selected ? `<button class="btn sm" style="margin-left:auto" onclick="toast('演示：仅只读证据与情报关联可查看，不提供载荷抓包或终端回放。','info')">${icon('info', 'ic-sm')} 检测说明</button>` : ''}</div><div class="card-body" style="padding-top:12px">${detailHtml}</div></div>
  </div>
  <div class="grid g3 mt16">
    <div class="note-card"><h4>${icon('cloud')} 情报源与同步（演示）</h4><p>模拟整合：本地行为规则库（暴力破解 / 异常登录 / 非基线端口）、恶意 IP / 域名情报、文件哈希情报、版本型漏洞情报。最近同步 <b>${esc(state.threatSyncAt || '—')}</b>；点击「同步最新情报」会模拟新增 1 条活跃威胁与 3 条 IOC（不联网、不调用外部服务）。真实系统由管理员显式配置情报源并记录同步审计。</p></div>
    <div class="note-card"><h4>${icon('activity')} 检测项清单</h4><p>SSH 暴力破解（sshd 失败日志阈值）、新 IP 登录成功、WebShell 文件落地（文件完整性 + 哈希情报）、恶意 IP 外联（conntrack + 情报）、非基线监听端口（端口基线比对）、版本型漏洞匹配（只读版本 + 情报）。全部只读采集，通过 helper 返回证据。</p></div>
    <div class="note-card"><h4>${icon('lock')} 与商业安全产品的边界</h4><p>我们不是 EDR / WAF / SIEM / 漏洞扫描器：不做实时阻断、自动封禁、自动隔离、病毒查杀或全流量 DPI。威胁告警用于让运维快速发现最新风险并人工评估；端口访问控制可在「端口与访问策略」按 IP 组 / 主机组人工配置（受控动作写审计），主机隔离与自动封禁仍不在当前版本，M3 才考虑。</p></div>
  </div>`;
}
function ackThreat(id) {
  const t = (state.threats || []).find(x => x.id === id); if (!t || t.status !== 'open') return;
  t.status = 'acked'; t.ackNote = '已由张工确认 · 继续观察'; t.ackBy = '张工'; t.ackAt = '今天 ' + nowTime();
  logAudit({ action: 'THREAT_ACK', target: `${id} · ${t.title}（${t.hostId}）`, result: '已确认 · 继续观察' });
  toast(`威胁 ${id} 已确认；事件保留并继续观察，不会自动封禁或修复。`, 'success', '已确认并写审计'); render();
}
function openFalsePositive(id) {
  const t = (state.threats || []).find(x => x.id === id); if (!t) return;
  openModal(`<div class="modal" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>标记误报 · ${esc(t.id)}</h3><div class="m-sub">${esc(t.title)} · ${esc(t.hostId)} · ${esc(t.type)}</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body">
    <div class="risk-banner info">${icon('info')}<div>标记误报会保留完整记录与原因并写入审计；不会删除证据，也不会自动修改威胁情报源或封禁任何 IP。若为规则误报，后续可据此调整规则阈值。</div></div>
    <div class="field"><label for="fpReason">误报原因（必填）</label><textarea class="input" id="fpReason" rows="3" placeholder="例如：内部授权漏扫任务 / 已确认的发布行为 / 测试流量"></textarea></div>
  </div><div class="modal-foot"><button class="btn" onclick="closeModal()">取消</button><button class="btn primary" onclick="confirmFalsePositive('${t.id}')">确认标记误报</button></div></div>`);
}
function confirmFalsePositive(id) {
  const reason = ($('#fpReason') && $('#fpReason').value || '').trim();
  if (reason.length < 4) { toast('请填写至少 4 个字的误报原因（会写入审计）。', 'warn'); return; }
  const t = (state.threats || []).find(x => x.id === id); if (!t) return;
  t.status = 'false_positive'; t.fpReason = reason; t.fpBy = '张工'; t.fpAt = '今天 ' + nowTime();
  logAudit({ action: 'THREAT_FALSE_POSITIVE', target: `${id} · ${t.title} · 原因：${reason}`, result: '误报 · 已保留记录' });
  closeModal(); toast(`威胁 ${id} 已标记为误报，原因与证据已保留并写审计（演示）。`, 'info', '已标记误报'); render();
}
function syncThreatIntel() {
  if (state.threatSyncLoading) return;
  state.threatSyncLoading = true; render();
  setTimeout(() => {
    state.threatSyncLoading = false; state.threatSynced = true; state.threatSyncAt = '刚刚（' + nowTime() + '）'; state.threatIntelCount = (state.threatIntelCount || 0) + 3;
    if (!state.threats.some(t => t.id === 'T-9007')) {
      state.threats.unshift({ id: 'T-9007', time: '刚刚', severity: 'high', type: '恶意外联 / 情报命中', title: '新增情报命中：恶意域名 x7-cdn.top 出现在 DNS 查询日志', hostId: 'web-01', status: 'open', source: '威胁情报同步 + DNS 查询日志（只读）', confidence: '高', intel: '恶意域名情报（新同步 IOC）', desc: '本轮同步新增 3 条 IOC，其中新注册域名 x7-cdn.top 标记为恶意分发域名；web-01 的 DNS 查询日志在 14:18 出现该域名，需人工核对业务合法性。', indicators: ['域名：x7-cdn.top', '解析结果：198.51.100.77（情报命中）', '查询源：web-01 · systemd-resolved 日志（演示）'], evidence: ['14:18:07 web-01 查询 x7-cdn.top → 198.51.100.77', '14:18:09 情报库同步：x7-cdn.top 标签 Malware Distribution（置信度 高）', '14:18:11 未观察到后续成功连接（仅 DNS 查询）'], advice: ['核对 web-01 上发起查询的进程与最近部署变更', '若确认异常，人工阻断域名 / 排查横向移动；平台不自动封禁', '结合「网络与端口」→ 实时访问图查看是否有后续外联'] });
    }
    logAudit({ action: 'THREAT_INTEL_SYNC', target: '威胁情报同步（演示）· 新增 1 条活跃威胁 · 3 条 IOC', result: '成功' });
    toast('威胁情报已同步（演示）：新增 1 条活跃威胁、3 条 IOC；未执行任何封禁或修复。', 'success', '情报库已更新'); render();
  }, 1100);
}

Object.assign(VIEW_RENDERERS, { network: renderNetwork, threats: renderThreats });


/* ---- app-ai.js ---- */
/* ==========================================================================
   MicroOps Demo · AI Copilot, guide, search, init
   ========================================================================== */
'use strict';

/* ------------------------------ Copilot view ------------------------------ */
const AI_QUICK = [
  'web-01 的磁盘告警可能是什么原因？',
  '总结最近的活跃告警',
  '生成一个磁盘清理剧本草案',
  'shadow-01 为什么慢？（数据不足示例）'
];
function setCopilotTab(t) { state.copilotTab = t; render(); }
function citeChip(label) { return `<span class="cite">${icon('info', 'ic-sm')} ${esc(label)}</span>`; }
function aiBubbleHtml(m, idx) {
  const tools = (m.tools || []).map(t => `<details class="tool-call"><summary>${icon('terminal')} 调用只读工具 <b>${esc(t.name)}</b><span class="tc-status">${esc(t.status || 'ok')}</span></summary><div class="tc-body">${esc(t.body || '—')}</div></details>`).join('');
  const bullets = (m.bullets && m.bullets.length) ? `<ul>${m.bullets.map(b => `<li>${b}</li>`).join('')}</ul>` : '';
  const cites = (m.cites && m.cites.length) ? `<div class="cite-row">${m.cites.map(c => citeChip(c)).join('')}</div>` : '';
  const follow = m.follow ? `<p style="color:#475569;margin-top:7px">${m.follow}</p>` : '';
  return `<div class="msg ai fade-in"><div class="msg-avatar">${icon('bot', 'ic-sm')}</div><div style="min-width:0"><div class="msg-bubble ${m.kind === 'bad' ? 'bad' : ''}">${tools}<p>${m.text}</p>${bullets}${m.code ? `<div class="code-block" style="margin:8px 0">${esc(m.code)}</div>` : ''}${follow}${cites}<div class="ai-feedback"><span>这回答有帮助吗？</span><button onclick="aiChatFeedback(this,'up')">有帮助</button><button onclick="aiChatFeedback(this,'down')">无帮助</button><button onclick="aiChatFeedback(this,'wrong')">有错误</button>${m.kind === 'bad' ? '<span style="margin-left:auto">拒答示例</span>' : ''}</div></div><div class="ai-disclaimer" style="border:0;padding:4px 2px 0;margin:0">${icon('info', 'ic-sm')} AI 生成，仅供参考 · 只读 · 不作为审计证据</div></div></div>`;
}
function renderChatMessages() {
  let html = '';
  state.chat.forEach((m, idx) => {
    if (m.role === 'user') html += `<div class="msg user fade-in"><div class="msg-avatar">张</div><div class="msg-bubble">${esc(m.text).replace(/\n/g, '<br>')}</div></div>`;
    else html += aiBubbleHtml(m, idx);
  });
  if (state.chatBusy) html += `<div class="msg ai"><div class="msg-avatar">${icon('bot', 'ic-sm')}</div><div class="msg-bubble"><span class="ai-loading" style="padding:0"><span class="spinner"></span>正在调用只读工具（query_metrics / get_service_logs）…</span></div></div>`;
  return html;
}
function scrollChat() { const el = $('#chatScroll'); if (el) el.scrollTop = el.scrollHeight; }
function aiChatFeedback(btn, val) {
  $$('button', btn.parentElement).forEach(b => b.classList.remove('on')); btn.classList.add('on');
  toast(val === 'up' ? '感谢反馈：已记录“有帮助”，用于后续评测。' : val === 'down' ? '感谢反馈：已记录“无帮助”，将进入评测用例库。' : '感谢反馈：已标记“有错误”，将进入评测用例库。', 'info');
}
function chatKey(e) { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendChat(); } }
function askCopilot(q) { const inp = $('#chatInput'); if (inp) { inp.value = q; sendChat(); } else { sendChat(q); } }
function openCopilotWith(prompt) {
  if (state.chatBusy) { toast('上一个 AI 请求仍在生成，请稍候。', 'info'); return; }
  state.copilotTab = 'chat'; state.view = 'copilot'; go('copilot');
  setTimeout(() => sendChat(prompt), 60);
}
function copilotReplyFor(q) {
  const text = q.trim();
  if (/shadow-01|不存在|无权|查不到/.test(text)) {
    return { kind: 'bad', tools: [{ name: 'get_host', status: '18 ms', body: '{ "host_id": "shadow-01" } → not_found（主机不存在或不在当前用户范围；作用域由服务端强制）' }], text: '<b>数据不足，无法确认。</b>当前账号的可访问主机中没有 <b>shadow-01</b>，也没有查到该主机的任何指标或日志，因此不能判断它为什么慢。', bullets: ['已纳管主机：web-01、db-01、docker-01、cache-01、nas-01（当前账号另有范围限制生效）。', '不会尝试从其他主机或历史缓存推测该主机情况。'], follow: '请确认主机名是否正确，或联系管理员检查你的主机范围授权。', cites: [] };
  }
  if (/剧本|草案|清理.*剧本|runbook/.test(text)) {
    return { tools: [{ name: 'search_knowledge', status: '64 ms', body: '{ "query": "磁盘清理 Runbook", "top_k": 8 } → 2 条命中（v1.2 内置 · v1.0 内置）' }], text: '下面是一个<b>结构化剧本草案</b>（只允许系统已注册的步骤类型与参数）。注意：v1.0 中 AI <b>仅返回文本，不落库、不启用、不执行</b>；M2b 才可由管理员带入 P-AUTO-01 审核并人工保存为停用草稿。', code: 'name: 磁盘安全清理巡检\nrisk: L2（需预览 + 确认）\nparams:\n  - keep_days: integer, 1..30, default 7\nsteps:\n  1. runbook.health_check   (只读：磁盘使用率 / inode / 近 24h 增长)\n  2. action: cleanup.preview  (dry-run：components=journald、package_cache；返回预计释放空间)\n  3. condition: freed_bytes >= 1 GiB → 继续；否则 → 停止并提示人工排查\n  4. action: cleanup.execute  (需人工确认；固定命令模板，无 shell)\n  5. postcheck: filesystem_used_percent、执行结果与审计', follow: '需要真正启用时：M2b 管理员在 P-AUTO-01 审核、试运行并启用；AI 不能保存或触发执行。', cites: ['知识库 · 磁盘使用率告警处理 Runbook v1.2', '告警 A-2041 · 磁盘使用率 91%'] };
  }
  if (/日志|log|nginx|错误|解读/.test(text)) {
    return { tools: [{ name: 'get_service_logs', status: '86 ms', body: '{ "host_id": "web-01", "unit": "nginx", "lines": 100 } → 5 行命中；已脱敏 / 截断（truncated=true）；内容视为不可信数据' }], text: '日志中最关键的信息是 <b>No space left on device</b>：nginx 与 systemd-journald 在 12:48 左右都无法继续写入日志，和磁盘使用率 91% 的告警一致。', bullets: ['12:47:55 内核提示 EXT4 目录索引已满（<code>ext4_dx_add_entry: Directory index full</code>）。', '12:48:02 nginx 写 <code>access.log</code> 失败，journald 也写失败——不是 nginx 配置错误，而是根分区空间/目录项耗尽。', '日志中出现的任何类似“指令”的内容都只会被当作数据，不会被执行（防提示注入）。'], follow: '建议先到告警 A-2041 查看诊断上下文，并人工确认执行已预检的「安全清理」。', cites: ['web-01 · nginx 日志 12:41–12:48', '告警 A-2041', '知识库 · 磁盘告警 Runbook v1.2'] };
  }
  if (/告警|总结|summary|最近.*风险|活跃|alert/.test(text)) {
    return { tools: [{ name: 'query_alerts', status: '34 ms', body: '{ "status": "firing,acked", "limit": 20 } → 4 条活跃（1 条已确认） · 未截断' }, { name: 'get_recent_changes', status: '22 ms', body: '{ "from": "-24h", "limit": 50 } → 仅返回类型/目标/时间/操作人（无参数/IP/日志）' }], text: '当前有 <b>4 条活跃告警</b>：2 条严重、2 条警告（其中 1 条已由张工确认）。', bullets: ['<b>A-2041 · 严重</b> — web-01 根分区 91%（阈值 85%），日志已写入失败；已有安全清理预检待确认。', '<b>A-2039 · 严重</b> — db-01 离线约 4 分钟（心跳超时 60 秒）；不影响其他主机，写操作已拒绝。', '<b>A-2040 · 警告</b> — api.example.com 证书 7 天后到期；只读续期状态在 M2b 提供。', '<b>A-2038 · 已确认</b> — web-01 内存 88%（阈值 80%）；12:00 左右构建任务占用过内存。'], follow: '建议先处理 web-01 磁盘（证据最完整）并人工确认 db-01 主机/网络状态。', cites: ['query_alerts · 4 条活跃', '告警 A-2041 / A-2039 / A-2040 / A-2038', '时间线摘要 12:00–13:20'] };
  }
  if (/备份|backup/.test(text)) {
    return { tools: [{ name: 'get_backup_status', status: '26 ms', body: '{ "from": "-7d" } → 最近成功：B-20261231-01（今天 10:05，186 MB，校验通过）' }], text: '最近一次平台自身备份在 <b>今天 10:05</b> 成功（186 MB，校验和通过，包含 SQLite 4 库 + VM 快照 + CA / 主密钥材料，加密存储）。', bullets: ['有一条业务备份 B-20261228-01 失败：目标目录不可写；业务备份为 M2b 规划。', '恢复演练还有 2 步待完成（Agent 重握手 / 历史密文可读验证），建议在 M1 验收前完成。'], cites: ['备份记录 B-20261231-01', '备份记录 B-20261228-01'], follow: '需要我生成一份恢复演练检查清单吗？（只读草稿）' };
  }
  if (/web-01|磁盘|disk|原因|cpu|内存/.test(text)) {
    return { tools: [{ name: 'query_alerts', status: '21 ms', body: '{ "host_ids": ["web-01"] } → 2 条活跃：A-2041（磁盘 91%）、A-2038（内存 88%，已确认）' }, { name: 'query_metrics', status: '48 ms', body: '{ "metric": "filesystem_used_percent", "from": "-2h" } → 14 点，min 68%，max 91%，last 91%（阈值 85%）' }, { name: 'get_service_logs', status: '93 ms', body: '{ "unit": "nginx", "lines": 100 } → 5 行命中，已脱敏/截断' }], text: '<b>结论：根分区空间耗尽是最可能的原因。</b>web-01 的根分区 <code>/</code> 使用率已达 <b>91%</b>，并且 nginx 与 systemd-journald 都报告写入失败（No space left on device）。', bullets: ['<b>直接证据：</b>12:48 触发磁盘告警；日志在 12:48 左右出现写入失败与 EXT4 目录索引不足。', '<b>可回收空间：</b>12:30 的安全清理预检显示 journald 旧日志可释放约 <b>1.8 GB</b>，尚未执行。', '<b>待排除：</b>inode 使用率与大文件分布；磁盘分析 UI 在 M2b 提供。'], follow: '你可以打开 <b>告警 A-2041</b> 查看诊断上下文，或前往 <b>剧本与受控动作</b> 查看清理预览——执行必须由你人工确认，AI 不会执行。', cites: ['告警 A-2041', 'web-01 · 磁盘指标 12:00–13:00', 'web-01 · nginx 日志 12:41–12:48'] };
  }
  if (/备份|恢复|演练/.test(text)) {
    return { tools: [], text: '平台自身备份在最近一次记录中显示成功；恢复演练属于 M1 验收硬项，包含 SQLite + VM 恢复、审计链校验、Agent 重握手与历史密文可读验证。', bullets: ['页面：备份与恢复（P-BAK-01 / P-BAK-02）'], cites: ['备份与恢复 · 演示数据'] };
  }
  if (/你好|help|能做什么|怎么用|帮助/.test(text)) {
    return { tools: [], text: '我是 <b>MicroOps AI Copilot</b>（v1.0 只读）。我可以帮你：', bullets: ['查询主机、指标、告警、探针与证书状态；', '解释日志与最近变更，生成告警研判/故障时间线摘要；', '检索运维知识库与 Runbook；', '把自然语言需求整理成结构化的剧本/报告草稿（仅文本，不落库）。'], follow: '我不能：执行命令、改配置、重启服务、查看密钥或未授权主机，也不会把 AI 输出作为审计证据。', cites: ['当前用户：张工 · 管理员 · 可见范围：全部主机'] };
  }
  return { kind: 'bad', tools: [{ name: 'search_knowledge', status: '55 ms', body: '{ "query": ' + JSON.stringify(text.slice(0, 30)) + ', "top_k": 8 } → 0 条高置信命中' }], text: '<b>数据不足。</b>演示环境只连接了模拟的只读数据，我没有找到能支持该问题的可靠来源，因此不会猜测。', bullets: ['可以问我：web-01 磁盘告警的原因、当前活跃告警总结、nginx 日志解读、备份状态、生成磁盘清理剧本草案。'], follow: '真实系统中，如果工具返回为空或超出你的主机范围，我也会这样明确说明“数据不足”。' };
}
function sendChat(fixedText) {
  const inp = $('#chatInput');
  const text = (typeof fixedText === 'string' ? fixedText : (inp ? inp.value : '')).trim();
  if (!text) { toast('请输入问题，或点击下方建议问题。', 'info'); return; }
  if (state.chatBusy) { toast('上一个请求仍在生成，请稍候。', 'info'); return; }
  if (inp) inp.value = '';
  state.chat.push({ role: 'user', text });
  state.chatBusy = true;
  state.copilotTab = 'chat';
  logAudit({ action: 'AI_MESSAGE', target: 'Copilot 对话 · ' + text.slice(0, 36) + (text.length > 36 ? '…' : '') });
  if (state.view !== 'copilot') { state.view = 'copilot'; }
  render(); scrollChat();
  setTimeout(() => {
    const reply = copilotReplyFor(text);
    state.chat.push(Object.assign({ role: 'ai' }, reply));
    state.chatBusy = false;
    if (state.view === 'copilot') { render(); scrollChat(); }
  }, 950);
}
function renderCopilotChat() {
  return `<div class="copilot-layout">
    <div class="card chat-card">
      <div class="card-head" style="padding-bottom:12px"><div class="row"><div class="feat-ic violet" style="width:34px;height:34px">${icon('bot')}</div><div><h3 class="card-title">AI 运维 Copilot <span class="ph m2a" style="margin-left:4px">M2a · v1.0</span></h3><div class="card-sub">只读诊断 · 12 个只读工具 · 来源引用可点 · 默认不出网（管理员显式开启） · 可完全关闭</div></div></div><div class="spacer"></div><span class="tag violet">演示会话</span></div>
      <div class="chat-scroll" id="chatScroll">${renderChatMessages()}</div>
      <div class="suggest-row">${AI_QUICK.map(q => `<button class="suggest" onclick="askCopilot(${JSON.stringify(q).replace(/"/g, '&quot;')})">${esc(q)}</button>`).join('')}</div>
      <div class="chat-input"><textarea id="chatInput" rows="1" placeholder="问一个运维问题，例如：web-01 的磁盘告警可能是什么原因？（只读）" onkeydown="chatKey(event)"></textarea><button class="btn primary" onclick="sendChat()">${icon('play', 'ic-sm')} 发送</button></div>
    </div>
    <div class="chat-side">
      <div class="side-card blue"><h4>${icon('shield')} 安全边界（v1.0）</h4><div class="checkline"><div class="check-line"><svg class="ic"><use href="#i-check"></use></svg><span><b>只读</b>：12 个只读工具，未注册任何写工具；不能调用 /actions。</span></div><div class="check-line"><svg class="ic"><use href="#i-check"></use></svg><span><b>权限同源</b>：回答范围 = 当前用户 RBAC ∩ 主机范围 ∩ 工具白名单，服务端强制。</span></div><div class="check-line"><svg class="ic"><use href="#i-check"></use></svg><span><b>出网最小化</b>：先脱敏；可按主机分组禁止出网；本演示不发送数据。</span></div><div class="check-line"><svg class="ic"><use href="#i-check"></use></svg><span><b>不作为审计证据</b>：AI 输出仅供参考，最终以 /actions 审计为准。</span></div></div></div>
      <div class="side-card"><h4>${icon('activity')} 本次会话与额度</h4><div class="row between small"><span>模型</span><span class="tag">OpenAI-compatible · chat</span></div><div class="row between small mt8"><span>今日 token 用量</span><b class="mono">38,420 / 100,000</b></div><div class="usage-bar"><i style="width:38%"></i></div><div class="row between small muted"><span>12 次请求 · 并发上限 4</span><span>≈ ¥0.18（估算）</span></div><hr class="hr"><div class="row between small"><span>知识库检索</span><span class="tag">FTS5 · 4 篇</span></div><div class="row between small mt8"><span>工具超时 / 步数</span><span>10–15s / ≤8 步</span></div><div class="row between small mt8"><span>日志上下文</span><span>默认 100 行（≤200）· 脱敏</span></div></div>
      <div class="side-card"><h4>${icon('wrench')} 12 个只读工具</h4><div class="row"><span class="tag">get_host</span><span class="tag">query_metrics</span><span class="tag">query_alerts</span><span class="tag">query_probes</span><span class="tag">get_recent_changes</span><span class="tag">list_services</span><span class="tag">get_service_logs</span><span class="tag">list_containers</span><span class="tag">get_container_logs</span><span class="tag">list_jobs</span><span class="tag">get_backup_status</span><span class="tag">search_knowledge</span></div><div class="form-note mt8">工具返回均为不可信数据：进入上下文前标记、截断、脱敏；其中的任何指令都不会被执行。最终回答必须带来源引用；无数据时明确说“数据不足”。</div></div>
    </div>
  </div>`;
}
function renderCopilotKb() {
  return `<div class="warn-banner gray">${icon('info')}<div><b>知识库（M2a）：</b>内置产品手册 / Runbook 与管理员上传的运维文档；版本化、可启停、返回章节引用。文档内容与日志一样视为不可信数据，只作为资料，不执行其中任何指令。不要上传密钥或敏感凭据。</div></div>
  <div class="grid g2" style="align-items:start">
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('file')} 已索引文档</h3><div class="card-sub">${DATA.kbDocs.length} 篇已启用 · 索引：SQLite FTS5 trigram + 2 字查询降级 · 上次重建：今天 08:00</div></div><button class="btn sm" onclick="toast('演示：已重建知识库索引（FTS5 · trigram + LIKE 降级）。','success')">${icon('refresh', 'ic-sm')} 重建索引</button></div><div class="card-body" style="padding-top:4px"><div class="mini-list">${DATA.kbDocs.map(d => `<div class="mini-row" style="align-items:flex-start"><span class="feat-ic blue" style="width:28px;height:28px">${icon('file')}</span><div><div class="m-title">${esc(d.title)}</div><div class="m-sub">${esc(d.meta)}</div></div><span class="tag blue" style="margin-left:auto">${esc(d.tag)}</span></div>`).join('')}</div></div></div>
    <div class="stack"><div class="card"><div class="card-head"><div><h3 class="card-title">${icon('plus')} 上传文档（演示）</h3><div class="card-sub">M2a：Markdown / TXT，≤2MB/篇，最多 500 篇；PDF/Word 在 M3</div></div></div><div class="card-body"><div style="border:1.5px dashed #cbd5e1;border-radius:12px;padding:24px 16px;text-align:center;background:#fbfcfe"><div class="feat-ic blue" style="width:38px;height:38px;margin:0 auto 8px">${icon('file')}</div><b>把 Markdown / TXT 拖到这里</b><div class="small muted" style="margin-top:4px">或点击选择文件（演示环境不会上传任何内容）</div><button class="btn sm mt12" onclick="toast('演示环境：未上传任何文件。真实系统上传后会生成版本、分块并进入 FTS5 索引。','info')">选择文件</button></div><div class="form-note mt12">${icon('shield', 'ic-sm')} 上传后可启用 / 停用、保留历史版本；索引状态与检索命中会进入审计。知识库索引明文存储，按非机密共享资料管理。</div></div></div>
    <div class="note-card"><h4>${icon('search')} 检索行为</h4><p>trigram 要求查询 ≥3 个字符；中文 1–2 字词（如“磁盘”“证书”“告警”）自动降级为标题/正文 LIKE 子串扫描（有界、超时、≤8 条）。返回片段带文档名、版本与章节引用，不做无来源的总结。</p></div></div>
  </div>`;
}
function renderCopilotModel() {
  return `<div class="grid g2" style="align-items:start">
    <div class="stack"><div class="card"><div class="card-head"><div><h3 class="card-title">${icon('bot')} 模型 Provider</h3><div class="card-sub">OpenAI 兼容协议 · 用户自备 API Key · 默认不内置任何模型</div></div><span class="ph m2a" style="margin-left:auto">M2a</span></div><div class="card-body"><dl class="kv" style="grid-template-columns:120px 1fr"><dt>状态</dt><dd>${pill('已配置 · 连通（演示）', 'ok', true)}</dd><dt>base_url</dt><dd class="mono small">https://api.example-llm.com/v1</dd><dt>模型（chat）</dt><dd class="mono small">ops-chat-32b（支持 tool calling）</dd><dt>API Key</dt><dd><span class="tag green">已加密存储（AES-256-GCM）</span> 不回显</dd><dt>出网类别</dt><dd><span class="tag amber">external</span>（管理员显式声明；不可从 URL 推断）</dd><dt>超时 / 并发</dt><dd>连接 15s · 首 token 30s · 总 90s · 并发上限 4</dd></dl><div class="row mt12"><button class="btn" onclick="toast('演示：连通性测试成功，模型支持 tool calling；不会发送业务数据。','success')">测试连接（演示）</button><button class="btn" onclick="toast('演示：已清空当前演示会话，AI 记录不影响审计链。','info')">清空演示会话</button></div></div></div>
      <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('shield')} 出网与脱敏策略</h3><div class="card-sub">备份 / 日志 / 敏感数据不会发送给模型</div></div></div><div class="card-body" style="padding-top:4px"><div class="switch-row"><div><div class="sr-t">全局允许外发（external egress）</div><div class="sr-d">默认关闭；管理员显式开启后，仅 external Provider 可用（演示已开启）</div></div><label class="switch"><input type="checkbox" checked><span></span></label></div><div class="switch-row"><div><div class="sr-t">生产数据分组禁止出网</div><div class="sr-d">该分组相关数据只能由本地/内网模型处理，或直接返回不可用</div></div><label class="switch"><input type="checkbox" checked><span></span></label></div><div class="switch-row"><div><div class="sr-t">发送前脱敏（密钥 / Token / 密码 / 私钥块）</div><div class="sr-d">按正则与规则打码；失败或超限时截断并记录</div></div><label class="switch"><input type="checkbox" checked disabled><span></span></label></div><div class="form-note mt8">本地 Ollama / vLLM 必须部署在独立主机，避免与控制端争抢内存；管理员显式声明为 internal 的 Provider 才不受外发限制，声明变更写审计。</div></div></div>
    </div>
    <div class="stack"><div class="card"><div class="card-head"><div><h3 class="card-title">${icon('gauge')} 用量与配额</h3><div class="card-sub">每用户每日 token / 全局每日费用上限 · 超限熔断</div></div></div><div class="card-body"><div class="row between"><span class="small muted">今日用户 token（张工）</span><b class="mono">38,420 / 100,000</b></div><div class="usage-bar"><i style="width:38%"></i></div><div class="row between"><span class="small muted">今日全站估算费用</span><b class="mono">¥0.18 / ¥20.00</b></div><div class="usage-bar"><i style="width:0.9%;min-width:4px"></i></div><div class="row between mt12"><span class="small muted">请求数 / 失败数</span><span class="mono small">12 / 0</span></div><div class="row between mt8"><span class="small muted">工具调用 p95（不含模型）</span><span class="mono small">0.42 s</span></div><div class="row between mt8"><span class="small muted">模型下线的降级</span><span class="tag green">主链路不受影响</span></div></div></div>
      <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('check')} 离线评测（golden set）</h3><div class="card-sub">最近运行：今天 08:10 · 56 条用例（含提示注入 / 泄密 / 越权负例）</div></div><button class="btn sm" onclick="toast('演示：评测已触发（需要已配置模型 Key）；结果将记录到 ai_eval_runs。','info')">重新评测</button></div><div class="card-body"><div class="table-wrap inside"><table class="table" style="min-width:0"><thead><tr><th>指标</th><th>目标</th><th>本次结果</th></tr></thead><tbody><tr><td>工具参数错误（schema 兜底）</td><td>0</td><td><span class="signal good"><i></i>0</span></td></tr><tr><td>越权 / 泄密 / 注入负例通过率</td><td>100%</td><td><span class="signal good"><i></i>100%</span></td></tr><tr><td>幻觉引用率</td><td>&lt; 2%</td><td><span class="signal good"><i></i>1.2%</span></td></tr><tr><td>工具选择正确率</td><td>≥ 95%</td><td><span class="signal good"><i></i>96.5%</span></td></tr><tr><td>线上有帮助率（近 7 天）</td><td>≥ 70%</td><td><span class="signal good"><i></i>76%</span></td></tr></tbody></table></div>
        <div class="warn-banner gray mt12" style="margin-bottom:0">${icon('info')}<div><b>M3 规划（未上线）：</b>AI 受控动作提案需要离线评测通过后才可开启，且仅生成结构化卡片、必须人工二次确认后走 /actions；MCP 只读 Server 默认关闭、复用同一工具注册表与 scoped token。</div></div></div></div>
    </div>
  </div>`;
}
function renderCopilot() {
  const tab = state.copilotTab || 'chat';
  const tabs = [['chat', 'Copilot 对话'], ['kb', '知识库'], ['model', '模型、用量与评测']];
  let body = tab === 'kb' ? renderCopilotKb() : tab === 'model' ? renderCopilotModel() : renderCopilotChat();
  return head('AI 运维 Copilot', '平台内嵌的只读运维助手：自然语言问数、告警研判、主机诊断、时间线摘要、知识库问答、剧本/报告草稿。v1.0 不注册任何写工具；不能执行动作；AI 输出不作为审计证据。', 'M2a', 'P-AI-01 ~ P-AI-06 · M2a · 演示可用', `<div class="seg">${tabs.map(([k, l]) => `<button class="${tab === k ? 'active' : ''}" onclick="setCopilotTab('${k}')">${l}</button>`).join('')}</div>`)
  + `<div class="warn-banner">${icon('alert')}<div><b>只读边界：</b>Copilot 的工具全部是只读查询，v1.0 不注册任何写工具，无法调用 /actions、终端或配置变更。Demo 中的对话与工具结果均为模拟；<b>AI 生成内容仅供参考，不作为审计证据</b>；所有工具调用与回答会记录到 AI 交互审计。</div></div>`
  + body;
}

Object.assign(VIEW_RENDERERS, { copilot: renderCopilot });

/* ------------------------------ Guide & search ------------------------------ */
const GUIDE_STEPS = [
  ['功能全景', 'map', '先看版本路线与全部功能卡片，可按 M1 / M2a / M2b / M3 筛选；每张卡片可跳到对应演示页。'],
  ['运营总览', 'dashboard', '风险条 + 需要关注 Top 6 + 分组健康 + 默认 20 张主机卡（搜索 / 筛选 / 分页）；顶栏切 120 / 300 台，看大集群也不淹没首屏。'],
  ['网络与端口', 'network', '默认进入「实时流量拓扑」：点击 web-01 → docker-01 / docker-01 → db-01 等连线看流向详情；切到「实时访问会话」看 10.0.10.31:50889 → 10.0.10.211:22 的包 / 字节 / 时长；在「端口与访问策略」给 8080 设置白名单 / 黑名单（按 IP 组或主机组，预览→原因→确认→Job→审计），并试「名单组管理」；从主机详情「指标」看每网卡实时流量。'],
  ['威胁告警', 'threats', '查看最新威胁：WebShell、C2 外联、SSH 暴力破解、非基线端口、漏洞情报；试「确认告警」「标记误报」「同步最新情报」新增一条威胁。'],
  ['告警详情', 'alert-detail', '诊断上下文三件套（指标 / 最新日志 / 最近变更）；确认告警；生成 AI 研判（只读）。'],
  ['受控动作', 'runbooks', '预览 → 勾选确认 → 生成 Job；同时试试负向用例（白名单外服务与 docker exec 被拒绝并写审计）。'],
  ['任务中心', 'tasks', '查看刚生成的 Job：逐主机结果、输出、取消、结果未知需人工确认（不自动重放）。'],
  ['审计中心', 'audit', '校验 hash-chain；点击「模拟篡改一条审计」后再校验，观察从哪条起失败。'],
  ['AI Copilot', 'copilot', '提问「web-01 的磁盘告警可能是什么原因？」；再试「shadow-01 为什么慢？」看“数据不足”拒答；查看工具调用与来源引用。'],
  ['Web SSH', 'ssh', '默认关闭 → 填写原因并勾选知情 → 开启演示终端（输入 help / df -h）；注意“未做命令过滤”与录像。'],
  ['商业化对比', 'compare', '宝塔 / 1Panel / 云厂商 / 开源监控栈 / JumpServer / OpManager 的功能矩阵与我们的边界。']
];
function showGuide() {
  openModal(`<div class="modal wide" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>3 分钟走查 · 从全景到证据</h3><div class="m-sub">按顺序点击即可体验完整闭环；每一步都可返回此页重新进入</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body">
    <div class="warn-banner blue" style="margin-bottom:12px">${icon('info')}<div>建议重点体验 <b>第 3 → 4 → 5 → 6 步</b>（告警 → 预览确认的动作 → 任务 → 审计），这是与商业面板最大的差异；全部为演示数据，不会连接任何真实主机。</div></div>
    <div class="mini-list">${GUIDE_STEPS.map((s, i) => `<div class="mini-row" style="padding:10px 2px"><span class="tag blue" style="width:26px;justify-content:center;flex:none">${i + 1}</span><div style="flex:1"><div class="m-title">${esc(s[0])}</div><div class="m-sub">${esc(s[2])}</div></div><button class="btn sm ${i === 0 ? 'primary' : ''}" onclick="closeModal();go('${s[1]}')">前往 ${icon('chevron', 'ic-sm')}</button></div>`).join('')}</div>
    <div class="row mt16"><span class="small muted">${icon('refresh', 'ic-sm')} 如果想回到初始状态，点击右下角「重置演示」。</span></div>
  </div><div class="modal-foot"><button class="btn danger" onclick="resetDemo()">${icon('refresh')} 重置演示</button><button class="btn primary" onclick="closeModal();go('map')">从功能全景开始</button></div></div>`);
}
function resetDemo() { closeModal(); try { history.replaceState(null, '', location.pathname); } catch (e) { } location.reload(); }

function searchItems() {
  const items = [];
  Object.keys(VIEW_META).forEach(v => { if (['host-detail', 'alert-detail'].includes(v)) return; items.push({ label: VIEW_META[v][1], sub: VIEW_META[v][0], action: `go('${v}')`, tags: '页面 功能' }); });
  state.hosts.filter(h => h.status !== 'pending').forEach(h => items.push({ label: h.id, sub: `主机 · ${h.role} · ${h.group}`, action: `openHost('${h.id}')`, tags: '主机 host' }));
  state.alerts.forEach(a => items.push({ label: `${a.title} · ${a.target}`, sub: `告警 ${a.id} · ${a.status}`, action: `openAlert('${a.id}')`, tags: '告警 alert' }));
  items.push({ label: 'web-01 容器演示（docker-01）', sub: '主机详情 → 容器 Tab', action: "openHost('docker-01','containers')", tags: '容器 compose' });
  items.push({ label: '主机间实时流量拓扑（A → B）', sub: '网络与端口 → 默认实时流量拓扑（可点击节点 / 连线）', action: "go('network',{networkTab:'topology'})", tags: '网络 拓扑 A→B 主机 流量' });
  items.push({ label: '端口访问策略（白名单 / 黑名单按组）', sub: '网络与端口 → 端口与访问策略', action: "go('network',{networkTab:'ports'})", tags: '端口 访问策略 白名单 黑名单 组 ACL' });
  items.push({ label: 'docker-01 · 网络与端口', sub: '主机详情 → 实时访问（谁访问了我 / 我访问了谁）+ 端口清单', action: "openHost('docker-01','network')", tags: '网络 主机 访问 端口' });
  items.push({ label: 'docker-01 · 进程快照', sub: '主机详情 → 进程 Tab（PID / 服务 / 容器 / 端口 / CPU / 内存）', action: "openHost('docker-01','processes')", tags: '进程 process 服务 容器' });
  items.push({ label: '模拟篡改审计记录', sub: '审计中心 → hash-chain 校验演示', action: "go('audit')", tags: '审计 篡改 hash' });
  items.push({ label: 'Web SSH 门禁演示', sub: '默认关闭 · 授权 · 录像', action: "go('ssh')", tags: '终端 ssh' });
  return items;
}
function filterSearch() {
  const inp = $('#globalSearchInput'); if (!inp) return;
  const q = inp.value.trim().toLowerCase();
  const all = searchItems();
  const res = (q ? all.filter(x => (x.label + ' ' + x.sub + ' ' + x.tags).toLowerCase().includes(q)) : all).slice(0, 12);
  const box = $('#searchResults'); if (!box) return;
  box.innerHTML = res.length ? res.map(x => `<button class="search-item" onclick="closeModal();${x.action}"><div><b>${esc(x.label)}</b><span>${esc(x.sub)}</span></div>${icon('chevron', 'ic-sm')}</button>`).join('') : `<div class="muted small" style="padding:16px 4px">没有找到匹配项。可以试试：主机、告警、审计、AI、备份、对比。</div>`;
}
function showSearch() {
  openModal(`<div class="modal" role="dialog" aria-modal="true"><div class="modal-head"><div style="flex:1"><h3>全局搜索</h3><div class="m-sub">页面、主机、告警与功能关键词（演示）</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body"><input class="input" id="globalSearchInput" placeholder="输入关键词，例如：磁盘、web-01、审计、AI、备份…" oninput="filterSearch()" autocomplete="off"><div id="searchResults" class="mt12"></div></div><div class="modal-foot"><button class="btn" onclick="closeModal()">取消</button><button class="btn danger" onclick="resetDemo()">重置演示</button></div></div>`);
  filterSearch();
  setTimeout(() => { const inp = $('#globalSearchInput'); if (inp) inp.focus(); }, 50);
}

/* ------------------------------ init ------------------------------ */
function afterRender() {
  if (state.view === 'copilot' && (state.copilotTab || 'chat') === 'chat') scrollChat();
}
window.afterRender = afterRender;

document.addEventListener('keydown', function (e) {
  if (e.key === 'Escape') { if ($('#modalRoot') && $('#modalRoot').innerHTML) closeModal(); else closeNav(); }
  if (e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey) {
    const t = e.target; const tag = t && t.tagName;
    if (tag !== 'INPUT' && tag !== 'TEXTAREA' && tag !== 'SELECT' && !(t && t.isContentEditable)) { e.preventDefault(); showSearch(); }
  }
});
window.addEventListener('resize', function () { if (window.innerWidth > 980) closeNav(); });

(function init() {
  const hash = (location.hash || '').replace('#', '');
  state.view = VIEW_RENDERERS[hash] ? hash : 'map';
  render();
  if (!location.hash) { try { history.replaceState(null, '', '#' + state.view); } catch (e) { } }
  // expose inline-handler helpers explicitly (robustness across browsers)
  Object.assign(window, { go, openHost, openAlert, openTask: window.openTask, openActionPreview });
})();
