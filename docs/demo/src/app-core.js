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
