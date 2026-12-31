// Formatting and label helpers shared by all pages.

export function isZeroTime(ts?: string | null): boolean {
  if (!ts) return true;
  if (ts.startsWith('0001-01-01')) return true;
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) || d.getFullYear() <= 1;
}

export function toDate(ts?: string | null): Date | null {
  if (isZeroTime(ts)) return null;
  return new Date(ts as string);
}

const pad = (n: number) => String(n).padStart(2, '0');

export function fmtTime(ts?: string | null, withSeconds = true): string {
  const d = toDate(ts);
  if (!d) return '—';
  const base = `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  return withSeconds ? `${base}:${pad(d.getSeconds())}` : base;
}

export function fmtDateTime(ts?: string | null): string {
  const d = toDate(ts);
  if (!d) return '—';
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function fmtClock(ts?: string | number | null): string {
  if (ts === null || ts === undefined) return '—';
  const d = new Date(typeof ts === 'number' ? (ts < 1e12 ? ts * 1000 : ts) : ts);
  if (Number.isNaN(d.getTime())) return '—';
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function fmtRelative(ts?: string | null): string {
  const d = toDate(ts);
  if (!d) return '—';
  const diff = Math.max(0, Date.now() - d.getTime());
  const s = Math.floor(diff / 1000);
  if (s < 10) return '刚刚';
  if (s < 60) return `${s} 秒前`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} 分钟前`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h} 小时前`;
  const day = Math.floor(h / 24);
  if (day < 30) return `${day} 天前`;
  return fmtTime(ts, false);
}

export function fmtNumber(n?: number | null, digits = 0): string {
  if (n === null || n === undefined || Number.isNaN(n)) return '—';
  return n.toLocaleString('zh-CN', { maximumFractionDigits: digits, minimumFractionDigits: 0 });
}

export function fmtPercent(n?: number | null, digits = 0): string {
  if (n === null || n === undefined || Number.isNaN(n)) return '—';
  return `${n.toFixed(digits)}%`;
}

export function fmtBytes(n?: number | null, digits = 1): string {
  if (n === null || n === undefined || Number.isNaN(n)) return '—';
  if (n === 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  const i = Math.min(units.length - 1, Math.floor(Math.log(Math.abs(n)) / Math.log(1024)));
  const v = n / 1024 ** i;
  return `${v.toFixed(i === 0 ? 0 : digits)} ${units[i]}`;
}

export function fmtBps(n?: number | null): string {
  if (n === null || n === undefined || Number.isNaN(n)) return '—';
  if (n === 0) return '0 bps';
  const units = ['bps', 'Kbps', 'Mbps', 'Gbps', 'Tbps'];
  const i = Math.min(units.length - 1, Math.floor(Math.log(Math.abs(n)) / Math.log(1000)));
  const v = n / 1000 ** i;
  return `${v.toFixed(i === 0 ? 0 : v >= 100 ? 0 : 2)} ${units[i]}`;
}

export function fmtPctOrDash(n?: number | null): string {
  if (n === null || n === undefined) return '—';
  return `${Math.round(n)}%`;
}

export function fmtDuration(seconds?: number | null): string {
  if (seconds === null || seconds === undefined || Number.isNaN(seconds)) return '—';
  const s = Math.max(0, Math.floor(seconds));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  if (d > 0) return `${d} 天 ${h} 小时`;
  if (h > 0) return `${h} 小时 ${m} 分`;
  if (m > 0) return `${m} 分 ${sec} 秒`;
  return `${sec} 秒`;
}

export function fmtMs(ms?: number | null): string {
  if (ms === null || ms === undefined || Number.isNaN(ms)) return '—';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

export function resourceTone(pct?: number | null): 'green' | 'blue' | 'amber' | 'red' {
  if (pct === null || pct === undefined) return 'blue';
  if (pct >= 90) return 'red';
  if (pct >= 80) return 'amber';
  return 'green';
}

export function textToneClass(pct?: number | null): string {
  if (pct === null || pct === undefined) return 'muted';
  if (pct >= 90) return 'tone-red';
  if (pct >= 80) return 'tone-amber';
  return '';
}

// ---------- Domain labels ----------

export const ROLE_LABELS: Record<string, string> = {
  admin: '管理员',
  operator: '运维人员',
  viewer: '只读成员',
};

export function roleLabel(role?: string): string {
  return ROLE_LABELS[role ?? ''] ?? role ?? '—';
}

type Tone = 'ok' | 'warn' | 'crit' | 'info' | 'violet' | 'neutral';

export function hostStatusMeta(status?: string, maintenanceUntil?: string | null): { label: string; tone: Tone; dot: 'online' | 'offline' | 'pending' | 'maintenance' } {
  if (maintenanceUntil && !isZeroTime(maintenanceUntil) && new Date(maintenanceUntil).getTime() > Date.now() && status === 'online') {
    return { label: '维护中', tone: 'neutral', dot: 'maintenance' };
  }
  switch (status) {
    case 'online':
      return { label: '在线', tone: 'ok', dot: 'online' };
    case 'offline':
      return { label: '离线', tone: 'crit', dot: 'offline' };
    case 'pending':
      return { label: '待批准', tone: 'warn', dot: 'pending' };
    case 'rejected':
      return { label: '已拒绝', tone: 'neutral', dot: 'offline' };
    case 'revoked':
      return { label: '已吊销', tone: 'neutral', dot: 'offline' };
    default:
      return { label: status || '未知', tone: 'neutral', dot: 'offline' };
  }
}

export function severityMeta(sev?: string): { label: string; tone: Tone; bar: string; rank: number } {
  switch ((sev ?? '').toLowerCase()) {
    case 'critical':
      return { label: '严重', tone: 'crit', bar: 'critical', rank: 4 };
    case 'high':
      return { label: '高危', tone: 'crit', bar: 'high', rank: 4 };
    case 'warning':
    case 'medium':
      return { label: sev?.toLowerCase() === 'medium' ? '中危' : '警告', tone: 'warn', bar: sev?.toLowerCase() === 'medium' ? 'medium' : 'warning', rank: 3 };
    case 'low':
      return { label: '低危', tone: 'info', bar: '', rank: 2 };
    case 'info':
      return { label: '提示', tone: 'neutral', bar: '', rank: 1 };
    default:
      return { label: sev || '—', tone: 'neutral', bar: '', rank: 0 };
  }
}

export function alertStatusMeta(status?: string): { label: string; tone: Tone; dot: string } {
  switch (status) {
    case 'firing':
      return { label: '触发中', tone: 'crit', dot: 'offline' };
    case 'pending':
      return { label: '待触发', tone: 'warn', dot: 'pending' };
    case 'acked':
      return { label: '已确认', tone: 'info', dot: 'maintenance' };
    case 'resolved':
      return { label: '已恢复', tone: 'ok', dot: 'online' };
    case 'silenced':
      return { label: '已静默', tone: 'neutral', dot: 'maintenance' };
    default:
      return { label: status || '—', tone: 'neutral', dot: 'maintenance' };
  }
}

export function jobStatusMeta(status?: string): { label: string; tone: Tone; dot: string } {
  switch (status) {
    case 'queued':
      return { label: '排队中', tone: 'warn', dot: 'pending' };
    case 'dispatched':
      return { label: '已下发', tone: 'info', dot: 'online' };
    case 'running':
      return { label: '执行中', tone: 'info', dot: 'online' };
    case 'succeeded':
      return { label: '成功', tone: 'ok', dot: 'online' };
    case 'failed':
      return { label: '失败', tone: 'crit', dot: 'offline' };
    case 'cancelled':
      return { label: '已取消', tone: 'neutral', dot: 'maintenance' };
    case 'canceled':
      return { label: '已取消', tone: 'neutral', dot: 'maintenance' };
    case 'expired':
    case 'timeout':
      return { label: '已超时', tone: 'warn', dot: 'pending' };
    case 'unknown':
      return { label: '状态未知', tone: 'warn', dot: 'pending' };
    default:
      return { label: status || '—', tone: 'neutral', dot: 'maintenance' };
  }
}

export function targetStatusMeta(status?: string): { label: string; tone: Tone } {
  switch (status) {
    case 'queued':
      return { label: '排队中', tone: 'neutral' };
    case 'running':
    case 'dispatched':
      return { label: '执行中', tone: 'info' };
    case 'succeeded':
    case 'ok':
      return { label: '成功', tone: 'ok' };
    case 'failed':
      return { label: '失败', tone: 'crit' };
    case 'skipped':
      return { label: '已跳过', tone: 'neutral' };
    case 'cancelled':
    case 'canceled':
      return { label: '已取消', tone: 'neutral' };
    case 'timeout':
      return { label: '超时', tone: 'warn' };
    case 'unknown':
      return { label: '未知（需人工确认）', tone: 'warn' };
    default:
      return { label: status || '—', tone: 'neutral' };
  }
}

export function threatStatusMeta(status?: string): { label: string; tone: Tone } {
  switch (status) {
    case 'open':
      return { label: '待处理', tone: 'crit' };
    case 'acked':
      return { label: '已确认', tone: 'info' };
    case 'false_positive':
      return { label: '误报', tone: 'neutral' };
    case 'resolved':
      return { label: '已解决', tone: 'ok' };
    default:
      return { label: status || '—', tone: 'neutral' };
  }
}

export function backupStatusMeta(status?: string): { label: string; tone: Tone } {
  switch (status) {
    case 'succeeded':
    case 'success':
    case 'ok':
    case 'passed':
      return { label: status === 'passed' ? '通过' : '成功', tone: 'ok' };
    case 'running':
      return { label: '进行中', tone: 'info' };
    case 'queued':
    case 'pending':
      return { label: '等待中', tone: 'warn' };
    case 'failed':
    case 'failure':
    case 'error':
      return { label: '失败', tone: 'crit' };
    default:
      return { label: status || '—', tone: 'neutral' };
  }
}

export function riskLabel(level?: string): string {
  switch (level) {
    case 'L1':
      return 'L1 · 只读';
    case 'L2':
      return 'L2 · 受控变更';
    case 'L3':
      return 'L3 · 高风险';
    default:
      return level || '—';
  }
}

export function canSeeHiddenEnv(env?: string): string {
  return env || '—';
}

/** Permission constants mirrored from internal/auth/rbac.go. */
export const PERM = {
  hostsRead: 'hosts.read',
  hostsManage: 'hosts.manage',
  metricsRead: 'metrics.read',
  logsRead: 'logs.read',
  serviceRead: 'services.read',
  serviceManage: 'services.manage',
  containerRead: 'containers.read',
  containerManage: 'containers.manage',
  alertsRead: 'alerts.read',
  alertsManage: 'alerts.manage',
  probesRead: 'probes.read',
  probesManage: 'probes.manage',
  actionsRead: 'actions.read',
  actionsL1: 'actions.execute.l1',
  actionsL2: 'actions.execute.l2',
  backupRead: 'backup.read',
  backupManage: 'backup.manage',
  auditRead: 'audit.read',
  auditExport: 'audit.export',
  usersManage: 'users.manage',
  tokensManage: 'tokens.manage',
  systemManage: 'system.manage',
  networkRead: 'network.read',
  flowsRead: 'network.flows.read',
  processesRead: 'processes.read',
  portBaseline: 'ports.baseline.manage',
  portAcl: 'ports.acl.manage',
  threatsRead: 'threats.read',
  threatsManage: 'threats.manage',
  threatsSync: 'threats.intel.sync',
  aiUse: 'ai.use',
  aiManage: 'ai.manage',
  terminalUse: 'terminal.use',
  timelineRead: 'timeline.read',
} as const;

export function hasPerm(perms: string[] | undefined, perm: string): boolean {
  if (!perms) return false;
  return perms.includes('*') || perms.includes(perm);
}

export const PERMISSION_LABELS: Record<string, string> = {
  'hosts.read': '查看主机',
  'hosts.manage': '管理主机与接入审批',
  'metrics.read': '查看指标',
  'logs.read': '查看日志',
  'services.read': '查看服务',
  'services.manage': '服务受控操作',
  'containers.read': '查看容器',
  'containers.manage': '容器受控操作',
  'alerts.read': '查看告警',
  'alerts.manage': '确认/静默告警与规则',
  'probes.read': '查看探针与证书',
  'probes.manage': '管理探针',
  'actions.read': '查看任务与动作',
  'actions.execute.l1': '执行 L1 动作',
  'actions.execute.l2': '执行 L2 动作',
  'backup.read': '查看备份',
  'backup.manage': '运行备份与演练',
  'audit.read': '查看审计',
  'audit.export': '导出审计',
  'users.manage': '用户与角色管理',
  'tokens.manage': 'API Token 管理',
  'system.manage': '系统设置',
  'network.read': '查看网络概览',
  'network.flows.read': '查看实时会话',
  'processes.read': '查看进程快照',
  'ports.baseline.manage': '管理端口基线',
  'ports.acl.manage': '管理访问策略与名单组',
  'threats.read': '查看威胁告警',
  'threats.manage': '确认/标记威胁',
  'threats.intel.sync': '同步威胁情报',
  'ai.use': '使用 AI Copilot',
  'ai.manage': '管理 AI 模型与知识库',
  'terminal.use': '使用 Web SSH',
  'timeline.read': '查看时间线',
};

export function permLabel(perm: string): string {
  return PERMISSION_LABELS[perm] ?? perm;
}

export function errorToneClass(err: unknown): string {
  return typeof err === 'object' && err !== null && 'status' in err && (err as { status?: number }).status === 403 ? 'readonly' : 'error';
}
