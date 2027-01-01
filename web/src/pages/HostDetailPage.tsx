import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  AlertTriangle,
  ArrowDownUp,
  ArrowLeft,
  Boxes,
  Container,
  Cpu,
  Database,
  FileText,
  HardDrive,
  Info,
  MemoryStick,
  Network,
  Pencil,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  SquareTerminal,
  WifiOff,
  Wrench,
} from 'lucide-react';
import { api, buildQuery, errorMessage } from '../api/client';
import type {
  AlertItem,
  ContainerItem,
  ContainerListResponse,
  FlowItem,
  FlowListResponse,
  HostDetail,
  HostGroup,
  LogLine,
  LogsResponse,
  MetricRaw,
  MetricSeries,
  Paginated,
  PortItem,
  ProcessItem,
  ProcessListResponse,
  ServiceListResponse,
} from '../types';
import {
  alertStatusMeta,
  fmtBps,
  fmtBytes,
  fmtDateTime,
  fmtDuration,
  fmtNumber,
  fmtRelative,
  fmtTime,
  hostStatusMeta,
  severityMeta,
  isZeroTime,
} from '../lib/format';
import { HOST_CAPABILITIES, capLabel, isCapOn } from '../lib/hostCaps';
import { useDebouncedValue } from '../lib/hooks';
import { useAuth } from '../hooks/useAuth';
import {
  Btn,
  ConfirmModal,
  EmptyState,
  ErrorState,
  Field,
  KeyValue,
  KpiCard,
  Meter,
  PageHeader,
  Pill,
  Segmented,
  Skeleton,
  Tabs,
} from '../components/ui';
import { LineChart } from '../components/charts';
import ActionPreviewModal from '../components/ActionPreviewModal';
import { useToast } from '../components/Toast';

const TAB_KEYS = ['overview', 'metrics', 'services', 'containers', 'network', 'processes', 'storage', 'logs', 'security'] as const;
type DetailTab = (typeof TAB_KEYS)[number];

const TAB_ITEMS: { key: DetailTab; label: string }[] = [
  { key: 'overview', label: '概览' },
  { key: 'metrics', label: '指标' },
  { key: 'services', label: '服务' },
  { key: 'containers', label: '容器' },
  { key: 'network', label: '网络与端口' },
  { key: 'processes', label: '进程' },
  { key: 'storage', label: '存储' },
  { key: 'logs', label: '日志' },
  { key: 'security', label: '安全' },
];

interface HostActionRequest {
  actionType: string;
  params: Record<string, unknown>;
  title: string;
  description?: ReactNode;
}

// ======================= Overview =======================

function OverviewTab({ host, canManage, online, onToggleCap }: {
  host: HostDetail;
  canManage: boolean;
  online: boolean;
  onToggleCap: (name: string, next: boolean) => void;
}) {
  const { can } = useAuth();
  const alertsQuery = useQuery({
    queryKey: ['host', 'alerts', host.id],
    queryFn: ({ signal }) => api.get<Paginated<AlertItem>>(`/alerts${buildQuery({ host_id: host.id, page_size: 5, page: 1 })}`, { signal }),
    enabled: can('alerts.read'),
    retry: false,
  });
  const caps = host.capabilities ?? {};
  const switchesDisabled = !canManage || !online;
  const throughput = (host.net_rx_bps ?? 0) + (host.net_tx_bps ?? 0);

  return (
    <div className="stack-md">
      <div className={`kpi-grid cols4`} style={{ marginBottom: 0 }}>
        <KpiCard label="CPU 使用率" value={host.cpu_percent === null || host.cpu_percent === undefined ? '—' : `${host.cpu_percent.toFixed(0)}%`} tone={(host.cpu_percent ?? 0) >= 90 ? 'red' : (host.cpu_percent ?? 0) >= 80 ? 'amber' : 'blue'} icon={<Cpu size={18} />} note={`${host.cpu_cores || '—'} 核 · Load ${host.load1 === null || host.load1 === undefined ? '—' : host.load1.toFixed(2)}`} />
        <KpiCard label="内存使用率" value={host.memory_percent === null || host.memory_percent === undefined ? '—' : `${host.memory_percent.toFixed(0)}%`} tone="violet" icon={<MemoryStick size={18} />} note={`总容量 ${fmtBytes(host.mem_bytes)}`} />
        <KpiCard label="磁盘使用率" value={host.disk_percent === null || host.disk_percent === undefined ? '—' : `${host.disk_percent.toFixed(0)}%`} tone={(host.disk_percent ?? 0) >= 85 ? 'red' : 'amber'} icon={<HardDrive size={18} />} note="取使用率最高的文件系统" />
        <KpiCard label="网络吞吐" value={fmtBps(throughput)} tone="cyan" icon={<ArrowDownUp size={18} />} note={`入 ${fmtBps(host.net_rx_bps)} · 出 ${fmtBps(host.net_tx_bps)}`} />
      </div>

      <div className="two-col even">
        <div className="panel-card">
          <h3><ServerIcon /> 基础信息</h3>
          <KeyValue items={[
            { label: '主机名', value: <span className="mono">{host.name}</span> },
            { label: '显示名称', value: host.display_name || '—' },
            { label: '角色', value: host.role || '—' },
            { label: '分组 / 环境', value: `${host.group_name || '未分组'} / ${host.env || '—'}` },
            { label: 'IP 地址', value: <span className="mono breakable">{(host.ip_list ?? []).join(', ') || '—'}</span> },
            { label: '操作系统', value: `${host.os || '—'}${host.arch ? ` · ${host.arch}` : ''}` },
            { label: '内核', value: <span className="mono breakable">{host.kernel || '—'}</span> },
            { label: 'Agent 版本', value: <span className="mono">{host.agent_version || '—'}</span> },
            { label: '最近心跳', value: <>{fmtRelative(host.last_heartbeat_at || host.last_seen_at)} <span className="muted small">({fmtDateTime(host.last_heartbeat_at || host.last_seen_at)})</span></> },
            { label: '最近拉取', value: host.last_scrape_ok === false ? <span className="tone-red">失败 · {host.last_scrape_error || '未知错误'}</span> : host.last_scrape_ok === true ? <span style={{ color: '#047857' }}>正常 · {fmtRelative(host.last_scrape_at)}</span> : '—' },
            { label: '证书序列号', value: <span className="mono breakable">{host.cert_serial || '—'}</span> },
            { label: '证书指纹', value: <span className="mono breakable small">{host.cert_fingerprint || '—'}</span> },
            { label: '批准时间', value: fmtDateTime(host.approved_at) },
            { label: '接入时间', value: fmtDateTime(host.created_at) },
            { label: '备注', value: host.note || '—' },
          ]} />
        </div>

        <div className="stack-md">
          <div className="panel-card">
            <h3><ShieldCheck size={15} style={{ verticalAlign: -2 }} /> 能力开关</h3>
            <div className="form-note mb8">
              能力默认关闭，需管理员按需开启。{!canManage ? '当前账号只能查看能力状态。' : !online ? '主机离线，暂时无法变更能力。' : '每次变更都会写入审计。'}
            </div>
            {!online ? (
              <div className="warn-banner" style={{ marginBottom: 10, padding: '7px 10px' }}>
                <WifiOff size={14} />
                <div>主机不在线，能力开关已禁用，避免对离线主机下发不可达的配置变更。</div>
              </div>
            ) : null}
            {HOST_CAPABILITIES.map((c) => (
              <div className="switch-row" key={c.name}>
                <div style={{ minWidth: 0 }}>
                  <div className="sr-t">{c.label}{c.sensitive ? <span className="tag amber" style={{ marginLeft: 6 }}>敏感</span> : null}</div>
                  <div className="sr-d">{c.description}</div>
                </div>
                <label className="switch" title={switchesDisabled ? (!online ? '主机离线，无法变更能力' : '需要 hosts.manage 权限') : `切换 ${c.label}`}>
                  <input
                    type="checkbox"
                    checked={isCapOn(caps, c.name)}
                    disabled={switchesDisabled}
                    onChange={(e) => onToggleCap(c.name, e.target.checked)}
                    aria-label={`${c.label}能力开关`}
                  />
                  <span />
                </label>
              </div>
            ))}
          </div>

          <div className="panel-card">
            <div className="row between" style={{ marginBottom: 8 }}>
              <h3 style={{ margin: 0 }}><AlertTriangle size={15} style={{ verticalAlign: -2 }} /> 最近告警</h3>
              <Link to={`/alerts${buildQuery({ host_id: host.id })}`} className="link-btn small">查看该主机告警 →</Link>
            </div>
            {!can('alerts.read') ? (
              <div className="empty-inline">当前账号缺少 alerts.read 权限，无法查看告警。</div>
            ) : alertsQuery.isLoading ? (
              <Skeleton lines={3} />
            ) : alertsQuery.error ? (
              <ErrorState error={alertsQuery.error} onRetry={() => { void alertsQuery.refetch(); }} compact />
            ) : (alertsQuery.data?.items.length ?? 0) === 0 ? (
              <div className="empty-inline">该主机暂无告警记录。</div>
            ) : (
              alertsQuery.data?.items.map((a) => {
                const sev = severityMeta(a.severity);
                const st = alertStatusMeta(a.status);
                return (
                  <Link key={a.id} to={`/alerts/${encodeURIComponent(a.id)}`} className="mini-row" style={{ color: 'inherit', textDecoration: 'none' }}>
                    <AlertTriangle size={15} style={{ color: sev.tone === 'crit' ? '#dc2626' : '#d97706' }} />
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <div className="m-title ellipsis">{a.rule_name || a.summary}</div>
                      <div className="m-sub ellipsis">{a.summary}</div>
                    </div>
                    <span className="pill-row">
                      <Pill tone={sev.tone}>{sev.label}</Pill>
                      <Pill tone={st.tone}>{st.label}</Pill>
                    </span>
                    <span className="m-time">{fmtRelative(a.started_at)}</span>
                  </Link>
                );
              })
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

function ServerIcon() {
  return <Database size={15} style={{ verticalAlign: -2 }} />;
}

// ======================= Metrics =======================

const METRIC_DEFS: { key: string; title: string; unit: string; fixedRange?: [number, number]; color: string }[] = [
  { key: 'cpu_percent', title: 'CPU 使用率', unit: '%', fixedRange: [0, 100], color: '#2563eb' },
  { key: 'memory_percent', title: '内存使用率', unit: '%', fixedRange: [0, 100], color: '#7c3aed' },
  { key: 'disk_percent', title: '磁盘使用率', unit: '%', fixedRange: [0, 100], color: '#d97706' },
  { key: 'net_rx_bps', title: '网络接收速率', unit: 'B/s', color: '#0891b2' },
  { key: 'net_tx_bps', title: '网络发送速率', unit: 'B/s', color: '#059669' },
];

type MetricRange = '1h' | '6h' | '24h' | '7d' | '30d' | '90d';

function seriesName(s: { labels?: Record<string, string> }, fallback: string): string {
  if (s.labels && Object.keys(s.labels).length > 0) {
    return Object.entries(s.labels).map(([k, v]) => `${k}=${v}`).join(', ');
  }
  return fallback;
}

function fmtRawMetric(name: string, v: number): string {
  const n = name.toLowerCase();
  if (n.includes('bps')) return fmtBps(v);
  if (n.includes('bytes')) return fmtBytes(v);
  if (n.includes('percent') || n.includes('usage') || n.includes('util')) return `${v.toFixed(1)}%`;
  if (n.includes('pps')) return `${fmtNumber(v, 1)} pps`;
  if (Math.abs(v) < 10) return v.toFixed(2);
  return fmtNumber(v, 1);
}

function MetricsTab({ hostId, isOnline }: { hostId: string; isOnline: boolean }) {
  const { can } = useAuth();
  const allowed = can('metrics.read');
  const [range, setRange] = useState<MetricRange>('1h');

  const q = useQuery({
    queryKey: ['host', 'metrics', hostId, range],
    enabled: allowed,
    retry: 0,
    queryFn: async ({ signal }) => {
      const out: Record<string, { data?: MetricSeries; error?: unknown }> = {};
      await Promise.all(METRIC_DEFS.map(async (d) => {
        try {
          const data = await api.get<MetricSeries>(`/hosts/${encodeURIComponent(hostId)}/metrics/series${buildQuery({ range, metric: d.key })}`, { signal });
          out[d.key] = { data };
        } catch (err) {
          if (signal.aborted) return;
          out[d.key] = { error: err };
        }
      }));
      return out;
    },
  });

  const detailQuery = useQuery({
    queryKey: ['host', 'detail', hostId],
    queryFn: ({ signal }) => api.get<HostDetail>(`/hosts/${encodeURIComponent(hostId)}`, { signal }),
    enabled: allowed,
  });

  if (!allowed) {
    return <ErrorState error={new Error('当前账号缺少 metrics.read 权限，无法查看指标趋势。')} title="没有访问权限" />;
  }
  if (q.isLoading) return <Skeleton variant="cards" lines={4} />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => { void q.refetch(); }} />;

  const result = q.data ?? {};
  const anySeries = METRIC_DEFS.some((d) => (result[d.key]?.data?.series?.length ?? 0) > 0);
  const allErrors = METRIC_DEFS.map((d) => result[d.key]?.error).filter(Boolean);
  const raw = (detailQuery.data as HostDetail | undefined)?.metrics_raw;
  const nicMap = new Map<string, Record<string, number>>();
  if (Array.isArray(raw)) {
    for (const m of raw) {
      const nic = m.labels?.nic;
      if (!nic) continue;
      const row = nicMap.get(nic) ?? {};
      row[m.name] = m.value;
      nicMap.set(nic, row);
    }
  }
  const nicCols = Array.from(new Set(Array.from(nicMap.values()).flatMap((r) => Object.keys(r)))).sort((a, b) => {
    const score = (n: string) => (/rx/.test(n) ? 0 : /tx/.test(n) ? 1 : 2);
    return score(a) - score(b) || a.localeCompare(b);
  });

  const renderChartCard = (defs: typeof METRIC_DEFS) => {
    const keys = defs.map((d) => d.key);
    const errored = keys.map((k) => result[k]).filter((r) => r?.error);
    const hasData = keys.some((k) => (result[k]?.data?.series?.length ?? 0) > 0);
    const series = defs.flatMap((d) => (result[d.key]?.data?.series ?? []).map((s) => ({
      name: `${defs.length > 1 ? `${d.title} · ` : ''}${seriesName(s, d.title)}`,
      labels: s.labels,
      points: s.points,
    })));
    const unit = defs[0]?.unit;
    return (
      <>
        {errored.length > 0 && !hasData ? (
          <ErrorState error={errored[0]!.error} onRetry={() => { void q.refetch(); }} compact />
        ) : (
          <LineChart series={series} unit={unit} height={210} fixedRange={defs.length === 1 ? defs[0]?.fixedRange : undefined} emptyText="该时间范围内暂无指标点位" />
        )}
        {errored.length > 0 && hasData ? <div className="form-note mt8" style={{ color: '#b45309' }}>部分指标序列加载失败，图中仅展示成功返回的序列。</div> : null}
      </>
    );
  };

  return (
    <div className="stack-md">
      <div className="row between wrap">
        <div className="row">
          <span className="small muted">时间范围</span>
          <Segmented<MetricRange> value={range} onChange={setRange} ariaLabel="指标时间范围" options={[{ value: '1h', label: '1 小时' }, { value: '6h', label: '6 小时' }, { value: '24h', label: '24 小时' }, { value: '7d', label: '7 天' }, { value: '30d', label: '30 天' }, { value: '90d', label: '90 天' }]} />
          {q.isFetching ? <span className="small muted">正在加载…</span> : null}
        </div>
        <Btn size="sm" icon={<RefreshCw size={13} />} onClick={() => { void q.refetch(); void detailQuery.refetch(); }}>刷新</Btn>
      </div>
      {!isOnline ? (
        <div className="warn-banner gray"><Info size={15} /><div>主机当前离线，趋势图展示的是监控系统中已落盘的历史数据；最新指标可能延迟或缺失。</div></div>
      ) : null}
      {!anySeries && allErrors.length > 0 ? (
        <ErrorState error={allErrors[0]} onRetry={() => { void q.refetch(); }} />
      ) : (
        <>
          <div className="chart-grid-2">
            {[METRIC_DEFS[0], METRIC_DEFS[1]].map((d) => (
              <div className="panel-card chart-card" key={d.key}>
                <div className="row between"><h3 style={{ margin: 0 }}>{d.title}</h3><span className="small muted mono">{d.key}</span></div>
                <div className="mt8">{renderChartCard([d])}</div>
              </div>
            ))}
          </div>
          <div className="chart-grid-2">
            <div className="panel-card chart-card">
              <div className="row between"><h3 style={{ margin: 0 }}>{METRIC_DEFS[2].title}</h3><span className="small muted mono">{METRIC_DEFS[2].key}</span></div>
              <div className="mt8">{renderChartCard([METRIC_DEFS[2]])}</div>
            </div>
            <div className="panel-card chart-card">
              <div className="row between"><h3 style={{ margin: 0 }}>网络吞吐（接收 / 发送）</h3><span className="small muted mono">net_rx_bps + net_tx_bps</span></div>
              <div className="mt8">{renderChartCard([METRIC_DEFS[3], METRIC_DEFS[4]])}</div>
            </div>
          </div>
        </>
      )}

      <div className="panel-card">
        <div className="row between wrap" style={{ marginBottom: 8 }}>
          <div>
            <h3 style={{ margin: 0 }}>每网卡实时流量</h3>
            <div className="form-note">来自主机最新指标快照（metrics_raw）中带 nic 标签的最新值，随详情每 15 秒刷新。</div>
          </div>
          <span className="small muted">采样时间：{fmtDateTime((detailQuery.data as HostDetail | undefined)?.metrics_sampled_at)}</span>
        </div>
        {nicMap.size === 0 ? (
          <div className="empty-inline">暂无可用的每网卡指标。指标快照中尚未包含 nic 标签，或主机尚未成功采集。</div>
        ) : (
          <div className="table-wrap inside">
            <table className="table" style={{ minWidth: 560 }}>
              <thead>
                <tr>
                  <th>网卡</th>
                  {nicCols.map((c) => <th key={c} className="mono" style={{ textTransform: 'none', letterSpacing: 0 }}>{c}</th>)}
                </tr>
              </thead>
              <tbody>
                {Array.from(nicMap.entries()).map(([nic, row]) => (
                  <tr key={nic}>
                    <td className="strong mono">{nic}</td>
                    {nicCols.map((c) => <td key={c} className="mono nowrap">{c in row ? fmtRawMetric(c, row[c]) : '—'}</td>)}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

// ======================= Services =======================

function ServicesTab({ host, online, onAction }: { host: HostDetail; online: boolean; onAction: (r: HostActionRequest) => void }) {
  const { can } = useAuth();
  const allowed = can('services.read') || can('actions.read') || can('hosts.read');
  const canRestart = can('services.manage') && can('actions.execute.l2');
  const q = useQuery({
    queryKey: ['host', 'services', host.id],
    queryFn: ({ signal }) => api.get<ServiceListResponse>(`/hosts/${encodeURIComponent(host.id)}/services`, { signal }),
    enabled: allowed,
    retry: false,
  });
  if (q.isLoading) return <Skeleton variant="table" lines={6} />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => { void q.refetch(); }} />;
  const data = q.data;
  if (!data || data.available === false) {
    return <div className="card"><EmptyState icon={<Boxes size={22} />} title="服务信息暂不可用" description={data?.message || 'Agent 未返回 systemd 服务列表：可能主机离线、未开启 service.read 能力，或目标系统未使用 systemd。'} /></div>;
  }
  if (data.services.length === 0) {
    return <div className="card"><EmptyState icon={<Boxes size={22} />} title="未发现可展示的服务" description="该主机没有返回任何 systemd 服务单元。" /></div>;
  }
  return (
    <div className="stack-md">
      {!online ? <div className="warn-banner gray"><Info size={15} /><div>主机离线：服务列表可能来自最后一次采集快照；重启服务等写操作已禁用。</div></div> : null}
      {!canRestart ? <div className="warn-banner gray"><ShieldAlert size={15} /><div>当前账号缺少 services.manage 或 actions.execute.l2 权限，或主机不在线：仅可查看服务状态，重启入口已隐藏。</div></div> : null}
      <div className="table-wrap">
        <table className="table" style={{ minWidth: 860 }}>
          <thead>
            <tr>
              <th>服务单元</th>
              <th>加载状态</th>
              <th>运行状态</th>
              <th>子状态</th>
              <th>描述</th>
              <th style={{ textAlign: 'right' }}>操作</th>
            </tr>
          </thead>
          <tbody>
            {data.services.map((s) => {
              const active = s.active === 'active';
              return (
                <tr key={s.unit}>
                  <td><span className="strong mono">{s.unit}</span></td>
                  <td>{s.load || '—'}</td>
                  <td><Pill tone={active ? 'ok' : s.active === 'failed' ? 'crit' : 'warn'} dot>{s.active || 'unknown'}</Pill></td>
                  <td className="mono small">{s.sub || '—'}</td>
                  <td><span className="small muted">{s.description || '—'}</span></td>
                  <td style={{ textAlign: 'right' }}>
                    {canRestart ? (
                      <Btn
                        size="sm"
                        icon={<RotateCcw size={13} />}
                        disabled={!online}
                        title={online ? '通过受控动作预览重启该服务' : '主机离线，无法重启服务'}
                        onClick={() => onAction({
                          actionType: 'service.restart',
                          params: { unit: s.unit },
                          title: '重启服务预览',
                          description: <>目标服务：<b className="mono">{s.unit}</b>（当前状态 {s.active || '未知'}）。重启会造成该服务短暂中断，请确认业务影响。</>,
                        })}
                      >
                        重启预览
                      </Btn>
                    ) : (
                      <span className="small muted">{online ? '只读' : '离线禁用'}</span>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <div className="footnote" style={{ marginTop: 0 }}>重启服务需走「预览 → 确认 → 任务」流程，并受主机能力 service.manage 与服务白名单约束；此处不直接执行任何命令。</div>
    </div>
  );
}

// ======================= Containers =======================

function renderContainerCell(key: string, value: unknown): React.ReactNode {
  if (value === null || value === undefined || value === '') return <span className="muted">—</span>;
  const k = key.toLowerCase();
  if (typeof value === 'boolean') return value ? '是' : '否';
  if (k === 'state' || k === 'status') {
    const s = String(value).toLowerCase();
    const tone = s.includes('running') || s === 'up' ? 'ok' : s.includes('exited') || s.includes('dead') ? 'neutral' : s.includes('restart') || s.includes('pause') ? 'warn' : 'info';
    return <Pill tone={tone}>{String(value)}</Pill>;
  }
  if (k === 'cpu_percent' && typeof value === 'number') return `${value.toFixed(1)}%`;
  if ((k === 'memory_bytes' || k.endsWith('_bytes')) && typeof value === 'number') return fmtBytes(value);
  if (k === 'ports' && Array.isArray(value)) {
    if (value.length === 0) return <span className="muted">—</span>;
    const parts = value.map((item) => {
      if (typeof item === 'string') return item;
      if (item && typeof item === 'object') {
        const p = item as Record<string, unknown>;
        const priv = p.PrivatePort ?? p.private_port ?? p.container_port;
        const pub = p.PublicPort ?? p.public_port ?? p.host_port;
        const typ = p.Type ?? p.type ?? p.proto ?? 'tcp';
        const ip = p.IP ?? p.ip ?? p.host_ip ?? '';
        if (priv !== undefined && pub !== undefined && pub !== null && pub !== 0) {
          return `${ip ? `${String(ip)}:` : ''}${String(pub)} → ${String(priv)}/${String(typ)}`;
        }
        if (priv !== undefined) return `${String(priv)}/${String(typ)}`;
      }
      return JSON.stringify(item);
    });
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
        {parts.map((part, i) => (
          <div key={`${part}-${i}`} className="mono small">{part}</div>
        ))}
      </div>
    );
  }
  if (typeof value === 'object') return <span className="mono small breakable">{JSON.stringify(value)}</span>;
  return <span className={k === 'name' || k === 'image' || k === 'id' ? 'mono' : ''}>{String(value)}</span>;
}

function ContainersTab({ hostId }: { hostId: string }) {
  const { can } = useAuth();
  const allowed = can('containers.read') || can('hosts.read');
  const q = useQuery({
    queryKey: ['host', 'containers', hostId],
    queryFn: ({ signal }) => api.get<ContainerListResponse>(`/hosts/${encodeURIComponent(hostId)}/containers`, { signal }),
    enabled: allowed,
    retry: false,
  });
  if (q.isLoading) return <Skeleton variant="table" lines={5} />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => { void q.refetch(); }} />;
  const data = q.data;
  if (!data || data.available === false) {
    return <div className="card"><EmptyState icon={<Container size={22} />} title="容器信息暂不可用" description={data?.message || 'Agent 未返回容器列表：可能主机离线、未开启 container.read 能力，或目标主机未运行容器运行时。'} /></div>;
  }
  if (data.containers.length === 0) {
    return <div className="card"><EmptyState icon={<Container size={22} />} title="该主机暂无容器" description="没有发现运行中或已停止的容器。" /></div>;
  }
  // Show the fields operators actually need; raw Docker IDs/timestamps used to
  // squeeze the port mappings into an unreadable single column.
  const preferred = ['name', 'Name', 'image', 'Image', 'state', 'State', 'status', 'Status', 'ports', 'Ports', 'health', 'Health', 'cpu_percent', 'memory_bytes'];
  const allKeys = Array.from(new Set(data.containers.flatMap((c) => Object.keys(c))));
  const keys = preferred.filter((k) => allKeys.includes(k)).slice(0, 8);
  return (
    <div className="stack-md">
      <div className="warn-banner gray"><Info size={15} /><div>容器列表为只读展示（共 {data.containers.length} 个）。容器启停、重启等操作仅通过受控动作入口发起，并受 container.manage 能力约束。</div></div>
      <div className="table-wrap">
        <table className="table" style={{ minWidth: 960 }}>
          <thead>
            <tr>{keys.map((k) => <th key={k} className="mono" style={{ textTransform: 'none', letterSpacing: 0 }}>{k}</th>)}</tr>
          </thead>
          <tbody>
            {data.containers.map((c, i) => (
              <tr key={String(c.id ?? c.ID ?? c.name ?? c.Name ?? i)}>
                {keys.map((k) => <td key={k} style={{ maxWidth: k === 'ports' || k === 'Ports' ? 360 : 300, overflow: 'hidden', textOverflow: 'ellipsis', verticalAlign: 'top' }}>{renderContainerCell(k, (c as Record<string, unknown>)[k])}</td>)}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

// ======================= Host network & ports =======================

function HostNetworkTab({ hostId, online }: { hostId: string; online: boolean }) {
  const flowsQuery = useQuery({
    queryKey: ['host', 'flows', hostId],
    queryFn: ({ signal }) => api.get<FlowListResponse | FlowItem[]>(`/hosts/${encodeURIComponent(hostId)}/network/flows`, { signal }),
    retry: false,
    refetchInterval: 10_000,
  });
  const portsQuery = useQuery({
    queryKey: ['host', 'ports', hostId],
    queryFn: ({ signal }) => api.get<{ items: PortItem[] }>(`/hosts/${encodeURIComponent(hostId)}/ports`, { signal }),
    retry: false,
    refetchInterval: 30_000,
  });
  const flows: FlowItem[] = Array.isArray(flowsQuery.data) ? flowsQuery.data : (flowsQuery.data?.flows ?? []);

  return (
    <div className="stack-md">
      {!online ? <div className="warn-banner gray"><Info size={15} /><div>主机离线：网络会话与端口清单可能来自最后一次采集快照。</div></div> : null}

      <div className="panel-card">
        <div className="row between wrap" style={{ marginBottom: 8 }}>
          <div>
            <h3 style={{ margin: 0 }}><Network size={15} style={{ verticalAlign: -2 }} /> 流会话 <span className="small muted" style={{ fontWeight: 400 }}>· 每 10 秒刷新</span></h3>
            <div className="form-note">只展示五元组与流量计数，不提供载荷或 PCAP。</div>
          </div>
          <Btn size="sm" icon={<RefreshCw size={13} />} onClick={() => { void flowsQuery.refetch(); }} loading={flowsQuery.isFetching}>刷新</Btn>
        </div>
        {flowsQuery.error ? <ErrorState error={flowsQuery.error} onRetry={() => { void flowsQuery.refetch(); }} compact /> : flowsQuery.isLoading ? <Skeleton variant="table" lines={4} /> : flows.length === 0 ? (
          <div className="empty-inline">暂无实时访问会话。采集器上报流数据后，这里会显示该主机的会话明细。</div>
        ) : (
          <div className="table-wrap inside">
            <table className="table" style={{ minWidth: 960 }}>
              <thead><tr><th>方向</th><th>协议 / 状态</th><th>源 → 目的</th><th>进程</th><th>速率</th><th>流量（入 / 出）</th><th>判定</th></tr></thead>
              <tbody>
                {flows.map((f) => (
                  <tr key={f.id}>
                    <td><span className="tag blue">{f.direction === 'in' ? '入站' : f.direction === 'out' ? '出站' : f.direction === 'loop' ? '本机' : f.direction || '—'}</span></td>
                    <td><span className="mono">{f.proto || '—'}</span><div className="cell-sub">{f.state || '—'}</div></td>
                    <td><span className="mono small">{f.src_ip}:{f.src_port}</span><div className="cell-sub mono">→ {f.dst_ip}:{f.dst_port}</div></td>
                    <td><div>{f.process_name || '—'}</div><div className="cell-sub">{f.pid ? `PID ${f.pid}` : ''}{f.container_id ? ` · 容器 ${f.container_id.slice(0, 12)}` : ''}{f.service ? ` · ${f.service}` : ''}</div></td>
                    <td className="mono nowrap">{fmtBps(f.rate_bps)}</td>
                    <td className="mono small nowrap">{fmtBytes(f.bytes_in)} / {fmtBytes(f.bytes_out)}</td>
                    <td>
                      <span className="pill-row">
                        {f.intel_hit ? <span className="tag amber">情报命中</span> : null}
                        <span className="tag">{f.verdict || '—'}</span>
                      </span>
                      {f.related_threat_id ? <Link to="/threats" className="small">关联威胁 →</Link> : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="panel-card">
        <div className="row between wrap" style={{ marginBottom: 8 }}>
          <div>
            <h3 style={{ margin: 0 }}><HardDrive size={15} style={{ verticalAlign: -2 }} /> 端口清单 <span className="small muted" style={{ fontWeight: 400 }}>· 每 30 秒刷新</span></h3>
            <div className="form-note">端口基线、暴露面与访问策略状态均为服务端计算；修改策略请到「网络与端口」的「端口与访问策略」。</div>
          </div>
          <div className="row">
            <Link to={`/network?tab=ports&host_id=${encodeURIComponent(hostId)}`} className="btn sm ghost">在端口策略中查看 →</Link>
            <Btn size="sm" icon={<RefreshCw size={13} />} onClick={() => { void portsQuery.refetch(); }} loading={portsQuery.isFetching}>刷新</Btn>
          </div>
        </div>
        {portsQuery.error ? <ErrorState error={portsQuery.error} onRetry={() => { void portsQuery.refetch(); }} compact /> : portsQuery.isLoading ? <Skeleton variant="table" lines={4} /> : (portsQuery.data?.items.length ?? 0) === 0 ? (
          <div className="empty-inline">暂无端口数据。采集器上报监听端口后会显示在这里。</div>
        ) : (
          <div className="table-wrap inside">
            <table className="table" style={{ minWidth: 860 }}>
              <thead><tr><th>协议</th><th>监听地址</th><th>进程</th><th>基线</th><th>暴露面</th><th>当前状态</th><th>访问策略</th></tr></thead>
              <tbody>
                {portsQuery.data?.items.map((p) => (
                  <tr key={p.id}>
                    <td><span className="tag mono">{p.proto}</span></td>
                    <td className="mono strong">{p.bind_addr}:{p.port}</td>
                    <td><div>{p.process_name || '—'}</div><div className="cell-sub">{p.pid ? `PID ${p.pid}` : ''}{p.container_id ? ` · 容器 ${p.container_id.slice(0, 10)}` : ''}</div></td>
                    <td>{p.baseline ? <span className="tag green">基线端口</span> : <span className="tag amber">非基线</span>}</td>
                    <td>{p.exposed ? <span className="tag amber">对外暴露</span> : <span className="tag">仅本地</span>}</td>
                    <td>{p.present === false ? <Pill tone="neutral">当前未监听</Pill> : <Pill tone="ok">监听中</Pill>}</td>
                    <td>
                      <span className="pill-row">
                        <span className="tag">{p.acl_mode || '未配置'}</span>
                        {p.needs_reapply ? <span className="tag amber">待重新应用</span> : null}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

// ======================= Processes =======================

type ProcessSort = 'cpu' | 'mem' | 'pid';
type ProcessFilter = 'all' | 'port' | 'container' | 'service';

function ProcessesTab({ host, online, onAction }: { host: HostDetail; online: boolean; onAction: (r: HostActionRequest) => void }) {
  const { can } = useAuth();
  const allowed = can('processes.read');
  const canAct = can('actions.execute.l1') || can('actions.execute.l2');
  const [sort, setSort] = useState<ProcessSort>('cpu');
  const [filter, setFilter] = useState<ProcessFilter>('all');
  const [qText, setQText] = useState('');
  const qDebounced = useDebouncedValue(qText.trim(), 350);

  const q = useQuery({
    queryKey: ['host', 'processes', host.id, { sort, filter, q: qDebounced }],
    queryFn: ({ signal }) => api.get<ProcessListResponse>(`/hosts/${encodeURIComponent(host.id)}/processes${buildQuery({ sort, filter, q: qDebounced })}`, { signal }),
    enabled: allowed,
    retry: false,
    refetchInterval: 15_000,
    placeholderData: (prev) => prev,
  });

  if (!allowed) {
    return <ErrorState error={new Error('当前账号缺少 processes.read 权限，无法查看进程快照。')} title="没有访问权限" />;
  }
  if (q.error) return <ErrorState error={q.error} onRetry={() => { void q.refetch(); }} />;
  const data = q.data;
  const processes: ProcessItem[] = data?.processes ?? [];

  return (
    <div className="stack-md">
      {!online || data?.stale ? (
        <div className="warn-banner gray"><Info size={15} /><div>主机离线或进程快照已过期（stale）：展示最后一次采集结果，结束进程等写操作已禁用。</div></div>
      ) : null}
      <div className="filters-bar" style={{ marginBottom: 0 }}>
        <span className="small muted">排序</span>
        <Segmented<ProcessSort> value={sort} onChange={setSort} options={[{ value: 'cpu', label: 'CPU' }, { value: 'mem', label: '内存' }, { value: 'pid', label: 'PID' }]} ariaLabel="进程排序" />
        <span className="small muted" style={{ marginLeft: 6 }}>筛选</span>
        <Segmented<ProcessFilter> value={filter} onChange={setFilter} options={[{ value: 'all', label: '全部' }, { value: 'port', label: '监听端口' }, { value: 'container', label: '容器' }, { value: 'service', label: '服务' }]} ariaLabel="进程筛选" />
        <div className="search-box" style={{ maxWidth: 260 }}>
          <Search size={15} />
          <input className="input" value={qText} onChange={(e) => setQText(e.target.value)} placeholder="搜索进程名或脱敏命令行" aria-label="搜索进程" />
        </div>
        <span className="small muted" style={{ marginLeft: 'auto' }}>
          {data?.sampled_at ? `快照时间 ${fmtTime(data.sampled_at)}` : ''}{q.isFetching ? ' · 正在刷新…' : ''}
        </span>
        <Btn size="sm" icon={<RefreshCw size={13} />} onClick={() => { void q.refetch(); }}>刷新</Btn>
      </div>
      {q.isLoading && !data ? <Skeleton variant="table" lines={8} /> : processes.length === 0 ? (
        <div className="card"><EmptyState icon={<Activity size={22} />} title="没有符合条件的进程" description={qDebounced || filter !== 'all' ? '可以调整筛选条件或搜索词后重试。' : '尚未采集到进程快照，或 Agent 未开启对应能力。'} /></div>
      ) : (
        <div className="table-wrap">
          <table className="table" style={{ minWidth: 1240 }}>
            <thead>
              <tr>
                <th>进程</th>
                <th>用户</th>
                <th>CPU</th>
                <th>内存 (RSS)</th>
                <th>线程</th>
                <th>运行时长</th>
                <th>服务 / 容器 / 端口</th>
                <th>命令行（已脱敏）</th>
                <th style={{ textAlign: 'right' }}>操作</th>
              </tr>
            </thead>
            <tbody>
              {processes.map((p) => {
                const killDisabled = p.protected || !online || !!data?.stale || !canAct;
                const reason = p.protected ? '受保护进程，禁止结束' : !online || data?.stale ? '主机离线或快照过期，无法结束进程' : !canAct ? '缺少受控动作权限' : '通过受控动作预览结束进程';
                return (
                  <tr key={`${p.pid}-${p.started_at ?? ''}`}>
                    <td>
                      <div className="strong">{p.name || '—'} {p.protected ? <span className="tag amber">受保护</span> : null}</div>
                      <div className="cell-sub mono">PID {p.pid} · PPID {p.ppid} · {p.state || '—'}</div>
                    </td>
                    <td>{p.user || '—'}</td>
                    <td><span className={`strong ${p.cpu_pct >= 80 ? 'tone-red' : ''}`}>{fmtNumber(p.cpu_pct, 1)}%</span></td>
                    <td className="nowrap">{fmtBytes(p.rss_bytes)}</td>
                    <td>{p.threads ?? '—'}</td>
                    <td className="nowrap">{fmtDuration(p.runtime_seconds)}</td>
                    <td>
                      {p.unit ? <div className="tag">{p.unit}</div> : null}
                      {p.container ? <div className="cell-sub mono">{p.container}</div> : null}
                      {p.ports && p.ports.length > 0 ? <div className="cell-sub mono">端口 {p.ports.join(', ')}</div> : null}
                      {!p.unit && !p.container && (!p.ports || p.ports.length === 0) ? '—' : null}
                    </td>
                    <td><span className="mono small" style={{ display: 'inline-block', maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', verticalAlign: 'bottom' }} title={p.cmd_masked}>{p.cmd_masked || '—'}</span></td>
                    <td style={{ textAlign: 'right' }}>
                      <Btn
                        size="sm"
                        danger
                        disabled={killDisabled}
                        title={reason}
                        onClick={() => onAction({
                          actionType: 'process.signal',
                          params: { pid: p.pid, signal: 'TERM' },
                          title: `结束进程预览 · ${p.name} (PID ${p.pid})`,
                          description: <>将向主机 <b>{host.name}</b> 上的进程 <b className="mono">{p.name}</b>（PID {p.pid}，用户 {p.user}）发送终止信号。请确认它不是关键业务进程。</>,
                        })}
                      >
                        结束进程
                      </Btn>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <div className="footnote" style={{ marginTop: 0 }}>
        结束进程不走直接 REST 接口，而是通过受控动作预览后提交任务；受保护进程（如 PID 1、sshd、Agent 自身）在界面与服务端均禁止结束。快照每 15 秒自动刷新。
      </div>
    </div>
  );
}

// ======================= Storage =======================

function StorageTab({ host }: { host: HostDetail }) {
  const raw = host.metrics_raw;
  const fsMap = useMemo(() => {
    const map = new Map<string, { mount: string; device: string; fstype: string; values: Record<string, number> }>();
    if (!Array.isArray(raw)) return map;
    for (const m of raw) {
      const labels = m.labels ?? {};
      const mount = labels.mountpoint ?? labels.mount ?? '';
      const device = labels.device ?? labels.dev ?? '';
      if (!mount && !device) continue;
      const key = `${mount}|${device}|${labels.fstype ?? ''}`;
      const row = map.get(key) ?? { mount: mount || '—', device: device || '—', fstype: labels.fstype ?? '—', values: {} };
      row.values[m.name] = m.value;
      map.set(key, row);
    }
    return map;
  }, [raw]);

  const find = (values: Record<string, number>, re: RegExp): number | undefined => {
    const hit = Object.entries(values).find(([k]) => re.test(k.toLowerCase()));
    return hit ? hit[1] : undefined;
  };

  const rows = Array.from(fsMap.values()).map((r) => {
    let pct = find(r.values, /used_percent|usage_percent|use_percent/);
    if (pct === undefined) {
      const size = find(r.values, /size_bytes$/);
      const avail = find(r.values, /avail_bytes$/);
      if (size && avail !== undefined && size > 0) pct = ((size - avail) / size) * 100;
    }
    return { ...r, pct };
  });
  const cols = Array.from(new Set(rows.flatMap((r) => Object.keys(r.values)))).sort();

  return (
    <div className="stack-md">
      {rows.length === 0 ? (
        <div className="card"><EmptyState icon={<HardDrive size={22} />} title="暂无可用的存储信息" description="指标快照（metrics_raw）中尚未包含挂载点或设备标签。主机在线并成功采集文件系统指标后，这里会显示挂载点、容量与使用率。" /></div>
      ) : (
        <>
          <div className="row between wrap">
            <div className="small muted">来自 metrics_raw 的最新文件系统快照 · 采样时间 {fmtDateTime(host.metrics_sampled_at)}</div>
            <span className="small muted">{rows.length} 个文件系统</span>
          </div>
          <div className="table-wrap">
            <table className="table" style={{ minWidth: 980 }}>
              <thead>
                <tr>
                  <th>挂载点</th>
                  <th>设备</th>
                  <th>类型</th>
                  <th>使用率</th>
                  {cols.map((c) => <th key={c} className="mono" style={{ textTransform: 'none', letterSpacing: 0 }}>{c}</th>)}
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={`${r.mount}-${r.device}`}>
                    <td className="strong mono">{r.mount}</td>
                    <td className="mono small breakable">{r.device}</td>
                    <td><span className="tag">{r.fstype}</span></td>
                    <td>{r.pct === undefined ? <span className="muted">—</span> : <Meter value={r.pct} width={84} />}</td>
                    {cols.map((c) => <td key={c} className="mono nowrap">{c in r.values ? fmtRawMetric(c, r.values[c]) : '—'}</td>)}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
      <div className="footnote" style={{ marginTop: 0 }}>使用率优先取服务端上报的百分比指标；若不存在，则用容量与可用空间估算（(size − avail) / size）。清理磁盘只能通过受控动作（磁盘清理预览）发起。</div>
    </div>
  );
}

// ======================= Logs =======================

const LOG_SOURCES = [
  { value: '', label: '全部来源' },
  { value: 'system', label: '系统日志' },
  { value: 'service', label: '服务日志（systemd unit）' },
  { value: 'container', label: '容器日志' },
];

function normalizeLogLine(l: LogLine | string): { time: string; level: 'err' | 'warn' | 'ok' | 'info' | ''; text: string; src: string } {
  if (typeof l === 'string') {
    const level = /\berror\b|失败/i.test(l) ? 'err' : /\bwarn/i.test(l) ? 'warn' : '';
    return { time: '', level, text: l, src: '' };
  }
  const timeRaw = l.ts ?? l.timestamp ?? l.time ?? '';
  const time = typeof timeRaw === 'string' && !isZeroTime(timeRaw) ? fmtTime(timeRaw) : '';
  const text = String(l.message ?? l.msg ?? l.text ?? JSON.stringify(l));
  const lv = String(l.level ?? l.severity ?? '').toLowerCase();
  const level: 'err' | 'warn' | 'ok' | 'info' | '' = lv.includes('err') || lv === 'fatal' ? 'err' : lv.includes('warn') ? 'warn' : lv === 'info' ? 'info' : /\berror\b|失败/i.test(text) ? 'err' : /\bwarn/i.test(text) ? 'warn' : '';
  const src = String(l.unit ?? l.source ?? l.service ?? l.container ?? '');
  return { time, level, text, src };
}

function LogsTab({ hostId, online }: { hostId: string; online: boolean }) {
  const { can } = useAuth();
  const allowed = can('logs.read');
  const [source, setSource] = useState('');
  const [unit, setUnit] = useState('');
  const [lines, setLines] = useState('200');
  const unitDebounced = useDebouncedValue(unit.trim(), 400);

  const q = useQuery({
    queryKey: ['host', 'logs', hostId, { source, unit: unitDebounced, lines }],
    queryFn: ({ signal }) => api.get<LogsResponse>(`/hosts/${encodeURIComponent(hostId)}/logs${buildQuery({ source: source || undefined, unit: unitDebounced || undefined, lines: Number(lines) })}`, { signal }),
    enabled: allowed,
    retry: false,
  });

  if (!allowed) {
    return <ErrorState error={new Error('当前账号缺少 logs.read 权限，无法读取主机日志。')} title="没有访问权限" />;
  }
  const data = q.data;
  const rawLines = data?.lines ?? data?.items ?? [];
  const normalized = rawLines.map(normalizeLogLine);

  return (
    <div className="stack-md">
      <div className="panel-card">
        <div className="row between wrap" style={{ marginBottom: 10 }}>
          <div>
            <h3 style={{ margin: 0 }}><FileText size={15} style={{ verticalAlign: -2 }} /> 只读日志</h3>
            <div className="form-note">日志通过 Agent 读取并在服务端脱敏；此面板不提供编辑、清空或写日志入口。</div>
          </div>
          <Btn size="sm" icon={<RefreshCw size={13} />} loading={q.isFetching} onClick={() => { void q.refetch(); }}>刷新日志</Btn>
        </div>
        <div className="inline-controls">
          <Field label="日志来源" htmlFor="log-source">
            <select id="log-source" className="input" value={source} onChange={(e) => setSource(e.target.value)}>
              {LOG_SOURCES.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
            </select>
          </Field>
          <Field label="服务单元（可选）" htmlFor="log-unit" hint="例如 nginx.service；仅 source=service 时生效">
            <input id="log-unit" className="input mono" value={unit} onChange={(e) => setUnit(e.target.value)} placeholder="nginx.service" disabled={source !== '' && source !== 'service'} />
          </Field>
          <Field label="最近行数" htmlFor="log-lines">
            <select id="log-lines" className="input" value={lines} onChange={(e) => setLines(e.target.value)}>
              {['50', '100', '200', '500'].map((n) => <option key={n} value={n}>{n} 行</option>)}
            </select>
          </Field>
        </div>
        {!online ? <div className="form-note mt8" style={{ color: '#b45309' }}>主机当前离线：日志可能来自最后一次采集快照或读取失败，以接口返回为准。</div> : null}
      </div>

      {q.error ? (
        <ErrorState error={q.error} onRetry={() => { void q.refetch(); }} />
      ) : q.isLoading ? (
        <Skeleton variant="table" lines={8} />
      ) : data?.available === false ? (
        <div className="card"><EmptyState icon={<FileText size={22} />} title="日志暂不可用" description={data.message || 'Agent 未返回日志：可能主机离线、未开启 logs.read 能力，或未配置 journald 读取权限。'} action={<Btn size="sm" onClick={() => { void q.refetch(); }}>重试</Btn>} /></div>
      ) : normalized.length === 0 ? (
        <div className="card"><EmptyState icon={<FileText size={22} />} title="暂无日志" description="当前来源与筛选条件下没有返回日志行。可以尝试切换来源、清空服务单元或增大行数。" /></div>
      ) : (
        <div>
          <pre className="log-box" style={{ maxHeight: 520, whiteSpace: 'pre-wrap', wordBreak: 'break-word', margin: 0 }} aria-label="主机日志">
            {normalized.map((l, i) => (
              <div key={i}>
                {l.time ? <span className="t">{l.time} </span> : null}
                {l.src ? <span className="info">[{l.src}] </span> : null}
                {l.level ? <span className={l.level}>{l.level === 'err' ? 'ERROR' : l.level === 'warn' ? 'WARN' : l.level.toUpperCase()} </span> : null}
                {l.text}
              </div>
            ))}
          </pre>
          <div className="form-note mt8">
            共 {normalized.length} 行{data?.truncated ? '（已截断，仅显示部分日志）' : ''}{data?.stale ? ' · 快照已过期' : ''}。日志内容来自目标主机，不可信且仅供排障参考，不会作为指令执行。
          </div>
        </div>
      )}
    </div>
  );
}

// ======================= Security placeholder =======================

function SecurityTab() {
  return (
    <div className="card">
      <EmptyState
        icon={<ShieldAlert size={22} />}
        title="安全基线（M3 规划）"
        description="主机安全基线扫描、合规检查与修复不在当前版本启用范围。本页仅保留占位说明，不提供任何绕过入口、脚本上传或直接命令执行能力。"
      />
    </div>
  );
}

// ======================= Page =======================

export default function HostDetailPage() {
  const { id = '' } = useParams<{ id: string }>();
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const toast = useToast();
  const { can, readOnly } = useAuth();

  const canManage = can('hosts.manage');
  const canTerminal = can('terminal.use');

  const tabParam = searchParams.get('tab') as DetailTab | null;
  const tab: DetailTab = tabParam && (TAB_KEYS as readonly string[]).includes(tabParam) ? tabParam : 'overview';
  const setTab = (key: string) => {
    const next = new URLSearchParams(searchParams);
    if (key === 'overview') next.delete('tab');
    else next.set('tab', key);
    setSearchParams(next, { replace: true });
  };

  const detailQuery = useQuery({
    queryKey: ['host', 'detail', id],
    queryFn: ({ signal }) => api.get<HostDetail>(`/hosts/${encodeURIComponent(id)}`, { signal }),
    enabled: !!id,
    refetchInterval: 15_000,
  });
  const host = detailQuery.data;
  const online = host?.status === 'online';
  const offline = host?.status === 'offline';
  const manageable = host && (host.status === 'online' || host.status === 'offline');

  // capability change
  const [capTarget, setCapTarget] = useState<{ name: string; next: boolean } | null>(null);
  const [capBusy, setCapBusy] = useState(false);
  const [capError, setCapError] = useState<string | null>(null);

  // maintenance & revoke & edit
  const [maintOpen, setMaintOpen] = useState(false);
  const [maintMinutes, setMaintMinutes] = useState('60');
  const [maintReason, setMaintReason] = useState('');
  const [maintAck, setMaintAck] = useState(false);
  const [maintBusy, setMaintBusy] = useState(false);
  const [maintError, setMaintError] = useState<string | null>(null);

  const [revokeOpen, setRevokeOpen] = useState(false);
  const [revokeBusy, setRevokeBusy] = useState(false);
  const [revokeError, setRevokeError] = useState<string | null>(null);

  const [editOpen, setEditOpen] = useState(false);
  const [editDisplay, setEditDisplay] = useState('');
  const [editRole, setEditRole] = useState('');
  const [editGroup, setEditGroup] = useState('');
  const [editEnv, setEditEnv] = useState('');
  const [editNote, setEditNote] = useState('');
  const [editBusy, setEditBusy] = useState(false);
  const [editError, setEditError] = useState<string | null>(null);

  const [actionReq, setActionReq] = useState<HostActionRequest | null>(null);

  const groupsQuery = useQuery({
    queryKey: ['host-groups'],
    queryFn: ({ signal }) => api.get<{ items: HostGroup[] }>('/host-groups', { signal }),
    enabled: editOpen && canManage,
    staleTime: 60_000,
  });

  useEffect(() => {
    document.title = `${host?.display_name || host?.name || '主机详情'} · MicroOps 微管`;
  }, [host?.display_name, host?.name]);

  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ['host', 'detail', id] });
    qc.invalidateQueries({ queryKey: ['hosts'] });
    qc.invalidateQueries({ queryKey: ['dashboard'] });
  };

  const openEdit = () => {
    if (!host) return;
    setEditDisplay(host.display_name || '');
    setEditRole(host.role || '');
    setEditGroup(host.group_id || '');
    setEditEnv(host.env || '');
    setEditNote(host.note || '');
    setEditError(null);
    setEditOpen(true);
  };

  const submitEdit = async () => {
    if (!host) return;
    if (editEnv.trim().length > 24) { setEditError('环境名称过长（最多 24 个字符）'); return; }
    setEditBusy(true);
    setEditError(null);
    try {
      await api.patch(`/hosts/${encodeURIComponent(host.id)}`, {
        display_name: editDisplay.trim(),
        role: editRole.trim(),
        group_id: editGroup,
        env: editEnv.trim(),
        note: editNote.trim(),
      });
      toast('ok', '主机信息已更新', '变更已写入审计');
      setEditOpen(false);
      invalidate();
      qc.invalidateQueries({ queryKey: ['host-groups'] });
    } catch (err) {
      setEditError(errorMessage(err));
    } finally {
      setEditBusy(false);
    }
  };

  const submitCap = async () => {
    if (!capTarget || !host) return;
    setCapBusy(true);
    setCapError(null);
    try {
      await api.patch(`/hosts/${encodeURIComponent(host.id)}/capabilities`, { capabilities: { [capTarget.name]: capTarget.next } });
      toast('ok', capTarget.next ? '能力已开启' : '能力已关闭', `${capLabel(capTarget.name)} · 变更已写入审计`);
      setCapTarget(null);
      invalidate();
    } catch (err) {
      setCapError(errorMessage(err));
    } finally {
      setCapBusy(false);
    }
  };

  const submitMaintenance = async () => {
    if (!host) return;
    const minutes = Number(maintMinutes);
    if (!Number.isFinite(minutes) || !Number.isInteger(minutes) || minutes < 1 || minutes > 1440) {
      setMaintError('维护时长需为 1-1440 分钟的整数。');
      return;
    }
    if (!maintReason.trim()) { setMaintError('请填写操作原因。'); return; }
    if (!maintAck) { setMaintError('请勾选确认。'); return; }
    setMaintBusy(true);
    setMaintError(null);
    try {
      await api.post(`/hosts/${encodeURIComponent(host.id)}/maintenance`, { minutes, reason: maintReason.trim() });
      toast('ok', '已设置维护模式', `${host.name} 在 ${minutes} 分钟内静默告警与自动动作`);
      setMaintOpen(false);
      invalidate();
    } catch (err) {
      setMaintError(errorMessage(err));
    } finally {
      setMaintBusy(false);
    }
  };

  const submitRevoke = async () => {
    if (!host) return;
    setRevokeBusy(true);
    setRevokeError(null);
    try {
      await api.post(`/hosts/${encodeURIComponent(host.id)}/revoke`);
      toast('ok', '主机已吊销', 'Agent 证书已吊销，后续连接会被拒绝');
      setRevokeOpen(false);
      qc.invalidateQueries({ queryKey: ['hosts'] });
      qc.invalidateQueries({ queryKey: ['dashboard'] });
      qc.removeQueries({ queryKey: ['host', 'detail', id] });
      navigate('/hosts', { replace: true });
    } catch (err) {
      setRevokeError(errorMessage(err));
    } finally {
      setRevokeBusy(false);
    }
  };

  if (detailQuery.isLoading) {
    return (
      <div>
        <div className="detail-hero">
          <div style={{ flex: 1 }}>
            <Skeleton lines={1} />
            <div style={{ height: 28, width: '36%', margin: '6px 0 10px' }} className="skeleton" />
            <Skeleton lines={2} />
          </div>
        </div>
        <Skeleton variant="kpis" lines={4} />
        <div className="mt16"><Skeleton variant="cards" lines={2} /></div>
      </div>
    );
  }

  if (detailQuery.error || !host) {
    return (
      <div>
        <Link to="/hosts" className="btn sm mb12"><ArrowLeft size={14} /> 返回主机列表</Link>
        <ErrorState error={detailQuery.error ?? new Error('未获取到主机详情')} onRetry={() => { void detailQuery.refetch(); }} />
      </div>
    );
  }

  const meta = hostStatusMeta(host.status, host.maintenance_until);
  const caps = host.capabilities ?? {};
  const inMaintenance = host.status === 'online' && !isZeroTime(host.maintenance_until) && new Date(host.maintenance_until as string).getTime() > Date.now();
  const makesSenseCap = online;
  const sshDisabledReason = !online ? '主机离线，Web SSH 已禁用' : !isCapOn(caps, 'terminal') ? '未开启 terminal 能力，请先在概览中由管理员开启' : !canTerminal ? '当前账号缺少 terminal.use 权限' : '';

  return (
    <div>
      <div className="mb8">
        <Link to="/hosts" className="btn sm ghost"><ArrowLeft size={14} /> 返回主机列表</Link>
      </div>

      <PageHeader
        title={host.display_name || host.name}
        meta={(
          <>
            <span className="tag blue">主机详情</span>
            <span className="pid mono">{host.id}</span>
            {readOnly ? <span className="tag">只读成员</span> : null}
          </>
        )}
        description={(
          <span className="dh-sub" style={{ display: 'flex', flexWrap: 'wrap', gap: '4px 12px', alignItems: 'center' }}>
            <Pill tone={meta.tone} dot>{meta.label}</Pill>
            <span>{host.role || '未设置角色'}</span>
            <span>·</span>
            <span>{host.group_name || '未分组'} / {host.env || '—'}</span>
            <span>·</span>
            <span className="mono">{(host.ip_list ?? []).join(', ') || '无 IP'}</span>
            <span>·</span>
            <span>心跳 {fmtRelative(host.last_heartbeat_at || host.last_seen_at)}</span>
            <span>·</span>
            <span>最后拉取 {host.last_scrape_at ? `${fmtRelative(host.last_scrape_at)} ${host.last_scrape_ok === false ? '（失败）' : host.last_scrape_ok === true ? '（正常）' : ''}` : '—'}</span>
          </span>
        )}
        actions={(
          <>
            {canManage ? <Btn icon={<Pencil size={14} />} onClick={openEdit}>编辑信息</Btn> : null}
            {canManage ? (
              <Btn
                icon={<Wrench size={14} />}
                disabled={!online}
                title={online ? (inMaintenance ? `维护模式至 ${fmtDateTime(host.maintenance_until)}，可重新设置` : '设置维护模式') : '仅在线主机可设置维护模式'}
                onClick={() => { setMaintMinutes('60'); setMaintReason(''); setMaintAck(false); setMaintError(null); setMaintOpen(true); }}
              >
                维护模式
              </Btn>
            ) : null}
            {canTerminal ? (
              <Btn
                icon={<SquareTerminal size={14} />}
                disabled={!!sshDisabledReason}
                title={sshDisabledReason || '打开 Web SSH 门禁表单'}
                onClick={() => navigate(`/ssh${buildQuery({ host: host.id })}`)}
              >
                Web SSH
              </Btn>
            ) : null}
            {canManage && manageable ? (
              <Btn danger icon={<ShieldAlert size={14} />} onClick={() => { setRevokeError(null); setRevokeOpen(true); }}>吊销主机</Btn>
            ) : null}
          </>
        )}
      />

      {offline ? (
        <div className="warn-banner red">
          <WifiOff size={16} />
          <div>
            <b>主机离线。</b> 页面展示的是最后一次采集的快照（指标、服务、进程与端口可能已过期）。为避免对不可达主机下发操作，<b>Web SSH、服务重启、结束进程、能力开关等运行态写操作已禁用</b>；仍可查看数据、编辑资产信息或吊销主机。请检查目标主机 Agent 服务、网络与证书状态。
          </div>
        </div>
      ) : host.status === 'pending' ? (
        <div className="warn-banner">
          <AlertTriangle size={16} />
          <div>该主机处于<b>待批准</b>状态：不采集指标、不可读取日志、不能执行任何动作。请前往主机列表批准或拒绝该接入申请。</div>
        </div>
      ) : host.status === 'rejected' ? (
        <div className="warn-banner gray"><Info size={16} /><div>该主机的接入申请已被拒绝，仅保留历史记录；如需重新接入请重新生成令牌并注册。</div></div>
      ) : host.status === 'revoked' ? (
        <div className="warn-banner gray"><Info size={16} /><div>该主机已被吊销，Agent 证书已失效，仅保留历史记录。</div></div>
      ) : null}

      {inMaintenance ? (
        <div className="warn-banner blue"><Wrench size={16} /><div>该主机处于维护模式，预计至 <b>{fmtDateTime(host.maintenance_until)}</b> 结束；期间告警与自动动作会按平台策略静默或跳过。</div></div>
      ) : null}

      <Tabs items={TAB_ITEMS} value={tab} onChange={setTab} />

      {tab === 'overview' ? (
        <OverviewTab
          host={host}
          canManage={canManage}
          online={!!makesSenseCap}
          onToggleCap={(name, next) => { setCapError(null); setCapTarget({ name, next }); }}
        />
      ) : null}
      {tab === 'metrics' ? <MetricsTab hostId={host.id} isOnline={!!online} /> : null}
      {tab === 'services' ? <ServicesTab host={host} online={!!online} onAction={setActionReq} /> : null}
      {tab === 'containers' ? <ContainersTab hostId={host.id} /> : null}
      {tab === 'network' ? <HostNetworkTab hostId={host.id} online={!!online} /> : null}
      {tab === 'processes' ? <ProcessesTab host={host} online={!!online} onAction={setActionReq} /> : null}
      {tab === 'storage' ? <StorageTab host={host} /> : null}
      {tab === 'logs' ? <LogsTab hostId={host.id} online={!!online} /> : null}
      {tab === 'security' ? <SecurityTab /> : null}

      {/* Capability change confirmation */}
      <ConfirmModal
        open={!!capTarget}
        onClose={() => { if (!capBusy) setCapTarget(null); }}
        onConfirm={() => { void submitCap(); }}
        title={`${capTarget?.next ? '开启' : '关闭'}主机能力 · ${capTarget ? capLabel(capTarget.name) : ''}`}
        description={capTarget?.next
          ? '开启后，Agent 与服务端将允许该能力对应的操作。请确认业务需要并了解其安全影响。'
          : '关闭后，依赖该能力的页面读取与受控动作将不可用，直到重新开启。'}
        confirmLabel={capTarget?.next ? '确认开启能力' : '确认关闭能力'}
        danger={!capTarget?.next}
        busy={capBusy}
        reasonRequired={false}
        ackRequired
        ackLabel={`我确认${capTarget?.next ? '开启' : '关闭'}主机 ${host.name} 的「${capTarget ? capLabel(capTarget.name) : ''}」能力`}
        error={capError}
      >
        <div className="confirm-facts">
          <span>主机：<b>{host.name}</b></span>
          <span>能力标识：<span className="mono">{capTarget?.name}</span></span>
          <span>当前状态：{capTarget && isCapOn(caps, capTarget.name) ? '已开启' : '已关闭'}</span>
        </div>
        {capTarget ? (
          <div className="muted-box" style={{ marginBottom: 10 }}>{HOST_CAPABILITIES.find((c) => c.name === capTarget.name)?.description}</div>
        ) : null}
      </ConfirmModal>

      {/* Maintenance confirmation */}
      <ConfirmModal
        open={maintOpen}
        onClose={() => { if (!maintBusy) setMaintOpen(false); }}
        onConfirm={() => { void submitMaintenance(); }}
        title={`设置维护模式 · ${host.name}`}
        description="维护模式期间该主机标记为「维护中」，告警与需要主机响应的动作会按平台策略静默或跳过。请确认维护窗口与原因。"
        confirmLabel="设置维护模式"
        busy={maintBusy}
        confirmDisabled={!maintAck || !maintReason.trim()}
        ackRequired
        ackLabel={`我确认对 ${host.name} 设置维护模式，并已知悉期间可能静默告警`}
        error={maintError}
      >
        <div className="confirm-facts">
          <span>主机：<b>{host.name}</b></span>
          <span>状态：{meta.label}</span>
          <span>IP：<span className="mono">{(host.ip_list ?? []).join(', ') || '—'}</span></span>
        </div>
        <Field label="维护时长（分钟）" required htmlFor="hd-maint-minutes" hint="1 – 1440 分钟（最长 24 小时）">
          <input id="hd-maint-minutes" className="input" type="number" min={1} max={1440} value={maintMinutes} onChange={(e) => setMaintMinutes(e.target.value)} disabled={maintBusy} />
        </Field>
        <Field label="操作原因（必填，写入审计）" required htmlFor="hd-maint-reason">
          <textarea id="hd-maint-reason" className="input" rows={2} maxLength={512} value={maintReason} onChange={(e) => setMaintReason(e.target.value)} placeholder="例如：计划内内核升级 / 硬件更换" disabled={maintBusy} />
        </Field>
      </ConfirmModal>

      {/* Revoke confirmation */}
      <ConfirmModal
        open={revokeOpen}
        onClose={() => { if (!revokeBusy) setRevokeOpen(false); }}
        onConfirm={() => { void submitRevoke(); }}
        title={`吊销主机 · ${host.name}`}
        description="吊销会立即使该主机的 Agent 证书失效并断开现有连接；主机将进入已吊销状态，不再接受该 Agent 的任何上报或动作回执。此操作不可撤销，如需重新纳管必须重新生成令牌并注册。"
        confirmLabel="确认吊销主机"
        danger
        busy={revokeBusy}
        reasonRequired={false}
        ackRequired
        ackLabel={`我确认吊销 ${host.name}（${(host.ip_list ?? []).join(', ') || '无 IP'}），并理解该操作不可撤销`}
        error={revokeError}
      >
        <div className="confirm-facts">
          <span>主机：<b>{host.name}</b></span>
          <span>状态：{meta.label}</span>
          <span>Agent：{host.agent_version || '—'}</span>
        </div>
        {offline ? <div className="form-note mb8">该主机当前离线，吊销仍会立即吊销其证书，防止其恢复网络后继续上报。</div> : null}
      </ConfirmModal>

      {/* Edit metadata */}
      <ConfirmModal
        open={editOpen}
        onClose={() => { if (!editBusy) setEditOpen(false); }}
        onConfirm={() => { void submitEdit(); }}
        title={`编辑主机信息 · ${host.name}`}
        description="仅修改控制面中的资产元数据（名称、角色、分组、环境与备注），不会向主机下发命令或改变其运行状态。修改会写入审计。"
        confirmLabel="保存修改"
        busy={editBusy}
        reasonRequired={false}
        ackRequired={false}
        error={editError}
        width="normal"
      >
        <div className="form-grid">
          <Field label="显示名称" htmlFor="edit-display">
            <input id="edit-display" className="input" value={editDisplay} onChange={(e) => setEditDisplay(e.target.value)} maxLength={128} disabled={editBusy} />
          </Field>
          <Field label="角色" htmlFor="edit-role" hint="例如 Web 节点 / 数据库主库 / 边缘代理">
            <input id="edit-role" className="input" value={editRole} onChange={(e) => setEditRole(e.target.value)} maxLength={128} disabled={editBusy} />
          </Field>
          <Field label="分组" htmlFor="edit-group">
            <select id="edit-group" className="input" value={editGroup} onChange={(e) => setEditGroup(e.target.value)} disabled={editBusy}>
              <option value="">不指定分组</option>
              {(groupsQuery.data?.items ?? []).map((g) => <option key={g.id} value={g.id}>{g.name}{g.env ? ` · ${g.env}` : ''}</option>)}
            </select>
          </Field>
          <Field label="环境" htmlFor="edit-env" hint="最多 24 个字符，例如 prod / staging">
            <input id="edit-env" className="input" value={editEnv} onChange={(e) => setEditEnv(e.target.value)} maxLength={24} disabled={editBusy} />
          </Field>
          <div className="full">
            <Field label="备注" htmlFor="edit-note" hint="最多 512 个字符">
              <textarea id="edit-note" className="input" rows={2} maxLength={512} value={editNote} onChange={(e) => setEditNote(e.target.value)} disabled={editBusy} />
            </Field>
          </div>
        </div>
        {groupsQuery.error ? <div className="form-note" style={{ color: '#b45309' }}>分组列表加载失败：{errorMessage(groupsQuery.error)}</div> : null}
      </ConfirmModal>

      {actionReq ? (
        <ActionPreviewModal
          open={!!actionReq}
          onClose={() => setActionReq(null)}
          onDone={(jobId) => { setActionReq(null); navigate(`/jobs${buildQuery({ job: jobId })}`); }}
          actionType={actionReq.actionType}
          targets={[host.id]}
          params={actionReq.params}
          title={actionReq.title}
          description={actionReq.description}
          targetLabels={{ [host.id]: `${host.name}（${host.status}）` }}
        />
      ) : null}
    </div>
  );
}
