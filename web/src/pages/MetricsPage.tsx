import { useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  CalendarRange,
  Clock3,
  Database,
  Download,
  Gauge,
  Info,
  RefreshCw,
  Search,
  Server,
  Trash2,
  X,
} from 'lucide-react';
import { api, buildQuery, errorMessage, requestBlob } from '../api/client';
import type {
  MetricCatalogItem,
  MetricCatalogResponse,
  MetricHostOption,
  MetricsExploreResponse,
} from '../types';
import { fmtDateTime } from '../lib/format';
import { useAuth } from '../hooks/useAuth';
import {
  Btn,
  EmptyState,
  ErrorState,
  InlineNotice,
  KpiCard,
  PageHeader,
  Skeleton,
} from '../components/ui';
import { LineChart } from '../components/charts';

const RANGE_OPTIONS = [
  { value: '1h', label: '1 小时' },
  { value: '6h', label: '6 小时' },
  { value: '24h', label: '24 小时' },
  { value: '7d', label: '7 天' },
  { value: '30d', label: '30 天' },
  { value: '90d', label: '90 天（3 个月）' },
  { value: '180d', label: '180 天（6 个月）' },
  { value: '365d', label: '365 天（1 年）' },
  { value: 'custom', label: '自定义时间范围' },
];

const CATEGORY_LABELS: Record<string, string> = {
  cpu: 'CPU / 负载',
  memory: '内存 / Swap',
  disk: '磁盘 I/O',
  filesystem: '文件系统',
  network: '网络 / TCP',
  system: '系统内核',
  agent: 'Agent',
};

const DEFAULT_METRICS = ['cpu_percent', 'memory_percent', 'disk_percent', 'net_rx_bps'];
const MAX_PANELS = 6;
const LIVE_RANGES = ['1h', '6h', '24h'];

function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

function toLocalInput(d: Date): string {
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}T${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
}

function isoToLocalInput(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '' : toLocalInput(d);
}

function defaultCustomFrom(): string {
  return toLocalInput(new Date(Date.now() - 7 * 24 * 3600 * 1000));
}

function defaultCustomTo(): string {
  return toLocalInput(new Date());
}

function fmtStep(sec: number): string {
  if (sec < 60) return `${sec} 秒`;
  if (sec < 3600) return `${sec / 60} 分钟`;
  if (sec < 86400) return `${(sec / 3600).toFixed(sec % 3600 === 0 ? 0 : 1)} 小时`;
  return `${(sec / 86400).toFixed(sec % 86400 === 0 ? 0 : 1)} 天`;
}

function backendLabel(backend?: string): string {
  if (backend === 'prometheus') return 'Prometheus';
  if (backend === 'victoriametrics') return 'VictoriaMetrics';
  return backend || '指标存储';
}

function labelsText(labels?: Record<string, string>): string {
  if (!labels) return '';
  return Object.entries(labels).map(([k, v]) => `${k}=${v}`).join(' · ');
}

function seriesLabel(s: { host_name: string; labels?: Record<string, string> }): string {
  const extra = labelsText(s.labels);
  return extra ? `${s.host_name || '未知主机'} · ${extra}` : (s.host_name || '未知主机');
}

function fmtStat(v: number | null | undefined, unit: string): string {
  if (v === null || v === undefined || !Number.isFinite(v)) return '—';
  if (unit === '%') return `${v.toFixed(1)}%`;
  if (unit === 'B/s') {
    const abs = Math.abs(v);
    if (abs >= 1024 ** 3) return `${(v / 1024 ** 3).toFixed(2)} GiB/s`;
    if (abs >= 1024 ** 2) return `${(v / 1024 ** 2).toFixed(2)} MiB/s`;
    if (abs >= 1024) return `${(v / 1024).toFixed(1)} KiB/s`;
    return `${v.toFixed(1)} B/s`;
  }
  if (unit === 'bytes') {
    const abs = Math.abs(v);
    if (abs >= 1024 ** 4) return `${(v / 1024 ** 4).toFixed(2)} TiB`;
    if (abs >= 1024 ** 3) return `${(v / 1024 ** 3).toFixed(2)} GiB`;
    if (abs >= 1024 ** 2) return `${(v / 1024 ** 2).toFixed(2)} MiB`;
    if (abs >= 1024) return `${(v / 1024).toFixed(1)} KiB`;
    return `${v.toFixed(0)} B`;
  }
  if (Math.abs(v) >= 1000) return v.toLocaleString('zh-CN', { maximumFractionDigits: 1 });
  if (Math.abs(v) < 1 && v !== 0) return v.toFixed(3);
  return v.toFixed(2);
}

type ExploreParams = Record<string, string | number | undefined>;

interface MetricPanelProps {
  metricKey: string;
  def?: MetricCatalogItem;
  hostIds: string[];
  rangeKey: string;
  from: string;
  to: string;
  refreshNonce: number;
  canRemove: boolean;
  onRemove: () => void;
}

function MetricPanel({ metricKey, def, hostIds, rangeKey, from, to, refreshNonce, canRemove, onRemove }: MetricPanelProps) {
  const ready = rangeKey !== 'custom' || (!!from && !!to);
  const params: ExploreParams = { metric: metricKey, max_points: 600, max_series: 30 };
  if (hostIds.length > 0) params.host_id = hostIds.join(',');
  if (rangeKey === 'custom') {
    params.from = from;
    params.to = to;
  } else {
    params.range = rangeKey;
  }
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState('');

  const q = useQuery<MetricsExploreResponse>({
    queryKey: ['metrics', 'explore', metricKey, hostIds.join(','), rangeKey, from, to, refreshNonce],
    queryFn: ({ signal }) => api.get<MetricsExploreResponse>(`/metrics/explore${buildQuery(params)}`, { signal }),
    enabled: ready,
    retry: false,
    refetchInterval: LIVE_RANGES.includes(rangeKey) ? 30_000 : false,
  });

  const data = q.data;
  const chartSeries = useMemo(() => (data?.series ?? []).map((s) => ({
    name: seriesLabel(s),
    labels: s.labels,
    points: s.points,
  })), [data]);

  const exportCsv = async () => {
    setExportError('');
    setExporting(true);
    try {
      const blob = await requestBlob(`/metrics/explore${buildQuery({ ...params, format: 'csv' })}`);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `micromgr_${metricKey}_${rangeKey}.csv`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setExportError(errorMessage(err));
    } finally {
      setExporting(false);
    }
  };

  const unit = data?.unit ?? def?.unit ?? '';
  const fixedRange: [number, number] | undefined = unit === '%' ? [0, 100] : undefined;
  const timelineRange = ['24h', '7d'].includes(rangeKey) ? rangeKey : '24h';
  const timelineHref = hostIds.length === 1
    ? `/timeline${buildQuery({ host_id: hostIds[0], range: timelineRange, metric: metricKey })}`
    : '';

  return (
    <div className="panel-card metrics-panel" data-metric={metricKey}>
      <div className="metrics-panel-head">
        <div style={{ minWidth: 0 }}>
          <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
            <h3 style={{ margin: 0 }}>{def?.title || metricKey}</h3>
            <span className={`tag ${def?.kind === 'counter' ? 'violet' : 'blue'}`}>
              {def?.kind === 'counter' ? '计数器 · 速率' : '瞬时值'}
            </span>
            {def?.category ? <span className="tag">{CATEGORY_LABELS[def.category] || def.category}</span> : null}
          </div>
          <div className="small muted mono" style={{ marginTop: 3 }}>{def?.name || metricKey}</div>
        </div>
        <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
          {timelineHref ? (
            <Link className="btn sm" to={timelineHref} title="打开该主机的统一时间线并叠加此指标">
              <Activity size={13} /> 时间线排查
            </Link>
          ) : null}
          <Btn
            size="sm"
            icon={<Download size={13} />}
            loading={exporting}
            disabled={!data || data.series.length === 0}
            onClick={() => { void exportCsv(); }}
          >
            CSV
          </Btn>
          {canRemove ? (
            <Btn size="sm" icon={<Trash2 size={13} />} onClick={onRemove} title="移除该图表">
              移除
            </Btn>
          ) : null}
        </div>
      </div>

      {!ready ? (
        <div className="form-note mt8">请选择自定义起止时间并点击「应用时间范围」。</div>
      ) : q.isLoading ? (
        <div className="mt8"><Skeleton variant="cards" lines={1} /></div>
      ) : q.error ? (
        <div className="mt8"><ErrorState error={q.error} onRetry={() => { void q.refetch(); }} compact /></div>
      ) : !data ? (
        <div className="mt8"><EmptyState title="暂无响应" description="指标探索接口没有返回数据。" /></div>
      ) : (
        <>
          <div className="metrics-panel-meta">
            <span><Clock3 size={11} style={{ verticalAlign: -1 }} /> {fmtDateTime(data.from)} → {fmtDateTime(data.to)}</span>
            <span>步长 {fmtStep(data.step_seconds)}</span>
            <span>序列 {data.series.length}/{data.series_total}</span>
            <span>查询 {data.query_ms.toFixed(0)} ms</span>
            <span>后端 {backendLabel(data.backend)}</span>
            {data.rate_window ? <span>速率窗口 {data.rate_window}</span> : null}
            {q.isFetching ? <span>正在刷新…</span> : null}
          </div>
          {data.truncated ? (
            <InlineNotice tone="amber" icon={<Info size={14} />}>
              匹配到 {data.series_total} 条序列，超过上限 {data.max_series} 条，当前仅展示前 {data.series.length} 条。请缩小主机范围或时间窗口以获得更完整的数据。
            </InlineNotice>
          ) : null}
          {exportError ? <div className="form-note" style={{ color: '#b91c1c' }}>CSV 导出失败：{exportError}</div> : null}
          {data.series.length === 0 ? (
            <div className="mt8">
              <EmptyState
                icon={<Activity size={22} />}
                title="所选条件下暂无指标数据"
                description="请确认主机在线且采集成功，或调整主机与时间范围。超过指标存储保留周期的数据无法恢复。"
              />
            </div>
          ) : (
            <>
              <div className="mt8">
                <LineChart
                  series={chartSeries}
                  unit={data.unit}
                  height={236}
                  fixedRange={fixedRange}
                  emptyText="所选时间范围内暂无指标点位"
                />
              </div>
              <details className="metrics-series-detail">
                <summary>序列统计（{data.series.length} 条）</summary>
                <div className="table-wrap metrics-series-table-wrap">
                  <table className="table" style={{ minWidth: 720 }}>
                    <thead>
                      <tr>
                        <th>主机</th>
                        <th>标签</th>
                        <th>最新</th>
                        <th>最小</th>
                        <th>平均</th>
                        <th>最大</th>
                        <th>点数</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.series.map((s) => (
                        <tr key={s.key}>
                          <td className="strong">{s.host_name || s.host_id || '—'}</td>
                          <td className="mono small">{labelsText(s.labels) || '—'}</td>
                          <td className="mono nowrap">{fmtStat(s.stats.last, data.unit)}</td>
                          <td className="mono nowrap">{fmtStat(s.stats.min, data.unit)}</td>
                          <td className="mono nowrap">{fmtStat(s.stats.avg, data.unit)}</td>
                          <td className="mono nowrap">{fmtStat(s.stats.max, data.unit)}</td>
                          <td className="mono nowrap">{s.stats.count}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </details>
            </>
          )}
          <div className="form-note mt8">
            只读 PromQL（服务端固定模板）：<span className="mono breakable">{data.query}</span>
            {data.metric.kind === 'counter' ? ' · 计数器在图中按速率（rate）展示' : ''}
          </div>
        </>
      )}
    </div>
  );
}

export default function MetricsPage() {
  const { can } = useAuth();
  const allowed = can('metrics.read');
  const [searchParams, setSearchParams] = useSearchParams();
  const [catalogSearch, setCatalogSearch] = useState('');
  const [category, setCategory] = useState('');
  const [hostSearch, setHostSearch] = useState('');
  const [refreshNonce, setRefreshNonce] = useState(0);
  const [customFrom, setCustomFrom] = useState(() => isoToLocalInput(searchParams.get('from') ?? '') || defaultCustomFrom());
  const [customTo, setCustomTo] = useState(() => isoToLocalInput(searchParams.get('to') ?? '') || defaultCustomTo());
  const [customError, setCustomError] = useState('');

  const catalogQuery = useQuery<MetricCatalogResponse>({
    queryKey: ['metrics', 'catalog'],
    queryFn: ({ signal }) => api.get<MetricCatalogResponse>('/metrics/catalog', { signal }),
    enabled: allowed,
    staleTime: 300_000,
    retry: false,
  });
  const hostsQuery = useQuery<{ items: MetricHostOption[] }>({
    queryKey: ['metrics', 'host-options'],
    queryFn: ({ signal }) => api.get<{ items: MetricHostOption[] }>('/metrics/hosts', { signal }),
    enabled: allowed,
    staleTime: 60_000,
    retry: false,
  });

  const fromParam = searchParams.get('from') ?? '';
  const toParam = searchParams.get('to') ?? '';
  useEffect(() => {
    if (fromParam) setCustomFrom(isoToLocalInput(fromParam));
    if (toParam) setCustomTo(isoToLocalInput(toParam));
  }, [fromParam, toParam]);

  const catalog = catalogQuery.data;
  const defsByKey = useMemo(() => {
    const m = new Map<string, MetricCatalogItem>();
    for (const d of catalog?.items ?? []) m.set(d.key, d);
    return m;
  }, [catalog]);

  const rawRange = searchParams.get('range') ?? '24h';
  const rangeKey = RANGE_OPTIONS.some((r) => r.value === rawRange) ? rawRange : '24h';

  const metricKeys = useMemo(() => {
    const raw = (searchParams.get('metrics') ?? DEFAULT_METRICS.join(','))
      .split(',').map((s) => s.trim()).filter(Boolean);
    const seen = new Set<string>();
    const deduped: string[] = [];
    for (const k of raw) {
      if (seen.has(k)) continue;
      seen.add(k);
      deduped.push(k);
    }
    let out = deduped.slice(0, MAX_PANELS);
    if (catalog) {
      const valid = out.filter((k) => defsByKey.has(k));
      if (valid.length === 0) {
        return DEFAULT_METRICS.filter((k) => defsByKey.has(k)).slice(0, 4);
      }
      out = valid;
    }
    return out;
  }, [searchParams, catalog, defsByKey]);

  const hostIds = useMemo(() => {
    const raw = (searchParams.get('hosts') ?? '').split(',').map((s) => s.trim()).filter(Boolean);
    return Array.from(new Set(raw));
  }, [searchParams]);

  const hosts = hostsQuery.data?.items ?? [];
  const hostsById = useMemo(() => {
    const m = new Map<string, MetricHostOption>();
    for (const h of hosts) m.set(h.id, h);
    return m;
  }, [hosts]);

  const updateParams = (patch: Record<string, string | undefined>) => {
    const next = new URLSearchParams(searchParams);
    for (const [k, v] of Object.entries(patch)) {
      if (v === undefined || v === '') next.delete(k);
      else next.set(k, v);
    }
    setSearchParams(next, { replace: true });
  };

  const onRangeChange = (value: string) => {
    setCustomError('');
    if (value === 'custom') {
      const nowTo = defaultCustomTo();
      const nowFrom = defaultCustomFrom();
      setCustomFrom((prev) => (fromParam ? prev : nowFrom));
      setCustomTo((prev) => (toParam ? prev : nowTo));
      const fromIso = fromParam || new Date(nowFrom).toISOString();
      const toIso = toParam || new Date(nowTo).toISOString();
      updateParams({ range: 'custom', from: fromIso, to: toIso });
      return;
    }
    updateParams({ range: value === '24h' ? undefined : value, from: undefined, to: undefined });
  };

  const applyCustomRange = () => {
    setCustomError('');
    const f = new Date(customFrom);
    const t = new Date(customTo);
    if (Number.isNaN(f.getTime()) || Number.isNaN(t.getTime())) {
      setCustomError('请填写有效的开始与结束时间。');
      return;
    }
    if (f.getTime() >= t.getTime()) {
      setCustomError('开始时间必须早于结束时间。');
      return;
    }
    if (t.getTime() > Date.now() + 5 * 60 * 1000) {
      setCustomError('结束时间不能晚于当前时间。');
      return;
    }
    updateParams({ range: 'custom', from: f.toISOString(), to: t.toISOString() });
  };

  const toggleHost = (id: string) => {
    const next = hostIds.includes(id) ? hostIds.filter((x) => x !== id) : [...hostIds, id];
    updateParams({ hosts: next.join(',') });
  };

  const addMetric = (key: string) => {
    if (metricKeys.includes(key) || metricKeys.length >= MAX_PANELS) return;
    updateParams({ metrics: [...metricKeys, key].join(',') });
  };

  const removeMetric = (key: string) => {
    if (metricKeys.length <= 1) return;
    updateParams({ metrics: metricKeys.filter((k) => k !== key).join(',') });
  };

  const filteredCatalog = useMemo(() => {
    const kw = catalogSearch.trim().toLowerCase();
    return (catalog?.items ?? []).filter((d) => {
      if (category && d.category !== category) return false;
      if (!kw) return true;
      return `${d.title} ${d.key} ${d.name} ${d.description}`.toLowerCase().includes(kw);
    });
  }, [catalog, catalogSearch, category]);

  const filteredHosts = useMemo(() => {
    const kw = hostSearch.trim().toLowerCase();
    if (!kw) return hosts;
    return hosts.filter((h) => `${h.name} ${h.group_name} ${h.id}`.toLowerCase().includes(kw));
  }, [hosts, hostSearch]);

  if (!allowed) {
    return (
      <div>
        <PageHeader title="指标中心" description="浏览完整指标目录，跨主机查看历史趋势并导出数据。" />
        <ErrorState error={new Error('当前账号缺少 metrics.read 权限，无法查看指标与趋势。')} title="没有访问权限" />
      </div>
    );
  }

  if (catalogQuery.error && !catalog) {
    return (
      <div>
        <PageHeader title="指标中心" description="浏览完整指标目录，跨主机查看历史趋势并导出数据。" />
        <ErrorState error={catalogQuery.error} onRetry={() => { void catalogQuery.refetch(); }} />
      </div>
    );
  }

  const storage = catalog?.storage;
  const live = LIVE_RANGES.includes(rangeKey);
  const selectedHostLabel = hostIds.length === 0
    ? '全部主机'
    : `已选 ${hostIds.length} 台主机`;

  return (
    <div>
      <PageHeader
        title="指标中心"
        description="对标 Prometheus 的指标探索与排查工作台：浏览完整指标目录，跨主机叠加趋势图，支持 90 天/180 天/365 天与自定义历史窗口、CSV 导出和只读 PromQL 透明展示。"
        meta={(
          <>
            <span className="tag blue">运营 · 只读</span>
            <span className="pid">GET /metrics/catalog · GET /metrics/explore</span>
            {catalog ? <span className="tag mono">{catalog.items.length} 项指标</span> : null}
          </>
        )}
        actions={(
          <>
            {live ? <span className="live-chip"><i />实时刷新 · 30s</span> : null}
            <Btn icon={<RefreshCw size={14} />} onClick={() => setRefreshNonce((n) => n + 1)}>刷新全部</Btn>
          </>
        )}
      />

      <div className="kpi-grid cols4">
        <KpiCard
          label="指标目录"
          value={catalog ? String(catalog.items.length) : '—'}
          suffix="项"
          tone="blue"
          icon={<Gauge size={18} />}
          note="CPU / 内存 / 磁盘 I/O / 文件系统 / 网络 / 系统 / Agent"
        />
        <KpiCard
          label="指标存储后端"
          value={backendLabel(storage?.backend)}
          tone="cyan"
          icon={<Database size={18} />}
          note="Prometheus remote write 或 VictoriaMetrics 原生导入"
        />
        <KpiCard
          label="指标保留周期"
          value={storage ? String(storage.retention_days) : '—'}
          suffix="天"
          tone="violet"
          icon={<CalendarRange size={18} />}
          note="支持查询 3 个月以上历史；超出保留周期的数据不可恢复"
        />
        <KpiCard
          label="采集间隔"
          value={storage?.scrape_interval_seconds !== undefined ? `${storage.scrape_interval_seconds}` : '—'}
          suffix="秒"
          tone="green"
          icon={<Server size={18} />}
          note="控制面经 Agent 出站通道主动拉取"
        />
      </div>

      <div className="card toolbar-card">
        <div className="card-body" style={{ paddingTop: 14 }}>
          <div className="metrics-filter-grid">
            <div className="metrics-filter-field">
              <label htmlFor="metrics-range">时间范围</label>
              <select id="metrics-range" className="input" value={rangeKey} onChange={(e) => onRangeChange(e.target.value)}>
                {RANGE_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
              </select>
            </div>
            {rangeKey === 'custom' ? (
              <>
                <div className="metrics-filter-field">
                  <label htmlFor="metrics-from">开始时间</label>
                  <input id="metrics-from" type="datetime-local" className="input" value={customFrom} onChange={(e) => setCustomFrom(e.target.value)} />
                </div>
                <div className="metrics-filter-field">
                  <label htmlFor="metrics-to">结束时间</label>
                  <input id="metrics-to" type="datetime-local" className="input" value={customTo} onChange={(e) => setCustomTo(e.target.value)} />
                </div>
                <Btn variant="primary" size="sm" onClick={applyCustomRange}>应用时间范围</Btn>
              </>
            ) : null}
            <div className="metrics-filter-field">
              <label>主机范围</label>
              <details className="metrics-host-picker">
                <summary className="input">{selectedHostLabel}</summary>
                <div className="metrics-host-panel">
                  <div className="search-box">
                    <Search size={14} />
                    <input
                      className="input"
                      value={hostSearch}
                      onChange={(e) => setHostSearch(e.target.value)}
                      placeholder="搜索主机名 / 分组 / ID"
                      aria-label="搜索主机"
                    />
                  </div>
                  <div className="row between" style={{ marginTop: 6 }}>
                    <span className="small muted">
                      可见主机 {hosts.length} 台 · 不勾选表示全部主机
                    </span>
                    {hostIds.length > 0 ? (
                      <button type="button" className="link-btn" onClick={() => updateParams({ hosts: undefined })}>切回全部主机</button>
                    ) : null}
                  </div>
                  <div className="metrics-host-list">
                    {hostsQuery.isLoading ? <Skeleton lines={3} /> : null}
                    {hostsQuery.error ? (
                      <div className="small" style={{ color: '#b45309' }}>
                        主机列表加载失败：{errorMessage(hostsQuery.error)}
                        <button type="button" className="link-btn" onClick={() => { void hostsQuery.refetch(); }}>重试</button>
                      </div>
                    ) : null}
                    {!hostsQuery.isLoading && !hostsQuery.error && filteredHosts.length === 0 ? (
                      <div className="small muted" style={{ padding: 6 }}>没有匹配的主机</div>
                    ) : null}
                    {filteredHosts.map((h) => (
                      <label key={h.id} className="metrics-host-row">
                        <input
                          type="checkbox"
                          checked={hostIds.includes(h.id)}
                          onChange={() => toggleHost(h.id)}
                        />
                        <span className="ellipsis" style={{ flex: 1 }}>{h.name}</span>
                        <span className="small muted">{h.status}</span>
                      </label>
                    ))}
                  </div>
                </div>
              </details>
            </div>
            <div className="metrics-filter-field">
              <label>当前图表</label>
              <span className="small muted" style={{ padding: '8px 0' }}>
                {metricKeys.length} / {MAX_PANELS} 个图表{live ? ' · 本页每 30 秒自动刷新' : ''}
              </span>
            </div>
          </div>
          {customError ? <div className="form-note" style={{ color: '#b91c1c', marginTop: 8 }}>{customError}</div> : null}
          {hostIds.length > 0 ? (
            <div className="metrics-host-chips">
              {hostIds.map((id) => (
                <span className="metrics-chip" key={id}>
                  {hostsById.get(id)?.name || id}
                  <button type="button" onClick={() => toggleHost(id)} aria-label={`移除主机 ${hostsById.get(id)?.name || id}`}>
                    <X size={11} />
                  </button>
                </span>
              ))}
              <button type="button" className="link-btn" onClick={() => updateParams({ hosts: undefined })}>清除主机筛选</button>
            </div>
          ) : null}
        </div>
      </div>

      <div className="metrics-layout">
        <aside className="panel-card metric-catalog" aria-label="指标目录">
          <h3 style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <Gauge size={15} /> 指标目录
            <span className="small muted" style={{ fontWeight: 400 }}>· {catalog?.items.length ?? 0} 项</span>
          </h3>
          <div className="search-box">
            <Search size={14} />
            <input
              className="input"
              value={catalogSearch}
              onChange={(e) => setCatalogSearch(e.target.value)}
              placeholder="搜索指标名称 / key / 说明"
              aria-label="搜索指标目录"
            />
          </div>
          <div className="chips-row" style={{ marginTop: 8, marginBottom: 8 }}>
            <button type="button" className={`chip ${category === '' ? 'active' : ''}`} onClick={() => setCategory('')}>
              全部 <span className="cnt">{catalog?.items.length ?? 0}</span>
            </button>
            {(catalog?.categories ?? []).map((c) => (
              <button key={c.key} type="button" className={`chip ${category === c.key ? 'active' : ''}`} onClick={() => setCategory(c.key)}>
                {CATEGORY_LABELS[c.key] || c.key} <span className="cnt">{c.count}</span>
              </button>
            ))}
          </div>
          <div className="metric-catalog-list">
            {catalogQuery.isLoading ? <Skeleton lines={6} /> : null}
            {filteredCatalog.length === 0 && catalog ? <div className="small muted" style={{ padding: 8 }}>没有匹配的指标</div> : null}
            {filteredCatalog.map((d) => {
              const added = metricKeys.includes(d.key);
              const full = metricKeys.length >= MAX_PANELS;
              return (
                <button
                  key={d.key}
                  type="button"
                  className={`metric-catalog-item ${added ? 'added' : ''}`}
                  onClick={() => addMetric(d.key)}
                  disabled={!added && full}
                  title={added ? '该指标已添加到右侧图表' : full ? `最多添加 ${MAX_PANELS} 个图表，请先移除一个` : `添加 ${d.title} 图表`}
                >
                  <span className="row between" style={{ gap: 6 }}>
                    <span className="m-title">{d.title}</span>
                    <span className="row" style={{ gap: 4 }}>
                      <span className={`tag ${d.kind === 'counter' ? 'violet' : 'blue'}`}>{d.kind === 'counter' ? '计数器' : '瞬时'}</span>
                      {added ? <span className="tag green">已添加</span> : null}
                    </span>
                  </span>
                  <span className="mono small muted ellipsis" style={{ fontSize: 10.5 }}>{d.key} · {d.name}</span>
                  <span className="m-desc">{d.description}</span>
                </button>
              );
            })}
          </div>
          <div className="form-note mt8">
            点击指标添加图表（最多 {MAX_PANELS} 个）。计数器在图表中按 rate 速率展示；标签由 Agent 上报并经服务端白名单校验。
          </div>
        </aside>

        <section aria-label="指标图表">
          {catalogQuery.isLoading && !catalog ? <Skeleton variant="cards" lines={3} /> : null}
          {metricKeys.map((key) => (
            <MetricPanel
              key={key}
              metricKey={key}
              def={defsByKey.get(key)}
              hostIds={hostIds}
              rangeKey={rangeKey}
              from={fromParam}
              to={toParam}
              refreshNonce={refreshNonce}
              canRemove={metricKeys.length > 1}
              onRemove={() => removeMetric(key)}
            />
          ))}
          {metricKeys.length === 1 ? (
            <div className="form-note">
              当前仅保留一个图表；从左侧指标目录可最多添加 {MAX_PANELS} 个图表做关联对比。
            </div>
          ) : null}
        </section>
      </div>

      <div className="footnote">
        数据来自 {backendLabel(storage?.backend)} 中的 {catalog?.items.length ?? 0} 项 Agent 指标；查询跨度受指标保留周期（当前 {storage?.retention_days ?? '—'} 天）限制。
        时间线排查可将主机、告警、威胁、任务、审计与指标趋势关联到同一时间轴。浏览器只能选择目录中的指标 key 与主机范围，PromQL 由服务端固定模板生成，防止查询注入与任意数据探测。
      </div>
    </div>
  );
}
