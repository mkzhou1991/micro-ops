import { useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  AlertTriangle,
  BellRing,
  Clock3,
  FileText,
  History,
  ListChecks,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { api, buildQuery, errorMessage } from '../api/client';
import type {
  Host,
  MetricCatalogResponse,
  MetricsExploreResponse,
  Paginated,
  TimelineItem,
} from '../types';
import {
  fmtDateTime,
  fmtRelative,
  severityMeta,
} from '../lib/format';
import { useDebouncedValue } from '../lib/hooks';
import { useAuth } from '../hooks/useAuth';
import {
  Btn,
  EmptyState,
  ErrorState,
  PageHeader,
  Skeleton,
} from '../components/ui';
import { LineChart } from '../components/charts';

type TimelineRange = '24h' | '7d' | '30d' | '90d' | '180d' | '365d' | 'custom';

const RANGE_OPTIONS: { value: TimelineRange; label: string }[] = [
  { value: '24h', label: '近 24 小时' },
  { value: '7d', label: '近 7 天' },
  { value: '30d', label: '近 30 天' },
  { value: '90d', label: '近 90 天（3 个月）' },
  { value: '180d', label: '近 180 天' },
  { value: '365d', label: '近 365 天' },
  { value: 'custom', label: '自定义时间范围' },
];

const TYPE_OPTIONS = [
  { value: '', label: '全部类型' },
  { value: 'alert', label: '告警（触发/确认/恢复）' },
  { value: 'threat', label: '威胁告警' },
  { value: 'job', label: '任务' },
  { value: 'action', label: '动作 / 终端 / 任务审计' },
  { value: 'host', label: '主机接入与变更' },
  { value: 'audit', label: '审计 / 变更' },
  { value: 'backup', label: '备份 / 恢复' },
  { value: 'config', label: '配置 / 权限 / 系统' },
];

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

function defaultFrom(): string {
  return toLocalInput(new Date(Date.now() - 7 * 24 * 3600 * 1000));
}

function defaultTo(): string {
  return toLocalInput(new Date());
}

function labelsText(labels?: Record<string, string>): string {
  if (!labels) return '';
  return Object.entries(labels).map(([k, v]) => `${k}=${v}`).join(' · ');
}

function itemTone(item: TimelineItem): { dot: string; icon: React.ReactNode } {
  const sev = (item.severity ?? '').toLowerCase();
  const type = (item.type ?? '').toLowerCase();
  if (['critical', 'high'].includes(sev)) return { dot: 'red', icon: <AlertTriangle size={12} /> };
  if (['warning', 'medium', 'warn'].includes(sev)) return { dot: 'amber', icon: <AlertTriangle size={12} /> };
  if (['success', 'ok', 'resolved'].includes(sev)) return { dot: 'green', icon: <ShieldCheck size={12} /> };
  if (type.includes('alert')) return { dot: 'amber', icon: <BellRing size={12} /> };
  if (type.includes('threat')) return { dot: 'red', icon: <ShieldAlert size={12} /> };
  if (type.includes('job') || type.includes('action')) return { dot: 'blue', icon: <ListChecks size={12} /> };
  if (type.includes('host')) return { dot: 'blue', icon: <Server size={12} /> };
  if (type.includes('backup')) return { dot: 'violet', icon: <FileText size={12} /> };
  if (type.includes('audit') || type.includes('change')) return { dot: 'blue', icon: <History size={12} /> };
  return { dot: 'blue', icon: <Activity size={12} /> };
}

function refLink(item: TimelineItem): { to: string; label: string } | null {
  if (!item.ref_id) return null;
  const t = (item.ref_type ?? '').toLowerCase();
  const id = item.ref_id;
  if (t.includes('alert')) return { to: `/alerts/${encodeURIComponent(id)}`, label: '查看告警详情' };
  if (t.includes('threat')) return { to: `/threats?highlight=${encodeURIComponent(id)}`, label: '查看威胁详情' };
  if (t.includes('job') || t.includes('action')) return { to: `/jobs?job=${encodeURIComponent(id)}`, label: '查看任务详情' };
  if (t.includes('host')) return { to: `/hosts/${encodeURIComponent(id)}`, label: '查看主机详情' };
  if (t.includes('backup')) return { to: '/backup', label: '查看备份' };
  if (t.includes('audit')) return { to: `/audit?action=${encodeURIComponent(id)}`, label: '查看审计事件' };
  if (t.includes('user')) return { to: '/iam?tab=users', label: '查看用户' };
  return null;
}

function rangeLabel(range: TimelineRange, fromIso: string, toIso: string): string {
  if (range === 'custom') {
    if (!fromIso || !toIso) return '自定义时间范围';
    return `${fmtDateTime(fromIso)} 至 ${fmtDateTime(toIso)}`;
  }
  return RANGE_OPTIONS.find((r) => r.value === range)?.label ?? range;
}

export default function TimelinePage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const { can } = useAuth();
  const canRead = can('timeline.read');
  const canMetrics = can('metrics.read');

  const rawRange = searchParams.get('range') ?? '24h';
  const range: TimelineRange = RANGE_OPTIONS.some((r) => r.value === rawRange) ? (rawRange as TimelineRange) : '24h';
  const fromParam = searchParams.get('from') ?? '';
  const toParam = searchParams.get('to') ?? '';
  const hostId = searchParams.get('host_id') ?? '';
  const type = searchParams.get('type') ?? '';
  const metricParam = searchParams.get('metric') ?? 'cpu_percent';
  const [typeInput, setTypeInput] = useState(type);
  const [hostInput, setHostInput] = useState('');
  const typeDebounced = useDebouncedValue(typeInput.trim(), 350);
  const [customFrom, setCustomFrom] = useState(() => isoToLocalInput(fromParam) || defaultFrom());
  const [customTo, setCustomTo] = useState(() => isoToLocalInput(toParam) || defaultTo());
  const [customError, setCustomError] = useState('');

  const updateParams = (patch: Record<string, string | undefined>) => {
    const next = new URLSearchParams(searchParams);
    for (const [k, v] of Object.entries(patch)) {
      if (v === undefined || v === '') next.delete(k);
      else next.set(k, v);
    }
    setSearchParams(next, { replace: true });
  };

  useEffect(() => { setTypeInput(type); }, [type]);
  useEffect(() => {
    if (typeDebounced !== type) updateParams({ type: typeDebounced || undefined });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [typeDebounced]);
  useEffect(() => {
    if (fromParam) setCustomFrom(isoToLocalInput(fromParam));
    if (toParam) setCustomTo(isoToLocalInput(toParam));
  }, [fromParam, toParam]);

  const hostsQuery = useQuery({
    queryKey: ['timeline', 'hosts'],
    queryFn: ({ signal }) => api.get<Paginated<Host>>(`/hosts${buildQuery({ tab: 'approved', page_size: 100, page: 1 })}`, { signal }),
    enabled: can('hosts.read'),
    staleTime: 60_000,
    retry: false,
  });
  const hosts = hostsQuery.data?.items ?? [];

  const timelineReady = range !== 'custom' || (!!fromParam && !!toParam);
  const timelineQuery = useQuery({
    queryKey: ['timeline', 'list', { range, from: fromParam, to: toParam, hostId, type }],
    queryFn: ({ signal }) => api.get<{ items: TimelineItem[]; range?: string; from?: string; to?: string } | TimelineItem[]>(`/timeline${buildQuery({
      range: range === 'custom' ? undefined : range,
      from: range === 'custom' ? fromParam : undefined,
      to: range === 'custom' ? toParam : undefined,
      host_id: hostId || undefined,
      type: type || undefined,
    })}`, { signal }),
    enabled: canRead && timelineReady,
    retry: false,
    refetchInterval: range === '24h' || range === '7d' ? 30_000 : false,
  });
  const rawItems = useMemo<TimelineItem[]>(() => {
    const d = timelineQuery.data;
    if (!d) return [];
    return Array.isArray(d) ? d : (d.items ?? []);
  }, [timelineQuery.data]);
  const items = useMemo(() => [...rawItems].sort((a, b) => new Date(b.ts).getTime() - new Date(a.ts).getTime()), [rawItems]);

  // ----- correlated metric overlay -----
  const catalogQuery = useQuery<MetricCatalogResponse>({
    queryKey: ['metrics', 'catalog'],
    queryFn: ({ signal }) => api.get<MetricCatalogResponse>('/metrics/catalog', { signal }),
    enabled: canMetrics && !!hostId,
    staleTime: 300_000,
    retry: false,
  });
  const catalog = catalogQuery.data;
  const catalogItems = catalog?.items ?? [];
  const metricDef = useMemo(
    () => catalogItems.find((d) => d.key === metricParam) ?? catalogItems.find((d) => d.key === 'cpu_percent') ?? catalogItems[0],
    [catalogItems, metricParam],
  );
  const overlayParams: Record<string, string | number | undefined> = {
    metric: metricDef?.key ?? metricParam,
    host_id: hostId,
    max_points: 480,
    max_series: 8,
  };
  if (range === 'custom') {
    overlayParams.from = fromParam;
    overlayParams.to = toParam;
  } else {
    overlayParams.range = range;
  }
  const overlayQuery = useQuery<MetricsExploreResponse>({
    queryKey: ['timeline', 'metric', { metric: metricDef?.key, range, from: fromParam, to: toParam, hostId }],
    queryFn: ({ signal }) => api.get<MetricsExploreResponse>(`/metrics/explore${buildQuery(overlayParams)}`, { signal }),
    enabled: canMetrics && !!hostId && !!metricDef && timelineReady,
    retry: false,
    refetchInterval: range === '24h' || range === '7d' ? 30_000 : false,
  });

  const onRangeChange = (value: string) => {
    setCustomError('');
    if (value === 'custom') {
      const f = fromParam ? isoToLocalInput(fromParam) : defaultFrom();
      const t = toParam ? isoToLocalInput(toParam) : defaultTo();
      setCustomFrom(f);
      setCustomTo(t);
      updateParams({
        range: 'custom',
        from: fromParam || new Date(f).toISOString(),
        to: toParam || new Date(t).toISOString(),
      });
      return;
    }
    updateParams({ range: value === '24h' ? undefined : value, from: undefined, to: undefined });
  };

  const applyCustom = () => {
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

  const hostFiltered = !!hostId;
  const showDate = range !== '24h';
  const overlaySeries = (overlayQuery.data?.series ?? []).map((s) => ({
    name: labelsText(s.labels) ? `${s.host_name || '主机'} · ${labelsText(s.labels)}` : (s.host_name || '主机'),
    labels: s.labels,
    points: s.points,
  }));
  const metricHref = metricDef
    ? `/observability${buildQuery({
      metrics: metricDef.key,
      hosts: hostId || undefined,
      range: range === 'custom' ? 'custom' : range,
      from: range === 'custom' ? fromParam : undefined,
      to: range === 'custom' ? toParam : undefined,
    })}`
    : '/observability';

  if (!canRead) {
    return (
      <div>
        <PageHeader title="时间线" description="按时间顺序查看主机、告警、威胁、任务与备份等关键事件。" />
        <ErrorState error={new Error('当前账号缺少 timeline.read 权限，无法查看时间线。')} title="没有访问权限" />
      </div>
    );
  }

  return (
    <div>
      <PageHeader
        title="时间线"
        description="把告警生命周期、威胁、任务、主机、备份与审计变更按时间对齐，并叠加所选主机的指标趋势，用于回溯「指标何时变化、当时发生了什么、谁做了操作」。"
        meta={(
          <>
            <span className="tag blue">运营</span>
            <span className="pid">GET /timeline?range=24h…365d|from/to · host_id · type · metric</span>
          </>
        )}
        actions={(
          <>
            <Btn icon={<RefreshCw size={14} />} loading={timelineQuery.isFetching || overlayQuery.isFetching} onClick={() => {
              void timelineQuery.refetch();
              if (hostId && canMetrics) void overlayQuery.refetch();
            }}>刷新</Btn>
          </>
        )}
      />

      <div className="card toolbar-card">
        <div className="card-body" style={{ paddingTop: 14 }}>
          <div className="metrics-filter-grid">
            <div className="metrics-filter-field">
              <label htmlFor="tl-range">时间范围</label>
              <select id="tl-range" className="input" value={range} onChange={(e) => onRangeChange(e.target.value)}>
                {RANGE_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
              </select>
            </div>
            {range === 'custom' ? (
              <>
                <div className="metrics-filter-field">
                  <label htmlFor="tl-from">开始时间</label>
                  <input id="tl-from" type="datetime-local" className="input" value={customFrom} onChange={(e) => setCustomFrom(e.target.value)} />
                </div>
                <div className="metrics-filter-field">
                  <label htmlFor="tl-to">结束时间</label>
                  <input id="tl-to" type="datetime-local" className="input" value={customTo} onChange={(e) => setCustomTo(e.target.value)} />
                </div>
                <Btn variant="primary" size="sm" onClick={applyCustom}>应用时间范围</Btn>
              </>
            ) : null}
            <div className="metrics-filter-field">
              <label htmlFor="tl-host">主机</label>
              <select id="tl-host" className="input" value={hostId} onChange={(e) => updateParams({ host_id: e.target.value || undefined })}>
                <option value="">全部主机</option>
                {hosts.map((h) => <option key={h.id} value={h.id}>{h.name}</option>)}
                {hostId && !hosts.some((h) => h.id === hostId) ? <option value={hostId}>{hostId}</option> : null}
              </select>
            </div>
            <div className="metrics-filter-field">
              <label htmlFor="tl-type">类型</label>
              <select id="tl-type" className="input" value={typeInput} onChange={(e) => setTypeInput(e.target.value)}>
                {TYPE_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
                {typeInput && !TYPE_OPTIONS.some((o) => o.value === typeInput) ? <option value={typeInput}>{typeInput}</option> : null}
              </select>
            </div>
            <div className="metrics-filter-field">
              <label htmlFor="tl-host-search">筛选主机下拉</label>
              <input id="tl-host-search" className="input" value={hostInput} onChange={(e) => setHostInput(e.target.value)} placeholder="按主机名筛选（本地）" style={{ minWidth: 160 }} />
            </div>
            {hostId || type ? <Btn size="sm" onClick={() => updateParams({ host_id: undefined, type: undefined })}>清除筛选</Btn> : null}
            <span className="small muted" style={{ marginLeft: 'auto', paddingBottom: 8 }}>
              {timelineQuery.isFetching ? '正在刷新…' : `共 ${items.length} 条事件 · ${rangeLabel(range, fromParam, toParam)}`}
            </span>
          </div>
          {customError ? <div className="form-note" style={{ color: '#b91c1c', marginTop: 8 }}>{customError}</div> : null}
          {!timelineReady ? <div className="form-note mt8">请选择自定义起止时间并点击「应用时间范围」。</div> : null}
          {hostsQuery.error ? <div className="form-note mt8" style={{ color: '#b45309' }}>主机筛选列表加载失败：{errorMessage(hostsQuery.error)}。<button type="button" className="link-btn" onClick={() => { void hostsQuery.refetch(); }}>重试</button></div> : null}
          {hostInput.trim() ? (
            <div className="form-note mt8">
              主机匹配：{hosts.filter((h) => (h.name || '').toLowerCase().includes(hostInput.trim().toLowerCase())).slice(0, 8).map((h) => (
                <button key={h.id} type="button" className="link-btn" style={{ marginRight: 8 }} onClick={() => { updateParams({ host_id: h.id }); setHostInput(''); }}>{h.name}</button>
              ))}
              {hosts.filter((h) => (h.name || '').toLowerCase().includes(hostInput.trim().toLowerCase())).length === 0 ? '没有匹配的主机' : ''}
            </div>
          ) : null}
        </div>
      </div>

      {/* Correlated metric panel */}
      {hostId && canMetrics ? (
        <div className="panel-card metrics-panel" data-testid="timeline-metric-overlay">
          <div className="metrics-panel-head">
            <div>
              <h3 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: 6 }}>
                <Activity size={15} /> 关联指标趋势
              </h3>
              <div className="form-note" style={{ marginTop: 3 }}>
                与下方事件使用同一时间窗口；只读，来自指标中心同一套固定模板查询。
              </div>
            </div>
            <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
              <select
                aria-label="关联指标"
                className="input"
                style={{ width: 'auto', minWidth: 240 }}
                value={metricDef?.key ?? metricParam}
                onChange={(e) => updateParams({ metric: e.target.value })}
                disabled={catalogQuery.isLoading}
              >
                {catalogItems.length === 0 ? <option value={metricParam}>{metricParam}</option> : null}
                {catalogItems.map((d) => <option key={d.key} value={d.key}>{d.title}（{d.key}）</option>)}
              </select>
              <Link className="btn sm" to={metricHref}>在指标中心打开 →</Link>
            </div>
          </div>
          {catalogQuery.error ? (
            <div className="form-note mt8" style={{ color: '#b45309' }}>指标目录加载失败：{errorMessage(catalogQuery.error)}</div>
          ) : null}
          {overlayQuery.error ? (
            <div className="mt8"><ErrorState error={overlayQuery.error} onRetry={() => { void overlayQuery.refetch(); }} compact /></div>
          ) : overlayQuery.isLoading ? (
            <div className="mt8"><Skeleton variant="cards" lines={1} /></div>
          ) : overlayQuery.data && overlaySeries.length > 0 ? (
            <>
              <div className="metrics-panel-meta">
                <span>{fmtDateTime(overlayQuery.data.from)} → {fmtDateTime(overlayQuery.data.to)}</span>
                <span>步长 {overlayQuery.data.step_seconds} 秒</span>
                <span>序列 {overlayQuery.data.series.length}/{overlayQuery.data.series_total}</span>
                <span>查询 {overlayQuery.data.query_ms.toFixed(0)} ms</span>
                <span>后端 {overlayQuery.data.backend === 'prometheus' ? 'Prometheus' : overlayQuery.data.backend === 'victoriametrics' ? 'VictoriaMetrics' : overlayQuery.data.backend}</span>
              </div>
              <div className="mt8">
                <LineChart
                  series={overlaySeries}
                  unit={overlayQuery.data.unit}
                  height={220}
                  fixedRange={overlayQuery.data.unit === '%' ? [0, 100] : undefined}
                  emptyText="该时间窗口内没有指标数据"
                />
              </div>
            </>
          ) : overlayQuery.data ? (
            <div className="empty-inline mt8">该时间窗口内没有可用的 {metricDef?.title || metricParam} 指标数据。</div>
          ) : null}
        </div>
      ) : null}
      {hostId && !canMetrics ? (
        <div className="form-note mb0" style={{ marginBottom: 12 }}>当前账号缺少 metrics.read 权限，未加载关联指标趋势。</div>
      ) : null}
      {!hostId && canMetrics ? (
        <div className="form-note mb0" style={{ marginBottom: 12 }}>提示：在「主机」筛选里选择一台主机后，可在事件时间线上方叠加该主机的指标趋势图，联动排查指标异常与变更事件。</div>
      ) : null}

      {!timelineReady ? null : timelineQuery.error ? (
        <ErrorState error={timelineQuery.error} onRetry={() => { void timelineQuery.refetch(); }} />
      ) : timelineQuery.isLoading ? (
        <div className="panel-card"><Skeleton lines={8} /></div>
      ) : items.length === 0 ? (
        <div className="card">
          <EmptyState
            icon={<History size={22} />}
            title="所选条件下没有时间线事件"
            description={hostFiltered || type ? '可以清空主机或类型筛选，或扩大时间范围后再查看。' : '所选时间窗口内没有告警、威胁、任务、主机、备份或审计事件。可以扩大时间范围到 30/90 天。'}
            action={hostFiltered || type ? <Btn onClick={() => updateParams({ host_id: undefined, type: undefined })}>清除筛选</Btn> : <Btn onClick={() => onRangeChange('90d')}>查看近 90 天</Btn>}
          />
        </div>
      ) : (
        <div className="panel-card">
          <div className="timeline">
            {items.map((item, i) => {
              const tone = itemTone(item);
              const link = refLink(item);
              const sev = severityMeta(item.severity);
              return (
                <div className="tl-item" key={`${item.ts}-${item.type}-${item.ref_id ?? i}-${i}`}>
                  <div className="tl-time" title={fmtDateTime(item.ts)}>
                    <div>{showDate ? fmtDateTime(item.ts).slice(5, 10) : ''}</div>
                    <div>{fmtDateTime(item.ts).slice(11, 16)}</div>
                    <div style={{ fontSize: 10, color: '#94a3b8' }}>{fmtRelative(item.ts)}</div>
                  </div>
                  <div className="tl-axis"><span className={`tl-dot ${tone.dot}`}>{tone.icon}</span></div>
                  <div className="tl-content">
                    <div className="row" style={{ gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
                      <span className="tt">{item.title}</span>
                      <span className="tag blue">{item.type || '事件'}</span>
                      {item.severity ? <span className={`pill ${sev.tone}`}>{sev.label}</span> : null}
                    </div>
                    {item.summary ? <div className="tm">{item.summary}</div> : null}
                    <div className="tm">
                      <span><Clock3 size={11} style={{ verticalAlign: -1 }} /> {fmtDateTime(item.ts)}</span>
                      {item.actor ? <span>操作者：{item.actor}</span> : null}
                      {item.host_id ? (
                        can('hosts.read')
                          ? <Link to={`/hosts/${encodeURIComponent(item.host_id)}`} className="timeline-item-link">{item.host_name || item.host_id} →</Link>
                          : <span>主机：{item.host_name || item.host_id}</span>
                      ) : null}
                      {link ? <Link to={link.to} className="timeline-item-link">{link.label} →</Link> : null}
                      {item.ref_type || item.ref_id ? <span className="mono">{item.ref_type || 'ref'} {item.ref_id || ''}</span> : null}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      <div className="footnote">
        时间线事件由服务端按当前账号的主机范围过滤，覆盖审计事件、告警生命周期事件（触发/确认/抑制/恢复）、威胁告警与受控任务；并可按主机叠加指标趋势。事件内容只读，不提供修改或处置入口；需要处置时请进入对应模块并遵循受控流程。告警历史默认保留 400 天（可配置）。
      </div>
    </div>
  );
}
