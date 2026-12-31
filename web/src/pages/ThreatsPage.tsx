import { useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from 'lucide-react';
import { api, buildQuery, errorMessage } from '../api/client';
import type { Paginated, ThreatItem, ThreatStats } from '../types';
import {
  fmtDateTime,
  fmtNumber,
  fmtRelative,
  severityMeta,
  threatStatusMeta,
} from '../lib/format';
import { useDebouncedValue } from '../lib/hooks';
import { itemsOf, toText } from '../lib/list';
import { useAuth } from '../hooks/useAuth';
import {
  Btn,
  ConfirmModal,
  DataTable,
  Drawer,
  EmptyState,
  ErrorState,
  Field,
  KeyValue,
  KpiCard,
  PageHeader,
  Pagination,
  Pill,
  PrettyJson,
  ReadOnlyBanner,
  Skeleton,
  type Column,
} from '../components/ui';
import { useToast } from '../components/Toast';

interface ThreatListExtra {
  stats?: ThreatStats;
  counts?: ThreatStats;
  ioc_count?: number;
  intel?: { ioc_count?: number; total_iocs?: number };
}

interface ThreatActionTarget {
  id: string;
  title?: string;
  host_name?: string;
  severity?: string;
}

const SEVERITY_OPTIONS = [
  { value: '', label: '全部级别' },
  { value: 'critical', label: '严重 (critical)' },
  { value: 'high', label: '高危 (high)' },
  { value: 'medium', label: '中危 (medium)' },
  { value: 'low', label: '低危 (low)' },
];

const STATUS_OPTIONS = [
  { value: '', label: '全部状态' },
  { value: 'open', label: '待处理 (open)' },
  { value: 'acked', label: '已确认 (acked)' },
  { value: 'false_positive', label: '误报 (false_positive)' },
];

function extractSyncSummary(raw: unknown): string {
  if (!raw) return '情报同步已完成。';
  if (typeof raw === 'string') return raw;
  if (typeof raw === 'object') {
    const o = raw as Record<string, unknown>;
    const parts: string[] = [];
    if (typeof o.message === 'string' && o.message) return o.message;
    if (typeof o.summary === 'string' && o.summary) return o.summary;
    const labels: [string, string][] = [
      ['new_threats', '新增威胁'], ['threats_added', '新增威胁'], ['new_iocs', '新增 IOC'], ['iocs_added', '新增 IOC'],
      ['ioc_count', 'IOC 总数'], ['total_iocs', 'IOC 总数'], ['updated', '更新'], ['checked', '检查'],
    ];
    for (const [k, label] of labels) {
      if (typeof o[k] === 'number') parts.push(`${label} ${o[k]}`);
    }
    if (parts.length > 0) return `情报同步完成：${parts.join('，')}。`;
  }
  return `情报同步完成：${toText(raw, 300)}`;
}

function ResourceBlock({ title, value }: { title: string; value: unknown }) {
  if (value === null || value === undefined || value === '' || (Array.isArray(value) && value.length === 0)) {
    return <div className="muted small" style={{ marginBottom: 8 }}>{title}：后端未提供</div>;
  }
  return (
    <div style={{ marginBottom: 10 }}>
      <div className="preview-label">{title}</div>
      {typeof value === 'string' ? <div className="breakable" style={{ fontSize: 12.5, lineHeight: 1.7, whiteSpace: 'pre-wrap' }}>{value}</div> : <PrettyJson value={value} maxHeight={180} />}
    </div>
  );
}

export default function ThreatsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const qc = useQueryClient();
  const toast = useToast();
  const { can, readOnly } = useAuth();
  const canRead = can('threats.read');
  const canManage = can('threats.manage');
  const canSync = can('threats.intel.sync');

  const severity = searchParams.get('severity') ?? '';
  const status = searchParams.get('status') ?? '';
  const type = searchParams.get('type') ?? '';
  const page = Math.max(1, Number(searchParams.get('page')) || 1);
  const highlight = searchParams.get('highlight') ?? '';
  const [typeInput, setTypeInput] = useState(type);
  const typeDebounced = useDebouncedValue(typeInput.trim(), 350);

  const updateParams = (patch: Record<string, string | undefined>, resetPage = true) => {
    const next = new URLSearchParams(searchParams);
    for (const [k, v] of Object.entries(patch)) {
      if (v === undefined || v === '') next.delete(k);
      else next.set(k, v);
    }
    if (resetPage) next.delete('page');
    setSearchParams(next, { replace: true });
  };

  useEffect(() => { setTypeInput(type); }, [type]);
  useEffect(() => {
    if (typeDebounced !== type) updateParams({ type: typeDebounced || undefined });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [typeDebounced]);

  const threatsQuery = useQuery({
    queryKey: ['threats', 'list', { severity, status, type, page }],
    queryFn: ({ signal }) => api.get<Paginated<ThreatItem> & ThreatListExtra>(`/threats${buildQuery({
      severity: severity || undefined,
      status: status || undefined,
      type: type || undefined,
      page,
      page_size: 20,
    })}`, { signal }),
    enabled: canRead,
    placeholderData: (prev) => prev,
    retry: false,
  });
  const data = threatsQuery.data;
  const items = data?.items ?? [];

  // KPI stats: prefer server-provided stats; otherwise derive from filtered totals (page_size=1).
  const serverStats = data?.stats ?? data?.counts;
  const statsQuery = useQuery({
    queryKey: ['threats', 'stats', severity, status, type],
    enabled: canRead && !serverStats,
    retry: false,
    queryFn: async ({ signal }) => {
      const filters: Record<string, string> = {};
      if (type) filters.type = type;
      const ask = async (q: Record<string, string>) => {
        const res = await api.get<Paginated<ThreatItem>>(`/threats${buildQuery({ ...filters, ...q, page: 1, page_size: 1 })}`, { signal });
        return res.total;
      };
      const [total, critical, high, medium, open, acked, falsePositive] = await Promise.all([
        ask({}),
        ask({ severity: 'critical' }),
        ask({ severity: 'high' }),
        ask({ severity: 'medium' }),
        ask({ status: 'open' }),
        ask({ status: 'acked' }),
        ask({ status: 'false_positive' }),
      ]);
      return { total, critical, high, medium, open, acked, false_positive: falsePositive };
    },
  });

  const [iocOverride, setIocOverride] = useState<number | null>(null);
  const iocCount = iocOverride ?? data?.ioc_count ?? serverStats?.ioc_count ?? data?.intel?.ioc_count ?? data?.intel?.total_iocs ?? null;
  const kpi = serverStats ?? statsQuery.data;
  const totalCount = typeof kpi?.total === 'number' ? kpi.total : (data?.total ?? 0);

  // Detail drawer
  const [selectedId, setSelectedId] = useState<string>('');
  useEffect(() => {
    if (highlight) setSelectedId(highlight);
  }, [highlight]);

  const openDetail = (id: string) => {
    setSelectedId(id);
    if (highlight) updateParams({ highlight: undefined }, false);
  };
  const closeDetail = () => {
    setSelectedId('');
    if (highlight) updateParams({ highlight: undefined }, false);
  };

  const detailQuery = useQuery({
    queryKey: ['threats', 'detail', selectedId],
    queryFn: ({ signal }) => api.get<ThreatItem>(`/threats/${encodeURIComponent(selectedId)}`, { signal }),
    enabled: !!selectedId && canRead,
    retry: false,
  });

  // Ack / false-positive
  const [ackTarget, setAckTarget] = useState<ThreatActionTarget | null>(null);
  const [ackBusy, setAckBusy] = useState(false);
  const [ackError, setAckError] = useState<string | null>(null);
  const [fpTarget, setFpTarget] = useState<ThreatActionTarget | null>(null);
  const [fpBusy, setFpBusy] = useState(false);
  const [fpError, setFpError] = useState<string | null>(null);

  // Sync intel
  const [syncOpen, setSyncOpen] = useState(false);
  const [syncBusy, setSyncBusy] = useState(false);
  const [syncError, setSyncError] = useState<string | null>(null);
  const [syncResult, setSyncResult] = useState<string | null>(null);

  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ['threats'] });
    qc.invalidateQueries({ queryKey: ['dashboard'] });
  };

  const submitAck = async () => {
    if (!ackTarget) return;
    setAckBusy(true);
    setAckError(null);
    try {
      await api.post(`/threats/${encodeURIComponent(ackTarget.id)}/ack`);
      toast('ok', '威胁已确认', ackTarget.title);
      setAckTarget(null);
      invalidate();
    } catch (err) {
      setAckError(errorMessage(err));
    } finally {
      setAckBusy(false);
    }
  };

  const submitFp = async (reason: string) => {
    if (!fpTarget) return;
    if (!reason.trim()) { setFpError('请填写标记为误报的原因。'); return; }
    setFpBusy(true);
    setFpError(null);
    try {
      await api.post(`/threats/${encodeURIComponent(fpTarget.id)}/false-positive`, { reason: reason.trim() });
      toast('ok', '已标记为误报', fpTarget.title);
      setFpTarget(null);
      invalidate();
    } catch (err) {
      setFpError(errorMessage(err));
    } finally {
      setFpBusy(false);
    }
  };

  const submitSync = async () => {
    setSyncBusy(true);
    setSyncError(null);
    try {
      const res = await api.post<unknown>('/threats/intel/sync', {});
      const summary = extractSyncSummary(res);
      setSyncResult(summary);
      if (res && typeof res === 'object') {
        const o = res as Record<string, unknown>;
        const c = o.ioc_count ?? o.total_iocs;
        if (typeof c === 'number') setIocOverride(c);
      }
      toast('ok', '威胁情报同步完成', summary);
      setSyncOpen(false);
      invalidate();
    } catch (err) {
      setSyncError(errorMessage(err));
    } finally {
      setSyncBusy(false);
    }
  };

  const columns = useMemo<Column<ThreatItem>[]>(() => [
    {
      key: 'severity',
      title: '级别',
      width: 82,
      render: (t) => { const s = severityMeta(t.severity); return <Pill tone={s.tone} dot>{s.label}</Pill>; },
    },
    {
      key: 'title',
      title: '威胁',
      width: 320,
      render: (t) => (
        <div style={{ minWidth: 0 }}>
          <div className="cell-main">{t.title}</div>
          <div className="cell-sub">{t.type || '未知类型'}{t.source ? ` · 来源 ${t.source}` : ''}{t.confidence !== null && t.confidence !== undefined ? ` · 置信度 ${typeof t.confidence === 'number' ? `${Math.round(t.confidence * (t.confidence <= 1 ? 100 : 1))}%` : t.confidence}` : ''}</div>
          <div className="cell-sub mono">{t.id}</div>
        </div>
      ),
    },
    {
      key: 'host',
      title: '主机',
      width: 130,
      render: (t) => t.host_id ? <div><div className="strong">{t.host_name || t.host_id}</div><div className="cell-sub mono">{t.host_id}</div></div> : <span className="muted">未关联主机</span>,
    },
    {
      key: 'status',
      title: '状态',
      width: 116,
      render: (t) => {
        const st = threatStatusMeta(t.status);
        return <div><Pill tone={st.tone} dot>{st.label}</Pill>{t.ack_by ? <div className="cell-sub">{t.ack_by} 确认</div> : null}</div>;
      },
    },
    {
      key: 'intel',
      title: '情报 / 端口',
      width: 150,
      render: (t) => (
        <div>
          {t.related_port ? <div><span className="tag">端口</span> <span className="mono small">{t.related_port}</span></div> : null}
          {t.intel ? <div className="cell-sub mono breakable">{toText(t.intel, 80)}</div> : null}
          {!t.related_port && !t.intel ? <span className="muted">—</span> : null}
        </div>
      ),
    },
    {
      key: 'time',
      title: '发生时间',
      width: 110,
      render: (t) => <div className="small nowrap">{fmtRelative(t.ts)}<div className="cell-sub">{fmtDateTime(t.ts)}</div></div>,
    },
    {
      key: 'actions',
      title: '操作',
      width: 200,
      render: (t) => (
        <div className="table-actions">
          <Btn size="sm" onClick={() => openDetail(t.id)}>详情</Btn>
          {canManage && t.status === 'open' ? (
            <>
              <Btn size="sm" variant="primary" icon={<ShieldCheck size={13} />} onClick={() => { setAckError(null); setAckTarget({ id: t.id, title: t.title, host_name: t.host_name, severity: t.severity }); }}>确认</Btn>
              <Btn size="sm" icon={<ShieldX size={13} />} onClick={() => { setFpError(null); setFpTarget({ id: t.id, title: t.title, host_name: t.host_name, severity: t.severity }); }}>误报</Btn>
            </>
          ) : null}
        </div>
      ),
    },
  ], [canManage]);

  const detail = detailQuery.data;
  const activeFilters = !!(severity || status || type);

  if (!canRead) {
    return (
      <div>
        <PageHeader title="威胁告警" description="只读展示威胁检测与情报匹配结果，不自动封禁、隔离或修复。" />
        <ErrorState error={new Error('当前账号缺少 threats.read 权限，无法查看威胁告警。')} title="没有访问权限" />
      </div>
    );
  }

  return (
    <div>
      <PageHeader
        title="威胁告警"
        description="基于本地规则与情报匹配的只读威胁检测结果：可确认或标记误报，但平台不会自动封禁、隔离或修复任何主机。"
        meta={(
          <>
            <span className="tag blue">运营 · 只读检测</span>
            <span className="pid">GET /threats · POST /threats/&#123;id&#125;/ack · /false-positive</span>
          </>
        )}
        actions={(
          <>
            <Btn icon={<RefreshCw size={14} />} loading={threatsQuery.isFetching} onClick={() => { void threatsQuery.refetch(); if (!serverStats) void statsQuery.refetch(); }}>刷新</Btn>
            {canSync ? <Btn icon={<ShieldAlert size={14} />} onClick={() => { setSyncError(null); setSyncOpen(true); }}>同步威胁情报</Btn> : null}
          </>
        )}
      />

      <div className="warn-banner" role="note">
        <ShieldAlert size={16} />
        <div>
          <b>只读检测，不自动封禁 / 隔离 / 修复。</b> 本页仅展示检测结果与情报匹配信息；确认与标记误报只更新威胁状态并写入审计，不会调用主机写接口。封禁、隔离等自动处置不在当前版本范围，页面不提供任何自动处置入口。若需收敛暴露面，请前往「网络与端口 → 端口与访问策略」发起受控动作预览。
        </div>
      </div>

      {!canManage ? (
        <ReadOnlyBanner text={readOnly ? '当前账号为只读成员：可以查看威胁告警，确认、标记误报与情报同步入口已隐藏。' : '当前账号缺少 threats.manage / threats.intel.sync 权限：确认、标记误报与情报同步入口已隐藏。'} />
      ) : null}

      {syncResult ? (
        <div className="warn-banner blue" role="status">
          <ShieldCheck size={16} />
          <div style={{ flex: 1 }}>{syncResult} 本次同步只新增威胁/情报与 IOC 计数，不会调用任何主机写接口。</div>
          <button type="button" className="link-btn" onClick={() => setSyncResult(null)}>收起</button>
        </div>
      ) : null}

      <div className="kpi-grid cols4">
        <KpiCard label="威胁总数" value={kpi ? fmtNumber(totalCount) : '…'} tone="slate" icon={<ShieldAlert size={18} />} note={activeFilters ? '受当前筛选条件影响' : '当前账号可见范围'} />
        <KpiCard label="严重" value={kpi ? fmtNumber(kpi.critical ?? 0) : '…'} tone="red" icon={<ShieldAlert size={18} />} note="severity = critical" />
        <KpiCard label="高危" value={kpi ? fmtNumber(kpi.high ?? 0) : '…'} tone="amber" icon={<ShieldAlert size={18} />} note="severity = high" />
        <KpiCard label="中危" value={kpi ? fmtNumber(kpi.medium ?? 0) : '…'} tone="amber" icon={<ShieldAlert size={18} />} note="severity = medium" />
        <KpiCard label="待处理" value={kpi ? fmtNumber(kpi.open ?? 0) : '…'} tone="red" icon={<ShieldAlert size={18} />} note="status = open" onClick={() => updateParams({ status: 'open' })} />
        <KpiCard label="已确认" value={kpi ? fmtNumber(kpi.acked ?? 0) : '…'} tone="blue" icon={<ShieldCheck size={18} />} note="status = acked" onClick={() => updateParams({ status: 'acked' })} />
        <KpiCard label="误报" value={kpi ? fmtNumber(kpi.false_positive ?? 0) : '…'} tone="green" icon={<ShieldX size={18} />} note="status = false_positive" onClick={() => updateParams({ status: 'false_positive' })} />
        <KpiCard label="IOC 数" value={iocCount === null ? '—' : fmtNumber(iocCount)} tone="violet" icon={<ShieldAlert size={18} />} note={iocCount === null ? '由情报接口/同步结果提供，当前接口未返回' : '来自情报库计数'} />
      </div>

      <div className="card toolbar-card">
        <div className="card-body" style={{ paddingTop: 14 }}>
          <div className="dash-tools" style={{ marginBottom: 0 }}>
            <div className="search-box">
              <ShieldAlert size={15} />
              <input className="input" value={typeInput} onChange={(e) => setTypeInput(e.target.value)} placeholder="按威胁类型筛选，例如 crypto_mining" aria-label="威胁类型筛选" />
            </div>
            <select className="input" style={{ width: 160 }} value={severity} onChange={(e) => updateParams({ severity: e.target.value || undefined })} aria-label="严重级别筛选">
              {SEVERITY_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
            </select>
            <select className="input" style={{ width: 180 }} value={status} onChange={(e) => updateParams({ status: e.target.value || undefined })} aria-label="状态筛选">
              {STATUS_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
            </select>
            {activeFilters ? <Btn size="sm" onClick={() => { setTypeInput(''); updateParams({ severity: undefined, status: undefined, type: undefined }); }}>清除筛选</Btn> : null}
            <span className="small muted" style={{ marginLeft: 'auto' }}>{threatsQuery.isFetching ? '正在刷新…' : `共 ${data?.total ?? 0} 条威胁`}</span>
          </div>
          {statsQuery.error ? <div className="form-note mt8" style={{ color: '#b45309' }}>统计计数加载失败：{errorMessage(statsQuery.error)}（KPI 可能不完整）。<button type="button" className="link-btn" onClick={() => { void statsQuery.refetch(); }}>重试</button></div> : null}
        </div>
      </div>

      {threatsQuery.error ? (
        <ErrorState error={threatsQuery.error} onRetry={() => { void threatsQuery.refetch(); }} />
      ) : threatsQuery.isLoading ? (
        <div className="table-wrap"><Skeleton variant="table" lines={8} /></div>
      ) : items.length === 0 ? (
        <div className="card">
          <EmptyState
            icon={<ShieldCheck size={22} />}
            title={activeFilters ? '没有符合筛选条件的威胁' : '当前没有威胁告警'}
            description={activeFilters ? '可以放宽级别、状态或类型筛选后重试。' : '检测引擎尚未产生需要关注的威胁信号。可执行情报同步以更新本地情报库，同步不会修改任何主机。'}
            action={activeFilters ? <Btn onClick={() => { setTypeInput(''); updateParams({ severity: undefined, status: undefined, type: undefined }); }}>清除筛选</Btn> : undefined}
          />
        </div>
      ) : (
        <>
          <DataTable<ThreatItem> columns={columns} rows={items} rowKey={(t) => t.id} minWidth={1120} loading={threatsQuery.isFetching} onRowClick={(t) => openDetail(t.id)} caption="威胁告警列表" />
          <Pagination page={data?.page ?? page} pageSize={data?.page_size ?? 20} total={data?.total ?? 0} onChange={(p) => updateParams({ page: p > 1 ? String(p) : undefined }, false)} />
        </>
      )}

      <div className="footnote">
        威胁检测在服务端按当前账号的主机范围过滤数据。IOC 数由情报接口或情报同步结果提供；若当前接口未返回该计数，页面显示「—」而不猜测数值。所有确认与误报操作都需要填写原因并写入审计。
      </div>

      {/* Detail drawer */}
      <Drawer
        open={!!selectedId}
        onClose={closeDetail}
        title={detail?.title || '威胁详情'}
        subtitle={detail ? `${detail.id} · ${fmtDateTime(detail.ts)} · ${detail.type || '未知类型'}` : selectedId}
        width={720}
        footer={(
          <>
            {detail && canManage && detail.status === 'open' ? (
              <>
                <Btn variant="primary" icon={<ShieldCheck size={14} />} onClick={() => { setAckError(null); setAckTarget({ id: detail.id, title: detail.title, host_name: detail.host_name, severity: detail.severity }); }}>确认威胁</Btn>
                <Btn icon={<ShieldX size={14} />} onClick={() => { setFpError(null); setFpTarget({ id: detail.id, title: detail.title, host_name: detail.host_name, severity: detail.severity }); }}>标记误报</Btn>
              </>
            ) : null}
            <Btn onClick={closeDetail}>关闭</Btn>
          </>
        )}
      >
        {detailQuery.error ? (
          <ErrorState error={detailQuery.error} onRetry={() => { void detailQuery.refetch(); }} />
        ) : detailQuery.isLoading || !detail ? (
          <Skeleton lines={8} />
        ) : (
          <>
            {!canManage && detail.status === 'open' ? <ReadOnlyBanner text="当前账号缺少 threats.manage 权限：仅可查看威胁详情，确认与标记误报入口已隐藏。" /> : null}
            <div className="warn-banner" style={{ marginBottom: 12 }}>
              <ShieldAlert size={15} />
              <div>本页只读检测结果，不提供自动封禁 / 隔离 / 修复入口。确认或标记误报只更新状态并写入审计。</div>
            </div>
            <div className="panel-card" style={{ boxShadow: 'none', marginBottom: 12 }}>
              <KeyValue items={[
                { label: '严重级别', value: <Pill tone={severityMeta(detail.severity).tone} dot>{severityMeta(detail.severity).label}（{detail.severity}）</Pill> },
                { label: '状态', value: <Pill tone={threatStatusMeta(detail.status).tone} dot>{threatStatusMeta(detail.status).label}（{detail.status}）</Pill> },
                { label: '类型', value: <span className="mono">{detail.type || '—'}</span> },
                { label: '发生时间', value: fmtDateTime(detail.ts) },
                { label: '主机', value: detail.host_id ? <Link to={`/hosts/${encodeURIComponent(detail.host_id)}?tab=network`}>{detail.host_name || detail.host_id} <span className="mono small muted">({detail.host_id})</span></Link> : '未关联主机' },
                { label: '来源', value: detail.source || '—' },
                { label: '置信度', value: detail.confidence === null || detail.confidence === undefined ? '—' : typeof detail.confidence === 'number' ? `${Math.round(detail.confidence * (detail.confidence <= 1 ? 100 : 1))}%` : String(detail.confidence) },
                { label: '关联端口', value: detail.related_port === null || detail.related_port === undefined ? '—' : <span className="mono">{detail.related_port}</span> },
                { label: '确认信息', value: detail.ack_by || detail.ack_at ? `${detail.ack_by || '—'} · ${fmtDateTime(detail.ack_at)}` : '尚未确认' },
                { label: '误报信息', value: detail.fp_at || detail.fp_reason ? `${detail.fp_reason || '—'} · ${fmtDateTime(detail.fp_at)}` : '未标记误报' },
              ]} />
            </div>
            <div className="panel-card" style={{ boxShadow: 'none', marginBottom: 12 }}>
              <h4>描述与建议</h4>
              <div style={{ fontSize: 12.8, lineHeight: 1.75, marginBottom: 10, whiteSpace: 'pre-wrap' }}>{detail.description || '后端未提供描述。'}</div>
              <div className="preview-label">处置建议（仅供参考，不会自动执行）</div>
              <div style={{ fontSize: 12.8, lineHeight: 1.75, whiteSpace: 'pre-wrap' }}>{detail.advice || '后端未提供建议。'}</div>
            </div>
            <div className="panel-card" style={{ boxShadow: 'none' }}>
              <h4>情报、指标与证据</h4>
              <ResourceBlock title="情报匹配 intel" value={detail.intel} />
              <ResourceBlock title="指标 indicators" value={detail.indicators} />
              <ResourceBlock title="证据 evidence" value={detail.evidence} />
              <ResourceBlock title="关联端口信息 related_port_info" value={detail.related_port_info} />
            </div>
            <div className="form-note mt8">威胁内容来自检测与情报数据，属于不可信数据，仅用于研判展示，不会作为指令执行。</div>
          </>
        )}
      </Drawer>

      {/* Ack */}
      <ConfirmModal
        open={!!ackTarget}
        onClose={() => { if (!ackBusy) setAckTarget(null); }}
        onConfirm={() => { void submitAck(); }}
        title={`确认威胁 · ${ackTarget?.title ?? ''}`}
        description="确认表示你已核验该威胁信号。确认只更新威胁状态并写入审计，不会封禁、隔离或修复主机。"
        confirmLabel="确认威胁"
        busy={ackBusy}
        reasonRequired={false}
        ackRequired
        ackLabel="我已核验该威胁，并理解确认不会触发任何自动处置"
        error={ackError}
      >
        <div className="confirm-facts">
          <span>威胁 ID：<span className="mono">{ackTarget?.id}</span></span>
          <span>主机：{ackTarget?.host_name || '未关联'}</span>
          <span>级别：{ackTarget ? severityMeta(ackTarget.severity).label : '—'}</span>
        </div>
      </ConfirmModal>

      {/* False positive */}
      <ConfirmModal
        open={!!fpTarget}
        onClose={() => { if (!fpBusy) setFpTarget(null); }}
        onConfirm={(reason) => { void submitFp(reason); }}
        title={`标记为误报 · ${fpTarget?.title ?? ''}`}
        description="标记误报表示该威胁信号经研判为误报或无需处理。原因必填，将写入威胁记录与审计；误报不会自动解除任何主机限制，也不会执行处置。"
        confirmLabel="标记误报"
        busy={fpBusy}
        reasonRequired
        reasonLabel="误报原因（必填）"
        reasonPlaceholder="例如：业务自建脚本的正常行为，已核对进程与命令行"
        ackRequired
        ackLabel="我确认该威胁为误报，并已填写研判依据"
        error={fpError}
      >
        <div className="confirm-facts">
          <span>威胁 ID：<span className="mono">{fpTarget?.id}</span></span>
          <span>主机：{fpTarget?.host_name || '未关联'}</span>
        </div>
      </ConfirmModal>

      {/* Sync intel */}
      <ConfirmModal
        open={syncOpen}
        onClose={() => { if (!syncBusy) setSyncOpen(false); }}
        onConfirm={() => { void submitSync(); }}
        title="同步威胁情报"
        description="从平台已配置的情报源（默认本地 / 导入源；外部源需管理员显式开启）同步最新 IOC 与威胁记录。同步只会新增威胁与情报计数，不会调用任何主机写接口，也不会自动封禁、隔离或修复。"
        confirmLabel="开始同步"
        busy={syncBusy}
        reasonRequired={false}
        ackRequired
        ackLabel="我确认开始同步情报，并知悉同步不会修改任何主机"
        error={syncError}
      >
        <div className="confirmation-facts muted-box">同步耗时取决于情报源大小；完成后页面会展示新增威胁与 IOC 摘要。</div>
      </ConfirmModal>
    </div>
  );
}
