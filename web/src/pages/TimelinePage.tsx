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
import type { Host, Paginated, TimelineItem } from '../types';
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
  Segmented,
  Skeleton,
} from '../components/ui';

type Range = '24h' | '7d';

const TYPE_OPTIONS = [
  { value: '', label: '全部类型' },
  { value: 'host', label: '主机' },
  { value: 'alert', label: '告警' },
  { value: 'threat', label: '威胁' },
  { value: 'job', label: '任务/动作' },
  { value: 'audit', label: '审计/变更' },
  { value: 'backup', label: '备份' },
];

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

export default function TimelinePage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const { can } = useAuth();
  const canRead = can('timeline.read');

  const rangeParam = searchParams.get('range');
  const range: Range = rangeParam === '7d' ? '7d' : '24h';
  const hostId = searchParams.get('host_id') ?? '';
  const type = searchParams.get('type') ?? '';
  const [typeInput, setTypeInput] = useState(type);
  const [hostInput, setHostInput] = useState('');
  const typeDebounced = useDebouncedValue(typeInput.trim(), 350);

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

  const hostsQuery = useQuery({
    queryKey: ['timeline', 'hosts'],
    queryFn: ({ signal }) => api.get<Paginated<Host>>(`/hosts${buildQuery({ tab: 'approved', page_size: 100, page: 1 })}`, { signal }),
    enabled: can('hosts.read'),
    staleTime: 60_000,
    retry: false,
  });
  const hosts = hostsQuery.data?.items ?? [];

  const timelineQuery = useQuery({
    queryKey: ['timeline', 'list', { range, hostId, type }],
    queryFn: ({ signal }) => api.get<{ items: TimelineItem[] } | TimelineItem[]>(`/timeline${buildQuery({
      range,
      host_id: hostId || undefined,
      type: type || undefined,
    })}`, { signal }),
    enabled: canRead,
    retry: false,
    refetchInterval: 30_000,
  });
  const rawItems = useMemo<TimelineItem[]>(() => {
    const d = timelineQuery.data;
    if (!d) return [];
    return Array.isArray(d) ? d : (d.items ?? []);
  }, [timelineQuery.data]);
  const items = useMemo(() => [...rawItems].sort((a, b) => new Date(b.ts).getTime() - new Date(a.ts).getTime()), [rawItems]);

  // When range is 7d, show date alongside time.
  const hostFiltered = !!hostId;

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
        description="把主机、告警、威胁、受控任务、备份与审计变更串成统一时间线，便于回溯「发生了什么、谁在何时操作」。数据由服务端按当前账号的主机范围过滤。"
        meta={(
          <>
            <span className="tag blue">运营</span>
            <span className="pid">GET /timeline?range=24h|7d&amp;host_id=&amp;type=</span>
          </>
        )}
        actions={(
          <>
            <Segmented<Range>
              value={range}
              onChange={(v) => updateParams({ range: v === '24h' ? undefined : v })}
              ariaLabel="时间线范围"
              options={[{ value: '24h', label: '近 24 小时' }, { value: '7d', label: '近 7 天' }]}
            />
            <Btn icon={<RefreshCw size={14} />} loading={timelineQuery.isFetching} onClick={() => { void timelineQuery.refetch(); }}>刷新</Btn>
          </>
        )}
      />

      <div className="card toolbar-card">
        <div className="card-body" style={{ paddingTop: 14 }}>
          <div className="dash-tools" style={{ marginBottom: 0 }}>
            <div>
              <label className="small muted" htmlFor="tl-host" style={{ marginRight: 6 }}>主机</label>
              <select id="tl-host" className="input" style={{ width: 220, display: 'inline-block' }} value={hostId} onChange={(e) => updateParams({ host_id: e.target.value || undefined })}>
                <option value="">全部主机</option>
                {hosts.map((h) => <option key={h.id} value={h.id}>{h.name}</option>)}
                {hostId && !hosts.some((h) => h.id === hostId) ? <option value={hostId}>{hostId}</option> : null}
              </select>
            </div>
            <div>
              <label className="small muted" htmlFor="tl-type" style={{ marginRight: 6 }}>类型</label>
              <select id="tl-type" className="input" style={{ width: 150, display: 'inline-block' }} value={typeInput} onChange={(e) => setTypeInput(e.target.value)}>
                {TYPE_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
                {typeInput && !TYPE_OPTIONS.some((o) => o.value === typeInput) ? <option value={typeInput}>{typeInput}</option> : null}
              </select>
            </div>
            <div className="search-box" style={{ maxWidth: 220 }}>
              <Search size={15} />
              <input className="input" value={hostInput} onChange={(e) => setHostInput(e.target.value)} placeholder="按主机名筛选下拉选项（本地）" aria-label="本地筛选主机下拉选项" />
            </div>
            {hostId || type ? <Btn size="sm" onClick={() => updateParams({ host_id: undefined, type: undefined })}>清除筛选</Btn> : null}
            <span className="small muted" style={{ marginLeft: 'auto' }}>
              {timelineQuery.isFetching ? '正在刷新…' : `共 ${items.length} 条事件 · ${range === '7d' ? '近 7 天' : '近 24 小时'}`}
            </span>
          </div>
          {hostsQuery.error ? <div className="form-note mt8" style={{ color: '#b45309' }}>主机筛选列表加载失败：{errorMessage(hostsQuery.error)}。<button type="button" className="link-btn" onClick={() => { void hostsQuery.refetch(); }}>重试</button></div> : null}
          {hostInput.trim() ? (
            <div className="form-note mt8">
              本地筛选：{hosts.filter((h) => (h.name || '').toLowerCase().includes(hostInput.trim().toLowerCase())).slice(0, 8).map((h) => (
                <button key={h.id} type="button" className="link-btn" style={{ marginRight: 8 }} onClick={() => { updateParams({ host_id: h.id }); setHostInput(''); }}>{h.name}</button>
              ))}
              {hosts.filter((h) => (h.name || '').toLowerCase().includes(hostInput.trim().toLowerCase())).length === 0 ? '没有匹配的主机' : ''}
            </div>
          ) : null}
        </div>
      </div>

      {timelineQuery.error ? (
        <ErrorState error={timelineQuery.error} onRetry={() => { void timelineQuery.refetch(); }} />
      ) : timelineQuery.isLoading ? (
        <div className="panel-card"><Skeleton lines={8} /></div>
      ) : items.length === 0 ? (
        <div className="card">
          <EmptyState
            icon={<History size={22} />}
            title="所选条件下没有时间线事件"
            description={hostFiltered || type ? '可以清空主机或类型筛选，或切换到近 7 天后再查看。' : '最近 24 小时内没有记录到主机、告警、任务或审计相关事件。可以切换到近 7 天查看更早的记录。'}
            action={hostFiltered || type ? <Btn onClick={() => updateParams({ host_id: undefined, type: undefined })}>清除筛选</Btn> : <Btn onClick={() => updateParams({ range: '7d' })}>查看近 7 天</Btn>}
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
                    <div>{range === '7d' ? fmtDateTime(item.ts).slice(5, 10) : ''}</div>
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
        时间线事件由服务端按当前账号的主机范围过滤；点击关联链接可跳转到对应告警、威胁、任务、主机或审计页面。事件内容只读，不提供修改或处置入口；需要处置时请进入对应模块并遵循受控流程。
      </div>
    </div>
  );
}
