import { useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  AlertTriangle,
  ArrowRight,
  Award,
  BellRing,
  CheckCircle2,
  ChevronRight,
  Clock3,
  DatabaseBackup,
  ListChecks,
  Search,
  Server,
  ShieldAlert,
  UserCheck,
  X,
} from 'lucide-react';
import { api, buildQuery, errorMessage } from '../api/client';
import type {
  AlertItem,
  AuditEvent,
  DashboardCounts,
  DashboardSummary,
  Host,
  Job,
  Paginated,
} from '../types';
import {
  alertStatusMeta,
  fmtDateTime,
  fmtNumber,
  fmtRelative,
  jobStatusMeta,
  severityMeta,
} from '../lib/format';
import { useDebouncedValue } from '../lib/hooks';
import {
  Btn,
  EmptyState,
  ErrorState,
  KpiCard,
  PageHeader,
  Pagination,
  Pill,
  Segmented,
  Skeleton,
} from '../components/ui';
import HostCard from '../components/HostCard';

type Range = '1h' | '6h' | '24h';
type Quick = 'all' | 'attention' | 'offline' | 'alerts';

const QUICK_OPTIONS: { value: Quick; label: string }[] = [
  { value: 'all', label: '全部' },
  { value: 'attention', label: '异常' },
  { value: 'offline', label: '离线' },
  { value: 'alerts', label: '告警' },
];

const QUICK_LABEL: Record<Quick, string> = {
  all: '全部主机',
  attention: '需要关注的主机',
  offline: '离线主机',
  alerts: '有告警的主机',
};

export default function DashboardPage() {
  const navigate = useNavigate();
  const [range, setRange] = useState<Range>('24h');
  const [quick, setQuick] = useState<Quick>('all');
  const [q, setQ] = useState('');
  const [page, setPage] = useState(1);
  const debouncedQ = useDebouncedValue(q.trim(), 300);

  const summaryQuery = useQuery({
    queryKey: ['dashboard', 'summary', range],
    queryFn: ({ signal }) => api.get<DashboardSummary>(`/dashboard/summary${buildQuery({ range })}`, { signal }),
    refetchInterval: 60_000,
  });
  const summary = summaryQuery.data;

  const hostsQuery = useQuery({
    queryKey: ['dashboard', 'hosts', { q: debouncedQ, quick, page }],
    queryFn: ({ signal }) => api.get<Paginated<Host>>(`/hosts${buildQuery({
      tab: 'approved',
      page,
      page_size: 20,
      q: debouncedQ,
      quick: quick === 'all' ? undefined : quick,
    })}`, { signal }),
    enabled: !!summary,
    placeholderData: (prev) => {
      if (prev) return prev;
      if (page === 1 && quick === 'all' && !debouncedQ) return summary?.hosts_preview;
      return undefined;
    },
  });
  const hostsData = hostsQuery.data;

  const clearFilters = () => {
    setQ('');
    setQuick('all');
    setPage(1);
  };

  const viewAllLink = `/hosts${buildQuery({ q: debouncedQ, quick: quick === 'all' ? undefined : quick })}`;

  const counts = summary?.counts;
  const alertsPreview = summary?.alerts_preview ?? [];
  const threatsPreview = summary?.threats_preview ?? [];
  const recentJobs = summary?.recent_jobs ?? [];
  const recentChanges = summary?.recent_changes ?? [];
  const topGroups = useMemo(() => (summary?.groups ?? []).slice(0, 6), [summary]);
  const attention = summary?.attention ?? [];

  return (
    <div>
      <PageHeader
        title="运营总览"
        description="从当前账号可见的主机范围聚合，先看最需要关注的信号，再进入资产、告警与任务处理。所有计数和列表均由服务端按权限过滤。"
        meta={(
          <>
            <span className="tag blue">运营驾驶舱</span>
            <span className="pid">GET /dashboard/summary</span>
            {summary?.generated_at ? <span className="small muted">生成于 {fmtDateTime(summary.generated_at)}</span> : null}
          </>
        )}
        actions={(
          <>
            <Segmented<Range>
              ariaLabel="摘要时间范围"
              value={range}
              onChange={setRange}
              options={[{ value: '1h', label: '1h' }, { value: '6h', label: '6h' }, { value: '24h', label: '24h' }]}
            />
            <Btn icon={<BellRing size={15} />} onClick={() => navigate('/alerts')}>告警中心</Btn>
          </>
        )}
      />

      {summaryQuery.isLoading ? (
        <>
          <Skeleton variant="kpis" lines={5} />
          <div className="mt16"><Skeleton variant="cards" lines={3} /></div>
        </>
      ) : summaryQuery.error ? (
        <ErrorState error={summaryQuery.error} onRetry={() => { void summaryQuery.refetch(); }} />
      ) : !summary || !counts ? (
        <EmptyState title="暂无总览数据" description="后端返回了空的摘要。请稍后重试，或前往主机与接入查看资产。" action={<Link className="btn primary" to="/hosts">前往主机与接入</Link>} />
      ) : (
        <>
          {counts.hosts_total === 0 ? (
            <div className="warn-banner blue" style={{ alignItems: 'center' }}>
              <Server size={17} />
              <div style={{ flex: 1 }}>
                <b>还没有接入任何主机。</b> 生成接入 Token，在目标 Linux 主机上安装 Agent 并等待批准后，这里会显示主机健康、告警与任务概况。
              </div>
              <Link to="/hosts" className="btn primary">前往主机与接入</Link>
            </div>
          ) : null}

          <div className="kpi-grid">
            <KpiCard
              label="活跃告警"
              value={fmtNumber(counts.alerts_active)}
              tone={counts.alerts_critical > 0 ? 'red' : counts.alerts_active > 0 ? 'amber' : 'green'}
              icon={<BellRing size={18} />}
              note={<>严重 <b>{counts.alerts_critical}</b> · 警告 <b>{counts.alerts_warning}</b></>}
              onClick={() => navigate('/alerts?status=firing')}
            />
            <KpiCard
              label="在线主机"
              value={fmtNumber(counts.online)}
              suffix={`/ ${fmtNumber(counts.hosts_total)}`}
              tone="blue"
              icon={<Server size={18} />}
              note={<>离线 <b>{counts.offline}</b> · 待批准 <b>{counts.pending}</b></>}
              onClick={() => navigate('/hosts')}
            />
            <KpiCard
              label="待批准主机"
              value={fmtNumber(counts.pending)}
              tone={counts.pending > 0 ? 'amber' : 'green'}
              icon={<UserCheck size={18} />}
              note="新 Agent 首次接入需管理员批准"
              onClick={() => navigate('/hosts?tab=pending')}
            />
            <KpiCard
              label="即将到期证书"
              value={fmtNumber(counts.certs_expiring)}
              tone={counts.certs_expiring > 0 ? 'amber' : 'green'}
              icon={<Award size={18} />}
              note="30 天内到期或已过期"
              onClick={() => navigate('/probes?tab=certs')}
            />
            <KpiCard
              label="待处理威胁"
              value={fmtNumber(counts.threats_open)}
              tone={counts.threats_open > 0 ? 'violet' : 'green'}
              icon={<ShieldAlert size={18} />}
              note="只读检测，不自动封禁或隔离"
              onClick={() => navigate('/threats?status=open')}
            />
          </div>

          <div className="top-banner">
            <DatabaseBackup size={15} />
            <span>最近平台备份状态：<b style={{ color: 'var(--ink-2)' }}>{counts.backups_last_status || '暂无记录'}</b></span>
            <span>·</span>
            <span>执行中任务：<b style={{ color: 'var(--ink-2)' }}>{fmtNumber(counts.jobs_active)}</b></span>
            <Link to="/backup" className="link-btn" style={{ marginLeft: 'auto' }}>查看备份 <ChevronRight size={13} style={{ verticalAlign: -2 }} /></Link>
          </div>

          <div className="section-head">
            <h2>需要关注 Top 6</h2>
            <p>按离线 → 严重告警 → 警告 → 资源阈值排序，只展示最紧急的 6 台。</p>
            <div className="right-tools">
              <Link to="/hosts?quick=attention" className="btn sm ghost">查看全部关注主机 <ArrowRight size={13} /></Link>
            </div>
          </div>
          {attention.length === 0 ? (
            <div className="card">
              <EmptyState
                icon={<CheckCircle2 size={22} />}
                title="当前没有需要关注的主机"
                description={counts.hosts_total === 0 ? '接入主机后，这里会优先展示离线、告警或资源压力较大的主机。' : '所有可见主机均在线，且没有活跃告警或资源阈值触发。'}
              action={counts.hosts_total === 0 ? <Link className="btn" to="/hosts">前往主机与接入</Link> : undefined}
              />
            </div>
          ) : (
            <div className="attn-grid">
              {attention.slice(0, 6).map((h) => <HostCard key={h.id} host={h} />)}
            </div>
          )}

          <div className="section-head">
            <h2>分组健康</h2>
            <p>展示前 6 个分组；点击分组进入主机列表并自动带上分组筛选。</p>
            <div className="right-tools">
              <Link to="/hosts" className="btn sm ghost">主机与接入 <ArrowRight size={13} /></Link>
            </div>
          </div>
          {topGroups.length === 0 ? (
            <div className="card"><EmptyState title="暂无分组摘要" description="主机接入并分配分组后，这里会显示各分组的在线率、告警与资源峰值。" /></div>
          ) : (
            <div className="group-grid">
              {topGroups.map((g) => {
                const risk = g.offline > 0 || g.alerts_active > 0 || g.pending > 0;
                return (
                  <Link key={g.id} to={`/hosts${buildQuery({ group: g.id })}`} className={`group-tile ${risk ? 'has-risk' : ''}`}>
                    <div className="gt-top">
                      <span className="gt-name"><Server size={13} /> {g.name}</span>
                      <span className="gt-count">{fmtNumber(g.total)} 台</span>
                    </div>
                    <div className="gt-signals">
                      <span className="signal good"><i />{fmtNumber(g.online)} 在线</span>
                      {g.offline > 0 ? <span className="signal bad"><i />{fmtNumber(g.offline)} 离线</span> : null}
                      {g.pending > 0 ? <span className="signal mid"><i />{fmtNumber(g.pending)} 待批准</span> : null}
                      {g.alerts_active > 0 ? <span className="signal bad"><i />{fmtNumber(g.alerts_active)} 告警</span> : <span className="muted small">无活跃告警</span>}
                    </div>
                    <div className="gt-peaks">
                      <span>{g.env || '—'}</span>
                      <span>CPU 峰值 <b>{g.cpu_percent === null || g.cpu_percent === undefined ? '—' : `${Math.round(g.cpu_percent)}%`}</b></span>
                      <span>内存 <b>{g.memory_percent === null || g.memory_percent === undefined ? '—' : `${Math.round(g.memory_percent)}%`}</b></span>
                      <span>磁盘 <b>{g.disk_percent === null || g.disk_percent === undefined ? '—' : `${Math.round(g.disk_percent)}%`}</b></span>
                    </div>
                  </Link>
                );
              })}
            </div>
          )}

          <div className="section-head">
            <h2>全部主机</h2>
            <p>支持服务端搜索与快捷筛选，每页 20 张主机卡；完整分页表格在「主机与接入」。</p>
            <div className="right-tools">
              <Link to={viewAllLink} className="btn sm ghost">
                查看全部{hostsData ? ` ${hostsData.total}` : ''} 台 <ArrowRight size={13} />
              </Link>
            </div>
          </div>
          <div className="card">
            <div className="card-body">
              <div className="dash-tools">
                <div className="search-box">
                  <Search size={15} />
                  <input
                    className="input"
                    value={q}
                    onChange={(e) => { setQ(e.target.value); setPage(1); }}
                    placeholder="搜索主机名、IP、角色或分组"
                    aria-label="搜索主机"
                  />
                </div>
                <div className="chips">
                  {QUICK_OPTIONS.map((o) => (
                    <button
                      key={o.value}
                      type="button"
                      className={`chip ${quick === o.value ? 'active' : ''}`}
                      aria-pressed={quick === o.value}
                      onClick={() => { setQuick(o.value); setPage(1); }}
                    >
                      {o.label}
                    </button>
                  ))}
                </div>
                <span className="small muted" style={{ marginLeft: 'auto' }}>
                  {hostsQuery.isFetching ? '正在刷新…' : `${QUICK_LABEL[quick]} · 共 ${hostsData?.total ?? 0} 台`}
                </span>
                {(quick !== 'all' || q) ? (
                  <Btn size="xs" icon={<X size={12} />} onClick={clearFilters}>清除筛选</Btn>
                ) : null}
              </div>

              {hostsQuery.error ? (
                <ErrorState error={hostsQuery.error} onRetry={() => { void hostsQuery.refetch(); }} compact />
              ) : hostsQuery.isLoading && !hostsData ? (
                <Skeleton variant="cards" lines={6} />
              ) : hostsData && hostsData.items.length > 0 ? (
                <>
                  <div className="host-grid">
                    {hostsData.items.map((h) => <HostCard key={h.id} host={h} />)}
                  </div>
                  <Pagination page={page} pageSize={hostsData.page_size || 20} total={hostsData.total} onChange={setPage} />
                </>
              ) : debouncedQ || quick !== 'all' ? (
                <EmptyState
                  icon={<Search size={22} />}
                  title="没有符合条件的主机"
                  description={`没有找到${QUICK_LABEL[quick]}${debouncedQ ? `中匹配「${debouncedQ}」的记录` : ''}。可以调整搜索词或筛选条件。`}
                  action={<Btn onClick={clearFilters}>清除筛选</Btn>}
                />
              ) : (
                <EmptyState
                  icon={<Server size={22} />}
                  title="还没有已批准的主机"
                  description="通过「接入主机」生成一次性安装命令，在目标主机运行 Agent 并批准后，主机卡片会出现在这里。"
              action={<Link className="btn" to="/hosts">前往主机与接入</Link>}
                />
              )}
            </div>
          </div>

          <div className="two-col" style={{ marginTop: 20 }}>
            <div className="stack-md">
              <div className="card">
                <div className="card-head pad">
                  <div className="flex1">
                    <h3 className="card-title"><BellRing size={16} /> 活跃告警预览</h3>
                    <div className="card-sub">最多展示 5 条活跃告警，点击进入告警详情处理。</div>
                  </div>
                  <Link to="/alerts" className="btn sm ghost">全部告警 <ArrowRight size={13} /></Link>
                </div>
                <div className="card-body" style={{ paddingTop: 0 }}>
                  {alertsPreview.length === 0 ? (
                    <EmptyState icon={<CheckCircle2 size={22} />} title="当前没有活跃告警" description="触发中的告警会出现在这里；你也可以查看历史告警与规则。" action={<Link className="btn sm" to="/alerts?tab=history">查看历史告警</Link>} />
                  ) : (
                    <div className="timeline">
                      {alertsPreview.slice(0, 5).map((a: AlertItem) => {
                        const sev = severityMeta(a.severity);
                        const st = alertStatusMeta(a.status);
                        return (
                          <button
                            key={a.id}
                            type="button"
                            className="tl-item"
                            style={{ border: 0, background: 'transparent', padding: '0 0 2px', textAlign: 'left', cursor: 'pointer', width: '100%', font: 'inherit' }}
                            onClick={() => navigate(`/alerts/${encodeURIComponent(a.id)}`)}
                          >
                            <span className="tl-time">{fmtRelative(a.started_at)}</span>
                            <span className="tl-axis"><span className={`tl-dot ${sev.tone === 'crit' ? 'red' : sev.tone === 'warn' ? 'amber' : 'blue'}`}><AlertTriangle size={12} /></span></span>
                            <span className="tl-content" style={{ display: 'block' }}>
                              <span style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                                <b className="tt" style={{ fontSize: 12.5 }}>{a.rule_name || a.summary || '未命名告警'}</b>
                                <Pill tone={sev.tone}>{sev.label}</Pill>
                                <Pill tone={st.tone}>{st.label}</Pill>
                                {a.host_name ? <span className="tag blue">{a.host_name}</span> : null}
                              </span>
                              <span className="tm" style={{ display: 'block' }}>{a.summary}</span>
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>

              {threatsPreview.length > 0 ? (
                <div className="card">
                  <div className="card-head pad">
                    <div className="flex1">
                      <h3 className="card-title"><ShieldAlert size={16} /> 威胁告警预览</h3>
                      <div className="card-sub">只读检测结果，不自动封禁、隔离或修复。</div>
                    </div>
                    <Link to="/threats" className="btn sm ghost">全部威胁 <ArrowRight size={13} /></Link>
                  </div>
                  <div className="card-body" style={{ paddingTop: 0 }}>
                    {threatsPreview.slice(0, 3).map((t) => {
                      const sev = severityMeta(t.severity);
                      return (
                        <div className="mini-row" key={t.id}>
                          <ShieldAlert size={15} style={{ color: sev.tone === 'crit' ? '#dc2626' : sev.tone === 'warn' ? '#d97706' : '#64748b' }} />
                          <div style={{ minWidth: 0, flex: 1 }}>
                            <div className="m-title ellipsis">{t.title}</div>
                            <div className="m-sub">{t.host_name || '—'} · {t.type || '未知类型'} · {fmtRelative(t.ts)}</div>
                          </div>
                          <Pill tone={sev.tone}>{sev.label}</Pill>
                        </div>
                      );
                    })}
                  </div>
                </div>
              ) : null}
            </div>

            <div className="side-stack">
              <div className="card">
                <div className="card-head pad">
                  <div className="flex1">
                    <h3 className="card-title"><ListChecks size={16} /> 最近任务</h3>
                    <div className="card-sub">最近 4 个受控动作任务，点击查看逐主机结果。</div>
                  </div>
                  <Link to="/jobs" className="btn sm ghost">任务中心 <ArrowRight size={13} /></Link>
                </div>
                <div className="card-body" style={{ paddingTop: 0 }}>
                  {recentJobs.length === 0 ? (
                    <EmptyState icon={<ListChecks size={22} />} title="还没有任务记录" description="从剧本与受控动作或批量执行发起任务后，会显示在这里。" action={<Link className="btn sm primary" to="/runbooks">打开剧本与受控动作</Link>} />
                  ) : (
                    recentJobs.slice(0, 4).map((j: Job) => {
                      const st = jobStatusMeta(j.status);
                      return (
                        <button
                          type="button"
                          key={j.id}
                          className="mini-row"
                          style={{ width: '100%', border: 0, borderBottom: '1px solid var(--line-2)', background: 'transparent', cursor: 'pointer', textAlign: 'left', font: 'inherit' }}
                          onClick={() => navigate(`/jobs?job=${encodeURIComponent(j.id)}`)}
                        >
                          <Clock3 size={15} />
                          <div style={{ minWidth: 0, flex: 1 }}>
                            <div className="m-title ellipsis">{j.title || j.type}</div>
                            <div className="m-sub">{j.target_count ?? 0} 台目标 · 成功 {j.success_count ?? 0} · 失败 {j.failed_count ?? 0}</div>
                          </div>
                          <Pill tone={st.tone}>{st.label}</Pill>
                        </button>
                      );
                    })
                  )}
                </div>
              </div>

              <div className="card">
                <div className="card-head pad">
                  <div className="flex1">
                    <h3 className="card-title"><AlertTriangle size={16} /> 最近变更</h3>
                    <div className="card-sub">来自审计链路的最新 5 条操作记录。</div>
                  </div>
                  <Link to="/audit" className="btn sm ghost">审计中心 <ArrowRight size={13} /></Link>
                </div>
                <div className="card-body" style={{ paddingTop: 0 }}>
                  {recentChanges.length === 0 ? (
                    <EmptyState title="暂无变更记录" description="登录、配置修改与受控动作都会写入审计链路。" />
                  ) : (
                    recentChanges.slice(0, 5).map((c: AuditEvent) => (
                      <Link
                        key={`${c.seq}-${c.request_id ?? ''}`}
                        to={`/audit?action=${encodeURIComponent(c.action)}`}
                        className="mini-row"
                        style={{ color: 'inherit', textDecoration: 'none' }}
                      >
                        <span className="tag mono">{c.action}</span>
                        <div style={{ minWidth: 0, flex: 1 }}>
                          <div className="m-title ellipsis">{c.actor_name || c.actor_type || '系统'} · {c.target_type || '—'}{c.target_id ? ` ${c.target_id}` : ''}</div>
                          <div className="m-sub">{c.result === 'success' ? '成功' : c.result || '—'}{c.result_code ? ` · ${c.result_code}` : ''}</div>
                        </div>
                        <span className="m-time">{fmtRelative(c.ts)}</span>
                      </Link>
                    ))
                  )}
                </div>
              </div>
            </div>
          </div>

          <div className="footnote">
            总览接口按当前账号权限与主机范围聚合，摘要缓存为短时缓存。范围外的主机不会出现在计数、分组或预览列表里。若数据与预期不符，请先确认账号的 scope_groups 与角色权限。
          </div>
        </>
      )}
    </div>
  );
}
