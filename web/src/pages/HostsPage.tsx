import { useEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  CheckCircle2,
  LayoutGrid,
  List,
  Network,
  Plus,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  Wrench,
  X,
  XCircle,
} from 'lucide-react';
import { api, buildQuery, errorMessage } from '../api/client';
import type { Host, HostGroup, Paginated } from '../types';
import {
  fmtDateTime,
  fmtRelative,
  hostStatusMeta,
} from '../lib/format';
import { useDebouncedValue } from '../lib/hooks';
import { useAuth } from '../hooks/useAuth';
import {
  Btn,
  ConfirmModal,
  DataTable,
  EmptyState,
  ErrorState,
  Field,
  Meter,
  PageHeader,
  Pagination,
  Pill,
  ReadOnlyBanner,
  Segmented,
  Skeleton,
  Tabs,
  type Column,
} from '../components/ui';
import HostCard from '../components/HostCard';
import EnrollmentWizard from '../components/EnrollmentWizard';
import { useToast } from '../components/Toast';

type HostTab = 'approved' | 'pending' | 'all';
type Quick = 'all' | 'attention' | 'offline' | 'alerts';
type ViewMode = 'table' | 'cards';

const TABS: { key: HostTab; label: string }[] = [
  { key: 'approved', label: '已批准' },
  { key: 'pending', label: '待批准' },
  { key: 'all', label: '全部' },
];

const QUICK: { value: Quick; label: string }[] = [
  { value: 'all', label: '全部' },
  { value: 'attention', label: '需要关注' },
  { value: 'offline', label: '离线' },
  { value: 'alerts', label: '有告警' },
];

export default function HostsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const toast = useToast();
  const { can, readOnly } = useAuth();
  const canRead = can('hosts.read');
  const canManage = can('hosts.manage');

  const tabParam = searchParams.get('tab');
  const tab: HostTab = tabParam === 'pending' || tabParam === 'all' ? tabParam : 'approved';
  const q = searchParams.get('q') ?? '';
  const group = searchParams.get('group') ?? '';
  const quickParam = searchParams.get('quick');
  const quick: Quick = quickParam === 'attention' || quickParam === 'offline' || quickParam === 'alerts' ? quickParam : 'all';
  const page = Math.max(1, Number(searchParams.get('page')) || 1);

  const [qInput, setQInput] = useState(q);
  const [view, setView] = useState<ViewMode>('table');
  const [wizardOpen, setWizardOpen] = useState(false);
  const wizardAutoRef = useRef(false);

  const updateParams = (patch: Record<string, string | undefined>, resetPage = true) => {
    const next = new URLSearchParams(searchParams);
    for (const [k, v] of Object.entries(patch)) {
      if (v === undefined || v === '') next.delete(k);
      else next.set(k, v);
    }
    if (resetPage) next.delete('page');
    setSearchParams(next, { replace: true });
  };

  // Sync external URL changes (topbar search, dashboard links) into the input.
  useEffect(() => {
    setQInput(q);
  }, [q]);

  const debouncedQ = useDebouncedValue(qInput.trim(), 300);
  useEffect(() => {
    if (debouncedQ !== q) {
      updateParams({ q: debouncedQ || undefined });
    }
    // eslint-disable-next-line react-hooks-exhaustive-deps
  }, [debouncedQ]);

  // Deep link from dashboard: /hosts?wizard=1
  useEffect(() => {
    if (wizardAutoRef.current) return;
    if (searchParams.get('wizard') === '1') {
      wizardAutoRef.current = true;
      if (canManage) setWizardOpen(true);
      const next = new URLSearchParams(searchParams);
      next.delete('wizard');
      setSearchParams(next, { replace: true });
    }
  }, [searchParams, canManage, setSearchParams]);

  const groupsQuery = useQuery({
    queryKey: ['host-groups'],
    queryFn: ({ signal }) => api.get<{ items: HostGroup[] }>('/host-groups', { signal }),
    enabled: canRead,
    staleTime: 60_000,
  });
  const groups = groupsQuery.data?.items ?? [];

  const countQuery = (t: HostTab) => ({
    queryKey: ['hosts', 'count', t],
    queryFn: ({ signal }: { signal: AbortSignal }) => api.get<Paginated<Host>>(`/hosts${buildQuery({ tab: t, page_size: 1, page: 1 })}`, { signal }),
    select: (d: Paginated<Host>) => d.total,
    enabled: canRead,
    staleTime: 15_000,
  });
  const approvedCount = useQuery(countQuery('approved'));
  const pendingCount = useQuery(countQuery('pending'));
  const allCount = useQuery(countQuery('all'));

  const effectiveQuick = tab === 'pending' ? 'all' : quick;
  const hostsQuery = useQuery({
    queryKey: ['hosts', 'list', { tab, q, group, quick: effectiveQuick, page }],
    queryFn: ({ signal }) => api.get<Paginated<Host>>(`/hosts${buildQuery({
      tab,
      page,
      page_size: 20,
      q,
      group,
      quick: effectiveQuick === 'all' ? undefined : effectiveQuick,
    })}`, { signal }),
    placeholderData: (prev) => prev,
    enabled: canRead,
  });
  const data = hostsQuery.data;

  const [maintenanceHost, setMaintenanceHost] = useState<Host | null>(null);
  const [maintenanceMinutes, setMaintenanceMinutes] = useState('60');
  const [maintenanceReason, setMaintenanceReason] = useState('');
  const [maintenanceAck, setMaintenanceAck] = useState(false);
  const [maintenanceBusy, setMaintenanceBusy] = useState(false);
  const [maintenanceError, setMaintenanceError] = useState<string | null>(null);
  const [decision, setDecision] = useState<{ host: Host; kind: 'approve' | 'reject' } | null>(null);
  const [decisionBusy, setDecisionBusy] = useState(false);
  const [decisionError, setDecisionError] = useState<string | null>(null);

  const invalidateAll = () => {
    qc.invalidateQueries({ queryKey: ['hosts'] });
    qc.invalidateQueries({ queryKey: ['dashboard'] });
    qc.invalidateQueries({ queryKey: ['host', 'detail'] });
    qc.invalidateQueries({ queryKey: ['host-groups'] });
  };

  const openMaintenance = (h: Host) => {
    setMaintenanceHost(h);
    setMaintenanceMinutes('60');
    setMaintenanceReason('');
    setMaintenanceAck(false);
    setMaintenanceError(null);
  };

  const minutesNum = Number(maintenanceMinutes);
  const minutesValid = Number.isFinite(minutesNum) && minutesNum >= 1 && minutesNum <= 1440 && Number.isInteger(minutesNum);

  const submitMaintenance = async () => {
    if (!maintenanceHost) return;
    if (!minutesValid) {
      setMaintenanceError('维护时长需为 1-1440 分钟的整数。');
      return;
    }
    if (!maintenanceReason.trim()) {
      setMaintenanceError('请填写设置维护模式的原因。');
      return;
    }
    if (!maintenanceAck) {
      setMaintenanceError('请勾选确认。');
      return;
    }
    setMaintenanceBusy(true);
    setMaintenanceError(null);
    try {
      await api.post(`/hosts/${encodeURIComponent(maintenanceHost.id)}/maintenance`, {
        minutes: minutesNum,
        reason: maintenanceReason.trim(),
      });
      toast('ok', '已设置维护模式', `${maintenanceHost.name} 在 ${minutesNum} 分钟内静默告警与自动动作`);
      setMaintenanceHost(null);
      invalidateAll();
    } catch (err) {
      setMaintenanceError(errorMessage(err));
    } finally {
      setMaintenanceBusy(false);
    }
  };

  const submitDecision = async () => {
    if (!decision) return;
    setDecisionBusy(true);
    setDecisionError(null);
    try {
      await api.post(`/hosts/${encodeURIComponent(decision.host.id)}/${decision.kind}`);
      toast('ok', decision.kind === 'approve' ? '主机已批准' : '已拒绝该主机', decision.host.name);
      setDecision(null);
      invalidateAll();
    } catch (err) {
      setDecisionError(errorMessage(err));
    } finally {
      setDecisionBusy(false);
    }
  };

  const filtersActive = !!q || !!group || (tab !== 'pending' && quick !== 'all');
  const clearFilters = () => {
    setQInput('');
    updateParams({ q: undefined, group: undefined, quick: undefined });
  };

  const columns = useMemo<Column<Host>[]>(() => [
    {
      key: 'host',
      title: '主机 / IP',
      width: 200,
      render: (h) => (
        <div style={{ minWidth: 0 }}>
          <Link to={`/hosts/${encodeURIComponent(h.id)}`} className="cell-main" style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <Server size={14} style={{ color: '#64748b' }} />
            {h.display_name || h.name}
          </Link>
          <div className="cell-sub mono">{(h.ip_list ?? []).join(', ') || '—'}</div>
          {h.display_name && h.display_name !== h.name ? <div className="cell-sub">主机名 {h.name}</div> : null}
          {h.role ? <div className="cell-sub">{h.role}</div> : null}
        </div>
      ),
    },
    {
      key: 'group',
      title: '分组 / 环境',
      width: 130,
      render: (h) => (
        <div>
          <div className="strong">{h.group_name || '未分组'}</div>
          <div className="cell-sub"><span className="tag">{h.env || '—'}</span></div>
        </div>
      ),
    },
    {
      key: 'status',
      title: '状态',
      width: 116,
      render: (h) => {
        const meta = hostStatusMeta(h.status, h.maintenance_until);
        return (
          <div>
            <Pill tone={meta.tone} dot>{meta.label}</Pill>
            {h.maintenance_until && h.status === 'online' && new Date(h.maintenance_until).getTime() > Date.now() ? (
              <div className="cell-sub">至 {fmtDateTime(h.maintenance_until)}</div>
            ) : null}
          </div>
        );
      },
    },
    {
      key: 'risk',
      title: '待关注原因',
      width: 190,
      render: (h) => {
        const reasons = h.risk_reasons ?? [];
        if (h.status === 'pending') return <span className="muted">等待管理员批准</span>;
        if (reasons.length === 0) return <span className="signal good"><i />正常</span>;
        const danger = h.status === 'offline' || h.status === 'revoked' || h.alert_critical > 0;
        return (
          <div className="pill-row">
            {reasons.map((r) => (
              <span key={r} className="tag" style={danger ? { color: '#b91c1c', background: '#fef2f2' } : { color: '#b45309', background: '#fffbeb' }}>{r}</span>
            ))}
          </div>
        );
      },
    },
    {
      key: 'metrics',
      title: 'CPU / 内存 / 磁盘',
      width: 150,
      render: (h) => (
        <div className="stack-sm" style={{ gap: 4 }}>
          {([['CPU', h.cpu_percent], ['内存', h.memory_percent], ['磁盘', h.disk_percent]] as [string, number | null][]).map(([label, value]) => (
            <div key={label} style={{ display: 'grid', gridTemplateColumns: '32px 1fr', alignItems: 'center', gap: 6 }}>
              <span className="small muted">{label}</span>
              <Meter value={value} width={56} />
            </div>
          ))}
        </div>
      ),
    },
    {
      key: 'agent',
      title: 'Agent / 最近心跳',
      width: 150,
      render: (h) => (
        <div>
          <div className="mono small">{h.agent_version || '—'}</div>
          <div className="cell-sub" title={fmtDateTime(h.last_heartbeat_at || h.last_seen_at)}>
            心跳 {fmtRelative(h.last_heartbeat_at || h.last_seen_at)}
          </div>
          {h.last_scrape_ok === false ? (
            <div className="cell-sub" style={{ color: '#b45309' }} title={h.last_scrape_error || ''}>
              <AlertTriangle size={11} style={{ verticalAlign: -2 }} /> 最近拉取失败
            </div>
          ) : h.last_scrape_ok === true ? (
            <div className="cell-sub" style={{ color: '#047857' }}>最近拉取正常</div>
          ) : null}
        </div>
      ),
    },
    {
      key: 'actions',
      title: '操作',
      width: 210,
      render: (h) => {
        const pending = h.status === 'pending';
        const canMaintain = h.status === 'online';
        return (
          <div className="table-actions">
            {pending && canManage ? (
              <>
                <Btn size="sm" variant="primary" onClick={() => { setDecisionError(null); setDecision({ host: h, kind: 'approve' }); }}>批准</Btn>
                <Btn size="sm" danger onClick={() => { setDecisionError(null); setDecision({ host: h, kind: 'reject' }); }}>拒绝</Btn>
              </>
            ) : null}
            <Btn size="sm" onClick={() => navigate(`/hosts/${encodeURIComponent(h.id)}`)}>查看</Btn>
            {!pending ? (
              <>
                <Btn size="sm" icon={<Network size={13} />} onClick={() => navigate(`/hosts/${encodeURIComponent(h.id)}?tab=network`)} disabled={!canRead}>网络</Btn>
                {canManage ? (
                  <Btn
                    size="sm"
                    icon={<Wrench size={13} />}
                    disabled={!canMaintain}
                    title={canMaintain ? '设置维护模式' : '仅在线主机可设置维护模式'}
                    onClick={() => openMaintenance(h)}
                  >
                    维护
                  </Btn>
                ) : null}
              </>
            ) : (
              <Btn size="sm" onClick={() => navigate(`/hosts/${encodeURIComponent(h.id)}`)}>详情</Btn>
            )}
          </div>
        );
      },
    },
  ], [canManage, canRead, navigate]);

  const tabItems = TABS.map((t) => ({
    key: t.key,
    label: t.label,
    count: t.key === 'approved' ? approvedCount.data : t.key === 'pending' ? pendingCount.data : allCount.data,
  }));

  if (!canRead) {
    return (
      <div>
        <PageHeader title="主机与接入" description="查看授权范围内主机、审批新主机接入并管理维护模式。" />
        <ErrorState error={new Error('当前账号缺少 hosts.read 权限，无法查看主机列表。')} title="没有访问权限" />
      </div>
    );
  }

  return (
    <div>
      <PageHeader
        title="主机与接入"
        description="面向 Linux 主机群的资产视图：服务端搜索、分组与快捷筛选、分页浏览。新 Agent 首次注册后进入「待批准」，批准前不采集指标、不可读日志、不能执行任何动作。"
        meta={(
          <>
            <span className="tag blue">资产与可观测</span>
            <span className="pid">GET /hosts?tab=&amp;page=&amp;page_size=20</span>
          </>
        )}
        actions={canManage ? (
          <Btn variant="primary" icon={<Plus size={15} />} onClick={() => setWizardOpen(true)}>接入主机</Btn>
        ) : undefined}
      />

      {!canManage ? (
        <ReadOnlyBanner text={readOnly ? '当前账号为只读成员：可以查看授权范围内主机，接入、批准、拒绝与维护等写操作已禁用。' : '当前账号缺少 hosts.manage 权限：可以查看授权范围内主机，写操作入口已禁用。'} />
      ) : null}

      <Tabs
        items={tabItems}
        value={tab}
        onChange={(k) => updateParams({ tab: k === 'approved' ? undefined : k, quick: undefined, page: undefined })}
      />

      <div className="card toolbar-card">
        <div className="card-body" style={{ paddingTop: 14 }}>
          <div className="dash-tools" style={{ marginBottom: 0 }}>
            <div className="search-box">
              <Search size={15} />
              <input
                className="input"
                value={qInput}
                onChange={(e) => setQInput(e.target.value)}
                placeholder="搜索主机名、IP、角色或分组"
                aria-label="搜索主机"
              />
              {qInput ? (
                <button type="button" className="search-clear" aria-label="清空搜索" onClick={() => { setQInput(''); updateParams({ q: undefined }); }}>
                  <X size={13} />
                </button>
              ) : null}
            </div>
            <select
              className="input"
              style={{ width: 190, flex: '0 1 190px' }}
              value={group}
              onChange={(e) => updateParams({ group: e.target.value || undefined })}
              aria-label="按分组筛选"
            >
              <option value="">全部分组</option>
              {groups.map((g) => <option key={g.id} value={g.id}>{g.name}{g.env ? ` · ${g.env}` : ''}</option>)}
            </select>
            {tab !== 'pending' ? (
              <div className="chips">
                {QUICK.map((qq) => (
                  <button
                    key={qq.value}
                    type="button"
                    className={`chip ${quick === qq.value ? 'active' : ''}`}
                    aria-pressed={quick === qq.value}
                    onClick={() => updateParams({ quick: qq.value === 'all' ? undefined : qq.value })}
                  >
                    {qq.label}
                  </button>
                ))}
              </div>
            ) : (
              <span className="small muted">待批准主机不参与快捷筛选</span>
            )}
            <span className="small muted" style={{ marginLeft: 'auto' }}>
              {hostsQuery.isFetching ? '正在刷新…' : `当前筛选 ${data?.total ?? 0} 台 · 每页 20 台`}
            </span>
            <Btn size="sm" icon={<RefreshCw size={13} />} onClick={() => { void hostsQuery.refetch(); }} aria-label="刷新主机列表">刷新</Btn>
            <Segmented<ViewMode>
              ariaLabel="切换列表视图"
              value={view}
              onChange={setView}
              options={[
                { value: 'table', label: '列表' },
                { value: 'cards', label: '卡片' },
              ]}
            />
          </div>
          {groupsQuery.error ? (
            <div className="form-note mt8" style={{ color: '#b45309' }}>
              分组列表加载失败：{errorMessage(groupsQuery.error)}。<button type="button" className="link-btn" onClick={() => { void groupsQuery.refetch(); }}>重试</button>
            </div>
          ) : null}
        </div>
      </div>

      {hostsQuery.error ? (
        <ErrorState error={hostsQuery.error} onRetry={() => { void hostsQuery.refetch(); }} />
      ) : hostsQuery.isLoading ? (
        <div className="table-wrap"><Skeleton variant="table" lines={8} /></div>
      ) : data && data.items.length > 0 ? (
        <>
          {view === 'table' ? (
            <DataTable<Host>
              columns={columns}
              rows={data.items}
              rowKey={(h) => h.id}
        minWidth={1080}
              loading={hostsQuery.isFetching}
              onRowClick={(h) => navigate(`/hosts/${encodeURIComponent(h.id)}`)}
              caption="主机列表"
            />
          ) : (
            <>
              <div className="host-grid">
                {data.items.map((h) => (
                  <div key={h.id} className="stack-sm" style={{ gap: 6 }}>
                    <HostCard host={h} />
                    <div className="table-actions" style={{ padding: '0 2px' }}>
                      {h.status === 'pending' && canManage ? (
                        <>
                          <Btn size="sm" variant="primary" onClick={() => { setDecisionError(null); setDecision({ host: h, kind: 'approve' }); }}>批准</Btn>
                          <Btn size="sm" danger onClick={() => { setDecisionError(null); setDecision({ host: h, kind: 'reject' }); }}>拒绝</Btn>
                        </>
                      ) : null}
                      {h.status !== 'pending' && canManage ? (
                        <Btn size="sm" icon={<Wrench size={13} />} disabled={h.status !== 'online'} onClick={() => openMaintenance(h)}>维护</Btn>
                      ) : null}
                      {h.status !== 'pending' ? (
                        <Link className="btn sm" to={`/hosts/${encodeURIComponent(h.id)}?tab=network`}><Network size={13} /> 网络</Link>
                      ) : null}
                    </div>
                  </div>
                ))}
              </div>
              <Pagination
                page={data.page ?? page}
                pageSize={data.page_size || 20}
                total={data.total}
                onChange={(p) => updateParams({ page: p > 1 ? String(p) : undefined }, false)}
              />
            </>
          )}
          {view === 'table' ? (
            <Pagination
              page={data.page ?? page}
              pageSize={data.page_size || 20}
              total={data.total}
              onChange={(p) => updateParams({ page: p > 1 ? String(p) : undefined }, false)}
            />
          ) : null}
        </>
      ) : (
        <div className="card">
          {filtersActive ? (
            <EmptyState
              icon={<Search size={22} />}
              title="没有符合条件的主机"
              description={`在「${TABS.find((t) => t.key === tab)?.label}」中没有找到匹配当前搜索 / 分组 / 快捷筛选的主机。`}
              action={<Btn onClick={clearFilters}>清除筛选</Btn>}
            />
          ) : tab === 'pending' ? (
            <EmptyState
              icon={<CheckCircle2 size={22} />}
              title="当前没有等待批准的主机"
              description="在目标主机运行带接入令牌的安装命令后，新 Agent 的注册请求会出现在这里。"
              action={canManage ? <Btn variant="primary" icon={<Plus size={15} />} onClick={() => setWizardOpen(true)}>接入主机</Btn> : undefined}
            />
          ) : tab === 'all' ? (
            <EmptyState
              icon={<Server size={22} />}
              title="暂无主机记录"
              description="还没有任何主机注册到当前控制面。生成接入令牌并在目标主机安装 Agent，开始建立主机资产视图。"
              action={canManage ? <Btn variant="primary" icon={<Plus size={15} />} onClick={() => setWizardOpen(true)}>接入主机</Btn> : undefined}
            />
          ) : (
            <EmptyState
              icon={<Server size={22} />}
              title="还没有已批准的主机"
              description="接入主机并批准后，会在这里展示状态、资源水位、Agent 版本与心跳信息。"
              action={canManage ? <Btn variant="primary" icon={<Plus size={15} />} onClick={() => setWizardOpen(true)}>接入主机</Btn> : undefined}
            />
          )}
        </div>
      )}

      <div className="footnote">
        主机列表按当前账号的主机分组范围过滤；搜索、分组、快捷筛选与分页都在服务端完成。离线主机展示最后一次采集的快照，所有写操作（批准、拒绝、维护）都需要相应权限并被记录到审计。
      </div>

      {wizardOpen ? (
        <EnrollmentWizard
          open={wizardOpen}
          onClose={() => setWizardOpen(false)}
          groups={groups}
          onChanged={invalidateAll}
        />
      ) : null}

      <ConfirmModal
        open={!!maintenanceHost}
        onClose={() => { if (!maintenanceBusy) setMaintenanceHost(null); }}
        onConfirm={() => { void submitMaintenance(); }}
        title={`设置维护模式 · ${maintenanceHost?.name ?? ''}`}
        description="维护模式期间，该主机在页面中标记为「维护中」；告警与需要主机响应的动作会按平台策略静默/跳过。请确认维护窗口与原因。"
        confirmLabel="设置维护模式"
        busy={maintenanceBusy}
        confirmDisabled={!maintenanceAck || !minutesValid || !maintenanceReason.trim()}
        ackRequired
        ackLabel={`我确认对 ${maintenanceHost?.name ?? '该主机'} 设置维护模式，并已知悉期间可能静默告警`}
        error={maintenanceError}
      >
        <div className="confirm-facts">
          <span>主机：<b>{maintenanceHost?.name}</b></span>
          <span>状态：{maintenanceHost ? hostStatusMeta(maintenanceHost.status, maintenanceHost.maintenance_until).label : '—'}</span>
          <span>IP：<span className="mono">{(maintenanceHost?.ip_list ?? []).join(', ') || '—'}</span></span>
        </div>
        <Field label="维护时长（分钟）" required htmlFor="maint-minutes" hint="1 – 1440 分钟（最长 24 小时）">
          <input
            id="maint-minutes"
            className="input"
            type="number"
            min={1}
            max={1440}
            value={maintenanceMinutes}
            onChange={(e) => setMaintenanceMinutes(e.target.value)}
            disabled={maintenanceBusy}
          />
        </Field>
        <Field label="操作原因（必填，写入审计）" required htmlFor="maint-reason">
          <textarea
            id="maint-reason"
            className="input"
            rows={2}
            maxLength={512}
            value={maintenanceReason}
            onChange={(e) => setMaintenanceReason(e.target.value)}
            placeholder="例如：计划内内核升级 / 硬件更换，预计 30 分钟"
            disabled={maintenanceBusy}
          />
        </Field>
      </ConfirmModal>

      <ConfirmModal
        open={!!decision}
        onClose={() => { if (!decisionBusy) { setDecision(null); setDecisionError(null); } }}
        onConfirm={() => { void submitDecision(); }}
        title={decision?.kind === 'approve' ? `批准主机接入 · ${decision.host.name}` : `拒绝主机接入 · ${decision?.host.name ?? ''}`}
        description={decision?.kind === 'approve'
          ? '批准后该主机进入已批准列表，Agent 可建立正式连接并上报指标；请确认该主机来源可信且属于当前环境。'
          : '拒绝后该主机的注册申请会被关闭，其 Agent 证书会被吊销；若需重新接入，需要重新生成令牌并再次注册。'}
        confirmLabel={decision?.kind === 'approve' ? '确认批准' : '确认拒绝'}
        danger={decision?.kind === 'reject'}
        busy={decisionBusy}
        reasonRequired={false}
        ackRequired
        ackLabel={decision?.kind === 'approve' ? '我已核实该主机的来源与归属，确认批准接入' : '我确认要拒绝该主机并吊销其 Agent 证书'}
        error={decisionError}
      >
        {decision ? (
          <div className="confirm-facts">
            <span>主机名：<b>{decision.host.name}</b></span>
            <span>IP：<span className="mono">{(decision.host.ip_list ?? []).join(', ') || '—'}</span></span>
            <span>系统：{decision.host.os || '—'} {decision.host.arch ? `· ${decision.host.arch}` : ''}</span>
            {decision.host.cert_serial ? <span>证书序列号：<span className="mono">{decision.host.cert_serial}</span></span> : null}
          </div>
        ) : null}
        {decision?.kind === 'approve' ? (
          <div className="warn-banner blue" style={{ marginBottom: 10 }}>
            <ShieldAlert size={15} />
            <div>批准不会自动开启终端、日志写入等敏感能力；能力开关在主机详情中由管理员按需开启。</div>
          </div>
        ) : (
          <div className="warn-banner" style={{ marginBottom: 10 }}>
            <XCircle size={15} />
            <div>拒绝后预计需要重新生成令牌并重新注册 Agent 才能再次接入。</div>
          </div>
        )}
        <div className="form-note mb8">操作结果会记录到审计链路。</div>
      </ConfirmModal>
    </div>
  );
}
