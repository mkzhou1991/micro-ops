import { useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  Clock3,
  ListChecks,
  RefreshCw,
  Search,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import { api, buildQuery, errorMessage } from '../api/client';
import type { Job, JobDetail, JobTarget, Paginated } from '../types';
import {
  fmtDateTime,
  fmtDuration,
  fmtRelative,
  jobStatusMeta,
  riskLabel,
  targetStatusMeta,
} from '../lib/format';
import { useDebouncedValue } from '../lib/hooks';
import { toText } from '../lib/list';
import { useAuth } from '../hooks/useAuth';
import {
  Btn,
  ConfirmModal,
  DataTable,
  Drawer,
  EmptyState,
  ErrorState,
  KeyValue,
  PageHeader,
  Pagination,
  Pill,
  PrettyJson,
  Skeleton,
  type Column,
} from '../components/ui';
import { useToast } from '../components/Toast';

const STATUS_OPTIONS = [
  { value: '', label: '全部状态' },
  { value: 'queued', label: '排队中 queued' },
  { value: 'dispatched', label: '已下发 dispatched' },
  { value: 'running', label: '执行中 running' },
  { value: 'succeeded', label: '成功 succeeded' },
  { value: 'failed', label: '失败 failed' },
  { value: 'cancelled', label: '已取消 cancelled' },
  { value: 'expired', label: '已超时 expired' },
  { value: 'unknown', label: '状态未知 unknown' },
];

const ACTIVE_STATUSES = ['queued', 'dispatched', 'running'];

function renderOutputs(outputs: unknown): React.ReactNode {
  if (outputs === null || outputs === undefined) return <span className="muted">无输出</span>;
  if (typeof outputs === 'string') return <pre className="console" style={{ margin: 0 }}>{outputs}</pre>;
  if (Array.isArray(outputs)) {
    if (outputs.length === 0) return <span className="muted">无输出</span>;
    if (outputs.every((o) => typeof o === 'string')) {
      return <pre className="console" style={{ margin: 0 }}>{(outputs as string[]).join('\n')}</pre>;
    }
    return <PrettyJson value={outputs} maxHeight={200} />;
  }
  if (typeof outputs === 'object') {
    const o = outputs as Record<string, unknown>;
    if (typeof o.text === 'string') return <pre className="console" style={{ margin: 0 }}>{o.text}</pre>;
    if (typeof o.stdout === 'string' || typeof o.stderr === 'string') {
      return (
        <pre className="console" style={{ margin: 0 }}>
          {typeof o.stdout === 'string' ? o.stdout : ''}
          {typeof o.stderr === 'string' && o.stderr ? `\n[stderr]\n${o.stderr}` : ''}
        </pre>
      );
    }
    return <PrettyJson value={outputs} maxHeight={200} />;
  }
  return <span className="mono small">{String(outputs)}</span>;
}

function TargetOutput({ target }: { target: JobTarget }) {
  const hasOutputs = target.outputs !== undefined && target.outputs !== null && !(Array.isArray(target.outputs) && target.outputs.length === 0);
  const hasResult = target.result_json !== undefined && target.result_json !== null;
  if (!hasOutputs && !hasResult) return <span className="muted small">—</span>;
  return (
    <details className="tool-call" style={{ margin: 0 }}>
      <summary>查看输出摘要</summary>
      <div className="tc-body" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
        {hasOutputs ? <div><div className="preview-label">outputs</div>{renderOutputs(target.outputs)}</div> : null}
        {hasResult ? <div><div className="preview-label">result_json</div><PrettyJson value={target.result_json} maxHeight={180} /></div> : null}
      </div>
    </details>
  );
}

export default function JobsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const qc = useQueryClient();
  const toast = useToast();
  const { can, readOnly } = useAuth();
  const canOperate = can('actions.execute.l1') || can('actions.execute.l2');

  const status = searchParams.get('status') ?? '';
  const type = searchParams.get('type') ?? '';
  const page = Math.max(1, Number(searchParams.get('page')) || 1);
  const jobParam = searchParams.get('job') ?? '';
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

  const jobsQuery = useQuery({
    queryKey: ['jobs', 'list', { status, type, page }],
    queryFn: ({ signal }) => api.get<Paginated<Job>>(`/jobs${buildQuery({
      status: status || undefined,
      type: type || undefined,
      page,
      page_size: 20,
    })}`, { signal }),
    placeholderData: (prev) => prev,
    refetchInterval: 5000,
    retry: false,
  });
  const data = jobsQuery.data;

  const detailQuery = useQuery({
    queryKey: ['jobs', 'detail', jobParam],
    queryFn: ({ signal }) => api.get<JobDetail>(`/jobs/${encodeURIComponent(jobParam)}`, { signal }),
    enabled: !!jobParam,
    retry: false,
    refetchInterval: (query) => {
      const d = query.state.data as JobDetail | undefined;
      if (!d) return 3000;
      const activeJob = ACTIVE_STATUSES.includes(d.job?.status);
      const activeTarget = (d.targets ?? []).some((t) => ['queued', 'running', 'dispatched'].includes(t.status));
      return activeJob || activeTarget ? 3000 : false;
    },
  });
  const detail = detailQuery.data;
  const job = detail?.job;

  const [cancelOpen, setCancelOpen] = useState(false);
  const [cancelBusy, setCancelBusy] = useState(false);
  const [cancelError, setCancelError] = useState<string | null>(null);

  const openCancel = () => { setCancelError(null); setCancelOpen(true); };

  const submitCancel = async (reason: string) => {
    if (!jobParam) return;
    if (!reason.trim()) { setCancelError('请填写取消原因。'); return; }
    setCancelBusy(true);
    setCancelError(null);
    try {
      await api.post(`/jobs/${encodeURIComponent(jobParam)}/cancel`, { reason: reason.trim() });
      toast('ok', '取消请求已提交', '任务状态以服务端最新结果为准');
      setCancelOpen(false);
      qc.invalidateQueries({ queryKey: ['jobs'] });
      qc.invalidateQueries({ queryKey: ['dashboard'] });
    } catch (err) {
      setCancelError(errorMessage(err));
    } finally {
      setCancelBusy(false);
    }
  };

  const columns = useMemo<Column<Job>[]>(() => [
    {
      key: 'job',
      title: '任务',
      width: 300,
      render: (j) => (
        <div style={{ minWidth: 0 }}>
          <div className="cell-main">{j.title || j.type || '未命名任务'}</div>
          <div className="cell-sub"><span className="mono">{j.type || '—'}</span> · <span className="mono">{j.id}</span></div>
        </div>
      ),
    },
    { key: 'risk', title: '风险级别', width: 110, render: (j) => <Pill tone={j.risk_level === 'L3' ? 'crit' : j.risk_level === 'L2' ? 'warn' : 'ok'}>{riskLabel(j.risk_level)}</Pill> },
    {
      key: 'status',
      title: '状态',
      width: 120,
      render: (j) => {
        const st = jobStatusMeta(j.status);
        return <div><Pill tone={st.tone} dot>{st.label}</Pill>{j.status === 'unknown' ? <div className="cell-sub" style={{ color: '#b45309' }}>需人工确认</div> : null}</div>;
      },
    },
    {
      key: 'who',
      title: '发起人 / 原因',
      width: 220,
      render: (j) => (
        <div>
          <div className="strong">{j.requested_by || '—'}</div>
          <div className="cell-sub breakable" title={j.reason || ''}>{toText(j.reason, 80)}</div>
        </div>
      ),
    },
    {
      key: 'progress',
      title: '目标 / 成功 / 失败',
      width: 140,
      render: (j) => (
        <div className="small">
          <b>{j.target_count ?? 0}</b> 台目标
          <div className="cell-sub"><span style={{ color: '#047857' }}>成功 {j.success_count ?? 0}</span> · <span style={{ color: '#b91c1c' }}>失败 {j.failed_count ?? 0}</span></div>
        </div>
      ),
    },
    {
      key: 'time',
      title: '创建 / 耗时',
      width: 150,
      render: (j) => {
        const start = j.started_at ? new Date(j.started_at).getTime() : null;
        const end = j.finished_at ? new Date(j.finished_at).getTime() : Date.now();
        const dur = start ? Math.max(0, Math.floor((end - start) / 1000)) : null;
        return <div><div className="small nowrap">{fmtDateTime(j.created_at)}</div><div className="cell-sub">{dur !== null ? (j.finished_at ? `耗时 ${fmtDuration(dur)}` : `已运行 ${fmtDuration(dur)}`) : '尚未开始'}</div></div>;
      },
    },
    {
      key: 'actions',
      title: '操作',
      width: 150,
      render: (j) => {
        const cancelable = canOperate && (j.status === 'queued' || j.status === 'running');
        return (
          <div className="table-actions">
            <Btn size="sm" onClick={() => updateParams({ job: j.id }, false)}>详情</Btn>
            {cancelable ? <Btn size="sm" danger onClick={() => { updateParams({ job: j.id }, false); openCancel(); }}>取消</Btn> : null}
          </div>
        );
      },
    },
  ], [canOperate, searchParams]);

  const activeFilters = !!(status || type);
  const jobActive = job ? job.status === 'queued' || job.status === 'running' : false;
  const hasUnknown = !!job && (job.status === 'unknown' || (detail?.targets ?? []).some((t) => t.status === 'unknown'));
  const results = detail?.targets ?? [];

  return (
    <div>
      <PageHeader
        title="任务中心"
        description="查看受控动作与批量执行创建的异步任务：排队、执行中、成功、失败与逐主机结果。状态未知的任务需要人工到主机核实，系统不提供自动重放。"
        meta={(
          <>
            <span className="tag blue">自动化</span>
            <span className="pid">GET /jobs · GET /jobs/&#123;id&#125; · POST /jobs/&#123;id&#125;/cancel</span>
          </>
        )}
        actions={<Btn icon={<RefreshCw size={14} />} loading={jobsQuery.isFetching} onClick={() => { void jobsQuery.refetch(); }}>刷新</Btn>}
      />

      {!canOperate ? (
        <div className="warn-banner gray">
          <ShieldAlert size={16} />
          <div>{readOnly ? '当前账号为只读成员：可以查看任务与逐主机结果，取消任务入口已隐藏。' : '当前账号缺少 actions.execute.l1 / l2 权限：可以查看任务，取消入口已隐藏。'}</div>
        </div>
      ) : null}

      <div className="card toolbar-card">
        <div className="card-body" style={{ paddingTop: 14 }}>
          <div className="dash-tools" style={{ marginBottom: 0 }}>
            <div className="search-box">
              <Search size={15} />
              <input className="input" value={typeInput} onChange={(e) => setTypeInput(e.target.value)} placeholder="按任务类型筛选，例如 service.restart" aria-label="任务类型筛选" />
            </div>
            <select className="input" style={{ width: 200 }} value={status} onChange={(e) => updateParams({ status: e.target.value || undefined })} aria-label="任务状态筛选">
              {STATUS_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
            </select>
            {activeFilters ? <Btn size="sm" onClick={() => { setTypeInput(''); updateParams({ status: undefined, type: undefined }); }}>清除筛选</Btn> : null}
            <span className="small muted" style={{ marginLeft: 'auto' }}>{jobsQuery.isFetching ? '正在刷新…' : `共 ${data?.total ?? 0} 个任务 · 每 5 秒自动刷新`}</span>
          </div>
        </div>
      </div>

      {jobsQuery.error ? (
        <ErrorState error={jobsQuery.error} onRetry={() => { void jobsQuery.refetch(); }} />
      ) : jobsQuery.isLoading ? (
        <div className="table-wrap"><Skeleton variant="table" lines={8} /></div>
      ) : (data?.items.length ?? 0) === 0 ? (
        <div className="card">
          <EmptyState
            icon={<ListChecks size={22} />}
            title={activeFilters ? '没有符合条件的任务' : '还没有任务记录'}
            description={activeFilters ? '可以调整状态或任务类型筛选后重试。' : '通过「剧本与受控动作」或「批量执行」提交预览并确认后，异步任务会出现在这里，并按主机记录执行结果。'}
            action={activeFilters ? <Btn onClick={() => { setTypeInput(''); updateParams({ status: undefined, type: undefined }); }}>清除筛选</Btn> : <Link to="/runbooks" className="btn primary">前往剧本与受控动作</Link>}
          />
        </div>
      ) : (
        <>
          <DataTable<Job> columns={columns} rows={data?.items} rowKey={(j) => j.id} minWidth={1120} loading={jobsQuery.isFetching} onRowClick={(j) => updateParams({ job: j.id }, false)} caption="任务列表" />
          <Pagination page={data?.page ?? page} pageSize={data?.page_size ?? 20} total={data?.total ?? 0} onChange={(p) => updateParams({ page: p > 1 ? String(p) : undefined }, false)} />
        </>
      )}

      <div className="footnote">
        任务状态机：queued → dispatched → running → succeeded / failed / cancelled / expired；unknown 表示无法确认动作是否已执行，需要人工核实，页面不提供自动重放或重试。取消仅对排队中或执行中的任务开放，取消请求会被尽力处理，已执行的结果仍然保留。
      </div>

      <Drawer
        open={!!jobParam}
        onClose={() => updateParams({ job: undefined }, false)}
        title={job ? (job.title || job.type || '任务详情') : '任务详情'}
        subtitle={jobParam ? <span className="mono">{jobParam}</span> : undefined}
        width={840}
        footer={(
          <>
            {jobActive && canOperate ? <Btn danger icon={<XCircle size={14} />} onClick={openCancel}>取消任务</Btn> : null}
            <Btn variant="primary" onClick={() => updateParams({ job: undefined }, false)}>关闭</Btn>
          </>
        )}
      >
        {detailQuery.error ? (
          <ErrorState error={detailQuery.error} onRetry={() => { void detailQuery.refetch(); }} />
        ) : detailQuery.isLoading || !job ? (
          <Skeleton lines={8} />
        ) : (
          <div className="stack-md">
            {job.status === 'unknown' || results.some((t) => t.status === 'unknown') ? (
              <div className="warn-banner" role="alert">
                <AlertTriangle size={16} />
                <div>
                  <b>存在状态未知（unknown）的任务目标。</b> 后端无法确认动作在目标主机上是否已执行或部分执行，需要人工登录主机核实实际状态并评估影响。系统不提供自动重放、自动重试或一键重新提交入口。
                </div>
              </div>
            ) : null}
            {job.status === 'failed' ? (
              <div className="warn-banner red"><XCircle size={16} /><div>任务执行失败。请查看下方逐主机错误信息与输出摘要；如需再次执行，请回到剧本页面重新发起预览并经过人工确认。</div></div>
            ) : null}

            <div className="panel-card" style={{ boxShadow: 'none' }}>
              <div className="row between wrap" style={{ marginBottom: 10 }}>
                <div className="row">
                  <Pill tone={jobStatusMeta(job.status).tone} dot>{jobStatusMeta(job.status).label}</Pill>
                  <Pill tone={job.risk_level === 'L3' ? 'crit' : job.risk_level === 'L2' ? 'warn' : 'ok'}>{riskLabel(job.risk_level)}</Pill>
                  <span className="tag mono">{job.type || '—'}</span>
                </div>
                <span className="small muted">每 3 秒自动刷新执行中任务</span>
              </div>
              <KeyValue items={[
                { label: '任务 ID', value: <span className="mono breakable">{job.id}</span> },
                { label: '标题', value: job.title || '—' },
                { label: '发起人', value: job.requested_by || '—' },
                { label: '操作原因', value: job.reason || '—' },
                { label: '创建时间', value: fmtDateTime(job.created_at) },
                { label: '开始时间', value: fmtDateTime(job.started_at) },
                { label: '结束时间', value: fmtDateTime(job.finished_at) },
                {
                  label: '执行结果',
                  value: (
                    <span>
                      目标 <b>{job.target_count ?? 0}</b> 台 · 成功 <b style={{ color: '#047857' }}>{job.success_count ?? 0}</b> · 失败 <b style={{ color: '#b91c1c' }}>{job.failed_count ?? 0}</b>
                    </span>
                  ),
                },
                { label: '摘要', value: job.summary || '—' },
              ]} />
            </div>

            <div>
              <div className="row between wrap" style={{ marginBottom: 8 }}>
                <h3 style={{ margin: 0, fontSize: 13.5 }}>逐主机结果 <span className="small muted" style={{ fontWeight: 400 }}>· {results.length} 台</span></h3>
                <Btn size="sm" icon={<RefreshCw size={13} />} loading={detailQuery.isFetching} onClick={() => { void detailQuery.refetch(); }}>刷新</Btn>
              </div>
              {results.length === 0 ? (
                <div className="empty-inline">该任务尚无逐主机结果。任务排队或刚下发时，目标结果会在 Agent 回执后出现。</div>
              ) : (
                <div className="table-wrap inside">
                  <table className="table" style={{ minWidth: 820 }}>
                    <thead>
                      <tr>
                        <th>目标主机</th>
                        <th>状态</th>
                        <th>退出码</th>
                        <th>错误</th>
                        <th>开始 / 结束</th>
                        <th>输出摘要</th>
                      </tr>
                    </thead>
                    <tbody>
                      {results.map((t, i) => {
                        const st = targetStatusMeta(t.status);
                        return (
                          <tr key={`${t.host_id}-${i}`}>
                            <td>
                              {can('hosts.read') ? (
                                <Link to={`/hosts/${encodeURIComponent(t.host_id)}`} className="strong">{t.host_name || t.host_id}</Link>
                              ) : (
                                <span className="strong">{t.host_name || t.host_id}</span>
                              )}
                              <div className="cell-sub mono">{t.host_id}</div>
                              {t.status === 'unknown' ? <div className="cell-sub" style={{ color: '#b45309' }}>需人工到主机核实</div> : null}
                            </td>
                            <td><Pill tone={st.tone} dot>{st.label}</Pill><div className="cell-sub mono">{t.status}</div></td>
                            <td className="mono">{t.exit_code === null || t.exit_code === undefined ? '—' : t.exit_code}</td>
                            <td>
                              {t.error_code || t.error_message ? (
                                <div>
                                  {t.error_code ? <span className="tag" style={{ color: '#b91c1c', background: '#fef2f2' }}>{t.error_code}</span> : null}
                                  {t.error_message ? <div className="cell-sub breakable">{t.error_message}</div> : null}
                                </div>
                              ) : <span className="muted">—</span>}
                            </td>
                            <td className="small nowrap">
                              <div>{fmtDateTime(t.started_at)}</div>
                              <div className="cell-sub">结束 {fmtDateTime(t.finished_at)}</div>
                            </td>
                            <td><TargetOutput target={t} /></td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            {detail?.audit_events && detail.audit_events.length > 0 ? (
              <div>
                <h3 style={{ margin: '0 0 8px', fontSize: 13.5 }}>关联审计事件</h3>
                <div className="timeline">
                  {detail.audit_events.map((ev, i) => (
                    <div className="tl-item" key={`${ev.seq ?? i}-${i}`}>
                      <span className="tl-time">{fmtRelative(ev.ts)}</span>
                      <span className="tl-axis"><span className="tl-dot blue"><Clock3 size={12} /></span></span>
                      <span className="tl-content" style={{ display: 'block' }}>
                        <span style={{ fontWeight: 650 }}>{ev.action}</span>
                        <span className="tm" style={{ display: 'block' }}>{ev.actor_name || ev.actor_type || '系统'} · {ev.result || '—'}{ev.result_code ? ` / ${ev.result_code}` : ''} · {fmtDateTime(ev.ts)}</span>
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            ) : null}

            <div className="form-note">
              输出内容来自目标主机与 Agent，属于不可信数据，仅用于排障展示，不会作为指令执行。任务详情与结果可在任务中心持续查看；所有取消与执行事件都写入审计。
            </div>
          </div>
        )}
      </Drawer>

      <ConfirmModal
        open={cancelOpen}
        onClose={() => { if (!cancelBusy) setCancelOpen(false); }}
        onConfirm={(reason) => { void submitCancel(reason); }}
        title={`取消任务 · ${job?.title || job?.type || jobParam}`}
        description="仅排队中（queued）或执行中（running）的任务可以取消。取消会请求停止尚未执行的目标；已下发或在主机上执行中的动作可能无法立即中止，已完成的结果会保留。请填写取消原因。"
        confirmLabel="确认取消任务"
        danger
        busy={cancelBusy}
        reasonRequired
        reasonLabel="取消原因（必填）"
        reasonPlaceholder="例如：变更窗口调整 / 选错目标主机，需要重新发起预览"
        ackRequired
        ackLabel="我确认取消该任务，并知悉已执行的目标结果不会回滚"
        error={cancelError}
      >
        <div className="confirm-facts">
          <span>任务 ID：<span className="mono">{jobParam}</span></span>
          <span>当前状态：{job ? jobStatusMeta(job.status).label : '—'}</span>
          <span>目标：{job?.target_count ?? 0} 台 · 成功 {job?.success_count ?? 0} · 失败 {job?.failed_count ?? 0}</span>
        </div>
      </ConfirmModal>
    </div>
  );
}
