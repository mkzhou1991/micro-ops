import { useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  CheckCircle2,
  Download,
  FileSearch,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  TerminalSquare,
  XCircle,
} from 'lucide-react';
import { api, buildQuery, errorMessage, requestBlob } from '../api/client';
import type { AuditEvent, AuditVerifyResult, Paginated, TerminalSessionItem } from '../types';
import {
  fmtDateTime,
  fmtMs,
  fmtRelative,
} from '../lib/format';
import { useAuth } from '../hooks/useAuth';
import {
  Btn,
  DataTable,
  Drawer,
  EmptyState,
  ErrorState,
  Field,
  KeyValue,
  PageHeader,
  Pagination,
  Pill,
  PrettyJson,
  Skeleton,
  Tabs,
  type Column,
} from '../components/ui';
import { useToast } from '../components/Toast';

type AuditTab = 'operations' | 'login' | 'terminal';
const TAB_KEYS: AuditTab[] = ['operations', 'login', 'terminal'];
const AUTH_ACTIONS = [
  { value: 'AUTH_LOGIN_SUCCESS', label: '登录成功' },
  { value: 'AUTH_LOGIN_FAILED', label: '登录失败' },
  { value: 'AUTH_LOGOUT', label: '退出登录' },
  { value: 'PASSWORD_CHANGED', label: '修改密码' },
];
const AUTH_ACTION_VALUES = AUTH_ACTIONS.map((a) => a.value);

const RESULT_OPTIONS = [
  { value: '', label: '全部结果' },
  { value: 'success', label: '成功 success' },
  { value: 'failure', label: '失败 failure' },
  { value: 'denied', label: '拒绝 denied' },
  { value: 'error', label: '错误 error' },
];

function toIso(local: string): string | undefined {
  if (!local) return undefined;
  const d = new Date(local);
  if (Number.isNaN(d.getTime())) return undefined;
  return d.toISOString();
}

function resultTone(result?: string): 'ok' | 'crit' | 'warn' | 'info' | 'neutral' {
  switch ((result ?? '').toLowerCase()) {
    case 'success':
    case 'ok':
      return 'ok';
    case 'failure':
    case 'failed':
    case 'error':
      return 'crit';
    case 'denied':
      return 'warn';
    default:
      return 'neutral';
  }
}

function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  window.setTimeout(() => URL.revokeObjectURL(url), 4000);
}

function pick(obj: Record<string, unknown>, keys: string[]): string {
  for (const k of keys) {
    const v = obj[k];
    if (typeof v === 'string' && v) return v;
  }
  return '';
}

function sessionArray(data: unknown): TerminalSessionItem[] {
  if (!data) return [];
  if (Array.isArray(data)) return data as TerminalSessionItem[];
  if (typeof data === 'object') {
    const o = data as Record<string, unknown>;
    if (Array.isArray(o.items)) return o.items as TerminalSessionItem[];
    if (Array.isArray(o.sessions)) return o.sessions as TerminalSessionItem[];
    if (Array.isArray(o.recordings)) return o.recordings as TerminalSessionItem[];
  }
  return [];
}

export default function AuditPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const toast = useToast();
  const { can } = useAuth();
  const canExport = can('audit.export');
  const canRead = can('audit.read');

  const tabParam = searchParams.get('tab');
  const tab: AuditTab = tabParam && (TAB_KEYS as string[]).includes(tabParam) ? (tabParam as AuditTab) : 'operations';
  const actionParam = searchParams.get('action') ?? '';
  const actorParam = searchParams.get('actor') ?? '';
  const resultParam = searchParams.get('result') ?? '';
  const fromParam = searchParams.get('from') ?? '';
  const toParam = searchParams.get('to') ?? '';
  const page = Math.max(1, Number(searchParams.get('page')) || 1);

  // local filter form state (applied on submit)
  const [actionInput, setActionInput] = useState(actionParam);
  const [actorInput, setActorInput] = useState(actorParam);
  const [resultInput, setResultInput] = useState(resultParam);
  const [fromInput, setFromInput] = useState(fromParam);
  const [toInput, setToInput] = useState(toParam);
  const [filterError, setFilterError] = useState<string | null>(null);

  useEffect(() => {
    setActionInput(actionParam);
    setActorInput(actorParam);
    setResultInput(resultParam);
    setFromInput(fromParam);
    setToInput(toParam);
  }, [actionParam, actorParam, resultParam, fromParam, toParam]);

  const updateParams = (patch: Record<string, string | undefined>, resetPage = true) => {
    const next = new URLSearchParams(searchParams);
    for (const [k, v] of Object.entries(patch)) {
      if (v === undefined || v === '') next.delete(k);
      else next.set(k, v);
    }
    if (resetPage) next.delete('page');
    setSearchParams(next, { replace: true });
  };

  const isAuthAction = AUTH_ACTION_VALUES.includes(actionParam);
  const effectiveAction = tab === 'login' ? (isAuthAction ? actionParam : 'AUTH_LOGIN_SUCCESS') : actionParam;

  const listEnabled = tab !== 'terminal' && canRead;
  const eventsQuery = useQuery({
    queryKey: ['audit', 'events', { action: effectiveAction, actor: actorParam, result: resultParam, from: fromParam, to: toParam, page }],
    queryFn: ({ signal }) => api.get<Paginated<AuditEvent>>(`/audit/events${buildQuery({
      action: effectiveAction || undefined,
      actor: actorParam || undefined,
      result: resultParam || undefined,
      from: toIso(fromParam),
      to: toIso(toParam),
      page,
      page_size: 20,
    })}`, { signal }),
    enabled: listEnabled,
    placeholderData: (prev) => prev,
    retry: false,
  });
  const data = eventsQuery.data;
  const events = data?.items ?? [];

  const sessionsQuery = useQuery({
    queryKey: ['audit', 'terminal-sessions'],
    queryFn: ({ signal }) => api.get<unknown>('/audit/terminal-sessions', { signal }),
    enabled: tab === 'terminal' && canRead,
    retry: false,
  });
  const sessions = useMemo(() => sessionArray(sessionsQuery.data), [sessionsQuery.data]);

  const [verifyResult, setVerifyResult] = useState<AuditVerifyResult | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [verifyBusy, setVerifyBusy] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [selected, setSelected] = useState<AuditEvent | null>(null);
  const [recordingBusy, setRecordingBusy] = useState<string | null>(null);

  const runVerify = async () => {
    setVerifyBusy(true);
    setVerifyError(null);
    try {
      const res = await api.post<AuditVerifyResult>('/audit/verify');
      setVerifyResult(res);
      if (res.valid) toast('ok', '审计链校验通过', `已校验 ${res.checked ?? '—'} 条事件`);
      else toast('error', '审计链校验失败', res.message || `首个异常序号 ${res.first_bad_seq ?? '—'}`);
    } catch (err) {
      setVerifyError(errorMessage(err));
      setVerifyResult(null);
    } finally {
      setVerifyBusy(false);
    }
  };

  const exportCsv = async () => {
    if (!canExport) return;
    setExporting(true);
    try {
      const blob = await requestBlob(`/audit/events/export${buildQuery({
        format: 'csv',
        action: effectiveAction || undefined,
        actor: actorParam || undefined,
        result: resultParam || undefined,
        from: toIso(fromParam),
        to: toIso(toParam),
      })}`);
      const stamp = new Date().toISOString().replace(/[-:]/g, '').slice(0, 15);
      saveBlob(blob, `microops-audit-${stamp}.csv`);
      toast('ok', '审计事件已导出', 'CSV 文件已开始下载；导出行为本身也会写入审计');
    } catch (err) {
      toast('error', '导出失败', errorMessage(err));
    } finally {
      setExporting(false);
    }
  };

  const downloadRecording = async (sid: string) => {
    setRecordingBusy(sid);
    try {
      const blob = await requestBlob(`/audit/terminal-sessions/${encodeURIComponent(sid)}/recording`);
      saveBlob(blob, `terminal-recording-${sid}.recording`);
      toast('ok', '终端录像已开始下载');
    } catch (err) {
      toast('error', '录像下载失败', errorMessage(err));
    } finally {
      setRecordingBusy(null);
    }
  };

  const applyFilters = (e: React.FormEvent) => {
    e.preventDefault();
    setFilterError(null);
    if (fromInput && toInput) {
      const f = new Date(fromInput).getTime();
      const t = new Date(toInput).getTime();
      if (Number.isNaN(f) || Number.isNaN(t)) { setFilterError('时间范围格式不正确，请重新选择。'); return; }
      if (f > t) { setFilterError('开始时间不能晚于结束时间。'); return; }
    }
    updateParams({
      action: actionInput.trim() || undefined,
      actor: actorInput.trim() || undefined,
      result: resultInput || undefined,
      from: fromInput || undefined,
      to: toInput || undefined,
    });
  };

  const resetFilters = () => {
    setFilterError(null);
    updateParams({ action: undefined, actor: undefined, result: undefined, from: undefined, to: undefined });
  };

  const switchTab = (key: string) => {
    if (key === 'login') {
      updateParams({ tab: 'login', action: isAuthAction ? actionParam : 'AUTH_LOGIN_SUCCESS', page: undefined });
    } else if (key === 'terminal') {
      updateParams({ tab: 'terminal', page: undefined });
    } else {
      updateParams({ tab: undefined, action: isAuthAction ? undefined : actionParam, page: undefined });
    }
  };

  const columns = useMemo<Column<AuditEvent>[]>(() => [
    { key: 'seq', title: '序号', width: 70, render: (e) => <span className="mono">#{e.seq}</span> },
    { key: 'ts', title: '时间', width: 140, render: (e) => <div className="small nowrap">{fmtDateTime(e.ts)}<div className="cell-sub">{fmtRelative(e.ts)}</div></div> },
    {
      key: 'actor',
      title: '操作者',
      width: 150,
      render: (e) => (
        <div>
          <div className="strong">{e.actor_name || '—'}</div>
          <div className="cell-sub"><span className="tag">{e.actor_type || 'unknown'}</span> <span className="mono">{e.source_ip || '—'}</span></div>
        </div>
      ),
    },
    { key: 'action', title: '动作', width: 200, render: (e) => <span className="tag mono" style={{ whiteSpace: 'normal', wordBreak: 'break-all' }}>{e.action}</span> },
    {
      key: 'target',
      title: '目标',
      width: 160,
      render: (e) => (
        <div>
          <div><span className="tag">{e.target_type || '—'}</span></div>
          <div className="cell-sub mono breakable">{e.target_id || '—'}{e.host_id ? ` · 主机 ${e.host_id}` : ''}</div>
        </div>
      ),
    },
    {
      key: 'result',
      title: '结果',
      width: 120,
      render: (e) => (
        <div>
          <Pill tone={resultTone(e.result)} dot>{e.result || '—'}</Pill>
          {e.result_code ? <div className="cell-sub mono">{e.result_code}</div> : null}
        </div>
      ),
    },
    {
      key: 'meta',
      title: '耗时 / 请求',
      width: 150,
      render: (e) => (
        <div className="small">
          <div className="mono">{e.duration_ms !== undefined && e.duration_ms !== null ? fmtMs(e.duration_ms) : '—'}</div>
          <div className="cell-sub mono breakable">{e.job_id ? `Job ${e.job_id}` : (e.request_id || '—')}</div>
        </div>
      ),
    },
    { key: 'detail', title: '详情', width: 80, render: (e) => <Btn size="sm" onClick={() => setSelected(e)}>查看</Btn> },
  ], []);

  if (!canRead) {
    return (
      <div>
        <PageHeader title="审计中心" description="只读查看审计事件、校验审计链完整性并导出 CSV。" />
        <ErrorState error={new Error('当前账号缺少 audit.read 权限，无法查看审计事件。')} title="没有访问权限" />
      </div>
    );
  }

  return (
    <div>
      <PageHeader
        title="审计中心"
        description="只读查看登录、配置变更、受控动作与终端会话等审计事件，校验哈希链完整性，并按需导出 CSV。审计只读：页面不提供任何修改、删除或篡改入口。"
        meta={(
          <>
            <span className="tag blue">治理 · 只读</span>
            <span className="pid">GET /audit/events · POST /audit/verify · GET /audit/events/export?format=csv</span>
          </>
        )}
        actions={(
          <>
            <Btn icon={<RefreshCw size={14} />} loading={eventsQuery.isFetching || sessionsQuery.isFetching} onClick={() => { if (tab === 'terminal') void sessionsQuery.refetch(); else void eventsQuery.refetch(); }}>刷新</Btn>
            <Btn icon={<ShieldCheck size={14} />} loading={verifyBusy} onClick={() => { void runVerify(); }}>校验审计链</Btn>
            <Btn
              icon={<Download size={14} />}
              loading={exporting}
              disabled={!canExport || tab === 'terminal'}
              title={!canExport ? '当前账号缺少 audit.export 权限，无法导出' : tab === 'terminal' ? '终端录像列表不适用 CSV 导出' : '按当前筛选条件导出 CSV（不含分页）'}
              onClick={() => { void exportCsv(); }}
            >
              导出 CSV
            </Btn>
          </>
        )}
      />

      <div className="warn-banner blue">
        <ShieldAlert size={16} />
        <div>
          审计事件以追加方式写入并按哈希链串联，本页面与后端都不提供修改或删除入口。链校验只验证既有记录是否完整、连续；导出行为本身会写入审计。审计详情中的参数为服务端脱敏后的内容。
        </div>
      </div>

      {/* Chain verification strip */}
      {verifyError ? (
        <ErrorState error={new Error(verifyError)} onRetry={() => { void runVerify(); }} title="审计链校验请求失败" compact />
      ) : verifyResult ? (
        <div className={`warn-banner ${verifyResult.valid ? 'blue' : 'red'}`} role="status" style={{ alignItems: 'flex-start' }}>
          {verifyResult.valid ? <CheckCircle2 size={17} /> : <XCircle size={17} />}
          <div style={{ flex: 1, minWidth: 0 }}>
            <b>{verifyResult.valid ? '审计链校验通过' : '审计链校验失败'}</b>
            {verifyResult.message ? <span> · {verifyResult.message}</span> : <span> · 已校验 {verifyResult.checked ?? '—'} 条事件</span>}
            {!verifyResult.valid && verifyResult.first_bad_seq !== undefined && verifyResult.first_bad_seq !== null ? (
              <span> · 首个异常序号 <b className="mono">#{verifyResult.first_bad_seq}</b></span>
            ) : null}
            <div className="small mt4" style={{ display: 'flex', flexWrap: 'wrap', gap: '4px 14px' }}>
              <span>已校验 <b>{verifyResult.checked ?? '—'}</b> 条</span>
              <span>链头序号 <b className="mono">#{verifyResult.head_seq ?? '—'}</b></span>
              <span>链头哈希 <span className="mono breakable">{verifyResult.head_hash || '—'}</span></span>
            </div>
          </div>
        </div>
      ) : (
        <div className="muted-box" style={{ marginBottom: 14 }}>
          点击右上角「校验审计链」可验证当前审计事件链是否连续、未被篡改。校验结果会显示已校验条数、链头序号与哈希；若失败会标出首个异常序号 first_bad_seq。
        </div>
      )}

      <Tabs
        items={[
          { key: 'operations', label: '操作事件' },
          { key: 'login', label: '登录与认证' },
          { key: 'terminal', label: '终端录像' },
        ]}
        value={tab}
        onChange={switchTab}
      />

      {tab !== 'terminal' ? (
        <>
          <div className="card toolbar-card">
            <div className="card-body" style={{ paddingTop: 14 }}>
              <form onSubmit={applyFilters}>
                <div className="inline-controls">
                  {tab === 'login' ? (
                    <Field label="认证动作" htmlFor="audit-action-select">
                      <select id="audit-action-select" className="input" value={isAuthAction ? actionParam : 'AUTH_LOGIN_SUCCESS'} onChange={(e) => setActionInput(e.target.value)}>
                        {AUTH_ACTIONS.map((a) => <option key={a.value} value={a.value}>{a.label}（{a.value}）</option>)}
                      </select>
                    </Field>
                  ) : (
                    <Field label="动作 action" htmlFor="audit-action-input" hint="精确匹配，例如 HOST_APPROVED / AUTH_LOGIN_SUCCESS">
                      <input id="audit-action-input" className="input mono" value={actionInput} onChange={(e) => setActionInput(e.target.value)} placeholder="例如 HOST_APPROVED" autoComplete="off" spellCheck={false} />
                    </Field>
                  )}
                  <Field label="操作者 actor" htmlFor="audit-actor-input">
                    <input id="audit-actor-input" className="input" value={actorInput} onChange={(e) => setActorInput(e.target.value)} placeholder="用户名 / 账号名" autoComplete="off" />
                  </Field>
                  <Field label="结果 result" htmlFor="audit-result-select">
                    <select id="audit-result-select" className="input" value={resultInput} onChange={(e) => setResultInput(e.target.value)}>
                      {RESULT_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
                    </select>
                  </Field>
                  <Field label="开始时间 from" htmlFor="audit-from-input">
                    <input id="audit-from-input" className="input" type="datetime-local" value={fromInput} onChange={(e) => setFromInput(e.target.value)} />
                  </Field>
                  <Field label="结束时间 to" htmlFor="audit-to-input">
                    <input id="audit-to-input" className="input" type="datetime-local" value={toInput} onChange={(e) => setToInput(e.target.value)} />
                  </Field>
                  <div className="row" style={{ paddingBottom: 12 }}>
                    <Btn type="submit" variant="primary" icon={<Search size={14} />}>查询</Btn>
                    <Btn type="button" onClick={resetFilters}>重置</Btn>
                  </div>
                </div>
              </form>
              {filterError ? <div className="field-error mb8">{filterError}</div> : null}
              <div className="row between wrap">
                <span className="small muted">
                  时间筛选按浏览器本地时区填写并转为 UTC 发送给后端（from / to）。当前查询：
                  {tab === 'login' ? `认证动作 ${effectiveAction}` : (effectiveAction ? `动作 ${effectiveAction}` : '全部动作')}
                  {actorParam ? ` · 操作者 ${actorParam}` : ''}{resultParam ? ` · 结果 ${resultParam}` : ''}
                </span>
                <span className="small muted">{eventsQuery.isFetching ? '正在刷新…' : `共 ${data?.total ?? 0} 条事件 · 每页 20 条`}</span>
              </div>
            </div>
          </div>

          {eventsQuery.error ? (
            <ErrorState error={eventsQuery.error} onRetry={() => { void eventsQuery.refetch(); }} />
          ) : eventsQuery.isLoading ? (
            <div className="table-wrap"><Skeleton variant="table" lines={9} /></div>
          ) : events.length === 0 ? (
            <div className="card">
              <EmptyState
                icon={<FileSearch size={22} />}
                title="没有符合条件的审计事件"
                description="当前动作、操作者、结果或时间范围内没有记录。可以点击「重置」清空筛选后重试；新产生的审计事件会在刷新后显示。"
                action={<Btn onClick={resetFilters}>重置筛选</Btn>}
              />
            </div>
          ) : (
            <>
              <DataTable<AuditEvent> columns={columns} rows={events} rowKey={(e) => `${e.seq}-${e.request_id ?? ''}`} minWidth={1080} loading={eventsQuery.isFetching} onRowClick={(e) => setSelected(e)} caption="审计事件列表" />
              <Pagination page={data?.page ?? page} pageSize={data?.page_size ?? 20} total={data?.total ?? 0} onChange={(p) => updateParams({ page: p > 1 ? String(p) : undefined }, false)} />
            </>
          )}
        </>
      ) : null}

      {tab === 'terminal' ? (
        <>
          {sessionsQuery.error ? (
            <div className="card">
              <EmptyState
                icon={<TerminalSquare size={22} />}
                title="终端录像列表暂不可用"
                description={`后端尚未提供 GET /audit/terminal-sessions 或当前账号无权访问：${errorMessage(sessionsQuery.error)}。该页签不会展示任何虚构的终端会话或录像记录。`}
                action={<Btn size="sm" icon={<RefreshCw size={13} />} onClick={() => { void sessionsQuery.refetch(); }}>重试</Btn>}
              />
            </div>
          ) : sessionsQuery.isLoading ? (
            <div className="table-wrap"><Skeleton variant="table" lines={5} /></div>
          ) : sessions.length === 0 ? (
            <div className="card"><EmptyState icon={<TerminalSquare size={22} />} title="暂无终端会话/录像记录" description="当有用户在 Web SSH 中创建会话后，这里会列出会话元数据；若后端支持录像下载，可在此获取。" /></div>
          ) : (
            <div className="table-wrap">
              <table className="table" style={{ minWidth: 1020 }}>
                <thead>
                  <tr><th>会话</th><th>主机</th><th>OS 用户</th><th>操作人 / 原因</th><th>状态</th><th>开始 / 结束</th><th style={{ textAlign: 'right' }}>操作</th></tr>
                </thead>
                <tbody>
                  {sessions.map((s, idx) => {
                    const rec = s as unknown as Record<string, unknown>;
                    const sid = pick(rec, ['id', 'session_id', 'sessionId']);
                    const host = pick(rec, ['host_name', 'hostName', 'host']) || pick(rec, ['host_id', 'hostId']);
                    const user = pick(rec, ['os_user', 'osUser', 'user']);
                    const actor = pick(rec, ['actor_name', 'actor', 'created_by']);
                    const reason = pick(rec, ['reason']);
                    const status = pick(rec, ['status', 'state']);
                    const started = pick(rec, ['started_at', 'startedAt', 'created_at']);
                    const ended = pick(rec, ['ended_at', 'endedAt', 'closed_at']);
                    return (
                      <tr key={sid || idx}>
                        <td><span className="mono small">{sid || '—'}</span></td>
                        <td><span className="strong">{host || '—'}</span></td>
                        <td><span className="mono">{user || '—'}</span></td>
                        <td><div className="strong">{actor || '—'}</div><div className="cell-sub breakable">{reason || '—'}</div></td>
                        <td><Pill tone="neutral" dot>{status || '未知'}</Pill></td>
                        <td className="small nowrap"><div>{fmtDateTime(started)}</div><div className="cell-sub">结束 {fmtDateTime(ended)}</div></td>
                        <td style={{ textAlign: 'right' }}>
                          {sid ? (
                            <Btn size="sm" icon={<Download size={13} />} loading={recordingBusy === sid} onClick={() => { void downloadRecording(sid); }}>下载录像</Btn>
                          ) : <span className="small muted">无会话 ID</span>}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          <div className="footnote">
            终端录像接口沿用技术方案中的 GET /audit/terminal-sessions 与 GET /audit/terminal-sessions/&#123;id&#125;/recording；若后端尚未实现，页签会明确提示为空并显示后端错误，不会伪造记录。录像下载会写入审计。
          </div>
        </>
      ) : null}

      <Drawer
        open={!!selected}
        onClose={() => setSelected(null)}
        title={selected ? `审计事件 #${selected.seq}` : '审计事件'}
        subtitle={selected ? <span className="mono">{selected.action}</span> : undefined}
        width={720}
        footer={<Btn variant="primary" onClick={() => setSelected(null)}>关闭</Btn>}
      >
        {selected ? (
          <>
            <div className="confirm-facts">
              <span>结果：<Pill tone={resultTone(selected.result)} dot>{selected.result || '—'} {selected.result_code ? `(${selected.result_code})` : ''}</Pill></span>
              <span>耗时：{selected.duration_ms !== undefined && selected.duration_ms !== null ? fmtMs(selected.duration_ms) : '—'}</span>
              <span>时间：{fmtDateTime(selected.ts)}</span>
            </div>
            <div className="panel-card" style={{ boxShadow: 'none', marginBottom: 12 }}>
              <KeyValue items={[
                { label: '序号', value: <span className="mono">#{selected.seq}</span> },
                { label: '时间', value: `${fmtDateTime(selected.ts)}（${fmtRelative(selected.ts)}）` },
                { label: '操作者', value: `${selected.actor_name || '—'}（${selected.actor_type || '—'}）` },
                { label: '来源 IP', value: <span className="mono">{selected.source_ip || '—'}</span> },
                { label: '动作', value: <span className="mono breakable">{selected.action}</span> },
                { label: '目标', value: <span className="breakable">{selected.target_type || '—'} / <span className="mono">{selected.target_id || '—'}</span></span> },
                { label: '主机', value: selected.host_id ? (can('hosts.read') ? <Link to={`/hosts/${encodeURIComponent(selected.host_id)}`} className="mono">{selected.host_id}</Link> : <span className="mono">{selected.host_id}</span>) : '—' },
                { label: '任务', value: selected.job_id ? <Link to={`/jobs?job=${encodeURIComponent(selected.job_id)}`} className="mono">{selected.job_id}</Link> : '—' },
                { label: '请求 ID', value: <span className="mono breakable">{selected.request_id || '—'}</span> },
                { label: '链哈希 hash', value: <span className="mono breakable small">{selected.hash || '—'}</span> },
              ]} />
            </div>
            <div className="drawer-section">
              <h4>脱敏参数（服务端返回）</h4>
              {selected.params_json === null || selected.params_json === undefined ? (
                <div className="empty-inline">该事件没有参数。</div>
              ) : typeof selected.params_json === 'string' ? (
                <pre className="code-block">{selected.params_json}</pre>
              ) : (
                <PrettyJson value={selected.params_json} maxHeight={360} />
              )}
              <div className="form-note mt8">参数在服务端已做敏感字段脱敏；本页面只读展示，不提供编辑、重放或删除操作。</div>
            </div>
          </>
        ) : null}
      </Drawer>

      <div className="footnote">
        审计中心为只读页面：不提供篡改、删除、重放或修改链的入口。校验仅通过 POST /audit/verify 完成；导出通过 GET /audit/events/export?format=csv 获取文件流，导出动作会记录审计。
      </div>
    </div>
  );
}
