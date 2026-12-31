import { useEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  Layers,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  X,
} from 'lucide-react';
import { api, buildQuery, errorMessage } from '../api/client';
import type { Host, Paginated, Runbook } from '../types';
import { hostStatusMeta, riskLabel } from '../lib/format';
import { useDebouncedValue } from '../lib/hooks';
import { itemsOf } from '../lib/list';
import { useAuth } from '../hooks/useAuth';
import {
  Btn,
  EmptyState,
  ErrorState,
  Field,
  PageHeader,
  Pill,
  ReadOnlyBanner,
  Skeleton,
} from '../components/ui';
import ParamsForm, {
  buildParams,
  initialParamValues,
  validateParams,
  type ParamValues,
} from '../components/ParamsForm';
import ActionPreviewModal from '../components/ActionPreviewModal';
import { useToast } from '../components/Toast';

type FailurePolicy = 'stop' | 'continue';

interface PendingBatch {
  runbook: Runbook;
  actionType: string;
  params: Record<string, unknown>;
  hosts: Host[];
  failurePolicy: FailurePolicy;
}

export default function BatchPage() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const toast = useToast();
  const { can, readOnly } = useAuth();
  const canExecute = can('actions.execute.l1') || can('actions.execute.l2');
  const preselect = searchParams.get('runbook') ?? '';

  const [hostQ, setHostQ] = useState('');
  const hostQDebounced = useDebouncedValue(hostQ.trim(), 350);
  const hostsQuery = useQuery({
    queryKey: ['batch', 'hosts', hostQDebounced],
    queryFn: ({ signal }) => api.get<Paginated<Host>>(`/hosts${buildQuery({ tab: 'approved', page_size: 100, page: 1, q: hostQDebounced || undefined })}`, { signal }),
    placeholderData: (prev) => prev,
    retry: false,
  });
  const hosts = hostsQuery.data?.items ?? [];

  const runbooksQuery = useQuery({
    queryKey: ['runbooks'],
    queryFn: ({ signal }) => api.get<Runbook[] | { items: Runbook[] }>('/runbooks', { signal }),
    retry: false,
  });
  const runbooks = useMemo(() => itemsOf<Runbook>(runbooksQuery.data), [runbooksQuery.data]);

  const [selectedHosts, setSelectedHosts] = useState<Record<string, Host>>({});
  const [runbookId, setRunbookId] = useState('');
  const [values, setValues] = useState<ParamValues>({});
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [failurePolicy, setFailurePolicy] = useState<FailurePolicy>('stop');
  const [formError, setFormError] = useState<string | null>(null);
  const [pending, setPending] = useState<PendingBatch | null>(null);
  const preselectedRef = useRef(false);

  // Preselect runbook from ?runbook=id once it is available.
  useEffect(() => {
    if (preselectedRef.current || !preselect || runbooks.length === 0) return;
    const rb = runbooks.find((r) => r.id === preselect);
    if (rb) {
      preselectedRef.current = true;
      setRunbookId(rb.id);
      setValues(initialParamValues(rb.params_schema));
      setErrors({});
    }
  }, [preselect, runbooks]);

  const selectedRunbook = runbooks.find((r) => r.id === runbookId) ?? null;
  const selectedList = Object.values(selectedHosts);
  const offlineSelected = selectedList.filter((h) => h.status !== 'online');
  const onlineSelected = selectedList.filter((h) => h.status === 'online');

  const toggleHost = (h: Host) => {
    if (h.status !== 'online') return;
    setSelectedHosts((prev) => {
      const next = { ...prev };
      if (next[h.id]) delete next[h.id];
      else next[h.id] = h;
      return next;
    });
    setFormError(null);
  };

  const selectVisibleOnline = () => {
    setSelectedHosts((prev) => {
      const next = { ...prev };
      for (const h of hosts) if (h.status === 'online') next[h.id] = h;
      return next;
    });
    setFormError(null);
  };

  const clearSelection = () => {
    setSelectedHosts({});
    setFormError(null);
  };

  const chooseRunbook = (id: string) => {
    setRunbookId(id);
    const rb = runbooks.find((r) => r.id === id);
    setValues(rb ? initialParamValues(rb.params_schema) : {});
    setErrors({});
    setFormError(null);
  };

  const submit = () => {
    setFormError(null);
    if (!selectedRunbook) { setFormError('请先选择要执行的剧本。'); return; }
    if (!selectedRunbook.enabled) { setFormError('所选剧本已停用，无法执行。'); return; }
    if (offlineSelected.length > 0) { setFormError('所选主机中包含非在线主机，请移除后再提交。'); return; }
    if (onlineSelected.length === 0) { setFormError('请至少选择一台在线主机。'); return; }
    const errs = validateParams(selectedRunbook.params_schema, values);
    setErrors(errs);
    if (Object.keys(errs).length > 0) { setFormError('请先修正参数表单中的错误。'); return; }
    const first = selectedRunbook.steps?.[0] as Record<string, unknown> | undefined;
    const actionType = typeof first?.action_type === 'string' ? first.action_type : '';
    if (!actionType) { setFormError('所选剧本未声明 steps[0].action_type，无法生成受控动作预览。'); return; }
    setPending({
      runbook: selectedRunbook,
      actionType,
      params: buildParams(selectedRunbook.params_schema, values),
      hosts: onlineSelected,
      failurePolicy,
    });
  };

  return (
    <div>
      <PageHeader
        title="批量执行"
        description="选择多台在线主机、一个剧本与参数，先生成后端预览并确认，再提交为批量受控任务。离线主机不会进入排队；所有结果按主机分别落盘并写入审计。"
        meta={(
          <>
            <span className="tag blue">自动化</span>
            <span className="pid">GET /hosts?page_size=100 · POST /actions/preview · POST /actions</span>
          </>
        )}
        actions={(
          <Btn icon={<RefreshCw size={14} />} onClick={() => { void hostsQuery.refetch(); void runbooksQuery.refetch(); }}>刷新</Btn>
        )}
      />

      <div className="warn-banner blue">
        <ShieldAlert size={16} />
        <div>
          批量执行与单机动作使用同一受控链路：<b>预览 → 确认 → 任务 → 逐主机结果 → 审计</b>。提交前请核对影响摘要、目标主机与后端 diff；若任一目标主机在提交时已离线或缺少所需能力，服务端会按自己的校验规则拒绝或标记失败，以任务结果为准。
        </div>
      </div>

      {!canExecute ? (
        <ReadOnlyBanner text={readOnly ? '当前账号为只读成员：可以查看批量执行配置，但无法提交预览或任务。' : '当前账号缺少 actions.execute.l1 / l2 权限：无法提交批量任务。'} />
      ) : null}

      {formError ? <div className="warn-banner red" role="alert"><ShieldAlert size={15} /><div>{formError}</div></div> : null}

      <div className="two-col even">
        {/* Host picker */}
        <div className="panel-card">
          <div className="row between wrap" style={{ marginBottom: 8 }}>
            <div>
              <h3 style={{ margin: 0 }}><Server size={15} style={{ verticalAlign: -2 }} /> 选择目标主机</h3>
              <div className="form-note">已选 {selectedList.length} 台{onlineSelected.length !== selectedList.length ? `（在线 ${onlineSelected.length}）` : ''} · 仅在线主机可勾选</div>
            </div>
            <div className="row">
              <Btn size="sm" onClick={selectVisibleOnline} disabled={hosts.length === 0}>全选当前在线</Btn>
              <Btn size="sm" onClick={clearSelection} disabled={selectedList.length === 0}>清空</Btn>
            </div>
          </div>

          <div className="search-box" style={{ maxWidth: 'none', marginBottom: 10 }}>
            <Search size={15} />
            <input className="input" value={hostQ} onChange={(e) => setHostQ(e.target.value)} placeholder="搜索已批准主机：名称、IP、角色或分组" aria-label="搜索主机" />
          </div>

          {selectedList.length > 0 ? (
            <div className="pill-row mb12" aria-label="已选主机">
              {selectedList.map((h) => (
                <span key={h.id} className="tag blue" style={{ gap: 4 }}>
                  {h.name}
                  <button
                    type="button"
                    aria-label={`移除 ${h.name}`}
                    onClick={() => setSelectedHosts((prev) => { const next = { ...prev }; delete next[h.id]; return next; })}
                    style={{ border: 0, background: 'transparent', padding: 0, cursor: 'pointer', color: '#1d4ed8', display: 'inline-grid', placeItems: 'center' }}
                  >
                    <X size={12} />
                  </button>
                </span>
              ))}
            </div>
          ) : null}

          {hostsQuery.error ? (
            <ErrorState error={hostsQuery.error} onRetry={() => { void hostsQuery.refetch(); }} compact />
          ) : hostsQuery.isLoading && !hostsQuery.data ? (
            <Skeleton variant="table" lines={6} />
          ) : hosts.length === 0 ? (
            <EmptyState
              icon={<Server size={22} />}
              title={hostQDebounced ? '没有匹配的主机' : '还没有已批准的主机'}
              description={hostQDebounced ? `没有找到匹配「${hostQDebounced}」的已批准主机，请调整搜索词。` : '批量执行至少需要一台在线的已批准主机。请先接入并批准主机。'}
              action={hostQDebounced ? <Btn size="sm" onClick={() => setHostQ('')}>清空搜索</Btn> : <Link to="/hosts?wizard=1" className="btn primary sm">接入主机</Link>}
            />
          ) : (
            <>
              <div className="pick-list" role="group" aria-label="可选主机">
                {hosts.map((h) => {
                  const checked = !!selectedHosts[h.id];
                  const online = h.status === 'online';
                  const meta = hostStatusMeta(h.status, h.maintenance_until);
                  return (
                    <label key={h.id} className={`pick-row ${checked ? 'checked' : ''} ${!online ? 'disabled' : ''}`} title={online ? `选择 ${h.name}` : '非在线主机不可选，离线主机不会被排队'}>
                      <input type="checkbox" checked={checked} disabled={!online} onChange={() => toggleHost(h)} />
                      <span style={{ minWidth: 0, flex: 1 }}>
                        <span className="strong">{h.name}</span> <span className="mono small muted">{(h.ip_list ?? []).join(', ') || '—'}</span>
                        <span className="cell-sub" style={{ display: 'block' }}>{h.role || '未设置角色'} · {h.group_name || '未分组'} / {h.env || '—'}</span>
                      </span>
                      <span className="pill-row">
                        {h.alert_critical > 0 ? <span className="mini-alert">严重 {h.alert_critical}</span> : null}
                        <Pill tone={meta.tone} dot>{meta.label}</Pill>
                      </span>
                    </label>
                  );
                })}
              </div>
              <div className="form-note mt8">
                已批准主机共 {hostsQuery.data?.total ?? hosts.length} 台，当前加载 {hosts.length} 台（单次最多 100 台）；如需选择更多主机，请用搜索缩小范围。
              </div>
            </>
          )}
        </div>

        {/* Config */}
        <div className="stack-md">
          <div className="panel-card">
            <h3><Layers size={15} style={{ verticalAlign: -2 }} /> 选择剧本与参数</h3>
            {runbooksQuery.error ? (
              <ErrorState error={runbooksQuery.error} onRetry={() => { void runbooksQuery.refetch(); }} compact />
            ) : runbooksQuery.isLoading ? (
              <Skeleton lines={4} />
            ) : runbooks.length === 0 ? (
              <EmptyState icon={<Layers size={22} />} title="还没有可用剧本" description="批量执行需要一个已启用的剧本。请确认后端已初始化内置剧本。" action={<Link to="/runbooks" className="btn sm">查看剧本</Link>} />
            ) : (
              <>
                <Field label="剧本" required htmlFor="batch-runbook" hint="仅可选择一个剧本；首个步骤的 action_type 将用于生成预览">
                  <select id="batch-runbook" className="input" value={runbookId} onChange={(e) => chooseRunbook(e.target.value)}>
                    <option value="">请选择剧本…</option>
                    {runbooks.map((rb) => <option key={rb.id} value={rb.id} disabled={!rb.enabled}>{rb.name}（{riskLabel(rb.risk_level)}）{rb.enabled ? '' : ' · 已停用'}</option>)}
                  </select>
                </Field>
                {selectedRunbook ? (
                  <>
                    <div className="row mb12" style={{ gap: 6 }}>
                      <Pill tone={selectedRunbook.risk_level === 'L3' ? 'crit' : selectedRunbook.risk_level === 'L2' ? 'warn' : 'ok'}>{riskLabel(selectedRunbook.risk_level)}</Pill>
                      <Pill tone={selectedRunbook.enabled ? 'ok' : 'neutral'} dot>{selectedRunbook.enabled ? '已启用' : '已停用'}</Pill>
                      <span className="tag mono">{selectedRunbook.id}</span>
                      <span className="small muted">{selectedRunbook.steps?.length ?? 0} 个步骤</span>
                    </div>
                    <div className="form-note mb12" style={{ color: 'var(--ink-2)' }}>{selectedRunbook.description || '后端未提供剧本描述。'}</div>
                    <ParamsForm
                      schema={selectedRunbook.params_schema}
                      values={values}
                      errors={errors}
                      onChange={setValues}
                      idPrefix="batch-param"
                      emptyText="该剧本无需额外参数；若后端要求参数，会在预览步骤返回校验错误。"
                    />
                  </>
                ) : (
                  <div className="empty-inline">选择剧本后，将根据其 params_schema 生成参数表单（例如 unit / kind / days 等字段）。</div>
                )}
                {selectedRunbook && (selectedRunbook.steps?.length ?? 0) > 0 ? (
                  <div className="mt12">
                    <div className="preview-label">执行步骤（首批动作）</div>
                    <ol className="help-list" style={{ margin: 0, fontSize: 12 }}>
                      {(selectedRunbook.steps ?? []).map((s, i) => {
                        const rec = s as Record<string, unknown>;
                        return <li key={i}>{String(rec.name ?? rec.title ?? rec.action_type ?? `步骤 ${i + 1}`)}{typeof rec.action_type === 'string' ? <span className="mono muted small"> · {rec.action_type}</span> : null}</li>;
                      })}
                    </ol>
                  </div>
                ) : null}
              </>
            )}
          </div>

          <div className="panel-card">
            <h3>失败策略</h3>
            <div className="stack-sm" role="radiogroup" aria-label="失败策略">
              <label className={`acl-mode ${failurePolicy === 'stop' ? 'active' : ''}`}>
                <input type="radio" name="failure-policy" value="stop" checked={failurePolicy === 'stop'} onChange={() => setFailurePolicy('stop')} />
                <span>
                  <b>遇失败即停止（stop）</b>
                  <span className="small muted" style={{ display: 'block', lineHeight: 1.6 }}>首台主机执行失败后，不再向其余主机下发该动作；具体语义以后端批量执行器为准。</span>
                </span>
              </label>
              <label className={`acl-mode ${failurePolicy === 'continue' ? 'active' : ''}`}>
                <input type="radio" name="failure-policy" value="continue" checked={failurePolicy === 'continue'} onChange={() => setFailurePolicy('continue')} />
                <span>
                  <b>继续执行其余主机（continue）</b>
                  <span className="small muted" style={{ display: 'block', lineHeight: 1.6 }}>单台失败不阻断其余目标，最终在任务中心逐主机查看成功与失败结果。</span>
                </span>
              </label>
            </div>
            <div className="form-note mt8">
              失败策略会作为批量预览的顶层字段 <span className="mono">failure_policy</span> 与 <span className="mono">runbook_id</span> 一并提交；若后端预览接口尚未接受这些字段，页面会显示后端返回的错误。
            </div>
          </div>

          <div className="panel-card">
            <div className="row between wrap">
              <div>
                <div className="small muted">本次批量</div>
                <div style={{ fontWeight: 700, fontSize: 14 }}>
                  {selectedRunbook ? selectedRunbook.name : '未选择剧本'} · {onlineSelected.length} 台在线主机
                </div>
                {offlineSelected.length > 0 ? <div className="field-error">已选主机中有 {offlineSelected.length} 台非在线，请先移除。</div> : null}
              </div>
              <Btn variant="primary" size="lg" icon={<ShieldAlert size={15} />} disabled={!canExecute || !selectedRunbook || onlineSelected.length === 0 || offlineSelected.length > 0} onClick={submit}>
                预览并提交
              </Btn>
            </div>
            <div className="form-note mt8">点击后会先弹出后端预览（摘要、目标状态、diff 与确认要求），只有勾选确认并提交成功后才会创建批量任务；操作原因在预览步骤必填。</div>
          </div>
        </div>
      </div>

      <div className="footnote">
        批量执行：一次选择多台在线主机与一个已启用剧本，经预览确认后创建任务。任务提交后可在「任务中心」查看逐主机状态、退出码与输出摘要。离线主机不会被排队；受保护进程与未开启能力的主机由服务端拒绝或跳过。
      </div>

      {pending ? (
        <ActionPreviewModal
          open
          onClose={() => setPending(null)}
          onDone={(jobId) => {
            toast('ok', '批量任务已提交', `任务 ${jobId} 已创建，可在任务中心查看逐主机结果`);
            setPending(null);
            navigate(`/jobs${buildQuery({ job: jobId })}`);
          }}
          actionType={pending.actionType}
          targets={pending.hosts.map((h) => h.id)}
          params={pending.params}
          previewExtra={{ runbook_id: pending.runbook.id, failure_policy: pending.failurePolicy }}
          targetLabels={Object.fromEntries(pending.hosts.map((h) => [h.id, h.name]))}
          title={`批量执行预览 · ${pending.runbook.name}`}
          description={(
            <>
              将对 <b>{pending.hosts.length}</b> 台在线主机批量执行剧本 <b>{pending.runbook.name}</b>（{riskLabel(pending.runbook.risk_level)}），失败策略：<b>{pending.failurePolicy === 'stop' ? '遇失败即停止' : '继续执行其余主机'}</b>。请核对后端预览中的目标状态、影响摘要与差异。
            </>
          )}
        />
      ) : null}
    </div>
  );
}
