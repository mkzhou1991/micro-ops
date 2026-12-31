import { useEffect, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  BookOpenCheck,
  Layers,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { api, buildQuery, errorMessage } from '../api/client';
import type { Host, Paginated, Runbook } from '../types';
import { riskLabel, hostStatusMeta } from '../lib/format';
import { useDebouncedValue } from '../lib/hooks';
import { itemsOf } from '../lib/list';
import { useAuth } from '../hooks/useAuth';
import {
  Btn,
  EmptyState,
  ErrorState,
  Field,
  Modal,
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

interface PendingRunbookAction {
  runbook: Runbook;
  host: Host;
  actionType: string;
  params: Record<string, unknown>;
}

function riskTone(level?: string): 'ok' | 'warn' | 'crit' | 'neutral' {
  if (level === 'L3') return 'crit';
  if (level === 'L2') return 'warn';
  if (level === 'L1') return 'ok';
  return 'neutral';
}

function stepTitle(step: Record<string, unknown>, index: number): string {
  return String(step.name ?? step.title ?? step.summary ?? step.action_type ?? `步骤 ${index + 1}`);
}

export default function RunbooksPage() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const qc = useQueryClient();
  const toast = useToast();
  const { can, readOnly } = useAuth();
  const canExecute = can('actions.execute.l1') || can('actions.execute.l2');
  const initialHost = searchParams.get('host') ?? '';

  const runbooksQuery = useQuery({
    queryKey: ['runbooks'],
    queryFn: ({ signal }) => api.get<Runbook[] | { items: Runbook[] }>('/runbooks', { signal }),
    enabled: can('actions.read') || can('actions.execute.l1') || can('actions.execute.l2') || can('hosts.read'),
    retry: false,
  });
  const runbooks = itemsOf<Runbook>(runbooksQuery.data);

  const [selected, setSelected] = useState<Runbook | null>(null);
  const [hostQ, setHostQ] = useState('');
  const hostQDebounced = useDebouncedValue(hostQ.trim(), 350);
  const [hostId, setHostId] = useState('');
  const [values, setValues] = useState<ParamValues>({});
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [action, setAction] = useState<PendingRunbookAction | null>(null);

  const hostsQuery = useQuery({
    queryKey: ['runbooks', 'hosts', hostQDebounced],
    queryFn: ({ signal }) => api.get<Paginated<Host>>(`/hosts${buildQuery({ tab: 'approved', page_size: 100, page: 1, q: hostQDebounced || undefined })}`, { signal }),
    enabled: !!selected,
    placeholderData: (prev) => prev,
    retry: false,
  });
  const hosts = hostsQuery.data?.items ?? [];
  const onlineHosts = hosts.filter((h) => h.status === 'online');
  const selectedHost = hosts.find((h) => h.id === hostId);
  const selectedHostOffline = !!selectedHost && selectedHost.status !== 'online';

  const openModal = (rb: Runbook) => {
    setSelected(rb);
    setHostQ('');
    setHostId(initialHost && runbooks.length > 0 ? initialHost : '');
    setValues(initialParamValues(rb.params_schema));
    setErrors({});
    setFormError(null);
  };

  // If a deep-linked host is not in the first page of results, fetch it individually so the select can show its real name/status.
  const deepHostQuery = useQuery({
    queryKey: ['runbooks', 'deep-host', hostId],
    queryFn: ({ signal }) => api.get<Host>(`/hosts/${encodeURIComponent(hostId)}`, { signal }),
    enabled: !!selected && !!hostId && !selectedHost && !hostsQuery.isLoading && can('hosts.read'),
    retry: false,
  });

  useEffect(() => {
    if (!selected && action) {
      // modal closed; nothing to reset here
    }
  }, [selected, action]);

  const submitForm = () => {
    if (!selected) return;
    setFormError(null);
    if (!selected.enabled) { setFormError('该剧本已停用，无法发起执行。'); return; }
    if (!hostId) { setFormError('请选择目标主机。'); return; }
    const host = selectedHost ?? deepHostQuery.data;
    if (!host) { setFormError('未能确认目标主机信息，请等待主机列表加载完成或重新选择。'); return; }
    if (host.status !== 'online') { setFormError(`目标主机当前为「${hostStatusMeta(host.status, host.maintenance_until).label}」，仅在线主机可以执行。离线主机不会被排队。`); return; }
    const errs = validateParams(selected.params_schema, values);
    setErrors(errs);
    if (Object.keys(errs).length > 0) { setFormError('请先修正参数表单中的错误。'); return; }
    const first = selected.steps?.[0] as Record<string, unknown> | undefined;
    const actionType = typeof first?.action_type === 'string' ? first.action_type : '';
    if (!actionType) { setFormError('该剧本未声明 steps[0].action_type，无法生成受控动作预览。请联系管理员检查剧本定义。'); return; }
    const params = buildParams(selected.params_schema, values);
    setAction({ runbook: selected, host, actionType, params });
    setSelected(null);
  };

  return (
    <div>
      <PageHeader
        title="剧本与受控动作"
        description="剧本是结构化的步骤模板，不是任意脚本。所有写操作都走统一受控链路：参数校验 → 后端预览 → 人工确认（可要求短语）→ 异步任务 → 逐主机结果 → 审计。"
        meta={(
          <>
            <span className="tag blue">自动化</span>
            <span className="pid">GET /runbooks · POST /actions/preview · POST /actions</span>
          </>
        )}
        actions={(
          <>
            <Btn icon={<RefreshCw size={14} />} loading={runbooksQuery.isFetching} onClick={() => { void runbooksQuery.refetch(); }}>刷新</Btn>
            <Btn icon={<Layers size={14} />} onClick={() => navigate('/batch')}>批量执行</Btn>
          </>
        )}
      />

      <div className="warn-banner blue">
        <ShieldAlert size={16} />
        <div>
          安全边界：没有通用 shell、raw command API、任意脚本上传或脚本市场。每个动作在执行前都会校验账号权限、主机在线状态、主机能力与动作参数；预览结果只展示后端生成的摘要与差异，本页面不会自行推断规则或替代人工确认。
        </div>
      </div>

      {!canExecute ? (
        <ReadOnlyBanner text={readOnly ? '当前账号为只读成员：可以查看剧本定义，但执行入口已禁用。' : '当前账号缺少 actions.execute.l1 / l2 权限：可以查看剧本定义，但执行与批量入口已禁用。'} />
      ) : null}

      {runbooksQuery.error ? (
        <ErrorState error={runbooksQuery.error} onRetry={() => { void runbooksQuery.refetch(); }} />
      ) : runbooksQuery.isLoading ? (
        <Skeleton variant="cards" lines={3} />
      ) : runbooks.length === 0 ? (
        <div className="card">
          <EmptyState
            icon={<BookOpenCheck size={22} />}
            title="还没有可用剧本"
            description="当前控制面没有返回任何剧本。内置剧本需要由后端初始化或由管理员启用；本页面不提供任意脚本上传或自定义脚本写入入口。"
            action={<Btn icon={<RefreshCw size={14} />} onClick={() => { void runbooksQuery.refetch(); }}>重新加载</Btn>}
          />
        </div>
      ) : (
        <div className="grid g3">
          {runbooks.map((rb) => {
            const schemaProps = Object.entries(rb.params_schema?.properties ?? {});
            const required = new Set(rb.params_schema?.required ?? []);
            const steps = rb.steps ?? [];
            return (
              <div className="card" key={rb.id} style={{ display: 'flex', flexDirection: 'column', opacity: rb.enabled ? 1 : 0.76 }}>
                <div className="card-head">
                  <div className="feat-ic" style={{ background: rb.enabled ? '#eff6ff' : '#f1f5f9', color: rb.enabled ? '#2563eb' : '#64748b' }}>
                    <BookOpenCheck size={18} />
                  </div>
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div className="row" style={{ gap: 6 }}>
                      <h3 className="card-title" style={{ fontSize: 15 }}>{rb.name}</h3>
                      {rb.builtin ? <span className="tag">内置</span> : <span className="tag blue">自定义</span>}
                    </div>
                    <div className="card-sub">
                      <span className="mono">{rb.id}</span>{rb.version ? ` · v${rb.version}` : ''} · {steps.length} 个步骤
                    </div>
                  </div>
                </div>
                <div className="card-body" style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: 8 }}>
                  <div className="row" style={{ gap: 6 }}>
                    <Pill tone={riskTone(rb.risk_level)}>{riskLabel(rb.risk_level)}</Pill>
                    <Pill tone={rb.enabled ? 'ok' : 'neutral'} dot>{rb.enabled ? '已启用' : '已停用'}</Pill>
                  </div>
                  <p className="form-note" style={{ margin: 0, fontSize: 12.5, color: 'var(--ink-2)' }}>{rb.description || '后端未提供剧本描述。'}</p>

                  <div>
                    <div className="preview-label">步骤</div>
                    {steps.length === 0 ? (
                      <div className="form-note">后端未返回步骤定义。</div>
                    ) : (
                      <ol className="help-list" style={{ margin: 0, paddingLeft: 18, fontSize: 12 }}>
                        {steps.map((s, i) => {
                          const rec = s as Record<string, unknown>;
                          return (
                            <li key={i}>
                              {stepTitle(rec, i)}
                              {typeof rec.action_type === 'string' ? <span className="mono muted small"> · {rec.action_type}</span> : null}
                              {i === 0 && typeof rec.action_type === 'string' ? <span className="tag green" style={{ marginLeft: 5 }}>预览动作</span> : null}
                            </li>
                          );
                        })}
                      </ol>
                    )}
                  </div>

                  <div>
                    <div className="preview-label">参数</div>
                    {schemaProps.length === 0 ? (
                      <div className="form-note">无需额外参数</div>
                    ) : (
                      <div className="pill-row">
                        {schemaProps.map(([name, prop]) => (
                          <span key={name} className="tag" title={prop.description || ''}>
                            <span className="mono">{name}</span>{required.has(name) ? <span style={{ color: '#dc2626' }}> *</span> : null}
                            {prop.type ? <span className="muted"> : {prop.type}</span> : null}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>

                  <div className="row" style={{ marginTop: 'auto', paddingTop: 8 }}>
                    <Btn
                      variant="primary"
                      icon={<Play size={14} />}
                      disabled={!canExecute || !rb.enabled}
                      title={!canExecute ? '缺少受控动作执行权限' : !rb.enabled ? '剧本已停用' : '选择主机、填写参数并生成后端预览'}
                      onClick={() => openModal(rb)}
                    >
                      预览并执行
                    </Btn>
                    <Btn icon={<Layers size={14} />} disabled={!canExecute || !rb.enabled} onClick={() => navigate(`/batch${buildQuery({ runbook: rb.id })}`)}>批量使用</Btn>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      <div className="footnote">
        受控动作预览会绑定当前用户、目标主机、参数与动作类型，预览短时有效。确认提交时会携带 Idempotency-Key 防止重复创建任务；确认后跳转任务中心查看逐主机结果与输出摘要。
      </div>

      {/* Select host + params modal */}
      <Modal
        open={!!selected}
        onClose={() => setSelected(null)}
        title={selected ? `执行剧本 · ${selected.name}` : ''}
        subtitle="步骤 1 / 2 · 选择在线目标主机并填写参数；下一步由后端生成预览"
        width="wide"
        footer={(
          <>
            <span className="left-note">下一步不会立即执行，只生成预览</span>
            <Btn onClick={() => setSelected(null)}>取消</Btn>
            <Btn variant="primary" disabled={!canExecute || !selected?.enabled} onClick={submitForm}>下一步：生成预览</Btn>
          </>
        )}
      >
        {selected ? (
          <>
            {formError ? <div className="warn-banner red" role="alert">{formError}</div> : null}
            <div className="warn-banner blue">
              <ShieldAlert size={16} />
              <div>
                剧本：<b>{selected.name}</b> · <Pill tone={riskTone(selected.risk_level)}>{riskLabel(selected.risk_level)}</Pill> · 首个步骤动作 <span className="mono">{String(selected.steps?.[0]?.action_type ?? '未声明')}</span>。仅在线主机可执行；离线主机不会进入排队。
              </div>
            </div>

            <div className="form-grid">
              <div>
                <Field label="搜索已批准主机" htmlFor="runbook-host-search" hint="支持主机名、IP、角色或分组；最多显示 100 台已批准主机">
                  <div className="search-box" style={{ maxWidth: 'none' }}>
                    <Search size={15} />
                    <input id="runbook-host-search" className="input" value={hostQ} onChange={(e) => setHostQ(e.target.value)} placeholder="搜索主机" />
                  </div>
                </Field>
              </div>
              <div>
                <Field label="目标主机（仅在线可选）" required htmlFor="runbook-host">
                  <select id="runbook-host" className="input" value={hostId} onChange={(e) => setHostId(e.target.value)} disabled={hostsQuery.isLoading}>
                    <option value="">{hostsQuery.isLoading ? '正在加载主机…' : '请选择在线主机'}</option>
                    {hostId && !hosts.some((h) => h.id === hostId) ? (
                      <option value={hostId}>
                        {deepHostQuery.data ? `${deepHostQuery.data.name}（${hostStatusMeta(deepHostQuery.data.status, deepHostQuery.data.maintenance_until).label}）` : hostId}
                      </option>
                    ) : null}
                    {onlineHosts.map((h) => <option key={h.id} value={h.id}>{h.name} · {h.group_name || '未分组'} / {h.env || '—'}</option>)}
                    {hosts.filter((h) => h.status !== 'online').map((h) => <option key={h.id} value={h.id} disabled>{h.name}（{hostStatusMeta(h.status, h.maintenance_until).label}，不可选）</option>)}
                  </select>
                </Field>
              </div>
            </div>
            {hostsQuery.error ? (
              <div className="warn-banner red" role="alert">主机列表加载失败：{errorMessage(hostsQuery.error)} <button type="button" className="link-btn" onClick={() => { void hostsQuery.refetch(); }}>重试</button></div>
            ) : hostsQuery.data && hostsQuery.data.total > hosts.length ? (
              <div className="form-note mb8">已批准主机共 {hostsQuery.data.total} 台，当前仅加载前 {hosts.length} 台；请输入搜索词缩小范围。</div>
            ) : null}
            {selectedHostOffline ? (
              <div className="warn-banner" style={{ marginBottom: 12 }}><ShieldAlert size={15} /><div>所选主机当前不在线，无法执行该剧本；请选择在线主机。</div></div>
            ) : null}
            {selectedHost ? (
              <div className="confirm-facts">
                <span>主机：<b>{selectedHost.name}</b></span>
                <span>IP：<span className="mono">{(selectedHost.ip_list ?? []).join(', ') || '—'}</span></span>
                <span>分组：{selectedHost.group_name || '未分组'} / {selectedHost.env || '—'}</span>
                <span>状态：{hostStatusMeta(selectedHost.status, selectedHost.maintenance_until).label}</span>
              </div>
            ) : null}

            <div className="drawer-section">
              <h4>参数表单（按 params_schema 生成）</h4>
              <ParamsForm
                schema={selected.params_schema}
                values={values}
                errors={errors}
                onChange={setValues}
                idPrefix={`rb-${selected.id}`}
                emptyText="该剧本的 params_schema 未声明字段，将提交空参数；若后端要求参数，会在预览步骤返回校验错误。"
              />
            </div>
          </>
        ) : null}
      </Modal>

      {action ? (
        <ActionPreviewModal
          open
          onClose={() => setAction(null)}
          onDone={(jobId) => {
            toast('ok', '受控动作已提交', `任务 ${jobId} 已创建`);
            qc.invalidateQueries({ queryKey: ['jobs'] });
            navigate(`/jobs${buildQuery({ job: jobId })}`);
          }}
          actionType={action.actionType}
          targets={[action.host.id]}
          params={action.params}
          targetLabels={{ [action.host.id]: `${action.host.name}（在线）` }}
          title={`执行剧本预览 · ${action.runbook.name}`}
          description={(
            <>
              剧本 <b>{action.runbook.name}</b>（{riskLabel(action.runbook.risk_level)}）将在主机 <b>{action.host.name}</b> 上执行首个动作 <span className="mono">{action.actionType}</span>。
              以下步骤会在预览确认后作为任务执行，请核对影响摘要与差异。
            </>
          )}
        />
      ) : null}
    </div>
  );
}
