import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  CheckCircle2,
  Clock3,
  Copy,
  KeyRound,
  RefreshCw,
  Server,
  ShieldCheck,
  TriangleAlert,
  XCircle,
} from 'lucide-react';
import { api, buildQuery, errorMessage } from '../api/client';
import type { EnrollmentToken, Host, HostGroup, Paginated } from '../types';
import { fmtDateTime, fmtRelative, hostStatusMeta } from '../lib/format';
import {
  Btn,
  ConfirmModal,
  CopyButton,
  EmptyState,
  ErrorState,
  Field,
  Modal,
  Pill,
  Skeleton,
} from './ui';
import { useToast } from './Toast';

interface EnrollmentWizardProps {
  open: boolean;
  onClose: () => void;
  groups: HostGroup[];
  onChanged: () => void;
}

type WizardStep = 1 | 2 | 3;

interface Decision {
  host: Host;
  kind: 'approve' | 'reject';
}

const ENV_OPTIONS = ['prod', 'staging', 'test', 'dev'];

export default function EnrollmentWizard({ open, onClose, groups, onChanged }: EnrollmentWizardProps) {
  const toast = useToast();
  const [step, setStep] = useState<WizardStep>(1);
  const [groupId, setGroupId] = useState('');
  const [env, setEnv] = useState('prod');
  const [note, setNote] = useState('');
  const [expiresMinutes, setExpiresMinutes] = useState('60');
  const [maxUses, setMaxUses] = useState('1');
  const [creating, setCreating] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [tokenData, setTokenData] = useState<EnrollmentToken | null>(null);
  const [approvedCount, setApprovedCount] = useState(0);
  const [rejectedCount, setRejectedCount] = useState(0);
  const [decision, setDecision] = useState<Decision | null>(null);
  const [deciding, setDeciding] = useState(false);
  const [decisionError, setDecisionError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  useEffect(() => {
    if (open) {
      setStep(1);
      setGroupId('');
      setEnv('prod');
      setNote('');
      setExpiresMinutes('60');
      setMaxUses('1');
      setCreating(false);
      setFormError(null);
      setTokenData(null);
      setApprovedCount(0);
      setRejectedCount(0);
      setDecision(null);
      setDeciding(false);
      setDecisionError(null);
    }
  }, [open]);

  const pendingQuery = useQuery({
    queryKey: ['hosts', 'wizard-pending'],
    queryFn: ({ signal }) => api.get<Paginated<Host>>(`/hosts${buildQuery({ tab: 'pending', page_size: 50, page: 1 })}`, { signal }),
    enabled: open && step === 2,
    refetchInterval: open && step === 2 ? 3000 : false,
    staleTime: 0,
  });

  const closeWizard = () => {
    if (creating || deciding) return;
    if (tokenData || approvedCount > 0) onChanged();
    onClose();
  };

  const createToken = async () => {
    setFormError(null);
    const minutes = Number(expiresMinutes);
    const uses = Number(maxUses);
    if (!Number.isFinite(minutes) || minutes < 10 || minutes > 1440) {
      setFormError('有效期需在 10 分钟至 1440 分钟（24 小时）之间。');
      return;
    }
    if (!Number.isFinite(uses) || !Number.isInteger(uses) || uses < 1 || uses > 1000) {
      setFormError('最大使用次数需为 1-1000 的整数。');
      return;
    }
    if (!env.trim()) {
      setFormError('请填写环境（例如 prod、staging）。');
      return;
    }
    setCreating(true);
    try {
      const res = await api.post<EnrollmentToken>('/enrollment-tokens', {
        group_id: groupId,
        env: env.trim(),
        note: note.trim(),
        expires_minutes: minutes,
        max_uses: uses,
      });
      setTokenData(res);
      setApprovedCount(0);
      setRejectedCount(0);
      setStep(2);
      onChanged();
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setCreating(false);
    }
  };

  const submitDecision = async () => {
    if (!decision) return;
    setDeciding(true);
    setDecisionError(null);
    try {
      await api.post(`/hosts/${encodeURIComponent(decision.host.id)}/${decision.kind}`);
      if (decision.kind === 'approve') {
        setApprovedCount((n) => n + 1);
        toast('ok', '主机已批准', `${decision.host.name} 已加入已批准列表；等待 Agent 首次心跳后变为在线`);
      } else {
        setRejectedCount((n) => n + 1);
        toast('ok', '已拒绝该主机', `${decision.host.name} 的接入申请已拒绝`);
      }
      setDecision(null);
      onChanged();
      await pendingQuery.refetch();
    } catch (err) {
      setDecisionError(errorMessage(err));
    } finally {
      setDeciding(false);
    }
  };

  const manualRefresh = async () => {
    setRefreshing(true);
    try {
      await pendingQuery.refetch();
    } finally {
      setRefreshing(false);
    }
  };

  const pending = pendingQuery.data?.items ?? [];
  const pendingTotal = pendingQuery.data?.total ?? 0;
  const steps: { n: WizardStep; label: string }[] = [
    { n: 1, label: '生成接入令牌' },
    { n: 2, label: '等待并批准主机' },
    { n: 3, label: '完成' },
  ];

  const footer = step === 1 ? (
    <>
      <span className="left-note">令牌只在创建时显示一次</span>
      <Btn onClick={closeWizard} disabled={creating}>取消</Btn>
      <Btn variant="primary" loading={creating} icon={<KeyRound size={15} />} onClick={() => { void createToken(); }}>生成接入令牌</Btn>
    </>
  ) : step === 2 ? (
    <>
      <span className="left-note">每 3 秒自动刷新待批准主机</span>
      <Btn icon={<RefreshCw size={14} />} loading={refreshing} onClick={() => { void manualRefresh(); }}>立即刷新</Btn>
      <Btn variant="primary" onClick={() => setStep(3)}>完成接入</Btn>
    </>
  ) : (
    <>
      <span className="left-note">刷新后可在「已批准」页签查看主机</span>
      <Btn variant="primary" icon={<CheckCircle2 size={15} />} onClick={closeWizard}>完成并刷新</Btn>
    </>
  );

  return (
    <>
      <Modal
        open={open}
        onClose={closeWizard}
        title="接入主机"
        subtitle="生成一次性接入令牌，在目标主机安装 Agent，并在此批准新主机"
        width="wide"
        closeDisabled={creating || deciding}
        footer={footer}
      >
        <div className="auth-steps" aria-label="接入步骤">
          {steps.map((s, i) => (
            <span key={s.n} style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              {i > 0 ? <span className="auth-step-sep" /> : null}
              <span className={`auth-step ${step === s.n ? 'active' : step > s.n ? 'done' : ''}`}>
                <i>{step > s.n ? '✓' : s.n}</i>{s.label}
              </span>
            </span>
          ))}
        </div>

        {step === 1 ? (
          <>
            <div className="warn-banner blue">
              <ShieldCheck size={16} />
              <div>
                接入令牌用于首次注册 Agent，请通过安全通道交付并在有效期后失效。新 Agent 注册后会进入「待批准」状态，<b>批准前不采集指标、不可读日志、不能执行动作</b>。
              </div>
            </div>
            {formError ? <div className="warn-banner red" role="alert"><TriangleAlert size={16} /><div>{formError}</div></div> : null}
            <div className="form-grid">
              <Field label="分组" htmlFor="enroll-group" hint="新主机将归入该分组，可稍后在主机详情中调整">
                <select id="enroll-group" className="input" value={groupId} onChange={(e) => setGroupId(e.target.value)} disabled={creating}>
                  <option value="">不指定分组</option>
                  {groups.map((g) => <option key={g.id} value={g.id}>{g.name}{g.env ? ` · ${g.env}` : ''}</option>)}
                </select>
              </Field>
              <Field label="环境" required htmlFor="enroll-env" hint="例如 prod / staging / test">
                <input id="enroll-env" className="input" list="enroll-env-options" value={env} onChange={(e) => setEnv(e.target.value)} disabled={creating} />
                <datalist id="enroll-env-options">
                  {ENV_OPTIONS.map((e) => <option key={e} value={e} />)}
                </datalist>
              </Field>
              <Field label="有效期（分钟）" required htmlFor="enroll-expires" hint="10 – 1440 分钟">
                <input id="enroll-expires" className="input" type="number" min={10} max={1440} value={expiresMinutes} onChange={(e) => setExpiresMinutes(e.target.value)} disabled={creating} />
              </Field>
              <Field label="最大使用次数" required htmlFor="enroll-uses" hint="1 – 1000；批量装机时可调大">
                <input id="enroll-uses" className="input" type="number" min={1} max={1000} value={maxUses} onChange={(e) => setMaxUses(e.target.value)} disabled={creating} />
              </Field>
              <div className="full">
                <Field label="备注" htmlFor="enroll-note" hint="例如：机房 A 新采购 Web 节点 / 变更单号">
                  <input id="enroll-note" className="input" value={note} maxLength={256} onChange={(e) => setNote(e.target.value)} placeholder="可选，便于后续审计与识别" disabled={creating} />
                </Field>
              </div>
            </div>
          </>
        ) : null}

        {step === 2 && tokenData ? (
          <>
            <div className="warn-banner">
              <TriangleAlert size={16} />
              <div>
                <b>安装命令包含一次性令牌，仅本次显示。</b> 请在目标主机上以 root 执行下方命令；安装完成后 Agent 会自动注册并出现在下方「待批准」列表。若令牌已过期或泄露，请重新生成并在接入列表吊销旧令牌。
              </div>
            </div>

            <div className="field">
              <label>安装命令</label>
              <div className="code-block" style={{ paddingRight: 96 }}>
                {tokenData.install_command}
                <span style={{ position: 'absolute', right: 8, top: 8 }}>
                  <CopyButton text={tokenData.install_command} label="复制命令" size="sm" />
                </span>
              </div>
            </div>

            <div className="info-grid mb12">
              <div className="info-tile"><div className="it-l">令牌前缀</div><div className="it-v mono">{tokenData.prefix || '—'}</div></div>
              <div className="info-tile"><div className="it-l">有效期至</div><div className="it-v">{fmtDateTime(tokenData.expires_at)}</div></div>
              <div className="info-tile"><div className="it-l">最大使用次数</div><div className="it-v">{tokenData.max_uses ?? '—'} 次</div></div>
              <div className="info-tile"><div className="it-l">Agent 服务地址</div><div className="it-v mono breakable">{tokenData.agent_server || '—'}</div></div>
              <div className="info-tile" style={{ gridColumn: 'span 2' }}><div className="it-l">CA 指纹（SHA-256）</div><div className="it-v mono breakable">{tokenData.ca_sha256 || '—'}</div></div>
            </div>

            <div className="drawer-section">
              <h4>
                <Server size={15} /> 待批准主机
                <span className="small muted" style={{ fontWeight: 400 }}>· 每 3 秒自动刷新{pendingTotal ? ` · 共 ${pendingTotal} 台` : ''}</span>
                {pendingQuery.isFetching ? <span className="small muted" style={{ fontWeight: 400 }}>正在刷新…</span> : null}
              </h4>
              {approvedCount > 0 || rejectedCount > 0 ? (
                <div className="form-note mb8" style={{ color: '#047857' }}>
                  本次已批准 {approvedCount} 台{rejectedCount > 0 ? `，已拒绝 ${rejectedCount} 台` : ''}。
                </div>
              ) : null}
              {pendingQuery.error ? (
                <ErrorState error={pendingQuery.error} onRetry={() => { void pendingQuery.refetch(); }} compact />
              ) : pendingQuery.isLoading ? (
                <Skeleton variant="table" lines={3} />
              ) : pending.length === 0 ? (
                <div className="empty-inline">
                  <Clock3 size={17} style={{ verticalAlign: -3, marginRight: 6 }} />
                  尚未收到新的接入请求。请在目标主机执行安装命令，本列表会自动刷新。
                </div>
              ) : (
                <div className="table-wrap inside">
                  <table className="table" style={{ minWidth: 620 }}>
                    <thead>
                      <tr>
                        <th>主机</th>
                        <th>系统 / 架构</th>
                        <th>首次出现</th>
                        <th style={{ textAlign: 'right' }}>操作</th>
                      </tr>
                    </thead>
                    <tbody>
                      {pending.map((h) => {
                        const meta = hostStatusMeta(h.status);
                        return (
                          <tr key={h.id}>
                            <td>
                              <div className="cell-main">{h.name}</div>
                              <div className="cell-sub mono">{(h.ip_list ?? []).join(', ') || '尚未上报 IP'} · {h.display_name || '—'}</div>
                            </td>
                            <td>
                              <div>{h.os || '—'} {h.arch ? `· ${h.arch}` : ''}</div>
                              <div className="cell-sub">Agent {h.agent_version || '—'}</div>
                            </td>
                            <td>
                              <div>{fmtRelative(h.created_at)}</div>
                              <div className="cell-sub">{fmtDateTime(h.created_at)} · <Pill tone={meta.tone}>{meta.label}</Pill></div>
                            </td>
                            <td style={{ textAlign: 'right' }}>
                              <div className="table-actions" style={{ justifyContent: 'flex-end' }}>
                                <Btn size="sm" variant="primary" onClick={() => { setDecisionError(null); setDecision({ host: h, kind: 'approve' }); }}>批准</Btn>
                                <Btn size="sm" danger icon={<XCircle size={13} />} onClick={() => { setDecisionError(null); setDecision({ host: h, kind: 'reject' }); }}>拒绝</Btn>
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
              {pendingTotal > pending.length ? (
                <div className="form-note mt8">还有 {pendingTotal - pending.length} 台待批准主机未在此列表显示，请到主机与接入的「待批准」页签处理。</div>
              ) : null}
            </div>
          </>
        ) : null}

        {step === 3 ? (
          <div style={{ textAlign: 'center', padding: '16px 6px 8px' }}>
            <div className="empty-ic" style={{ margin: '0 auto 12px', background: '#ecfdf5', color: '#059669', width: 54, height: 54 }}>
              <CheckCircle2 size={28} />
            </div>
            <h3 style={{ margin: '0 0 6px', fontSize: 17 }}>接入流程已提交</h3>
            <p className="muted" style={{ maxWidth: 520, margin: '0 auto 16px', fontSize: 12.5, lineHeight: 1.75 }}>
              本次已批准 <b>{approvedCount}</b> 台主机{rejectedCount > 0 ? `、拒绝 ${rejectedCount} 台` : ''}。批准后的主机首次心跳到达时状态会变为「在线」，随后开始按间隔采集指标；若未上线，请检查目标主机的 Agent 服务与网络连通性。
            </p>
            {tokenData ? (
              <div className="muted-box" style={{ textAlign: 'left', maxWidth: 560, margin: '0 auto' }}>
                <div><b>令牌前缀：</b><span className="mono">{tokenData.prefix}</span></div>
                <div><b>有效期至：</b>{fmtDateTime(tokenData.expires_at)}</div>
                <div><b>最大使用次数：</b>{tokenData.max_uses ?? '—'} 次</div>
              </div>
            ) : null}
          </div>
        ) : null}
      </Modal>

      <ConfirmModal
        open={!!decision}
        onClose={() => { if (!deciding) { setDecision(null); setDecisionError(null); } }}
        onConfirm={() => { void submitDecision(); }}
        title={decision?.kind === 'approve' ? `批准主机接入 · ${decision.host.name}` : `拒绝主机接入 · ${decision?.host.name ?? ''}`}
        description={decision?.kind === 'approve'
          ? '批准后该主机进入已批准列表，Agent 可建立正式连接并上报指标；请确认该主机来源可信且属于当前环境。'
          : '拒绝后该主机的注册申请会被关闭，其 Agent 证书会被吊销；若需重新接入，需要重新生成令牌并再次注册。'}
        confirmLabel={decision?.kind === 'approve' ? '确认批准' : '确认拒绝'}
        danger={decision?.kind === 'reject'}
        busy={deciding}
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
            <ShieldCheck size={15} />
            <div>批准默认不会自动开启终端、日志写入等敏感能力；能力开关在主机详情中由管理员按需开启。</div>
          </div>
        ) : null}
        <div className="form-note mb8"><Copy size={12} style={{ verticalAlign: -2 }} /> 操作结果会记录到审计链路。</div>
      </ConfirmModal>
    </>
  );
}
