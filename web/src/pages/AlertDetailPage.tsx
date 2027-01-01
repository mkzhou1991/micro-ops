import { useMemo, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  ArrowLeft,
  BellOff,
  Bot,
  CheckCircle2,
  Clock3,
  Server,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import { api, buildQuery, errorMessage } from '../api/client';
import type { AlertItem, Host } from '../types';
import {
  alertStatusMeta,
  fmtDateTime,
  fmtDuration,
  fmtNumber,
  fmtRelative,
  hostStatusMeta,
  severityMeta,
} from '../lib/format';
import { useAuth } from '../hooks/useAuth';
import {
  Btn,
  ConfirmModal,
  EmptyState,
  ErrorState,
  Field,
  KeyValue,
  PageHeader,
  Pill,
  PrettyJson,
  Skeleton,
} from '../components/ui';
import { useToast } from '../components/Toast';

interface TimelineEntry {
  ts: string;
  title: string;
  actor: string;
  tone: 'red' | 'amber' | 'green' | 'blue' | '';
}

function normalizeTimeline(raw: unknown[]): TimelineEntry[] {
  return raw.map((item) => {
    if (typeof item === 'string') {
      const text = item;
      return { ts: '', title: text, actor: '', tone: timelineTone(text) };
    }
    if (!item || typeof item !== 'object') {
      return { ts: '', title: String(item), actor: '', tone: '' as const };
    }
    const o = item as Record<string, unknown>;
    const ts = String(o.ts ?? o.time ?? o.at ?? o.created_at ?? '');
    const title = String(o.message ?? o.summary ?? o.event ?? o.type ?? o.kind ?? JSON.stringify(item));
    const actor = String(o.actor ?? o.actor_name ?? o.user ?? o.by ?? '');
    return { ts, title, actor, tone: timelineTone(`${String(o.type ?? o.kind ?? o.event ?? '')} ${title}`) };
  });
}

function timelineTone(text: string): TimelineEntry['tone'] {
  const t = text.toLowerCase();
  if (/resolve|recover|恢复/.test(t)) return 'green';
  if (/silenc|静默/.test(t)) return 'amber';
  if (/ack|confirm|确认/.test(t)) return 'blue';
  if (/firing|trigger|fired|alert|触发/.test(t)) return 'red';
  return '';
}

function aiResultText(raw: unknown): string {
  if (typeof raw === 'string') return raw;
  if (raw && typeof raw === 'object') {
    const o = raw as Record<string, unknown>;
    for (const k of ['content', 'analysis', 'markdown', 'text', 'answer']) {
      if (typeof o[k] === 'string' && o[k]) return o[k] as string;
    }
    const nested = o.analysis ?? o.result ?? o.data;
    if (nested && nested !== raw) return aiResultText(nested);
  }
  try {
    return JSON.stringify(raw, null, 2);
  } catch {
    return String(raw);
  }
}

export default function AlertDetailPage() {
  const { id = '' } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const toast = useToast();
  const { can } = useAuth();
  const canManage = can('alerts.manage');

  const alertQuery = useQuery({
    queryKey: ['alerts', 'detail', id],
    queryFn: ({ signal }) => api.get<AlertItem>(`/alerts/${encodeURIComponent(id)}`, { signal }),
    enabled: !!id,
    refetchInterval: 15_000,
  });
  const alert = alertQuery.data;
  const hostId = alert?.host_id ?? '';

  const hostQuery = useQuery({
    queryKey: ['host', 'detail', hostId],
    queryFn: ({ signal }) => api.get<Host>(`/hosts/${encodeURIComponent(hostId)}`, { signal }),
    enabled: !!hostId && can('hosts.read'),
    retry: false,
  });

  const [ackOpen, setAckOpen] = useState(false);
  const [ackBusy, setAckBusy] = useState(false);
  const [ackError, setAckError] = useState<string | null>(null);
  const [silenceOpen, setSilenceOpen] = useState(false);
  const [silenceMinutes, setSilenceMinutes] = useState('60');
  const [silenceBusy, setSilenceBusy] = useState(false);
  const [silenceError, setSilenceError] = useState<string | null>(null);

  const [aiBusy, setAiBusy] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [aiResult, setAiResult] = useState<string | null>(null);

  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ['alerts'] });
    qc.invalidateQueries({ queryKey: ['dashboard'] });
  };

  const submitAck = async () => {
    if (!alert) return;
    setAckBusy(true);
    setAckError(null);
    try {
      await api.post(`/alerts/${encodeURIComponent(alert.id)}/ack`);
      toast('ok', '告警已确认');
      setAckOpen(false);
      invalidate();
    } catch (err) {
      setAckError(errorMessage(err));
    } finally {
      setAckBusy(false);
    }
  };

  const minutesNum = Number(silenceMinutes);
  const minutesValid = Number.isFinite(minutesNum) && Number.isInteger(minutesNum) && minutesNum >= 1 && minutesNum <= 10080;

  const submitSilence = async (reason: string) => {
    if (!alert) return;
    if (!minutesValid) { setSilenceError('静默时长需为 1-10080 分钟的整数。'); return; }
    setSilenceBusy(true);
    setSilenceError(null);
    try {
      await api.post(`/alerts/${encodeURIComponent(alert.id)}/silence`, { minutes: minutesNum, reason: reason.trim() });
      toast('ok', '已静默该告警', `静默 ${minutesNum} 分钟`);
      setSilenceOpen(false);
      invalidate();
      qc.invalidateQueries({ queryKey: ['alerts', 'silences'] });
    } catch (err) {
      setSilenceError(errorMessage(err));
    } finally {
      setSilenceBusy(false);
    }
  };

  const runAiAnalysis = async () => {
    if (!alert) return;
    setAiBusy(true);
    setAiError(null);
    try {
      const res = await api.post<unknown>(`/alerts/${encodeURIComponent(alert.id)}/ai-analysis`, {});
      setAiResult(aiResultText(res));
      toast('ok', 'AI 研判已返回', '内容仅供参考，请核对引用来源');
    } catch (err) {
      setAiError(errorMessage(err));
    } finally {
      setAiBusy(false);
    }
  };

  const timeline = useMemo(() => normalizeTimeline(
    Array.isArray(alert?.timeline) ? alert.timeline : Array.isArray(alert?.events) ? alert.events : [],
  ), [alert]);

  const backLink = <Link to="/alerts" className="btn sm ghost"><ArrowLeft size={14} /> 返回告警中心</Link>;

  if (alertQuery.isLoading) {
    return (
      <div>
        <div className="mb8">{backLink}</div>
        <Skeleton lines={2} />
        <div className="mt16"><Skeleton variant="cards" lines={2} /></div>
      </div>
    );
  }
  if (alertQuery.error || !alert) {
    return (
      <div>
        <div className="mb8">{backLink}</div>
        <ErrorState error={alertQuery.error ?? new Error('未获取到告警详情')} onRetry={() => { void alertQuery.refetch(); }} />
      </div>
    );
  }

  const sev = severityMeta(alert.severity);
  const st = alertStatusMeta(alert.status);
  const active = alert.status === 'firing' || alert.status === 'pending' || alert.status === 'acked';
  const canAck = canManage && active && !alert.acked_at && (alert.status === 'firing' || alert.status === 'pending');
  const aiAvailable = alert.ai_available === true || alert.can_ai_analysis === true;
  const durationSec = Math.max(0, Math.floor(((alert.resolved_at ? new Date(alert.resolved_at).getTime() : Date.now()) - new Date(alert.started_at).getTime()) / 1000));
  const labels = alert.labels && typeof alert.labels === 'object' ? Object.entries(alert.labels) : [];
  const rule = alert.rule && typeof alert.rule === 'object' ? alert.rule : null;
  const host: Host | undefined = hostQuery.data;
  const hostMeta = host ? hostStatusMeta(host.status, host.maintenance_until) : null;
  const timelineFrom = new Date(new Date(alert.started_at).getTime() - 3600_000).toISOString();
  const timelineTo = alert.resolved_at
    ? new Date(new Date(alert.resolved_at).getTime() + 3600_000).toISOString()
    : new Date(Date.now() + 60_000).toISOString();
  const timelineHref = `/timeline${buildQuery({
    from: timelineFrom,
    to: timelineTo,
    range: 'custom',
    host_id: hostId || undefined,
    type: 'alert',
  })}`;

  return (
    <div>
      <div className="mb8">{backLink}</div>
      <PageHeader
        title={alert.rule_name || '告警详情'}
        description={alert.summary || '告警详情与处置记录'}
        meta={(
          <>
            <Pill tone={sev.tone} dot>{sev.label}</Pill>
            <Pill tone={st.tone} dot>{st.label}</Pill>
            <span className="tag">{alert.status}</span>
            {alert.acked_by ? <span className="tag green">已由 {alert.acked_by} 确认</span> : null}
            <span className="pid mono">{alert.id}</span>
          </>
        )}
        actions={(
          <>
            {canAck ? <Btn variant="primary" icon={<CheckCircle2 size={14} />} onClick={() => { setAckError(null); setAckOpen(true); }}>确认告警</Btn> : null}
            {canManage && active ? <Btn icon={<BellOff size={14} />} onClick={() => { setSilenceMinutes('60'); setSilenceError(null); setSilenceOpen(true); }}>静默</Btn> : null}
            {hostId ? <Btn icon={<Server size={14} />} onClick={() => navigate(`/hosts/${encodeURIComponent(hostId)}`)}>主机详情</Btn> : null}
            <Link className="btn" to={timelineHref}><Clock3 size={14} /> 时间线排查</Link>
            <Btn icon={<ShieldAlert size={14} />} onClick={() => navigate(`/runbooks${buildQuery({ host: hostId || undefined })}`)}>受控动作入口</Btn>
            {can('ai.use') && aiAvailable ? (
              <Btn icon={<Sparkles size={14} />} loading={aiBusy} onClick={() => { void runAiAnalysis(); }}>AI 研判</Btn>
            ) : null}
          </>
        )}
      />

      <div className="two-col">
        <div className="stack-md">
          <div className="panel-card">
            <h3>告警概览</h3>
            <KeyValue items={[
              { label: '规则名称', value: alert.rule_name || '—' },
              { label: '规则 ID', value: <span className="mono">{alert.rule_id || '—'}</span> },
              { label: '严重级别', value: <Pill tone={sev.tone}>{sev.label} ({alert.severity})</Pill> },
              { label: '状态', value: <Pill tone={st.tone} dot>{st.label}（{alert.status}）</Pill> },
              { label: '摘要', value: alert.summary || '—' },
              { label: '当前值', value: <span className="mono">{alert.value === null || alert.value === undefined ? '—' : fmtNumber(alert.value, 3)}</span> },
              { label: '阈值', value: <span className="mono">{alert.threshold === null || alert.threshold === undefined ? '—' : fmtNumber(alert.threshold, 3)}</span> },
              { label: '开始时间', value: <>{fmtDateTime(alert.started_at)} <span className="muted small">（{fmtRelative(alert.started_at)}）</span></> },
              { label: '持续时间', value: alert.resolved_at ? fmtDuration(durationSec) : `${fmtDuration(durationSec)}（仍在持续）` },
              { label: '最近出现', value: fmtDateTime(alert.last_seen_at || alert.started_at) },
              { label: '确认信息', value: alert.acked_at ? `${alert.acked_by || '—'} 于 ${fmtDateTime(alert.acked_at)} 确认` : '尚未确认' },
              { label: '恢复时间', value: alert.resolved_at ? fmtDateTime(alert.resolved_at) : '尚未恢复' },
              { label: '主机', value: hostId ? <Link to={`/hosts/${encodeURIComponent(hostId)}`}>{alert.host_name || hostId} <span className="mono small muted">({hostId})</span></Link> : '平台级告警，未关联主机' },
              { label: '标签', value: labels.length > 0 ? <span className="pill-row">{labels.map(([k, v]) => <span key={k} className="tag mono">{k}={String(v)}</span>)}</span> : '—' },
            ]} />
          </div>

          <div className="panel-card">
            <h3>处置时间线</h3>
            {alert.events_truncated ? <div className="form-note" style={{ color: '#b45309', marginBottom: 8 }}>该告警事件超过 1000 条，仅展示最近 1000 条事件；完整历史可在统一时间线或数据库中按保留策略追溯。</div> : null}
            {timeline.length === 0 ? (
              <div className="empty-inline">后端尚未返回时间线事件（timeline / events）。告警触发、确认、静默与恢复事件会显示在这里。</div>
            ) : (
              <div className="vertical-line">
                {timeline.map((ev, i) => (
                  <div key={i} className={`v-item ${ev.tone}`}>
                    <div style={{ fontWeight: 600 }}>{ev.title}{ev.actor ? <span className="muted" style={{ fontWeight: 400 }}> · {ev.actor}</span> : null}</div>
                    <span className="vt">{ev.ts ? fmtDateTime(ev.ts) : '时间未知'}</span>
                  </div>
                ))}
              </div>
            )}
          </div>

          {alert.metrics !== undefined && alert.metrics !== null ? (
            <div className="panel-card">
              <h3>指标片段</h3>
              <PrettyJson value={alert.metrics} maxHeight={280} />
              <div className="form-note mt8">指标片段由告警详情接口附带返回，仅供参考；完整趋势请前往主机详情的「指标」页签。</div>
            </div>
          ) : null}
        </div>

        <div className="side-stack">
          <div className="panel-card">
            <h3><Server size={15} style={{ verticalAlign: -2 }} /> 关联主机</h3>
            {!hostId ? (
              <div className="empty-inline">该告警为平台级告警，未关联具体主机。</div>
            ) : !can('hosts.read') ? (
              <div className="empty-inline">当前账号缺少 hosts.read 权限。</div>
            ) : hostQuery.isLoading ? (
              <Skeleton lines={3} />
            ) : hostQuery.error ? (
              <ErrorState error={hostQuery.error} onRetry={() => { void hostQuery.refetch(); }} compact />
            ) : host ? (
              <>
                <KeyValue items={[
                  { label: '主机', value: <Link to={`/hosts/${encodeURIComponent(host.id)}`} className="strong">{host.name}</Link> },
                  { label: '状态', value: hostMeta ? <Pill tone={hostMeta.tone} dot>{hostMeta.label}</Pill> : host.status },
                  { label: '角色 / 分组', value: `${host.role || '—'} · ${host.group_name || '未分组'} / ${host.env || '—'}` },
                  { label: 'IP', value: <span className="mono">{(host.ip_list ?? []).join(', ') || '—'}</span> },
                  { label: 'CPU / 内存 / 磁盘', value: `${host.cpu_percent === null ? '—' : `${Math.round(host.cpu_percent)}%`} / ${host.memory_percent === null ? '—' : `${Math.round(host.memory_percent)}%`} / ${host.disk_percent === null ? '—' : `${Math.round(host.disk_percent)}%`}` },
                ]} />
                <div className="mt12">
                  <Link to={`/hosts/${encodeURIComponent(host.id)}?tab=metrics`} className="btn sm">查看主机指标 →</Link>
                </div>
              </>
            ) : (
              <div className="empty-inline">主机信息不可用。</div>
            )}
          </div>

          <div className="panel-card">
            <h3><AlertTriangle size={15} style={{ verticalAlign: -2 }} /> 规则与阈值</h3>
            {rule ? (
              <KeyValue items={[
                { label: '规则名称', value: rule.name || alert.rule_name || '—' },
                { label: '类型', value: <span className="mono">{rule.type || '—'}</span> },
                { label: '严重级别', value: severityMeta(rule.severity).label },
                { label: '持续时间', value: `${rule.for_seconds ?? 0} 秒` },
                { label: '状态', value: <Pill tone={rule.enabled ? 'ok' : 'neutral'}>{rule.enabled ? '已启用' : '已停用'}</Pill> },
                { label: '触发条件', value: <PrettyJson value={rule.condition_json ?? {}} maxHeight={140} /> },
                { label: '目标', value: <PrettyJson value={rule.target_json ?? {}} maxHeight={110} /> },
              ]} />
            ) : (
              <div className="empty-inline">后端未返回规则详情，仅提供规则 ID：<span className="mono">{alert.rule_id || '—'}</span>。</div>
            )}
            <div className="form-note mt8">阈值与持续时间以规则配置为准；修改规则会影响后续触发，不会改变当前告警实例。</div>
          </div>

          {can('ai.use') ? (
            <div className="ai-panel">
              <div className="ai-head"><Bot size={16} /> AI 告警研判</div>
              {aiAvailable ? (
                <>
                  <div className="small muted" style={{ lineHeight: 1.7 }}>
                    由后端只读分析该告警的上下文并生成辅助结论。AI 输出不会执行任何动作。
                  </div>
                  <div className="mt8">
                    <Btn size="sm" variant="primary" icon={<Sparkles size={13} />} loading={aiBusy} onClick={() => { void runAiAnalysis(); }}>
                      {aiResult ? '重新生成研判' : '生成 AI 研判'}
                    </Btn>
                  </div>
                  {aiError ? <div className="warn-banner red mt8" style={{ marginBottom: 0 }}><AlertTriangle size={14} /><div>{aiError}</div></div> : null}
                  {aiResult ? (
                    <div className="msg-bubble mt8" style={{ maxWidth: '100%' }}>
                      <div className="ai-text">{aiResult}</div>
                    </div>
                  ) : null}
                </>
              ) : (
                <div className="small muted" style={{ lineHeight: 1.7 }}>
                  暂不可用：后端未声明该告警支持 AI 研判（<span className="mono">ai_available</span> 为 false 或缺省），入口已隐藏且不会发起调用。请先在 AI Copilot 的「模型与评测」中完成 Provider 配置。
                </div>
              )}
              <div className="ai-disclaimer"><Sparkles size={12} /> 只读，不执行动作；结论需查看引用来源，不作为审计证据</div>
            </div>
          ) : null}

          <div className="panel-card">
            <h3><Clock3 size={15} style={{ verticalAlign: -2 }} /> 处置边界</h3>
            <ul className="help-list">
              <li>确认告警表示已知悉并开始处理，不会自动恢复告警。</li>
              <li>静默只抑制通知，不改变告警真实状态；必须填写原因。</li>
              <li>需要重启服务、结束进程或调整访问策略时，请前往「剧本与受控动作」发起预览与确认。</li>
              <li>所有确认、静默与后续动作都会写入审计链路。</li>
            </ul>
          </div>
        </div>
      </div>

      <ConfirmModal
        open={ackOpen}
        onClose={() => { if (!ackBusy) setAckOpen(false); }}
        onConfirm={() => { void submitAck(); }}
        title={`确认告警 · ${alert.rule_name || alert.summary}`}
        description="确认表示你已知悉该告警并开始处理。确认不会让告警恢复；若需暂时抑制通知，请使用「静默」。"
        confirmLabel="确认告警"
        busy={ackBusy}
        reasonRequired={false}
        ackRequired
        ackLabel="我已查看告警信息并确认开始处理"
        error={ackError}
      >
        <div className="confirm-facts">
          <span>主机：{alert.host_name || alert.host_id || '平台级'}</span>
          <span>级别：{sev.label}</span>
          <span>当前值 / 阈值：{alert.value ?? '—'} / {alert.threshold ?? '—'}</span>
        </div>
      </ConfirmModal>

      <ConfirmModal
        open={silenceOpen}
        onClose={() => { if (!silenceBusy) setSilenceOpen(false); }}
        onConfirm={(reason) => { void submitSilence(reason); }}
        title={`静默告警 · ${alert.rule_name || alert.summary}`}
        description="在静默窗口内，该告警不会重复发送通知；告警状态与真实指标不受影响，窗口到期后自动恢复通知。"
        confirmLabel="静默告警"
        busy={silenceBusy}
        reasonRequired
        reasonLabel="静默原因（必填）"
        reasonPlaceholder="例如：计划内变更窗口，已确认指标波动符合预期"
        ackRequired
        ackLabel="我确认在静默期间该告警不会发送通知"
        confirmDisabled={!minutesValid}
        error={silenceError}
      >
        <Field label="静默时长（分钟）" required htmlFor="detail-silence-minutes" hint="1 – 10080 分钟（最长 7 天）">
          <input id="detail-silence-minutes" className="input" type="number" min={1} max={10080} value={silenceMinutes} onChange={(e) => setSilenceMinutes(e.target.value)} disabled={silenceBusy} />
        </Field>
      </ConfirmModal>
    </div>
  );
}
