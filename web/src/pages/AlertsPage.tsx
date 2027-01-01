import { useEffect, useMemo, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  BellOff,
  BellRing,
  CheckCircle2,
  Pencil,
  Plus,
  RefreshCw,
  Send,
  Trash2,
} from 'lucide-react';
import { api, buildQuery, errorMessage } from '../api/client';
import type {
  AlertItem,
  AlertRule,
  ChannelItem,
  Host,
  Paginated,
  SilenceItem,
} from '../types';
import {
  alertStatusMeta,
  fmtDateTime,
  fmtNumber,
  fmtRelative,
  severityMeta,
} from '../lib/format';
import { itemsOf, parseJsonOrUndefined, toText } from '../lib/list';
import { useAuth } from '../hooks/useAuth';
import {
  Btn,
  ConfirmModal,
  DataTable,
  EmptyState,
  ErrorState,
  Field,
  Modal,
  PageHeader,
  Pagination,
  Pill,
  PrettyJson,
  ReadOnlyBanner,
  Skeleton,
  Tabs,
  type Column,
} from '../components/ui';
import { useToast } from '../components/Toast';

type AlertTab = 'current' | 'history' | 'rules' | 'silences' | 'channels';
const TAB_KEYS: AlertTab[] = ['current', 'history', 'rules', 'silences', 'channels'];

const SEVERITIES = [
  { value: '', label: '全部级别' },
  { value: 'critical', label: '严重 (critical)' },
  { value: 'warning', label: '警告 (warning)' },
  { value: 'info', label: '提示 (info)' },
];

const CURRENT_STATUS = [
  { value: '', label: '全部活跃（默认）' },
  { value: 'firing', label: '触发中 firing' },
  { value: 'acked', label: '已确认 acked' },
  { value: 'pending', label: '待触发 pending' },
];

const HISTORY_STATUS = [
  { value: 'resolved', label: '已恢复 resolved' },
  { value: 'silenced', label: '已静默 silenced' },
];

const RULE_SEVERITIES = ['critical', 'warning', 'info'];
const CHANNEL_SEVERITIES = ['', 'critical', 'warning', 'info'];

function strField(obj: Record<string, unknown>, keys: string[]): string {
  for (const k of keys) {
    const v = obj[k];
    if (typeof v === 'string' && v) return v;
    if (typeof v === 'number') return String(v);
  }
  return '';
}

// ---------- Rule form ----------
interface RuleFormState {
  id?: string;
  name: string;
  type: string;
  severity: string;
  forSeconds: string;
  targetJson: string;
  conditionJson: string;
  enabled: boolean;
  isBuiltin: boolean;
}

const EMPTY_RULE: RuleFormState = {
  name: '',
  type: 'metric_threshold',
  severity: 'warning',
  forSeconds: '60',
  targetJson: '{}',
  conditionJson: '{\n  "metric": "cpu_percent",\n  "operator": ">=",\n  "threshold": 90\n}',
  enabled: true,
  isBuiltin: false,
};

// ---------- Channel form ----------
interface ChannelFormState {
  id?: string;
  name: string;
  type: string;
  configJson: string;
  enabled: boolean;
  minSeverity: string;
}

const EMPTY_CHANNEL: ChannelFormState = {
  name: '',
  type: 'webhook',
  configJson: '{\n  "url": ""\n}',
  enabled: true,
  minSeverity: '',
};

export default function AlertsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const toast = useToast();
  const { can, readOnly } = useAuth();
  const canManage = can('alerts.manage');

  const tabParam = searchParams.get('tab');
  const statusParam = searchParams.get('status') ?? '';
  const severityParam = searchParams.get('severity') ?? '';
  const rangeParam = searchParams.get('range') ?? '';
  const fromParam = searchParams.get('from') ?? '';
  const toParam = searchParams.get('to') ?? '';
  const page = Math.max(1, Number(searchParams.get('page')) || 1);
  const isHistoryStatus = statusParam === 'resolved' || statusParam === 'silenced';
  const tab: AlertTab = tabParam && (TAB_KEYS as string[]).includes(tabParam)
    ? (tabParam as AlertTab)
    : (isHistoryStatus ? 'history' : 'current');
  const effectiveStatus = tab === 'current' ? statusParam : (statusParam || 'resolved');
  const alertsEnabled = (tab === 'current' || tab === 'history') && can('alerts.read');

  const updateParams = (patch: Record<string, string | undefined>, resetPage = true) => {
    const next = new URLSearchParams(searchParams);
    for (const [k, v] of Object.entries(patch)) {
      if (v === undefined || v === '') next.delete(k);
      else next.set(k, v);
    }
    if (resetPage) next.delete('page');
    setSearchParams(next, { replace: true });
  };

  const invalidateAlerts = () => {
    qc.invalidateQueries({ queryKey: ['alerts'] });
    qc.invalidateQueries({ queryKey: ['dashboard'] });
  };

  // ----- queries -----
  const alertsQuery = useQuery({
    queryKey: ['alerts', 'list', { effectiveStatus, severity: severityParam, range: rangeParam, from: fromParam, to: toParam, page }],
    queryFn: ({ signal }) => api.get<Paginated<AlertItem>>(`/alerts${buildQuery({
      status: effectiveStatus || undefined,
      severity: severityParam || undefined,
      range: rangeParam || undefined,
      from: fromParam || undefined,
      to: toParam || undefined,
      page,
      page_size: 20,
    })}`, { signal }),
    enabled: alertsEnabled,
    placeholderData: (prev) => prev,
  });

  const rulesQuery = useQuery({
    queryKey: ['alerts', 'rules'],
    queryFn: ({ signal }) => api.get<AlertRule[] | { items: AlertRule[] }>('/alert-rules', { signal }),
    enabled: tab === 'rules' || tab === 'silences',
    retry: false,
  });
  const rules = useMemo(() => itemsOf<AlertRule>(rulesQuery.data), [rulesQuery.data]);

  const silencesQuery = useQuery({
    queryKey: ['alerts', 'silences'],
    queryFn: ({ signal }) => api.get<SilenceItem[] | { items: SilenceItem[] }>('/silences', { signal }),
    enabled: tab === 'silences' || tab === 'channels',
    retry: false,
  });
  const silences = useMemo(() => itemsOf<SilenceItem>(silencesQuery.data), [silencesQuery.data]);

  const channelsQuery = useQuery({
    queryKey: ['alerts', 'channels'],
    queryFn: ({ signal }) => api.get<ChannelItem[] | { items: ChannelItem[] }>('/notification-channels', { signal }),
    enabled: tab === 'channels',
    retry: false,
  });
  const channels = useMemo(() => itemsOf<ChannelItem>(channelsQuery.data), [channelsQuery.data]);

  // ----- ack / silence dialogs -----
  const [ackTarget, setAckTarget] = useState<AlertItem | null>(null);
  const [ackBusy, setAckBusy] = useState(false);
  const [ackError, setAckError] = useState<string | null>(null);

  const [silenceTarget, setSilenceTarget] = useState<AlertItem | null>(null);
  const [silenceMinutes, setSilenceMinutes] = useState('60');
  const [silenceBusy, setSilenceBusy] = useState(false);
  const [silenceError, setSilenceError] = useState<string | null>(null);

  const submitAck = async () => {
    if (!ackTarget) return;
    setAckBusy(true);
    setAckError(null);
    try {
      await api.post(`/alerts/${encodeURIComponent(ackTarget.id)}/ack`);
      toast('ok', '告警已确认', ackTarget.rule_name || ackTarget.summary);
      setAckTarget(null);
      invalidateAlerts();
    } catch (err) {
      setAckError(errorMessage(err));
    } finally {
      setAckBusy(false);
    }
  };

  const silenceMinutesNum = Number(silenceMinutes);
  const silenceMinutesValid = Number.isFinite(silenceMinutesNum) && Number.isInteger(silenceMinutesNum) && silenceMinutesNum >= 1 && silenceMinutesNum <= 10080;

  const submitSilence = async (reason: string) => {
    if (!silenceTarget) return;
    if (!silenceMinutesValid) { setSilenceError('静默时长需为 1-10080 分钟的整数。'); return; }
    setSilenceBusy(true);
    setSilenceError(null);
    try {
      await api.post(`/alerts/${encodeURIComponent(silenceTarget.id)}/silence`, { minutes: silenceMinutesNum, reason: reason.trim() });
      toast('ok', '已静默该告警', `静默 ${silenceMinutesNum} 分钟`);
      setSilenceTarget(null);
      invalidateAlerts();
      qc.invalidateQueries({ queryKey: ['alerts', 'silences'] });
    } catch (err) {
      setSilenceError(errorMessage(err));
    } finally {
      setSilenceBusy(false);
    }
  };

  // ----- rule CRUD -----
  const [ruleModal, setRuleModal] = useState<{ mode: 'create' | 'edit'; form: RuleFormState } | null>(null);
  const [ruleBusy, setRuleBusy] = useState(false);
  const [ruleError, setRuleError] = useState<string | null>(null);
  const [ruleDelete, setRuleDelete] = useState<AlertRule | null>(null);
  const [ruleDeleteBusy, setRuleDeleteBusy] = useState(false);
  const [ruleDeleteError, setRuleDeleteError] = useState<string | null>(null);

  const openCreateRule = () => {
    setRuleError(null);
    setRuleModal({ mode: 'create', form: { ...EMPTY_RULE } });
  };
  const openEditRule = (r: AlertRule) => {
    setRuleError(null);
    setRuleModal({
      mode: 'edit',
      form: {
        id: r.id,
        name: r.name ?? '',
        type: r.type ?? '',
        severity: r.severity ?? 'warning',
        forSeconds: String(r.for_seconds ?? 0),
        targetJson: JSON.stringify(r.target_json ?? {}, null, 2),
        conditionJson: JSON.stringify(r.condition_json ?? {}, null, 2),
        enabled: r.enabled !== false,
        isBuiltin: r.is_builtin === true,
      },
    });
  };

  const submitRule = async () => {
    if (!ruleModal) return;
    const f = ruleModal.form;
    setRuleError(null);
    if (!f.name.trim()) { setRuleError('请填写规则名称。'); return; }
    if (!f.type.trim()) { setRuleError('请填写规则类型。'); return; }
    const forSec = Number(f.forSeconds);
    if (!Number.isFinite(forSec) || !Number.isInteger(forSec) || forSec < 0) { setRuleError('持续时间需为不小于 0 的整数（秒）。'); return; }
    const target = parseJsonOrUndefined(f.targetJson);
    if (!target.ok) { setRuleError(`目标配置不是合法 JSON：${target.error}`); return; }
    const condition = parseJsonOrUndefined(f.conditionJson);
    if (!condition.ok) { setRuleError(`触发条件不是合法 JSON：${condition.error}`); return; }
    if (condition.value === undefined) { setRuleError('请填写触发条件 JSON。'); return; }
    setRuleBusy(true);
    try {
      const body = {
        name: f.name.trim(),
        type: f.type.trim(),
        severity: f.severity,
        for_seconds: forSec,
        target_json: target.value ?? {},
        condition_json: condition.value,
        enabled: f.enabled,
      };
      if (ruleModal.mode === 'create') await api.post('/alert-rules', body);
      else await api.patch(`/alert-rules/${encodeURIComponent(f.id ?? '')}`, body);
      toast('ok', ruleModal.mode === 'create' ? '告警规则已创建' : '告警规则已更新', f.name.trim());
      setRuleModal(null);
      qc.invalidateQueries({ queryKey: ['alerts', 'rules'] });
    } catch (err) {
      setRuleError(errorMessage(err));
    } finally {
      setRuleBusy(false);
    }
  };

  const submitDeleteRule = async () => {
    if (!ruleDelete) return;
    setRuleDeleteBusy(true);
    setRuleDeleteError(null);
    try {
      await api.del(`/alert-rules/${encodeURIComponent(ruleDelete.id)}`);
      toast('ok', '告警规则已删除', ruleDelete.name);
      setRuleDelete(null);
      qc.invalidateQueries({ queryKey: ['alerts', 'rules'] });
    } catch (err) {
      setRuleDeleteError(errorMessage(err));
    } finally {
      setRuleDeleteBusy(false);
    }
  };

  // ----- global silences -----
  const [silenceCreateOpen, setSilenceCreateOpen] = useState(false);
  const [newSilRule, setNewSilRule] = useState('');
  const [newSilHost, setNewSilHost] = useState('');
  const [newSilMinutes, setNewSilMinutes] = useState('60');
  const [newSilReason, setNewSilReason] = useState('');
  const [newSilBusy, setNewSilBusy] = useState(false);
  const [newSilError, setNewSilError] = useState<string | null>(null);
  const [silenceDelete, setSilenceDelete] = useState<SilenceItem | null>(null);
  const [silenceDeleteBusy, setSilenceDeleteBusy] = useState(false);
  const [silenceDeleteError, setSilenceDeleteError] = useState<string | null>(null);

  const silenceHostsQuery = useQuery({
    queryKey: ['alerts', 'silence-hosts'],
    queryFn: ({ signal }) => api.get<Paginated<Host>>(`/hosts${buildQuery({ tab: 'approved', page_size: 100, page: 1 })}`, { signal }),
    enabled: silenceCreateOpen && can('hosts.read'),
    retry: false,
  });

  const openCreateSilence = () => {
    setNewSilRule('');
    setNewSilHost('');
    setNewSilMinutes('60');
    setNewSilReason('');
    setNewSilError(null);
    setSilenceCreateOpen(true);
  };

  const submitCreateSilence = async () => {
    setNewSilError(null);
    const minutes = Number(newSilMinutes);
    if (!newSilRule && !newSilHost) { setNewSilError('请至少选择一条规则或一台主机，避免创建范围过宽的全量静默。'); return; }
    if (!Number.isFinite(minutes) || !Number.isInteger(minutes) || minutes < 1 || minutes > 10080) { setNewSilError('静默时长需为 1-10080 分钟的整数。'); return; }
    if (!newSilReason.trim()) { setNewSilError('请填写静默原因。'); return; }
    setNewSilBusy(true);
    try {
      await api.post('/silences', {
        rule_id: newSilRule || undefined,
        host_id: newSilHost || undefined,
        minutes,
        reason: newSilReason.trim(),
      });
      toast('ok', '静默规则已创建', `静默 ${minutes} 分钟`);
      setSilenceCreateOpen(false);
      qc.invalidateQueries({ queryKey: ['alerts', 'silences'] });
      invalidateAlerts();
    } catch (err) {
      setNewSilError(errorMessage(err));
    } finally {
      setNewSilBusy(false);
    }
  };

  const submitDeleteSilence = async () => {
    if (!silenceDelete) return;
    setSilenceDeleteBusy(true);
    setSilenceDeleteError(null);
    try {
      await api.del(`/silences/${encodeURIComponent(silenceDelete.id)}`);
      toast('ok', '静默已删除');
      setSilenceDelete(null);
      qc.invalidateQueries({ queryKey: ['alerts', 'silences'] });
    } catch (err) {
      setSilenceDeleteError(errorMessage(err));
    } finally {
      setSilenceDeleteBusy(false);
    }
  };

  // ----- notification channels -----
  const [channelModal, setChannelModal] = useState<{ mode: 'create' | 'edit'; form: ChannelFormState } | null>(null);
  const [channelBusy, setChannelBusy] = useState(false);
  const [channelError, setChannelError] = useState<string | null>(null);
  const [channelTest, setChannelTest] = useState<ChannelItem | null>(null);
  const [channelTestBusy, setChannelTestBusy] = useState(false);
  const [channelTestError, setChannelTestError] = useState<string | null>(null);

  const openCreateChannel = () => {
    setChannelError(null);
    setChannelModal({ mode: 'create', form: { ...EMPTY_CHANNEL } });
  };
  const openEditChannel = (c: ChannelItem) => {
    setChannelError(null);
    setChannelModal({
      mode: 'edit',
      form: {
        id: c.id,
        name: c.name ?? '',
        type: c.type ?? '',
        configJson: JSON.stringify(c.config ?? {}, null, 2),
        enabled: c.enabled !== false,
        minSeverity: c.min_severity ?? '',
      },
    });
  };

  const submitChannel = async () => {
    if (!channelModal) return;
    const f = channelModal.form;
    setChannelError(null);
    if (!f.name.trim()) { setChannelError('请填写渠道名称。'); return; }
    if (!f.type.trim()) { setChannelError('请填写渠道类型。'); return; }
    const parsed = parseJsonOrUndefined(f.configJson);
    if (!parsed.ok) { setChannelError(`渠道配置不是合法 JSON：${parsed.error}`); return; }
    if (!parsed.value || typeof parsed.value !== 'object' || Array.isArray(parsed.value)) { setChannelError('渠道配置必须是一个 JSON 对象。'); return; }
    setChannelBusy(true);
    try {
      const body: Record<string, unknown> = {
        name: f.name.trim(),
        type: f.type.trim(),
        config: parsed.value,
        enabled: f.enabled,
      };
      if (f.minSeverity) body.min_severity = f.minSeverity;
      if (channelModal.mode === 'create') await api.post('/notification-channels', body);
      else await api.patch(`/notification-channels/${encodeURIComponent(f.id ?? '')}`, body);
      toast('ok', channelModal.mode === 'create' ? '通知渠道已创建' : '通知渠道已更新', f.name.trim());
      setChannelModal(null);
      qc.invalidateQueries({ queryKey: ['alerts', 'channels'] });
    } catch (err) {
      setChannelError(errorMessage(err));
    } finally {
      setChannelBusy(false);
    }
  };

  const submitTestChannel = async () => {
    if (!channelTest) return;
    setChannelTestBusy(true);
    setChannelTestError(null);
    try {
      const res = await api.post<{ ok?: boolean; message?: string } | undefined>(`/notification-channels/${encodeURIComponent(channelTest.id)}/test`);
      toast('ok', '测试通知已发送', res?.message || `渠道「${channelTest.name}」测试完成`);
      setChannelTest(null);
    } catch (err) {
      setChannelTestError(errorMessage(err));
    } finally {
      setChannelTestBusy(false);
    }
  };

  // ----- columns -----
  const alertColumns = useMemo<Column<AlertItem>[]>(() => [
    {
      key: 'severity',
      title: '级别',
      width: 84,
      render: (a) => {
        const sev = severityMeta(a.severity);
        return <Pill tone={sev.tone} dot>{sev.label}</Pill>;
      },
    },
    {
      key: 'title',
      title: '告警',
      width: 300,
      render: (a) => (
        <div style={{ minWidth: 0 }}>
          <div className="cell-main">{a.rule_name || '未命名规则'}</div>
          <div className="cell-sub">{a.summary}</div>
          <div className="cell-sub mono">{a.id}</div>
        </div>
      ),
    },
    {
      key: 'host',
      title: '主机',
      width: 130,
      render: (a) => a.host_id ? (
        <div>
          <div className="strong">{a.host_name || a.host_id}</div>
          <div className="cell-sub mono">{a.host_id}</div>
        </div>
      ) : <span className="muted">平台级</span>,
    },
    {
      key: 'status',
      title: '状态',
      width: 130,
      render: (a) => {
        const st = alertStatusMeta(a.status);
        return (
          <div>
            <Pill tone={st.tone} dot>{st.label}</Pill>
            {a.acked_by ? <div className="cell-sub">{a.acked_by} 已确认</div> : null}
            {a.resolved_at ? <div className="cell-sub">恢复于 {fmtRelative(a.resolved_at)}</div> : null}
          </div>
        );
      },
    },
    {
      key: 'value',
      title: '当前值 / 阈值',
      width: 120,
      render: (a) => (
        <div>
          <div className="strong mono">{a.value === null || a.value === undefined ? '—' : fmtNumber(a.value, 2)}</div>
          <div className="cell-sub mono">阈值 {a.threshold === null || a.threshold === undefined ? '—' : fmtNumber(a.threshold, 2)}</div>
        </div>
      ),
    },
    {
      key: 'time',
      title: '开始 / 最近出现',
      width: 160,
      render: (a) => (
        <div>
          <div className="nowrap small">{fmtDateTime(a.started_at)}</div>
          <div className="cell-sub">最近 {fmtRelative(a.last_seen_at || a.started_at)}</div>
        </div>
      ),
    },
    {
      key: 'actions',
      title: '操作',
      width: 200,
      render: (a) => {
        const active = a.status === 'firing' || a.status === 'pending' || a.status === 'acked';
        const canAck = canManage && !a.acked_at && (a.status === 'firing' || a.status === 'pending');
        return (
          <div className="table-actions">
            <Btn size="sm" onClick={() => navigate(`/alerts/${encodeURIComponent(a.id)}`)}>详情</Btn>
            {canAck ? <Btn size="sm" variant="primary" onClick={() => { setAckError(null); setAckTarget(a); }}>确认</Btn> : null}
            {canManage && active ? (
              <Btn size="sm" icon={<BellOff size={13} />} onClick={() => { setSilenceMinutes('60'); setSilenceError(null); setSilenceTarget(a); }}>静默</Btn>
            ) : null}
          </div>
        );
      },
    },
  ], [canManage, navigate]);

  const ruleColumns = useMemo<Column<AlertRule>[]>(() => [
    {
      key: 'name',
      title: '规则',
      width: 190,
      render: (r) => (
        <div>
          <div className="cell-main">{r.name}</div>
          <div className="cell-sub mono">{r.id} {r.is_builtin ? '· 内置' : ''}</div>
        </div>
      ),
    },
    { key: 'type', title: '类型', width: 150, render: (r) => <span className="mono small">{r.type}</span> },
    { key: 'sev', title: '级别', width: 86, render: (r) => { const s = severityMeta(r.severity); return <Pill tone={s.tone}>{s.label}</Pill>; } },
    { key: 'for', title: '持续', width: 84, render: (r) => <span className="nowrap">{r.for_seconds ?? 0} 秒</span> },
    {
      key: 'target',
      title: '目标 / 条件',
      width: 280,
      render: (r) => (
        <div>
          <div className="mono small breakable">目标: {toText(r.target_json, 90)}</div>
          <div className="cell-sub mono breakable">条件: {toText(r.condition_json, 110)}</div>
        </div>
      ),
    },
    { key: 'enabled', title: '状态', width: 86, render: (r) => <Pill tone={r.enabled ? 'ok' : 'neutral'} dot>{r.enabled ? '已启用' : '已停用'}</Pill> },
    ...(canManage ? [{
      key: 'actions',
      title: '操作',
      width: 150,
      render: (r: AlertRule) => (
        <div className="table-actions">
          <Btn size="sm" icon={<Pencil size={13} />} onClick={() => openEditRule(r)}>编辑</Btn>
          <Btn size="sm" danger icon={<Trash2 size={13} />} disabled={r.is_builtin} title={r.is_builtin ? '内置规则不可删除' : '删除规则'} onClick={() => { setRuleDeleteError(null); setRuleDelete(r); }}>删除</Btn>
        </div>
      ),
    }] : []),
  ], [canManage]);

  const channelColumns = useMemo<Column<ChannelItem>[]>(() => [
    { key: 'name', title: '渠道', width: 160, render: (c) => <><div className="cell-main">{c.name}</div><div className="cell-sub mono">{c.id}</div></> },
    { key: 'type', title: '类型', width: 110, render: (c) => <span className="tag blue">{c.type || '—'}</span> },
    { key: 'enabled', title: '状态', width: 86, render: (c) => <Pill tone={c.enabled ? 'ok' : 'neutral'} dot>{c.enabled ? '已启用' : '已停用'}</Pill> },
    { key: 'min', title: '最低级别', width: 90, render: (c) => (c.min_severity ? severityMeta(c.min_severity).label : '全部') },
    { key: 'events', title: '订阅事件', width: 160, render: (c) => (c.events && c.events.length > 0 ? <span className="pill-row">{c.events.map((e) => <span key={e} className="tag">{e}</span>)}</span> : <span className="muted">全部</span>) },
    { key: 'config', title: '配置摘要（服务端脱敏）', width: 220, render: (c) => <span className="mono small breakable">{toText(c.config ?? {}, 120)}</span> },
    ...(canManage ? [{
      key: 'actions',
      title: '操作',
      width: 170,
      render: (c: ChannelItem) => (
        <div className="table-actions">
          <Btn size="sm" icon={<Send size={13} />} onClick={() => { setChannelTestError(null); setChannelTest(c); }}>测试</Btn>
          <Btn size="sm" icon={<Pencil size={13} />} onClick={() => openEditChannel(c)}>编辑</Btn>
        </div>
      ),
    }] : []),
  ], [canManage]);

  // ----- tab toolbar helpers -----
  const tabItems = [
    { key: 'current', label: '当前告警' },
    { key: 'history', label: '历史告警' },
    { key: 'rules', label: '规则' },
    { key: 'silences', label: '静默' },
    { key: 'channels', label: '通知渠道' },
  ];

  const switchTab = (key: string) => {
    updateParams({ tab: key === 'current' ? undefined : key, status: undefined, severity: undefined, page: undefined });
  };

  return (
    <div>
      <PageHeader
        title="告警中心"
        description="查看当前与历史告警、确认或静默告警，并管理告警规则、静默窗口与通知渠道。列表由服务端按账号权限与主机范围过滤。"
        meta={(
          <>
            <span className="tag blue">运营</span>
            <span className="pid">GET /alerts · /alert-rules · /silences · /notification-channels</span>
          </>
        )}
        actions={(
          <>
            <Btn icon={<RefreshCw size={14} />} onClick={() => {
              if (tab === 'rules') void rulesQuery.refetch();
              else if (tab === 'silences') void silencesQuery.refetch();
              else if (tab === 'channels') void channelsQuery.refetch();
              else void alertsQuery.refetch();
            }}>刷新</Btn>
            {canManage && tab === 'rules' ? <Btn variant="primary" icon={<Plus size={15} />} onClick={openCreateRule}>新建规则</Btn> : null}
            {canManage && tab === 'silences' ? <Btn variant="primary" icon={<Plus size={15} />} onClick={openCreateSilence}>新建静默</Btn> : null}
            {canManage && tab === 'channels' ? <Btn variant="primary" icon={<Plus size={15} />} onClick={openCreateChannel}>新建渠道</Btn> : null}
          </>
        )}
      />

      {!canManage ? (
        <ReadOnlyBanner text={readOnly ? '当前账号为只读成员：可以查看告警与规则，确认、静默及规则/渠道管理入口已隐藏。' : '当前账号缺少 alerts.manage 权限：告警确认、静默与规则/渠道管理入口已隐藏。'} />
      ) : null}

      <Tabs items={tabItems} value={tab} onChange={switchTab} />

      {tab === 'current' || tab === 'history' ? (
        <>
          <div className="card toolbar-card">
            <div className="card-body" style={{ paddingTop: 14 }}>
              <div className="dash-tools" style={{ marginBottom: 0 }}>
                <div>
                  <label className="small muted" htmlFor="alert-status-filter" style={{ marginRight: 6 }}>状态</label>
                  <select
                    id="alert-status-filter"
                    className="input"
                    style={{ width: 180, display: 'inline-block' }}
                    value={tab === 'history' ? effectiveStatus : statusParam}
                    onChange={(e) => updateParams({ status: e.target.value || undefined, page: undefined })}
                  >
                    {(tab === 'history' ? HISTORY_STATUS : CURRENT_STATUS).map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
                  </select>
                </div>
                <div>
                  <label className="small muted" htmlFor="alert-sev-filter" style={{ marginRight: 6 }}>级别</label>
                  <select
                    id="alert-sev-filter"
                    className="input"
                    style={{ width: 170, display: 'inline-block' }}
                    value={severityParam}
                    onChange={(e) => updateParams({ severity: e.target.value || undefined, page: undefined })}
                  >
                    {SEVERITIES.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
                  </select>
                </div>
                <div>
                  <label className="small muted" htmlFor="alert-range-filter" style={{ marginRight: 6 }}>时间</label>
                  <select
                    id="alert-range-filter"
                    className="input"
                    style={{ width: 170, display: 'inline-block' }}
                    value={rangeParam}
                    onChange={(e) => updateParams({ range: e.target.value || undefined, from: undefined, to: undefined, page: undefined })}
                  >
                    <option value="">全部历史</option>
                    <option value="24h">最近 24 小时</option>
                    <option value="7d">最近 7 天</option>
                    <option value="30d">最近 30 天</option>
                    <option value="90d">最近 90 天（3 个月）</option>
                    <option value="180d">最近 180 天</option>
                    <option value="365d">最近 365 天</option>
                  </select>
                </div>
                {statusParam || severityParam || rangeParam ? (
                  <Btn size="sm" onClick={() => updateParams({ status: undefined, severity: undefined, range: undefined, from: undefined, to: undefined, page: undefined })}>清除筛选</Btn>
                ) : null}
                <span className="small muted" style={{ marginLeft: 'auto' }}>
                  {alertsQuery.isFetching ? '正在刷新…' : `共 ${alertsQuery.data?.total ?? 0} 条告警`}
                </span>
              </div>
              <div className="form-note mt8">
                {tab === 'current'
                  ? '当前告警：选择「全部活跃（默认）」时使用后端默认活跃过滤；也可指定触发中 / 已确认 / 待触发。时间筛选按告警生命周期与所选窗口是否重叠匹配。'
                  : '历史告警：默认查看已恢复（resolved）告警，可按最近 90/180/365 天检索；时间筛选按告警存续区间与窗口重叠匹配，早于保留周期的已恢复告警会被自动清理（默认保留 400 天）。'}
              </div>
            </div>
          </div>

          {!can('alerts.read') ? (
            <ErrorState error={new Error('当前账号缺少 alerts.read 权限。')} title="没有访问权限" />
          ) : alertsQuery.error ? (
            <ErrorState error={alertsQuery.error} onRetry={() => { void alertsQuery.refetch(); }} />
          ) : alertsQuery.isLoading ? (
            <div className="table-wrap"><Skeleton variant="table" lines={7} /></div>
          ) : (alertsQuery.data?.items.length ?? 0) === 0 ? (
            <div className="card">
              <EmptyState
                icon={<CheckCircle2 size={22} />}
                title={tab === 'history' ? '暂无历史告警' : '当前没有符合条件的告警'}
                description={tab === 'history' ? '已恢复或已静默的告警会归档到这里。' : '所有可见主机在所选级别下都没有告警；可以查看历史告警，或检查告警规则是否启用。'}
                action={tab === 'current'
                  ? <Btn onClick={() => switchTab('history')}>查看历史告警</Btn>
                  : <Btn onClick={() => switchTab('current')}>返回当前告警</Btn>}
              />
            </div>
          ) : (
            <>
              <DataTable<AlertItem>
                columns={alertColumns}
                rows={alertsQuery.data?.items}
                rowKey={(a) => a.id}
                minWidth={1120}
                loading={alertsQuery.isFetching}
                onRowClick={(a) => navigate(`/alerts/${encodeURIComponent(a.id)}`)}
                caption="告警列表"
              />
              <Pagination
                page={alertsQuery.data?.page ?? page}
                pageSize={alertsQuery.data?.page_size ?? 20}
                total={alertsQuery.data?.total ?? 0}
                onChange={(p) => updateParams({ page: p > 1 ? String(p) : undefined }, false)}
              />
            </>
          )}
        </>
      ) : null}

      {tab === 'rules' ? (
        <>
          {rulesQuery.error ? (
            <ErrorState error={rulesQuery.error} onRetry={() => { void rulesQuery.refetch(); }} />
          ) : rulesQuery.isLoading ? (
            <div className="table-wrap"><Skeleton variant="table" lines={6} /></div>
          ) : rules.length === 0 ? (
            <div className="card"><EmptyState icon={<BellRing size={22} />} title="还没有告警规则" description="创建指标阈值或主机状态规则后，系统会按持续时间和级别触发告警，并推送到已启用的通知渠道。" action={canManage ? <Btn variant="primary" icon={<Plus size={15} />} onClick={openCreateRule}>新建规则</Btn> : undefined} /></div>
          ) : (
            <DataTable<AlertRule> columns={ruleColumns} rows={rules} rowKey={(r) => r.id} minWidth={980} loading={rulesQuery.isFetching} caption="告警规则列表" />
          )}
          <div className="footnote">内置规则不可删除；停用或修改规则会影响后续告警触发，请谨慎操作。规则变更会记录到审计链路。</div>
        </>
      ) : null}

      {tab === 'silences' ? (
        <>
          {silencesQuery.error ? (
            <ErrorState error={silencesQuery.error} onRetry={() => { void silencesQuery.refetch(); }} />
          ) : silencesQuery.isLoading ? (
            <div className="table-wrap"><Skeleton variant="table" lines={5} /></div>
          ) : silences.length === 0 ? (
            <div className="card"><EmptyState icon={<BellOff size={22} />} title="当前没有静默窗口" description="可以在告警详情中静默单条告警，也可以在这里按规则或主机创建带原因的限时静默。" action={canManage ? <Btn variant="primary" icon={<Plus size={15} />} onClick={openCreateSilence}>新建静默</Btn> : undefined} /></div>
          ) : (
            <div className="table-wrap">
              <table className="table" style={{ minWidth: 880 }}>
                <thead><tr><th>范围</th><th>原因</th><th>创建人</th><th>生效时间</th><th style={{ textAlign: 'right' }}>操作</th></tr></thead>
                <tbody>
                  {silences.map((s) => {
                    const rec = s as unknown as Record<string, unknown>;
                    const ruleId = strField(rec, ['rule_id', 'ruleId']);
                    const hostId = strField(rec, ['host_id', 'hostId']);
                    const hostName = strField(rec, ['host_name', 'hostName']);
                    const reason = strField(rec, ['reason', 'comment', 'note']);
                    const createdBy = strField(rec, ['created_by_name', 'created_by', 'actor_name', 'createdBy']);
                    const starts = strField(rec, ['starts_at', 'start_at', 'created_at']);
                    const ends = strField(rec, ['ends_at', 'end_at', 'expires_at']);
                    const matchers = rec.matchers;
                    return (
                      <tr key={s.id}>
                        <td>
                          {ruleId ? <div><span className="tag">规则</span> <span className="mono small">{ruleId}</span></div> : null}
                          {hostId || hostName ? <div className="mt4"><span className="tag">主机</span> <span className="mono small">{hostName || hostId}</span></div> : null}
                          {matchers ? <div className="cell-sub mono breakable">{toText(matchers, 100)}</div> : null}
                          {!ruleId && !hostId && !hostName && !matchers ? <span className="muted">全局 / 见详情</span> : null}
                        </td>
                        <td>{reason || <span className="muted">—</span>}</td>
                        <td>{createdBy || '—'}</td>
                        <td>
                          <div className="small">{fmtDateTime(starts)}</div>
                          <div className="cell-sub">至 {fmtDateTime(ends)}</div>
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          {canManage ? <Btn size="sm" danger icon={<Trash2 size={13} />} onClick={() => { setSilenceDeleteError(null); setSilenceDelete(s); }}>删除</Btn> : <span className="small muted">只读</span>}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          <div className="footnote">静默只抑制通知与重复触发，不改变告警的真实状态；静默到期后会自动恢复通知。所有静默都必须填写原因。</div>
        </>
      ) : null}

      {tab === 'channels' ? (
        <>
          {channelsQuery.error ? (
            <ErrorState error={channelsQuery.error} onRetry={() => { void channelsQuery.refetch(); }} />
          ) : channelsQuery.isLoading ? (
            <div className="table-wrap"><Skeleton variant="table" lines={4} /></div>
          ) : channels.length === 0 ? (
            <div className="card"><EmptyState icon={<Send size={22} />} title="还没有通知渠道" description="添加 Webhook、邮件或企业 IM 渠道后，告警触发与恢复通知会按渠道配置发送。敏感配置由服务端加密存储并在界面中脱敏展示。" action={canManage ? <Btn variant="primary" icon={<Plus size={15} />} onClick={openCreateChannel}>新建渠道</Btn> : undefined} /></div>
          ) : (
            <DataTable<ChannelItem> columns={channelColumns} rows={channels} rowKey={(c) => c.id} minWidth={960} loading={channelsQuery.isFetching} caption="通知渠道列表" />
          )}
          <div className="footnote">「测试」会向该渠道发送一条测试通知，用于验证连通性；测试结果会记录到审计。</div>
        </>
      ) : null}

      {/* Ack alert */}
      <ConfirmModal
        open={!!ackTarget}
        onClose={() => { if (!ackBusy) setAckTarget(null); }}
        onConfirm={() => { void submitAck(); }}
        title={`确认告警 · ${ackTarget?.rule_name || ackTarget?.summary || ''}`}
        description="确认表示你已知悉该告警并开始处理。确认不会让告警恢复；若需暂时抑制通知，请使用「静默」。"
        confirmLabel="确认告警"
        busy={ackBusy}
        reasonRequired={false}
        ackRequired
        ackLabel="我已查看告警信息并确认开始处理"
        error={ackError}
      >
        {ackTarget ? (
          <div className="confirm-facts">
            <span>严重级别：{severityMeta(ackTarget.severity).label}</span>
            <span>主机：{ackTarget.host_name || ackTarget.host_id || '平台级'}</span>
            <span>当前值：{ackTarget.value ?? '—'} / 阈值：{ackTarget.threshold ?? '—'}</span>
          </div>
        ) : null}
      </ConfirmModal>

      {/* Silence alert */}
      <ConfirmModal
        open={!!silenceTarget}
        onClose={() => { if (!silenceBusy) setSilenceTarget(null); }}
        onConfirm={(reason) => { void submitSilence(reason); }}
        title={`静默告警 · ${silenceTarget?.rule_name || silenceTarget?.summary || ''}`}
        description="在静默窗口内，该告警不会重复发送通知；告警状态与真实指标不受影响，窗口到期后自动恢复。"
        confirmLabel="静默告警"
        busy={silenceBusy}
        reasonRequired
        reasonLabel="静默原因（必填）"
        reasonPlaceholder="例如：计划内变更窗口，已确认指标波动符合预期"
        ackRequired
        ackLabel="我确认在静默期间该告警不会发送通知"
        confirmDisabled={!silenceMinutesValid}
        error={silenceError}
      >
        <Field label="静默时长（分钟）" required htmlFor="alert-silence-minutes" hint="1 – 10080 分钟（最长 7 天）">
          <input id="alert-silence-minutes" className="input" type="number" min={1} max={10080} value={silenceMinutes} onChange={(e) => setSilenceMinutes(e.target.value)} disabled={silenceBusy} />
        </Field>
      </ConfirmModal>

      {/* Rule modal */}
      <Modal
        open={!!ruleModal}
        onClose={() => { if (!ruleBusy) setRuleModal(null); }}
        title={ruleModal?.mode === 'create' ? '新建告警规则' : `编辑告警规则 · ${ruleModal?.form.name ?? ''}`}
        subtitle="规则由后端校验并触发；target_json 与 condition_json 按后端支持的规则类型填写"
        width="wide"
        closeDisabled={ruleBusy}
        footer={(
          <>
            <span className="left-note">规则变更会写入审计</span>
            <Btn onClick={() => setRuleModal(null)} disabled={ruleBusy}>取消</Btn>
            <Btn variant="primary" loading={ruleBusy} onClick={() => { void submitRule(); }}>{ruleModal?.mode === 'create' ? '创建规则' : '保存修改'}</Btn>
          </>
        )}
      >
        {ruleError ? <div className="warn-banner red" role="alert">{ruleError}</div> : null}
        {ruleModal ? (
          <>
            <div className="form-grid">
              <Field label="规则名称" required htmlFor="rule-name">
                <input id="rule-name" className="input" value={ruleModal.form.name} onChange={(e) => setRuleModal({ ...ruleModal, form: { ...ruleModal.form, name: e.target.value } })} disabled={ruleBusy} />
              </Field>
              <Field label="规则类型" required htmlFor="rule-type" hint="metric（指标阈值）、offline（主机离线）、probe（探针连续失败）、cert（证书到期）">
                <select
                  id="rule-type"
                  className="input"
                  value={ruleModal.form.type}
                  onChange={(e) => {
                    const nextType = e.target.value;
                    const nextCondition = nextType === 'metric'
                      ? '{\n  "metric": "cpu_percent",\n  "operator": ">=",\n  "threshold": 90\n}'
                      : nextType === 'probe'
                        ? '{\n  "consecutive_failures": 2\n}'
                        : nextType === 'cert'
                          ? '{\n  "days": 14\n}'
                          : '{}';
                    setRuleModal({ ...ruleModal, form: { ...ruleModal.form, type: nextType, conditionJson: nextCondition } });
                  }}
                  disabled={ruleBusy}
                >
                  <option value="metric">metric · 指标阈值</option>
                  <option value="offline">offline · 主机离线</option>
                  <option value="probe">probe · 探针连续失败</option>
                  <option value="cert">cert · 证书到期</option>
                </select>
              </Field>
              <Field label="严重级别" required htmlFor="rule-sev">
                <select id="rule-sev" className="input" value={ruleModal.form.severity} onChange={(e) => setRuleModal({ ...ruleModal, form: { ...ruleModal.form, severity: e.target.value } })} disabled={ruleBusy}>
                  {RULE_SEVERITIES.map((s) => <option key={s} value={s}>{severityMeta(s).label} ({s})</option>)}
                </select>
              </Field>
              <Field label="持续时间 for_seconds（秒）" required htmlFor="rule-for" hint="条件持续满足该时长后才触发">
                <input id="rule-for" className="input" type="number" min={0} value={ruleModal.form.forSeconds} onChange={(e) => setRuleModal({ ...ruleModal, form: { ...ruleModal.form, forSeconds: e.target.value } })} disabled={ruleBusy} />
              </Field>
              <div className="full">
                <Field label="目标 target_json（JSON）" required htmlFor="rule-target" hint="例如按分组、主机或全范围匹配，具体字段由后端规则引擎定义">
                  <textarea id="rule-target" className="input mono" rows={4} value={ruleModal.form.targetJson} onChange={(e) => setRuleModal({ ...ruleModal, form: { ...ruleModal.form, targetJson: e.target.value } })} disabled={ruleBusy} spellCheck={false} />
                </Field>
              </div>
              <div className="full">
                <Field label="条件 condition_json（JSON）" required htmlFor="rule-cond" hint="metric 规则的 metric 可填指标目录中可告警的 key 或指标名（如 cpu_percent、inode_percent、memory_available、filesystem_avail、sockstat_tcp_tw）；多序列指标按最坏值判断：> 取最大、< 取最小。累计计数器不可直接告警。">
                  <textarea id="rule-cond" className="input mono" rows={6} value={ruleModal.form.conditionJson} onChange={(e) => setRuleModal({ ...ruleModal, form: { ...ruleModal.form, conditionJson: e.target.value } })} disabled={ruleBusy} spellCheck={false} />
                </Field>
              </div>
              <div className="full">
                <label className="check-line" style={{ cursor: 'pointer' }}>
                  <input type="checkbox" checked={ruleModal.form.enabled} onChange={(e) => setRuleModal({ ...ruleModal, form: { ...ruleModal.form, enabled: e.target.checked } })} disabled={ruleBusy} />
                  <span>启用该规则（停用后不会触发新告警）</span>
                </label>
              </div>
            </div>
            {ruleModal.form.isBuiltin ? <div className="form-note mt8">这是内置规则：可以编辑阈值与启用状态，但不可删除。</div> : null}
          </>
        ) : null}
      </Modal>

      <ConfirmModal
        open={!!ruleDelete}
        onClose={() => { if (!ruleDeleteBusy) setRuleDelete(null); }}
        onConfirm={() => { void submitDeleteRule(); }}
        title={`删除告警规则 · ${ruleDelete?.name ?? ''}`}
        description="删除后将不再为该规则触发新告警，已有的告警实例保留。此操作不可撤销。"
        confirmLabel="删除规则"
        danger
        busy={ruleDeleteBusy}
        reasonRequired={false}
        ackRequired
        ackLabel="我确认删除该告警规则"
        error={ruleDeleteError}
      >
        <div className="confirm-facts"><span>规则 ID：<span className="mono">{ruleDelete?.id}</span></span><span>类型：{ruleDelete?.type}</span></div>
      </ConfirmModal>

      {/* Create global silence modal */}
      <Modal
        open={silenceCreateOpen}
        onClose={() => { if (!newSilBusy) setSilenceCreateOpen(false); }}
        title="新建静默窗口"
        subtitle="按规则或主机限时静默告警通知；至少选择一项以避免全量静默"
        closeDisabled={newSilBusy}
        footer={(
          <>
            <Btn onClick={() => setSilenceCreateOpen(false)} disabled={newSilBusy}>取消</Btn>
            <Btn variant="primary" loading={newSilBusy} onClick={() => { void submitCreateSilence(); }}>创建静默</Btn>
          </>
        )}
      >
        {newSilError ? <div className="warn-banner red" role="alert">{newSilError}</div> : null}
        <div className="form-grid">
          <Field label="告警规则（可选）" htmlFor="sil-rule" hint={rulesQuery.error ? `规则列表加载失败：${errorMessage(rulesQuery.error)}` : '留空表示不按规则限定'}>
            <select id="sil-rule" className="input" value={newSilRule} onChange={(e) => setNewSilRule(e.target.value)} disabled={newSilBusy}>
              <option value="">不限定规则</option>
              {rules.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
            </select>
          </Field>
          <Field label="主机（可选）" htmlFor="sil-host" hint={silenceHostsQuery.error ? `主机列表加载失败：${errorMessage(silenceHostsQuery.error)}` : '留空表示不按主机限定'}>
            <select id="sil-host" className="input" value={newSilHost} onChange={(e) => setNewSilHost(e.target.value)} disabled={newSilBusy}>
              <option value="">不限定主机</option>
              {(silenceHostsQuery.data?.items ?? []).map((h) => <option key={h.id} value={h.id}>{h.name}</option>)}
            </select>
          </Field>
          <Field label="静默时长（分钟）" required htmlFor="sil-minutes" hint="1 – 10080 分钟">
            <input id="sil-minutes" className="input" type="number" min={1} max={10080} value={newSilMinutes} onChange={(e) => setNewSilMinutes(e.target.value)} disabled={newSilBusy} />
          </Field>
          <div className="full">
            <Field label="静默原因" required htmlFor="sil-reason">
              <textarea id="sil-reason" className="input" rows={2} maxLength={512} value={newSilReason} onChange={(e) => setNewSilReason(e.target.value)} placeholder="例如：计划内维护窗口，已知指标会短暂波动" disabled={newSilBusy} />
            </Field>
          </div>
        </div>
        <div className="form-note">提交的字段为 rule_id / host_id / minutes / reason；若后端静默接口要求的字段不同，会在此显示后端返回的错误。</div>
      </Modal>

      <ConfirmModal
        open={!!silenceDelete}
        onClose={() => { if (!silenceDeleteBusy) setSilenceDelete(null); }}
        onConfirm={() => { void submitDeleteSilence(); }}
        title="删除静默窗口"
        description="删除后，该静默覆盖的告警会立即恢复通知。请确认静默窗口已不再需要。"
        confirmLabel="删除静默"
        danger
        busy={silenceDeleteBusy}
        reasonRequired={false}
        ackRequired
        ackLabel="我确认提前结束该静默"
        error={silenceDeleteError}
      >
        <div className="confirm-facts"><span>静默 ID：<span className="mono">{silenceDelete?.id}</span></span></div>
      </ConfirmModal>

      {/* Channel modal */}
      <Modal
        open={!!channelModal}
        onClose={() => { if (!channelBusy) setChannelModal(null); }}
        title={channelModal?.mode === 'create' ? '新建通知渠道' : `编辑通知渠道 · ${channelModal?.form.name ?? ''}`}
        subtitle="渠道配置结构由类型决定；敏感字段由服务端加密保存并在列表中脱敏"
        closeDisabled={channelBusy}
        footer={(
          <>
            <Btn onClick={() => setChannelModal(null)} disabled={channelBusy}>取消</Btn>
            <Btn variant="primary" loading={channelBusy} onClick={() => { void submitChannel(); }}>{channelModal?.mode === 'create' ? '创建渠道' : '保存修改'}</Btn>
          </>
        )}
      >
        {channelError ? <div className="warn-banner red" role="alert">{channelError}</div> : null}
        {channelModal ? (
          <div className="form-grid">
            <Field label="渠道名称" required htmlFor="ch-name">
              <input id="ch-name" className="input" value={channelModal.form.name} onChange={(e) => setChannelModal({ ...channelModal, form: { ...channelModal.form, name: e.target.value } })} disabled={channelBusy} />
            </Field>
            <Field label="渠道类型" required htmlFor="ch-type" hint="例如 webhook / email / dingtalk / wecom / feishu">
              <input id="ch-type" className="input mono" value={channelModal.form.type} onChange={(e) => setChannelModal({ ...channelModal, form: { ...channelModal.form, type: e.target.value } })} disabled={channelBusy} />
            </Field>
            <Field label="最低通知级别" htmlFor="ch-min">
              <select id="ch-min" className="input" value={channelModal.form.minSeverity} onChange={(e) => setChannelModal({ ...channelModal, form: { ...channelModal.form, minSeverity: e.target.value } })} disabled={channelBusy}>
                {CHANNEL_SEVERITIES.map((s) => <option key={s} value={s}>{s ? `${severityMeta(s).label} (${s})` : '不限制 / 使用默认'}</option>)}
              </select>
            </Field>
            <div className="full">
              <Field label="渠道配置 config（JSON 对象）" required htmlFor="ch-config" hint="例如 {&quot;url&quot;: &quot;https://…&quot;}；请勿在公共屏幕泄露密钥">
                <textarea id="ch-config" className="input mono" rows={6} value={channelModal.form.configJson} onChange={(e) => setChannelModal({ ...channelModal, form: { ...channelModal.form, configJson: e.target.value } })} disabled={channelBusy} spellCheck={false} />
              </Field>
            </div>
            <div className="full">
              <label className="check-line" style={{ cursor: 'pointer' }}>
                <input type="checkbox" checked={channelModal.form.enabled} onChange={(e) => setChannelModal({ ...channelModal, form: { ...channelModal.form, enabled: e.target.checked } })} disabled={channelBusy} />
                <span>启用该通知渠道</span>
              </label>
            </div>
          </div>
        ) : null}
      </Modal>

      <ConfirmModal
        open={!!channelTest}
        onClose={() => { if (!channelTestBusy) setChannelTest(null); }}
        onConfirm={() => { void submitTestChannel(); }}
        title={`发送测试通知 · ${channelTest?.name ?? ''}`}
        description="系统会向该渠道发送一条测试消息。请确认渠道配置正确，避免向生产群组或收件人发送非预期通知。"
        confirmLabel="发送测试"
        busy={channelTestBusy}
        reasonRequired={false}
        ackRequired
        ackLabel="我确认向该渠道发送测试通知"
        error={channelTestError}
      >
        <div className="confirm-facts"><span>类型：{channelTest?.type || '—'}</span><span>状态：{channelTest?.enabled ? '已启用' : '已停用'}</span></div>
      </ConfirmModal>
    </div>
  );
}
