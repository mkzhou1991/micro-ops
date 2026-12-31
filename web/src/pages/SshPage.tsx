import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  CircleDot,
  Copy,
  Power,
  RefreshCw,
  ShieldAlert,
  SquareTerminal,
  WifiOff,
} from 'lucide-react';
import { api, buildQuery, errorMessage } from '../api/client';
import type { Host, HostDetail, Paginated, TerminalSessionItem } from '../types';
import {
  fmtDateTime,
  fmtRelative,
  hostStatusMeta,
  isZeroTime,
} from '../lib/format';
import { useAuth } from '../hooks/useAuth';
import {
  Btn,
  ConfirmModal,
  CopyButton,
  EmptyState,
  ErrorState,
  Field,
  PageHeader,
  Pill,
  Skeleton,
} from '../components/ui';
import { useToast } from '../components/Toast';

type ConnState = 'idle' | 'connecting' | 'open' | 'closed' | 'error';

interface TerminalSession {
  sessionId: string;
  wsUrl?: string | null;
  hostId: string;
  hostName: string;
  osUser: string;
  cols: number;
  rows: number;
  createdAt: number;
}

interface TerminalCreateResponse {
  session_id: string;
  ws_url?: string | null;
  expires_at?: string;
}

interface KillTarget {
  sessionId: string;
  label: string;
  fromCurrent: boolean;
}

const MAX_OUTPUT = 200_000;

function strField(obj: Record<string, unknown>, keys: string[]): string {
  for (const k of keys) {
    const v = obj[k];
    if (typeof v === 'string' && v) return v;
  }
  return '';
}

function buildWsUrl(raw: string): string | null {
  const value = raw.trim();
  if (!value) return null;
  if (/^wss?:\/\//i.test(value)) return value;
  const isHttps = window.location.protocol === 'https:';
  if (/^https?:\/\//i.test(value)) return value.replace(/^http/i, 'ws');
  if (value.startsWith('/')) return `${isHttps ? 'wss' : 'ws'}://${window.location.host}${value}`;
  return `${isHttps ? 'wss' : 'ws'}://${window.location.host}/${value}`;
}

function decodeFrame(raw: unknown): Promise<string> {
  if (typeof raw === 'string') return Promise.resolve(raw);
  if (raw instanceof Blob) return raw.text();
  if (raw instanceof ArrayBuffer) return Promise.resolve(new TextDecoder('utf-8').decode(raw));
  return Promise.resolve(String(raw ?? ''));
}

function extractWsText(text: string): { text: string; closed?: boolean; error?: string } {
  const trimmed = text.trim();
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    try {
      const obj = JSON.parse(trimmed) as Record<string, unknown>;
      const type = typeof obj.type === 'string' ? obj.type : '';
      if (type === 'error') {
        return { text: '', error: String(obj.message ?? obj.error ?? '终端返回错误') };
      }
      if (type === 'closed' || type === 'exit' || type === 'eof') {
        return { text: '', closed: true };
      }
      if (type === 'pong' || type === 'resize_ack' || type === 'ready') {
        return { text: '' };
      }
      if (typeof obj.data === 'string' || typeof obj.text === 'string' || typeof obj.output === 'string') {
        return { text: String(obj.data ?? obj.text ?? obj.output) };
      }
      if (type === 'output' && typeof obj.message === 'string') return { text: obj.message };
    } catch {
      // not JSON; fall through and treat as raw terminal output
    }
  }
  return { text };
}

export default function SshPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const qc = useQueryClient();
  const toast = useToast();
  const { can, readOnly } = useAuth();
  const canUse = can('terminal.use');
  const hostParam = searchParams.get('host') ?? '';

  const [hostId, setHostId] = useState(hostParam);
  const [osUser, setOsUser] = useState('');
  const [reason, setReason] = useState('');
  const [ack, setAck] = useState(false);
  const [cols, setCols] = useState('120');
  const [rows, setRows] = useState('36');
  const [gateError, setGateError] = useState<string | null>(null);
  const [gateBusy, setGateBusy] = useState(false);

  const [session, setSession] = useState<TerminalSession | null>(null);
  const [conn, setConn] = useState<ConnState>('idle');
  const [output, setOutput] = useState('');
  const [wsError, setWsError] = useState<string | null>(null);
  const [noWsMessage, setNoWsMessage] = useState<string | null>(null);
  const [killed, setKilled] = useState(false);
  const [killTarget, setKillTarget] = useState<KillTarget | null>(null);
  const [killBusy, setKillBusy] = useState(false);
  const [killError, setKillError] = useState<string | null>(null);
  const [input, setInput] = useState('');

  const wsRef = useRef<WebSocket | null>(null);
  const outputRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => { setHostId(hostParam); }, [hostParam]);

  const hostsQuery = useQuery({
    queryKey: ['ssh', 'hosts'],
    queryFn: ({ signal }) => api.get<Paginated<Host>>(`/hosts${buildQuery({ tab: 'approved', page_size: 100, page: 1 })}`, { signal }),
    enabled: canUse,
    retry: false,
  });
  const hosts = hostsQuery.data?.items ?? [];
  const selectedHost = hosts.find((h) => h.id === hostId);

  const detailQuery = useQuery({
    queryKey: ['host', 'detail', hostId],
    queryFn: ({ signal }) => api.get<HostDetail>(`/hosts/${encodeURIComponent(hostId)}`, { signal }),
    enabled: canUse && !!hostId,
    retry: false,
  });
  const detail = detailQuery.data;
  const hostOnline = detail?.status === 'online';
  const terminalCap = detail?.capabilities?.['terminal'] === true;

  const sessionsQuery = useQuery({
    queryKey: ['terminal', 'sessions'],
    queryFn: ({ signal }) => api.get<TerminalSessionItem[] | { items?: TerminalSessionItem[]; sessions?: TerminalSessionItem[] }>('/terminal/sessions', { signal }),
    enabled: canUse,
    retry: false,
    refetchInterval: 15_000,
  });
  const sessions: TerminalSessionItem[] = useMemo(() => {
    const d = sessionsQuery.data;
    if (!d) return [];
    if (Array.isArray(d)) return d;
    if (Array.isArray(d.items)) return d.items;
    if (Array.isArray(d.sessions)) return d.sessions;
    return [];
  }, [sessionsQuery.data]);

  const appendOutput = useCallback((text: string) => {
    if (!text) return;
    setOutput((prev) => {
      const next = prev + text;
      return next.length > MAX_OUTPUT ? next.slice(next.length - MAX_OUTPUT) : next;
    });
  }, []);

  // WebSocket lifecycle: one connection per created session; never fakes terminal output.
  useEffect(() => {
    if (!session?.wsUrl) return;
    const url = buildWsUrl(session.wsUrl);
    if (!url) {
      setNoWsMessage('后端返回的 ws_url 无效，无法建立实时终端连接。');
      return;
    }
    let ws: WebSocket;
    try {
      ws = new WebSocket(url);
    } catch (err) {
      setConn('error');
      setWsError(`无法创建 WebSocket 连接：${err instanceof Error ? err.message : '地址无效'}`);
      return;
    }
    ws.binaryType = 'arraybuffer';
    wsRef.current = ws;
    setConn('connecting');
    setWsError(null);
    setNoWsMessage(null);
    setOutput('');
    let disposed = false;
    let chain: Promise<void> = Promise.resolve();

    ws.onopen = () => {
      if (disposed) return;
      setConn('open');
      try {
        ws.send(JSON.stringify({ type: 'resize', cols: session.cols, rows: session.rows }));
      } catch {
        // resize frame is best-effort
      }
      window.setTimeout(() => inputRef.current?.focus(), 30);
    };
    ws.onmessage = (ev) => {
      chain = chain.then(async () => {
        if (disposed) return;
        const raw = await decodeFrame(ev.data);
        const parsed = extractWsText(raw);
        if (parsed.error) {
          setWsError(parsed.error);
          return;
        }
        if (parsed.text) appendOutput(parsed.text);
        if (parsed.closed && !disposed) {
          setConn('closed');
          appendOutput('\n[会话已由远端关闭]\n');
        }
      }).catch(() => undefined);
    };
    ws.onerror = () => {
      if (disposed) return;
      setConn('error');
      setWsError('WebSocket 连接失败：请检查终端服务是否就绪、网络是否可达，以及反向代理是否允许 WebSocket 升级。');
    };
    ws.onclose = (ev) => {
      if (disposed) return;
      setConn((prev) => (prev === 'error' ? 'error' : 'closed'));
      if (ev.code !== 1000 && ev.code !== 1005) {
        setWsError((prev) => prev ?? `终端连接已关闭（code ${ev.code}${ev.reason ? `，${ev.reason}` : ''}）。`);
      }
    };
    return () => {
      disposed = true;
      ws.onopen = null;
      ws.onmessage = null;
      ws.onerror = null;
      ws.onclose = null;
      if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
        try { ws.close(); } catch { /* ignore */ }
      }
      if (wsRef.current === ws) wsRef.current = null;
    };
  }, [session?.sessionId]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (outputRef.current) outputRef.current.scrollTop = outputRef.current.scrollHeight;
  }, [output, conn]);

  useEffect(() => {
    const onUnload = () => {
      const ws = wsRef.current;
      if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
        try { ws.close(); } catch { /* ignore */ }
      }
    };
    window.addEventListener('beforeunload', onUnload);
    return () => window.removeEventListener('beforeunload', onUnload);
  }, []);

  const colsNum = Number(cols);
  const rowsNum = Number(rows);
  const colsValid = Number.isInteger(colsNum) && colsNum >= 20 && colsNum <= 400;
  const rowsValid = Number.isInteger(rowsNum) && rowsNum >= 5 && rowsNum <= 200;
  const osUserValid = /^[a-z_][a-z0-9_-]{0,31}$/.test(osUser.trim());

  const gateBlocked = !canUse || !hostId || !hostOnline || !terminalCap || !osUserValid || !reason.trim() || !ack || !colsValid || !rowsValid;

  const createSession = async (e: React.FormEvent) => {
    e.preventDefault();
    setGateError(null);
    if (!canUse) { setGateError('当前账号缺少 terminal.use 权限。'); return; }
    if (!hostId) { setGateError('请选择目标主机。'); return; }
    if (!detail) { setGateError('尚未读取到主机信息，请稍后重试。'); return; }
    if (!hostOnline) { setGateError('目标主机当前离线，无法建立 Web SSH 会话；离线主机不会排队。'); return; }
    if (!terminalCap) { setGateError('目标主机未开启 terminal 能力。请管理员先在主机详情「概览 → 能力开关」中开启。'); return; }
    if (!osUserValid) { setGateError('请输入合法的 Linux 用户名（小写字母、数字、下划线或短横线，1-32 位，不能以数字或短横线开头）。'); return; }
    if (!reason.trim()) { setGateError('请填写连接原因。'); return; }
    if (!ack) { setGateError('请勾选已知悉终端审计提示。'); return; }
    if (!colsValid || !rowsValid) { setGateError('终端列数需为 20-400，行数需为 5-200。'); return; }
    setGateBusy(true);
    try {
      const res = await api.post<TerminalCreateResponse>(`/hosts/${encodeURIComponent(hostId)}/terminal`, {
        os_user: osUser.trim(),
        reason: reason.trim(),
        cols: colsNum,
        rows: rowsNum,
      });
      if (!res?.session_id) {
        setGateError('后端未返回 session_id，无法确认终端会话是否创建。');
        return;
      }
      setKilled(false);
      setKillError(null);
      setWsError(null);
      setNoWsMessage(null);
      setOutput('');
      const wsUrl = res.ws_url ?? null;
      setSession({
        sessionId: res.session_id,
        wsUrl,
        hostId,
        hostName: detail.name || hostId,
        osUser: osUser.trim(),
        cols: colsNum,
        rows: rowsNum,
        createdAt: Date.now(),
      });
      if (!wsUrl) {
        setConn('idle');
        setNoWsMessage(`终端会话已创建（session_id: ${res.session_id}），但后端未返回 ws_url，实时终端通道尚未就绪。当前不会显示或模拟任何终端输出；可使用 Kill Switch 结束该会话，或联系管理员确认终端 WebSocket 网关是否已部署。`);
      }
      toast('ok', '终端会话已创建', `${osUser.trim()}@${detail.name}；本次会话输入与输出将被审计记录`);
      await qc.invalidateQueries({ queryKey: ['terminal', 'sessions'] });
    } catch (err) {
      setGateError(errorMessage(err));
    } finally {
      setGateBusy(false);
    }
  };

  const disconnect = () => {
    const ws = wsRef.current;
    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
      try { ws.close(1000, 'user disconnected'); } catch { /* ignore */ }
    }
    setConn('closed');
    setWsError((prev) => prev ?? null);
  };

  const sendInput = (data: string) => {
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      setWsError('终端当前未连接，无法发送输入。请检查连接状态后重试。');
      return;
    }
    try {
      ws.send(JSON.stringify({ type: 'input', data }));
      setWsError(null);
    } catch (err) {
      setWsError(`发送输入失败：${err instanceof Error ? err.message : '连接异常'}`);
    }
  };

  const submitInput = (e: React.FormEvent) => {
    e.preventDefault();
    if (conn !== 'open') return;
    sendInput(`${input}\n`);
    setInput('');
  };

  const closeSocketLocally = () => {
    const ws = wsRef.current;
    if (ws) {
      ws.onopen = null;
      ws.onmessage = null;
      ws.onerror = null;
      ws.onclose = null;
      try { ws.close(); } catch { /* ignore */ }
      wsRef.current = null;
    }
    setConn('closed');
  };

  const submitKill = async () => {
    if (!killTarget) return;
    setKillBusy(true);
    setKillError(null);
    try {
      await api.post(`/terminal/${encodeURIComponent(killTarget.sessionId)}/kill`);
      toast('ok', 'Kill Switch 已触发', `会话 ${killTarget.sessionId} 的终止请求已提交`);
      if (session && session.sessionId === killTarget.sessionId) {
        closeSocketLocally();
        setKilled(true);
      }
      setKillTarget(null);
      await qc.invalidateQueries({ queryKey: ['terminal', 'sessions'] });
    } catch (err) {
      setKillError(errorMessage(err));
    } finally {
      setKillBusy(false);
    }
  };

  const connLabel = (() => {
    if (!session) return '尚未建立会话';
    if (killed) return '会话已终止（Kill Switch）';
    if (noWsMessage) return '实时通道未就绪（未返回 ws_url）';
    if (conn === 'connecting') return '正在连接终端通道…';
    if (conn === 'open') return '已连接 · 输入与输出将被审计记录';
    if (conn === 'closed') return '连接已断开';
    if (conn === 'error') return '连接出错';
    return '等待连接';
  })();

  const connToneClass = conn === 'open' && !killed ? 'ok' : conn === 'error' || killed ? 'crit' : 'neutral';
  const sessionActive = !!session && !killed;

  return (
    <div>
      <PageHeader
        title="Web SSH"
        description="通过受审计的门禁与 WebSocket 终端登录在线主机。终端不做命令过滤，所有输入、输出与会话元数据都会被记录用于审计；离线主机与未开启 terminal 能力的主机不可使用。"
        meta={(
          <>
            <span className="tag blue">自动化</span>
            <span className="pid">POST /hosts/&#123;id&#125;/terminal · POST /terminal/&#123;id&#125;/kill · GET /terminal/sessions</span>
          </>
        )}
      />

      <div className="warn-banner">
        <ShieldAlert size={16} />
        <div>
          <b>终端知情提示：</b>Web SSH <b>未做命令过滤</b>，你在终端中的所有输入与远端输出都会被完整记录并进入审计。请仅执行经过授权的操作，不要在终端中输入密码、Token 或私钥等敏感凭据。此入口不能用于访问离线主机或绕过受控动作链路。
        </div>
      </div>

      {!canUse ? (
        <div className="warn-banner gray"><WifiOff size={16} /><div>{readOnly ? '当前账号为只读成员，缺少 terminal.use 权限：无法建立 Web SSH 会话。' : '当前账号缺少 terminal.use 权限：无法建立 Web SSH 会话。'} {sessions.length > 0 ? '下方会话记录仍可只读查看。' : ''}</div></div>
      ) : null}

      <div className="two-col">
        {/* Gate form */}
        <div className="panel-card">
          <h3><ShieldAlert size={15} style={{ verticalAlign: -2 }} /> 会话门禁</h3>
          <div className="form-note mb12">每次连接都需要重新填写 OS 用户与原因，并勾选知情提示。后端会校验 terminal.use 权限、主机在线状态、terminal 能力与终端会话配额。</div>

          {gateError ? <div className="warn-banner red" role="alert"><ShieldAlert size={15} /><div>{gateError}</div></div> : null}

          <form onSubmit={(e) => { void createSession(e); }} noValidate>
            <Field label="目标主机（已批准）" required htmlFor="ssh-host" error={hostsQuery.error ? `主机列表加载失败：${errorMessage(hostsQuery.error)}` : undefined} hint="仅在线且已开启 terminal 能力的主机可以创建会话；其他主机在列表中会标注不可用">
              <select id="ssh-host" className="input" value={hostId} onChange={(e) => { setHostId(e.target.value); setGateError(null); const sp = new URLSearchParams(searchParams); if (e.target.value) sp.set('host', e.target.value); else sp.delete('host'); setSearchParams(sp, { replace: true }); }} disabled={gateBusy || hostsQuery.isLoading}>
                <option value="">{hostsQuery.isLoading ? '正在加载已批准主机…' : '请选择主机'}</option>
                {hostId && !hosts.some((h) => h.id === hostId) ? <option value={hostId}>{hostId}</option> : null}
                {hosts.map((h) => <option key={h.id} value={h.id}>{h.name} · {hostStatusMeta(h.status, h.maintenance_until).label} · {(h.ip_list ?? [])[0] ?? '无 IP'}</option>)}
              </select>
            </Field>

            {hostsQuery.error ? <div className="form-note mb8"><button type="button" className="link-btn" onClick={() => { void hostsQuery.refetch(); }}>重试加载主机列表</button></div> : null}

            {hostId ? (
              detailQuery.isLoading ? (
                <div className="mb12"><Skeleton lines={2} /></div>
              ) : detailQuery.error ? (
                <div className="mb12"><ErrorState error={detailQuery.error} onRetry={() => { void detailQuery.refetch(); }} compact /></div>
              ) : detail ? (
                <div className={`warn-banner ${!hostOnline || !terminalCap ? 'red' : 'blue'}`} style={{ marginBottom: 12 }}>
                  <SquareTerminal size={15} />
                  <div>
                    <b>{detail.name}</b> · {hostStatusMeta(detail.status, detail.maintenance_until).label} · {detail.os || '—'} {detail.arch ? `· ${detail.arch}` : ''} · <span className="mono">{(detail.ip_list ?? []).join(', ') || '无 IP'}</span>
                    <div className="mt4">
                      {!hostOnline ? '主机当前离线，Web SSH 已禁用；离线主机不会进入排队。请等待 Agent 重新上线。' : !terminalCap ? '主机未开启 terminal 能力，Web SSH 已禁用。请管理员到主机详情「概览 → 能力开关」开启后再试。' : '主机在线且已开启 terminal 能力，可以创建会话。'}
                    </div>
                  </div>
                </div>
              ) : null
            ) : null}

            <div className="form-grid">
              <Field label="OS 用户" required htmlFor="ssh-user" error={osUser && !osUserValid ? '需为合法 Linux 用户名（小写字母、数字、_、-，1-32 位）' : undefined} hint="例如 ops、deploy；由目标主机 PAM / sudo 策略决定权限">
                <input id="ssh-user" className="input mono" value={osUser} onChange={(e) => setOsUser(e.target.value)} placeholder="ops" autoComplete="off" spellCheck={false} disabled={gateBusy} maxLength={32} />
              </Field>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                <Field label="列 cols" required htmlFor="ssh-cols" error={cols && !colsValid ? '20-400' : undefined}>
                  <input id="ssh-cols" className="input" type="number" min={20} max={400} value={cols} onChange={(e) => setCols(e.target.value)} disabled={gateBusy} />
                </Field>
                <Field label="行 rows" required htmlFor="ssh-rows" error={rows && !rowsValid ? '5-200' : undefined}>
                  <input id="ssh-rows" className="input" type="number" min={5} max={200} value={rows} onChange={(e) => setRows(e.target.value)} disabled={gateBusy} />
                </Field>
              </div>
              <div className="full">
                <Field label="连接原因" required htmlFor="ssh-reason" hint="将写入终端会话记录与审计，请说明具体排障或变更背景">
                  <textarea id="ssh-reason" className="input" rows={3} maxLength={512} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="例如：排查 web-01 nginx 502，需查看 systemd 状态与日志" disabled={gateBusy} />
                </Field>
              </div>
              <div className="full">
                <label className="check-line" style={{ cursor: 'pointer' }}>
                  <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} disabled={gateBusy} style={{ accentColor: 'var(--primary)', width: 15, height: 15, marginTop: 2 }} />
                  <span>我已知悉：<b>此终端未做命令过滤，所有输入与输出都会被记录并用于审计</b>；我只执行经过授权的操作，不在终端中处理敏感凭据。</span>
                </label>
              </div>
            </div>

            <div className="row mt12">
              <Btn type="submit" variant="primary" size="lg" icon={<SquareTerminal size={15} />} loading={gateBusy} disabled={gateBlocked || !detail} style={{ flex: 1 }}>
                {gateBusy ? '正在创建会话…' : '创建会话并连接'}
              </Btn>
            </div>
            {sessionActive ? <div className="form-note mt8">当前已有活动会话 <span className="mono">{session?.sessionId}</span>；重新提交会创建新会话并断开本页当前 WebSocket 连接（旧会话可能仍在服务端存活，请使用 Kill Switch 终止）。</div> : null}
          </form>
        </div>

        {/* Terminal */}
        <div className="panel-card">
          <div className="row between wrap" style={{ marginBottom: 8 }}>
            <div>
              <h3 style={{ margin: 0 }}><SquareTerminal size={15} style={{ verticalAlign: -2 }} /> 实时终端</h3>
              <div className="form-note">
                {session ? <>{session.osUser}@{session.hostName} · 会话 <span className="mono">{session.sessionId}</span></> : '尚未建立会话。完成门禁表单后，终端会在此处显示远端输出。'}
              </div>
            </div>
            <div className="row">
              <Btn size="sm" icon={<Power size={13} />} disabled={!session || conn === 'closed' || conn === 'idle' || killed} onClick={disconnect}>断开连接</Btn>
              <Btn size="sm" danger icon={<ShieldAlert size={13} />} disabled={!sessionActive} onClick={() => { if (session) { setKillError(null); setKillTarget({ sessionId: session.sessionId, label: `${session.osUser}@${session.hostName}`, fromCurrent: true }); } }}>Kill Switch</Btn>
              <Btn size="sm" disabled={!output} onClick={() => setOutput('')}>清屏</Btn>
            </div>
          </div>

          <div className="terminal" aria-label="Web SSH 终端">
            <div className="term-bar">
              <div className="term-dots" aria-hidden="true"><i /><i /><i /></div>
              <span>{session ? `${session.osUser}@${session.hostName}` : 'web-ssh'}</span>
              <span className={`pill ${connToneClass}`} style={{ marginLeft: 8, fontSize: 10.5, padding: '1px 7px' }}><i aria-hidden="true" />{connLabel}</span>
              <span className="rec" title="终端输入与输出会被记录用于审计">AUDIT RECORDING</span>
            </div>
            <div className="term-body terminal-output" ref={outputRef} aria-live="polite" aria-label="终端输出">
              {!session ? (
                <span style={{ color: '#64748b' }}>终端尚未连接。请先完成门禁表单；页面不会模拟或展示任何虚构的终端输出。</span>
              ) : killed ? (
                <span style={{ color: '#fca5a5' }}>会话已被 Kill Switch 终止。{output ? '\n\n' : ''}{output}</span>
              ) : noWsMessage ? (
                <span style={{ color: '#fbbf24' }}>{noWsMessage}</span>
              ) : wsError && !output ? (
                <span style={{ color: '#f87171' }}>{wsError}</span>
              ) : conn === 'connecting' ? (
                <span style={{ color: '#94a3b8' }}>正在建立 WebSocket 连接…</span>
              ) : output ? (
                <>{output}{wsError ? `\n\n[连接提示] ${wsError}` : ''}</>
              ) : conn === 'open' ? (
                <span style={{ color: '#64748b' }}>已连接。在下方输入命令并按 Enter 发送；远端输出会实时显示在这里。</span>
              ) : conn === 'closed' ? (
                <span style={{ color: '#94a3b8' }}>连接已断开。{wsError ? ` ${wsError}` : '如需继续操作，请重新创建会话。'}</span>
              ) : (
                <span style={{ color: '#94a3b8' }}>等待连接…</span>
              )}
            </div>
            <form className="term-input-row" onSubmit={submitInput}>
              <span>{session ? `${session.osUser}@${session.hostName} ›` : '未连接 ›'}</span>
              <input
                ref={inputRef}
                value={input}
                onChange={(e) => setInput(e.target.value)}
                placeholder={conn === 'open' && !killed ? '输入命令后按 Enter 发送（仅发送到当前会话）' : '连接建立后才能输入命令'}
                disabled={conn !== 'open' || killed}
                autoComplete="off"
                autoCapitalize="off"
                autoCorrect="off"
                spellCheck={false}
                aria-label="终端输入"
              />
              <Btn size="sm" type="button" disabled={conn !== 'open' || killed} onClick={() => { sendInput('\u0003'); }} title="发送 Ctrl+C（中断当前前台命令）">Ctrl+C</Btn>
              <Btn size="sm" variant="primary" type="submit" disabled={conn !== 'open' || killed}>发送</Btn>
            </form>
          </div>
          {session && sessionActive && !killed ? (
            <div className="row between wrap mt8">
              <span className="small muted">
                {conn === 'open' ? '已连接：输入通过 JSON 帧 {type:"input", data} 发送；窗口大小通过 {type:"resize", cols, rows} 通知后端。' : conn === 'connecting' ? '正在连接…' : '连接已断开；远端会话可能仍存活，可在下方记录中 Kill。'}
              </span>
              {noWsMessage ? (
                <CopyButton text={session.sessionId} label="复制会话 ID" size="xs" />
              ) : null}
            </div>
          ) : null}
          {wsError && output && !killed ? <div className="form-note mt8" style={{ color: '#b45309' }}>连接提示：{wsError}</div> : null}
        </div>
      </div>

      {/* Sessions list */}
      <div className="panel-card" style={{ marginTop: 16 }}>
        <div className="row between wrap" style={{ marginBottom: 8 }}>
          <div>
            <h3 style={{ margin: 0 }}>终端会话记录</h3>
            <div className="form-note">只读列表来自 GET /terminal/sessions；仅展示后端返回的会话元数据，不含终端录像回放。每 15 秒刷新。</div>
          </div>
          <Btn size="sm" icon={<RefreshCw size={13} />} loading={sessionsQuery.isFetching} onClick={() => { void sessionsQuery.refetch(); }}>刷新</Btn>
        </div>
        {!canUse ? (
          <div className="empty-inline">当前账号缺少 terminal.use 权限，会话记录接口可能不可用。</div>
        ) : sessionsQuery.error ? (
          <div className="warn-banner gray" style={{ marginBottom: 0 }}>
            <ShieldAlert size={15} />
            <div>
              会话记录暂不可用：{errorMessage(sessionsQuery.error)}。若后端尚未实现该接口，此处保持提示而不会展示虚构记录。
              <button type="button" className="link-btn" style={{ marginLeft: 6 }} onClick={() => { void sessionsQuery.refetch(); }}>重试</button>
            </div>
          </div>
        ) : sessionsQuery.isLoading ? (
          <Skeleton variant="table" lines={3} />
        ) : sessions.length === 0 ? (
          <div className="empty-inline">暂无可查看的终端会话记录。创建会话后，后端会在此接口返回会话元数据。</div>
        ) : (
          <div className="table-wrap inside">
            <table className="table" style={{ minWidth: 980 }}>
              <thead><tr><th>会话</th><th>主机</th><th>OS 用户</th><th>操作人 / 原因</th><th>状态</th><th>开始 / 结束</th><th style={{ textAlign: 'right' }}>操作</th></tr></thead>
              <tbody>
                {sessions.map((s) => {
                  const rec = s as unknown as Record<string, unknown>;
                  const sid = strField(rec, ['id', 'session_id']);
                  const hostName = strField(rec, ['host_name', 'hostName', 'host']) || strField(rec, ['host_id', 'hostId']);
                  const osUser = strField(rec, ['os_user', 'osUser', 'user', 'username']);
                  const actor = strField(rec, ['actor_name', 'actor', 'created_by', 'requested_by']);
                  const sReason = strField(rec, ['reason']);
                  const st = strField(rec, ['status', 'state']);
                  const started = strField(rec, ['started_at', 'startedAt', 'created_at']);
                  const ended = strField(rec, ['ended_at', 'endedAt', 'closed_at']);
                  const active = ['active', 'running', 'open', 'connected'].includes(st.toLowerCase());
                  const isCurrent = !!session && sid === session.sessionId && !killed;
                  return (
                    <tr key={sid || JSON.stringify(rec)}>
                      <td><span className="mono small">{sid || '—'}</span>{isCurrent ? <div className="cell-sub">当前页面会话</div> : null}</td>
                      <td><span className="strong">{hostName || '—'}</span></td>
                      <td><span className="mono">{osUser || '—'}</span></td>
                      <td><div className="strong">{actor || '—'}</div><div className="cell-sub breakable">{sReason || '—'}</div></td>
                      <td><Pill tone={active ? 'info' : st ? 'neutral' : 'neutral'} dot>{st || '未知'}</Pill></td>
                      <td className="small nowrap"><div>{fmtDateTime(started)}</div><div className="cell-sub">{ended ? `结束 ${fmtDateTime(ended)}` : started ? `开始于 ${fmtRelative(started)}` : '—'}</div></td>
                      <td style={{ textAlign: 'right' }}>
                        {active || isCurrent ? (
                          <Btn size="sm" danger icon={<ShieldAlert size={13} />} onClick={() => { setKillError(null); setKillTarget({ sessionId: sid, label: `${osUser || '终端'}@${hostName || sid}`, fromCurrent: isCurrent }); }}>Kill Switch</Btn>
                        ) : <span className="small muted">已结束</span>}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="footnote">
        Web SSH 的终端数据只来自真实 WebSocket 连接；后端未返回 ws_url 或连接失败时，页面会明确提示，不生成任何模拟输出。WebSocket 输入帧约定为 <span className="mono">{'{type:"input", data}'}</span>，调整大小为 <span className="mono">{'{type:"resize", cols, rows}'}</span>；若后端协议不同，请在联调时对齐并在 API 客户端集中修改。Kill Switch 会对会话发起终止请求，即使 WebSocket 已断开也可使用。
      </div>

      <ConfirmModal
        open={!!killTarget}
        onClose={() => { if (!killBusy) setKillTarget(null); }}
        onConfirm={() => { void submitKill(); }}
        title="Kill Switch · 立即终止终端会话"
        description="将立即请求服务端终止该终端会话并断开远端连接。该操作用于异常或失控会话的紧急止损，不可撤销；正在执行的远端命令可能被中断，已产生的会话记录与审计日志会保留。"
        confirmLabel="触发 Kill Switch"
        danger
        busy={killBusy}
        reasonRequired={false}
        ackRequired
        ackLabel={`我确认立即终止会话 ${killTarget?.sessionId ?? ''}（${killTarget?.label ?? ''}）`}
        error={killError}
      >
        <div className="confirm-facts">
          <span>会话 ID：<span className="mono breakable">{killTarget?.sessionId}</span></span>
          <span>目标：{killTarget?.label}</span>
        </div>
      </ConfirmModal>
    </div>
  );
}
