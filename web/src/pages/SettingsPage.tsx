import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  CheckCircle2,
  KeyRound,
  LockKeyhole,
  Server,
  Settings2,
  ShieldCheck,
} from 'lucide-react';
import { api, errorMessage } from '../api/client';
import type { SetupStatus } from '../types';
import {
  fmtDateTime,
  roleLabel,
} from '../lib/format';
import { useAuth } from '../hooks/useAuth';
import {
  Btn,
  CopyButton,
  ErrorState,
  Field,
  KeyValue,
  PageHeader,
  Pill,
  ReadOnlyBanner,
  Skeleton,
  Tabs,
} from '../components/ui';
import { useToast } from '../components/Toast';

type SettingsTab = 'account' | 'site' | 'agent';
const TAB_KEYS: SettingsTab[] = ['account', 'site', 'agent'];

function passwordProblem(pw: string): string {
  if (pw.length < 10) return '密码长度至少为 10 位';
  if (!/[A-Za-z]/.test(pw)) return '密码必须包含字母';
  if (!/\d/.test(pw)) return '密码必须包含数字';
  return '';
}

function readSiteName(data: unknown): string {
  if (!data || typeof data !== 'object') return '';
  const o = data as Record<string, unknown>;
  if (typeof o.site_name === 'string') return o.site_name;
  const nested = o.settings;
  if (nested && typeof nested === 'object') {
    const n = nested as Record<string, unknown>;
    if (typeof n.site_name === 'string') return n.site_name;
  }
  return '';
}

export default function SettingsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const qc = useQueryClient();
  const toast = useToast();
  const { user, authType, can, readOnly } = useAuth();
  const canManageSite = can('system.manage');
  const canManageHosts = can('hosts.manage');

  const tabParam = searchParams.get('tab');
  const tab: SettingsTab = tabParam && (TAB_KEYS as string[]).includes(tabParam) ? (tabParam as SettingsTab) : 'account';
  const setTab = (key: string) => {
    const next = new URLSearchParams(searchParams);
    if (key === 'account') next.delete('tab');
    else next.set('tab', key);
    setSearchParams(next, { replace: true });
  };

  const settingsQuery = useQuery({
    queryKey: ['settings', 'site'],
    queryFn: ({ signal }) => api.get<Record<string, unknown>>('/settings', { signal }),
    enabled: tab === 'site',
    retry: false,
  });
  const statusQuery = useQuery({
    queryKey: ['setup-status'],
    queryFn: ({ signal }) => api.get<SetupStatus>('/setup/status', { signal, silent401: true }),
    enabled: tab === 'agent',
    retry: false,
    staleTime: 60_000,
  });

  // ----- account password -----
  const [curPwd, setCurPwd] = useState('');
  const [newPwd, setNewPwd] = useState('');
  const [confirmPwd, setConfirmPwd] = useState('');
  const [ack, setAck] = useState(false);
  const [pwdBusy, setPwdBusy] = useState(false);
  const [pwdError, setPwdError] = useState<string | null>(null);

  const submitPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPwdError(null);
    if (!curPwd) { setPwdError('请输入当前密码。'); return; }
    const err = passwordProblem(newPwd);
    if (err) { setPwdError(err); return; }
    if (newPwd !== confirmPwd) { setPwdError('两次输入的新密码不一致。'); return; }
    if (newPwd === curPwd) { setPwdError('新密码不能与当前密码相同。'); return; }
    if (!ack) { setPwdError('请勾选确认后再修改密码。'); return; }
    setPwdBusy(true);
    try {
      await api.post('/me/password', { current_password: curPwd, new_password: newPwd });
      toast('ok', '密码已修改', '当前会话保留，其他会话已注销');
      setCurPwd('');
      setNewPwd('');
      setConfirmPwd('');
      setAck(false);
    } catch (err2) {
      setPwdError(errorMessage(err2));
    } finally {
      setPwdBusy(false);
    }
  };

  // ----- site name -----
  const [siteName, setSiteName] = useState('');
  const [siteAck, setSiteAck] = useState(false);
  const [siteBusy, setSiteBusy] = useState(false);
  const [siteError, setSiteError] = useState<string | null>(null);
  const [siteInitialized, setSiteInitialized] = useState(false);

  useEffect(() => {
    if (tab === 'site' && settingsQuery.data && !siteInitialized) {
      setSiteName(readSiteName(settingsQuery.data));
      setSiteInitialized(true);
    }
  }, [tab, settingsQuery.data, siteInitialized]);

  const submitSite = async (e: React.FormEvent) => {
    e.preventDefault();
    setSiteError(null);
    if (!canManageSite) { setSiteError('当前账号缺少 system.manage 权限，无法修改站点设置。'); return; }
    if (!siteName.trim()) { setSiteError('请填写站点名称。'); return; }
    if (siteName.trim().length > 64) { setSiteError('站点名称不能超过 64 个字符。'); return; }
    if (!siteAck) { setSiteError('请勾选确认后再保存。'); return; }
    setSiteBusy(true);
    try {
      await api.patch('/settings', { site_name: siteName.trim() });
      toast('ok', '站点设置已保存', siteName.trim());
      setSiteAck(false);
      setSiteInitialized(false);
      qc.invalidateQueries({ queryKey: ['settings'] });
    } catch (err) {
      setSiteError(errorMessage(err));
    } finally {
      setSiteBusy(false);
    }
  };

  const status = statusQuery.data;
  const agentGateway = status?.agent_gateway || '<AGENT_PUBLIC_ADDR>';
  const consoleUrl = typeof window !== 'undefined' ? window.location.origin : 'https://<console-host>';
  const commandTemplate = `micromgr-agent --server ${agentGateway} --token <ENROLL_TOKEN> --ca-url ${consoleUrl}/api/v1/pki/ca --ca-sha256 ${status?.ca_fingerprint || '<CA_SHA256>'}`;

  return (
    <div>
      <PageHeader
        title="系统设置"
        description="管理个人账号安全、站点名称与 Agent 接入说明。系统设置只提供当前版本明确支持的项，不提供升级、调试、绕过 MFA 或安全基线等危险入口。"
        meta={(
          <>
            <span className="tag blue">治理</span>
            <span className="pid">POST /me/password · GET/PATCH /settings · GET /setup/status</span>
          </>
        )}
      />

      <Tabs
        items={[
          { key: 'account', label: '账号安全' },
          { key: 'site', label: '站点设置' },
          { key: 'agent', label: 'Agent 接入说明' },
        ]}
        value={tab}
        onChange={setTab}
      />

      {tab === 'account' ? (
        <div className="two-col even">
          <div className="panel-card">
            <h3><KeyRound size={15} style={{ verticalAlign: -2 }} /> 当前账号</h3>
            <KeyValue items={[
              { label: '显示名称', value: user?.display_name || '—' },
              { label: '用户名', value: <span className="mono">@{user?.username}</span> },
              { label: '邮箱', value: user?.email || '—' },
              { label: '角色', value: <Pill tone={user?.role === 'admin' ? 'violet' : user?.role === 'operator' ? 'info' : 'neutral'}>{roleLabel(user?.role)}</Pill> },
              { label: 'TOTP', value: user?.totp_enabled === false ? <Pill tone="warn" dot>未绑定</Pill> : <Pill tone="ok" dot>已绑定 / 已启用</Pill> },
              { label: '认证方式', value: <span className="mono">{authType || 'session'}</span> },
              { label: '最近登录', value: fmtDateTime(user?.last_login_at) },
              { label: '主机范围分组', value: user?.scope_groups && user.scope_groups.length > 0 ? user.scope_groups.join('、') : '未限定 / 全局（由后端判定）' },
            ]} />
            <div className="form-note mt12">
              需要修改显示名称、角色或主机范围时，请联系管理员在「用户与权限 → 用户」中修改。忘记密码时请联系管理员重置。
            </div>
          </div>

          <div className="panel-card">
            <h3><LockKeyhole size={15} style={{ verticalAlign: -2 }} /> 修改密码</h3>
            <div className="form-note mb12">密码至少 10 位且同时包含字母和数字。修改成功后当前会话保留、其他已登录会话会被注销，操作写入审计。</div>
            {pwdError ? <div className="warn-banner red" role="alert"><LockKeyhole size={15} /><div>{pwdError}</div></div> : null}
            <form onSubmit={(e) => { void submitPassword(e); }} noValidate>
              <Field label="当前密码" required htmlFor="settings-cur-pwd">
                <input id="settings-cur-pwd" className="input" type="password" value={curPwd} onChange={(e) => setCurPwd(e.target.value)} autoComplete="current-password" disabled={pwdBusy} />
              </Field>
              <div className="form-grid">
                <Field label="新密码" required htmlFor="settings-new-pwd" hint="至少 10 位，含字母和数字">
                  <input id="settings-new-pwd" className="input" type="password" value={newPwd} onChange={(e) => setNewPwd(e.target.value)} autoComplete="new-password" disabled={pwdBusy} />
                </Field>
                <Field label="确认新密码" required htmlFor="settings-confirm-pwd">
                  <input id="settings-confirm-pwd" className="input" type="password" value={confirmPwd} onChange={(e) => setConfirmPwd(e.target.value)} autoComplete="new-password" disabled={pwdBusy} />
                </Field>
              </div>
              <label className="check-line" style={{ cursor: 'pointer' }}>
                <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} disabled={pwdBusy} style={{ accentColor: 'var(--primary)', width: 15, height: 15, marginTop: 2 }} />
                <span>我确认修改密码，并知悉其他设备上的会话将被注销。</span>
              </label>
              <Btn type="submit" variant="primary" loading={pwdBusy} disabled={!curPwd || !newPwd || !confirmPwd || !ack} style={{ marginTop: 12 }}>
                保存新密码
              </Btn>
            </form>
            {authType && authType !== 'session' ? (
              <div className="form-note mt8" style={{ color: '#b45309' }}>当前认证方式为 {authType}；后端可能拒绝非浏览器会话修改密码。</div>
            ) : null}
          </div>
        </div>
      ) : null}

      {tab === 'site' ? (
        <div className="two-col even">
          <div className="panel-card">
            <h3><Settings2 size={15} style={{ verticalAlign: -2 }} /> 站点信息</h3>
            {!canManageSite ? (
              <ReadOnlyBanner text={readOnly ? '当前账号为只读成员：可以查看站点设置，保存入口已禁用。' : '当前账号缺少 system.manage 权限：可以查看站点设置，保存入口已禁用。'} />
            ) : null}
            {settingsQuery.error ? (
              <ErrorState
                error={settingsQuery.error}
                onRetry={() => { void settingsQuery.refetch(); }}
                title="站点设置不可用"
              />
            ) : settingsQuery.isLoading ? (
              <Skeleton lines={4} />
            ) : (
              <>
                {siteError ? <div className="warn-banner red" role="alert">{siteError}</div> : null}
                <form onSubmit={(e) => { void submitSite(e); }} noValidate>
                  <Field label="站点名称 site_name" required htmlFor="settings-site-name" hint="显示在浏览器标题与登录页等位置；仅影响展示，不改变认证或审计行为。最多 64 个字符。">
                    <input id="settings-site-name" className="input" value={siteName} onChange={(e) => setSiteName(e.target.value)} maxLength={64} disabled={!canManageSite || siteBusy} placeholder="例如 生产环境 MicroOps" />
                  </Field>
                  <label className="check-line" style={{ cursor: canManageSite ? 'pointer' : 'not-allowed' }}>
                    <input type="checkbox" checked={siteAck} onChange={(e) => setSiteAck(e.target.checked)} disabled={!canManageSite || siteBusy} style={{ accentColor: 'var(--primary)', width: 15, height: 15, marginTop: 2 }} />
                    <span>我确认更新站点名称；此变更会写入审计。</span>
                  </label>
                  <Btn type="submit" variant="primary" loading={siteBusy} disabled={!canManageSite || !siteAck || !siteName.trim()} style={{ marginTop: 12 }}>
                    保存站点设置
                  </Btn>
                </form>
                <div className="form-note mt12">接口：GET /settings 读取，PATCH /settings 仅提交 <span className="mono">site_name</span> 字段。若后端尚未实现该接口，页面会显示错误提示，不会在本地伪造保存成功。</div>
              </>
            )}
          </div>

          <div className="panel-card">
            <h3>当前只读设置响应</h3>
            {settingsQuery.data ? (
              <>
                <dl className="kv kv-wide">
                  {Object.entries(settingsQuery.data)
                    .filter(([k]) => k !== 'site_name')
                    .map(([k, v]) => (
                      <div key={k} style={{ display: 'contents' }}>
                        <dt className="mono">{k}</dt>
                        <dd>{typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v ?? '—')}</dd>
                      </div>
                    ))}
                </dl>
                {Object.keys(settingsQuery.data).filter((k) => k !== 'site_name').length === 0 ? (
                  <div className="form-note">除 site_name 外，后端未返回其他站点设置项。</div>
                ) : null}
              </>
            ) : (
              <div className="empty-inline">设置加载后可在此查看后端返回的其他字段（只读）。</div>
            )}
            <div className="form-note mt8">当前版本不在此页暴露危险开关（如调试模式、跳过认证、关闭审计等）；任何此类需求都应通过受控变更在部署侧完成。</div>
          </div>
        </div>
      ) : null}

      {tab === 'agent' ? (
        <div className="stack-md">
          {statusQuery.error ? (
            <ErrorState error={statusQuery.error} onRetry={() => { void statusQuery.refetch(); }} title="无法读取接入信息" />
          ) : statusQuery.isLoading ? (
            <div className="panel-card"><Skeleton lines={5} /></div>
          ) : status ? (
            <>
              <div className="panel-card">
                <h3><Server size={15} style={{ verticalAlign: -2 }} /> 平台接入标识</h3>
                <KeyValue items={[
                  { label: '控制面版本', value: <span className="mono">v{status.version || '—'}</span> },
                  { label: 'Agent 网关地址', value: <span className="mono breakable">{status.agent_gateway || '未在 /setup/status 中返回'}</span> },
                  { label: 'CA 指纹（SHA-256）', value: (
                    <span className="row top" style={{ gap: 8 }}>
                      <span className="mono breakable" style={{ flex: 1 }}>{status.ca_fingerprint || '未返回'}</span>
                      {status.ca_fingerprint ? <CopyButton text={status.ca_fingerprint} label="复制指纹" size="xs" /> : null}
                    </span>
                  ) },
                  { label: '初始化状态', value: status.initialized ? <Pill tone="ok" dot>已完成</Pill> : <Pill tone="warn" dot>尚未初始化</Pill> },
                ]} />
                <div className="form-note mt8">Agent 必须校验 CA 指纹后再建立连接，请通过可信渠道交付指纹并核对一致。CA 证书文件可从 <span className="mono">/api/v1/pki/ca</span> 获取。</div>
              </div>

              <div className="panel-card">
                <h3>接入步骤</h3>
                <ol className="help-list" style={{ marginBottom: 12 }}>
                  <li><b>生成接入令牌：</b>在「主机与接入」中点击「接入主机」，选择分组、环境、有效期与最大使用次数。令牌只在创建时显示一次，请妥善保管。</li>
                  <li><b>在目标 Linux 主机安装 Agent：</b>以 root 身份执行向导生成的安装命令（其中包含一次性令牌、Agent 网关地址与 CA 指纹）。</li>
                  <li><b>批准新主机：</b>Agent 首次注册后会出现在「待批准」页签；管理员核对主机名、IP 与来源后批准。批准前不采集指标、不可读日志、不能执行动作。</li>
                  <li><b>按需开启能力：</b>在主机详情「概览 → 能力开关」中按最小权限开启指标采集、日志、服务、Web SSH 等能力。</li>
                </ol>
                <div className="row">
                  {canManageHosts ? (
                    <Link to="/hosts?wizard=1" className="btn primary">打开接入向导</Link>
                  ) : (
                    <span className="small muted">当前账号缺少 hosts.manage 权限，无法生成接入令牌；请联系管理员执行接入。</span>
                  )}
                  <Link to="/hosts" className="btn">前往主机与接入</Link>
                </div>
              </div>

              <div className="panel-card">
                <div className="row between wrap" style={{ marginBottom: 6 }}>
                  <h3 style={{ margin: 0 }}>安装命令模板（示例）</h3>
                  <CopyButton text={commandTemplate} label="复制模板" size="sm" />
                </div>
                <div className="code-block">{commandTemplate}</div>
                <div className="form-note mt8">
                  以上为命令模板，其中 <span className="mono">&lt;ENROLL_TOKEN&gt;</span> 需替换为向导生成的一次性令牌。实际安装命令以「接入主机」向导返回的 <span className="mono">install_command</span> 为准（可能包含额外参数，例如数据目录、helper socket 等）。请勿在聊天、工单或仓库中泄露含令牌的完整命令。
                </div>
              </div>

              <div className="warn-banner gray" style={{ marginBottom: 0 }}>
                <ShieldCheck size={16} />
                <div>本页仅提供接入说明与只读平台标识，不提供 Agent 下发安装、远程重启、调试或证书私钥导出等危险入口。Agent 安装需在目标主机由具备权限的运维人员手工执行。</div>
              </div>
            </>
          ) : null}
        </div>
      ) : null}

      <div className="footnote">
        系统设置：账号安全与个人中心使用同一后端接口 POST /me/password；站点设置仅提交 site_name；Agent 接入信息来自公开的 /setup/status 与接入向导。页面不提供 M3 危险入口，也不会绕过服务端权限校验。
      </div>
    </div>
  );
}
