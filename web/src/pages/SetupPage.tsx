import { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { CheckCircle2, Copy, KeyRound, Loader2, ShieldCheck, TriangleAlert } from 'lucide-react';
import { api, ApiError, errorMessage, getCsrfToken, setCsrfToken } from '../api/client';
import type { SetupInitResponse, SetupStatus, Verify2FAResponse } from '../types';
import { useAuth } from '../hooks/useAuth';
import { AuthShell } from '../components/AuthShell';
import { Btn, CopyButton, ErrorState, Field, Skeleton } from '../components/ui';
import { useToast } from '../components/Toast';

type Step = 'loading' | 'form' | 'totp' | 'recovery';

const USERNAME_RE = /^[A-Za-z0-9_.-]{3,64}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function passwordProblem(pw: string): string {
  if (pw.length < 10) return '密码长度至少为 10 位';
  if (!/[A-Za-z]/.test(pw)) return '密码必须包含字母';
  if (!/\d/.test(pw)) return '密码必须包含数字';
  return '';
}

const SOURCE_HINTS: Record<string, string> = {
  env: '由服务端环境变量 MICROMGR_SETUP_TOKEN 提供，请向部署人员获取。',
  file: '由服务端首次启动时生成，保存在数据目录下权限为 0600 的 setup-token.txt 文件中（默认 /var/lib/micromgr/setup-token.txt，容器部署为 /data/setup-token.txt）。',
};

export default function SetupPage() {
  const navigate = useNavigate();
  const toast = useToast();
  const { refresh } = useAuth();

  const [step, setStep] = useState<Step>('loading');
  const [status, setStatus] = useState<SetupStatus | null>(null);
  const [loadError, setLoadError] = useState<unknown>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);

  const [setupToken, setSetupToken] = useState('');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');

  const [initData, setInitData] = useState<SetupInitResponse | null>(null);
  const [code, setCode] = useState('');
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [savedAck, setSavedAck] = useState(false);
  const codeRef = useRef<HTMLInputElement>(null);
  const initDoneRef = useRef(false);

  const loadStatus = useCallback(async () => {
    setLoadError(null);
    setStep('loading');
    try {
      const s = await api.get<SetupStatus>('/setup/status', { silent401: true });
      setStatus(s);
      if (s.initialized) {
        navigate('/login', { replace: true });
        return;
      }
      setStep('form');
    } catch (err) {
      setLoadError(err);
    }
  }, [navigate]);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  useEffect(() => {
    if (step === 'totp') window.setTimeout(() => codeRef.current?.focus(), 30);
  }, [step]);

  const validate = (): boolean => {
    const errs: Record<string, string> = {};
  if (!setupToken.trim()) errs.setupToken = '请输入环境变量或数据目录 setup-token.txt 中的 setup token';
    if (!USERNAME_RE.test(username.trim())) errs.username = '用户名需为 3-64 位字母、数字、点、下划线或短横线';
    if (!EMAIL_RE.test(email.trim())) errs.email = '请输入有效的邮箱地址';
    const pwErr = passwordProblem(password);
    if (pwErr) errs.password = pwErr;
    if (confirm !== password) errs.confirm = '两次输入的密码不一致';
    setFieldErrors(errs);
    return Object.keys(errs).length === 0;
  };

  const submitInit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    if (!validate()) return;
    setBusy(true);
    try {
      const res = await api.post<SetupInitResponse>('/setup/init', {
        setup_token: setupToken.trim(),
        username: username.trim(),
        email: email.trim(),
        display_name: displayName.trim(),
        password,
      });
      initDoneRef.current = true;
      setInitData(res);
      setCode('');
      setStep('totp');
      setPassword('');
      setConfirm('');
    } catch (err) {
      if (err instanceof ApiError && err.code === 'conflict') {
        setFormError('系统已完成初始化，正在前往登录页…');
        window.setTimeout(() => navigate('/login', { replace: true }), 900);
        return;
      }
      setFormError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const submitTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    if (!initData) return;
    const clean = code.replace(/\s+/g, '');
    if (!/^\d{6}$/.test(clean)) {
      setFormError('请输入身份验证器中的 6 位数字验证码。');
      return;
    }
    setBusy(true);
    try {
      const res = await api.post<Verify2FAResponse>('/auth/2fa/verify', { challenge: initData.challenge, code: clean });
      if (res.csrf_token) setCsrfToken(res.csrf_token);
      setRecoveryCodes(res.recovery_codes ?? []);
      await refresh();
      setCode('');
      setStep('recovery');
    } catch (err) {
      setFormError(errorMessage(err));
      setCode('');
    } finally {
      setBusy(false);
    }
  };

  const enterConsole = async () => {
    if (!savedAck) return;
    setBusy(true);
    try {
      if (!getCsrfToken()) {
        const me = await refresh();
        if (!me) {
          toast('warn', '会话尚未就绪', '请前往登录页重新登录');
          navigate('/login', { replace: true });
          return;
        }
      }
      navigate('/', { replace: true });
    } finally {
      setBusy(false);
    }
  };

  const stepIndex = step === 'form' ? 1 : step === 'totp' ? 2 : step === 'recovery' ? 3 : 0;

  return (
    <AuthShell cardWide={step === 'totp' || step === 'recovery'}>
      {step !== 'loading' && step !== 'recovery' ? (
        <div className="auth-steps" aria-label="初始化步骤">
          <span className={`auth-step ${stepIndex === 1 ? 'active' : 'done'}`}><i>1</i>管理员账号</span>
          <span className="auth-step-sep" />
          <span className={`auth-step ${stepIndex === 2 ? 'active' : stepIndex > 2 ? 'done' : ''}`}><i>{stepIndex > 2 ? '✓' : '2'}</i>绑定 TOTP</span>
          <span className="auth-step-sep" />
          <span className={`auth-step ${stepIndex === 3 ? 'active' : ''}`}><i>3</i>保存恢复码</span>
        </div>
      ) : null}

      {step === 'loading' ? (
        <>
          <div className="auth-card-head">
            <div className="auth-eyebrow">首次启动</div>
            <h1>正在读取初始化状态…</h1>
          </div>
          {loadError ? (
            <ErrorState error={loadError} onRetry={() => { void loadStatus(); }} />
          ) : (
            <Skeleton lines={5} />
          )}
        </>
      ) : null}

      {step === 'form' && status ? (
        <>
          <div className="auth-card-head">
            <div className="auth-eyebrow"><ShieldCheck size={13} /> 首次启动引导</div>
            <h1>创建管理员账号</h1>
            <p className="auth-sub">
              系统尚未初始化。创建一个管理员账号并绑定 TOTP 后即可进入控制台；初始化完成后此入口会关闭。
            </p>
          </div>

          <div className="warn-banner blue">
            <KeyRound size={16} />
            <div>
              <b>Setup Token</b>：{SOURCE_HINTS[status.setup_token_source ?? ''] ?? '请从部署配置中获取初始化 Token。'}
              {status.version ? <span className="mono small"> · 版本 {status.version}</span> : null}
            </div>
          </div>

          {formError ? <div className="warn-banner red" role="alert"><TriangleAlert size={16} /><div>{formError}</div></div> : null}

          <form onSubmit={(e) => { void submitInit(e); }} noValidate>
            <Field label="Setup Token" required htmlFor="setup-token" error={fieldErrors.setupToken}>
              <input
                id="setup-token"
                className="input mono"
                value={setupToken}
                onChange={(e) => setSetupToken(e.target.value)}
                placeholder="setup_…"
                autoComplete="off"
                spellCheck={false}
                disabled={busy}
              />
            </Field>
            <div className="form-grid">
              <Field label="用户名" required htmlFor="setup-username" error={fieldErrors.username} hint="3-64 位字母、数字、点、下划线或短横线">
                <input
                  id="setup-username"
                  className="input"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="例如 admin"
                  autoComplete="username"
                  disabled={busy}
                />
              </Field>
              <Field label="显示名称" htmlFor="setup-display" hint="留空时使用用户名">
                <input
                  id="setup-display"
                  className="input"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="例如 张工"
                  autoComplete="name"
                  disabled={busy}
                />
              </Field>
              <div className="full">
                <Field label="邮箱" required htmlFor="setup-email" error={fieldErrors.email}>
                  <input
                    id="setup-email"
                    className="input"
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="ops@example.com"
                    autoComplete="email"
                    disabled={busy}
                  />
                </Field>
              </div>
              <Field label="密码" required htmlFor="setup-password" error={fieldErrors.password} hint="至少 10 位，且同时包含字母和数字">
                <input
                  id="setup-password"
                  className="input"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="new-password"
                  disabled={busy}
                />
              </Field>
              <Field label="确认密码" required htmlFor="setup-confirm" error={fieldErrors.confirm}>
                <input
                  id="setup-confirm"
                  className="input"
                  type="password"
                  value={confirm}
                  onChange={(e) => setConfirm(e.target.value)}
                  autoComplete="new-password"
                  disabled={busy}
                />
              </Field>
            </div>
            {status.ca_fingerprint ? (
              <div className="muted-box mb12">
                <b>平台 CA 指纹（SHA-256）</b>
                <div className="mono breakable small mt4">{status.ca_fingerprint}</div>
              </div>
            ) : null}
            <Btn type="submit" variant="primary" size="lg" loading={busy} style={{ width: '100%' }}>
              {busy ? '正在创建管理员…' : '创建管理员并继续'}
            </Btn>
          </form>
        </>
      ) : null}

      {step === 'totp' && initData ? (
        <>
          <div className="auth-card-head">
            <div className="auth-eyebrow"><ShieldCheck size={13} /> 绑定身份验证器</div>
            <h1>把密钥添加到 TOTP App</h1>
            <p className="auth-sub">
              管理员账号已创建。请立即在身份验证器（如 Microsoft Authenticator、Google Authenticator、1Password 等）中添加下方密钥，再输入 6 位验证码完成绑定。
            </p>
          </div>
          <div className="warn-banner">
            <TriangleAlert size={16} />
            <div>请在当前页面完成验证后再离开或刷新。未完成 TOTP 确认前，该账号无法登录。</div>
          </div>
          {formError ? <div className="warn-banner red" role="alert"><TriangleAlert size={16} /><div>{formError}</div></div> : null}

          <div className="field">
            <label>TOTP 密钥（手动添加时使用）</label>
            <div className="secret-box">
              <span className="secret-label">SECRET · 仅本次显示，请妥善保存</span>
              {initData.totp_secret}
            </div>
            <div className="row mt8">
              <CopyButton text={initData.totp_secret} label="复制密钥" size="sm" />
            </div>
          </div>
          <div className="field">
            <label>otpauth URI</label>
            <div className="code-block" style={{ maxHeight: 120, overflow: 'auto' }}>{initData.otpauth_uri}</div>
            <div className="row mt8">
              <CopyButton text={initData.otpauth_uri} label="复制 URI" size="sm" />
            </div>
          </div>

          <form onSubmit={(e) => { void submitTotp(e); }} noValidate>
            <Field label="6 位验证码" required htmlFor="setup-totp">
              <input
                id="setup-totp"
                ref={codeRef}
                className="input otp-input"
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/[^\d]/g, '').slice(0, 6))}
                inputMode="numeric"
                autoComplete="one-time-code"
                placeholder="000000"
                maxLength={6}
                disabled={busy}
              />
            </Field>
            <Btn type="submit" variant="primary" size="lg" loading={busy} style={{ width: '100%' }}>
              {busy ? '正在校验验证码…' : '验证并完成绑定'}
            </Btn>
          </form>
          <div className="login-hint mt12">
            验证码每 30 秒刷新；若提示验证码错误，请等待下一个验证码后重试。若验证已过期，需要重新开始初始化（此时该管理员账号已创建，请联系部署人员处理）。
          </div>
        </>
      ) : null}

      {step === 'recovery' ? (
        <>
          <div className="auth-card-head">
            <div className="auth-eyebrow"><CheckCircle2 size={13} /> 绑定成功</div>
            <h1>保存 10 个恢复码</h1>
            <p className="auth-sub">
              TOTP 已启用。恢复码用于在丢失身份验证器时恢复访问，<b>每个恢复码只能使用一次</b>。它们只在此处显示一次，请立即离线保存。
            </p>
          </div>
          {recoveryCodes.length > 0 ? (
            <>
              <div className="recovery-grid" aria-label="恢复码列表">
                {recoveryCodes.map((c) => <div key={c} className="recovery-code">{c}</div>)}
              </div>
              <div className="row mb12">
                <CopyButton text={recoveryCodes.join('\n')} label="复制全部恢复码" size="sm" />
                <span className="small muted">共 {recoveryCodes.length} 个恢复码</span>
              </div>
            </>
          ) : (
            <div className="warn-banner">后端未返回恢复码列表。请联系管理员确认账号的恢复方式。</div>
          )}
          <label className="check-line" style={{ cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={savedAck}
              onChange={(e) => setSavedAck(e.target.checked)}
              style={{ accentColor: 'var(--primary)', width: 15, height: 15, marginTop: 2 }}
            />
            <span>我已将恢复码保存到安全的位置，并理解离开此页面后无法再次查看。</span>
          </label>
          <Btn variant="primary" size="lg" disabled={!savedAck} loading={busy} onClick={() => { void enterConsole(); }} style={{ width: '100%', marginTop: 14 }}>
            已保存，进入控制台
          </Btn>
        </>
      ) : null}

      {step === 'form' && !initDoneRef.current ? (
        <div className="login-hint mt12" style={{ textAlign: 'center' }}>
          系统已完成初始化？<a href="/login">前往登录</a>
        </div>
      ) : null}
      {busy && step === 'recovery' ? <div className="loading-block"><Loader2 size={14} className="spin" />正在建立会话…</div> : null}
    </AuthShell>
  );
}
