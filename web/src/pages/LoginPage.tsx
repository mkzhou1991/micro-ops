import { useEffect, useRef, useState } from 'react';
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom';
import { ArrowLeft, KeyRound, Loader2, LockKeyhole, ShieldCheck } from 'lucide-react';
import { api, ApiError, errorMessage, setCsrfToken } from '../api/client';
import type { LoginResponse, SetupStatus, Verify2FAResponse } from '../types';
import { useAuth } from '../hooks/useAuth';
import { AuthShell } from '../components/AuthShell';
import { Btn, Field } from '../components/ui';
import { useToast } from '../components/Toast';

interface LocationState {
  from?: { pathname?: string; search?: string };
}

export default function LoginPage() {
  const { user, refresh, loading: authLoading } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const toast = useToast();
  const state = (location.state ?? {}) as LocationState;
  const from = `${state.from?.pathname ?? '/'}${state.from?.search ?? ''}` || '/';

  const [step, setStep] = useState<'credentials' | 'totp'>('credentials');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [challenge, setChallenge] = useState('');
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [errorCode, setErrorCode] = useState('');
  const [setupStatus, setSetupStatus] = useState<SetupStatus | null>(null);
  const codeRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    let alive = true;
    api.get<SetupStatus>('/setup/status', { silent401: true })
      .then((s) => { if (alive) setSetupStatus(s); })
      .catch(() => { /* non-critical hint */ });
    return () => { alive = false; };
  }, []);

  useEffect(() => {
    if (step === 'totp') {
      window.setTimeout(() => codeRef.current?.focus(), 30);
    }
  }, [step]);

  if (user && !authLoading) {
    return <Navigate to={from} replace />;
  }

  const submitCredentials = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setErrorCode('');
    if (!username.trim() || !password) {
      setError('请输入用户名和密码。');
      return;
    }
    setBusy(true);
    try {
      const res = await api.post<LoginResponse>('/auth/login', { username: username.trim(), password });
      if (!res.challenge) {
        setError('登录响应缺少 challenge，无法继续二次验证。');
        return;
      }
      setChallenge(res.challenge);
      setCode('');
      setStep('totp');
      setPassword('');
    } catch (err) {
      setError(errorMessage(err));
      setErrorCode(err instanceof ApiError ? err.code : '');
      if (err instanceof ApiError && err.code === 'totp_setup_required') {
        setError('该账号尚未完成 TOTP 绑定。请联系管理员重置 TOTP，或由首次启动的管理员完成初始化。');
      }
    } finally {
      setBusy(false);
    }
  };

  const submitTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setErrorCode('');
    const clean = code.replace(/\s+/g, '');
    if (!/^\d{6}$/.test(clean)) {
      setError('请输入 6 位数字验证码。');
      return;
    }
    setBusy(true);
    try {
      const res = await api.post<Verify2FAResponse>('/auth/2fa/verify', { challenge, code: clean });
      if (res.csrf_token) setCsrfToken(res.csrf_token);
      const me = await refresh();
      if (!me) {
        setError('验证成功，但读取当前会话失败，请重试或刷新页面。');
        setStep('credentials');
        return;
      }
      toast('ok', '登录成功', '二次验证通过，会话已建立');
      navigate(from, { replace: true });
    } catch (err) {
      setError(errorMessage(err));
      const ec = err instanceof ApiError ? err.code : '';
      setErrorCode(ec);
      if (ec === 'invalid_challenge') {
        setStep('credentials');
        setChallenge('');
        setError('验证已过期，请重新输入账号密码。');
      }
      setCode('');
    } finally {
      setBusy(false);
    }
  };

  const notInitialized = setupStatus && !setupStatus.initialized;

  return (
    <AuthShell>
      {step === 'credentials' ? (
        <>
          <div className="auth-card-head">
            <div className="auth-eyebrow"><LockKeyhole size={13} /> 安全登录</div>
            <h1>登录 MicroOps</h1>
            <p className="auth-sub">使用控制台账号密码登录，随后需要输入身份验证器中的 6 位动态验证码。</p>
          </div>
          {notInitialized ? (
            <div className="warn-banner blue auth-alert">
              <ShieldCheck size={16} />
              <div>
                系统尚未初始化。请先完成首次启动引导，创建管理员并绑定 TOTP。
                <div className="mt4"><Link to="/setup" className="btn sm primary">前往初始化</Link></div>
              </div>
            </div>
          ) : null}
          {error ? <div className="warn-banner red auth-alert" role="alert"><KeyRound size={16} /><div>{error}</div></div> : null}
          <form onSubmit={(e) => { void submitCredentials(e); }} noValidate>
            <Field label="用户名" required htmlFor="login-username">
              <input
                id="login-username"
                className="input"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                autoComplete="username"
                autoFocus
                placeholder="请输入用户名"
                disabled={busy}
              />
            </Field>
            <Field label="密码" required htmlFor="login-password">
              <input
                id="login-password"
                className="input"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password"
                placeholder="请输入密码"
                disabled={busy}
              />
            </Field>
            {errorCode === 'rate_limited' ? (
              <div className="form-note mb12" style={{ color: '#b45309' }}>连续失败次数过多会触发限流，请稍后再试。</div>
            ) : null}
            <Btn type="submit" variant="primary" size="lg" loading={busy} style={{ width: '100%' }}>
              {busy ? '正在验证账号密码…' : '下一步 · 二次验证'}
            </Btn>
          </form>
          <div className="login-hint mt12">
            登录失败与成功事件都会写入审计。忘记密码或需要重置 TOTP 时，请联系平台管理员。
          </div>
        </>
      ) : (
        <>
          <div className="auth-card-head">
            <div className="auth-eyebrow"><ShieldCheck size={13} /> 两步验证</div>
            <h1>输入动态验证码</h1>
            <p className="auth-sub">
              账号 <b>{username}</b> 已通过密码校验。请打开身份验证器 App，输入当前 6 位验证码（每 30 秒刷新）。
            </p>
          </div>
          {error ? <div className="warn-banner red auth-alert" role="alert"><KeyRound size={16} /><div>{error}</div></div> : null}
          <form onSubmit={(e) => { void submitTotp(e); }} noValidate>
            <Field label="6 位验证码" required htmlFor="login-totp">
              <input
                id="login-totp"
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
              {busy ? '正在校验验证码…' : '验证并登录'}
            </Btn>
          </form>
          <div className="row between mt12">
            <button
              type="button"
              className="link-btn row"
              style={{ gap: 5 }}
              disabled={busy}
              onClick={() => { setStep('credentials'); setChallenge(''); setCode(''); setError(null); }}
            >
              <ArrowLeft size={14} /> 返回重新输入账号密码
            </button>
            <span className="small muted">验证码错误可重试</span>
          </div>
          {busy ? (
            <div className="loading-block" style={{ paddingBottom: 0 }}>
              <Loader2 size={14} className="spin" /> 正在建立安全会话…
            </div>
          ) : null}
        </>
      )}
    </AuthShell>
  );
}
