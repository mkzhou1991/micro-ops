import { useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Check,
  Copy,
  KeyRound,
  LockKeyhole,
  Pencil,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
  UserPlus,
  Users,
} from 'lucide-react';
import { api, errorMessage } from '../api/client';
import type {
  ApiTokenItem,
  CreateUserResponse,
  HostGroup,
  RoleItem,
  User,
} from '../types';
import {
  PERM,
  PERMISSION_LABELS,
  fmtDateTime,
  fmtRelative,
  permLabel,
  roleLabel,
} from '../lib/format';
import { itemsOf, parseJsonOrUndefined, toText } from '../lib/list';
import { useAuth } from '../hooks/useAuth';
import {
  Btn,
  ConfirmModal,
  CopyButton,
  DataTable,
  EmptyState,
  ErrorState,
  Field,
  KeyValue,
  Modal,
  PageHeader,
  Pill,
  PrettyJson,
  Skeleton,
  Tabs,
  type Column,
} from '../components/ui';
import { useToast } from '../components/Toast';

type IamTab = 'users' | 'roles' | 'tokens' | 'profile';
const TAB_KEYS: IamTab[] = ['users', 'roles', 'tokens', 'profile'];

const ROLE_VALUES = ['admin', 'operator', 'viewer'];

// Mirrors internal/auth/rbac.go (used as static matrix fallback and scope picker labels).
const OPERATOR_PERMS = [
  'hosts.read', 'metrics.read', 'logs.read', 'services.read', 'services.manage', 'containers.read', 'containers.manage',
  'alerts.read', 'alerts.manage', 'probes.read', 'probes.manage', 'actions.read', 'actions.execute.l1', 'actions.execute.l2',
  'backup.read', 'backup.manage', 'audit.read', 'network.read', 'network.flows.read', 'processes.read',
  'ports.baseline.manage', 'ports.acl.manage', 'threats.read', 'threats.manage', 'ai.use', 'terminal.use', 'timeline.read',
];
const VIEWER_PERMS = [
  'hosts.read', 'metrics.read', 'alerts.read', 'probes.read', 'actions.read', 'backup.read', 'audit.read', 'network.read', 'ai.use', 'timeline.read',
];

const STATIC_ROLES: RoleItem[] = [
  { name: 'admin', description: '平台管理员：拥有全部权限（*），可管理用户、系统设置与 AI 模型。', permissions: ['*'], builtin: true },
  { name: 'operator', description: '授权运维：在主机范围内执行受控动作、处理告警、威胁、探针与备份。', permissions: OPERATOR_PERMS, builtin: true },
  { name: 'viewer', description: '只读成员：查看授权范围内的主机、告警、网络概览与备份记录。', permissions: VIEWER_PERMS, builtin: true },
];

// Closed API-token scope whitelist (mirrors auth.TokenScopes). Dangerous scopes are never offered.
const TOKEN_SCOPES = [
  { value: 'hosts:read', label: 'hosts:read · 查看主机' },
  { value: 'metrics:read', label: 'metrics:read · 查看指标' },
  { value: 'alerts:read', label: 'alerts:read · 查看告警' },
  { value: 'alerts:write', label: 'alerts:write · 确认/静默告警' },
  { value: 'actions:read', label: 'actions:read · 查看任务与动作' },
  { value: 'audit:read', label: 'audit:read · 查看审计' },
  { value: 'network:read', label: 'network:read · 查看网络概览' },
  { value: 'network:flows:read', label: 'network:flows:read · 查看实时会话' },
  { value: 'processes:read', label: 'processes:read · 查看进程快照' },
  { value: 'threats:read', label: 'threats:read · 查看威胁告警' },
  { value: 'probes:read', label: 'probes:read · 查看探针与证书' },
  { value: 'backups:read', label: 'backups:read · 查看备份' },
];

const USERNAME_RE = /^[A-Za-z0-9_.-]{3,64}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function passwordProblem(pw: string): string {
  if (pw.length < 10) return '密码长度至少为 10 位';
  if (!/[A-Za-z]/.test(pw)) return '密码必须包含字母';
  if (!/\d/.test(pw)) return '密码必须包含数字';
  return '';
}

interface UserForm {
  id?: string;
  username: string;
  email: string;
  displayName: string;
  role: string;
  password: string;
  confirm: string;
  scopeGroups: string[];
  disabled: boolean;
}

const EMPTY_USER_FORM: UserForm = {
  username: '',
  email: '',
  displayName: '',
  role: 'viewer',
  password: '',
  confirm: '',
  scopeGroups: [],
  disabled: false,
};

interface OneTimeSecret {
  title: string;
  subtitle?: string;
  username?: string;
  totpSecret?: string;
  otpauthUri?: string;
  rawToken?: string;
  fallback?: unknown;
  note?: string;
}

function extractRawToken(raw: unknown): string {
  if (raw && typeof raw === 'object') {
    const o = raw as Record<string, unknown>;
    for (const k of ['token', 'raw_token', 'api_token', 'secret', 'plain_token']) {
      if (typeof o[k] === 'string' && o[k]) return o[k] as string;
    }
  }
  return '';
}

function GroupPicker({ groups, selected, onChange, disabled }: { groups: HostGroup[]; selected: string[]; onChange: (v: string[]) => void; disabled?: boolean }) {
  if (groups.length === 0) {
    return <div className="empty-inline">暂无可选主机分组（可能分组列表为空或当前账号缺少 hosts.read 权限）。不选择时按后端默认范围语义处理。</div>;
  }
  const toggle = (id: string) => onChange(selected.includes(id) ? selected.filter((x) => x !== id) : [...selected, id]);
  return (
    <div className="acl-group-list" style={{ gridTemplateColumns: 'repeat(2, minmax(0, 1fr))' }}>
      {groups.map((g) => (
        <label key={g.id} className="acl-group-item">
          <input type="checkbox" checked={selected.includes(g.id)} onChange={() => toggle(g.id)} disabled={disabled} />
          <span>
            <b>{g.name}</b> {g.env ? <span className="tag" style={{ marginLeft: 4 }}>{g.env}</span> : null}
            <span className="sub-inline">{g.id}</span>
          </span>
        </label>
      ))}
    </div>
  );
}

export default function IamPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const qc = useQueryClient();
  const toast = useToast();
  const { user: me, permissions, authType, readOnly, can } = useAuth();
  const canUsers = can(PERM.usersManage);
  const canTokens = can(PERM.tokensManage);

  const tabParam = searchParams.get('tab');
  const tab: IamTab = tabParam && (TAB_KEYS as string[]).includes(tabParam)
    ? (tabParam as IamTab)
    : (canUsers ? 'users' : 'roles');

  const setTab = (key: string) => {
    const next = new URLSearchParams(searchParams);
    if ((key === 'users' && canUsers) || (key === 'roles' && !canUsers)) next.delete('tab');
    else next.set('tab', key);
    setSearchParams(next, { replace: true });
  };

  // ----- queries -----
  const usersQuery = useQuery({
    queryKey: ['iam', 'users'],
    queryFn: ({ signal }) => api.get<User[] | { items: User[] }>('/users', { signal }),
    enabled: tab === 'users' && canUsers,
    retry: false,
  });
  const users = useMemo(() => itemsOf<User>(usersQuery.data), [usersQuery.data]);

  const groupsQuery = useQuery({
    queryKey: ['host-groups'],
    queryFn: ({ signal }) => api.get<{ items: HostGroup[] }>('/host-groups', { signal }),
    enabled: can('hosts.read'),
    staleTime: 60_000,
    retry: false,
  });
  const groups = groupsQuery.data?.items ?? [];

  const rolesQuery = useQuery({
    queryKey: ['iam', 'roles'],
    queryFn: ({ signal }) => api.get<RoleItem[] | { items?: RoleItem[]; roles?: RoleItem[] }>('/roles', { signal }),
    enabled: tab === 'roles',
    retry: false,
  });
  const rolesFromApi = useMemo<RoleItem[]>(() => {
    const d = rolesQuery.data;
    if (!d) return [];
    if (Array.isArray(d)) return d;
    if (Array.isArray(d.items)) return d.items;
    if (Array.isArray(d.roles)) return d.roles;
    return [];
  }, [rolesQuery.data]);
  const roles = rolesFromApi.length > 0 ? rolesFromApi : STATIC_ROLES;

  const tokensQuery = useQuery({
    queryKey: ['iam', 'tokens'],
    queryFn: ({ signal }) => api.get<ApiTokenItem[] | { items: ApiTokenItem[] }>('/api-tokens', { signal }),
    enabled: tab === 'tokens' && canTokens,
    retry: false,
  });
  const tokens = useMemo(() => itemsOf<ApiTokenItem>(tokensQuery.data), [tokensQuery.data]);

  // ----- one-time secret modal -----
  const [oneTime, setOneTime] = useState<OneTimeSecret | null>(null);

  // ----- user form -----
  const [userModal, setUserModal] = useState<{ mode: 'create' | 'edit'; form: UserForm } | null>(null);
  const [userBusy, setUserBusy] = useState(false);
  const [userError, setUserError] = useState<string | null>(null);

  const openCreateUser = () => {
    setUserError(null);
    setUserModal({ mode: 'create', form: { ...EMPTY_USER_FORM, scopeGroups: [] } });
  };

  const openEditUser = (u: User) => {
    setUserError(null);
    setUserModal({
      mode: 'edit',
      form: {
        id: u.id,
        username: u.username,
        email: u.email ?? '',
        displayName: u.display_name ?? '',
        role: u.role ?? 'viewer',
        password: '',
        confirm: '',
        scopeGroups: u.scope_groups ?? [],
        disabled: u.disabled === true,
      },
    });
  };

  const submitUser = async () => {
    if (!userModal) return;
    const f = userModal.form;
    setUserError(null);
    if (userModal.mode === 'create') {
      if (!USERNAME_RE.test(f.username.trim())) { setUserError('用户名需为 3-64 位字母、数字、点、下划线或短横线。'); return; }
      if (!EMAIL_RE.test(f.email.trim())) { setUserError('请输入有效的邮箱地址。'); return; }
      const pwErr = passwordProblem(f.password);
      if (pwErr) { setUserError(pwErr); return; }
      if (f.password !== f.confirm) { setUserError('两次输入的密码不一致。'); return; }
    } else {
      if (f.email.trim() && !EMAIL_RE.test(f.email.trim())) { setUserError('请输入有效的邮箱地址。'); return; }
    }
    setUserBusy(true);
    try {
      if (userModal.mode === 'create') {
        const res = await api.post<CreateUserResponse>('/users', {
          username: f.username.trim(),
          email: f.email.trim(),
          display_name: f.displayName.trim() || f.username.trim(),
          role: f.role,
          password: f.password,
          scope_groups: f.scopeGroups,
        });
        setUserModal(null);
        qc.invalidateQueries({ queryKey: ['iam', 'users'] });
        const created = res?.user;
        if (res && (res.totp_secret || res.otpauth_uri)) {
          setOneTime({
            title: '用户已创建 · 交付一次性凭据',
            subtitle: '以下 TOTP 密钥与 otpauth URI 仅本次显示；请通过安全通道交付给用户，不要通过公开渠道发送。',
            username: created?.username ?? f.username.trim(),
            totpSecret: res.totp_secret,
            otpauthUri: res.otpauth_uri,
            note: '用户需要将密钥添加到身份验证器后才能完成登录。若交付后用户无法绑定，请由管理员在用户列表中重置 TOTP。',
          });
        } else {
          toast('ok', '用户已创建', '后端未返回 TOTP 密钥，请检查用户列表中的 TOTP 状态');
        }
      } else {
        const body: Record<string, unknown> = {
          display_name: f.displayName.trim(),
          role: f.role,
          disabled: f.disabled,
          scope_groups: f.scopeGroups,
        };
        await api.patch(`/users/${encodeURIComponent(f.id ?? '')}`, body);
        setUserModal(null);
        qc.invalidateQueries({ queryKey: ['iam', 'users'] });
        toast('ok', '用户信息已更新', f.username);
      }
    } catch (err) {
      setUserError(errorMessage(err));
    } finally {
      setUserBusy(false);
    }
  };

  // ----- reset password -----
  const [pwdTarget, setPwdTarget] = useState<User | null>(null);
  const [newPwd, setNewPwd] = useState('');
  const [newPwdConfirm, setNewPwdConfirm] = useState('');
  const [pwdAck, setPwdAck] = useState(false);
  const [pwdBusy, setPwdBusy] = useState(false);
  const [pwdError, setPwdError] = useState<string | null>(null);

  const openResetPwd = (u: User) => {
    setPwdTarget(u);
    setNewPwd('');
    setNewPwdConfirm('');
    setPwdAck(false);
    setPwdError(null);
  };

  const submitResetPwd = async () => {
    if (!pwdTarget) return;
    setPwdError(null);
    const err = passwordProblem(newPwd);
    if (err) { setPwdError(err); return; }
    if (newPwd !== newPwdConfirm) { setPwdError('两次输入的新密码不一致。'); return; }
    if (!pwdAck) { setPwdError('请勾选确认后再重置密码。'); return; }
    setPwdBusy(true);
    try {
      await api.post(`/users/${encodeURIComponent(pwdTarget.id)}/reset-password`, { password: newPwd });
      toast('ok', '密码已重置', `请通过安全通道将新密码交付给 ${pwdTarget.username}；其现有会话应已失效`);
      setPwdTarget(null);
      setNewPwd('');
      setNewPwdConfirm('');
    } catch (e) {
      setPwdError(errorMessage(e));
    } finally {
      setPwdBusy(false);
    }
  };

  // ----- reset TOTP -----
  const [totpTarget, setTotpTarget] = useState<User | null>(null);
  const [totpBusy, setTotpBusy] = useState(false);
  const [totpError, setTotpError] = useState<string | null>(null);

  const submitResetTotp = async () => {
    if (!totpTarget) return;
    setTotpBusy(true);
    setTotpError(null);
    try {
      const res = await api.post<Record<string, unknown>>(`/users/${encodeURIComponent(totpTarget.id)}/reset-totp`);
      const targetName = totpTarget.username;
      setTotpTarget(null);
      qc.invalidateQueries({ queryKey: ['iam', 'users'] });
      const secret = typeof res?.totp_secret === 'string' ? res.totp_secret : '';
      const uri = typeof res?.otpauth_uri === 'string' ? res.otpauth_uri : '';
      if (secret || uri) {
        setOneTime({
          title: 'TOTP 已重置 · 交付新密钥',
          subtitle: '旧的身份验证器绑定已失效。以下新密钥与 otpauth URI 仅本次显示，请通过安全通道交付给用户。',
          username: targetName,
          totpSecret: secret,
          otpauthUri: uri,
          note: '请同时确认用户是否需要重新生成恢复码（由后端重置流程决定）；用户需使用新密钥重新绑定后才能登录。',
        });
      } else {
        toast('ok', 'TOTP 已重置', '后端未返回新密钥，请查看用户列表或联系后端确认重置结果');
      }
    } catch (err) {
      setTotpError(errorMessage(err));
    } finally {
      setTotpBusy(false);
    }
  };

  // ----- tokens -----
  const [tokenModal, setTokenModal] = useState<{ name: string; scopes: string[]; days: string } | null>(null);
  const [tokenBusy, setTokenBusy] = useState(false);
  const [tokenError, setTokenError] = useState<string | null>(null);
  const [tokenDelete, setTokenDelete] = useState<ApiTokenItem | null>(null);
  const [tokenDeleteBusy, setTokenDeleteBusy] = useState(false);
  const [tokenDeleteError, setTokenDeleteError] = useState<string | null>(null);

  const openCreateToken = () => {
    setTokenError(null);
    setTokenModal({ name: '', scopes: [], days: '90' });
  };

  const submitToken = async () => {
    if (!tokenModal) return;
    setTokenError(null);
    if (!tokenModal.name.trim()) { setTokenError('请填写 Token 名称。'); return; }
    if (tokenModal.scopes.length === 0) { setTokenError('请至少选择一个权限范围（scope）。'); return; }
    if (tokenModal.scopes.some((s) => !TOKEN_SCOPES.some((o) => o.value === s))) { setTokenError('包含不允许的 scope；只能选择白名单内的只读/告警确认范围。'); return; }
    const days = Number(tokenModal.days);
    if (!Number.isInteger(days) || days < 1 || days > 3650) { setTokenError('有效期需为 1–3650 天的整数。'); return; }
    setTokenBusy(true);
    try {
      const res = await api.post<unknown>('/api-tokens', { name: tokenModal.name.trim(), scopes: tokenModal.scopes, expires_in_days: days });
      const raw = extractRawToken(res);
      const name = tokenModal.name.trim();
      setTokenModal(null);
      qc.invalidateQueries({ queryKey: ['iam', 'tokens'] });
      setOneTime({
        title: 'API Token 已创建 · 仅显示一次',
        subtitle: '请立即复制并保存到安全的位置。关闭此窗口后无法再次查看原文；服务端只保存哈希。',
        username: name,
        rawToken: raw || undefined,
        fallback: raw ? undefined : res,
        note: '请勿在浏览器、Shell 历史或仓库中明文保存 Token。Token 只能访问所选 scope 且受用户权限与主机范围限制；不包含终端、执行动作、访问策略或用户管理能力。',
      });
    } catch (err) {
      setTokenError(errorMessage(err));
    } finally {
      setTokenBusy(false);
    }
  };

  const submitDeleteToken = async () => {
    if (!tokenDelete) return;
    setTokenDeleteBusy(true);
    setTokenDeleteError(null);
    try {
      await api.del(`/api-tokens/${encodeURIComponent(tokenDelete.id)}`);
      toast('ok', 'API Token 已吊销', tokenDelete.name);
      setTokenDelete(null);
      qc.invalidateQueries({ queryKey: ['iam', 'tokens'] });
    } catch (err) {
      setTokenDeleteError(errorMessage(err));
    } finally {
      setTokenDeleteBusy(false);
    }
  };

  // ----- profile password -----
  const [curPwd, setCurPwd] = useState('');
  const [myNewPwd, setMyNewPwd] = useState('');
  const [myNewPwdConfirm, setMyNewPwdConfirm] = useState('');
  const [myPwdAck, setMyPwdAck] = useState(false);
  const [myPwdBusy, setMyPwdBusy] = useState(false);
  const [myPwdError, setMyPwdError] = useState<string | null>(null);

  const submitMyPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setMyPwdError(null);
    if (!curPwd) { setMyPwdError('请输入当前密码。'); return; }
    const err = passwordProblem(myNewPwd);
    if (err) { setMyPwdError(err); return; }
    if (myNewPwd !== myNewPwdConfirm) { setMyPwdError('两次输入的新密码不一致。'); return; }
    if (myNewPwd === curPwd) { setMyPwdError('新密码不能与当前密码相同。'); return; }
    if (!myPwdAck) { setMyPwdError('请勾选确认后再修改密码。'); return; }
    setMyPwdBusy(true);
    try {
      await api.post('/me/password', { current_password: curPwd, new_password: myNewPwd });
      toast('ok', '密码已修改', '当前会话保留，其他会话已注销');
      setCurPwd('');
      setMyNewPwd('');
      setMyNewPwdConfirm('');
      setMyPwdAck(false);
    } catch (err) {
      setMyPwdError(errorMessage(err));
    } finally {
      setMyPwdBusy(false);
    }
  };

  // ----- columns -----
  const userColumns = useMemo<Column<User>[]>(() => [
    {
      key: 'user',
      title: '用户',
      width: 200,
      render: (u) => (
        <div>
          <div className="cell-main">{u.display_name || u.username} {u.id === me?.id ? <span className="tag blue">当前账号</span> : null}</div>
          <div className="cell-sub mono">@{u.username} · {u.id}</div>
        </div>
      ),
    },
    { key: 'email', title: '邮箱', width: 180, render: (u) => <span className="breakable">{u.email || '—'}</span> },
    { key: 'role', title: '角色', width: 100, render: (u) => <Pill tone={u.role === 'admin' ? 'violet' : u.role === 'operator' ? 'info' : 'neutral'}>{roleLabel(u.role)}</Pill> },
    {
      key: 'status',
      title: '状态',
      width: 150,
      render: (u) => (
        <div className="pill-row">
          {u.disabled ? <Pill tone="crit" dot>已禁用</Pill> : <Pill tone="ok" dot>正常</Pill>}
          {u.totp_enabled ? <span className="tag green">TOTP 已绑定</span> : <span className="tag amber">TOTP 未绑定</span>}
        </div>
      ),
    },
    {
      key: 'scope',
      title: '范围分组',
      width: 180,
      render: (u) => (u.scope_groups && u.scope_groups.length > 0 ? (
        <span className="pill-row">{u.scope_groups.map((g) => <span key={g} className="tag">{groups.find((x) => x.id === g)?.name ?? g}</span>)}</span>
      ) : <span className="small muted">默认 / 全局（由后端判定）</span>),
    },
    {
      key: 'login',
      title: '最近登录 / 创建',
      width: 150,
      render: (u) => (
        <div className="small">
          <div>{u.last_login_at ? fmtRelative(u.last_login_at) : '从未登录'}</div>
          <div className="cell-sub">创建 {fmtDateTime(u.created_at)}</div>
        </div>
      ),
    },
    {
      key: 'actions',
      title: '操作',
      width: 230,
      render: (u) => (
        <div className="table-actions">
          <Btn size="sm" icon={<Pencil size={13} />} onClick={() => openEditUser(u)}>编辑</Btn>
          <Btn size="sm" icon={<KeyRound size={13} />} onClick={() => openResetPwd(u)}>重置密码</Btn>
          <Btn size="sm" icon={<RefreshCw size={13} />} disabled={u.id === me?.id} title={u.id === me?.id ? '不能在当前会话中重置自己的 TOTP，请使用个人中心的安全流程' : '重置该用户的 TOTP 绑定'} onClick={() => { setTotpError(null); setTotpTarget(u); }}>重置 TOTP</Btn>
        </div>
      ),
    },
  ], [groups, me?.id]);

  const tokenColumns = useMemo<Column<ApiTokenItem>[]>(() => [
    {
      key: 'name',
      title: 'Token',
      width: 200,
      render: (t) => (
        <div>
          <div className="cell-main">{t.name}</div>
          <div className="cell-sub mono">{t.prefix ? `${t.prefix}…` : t.id}</div>
        </div>
      ),
    },
    { key: 'scopes', title: 'Scopes', width: 280, render: (t) => <span className="pill-row">{(t.scopes ?? []).map((s) => <span key={s} className="tag blue mono">{s}</span>)}</span> },
    { key: 'expires', title: '创建 / 过期', width: 170, render: (t) => { const expired = t.expires_at && new Date(t.expires_at).getTime() < Date.now(); return <div className="small"><div>{fmtDateTime(t.created_at)}</div><div className="cell-sub">过期 {fmtDateTime(t.expires_at)}{expired ? ' · 已过期' : ''}</div></div>; } },
    { key: 'last', title: '最近使用', width: 120, render: (t) => <span className="small">{t.last_used_at ? fmtRelative(t.last_used_at) : '从未使用'}</span> },
    { key: 'status', title: '状态', width: 96, render: (t) => { const revoked = !!t.revoked_at; const expired = !!t.expires_at && new Date(t.expires_at).getTime() < Date.now(); return revoked ? <Pill tone="neutral" dot>已吊销</Pill> : expired ? <Pill tone="warn" dot>已过期</Pill> : <Pill tone="ok" dot>有效</Pill>; } },
    {
      key: 'actions',
      title: '操作',
      width: 110,
      render: (t) => (
        <Btn size="sm" danger icon={<Trash2 size={13} />} disabled={!!t.revoked_at} title={t.revoked_at ? 'Token 已吊销' : '吊销该 API Token'} onClick={() => { setTokenDeleteError(null); setTokenDelete(t); }}>
          吊销
        </Btn>
      ),
    },
  ], []);

  const matrixRoles = roles;
  const matrixPerms = useMemo(() => {
    const set = new Set<string>();
    for (const r of matrixRoles) for (const p of r.permissions ?? []) if (p !== '*') set.add(p);
    for (const p of Object.keys(PERMISSION_LABELS)) set.add(p);
    return Array.from(set).sort((a, b) => {
      const order = Object.keys(PERMISSION_LABELS);
      const ia = order.indexOf(a);
      const ib = order.indexOf(b);
      return (ia === -1 ? 999 : ia) - (ib === -1 ? 999 : ib) || a.localeCompare(b);
    });
  }, [matrixRoles]);

  const tabItems = [
    ...(canUsers ? [{ key: 'users', label: '用户', count: users.length || undefined }] : []),
    { key: 'roles', label: '角色与权限' },
    ...(canTokens ? [{ key: 'tokens', label: 'API Token', count: tokens.length || undefined }] : []),
    { key: 'profile', label: '个人中心' },
  ];

  return (
    <div>
      <PageHeader
        title="用户与权限"
        description="管理平台用户、角色与权限矩阵，以及受限范围的 API Token。所有账号均需绑定 TOTP；当前账号的权限由服务端按角色与主机分组范围强制校验。"
        meta={(
          <>
            <span className="tag blue">治理</span>
            <span className="pid">GET /users · /roles · /api-tokens · POST /me/password</span>
          </>
        )}
        actions={(
          <>
            {tab === 'users' && canUsers ? <Btn variant="primary" icon={<UserPlus size={15} />} onClick={openCreateUser}>新建用户</Btn> : null}
            {tab === 'tokens' && canTokens ? <Btn variant="primary" icon={<Plus size={15} />} onClick={openCreateToken}>创建 API Token</Btn> : null}
          </>
        )}
      />

      {!canUsers && tab === 'roles' ? (
        <div className="warn-banner gray"><LockKeyhole size={16} /><div>{readOnly ? '当前账号为只读成员' : '当前账号没有用户管理权限'}：可以查看角色权限矩阵与个人中心；用户管理与 API Token 管理页签已隐藏。{rolesQuery.error ? `（/roles 不可用：${errorMessage(rolesQuery.error)}，以下展示内置静态矩阵）` : ''}</div></div>
      ) : null}

      <Tabs items={tabItems} value={tab} onChange={setTab} />

      {tab === 'users' ? (
        canUsers ? (
          usersQuery.error ? (
            <ErrorState error={usersQuery.error} onRetry={() => { void usersQuery.refetch(); }} />
          ) : usersQuery.isLoading ? (
            <div className="table-wrap"><Skeleton variant="table" lines={6} /></div>
          ) : users.length === 0 ? (
            <div className="card"><EmptyState icon={<Users size={22} />} title="还没有用户" description="创建第一个用户并交付一次性 TOTP 密钥，用户绑定身份验证器后即可登录。" action={<Btn variant="primary" icon={<UserPlus size={15} />} onClick={openCreateUser}>新建用户</Btn>} /></div>
          ) : (
            <>
              <DataTable<User> columns={userColumns} rows={users} rowKey={(u) => u.id} minWidth={1120} loading={usersQuery.isFetching} caption="用户列表" />
              <div className="row mt12">
                <Btn size="sm" icon={<RefreshCw size={13} />} loading={usersQuery.isFetching} onClick={() => { void usersQuery.refetch(); }}>刷新用户列表</Btn>
                {groupsQuery.error ? <span className="small muted" style={{ color: '#b45309' }}>分组列表不可用：{errorMessage(groupsQuery.error)}</span> : null}
              </div>
            </>
          )
        ) : (
          <div className="card"><EmptyState icon={<LockKeyhole size={22} />} title="没有用户管理权限" description="需要 users.manage 权限才能查看和管理用户。你可以在「角色与权限」查看权限矩阵，或在「个人中心」修改自己的密码。" action={<Btn onClick={() => setTab('roles')}>查看角色与权限</Btn>} /></div>
        )
      ) : null}

      {tab === 'roles' ? (
        <div className="stack-md">
          <div className="panel-card">
            <div className="row between wrap" style={{ marginBottom: 8 }}>
              <div>
                <h3 style={{ margin: 0 }}>角色权限矩阵</h3>
                <div className="form-note">
                  {rolesFromApi.length > 0 ? '来自 GET /roles。' : '内置角色定义（/roles 未返回数据或当前不可用）。'}「✓」表示该角色拥有权限；管理员以通配符 * 拥有全部权限。实际访问还会叠加主机分组范围（scope_groups）限制。
                </div>
              </div>
              <div className="row">
                <span className="small muted">当前账号：<b>{roleLabel(me?.role)}</b>（{me?.username}）</span>
                <Btn size="sm" icon={<RefreshCw size={13} />} loading={rolesQuery.isFetching} onClick={() => { void rolesQuery.refetch(); }}>刷新</Btn>
              </div>
            </div>
            {rolesQuery.error ? <div className="form-note mb8" style={{ color: '#b45309' }}>GET /roles 失败：{errorMessage(rolesQuery.error)}。已回退到内置静态矩阵。</div> : null}
            <div className="table-wrap inside">
              <table className="table" style={{ minWidth: 760 }}>
                <thead>
                  <tr>
                    <th style={{ minWidth: 230 }}>权限</th>
                    {matrixRoles.map((r) => (
                      <th key={r.name} style={{ textAlign: 'center', minWidth: 120 }}>
                        <div>{roleLabel(r.name)}</div>
                        <div className="mono muted" style={{ fontWeight: 400, textTransform: 'none', letterSpacing: 0 }}>{r.name}</div>
                        {me?.role === r.name ? <span className="tag blue" style={{ marginTop: 4 }}>当前账号角色</span> : null}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {matrixPerms.map((perm) => (
                    <tr key={perm}>
                      <td>
                        <div className="strong">{permLabel(perm)}</div>
                        <div className="cell-sub mono">{perm}</div>
                      </td>
                      {matrixRoles.map((r) => {
                        const has = (r.permissions ?? []).includes('*') || (r.permissions ?? []).includes(perm);
                        return (
                          <td key={r.name} style={{ textAlign: 'center' }}>
                            {has ? <span className="signal good" title="拥有权限"><Check size={15} /></span> : <span className="muted">—</span>}
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                  <tr>
                    <td className="strong">权限数量</td>
                    {matrixRoles.map((r) => (
                      <td key={r.name} style={{ textAlign: 'center' }}>
                        {(r.permissions ?? []).includes('*') ? '全部权限（*）' : `${(r.permissions ?? []).length} 项`}
                      </td>
                    ))}
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          <div className="panel-card">
            <h3>当前登录账号的有效权限</h3>
            <div className="form-note mb8">
              账号 <b>{me?.display_name || me?.username}</b>（{roleLabel(me?.role)}），认证方式 <span className="mono">{authType || 'session'}</span>；主机范围分组：{me?.scope_groups && me.scope_groups.length > 0 ? me.scope_groups.join('、') : '未限定 / 全局（由后端判定）'}。
            </div>
            {permissions.includes('*') ? (
              <div className="warn-banner blue" style={{ marginBottom: 10 }}><ShieldCheck size={15} /><div>当前账号拥有通配权限 <span className="mono">*</span>（管理员），可执行全部平台操作，仍受审计与受控动作流程约束。</div></div>
            ) : null}
            <div className="pill-row">
              {(permissions.includes('*') ? ['*'] : permissions).map((p) => <span key={p} className="tag blue" title={p}>{p === '*' ? '* 全部权限' : `${permLabel(p)} · ${p}`}</span>)}
              {permissions.length === 0 ? <span className="muted small">当前账号没有显式权限（或权限列表为空）。</span> : null}
            </div>
            <div className="form-note mt8">权限列表来自 GET /me 的 permissions 字段；只读成员没有任何写权限，页面会隐藏或禁用对应入口，但最终仍由服务端校验。</div>
          </div>
        </div>
      ) : null}

      {tab === 'tokens' ? (
        canTokens ? (
          tokensQuery.error ? (
            <ErrorState error={tokensQuery.error} onRetry={() => { void tokensQuery.refetch(); }} />
          ) : tokensQuery.isLoading ? (
            <div className="table-wrap"><Skeleton variant="table" lines={4} /></div>
          ) : tokens.length === 0 ? (
            <div className="card">
              <EmptyState
                icon={<KeyRound size={22} />}
                title="还没有 API Token"
                description="API Token 用于脚本或 CI 以 Bearer 方式只读访问平台数据，或确认/静默告警。仅可选择白名单内的 scope；终端、执行动作、访问策略与用户管理永远不会授予 Token。Token 原文只在创建时显示一次。"
                action={<Btn variant="primary" icon={<Plus size={15} />} onClick={openCreateToken}>创建 API Token</Btn>}
              />
            </div>
          ) : (
            <>
              <DataTable<ApiTokenItem> columns={tokenColumns} rows={tokens} rowKey={(t) => t.id} minWidth={980} loading={tokensQuery.isFetching} caption="API Token 列表" />
              <div className="footnote">Token 原文只在创建时显示一次，服务端只保存哈希与前缀；吊销后立即失效且不可恢复。Token 权限是「用户角色权限 ∩ 所选 scopes」并继续受主机范围约束，不能提升账号权限。</div>
            </>
          )
        ) : (
          <div className="card"><EmptyState icon={<LockKeyhole size={22} />} title="没有 API Token 管理权限" description="需要 tokens.manage 权限才能查看、创建或吊销 API Token。请前往个人中心查看自己的账号信息或修改密码。" action={<Btn onClick={() => setTab('profile')}>前往个人中心</Btn>} /></div>
        )
      ) : null}

      {tab === 'profile' ? (
        <div className="two-col even">
          <div className="panel-card">
            <h3><Users size={15} style={{ verticalAlign: -2 }} /> 个人信息</h3>
            <KeyValue items={[
              { label: '显示名称', value: me?.display_name || '—' },
              { label: '用户名', value: <span className="mono">@{me?.username}</span> },
              { label: '邮箱', value: me?.email || '—' },
              { label: '角色', value: <Pill tone={me?.role === 'admin' ? 'violet' : me?.role === 'operator' ? 'info' : 'neutral'}>{roleLabel(me?.role)}</Pill> },
              { label: 'TOTP 状态', value: me?.totp_enabled === false ? <Pill tone="warn" dot>未绑定</Pill> : <Pill tone="ok" dot>已绑定 / 已启用</Pill> },
              { label: '认证方式', value: <span className="mono">{authType || 'session'}</span> },
              { label: '主机范围分组', value: me?.scope_groups && me.scope_groups.length > 0 ? me.scope_groups.join('、') : '未限定 / 全局（由后端判定）' },
              { label: '有效权限数', value: permissions.includes('*') ? '全部权限（*）' : `${permissions.length} 项` },
            ]} />
            <div className="form-note mt12">账号资料与角色由管理员在「用户」页签维护；如需修改显示名称、范围分组或重置 TOTP，请联系管理员。</div>
          </div>

          <div className="panel-card">
            <h3><LockKeyhole size={15} style={{ verticalAlign: -2 }} /> 修改密码</h3>
            <div className="form-note mb12">修改成功后，当前会话保留，其他已登录会话将被注销。新密码需至少 10 位且同时包含字母和数字。此操作会写入审计。</div>
            {myPwdError ? <div className="warn-banner red" role="alert"><LockKeyhole size={15} /><div>{myPwdError}</div></div> : null}
            <form onSubmit={(e) => { void submitMyPassword(e); }} noValidate>
              <Field label="当前密码" required htmlFor="iam-cur-pwd">
                <input id="iam-cur-pwd" className="input" type="password" value={curPwd} onChange={(e) => setCurPwd(e.target.value)} autoComplete="current-password" disabled={myPwdBusy} />
              </Field>
              <div className="form-grid">
                <Field label="新密码" required htmlFor="iam-new-pwd" hint="至少 10 位，含字母和数字">
                  <input id="iam-new-pwd" className="input" type="password" value={myNewPwd} onChange={(e) => setMyNewPwd(e.target.value)} autoComplete="new-password" disabled={myPwdBusy} />
                </Field>
                <Field label="确认新密码" required htmlFor="iam-new-pwd2">
                  <input id="iam-new-pwd2" className="input" type="password" value={myNewPwdConfirm} onChange={(e) => setMyNewPwdConfirm(e.target.value)} autoComplete="new-password" disabled={myPwdBusy} />
                </Field>
              </div>
              <label className="check-line" style={{ cursor: 'pointer' }}>
                <input type="checkbox" checked={myPwdAck} onChange={(e) => setMyPwdAck(e.target.checked)} disabled={myPwdBusy} style={{ accentColor: 'var(--primary)', width: 15, height: 15, marginTop: 2 }} />
                <span>我确认修改密码，并知悉其他设备上的会话将被注销。</span>
              </label>
              <Btn type="submit" variant="primary" loading={myPwdBusy} disabled={!curPwd || !myNewPwd || !myNewPwdConfirm || !myPwdAck} style={{ marginTop: 12 }}>
                保存新密码
              </Btn>
            </form>
            {authType && authType !== 'session' ? (
              <div className="form-note mt8" style={{ color: '#b45309' }}>当前认证方式为 {authType}，修改密码可能被后端拒绝（仅浏览器会话账号可修改密码）。</div>
            ) : null}
          </div>
        </div>
      ) : null}

      <div className="footnote">
        用户与权限：新用户创建后需通过安全通道获取一次性 TOTP 密钥；重置密码、重置 TOTP、角色/范围变更与 Token 管理都会写入审计。所有账号默认受强制执行 TOTP；当前登录账号不能在此页禁用自己或重置自己的 TOTP。
      </div>

      {/* User create/edit modal */}
      <Modal
        open={!!userModal}
        onClose={() => { if (!userBusy) setUserModal(null); }}
        title={userModal?.mode === 'create' ? '新建用户' : `编辑用户 · ${userModal?.form.username ?? ''}`}
        subtitle={userModal?.mode === 'create' ? '创建后一次性显示 TOTP 密钥与 otpauth URI，请通过安全通道交付' : '角色、禁用状态与范围分组变更会立即影响该用户的访问'}
        width="wide"
        closeDisabled={userBusy}
        footer={(
          <>
            <span className="left-note">用户变更会写入审计</span>
            <Btn onClick={() => setUserModal(null)} disabled={userBusy}>取消</Btn>
            <Btn variant="primary" loading={userBusy} onClick={() => { void submitUser(); }}>{userModal?.mode === 'create' ? '创建用户' : '保存修改'}</Btn>
          </>
        )}
      >
        {userError ? <div className="warn-banner red" role="alert">{userError}</div> : null}
        {userModal ? (
          <>
            <div className="form-grid">
              <Field label="用户名" required htmlFor="user-username" hint="3-64 位字母、数字、点、下划线或短横线；创建后不可修改">
                <input id="user-username" className="input mono" value={userModal.form.username} onChange={(e) => setUserModal({ ...userModal, form: { ...userModal.form, username: e.target.value } })} disabled={userBusy || userModal.mode === 'edit'} autoComplete="off" />
              </Field>
              <Field label="显示名称" htmlFor="user-display">
                <input id="user-display" className="input" value={userModal.form.displayName} onChange={(e) => setUserModal({ ...userModal, form: { ...userModal.form, displayName: e.target.value } })} disabled={userBusy} maxLength={128} />
              </Field>
              <div className="full">
                <Field label="邮箱" required={userModal.mode === 'create'} htmlFor="user-email" hint="用于联系与账号识别；不用于登录">
                  <input id="user-email" className="input" type="email" value={userModal.form.email} onChange={(e) => setUserModal({ ...userModal, form: { ...userModal.form, email: e.target.value } })} disabled={userBusy} autoComplete="off" />
                </Field>
              </div>
              <Field label="角色" required htmlFor="user-role" hint={userModal.form.id === me?.id ? '不能修改当前登录账号的角色' : '管理员拥有全部权限；运维人员不能管理用户与系统设置；只读成员没有任何写权限'}>
                <select id="user-role" className="input" value={userModal.form.role} onChange={(e) => setUserModal({ ...userModal, form: { ...userModal.form, role: e.target.value } })} disabled={userBusy || userModal.form.id === me?.id}>
                  {ROLE_VALUES.map((r) => <option key={r} value={r}>{roleLabel(r)}（{r}）</option>)}
                </select>
              </Field>
              {userModal.mode === 'edit' ? (
                <div className="field">
                  <label>账号状态</label>
                  <label className="check-line" style={{ cursor: userModal.form.id === me?.id ? 'not-allowed' : 'pointer', paddingTop: 6 }}>
                    <input type="checkbox" checked={userModal.form.disabled} onChange={(e) => setUserModal({ ...userModal, form: { ...userModal.form, disabled: e.target.checked } })} disabled={userBusy || userModal.form.id === me?.id} />
                    <span>禁用该账号（禁用后无法登录，现有会话失效）{userModal.form.id === me?.id ? ' · 不能禁用当前登录账号' : ''}</span>
                  </label>
                </div>
              ) : (
                <>
                  <Field label="初始密码" required htmlFor="user-pwd" hint="至少 10 位，含字母和数字；请通过安全通道交付">
                    <input id="user-pwd" className="input" type="password" value={userModal.form.password} onChange={(e) => setUserModal({ ...userModal, form: { ...userModal.form, password: e.target.value } })} disabled={userBusy} autoComplete="new-password" />
                  </Field>
                  <Field label="确认初始密码" required htmlFor="user-pwd2">
                    <input id="user-pwd2" className="input" type="password" value={userModal.form.confirm} onChange={(e) => setUserModal({ ...userModal, form: { ...userModal.form, confirm: e.target.value } })} disabled={userBusy} autoComplete="new-password" />
                  </Field>
                </>
              )}
              <div className="full">
                <label style={{ fontSize: 12, fontWeight: 600, color: '#475569', display: 'block', marginBottom: 5 }}>主机范围分组（scope_groups）</label>
                <GroupPicker groups={groups} selected={userModal.form.scopeGroups} onChange={(v) => setUserModal({ ...userModal, form: { ...userModal.form, scopeGroups: v } })} disabled={userBusy} />
                <div className="form-note mt8">已选 {userModal.form.scopeGroups.length} 个分组。范围分组的最终语义（空值是否代表全局）由后端判定；请只授予该用户工作所需的最小范围。</div>
                {groupsQuery.error ? <div className="form-note" style={{ color: '#b45309' }}>分组列表加载失败：{errorMessage(groupsQuery.error)}</div> : null}
              </div>
            </div>
            {userModal.mode === 'create' ? <div className="form-note mt8">提交成功后，弹窗会显示 TOTP 密钥与 otpauth URI（仅一次）；关闭后无法再次查看，只能重置 TOTP。</div> : null}
          </>
        ) : null}
      </Modal>

      {/* Reset password modal */}
      <Modal
        open={!!pwdTarget}
        onClose={() => { if (!pwdBusy) setPwdTarget(null); }}
        title={`重置密码 · ${pwdTarget?.username ?? ''}`}
        subtitle="管理员重置密码后，请通过安全通道将新密码交付给用户"
        width="narrow"
        closeDisabled={pwdBusy}
        footer={(
          <>
            <Btn onClick={() => setPwdTarget(null)} disabled={pwdBusy}>取消</Btn>
            <Btn variant="primary" loading={pwdBusy} disabled={!pwdAck || !newPwd || !newPwdConfirm} onClick={() => { void submitResetPwd(); }}>确认重置密码</Btn>
          </>
        )}
      >
        {pwdError ? <div className="warn-banner red" role="alert">{pwdError}</div> : null}
        <div className="confirm-facts">
          <span>用户：<b>{pwdTarget?.display_name || pwdTarget?.username}</b>（@{pwdTarget?.username}）</span>
          <span>角色：{roleLabel(pwdTarget?.role)}</span>
        </div>
        <Field label="新密码" required htmlFor="reset-pwd" hint="至少 10 位，含字母和数字">
          <input id="reset-pwd" className="input" type="password" value={newPwd} onChange={(e) => setNewPwd(e.target.value)} autoComplete="new-password" disabled={pwdBusy} />
        </Field>
        <Field label="确认新密码" required htmlFor="reset-pwd2">
          <input id="reset-pwd2" className="input" type="password" value={newPwdConfirm} onChange={(e) => setNewPwdConfirm(e.target.value)} autoComplete="new-password" disabled={pwdBusy} />
        </Field>
        <label className="check-line" style={{ cursor: 'pointer' }}>
          <input type="checkbox" checked={pwdAck} onChange={(e) => setPwdAck(e.target.checked)} disabled={pwdBusy} style={{ accentColor: 'var(--primary)', width: 15, height: 15, marginTop: 2 }} />
          <span>我确认重置该用户密码；重置后其现有会话将被注销，并会将操作写入审计。</span>
        </label>
      </Modal>

      {/* Reset TOTP confirm */}
      <ConfirmModal
        open={!!totpTarget}
        onClose={() => { if (!totpBusy) setTotpTarget(null); }}
        onConfirm={() => { void submitResetTotp(); }}
        title={`重置 TOTP · ${totpTarget?.username ?? ''}`}
        description="重置后该用户原有的 TOTP 绑定将失效，后端会生成新的 TOTP 密钥与 otpauth URI（仅本次显示）。请通过安全通道交付给用户，并要求其重新绑定身份验证器。"
        confirmLabel="确认重置 TOTP"
        danger
        busy={totpBusy}
        reasonRequired={false}
        ackRequired
        ackLabel={`我确认重置 ${totpTarget?.username ?? '该用户'} 的 TOTP 绑定，并会将新密钥通过安全通道交付`}
        error={totpError}
      >
        <div className="confirm-facts">
          <span>用户：<b>{totpTarget?.display_name || totpTarget?.username}</b></span>
          <span>当前 TOTP 状态：{totpTarget?.totp_enabled ? '已绑定' : '未绑定'}</span>
        </div>
        <div className="warn-banner" style={{ marginBottom: 8 }}><ShieldCheck size={15} /><div>重置 TOTP 不等同于禁用账号；用户完成新密钥绑定前将无法通过二次验证登录。</div></div>
      </ConfirmModal>

      {/* Create token modal */}
      <Modal
        open={!!tokenModal}
        onClose={() => { if (!tokenBusy) setTokenModal(null); }}
        title="创建 API Token"
        subtitle="仅可选择白名单内的受限 scope；Token 原文只在创建后显示一次"
        width="wide"
        closeDisabled={tokenBusy}
        footer={(
          <>
            <span className="left-note">Token 权限 = 用户角色权限 ∩ 所选 scopes</span>
            <Btn onClick={() => setTokenModal(null)} disabled={tokenBusy}>取消</Btn>
            <Btn variant="primary" loading={tokenBusy} onClick={() => { void submitToken(); }}>创建 Token</Btn>
          </>
        )}
      >
        {tokenError ? <div className="warn-banner red" role="alert">{tokenError}</div> : null}
        {tokenModal ? (
          <>
            <div className="form-grid">
              <Field label="Token 名称" required htmlFor="token-name" hint="用于识别用途，例如 CI 只读巡检 / 监控拉取">
                <input id="token-name" className="input" value={tokenModal.name} onChange={(e) => setTokenModal({ ...tokenModal, name: e.target.value })} placeholder="例如 监控只读同步" disabled={tokenBusy} maxLength={100} />
              </Field>
              <Field label="有效期（天）" required htmlFor="token-days" hint="1 – 3650 天；过期后 Token 自动失效">
                <input id="token-days" className="input" type="number" min={1} max={3650} value={tokenModal.days} onChange={(e) => setTokenModal({ ...tokenModal, days: e.target.value })} disabled={tokenBusy} />
              </Field>
            </div>
            <div className="field">
              <label>权限范围（scopes）<span className="req"> *</span></label>
              <div className="acl-group-list">
                {TOKEN_SCOPES.map((s) => (
                  <label key={s.value} className="acl-group-item">
                    <input
                      type="checkbox"
                      checked={tokenModal.scopes.includes(s.value)}
                      onChange={() => setTokenModal({ ...tokenModal, scopes: tokenModal.scopes.includes(s.value) ? tokenModal.scopes.filter((x) => x !== s.value) : [...tokenModal.scopes, s.value] })}
                      disabled={tokenBusy}
                    />
                    <span><b className="mono" style={{ fontSize: 11.5 }}>{s.value}</b><span className="small muted" style={{ display: 'block' }}>{s.label.split(' · ')[1]}</span></span>
                  </label>
                ))}
              </div>
              <div className="form-note">白名单之外的 scope（终端、受控动作执行、端口访问策略、用户管理、系统设置等）不会出现在此处，后端也会拒绝包含危险 scope 的请求。请遵循最小权限原则，只勾选必需项。</div>
            </div>
          </>
        ) : null}
      </Modal>

      <ConfirmModal
        open={!!tokenDelete}
        onClose={() => { if (!tokenDeleteBusy) setTokenDelete(null); }}
        onConfirm={() => { void submitDeleteToken(); }}
        title={`吊销 API Token · ${tokenDelete?.name ?? ''}`}
        description="吊销后该 Token 立即失效且不可恢复；正在使用它的脚本或集成会收到 401。请确认没有仍在依赖该 Token 的生产任务。"
        confirmLabel="确认吊销"
        danger
        busy={tokenDeleteBusy}
        reasonRequired={false}
        ackRequired
        ackLabel={`我确认吊销 Token「${tokenDelete?.name ?? ''}」，并已检查其使用方`}
        error={tokenDeleteError}
      >
        <div className="confirm-facts">
          <span>前缀：<span className="mono">{tokenDelete?.prefix ? `${tokenDelete.prefix}…` : tokenDelete?.id}</span></span>
          <span>作用域：{(tokenDelete?.scopes ?? []).join(', ') || '—'}</span>
          <span>过期时间：{fmtDateTime(tokenDelete?.expires_at)}</span>
        </div>
      </ConfirmModal>

      {/* One-time credentials modal */}
      <Modal
        open={!!oneTime}
        onClose={() => setOneTime(null)}
        title={oneTime?.title ?? '一次性凭据'}
        subtitle={oneTime?.subtitle}
        width="wide"
        footer={<Btn variant="primary" icon={<Check size={15} />} onClick={() => setOneTime(null)}>我已保存，关闭</Btn>}
      >
        {oneTime ? (
          <>
            <div className="warn-banner">
              <ShieldCheck size={16} />
              <div><b>仅本次显示。</b> {oneTime.note || '关闭此窗口后将无法再次查看。'}</div>
            </div>
            {oneTime.username ? <div className="confirm-facts"><span>对象：<b>{oneTime.username}</b></span></div> : null}
            {oneTime.rawToken ? (
              <div className="field">
                <label>API Token 原文</label>
                <div className="secret-box">{oneTime.rawToken}</div>
                <div className="row mt8"><CopyButton text={oneTime.rawToken} label="复制 Token" size="sm" /></div>
              </div>
            ) : null}
            {oneTime.totpSecret ? (
              <div className="field">
                <label>TOTP 密钥</label>
                <div className="secret-box"><span className="secret-label">SECRET · 交付后请提醒用户妥善保存</span>{oneTime.totpSecret}</div>
                <div className="row mt8"><CopyButton text={oneTime.totpSecret} label="复制密钥" size="sm" /></div>
              </div>
            ) : null}
            {oneTime.otpauthUri ? (
              <div className="field">
                <label>otpauth URI</label>
                <div className="code-block" style={{ maxHeight: 120, overflow: 'auto' }}>{oneTime.otpauthUri}</div>
                <div className="row mt8"><CopyButton text={oneTime.otpauthUri} label="复制 URI" size="sm" /></div>
              </div>
            ) : null}
            {!oneTime.rawToken && !oneTime.totpSecret && !oneTime.otpauthUri ? (
              <div className="field">
                <label>后端响应（未识别到一次性凭据字段）</label>
                {oneTime.fallback !== undefined ? <PrettyJson value={oneTime.fallback} maxHeight={260} /> : <div className="muted small">后端未返回可展示的凭据内容，请到对应列表页确认创建结果。</div>}
              </div>
            ) : null}
            <div className="form-note">请通过安全通道（如加密即时通讯或密码管理器）交付，不要在公开群聊、工单或代码仓库中粘贴密钥与 Token。</div>
          </>
        ) : null}
      </Modal>
    </div>
  );
}
