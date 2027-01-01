import { useEffect, useRef, useState, type ComponentType } from 'react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  BellRing,
  BookOpenCheck,
  DatabaseBackup,
  Gauge,
  History,
  Layers,
  LayoutDashboard,
  ListChecks,
  LogOut,
  Menu,
  Network,
  Radar,
  ScrollText,
  Search,
  Server,
  Settings,
  ShieldAlert,
  Sparkles,
  SquareTerminal,
  UserRound,
  Users,
} from 'lucide-react';
import { api } from '../api/client';
import type { Paginated, AlertItem } from '../types';
import { useAuth } from '../hooks/useAuth';
import { roleLabel } from '../lib/format';
import { Btn, Modal } from './ui';
import { useToast } from './Toast';

interface NavItem {
  to: string;
  label: string;
  icon: ComponentType<{ size?: number | string }>;
  end?: boolean;
}

interface NavGroup {
  label: string;
  items: NavItem[];
}

const NAV: NavGroup[] = [
  {
    label: '运营',
    items: [
      { to: '/', label: '总览', icon: LayoutDashboard, end: true },
      { to: '/observability', label: '指标中心', icon: Gauge },
      { to: '/alerts', label: '告警中心', icon: BellRing },
      { to: '/threats', label: '威胁告警', icon: ShieldAlert },
      { to: '/timeline', label: '时间线', icon: History },
    ],
  },
  {
    label: '资产',
    items: [
      { to: '/hosts', label: '主机与接入', icon: Server },
      { to: '/network', label: '网络与端口', icon: Network },
      { to: '/probes', label: '探针与证书', icon: Radar },
    ],
  },
  {
    label: '自动化',
    items: [
      { to: '/runbooks', label: '剧本与受控动作', icon: BookOpenCheck },
      { to: '/batch', label: '批量执行', icon: Layers },
      { to: '/jobs', label: '任务中心', icon: ListChecks },
      { to: '/ssh', label: 'Web SSH', icon: SquareTerminal },
    ],
  },
  {
    label: '数据保护',
    items: [{ to: '/backup', label: '备份与恢复', icon: DatabaseBackup }],
  },
  {
    label: '治理',
    items: [
      { to: '/audit', label: '审计中心', icon: ScrollText },
      { to: '/iam', label: '用户与权限', icon: Users },
      { to: '/selfmon', label: '平台自监控', icon: Activity },
      { to: '/settings', label: '系统设置', icon: Settings },
    ],
  },
  {
    label: '智能',
    items: [{ to: '/ai', label: 'AI Copilot', icon: Sparkles }],
  },
];

function resolveCrumb(pathname: string): { group: string; label: string } {
  if (/^\/hosts\/[^/]+/.test(pathname)) return { group: '资产', label: '主机详情' };
  if (/^\/alerts\/[^/]+/.test(pathname)) return { group: '运营', label: '告警详情' };
  for (const g of NAV) {
    for (const it of g.items) {
      if (it.to === '/' ? pathname === '/' : pathname === it.to || pathname.startsWith(`${it.to}/`)) {
        return { group: g.label, label: it.label };
      }
    }
  }
  return { group: '控制台', label: '页面未找到' };
}

function GlobalSearchModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [q, setQ] = useState('');
  const navigate = useNavigate();
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setQ('');
      window.setTimeout(() => inputRef.current?.focus(), 30);
    }
  }, [open]);

  const submit = (value: string) => {
    const query = value.trim();
    if (!query) return;
    navigate(`/hosts?q=${encodeURIComponent(query)}`);
    onClose();
  };

  const quickLinks: { label: string; to: string; hint: string }[] = [
    { label: '主机与接入', to: '/hosts', hint: '按名称、IP、角色搜索主机' },
    { label: '任务中心', to: '/jobs', hint: '查看受控动作执行记录' },
    { label: '告警中心', to: '/alerts', hint: '查看活跃告警与规则' },
    { label: 'AI Copilot', to: '/ai', hint: '向只读运维助手提问' },
  ];

  return (
    <Modal open={open} onClose={onClose} title="全局搜索" subtitle="输入主机名、IP、角色或分组，跳转到主机列表继续筛选" width="normal">
      <form
        className="search-form"
        onSubmit={(e) => {
          e.preventDefault();
          submit(q);
        }}
      >
        <div className="search-box" style={{ maxWidth: 'none', flex: 1 }}>
          <Search size={15} />
          <input
            ref={inputRef}
            className="input"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="例如 web-01、10.20.0.11、数据库"
            aria-label="搜索主机"
          />
        </div>
        <Btn type="submit" variant="primary" disabled={!q.trim()}>搜索主机</Btn>
      </form>
      <div className="search-quick">
        {quickLinks.map((l) => (
          <button
            key={l.to}
            type="button"
            className="search-item"
            onClick={() => {
              navigate(l.to);
              onClose();
            }}
          >
            <span>
              <b>{l.label}</b>
              <span>{l.hint}</span>
            </span>
            <span className="small muted">前往 →</span>
          </button>
        ))}
      </div>
      <div className="form-note mt8">搜索只会在服务端返回的权限范围内查找，不会展示当前账号无权访问的主机。</div>
    </Modal>
  );
}

export default function Layout() {
  const location = useLocation();
  const navigate = useNavigate();
  const { user, permissions, logout, can } = useAuth();
  const toast = useToast();
  const [navOpen, setNavOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setNavOpen(false);
    setMenuOpen(false);
  }, [location.pathname, location.search]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setSearchOpen(true);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => {
    if (!menuOpen) return;
    const onDown = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) setMenuOpen(false);
    };
    document.addEventListener('mousedown', onDown);
    return () => document.removeEventListener('mousedown', onDown);
  }, [menuOpen]);

  const alertsCount = useQuery({
    queryKey: ['alerts', 'firing-count'],
    queryFn: ({ signal }) => api.get<Paginated<AlertItem>>('/alerts?status=firing&page_size=1', { signal }),
    enabled: can('alerts.read'),
    refetchInterval: 30_000,
    retry: false,
  });
  const bellCount = alertsCount.data?.total ?? 0;

  const crumb = resolveCrumb(location.pathname);
  const initials = (user?.display_name || user?.username || '?').slice(0, 1).toUpperCase();

  const doLogout = async () => {
    setLoggingOut(true);
    try {
      await logout();
      toast('info', '已安全退出');
      navigate('/login', { replace: true });
    } finally {
      setLoggingOut(false);
    }
  };

  return (
    <div className="app">
      <aside className={`sidebar ${navOpen ? 'open' : ''}`} aria-label="主导航">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <rect x="3" y="4" width="18" height="6" rx="2" />
              <rect x="3" y="14" width="18" height="6" rx="2" />
              <path d="M7 7h.01M7 17h.01M12 7h5M12 17h5" />
            </svg>
          </div>
          <div style={{ minWidth: 0 }}>
            <div className="brand-name">MicroOps 微管</div>
            <div className="brand-sub">服务器微管理平台</div>
          </div>
        </div>
        <nav className="nav-scroll">
          {NAV.map((group) => (
            <div key={group.label}>
              <div className="nav-label">{group.label}</div>
              {group.items.map((it) => {
                const Icon = it.icon;
                return (
                  <NavLink
                    key={it.to}
                    to={it.to}
                    end={it.end}
                    className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}
                  >
                    <Icon size={16} />
                    <span>{it.label}</span>
                  </NavLink>
                );
              })}
            </div>
          ))}
        </nav>
        <div className="nav-foot">
          <div><span className="dot" aria-hidden="true" /><b>控制面已连接</b></div>
          <div>角色：{roleLabel(user?.role)} · {permissions.includes('*') ? '全部权限' : `${permissions.length} 项权限`}</div>
        </div>
      </aside>

      <div
        className={`mobile-overlay ${navOpen ? 'show' : ''}`}
        onClick={() => setNavOpen(false)}
        aria-hidden="true"
      />

      <div className="main">
        <header className="topbar">
          <button type="button" className="icon-btn menu-btn" aria-label="打开导航菜单" onClick={() => setNavOpen(true)}>
            <Menu size={19} />
          </button>
          <div className="crumb" aria-label="面包屑">
            <span>MicroOps</span>
            <span className="sep">/</span>
            <span>{crumb.group}</span>
            <span className="sep">/</span>
            <b>{crumb.label}</b>
          </div>
          <button type="button" className="top-search" onClick={() => setSearchOpen(true)} aria-label="打开全局搜索">
            <Search size={15} />
            <span>搜索主机、IP、角色…</span>
            <kbd>Ctrl K</kbd>
          </button>
          <div className="topbar-right">
            <button type="button" className="icon-btn search-mobile-btn" aria-label="搜索" onClick={() => setSearchOpen(true)}>
              <Search size={18} />
            </button>
            <span className="live-chip" title="当前页面数据来自 MicroOps 控制面实时接口"><i aria-hidden="true" />实时数据</span>
            <button type="button" className="icon-btn" aria-label={`告警中心，${bellCount} 条触发中告警`} onClick={() => navigate('/alerts')}>
              <BellRing size={18} />
              {bellCount > 0 ? <span className="badge">{bellCount > 99 ? '99+' : bellCount}</span> : null}
            </button>
            <div className="user-menu-wrap" ref={menuRef}>
              <button type="button" className="user-chip" onClick={() => setMenuOpen((v) => !v)} aria-haspopup="menu" aria-expanded={menuOpen}>
                <span className="avatar" aria-hidden="true">{initials}</span>
                <span className="u-name">{user?.display_name || user?.username} · {roleLabel(user?.role)}</span>
              </button>
              {menuOpen ? (
                <div className="user-menu" role="menu">
                  <div className="user-menu-head">
                    <b>{user?.display_name || user?.username}</b>
                    <span>@{user?.username} · {roleLabel(user?.role)}</span>
                    {user?.email ? <span>{user.email}</span> : null}
                  </div>
                  <button type="button" role="menuitem" onClick={() => { setMenuOpen(false); navigate('/settings?tab=account'); }}>
                    <UserRound size={15} /> 账号安全与修改密码
                  </button>
                  <button type="button" role="menuitem" className="danger-text" onClick={() => { void doLogout(); }} disabled={loggingOut}>
                    <LogOut size={15} /> {loggingOut ? '正在退出…' : '退出登录'}
                  </button>
                </div>
              ) : null}
            </div>
          </div>
        </header>

        <main className="view">
          <Outlet />
        </main>
      </div>

      <GlobalSearchModal open={searchOpen} onClose={() => setSearchOpen(false)} />
    </div>
  );
}
