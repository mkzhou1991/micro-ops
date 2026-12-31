import {
  useEffect,
  useState,
  type ButtonHTMLAttributes,
  type ReactNode,
} from 'react';
import { createPortal } from 'react-dom';
import {
  AlertTriangle,
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  Inbox,
  Loader2,
  RefreshCw,
  ShieldAlert,
  X,
} from 'lucide-react';
import { ApiError, errorMessage } from '../api/client';
import { useToast } from './Toast';

// ---------- PageHeader ----------

interface PageHeaderProps {
  title: string;
  description?: ReactNode;
  actions?: ReactNode;
  meta?: ReactNode;
  children?: ReactNode;
}

export function PageHeader({ title, description, actions, meta, children }: PageHeaderProps) {
  useEffect(() => {
    document.title = `${title} · MicroOps 微管`;
  }, [title]);
  return (
    <div className="view-head">
      <div style={{ minWidth: 0, flex: '1 1 420px' }}>
        {meta ? <div className="view-meta-line">{meta}</div> : null}
        <h1>{title}</h1>
        {description ? <p className="sub">{description}</p> : null}
        {children}
      </div>
      {actions ? <div className="meta page-actions">{actions}</div> : null}
    </div>
  );
}

// ---------- Pills ----------

export type PillTone = 'ok' | 'warn' | 'crit' | 'info' | 'violet' | 'neutral';

export function Pill({ tone = 'neutral', children, dot }: { tone?: PillTone; children: ReactNode; dot?: boolean }) {
  return (
    <span className={`pill ${tone}`}>
      {dot ? <i aria-hidden="true" /> : null}
      {children}
    </span>
  );
}

export function Tag({ tone = '', children }: { tone?: string; children: ReactNode }) {
  return <span className={`tag ${tone}`}>{children}</span>;
}

export function RiskBadge({ level }: { level?: string }) {
  const tone: PillTone = level === 'L3' ? 'crit' : level === 'L2' ? 'warn' : 'ok';
  return <Pill tone={tone}>{level || '—'}</Pill>;
}

// ---------- Buttons ----------

interface BtnProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'default' | 'primary' | 'danger' | 'ghost' | 'subtle';
  size?: 'xs' | 'sm' | 'md' | 'lg';
  loading?: boolean;
  icon?: ReactNode;
  danger?: boolean;
}

export function Btn({ variant = 'default', size = 'md', loading = false, icon, children, className = '', disabled, type = 'button', danger = false, ...rest }: BtnProps) {
  const cls = ['btn', variant !== 'default' ? variant : '', danger ? 'danger' : '', size === 'xs' ? 'xs' : size === 'sm' ? 'sm' : size === 'lg' ? 'lg' : '', className].filter(Boolean).join(' ');
  return (
    <button type={type} className={cls} disabled={disabled || loading} {...rest}>
      {loading ? <Loader2 size={14} className="spin" aria-hidden="true" /> : icon}
      {children}
    </button>
  );
}

export function CopyButton({ text, label = '复制', size = 'xs' }: { text: string; label?: string; size?: 'xs' | 'sm' }) {
  const toast = useToast();
  const [copied, setCopied] = useState(false);
  const onCopy = async () => {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', 'readonly');
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand('copy');
        document.body.removeChild(ta);
        if (!ok) throw new Error('copy failed');
      }
      setCopied(true);
      toast('ok', '已复制到剪贴板');
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      toast('error', '复制失败', '请手动选中文本后复制');
    }
  };
  return (
    <Btn size={size} icon={copied ? <Check size={13} /> : <Copy size={13} />} onClick={onCopy} aria-label={`${label}：${text.slice(0, 24)}`}>
      {copied ? '已复制' : label}
    </Btn>
  );
}

// ---------- States ----------

export function EmptyState({ icon, title, description, action }: { icon?: ReactNode; title: string; description?: ReactNode; action?: ReactNode }) {
  return (
    <div className="empty-state">
      <div className="empty-ic" aria-hidden="true">{icon ?? <Inbox size={22} />}</div>
      <b>{title}</b>
      {description ? <p>{description}</p> : null}
      {action ? <div className="empty-action">{action}</div> : null}
    </div>
  );
}

interface ErrorStateProps {
  error: unknown;
  onRetry?: () => void;
  title?: string;
  compact?: boolean;
}

export function ErrorState({ error, onRetry, title, compact = false }: ErrorStateProps) {
  const status = error instanceof ApiError ? error.status : 0;
  const code = error instanceof ApiError ? error.code : '';
  const forbidden = status === 403;
  const heading = title ?? (forbidden ? '没有访问权限' : status === 404 ? '资源不存在' : status === 0 ? '无法连接服务' : '加载失败');
  const hint = forbidden
    ? code === 'auth.forbidden'
      ? '当前账号为只读或缺少该资源所需权限。页面不会绕过服务端权限过滤，请联系管理员调整角色或主机分组范围。'
      : errorMessage(error)
    : errorMessage(error);
  return (
    <div className={`error-state ${compact ? 'compact' : ''}`} role="alert">
      <div className="error-ic" aria-hidden="true">{forbidden ? <ShieldAlert size={20} /> : <AlertTriangle size={20} />}</div>
      <div style={{ minWidth: 0, flex: 1 }}>
        <b>{heading}</b>
        <p>{hint}</p>
        {error instanceof ApiError && error.requestId ? <div className="small muted mono">请求 ID：{error.requestId}</div> : null}
        {onRetry ? (
          <div className="mt8">
            <Btn size="sm" icon={<RefreshCw size={13} />} onClick={onRetry}>重试</Btn>
          </div>
        ) : null}
      </div>
    </div>
  );
}

export function InlineError({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  return <ErrorState error={error} onRetry={onRetry} compact />;
}

export function Skeleton({ lines = 3, variant = 'lines' }: { lines?: number; variant?: 'lines' | 'cards' | 'table' | 'kpis' }) {
  if (variant === 'cards') {
    return (
      <div className="grid g3" aria-hidden="true">
        {Array.from({ length: lines }).map((_, i) => <div key={i} className="skeleton skeleton-card" />)}
      </div>
    );
  }
  if (variant === 'kpis') {
    return (
      <div className="kpi-grid" aria-hidden="true">
        {Array.from({ length: lines }).map((_, i) => <div key={i} className="skeleton skeleton-kpi" />)}
      </div>
    );
  }
  if (variant === 'table') {
    return (
      <div className="skeleton-table" aria-hidden="true">
        {Array.from({ length: lines }).map((_, i) => <div key={i} className="skeleton skeleton-row" />)}
      </div>
    );
  }
  return (
    <div className="skeleton-lines" aria-hidden="true">
      {Array.from({ length: lines }).map((_, i) => <div key={i} className="skeleton skeleton-line" style={{ width: `${70 + ((i * 13) % 28)}%` }} />)}
    </div>
  );
}

export function LoadingBlock({ label = '正在加载…' }: { label?: string }) {
  return (
    <div className="loading-block" role="status">
      <Loader2 size={16} className="spin" aria-hidden="true" />
      <span>{label}</span>
    </div>
  );
}

export function InlineNotice({ tone = 'blue', icon, children }: { tone?: 'blue' | 'amber' | 'red' | 'gray'; icon?: ReactNode; children: ReactNode }) {
  const cls = tone === 'amber' ? '' : tone;
  return (
    <div className={`warn-banner ${cls}`}>
      {icon ?? <AlertTriangle size={16} />}
      <div style={{ minWidth: 0, flex: 1 }}>{children}</div>
    </div>
  );
}

export function ReadOnlyBanner({ text }: { text?: string }) {
  return (
    <InlineNotice tone="gray" icon={<ShieldAlert size={16} />}>
      {text ?? '当前账号为只读成员：可以查看授权范围内的数据，写操作入口已隐藏或禁用。'}
    </InlineNotice>
  );
}

// ---------- Modal ----------

interface ModalProps {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  subtitle?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  width?: 'narrow' | 'normal' | 'wide' | 'xwide';
  closeDisabled?: boolean;
}

export function Modal({ open, onClose, title, subtitle, children, footer, width = 'normal', closeDisabled = false }: ModalProps) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !closeDisabled) onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose, closeDisabled]);
  if (!open) return null;
  const cls = width === 'narrow' ? 'narrow' : width === 'wide' ? 'wide' : width === 'xwide' ? 'wide xwide' : '';
  return createPortal(
    <div className="modal-backdrop" role="presentation" onMouseDown={(e) => { if (e.target === e.currentTarget && !closeDisabled) onClose(); }}>
      <div className={`modal ${cls}`} role="dialog" aria-modal="true">
        <div className="modal-head">
          <div style={{ minWidth: 0 }}>
            <h3>{title}</h3>
            {subtitle ? <div className="m-sub">{subtitle}</div> : null}
          </div>
          <button type="button" className="modal-close" aria-label="关闭" onClick={onClose} disabled={closeDisabled}>
            <X size={16} />
          </button>
        </div>
        <div className="modal-body">{children}</div>
        {footer ? <div className="modal-foot">{footer}</div> : null}
      </div>
    </div>,
    document.body,
  );
}

// ---------- Drawer ----------

interface DrawerProps {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  subtitle?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  width?: number;
}

export function Drawer({ open, onClose, title, subtitle, children, footer, width = 680 }: DrawerProps) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);
  if (!open) return null;
  return createPortal(
    <div className="drawer-backdrop" role="presentation" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <aside className="drawer" role="dialog" aria-modal="true" style={{ width: `min(${width}px, 100vw)` }}>
        <div className="drawer-head">
          <div style={{ minWidth: 0, flex: 1 }}>
            <h3>{title}</h3>
            {subtitle ? <div className="m-sub">{subtitle}</div> : null}
          </div>
          <button type="button" className="modal-close" aria-label="关闭抽屉" onClick={onClose}>
            <X size={16} />
          </button>
        </div>
        <div className="drawer-body">{children}</div>
        {footer ? <div className="drawer-foot">{footer}</div> : null}
      </aside>
    </div>,
    document.body,
  );
}

// ---------- ConfirmModal ----------

interface ConfirmModalProps {
  open: boolean;
  onClose: () => void;
  onConfirm: (reason: string) => void | Promise<void>;
  title: ReactNode;
  description?: ReactNode;
  children?: ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  busy?: boolean;
  reasonRequired?: boolean;
  reasonLabel?: string;
  reasonPlaceholder?: string;
  ackRequired?: boolean;
  ackLabel?: ReactNode;
  error?: string | null;
  width?: 'narrow' | 'normal' | 'wide';
  confirmDisabled?: boolean;
}

export function ConfirmModal({
  open,
  onClose,
  onConfirm,
  title,
  description,
  children,
  confirmLabel = '确认',
  cancelLabel = '取消',
  danger = false,
  busy = false,
  reasonRequired = true,
  reasonLabel = '操作原因（必填，将写入审计）',
  reasonPlaceholder = '请说明本次操作的背景与依据',
  ackRequired = true,
  ackLabel = '我已知悉上述风险，并确认继续执行',
  error,
  width = 'narrow',
  confirmDisabled = false,
}: ConfirmModalProps) {
  const [reason, setReason] = useState('');
  const [ack, setAck] = useState(false);
  useEffect(() => {
    if (open) {
      setReason('');
      setAck(false);
    }
  }, [open]);
  const blocked = busy || confirmDisabled || (reasonRequired && reason.trim().length === 0) || (ackRequired && !ack);
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={title}
      width={width}
      closeDisabled={busy}
      footer={(
        <>
          <span className="left-note">写操作会进入审计链路</span>
          <Btn onClick={onClose} disabled={busy}>{cancelLabel}</Btn>
          <Btn variant={danger ? 'danger' : 'primary'} loading={busy} disabled={blocked} onClick={() => { void onConfirm(reason.trim()); }}>{confirmLabel}</Btn>
        </>
      )}
    >
      {description ? <div className="confirm-desc">{description}</div> : null}
      {children}
      {error ? <div className="field-error mb12" role="alert">{error}</div> : null}
      {reasonRequired ? (
        <div className="field">
          <label htmlFor="confirm-reason">{reasonLabel}</label>
          <textarea
            id="confirm-reason"
            className="input"
            rows={2}
            maxLength={512}
            placeholder={reasonPlaceholder}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            disabled={busy}
          />
        </div>
      ) : null}
      {ackRequired ? (
        <label className="check-line" style={{ cursor: 'pointer' }}>
          <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} disabled={busy} style={{ accentColor: 'var(--primary)', width: 15, height: 15, marginTop: 2 }} />
          <span>{ackLabel}</span>
        </label>
      ) : null}
    </Modal>
  );
}

// ---------- Tabs / Segmented / Pagination ----------

export interface TabItem {
  key: string;
  label: ReactNode;
  count?: number;
}

export function Tabs({ items, value, onChange }: { items: TabItem[]; value: string; onChange: (key: string) => void }) {
  return (
    <div className="tabs" role="tablist">
      {items.map((it) => (
        <button
          key={it.key}
          type="button"
          role="tab"
          aria-selected={value === it.key}
          className={`tab ${value === it.key ? 'active' : ''}`}
          onClick={() => onChange(it.key)}
        >
          {it.label}
          {it.count !== undefined ? <span className="count">{it.count}</span> : null}
        </button>
      ))}
    </div>
  );
}

export function Segmented<T extends string>({ options, value, onChange, ariaLabel }: { options: { value: T; label: string }[]; value: T; onChange: (v: T) => void; ariaLabel?: string }) {
  return (
    <div className="seg" role="group" aria-label={ariaLabel}>
      {options.map((o) => (
        <button key={o.value} type="button" className={value === o.value ? 'active' : ''} aria-pressed={value === o.value} onClick={() => onChange(o.value)}>
          {o.label}
        </button>
      ))}
    </div>
  );
}

interface PaginationProps {
  page: number;
  pageSize: number;
  total: number;
  onChange: (page: number) => void;
  extra?: ReactNode;
}

export function Pagination({ page, pageSize, total, onChange, extra }: PaginationProps) {
  const pages = Math.max(1, Math.ceil(total / Math.max(1, pageSize)));
  if (total <= 0) return null;
  const nums: number[] = [];
  const start = Math.max(1, Math.min(page - 2, pages - 4));
  for (let p = start; p <= Math.min(pages, start + 4); p++) nums.push(p);
  return (
    <div className="pager">
      <span>
        共 <b>{total}</b> 条 · 每页 {pageSize} 条 · 第 {Math.min(page, pages)} / {pages} 页
        {extra ? <> · {extra}</> : null}
      </span>
      <div className="pages">
        <Btn size="sm" icon={<ChevronLeft size={14} />} disabled={page <= 1} onClick={() => onChange(page - 1)}>上一页</Btn>
        {nums.map((n) => (
          <button key={n} type="button" className={`btn sm ${n === page ? 'primary' : ''}`} aria-current={n === page ? 'page' : undefined} onClick={() => onChange(n)}>{n}</button>
        ))}
        <Btn size="sm" disabled={page >= pages} onClick={() => onChange(page + 1)}>下一页 <ChevronRight size={14} /></Btn>
      </div>
    </div>
  );
}

// ---------- DataTable ----------

export interface Column<T> {
  key: string;
  title: ReactNode;
  render: (row: T) => ReactNode;
  width?: number | string;
  align?: 'left' | 'right' | 'center';
  className?: string;
}

interface DataTableProps<T> {
  columns: Column<T>[];
  rows: T[] | undefined;
  rowKey: (row: T) => string;
  loading?: boolean;
  error?: unknown;
  onRetry?: () => void;
  empty?: ReactNode;
  onRowClick?: (row: T) => void;
  minWidth?: number;
  caption?: string;
}

export function DataTable<T>({ columns, rows, rowKey, loading, error, onRetry, empty, onRowClick, minWidth = 720, caption }: DataTableProps<T>) {
  if (error) return <ErrorState error={error} onRetry={onRetry} />;
  if (loading && !rows) return <div className="table-wrap"><Skeleton variant="table" lines={6} /></div>;
  if (!rows || rows.length === 0) {
    return <div className="table-wrap"><div style={{ padding: 8 }}>{empty ?? <EmptyState title="暂无数据" description="当前筛选条件下没有记录。" />}</div></div>;
  }
  return (
    <div className="table-wrap" aria-busy={loading ? 'true' : undefined}>
      <table className="table" style={{ minWidth }}>
        {caption ? <caption className="sr-only">{caption}</caption> : null}
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c.key} style={{ width: c.width, textAlign: c.align ?? 'left' }} className={c.className}>{c.title}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={rowKey(row)} className={onRowClick ? 'clickable' : undefined} onClick={onRowClick ? (e) => {
              const target = e.target as HTMLElement;
              if (target.closest('button, a, input, select, textarea, label')) return;
              onRowClick(row);
            } : undefined}>
              {columns.map((c) => (
                <td key={c.key} style={{ textAlign: c.align ?? 'left' }} className={c.className}>{c.render(row)}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// ---------- Small data display ----------

export function Meter({ value, tone, width = 74, showValue = true }: { value?: number | null; tone?: 'green' | 'blue' | 'amber' | 'red' | 'violet'; width?: number; showValue?: boolean }) {
  const has = value !== null && value !== undefined && !Number.isNaN(value);
  const pct = has ? Math.max(0, Math.min(100, value as number)) : 0;
  const autoTone = tone ?? (pct >= 90 ? 'red' : pct >= 80 ? 'amber' : 'green');
  return (
    <span className="meter-inline">
      <span style={{ width, display: 'inline-block' }}>
        <span className={`progress ${autoTone}`}><i style={{ width: has ? `${pct}%` : '0%' }} /></span>
      </span>
      {showValue ? <b className={`meter-val ${pct >= 90 ? 'tone-red' : pct >= 80 ? 'tone-amber' : ''}`}>{has ? `${Math.round(pct)}%` : '—'}</b> : null}
    </span>
  );
}

interface KpiCardProps {
  label: string;
  value: ReactNode;
  suffix?: ReactNode;
  note?: ReactNode;
  icon?: ReactNode;
  tone?: 'blue' | 'red' | 'amber' | 'green' | 'violet' | 'slate' | 'cyan';
  onClick?: () => void;
  to?: string;
}

export function KpiCard({ label, value, suffix, note, icon, tone = 'blue', onClick }: KpiCardProps) {
  const inner = (
    <>
      <div className={`kpi-ic ${tone}`} aria-hidden="true">{icon}</div>
      <div className="kpi-body">
        <div className="kpi-label">{label}</div>
        <div className="kpi-val">{value}{suffix ? <small> {suffix}</small> : null}</div>
        {note ? <div className="kpi-note">{note}</div> : null}
      </div>
    </>
  );
  if (onClick) {
    return (
      <button type="button" className="kpi kpi-click" onClick={onClick}>
        {inner}
      </button>
    );
  }
  return <div className="kpi">{inner}</div>;
}

export function KeyValue({ items }: { items: { label: ReactNode; value: ReactNode }[] }) {
  return (
    <dl className="kv">
      {items.map((it, i) => (
        <div key={i} style={{ display: 'contents' }}>
          <dt>{it.label}</dt>
          <dd>{it.value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function PrettyJson({ value, maxHeight = 320 }: { value: unknown; maxHeight?: number }) {
  let text: string;
  try {
    text = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
  } catch {
    text = String(value);
  }
  if (text === undefined) text = '—';
  return <pre className="code-block" style={{ maxHeight, overflow: 'auto', margin: 0 }}>{text}</pre>;
}

export function Time({ ts, relative = false }: { ts?: string | null; relative?: boolean }) {
  if (!ts) return <>—</>;
  if (relative) {
    const d = new Date(ts);
    if (Number.isNaN(d.getTime()) || d.getFullYear() <= 1) return <>—</>;
    return <span title={d.toLocaleString('zh-CN')}>{relativeLabel(d)}</span>;
  }
  const d = new Date(ts);
  if (Number.isNaN(d.getTime()) || d.getFullYear() <= 1) return <>—</>;
  return <span className="nowrap" title={d.toISOString()}>{d.toLocaleString('zh-CN', { hour12: false })}</span>;
}

function relativeLabel(d: Date): string {
  const s = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
  if (s < 10) return '刚刚';
  if (s < 60) return `${s} 秒前`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} 分钟前`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h} 小时前`;
  return `${Math.floor(h / 24)} 天前`;
}

export function Field({ label, required, hint, error, children, htmlFor }: { label: ReactNode; required?: boolean; hint?: ReactNode; error?: string | null; children: ReactNode; htmlFor?: string }) {
  return (
    <div className="field">
      <label htmlFor={htmlFor}>{label}{required ? <span className="req"> *</span> : null}</label>
      {children}
      {hint ? <div className="form-note">{hint}</div> : null}
      {error ? <div className="field-error">{error}</div> : null}
    </div>
  );
}

export function SelectField({ label, value, onChange, options, required, hint, placeholder }: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  options: { value: string; label: string }[];
  required?: boolean;
  hint?: ReactNode;
  placeholder?: string;
}) {
  return (
    <Field label={label} required={required} hint={hint}>
      <select className="input" value={value} onChange={(e) => onChange(e.target.value)}>
        {placeholder !== undefined ? <option value="">{placeholder}</option> : null}
        {options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
      </select>
    </Field>
  );
}

export function SubTabs({ items, value, onChange }: { items: { key: string; label: string }[]; value: string; onChange: (key: string) => void }) {
  return (
    <div className="seg" role="group">
      {items.map((it) => (
        <button key={it.key} type="button" className={value === it.key ? 'active' : ''} aria-pressed={value === it.key} onClick={() => onChange(it.key)}>
          {it.label}
        </button>
      ))}
    </div>
  );
}
