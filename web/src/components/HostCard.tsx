import { Link } from 'react-router-dom';
import { AlertTriangle, Server } from 'lucide-react';
import type { Host } from '../types';
import { fmtRelative, hostStatusMeta } from '../lib/format';
import { Pill } from './ui';

export default function HostCard({ host }: { host: Host }) {
  const meta = hostStatusMeta(host.status, host.maintenance_until);
  const offline = host.status === 'offline' || host.status === 'revoked' || host.status === 'rejected';
  const hasCrit = host.alert_critical > 0;
  const hasWarn = host.alert_warning > 0;
  const reasons = host.risk_reasons ?? [];
  const tone = offline || hasCrit ? 'danger' : hasWarn || reasons.length > 0 ? 'warn' : 'ok';
  const maintenance = host.maintenance_until && new Date(host.maintenance_until).getTime() > Date.now();

  return (
    <Link to={`/hosts/${encodeURIComponent(host.id)}`} className={`host-card ${offline ? 'offline' : ''}`} aria-label={`查看主机 ${host.display_name || host.name}`}>
      <div className="h-top">
        <div style={{ minWidth: 0 }}>
          <div className="h-name">
            <Server size={15} aria-hidden="true" />
            <span className="ellipsis">{host.display_name || host.name}</span>
          </div>
          <div className="h-role">
            <span>{host.role || '未设置角色'}</span>
            <span>·</span>
            <span>{host.group_name || '未分组'} / {host.env || '—'}</span>
          </div>
        </div>
        <Pill tone={meta.tone} dot>{meta.label}</Pill>
      </div>

      {host.status === 'pending' ? (
        <div className="attn-reason" style={{ background: '#fffbeb', borderColor: '#fde68a', color: '#92400e' }}>
          <AlertTriangle size={13} aria-hidden="true" />
          <span>等待管理员批准接入</span>
        </div>
      ) : reasons.length > 0 ? (
        <div className="attn-reason" style={tone === 'warn' ? { background: '#fffbeb', borderColor: '#fde68a', color: '#92400e' } : undefined}>
          <AlertTriangle size={13} aria-hidden="true" />
          <span className="line-clamp-2">{reasons.join(' · ')}</span>
        </div>
      ) : null}

      <div className="h-metrics">
        {([
          ['CPU', host.cpu_percent],
          ['内存', host.memory_percent],
          ['磁盘', host.disk_percent],
        ] as [string, number | null][]).map(([label, value]) => {
          const pct = value === null || value === undefined ? null : Math.max(0, Math.min(100, value));
          const tone = pct === null ? '' : pct >= 90 ? 'red' : pct >= 80 ? 'amber' : 'green';
          return (
            <div className="hm" key={label}>
              <span>{label}</span>
              <span className={`progress ${tone}`}><i style={{ width: `${pct ?? 0}%` }} /></span>
              <b>{pct === null ? '—' : `${Math.round(pct)}%`}</b>
            </div>
          );
        })}
      </div>

      <div className="h-foot">
        <span className="nowrap">心跳 {fmtRelative(host.last_heartbeat_at || host.last_seen_at)}</span>
        <span className="row" style={{ gap: 5 }}>
          {hasCrit ? <span className="mini-alert">严重 {host.alert_critical}</span> : null}
          {hasWarn ? <span className="tag amber">警告 {host.alert_warning}</span> : null}
          {maintenance ? <span className="tag">维护中</span> : null}
          {!hasCrit && !hasWarn && !maintenance && host.status === 'online' ? <span className="signal good"><i />正常</span> : null}
        </span>
      </div>
    </Link>
  );
}
