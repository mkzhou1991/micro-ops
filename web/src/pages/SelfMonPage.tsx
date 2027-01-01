import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock3,
  Cpu,
  Database,
  RefreshCw,
  Server,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { api, errorMessage } from '../api/client';
import type { SelfMonitoring, SystemHealth } from '../types';
import {
  fmtBytes,
  fmtDateTime,
  fmtDuration,
  fmtMs,
  fmtRelative,
} from '../lib/format';
import {
  Btn,
  EmptyState,
  ErrorState,
  KpiCard,
  PageHeader,
  Pill,
  PrettyJson,
  Skeleton,
} from '../components/ui';

function okPill(ok?: boolean): { label: string; tone: 'ok' | 'crit' | 'neutral' } {
  if (ok === true) return { label: '正常', tone: 'ok' };
  if (ok === false) return { label: '异常', tone: 'crit' };
  return { label: '未知', tone: 'neutral' };
}

function serviceMeta(status?: string): { tone: 'ok' | 'crit' | 'warn' | 'neutral'; label: string } {
  const s = (status ?? '').toLowerCase();
  if (['ok', 'up', 'healthy', 'running', 'ready', 'online'].includes(s)) return { tone: 'ok', label: status || '正常' };
  if (['down', 'error', 'failed', 'unhealthy', 'offline'].includes(s)) return { tone: 'crit', label: status || '异常' };
  if (['degraded', 'warn', 'warning', 'starting'].includes(s)) return { tone: 'warn', label: status || '降级' };
  return { tone: 'neutral', label: status || '未知' };
}

export default function SelfMonPage() {
  const selfQuery = useQuery({
    queryKey: ['system', 'self-monitoring'],
    queryFn: ({ signal }) => api.get<SelfMonitoring>('/system/self-monitoring', { signal }),
    refetchInterval: 15_000,
    retry: false,
  });
  const healthQuery = useQuery({
    queryKey: ['system', 'health'],
    queryFn: ({ signal }) => api.get<SystemHealth>('/system/health', { signal }),
    refetchInterval: 15_000,
    retry: false,
  });
  const data = selfQuery.data;

  if (selfQuery.error && !data) {
    return (
      <div>
        <PageHeader title="平台自监控" description="查看控制面、数据库、指标存储、备份与 CA 的健康状态。" />
        <ErrorState error={selfQuery.error} onRetry={() => { void selfQuery.refetch(); }} />
      </div>
    );
  }

  if (selfQuery.isLoading || !data) {
    return (
      <div>
        <PageHeader title="平台自监控" description="查看控制面、数据库、指标存储、备份与 CA 的健康状态。" />
        <Skeleton variant="kpis" lines={8} />
        <div className="mt16"><Skeleton variant="cards" lines={2} /></div>
      </div>
    );
  }

  const db = data.database;
  const vm = data.metrics_store ?? data.victoriametrics;
  const metricsBackendLabel = (vm as { backend?: string } | undefined)?.backend === 'prometheus'
    ? 'Prometheus'
    : (vm as { backend?: string } | undefined)?.backend === 'victoriametrics'
      ? 'VictoriaMetrics'
      : '指标存储';
  const backup = data.backup;
  const ca = data.ca;
  const services = data.services ?? [];
  const errors = data.recent_errors ?? [];
  const dbPill = okPill(db?.ok);
  const vmPill = okPill(vm?.ok);
  const servicesUnhealthy = services.filter((s) => !['ok', 'up', 'healthy', 'running', 'ready', 'online', 'success', 'succeeded'].includes((s.status ?? '').toLowerCase())).length;

  const healthRows: { key: string; icon: React.ReactNode; title: string; ok?: boolean; note: React.ReactNode; extra?: React.ReactNode }[] = [
    {
      key: 'db',
      icon: <Database size={16} />,
      title: 'PostgreSQL 数据库',
      ok: db?.ok,
      note: db ? `探活延迟 ${db.latency_ms !== undefined ? fmtMs(db.latency_ms) : '—'}` : '后端未返回数据库状态',
      extra: <Pill tone={dbPill.tone} dot>{dbPill.label}</Pill>,
    },
    {
      key: 'vm',
      icon: <Activity size={16} />,
      title: `${metricsBackendLabel} 指标存储`,
      ok: vm?.ok,
      note: (
        <span>
          {data.metrics_retention_days ? `指标保留 ${data.metrics_retention_days} 天` : '长期指标存储'}
          {data.alert_retention_days ? ` · 告警保留 ${data.alert_retention_days} 天` : ''}
          {data.ingest?.scrapes_total !== undefined ? ` · 抓取 ${data.ingest.scrapes_total} 次（失败 ${data.ingest.scrapes_failed ?? 0}）` : ''}
        </span>
      ),
      extra: <Pill tone={vmPill.tone} dot>{vmPill.label}</Pill>,
    },
    {
      key: 'backup',
      icon: <ShieldCheck size={16} />,
      title: '平台备份',
      ok: backup?.last_status === 'succeeded' || backup?.last_status === 'success' || backup?.last_status === 'ok' ? true : backup?.last_status === 'failed' ? false : undefined,
      note: backup ? (
        <span>
          最近状态 <b>{backup.last_status || '未知'}</b> · 最近成功 {fmtDateTime(backup.last_success_at)}{backup.last_success_at ? `（${fmtRelative(backup.last_success_at)}）` : ''} · 大小 {fmtBytes(backup.last_size_bytes)}
        </span>
      ) : '后端未返回备份状态',
      extra: <Link to="/backup" className="btn xs">备份与恢复</Link>,
    },
    {
      key: 'ca',
      icon: <ShieldCheck size={16} />,
      title: '平台 CA 证书',
      ok: ca?.not_after ? new Date(ca.not_after).getTime() > Date.now() : undefined,
      note: ca ? (
        <span>
          指纹 <span className="mono breakable small">{ca.fingerprint || '—'}</span> · 到期 {fmtDateTime(ca.not_after)}
        </span>
      ) : '后端未返回 CA 信息',
      extra: ca?.not_after ? <Pill tone={new Date(ca.not_after).getTime() > Date.now() ? 'ok' : 'crit'} dot>{fmtRelative(ca.not_after)}到期</Pill> : null,
    },
  ];

  return (
    <div>
      <PageHeader
        title="平台自监控"
        description="查看 MicroOps 控制面自身的运行状态：进程、数据库、指标存储、任务队列、Agent 连接、备份与 CA。每 15 秒自动刷新，只读展示。"
        meta={(
          <>
            <span className="tag blue">治理 · 只读</span>
            <span className="pid">GET /system/self-monitoring · GET /system/health</span>
            {data.version ? <span className="tag mono">v{data.version}</span> : null}
          </>
        )}
        actions={(
          <Btn icon={<RefreshCw size={14} />} loading={selfQuery.isFetching || healthQuery.isFetching} onClick={() => { void selfQuery.refetch(); void healthQuery.refetch(); }}>立即刷新</Btn>
        )}
      />

      {selfQuery.error ? <ErrorState error={selfQuery.error} onRetry={() => { void selfQuery.refetch(); }} compact /> : null}

      <div className="kpi-grid cols4">
        <KpiCard label="控制面运行时长" value={fmtDuration(data.uptime_seconds)} tone="blue" icon={<Clock3 size={18} />} note={data.version ? `版本 v${data.version}` : '版本未知'} />
        <KpiCard label="在线 Agent" value={`${data.agents_online ?? '—'}`} suffix={`/ ${data.hosts_total ?? '—'}`} tone="green" icon={<Server size={18} />} note="在线 Agent / 全部纳管主机" />
        <KpiCard label="指标抓取间隔" value={data.scrape_interval_seconds !== undefined ? `${data.scrape_interval_seconds} 秒` : '—'} tone="cyan" icon={<Activity size={18} />} note="控制面向在线 Agent 采集指标的周期" />
        <KpiCard label="任务队列" value={`${data.jobs_queued ?? 0} 排队 · ${data.jobs_active ?? 0} 执行中`} tone={(data.jobs_queued ?? 0) + (data.jobs_active ?? 0) > 0 ? 'amber' : 'green'} icon={<Cpu size={18} />} note={<span>查看 <Link to="/jobs">任务中心</Link></span>} onClick={undefined} />
        <KpiCard label="活跃告警" value={String(data.alerts_active ?? 0)} tone={(data.alerts_active ?? 0) > 0 ? 'amber' : 'green'} icon={<AlertTriangle size={18} />} note={<span>查看 <Link to="/alerts">告警中心</Link></span>} />
        <KpiCard label="数据库" value={dbPill.label} tone={dbPill.tone === 'ok' ? 'green' : dbPill.tone === 'crit' ? 'red' : 'slate'} icon={<Database size={18} />} note={db?.latency_ms !== undefined ? `探活延迟 ${fmtMs(db.latency_ms)}` : '未返回延迟'} />
        <KpiCard label={`${metricsBackendLabel} 指标存储`} value={vmPill.label} tone={vmPill.tone === 'ok' ? 'green' : vmPill.tone === 'crit' ? 'red' : 'slate'} icon={<Activity size={18} />} note={data.metrics_retention_days ? `指标保留 ${data.metrics_retention_days} 天${data.alert_retention_days ? ` · 告警保留 ${data.alert_retention_days} 天` : ''}` : '后端未返回保留周期'} />
        <KpiCard label="服务健康" value={servicesUnhealthy === 0 && services.length > 0 ? '全部正常' : services.length === 0 ? '未上报' : `${servicesUnhealthy} 项异常`} tone={servicesUnhealthy > 0 ? 'red' : services.length > 0 ? 'green' : 'slate'} icon={<ShieldCheck size={18} />} note={services.length > 0 ? `共 ${services.length} 项组件` : '后端未返回 services 列表'} />
      </div>

      <div className="two-col">
        <div className="stack-md">
          <div className="panel-card">
            <h3>依赖与关键组件健康</h3>
            <div>
              {healthRows.map((row) => (
                <div key={row.key} className="switch-row" style={{ alignItems: 'flex-start' }}>
                  <div style={{ display: 'flex', gap: 9, alignItems: 'flex-start', minWidth: 0, flex: 1 }}>
                    <span className={`feat-ic ${row.ok === false ? 'rose' : row.ok === true ? 'green' : 'slate'}`} style={{ width: 30, height: 30 }}>{row.icon}</span>
                    <div style={{ minWidth: 0 }}>
                      <div className="sr-t">{row.title}</div>
                      <div className="sr-d" style={{ overflowWrap: 'anywhere' }}>{row.note}</div>
                    </div>
                  </div>
                  <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap', justifyContent: 'flex-end' }}>{row.extra}</div>
                </div>
              ))}
            </div>
          </div>

          <div className="panel-card">
            <div className="row between wrap" style={{ marginBottom: 8 }}>
              <div>
                <h3 style={{ margin: 0 }}>服务组件列表</h3>
                <div className="form-note">来自 self-monitoring.services；status 字段由后端定义，页面按常见健康值着色。</div>
              </div>
              <span className="small muted">{services.length} 个组件</span>
            </div>
            {services.length === 0 ? (
              <div className="empty-inline">后端尚未返回服务组件列表。控制面的数据库、指标存储等状态请参考上方健康项。</div>
            ) : (
              <div className="table-wrap inside">
                <table className="table" style={{ minWidth: 620 }}>
                  <thead><tr><th>组件</th><th>状态</th><th>详情</th><th>延迟</th></tr></thead>
                  <tbody>
                    {services.map((s, i) => {
                      const m = serviceMeta(s.status);
                      const rec = s as unknown as Record<string, unknown>;
                      const latency = typeof rec.latency_ms === 'number' ? fmtMs(rec.latency_ms) : '—';
                      const detail = s.detail || s.message || (typeof rec.error === 'string' ? rec.error : '') || '—';
                      return (
                        <tr key={`${s.name || i}`}>
                          <td><span className="strong">{s.name || `组件 ${i + 1}`}</span></td>
                          <td><Pill tone={m.tone} dot>{m.label}</Pill></td>
                          <td><span className="small breakable">{detail}</span></td>
                          <td className="nowrap small">{latency}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>

        <div className="side-stack">
          <div className="panel-card">
            <div className="row between wrap" style={{ marginBottom: 8 }}>
              <h3 style={{ margin: 0 }}>最近错误</h3>
              <span className="small muted">{errors.length > 0 ? `${errors.length} 条` : ''}</span>
            </div>
            {errors.length === 0 ? (
              <div className="empty-inline" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 6 }}>
                <CheckCircle2 size={15} style={{ color: '#059669' }} /> 最近没有记录到平台错误。
              </div>
            ) : (
              errors.map((e, i) => {
                const rec = e as unknown as Record<string, unknown>;
                const ts = typeof rec.ts === 'string' ? rec.ts : typeof rec.time === 'string' ? rec.time : '';
                const comp = typeof rec.component === 'string' ? rec.component : typeof rec.source === 'string' ? rec.source : '';
                const msg = typeof rec.message === 'string' ? rec.message : typeof rec.error === 'string' ? rec.error : JSON.stringify(e);
                return (
                  <div key={i} className="notice-row">
                    <XCircle size={15} style={{ color: '#dc2626', flex: 'none', marginTop: 2 }} />
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <div style={{ fontWeight: 600 }}>{msg}</div>
                      <div className="cell-sub">{comp ? <span className="tag">{comp}</span> : null} {ts ? <span>{fmtDateTime(ts)} · {fmtRelative(ts)}</span> : null}</div>
                    </div>
                  </div>
                );
              })
            )}
          </div>

          <div className="panel-card">
            <h3>进程健康探针 <span className="small muted" style={{ fontWeight: 400 }}>· GET /system/health</span></h3>
            {healthQuery.error ? (
              <ErrorState error={healthQuery.error} onRetry={() => { void healthQuery.refetch(); }} compact />
            ) : healthQuery.isLoading ? (
              <Skeleton lines={3} />
            ) : healthQuery.data ? (
              <PrettyJson value={healthQuery.data} maxHeight={220} />
            ) : (
              <EmptyState title="没有健康响应" description="后端返回了空的健康检查响应。" />
            )}
            <div className="form-note mt8">/system/health 与 /readyz 类似，用于确认控制面进程与依赖是否就绪；字段以后端返回为准。</div>
          </div>

          <div className="panel-card">
            <h3>运维提示</h3>
            <ul className="help-list">
              <li>在线 Agent 数小于主机总数时，请检查目标主机 Agent 进程、网络连通性与证书状态。</li>
              <li>数据库或指标存储异常时，指标趋势、拓扑与部分查询可能不可用，但审计与认证仍以数据库为准。</li>
              <li>平台自监控不提供「重启服务」「清理数据」「升级组件」等危险入口。</li>
              <li>CA 证书临近到期需由部署侧按流程轮换；当前页面只读展示。</li>
            </ul>
          </div>
        </div>
      </div>

      <div className="footnote">
        数据来源：GET /system/self-monitoring 与 GET /system/health，每 15 秒自动刷新。若接口返回错误，页面会保留最后一次成功数据并显示错误提示：{errorMessage(selfQuery.error) || '无'}。
      </div>
    </div>
  );
}
