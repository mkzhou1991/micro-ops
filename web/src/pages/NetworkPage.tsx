import { useEffect, useMemo, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowRight,
  Clock3,
  Pause,
  Play,
  Plus,
  RefreshCw,
  ShieldAlert,
  Trash2,
  Waypoints,
} from 'lucide-react';
import { api, buildQuery, errorMessage } from '../api/client';
import type {
  AclGroup,
  FlowItem,
  FlowListResponse,
  Host,
  HostDetail,
  InterfaceItem,
  NetworkEdge,
  NetworkNode,
  Paginated,
  PortItem,
  TopologyResponse,
  TrafficResponse,
} from '../types';
import {
  fmtBps,
  fmtBytes,
  fmtDateTime,
  fmtNumber,
  fmtPctOrDash,
  fmtPercent,
  fmtRelative,
  hostStatusMeta,
} from '../lib/format';
import { useAuth } from '../hooks/useAuth';
import {
  Btn,
  ConfirmModal,
  DataTable,
  Drawer,
  EmptyState,
  ErrorState,
  Field,
  KpiCard,
  PageHeader,
  Pill,
  Segmented,
  Skeleton,
  Tabs,
  type Column,
} from '../components/ui';
import TopologyGraph, { edgeKey } from '../components/TopologyGraph';
import ActionPreviewModal from '../components/ActionPreviewModal';
import { useToast } from '../components/Toast';

type NetTab = 'topology' | 'flows' | 'traffic' | 'ports';
const TAB_KEYS: NetTab[] = ['topology', 'flows', 'traffic', 'ports'];
const TABS = [
  { key: 'topology', label: '实时流量拓扑' },
  { key: 'flows', label: '实时访问会话' },
  { key: 'traffic', label: '流量趋势图' },
  { key: 'ports', label: '端口与访问策略' },
];
type Range = '1h' | '6h' | '24h' | '7d';
type Direction = 'all' | 'in' | 'out' | 'loop';

const DIRECTION_LABEL: Record<string, string> = { in: '入站', out: '出站', loop: '本机' };

function useHostOptions(enabled: boolean) {
  return useQuery({
    queryKey: ['network', 'host-options'],
    queryFn: ({ signal }) => api.get<Paginated<Host>>(`/hosts${buildQuery({ tab: 'approved', page_size: 100, page: 1 })}`, { signal }),
    enabled,
    staleTime: 60_000,
    retry: false,
  });
}

function hostName(options: Host[] | undefined, id: string): string {
  const h = options?.find((x) => x.id === id);
  return h ? h.name : id;
}

// ======================= Topology =======================

function TopologyTab() {
  const navigate = useNavigate();
  const [paused, setPaused] = useState(false);
  const [selectedEdge, setSelectedEdge] = useState<NetworkEdge | null>(null);

  const q = useQuery({
    queryKey: ['network', 'topology'],
    queryFn: ({ signal }) => api.get<TopologyResponse>('/network/topology', { signal }),
    refetchInterval: (query) => {
      if (paused) return false;
      const d = query.state.data as TopologyResponse | undefined;
      return Math.max(2000, d?.refresh_ms ?? 2000);
    },
  });

  const edgeFlowsQuery = useQuery({
    queryKey: ['network', 'flows', 'edge', selectedEdge ? edgeKey(selectedEdge) : ''],
    queryFn: ({ signal }) => api.get<FlowListResponse>(`/network/flows${buildQuery({
      src_host_id: selectedEdge?.src_host_id,
      dst_host_id: selectedEdge?.dst_host_id,
      limit: 100,
    })}`, { signal }),
    enabled: !!selectedEdge,
    retry: false,
  });

  if (q.error) return <ErrorState error={q.error} onRetry={() => { void q.refetch(); }} />;
  if (q.isLoading) return <Skeleton variant="cards" lines={2} />;
  const data = q.data;
  if (!data) return <EmptyState title="暂无拓扑数据" description="后端未返回网络拓扑，请稍后重试。" />;

  const nodes = data.nodes ?? [];
  const edges = data.edges ?? [];
  const online = nodes.filter((n) => n.status === 'online').length;
  const totalRate = edges.reduce((sum, e) => sum + (Number(e.rate_bps) || 0), 0);
  const totalConns = edges.reduce((sum, e) => sum + (Number(e.connections) || 0), 0);
  const riskEdges = edges.filter((e) => (e.threat_ids && e.threat_ids.length > 0) || /malicious|block|deny|drop|suspicious/i.test(e.verdict ?? '')).length;
  const refreshMs = Math.max(2000, data.refresh_ms ?? 2000);
  const edgeFlows: FlowItem[] = edgeFlowsQuery.data?.flows ?? [];

  return (
    <div className="stack-md">
      <div className="warn-banner blue" style={{ marginBottom: 0 }}>
        <Waypoints size={16} />
        <div>
          仅展示被管主机之间的实时流量。节点与连线可点击：点击节点进入该主机「网络与端口」，点击连线或下方流向行查看该主机的相关会话明细。连线粗细表示实时速率，判定以服务端返回为准。
        </div>
      </div>

      <div className="kpi-grid cols4" style={{ marginBottom: 0 }}>
        <KpiCard label="拓扑节点" value={fmtNumber(nodes.length)} suffix="台" tone="blue" icon={<Waypoints size={18} />} note={<>在线 <b>{online}</b> · 非在线 <b>{nodes.length - online}</b></>} />
        <KpiCard label="主机间实时速率" value={fmtBps(totalRate)} tone="cyan" icon={<ArrowRight size={18} />} note={`${edges.length} 条主机间流向`} />
        <KpiCard label="活跃连接（按边聚合）" value={fmtNumber(totalConns)} tone="green" icon={<Waypoints size={18} />} note="同一连接在两端可能各计一次" />
        <KpiCard label="关联威胁或可疑流向" value={fmtNumber(riskEdges)} tone={riskEdges > 0 ? 'red' : 'green'} icon={<ShieldAlert size={18} />} note="判定字段来自后端，仅展示不处置" />
      </div>

      <div className="panel-card">
        <div className="row between wrap" style={{ marginBottom: 8 }}>
          <div>
            <h3 style={{ margin: 0 }}>主机间实时流量拓扑 · A → B</h3>
            <div className="form-note">采样时间 {fmtDateTime(data.sampled_at)} · 每 {Math.round(refreshMs / 1000)} 秒自动刷新{paused ? '（已暂停）' : ''}{q.isFetching && !paused ? ' · 正在刷新…' : ''}</div>
          </div>
          <div className="row">
            <Btn size="sm" icon={paused ? <Play size={13} /> : <Pause size={13} />} onClick={() => setPaused((v) => !v)}>{paused ? '继续刷新' : '暂停刷新'}</Btn>
            <Btn size="sm" icon={<RefreshCw size={13} />} loading={q.isFetching} onClick={() => { void q.refetch(); }}>立即刷新</Btn>
          </div>
        </div>
        <div className="topology-legend mb8">
          <span><i />普通主机间流量</span>
          <span><i className="amber" />可疑判定</span>
          <span><i className="red" />关联威胁 / 拦截判定</span>
          <span>箭头方向 = 真实连接发起方 → 接收方（以接口返回为准）</span>
        </div>
        <TopologyGraph
          nodes={nodes}
          edges={edges}
          selectedEdgeKey={selectedEdge ? edgeKey(selectedEdge) : null}
          onNodeClick={(n: NetworkNode) => navigate(`/hosts/${encodeURIComponent(n.id)}?tab=network`)}
          onEdgeClick={(e) => setSelectedEdge(e)}
        />
        {edges.length === 0 && nodes.length > 0 ? (
          <div className="empty-inline mt12">当前没有主机间实时流量边。主机产生跨主机会话后，连线会出现在拓扑中。</div>
        ) : null}
      </div>

      <div className="panel-card">
        <div className="row between wrap" style={{ marginBottom: 8 }}>
          <div>
            <h3 style={{ margin: 0 }}>主机间流向明细</h3>
            <div className="form-note">共 {edges.length} 条流向，点击任意行打开与拓扑连线相同的抽屉查看实时会话。</div>
          </div>
        </div>
        {edges.length === 0 ? (
          <div className="empty-inline">暂无主机间流向记录。</div>
        ) : (
          <div className="table-wrap inside">
            <table className="table" style={{ minWidth: 980 }}>
              <thead><tr><th>发起方 → 接收方</th><th>实时速率</th><th>连接数</th><th>数据包 / 字节</th><th>进程</th><th>判定</th><th>关联威胁</th></tr></thead>
              <tbody>
                {edges.map((e) => {
                  const key = edgeKey(e);
                  const active = selectedEdge && edgeKey(selectedEdge) === key;
                  return (
                    <tr key={key} className="clickable" onClick={() => setSelectedEdge(e)}>
                      <td><span className="strong">{e.src_name || e.src_host_id}</span> <span className="muted">→</span> <span className="strong">{e.dst_name || e.dst_host_id}</span><div className="cell-sub mono">{e.src_host_id} → {e.dst_host_id}</div></td>
                      <td className="mono nowrap">{fmtBps(e.rate_bps)}</td>
                      <td>{fmtNumber(e.connections)}</td>
                      <td className="small nowrap">{e.packets !== undefined ? `${fmtNumber(e.packets)} 包` : '—'}{e.bytes !== undefined ? ` / ${fmtBytes(e.bytes)}` : ''}</td>
                      <td><span className="small">{Array.isArray(e.processes) ? e.processes.join(', ') : (e.processes || '—')}</span></td>
                      <td><span className="pill-row">{e.verdict ? <Pill tone={/malicious|block|deny|drop/i.test(e.verdict) ? 'crit' : /suspicious/i.test(e.verdict) ? 'warn' : 'neutral'}>{e.verdict}</Pill> : <span className="muted">—</span>}</span></td>
                      <td>{e.threat_ids && e.threat_ids.length > 0 ? <span className="pill-row">{e.threat_ids.slice(0, 3).map((t) => <span key={t} className="tag" style={{ color: '#b91c1c', background: '#fef2f2' }}>{t}</span>)}</span> : <span className="muted">—</span>}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <Drawer
        open={!!selectedEdge}
        onClose={() => setSelectedEdge(null)}
        title={selectedEdge ? `${selectedEdge.src_name || selectedEdge.src_host_id} → ${selectedEdge.dst_name || selectedEdge.dst_host_id}` : ''}
        subtitle={selectedEdge ? `主机间流向 · ${fmtBps(selectedEdge.rate_bps)} · ${selectedEdge.connections} 个连接` : undefined}
        width={760}
        footer={(
          <>
            {selectedEdge ? (
              <>
                <Btn size="sm" onClick={() => navigate(`/hosts/${encodeURIComponent(selectedEdge.src_host_id)}?tab=network`)}>查看源主机</Btn>
                <Btn size="sm" onClick={() => navigate(`/hosts/${encodeURIComponent(selectedEdge.dst_host_id)}?tab=network`)}>查看目的主机</Btn>
              </>
            ) : null}
            <Btn variant="primary" onClick={() => setSelectedEdge(null)}>关闭</Btn>
          </>
        )}
      >
        {selectedEdge ? (
          <>
            <div className="info-grid mb12">
              <div className="info-tile"><div className="it-l">实时速率</div><div className="it-v mono">{fmtBps(selectedEdge.rate_bps)}</div></div>
              <div className="info-tile"><div className="it-l">连接数</div><div className="it-v">{fmtNumber(selectedEdge.connections)}</div></div>
              <div className="info-tile"><div className="it-l">数据包 / 字节</div><div className="it-v">{selectedEdge.packets !== undefined ? fmtNumber(selectedEdge.packets) : '—'} / {fmtBytes(selectedEdge.bytes)}</div></div>
              <div className="info-tile"><div className="it-l">判定</div><div className="it-v">{selectedEdge.verdict || '—'}</div></div>
              <div className="info-tile"><div className="it-l">进程</div><div className="it-v">{Array.isArray(selectedEdge.processes) ? selectedEdge.processes.join(', ') || '—' : (selectedEdge.processes || '—')}</div></div>
              <div className="info-tile"><div className="it-l">关联威胁</div><div className="it-v">{(selectedEdge.threat_ids ?? []).length > 0 ? (selectedEdge.threat_ids ?? []).join(', ') : '无'}</div></div>
            </div>
            <div className="drawer-section">
              <h4><Clock3 size={15} /> 实时会话明细 <span className="small muted" style={{ fontWeight: 400 }}>（GET /network/flows?src_host_id=&amp;dst_host_id=）</span></h4>
              {edgeFlowsQuery.error ? (
                <ErrorState error={edgeFlowsQuery.error} onRetry={() => { void edgeFlowsQuery.refetch(); }} compact />
              ) : edgeFlowsQuery.isLoading ? (
                <Skeleton variant="table" lines={4} />
              ) : edgeFlows.length === 0 ? (
                <div className="empty-inline">接口未返回该流向的会话明细。可能是实时会话已结束，或采样窗口内没有匹配记录。</div>
              ) : (
                <div className="table-wrap inside">
                  <table className="table" style={{ minWidth: 680 }}>
                    <thead><tr><th>主机</th><th>方向</th><th>源 → 目的</th><th>协议</th><th>进程 / 服务</th><th>速率</th><th>判定</th></tr></thead>
                    <tbody>
                      {edgeFlows.map((f) => (
                        <tr key={f.id}>
                          <td><div className="strong">{f.host_name || f.host_id}</div></td>
                          <td><span className="tag blue">{DIRECTION_LABEL[f.direction] ?? f.direction}</span></td>
                          <td className="mono small">{f.src_ip}:{f.src_port}<div className="cell-sub">→ {f.dst_ip}:{f.dst_port}</div></td>
                          <td><span className="mono">{f.proto}</span><div className="cell-sub">{f.state}</div></td>
                          <td><div>{f.process_name || '—'}</div><div className="cell-sub">{f.pid ? `PID ${f.pid}` : ''}{f.service ? ` · ${f.service}` : ''}</div></td>
                          <td className="mono nowrap">{fmtBps(f.rate_bps)}</td>
                          <td><span className="pill-row">{f.intel_hit ? <span className="tag amber">情报命中</span> : null}<span className="tag">{f.verdict || '—'}</span></span></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              {edgeFlowsQuery.data?.sampled_at ? <div className="form-note mt8">会话采样时间 {fmtDateTime(edgeFlowsQuery.data.sampled_at)} · 不含载荷 / PCAP</div> : null}
            </div>
            <div className="form-note">抽屉内容只读，不提供封禁、隔离或断开连接入口。</div>
          </>
        ) : null}
      </Drawer>
    </div>
  );
}

// ======================= Live flows =======================

function FlowsTab({ initialHostId }: { initialHostId: string }) {
  const navigate = useNavigate();
  const { can } = useAuth();
  const allowed = can('network.flows.read');
  const [hostId, setHostId] = useState(initialHostId);
  const [direction, setDirection] = useState<Direction>('all');
  const [limit, setLimit] = useState('100');
  const [paused, setPaused] = useState(false);
  const hostsQuery = useHostOptions(can('hosts.read'));

  useEffect(() => { setHostId(initialHostId); }, [initialHostId]);

  const q = useQuery({
    queryKey: ['network', 'flows', { hostId, direction, limit }],
    queryFn: ({ signal }) => api.get<FlowListResponse>(`/network/flows${buildQuery({
      host_id: hostId || undefined,
      direction: direction === 'all' ? undefined : direction,
      limit: Number(limit),
    })}`, { signal }),
    enabled: allowed,
    retry: false,
    refetchInterval: (query) => {
      if (paused || !allowed) return false;
      const d = query.state.data as FlowListResponse | undefined;
      return Math.max(2000, d?.refresh_ms ?? 2000);
    },
  });

  const flows = q.data?.flows ?? [];
  const refreshMs = Math.max(2000, q.data?.refresh_ms ?? 2000);

  if (!allowed) {
    return <ErrorState error={new Error('当前账号缺少 network.flows.read 权限，无法查看实时访问会话明细。')} title="没有访问权限" />;
  }

  return (
    <div className="stack-md">
      <div className="card">
        <div className="card-body" style={{ paddingTop: 14 }}>
          <div className="dash-tools" style={{ marginBottom: 0 }}>
            <div>
              <label className="small muted" htmlFor="flow-host" style={{ marginRight: 6 }}>主机</label>
              <select id="flow-host" className="input" style={{ width: 200, display: 'inline-block' }} value={hostId} onChange={(e) => setHostId(e.target.value)}>
                <option value="">全部主机</option>
                {(hostsQuery.data?.items ?? []).map((h) => <option key={h.id} value={h.id}>{h.name}{h.status !== 'online' ? `（${hostStatusMeta(h.status).label}）` : ''}</option>)}
              </select>
            </div>
            <div>
              <label className="small muted" htmlFor="flow-dir" style={{ marginRight: 6 }}>方向</label>
              <select id="flow-dir" className="input" style={{ width: 130, display: 'inline-block' }} value={direction} onChange={(e) => setDirection(e.target.value as Direction)}>
                <option value="all">全部方向</option>
                <option value="in">入站</option>
                <option value="out">出站</option>
                <option value="loop">本机</option>
              </select>
            </div>
            <div>
              <label className="small muted" htmlFor="flow-limit" style={{ marginRight: 6 }}>条数</label>
              <select id="flow-limit" className="input" style={{ width: 110, display: 'inline-block' }} value={limit} onChange={(e) => setLimit(e.target.value)}>
                {['100', '200', '500'].map((n) => <option key={n} value={n}>{n} 条</option>)}
              </select>
            </div>
            <Btn size="sm" variant={paused ? 'primary' : 'default'} icon={paused ? <Play size={13} /> : <Pause size={13} />} onClick={() => setPaused((v) => !v)}>{paused ? '继续 2s 轮询' : '暂停轮询'}</Btn>
            <Btn size="sm" icon={<RefreshCw size={13} />} loading={q.isFetching} onClick={() => { void q.refetch(); }}>立即刷新</Btn>
            <span className="small muted" style={{ marginLeft: 'auto' }}>
              {q.data?.sampled_at ? `采样时间 ${fmtDateTime(q.data.sampled_at)}` : ''} · 共 {q.data?.flow_count ?? flows.length} 条会话{paused ? ' · 已暂停自动刷新' : ` · 每 ${Math.round(refreshMs / 1000)} 秒自动刷新`}
            </span>
          </div>
          {hostsQuery.error ? <div className="form-note mt8" style={{ color: '#b45309' }}>主机筛选列表加载失败：{errorMessage(hostsQuery.error)}。<button type="button" className="link-btn" onClick={() => { void hostsQuery.refetch(); }}>重试</button></div> : null}
        </div>
      </div>

      {q.error ? (
        <ErrorState error={q.error} onRetry={() => { void q.refetch(); }} />
      ) : q.isLoading ? (
        <div className="table-wrap"><Skeleton variant="table" lines={8} /></div>
      ) : flows.length === 0 ? (
        <div className="card"><EmptyState icon={<Waypoints size={22} />} title="当前筛选条件下没有实时访问会话" description="可能是没有匹配的活跃连接，或实时会话采集尚未启用。可以清空主机/方向筛选后重试。" action={(hostId || direction !== 'all') ? <Btn onClick={() => { setHostId(''); setDirection('all'); }}>清空筛选</Btn> : undefined} /></div>
      ) : (
        <div className="table-wrap">
          <table className="table" style={{ minWidth: 1280 }}>
            <thead>
              <tr>
                <th>主机</th>
                <th>方向</th>
                <th>协议 / 状态</th>
                <th>源 → 目的</th>
                <th>进程 / 容器 / 服务</th>
                <th>实时速率</th>
                <th>数据包（入 / 出）</th>
                <th>字节（入 / 出）</th>
                <th>持续 / 最近</th>
                <th>判定</th>
              </tr>
            </thead>
            <tbody>
              {flows.map((f) => (
                <tr key={f.id}>
                  <td>
                    <button type="button" className="link-btn" onClick={() => navigate(`/hosts/${encodeURIComponent(f.host_id)}?tab=network`)}>{f.host_name || hostName(hostsQuery.data?.items, f.host_id)}</button>
                    <div className="cell-sub mono">{f.host_id}</div>
                  </td>
                  <td><span className={`tag ${f.direction === 'in' ? 'blue' : f.direction === 'out' ? 'amber' : ''}`}>{DIRECTION_LABEL[f.direction] ?? f.direction}</span></td>
                  <td><span className="mono strong">{f.proto || '—'}</span><div className="cell-sub">{f.state || '—'}</div></td>
                  <td><span className="mono small">{f.src_ip}:{f.src_port}</span><div className="cell-sub mono">→ {f.dst_ip}:{f.dst_port}</div></td>
                  <td>
                    <div>{f.process_name || '—'}</div>
                    <div className="cell-sub">{f.pid ? `PID ${f.pid}` : ''}{f.container_id ? ` · 容器 ${f.container_id.slice(0, 12)}` : ''}{f.service ? ` · ${f.service}` : ''}</div>
                  </td>
                  <td className="mono nowrap">{fmtBps(f.rate_bps)}</td>
                  <td className="mono small nowrap">{fmtNumber(f.packets_in)} / {fmtNumber(f.packets_out)}</td>
                  <td className="mono small nowrap">{fmtBytes(f.bytes_in)} / {fmtBytes(f.bytes_out)}</td>
                  <td className="small nowrap"><div>{f.duration_ms !== undefined ? `${Math.round(f.duration_ms / 1000)} 秒` : '—'}</div><div className="cell-sub">最近 {fmtRelative(f.last_seen_at)}</div></td>
                  <td>
                    <span className="pill-row">
                      {f.intel_hit ? <span className="tag amber">情报命中</span> : null}
                      <Pill tone={/malicious|block|deny|drop/i.test(f.verdict ?? '') ? 'crit' : /suspicious/i.test(f.verdict ?? '') ? 'warn' : 'neutral'}>{f.verdict || '未知'}</Pill>
                    </span>
                    {f.related_threat_id ? <div className="cell-sub"><button type="button" className="link-btn" onClick={() => navigate(`/threats?highlight=${encodeURIComponent(f.related_threat_id ?? '')}`)}>关联威胁 {f.related_threat_id}</button></div> : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="footnote">实时访问会话来自服务端五元组去重聚合，只包含主机、端口、进程、计数与判定，不返回载荷或 PCAP。页面不提供封禁、隔离或断开连接的操作。</div>
    </div>
  );
}

// ======================= Traffic =======================

function fmtSummaryValue(key: string, value: unknown): string {
  if (value === null || value === undefined) return '—';
  if (typeof value !== 'number') return String(value);
  const k = key.toLowerCase();
  if (k.includes('bps') || k.includes('rate')) return fmtBps(value);
  if (k.includes('bytes')) return fmtBytes(value);
  if (k.includes('percent') || k.includes('pct') || k.includes('ratio')) return fmtPercent(value, 1);
  return fmtNumber(value, value < 10 ? 2 : 0);
}

function TrafficTab() {
  const { can } = useAuth();
  const [range, setRange] = useState<Range>('6h');
  const allowed = can('network.read');

  const trafficQuery = useQuery({
    queryKey: ['network', 'traffic', range],
    queryFn: ({ signal }) => api.get<TrafficResponse>(`/network/traffic${buildQuery({ range })}`, { signal }),
    enabled: allowed,
    retry: false,
    refetchInterval: 30_000,
  });
  const interfacesQuery = useQuery({
    queryKey: ['network', 'interfaces'],
    queryFn: ({ signal }) => api.get<{ items: InterfaceItem[] }>('/network/interfaces', { signal }),
    enabled: allowed,
    retry: false,
    refetchInterval: 30_000,
  });

  if (!allowed) {
    return <ErrorState error={new Error('当前账号缺少 network.read 权限，无法查看网络流量概览。')} title="没有访问权限" />;
  }

  const ifaces = interfacesQuery.data?.items ?? [];
  const rx = ifaces.reduce((s, i) => s + (i.rx_bps || 0), 0);
  const tx = ifaces.reduce((s, i) => s + (i.tx_bps || 0), 0);
  const activeIfaces = ifaces.filter((i) => (i.rx_bps || 0) + (i.tx_bps || 0) > 0).length;
  const errors = ifaces.reduce((s, i) => s + (i.rx_errors || 0) + (i.tx_errors || 0), 0);
  const drops = ifaces.reduce((s, i) => s + (i.rx_drops || 0) + (i.tx_drops || 0), 0);
  const traffic = trafficQuery.data;
  const series = (traffic?.series ?? []).map((s) => ({ name: s.name, points: s.points }));
  const summaryEntries = traffic?.summary ? Object.entries(traffic.summary).filter(([, v]) => v !== null && v !== undefined && typeof v !== 'object') : [];

  return (
    <div className="stack-md">
      <div className="row between wrap">
        <div className="row">
          <span className="small muted">时间范围</span>
          <Segmented<Range> value={range} onChange={setRange} ariaLabel="流量趋势时间范围" options={[{ value: '1h', label: '1 小时' }, { value: '6h', label: '6 小时' }, { value: '24h', label: '24 小时' }, { value: '7d', label: '7 天' }]} />
          {trafficQuery.data?.sampled_at ? <span className="small muted">采样时间 {fmtDateTime(trafficQuery.data.sampled_at)}</span> : null}
        </div>
        <div className="row">
          <Btn size="sm" icon={<RefreshCw size={13} />} loading={trafficQuery.isFetching || interfacesQuery.isFetching} onClick={() => { void trafficQuery.refetch(); void interfacesQuery.refetch(); }}>刷新</Btn>
        </div>
      </div>

      {interfacesQuery.error ? (
        <ErrorState error={interfacesQuery.error} onRetry={() => { void interfacesQuery.refetch(); }} compact />
      ) : null}

      <div className="kpi-grid cols4" style={{ marginBottom: 0 }}>
        <KpiCard label="集群总接收速率" value={interfacesQuery.isLoading ? '…' : fmtBps(rx)} tone="cyan" icon={<ArrowRight size={18} />} note="所有主机网卡 rx_bps 合计" />
        <KpiCard label="集群总发送速率" value={interfacesQuery.isLoading ? '…' : fmtBps(tx)} tone="blue" icon={<ArrowRight size={18} />} note="所有主机网卡 tx_bps 合计" />
        <KpiCard label="活跃网卡" value={interfacesQuery.isLoading ? '…' : `${activeIfaces}`} suffix={`/ ${ifaces.length || 0}`} tone="green" icon={<Waypoints size={18} />} note="当前有收发流量的网卡数量" />
        <KpiCard label="累计错误 / 丢包" value={interfacesQuery.isLoading ? '…' : `${fmtNumber(errors)} / ${fmtNumber(drops)}`} tone={errors + drops > 0 ? 'amber' : 'green'} icon={<ShieldAlert size={18} />} note="自网卡启动以来累计计数" />
      </div>

      {trafficQuery.error ? (
        <ErrorState error={trafficQuery.error} onRetry={() => { void trafficQuery.refetch(); }} />
      ) : trafficQuery.isLoading ? (
        <Skeleton variant="cards" lines={1} />
      ) : (
        <div className="panel-card chart-card">
          <div className="row between wrap">
            <div>
              <h3 style={{ margin: 0 }}>集群流量趋势</h3>
              <div className="form-note">服务端聚合后的实时速率序列（通常为 bps）。仅展示聚合曲线，不在此页展开每网卡明细。</div>
            </div>
            <span className="small muted">{series.length} 条序列</span>
          </div>
          <div className="mt8">
            <LineChartLazy series={series} unit="bps" height={260} emptyText="所选时间范围内暂无流量趋势数据" />
          </div>
        </div>
      )}

      {summaryEntries.length > 0 ? (
        <div className="panel-card">
          <h3>聚合摘要</h3>
          <div className="info-grid">
            {summaryEntries.slice(0, 12).map(([k, v]) => (
              <div className="info-tile" key={k}>
                <div className="it-l mono">{k}</div>
                <div className="it-v">{fmtSummaryValue(k, v)}</div>
              </div>
            ))}
          </div>
          <div className="form-note mt8">字段名与数值均由后端 summary 原样展示；未识别的字段按原始值显示。</div>
        </div>
      ) : null}

      <div className="muted-box">
        每网卡实时流量（接收/发送速率、包速率、错误与丢包）不在此页表格化展示；请进入具体主机的「主机详情 → 指标」查看每网卡实时流量表。
      </div>
    </div>
  );
}

// Wrapper so the heavy chart import is referenced consistently (kept trivial).
import { LineChart as ChartImpl } from '../components/charts';
function LineChartLazy(props: React.ComponentProps<typeof ChartImpl>) {
  return <ChartImpl {...props} />;
}

// ======================= Ports & ACL =======================

interface AclApplyRequest {
  port: PortItem;
  hostName: string;
  params: Record<string, unknown>;
  reason: string;
}

function PortsTab({ initialHostId }: { initialHostId: string }) {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const toast = useToast();
  const { can } = useAuth();
  const allowed = can('network.read');
  const canManageAcl = can('ports.acl.manage');
  const canApply = canManageAcl && (can('actions.execute.l1') || can('actions.execute.l2'));
  const [hostId, setHostId] = useState(initialHostId);
  const [filter, setFilter] = useState('');
  const hostsQuery = useHostOptions(can('hosts.read'));

  useEffect(() => { setHostId(initialHostId); }, [initialHostId]);

  const portsQuery = useQuery({
    queryKey: ['network', 'ports', { hostId, filter }],
    queryFn: ({ signal }) => api.get<{ items: PortItem[] }>(`/ports${buildQuery({ host_id: hostId || undefined, filter: filter || undefined })}`, { signal }),
    enabled: allowed,
    retry: false,
    placeholderData: (prev) => prev,
  });

  const [selectedPort, setSelectedPort] = useState<PortItem | null>(null);
  const [applyReq, setApplyReq] = useState<AclApplyRequest | null>(null);

  const columns = useMemo<Column<PortItem>[]>(() => [
    {
      key: 'host',
      title: '主机',
      width: 150,
      render: (p) => (
        <div>
          <button type="button" className="link-btn" onClick={() => navigate(`/hosts/${encodeURIComponent(p.host_id)}?tab=network`)}>{p.host_name || hostName(hostsQuery.data?.items, p.host_id)}</button>
          <div className="cell-sub mono">{p.host_id}</div>
        </div>
      ),
    },
    {
      key: 'endpoint',
      title: '协议 / 监听地址',
      width: 180,
      render: (p) => (
        <div>
          <span className="strong mono">{p.bind_addr}:{p.port}</span> <span className="tag mono">{p.proto}</span>
          <div className="cell-sub">端口 ID <span className="mono">{p.id}</span></div>
        </div>
      ),
    },
    {
      key: 'process',
      title: '进程',
      width: 160,
      render: (p) => (
        <div>
          <div>{p.process_name || '—'}</div>
          <div className="cell-sub">{p.pid ? `PID ${p.pid}` : ''}{p.container_id ? ` · 容器 ${p.container_id.slice(0, 12)}` : ''}</div>
        </div>
      ),
    },
    { key: 'baseline', title: '基线', width: 92, render: (p) => p.baseline ? <span className="tag green">基线端口</span> : <span className="tag amber">非基线</span> },
    { key: 'exposed', title: '暴露面', width: 96, render: (p) => p.exposed ? <span className="tag amber">对外暴露</span> : <span className="tag">仅本地</span> },
    {
      key: 'present',
      title: '存在 / 策略',
      width: 170,
      render: (p) => (
        <div>
          <div className="pill-row">
            {p.present ? <Pill tone="ok" dot>监听中</Pill> : <Pill tone="neutral" dot>未监听</Pill>}
            <span className="tag">{p.acl_mode || '未配置'}</span>
          </div>
          <div className="cell-sub">{p.acl_version ? `策略版本 v${p.acl_version}` : '无策略版本'}{p.needs_reapply ? ' · 待重新应用' : ''}</div>
        </div>
      ),
    },
    {
      key: 'actions',
      title: '操作',
      width: 140,
      render: (p) => (
        <Btn size="sm" icon={<ShieldAlert size={13} />} onClick={() => setSelectedPort(p)}>访问策略</Btn>
      ),
    },
  ], [hostsQuery.data, navigate]);

  if (!allowed) {
    return <ErrorState error={new Error('当前账号缺少 network.read 权限，无法查看端口与访问策略。')} title="没有访问权限" />;
  }

  return (
    <div className="stack-md">
      <div className="card">
        <div className="card-body" style={{ paddingTop: 14 }}>
          <div className="dash-tools" style={{ marginBottom: 0 }}>
            <div>
              <label className="small muted" htmlFor="ports-host" style={{ marginRight: 6 }}>主机</label>
              <select id="ports-host" className="input" style={{ width: 200, display: 'inline-block' }} value={hostId} onChange={(e) => setHostId(e.target.value)}>
                <option value="">全部主机</option>
                {(hostsQuery.data?.items ?? []).map((h) => <option key={h.id} value={h.id}>{h.name}</option>)}
              </select>
            </div>
            <div className="seg" role="group" aria-label="端口筛选">
              {[{ v: '', l: '全部' }, { v: 'nonbase', l: '非基线' }, { v: 'public', l: '对外暴露' }].map((o) => (
                <button key={o.v} type="button" className={filter === o.v ? 'active' : ''} aria-pressed={filter === o.v} onClick={() => setFilter(o.v)}>{o.l}</button>
              ))}
            </div>
            <Btn size="sm" icon={<RefreshCw size={13} />} loading={portsQuery.isFetching} onClick={() => { void portsQuery.refetch(); }}>刷新</Btn>
            <span className="small muted" style={{ marginLeft: 'auto' }}>共 {portsQuery.data?.items.length ?? 0} 个端口</span>
          </div>
          {hostsQuery.error ? <div className="form-note mt8" style={{ color: '#b45309' }}>主机筛选列表加载失败：{errorMessage(hostsQuery.error)}。</div> : null}
        </div>
      </div>

      {!canApply ? (
        <div className="warn-banner gray">
          <ShieldAlert size={16} />
          <div>
            {canManageAcl
              ? '当前账号缺少 actions.execute.l1 / l2 权限：可以查看端口与策略状态，但无法提交访问策略预览。'
              : '当前账号缺少 ports.acl.manage 权限：可以查看端口与策略状态，访问策略的编辑与应用入口已禁用。'}
          </div>
        </div>
      ) : null}

      {portsQuery.error ? (
        <ErrorState error={portsQuery.error} onRetry={() => { void portsQuery.refetch(); }} />
      ) : portsQuery.isLoading ? (
        <div className="table-wrap"><Skeleton variant="table" lines={7} /></div>
      ) : (
        <DataTable<PortItem> columns={columns} rows={portsQuery.data?.items} rowKey={(p) => p.id} minWidth={1080} loading={portsQuery.isFetching} caption="端口清单"
          empty={<EmptyState icon={<Waypoints size={22} />} title="暂无端口数据" description={hostId || filter ? '当前主机/筛选条件下没有端口记录。可以清空筛选后重试。' : '采集器上报主机监听端口后，会在这里显示基线、暴露面与访问策略状态。'} action={(hostId || filter) ? <Btn onClick={() => { setHostId(''); setFilter(''); }}>清空筛选</Btn> : undefined} />}
        />
      )}

      {selectedPort ? (
        <AclPolicyDrawer
          port={selectedPort}
          hostName={hostName(hostsQuery.data?.items, selectedPort.host_id)}
          onClose={() => setSelectedPort(null)}
          canApply={canApply}
          onPreview={(req) => setApplyReq(req)}
          onPolicyChanged={() => { qc.invalidateQueries({ queryKey: ['network', 'ports'] }); }}
        />
      ) : null}

      {applyReq ? (
        <ActionPreviewModal
          open
          onClose={() => setApplyReq(null)}
          onDone={(jobId) => { setApplyReq(null); setSelectedPort(null); navigate(`/jobs${buildQuery({ job: jobId })}`); }}
          actionType="port.acl.apply"
          targets={[applyReq.port.host_id]}
          params={applyReq.params}
          initialReason={applyReq.reason}
          targetLabels={{ [applyReq.port.host_id]: applyReq.hostName }}
          title={`应用访问策略预览 · ${applyReq.hostName} ${applyReq.port.bind_addr}:${applyReq.port.port}/${applyReq.port.proto}`}
          description={(
            <>
              正在为端口 <b className="mono">{applyReq.port.bind_addr}:{applyReq.port.port}/{applyReq.port.proto}</b> 提交访问策略意图（模式 <b className="mono">{String(applyReq.params.mode)}</b>）。
              下一步会调用后端预览接口；请以预览返回的 summary 与 diff 为准进行确认，本页面不自行推断会新增或放行何种规则。
            </>
          )}
        />
      ) : null}

      <div className="footnote">
        端口访问策略不会直接修改：只能通过「预览 → 勾选确认 → 提交任务（Idempotency-Key）」链路应用。助手只展示后端生成的 diff，不自行推断会新增或放行何种规则；离线主机不可应用策略，也不会进入排队。
      </div>
    </div>
  );
}

// ---------- ACL policy drawer ----------

type AclMode = 'open' | 'local_only' | 'allowlist' | 'denylist';

const ACL_MODES: { value: AclMode; label: string; hint: string }[] = [
  { value: 'open', label: 'open · 不额外限制', hint: '保持端口现有可达性；是否产生规则变更以服务端预览为准。' },
  { value: 'local_only', label: 'local_only · 仅本机访问', hint: '仅允许本机回环访问，非回环来源将被拒绝；具体规则由服务端生成。' },
  { value: 'allowlist', label: 'allowlist · 仅允许名单组', hint: '仅允许所选名单组访问；必须至少选择一个允许组。' },
  { value: 'denylist', label: 'denylist · 拒绝名单组', hint: '拒绝所选名单组访问；必须至少选择一个拒绝组。' },
];

function AclPolicyDrawer({ port, hostName: hostLabel, onClose, canApply, onPreview, onPolicyChanged }: {
  port: PortItem;
  hostName: string;
  onClose: () => void;
  canApply: boolean;
  onPreview: (req: AclApplyRequest) => void;
  onPolicyChanged: () => void;
}) {
  const qc = useQueryClient();
  const toast = useToast();
  const { can } = useAuth();
  const canManageGroups = can('ports.acl.manage');

  const initialMode: AclMode = (['open', 'local_only', 'allowlist', 'denylist'] as AclMode[]).includes(port.acl_mode as AclMode) ? (port.acl_mode as AclMode) : 'open';
  const [mode, setMode] = useState<AclMode>(initialMode);
  const [allowIds, setAllowIds] = useState<string[]>([]);
  const [denyIds, setDenyIds] = useState<string[]>([]);
  const [reason, setReason] = useState('');
  const [formError, setFormError] = useState<string | null>(null);

  // group creator state
  const [creatingGroup, setCreatingGroup] = useState(false);
  const [groupName, setGroupName] = useState('');
  const [groupKind, setGroupKind] = useState<'ip' | 'host'>('ip');
  const [groupValues, setGroupValues] = useState('');
  const [groupBusy, setGroupBusy] = useState(false);
  const [groupError, setGroupError] = useState<string | null>(null);
  const [groupDelete, setGroupDelete] = useState<AclGroup | null>(null);
  const [groupDeleteBusy, setGroupDeleteBusy] = useState(false);
  const [groupDeleteError, setGroupDeleteError] = useState<string | null>(null);

  useEffect(() => {
    const m = (['open', 'local_only', 'allowlist', 'denylist'] as AclMode[]).includes(port.acl_mode as AclMode) ? (port.acl_mode as AclMode) : 'open';
    setMode(m);
    setAllowIds([]);
    setDenyIds([]);
    setReason('');
    setFormError(null);
    setCreatingGroup(false);
    setGroupError(null);
  }, [port.id, port.acl_mode]);

  const hostQuery = useQuery({
    queryKey: ['host', 'detail', port.host_id],
    queryFn: ({ signal }) => api.get<HostDetail>(`/hosts/${encodeURIComponent(port.host_id)}`, { signal }),
    enabled: !!port.host_id && can('hosts.read'),
    retry: false,
  });
  const groupsQuery = useQuery({
    queryKey: ['acl-groups'],
    queryFn: ({ signal }) => api.get<{ items: AclGroup[] }>('/acl-groups', { signal }),
    retry: false,
  });
  const groups = groupsQuery.data?.items ?? [];
  const host = hostQuery.data;
  const hostOnline = host?.status === 'online';
  const hostCaps = host?.capabilities ?? {};
  const hostAclCap = hostCaps['port.acl'] === true;
  const hostStateKnown = !hostQuery.isLoading && !hostQuery.error && !!host;

  const toggleId = (list: string[], id: string, set: (v: string[]) => void) => {
    set(list.includes(id) ? list.filter((x) => x !== id) : [...list, id]);
  };

  const submitGroup = async () => {
    setGroupError(null);
    if (!groupName.trim()) { setGroupError('请填写名单组名称。'); return; }
    const values = groupValues.split(/[\s,;]+/).map((v) => v.trim()).filter(Boolean);
    if (values.length === 0) { setGroupError(groupKind === 'ip' ? '请填写至少一个 CIDR（每行或逗号分隔）。' : '请填写至少一个主机 ID（逗号或换行分隔）。'); return; }
    setGroupBusy(true);
    try {
      const body: Record<string, unknown> = { name: groupName.trim(), kind: groupKind };
      if (groupKind === 'ip') body.cidrs = values;
      else body.host_ids = values;
      await api.post('/acl-groups', body);
      toast('ok', '名单组已创建', groupName.trim());
      setGroupName('');
      setGroupValues('');
      setCreatingGroup(false);
      await qc.invalidateQueries({ queryKey: ['acl-groups'] });
    } catch (err) {
      setGroupError(errorMessage(err));
    } finally {
      setGroupBusy(false);
    }
  };

  const submitDeleteGroup = async () => {
    if (!groupDelete) return;
    setGroupDeleteBusy(true);
    setGroupDeleteError(null);
    try {
      await api.del(`/acl-groups/${encodeURIComponent(groupDelete.id)}`);
      toast('ok', '名单组已删除', groupDelete.name);
      setGroupDelete(null);
      setAllowIds((ids) => ids.filter((id) => id !== groupDelete.id));
      setDenyIds((ids) => ids.filter((id) => id !== groupDelete.id));
      await qc.invalidateQueries({ queryKey: ['acl-groups'] });
    } catch (err) {
      setGroupDeleteError(errorMessage(err));
    } finally {
      setGroupDeleteBusy(false);
    }
  };

  const handlePreviewClick = () => {
    setFormError(null);
    if (!hostStateKnown) { setFormError('主机状态尚未确认，请等待主机信息加载成功后再提交预览。'); return; }
    if (!hostOnline) { setFormError('主机当前离线，无法应用访问策略（服务端对离线主机不会排队）。'); return; }
    if (!canApply) { setFormError('当前账号缺少访问策略管理或受控动作权限。'); return; }
    if (mode === 'allowlist' && allowIds.length === 0) { setFormError('allowlist 模式至少需要选择一个允许名单组。'); return; }
    if (mode === 'denylist' && denyIds.length === 0) { setFormError('denylist 模式至少需要选择一个拒绝名单组。'); return; }
    if (!reason.trim()) { setFormError('请填写策略变更原因。'); return; }
    const reasonText = reason.trim();
    const params: Record<string, unknown> = {
      port_id: port.id,
      mode,
      allow_group_ids: mode === 'allowlist' ? allowIds : [],
      deny_group_ids: mode === 'denylist' ? denyIds : [],
      reason: reasonText,
    };
    onPreview({ port, hostName: hostLabel, params, reason: reasonText });
  };

  return (
    <>
      <Drawer
        open
        onClose={onClose}
        title={`访问策略 · ${port.bind_addr}:${port.port}/${port.proto}`}
        subtitle={`${hostLabel} · 端口 ID ${port.id} · 当前模式 ${port.acl_mode || '未配置'}`}
        width={760}
        footer={(
          <>
            <span className="left-note">策略变更不直接 PUT；只通过受控动作预览与确认</span>
            <Btn onClick={onClose}>关闭</Btn>
            <Btn variant="primary" icon={<ShieldAlert size={14} />} disabled={!canApply || !hostOnline} onClick={handlePreviewClick}>生成策略预览</Btn>
          </>
        )}
      >
        {hostQuery.error ? (
          <ErrorState error={hostQuery.error} onRetry={() => { void hostQuery.refetch(); }} compact />
        ) : hostQuery.isLoading ? (
          <Skeleton lines={2} />
        ) : host ? (
          hostOnline ? (
            hostAclCap ? null : (
              <div className="warn-banner" style={{ marginBottom: 12 }}>
                <ShieldAlert size={15} />
                <div>该主机尚未开启 <span className="mono">port.acl</span> 能力。可以生成预览，但后端可能以 capability_disabled 拒绝应用；请先在主机详情的「概览」中由管理员开启能力。</div>
              </div>
            )
          ) : (
            <div className="warn-banner red" style={{ marginBottom: 12 }}>
              <ShieldAlert size={15} />
              <div>主机当前离线（状态 {hostStatusMeta(host.status, host.maintenance_until).label}）。离线主机禁止应用访问策略：不能生成预览、不会进入执行队列。主机恢复在线后重试。</div>
            </div>
          )
        ) : null}

        {formError ? <div className="warn-banner red" role="alert">{formError}</div> : null}

        <div className="drawer-section">
          <h4>策略模式</h4>
          <div className="stack-sm">
            {ACL_MODES.map((m) => (
              <label key={m.value} className={`acl-mode ${mode === m.value ? 'active' : ''}`}>
                <input type="radio" name="acl-mode" value={m.value} checked={mode === m.value} onChange={() => { setMode(m.value); setFormError(null); if (m.value !== 'allowlist') setAllowIds([]); if (m.value !== 'denylist') setDenyIds([]); }} />
                <span>
                  <b>{m.label}</b>
                  <span className="small muted" style={{ display: 'block', lineHeight: 1.6 }}>{m.hint}</span>
                </span>
              </label>
            ))}
          </div>
          <div className="form-note mt8">
            当前端口记录的策略模式为 <b>{port.acl_mode || '未配置'}</b>{port.acl_version ? `（版本 v${port.acl_version}）` : ''}。本次提交将把模式和名单组作为完整的策略意图发送给后端；平台不提供直接修改接口，最终生效规则只以受控动作预览返回的 diff 为准。
          </div>
        </div>

        {mode === 'allowlist' || mode === 'denylist' ? (
          <div className="drawer-section">
            <h4>{mode === 'allowlist' ? '允许名单组（至少选择 1 个）' : '拒绝名单组（至少选择 1 个）'}</h4>
            {groupsQuery.error ? (
              <ErrorState error={groupsQuery.error} onRetry={() => { void groupsQuery.refetch(); }} compact />
            ) : groupsQuery.isLoading ? (
              <Skeleton lines={3} />
            ) : groups.length === 0 ? (
              <div className="empty-inline">还没有可用的名单组。请先在下方的「名单组管理」中创建 IP 或主机名单组。</div>
            ) : (
              <div className="acl-group-list">
                {groups.map((g) => {
                  const list = mode === 'allowlist' ? allowIds : denyIds;
                  const checked = list.includes(g.id);
                  const set = mode === 'allowlist' ? setAllowIds : setDenyIds;
                  return (
                    <label key={g.id} className="acl-group-item">
                      <input type="checkbox" checked={checked} onChange={() => toggleId(list, g.id, set)} />
                      <span style={{ minWidth: 0 }}>
                        <b>{g.name}</b> <span className="tag">{g.kind === 'ip' ? 'IP 名单' : g.kind === 'host' ? '主机名单' : g.kind}</span>{g.builtin ? <span className="tag" style={{ marginLeft: 4 }}>内置</span> : null}
                        <span className="sub-inline">{g.kind === 'ip' ? (g.cidrs ?? []).join(', ') || '—' : (g.host_ids ?? []).join(', ') || (g.host_group_id ? `主机分组 ${g.host_group_id}` : '—')}</span>
                      </span>
                    </label>
                  );
                })}
              </div>
            )}
            <div className="form-note mt8">
              已选：{mode === 'allowlist' ? (allowIds.length ? allowIds.map((id) => groups.find((g) => g.id === id)?.name ?? id).join('、') : '无') : (denyIds.length ? denyIds.map((id) => groups.find((g) => g.id === id)?.name ?? id).join('、') : '无')}
            </div>
          </div>
        ) : null}

        <div className="drawer-section">
          <Field label="操作原因（必填，写入预览与审计）" required htmlFor="acl-reason">
            <textarea
              id="acl-reason"
              className="input"
              rows={2}
              maxLength={512}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="例如：仅允许办公网访问该端口 / 处理威胁告警 T-… 的暴露面收敛"
              disabled={!canApply || !hostOnline}
            />
          </Field>
        </div>

        <div className="drawer-section">
          <div className="row between wrap" style={{ marginBottom: 8 }}>
            <h4 style={{ margin: 0 }}>名单组管理</h4>
            <div className="row">
              <Btn size="sm" icon={<RefreshCw size={13} />} onClick={() => { void groupsQuery.refetch(); }}>刷新</Btn>
              {canManageGroups ? <Btn size="sm" icon={<Plus size={13} />} onClick={() => { setCreatingGroup((v) => !v); setGroupError(null); }}>{creatingGroup ? '收起新建' : '新建名单组'}</Btn> : null}
            </div>
          </div>
          {groupsQuery.error ? (
            <ErrorState error={groupsQuery.error} onRetry={() => { void groupsQuery.refetch(); }} compact />
          ) : groupsQuery.isLoading ? (
            <Skeleton lines={3} />
          ) : groups.length === 0 ? (
            <div className="empty-inline">还没有名单组。{canManageGroups ? '点击「新建名单组」创建第一个 IP 或主机名单组。' : '请联系有 ports.acl.manage 权限的成员创建。'}</div>
          ) : (
            <div className="table-wrap inside">
              <table className="table" style={{ minWidth: 520 }}>
                <thead><tr><th>名称</th><th>类型</th><th>成员</th><th style={{ textAlign: 'right' }}>操作</th></tr></thead>
                <tbody>
                  {groups.map((g) => (
                    <tr key={g.id}>
                      <td><span className="strong">{g.name}</span> {g.builtin ? <span className="tag" style={{ marginLeft: 4 }}>内置</span> : null}<div className="cell-sub mono">{g.id}</div></td>
                      <td><span className="tag blue">{g.kind === 'ip' ? 'IP 名单' : g.kind === 'host' ? '主机名单' : g.kind}</span></td>
                      <td><span className="mono small breakable">{(g.kind === 'ip' ? g.cidrs : g.host_ids)?.join(', ') || (g.host_group_id ? `分组 ${g.host_group_id}` : '—')}</span></td>
                      <td style={{ textAlign: 'right' }}>
                        {canManageGroups ? (
                          <Btn size="sm" danger icon={<Trash2 size={13} />} disabled={g.builtin} title={g.builtin ? '内置名单组不可删除' : '删除名单组'} onClick={() => { setGroupDeleteError(null); setGroupDelete(g); }}>删除</Btn>
                        ) : <span className="small muted">只读</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {creatingGroup && canManageGroups ? (
            <div className="panel-card mt12" style={{ boxShadow: 'none', background: '#fbfcfe' }}>
              <h4>新建名单组</h4>
              {groupError ? <div className="warn-banner red" role="alert">{groupError}</div> : null}
              <div className="form-grid">
                <Field label="名称" required htmlFor="acl-group-name">
                  <input id="acl-group-name" className="input" value={groupName} onChange={(e) => setGroupName(e.target.value)} placeholder="例如 办公网出口 / Web 集群" disabled={groupBusy} maxLength={100} />
                </Field>
                <Field label="类型" required htmlFor="acl-group-kind">
                  <select id="acl-group-kind" className="input" value={groupKind} onChange={(e) => { setGroupKind(e.target.value as 'ip' | 'host'); setGroupValues(''); }} disabled={groupBusy}>
                    <option value="ip">IP 名单（CIDR）</option>
                    <option value="host">主机名单（主机 ID）</option>
                  </select>
                </Field>
                <div className="full">
                  <Field label={groupKind === 'ip' ? 'CIDR 列表' : '主机 ID 列表'} required htmlFor="acl-group-values" hint={groupKind === 'ip' ? '每行一个 CIDR，例如 10.20.0.0/16；也可用逗号分隔。后端会做格式校验。' : '每行或逗号分隔的主机 ID；后端会校验主机存在且在授权范围内。'}>
                    <textarea id="acl-group-values" className="input mono" rows={3} value={groupValues} onChange={(e) => setGroupValues(e.target.value)} placeholder={groupKind === 'ip' ? '10.20.0.0/16\n192.168.10.0/24' : 'host_xxx\nhost_yyy'} disabled={groupBusy} spellCheck={false} />
                  </Field>
                </div>
              </div>
              <div className="row">
                <Btn variant="primary" size="sm" loading={groupBusy} onClick={() => { void submitGroup(); }}>创建名单组</Btn>
                <Btn size="sm" onClick={() => { setCreatingGroup(false); setGroupError(null); }} disabled={groupBusy}>取消</Btn>
              </div>
            </div>
          ) : null}
        </div>
      </Drawer>

      <ConfirmModal
        open={!!groupDelete}
        onClose={() => { if (!groupDeleteBusy) setGroupDelete(null); }}
        onConfirm={() => { void submitDeleteGroup(); }}
        title={`删除名单组 · ${groupDelete?.name ?? ''}`}
        description="若名单组被任何端口访问策略引用，后端会拒绝删除并返回错误（acl_group_in_use）；请先从相关策略中移除引用。删除操作不可撤销。"
        confirmLabel="删除名单组"
        danger
        busy={groupDeleteBusy}
        reasonRequired={false}
        ackRequired
        ackLabel="我确认删除该名单组"
        error={groupDeleteError}
      >
        <div className="confirm-facts">
          <span>名称：<b>{groupDelete?.name}</b></span>
          <span>类型：{groupDelete?.kind === 'host' ? '主机名单' : 'IP 名单'}</span>
          <span>成员：<span className="mono small">{(groupDelete?.kind === 'ip' ? groupDelete?.cidrs : groupDelete?.host_ids)?.join(', ') || '—'}</span></span>
        </div>
      </ConfirmModal>
    </>
  );
}

// ======================= Page =======================

export default function NetworkPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const tabParam = searchParams.get('tab');
  const tab: NetTab = tabParam && (TAB_KEYS as string[]).includes(tabParam) ? (tabParam as NetTab) : 'topology';
  const hostId = searchParams.get('host_id') ?? '';

  const setTab = (key: string) => {
    const next = new URLSearchParams(searchParams);
    if (key === 'topology') next.delete('tab');
    else next.set('tab', key);
    setSearchParams(next, { replace: true });
  };

  return (
    <div>
      <PageHeader
        title="网络与端口"
        description="查看主机间实时流量拓扑、实时访问会话与集群流量趋势，并按端口管理访问策略。拓扑与流量只读展示，策略变更仅通过受控动作预览与确认。"
        meta={(
          <>
            <span className="tag blue">网络</span>
            <span className="pid">GET /network/topology · /network/flows · /network/traffic · /ports</span>
          </>
        )}
      />
      <Tabs items={TABS} value={tab} onChange={setTab} />
      {tab === 'topology' ? <TopologyTab /> : null}
      {tab === 'flows' ? <FlowsTab initialHostId={hostId} /> : null}
      {tab === 'traffic' ? <TrafficTab /> : null}
      {tab === 'ports' ? <PortsTab initialHostId={hostId} /> : null}
    </div>
  );
}
