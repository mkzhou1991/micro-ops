import { useMemo } from 'react';
import type { NetworkEdge, NetworkNode } from '../types';
import { fmtBps } from '../lib/format';

interface TopologyGraphProps {
  nodes: NetworkNode[];
  edges: NetworkEdge[];
  onNodeClick?: (node: NetworkNode) => void;
  onEdgeClick?: (edge: NetworkEdge) => void;
  selectedEdgeKey?: string | null;
}

const W = 920;
const H = 500;

function truncate(s: string, n: number): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

function nodeColor(status: string): string {
  switch (status) {
    case 'online':
      return '#10b981';
    case 'offline':
      return '#ef4444';
    case 'pending':
      return '#f59e0b';
    default:
      return '#94a3b8';
  }
}

function edgeColor(edge: NetworkEdge): string {
  const verdict = (edge.verdict ?? '').toLowerCase();
  if ((edge.threat_ids && edge.threat_ids.length > 0) || ['malicious', 'blocked', 'deny', 'threat', 'drop'].includes(verdict)) return '#dc2626';
  if (['suspicious', 'warn', 'warning'].includes(verdict)) return '#d97706';
  return '#2563eb';
}

export function edgeKey(e: NetworkEdge): string {
  return `${e.src_host_id}->${e.dst_host_id}`;
}

/** Self-written SVG host-to-host topology graph with clickable nodes and edges. */
export default function TopologyGraph({ nodes, edges, onNodeClick, onEdgeClick, selectedEdgeKey }: TopologyGraphProps) {
  const layout = useMemo(() => {
    const n = nodes.length;
    const cx = W / 2;
    const cy = H / 2 + 4;
    const positions = new Map<string, { x: number; y: number }>();
    if (n === 1) {
      positions.set(nodes[0].id, { x: cx, y: cy });
    } else {
      const rx = n <= 3 ? 260 : n <= 8 ? 340 : 390;
      const ry = n <= 3 ? 130 : 185;
      nodes.forEach((node, i) => {
        const angle = -Math.PI / 2 + (i * 2 * Math.PI) / n;
        positions.set(node.id, { x: cx + rx * Math.cos(angle), y: cy + ry * Math.sin(angle) });
      });
    }
    return positions;
  }, [nodes]);

  if (nodes.length === 0) {
    return <div className="flow-empty">暂无拓扑节点。主机接入并产生流量后，这里会显示主机间实时流向。</div>;
  }

  const sortedEdges = [...edges].sort((a, b) => (b.rate_bps ?? 0) - (a.rate_bps ?? 0));
  const labelEdges = new Set(sortedEdges.slice(0, 24).map(edgeKey));

  return (
    <div className="flow-graph topo-graph">
      <svg viewBox={`0 0 ${W} ${H}`} style={{ width: '100%', minWidth: 760, height: 'auto' }} role="img" aria-label="主机间实时流量拓扑图">
        <defs>
          <marker id="topo-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M 0 0 L 10 5 L 0 10 z" fill="#64748b" />
          </marker>
          <marker id="topo-arrow-red" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M 0 0 L 10 5 L 0 10 z" fill="#dc2626" />
          </marker>
          <marker id="topo-arrow-amber" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M 0 0 L 10 5 L 0 10 z" fill="#d97706" />
          </marker>
        </defs>
        <rect x="0" y="0" width={W} height={H} fill="#fbfdff" rx="12" />

        {edges.map((e, i) => {
          const a = layout.get(e.src_host_id);
          const b = layout.get(e.dst_host_id);
          if (!a || !b) return null;
          const key = edgeKey(e);
          const color = edgeColor(e);
          const selected = selectedEdgeKey === key;
          const dx = b.x - a.x;
          const dy = b.y - a.y;
          const len = Math.hypot(dx, dy) || 1;
          // stop curves at node box boundary (approx. 82px along the direction)
          const offA = Math.min(88, len * 0.3);
          const offB = Math.min(88, len * 0.3);
          const ax = a.x + (dx / len) * offA;
          const ay = a.y + (dy / len) * offA;
          const bx = b.x - (dx / len) * offB;
          const by = b.y - (dy / len) * offB;
          const bend = (i % 2 === 0 ? 1 : -1) * Math.min(46, len * 0.14);
          const mx = (ax + bx) / 2 - (dy / len) * bend;
          const my = (ay + by) / 2 + (dx / len) * bend;
          const d = `M${ax.toFixed(1)},${ay.toFixed(1)} Q${mx.toFixed(1)},${my.toFixed(1)} ${bx.toFixed(1)},${by.toFixed(1)}`;
          const width = Math.max(1.2, Math.min(3.8, 1.2 + Math.log10(1 + (e.rate_bps ?? 0) / 1000) * 0.7));
          const label = `${fmtBps(e.rate_bps ?? 0)} · ${e.connections ?? 0} 连接`;
          const lx = (ax + 2 * mx + bx) / 4;
          const ly = (ay + 2 * my + by) / 4;
          const marker = color === '#dc2626' ? 'url(#topo-arrow-red)' : color === '#d97706' ? 'url(#topo-arrow-amber)' : 'url(#topo-arrow)';
          return (
            <g key={key} opacity={selectedEdgeKey && !selected ? 0.35 : 1} style={{ cursor: onEdgeClick ? 'pointer' : 'default' }}>
              <path
                d={d}
                fill="none"
                stroke="transparent"
                strokeWidth="18"
                onClick={() => onEdgeClick?.(e)}
              >
                <title>{`${e.src_name ?? e.src_host_id} → ${e.dst_name ?? e.dst_host_id} · ${label}${e.verdict ? ` · ${e.verdict}` : ''}`}</title>
              </path>
              <path
                d={d}
                fill="none"
                stroke={color}
                strokeWidth={selected ? width + 1.6 : width}
                strokeOpacity={0.85}
                markerEnd={marker}
                pointerEvents="none"
              />
              {labelEdges.has(key) && !selected ? (
                <g pointerEvents="none">
                  <rect x={lx - 58} y={ly - 11} width="116" height="20" rx="10" fill="#fff" stroke={selected ? '#2563eb' : '#dbe5f1'} />
                  <text x={lx} y={ly + 3.5} textAnchor="middle" fontSize="10" fontWeight="600" fill="#334155">{label}</text>
                </g>
              ) : null}
              {selected ? (
                <g pointerEvents="none">
                  <rect x={lx - 68} y={ly - 12} width="136" height="22" rx="11" fill="#2563eb" />
                  <text x={lx} y={ly + 3.5} textAnchor="middle" fontSize="10" fontWeight="700" fill="#fff">{label}</text>
                </g>
              ) : null}
            </g>
          );
        })}

        {nodes.map((node) => {
          const pos = layout.get(node.id);
          if (!pos) return null;
          const w = 164;
          const h = 54;
          const selectedEdgeTouches = selectedEdgeKey ? selectedEdgeKey.startsWith(`${node.id}->`) || selectedEdgeKey.endsWith(`->${node.id}`) : false;
          return (
            <g
              key={node.id}
              transform={`translate(${pos.x - w / 2}, ${pos.y - h / 2})`}
              style={{ cursor: onNodeClick ? 'pointer' : 'default' }}
              role={onNodeClick ? 'button' : undefined}
              tabIndex={onNodeClick ? 0 : undefined}
              aria-label={`主机 ${node.name}，状态 ${node.status}`}
              onClick={() => onNodeClick?.(node)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  onNodeClick?.(node);
                }
              }}
            >
              <rect width={w} height={h} rx="12" fill="#fff" stroke={selectedEdgeTouches ? '#2563eb' : '#bfdbfe'} strokeWidth={selectedEdgeTouches ? 2 : 1.2} />
              <circle cx="14" cy="18" r="4" fill={nodeColor(node.status)} />
              <text x="24" y="22" fontSize="12.5" fontWeight="700" fill="#0f172a">{truncate(node.name || node.id, 16)}</text>
              <text x="12" y="40" fontSize="10" fill="#64748b" className="mono">{truncate(`${node.ip || '—'}${node.role ? ` · ${node.role}` : ''}`, 26)}</text>
              <title>{`${node.name} · ${node.ip || '—'} · 状态 ${node.status}${node.role ? ` · ${node.role}` : ''}`}</title>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
