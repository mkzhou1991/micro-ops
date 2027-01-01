import { useId, useMemo } from 'react';

export interface ChartSeries {
  name: string;
  labels?: Record<string, string>;
  points: [number, number][];
}

const PALETTE = ['#2563eb', '#0891b2', '#d97706', '#7c3aed', '#059669', '#dc2626', '#64748b', '#db2777', '#4f46e5', '#0d9488', '#ea580c', '#65a30d'];

function tsMs(ts: number): number {
  // Accept unix seconds, milliseconds or ISO-ish strings coerced to number.
  return ts < 1e12 ? ts * 1000 : ts;
}

function tickTime(ms: number, longRange: boolean): string {
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return '';
  const p = (n: number) => String(n).padStart(2, '0');
  return longRange ? `${p(d.getMonth() + 1)}-${p(d.getDate())}` : `${p(d.getHours())}:${p(d.getMinutes())}`;
}

export function fmtChartValue(v: number, unit?: string): string {
  if (!Number.isFinite(v)) return '—';
  if (unit === '%' || unit === 'percent') return `${v.toFixed(1)}%`;
  if (unit === 'B/s' || unit === 'bytes/s') {
    const abs = Math.abs(v);
    if (abs >= 1024 ** 4) return `${(v / 1024 ** 4).toFixed(2)} TiB/s`;
    if (abs >= 1024 ** 3) return `${(v / 1024 ** 3).toFixed(2)} GiB/s`;
    if (abs >= 1024 ** 2) return `${(v / 1024 ** 2).toFixed(2)} MiB/s`;
    if (abs >= 1024) return `${(v / 1024).toFixed(1)} KiB/s`;
    return `${Math.round(v)} B/s`;
  }
  const abs = Math.abs(v);
  if (unit === 'bps') {
    if (abs >= 1e9) return `${(v / 1e9).toFixed(2)} Gbps`;
    if (abs >= 1e6) return `${(v / 1e6).toFixed(2)} Mbps`;
    if (abs >= 1e3) return `${(v / 1e3).toFixed(1)} Kbps`;
    return `${Math.round(v)} bps`;
  }
  if (unit === 'bytes' || unit === 'B') {
    if (abs >= 1024 ** 3) return `${(v / 1024 ** 3).toFixed(2)} GiB`;
    if (abs >= 1024 ** 2) return `${(v / 1024 ** 2).toFixed(1)} MiB`;
    if (abs >= 1024) return `${(v / 1024).toFixed(1)} KiB`;
    return `${Math.round(v)} B`;
  }
  if (unit === 's' || unit === 's/s') {
    const abs = Math.abs(v);
    if (abs >= 86400) return `${(v / 86400).toFixed(2)} d${unit === 's/s' ? '/s' : ''}`;
    if (abs >= 3600) return `${(v / 3600).toFixed(2)} h${unit === 's/s' ? '/s' : ''}`;
    if (abs >= 60) return `${(v / 60).toFixed(1)} min${unit === 's/s' ? '/s' : ''}`;
    return `${v.toFixed(2)}${unit === 's/s' ? ' s/s' : ' s'}`;
  }
  if (unit === '/s' || unit === 'pps') {
    if (Math.abs(v) >= 1e6) return `${(v / 1e6).toFixed(2)} M/s`;
    if (Math.abs(v) >= 1e3) return `${(v / 1e3).toFixed(2)} K/s`;
    return `${v.toFixed(v % 1 === 0 ? 0 : 2)}/s`;
  }
  if (unit === 'boolean') return v ? '1 (是)' : '0 (否)';
  if (abs >= 1e6) return `${(v / 1e6).toFixed(1)}M`;
  if (abs >= 1e3) return `${(v / 1e3).toFixed(1)}K`;
  if (abs < 1 && abs > 0) return v.toFixed(2);
  return Number.isInteger(v) ? String(v) : v.toFixed(1);
}

interface LineChartProps {
  series: ChartSeries[];
  unit?: string;
  height?: number;
  fixedRange?: [number, number];
  emptyText?: string;
  showLegend?: boolean;
}

/** Lightweight dependency-free SVG line chart. */
export function LineChart({ series, unit, height = 220, fixedRange, emptyText = '所选时间范围内暂无指标数据', showLegend = true }: LineChartProps) {
  const gid = useId().replace(/:/g, '');
  const prepared = useMemo(() => {
    return series
      .map((s) => ({
        ...s,
        data: (s.points ?? [])
          .filter((p): p is [number, number] => Array.isArray(p) && p.length >= 2 && Number.isFinite(Number(p[1])))
          .map((p) => [tsMs(Number(p[0])), Number(p[1])] as [number, number])
          .sort((a, b) => a[0] - b[0]),
      }))
      .filter((s) => s.data.length > 0);
  }, [series]);

  const total = prepared.reduce((n, s) => n + s.data.length, 0);
  if (total === 0) {
    return <div className="chart-empty">{emptyText}</div>;
  }

  const W = 760;
  const H = height;
  const m = { l: 52, r: 16, t: 12, b: 28 };
  const iw = W - m.l - m.r;
  const ih = H - m.t - m.b;

  let xmin = Infinity;
  let xmax = -Infinity;
  let ymin = Infinity;
  let ymax = -Infinity;
  for (const s of prepared) {
    for (const [x, y] of s.data) {
      if (x < xmin) xmin = x;
      if (x > xmax) xmax = x;
      if (y < ymin) ymin = y;
      if (y > ymax) ymax = y;
    }
  }
  if (fixedRange) {
    ymin = fixedRange[0];
    ymax = fixedRange[1];
  } else {
    if (ymin === ymax) {
      const pad = Math.max(Math.abs(ymin) * 0.1, 1);
      ymin -= pad;
      ymax += pad;
    } else {
      const pad = (ymax - ymin) * 0.08;
      ymin -= pad;
      ymax += pad;
    }
    ymin = Math.max(0, ymin);
  }
  if (xmin === xmax) {
    xmin -= 60_000;
    xmax += 60_000;
  }
  const xSpan = xmax - xmin;
  const ySpan = ymax - ymin || 1;
  const sx = (x: number) => m.l + ((x - xmin) / xSpan) * iw;
  const sy = (y: number) => m.t + ih - ((Math.min(ymax, Math.max(ymin, y)) - ymin) / ySpan) * ih;

  const yTicks = Array.from({ length: 5 }, (_, i) => ymin + (ySpan * i) / 4);
  const xTicks = Array.from({ length: 5 }, (_, i) => xmin + (xSpan * i) / 4);
  const longRange = xSpan > 36 * 3600 * 1000;

  return (
    <div className="chart-box">
      <svg className="chart-svg" viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`指标趋势图，单位 ${unit ?? ''}`}>
        {yTicks.map((tick, i) => {
          const y = sy(tick);
          return (
            <g key={`y${i}`}>
              <line x1={m.l} x2={W - m.r} y1={y} y2={y} stroke="#e8eef6" strokeWidth="1" />
              <text x={m.l - 8} y={y + 3.5} textAnchor="end" fontSize="10" fill="#94a3b8">{fmtChartValue(tick, unit)}</text>
            </g>
          );
        })}
        {xTicks.map((tick, i) => {
          const x = sx(tick);
          return (
            <text key={`x${i}`} x={x} y={H - 8} textAnchor={i === 0 ? 'start' : i === xTicks.length - 1 ? 'end' : 'middle'} fontSize="10" fill="#94a3b8">
              {tickTime(tick, longRange)}
            </text>
          );
        })}
        {prepared.map((s, si) => {
          const color = PALETTE[si % PALETTE.length];
          const d = s.data.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${sx(x).toFixed(1)},${sy(y).toFixed(1)}`).join(' ');
          const last = s.data[s.data.length - 1];
          return (
            <g key={`${s.name}-${si}`}>
              {prepared.length === 1 ? (
                <>
                  <defs>
                    <linearGradient id={`${gid}-fill-${si}`} x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor={color} stopOpacity="0.18" />
                      <stop offset="100%" stopColor={color} stopOpacity="0" />
                    </linearGradient>
                  </defs>
                  <path
                    d={`${d} L${sx(last[0]).toFixed(1)},${(m.t + ih).toFixed(1)} L${sx(s.data[0][0]).toFixed(1)},${(m.t + ih).toFixed(1)} Z`}
                    fill={`url(#${gid}-fill-${si})`}
                    stroke="none"
                  />
                </>
              ) : null}
              <path d={d} fill="none" stroke={color} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke">
                <title>{`${s.name}${Object.keys(s.labels ?? {}).length ? ` ${JSON.stringify(s.labels)}` : ''}`}</title>
              </path>
              {s.data.length <= 40 ? s.data.map(([x, y], pi) => (
                <circle key={pi} cx={sx(x)} cy={sy(y)} r="2.4" fill="#fff" stroke={color} strokeWidth="1.6">
                  <title>{`${new Date(x).toLocaleString('zh-CN', { hour12: false })} · ${fmtChartValue(y, unit)}`}</title>
                </circle>
              )) : null}
            </g>
          );
        })}
      </svg>
      {showLegend ? (
        <div className="chart-legend">
          {prepared.map((s, si) => {
            const color = PALETTE[si % PALETTE.length];
            const last = s.data[s.data.length - 1];
            const label = s.name || (s.labels ? Object.values(s.labels).filter(Boolean).join(' · ') : '序列');
            return (
              <span key={`${s.name}-${si}`} className="legend-item">
                <i style={{ background: color }} aria-hidden="true" />
                {label}
                <b className="mono" style={{ color: 'var(--ink-2)', fontWeight: 600 }}>{fmtChartValue(last[1], unit)}</b>
              </span>
            );
          })}
        </div>
      ) : null}
    </div>
  );
}

/** Tiny inline sparkline for tables / cards. */
export function Sparkline({ points, width = 120, height = 36, color = '#2563eb', ariaLabel }: { points: [number, number][]; width?: number; height?: number; color?: string; ariaLabel?: string }) {
  const data = (points ?? []).filter((p) => Number.isFinite(Number(p[1])));
  if (data.length < 2) {
    return <svg width={width} height={height} aria-label={ariaLabel ?? '暂无趋势数据'} role="img"><line x1="2" y1={height - 4} x2={width - 2} y2={height - 4} stroke="#e2e8f0" strokeWidth="1" strokeDasharray="3 3" /></svg>;
  }
  let min = Math.min(...data.map((p) => p[1]));
  let max = Math.max(...data.map((p) => p[1]));
  if (min === max) {
    min -= 1;
    max += 1;
  }
  const n = data.length;
  const d = data.map((p, i) => `${i === 0 ? 'M' : 'L'}${((i / (n - 1)) * (width - 4) + 2).toFixed(1)},${(height - 4 - ((p[1] - min) / (max - min)) * (height - 8)).toFixed(1)}`).join(' ');
  const area = `${d} L${width - 2},${height - 2} L2,${height - 2} Z`;
  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} role="img" aria-label={ariaLabel ?? '趋势'} style={{ display: 'block', maxWidth: '100%' }}>
      <path d={area} fill={color} opacity="0.1" stroke="none" />
      <path d={d} fill="none" stroke={color} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}
