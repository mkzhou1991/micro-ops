/* ==========================================================================
   MicroOps Demo · network: live access flows / traffic / ports + threat helpers
   ========================================================================== */
'use strict';

/* ------------------------------ Network helpers ------------------------------ */
function setNetworkTab(t) { state.networkTab = t; render(); }
function setNetworkRange(r) { state.networkRange = r; render(); }
function setPortFilter(f) { state.portFilter = f; render(); }
function setPortHost(h) { state.portHost = h || 'all'; render(); }
function setFlowHost(h) { state.flowHost = h || 'all'; render(); }
function setFlowDir(d) { state.flowDir = d || 'all'; render(); }
function setHostFlowDir(d) { state.hostFlowDir = d || 'all'; render(); }
function setFlowPaused(p) { state.flowPaused = !!p; render(); }
function setThreatSeverity(s) { state.threatSeverity = s; render(); }
function setThreatStatus(s) { state.threatStatus = s; render(); }
function selectThreat(id) { state.threatId = id; render(); }
function openThreat(id) { state.threatId = id; state.view = 'threats'; go('threats'); }

/* ------------------------------ Live flow helpers ------------------------------ */
function hostById(id) { return (state.hosts || []).find(h => h.id === id) || null; }
function flowDirLabel(d) { return d === 'in' ? '入站 · 访问本机' : d === 'out' ? '出站 · 本机发起' : '回环 · 本机内部'; }
function flowDirShort(d) { return d === 'in' ? '入站' : d === 'out' ? '出站' : '回环'; }
function fmtNum(n) { return Math.round(Number(n) || 0).toLocaleString('en-US'); }
function fmtBytes(n) {
  n = Number(n) || 0;
  if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
  if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
  if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
  return Math.round(n) + ' B';
}
function fmtDur(sec) {
  const s = Math.max(0, Math.floor(Number(sec) || 0)), h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), r = s % 60;
  return h > 0 ? h + ':' + String(m).padStart(2, '0') + ':' + String(r).padStart(2, '0') : String(m).padStart(2, '0') + ':' + String(r).padStart(2, '0');
}
function fmtRate(f) {
  const bps = (Number(f.BpsIn) || 0) + (Number(f.BpsOut) || 0);
  const mbps = bps * 8 / 1e6;
  if (mbps >= 1) return mbps.toFixed(2) + ' Mbps';
  const kbps = bps * 8 / 1000;
  return kbps >= 1 ? kbps.toFixed(1) + ' Kbps' : bps.toFixed(0) + ' B/s';
}
function flowRateBps(f) { return (Number(f.BpsIn) || 0) + (Number(f.BpsOut) || 0); }
function sortedFlows(list) { return list.slice().sort((a, b) => flowRateBps(b) - flowRateBps(a)); }
function flowFilterSet(hostScope, dir) { return (state.flows || []).filter(f => (hostScope === 'all' || f.hostId === hostScope) && (dir === 'all' || f.direction === dir)); }
function sumFlow(flows, key) { return flows.reduce((n, f) => n + (Number(f[key]) || 0), 0); }
function flowDirTag(d) {
  const k = d === 'in' ? 'blue' : d === 'out' ? 'violet' : 'neutral';
  return '<span class="tag ' + k + '">' + flowDirShort(d) + '</span>';
}


function netSeries(range) {
  const sets = {
    '1h': { in: [46.2, 48.5, 52.1, 49.6, 53.8, 58.2, 55.7, 52.4, 56.9, 61.3, 59.4, 56.2, 53.8, 57.6, 62.4, 60.1, 57.2, 54.9, 58.4, 56.1, 57.8, 59.6, 57.3, 58.4], out: [14.2, 15.1, 16.0, 15.4, 16.8, 18.4, 17.6, 16.9, 18.2, 20.1, 19.3, 18.2, 17.1, 18.5, 20.6, 19.8, 18.9, 18.0, 19.4, 18.6, 19.1, 19.8, 19.3, 20.1], labels: ['13:20', '13:35', '13:50', '14:05', '14:20'] },
    '6h': { in: [28.4, 31.2, 35.8, 38.1, 42.4, 45.2, 44.8, 48.6, 52.3, 49.7, 54.8, 60.2, 57.6, 53.9, 58.2, 62.1, 59.4, 55.8, 57.4, 60.6, 58.3, 56.9, 59.2, 58.4], out: [11.0, 12.4, 13.2, 13.8, 14.6, 15.2, 15.8, 16.4, 17.1, 16.2, 17.8, 19.2, 18.6, 17.4, 18.8, 20.4, 19.6, 18.2, 18.9, 20.1, 19.4, 18.8, 19.6, 20.1], labels: ['08:20', '09:20', '10:20', '11:20', '12:20', '13:20', '14:20'] },
    '24h': { in: [26.2, 28.8, 32.4, 35.1, 38.6, 41.2, 44.8, 47.6, 52.1, 56.8, 61.4, 58.2, 54.6, 57.9, 62.8, 66.2, 63.4, 59.8, 56.4, 58.9, 61.2, 59.6, 62.1, 58.4], out: [10.2, 10.8, 11.4, 12.1, 13.4, 14.2, 15.1, 15.8, 16.4, 17.2, 18.6, 18.0, 17.1, 17.8, 19.2, 20.6, 19.8, 19.1, 18.4, 18.9, 19.6, 19.2, 19.8, 20.1], labels: ['昨日 14:00', '18:00', '22:00', '02:00', '06:00', '10:00', '14:00'] },
    '7d': { in: [33.2, 35.8, 42.6, 38.4, 51.2, 46.8, 58.4], out: [12.4, 13.2, 15.1, 14.6, 17.2, 16.8, 20.1], labels: ['12-25', '12-26', '12-27', '12-28', '12-29', '12-30', '12-31'] }
  };
  return sets[range] || sets['24h'];
}
function trafficChart(inPts, outPts, labels, cap, height) {
  const W = 760, H = height || 228, L = 46, R = 14, T = 14, B = 26;
  const peak = Math.max(cap, ...inPts, ...outPts) * 1.08;
  const x = i => L + (i / (inPts.length - 1)) * (W - L - R);
  const y = v => T + (1 - v / peak) * (H - T - B);
  const line = pts => pts.map((v, i) => x(i).toFixed(1) + ',' + y(v).toFixed(1)).join(' ');
  const area = pts => 'M ' + x(0).toFixed(1) + ' ' + y(pts[0]).toFixed(1) + ' ' + pts.map((v, i) => 'L ' + x(i).toFixed(1) + ' ' + y(v).toFixed(1)).join(' ') + ' L ' + x(pts.length - 1).toFixed(1) + ' ' + y(0).toFixed(1) + ' L ' + x(0).toFixed(1) + ' ' + y(0).toFixed(1) + ' Z';
  let grid = '';
  for (let i = 0; i <= 4; i++) {
    const v = peak * i / 4, yy = y(v);
    grid += `<line x1="${L}" y1="${yy.toFixed(1)}" x2="${W - R}" y2="${yy.toFixed(1)}" stroke="#e8edf5" stroke-width="1"/><text x="${L - 7}" y="${(yy + 3.5).toFixed(1)}" text-anchor="end" font-size="10" fill="#94a3b8">${Math.round(v)}</text>`;
  }
  let xl = '';
  labels.forEach((lb, i) => { const lx = L + (i / (labels.length - 1)) * (W - L - R); xl += `<text x="${lx.toFixed(1)}" y="${H - 6}" text-anchor="${i === 0 ? 'start' : i === labels.length - 1 ? 'end' : 'middle'}" font-size="10" fill="#94a3b8">${esc(lb)}</text>`; });
  const capY = y(cap);
  const inLast = x(inPts.length - 1).toFixed(1) + ',' + y(inPts[inPts.length - 1]).toFixed(1);
  const outLast = x(outPts.length - 1).toFixed(1) + ',' + y(outPts[outPts.length - 1]).toFixed(1);
  return `<svg class="chart-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="集群入口与出口流量趋势图"><defs><linearGradient id="trafficIn" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stop-color="#2563eb" stop-opacity=".24"/><stop offset="100%" stop-color="#2563eb" stop-opacity="0"/></linearGradient><linearGradient id="trafficOut" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stop-color="#8b5cf6" stop-opacity=".18"/><stop offset="100%" stop-color="#8b5cf6" stop-opacity="0"/></linearGradient></defs>${grid}${xl}<text x="${L - 7}" y="${T + 7}" text-anchor="end" font-size="9.5" fill="#94a3b8">Mbps</text><path d="${area(inPts)}" fill="url(#trafficIn)"/><path d="${area(outPts)}" fill="url(#trafficOut)"/><line x1="${L}" y1="${capY.toFixed(1)}" x2="${W - R}" y2="${capY.toFixed(1)}" stroke="#f59e0b" stroke-width="1.4" stroke-dasharray="5 4"/><rect x="${W - R - 138}" y="${(capY - 17).toFixed(1)}" width="136" height="15" rx="4" fill="#fffbeb" stroke="#fde68a"/><text x="${W - R - 70}" y="${(capY - 6).toFixed(1)}" text-anchor="middle" font-size="9.5" fill="#b45309">上联容量 ${cap} Mbps</text><polyline points="${line(inPts)}" fill="none" stroke="#2563eb" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"/><polyline points="${line(outPts)}" fill="none" stroke="#8b5cf6" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/><circle cx="${inLast.split(',')[0]}" cy="${inLast.split(',')[1]}" r="4" fill="#fff" stroke="#2563eb" stroke-width="2.2"/><circle cx="${outLast.split(',')[0]}" cy="${outLast.split(',')[1]}" r="4" fill="#fff" stroke="#8b5cf6" stroke-width="2.2"/></svg>`;
}

function renderNetwork() {
  const tab = state.networkTab || 'topology';
  const tabs = [['topology', '实时流量拓扑', 'M2b'], ['access', '实时访问会话', 'M2b'], ['traffic', '流量趋势图', 'M1'], ['ports', '端口与访问策略', 'M2b']];
  const body = tab === 'ports' ? netTabPorts() : tab === 'traffic' ? netTabTraffic() : tab === 'access' ? netTabAccess() : netTabTopology();
  return head('网络与端口', '先看「谁在和谁通信」：默认是主机间实时流量拓扑（A 机器 → B 机器，箭头为真实发起方 → 接收方；节点与连线可点击，2 秒刷新）；再看源→目的实时访问会话、聚合流量趋势与端口访问策略。端口访问策略支持按端口设置仅本机 / 白名单 / 黑名单，名单可按 IP 组 / 主机组配置；策略是受控动作（预览→原因→确认→Job→审计），只叠加 drop 限制、不放开现有防火墙、不改服务绑定。端口 / 会话 / 进程始终归属具体主机；每网卡实时流量在主机详情 → 指标。', null, 'P-NET-01（M1） / P-NET-02 · P-NET-03（M2b）', `<span class="ph m2b">M2b · 流量拓扑 / 访问策略</span><span class="ph m1">M1 · 流量趋势</span><button class="btn sm" onclick="toast('演示：流量、端口、访问清单与策略可导出 CSV（生产实现受权限与审计约束）。','info')">${icon('download')} 导出（演示）</button>`)
  + `<div class="tabs">${tabs.map(([k, l, p]) => `<button class="tab ${tab === k ? 'active' : ''}" onclick="setNetworkTab('${k}')">${l} <span class="ph ${p.toLowerCase()}" style="margin-left:2px">${p}</span></button>`).join('')}</div>` + body;
}
function netTabTraffic() {
  const ser = netSeries(state.networkRange);
  const series = { totalIn: 58.4, totalOut: 20.1 };
  // Use 24h series as current values, scaled labels reflect selected range; 1h/6h/7d trend data are also consistent at last point.
  return `<div class="grid g5 mb16">
      <div class="kpi"><div class="kpi-ic blue">${icon('download')}</div><div><div class="kpi-label">入口吞吐（全集群）</div><div class="kpi-val">58.4<small> Mbps</small></div><div class="kpi-note"><b>+12.4%</b> 较 1 小时均值</div></div></div>
      <div class="kpi"><div class="kpi-ic violet">${icon('activity')}</div><div><div class="kpi-label">出口吞吐（全集群）</div><div class="kpi-val">20.1<small> Mbps</small></div><div class="kpi-note">峰值 26.1 Mbps · 0 丢包</div></div></div>
      <div class="kpi"><div class="kpi-ic cyan">${icon('zap')}</div><div><div class="kpi-label">包速率</div><div class="kpi-val">18.4k<small> pps</small></div><div class="kpi-note">集群合计 · 15s 采样</div></div></div>
      <div class="kpi"><div class="kpi-ic amber">${icon('link')}</div><div><div class="kpi-label">活跃连接</div><div class="kpi-val">1,284</div><div class="kpi-note">ESTABLISHED 982 · TIME_WAIT 226</div></div></div>
      <div class="kpi"><div class="kpi-ic green">${icon('shield')}</div><div><div class="kpi-label">错误 / 丢包</div><div class="kpi-val">0.02<small>%</small></div><div class="kpi-note">0 errors · 2 drops（近 1h）</div></div></div>
    </div>
    <div class="grid" style="grid-template-columns:minmax(0,1.55fr) minmax(0,1fr);gap:16px;align-items:start">
      <div class="card chart-card"><div class="card-head"><div><h3 class="card-title">${icon('activity')} 集群流量趋势图 · 入口 / 出口</h3><div class="card-sub">集群全部在线主机汇总 · 15s 采样 · VictoriaMetrics 保留 30 天 · 时间范围可切换</div></div><div class="spacer"></div><div class="seg">${['1h', '6h', '24h', '7d'].map(r => `<button class="${state.networkRange === r ? 'active' : ''}" onclick="setNetworkRange('${r}')">${r}</button>`).join('')}</div></div><div class="card-body" style="padding-top:10px">
          <div class="row between mb8"><div class="row" style="gap:18px"><span class="kpi-label">当前入口 <b class="mono" style="font-size:18px;color:var(--ink)">${ser.in[ser.in.length - 1].toFixed(1)} Mbps</b></span><span class="kpi-label">当前出口 <b class="mono" style="font-size:18px;color:var(--ink)">${ser.out[ser.out.length - 1].toFixed(1)} Mbps</b></span></div><span class="small muted">上联利用率 48.7% · 阈值 >80% 告警</span></div>
          ${trafficChart(ser.in, ser.out, ser.labels, 120, 232)}
          <div class="chart-legend"><span><i></i>入口（Inbound）Mbps</span><span><i style="background:#8b5cf6"></i>出口（Outbound）Mbps</span><span><i class="dash"></i>上联容量 120 Mbps</span><span style="margin-left:auto">${icon('info', 'ic-sm')} 演示数据；每网卡实时流量见主机详情 → 指标</span></div>
        </div></div>
      <div class="stack">
        <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('info')} 流量阈值与解读</h3><div class="card-sub">与告警规则共用同一指标目录</div></div></div><div class="card-body" style="padding-top:6px">
          <div class="mini-list" style="margin-bottom:10px"><div class="mini-row"><span class="tag green">正常</span><div><div class="m-title">入向利用率 48.7%（58.4 / 120 Mbps）</div><div class="m-sub">距离 warning 阈值 80% 仍有 37.6 Mbps 余量</div></div></div><div class="mini-row"><span class="tag">峰值</span><div><div class="m-title">最近 1h 峰值 66.2 Mbps · 未触发告警</div><div class="m-sub">13:20 左右出现备份上传带来出口脉冲</div></div></div><div class="mini-row"><span class="tag blue">采集</span><div><div class="m-title">/proc/net/dev + /proc/net/snmp</div><div class="m-sub">每 15s 采样，丢包/错误计数有上升即告警</div></div></div></div>
          <div class="row"><button class="btn sm" onclick="go('alerts')">查看网络相关告警</button><button class="btn sm" onclick="openHost('web-01','metrics')">单机网络指标 ${icon('chevron', 'ic-sm')}</button></div>
        </div>
        <div class="note-card"><h4>${icon('activity')} 网络流量趋势图包含什么</h4><p>集群入口/出口带宽、包速率、错误/丢包与并发连接与 7d/30d 趋势；仅使用已有核心指标，<b>不抓包、不做 DPI</b>。主机间 A→B 实时流量拓扑在「实时流量拓扑」Tab，端点级会话在「实时访问会话」Tab；<b>每网卡实时流量在主机详情 →「指标」Tab 查看</b>。</p></div>
      </div>
    </div>
    <div class="card mt16"><div class="card-head"><div><h3 class="card-title">${icon('layers')} 实时访问 Top 3 预览 <span class="ph m2b" style="margin-left:4px">M2b</span></h3><div class="card-sub">按速率排序的源→目的会话（conntrack / sock_diag / ss，2s 采样）· 只读，不做抓包 / DPI</div></div><div class="spacer"></div><button class="btn sm" onclick="setNetworkTab('access')">打开实时访问会话 ${icon('chevron', 'ic-sm')}</button></div><div class="card-body" style="padding-top:6px"><div class="grid g3" style="gap:10px">${DATA.networkTalkersFlaggedPreview().map(t => `<div class="mini-row" style="display:block;border:1px solid ${t.flag ? '#fed7aa' : 'var(--line)'};border-radius:11px;padding:10px 12px;background:${t.flag ? '#fff7ed' : '#fbfcfe'};cursor:pointer" onclick="${t.action}"><div class="row between"><span class="tag ${t.flag ? 'amber' : ''}">${t.flag ? '情报 / 暴露面告警' : '正常连接'}</span><b class="mono" style="font-size:12.5px">${esc(t.rate)}</b></div><div class="m-title" style="margin-top:7px;font-size:12.5px">${esc(t.title)}</div><div class="m-sub">${esc(t.sub)}</div></div>`).join('')}</div></div></div>`;
}
/* small helper on DATA-like object to keep the preview list close to network page code */
DATA.networkTalkersFlaggedPreview = function () {
  return sortedFlows(state.flows || []).slice(0, 3).map(f => ({
    title: `${f.src}:${f.srcPort} → ${f.dst}:${f.dstPort}`,
    sub: `${f.hostId} · ${f.process || '未知进程'} · ${f.proto} · 包 ${fmtNum(f.packetsIn + f.packetsOut)} · 持续 ${fmtDur(f.durationSec)}`,
    rate: fmtRate(f), flag: !!(f.intelHit || f.threatId),
    action: f.threatId ? `openThreat('${f.threatId}')` : `openFlow('${f.id}')`
  }));
};

/* ------------------------------ Ports tab ------------------------------ */
function exposureTag(e) { return e === 'public' ? '<span class="tag amber">公网</span>' : e === 'internal' ? '<span class="tag blue">仅内网</span>' : '<span class="tag">仅回环</span>'; }
function netTabPorts() {
  const allPorts = state.ports || [];
  const hostScope = state.portHost && state.portHost !== 'all' ? state.portHost : 'all';
  const ports = hostScope === 'all' ? allPorts : allPorts.filter(p => p.host === hostScope);
  const total = ports.length, pub = ports.filter(p => p.exposure === 'public').length, nonbase = ports.filter(p => !p.baseline).length;
  const aclManaged = ports.filter(p => ['local_only', 'allowlist', 'denylist'].includes(aclState(p).mode)).length;
  const filtered = ports.filter(p => state.portFilter === 'all' ? true : state.portFilter === 'nonbase' ? !p.baseline : p.exposure === 'public');
  const chips = [['all', '全部端口', total], ['nonbase', '非基线（需确认）', nonbase], ['public', '公网暴露', pub]];
  const hostOptions = ['all', ...Array.from(new Set(allPorts.map(p => p.host)))];
  const rows = filtered.map(p => `<tr style="${p.baseline ? '' : 'background:#fffbf5'}">
      <td><button class="link-btn strong" onclick="openHost('${p.host}','network')">${esc(p.host)}</button>${(state.hosts.find(h => h.id === p.host) || {}).status === 'offline' ? ' <span class="tag amber">离线 · 最后快照</span>' : ''}<div class="sub">${esc(p.service || '')}</div></td>
      <td><span class="mono strong" style="font-size:13px">${p.port}</span><span class="small muted">/${esc(p.proto)}</span></td>
      <td class="mono small">${esc(p.bind)}:${p.port}</td>
      <td><div class="small">${esc(p.process)}</div><div class="sub">helper 只读采集 · 进程 / 容器映射</div></td>
      <td>${exposureTag(p.exposure)}</td>
      <td>${aclSummaryHtml(p)}</td>
      <td>${p.baseline ? pill('基线内', 'ok', true) : pill('非基线 · 新增', 'warn', true)}</td>
      <td class="small muted">${esc(p.first)}</td>
      <td><div class="actions"><button class="btn xs primary" onclick="openPortAcl('${p.id}')">访问策略</button>${p.baseline ? '' : `<button class="btn xs" onclick="openSetBaseline('${p.id}')">设为基线</button>`}<button class="btn xs" onclick="openHost('${p.host}','network')">主机</button></div></td></tr>`).join('');
  return `<div class="warn-banner">${icon('shield')}<div><b>M2b 功能：端口强制归属具体主机；访问策略受控生效。</b>端口由 helper 只读采集（<code>/proc/net/tcp{,6}</code> / UDP / sock_diag，inode → 进程 / 容器映射），不执行端口扫描。按端口配置 <b>仅本机 / 白名单 / 黑名单</b>（白名单、黑名单可按 IP 组或主机组设置）；策略变更 = <b>预览 → 原因 → 确认 → Job → 审计</b>，由 helper 写入主机 nftables 专用表（<b>只叠加 drop 限制，不放开现有防火墙、不改服务监听</b>）；<b>不自动封禁</b>，自动封禁 / 主机隔离仍为 M3 规划。离线主机只显示最后策略，策略应用会被拒绝。</div></div>
    <div class="grid g4 mb16">
      <div class="kpi"><div class="kpi-ic blue">${icon('link')}</div><div><div class="kpi-label">监听端口（${hostScope === 'all' ? '全部主机' : esc(hostScope)}）</div><div class="kpi-val">${total}</div><div class="kpi-note">${esc(hostScope === 'all' ? 'TCP / UDP · 端口强制归属主机' : 'TCP / UDP · 主机范围')}</div></div></div>
      <div class="kpi"><div class="kpi-ic amber">${icon('eye')}</div><div><div class="kpi-label">公网监听（0.0.0.0 / ::）</div><div class="kpi-val">${pub}</div><div class="kpi-note">绑定地址视角；真实可达还取决于防火墙与策略</div></div></div>
      <div class="kpi"><div class="kpi-ic ${nonbase ? 'red' : 'green'}">${icon('alert')}</div><div><div class="kpi-label">非基线端口（需确认）</div><div class="kpi-val">${nonbase}</div><div class="kpi-note">${nonbase ? (hostScope === 'all' ? ports.filter(p => !p.baseline).map(p => p.port + '/' + p.proto).join(' · ') + ' · 已生成威胁告警' : '本机新增监听 · 已生成威胁告警') : '当前范围无新增非基线端口'}</div></div></div>
      <div class="kpi"><div class="kpi-ic green">${icon('lock')}</div><div><div class="kpi-label">访问策略（受控）</div><div class="kpi-val">${aclManaged}<small> / ${total}</small></div><div class="kpi-note">仅本机 / 白名单 / 黑名单 · 变更写审计</div></div></div>
    </div>
    <div class="row mb12"><label class="small muted" for="portHostSel">所属主机</label><select class="input" id="portHostSel" style="max-width:240px" onchange="setPortHost(this.value)">${hostOptions.map(id => `<option value="${id}" ${hostScope === id ? 'selected' : ''}>${id === 'all' ? '全部主机（跨主机聚合）' : id + ' · 单机端口'}</option>`).join('')}</select>${hostScope !== 'all' ? `<button class="btn sm" onclick="openHost('${hostScope}','network')">打开 ${esc(hostScope)} 主机网络详情 ${icon('chevron', 'ic-sm')}</button>` : ''}<span class="small muted" style="margin-left:auto">端口必须归属某台主机；全局页仅聚合</span></div>
    <div class="row mb12" style="flex-wrap:wrap"><div class="chips">${chips.map(([k, l, c]) => `<button class="chip ${state.portFilter === k ? 'active' : ''}" onclick="setPortFilter('${k}')">${l}<span class="cnt">${c}</span></button>`).join('')}</div><div class="spacer"></div><div class="row"><button class="btn sm" onclick="openAclGroupsModal()">${icon('filter', 'ic-sm')} 名单组管理</button><button class="btn sm" onclick="toast('演示：已重新采集监听端口（helper 只读采样），无新增端口。','info')">${icon('refresh')} 刷新端口清单</button></div></div>
    <div class="table-wrap"><table class="table" id="portsTable"><thead><tr><th>主机 / 归属</th><th>端口 / 协议</th><th>绑定地址</th><th>进程 / 容器</th><th>暴露面（绑定）</th><th>访问策略</th><th>端口基线</th><th>首次发现</th><th>操作</th></tr></thead><tbody>${rows || '<tr><td colspan="9" class="center muted" style="padding:24px">该筛选下没有端口</td></tr>'}</tbody></table></div>
    <div class="grid g3 mt16">
      <div class="note-card"><h4>${icon('lock')} 访问策略怎么工作</h4><p>按端口设置：<b>不限制</b>（沿用现有防火墙）/ <b>仅本机</b>（丢弃非回环来源）/ <b>仅白名单</b>（只允许来源组）/ <b>黑名单</b>（拒绝来源组）。白名单 / 黑名单可引用 <b>IP 组（CIDR）</b> 或 <b>主机组（成员主机 IP 动态展开）</b>。生效方式：预览 → 原因 → 勾选确认 → Job → 审计；helper 只向 nftables 专用表写 drop，不添加 accept、不放开现有防火墙、不改服务绑定；失败回滚。查看现有防火墙全量规则属 M3 安全基线；本页只管理本平台下发的端口访问策略。<br><b>设为基线</b>只标记预期监听并写审计，不修改防火墙或服务。</p></div>
      <div class="note-card"><h4>${icon('info')} 绑定暴露面 ≠ 真实可达</h4><p><span class="tag amber">公网</span> 仅表示绑定 <code>0.0.0.0</code> / <code>::</code>；<span class="tag blue">仅内网</span> / <span class="tag">仅回环</span> 为绑定地址。真实可达性 = 绑定地址 ∩ 主机现有防火墙 ∩ 本平台访问策略。仅回环监听（127.0.0.1）无需额外策略；要让外部访问只绑定回环的端口，需要变更服务绑定（不属于端口策略，需人工变更流程）。</p></div>
      <div class="note-card"><h4>${icon('x')} 明确边界</h4><p>不做全端口扫描；<b>不自动封禁 / 不自动阻断</b>——端口访问策略必须由管理员 / 授权运维人工配置并经预览确认，生成 Job 与审计；威胁告警不会自动修改防火墙。不做任意 nftables / iptables 规则编辑；<b>主机隔离 / 自动封禁</b>仍为 M3 规划；不做抓包 / 载荷 / DPI。</p></div>
    </div>`;
}


function openSetBaseline(id) {
  const p = (state.ports || []).find(x => x.id === id); if (!p) return;
  openModal(`<div class="modal" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>设为端口基线 · 确认预期监听</h3><div class="m-sub">${esc(p.host)} · ${p.port}/${esc(p.proto)} · ${esc(p.bind)}:${p.port} · ${esc(p.process)}</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body">
    <div class="risk-banner l2">${icon('alert')}<div><b>设为基线 = 确认该监听端口是预期行为。</b>不会修改防火墙、不会重启服务、不会删除任何东西；操作写入审计与时间线。${p.note ? '<br><span class="small">' + esc(p.note) + '</span>' : ''}</div></div>
    <dl class="kv mb12"><dt>暴露面</dt><dd>${exposureTag(p.exposure)} ${p.exposure === 'public' ? '（绑定所有地址）' : p.exposure === 'internal' ? '（内网地址）' : '（仅本机回环）'}</dd><dt>当前状态</dt><dd>非基线 · 首次发现 ${esc(p.first)}</dd><dt>关联威胁</dt><dd>${(state.threats || []).filter(t => t.relatedPort === p.id && t.hostId === p.host && t.status === 'open').map(t => `${esc(t.id)} · ${esc(t.title)}`).join('<br>') || '无'}</dd></dl>
    <div class="field"><label for="baselineReason">设为基线的原因（必填，写入审计）</label><textarea class="input" id="baselineReason" rows="2" placeholder="例如：shop-web 发布需要对外提供 8080，已确认并由安全评审通过"></textarea></div>
    <div class="small muted">${icon('info', 'ic-sm')} 如果这不是预期端口，请取消并回到威胁告警 / 主机侧按变更流程处理；端口访问策略可在「端口与访问策略」中由管理员 / 授权运维按组配置（预览→原因→确认→Job→审计，只叠加限制）；主机隔离仍为 M3 规划。</div>
  </div><div class="modal-foot"><button class="btn" onclick="closeModal()">取消</button><button class="btn primary" onclick="confirmSetBaseline('${p.id}')">确认设为基线</button></div></div>`);
}
function confirmSetBaseline(id) {
  const reason = ($('#baselineReason') && $('#baselineReason').value || '').trim();
  if (reason.length < 4) { toast('请填写至少 4 个字的原因（会写入审计）。', 'warn'); return; }
  const p = (state.ports || []).find(x => x.id === id); if (!p) return;
  p.baseline = true; p.baselineAt = '今天 ' + nowTime();
  const acked = [];
  (state.threats || []).forEach(t => { if (t.relatedPort === p.id && t.hostId === p.host && t.status === 'open') { t.status = 'acked'; t.ackNote = '已设为端口基线（管理员确认）'; acked.push(t.id); } });
  logAudit({ action: 'PORT_BASELINE_SET', target: `${p.host}:${p.port}/${p.proto} · ${p.process} · 原因：${reason}`, result: '成功' });
  acked.forEach(tid => logAudit({ action: 'THREAT_ACK', target: `${tid} · 关联端口基线确认` }));
  closeModal(); toast(`已将 ${esc(p.host)}:${p.port}/${esc(p.proto)} 设为基线${acked.length ? '，关联威胁 ' + acked.join('、') + ' 已确认' : ''}（演示）。`, 'success', '端口基线已更新'); render();
}

/* ------------------------------ Host network tab (M2b) ------------------------------ */
function hostTabNetwork(h) {
  const ports = (state.ports || []).filter(p => p.host === h.id);
  const pub = ports.filter(p => p.exposure === 'public').length, nonbase = ports.filter(p => !p.baseline).length;
  const offline = h.status !== 'online';
  const allFlows = flowFilterSet(h.id, 'all');
  const dir = state.hostFlowDir || 'all';
  const flows = flowFilterSet(h.id, dir);
  const dirDefs = [['all', '全部'], ['in', '谁访问了我（入站）'], ['out', '我访问了谁（出站）'], ['loop', '回环']];
  const portRows = ports.map(p => `<tr style="${p.baseline ? '' : 'background:#fffbf5'}">
      <td><button class="link-btn mono strong" style="font-size:13px" onclick="go('network',{networkTab:'ports',portHost:'${h.id}',portFilter:'all'})">${p.port}/${esc(p.proto)}</button></td>
      <td class="mono small">${esc(p.bind)}:${p.port}</td>
      <td><div class="small">${esc(p.process)}</div><div class="sub">${esc(p.service || '')}</div></td>
      <td>${exposureTag(p.exposure)}</td>
      <td>${aclSummaryHtml(p)}</td>
      <td>${p.baseline ? pill('基线内', 'ok', true) : pill('非基线 · 新增', 'warn', true)}</td>
      <td class="small muted">${esc(p.first)}</td>
      <td><div class="actions"><button class="btn xs primary" onclick="openPortAcl('${p.id}')">访问策略</button>${p.baseline ? `<button class="btn xs" onclick="toast('端口 ${p.port}/${esc(p.proto)} 归属 ${esc(h.id)}，当前在基线内。','info')">基线详情</button>` : `<button class="btn xs" onclick="openSetBaseline('${p.id}')">设为基线</button>`}</div></td>
    </tr>`).join('');
  const pauseBtn = offline ? `<span class="tag amber">离线 · 最后快照（不刷新）</span>` : `<button class="btn sm" id="flowPauseBtn" onclick="setFlowPaused(${state.flowPaused ? 'false' : 'true'})">${state.flowPaused ? icon('play') + ' 继续实时刷新' : icon('clock') + ' 暂停刷新'}</button>`;
  return `<div class="warn-banner blue">${icon('info')}<div><b>端口、实时访问与访问策略均按主机独立维护：</b>以下端口、进程与实时会话全部属于 <b>${esc(h.id)}</b>（${esc(h.ip)}）的网络命名空间 / 容器映射；全局「网络与端口」页只是跨主机聚合视图，可按主机筛选。主机当前离线时显示离线前最后快照（不刷新），端口访问策略的写操作会被立即拒绝。${offline ? ' <b>主机当前离线。</b>' : ''}</div></div>
    <div id="flowKpiBox">${hostFlowKpisHtml(h.id, allFlows)}</div>
    <div class="card mb12" style="box-shadow:none"><div class="card-body" style="padding:12px 14px"><div class="row between" style="gap:12px;flex-wrap:wrap">
      <div class="row" style="gap:8px;flex-wrap:wrap"><b style="font-size:13px">${icon('layers', 'ic-sm')} 实时访问 · 谁访问了我 / 我访问了谁</b><div class="chips">${dirDefs.map(([k, l]) => `<button class="chip ${dir === k ? 'active' : ''}" onclick="setHostFlowDir('${k}')">${l}<span class="cnt">${allFlows.filter(f => k === 'all' || f.direction === k).length}</span></button>`).join('')}</div></div>
      <div class="row"><span class="small muted">${icon('clock', 'ic-sm')} ${offline ? '最后快照：' + esc(h.heartbeat) : '2s 采样 · 最近刷新 <b id="flowUpdatedAt">' + esc(state.flowUpdatedAt) + '</b>'}${state.flowPaused && !offline ? ' · <span class="tag amber">已暂停</span>' : ''}</span>${pauseBtn}</div>
    </div></div></div>
    <div id="flowLiveRoot" data-mode="host" data-host="${h.id}"><div id="flowGraphSlot">${flowGraphCard(flows, 'host', h.id, offline ? '离线 · 最后快照（' + h.heartbeat + '）' : null)}</div><div id="flowTableSlot">${flowTableCard(flows, {mode:'host', hostId:h.id})}</div></div>
    <div class="section-head" style="margin-top:20px"><h2 style="font-size:14.5px">监听端口 · 访问策略 · 主机级基线</h2><p>${esc(h.id)} 的监听端口（${ports.length} 个：公网 ${pub} · 非基线 ${nonbase}），来自 helper 只读解析 <code>/proc/net/tcp{,6}</code> / UDP / sock_diag；访问策略按端口配置，仅叠加限制</p></div>
    <div class="table-wrap"><table class="table" id="hostPortsTable"><thead><tr><th>端口 / 协议</th><th>绑定地址</th><th>进程 / 容器</th><th>暴露面（绑定）</th><th>访问策略</th><th>端口基线</th><th>首次发现</th><th>操作</th></tr></thead><tbody>${portRows || '<tr><td colspan="8" class="center muted" style="padding:24px">该主机暂无监听端口快照</td></tr>'}</tbody></table></div>
    <div class="row mt12" style="flex-wrap:wrap;gap:8px"><button class="btn sm" onclick="go('network',{networkTab:'ports',portHost:'${h.id}',portFilter:'all'})">在全局页按本机筛选端口 ${icon('chevron', 'ic-sm')}</button><button class="btn sm" onclick="go('network',{networkTab:'access',flowHost:'${h.id}',flowDir:'all'})">在全局页查看本机实时访问 ${icon('chevron', 'ic-sm')}</button><button class="btn sm" onclick="go('network',{networkTab:'topology'})">查看主机间流量拓扑 ${icon('chevron', 'ic-sm')}</button><button class="btn sm" onclick="openAclGroupsModal()">${icon('filter', 'ic-sm')} 名单组管理</button></div>
    <div class="grid g3 mt16">
      <div class="note-card"><h4>${icon('shield')} 主机级端口基线</h4><p>端口基线按 <code>host_id + proto + bind_addr + port</code> 独立维护；非基线或绑定地址变化会生成该主机的威胁告警（如 T-9004 / T-9006）并进入时间线。设为基线需原因并写审计，<b>只标记预期监听，不修改防火墙与访问策略</b>。</p></div>
      <div class="note-card"><h4>${icon('box')} 容器端口与访客归属</h4><p>容器端口通过宿主机暴露端口（docker-proxy）映射到容器，如 <code>${h.id === 'docker-01' ? '8080 → shop-web；9000 仅 127.0.0.1 → order-api；9100 仅回环' : '本机若运行容器，需开启 container.read；当前未检测到容器端口映射'}</code>；实时访问里的容器会话同样带 <code>host_id</code> 与容器名，不脱离主机存在。</p></div>
      <div class="note-card"><h4>${icon('lock')} 边界</h4><p>只读采样五元组、包 / 字节计数与时长，并关联进程 / 容器归属；绑定地址不等于真实可达：真实可达性 = 绑定地址 ∩ 主机现有防火墙 ∩ 本平台端口访问策略（上表「访问策略」列）。<b>访问策略是受控动作</b>：预览 → 原因 → 确认 → Job → 审计，helper 只向 nftables 专用表叠加 drop 限制，不放开现有防火墙、不改服务监听；失败回滚。<b>不做载荷解析 / 抓包 / DPI</b>；持续时长从首次观测起算（2s 采样，短连接可能漏采）。自动封禁 / 主机隔离仅 M3 规划。</p></div>
    </div>`;
}


/* ------------------------------ Host-to-host live traffic topology (A → B) ------------------------------ */
const TOPO_LAYOUT = {
  'web-01': { x: 405, y: 165 }, 'docker-01': { x: 50, y: 45 }, 'db-01': { x: 760, y: 45 },
  'cache-01': { x: 50, y: 300 }, 'nas-01': { x: 760, y: 300 }, 'edge-01': { x: 405, y: 330 }
};
const TOPO_GEOMETRY = {
  'web-01→docker-01': { d: 'M 405 201 C 335 201, 318 81, 240 81', x1: 405, y1: 201, x2: 240, y2: 81, lx: 320, ly: 132 },
  'web-01→db-01': { d: 'M 595 201 C 665 201, 690 81, 760 81', x1: 595, y1: 201, x2: 760, y2: 81, lx: 678, ly: 132 },
  'web-01→nas-01': { d: 'M 595 235 C 670 235, 690 336, 760 336', x1: 595, y1: 235, x2: 760, y2: 336, lx: 678, ly: 282 },
  'docker-01→db-01': { d: 'M 240 81 C 380 14, 620 14, 760 81', x1: 240, y1: 81, x2: 760, y2: 81, lx: 500, ly: 31 }
};
function fmtBps(bps) {
  bps = Number(bps) || 0; const mbps = bps * 8 / 1e6;
  if (mbps >= 1) return mbps.toFixed(2) + ' Mbps';
  return (bps * 8 / 1e3).toFixed(1) + ' Kbps';
}
function hostIdByIp(ip) { const h = (state.hosts || []).find(x => x.ip === ip); return h ? h.id : null; }
function topoArrow(x1, y1, x2, y2, size) {
  const dx = x2 - x1, dy = y2 - y1, len = Math.hypot(dx, dy) || 1;
  const ux = dx / len, uy = dy / len, bx = x2 - ux * size, by = y2 - uy * size;
  const px = -uy * size * 0.55, py = ux * size * 0.55;
  return 'M ' + x2.toFixed(1) + ' ' + y2.toFixed(1) + ' L ' + (bx + px).toFixed(1) + ' ' + (by + py).toFixed(1) + ' L ' + (bx - px).toFixed(1) + ' ' + (by - py).toFixed(1) + ' Z';
}
function topoEdges() {
  const seen = new Map();
  (state.flows || []).forEach(f => {
    const srcHost = f.srcHost || hostIdByIp(f.src), dstHost = f.dstHost || hostIdByIp(f.dst);
    if (!srcHost || !dstHost || srcHost === dstHost) return;
    const a = f.src + ':' + f.srcPort, b = f.dst + ':' + f.dstPort;
    const ck = f.proto + '|' + [a, b].sort().join('|');
    const prev = seen.get(ck);
    if (!prev) { seen.set(ck, f); return; }
    const prevOnline = (hostById(prev.hostId) || {}).status === 'online' ? 1 : 0;
    const curOnline = (hostById(f.hostId) || {}).status === 'online' ? 1 : 0;
    if (curOnline > prevOnline || (curOnline === prevOnline && flowRateBps(f) > flowRateBps(prev))) seen.set(ck, f);
  });
  const pairs = new Map();
  seen.forEach(f => {
    const srcHost = f.srcHost || hostIdByIp(f.src), dstHost = f.dstHost || hostIdByIp(f.dst);
    const key = srcHost + '→' + dstHost;
    const e = pairs.get(key) || { src: srcHost, dst: dstHost, rateBps: 0, packets: 0, bytes: 0, connections: 0, flows: [], intelHit: false, threatIds: [] };
    e.flows.push(f); e.connections++; e.rateBps += flowRateBps(f); e.packets += f.packetsIn + f.packetsOut; e.bytes += f.bytesIn + f.bytesOut;
    if (f.intelHit) e.intelHit = true;
    if (f.threatId && !e.threatIds.includes(f.threatId)) e.threatIds.push(f.threatId);
    pairs.set(key, e);
  });
  return Array.from(pairs.values()).sort((a, b) => b.rateBps - a.rateBps);
}
function topoGraphSvg(edges) {
  const W = 1000, H = 420, boxW = 190, boxH = 72;
  const hosts = (state.hosts || []).filter(h => h.status !== 'pending' && TOPO_LAYOUT[h.id]);
  let svgEdges = '';
  edges.forEach(e => {
    const g = TOPO_GEOMETRY[e.src + '→' + e.dst];
    if (!g) return;
    const color = e.intelHit ? '#dc2626' : e.threatIds.length ? '#d97706' : '#2563eb';
    const w = Math.max(1.8, Math.min(3.8, 1.6 + Math.log10(1 + Math.max(0, e.rateBps) * 8 / 1e6) * 1.15));
    svgEdges += `<g class="topo-edge" style="cursor:pointer" onclick="openTopoEdge('${e.src}','${e.dst}')"><title>${esc(e.src)} → ${esc(e.dst)} · ${fmtBps(e.rateBps)} · ${e.connections} 条连接（点击查看该流向全部会话）</title>
      <path d="${g.d}" fill="none" stroke="${color}" stroke-opacity=".86" stroke-width="${w.toFixed(1)}" stroke-linecap="round"/>
      <path d="${topoArrow(g.x1, g.y1, g.x2, g.y2, 13)}" fill="${color}"/>
      <path d="${g.d}" fill="none" stroke="transparent" stroke-width="18"/>
      <rect x="${g.lx - 82}" y="${g.ly - 12}" width="164" height="24" rx="12" fill="#ffffff" stroke="${color}" stroke-opacity=".45"/>
      <text x="${g.lx}" y="${g.ly + 4}" text-anchor="middle" font-size="11" font-weight="700" fill="${color}">${fmtBps(e.rateBps)} · ${e.connections} 条连接</text>
    </g>`;
  });
  let svgNodes = '';
  hosts.forEach(h => {
    const p = TOPO_LAYOUT[h.id], offline = h.status !== 'online';
    const totalFlows = (state.flows || []).filter(f => f.hostId === h.id).length;
    const edgesN = edges.filter(e => e.src === h.id || e.dst === h.id).length;
    svgNodes += `<g class="topo-node" style="cursor:pointer" onclick="openHost('${h.id}','network')"><title>点击进入 ${esc(h.id)} 的主机网络（实时会话 / 端口 / 访问策略）</title>
      <rect x="${p.x}" y="${p.y}" width="${boxW}" height="${boxH}" rx="12" fill="${offline ? '#f8fafc' : '#ffffff'}" stroke="${offline ? '#cbd5e1' : '#93c5fd'}" stroke-width="1.4" ${offline ? 'stroke-dasharray="5 4"' : ''}/>
      <circle cx="${p.x + boxW - 18}" cy="${p.y + 19}" r="5" fill="${offline ? '#ef4444' : '#10b981'}"/>
      <text x="${p.x + 14}" y="${p.y + 25}" font-size="14" font-weight="750" fill="#0f172a">${esc(h.id)}</text>
      <text x="${p.x + 14}" y="${p.y + 42}" font-size="10.5" fill="#475569" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">${esc(h.ip)} · ${esc(h.role)}</text>
      <text x="${p.x + 14}" y="${p.y + 59}" font-size="9.5" fill="#64748b">${offline ? '离线 · 最后快照' : '在线'} · 观测会话 ${totalFlows} · 主机间流向 ${edgesN}</text>
    </g>`;
  });
  const emptyHint = edges.length ? '' : `<text x="${W / 2}" y="${H - 14}" text-anchor="middle" font-size="11" fill="#94a3b8">当前没有被管主机之间的活跃流量；外部/互联网会话见「实时访问会话」Tab</text>`;
  return `<div class="flow-graph topo-graph"><svg viewBox="0 0 ${W} ${H}" style="min-width:860px;width:100%;height:auto;display:block" role="img" aria-label="主机间实时流量拓扑：A 机器到 B 机器的有向流量图">${svgEdges}${svgNodes}${emptyHint}</svg></div>`;
}
function topoGraphCard(edges) {
  return `<div class="card mb16"><div class="card-head"><div><h3 class="card-title">${icon('layers')} 主机间实时流量拓扑 · A → B <span class="ph m2b" style="margin-left:4px">M2b</span></h3><div class="card-sub">节点 = 当前有实时会话的主机（演示为 5 台样本主机），箭头 = 真实连接发起方 → 接收方；连线标签显示实时速率与连接数 · 每 2 秒刷新 · 点击节点进入主机 / 点击连线查看该流向全部会话</div></div><span class="small muted" style="margin-left:auto">仅主机间流量；外部访问见「实时访问会话」</span></div><div class="card-body" style="padding-top:8px">${topoGraphSvg(edges)}<div class="row between mt8" style="flex-wrap:wrap;gap:8px"><div class="small muted">${icon('info', 'ic-sm')} 连线为主机对之间的实时流量聚合（A → B），不含外部对端；只读五元组与计数，不做载荷 / DPI / PCAP。</div><div class="row" style="gap:12px"><span class="small muted"><i style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#2563eb;margin-right:4px"></i>正常主机间流量</span><span class="small muted"><i style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#d97706;margin-right:4px"></i>关联暴露面 / 非基线端口</span><span class="small muted"><i style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#dc2626;margin-right:4px"></i>情报命中</span></div></div></div></div>`;
}
function topoEdgeTable(edges) {
  const rows = edges.map(e => `<tr style="${e.intelHit ? 'background:#fff7ed' : e.threatIds.length ? 'background:#fffbf5' : ''}">
    <td><b>${esc(e.src)}</b> <span class="muted">→</span> <b>${esc(e.dst)}</b><div class="sub">${e.connections} 条去重连接</div></td>
    <td><b class="mono" style="font-size:12px">${fmtBps(e.rateBps)}</b><div class="sub">实时速率</div></td>
    <td class="mono small">${e.connections}</td>
    <td class="mono small">${fmtNum(e.packets)}<div class="sub">累计数据包</div></td>
    <td class="mono small">${fmtBytes(e.bytes)}<div class="sub">累计流量</div></td>
    <td><div class="small">${e.flows.map(f => esc(f.process || '未知进程')).filter((v, i, a) => a.indexOf(v) === i).slice(0, 3).join('、')}</div><div class="sub">${e.flows.slice(0, 2).map(f => esc(f.src) + ':' + f.srcPort + ' → ' + esc(f.dst) + ':' + f.dstPort).join('；')}${e.flows.length > 2 ? ' …' : ''}</div></td>
    <td>${e.intelHit ? pill('情报命中', 'crit', true) : e.threatIds.length ? pill('关联 ' + e.threatIds.join(' / '), 'warn', true) : pill('正常', 'ok', true)}</td>
    <td><div class="actions"><button class="btn xs primary" onclick="openTopoEdge('${e.src}','${e.dst}')">流向详情</button><button class="btn xs" onclick="openHost('${e.src}','network')">${esc(e.src)}</button></div></td>
  </tr>`).join('');
  return `<div class="card"><div class="card-head"><div><h3 class="card-title">${icon('list')} 主机间流向明细（A → B） <span class="ph m2b" style="margin-left:4px">M2b</span></h3><div class="card-sub">按实时速率降序 · 同一连接两端视角去重（优先在线一端）· 当前 ${edges.length} 条流向 / ${edges.reduce((n, e) => n + e.connections, 0)} 条去重连接</div></div><span class="small muted" style="margin-left:auto">点击任一行查看该流向全部会话</span></div><div class="card-body" style="padding-top:6px"><div class="table-wrap inside"><table class="table" id="topoEdgeTable"><thead><tr><th>流向（A → B）</th><th>实时速率</th><th>连接数</th><th>累计数据包</th><th>累计流量</th><th>关键会话 / 进程</th><th>判定</th><th>操作</th></tr></thead><tbody>${rows || '<tr><td colspan="8" class="center muted" style="padding:24px">当前没有被管主机之间的活跃流量</td></tr>'}</tbody></table></div></div></div>`;
}
function topoKpisHtml(edges) {
  const hosts = (state.hosts || []).filter(h => h.status !== 'pending' && TOPO_LAYOUT[h.id]);
  const managed = (state.hosts || []).filter(h => h.status !== 'pending').length;
  const online = hosts.filter(h => h.status === 'online').length, offline = hosts.length - online;
  const totalBps = edges.reduce((n, e) => n + e.rateBps, 0);
  const totalConn = edges.reduce((n, e) => n + e.connections, 0);
  const flagged = edges.filter(e => e.intelHit || e.threatIds.length);
  const top = edges[0];
  return `<div class="grid g4 mb16">
    <div class="kpi"><div class="kpi-ic blue">${icon('server')}</div><div><div class="kpi-label">在线主机（有实时流）</div><div class="kpi-val">${online}<small> / ${hosts.length}</small></div><div class="kpi-note">${offline ? '离线 ' + offline + ' 台（显示最后快照）' : '全部在线'} · 另有 ${Math.max(0, managed - hosts.length)} 台已纳管主机当前无主机间会话</div></div></div>
    <div class="kpi"><div class="kpi-ic violet">${icon('activity')}</div><div><div class="kpi-label">主机间实时总速率</div><div class="kpi-val" style="font-size:21px">${(totalBps * 8 / 1e6).toFixed(2)}<small> Mbps</small></div><div class="kpi-note">${top ? '最高：' + esc(top.src) + ' → ' + esc(top.dst) + ' · ' + fmtBps(top.rateBps) : '暂无主机间流量'}</div></div></div>
    <div class="kpi"><div class="kpi-ic cyan">${icon('link')}</div><div><div class="kpi-label">主机间活跃连接</div><div class="kpi-val">${totalConn}</div><div class="kpi-note">已按五元组去重（同一连接只计一次）</div></div></div>
    <div class="kpi"><div class="kpi-ic ${flagged.length ? 'amber' : 'green'}">${icon('shield')}</div><div><div class="kpi-label">关联威胁 / 暴露面流向</div><div class="kpi-val">${flagged.length}</div><div class="kpi-note">${flagged.length ? flagged.map(e => esc(e.src + ' → ' + e.dst)).join('；') : '当前无关联威胁'}</div></div></div>
  </div>`;
}
function netTabTopology() {
  const edges = topoEdges();
  return `<div class="warn-banner blue">${icon('info')}<div><b>主机间实时流量拓扑（M2b，可点击）：</b>节点是纳管主机，箭头方向 = 真实连接发起方（A）→ 接收方（B）；连线粗细与标签显示实时速率与连接数，每 2 秒刷新。点击节点进入该主机「网络与端口」；点击连线或下方流向行查看该流向的全部实时会话。仅展示被管主机之间的流量；客户端 / 互联网等外部对端见「实时访问会话」。仅五元组与计数，不做载荷 / DPI / PCAP。</div></div>
    <div id="topoKpiBox">${topoKpisHtml(edges)}</div>
    <div class="card mb12" style="box-shadow:none"><div class="card-body" style="padding:12px 14px"><div class="row between" style="gap:12px;flex-wrap:wrap"><div class="row"><b style="font-size:13px">${icon('layers', 'ic-sm')} 实时流量指向图</b><span class="small muted">仅主机间（A → B）· 2s 采样 · 已去重</span></div><div class="row"><span class="small muted">${icon('clock', 'ic-sm')} 最近刷新 <b id="topoUpdatedAt">${esc(state.flowUpdatedAt)}</b>${state.flowPaused ? ' · <span class="tag amber">已暂停</span>' : ''}</span><button class="btn sm" onclick="setFlowPaused(${state.flowPaused ? 'false' : 'true'})">${state.flowPaused ? icon('play') + ' 继续实时刷新' : icon('clock') + ' 暂停刷新'}</button><button class="btn sm" onclick="openAclGroupsModal()">${icon('filter', 'ic-sm')} 名单组管理</button></div></div></div></div>
    <div id="topoGraphBox">${topoGraphCard(edges)}</div>
    <div id="topoEdgeBox">${topoEdgeTable(edges)}</div>
    <div class="grid g3 mt16">
      <div class="note-card"><h4>${icon('info')} 怎么读 A → B 图</h4><p>箭头方向只表示连接由哪一端发起：<b>web-01 → docker-01</b> 是网关反向代理到 shop-web 8080；<b>docker-01 → db-01</b> 是 order-api 访问 PostgreSQL；<b>web-01 → nas-01</b> 是 rsync 归档备份；<b>web-01 → db-01</b> 是 PHP 查询数据库。节点位置固定，便于观察变化。</p></div>
      <div class="note-card"><h4>${icon('layers')} 数据口径</h4><p>来自每 2 秒的 conntrack / sock_diag / ss 快照，按主机对聚合；同一连接到两端主机各有一条视角记录，本图按五元组去重并优先取在线端视角；离线主机的最后快照参与聚合，但不会刷新。外网 / 客户端会话不画入主机间图（见「实时访问会话」）。</p></div>
      <div class="note-card"><h4>${icon('lock')} 边界</h4><p>不做全流量抓包 / 载荷还原 / DPI / PCAP；不自动封禁；只展示五元组、包 / 字节 / 时长 / 速率与进程归属。端口级访问策略（仅本机 / 白名单 / 黑名单）在「端口与访问策略」配置，属于受控动作并写审计。</p></div>
    </div>`;
}
function openTopoEdge(src, dst) {
  const e = topoEdges().find(x => x.src === src && x.dst === dst);
  if (!e) { toast('该流向当前没有活跃会话（可能在两次刷新间已结束）。', 'info'); return; }
  const threatLine = e.intelHit ? '包含情报命中会话' + (e.threatIds.length ? '（' + e.threatIds.join('、') + '）' : '') + '；' : (e.threatIds.length ? '关联威胁 ' + e.threatIds.join('、') + '；' : '');
  openModal(`<div class="modal wide" role="dialog" aria-modal="true">
    <div class="modal-head"><div><h3>主机间流向详情 · ${esc(src)} → ${esc(dst)}</h3><div class="m-sub">A → B 实时流量 · 每 2 秒刷新 · 仅被管主机之间的去重连接</div></div><button class="modal-close" onclick="closeModal()" aria-label="关闭">${icon('x')}</button></div>
    <div class="modal-body">
      <div class="grid g4 mb12" style="gap:10px">
        <div class="diag-card" style="padding:10px 12px"><div class="kpi-label">实时速率</div><b class="mono" style="font-size:18px">${fmtBps(e.rateBps)}</b></div>
        <div class="diag-card" style="padding:10px 12px"><div class="kpi-label">去重连接数</div><b class="mono" style="font-size:18px">${e.connections}</b></div>
        <div class="diag-card" style="padding:10px 12px"><div class="kpi-label">累计数据包</div><b class="mono" style="font-size:18px">${fmtNum(e.packets)}</b></div>
        <div class="diag-card" style="padding:10px 12px"><div class="kpi-label">累计流量</div><b class="mono" style="font-size:18px">${fmtBytes(e.bytes)}</b></div>
      </div>
      ${e.intelHit || e.threatIds.length ? `<div class="risk-banner l2">${icon('alert')}<div><b>安全关联：</b>${threatLine}可在主机「网络与端口」→ 端口「访问策略」中按来源组配置白名单 / 黑名单（受控动作：预览 → 原因 → 确认 → Job → 审计；只会叠加限制，不自动阻断）。</div></div>` : `<div class="risk-banner info">${icon('info')}<div>这两台主机之间的实时连接聚合：方向 <b>${esc(src)} → ${esc(dst)}</b>，共 ${e.connections} 条去重连接；所有数值每 2 秒更新。</div></div>`}
      <div class="table-wrap inside"><table class="table"><thead><tr><th>源端点（A）</th><th>目的端点（B）</th><th>进程 / 容器</th><th>数据包（收 / 发）</th><th>流量（收 / 发）</th><th>持续</th><th>速率</th><th>操作</th></tr></thead><tbody>${e.flows.map(f => `<tr><td class="mono small">${esc(f.src)}:${f.srcPort}</td><td class="mono small">${esc(f.dst)}:${f.dstPort}</td><td><div class="small">${esc(f.process)}</div><div class="sub">${esc(f.hostId)} 视角 · PID ${f.pid}</div></td><td class="mono small">${fmtNum(f.packetsIn + f.packetsOut)}<div class="sub">收 ${fmtNum(f.packetsIn)} / 发 ${fmtNum(f.packetsOut)}</div></td><td class="mono small">${fmtBytes(f.bytesIn + f.bytesOut)}</td><td class="mono small">${fmtDur(f.durationSec)}</td><td class="mono small">${fmtRate(f)}</td><td><div class="actions"><button class="btn xs" onclick="closeModal();openFlow('${f.id}')">会话详情</button>${f.threatId ? `<button class="btn xs primary" onclick="closeModal();openThreat('${f.threatId}')">${esc(f.threatId)}</button>` : ''}</div></td></tr>`).join('')}</tbody></table></div>
      <div class="small muted" style="margin-top:8px">${icon('info', 'ic-sm')} 同一个连接到两端各有一条主机视角记录，本图只显示一次并优先取在线端视角；收 / 发相对观测主机。</div>
    </div>
    <div class="modal-foot"><span class="left-note">${icon('lock', 'ic-sm')} 只读流向聚合 · 可进入对应主机查看会话与端口策略</span><button class="btn" onclick="closeModal()">关闭</button><button class="btn" onclick="closeModal();openHost('${src}','network')">打开 ${esc(src)} 主机</button><button class="btn primary" onclick="closeModal();openHost('${dst}','network')">打开 ${esc(dst)} 主机</button></div>
  </div>`);
}
function patchTopoView() {
  const edges = topoEdges();
  const k = $('#topoKpiBox'); if (k) k.innerHTML = topoKpisHtml(edges);
  const g = $('#topoGraphBox'); if (g) g.innerHTML = topoGraphCard(edges);
  const e = $('#topoEdgeBox'); if (e) e.innerHTML = topoEdgeTable(edges);
  const u = $('#topoUpdatedAt'); if (u) u.textContent = state.flowUpdatedAt;
}

/* ------------------------------ Port access policy (ACL) & groups ------------------------------ */
const ACL_MODES = { open: '不限制（沿用现有防火墙）', local_only: '仅本机可访问', allowlist: '仅白名单来源可访问', denylist: '黑名单来源禁止访问' };
function aclGroupById(id) { return (state.aclGroups || []).find(g => g.id === id) || null; }
function aclGroupTargets(g) {
  if (!g) return [];
  if (g.type === 'ip') return (g.cidrs || []).map(x => ({ text: x, host: '' }));
  return (g.hostIds || []).map(id => { const h = hostById(id); return { text: h ? h.ip + '/32' : id, host: id }; });
}
function aclGroupTargetsText(g, max) {
  const t = aclGroupTargets(g).map(x => x.text); const n = max || 3;
  return t.length ? t.slice(0, n).join(', ') + (t.length > n ? ' …' : '') : '（无成员）';
}
function aclState(pt) {
  const a = (state.portAcls || {})[pt.id];
  return a ? { mode: a.mode || 'open', allowGroups: a.allowGroups || [], denyGroups: a.denyGroups || [], updatedAt: a.updatedAt, updatedBy: a.updatedBy, reason: a.reason } : { mode: 'open', allowGroups: [], denyGroups: [] };
}
function aclSelectedTargets(ids) {
  const out = [];
  (ids || []).forEach(id => { const g = aclGroupById(id); aclGroupTargets(g).forEach(t => { if (!out.includes(t.text)) out.push(t.text); }); });
  return out;
}
function aclSummaryInfo(pt) {
  const a = aclState(pt); const names = ids => ids.map(id => (aclGroupById(id) || {}).name || id);
  if (a.mode === 'local_only') return { text: '仅本机可访问', kind: 'info', note: '策略：丢弃非回环来源' };
  if (a.mode === 'allowlist') {
    const n = names(a.allowGroups.filter(id => aclGroupById(id)));
    return { text: '白名单 · ' + a.allowGroups.length + ' 组', kind: 'ok', note: (n.slice(0, 2).join('、') || '未选择来源组') + (n.length > 2 ? ' 等' : '') + (a.denyGroups.length ? ' · 另拒 ' + a.denyGroups.length + ' 组' : '') };
  }
  if (a.mode === 'denylist') {
    const n = names(a.denyGroups.filter(id => aclGroupById(id)));
    return { text: '黑名单 · ' + a.denyGroups.length + ' 组', kind: 'warn', note: (n.slice(0, 2).join('、') || '未选择拒绝组') + (n.length > 2 ? ' 等' : '') };
  }
  if (pt.exposure === 'loopback') return { text: '仅回环监听', kind: 'neutral', note: '绑定 127.0.0.1 · 无需附加策略' };
  return { text: '沿用现有防火墙', kind: 'neutral', note: pt.exposure === 'public' ? '绑定所有地址 · 无附加策略' : '绑定内网地址 · 无附加策略' };
}
function aclSummaryHtml(pt) { const s = aclSummaryInfo(pt); return pill(s.text, s.kind, true) + `<div class="sub">${esc(s.note)}</div>`; }
function aclGroupChecklist(role, selected) {
  const groups = state.aclGroups || [];
  return `<div class="acl-group-list">${groups.map(g => {
    const t = aclGroupTargetsText(g, 3);
    return `<label class="acl-group-item" for="acl_${role}_${g.id}"><input type="checkbox" id="acl_${role}_${g.id}" value="${g.id}" ${(selected || []).includes(g.id) ? 'checked' : ''} onchange="updateAclPreview()"><span><b>${esc(g.name)}</b> <span class="tag ${g.type === 'ip' ? 'blue' : 'violet'}">${g.type === 'ip' ? 'IP 组' : '主机组'}</span><span class="sub-inline">${esc(t)}</span><span class="small muted">${esc(g.desc || '')}</span></span></label>`;
  }).join('')}</div>`;
}
function aclSel(role) { return Array.from(document.querySelectorAll(`#acl_${role}_box input[type=checkbox]:checked`)).map(cb => cb.value); }
function aclRulePreviewText(pt, mode, allow, deny) {
  const lines = [], proto = (pt.proto || 'TCP').toLowerCase() === 'udp' ? 'udp' : 'tcp';
  const v4 = arr => (arr || []).filter(x => !String(x).includes(':'));
  const v6 = arr => (arr || []).filter(x => String(x).includes(':'));
  lines.push('table inet micromgr_port_acl  # 专用表，独立于主机现有防火墙');
  lines.push(`只匹配 ${pt.host} 的 ${proto} 目的端口 ${pt.port}；lo 回环始终放行`);
  lines.push('只添加 drop（丢弃）规则，不添加 accept（放行）规则 —— 不放开现有防火墙、不改服务监听');
  if (mode === 'open') lines.push('不添加任何规则；完全沿用主机现有防火墙');
  else if (mode === 'local_only') lines.push(`iifname != "lo" ${proto} dport ${pt.port} drop  # 仅本机可访问，其他机器拒绝（IPv4 / IPv6 都匹配）`);
  else if (mode === 'allowlist') {
    const at = aclSelectedTargets(allow), dt = aclSelectedTargets(deny);
    const at4 = v4(at), at6 = v6(at), dt4 = v4(dt), dt6 = v6(dt);
    lines.push('白名单允许来源：' + (at.join(', ') || '（未选择来源组）'));
    if (!at.length) lines.push('（缺少白名单来源组：无法生成规则）');
    else {
      if (at4.length) lines.push(`meta nfproto ipv4 ip saddr != { ${at4.join(', ')} } ${proto} dport ${pt.port} drop  # 不在白名单的 IPv4 来源丢弃`);
      if (at6.length) lines.push(`meta nfproto ipv6 ip6 saddr != { ${at6.join(', ')} } ${proto} dport ${pt.port} drop  # 不在白名单的 IPv6 来源丢弃`);
      if (!at6.length) lines.push(`meta nfproto ipv6 ${proto} dport ${pt.port} drop  # 未配置 IPv6 白名单：所有 IPv6 来源丢弃，防止 IPv6 绕过`);
    }
    if (dt4.length) lines.push(`meta nfproto ipv4 ip saddr { ${dt4.join(', ')} } ${proto} dport ${pt.port} drop  # 额外 IPv4 黑名单拒绝`);
    if (dt6.length) lines.push(`meta nfproto ipv6 ip6 saddr { ${dt6.join(', ')} } ${proto} dport ${pt.port} drop  # 额外 IPv6 黑名单拒绝`);
  } else if (mode === 'denylist') {
    const dt = aclSelectedTargets(deny), dt4 = v4(dt), dt6 = v6(dt);
    lines.push('黑名单拒绝来源：' + (dt.join(', ') || '（未选择拒绝组）'));
    if (!dt.length) lines.push('（缺少黑名单来源组：无法生成规则）');
    if (dt4.length) lines.push(`meta nfproto ipv4 ip saddr { ${dt4.join(', ')} } ${proto} dport ${pt.port} drop  # 命中黑名单的 IPv4 来源丢弃`);
    if (dt6.length) lines.push(`meta nfproto ipv6 ip6 saddr { ${dt6.join(', ')} } ${proto} dport ${pt.port} drop  # 命中黑名单的 IPv6 来源丢弃`);
    lines.push('IPv4 / IPv6 同等匹配；其余来源继续走主机现有防火墙（本平台不添加放行）');
  }
  lines.push('应用：helper 校验本地策略与目标端口存在 → 原子替换专用表 → 现有防火墙保持不变；失败自动回滚上一版本');
  return lines;
}


function updateAclPreview() {
  const pt = (state.ports || []).find(p => p.id === state.aclDraftPort); if (!pt) return;
  const mode = (($('#aclMode') || {}).value) || 'open';
  const allow = aclSel('allow'), deny = aclSel('deny');
  const ab = $('#acl_allow_box'), db = $('#acl_deny_box');
  if (ab) ab.style.display = mode === 'allowlist' ? '' : 'none';
  if (db) db.style.display = (mode === 'allowlist' || mode === 'denylist') ? '' : 'none';
  const title = $('#aclDenyTitle');
  if (title) title.textContent = mode === 'allowlist' ? '额外拒绝（黑名单，可选）' : '黑名单来源组（拒绝访问；必选 ≥1 组）';
  const box = $('#aclRuleText'); if (box) box.textContent = aclRulePreviewText(pt, mode, allow, deny).join('\n');
}
function openPortAcl(portId) {
  const pt = (state.ports || []).find(p => p.id === portId); if (!pt) return;
  const h = hostById(pt.host) || { id: pt.host };
  const offline = h.status !== 'online';
  const a = aclState(pt); state.aclDraftPort = portId;
  const portPolicy = a.updatedAt ? `最近变更：${esc(a.updatedAt)} · ${esc(a.updatedBy || '张工')} · ${esc(a.reason || '')}` : '尚无策略记录';
  openModal(`<div class="modal wide" role="dialog" aria-modal="true">
    <div class="modal-head"><div><h3>端口访问策略 · ${esc(pt.host)} ${pt.port}/${esc(pt.proto)}</h3><div class="m-sub">P-NET-02 · 端口与访问策略 · 受控动作 <code>/actions</code> · 按组白名单 / 黑名单</div></div><button class="modal-close" onclick="closeModal()" aria-label="关闭">${icon('x')}</button></div>
    <div class="modal-body">
      ${offline ? `<div class="risk-banner l3">${icon('alert')}<div><b>主机离线：</b>此写操作会被立即拒绝（host_offline），不排队、不重放；当前只能查看最后策略。</div></div>` : `<div class="risk-banner l2">${icon('alert')}<div><b>L2 受控变更：</b>修改的是 <b>${esc(pt.host)}</b> 上 ${esc(pt.proto)} ${pt.port} 的访问限制（不是只读告警，也不会自动执行）。helper 仅向 nftables 专用表 <code>inet micromgr_port_acl</code> 写入 <b>drop 限制</b>，<b>不添加 accept 放行、不放开现有防火墙、不修改服务监听配置</b>；预览 → 原因 → 勾选确认 → 生成 Job → 写审计；失败自动回滚。</div></div>`}
      <dl class="kv mb12"><dt>端口 / 绑定</dt><dd><span class="mono strong">${esc(pt.bind)}:${pt.port}/${esc(pt.proto)}</span> · ${esc(pt.service || '')}</dd><dt>进程 / 容器</dt><dd>${esc(pt.process)}${pt.container ? ' · 容器 ' + esc(pt.container) : ''} · ${exposureTag(pt.exposure)}</dd><dt>当前策略</dt><dd>${aclSummaryHtml(pt)}<div class="sub">${portPolicy}</div></dd></dl>
      <div class="field"><label for="aclMode">访问模式</label><select class="input" id="aclMode" onchange="updateAclPreview()"><option value="open" ${a.mode === 'open' ? 'selected' : ''}>不限制（沿用主机现有防火墙）</option><option value="local_only" ${a.mode === 'local_only' ? 'selected' : ''}>仅本机可访问（丢弃非回环来源）</option><option value="allowlist" ${a.mode === 'allowlist' ? 'selected' : ''}>仅白名单来源可访问（其余丢弃）</option><option value="denylist" ${a.mode === 'denylist' ? 'selected' : ''}>黑名单来源禁止访问（其余沿用现有防火墙）</option></select><div class="form-note">只看绑定地址（公网 / 内网 / 回环）不等于真实可达；最终可达性 = 绑定地址 ∩ 主机现有防火墙 ∩ 本策略。仅回环监听的端口（127.0.0.1）本来就不接受其他机器访问，无需额外策略。</div></div>
      <div id="acl_allow_box" class="field"><label>白名单来源组（允许访问；仅白名单模式必选 ≥ 1 组）</label>${aclGroupChecklist('allow', a.allowGroups)}</div>
      <div id="acl_deny_box" class="field"><label id="aclDenyTitle">黑名单来源组</label>${aclGroupChecklist('deny', a.denyGroups)}</div>
      <div class="row mb12" style="flex-wrap:wrap;gap:8px"><button type="button" class="btn sm" onclick="openAclGroupsModal('${pt.id}')">${icon('filter', 'ic-sm')} 管理 / 新建名单组（IP 组 / 主机组）</button><span class="small muted">名单组在这里定义；IP 组 = CIDR 集合，主机组 = 成员主机 IP 动态展开</span></div>
      <div class="note-card" style="margin-bottom:10px"><h4>${icon('lock')} 将应用到主机防火墙的规则预览（仅叠加 drop）</h4><div id="aclRuleText" class="log-box" style="max-height:150px"></div></div>
      <div class="field"><label for="aclReason">变更原因（必填，写入审计）</label><textarea class="input" id="aclReason" rows="2" placeholder="例如：8080 仅允许办公网和运维工作站访问，拒绝合作方"></textarea></div>
      <label class="check-line" style="cursor:${offline ? 'not-allowed' : 'pointer'}"><input type="checkbox" id="aclConfirm" ${offline ? 'disabled' : ''} onchange="document.getElementById('aclGo').disabled = !this.checked"><span>我已核对目标主机、端口、访问模式与来源组，确认该策略只叠加限制；策略生效后可能影响访问，必要时我会再次修改策略撤销。</span></label>
    </div>
    <div class="modal-foot"><span class="left-note">${icon('lock', 'ic-sm')} 仅管理员 / 授权运维；生成 job_id 与审计记录</span><button class="btn" onclick="closeModal()">取消</button><button class="btn primary" id="aclGo" disabled onclick="confirmPortAcl('${pt.id}')">${offline ? '主机离线 · 无法应用' : '确认应用策略 · 生成 Job'}</button></div>
  </div>`);
  updateAclPreview();
}
function confirmPortAcl(portId) {
  const pt = (state.ports || []).find(p => p.id === portId); if (!pt) return;
  const h = hostById(pt.host) || {};
  if (h.status !== 'online') {
    logAudit({ action: 'ACTION_DENIED', target: `${pt.host} · 端口访问策略 ${pt.port}/${pt.proto} · host_offline`, result: '已拒绝', level: 'L2' });
    toast('主机离线：端口访问策略被拒绝（host_offline），不会排队。', 'error', '已拒绝'); return;
  }
  const mode = (($('#aclMode') || {}).value) || 'open';
  const allow = mode === 'allowlist' ? aclSel('allow') : [];
  const deny = (mode === 'allowlist' || mode === 'denylist') ? aclSel('deny') : [];
  if (mode === 'allowlist' && !allow.length) { toast('白名单模式至少选择 1 个来源组。', 'warn'); return; }
  if (mode === 'denylist' && !deny.length) { toast('黑名单模式至少选择 1 个拒绝组。', 'warn'); return; }
  const reason = (($('#aclReason') || {}).value || '').trim();
  if (reason.length < 4) { toast('请填写至少 4 个字的原因（会写入审计）。', 'warn'); return; }
  const cb = $('#aclConfirm'); if (!cb || !cb.checked) { toast('请先勾选确认项。', 'warn'); return; }
  const id = 'J-' + (1083 + state.jobs.filter(j => Number(String(j.id).replace(/\D/g, '')) >= 1083).length);
  const job = { id, type: `端口访问策略 · ${pt.host}:${pt.port}/${pt.proto}`, runbookId: 'port-acl', targetText: pt.host, targets: [pt.host], status: 'running', progress: 35, risk: 'L2', requestedBy: '张工', startedAt: '今天 ' + nowTime(), duration: '进行中', params: `mode=${mode} · allow=${allow.join(',') || '—'} · deny=${deny.join(',') || '—'} · 原因：${reason}`, output: [`[${pt.host}] /actions 已受理：port.acl.apply`, `[${pt.host}] helper 校验本地策略与端口存在，写入 nftables 专用表 inet micromgr_port_acl（仅 drop 限制）`], stage: 'M2b' };
  state.jobs.unshift(job); state.selectedJobId = id;
  state.portAcls[pt.id] = { mode, allowGroups: allow, denyGroups: deny, updatedAt: '今天 ' + nowTime(), updatedBy: '张工', reason };
  logAudit({ action: 'ACTION_EXECUTE', target: `${pt.host} · 端口访问策略 ${pt.port}/${pt.proto} · ${ACL_MODES[mode]} · 原因：${reason}`, result: '已受理', job: id, level: 'L2' });
  closeModal(); toast(`已受理 ${pt.host}:${pt.port}/${pt.proto} 访问策略（${ACL_MODES[mode]}），生成任务 ${id}；只叠加限制、不放开现有防火墙。`, 'success', '已生成 Job');
  render();
  setTimeout(() => {
    const j = state.jobs.find(x => x.id === id); if (!j) return;
    j.status = 'success'; j.progress = 100; j.duration = '0.8 秒';
    j.output.push(`[${pt.host}] 原子替换专用表成功；现有防火墙规则保持不变`, `[${pt.host}] post-check：策略已生效、回环放行；审计已记录`);
    logAudit({ action: 'JOB_RESULT', target: `${pt.host} · 端口访问策略 ${pt.port}/${pt.proto}`, result: '成功', job: id, level: 'L2' });
    toast(`任务 ${id} 完成：${pt.host}:${pt.port}/${pt.proto} 访问策略已生效（演示）。`, 'success', '策略已生效');
    if (state.view === 'tasks') render();
    if (state.view === 'network' && state.networkTab === 'ports') render();
    if (state.view === 'host-detail' && state.hostTab === 'network') render();
  }, 1600);
}
function toggleAclGroupForm() {
  const type = (($('#aclGroupType') || {}).value) || 'ip';
  const ipBox = $('#aclGroupIpBox'), hBox = $('#aclGroupHostBox');
  if (ipBox) ipBox.style.display = type === 'ip' ? '' : 'none';
  if (hBox) hBox.style.display = type === 'host' ? '' : 'none';
}
function openAclGroupsModal(returnPortId) {
  const back = returnPortId || '';
  const usedBy = gid => Object.keys(state.portAcls || {}).filter(pid => { const a = (state.portAcls || {})[pid] || {}; return (a.allowGroups || []).includes(gid) || (a.denyGroups || []).includes(gid); }).length;
  const rows = (state.aclGroups || []).map(g => `<tr><td><b>${esc(g.name)}</b> <span class="tag ${g.type === 'ip' ? 'blue' : 'violet'}" style="margin-left:4px">${g.type === 'ip' ? 'IP 组' : '主机组'}</span><div class="sub mono">${esc(g.id)} · ${esc(g.desc || '')}</div></td>
    <td class="small">${g.type === 'ip' ? (g.cidrs || []).map(c => `<span class="tag mono" style="margin:2px 0">${esc(c)}</span>`).join(' ') : (g.hostIds || []).map(id => { const hh = hostById(id); return `<span class="tag mono" style="margin:2px 0">${esc(hh ? hh.ip : id)}</span><div class="sub">${esc(id)}</div>`; }).join('')}</td>
    <td class="small">${usedBy(g.id)} 个策略引用</td>
    <td>${g.builtin === false ? `<button class="btn xs danger" onclick="deleteAclGroup('${g.id}','${back}')" ${usedBy(g.id) ? 'disabled title="仍被端口策略引用"' : ''}>删除</button>` : '<span class="small muted">内置</span>'}</td></tr>`).join('');
  const hostBoxes = (state.hosts || []).filter(h => h.status !== 'pending').map(h => `<label class="acl-group-item" data-search="${esc([h.id, h.ip, h.role, h.group].join(' ').toLowerCase())}" for="aclNewHost_${h.id}"><input type="checkbox" id="aclNewHost_${h.id}" value="${h.id}"><span><b>${esc(h.id)}</b> <span class="mono small muted">${esc(h.ip)}</span><span class="small muted">${esc(h.role)}</span></span></label>`).join('');
  openModal(`<div class="modal wide" role="dialog" aria-modal="true">
    <div class="modal-head"><div><h3>名单组管理 · IP 组 / 主机组</h3><div class="m-sub">供端口访问策略的白名单 / 黑名单按组引用 · 组本身不改变防火墙；只有应用到端口并经确认后才写主机</div></div><button class="modal-close" onclick="closeModal()" aria-label="关闭">${icon('x')}</button></div>
    <div class="modal-body">
      <div class="risk-banner info">${icon('info')}<div><b>按组设置：</b>IP 组是一组 CIDR / IP；主机组按成员主机实时展开为 <code>host.ip/32</code>（成员主机 IP 变化后，引用它的端口策略会重新计算）。内置组不可删除；被端口策略引用的组不可删除。</div></div>
      <div class="table-wrap inside mb12"><table class="table" id="aclGroupTable"><thead><tr><th>组名 / 类型</th><th>成员（展开后）</th><th>引用</th><th>操作</th></tr></thead><tbody>${rows}</tbody></table></div>
      <div class="card" style="box-shadow:none"><div class="card-body" style="padding:12px 14px"><div class="row between mb8"><b style="font-size:13px">${icon('plus', 'ic-sm')} 新建名单组</b><span class="tag">新建后不自动修改任何端口策略</span></div>
        <div class="grid g2" style="gap:12px"><div class="field"><label for="aclGroupName">组名</label><input class="input" id="aclGroupName" placeholder="例如：合作方测试网段 / 新 Web 集群"></div><div class="field"><label for="aclGroupType">类型</label><select class="input" id="aclGroupType" onchange="toggleAclGroupForm()"><option value="ip">IP 组（CIDR 集合）</option><option value="host">主机组（选择成员主机）</option></select></div></div>
        <div id="aclGroupIpBox" class="field"><label for="aclGroupCidrs">IP / CIDR（每行一个）</label><textarea class="input" id="aclGroupCidrs" rows="2" placeholder="10.0.10.0/24&#10;203.0.113.18"></textarea></div>
        <div id="aclGroupHostBox" class="field"><label>成员主机 <span class="small muted" id="aclHostCount">共 ${(state.hosts || []).filter(h => h.status !== 'pending').length} 台</span></label><input class="input" id="aclHostSearch" style="margin:6px 0 8px" placeholder="筛选成员主机（主机名 / IP / 角色 / 分组）" oninput="filterAclGroupHosts(this.value)"><div class="acl-group-list" style="max-height:210px">${hostBoxes}</div></div>
        <div class="row"><button class="btn sm primary" id="aclGroupSave" onclick="saveAclGroup('${back}')">保存新组</button><span class="small muted">保存后可在端口「访问策略」的名单中勾选</span></div>
      </div></div>
    </div>
    <div class="modal-foot"><span class="left-note">${icon('lock', 'ic-sm')} 新建 / 删除组写审计；策略审计在应用时产生</span><button class="btn" onclick="closeModal()">关闭</button>${back ? `<button class="btn primary" onclick="closeModal();openPortAcl('${back}')">返回端口访问策略</button>` : ''}</div>
  </div>`);
  toggleAclGroupForm();
}
function filterAclGroupHosts(q) {
  const term = String(q || '').trim().toLowerCase();
  const labels = Array.from(document.querySelectorAll('#aclGroupHostBox .acl-group-item'));
  let shown = 0;
  labels.forEach(el => { const hit = !term || (el.dataset.search || '').includes(term); el.style.display = hit ? '' : 'none'; if (hit) shown++; });
  const c = document.getElementById('aclHostCount'); if (c) c.textContent = term ? `匹配 ${shown} / 共 ${labels.length} 台` : `共 ${labels.length} 台`;
}
function saveAclGroup(back) {
  const name = (($('#aclGroupName') || {}).value || '').trim();
  const type = (($('#aclGroupType') || {}).value) || 'ip';
  if (name.length < 2) { toast('请填写至少 2 个字的组名。', 'warn'); return; }
  let cidrs = [], hostIds = [];
  if (type === 'ip') {
    cidrs = (($('#aclGroupCidrs') || {}).value || '').split(/\s+/).map(s => s.trim()).filter(Boolean);
    if (!cidrs.length) { toast('请填写至少一个 IP 或 CIDR。', 'warn'); return; }
    if (cidrs.some(c => !/^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/.test(c))) { toast('CIDR 格式示例：10.0.0.0/24 或 10.0.0.8', 'warn'); return; }
  } else {
    hostIds = Array.from(document.querySelectorAll('#aclGroupHostBox input[type=checkbox]:checked')).map(cb => cb.value);
    if (!hostIds.length) { toast('请至少选择一台成员主机。', 'warn'); return; }
  }
  const id = 'grp-custom-' + Date.now().toString(36);
  state.aclGroups.push({ id, name, type, cidrs: type === 'ip' ? cidrs : [], hostIds: type === 'host' ? hostIds : [], desc: type === 'ip' ? '自定义 IP 来源组' : '自定义主机组', builtin: false });
  logAudit({ action: 'ACL_GROUP_CREATE', target: `${name} · ${type === 'ip' ? 'IP 组' : '主机组'} · ${type === 'ip' ? cidrs.join(', ') : hostIds.join(', ')}`, result: '成功' });
  toast(`已新建${type === 'ip' ? ' IP 组' : '主机组'}「${esc(name)}」；应用到端口策略后才影响防火墙。`, 'success', '名单组已创建');
  openAclGroupsModal(back);
}
function deleteAclGroup(id, back) {
  const g = aclGroupById(id); if (!g || g.builtin !== false) return;
  const refs = Object.keys(state.portAcls || {}).filter(pid => { const a = (state.portAcls || {})[pid] || {}; return (a.allowGroups || []).includes(id) || (a.denyGroups || []).includes(id); });
  if (refs.length) { toast('该组仍被端口策略引用，请先调整对应策略再删除。', 'warn'); return; }
  state.aclGroups = (state.aclGroups || []).filter(x => x.id !== id);
  logAudit({ action: 'ACL_GROUP_DELETE', target: `${g.name} (${id})`, result: '已删除' });
  toast(`已删除名单组「${esc(g.name)}」；组变更已写审计。`, 'info', '名单组已删除');
  openAclGroupsModal(back);
}


/* ------------------------------ Live access tab & flow components ------------------------------ */
function flowGraph(flows) {
  const shown = sortedFlows(flows).slice(0, 8);
  if (!shown.length) return '<div class="flow-empty">当前筛选下没有活跃会话（离线主机只展示最后快照）</div>';
  const W = 1120, rowH = 60, top = 10, H = top + shown.length * rowH + 8;
  let rows = '';
  shown.forEach((f, i) => {
    const y = top + rowH * i + 30;
    const color = f.intelHit ? '#dc2626' : f.threatId ? '#d97706' : f.direction === 'out' ? '#7c3aed' : f.direction === 'loop' ? '#64748b' : '#2563eb';
    const off = (hostById(f.hostId) || {}).status !== 'online';
    const dash = off ? ' stroke-dasharray="4 4"' : '';
    rows += `<g style="cursor:pointer" onclick="openFlow('${f.id}')"><title>点击查看会话详情：${esc(f.process || '')}</title>
      <rect x="0" y="${y - 28}" width="${W}" height="56" rx="10" fill="${i % 2 ? '#fbfdff' : '#ffffff'}" stroke="#edf2f8"/>
      <rect x="8" y="${y - 20}" width="296" height="40" rx="9" fill="#f8fafc" stroke="#dbe4f0"/>
      <text x="20" y="${y - 3}" font-size="12.5" font-weight="700" fill="#0f172a" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">${esc(f.src)}:${f.srcPort}</text>
      <text x="20" y="${y + 11}" font-size="10" fill="#64748b">${esc(f.srcName)}</text>
      <rect x="${W - 304}" y="${y - 20}" width="296" height="40" rx="9" fill="#f8fafc" stroke="#dbe4f0"/>
      <text x="${W - 292}" y="${y - 3}" font-size="12.5" font-weight="700" fill="#0f172a" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">${esc(f.dst)}:${f.dstPort}</text>
      <text x="${W - 292}" y="${y + 11}" font-size="10" fill="#64748b">${esc(f.dstName)}</text>
      <path d="M 304 ${y} C 430 ${y}, 690 ${y}, ${W - 304} ${y}" fill="none" stroke="${color}" stroke-width="${f.intelHit ? 2.6 : 1.8}"${dash}/>
      <path d="M ${W - 318} ${y - 5} L ${W - 304} ${y} L ${W - 318} ${y + 5} Z" fill="${color}"/>
      <text x="${W / 2}" y="${y - 5}" text-anchor="middle" font-size="10.5" font-weight="700" fill="${color}">${esc(f.proto)} · ${esc(f.state)} · ${fmtRate(f)}</text>
      <text x="${W / 2}" y="${y + 11}" text-anchor="middle" font-size="9.5" fill="#64748b">${flowDirShort(f.direction)}${off ? ' · 离线快照' : ''}${f.isNew ? ' · 新会话' : ''} · ${fmtNum(f.packetsIn + f.packetsOut)} 包 · ${fmtBytes(f.bytesIn + f.bytesOut)} · 已持续 ${fmtDur(f.durationSec)}</text>
    </g>`;
  });
  return `<div class="flow-graph"><svg viewBox="0 0 ${W} ${H}" style="min-width:960px;width:100%;height:auto;display:block" role="img" aria-label="实时访问关系图：源端点到目的端点的活跃会话">${rows}</svg></div>`;
}

function flowGraphCard(flows, mode, hostId, frozenLabel) {
  const shownN = Math.min(8, flows.length);
  const sub = mode === 'host'
    ? `${esc(hostId)} 视角 · 左侧是发起方、右侧是接收方；点击任一行查看会话详情`
    : `跨主机聚合 · 左侧是发起方、右侧是接收方；当前筛选共 ${flows.length} 条，图中展示速率 Top ${shownN} 条（全部见下表）`;
  return `<div class="card mb16"><div class="card-head"><div><h3 class="card-title">${icon('layers')} 实时访问关系图 <span class="ph m2b" style="margin-left:4px">M2b</span></h3><div class="card-sub">${sub}</div></div><span class="small muted" style="margin-left:auto">${frozenLabel ? '<span class="tag amber">' + esc(frozenLabel) + '</span>' : icon('refresh', 'ic-sm') + ' 每 2 秒采样 · 更新 <b id="flowGraphUpdated">' + esc(state.flowUpdatedAt) + '</b>'}</span></div><div class="card-body" style="padding-top:8px">${flowGraph(flows)}<div class="row between mt8" style="flex-wrap:wrap;gap:8px"><div class="small muted">${icon('info', 'ic-sm')} 仅五元组与计数，不读取载荷、不做 DPI / PCAP；点击会话查看收 / 发包、字节与持续时长。</div><div class="row" style="gap:12px"><span class="small muted"><i style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#2563eb;margin-right:4px"></i>入站 · 访问主机</span><span class="small muted"><i style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#7c3aed;margin-right:4px"></i>出站 · 主机访问外部</span><span class="small muted"><i style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#64748b;margin-right:4px"></i>回环</span><span class="small muted"><i style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#dc2626;margin-right:4px"></i>情报命中</span></div></div></div></div>`;
}

function flowTableCard(flows, opts) {
  opts = opts || {};
  const isHost = opts.mode === 'host';
  const list = sortedFlows(flows);
  const rows = list.map(f => {
    const host = hostById(f.hostId); const off = host && host.status !== 'online';
    const dirTag = flowDirTag(f.direction);
    const flag = f.intelHit ? pill('情报命中 · 高危', 'crit', true) : f.threatId ? pill('关联威胁 ' + f.threatId, 'warn', true) : pill('正常', 'ok', true);
    const hostCell = isHost ? `<td><div>${dirTag}</div><div class="sub">${flowDirLabel(f.direction)}</div></td>` : `<td><button class="link-btn strong" onclick="openHost('${f.hostId}','network')">${esc(f.hostId)}</button>${off ? ' <span class="tag amber">离线</span>' : ''}<div class="sub">${flowDirLabel(f.direction)}</div></td>`;
    return `<tr data-flow="${f.id}" style="${f.intelHit ? 'background:#fff7ed' : f.threatId ? 'background:#fffbf5' : ''}">
      ${hostCell}
      <td><div class="mono strong flow-rel">${esc(f.src)}:${f.srcPort} <span style="color:var(--muted);font-weight:500">→</span> ${esc(f.dst)}:${f.dstPort}</div><div class="sub">${esc(f.srcName)} → ${esc(f.dstName)}</div><div class="sub">${esc(f.proto)} · ${esc(f.state)} · ${esc(f.service || '')}${f.isNew ? ' · <span class="tag green">新会话</span>' : ''}</div></td>
      <td><div class="small">${esc(f.process || '未知进程')}</div><div class="sub">PID ${f.pid || '—'}${f.container ? ' · 容器 ' + esc(f.container) : ''}</div></td>
      <td><b class="mono small">${fmtNum(f.packetsIn + f.packetsOut)}</b><div class="sub">收 ${fmtNum(f.packetsIn)} / 发 ${fmtNum(f.packetsOut)}</div></td>
      <td><b class="mono small">${fmtBytes(f.bytesIn + f.bytesOut)}</b><div class="sub">收 ${fmtBytes(f.bytesIn)} / 发 ${fmtBytes(f.bytesOut)}</div></td>
      <td><b class="mono small">${fmtDur(f.durationSec)}</b><div class="sub">首次观测 ${esc(f.firstSeenAt)}</div></td>
      <td><b class="mono small">${fmtRate(f)}</b><div class="sub">${esc(f.collector || '')}</div></td>
      <td><div>${flag}</div><div class="actions" style="margin-top:6px"><button class="btn xs" onclick="openFlow('${f.id}')">会话详情</button>${f.threatId ? `<button class="btn xs ${f.intelHit ? 'primary' : ''}" onclick="openThreat('${f.threatId}')">查看 ${esc(f.threatId)}</button>` : ''}</div></td>
    </tr>`;
  }).join('');
  return `<div class="card"><div class="card-head"><div><h3 class="card-title">${icon('list')} 实时会话明细 · 源 → 目的 <span class="ph m2b" style="margin-left:4px">M2b</span></h3><div class="card-sub">${isHost ? esc(opts.hostId) + ' 的入站 / 出站 / 回环会话（当前筛选下 ' + list.length + ' 条）' : '各主机视角的活跃会话聚合 · 不做跨主机去重（同一连接两端各有一条主机视角记录属正常） · 当前 ' + list.length + ' 条'}</div></div><span class="small muted" style="margin-left:auto">按速率降序 · 收 / 发均相对观测主机</span></div><div class="card-body" style="padding-top:6px"><div class="table-wrap inside"><table class="table flow-table" id="flowTable"><thead><tr><th>${isHost ? '方向' : '观测主机 / 方向'}</th><th>访问关系（源端点 → 目的端点）</th><th>进程 / 容器</th><th>数据包（收 / 发）</th><th>流量（收 / 发）</th><th>持续时长 / 首次观测</th><th>速率</th><th>判定 / 操作</th></tr></thead><tbody>${rows || '<tr><td colspan="8" class="center muted" style="padding:24px">当前筛选下没有实时会话</td></tr>'}</tbody></table></div></div></div>`;
}

function flowKpisHtml(flows, hostScope) {
  const inF = flows.filter(f => f.direction === 'in'), outF = flows.filter(f => f.direction === 'out'), loopF = flows.filter(f => f.direction === 'loop'), hitF = flows.filter(f => f.intelHit);
  const scopeLabel = hostScope === 'all' ? '全部主机' : hostScope;
  const hitNote = hitF.length ? '关联 ' + hitF.map(f => f.threatId || '').filter(Boolean).map(esc).join('、') + ' · 只读告警，不自动阻断' : '当前筛选下无情报命中';
  return `<div class="grid g4 mb16">
    <div class="kpi"><div class="kpi-ic blue">${icon('activity')}</div><div><div class="kpi-label">活跃会话（${esc(scopeLabel)}）</div><div class="kpi-val">${flows.length}</div><div class="kpi-note">入站 ${inF.length} · 出站 ${outF.length} · 回环 ${loopF.length}</div></div></div>
    <div class="kpi"><div class="kpi-ic cyan">${icon('download')}</div><div><div class="kpi-label">入站会话 · 谁访问了主机</div><div class="kpi-val">${inF.length}</div><div class="kpi-note">接收 ${fmtNum(sumFlow(inF, 'packetsIn'))} 包 · ${fmtBytes(sumFlow(inF, 'bytesIn'))}</div></div></div>
    <div class="kpi"><div class="kpi-ic violet">${icon('external')}</div><div><div class="kpi-label">出站会话 · 主机访问了谁</div><div class="kpi-val">${outF.length}</div><div class="kpi-note">发送 ${fmtNum(sumFlow(outF, 'packetsOut'))} 包 · ${fmtBytes(sumFlow(outF, 'bytesOut'))}</div></div></div>
    <div class="kpi"><div class="kpi-ic ${hitF.length ? 'red' : 'green'}">${icon('shield')}</div><div><div class="kpi-label">情报命中 · 高危会话</div><div class="kpi-val">${hitF.length}</div><div class="kpi-note">${hitNote}</div></div></div>
  </div>`;
}

function hostFlowKpisHtml(hostId, allFlows) {
  const h = hostById(hostId) || {};
  const ports = (state.ports || []).filter(p => p.host === hostId);
  const offline = h.status !== 'online';
  const inF = allFlows.filter(f => f.direction === 'in'), outF = allFlows.filter(f => f.direction === 'out');
  const totalPk = sumFlow(allFlows, 'packetsIn') + sumFlow(allFlows, 'packetsOut');
  const totalBy = sumFlow(allFlows, 'bytesIn') + sumFlow(allFlows, 'bytesOut');
  return `<div class="grid g4 mb16">
    <div class="kpi"><div class="kpi-ic blue">${icon('download')}</div><div><div class="kpi-label">入站会话 · 谁访问了我</div><div class="kpi-val">${inF.length}</div><div class="kpi-note">收 ${fmtNum(sumFlow(inF, 'packetsIn'))} 包 · 入 ${fmtBytes(sumFlow(inF, 'bytesIn'))}</div></div></div>
    <div class="kpi"><div class="kpi-ic violet">${icon('external')}</div><div><div class="kpi-label">出站会话 · 我访问了谁</div><div class="kpi-val">${outF.length}</div><div class="kpi-note">发 ${fmtNum(sumFlow(outF, 'packetsOut'))} 包 · 出 ${fmtBytes(sumFlow(outF, 'bytesOut'))}</div></div></div>
    <div class="kpi"><div class="kpi-ic cyan">${icon('activity')}</div><div><div class="kpi-label">全部活跃会话（含回环）</div><div class="kpi-val">${allFlows.length}</div><div class="kpi-note">${offline ? '离线 · 最后快照' : '2s 刷新'} · ${fmtNum(totalPk)} 包 / ${fmtBytes(totalBy)}</div></div></div>
    <div class="kpi"><div class="kpi-ic amber">${icon('link')}</div><div><div class="kpi-label">本机监听端口</div><div class="kpi-val">${ports.length}</div><div class="kpi-note">公网暴露 ${ports.filter(p => p.exposure === 'public').length} · 非基线 ${ports.filter(p => !p.baseline).length}</div></div></div>
  </div>`;
}

function netTabAccess() {
  const hostScope = state.flowHost || 'all';
  const dir = state.flowDir || 'all';
  const flows = flowFilterSet(hostScope, dir);
  const flowHostIds = new Set((state.flows || []).map(f => f.hostId));
  const hostIds = state.hosts.filter(h => h.status !== 'pending' && (flowHostIds.has(h.id) || h.id === hostScope)).map(h => h.id);
  const dirDefs = [['all', '全部'], ['in', '入站 · 谁访问了主机'], ['out', '出站 · 主机访问了谁'], ['loop', '回环']];
  return `<div class="warn-banner blue">${icon('info')}<div><b>实时访问图（M2b，只读采样）：</b>每 2 秒从各主机 <code>conntrack</code> / <code>sock_diag</code> / <code>ss</code> 读取一次活跃连接，展示 <b>源 IP:端口 → 目的 IP:端口</b>、入站 / 出站、进程 / 容器、数据包、字节、持续时长与速率。例如 <code class="mono">10.0.10.31:50889 → 10.0.10.211:22</code>：运维工作站访问 web-01 的 sshd。<b>不做全流量抓包、DPI 或载荷解析</b>；持续时长从首次观测起算，短于 2 秒采样周期的连接可能不入表；精确建连时长属于 M3 可选的 eBPF 增强。</div></div>
    <div id="flowKpiBox">${flowKpisHtml(flows, hostScope)}</div>
    <div class="card mb12" style="box-shadow:none"><div class="card-body" style="padding:12px 14px"><div class="row between" style="gap:12px;flex-wrap:wrap">
      <div class="row" style="gap:8px;flex-wrap:wrap"><label class="small muted" for="flowHostSel">所属主机</label><select class="input" id="flowHostSel" style="max-width:200px" onchange="setFlowHost(this.value)"><option value="all" ${hostScope === 'all' ? 'selected' : ''}>全部主机（跨主机聚合）</option>${hostIds.map(id => `<option value="${id}" ${hostScope === id ? 'selected' : ''}>${id} · 单机视角</option>`).join('')}</select><div class="chips">${dirDefs.map(([k, l]) => `<button class="chip ${dir === k ? 'active' : ''}" onclick="setFlowDir('${k}')">${l}</button>`).join('')}</div></div>
      <div class="row"><span class="small muted">${icon('clock', 'ic-sm')} 2s 采样 · 最近刷新 <b id="flowUpdatedAt">${esc(state.flowUpdatedAt)}</b>${state.flowPaused ? ' · <span class="tag amber">已暂停</span>' : ''}</span><button class="btn sm" id="flowPauseBtn" onclick="setFlowPaused(${state.flowPaused ? 'false' : 'true'})">${state.flowPaused ? icon('play') + ' 继续实时刷新' : icon('clock') + ' 暂停刷新'}</button></div>
    </div></div></div>
    <div id="flowLiveRoot" data-mode="global"><div id="flowGraphSlot">${flowGraphCard(flows, 'global', null)}</div><div id="flowTableSlot">${flowTableCard(flows, {mode:'global'})}</div></div>
    <div class="grid g3 mt16">
      <div class="note-card"><h4>${icon('activity')} 实时采集什么</h4><p>每条会话：源 / 目的 IP 与端口、协议、连接状态、方向、进程 / PID、容器、收 / 发数据包与字节、当前速率、首次观测时间与持续时长；来自 conntrack（连接计数）与 sock_diag / ss（socket 与进程归属）。每 2s 刷新一次，内存滚动保留短窗口，不写盘、不进入 VictoriaMetrics。</p></div>
      <div class="note-card"><h4>${icon('info')} 如何读这张图</h4><p><b>入站</b>：远端访问本机监听端口（谁访问了我）；<b>出站</b>：本机进程主动连接远端（我访问了谁）；<b>回环</b>：本机内部通信。全局页按主机筛选后只展示该主机视角；同一跨主机连接在两端主机各有一条视角记录，因此全局聚合不做去重。</p></div>
      <div class="note-card"><h4>${icon('lock')} 边界与权限</h4><p>只看五元组与计数，<b>不读取载荷、不做 DPI、不保存 PCAP</b>；短于采样间隔的极小连接可能漏采；<b>不自动封禁 / 阻断</b>。查看完整会话明细需要 <code>network.flows.read</code> + 主机范围权限；导出写审计。页面数据为演示模拟。</p></div>
    </div>`;
}

function openFlow(id) {
  const f = (state.flows || []).find(x => x.id === id); if (!f) return;
  const h = hostById(f.hostId) || { id: f.hostId, role: '' };
  const off = h.status !== 'online';
  const banner = f.intelHit
    ? `<div class="risk-banner l3">${icon('alert')}<div><b>情报命中 · 高危：</b>只读采样发现该会话与威胁 ${esc(f.threatId || '')} 关联；平台只告警和展示证据，<b>不自动封禁 / 阻断</b>，请在主机上人工确认。${f.threatId ? ` <button class="btn xs" onclick="closeModal();openThreat('${f.threatId}')">查看威胁 ${esc(f.threatId)}</button>` : ''}</div></div>`
    : f.threatId
      ? `<div class="risk-banner l2">${icon('alert')}<div><b>暴露面关联：</b>该会话命中非基线监听端口 / 暴露面告警 ${esc(f.threatId)}；请核对是否为预期业务。 <button class="btn xs" onclick="closeModal();openThreat('${f.threatId}')">查看威胁 ${esc(f.threatId)}</button></div></div>`
      : `<div class="risk-banner info">${icon('info')}<div><b>只读会话明细：</b>来自主机 ${esc(f.hostId)} 的 conntrack / sock_diag / ss 采样；不包含载荷内容；持续时长从首次观测起算（采样间隔 2s）。</div></div>`;
  openModal(`<div class="modal wide" role="dialog" aria-modal="true">
    <div class="modal-head"><div><h3>实时访问会话 · ${esc(f.src)}:${f.srcPort} → ${esc(f.dst)}:${f.dstPort}</h3><div class="m-sub">${esc(f.hostId)} 视角 · ${flowDirLabel(f.direction)} · ${esc(f.proto)} ${esc(f.state)} · 页面 P-NET-03 / P-HOST-07</div></div><button class="modal-close" onclick="closeModal()" aria-label="关闭">${icon('x')}</button></div>
    <div class="modal-body">
      ${banner}
      <div class="grid g2" style="align-items:start;gap:16px">
        <dl class="kv">
          <dt>源端点</dt><dd><span class="mono strong">${esc(f.src)}:${f.srcPort}</span><div class="sub">${esc(f.srcName)}</div></dd>
          <dt>目的端点</dt><dd><span class="mono strong">${esc(f.dst)}:${f.dstPort}</span><div class="sub">${esc(f.dstName)}</div></dd>
          <dt>方向</dt><dd>${flowDirTag(f.direction)} ${flowDirLabel(f.direction)}</dd>
          <dt>观测主机</dt><dd>${esc(f.hostId)} · ${esc(h.role || '')}${off ? ' · <span class="tag amber">离线 · 最后快照</span>' : ''}</dd>
          <dt>协议 / 状态</dt><dd>${esc(f.proto)} · ${esc(f.state)}</dd>
          <dt>进程 / PID</dt><dd>${esc(f.process || '未知')} · PID ${f.pid || '—'}</dd>
          <dt>容器 / 服务</dt><dd>${f.container ? `<span class="tag blue">${esc(f.container)}</span>` : '—'} · ${esc(f.service || '—')}</dd>
          <dt>采样来源</dt><dd>${esc(f.collector || '')}</dd>
        </dl>
        <dl class="kv">
          <dt>数据包</dt><dd><b class="mono">${fmtNum(f.packetsIn + f.packetsOut)}</b> 总计<div class="sub">收 ${fmtNum(f.packetsIn)} / 发 ${fmtNum(f.packetsOut)}（相对观测主机）</div></dd>
          <dt>流量</dt><dd><b class="mono">${fmtBytes(f.bytesIn + f.bytesOut)}</b> 总计<div class="sub">收 ${fmtBytes(f.bytesIn)} / 发 ${fmtBytes(f.bytesOut)}</div></dd>
          <dt>持续时长</dt><dd><b class="mono">${fmtDur(f.durationSec)}</b><div class="sub">首次观测：${esc(f.firstSeenAt)} · 每 2s 更新</div></dd>
          <dt>当前速率</dt><dd>${fmtRate(f)} <span class="small muted">（收 ${fmtBytes(f.BpsIn)}/s · 发 ${fmtBytes(f.BpsOut)}/s）</span></dd>
          <dt>判定</dt><dd>${f.intelHit ? pill('情报命中 · 高危', 'crit', true) : f.threatId ? pill('关联威胁 ' + f.threatId, 'warn', true) : pill('正常', 'ok', true)}<div class="sub">${esc(f.verdict || '')}</div></dd>
        </dl>
      </div>
      <div class="warn-banner gray" style="margin-top:12px;margin-bottom:0">${icon('info')}<div><b>口径：</b>「收 / 发」均相对观测主机（${esc(f.hostId)}）；只展示五元组与计数，不含载荷；短于 2s 采样间隔的连接可能漏采；数据为演示模拟。</div></div>
    </div>
    <div class="modal-foot"><span class="left-note">${icon('lock', 'ic-sm')} 只读会话明细 · 无封禁 / 阻断入口</span><button class="btn" onclick="closeModal()">关闭</button><button class="btn" onclick="closeModal();openHost('${f.hostId}','network')">在该主机查看</button><button class="btn primary" onclick="closeModal();go('network',{networkTab:'access',flowHost:'${f.hostId}',flowDir:'all'})">按本机筛选全局图</button></div>
  </div>`);
}

function patchFlowView() {
  const root = $('#flowLiveRoot'); if (!root) return;
  if (root.dataset.mode === 'host') {
    const hh = hostById(root.dataset.host);
    if (!hh || hh.status !== 'online') return; // 离线主机：固定展示最后快照，不刷新时间戳 / 图表
  }
  const upd = $('#flowUpdatedAt'); if (upd) upd.textContent = state.flowUpdatedAt;
  if (root.dataset.mode === 'host') {
    const hostId = root.dataset.host;
    const allFlows = flowFilterSet(hostId, 'all'), flows = flowFilterSet(hostId, state.hostFlowDir || 'all');
    const k = $('#flowKpiBox'); if (k) k.innerHTML = hostFlowKpisHtml(hostId, allFlows);
    const g = $('#flowGraphSlot'); if (g) g.innerHTML = flowGraphCard(flows, 'host', hostId);
    const t = $('#flowTableSlot'); if (t) t.innerHTML = flowTableCard(flows, {mode:'host', hostId});
  } else {
    const flows = flowFilterSet(state.flowHost || 'all', state.flowDir || 'all');
    const k = $('#flowKpiBox'); if (k) k.innerHTML = flowKpisHtml(flows, state.flowHost || 'all');
    const g = $('#flowGraphSlot'); if (g) g.innerHTML = flowGraphCard(flows, 'global', null);
    const t = $('#flowTableSlot'); if (t) t.innerHTML = flowTableCard(flows, {mode:'global'});
  }
}

function tickFlows() {
  state.flowUpdatedAt = nowTime();
  (state.flows || []).forEach(f => {
    const h = hostById(f.hostId); if (!h || h.status !== 'online') return;
    f.durationSec = (f.durationSec || 0) + 2;
    f.packetsIn += (f.ppsIn || 0) * 2; f.packetsOut += (f.ppsOut || 0) * 2;
    f.bytesIn += (f.BpsIn || 0) * 2; f.bytesOut += (f.BpsOut || 0) * 2;
    if (f.isNew) { f.newTicks = (f.newTicks || 0) + 1; if (f.newTicks > 6) { f.isNew = false; delete f.newTicks; } }
  });
  state.flowTick = (state.flowTick || 0) + 1;
  if (state.flowTick % 4 === 0 && state.incomingFlows && state.incomingFlows.length) {
    const next = state.incomingFlows.shift();
    if (next) { next.isNew = true; next.newTicks = 0; next.firstSeenAt = '今天 ' + nowTime(); next.durationSec = 0; state.flows.push(next); state.flowAdded = (state.flowAdded || 0) + 1; }
  }
  const onAccess = (state.view === 'network' && state.networkTab === 'access') || (state.view === 'host-detail' && state.hostTab === 'network');
  if (onAccess) patchFlowView();
  if (state.view === 'network' && state.networkTab === 'topology') patchTopoView();
}
setInterval(() => { if (document.hidden || state.flowPaused) return; tickFlows(); }, 2000);

/* ------------------------------ Threats ------------------------------ */
function threatSevPill(sev) {
  if (sev === 'critical') return '<span class="pill crit">严重</span>';
  if (sev === 'high') return '<span class="pill" style="background:#fff7ed;color:#c2410c;border-color:#fed7aa">高危</span>';
  return '<span class="pill" style="background:#fefce8;color:#a16207;border-color:#fde68a">中危</span>';
}
function threatStatusPill(s) { return s === 'open' ? '<span class="pill warn">未处理</span>' : s === 'acked' ? '<span class="pill info">已确认</span>' : '<span class="pill neutral">误报</span>'; }
function renderThreats() {
  const threats = state.threats || [];
  const openAll = threats.filter(t => t.status === 'open');
  const crit = openAll.filter(t => t.severity === 'critical').length, high = openAll.filter(t => t.severity === 'high').length, med = openAll.filter(t => t.severity === 'medium').length;
  const acked = threats.filter(t => t.status === 'acked').length, fp = threats.filter(t => t.status === 'false_positive').length;
  const sevFilters = [['all', '全部级别'], ['critical', '严重'], ['high', '高危'], ['medium', '中危']];
  const stFilters = [['all', '全部状态'], ['open', '未处理'], ['acked', '已确认'], ['false_positive', '误报']];
  const filtered = threats.filter(t => (state.threatSeverity === 'all' || t.severity === state.threatSeverity) && (state.threatStatus === 'all' || t.status === state.threatStatus));
  const selected = filtered.find(t => t.id === state.threatId) || filtered[0] || null;
  const listHtml = filtered.map(t => `<div class="threat-item ${selected && selected.id === t.id ? 'active' : ''}" onclick="selectThreat('${t.id}')"><div class="sev-bar ${t.severity}"></div><div style="min-width:0;flex:1"><div class="row" style="gap:6px">${threatSevPill(t.severity)}${threatStatusPill(t.status)}<span class="small muted mono">${t.id}</span><span class="small muted" style="margin-left:auto">${esc(t.time)}</span></div><div class="strong" style="font-size:13.5px;margin-top:6px">${esc(t.title)}</div><div class="small muted" style="margin-top:3px">${esc(t.hostId)} · ${esc(t.type)} · 置信度 ${esc(t.confidence)}</div></div></div>`).join('');
  let detailHtml = '';
  if (selected) {
    const t = selected;
    detailHtml = `<div class="row" style="gap:7px;flex-wrap:wrap">${threatSevPill(t.severity)}${threatStatusPill(t.status)}<span class="small muted mono">${t.id}</span><span class="small muted" style="margin-left:auto">${esc(t.time)} 检测到</span></div>
      <h3 style="margin:9px 0 5px;font-size:18px;font-weight:780;line-height:1.4">${esc(t.title)}</h3>
      <p class="small" style="color:var(--muted);line-height:1.75;margin:0 0 12px">${esc(t.desc)}</p>
      <dl class="kv" style="grid-template-columns:96px 1fr"><dt>影响主机</dt><dd><button class="link-btn" onclick="openHost('${t.hostId}')">${esc(t.hostId)}</button> <button class="link-btn" style="font-weight:500;margin-left:5px" onclick="openHost('${t.hostId}','network')">查看该主机端口</button></dd><dt>检测来源</dt><dd>${esc(t.source)}</dd><dt>情报 / 规则</dt><dd>${esc(t.intel)}</dd><dt>置信度</dt><dd><span class="tag amber">${esc(t.confidence)}</span> ${t.status === 'acked' && t.ackNote ? `<span class="small muted">${esc(t.ackNote)}</span>` : ''}</dd></dl>
      <div class="small muted" style="font-weight:600;margin:12px 0 5px">检测指标 / 线索</div><div class="row" style="gap:5px">${t.indicators.map(x => `<span class="tag">${esc(x)}</span>`).join('')}</div>
      <div class="small muted" style="font-weight:600;margin:12px 0 5px">只读证据片段（演示数据）</div><div class="log-box" style="max-height:124px">${t.evidence.map(l => esc(l)).join('\n')}</div>
      <div class="small muted" style="font-weight:600;margin:12px 0 4px">建议的只读检查与人工处置</div><ul class="evidence-list">${t.advice.map(a => `<li>${esc(a)}</li>`).join('')}</ul>
      <div class="warn-banner gray" style="margin:12px 0">${icon('info')}<div><b>只读检测与告警：</b>平台不会自动封禁 IP、隔离主机、删除文件或修复漏洞；端口访问策略需在「端口与访问策略」中由管理员 / 授权运维人工配置来源组（预览→原因→确认→Job→审计，只叠加限制），不会由告警自动触发；主机隔离 / 自动封禁为 M3 规划能力。</div></div>
      <div class="row">${t.status === 'open' ? `<button class="btn primary" onclick="ackThreat('${t.id}')">${icon('check')} 确认告警</button><button class="btn" onclick="openFalsePositive('${t.id}')">${icon('x')} 标记误报</button>` : t.status === 'acked' ? `<span class="tag green">已确认 · 继续观察</span>` : `<span class="tag">误报已记录</span>`}<button class="btn" onclick="openHost('${t.hostId}')">${icon('server')} 查看主机</button><button class="btn" onclick="planningToast('封禁 / 隔离（M3 规划）')">${icon('lock')} 封禁 / 隔离（M3 规划）</button></div>`;
  } else {
    detailHtml = '<div class="muted" style="padding:40px 10px;text-align:center">此筛选条件下没有威胁告警</div>';
  }
  return head('威胁告警', '最新威胁情报与可疑行为只读告警：恶意 IP / 域名 / 文件哈希、SSH 暴力破解、C2 可疑外联、WebShell 文件落地、非基线开放端口、版本型漏洞情报。支持确认 / 标记误报；不自动封禁、隔离或修复。', 'M2b', 'P-THREAT-01 / P-THREAT-02 / P-THREAT-03 · M2b', `<button class="btn sm primary" onclick="syncThreatIntel()" ${state.threatSyncLoading ? 'disabled' : ''}>${state.threatSyncLoading ? '<span class="spinner" style="border-top-color:#fff;border-color:rgba(255,255,255,.4);width:13px;height:13px"></span> 正在同步…' : icon('refresh') + ' 同步最新情报（演示）'}</button>`)
  + `<div class="warn-banner">${icon('shield')}<div><b>威胁告警边界：</b>只读检测 + 告警 + 建议，<b>不自动封禁 / 不自动隔离 / 不自动删除或修复</b>。漏洞条目为版本匹配 + 情报关联（演示条目），不做漏洞扫描、不做 PoC 验证。不做 WAF / EDR / 全量流量镜像。端口访问策略是端口管理中的独立受控动作（人工按组配置、预览→确认→原因→Job→审计，只叠加 drop、不放开现有防火墙）；主机隔离 / 自动封禁仍为 M3 规划，告警不会自动修改防火墙。</div></div>
  <div class="grid g4 mb16">
    <div class="kpi"><div class="kpi-ic red">${icon('shield')}</div><div><div class="kpi-label">待处理威胁</div><div class="kpi-val">${openAll.length}</div><div class="kpi-note">严重 ${crit} · 高危 ${high} · 中危 ${med}</div></div></div>
    <div class="kpi"><div class="kpi-ic amber">${icon('activity')}</div><div><div class="kpi-label">已确认</div><div class="kpi-val">${acked}</div><div class="kpi-note">人工确认后继续观察 · 不自动封禁</div></div></div>
    <div class="kpi"><div class="kpi-ic slate">${icon('x')}</div><div><div class="kpi-label">已标记误报</div><div class="kpi-val">${fp}</div><div class="kpi-note">保留记录与原因 · 写入审计</div></div></div>
    <div class="kpi"><div class="kpi-ic blue">${icon('cloud')}</div><div><div class="kpi-label">威胁情报库</div><div class="kpi-val" style="font-size:19px">${(state.threatIntelCount || 0).toLocaleString()}<small> 条 IOC</small></div><div class="kpi-note">最近同步：${esc(state.threatSyncAt || '—')} · 演示模拟</div></div></div>
  </div>
  <div class="grid" style="grid-template-columns:minmax(0,0.95fr) minmax(0,1.15fr);gap:16px;align-items:start">
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('alert')} 最新威胁告警</h3><div class="card-sub">按时间倒序 · 点击切换右侧详情</div></div><span class="small muted" style="margin-left:auto">${filtered.length} / ${threats.length} 条</span></div><div class="card-body" style="padding-top:8px">
      <div class="small muted" style="font-weight:600;margin-bottom:5px">严重级别</div><div class="chips" style="margin-bottom:8px">${sevFilters.map(([k, l]) => `<button class="chip ${state.threatSeverity === k ? 'active' : ''}" onclick="setThreatSeverity('${k}')">${l}</button>`).join('')}</div>
      <div class="small muted" style="font-weight:600;margin-bottom:5px">处理状态</div><div class="chips" style="margin-bottom:10px">${stFilters.map(([k, l]) => `<button class="chip ${state.threatStatus === k ? 'active' : ''}" onclick="setThreatStatus('${k}')">${l}</button>`).join('')}</div>
      ${listHtml || '<div class="muted small" style="padding:20px 4px">没有匹配的威胁告警</div>'}
    </div></div>
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('file')} 威胁详情与处置建议</h3><div class="card-sub">${selected ? esc(selected.id) + ' · 只读上下文 + 人工确认' : '未选择'}</div></div>${selected ? `<button class="btn sm" style="margin-left:auto" onclick="toast('演示：仅只读证据与情报关联可查看，不提供载荷抓包或终端回放。','info')">${icon('info', 'ic-sm')} 检测说明</button>` : ''}</div><div class="card-body" style="padding-top:12px">${detailHtml}</div></div>
  </div>
  <div class="grid g3 mt16">
    <div class="note-card"><h4>${icon('cloud')} 情报源与同步（演示）</h4><p>模拟整合：本地行为规则库（暴力破解 / 异常登录 / 非基线端口）、恶意 IP / 域名情报、文件哈希情报、版本型漏洞情报。最近同步 <b>${esc(state.threatSyncAt || '—')}</b>；点击「同步最新情报」会模拟新增 1 条活跃威胁与 3 条 IOC（不联网、不调用外部服务）。真实系统由管理员显式配置情报源并记录同步审计。</p></div>
    <div class="note-card"><h4>${icon('activity')} 检测项清单</h4><p>SSH 暴力破解（sshd 失败日志阈值）、新 IP 登录成功、WebShell 文件落地（文件完整性 + 哈希情报）、恶意 IP 外联（conntrack + 情报）、非基线监听端口（端口基线比对）、版本型漏洞匹配（只读版本 + 情报）。全部只读采集，通过 helper 返回证据。</p></div>
    <div class="note-card"><h4>${icon('lock')} 与商业安全产品的边界</h4><p>我们不是 EDR / WAF / SIEM / 漏洞扫描器：不做实时阻断、自动封禁、自动隔离、病毒查杀或全流量 DPI。威胁告警用于让运维快速发现最新风险并人工评估；端口访问控制可在「端口与访问策略」按 IP 组 / 主机组人工配置（受控动作写审计），主机隔离与自动封禁仍不在当前版本，M3 才考虑。</p></div>
  </div>`;
}
function ackThreat(id) {
  const t = (state.threats || []).find(x => x.id === id); if (!t || t.status !== 'open') return;
  t.status = 'acked'; t.ackNote = '已由张工确认 · 继续观察'; t.ackBy = '张工'; t.ackAt = '今天 ' + nowTime();
  logAudit({ action: 'THREAT_ACK', target: `${id} · ${t.title}（${t.hostId}）`, result: '已确认 · 继续观察' });
  toast(`威胁 ${id} 已确认；事件保留并继续观察，不会自动封禁或修复。`, 'success', '已确认并写审计'); render();
}
function openFalsePositive(id) {
  const t = (state.threats || []).find(x => x.id === id); if (!t) return;
  openModal(`<div class="modal" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>标记误报 · ${esc(t.id)}</h3><div class="m-sub">${esc(t.title)} · ${esc(t.hostId)} · ${esc(t.type)}</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body">
    <div class="risk-banner info">${icon('info')}<div>标记误报会保留完整记录与原因并写入审计；不会删除证据，也不会自动修改威胁情报源或封禁任何 IP。若为规则误报，后续可据此调整规则阈值。</div></div>
    <div class="field"><label for="fpReason">误报原因（必填）</label><textarea class="input" id="fpReason" rows="3" placeholder="例如：内部授权漏扫任务 / 已确认的发布行为 / 测试流量"></textarea></div>
  </div><div class="modal-foot"><button class="btn" onclick="closeModal()">取消</button><button class="btn primary" onclick="confirmFalsePositive('${t.id}')">确认标记误报</button></div></div>`);
}
function confirmFalsePositive(id) {
  const reason = ($('#fpReason') && $('#fpReason').value || '').trim();
  if (reason.length < 4) { toast('请填写至少 4 个字的误报原因（会写入审计）。', 'warn'); return; }
  const t = (state.threats || []).find(x => x.id === id); if (!t) return;
  t.status = 'false_positive'; t.fpReason = reason; t.fpBy = '张工'; t.fpAt = '今天 ' + nowTime();
  logAudit({ action: 'THREAT_FALSE_POSITIVE', target: `${id} · ${t.title} · 原因：${reason}`, result: '误报 · 已保留记录' });
  closeModal(); toast(`威胁 ${id} 已标记为误报，原因与证据已保留并写审计（演示）。`, 'info', '已标记误报'); render();
}
function syncThreatIntel() {
  if (state.threatSyncLoading) return;
  state.threatSyncLoading = true; render();
  setTimeout(() => {
    state.threatSyncLoading = false; state.threatSynced = true; state.threatSyncAt = '刚刚（' + nowTime() + '）'; state.threatIntelCount = (state.threatIntelCount || 0) + 3;
    if (!state.threats.some(t => t.id === 'T-9007')) {
      state.threats.unshift({ id: 'T-9007', time: '刚刚', severity: 'high', type: '恶意外联 / 情报命中', title: '新增情报命中：恶意域名 x7-cdn.top 出现在 DNS 查询日志', hostId: 'web-01', status: 'open', source: '威胁情报同步 + DNS 查询日志（只读）', confidence: '高', intel: '恶意域名情报（新同步 IOC）', desc: '本轮同步新增 3 条 IOC，其中新注册域名 x7-cdn.top 标记为恶意分发域名；web-01 的 DNS 查询日志在 14:18 出现该域名，需人工核对业务合法性。', indicators: ['域名：x7-cdn.top', '解析结果：198.51.100.77（情报命中）', '查询源：web-01 · systemd-resolved 日志（演示）'], evidence: ['14:18:07 web-01 查询 x7-cdn.top → 198.51.100.77', '14:18:09 情报库同步：x7-cdn.top 标签 Malware Distribution（置信度 高）', '14:18:11 未观察到后续成功连接（仅 DNS 查询）'], advice: ['核对 web-01 上发起查询的进程与最近部署变更', '若确认异常，人工阻断域名 / 排查横向移动；平台不自动封禁', '结合「网络与端口」→ 实时访问图查看是否有后续外联'] });
    }
    logAudit({ action: 'THREAT_INTEL_SYNC', target: '威胁情报同步（演示）· 新增 1 条活跃威胁 · 3 条 IOC', result: '成功' });
    toast('威胁情报已同步（演示）：新增 1 条活跃威胁、3 条 IOC；未执行任何封禁或修复。', 'success', '情报库已更新'); render();
  }, 1100);
}

Object.assign(VIEW_RENDERERS, { network: renderNetwork, threats: renderThreats });
