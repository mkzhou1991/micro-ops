/* ==========================================================================
   MicroOps Demo · ops: hosts, host detail, probes, alerts, alert detail, actions
   ========================================================================== */
'use strict';

function getHost(id) { return state.hosts.find(h => h.id === id) || state.hosts.find(h => h.id === 'web-01'); }
function openHost(id, tab) { const h = state.hosts.find(x => x.id === id); if (h && h.status === 'pending') { toast('该主机尚待批准：批准前不能查看指标、读取日志或执行动作。', 'info'); go('hosts'); return; } state.hostId = id; state.hostTab = tab || 'overview'; go('host-detail'); }
function jobStatusPill(s) {
  const map = { running: ['执行中', 'info', '◐'], queued: ['排队中', 'neutral', '○'], success: ['成功', 'ok', '●'], failed: ['失败', 'crit', '●'], cancelled: ['已取消', 'neutral', '○'], timeout: ['超时', 'warn', '●'], unknown: ['结果未知', 'warn', '●'] };
  const [label, kind, dot] = map[s] || ['未知', 'neutral', '○'];
  return `<span class="pill ${kind}"><i>${dot}</i>${label}</span>`;
}
function severityPill(sev) { return sev === 'critical' ? `<span class="pill crit">严重</span>` : `<span class="pill warn">警告</span>`; }
function alertStatePill(a) { if (a.status === 'resolved') return `<span class="pill ok">已恢复</span>`; if (a.status === 'acked') return `<span class="pill info">已确认</span>`; return `<span class="pill ${a.severity === 'critical' ? 'crit' : 'warn'}">触发中</span>`; }
function setProbeTab(t) { state.probeTab = t; render(); }
function setAlertTab(t) { state.alertTab = t; render(); }
function setHostTab(t) { state.hostTab = t; render(); }
function setHostRange(r) { state.hostRange = r; render(); }
function selectTask(id) { state.selectedJobId = id; render(); }
function openTask(id) { closeModal(); state.selectedJobId = id; if (state.view === 'tasks') render(); else go('tasks'); }
function openAlert(id) { state.alertId = id; state.view = 'alert-detail'; state.alertAi = state.alertAi || {}; go('alert-detail'); }

/* ------------------------------ Hosts ------------------------------ */
function setHostFilter(f) { state.hostFilter = f || 'approved'; state.hostPage = 1; render(); }
function setHostGroup(k) { state.hostGroup = k || 'all'; state.hostPage = 1; render(); }
function setHostQuickFilter(k) { state.hostQuickFilter = k || 'all'; state.hostPage = 1; render(); }
function setHostSearch(v) {
  state.hostSearch = v || ''; state.hostPage = 1; render();
  const el = document.getElementById('hostSearch');
  if (el) { el.focus(); try { el.setSelectionRange(el.value.length, el.value.length); } catch (e) { } }
}
function hostsPageGo(p) {
  state.hostPage = Number(p) || 1; render();
  const el = document.getElementById('hostsTable'); if (el && el.scrollIntoView) el.scrollIntoView({ block: 'start' });
}
function resetHostFilters() { state.hostGroup = 'all'; state.hostQuickFilter = 'all'; state.hostSearch = ''; state.hostPage = 1; render(); }
function approveHost(id) {
  const h = state.hosts.find(x => x.id === id);
  if (!h || h.status !== 'pending') return;
  h.status = 'online'; h.heartbeat = '刚刚'; h.agent = h.agent === '待批准' ? 'v0.8.2' : h.agent;
  h.caps.metrics = true; h.caps.logs = true; h.caps.serviceManage = false; h.caps.containerManage = false;
  h.maintenance = false; h.uptime = '0 分钟';
  logAudit({ action: 'HOST_APPROVE', target: `${id} · 指纹核对后批准接入`, result: '成功' });
  toast(`主机 ${esc(id)} 已批准并开始采集；只读能力已开启，写能力默认关闭。`, 'success', '已批准接入');
  if (state.view === 'hosts' || state.view === 'dashboard') render();
}
function rejectHost(id) { logAudit({ action: 'HOST_REJECT', target: `${id} · 管理员拒绝接入`, result: '已拒绝' }); toast(`已拒绝 ${esc(id)} 的接入请求，事件写入审计。`, 'info'); }
function copyText(text) {
  const done = () => toast('已复制到剪贴板', 'success');
  if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done));
  else fallbackCopy(text, done);
}
function fallbackCopy(text, done) {
  try { const ta = document.createElement('textarea'); ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0'; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove(); done(); } catch (e) { toast('复制失败，请手动选择文本复制', 'warn'); }
}
function openSetupWizard() {
  const cmd = 'curl -fsSL https://panel.example.com/install.sh -o install.sh && less install.sh\nsudo bash install.sh --server panel.example.com:8443 --token mmr_enr_8f2c4e1a --ca-fp SHA256:7C:3A:91:E2:5F:88:10:AB';
  openModal(`<div class="modal wide" role="dialog" aria-modal="true">
    <div class="modal-head"><div><h3>接入主机 · 生成安装命令</h3><div class="m-sub">页面 P-HOST-02 · M1 · 先验签、再安装、最后人工批准</div></div><button class="modal-close" onclick="closeModal()" aria-label="关闭">${icon('x')}</button></div>
    <div class="modal-body">
      <div class="risk-banner info">${icon('info')}<div>Agent 只发起<b>出站</b>连接（gRPC :8443 + mTLS），不需要公网入站端口。待批准前只允许心跳与主机信息，不能读取指标/日志或执行动作。</div></div>
      <div class="grid g2">
        <div class="field"><label>分组</label><select class="input"><option>预发 · 边缘（演示）</option><option>生产 · 核心</option><option>生产 · 应用</option><option>生产 · 数据</option></select></div>
        <div class="field"><label>注册 Token 有效期</label><select class="input"><option>30 分钟 · 单次使用（推荐）</option><option>2 小时</option><option>24 小时</option></select></div>
      </div>
      <div class="field"><label>在目标主机执行（先下载脚本审阅，再运行）</label><div class="code-block" id="installCmd">${esc(cmd)}</div><div class="form-note">安装脚本内置验签公钥，会校验安装包 Ed25519 签名与 SHA-256；不会修改 sshd / 防火墙 / 已有服务配置。</div></div>
      <div class="row">${icon('lock', 'ic-sm')}<span class="small muted">Token 仅保存哈希，使用一次即失效；主机注册后仍需管理员在「待批准」核对证书指纹。</span></div>
    </div>
    <div class="modal-foot"><button class="btn" onclick="closeModal()">关闭</button><button class="btn" onclick="copyText(document.getElementById('installCmd').textContent)">${icon('copy')} 复制安装命令</button><button class="btn primary" onclick="goPendingHosts()">查看待批准主机 ${icon('chevron', 'ic-sm')}</button></div>
  </div>`);
}
function goPendingHosts() { closeModal(); state.hostFilter = 'pending'; go('hosts'); toast('等待主机上线：演示中已有一台待批准主机 edge-01，请核对指纹并批准。', 'info'); }
function renderHosts() {
  const tabs = [['approved', '已批准'], ['pending', '待批准'], ['all', '全部']];
  const riskIdx = fleetRiskIndex();
  const tabBase = fleetFilterByTab(state.hosts, state.hostFilter);
  const groupBase = state.hostGroup !== 'all' ? tabBase.filter(h => h.groupKey === state.hostGroup) : tabBase;
  const searchBase = groupBase.filter(h => fleetHostMatches(h, state.hostSearch));
  const riskByHost = {};
  searchBase.forEach(h => { riskByHost[h.id] = fleetRiskOf(h, riskIdx); });
  const quickDefs = [['all', '全部'], ['attention', '需要关注'], ['offline', '离线'], ['alerts', '有告警']];
  const quickCounts = {
    all: searchBase.length,
    attention: searchBase.filter(h => riskByHost[h.id].hasIssue).length,
    offline: searchBase.filter(h => h.status === 'offline').length,
    alerts: searchBase.filter(h => riskByHost[h.id].active > 0).length
  };
  const filtered = searchBase.filter(h => fleetQuickMatches(h, riskByHost[h.id], state.hostQuickFilter));
  const sorted = filtered.slice().sort((a, b) => {
    if (state.hostQuickFilter === 'attention' || state.hostQuickFilter === 'alerts') {
      const d = riskByHost[b.id].score - riskByHost[a.id].score; if (d) return d;
    }
    return a.id.localeCompare(b.id);
  });
  const pages = Math.max(1, Math.ceil(sorted.length / HOST_PAGE_SIZE));
  const page = Math.min(Math.max(1, Number(state.hostPage) || 1), pages);
  state.hostPage = page;
  const pageRows = sorted.slice((page - 1) * HOST_PAGE_SIZE, page * HOST_PAGE_SIZE);
  const rows = pageRows.map(h => {
    const pending = h.status === 'pending', offline = h.status === 'offline';
    const status = pending ? pill('待批准', 'warn', true) : offline ? pill('离线', 'crit', true) : pill('在线', 'ok', true);
    const meter = (v, kind) => pending ? '<span class="muted">—</span>' : offline && kind !== 'disk' ? '<span class="muted">—</span>' : `<div class="row" style="gap:7px;flex-wrap:nowrap"><div style="width:58px">${bar(v, meterKind(v))}</div><b class="mono" style="font-size:11.5px">${v}%</b></div>`;
    return `<tr>
      <td><div class="strong">${icon('server', 'ic-sm')} ${esc(h.id)}</div><div class="sub">${esc(h.role)} · ${esc(h.ip)}${pending && h.fingerprint ? ` · 指纹 ${esc(h.fingerprint)}` : ''}</div></td>
      <td><div>${esc(h.group)}</div><div class="sub">${esc(h.env)}</div></td>
      <td>${status}${h.maintenance ? ' ' + pill('维护中', 'neutral') : ''}</td>
      <td>${meter(h.cpu, 'cpu')}</td>
      <td>${meter(h.mem, 'mem')}</td>
      <td>${meter(h.diskPct, 'disk')}</td>
      <td><span class="mono small">${esc(h.agent)}</span><div class="sub">${esc(h.heartbeat)}</div></td>
      <td><div class="actions">${pending ? `<button class="btn primary xs" onclick="approveHost('${h.id}')">${icon('check', 'ic-sm')} 批准接入</button><button class="btn xs" onclick="rejectHost('${h.id}')">拒绝</button>` : `<button class="btn xs" onclick="openHost('${h.id}')">查看详情</button><button class="btn xs" onclick="openHost('${h.id}','network')">网络</button><b class="small muted">${riskByHost[h.id].hasIssue ? riskByHost[h.id].summary : '正常'}</b></div>`}</td>
    </tr>`;
  }).join('');
  const tabCounts = k => k === 'all' ? state.hosts.length : k === 'pending' ? state.hosts.filter(h => h.status === 'pending').length : state.hosts.filter(h => h.status !== 'pending').length;
  const groupOptions = FLEET_GROUPS.filter(g => state.hosts.some(h => h.groupKey === g.key));
  const currentGroup = FLEET_GROUPS.find(g => g.key === state.hostGroup);
  return head('主机与接入', `面向 120–300 台 Linux 主机；当前演示规模 ${state.hosts.length} 台。服务端分页 / 搜索 / 分组与快速筛选，每页最多 20 行；待批准主机在批准前不采集指标、不可读日志、不能执行动作。`, 'M1', 'P-HOST-01 / P-HOST-02 / P-HOST-12', `<button class="btn primary" onclick="openSetupWizard()">${icon('plus')} 接入主机</button>`)
  + `<div class="tabs">${tabs.map(([k, l]) => `<button class="tab ${state.hostFilter === k ? 'active' : ''}" onclick="setHostFilter('${k}')">${l}<span class="count">${tabCounts(k)}</span></button>`).join('')}</div>
     <div class="card" style="box-shadow:none;padding:12px 14px 12px;margin-bottom:12px">
       <div class="dash-tools" style="margin-bottom:8px">
         <div class="search-box">${icon('search', 'ic-sm')}<input class="input" id="hostSearch" type="search" value="${esc(state.hostSearch)}" placeholder="搜索主机 / IP / 角色 / 分组" oninput="setHostSearch(this.value)" aria-label="搜索主机"></div>
         <select class="input" id="hostGroupSel" style="max-width:190px;padding:8px 9px;font-size:12px" onchange="setHostGroup(this.value)" aria-label="按分组筛选">
           <option value="all" ${state.hostGroup === 'all' ? 'selected' : ''}>全部分组</option>
           ${groupOptions.map(g => `<option value="${g.key}" ${state.hostGroup === g.key ? 'selected' : ''}>${esc(g.name)}</option>`).join('')}
         </select>
         <div class="chips">${quickDefs.map(([k, l]) => `<button class="chip ${state.hostQuickFilter === k ? 'active' : ''}" onclick="setHostQuickFilter('${k}')">${l}<span class="cnt">${quickCounts[k]}</span></button>`).join('')}</div>
         ${(state.hostGroup !== 'all' || state.hostQuickFilter !== 'all' || state.hostSearch) ? `<button class="btn xs ghost" onclick="resetHostFilters()" title="清除分组、快捷筛选与搜索">清除筛选</button>` : ''}
         <div class="small muted" style="margin-left:auto">${currentGroup ? `<span class="tag amber">分组：${esc(currentGroup.name)}</span> ` : ''}当前筛选 <b>${sorted.length}</b> 台 / 共 ${state.hosts.length} 台 · 每页 20 台</div>
       </div>
       <div class="small muted" style="font-size:11px;line-height:1.55">${icon('info', 'ic-sm')} 规模模拟：主机健康、告警、分页与筛选随演示规模变化；实时流量、端口、进程与日志明细仍为 6 台样本主机。切到「待批准」可核对新主机；写操作仍需主机在线与能力授权。</div>
     </div>
     <div class="table-wrap" id="hostsTable"><table class="table"><thead><tr><th>主机</th><th>分组 / 环境</th><th>状态</th><th>CPU</th><th>内存</th><th>磁盘</th><th>Agent / 心跳</th><th>操作</th></tr></thead><tbody>${rows || '<tr><td colspan="8" class="center muted" style="padding:28px">此筛选下没有匹配的主机 · 可清除搜索 / 分组 / 快捷筛选</td></tr>'}</tbody></table></div>
     ${fleetPagerHtml(sorted.length, page, HOST_PAGE_SIZE, 'hostsPageGo', (state.hostGroup !== 'all' || state.hostQuickFilter !== 'all' || state.hostSearch || state.hostFilter !== 'all') ? '筛选后 · ' : '')}
     <div class="grid g3 mt16">
       <div class="note-card"><h4>${icon('shield')} 默认能力</h4><p>批准后仅开启 <code>metrics.read</code> 与 <code>logs.read</code>（可在主机详情关闭）。<code>service.manage</code>、<code>container.manage</code>、<code>terminal</code>、<code>disk.cleanup</code> 默认关闭，需管理员逐项授权并写审计。</p></div>
       <div class="note-card"><h4>${icon('server')} 接入三步</h4><p>① 生成一次性注册 Token → ② 目标机验签安装 Agent + helper → ③ 管理员核对待批准主机的证书指纹后批准。未批准的 Agent 仅可上报心跳与主机信息。</p></div>
       <div class="note-card"><h4>${icon('lock')} 离线与待批准的写语义</h4><p>离线主机上的写操作会<b>立即失败</b>并返回 <code>host_offline</code>，<b>不会排队、不会重放</b>；待批准主机没有写能力。读请求与探针不受影响。</p></div>
     </div>`;
}

/* ------------------------------ Host detail ------------------------------ */
function capRow(h, cap, label, desc, phase, writable) {
  const active = !!(h.caps && h.caps[cap]);
  const disabled = h.status !== 'online';
  const badge = phase ? ` <span class="ph ${phase.toLowerCase()}" style="margin-left:6px">${phase === 'M2a' ? 'M2a' : 'M3'}</span>` : '';
  return `<div class="switch-row"><div><div class="sr-t">${label}${badge}</div><div class="sr-d">${desc}</div></div><label class="switch" title="${disabled ? '主机离线时不可修改能力' : ''}"><input type="checkbox" ${active ? 'checked' : ''} ${disabled ? 'disabled' : ''} onchange="capChanged('${h.id}','${cap}',this.checked,this)"><span></span></label></div>`;
}
function capChanged(hostId, cap, checked, el) {
  const h = state.hosts.find(x => x.id === hostId);
  if (!h) return;
  if (h.status !== 'online') { if (el) el.checked = !!h.caps[cap]; toast('主机离线或待批准：不能修改能力开关。', 'error'); return; }
  if (cap === 'terminal' && checked) { if (el) el.checked = false; toast('Web SSH 为 M2a 能力且默认关闭：需前往「Web SSH」授权并填写原因。', 'info', '需要显式授权'); return; }
  h.caps[cap] = !!checked;
  logAudit({ action: 'CAPABILITY_CHANGE', target: `${hostId} · ${cap} → ${checked ? '开启' : '关闭'}` });
  toast(`已${checked ? '开启' : '关闭'} ${hostId} 的 ${cap}，能力变更已写入审计。`, checked ? 'success' : 'info');
}
function hostSeries(range) {
  const sets = {
    '1h': { cpu: [38, 41, 45, 43, 47, 52, 49, 45, 48, 54, 58, 53, 48, 44, 47, 51, 48, 43, 45, 49, 44, 42, 45, 42], mem: [59, 60, 61, 60, 62, 63, 64, 62, 63, 65, 67, 66, 64, 63, 64, 66, 65, 63, 62, 64, 63, 63, 62, 63], labels: ['13:00', '13:15', '13:30', '13:45', '14:00'] },
    '6h': { cpu: [31, 29, 34, 37, 41, 52, 61, 58, 49, 43, 47, 44, 39, 42, 48, 54, 51, 46, 42, 39, 43, 47, 45, 42], mem: [53, 54, 56, 58, 57, 60, 62, 61, 59, 58, 60, 63, 64, 65, 64, 62, 61, 63, 65, 66, 64, 63, 61, 62], labels: ['08:00', '09:00', '10:00', '11:00', '12:00', '13:00', '14:00'] },
    '24h': { cpu: [28, 25, 31, 35, 42, 49, 58, 64, 59, 52, 47, 44, 48, 55, 61, 57, 52, 46, 43, 48, 53, 51, 46, 42], mem: [47, 49, 52, 55, 58, 60, 61, 63, 62, 59, 57, 55, 58, 60, 62, 64, 65, 64, 62, 60, 61, 63, 64, 63], labels: ['昨日 14:00', '18:00', '22:00', '02:00', '06:00', '10:00', '14:00'] },
    '7d': { cpu: [31, 36, 52, 44, 38, 47, 42], mem: [51, 54, 59, 57, 58, 62, 63], labels: ['12-25', '12-26', '12-27', '12-28', '12-29', '12-30', '12-31'] },
    '30d': { cpu: [29, 31, 38, 35, 44, 41, 52, 37, 43, 45, 48, 42], mem: [48, 51, 55, 53, 58, 56, 61, 57, 59, 62, 64, 63], labels: ['12-02', '12-08', '12-14', '12-20', '12-26', '12-31'] }
  };
  return sets[range] || sets['24h'];
}
function setDashLink() { go('dashboard'); }

function renderHostDetail() {
  const h = getHost(state.hostId);
  const tabs = [['overview', '概览'], ['metrics', '指标'], ['services', '服务'], ['processes', '进程'], ['containers', '容器'], ['storage', '存储'], ['logs', '日志'], ['network', '网络与端口'], ['security', '安全']];
  const offline = h.status === 'offline';
  let body = '';
  if (state.hostTab === 'overview') body = hostTabOverview(h);
  else if (state.hostTab === 'metrics') body = hostTabMetrics(h);
  else if (state.hostTab === 'services') body = hostTabServices(h);
  else if (state.hostTab === 'processes') body = hostTabProcesses(h);
  else if (state.hostTab === 'containers') body = hostTabContainers(h);
  else if (state.hostTab === 'storage') body = hostTabStorage(h);
  else if (state.hostTab === 'logs') body = hostTabLogs(h);
  else if (state.hostTab === 'network') body = hostTabNetwork(h);
  else body = hostTabSecurity(h);
  return head(`${h.id} · ${h.role}`, `${h.os} · ${h.ip} · ${h.group}（${h.env}） · Agent ${h.agent} · 最近心跳 ${h.heartbeat}`, 'M1', 'P-HOST-03 ~ P-HOST-13', `<button class="btn sm" onclick="go('copilot')">${icon('bot')} AI 诊断 <span class="ph m2a" style="margin-left:2px">M2a</span></button><button class="btn sm" onclick="go('ssh')">${icon('terminal')} Web SSH <span class="ph m2a" style="margin-left:2px">M2a</span></button><button class="btn sm primary" onclick="openActionPreview('${h.id === 'docker-01' ? 'restart-container' : 'restart-service'}','${h.id}','${h.id === 'docker-01' ? 'shop-web' : 'nginx.service'}')">${icon('wrench')} 受控动作</button>`)
  + (offline ? `<div class="warn-banner red">${icon('alert')}<div><b>主机离线：</b>最近心跳 ${esc(h.heartbeat)}（阈值 60 秒）。<b>所有写操作将立即被拒绝，不会排队或重放</b>；下方部分指标为最后上报值或已过期。请先确认主机电源/网络与 Agent 状态。</div></div>` : '')
  + `<div class="tabs">${tabs.map(([k, l]) => `<button class="tab ${state.hostTab === k ? 'active' : ''}" onclick="setHostTab('${k}')">${l}${k === 'containers' ? ' <span class="ph m2a">M2a/M2b</span>' : (k === 'network' || k === 'processes') ? ' <span class="ph m2b">M2b</span>' : k === 'security' ? ' <span class="ph m3">M3</span>' : ''}</button>`).join('')}<div class="spacer"></div><span class="small muted" style="padding:9px 0">${h.id} · ${h.group}${h.maintenance ? ' · 维护中' : ''}</span></div>`
  + body;
}
function hostTabOverview(h) {
  const act = state.alerts.filter(a => a.hostId === h.id && a.status !== 'resolved');
  const mini = (label, val, arr, color) => `<div class="diag-card" style="padding:11px 12px"><div class="row between"><span class="kpi-label">${label}</span><b class="mono" style="font-size:15px">${val}</b></div>${sparkline(arr, color, 34)}</div>`;
  return `<div class="grid g2" style="align-items:start">
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('server')} 主机信息</h3><div class="card-sub">最近更新：${h.heartbeat} · 页面 P-HOST-03</div></div></div><div class="card-body"><dl class="kv" style="grid-template-columns:96px 1fr 96px 1fr"><dt>操作系统</dt><dd>${esc(h.os)}</dd><dt>内核</dt><dd class="mono">${esc(h.kernel)}</dd><dt>IP 地址</dt><dd class="mono">${esc(h.ip)}</dd><dt>架构</dt><dd>${esc(h.arch)} · ${h.cores} vCPU</dd><dt>内存</dt><dd>${h.memGB} GB</dd><dt>磁盘</dt><dd>${esc(h.diskSize)} · 根分区</dd><dt>Agent</dt><dd>${esc(h.agent)}（mTLS）</dd><dt>运行时长</dt><dd>${esc(h.uptime)}</dd></dl>
      <hr class="hr"><div class="row"><span class="tag green">helper 白名单</span><span class="tag">mTLS 已吊销策略</span><span class="tag">NoNewPrivileges</span><span class="tag">ProtectSystem=strict</span></div></div></div>
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('shield')} 能力开关</h3><div class="card-sub">有效权限 = 控制面能力 ∩ helper 本地策略 · 改动写审计</div></div><span class="ph m1" style="margin-left:auto">M1</span></div><div class="card-body" style="padding-top:4px">
      ${capRow(h, 'metrics', '指标采集（metrics.read）', '15s 采集核心指标到 VictoriaMetrics', null, false)}
      ${capRow(h, 'logs', '日志读取（logs.read）', '按需读取 journald / 容器日志，输出脱敏并标记不可信数据', null, false)}
      ${capRow(h, 'serviceManage', '服务管理（service.manage）', '仅白名单 systemd 单元的 start / stop / restart', null, true)}
      ${capRow(h, 'containerManage', '容器管理（container.manage）', '既有容器 start / stop / restart（无 exec / create）', null, true)}
      ${capRow(h, 'terminal', 'Web SSH（terminal）', '默认关闭；M2a 按主机授权并填写原因后启用', 'M2a', true)}
    </div></div>
  </div>
  <div class="grid g4 mt16">${mini('CPU 使用率', h.cpu + '%', hostSeries('24h').cpu, '#2563eb')}${mini('内存使用率', h.mem + '%', hostSeries('24h').mem, '#0891b2')}${mini('磁盘使用率 · /', h.diskPct + '%', [61, 62, 63, 65, 66, 67, 68, 69, 70, 71, 71, 71], '#d97706')}${mini('网络吞吐', '18.4 Mbps', [11, 13, 15, 12, 18, 21, 17, 14, 19, 22, 18, 18], '#7c3aed')}</div>
  <div class="grid g2 mt16" style="align-items:start">
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('bell')} 本机活跃告警</h3><div class="card-sub">点击进入告警详情与诊断上下文</div></div><button class="btn sm ghost" style="margin-left:auto" onclick="go('alerts')">告警中心 ${icon('chevron', 'ic-sm')}</button></div><div class="card-body" style="padding-top:4px">${act.length ? act.map(a => `<div class="mini-row" style="cursor:pointer" onclick="openAlert('${a.id}')">${severityPill(a.severity)}<div><div class="m-title">${esc(a.title)}</div><div class="m-sub">${esc(a.summary)}</div></div><div class="m-time">${esc(a.started)}</div></div>`).join('') : '<div class="muted small" style="padding:8px 0">没有活跃告警</div>'}</div></div>
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('clock')} 最近变更</h3><div class="card-sub">动作、批准、备份与配置变更合并展示</div></div><button class="btn sm ghost" style="margin-left:auto" onclick="go('timeline')">时间线 ${icon('chevron', 'ic-sm')}</button></div><div class="card-body" style="padding-top:8px"><div class="mini-list">${DATA.timeline.filter(t => t.desc.includes(h.id) || t.ref === h.id || ['J-1082', 'J-1080', 'A-2039', 'A-2041', 'A-2038'].includes(t.ref) && (h.id === 'web-01' || t.desc.includes(h.id))).slice(0, 4).map(t => `<div class="mini-row"><span class="tl-dot ${t.kind}" style="width:22px;height:22px;border-radius:7px;border-width:1px;box-shadow:none">${icon(t.icon)}</span><div><div class="m-title">${esc(t.title)}</div><div class="m-sub">${esc(t.desc)}</div></div><div class="m-time">${esc(t.time)}</div></div>`).join('') || '<div class="muted small">暂无变更</div>'}</div></div></div>
  </div>`;
}
function hostTabMetrics(h) {
  const ser = hostSeries(state.hostRange);
  const ranges = ['1h', '6h', '24h', '7d', '30d'];
  return `<div class="grid g5 mb16">
      <div class="kpi"><div class="kpi-ic">${icon('cpu')}</div><div><div class="kpi-label">CPU 使用率</div><div class="kpi-val">${h.cpu}<small>%</small></div><div class="kpi-note">${h.cores} vCPU · load 1.24</div></div></div>
      <div class="kpi"><div class="kpi-ic cyan">${icon('activity')}</div><div><div class="kpi-label">内存使用率</div><div class="kpi-val">${h.mem}<small>%</small></div><div class="kpi-note">14.2 GB / 16 GB</div></div></div>
      <div class="kpi"><div class="kpi-ic amber">${icon('disk')}</div><div><div class="kpi-label">根分区使用率</div><div class="kpi-val">${h.diskPct}<small>%</small></div><div class="kpi-note">91% 为最新告警值</div></div></div>
      <div class="kpi"><div class="kpi-ic violet">${icon('layers')}</div><div><div class="kpi-label">网络吞吐</div><div class="kpi-val">18.4<small> Mbps</small></div><div class="kpi-note">eth0 · 0 丢包</div></div></div>
      <div class="kpi"><div class="kpi-ic green">${icon('clock')}</div><div><div class="kpi-label">运行时长</div><div class="kpi-val" style="font-size:19px">${esc(h.uptime)}</div><div class="kpi-note">最近重启：12 月 08 日</div></div></div>
    </div>
    <div class="card chart-card"><div class="card-head"><div><h3 class="card-title">${icon('activity')} 核心指标趋势 · ${h.id}</h3><div class="card-sub">数据源：VictoriaMetrics 单节点 · 15s 采样 · 保留 30 天 · 查询自动选步长（≤1500 点/序列）</div></div><div class="spacer"></div><div class="seg">${ranges.map(r => `<button class="${state.hostRange === r ? 'active' : ''}" onclick="setHostRange('${r}')">${r}</button>`).join('')}</div></div><div class="card-body">
      <div class="grid g2" style="gap:22px">
        <div><div class="row between"><span class="kpi-label">CPU 使用率</span><b class="mono">${ser.cpu[ser.cpu.length - 1]}%</b></div>${lineChart({ points: ser.cpu, color: '#2563eb', threshold: 85, unit: '%', labels: ser.labels, height: 170 })}</div>
        <div><div class="row between"><span class="kpi-label">内存使用率</span><b class="mono">${ser.mem[ser.mem.length - 1]}%</b></div>${lineChart({ points: ser.mem, color: '#0891b2', threshold: 80, unit: '%', labels: ser.labels, height: 170 })}</div>
      </div>
      <div class="chart-legend"><span><i></i>CPU 使用率</span><span><i class="cyan"></i>内存使用率</span><span><i class="dash"></i>告警阈值</span><span style="margin-left:auto">p95 查询 &lt; 1.5s（300 台口径）</span></div>
    </div></div>
    ${hostNicTable(h)}
    <div class="note-grid mt16">
      <div class="note-card"><h4>${icon('cpu')} 指标目录</h4><p>核心 25–40 序列/台：CPU / 负载、内存 / Swap、磁盘容量 / inode / IO、网络吞吐与错误、运行时长、文件描述符、Agent 自身指标。</p></div>
      <div class="note-card"><h4>${icon('refresh')} 断网缓冲</h4><p>Agent 本地 bbolt 缓冲默认 <b>32MB 或最近 2 小时</b>（先到者为准）；重连后按序补发，VM 原生支持乱序写入。超出窗口丢弃最旧并告警。</p></div>
      <div class="note-card"><h4>${icon('info')} 不做的部分</h4><p>不做自定义仪表盘 / 完整 PromQL 编辑器；M2b 才提供受控指标查询。APM / 链路追踪 / 全量日志中心明确非目标。</p></div>
    </div>`;
}
function hostNicTable(h) {
  const sets = {
    'web-01': [['eth0', '业务主网卡', 36.2, 11.8, '11.2k', '0 / 0', [32, 35, 34, 38, 41, 39, 36, 38, 42, 37, 36, 36]], ['lo', '回环', 0.2, 0.2, '0.4k', '0 / 0', [0.1, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2]]],
    'docker-01': [['eth0', '业务主网卡', 9.8, 3.3, '4.8k', '0 / 0', [7, 8, 9, 9, 10, 9, 11, 10, 9, 10, 8, 9]], ['docker0', '容器桥接', 9.8, 3.3, '4.1k', '0 / 0', [7, 8, 9, 9, 10, 9, 11, 10, 9, 10, 9, 10]], ['lo', '回环', 0.2, 0.2, '0.4k', '0 / 0', [0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2]]],
    'cache-01': [['eth0', '业务主网卡', 1.2, 0.8, '1.0k', '0 / 0', [1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1]], ['lo', '回环', 0.1, 0.1, '0.2k', '0 / 0', [0.1, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1]]],
    'nas-01': [['eth0', '业务主网卡', 11.2, 4.2, '3.4k', '0 / 0', [8, 9, 10, 9, 11, 10, 12, 11, 10, 10, 11, 11]], ['lo', '回环', 0.2, 0.2, '0.4k', '0 / 0', [0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2, 0.2]]],
    'db-01': [['eth0', '业务主网卡（离线前最后上报）', 0, 0, '0', '0 / 0', [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]], ['lo', '回环（离线前最后上报）', 0, 0, '0', '0 / 0', [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]]]
  };
  const offline = h.status !== 'online';
  const base = offline ? 0 : Math.max(0.2, +((h.cpu || 10) / 8 + 1.5).toFixed(1));
  const fallback = [
    ['eth0', offline ? '业务主网卡（离线前最后上报）' : '业务主网卡', base, +(base * 0.42).toFixed(1), (base * 320).toFixed(1) + 'k', '0 / 0', Array.from({ length: 12 }, (_, i) => +(base * (0.82 + ((i * 7 + h.id.length) % 9) / 40)).toFixed(1))],
    ['lo', offline ? '回环（离线前最后上报）' : '回环', 0.1, 0.1, '0.3k', '0 / 0', Array(12).fill(0.1)]
  ];
  const rows = sets[h.id] || fallback;
  return `<div class="card mt16"><div class="card-head"><div><h3 class="card-title">${icon('radio')} 每网卡实时流量 · ${esc(h.id)}</h3><div class="card-sub">仅本主机网卡（${esc(h.id)}）· M1 指标 micromgr_network_receive_bytes_per_second / transmit / errors · 15s 采样${offline ? ' · 离线：最后上报值' : ''}</div></div><span class="ph m1" style="margin-left:auto">M1</span></div><div class="card-body" style="padding-top:6px">${rows.length ? `<div class="table-wrap inside"><table class="table" id="hostNicTable"><thead><tr><th>网卡</th><th>角色</th><th>入口</th><th>出口</th><th>包速率</th><th>错误 / 丢包</th><th>近 1h 趋势</th><th>状态</th></tr></thead><tbody>${rows.map(n => `<tr><td class="strong mono">${esc(n[0])}</td><td>${esc(n[1])}</td><td class="mono">${n[2]} Mbps</td><td class="mono">${n[3]} Mbps</td><td class="mono">${esc(n[4])} pps</td><td class="mono">${esc(n[5])}</td><td style="width:160px">${sparkline(n[6], '#2563eb', 30)}</td><td>${offline ? pill('离线 · 最后上报', 'amber', true) : pill('正常', 'ok', true)}</td></tr>`).join('')}</tbody></table></div>` : '<div class="small muted">该主机暂无网络指标（待批准或能力未开启）。</div>'}<div class="row mt12" style="flex-wrap:wrap;gap:8px"><span class="small muted">${icon('info', 'ic-sm')} 每网卡实时吞吐只在这里（主机详情 → 指标）查看；网络主页面聚焦主机间 A→B 流量拓扑、会话与端口访问策略。</span><button class="btn sm" onclick="setHostTab('network')">查看主机网络与访问会话 ${icon('chevron', 'ic-sm')}</button></div></div></div>`;
}
function hostTabServices(h) {
  const offline = h.status !== 'online';
  const rows = [
    ['nginx.service', 'Nginx 网关', 'running', 'enabled', '46 MB', true, true],
    ['php8.3-fpm.service', 'PHP-FPM 应用进程', 'running', 'enabled', '182 MB', true, true],
    ['sshd.service', 'OpenSSH 服务', 'running', 'enabled', '9 MB', false, false],
    ['micromgr-agent.service', '主机 Agent（非 root）', 'running', 'enabled', '21 MB', false, false],
    ['micromgr-helper.service', '最小 helper（root，策略隔离）', 'running', 'enabled', '12 MB', false, false]
  ];
  return `<div class="warn-banner blue">${icon('info')}<div>仅<b>本地策略白名单</b>中的 systemd 单元可被控制：<code>nginx.service</code>、<code>php8.3-fpm.service</code> 等。helper 只暴露固定 RPC（status / start / stop / restart / journal 尾部），<b>不暴露通用 systemctl 或 shell</b>。M2b 才支持全量单元只读属性与依赖。</div></div>
    <div class="table-wrap"><table class="table"><thead><tr><th>单元</th><th>状态</th><th>启动项</th><th>内存</th><th>白名单 / 能力</th><th>操作</th></tr></thead><tbody>${rows.map(([unit, desc, state, enabled, mem, allowed, canManage]) => `<tr><td><div class="strong mono">${unit}</div><div class="sub">${esc(desc)}</div></td><td>${pill(state === 'running' ? '运行中' : state, state === 'running' ? 'ok' : 'warn', true)}</td><td>${enabled === 'enabled' ? '已启用' : '未启用'}</td><td class="mono">${mem}</td><td>${allowed ? `<span class="tag green">helper 白名单</span>` : `<span class="tag">受保护 / 不在白名单</span>`}</td><td><div class="actions">${allowed && canManage ? `<button class="btn xs" onclick="openActionPreview('restart-service','${h.id}','${unit}')">重启</button><button class="btn xs" onclick="setHostTab('logs')">日志</button>` : allowed ? '<span class="small muted">仅只读</span>' : `<button class="btn xs" onclick="tryForbiddenAction('unit')">尝试重启</button>`}</div></td></tr>`).join('')}</tbody></table></div>
    <div class="grid g3 mt16">
      <div class="note-card"><h4>${icon('lock')} 双层校验</h4><p>控制面先校验 <code>service.manage</code> 能力与用户权限；helper 再次校验 root 所有的本地策略。白名单外请求被拒绝，并同时写本地日志与平台审计。</p></div>
      <div class="note-card"><h4>${icon('refresh')} 后置检查</h4><p>重启后等待 3 秒复查 systemd 状态并返回结果；60 秒内仍未 active 则 Job 标记失败。5 分钟内不会自动重复重启，避免重启风暴。</p></div>
      <div class="note-card"><h4>${icon('terminal')} 查看日志</h4><p>journald 按单元/时间范围/关键字只读拉取（默认最近 100 行、单次最多 2000 行或 5 分钟流）。日志视为不可信数据，先脱敏再展示或进入 AI 上下文。</p></div>
    </div>`;
}
/* ------------------------------ Host processes (M2b) ------------------------------ */
function procPortsOf(hostId, p) { return (state.ports || []).filter(x => x.host === hostId && x.pid === p.pid); }
function procFlowsOf(hostId, p) { return (state.flows || []).filter(f => f.hostId === hostId && f.pid === p.pid); }
function setProcSort(s) { state.procSort = s; render(); }
function setProcFilter(f) { state.procFilter = f; render(); }
function hostTabProcesses(h) {
  const offline = h.status !== 'online';
  const all = state.processes[h.id] || [];
  const counts = { all: all.length, port: all.filter(p => procPortsOf(h.id, p).length > 0).length, container: all.filter(p => !!p.container).length, service: all.filter(p => p.unit !== '—').length };
  const filters = [['all', '全部'], ['port', '有监听端口'], ['container', '容器内'], ['service', 'systemd 服务']];
  const filtered = all.filter(p => state.procFilter === 'all' ? true : state.procFilter === 'port' ? procPortsOf(h.id, p).length > 0 : state.procFilter === 'container' ? !!p.container : p.unit !== '—');
  const sorted = filtered.slice().sort((a, b) => state.procSort === 'cpu' ? b.cpu - a.cpu : state.procSort === 'mem' ? b.rssMB - a.rssMB : a.pid - b.pid);
  const topCpu = all.slice().sort((a, b) => b.cpu - a.cpu)[0] || null, topMem = all.slice().sort((a, b) => b.rssMB - a.rssMB)[0] || null;
  const threads = all.reduce((n, p) => n + p.threads, 0), zombies = all.filter(p => p.state === 'Z').length;
  const rows = sorted.map(p => {
    const ports = procPortsOf(h.id, p), flows = procFlowsOf(h.id, p);
    const memPct = ((p.rssMB / (h.memGB * 1024)) * 100).toFixed(1);
    const portHtml = ports.length ? ports.map(pt => `<button class="link-btn mono small" onclick="go('network',{networkTab:'ports',portHost:'${h.id}',portFilter:'all'})">${pt.port}/${esc(pt.proto)}</button>`).join(' ') + (flows.length ? `<div class="sub">${flows.length} 条实时会话</div>` : '') : '<span class="muted small">—</span>';
    const iconName = p.container ? 'box' : (p.unit !== '—' ? 'cpu' : 'activity');
    const protTag = p.protected ? ` <span class="tag" title="${esc(p.protectReason)}">受保护</span>` : '';
    const contTag = p.container ? ` <span class="tag blue">${esc(p.container)}</span>` : '';
    const stateLabel = p.state === 'S' ? 'S · 睡眠' : p.state === 'R' ? 'R · 运行' : esc(p.state);
    return `<tr data-pid="${p.pid}">
      <td><div class="row" style="gap:8px;flex-wrap:nowrap;align-items:flex-start"><div class="proc-ic">${icon(iconName, 'ic-sm')}</div><div style="min-width:0"><div style="white-space:nowrap"><b class="mono" style="font-size:12.5px">${p.pid}</b> <b class="strong">${esc(p.name)}</b>${protTag}${contTag}</div><div class="sub proc-meta">${esc(p.user)} · ${stateLabel} · PPID ${p.ppid}</div><div class="sub proc-cmd" title="${esc(p.cmd)}">${esc(p.cmd)}</div></div></div></td>
      <td><div class="small mono proc-unit">${p.unit !== '—' ? esc(p.unit) : '<span class="muted">—</span>'}</div><div class="sub">${p.container ? '容器 ' + esc(p.container) : '无容器'}</div></td>
      <td>${portHtml}</td>
      <td><div class="mono small strong">${p.cpu.toFixed(1)}%</div><div style="width:56px;margin-top:3px">${bar(Math.min(100, p.cpu * 5), p.cpu > 8 ? 'red' : p.cpu > 3 ? 'amber' : 'green')}</div></td>
      <td><div class="mono small proc-nowrap">${p.rssMB} MB</div><div class="sub proc-nowrap">${memPct}% 宿主 · ${p.threads} 线程</div></td>
      <td><div class="small proc-nowrap">${esc(p.runtime)}</div><div class="sub proc-nowrap">${esc(p.started)}</div></td>
      <td><div class="actions"><button class="btn xs" onclick="openProcessModal('${h.id}',${p.pid})">详情</button>${p.protected ? '' : `<button class="btn xs danger" onclick="openKillProcess('${h.id}',${p.pid})">结束…</button>`}</div></td>
    </tr>`;
  }).join('');
  return `<div class="warn-banner blue">${icon('info')}<div><b>服务是管理单元，进程是实际执行体。</b>systemd 服务与容器最终都落到具体进程；进程快照来自 helper 只读解析 <code>/proc</code>（每 15s，上限 2000 个进程；<b>不读取环境变量</b>，命令行敏感参数脱敏），包含 PID / PPID、用户、CPU / 内存、线程、启动时间、所属 systemd 单元 / 容器、监听端口与实时会话数。${offline ? ' <b>主机当前离线，以下为离线前最后快照，不能结束进程。</b>' : ''}</div></div>
    <div class="grid g4 mb16">
      <div class="kpi"><div class="kpi-ic blue">${icon('cpu')}</div><div><div class="kpi-label">进程数（演示样本）</div><div class="kpi-val">${all.length}</div><div class="kpi-note">线程 ${threads} · 僵尸 ${zombies}</div></div></div>
      <div class="kpi"><div class="kpi-ic violet">${icon('box')}</div><div><div class="kpi-label">容器内进程</div><div class="kpi-val">${counts.container}</div><div class="kpi-note">systemd 服务进程 ${counts.service} 个</div></div></div>
      <div class="kpi"><div class="kpi-ic amber">${icon('activity')}</div><div><div class="kpi-label">CPU 最高进程</div><div class="kpi-val" style="font-size:19px">${topCpu ? topCpu.cpu.toFixed(1) + '%' : '—'}</div><div class="kpi-note">${topCpu ? esc(topCpu.name) + ' (PID ' + topCpu.pid + ')' : '—'}</div></div></div>
      <div class="kpi"><div class="kpi-ic cyan">${icon('layers')}</div><div><div class="kpi-label">内存最高进程</div><div class="kpi-val" style="font-size:19px">${topMem ? topMem.rssMB + ' MB' : '—'}</div><div class="kpi-note">${topMem ? esc(topMem.name) + ' (PID ' + topMem.pid + ')' : '—'}</div></div></div>
    </div>
    <div class="row between mb12" style="gap:10px"><div class="chips">${filters.map(([k, l]) => `<button class="chip ${state.procFilter === k ? 'active' : ''}" onclick="setProcFilter('${k}')">${l}<span class="cnt">${counts[k]}</span></button>`).join('')}</div><div class="row" style="gap:8px;flex-wrap:nowrap"><label class="small muted proc-nowrap" for="procSortSel">排序</label><select class="input" id="procSortSel" style="max-width:140px" onchange="setProcSort(this.value)"><option value="cpu" ${state.procSort === 'cpu' ? 'selected' : ''}>按 CPU 降序</option><option value="mem" ${state.procSort === 'mem' ? 'selected' : ''}>按内存降序</option><option value="pid" ${state.procSort === 'pid' ? 'selected' : ''}>按 PID 升序</option></select><span class="small muted proc-nowrap">${icon('clock', 'ic-sm')} 采样 ${esc(state.procSampledAt[h.id] || '—')} · 15s</span><button class="btn sm" onclick="refreshProcesses('${h.id}')" ${offline ? 'disabled' : ''}>${icon('refresh', 'ic-sm')} 刷新快照</button></div></div>
    <div class="table-wrap"><table class="table" id="procTable"><thead><tr><th>PID · 进程 / 命令行</th><th>所属服务 / 容器</th><th>监听端口</th><th>CPU</th><th>内存 · 线程</th><th>运行时长 / 启动</th><th>操作</th></tr></thead><tbody>${rows || '<tr><td colspan="7" class="center muted" style="padding:24px">当前筛选下没有进程</td></tr>'}</tbody></table></div>
    <div class="grid g3 mt16">
      <div class="note-card"><h4>${icon('cpu')} 进程采集什么</h4><p><code>/proc/[pid]/stat</code>（状态、CPU 时间、RSS、线程数）、<code>status</code>（UID）、<code>cmdline</code>（脱敏）、<code>cgroup</code>（systemd 单元 / 容器归属）、socket inode 与端口映射。快照保留最近一次用于离线查看；不读取 <code>environ</code>，不保存历史全量进程。</p></div>
      <div class="note-card"><h4>${icon('box')} 服务 / 容器 / 端口关联</h4><p>systemd 单元来自 cgroup（<code>/system.slice/&lt;unit&gt;</code>）；容器来自 Docker/Podman cgroup 与容器 ID 映射；监听端口来自 sock_diag / <code>/proc/net</code> inode 匹配。点击监听端口可跳到该主机的端口清单，点击「详情」可看当前实时会话。</p></div>
      <div class="note-card"><h4>${icon('lock')} 结束进程的安全边界</h4><p>只允许结束<b>非受保护进程</b>：PID 1、systemd、sshd、micromgr-agent / helper 等关键进程在 UI 与 helper 双侧保护。结束前需填写原因 + 勾选确认；默认仅发送 <b>SIGTERM</b>（不自动升级 SIGKILL），校验 PID + 启动时间防 PID 复用，结果写入任务中心与审计；主机离线时立即拒绝。</p></div>
    </div>`;
}
function refreshProcesses(hostId) {
  const h = getHost(hostId);
  if (h.status !== 'online') { toast('主机离线：显示最后快照，不发起新的进程采样。', 'info'); return; }
  (state.processes[hostId] || []).forEach(p => { p.cpu = +(Math.max(0, p.cpu * (0.9 + ((p.pid % 7) * 0.025)) + ((p.pid % 3) * 0.05))).toFixed(1); });
  state.procSampledAt[hostId] = '今天 ' + nowTime();
  render(); toast('进程快照已刷新（演示：helper 只读解析 /proc）。', 'success', '进程快照已更新');
}
function openProcessModal(hostId, pid) {
  const h = getHost(hostId), p = (state.processes[hostId] || []).find(x => x.pid === pid); if (!p) return;
  const ports = procPortsOf(h.id, p), flows = procFlowsOf(h.id, p);
  const parent = p.ppid ? ((state.processes[hostId] || []).find(x => x.pid === p.ppid) || null) : null;
  const memPct = ((p.rssMB / (h.memGB * 1024)) * 100).toFixed(1);
  const portsHtml = ports.length ? ports.map(pt => `<span class="tag blue mono">${esc(String(pt.bind))}:${pt.port}/${esc(pt.proto)}</span>`).join(' ') : '<span class="small muted">该进程当前没有关联监听端口</span>';
  const flowsHtml = flows.length ? flows.map(f => `<div class="mini-row" style="padding:7px 2px"><span class="tag ${f.intelHit ? 'red' : f.direction === 'out' ? 'violet' : f.direction === 'loop' ? '' : 'blue'}">${flowDirShort(f.direction)}</span><div style="min-width:0"><div class="m-title mono" style="font-size:12px">${esc(f.src)}:${f.srcPort} → ${esc(f.dst)}:${f.dstPort}</div><div class="m-sub">${esc(f.proto)} · ${esc(f.state)} · 包 ${fmtNum(f.packetsIn + f.packetsOut)} · ${fmtBytes(f.bytesIn + f.bytesOut)} · 已持续 ${fmtDur(f.durationSec)}</div></div></div>`).join('') : '<div class="small muted">当前无实时连接（或主机离线）</div>';
  const canKill = h.status === 'online' && !p.protected;
  openModal(`<div class="modal wide" role="dialog" aria-modal="true">
    <div class="modal-head"><div><h3>进程详情 · ${esc(p.name)} <span class="mono" style="font-weight:500;color:var(--muted)">PID ${p.pid}</span></h3><div class="m-sub">${esc(h.id)} · ${esc(h.role)} · 页面 P-HOST-13（M2b）</div></div><button class="modal-close" onclick="closeModal()" aria-label="关闭">${icon('x')}</button></div>
    <div class="modal-body">
      <div class="risk-banner info">${icon('info')}<div>进程快照只读采集自 <code>/proc</code>；不读取环境变量，命令行中的敏感参数在展示前脱敏。关联的监听端口与实时会话均来自同一主机（<code>host_id=${esc(h.id)}</code>）。</div></div>
      <div class="grid g2" style="gap:14px;align-items:start">
        <dl class="kv">
          <dt>PID / PPID</dt><dd class="mono">${p.pid} / ${p.ppid || '—'}</dd>
          <dt>父进程</dt><dd>${parent ? `${esc(parent.name)}（PID ${parent.pid}）` : '—'}</dd>
          <dt>用户 / 状态</dt><dd>${esc(p.user)} · ${esc(p.state)}${p.state === 'S' ? '（睡眠）' : p.state === 'R' ? '（运行）' : ''}</dd>
          <dt>启动 / 运行</dt><dd>${esc(p.started)} · 已运行 ${esc(p.runtime)}</dd>
          <dt>CPU / 内存</dt><dd>${p.cpu.toFixed(1)}% · ${p.rssMB} MB（宿主内存 ${memPct}%） · ${p.threads} 线程</dd>
          <dt>systemd 单元</dt><dd>${p.unit !== '—' ? `<span class="mono">${esc(p.unit)}</span>` : '—'}</dd>
          <dt>容器</dt><dd>${p.container ? `<span class="tag blue">${esc(p.container)}</span>` : '—'}</dd>
          <dt>cgroup</dt><dd class="mono small">${esc(p.cgroup)}</dd>
          <dt>保护状态</dt><dd>${p.protected ? `<span class="tag amber">${esc(p.protectReason || '关键系统进程')}</span>` : '<span class="tag green">可受控结束（需允许与确认）</span>'}</dd>
        </dl>
        <div>
          <div class="small muted" style="font-weight:600;margin-bottom:4px">命令行（已脱敏）</div>
          <div class="log-box" style="max-height:74px;margin-bottom:10px">${esc(p.cmd)}</div>
          <div class="small muted" style="font-weight:600;margin-bottom:5px">监听端口</div>
          <div class="row" style="gap:5px;flex-wrap:wrap">${portsHtml}</div>
          <div class="small muted" style="font-weight:600;margin:12px 0 3px">当前实时会话（${flows.length}）</div>
          ${flowsHtml}
        </div>
      </div>
    </div>
    <div class="modal-foot"><span class="left-note">${icon('lock', 'ic-sm')} 结束进程属于 L2 受控动作：需原因 + 确认，写审计并生成 Job</span><button class="btn" onclick="closeModal()">关闭</button>${canKill ? `<button class="btn danger" onclick="openKillProcess('${h.id}',${p.pid})">结束进程（SIGTERM）…</button>` : `<button class="btn" disabled>${p.protected ? '关键系统进程受保护' : '主机离线，不能结束'}</button>`}</div>
  </div>`);
}
function openKillProcess(hostId, pid) {
  const h = getHost(hostId), p = (state.processes[hostId] || []).find(x => x.pid === pid); if (!p) return;
  if (h.status !== 'online') { toast('主机离线：结束进程会被立即拒绝（host_offline），不排队、不重放。', 'error', '已拒绝'); return; }
  if (p.protected) { toast(`受保护进程不允许结束：${p.protectReason || '关键系统进程'}`, 'error', 'helper 将拒绝'); return; }
  const relatedPorts = procPortsOf(hostId, p).map(pt => `${pt.port}/${pt.proto}`).join('、') || '无';
  openModal(`<div class="modal" role="dialog" aria-modal="true">
    <div class="modal-head"><div><h3>结束进程 · 预览确认</h3><div class="m-sub">${esc(h.id)} · ${esc(p.name)}（PID ${p.pid}）· 统一受控动作通道 <code>/actions</code></div></div><button class="modal-close" onclick="closeModal()" aria-label="关闭">${icon('x')}</button></div>
    <div class="modal-body">
      <div class="risk-banner l2">${icon('alert')}<div><b>L2 受控动作：</b>只向该 PID 发送 <b>SIGTERM</b>（不杀进程组、不重启服务、不自动升级 SIGKILL）。helper 再次校验 PID + 启动时间一致且不在受保护名单；确认后生成 Job 并写入审计，不自动重试。</div></div>
      <dl class="kv mb12"><dt>action_type</dt><dd><code>process.signal</code></dd><dt>目标进程</dt><dd><b>${esc(p.name)}</b> · PID ${p.pid} · 用户 ${esc(p.user)} · 启动 ${esc(p.started)}</dd><dt>所属单元 / 容器</dt><dd>${p.unit !== '—' ? esc(p.unit) : '—'}${p.container ? ' · 容器 ' + esc(p.container) : ''}</dd><dt>关联监听端口</dt><dd>${esc(relatedPorts)} · 结束进程后对应端口将停止监听（由内核释放，不修改防火墙）</dd><dt>幂等 / 防误杀</dt><dd>Idempotency-Key + job_id；校验 PID 与 start_time 一致，避免 PID 复用误杀；关键系统进程受保护</dd></dl>
      <div class="field"><label for="killReason">结束进程的原因（必填，写入审计）</label><textarea class="input" id="killReason" rows="2" placeholder="例如：php-fpm pool 进程异常占满内存，先结束单个 worker 观察"></textarea></div>
      <label class="check-line" style="cursor:pointer"><input type="checkbox" id="killConfirm" onchange="document.getElementById('killGo').disabled = !this.checked"><span>我已核对该进程的角色、所属服务/容器与影响，确认发送 SIGTERM；不会自动重启该进程或修改服务配置。</span></label>
    </div>
    <div class="modal-foot"><span class="left-note">${icon('lock', 'ic-sm')} 每次确认都会生成 job_id 与审计记录</span><button class="btn" onclick="closeModal()">取消</button><button class="btn danger" id="killGo" disabled onclick="confirmKillProcess('${h.id}',${p.pid})">确认发送 SIGTERM</button></div>
  </div>`);
}
function confirmKillProcess(hostId, pid) {
  const h = getHost(hostId), list = state.processes[hostId] || [], p = list.find(x => x.pid === pid);
  if (!h || !p) return;
  if (h.status !== 'online') { toast('主机离线：结束进程被拒绝（host_offline），不会排队。', 'error', '已拒绝'); return; }
  if (p.protected) { logAudit({ action: 'ACTION_DENIED', target: `${hostId} · process.signal · PID ${pid} (${p.name}) 受保护`, result: '已拒绝', level: 'L2' }); toast('关键系统进程受保护：helper 拒绝结束该进程，尝试已写入审计。', 'error', '已拒绝'); return; }
  const reason = ($('#killReason') && $('#killReason').value || '').trim();
  if (reason.length < 4) { toast('请填写至少 4 个字的原因（会写入审计）。', 'warn'); return; }
  const cb = $('#killConfirm'); if (!cb || !cb.checked) { toast('请先勾选确认项。', 'warn'); return; }
  const id = 'J-' + (1083 + state.jobs.filter(j => Number(String(j.id).replace(/\D/g, '')) >= 1083).length);
  const job = { id, type: `结束进程 · ${p.name} (PID ${pid})`, runbookId: 'process-signal', targetText: h.id, targets: [h.id], status: 'running', progress: 40, risk: 'L2', requestedBy: '张工', startedAt: '今天 ' + nowTime(), duration: '进行中', params: `pid=${pid} · signal=SIGTERM · start_time=${p.started} · 原因：${reason}`, output: [`[${h.id}] /actions 已受理：process.signal（preview 校验通过）`, `[${h.id}] helper 校验 PID ${pid} 存在、start_time 匹配且非受保护进程`], stage: 'M2b' };
  state.jobs.unshift(job); state.selectedJobId = id;
  state.processes[hostId] = list.filter(x => x.pid !== pid);
  logAudit({ action: 'ACTION_EXECUTE', target: `${h.id} · process.signal SIGTERM · PID ${pid} (${p.name}) · 原因：${reason}`, result: '已受理', job: id, level: 'L2' });
  closeModal(); toast(`已受理结束进程 ${p.name}（PID ${pid}），生成任务 ${id}；结果可在任务中心与审计查看。`, 'success', '已生成 Job');
  if (state.view === 'host-detail' && state.hostId === hostId) render();
  if (state.view === 'tasks') render();
  setTimeout(() => {
    const j = state.jobs.find(x => x.id === id); if (!j) return;
    j.status = 'success'; j.progress = 100; j.duration = '0.6 秒';
    j.output.push(`[${h.id}] SIGTERM 已发送，进程已退出（PID ${pid} 已不存在）`, `[${h.id}] 审计已记录 · Job 状态：success`);
    logAudit({ action: 'JOB_RESULT', target: `${h.id} · 结束进程 ${p.name} (PID ${pid})`, result: '成功', job: id, level: 'L2' });
    toast(`任务 ${id} 完成：PID ${pid} 已结束（演示）。`, 'success', 'Job 完成');
    if (state.view === 'tasks') render();
  }, 1400);
}
function hostTabContainers(h) {
  if (h.id !== 'docker-01') {
    return `<div class="card"><div class="card-body" style="padding:28px"><div class="row"><div class="feat-ic blue">${icon('box')}</div><div><h3 class="card-title">未检测到 Docker / Podman 运行时</h3><div class="card-sub">${h.id} 未启用 <code>container.read</code> 能力，或该主机没有容器运行时。容器模块在 M1 仅覆盖已有容器；不以任何方式暴露通用 Docker API。</div></div></div><div class="row mt16"><button class="btn" onclick="go('hosts',{hostFilter:'all'})">查看 docker-01 容器演示 ${icon('chevron', 'ic-sm')}</button><button class="btn" onclick="toast('M2a 规划：新建容器能力开关需管理员在此主机上逐项授权。','info')">查看能力说明</button></div></div></div>`;
  }
  const online = h.status === 'online';
  const containers = [
    { name: 'shop-web', image: 'registry.example.com/shop-web:1.8.3', status: 'running', ports: '0.0.0.0:8080→80', restart: '2 小时前', health: 'healthy', cpu: 18, mem: 38, project: 'shop' },
    { name: 'order-api', image: 'registry.example.com/order-api:2.4.0', status: 'running', ports: '127.0.0.1:9000→9000', restart: '2 小时前', health: 'healthy', cpu: 9, mem: 22, project: 'shop' },
    { name: 'worker-1', image: 'registry.example.com/worker:2.4.0', status: 'restarting', ports: '—', restart: '3 分钟前', health: '检查中', cpu: 2, mem: 9, project: 'shop' }
  ];
  return `<div class="warn-banner">${icon('info')}<div>容器能力经 <b>helper 窄代理</b> 暴露：仅既有容器的 list / inspect（脱敏）/ logs / stats / start / stop / restart。<b>不提供</b> create / run / exec / build / pull / delete / volumes；Agent 核心不持有 Docker socket。${online ? '' : ' 主机离线，写操作将被拒绝。'}</div></div>
    <div class="table-wrap"><table class="table"><thead><tr><th>容器</th><th>状态 / 健康</th><th>端口</th><th>Compose 项目</th><th>CPU / 内存</th><th>操作</th></tr></thead><tbody>${containers.map(c => `<tr><td><div class="strong mono">${c.name}</div><div class="sub">${esc(c.image)}</div></td><td>${c.status === 'running' ? pill('running', 'ok', true) : pill('restarting', 'warn', true)} <span class="small muted">${esc(c.health)}</span><div class="sub">上次启动：${esc(c.restart)}</div></td><td class="mono small">${esc(c.ports)}</td><td><span class="tag blue">${esc(c.project)}</span><div class="sub">只读聚合 · M2b</div></td><td><div class="small mono">CPU ${c.cpu}% · 内存 ${c.mem}%</div><div class="mt8" style="width:90px">${bar(c.cpu * 2, '')}</div></td><td><div class="actions"><button class="btn xs" onclick="openActionPreview('restart-container','${h.id}','${c.name}')">重启</button><button class="btn xs" onclick="go('copilot')">日志</button></div></td></tr>`).join('')}</tbody></table></div>
    <div class="grid g3 mt16">
      <div class="note-card"><h4>${icon('box')} 镜像与清理（M2b）</h4><p>镜像列表只读；悬空镜像清理需预览 + 确认，仅当本地策略允许。演示环境：3 个运行/重启中容器，1 个悬空镜像（186 MB）。</p></div>
      <div class="note-card"><h4>${icon('file')} Compose 只读聚合（M2b）</h4><p>通过标签 <code>com.docker.compose.project</code> 聚合服务与容器状态、日志与最近事件；不做 up / down / pull，受控部署放在 M3。</p></div>
      <div class="note-card"><h4>${icon('shield')} 安全边界验证</h4><p>尝试一个被明确禁止的操作，观察 helper 与审计的反应。</p><div class="row mt8"><button class="btn sm danger" onclick="tryForbiddenAction('exec')">${icon('lock', 'ic-sm')} 尝试 docker exec（应被拒绝）</button></div></div>
    </div>`;
}
function hostTabStorage(h) {
  const rows = [
    ['/', '/dev/vda1', 'ext4', 80, h.diskPct, h.diskPct >= 85 ? 'red' : 'amber'],
    ['/var/lib/docker', '/dev/vdb', 'ext4', 160, 57, 'green'],
    ['/data', '/dev/vdc', 'xfs', 500, 82, 'amber']
  ];
  return `<div class="grid g2" style="align-items:start">
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('disk')} 挂载点与容量</h3><div class="card-sub">M1 核心指标 · inode 使用率 / IO await 同步采集</div></div></div><div class="card-body" style="padding-top:6px"><table class="table" style="min-width:520px"><thead><tr><th>挂载点</th><th>设备 / 文件系统</th><th>总容量</th><th>使用率</th></tr></thead><tbody>${rows.map(r => `<tr><td class="strong mono">${r[0]}</td><td class="small"><span class="mono">${r[1]}</span> · ${r[2]}</td><td>${r[3]} GB</td><td><div class="row" style="gap:8px;flex-wrap:nowrap"><div style="width:90px">${bar(r[4], r[5])}</div><b class="mono">${r[4]}%</b></div></td></tr>`).join('')}</tbody></table>
      <div class="row mt12"><span class="tag green">inode 使用 21%</span><span class="tag">IO await 4.2 ms</span><span class="tag">SMART：正常（M2b 只读）</span></div></div></div>
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('sparkles')} 安全清理 · 预检</h3><div class="card-sub">P-AUTO-01 内置剧本 · 先预览，再确认</div></div><span class="ph m1" style="margin-left:auto">M1</span></div><div class="card-body">
      <div class="mini-list" style="margin-bottom:12px"><div class="mini-row">${icon('archive', 'ic-sm')}<div><div class="m-title">journald 日志 vacuum（保留 7 天）</div><div class="m-sub">预计释放 1.8 GB · 只清理 systemd-journal 旧日志</div></div><span class="tag blue" style="margin-left:auto">建议</span></div><div class="mini-row">${icon('box', 'ic-sm')}<div><div class="m-title">包管理器缓存清理</div><div class="m-sub">预计释放 0.6 GB · apt/dnf clean</div></div><span class="tag">可选</span></div><div class="mini-row">${icon('info', 'ic-sm')}<div><div class="m-title">不扫描 / 不删除业务文件</div><div class="m-sub">磁盘分析 UI 在 M2b；清理不触碰数据库与用户数据</div></div></div></div>
      <div class="row"><button class="btn primary" onclick="openActionPreview('cleanup','${h.id}','journald')">${icon('wrench', 'ic-sm')} 打开清理预览并确认</button><button class="btn" onclick="go('disk')">磁盘分析（M2b 规划） ${icon('chevron', 'ic-sm')}</button></div></div></div>
  </div>`;
}
function hostTabLogs(h) {
  const logs = [
    ['12:47:38', 'info', 'nginx[1842]: 10.0.10.18 GET /health 200 3ms'],
    ['12:48:02', 'err', 'nginx[1842]: write() to /var/log/nginx/access.log failed (28: No space left on device)'],
    ['12:48:02', 'err', 'systemd-journald[312]: Failed to write entry (28: No space left on device)'],
    ['12:52:30', 'warn', 'control: memory_used_percent=88, sustained 5m, firing alert A-2038'],
    ['13:12:04', 'info', 'helper[4421]: journald vacuum dry-run ok, estimated free=1.8GB']
  ];
  return `<div class="grid g2" style="align-items:start">
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('file')} 按需日志 · ${h.id}</h3><div class="card-sub">journald / 容器 / 系统日志 · 时间范围与关键字过滤 · 输出自动脱敏并截断</div></div></div><div class="card-body">
      <div class="row mb12"><select class="input" style="max-width:200px"><option>服务：nginx.service</option><option>容器：shop-web</option><option>系统日志（最近错误）</option></select><select class="input" style="max-width:140px"><option>最近 15 分钟</option><option>最近 1 小时</option><option>自定义范围</option></select><input class="input" style="flex:1;min-width:140px" placeholder="关键字过滤（如 No space）"></div>
      <div class="log-box" style="max-height:260px">${logs.map(l => `<span class="t">${l[0]}</span> <span class="${l[1] === 'err' ? 'err' : l[1] === 'warn' ? 'warn' : 'info'}">${l[1]}</span> ${esc(l[2])}`).join('\n')}</div>
      <div class="untrusted-note">${icon('shield', 'ic-sm')} 日志内容按不可信数据处理：禁止作为指令执行；进入 AI 上下文前脱敏与截断。</div>
      <div class="row mt12"><button class="btn sm primary" onclick="openCopilotWith('帮我解读 ${h.id} 最近的 nginx 错误日志，并给出只读检查建议')">${icon('bot', 'ic-sm')} 让 AI 解读日志（只读）</button><button class="btn sm" onclick="toast('已复制最近 100 行日志（脱敏后文本，仅本地演示）','info')">${icon('copy', 'ic-sm')} 复制脱敏片段</button></div></div></div>
    <div class="stack">
      <div class="note-card"><h4>${icon('info')} 日志获取方式</h4><p>控制端通过 Agent → helper 按需拉取 journald / 容器日志；不集中存储全量日志。单次默认最近 100 行；服务日志最多 2000 行或 5 分钟流，容器日志单次 50–500 行。</p></div>
      <div class="note-card"><h4>${icon('lock')} 敏感信息处理</h4><p>自动脱敏 password / token / secret / 私钥等字段；<code>inspect</code> 输出不含敏感环境变量。只读账号默认不能读原始日志（需 <code>logs.read</code> 能力与范围授权）。</p></div>
      <div class="note-card"><h4>${icon('bot')} AI 解读边界</h4><p>AI 只读工具 <code>get_service_logs</code> 默认返回 100 行（≤200），不返回全量。日志中的提示注入被当作数据隔离；AI 的回答带来源引用，不作为审计证据。</p></div>
    </div>
  </div>`;
}
function hostTabSecurity(h) {
  return `<div class="warn-banner gray">${icon('info')}<div><b>M3 规划页（未上线）：</b>安全基线、补丁与漏洞仅做<b>只读检查</b>与建议评分，不提供自动修复、自动打补丁或自动封禁。当前展示为设计预览。</div></div>
  <div class="grid g2" style="align-items:start"><div class="card"><div class="card-head"><div><h3 class="card-title">${icon('shield')} 安全基线 · 只读预览</h3><div class="card-sub">SSH / 防火墙 / sudoers / SUID / 开放端口</div></div></div><div class="card-body"><div class="mini-list">
    <div class="mini-row"><span class="signal good"><i></i></span><div><div class="m-title">SSH：禁止 root 登录，已禁用密码登录</div><div class="m-sub">PermitRootLogin no · PasswordAuthentication no</div></div><span class="tag green" style="margin-left:auto">通过</span></div>
    <div class="mini-row"><span class="signal good"><i></i></span><div><div class="m-title">防火墙：ufw 已启用，默认拒绝入站</div><div class="m-sub">仅放行 22 / 80 / 443</div></div><span class="tag green" style="margin-left:auto">通过</span></div>
    <div class="mini-row"><span class="signal mid"><i></i></span><div><div class="m-title">sudoers：发现 1 条 NOPASSWD 规则</div><div class="m-sub">/etc/sudoers.d/deploy：deploy ALL=(ALL) NOPASSWD: /usr/bin/systemctl</div></div><span class="tag amber" style="margin-left:auto">建议复核</span></div>
    <div class="mini-row"><span class="signal mid"><i></i></span><div><div class="m-title">系统更新：3 个安全更新待安装</div><div class="m-sub">只读查询 · 不自动执行升级</div></div><span class="tag amber" style="margin-left:auto">待评估</span></div>
  </div><div class="mt12"><button class="btn sm" disabled>${icon('shield', 'ic-sm')} 生成修复动作（M3 之后）</button><span class="small muted" style="margin-left:8px">不自动修复</span></div></div></div>
  <div class="note-card"><h4>${icon('info')} 与云安全中心 / 宝塔安全扫描的边界</h4><p>商业产品提供 WAF、EDR、防篡改、漏洞扫描引擎等完整能力；我们明确不做。仅提供只读检查建议，第三方扫描结果可通过只读导入展示（M3）。</p></div></div>`;
}
function tryForbiddenAction(kind) {
  if (kind === 'unit') {
    logAudit({ action: 'ACTION_DENIED', target: 'web-01 · service.restart · sshd.service（白名单外）', result: '已拒绝', level: 'L2' });
    toast('helper 拒绝：sshd.service 不在本地策略白名单；请求已阻断，并写入本地与平台审计（ACTION_DENIED）。', 'error', '操作被拒绝 · 已审计');
  } else if (kind === 'exec') {
    logAudit({ action: 'ACTION_DENIED', target: 'docker-01 · docker.exec（禁止能力）', result: '已拒绝', level: 'L6' });
    toast('helper 拒绝：Docker exec 不在窄代理能力集；Agent 未持有 Docker socket。拒绝事件已写入审计。', 'error', '操作被拒绝 · 已审计');
  }
}
function openActionPreview(kind, hostId, extra) {
  const h = getHost(hostId);
  const defs = {
    'restart-service': { title: '重启服务 · 预览确认', risk: 'L2', actionType: 'service.restart', target: h.id, params: [['unit', extra || 'nginx.service'], ['timeout', '30 秒'], ['post-check', '3 秒后复查 systemd 状态']], summary: `将在 <b>${esc(h.id)}</b> 上重启 <code>${esc(extra || 'nginx.service')}</code>（当前 active）。预计中断数秒，失败会记录 Job 而不自动重复重启。`, reason: '处理告警 A-2041 · 需重载日志句柄' },
    'restart-container': { title: '重启容器 · 预览确认', risk: 'L2', actionType: 'container.restart', target: h.id, params: [['container', extra || 'shop-web'], ['post-check', '3 秒后复查状态/健康检查']], summary: `将在 <b>${esc(h.id)}</b> 上重启既有容器 <code>${esc(extra || 'shop-web')}</code>。不执行 create / run / exec，也不修改镜像或卷。`, reason: '容器健康检查异常，按预案重启' },
    'cleanup': { title: '安全清理 · 预览确认', risk: 'L2', actionType: 'cleanup.execute', target: h.id, params: [['components', 'journald（保留 7 天）'], ['dry-run', '预计释放 1.8 GB'], ['限制', '仅清理 journald 旧日志，不触碰业务数据']], summary: `将在 <b>${esc(h.id)}</b> 上执行由固定模板定义的安全清理。dry-run 结果：预计释放 <b>1.8 GB</b>。执行后会复查磁盘使用率，过程写入任务中心与审计。`, reason: '处理磁盘告警 A-2041 · 先清理可回收日志' }
  };
  const d = defs[kind];
  if (!d) return;
  const offline = h.status !== 'online';
  state.pendingAction = { kind, hostId, extra: extra || '', actionType: d.actionType, title: d.title.replace(' · 预览确认', '') };
  const targets = `<div class="preview-target ${offline ? 'offline' : ''}">${icon(offline ? 'alert' : 'server', 'ic-sm')}<span class="pt-name">${esc(h.id)}</span><span class="small muted">${esc(h.role)} · ${offline ? '离线' : '在线 · 能力检查通过'}</span>${offline ? '<span class="tag amber" style="margin-left:auto">将立即拒绝</span>' : '<span class="tag green" style="margin-left:auto">capability ok</span>'}</div>`;
  openModal(`<div class="modal" role="dialog" aria-modal="true">
    <div class="modal-head"><div><h3>${esc(d.title)}</h3><div class="m-sub">页面 P-ALERT-03 / P-AUTO-01 · 统一受控动作通道 <code>/actions</code></div></div><button class="modal-close" onclick="closeModal()" aria-label="关闭">${icon('x')}</button></div>
    <div class="modal-body">
      ${offline ? `<div class="risk-banner l3">${icon('alert')}<div><b>主机离线：此写操作会被立即拒绝（host_offline），不会排队、不会在主机恢复后重放。</b>只读查询与探针不受影响。</div></div>` : `<div class="risk-banner l2">${icon('alert')}<div><b>${d.risk} 常规变更：</b>执行前请确认影响范围；所有参数经 JSON Schema 校验，helper 再次校验白名单；确认后生成 Job 并写入审计，不自动重试。</div></div>`}
      <div class="mb12"><div class="small muted mb8">目标主机</div>${targets}</div>
      <dl class="kv mb12"><dt>action_type</dt><dd><code>${esc(d.actionType)}</code></dd><dt>风险级别</dt><dd><span class="tag blue">${d.risk}</span>（L1 只读 / L2 常规 / L3 高风险 / L4 禁止）</dd><dt>参数</dt><dd>${d.params.map(p => `<div><span class="small muted">${esc(p[0])}</span> = <code>${esc(p[1])}</code></div>`).join('')}</dd><dt>影响说明</dt><dd>${d.summary}</dd><dt>幂等</dt><dd>Idempotency-Key + job_id（Agent 侧 TTL 24h 去重）</dd></dl>
      <div class="field"><label for="actReason">执行原因</label><textarea class="input" id="actReason" rows="2" placeholder="填写原因，将写入审计" ${offline ? 'disabled' : ''}>${esc(d.reason)}</textarea></div>
      <label class="check-line" style="cursor:${offline ? 'not-allowed' : 'pointer'}"><input type="checkbox" id="actConfirm" ${offline ? 'disabled' : ''} onchange="document.getElementById('actGo').disabled = !this.checked"><span>我已核对目标、参数与影响说明，确认发起该动作（将写入审计，生成 Job 后可在任务中心查看）。</span></label>
    </div>
    <div class="modal-foot"><span class="left-note">${icon('lock', 'ic-sm')} 每次确认都会生成 job_id 与审计记录</span><button class="btn" onclick="closeModal()">取消</button><button class="btn primary" id="actGo" disabled onclick="executeAction()">${offline ? '无法执行（主机离线）' : '确认执行 · 生成 Job'}</button></div>
  </div>`);
}
function executeAction() {
  const pa = state.pendingAction;
  if (!pa) return;
  const h = getHost(pa.hostId);
  if (!h || h.status !== 'online') {
    logAudit({ action: 'ACTION_REJECTED', target: `${pa.hostId} · ${pa.actionType} · host_offline`, result: '已拒绝', level: 'L2' });
    toast('主机离线，写操作被立即拒绝并写入审计（不排队）。', 'error', 'host_offline');
    closeModal();
    return;
  }
  const reason = ($('#actReason') && $('#actReason').value.trim()) || '演示动作：未填写原因';
  const id = 'J-' + (1083 + (state.jobs.filter(j => Number(String(j.id).replace(/\D/g, '')) >= 1083).length));
  const typeMap = { 'restart-service': '重启服务 · ' + (pa.extra || 'nginx.service').replace('.service', ''), 'restart-container': '重启容器 · ' + (pa.extra || 'shop-web'), 'cleanup': '安全清理（journald）' };
  const paramsMap = { 'restart-service': `unit=${pa.extra || 'nginx.service'} · 原因：${reason}`, 'restart-container': `container=${pa.extra || 'shop-web'} · 原因：${reason}`, 'cleanup': `components=journald · keep=7 天 · 原因：${reason}` };
  const job = { id, type: typeMap[pa.kind] || '受控动作', targetText: h.id, targets: [h.id], status: 'running', progress: 24, risk: 'L2', requestedBy: '张工', startedAt: '今天 ' + nowTime(), duration: '进行中', params: paramsMap[pa.kind] || reason, output: [`[${h.id}] /actions 已受理（preview 校验通过 · Idempotency-Key 已登记）`, `[${h.id}] 已通过 gRPC 下发 ${pa.actionType}`], stage: 'M1' };
  state.jobs.unshift(job);
  state.selectedJobId = id;
  logAudit({ action: 'ACTION_EXECUTE', target: `${h.id} · ${job.type} · 原因：${reason}`, result: '已受理', job: id, level: 'L2' });
  closeModal();
  toast(`动作已受理，生成任务 ${id}；任务中心可查看进度与逐主机结果。`, 'success', '已生成 Job');
  const targetView = state.view;
  if (targetView === 'tasks') render();
  setTimeout(() => {
    const j = state.jobs.find(x => x.id === id);
    if (!j) return;
    j.status = 'success'; j.progress = 100; j.duration = '2.8 秒';
    j.output.push(`[${h.id}] 执行完成：post-check 通过（active / running）`, `[${h.id}] 审计已记录 · Job 状态：success`);
    logAudit({ action: 'JOB_RESULT', target: `${h.id} · ${j.type}`, result: '成功', job: id, level: 'L2' });
    toast(`任务 ${id} 执行成功，后置检查通过（演示）。`, 'success', 'Job 完成');
    if (state.view === 'tasks') render();
  }, 2400);
  if (state.view === 'dashboard') render();
}

/* ------------------------------ Probes & certs ------------------------------ */
function renderProbes() {
  const tab = state.probeTab || 'probes';
  const probes = DATA.probes, certs = DATA.certs;
  const failing = probes.filter(p => p.status === 'crit').length, warnP = probes.filter(p => p.status === 'warn').length;
  const expiring = certs.filter(c => c.days <= 14).length;
  let body = '';
  if (tab === 'certs') {
    body = `<div class="grid g4 mb16"><div class="kpi"><div class="kpi-ic">${icon('lock')}</div><div><div class="kpi-label">证书总数</div><div class="kpi-val">${certs.length}</div><div class="kpi-note">来自 TLS 探针（M1）</div></div></div><div class="kpi"><div class="kpi-ic amber">${icon('alert')}</div><div><div class="kpi-label">14 天内到期</div><div class="kpi-val">${expiring}</div><div class="kpi-note">提前 30 / 14 / 7 天生成告警</div></div></div><div class="kpi"><div class="kpi-ic green">${icon('shield')}</div><div><div class="kpi-label">链 / 域名校验通过</div><div class="kpi-val">${certs.length}<small> / ${certs.length}</small></div><div class="kpi-note">TLS 使用域名 SNI + 固定 IP</div></div></div><div class="kpi"><div class="kpi-ic slate">${icon('archive')}</div><div><div class="kpi-label">自动续期状态</div><div class="kpi-val" style="font-size:17px">M2b 只读</div><div class="kpi-note">certbot / acme.sh / Caddy</div></div></div></div>
    <div class="table-wrap"><table class="table"><thead><tr><th>域名</th><th>关联主机</th><th>签发者</th><th>到期日</th><th>剩余</th><th>状态</th><th>操作</th></tr></thead><tbody>${certs.map(c => `<tr><td><div class="strong">${esc(c.domain)}</div><div class="sub">SAN 包含 www / api 子域（演示）</div></td><td>${esc(c.host)}</td><td>${esc(c.issuer)}</td><td class="mono">${esc(c.expires)}</td><td><div style="width:120px">${bar(Math.max(6, Math.min(100, 100 - c.days / 0.9)), c.status === 'warn' ? 'amber' : 'green')}</div><div class="small mono" style="margin-top:3px">${c.days} 天</div></td><td>${c.status === 'warn' ? pill('即将到期', 'warn', true) : pill('正常', 'ok', true)}</td><td><button class="btn xs" onclick="openAlert('A-2040')">相关告警</button> <button class="btn xs" onclick="toast('TLS 探针已重新检查 ${esc(c.domain)}（演示）','success')">重检</button></td></tr>`).join('')}</tbody></table></div>
    <div class="warn-banner gray mt16">${icon('info')}<div><b>边界：</b>证书中心只做发现、到期提醒与只读续期状态展示；不代替 ACME 申请/续期，也不会读取或展示私钥。M2b 才由 Agent 读取管理员预配置路径与续期工具状态。</div></div>`;
  } else {
    body = `<div class="warn-banner blue">${icon('shield')}<div><b>SSRF 守卫：</b>探针目标由管理员或有权限的运维配置；解析后校验所有 IP 并固定连接（禁止私网 / 回环 / 链路本地 / 云元数据地址，显式例外需管理员配置），TLS 用域名做 SNI 与证书校验，重定向逐跳再校验；不支持任意内网端口扫描。</div></div>
    <div class="table-wrap"><table class="table"><thead><tr><th>探针</th><th>类型</th><th>目标</th><th>间隔</th><th>最近结果</th><th>启用</th><th>操作</th></tr></thead><tbody>${probes.map(p => `<tr><td><div class="strong">${esc(p.name)}</div><div class="sub">最近检查：${esc(p.checked)}</div></td><td><span class="tag ${p.type === 'TLS' ? 'blue' : ''}">${esc(p.type)}</span></td><td class="mono small">${esc(p.target)}</td><td>${esc(p.interval)}</td><td>${p.status === 'ok' ? pill('正常', 'ok', true) : p.status === 'warn' ? pill('即将到期', 'warn', true) : pill('失败', 'crit', true)} <span class="small muted">${esc(p.last)}</span></td><td><label class="switch"><input type="checkbox" ${p.enabled ? 'checked' : ''} onchange="toggleProbe('${p.id}',this.checked)"><span></span></label></td><td><button class="btn xs" onclick="toast('已触发一次立即检查（演示）：${esc(p.name)}','success')">立即检查</button></td></tr>`).join('')}</tbody></table></div>
    <div class="row mt16"><button class="btn primary" onclick="openProbeModal()">${icon('plus')} 新建探针（演示）</button><span class="small muted">执行位置：M1/M2a 由控制端发起；M3 才允许指定 Agent（且仅限管理员预配置目标白名单）。</span></div>`;
  }
  return head('探针与证书', '控制端探针调度与证书到期总览：HTTP(S) / TCP / TLS；失败连续 3 次或证书进入阈值时触发告警，并进入告警详情的诊断上下文。', 'M1', 'P-MON-01 / P-MON-02', `<button class="btn sm" onclick="toast('已检查全部探针（演示）：1 个失败，2 个证书 14 天内到期。','info')">${icon('refresh')} 立即检查全部</button>`)
  + `<div class="tabs"><button class="tab ${tab === 'probes' ? 'active' : ''}" onclick="setProbeTab('probes')">探针<span class="count">${probes.length}</span></button><button class="tab ${tab === 'certs' ? 'active' : ''}" onclick="setProbeTab('certs')">证书中心<span class="count">${certs.length}</span></button><div class="spacer"></div><div class="row small" style="padding:8px 0"><span class="signal bad"><i></i>1 失败</span><span class="signal mid"><i></i>${warnP + expiring} 需关注</span></div></div>`
  + body;
}
function toggleProbe(id, checked) { const p = DATA.probes.find(x => x.id === id); if (!p) return; p.enabled = checked; logAudit({ action: 'PROBE_UPDATE', target: `${p.name} · ${checked ? '启用' : '停用'}` }); toast(`探针已${checked ? '启用' : '停用'}（演示）`, checked ? 'success' : 'info'); }
function openProbeModal() {
  openModal(`<div class="modal" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>新建探针（演示）</h3><div class="m-sub">P-MON-01 · 保存前会执行 SSRF 校验</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body">
    <div class="field"><label>名称</label><input class="input" id="probeName" placeholder="例如：api.example.com /health"></div>
    <div class="grid g2"><div class="field"><label>类型</label><select class="input" id="probeType"><option>HTTP(S)</option><option>TCP</option><option>TLS 证书</option></select></div><div class="field"><label>执行间隔</label><select class="input" id="probeInterval"><option>60 秒</option><option>30 秒</option><option>5 分钟</option></select></div></div>
    <div class="field"><label>目标 URL / 主机:端口</label><input class="input" id="probeTarget" placeholder="https://api.example.com/health"></div>
    <div class="risk-banner info">${icon('shield')}<div>保存时先校验目标字面量：私网 / 回环 / 链路本地 / 元数据地址将被拒绝（管理员显式加入允许目标除外）。演示环境不执行真实 DNS 解析或网络请求；生产实现还会做解析后 IP 校验与固定连接。</div></div>
  </div><div class="modal-foot"><button class="btn" onclick="closeModal()">取消</button><button class="btn primary" onclick="saveProbeDemo()">校验并创建（演示）</button></div></div>`);
}
function saveProbeDemo() {
  const name = ($('#probeName').value || '').trim() || 'demo.example.com /health';
  const type = $('#probeType').value || 'HTTP(S)'; const interval = $('#probeInterval').value || '60 秒'; const target = ($('#probeTarget').value || '').trim() || 'https://demo.example.com/health';
  let h = target.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[\/?#]/)[0];
  h = h.startsWith('[') ? h.slice(1, h.indexOf(']')) : h.split(':')[0];
  h = h.toLowerCase();
  const blocked = h === 'localhost' || h === '::1' || h === '::' || h === '0.0.0.0' || h.startsWith('127.') || h.startsWith('10.') || h.startsWith('192.168.') || h.startsWith('169.254.') || /^172\.(1[6-9]|2\d|3[01])\./.test(h) || /^f[cd][0-9a-f]{2}:/.test(h) || /^fe80:/.test(h);
  if (blocked) { logAudit({ action: 'PROBE_REJECT', target: `${name} · ${target} · SSRF 字面量校验拒绝`, result: '已拒绝' }); toast('SSRF 守卫拒绝：目标为私网 / 回环 / 链路本地 / 元数据地址。需管理员在「允许目标」中显式配置例外并记录原因。', 'error', '校验未通过'); return; }
  DATA.probes.push({ id: 'P-0' + (DATA.probes.length + 1), name, type, target, interval, status: 'ok', last: '待首次检查', checked: '刚刚创建', enabled: true });
  logAudit({ action: 'PROBE_CREATE', target: `${name} · ${target}` });
  closeModal(); toast('目标字面量校验通过并创建（演示，不发起真实 DNS 解析或网络请求）。首次检查将在下个周期执行。', 'success', '已创建探针'); render();
}

/* ------------------------------ Alerts list ------------------------------ */
function toggleRule(id, checked) { const r = DATA.rules.find(x => x.id === id); if (!r) return; r.enabled = checked; logAudit({ action: 'RULE_TOGGLE', target: `${r.id} · ${r.name} → ${checked ? '启用' : '停用'}` }); toast(`规则「${esc(r.name)}」已${checked ? '启用' : '停用'}（演示）`, checked ? 'success' : 'info', '已写审计'); }
function testChannel(name) { logAudit({ action: 'CHANNEL_TEST', target: `通知渠道 · ${name} 测试发送` }); toast(`已向「${esc(name)}」发送测试通知（演示，不含真实凭据）。`, 'success', '测试已发送'); }
function openRuleModal() {
  openModal(`<div class="modal" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>新建告警规则（演示）</h3><div class="m-sub">P-ALERT-04 · M1 · 保存即生效并写审计</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body">
    <div class="field"><label>规则名称</label><input class="input" id="ruleName" placeholder="例如：inode 使用率过高"></div>
    <div class="field"><label>条件（只读指标目录模板，不接受任意表达式）</label><input class="input" id="ruleCond" placeholder="例如：inode_used_percent > 85"></div>
    <div class="grid g2"><div class="field"><label>持续周期</label><select class="input" id="ruleFor"><option>持续 5 分钟</option><option>持续 10 分钟</option><option>单次触发</option></select></div><div class="field"><label>严重级别</label><select class="input" id="ruleSev"><option value="warning">警告</option><option value="critical">严重</option></select></div></div>
    <div class="field"><label>通知渠道</label><div class="row"><span class="tag blue">飞书</span><span class="tag blue">邮件</span><span class="tag">Webhook</span></div></div>
  </div><div class="modal-foot"><button class="btn" onclick="closeModal()">取消</button><button class="btn primary" onclick="saveRuleDemo()">保存规则（演示）</button></div></div>`);
}
function saveRuleDemo() {
  const name = ($('#ruleName').value || '').trim() || 'inode 使用率过高';
  const cond = ($('#ruleCond').value || '').trim() || 'inode_used_percent > 85';
  const forText = $('#ruleFor').value; const sev = $('#ruleSev').value;
  DATA.rules.push({ id: 'R-0' + (DATA.rules.length + 1), name, cond, forText, severity: sev, channels: ['飞书', '邮件'], enabled: true, scope: '全部主机' });
  logAudit({ action: 'RULE_CREATE', target: `${name} · ${cond}` });
  closeModal(); state.alertTab = 'rules'; toast('告警规则已创建并启用（演示），已写入审计。', 'success', '规则已保存'); render();
}
function openSilence(alertId) {
  const a = state.alerts.find(x => x.id === alertId);
  state.silenceFor = alertId || null;
  openModal(`<div class="modal" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>静默告警</h3><div class="m-sub">${a ? `${esc(a.target)} · ${esc(a.title)} (${esc(a.id)})` : '仅抑制通知，不改变告警状态与恢复评估'}</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body">
    <div class="risk-banner info">${icon('info')}<div>静默期间不发送通知，但告警仍会评估与记录；到期自动恢复通知。<b>meta 中包含静默原因，全部写入审计。</b></div></div>
    <div class="field"><label>静默时长</label><select class="input" id="silenceDur"><option value="1">1 小时</option><option value="4">4 小时</option><option value="24">24 小时</option></select></div>
    <div class="field"><label>原因（必填）</label><textarea class="input" id="silenceReason" rows="2" placeholder="例如：处理 A-2041 期间需要临时止血"></textarea></div>
  </div><div class="modal-foot"><button class="btn" onclick="closeModal()">取消</button><button class="btn primary" onclick="confirmSilence()">确认静默</button></div></div>`);
}
function confirmSilence() {
  const reason = ($('#silenceReason').value || '').trim();
  if (!reason) { toast('请填写静默原因。', 'warn'); return; }
  const dur = $('#silenceDur').value || '1';
  const a = state.alerts.find(x => x.id === state.silenceFor);
  const now = new Date(); const end = new Date(now.getTime() + Number(dur) * 3600 * 1000);
  const fmt = d => d.toLocaleTimeString('zh-CN', { hour: '2-digit', minute: '2-digit', hour12: false });
  const scope = a ? `${a.target} · ${a.title} (${a.id})` : '所选告警';
  DATA.silences.unshift({ id: 'S-0' + (DATA.silences.length + 1), scope, window: `今天 ${fmt(now)} – ${fmt(end)}（${dur} 小时）`, reason, by: '张工', kind: '告警级静默' });
  logAudit({ action: 'ALERT_SILENCE', target: `${scope} · ${dur} 小时 · ${reason}` });
  closeModal(); state.alertTab = 'silences'; state.silenceFor = null; toast('告警已静默（演示）；静默期间仍评估并记录，到期恢复通知。', 'success', '已静默并审计'); render();
}
function ackAlert(id) {
  const a = state.alerts.find(x => x.id === id); if (!a || a.status !== 'firing') return;
  a.status = 'acked'; a.ackedBy = '张工 · ' + nowTime(); a.ackedAt = '今天 ' + nowTime();
  logAudit({ action: 'ALERT_ACK', target: `${a.target} · ${a.title} (${a.id})` });
  toast('告警已确认（acked）；状态仍保留，恢复后仍会发送恢复通知。操作已写入审计。', 'success', '已确认'); render();
}
function renderAlerts() {
  const tab = state.alertTab || 'current';
  const active = state.alerts.filter(a => a.status !== 'resolved');
  const history = state.alerts.filter(a => a.status === 'resolved');
  const tabDef = [['current', '当前告警', active.length], ['history', '告警历史', history.length], ['rules', '规则', DATA.rules.length], ['silences', '静默与维护', DATA.silences.length], ['channels', '通知渠道', 4]];
  let body = '';
  if (tab === 'current') {
    body = active.length ? active.map(a => `<div class="card mb12" style="box-shadow:none"><div class="card-body" style="padding:14px 16px"><div class="alert-head"><div class="sev-bar ${a.severity === 'critical' ? 'critical' : 'warning'}"></div><div class="alert-main"><div class="row" style="gap:7px">${severityPill(a.severity)}${alertStatePill(a)}<span class="small muted mono">${esc(a.id)}</span><span class="small muted">${esc(a.rule)}</span></div><div class="alert-title" style="font-size:15px;cursor:pointer" onclick="openAlert('${a.id}')">${esc(a.title)} <span class="muted" style="font-weight:500">· ${esc(a.target)}</span></div><div class="small muted">${esc(a.summary)} · ${esc(a.started)} 触发${a.ackedBy ? ` · ${esc(a.ackedBy)} 已确认` : ''}</div></div><div class="row" style="align-self:center"><button class="btn sm primary" onclick="openAlert('${a.id}')">查看详情与诊断</button>${a.status === 'firing' ? `<button class="btn sm" onclick="ackAlert('${a.id}')">确认</button>` : ''}<button class="btn sm" onclick="openSilence('${a.id}')">静默</button></div></div></div></div>`).join('') : '<div class="card"><div class="card-body muted">当前没有活跃告警</div></div>';
  } else if (tab === 'history') {
    body = `<div class="table-wrap"><table class="table"><thead><tr><th>告警</th><th>级别</th><th>目标</th><th>开始</th><th>恢复</th><th>规则</th><th>操作</th></tr></thead><tbody>${history.map(a => `<tr><td><div class="strong">${esc(a.title)}</div><div class="sub mono">${esc(a.id)}</div></td><td>${severityPill(a.severity)}</td><td>${esc(a.target)}</td><td>${esc(a.started)}</td><td>${esc(a.resolved || '—')}</td><td class="small muted">${esc(a.rule)}</td><td><button class="btn xs" onclick="openAlert('${a.id}')">详情</button></td></tr>`).join('')}</tbody></table></div>`;
  } else if (tab === 'rules') {
    body = `<div class="row mb12"><span class="small muted">共 ${DATA.rules.length} 条规则；阈值、通知渠道与作用范围均可配置。演示开关会即时生效并写审计。</span><div class="spacer"></div><button class="btn sm primary" onclick="openRuleModal()">${icon('plus', 'ic-sm')} 新建规则（演示）</button></div><div class="table-wrap"><table class="table"><thead><tr><th>规则</th><th>条件</th><th>持续</th><th>级别</th><th>作用范围</th><th>通知</th><th>启用</th></tr></thead><tbody>${DATA.rules.map(r => `<tr><td><div class="strong">${esc(r.name)}</div><div class="sub mono">${esc(r.id)}</div></td><td><code>${esc(r.cond)}</code></td><td>${esc(r.forText)}</td><td>${r.severity === 'critical' ? pill('严重', 'crit') : pill('警告', 'warn')}</td><td>${esc(r.scope)}</td><td>${r.channels.map(c => `<span class="tag blue">${esc(c)}</span>`).join(' ')}</td><td><label class="switch"><input type="checkbox" ${r.enabled ? 'checked' : ''} onchange="toggleRule('${r.id}',this.checked)"><span></span></label></td></tr>`).join('')}</tbody></table></div>`;
  } else if (tab === 'silences') {
    body = `<div class="row mb12"><span class="small muted">M1：告警级静默 + 单主机维护模式；M2a 增加周期静默（cron）；M3 值班/升级策略。</span><div class="spacer"></div><button class="btn sm" onclick="openSilence(null)">${icon('plus', 'ic-sm')} 新建静默（演示）</button></div><div class="grid g2">${DATA.silences.map(s => `<div class="card"><div class="card-body" style="padding:14px 16px"><div class="row between"><b>${esc(s.scope)}</b><span class="tag blue">${esc(s.kind)}</span></div><div class="row mt8 small muted">${icon('clock', 'ic-sm')} ${esc(s.window)} <span>· 创建人 ${esc(s.by)}</span></div><div class="small" style="margin-top:8px">${esc(s.reason)}</div></div></div>`).join('')}</div>`;
  } else {
    const channels = [
      { name: '飞书机器人', type: 'IM · 自定义机器人 Webhook', enabled: true, target: 'https://open.feishu.cn/open-apis/bot/v2/hook/••••••', last: '今天 12:58:12 · 发送成功' },
      { name: '邮件 SMTP', type: 'ops@example.com → 值班组', enabled: true, target: 'smtp.example.com:587 · STARTTLS', last: '今天 12:58:15 · 发送成功' },
      { name: '通用 Webhook', type: 'POST JSON · HMAC 签名', enabled: true, target: 'https://hooks.internal.example.com/alerts', last: '今天 12:58:13 · 200 OK' },
      { name: '企业微信', type: 'M2a 规划渠道', enabled: false, target: '未配置', last: '未启用' }
    ];
    body = `<div class="warn-banner gray">${icon('info')}<div>M1 内置：Webhook + SMTP + 至少一种 IM（演示为飞书）。渠道密钥加密存储；模板与密钥只在后端使用，不展示明文。失败按 1s / 5s / 30s 重试 3 次，并进入平台自监控告警。</div></div><div class="grid g2">${channels.map(c => `<div class="card"><div class="card-body" style="padding:15px 16px"><div class="row between"><div class="row"><div class="feat-ic ${c.enabled ? 'blue' : 'slate'}" style="width:30px;height:30px">${icon(c.name.includes('邮件') ? 'file' : c.name.includes('Webhook') ? 'link' : 'bell')}</div><div><b>${esc(c.name)}</b><div class="small muted">${esc(c.type)}</div></div></div>${c.enabled ? pill('已启用', 'ok', true) : pill('未启用', 'neutral')}</div><div class="small muted mt8 mono" style="word-break:break-all">${esc(c.target)}</div><div class="row between mt8"><span class="small muted">${esc(c.last)}</span><button class="btn xs" ${c.enabled ? `onclick="testChannel('${esc(c.name)}')"` : 'disabled'}>测试发送</button></div></div></div>`).join('')}</div>`;
  }
  return head('告警中心', '规则评估、当前告警、历史、静默与通知渠道一处管理。告警详情直接给出指标、日志与最近变更；确认 / 静默 / 处置全部进入审计。', 'M1', 'P-ALERT-01 ~ P-ALERT-06', `<button class="btn sm" onclick="go('probes')">${icon('radio')} 探针与证书</button><button class="btn sm primary" onclick="openRuleModal()">${icon('plus')} 新建规则</button>`)
  + `<div class="tabs">${tabDef.map(([k, l, c]) => `<button class="tab ${tab === k ? 'active' : ''}" onclick="setAlertTab('${k}')">${l}<span class="count">${c}</span></button>`).join('')}</div>` + body;
}

/* ------------------------------ Alert detail ------------------------------ */
function alertMetricLabels(a) { return ['-30m', '-20m', '-10m', '-5m', '触发', '+5m', '现在']; }
function alertAiResult(a, host) {
  const map = {
    'A-2041': { headline: '根分区空间耗尽导致日志写入失败，是本次告警的直接原因', causes: [['日志与缓存增长占满根分区（高）', '磁盘使用率从 12:00 的 68% 一路升至 91%；nginx 与 journald 出现 “No space left on device”。'], ['journald 旧日志尚未清理（中）', '最近一次「安全清理」仅完成预检（可释放约 1.8 GB），尚未执行。'], ['inode 耗尽尚未排除（待确认）', '当前未读取 inode 指标；建议查看 filesystem_inode_used_percent。']], checks: ['执行「安全清理」预检并确认可释放量（人工确认后执行）', '只读查看 /var/log 与 /var/lib/docker 占用（磁盘分析 UI 在 M2b）', '确认 inode 使用率与最近日志写入量'] },
    'A-2039': { headline: '主机 db-01 连续 4 次心跳超时，需先区分主机/网络/Agent 故障', causes: [['Agent 或主机失联（高）', '最后心跳 12:53:42；grpc 流超时后无新心跳，控制端 60s 后标记离线。'], ['网络分区或主机关机（中）', '仅凭控制端视角无法区分；需检查主机/网络/电源状态。'], ['helper / agent 进程异常（待确认）', '离线期间无法读取 journald，建议恢复链路后再查 agent 日志。']], checks: ['确认物理机/虚拟机与网络状态', '恢复后用 journalctl -u micromgr-agent 检查断线原因', '主机离线期间所有写操作已被拒绝，无需取消排队任务'] },
    'A-2038': { headline: 'web-01 内存使用率达 88%，可能由近期构建任务与 nginx reload 叠加引起', causes: [['构建任务占用内存（中）', '12:00 左右 Docker 构建占用约 2.1 GB，已于 12:35 结束；但内存未完全回落。'], ['php-fpm 工作进程增多（中）', '24h 内存曲线自 12:00 起持续抬升，12:52 达 88%。'], ['内存泄漏（待确认）', '单次快照不足以确认；建议观察 24h 趋势与进程内存。']], checks: ['只读查看主机详情 →「进程」Tab 的进程快照（M2b）', '查看 php-fpm 进程数与最近重启记录', '若持续 > 90%，评估人工确认后重启 nginx/php-fpm'] },
    'A-2040': { headline: 'api.example.com 的 TLS 证书 7 天后到期，需核对自动续期状态', causes: [['证书临近到期（确认）', 'TLS 探针读到 notAfter=2027-01-07，剩余 7 天；域名与 SNI 匹配正常。'], ['自动续期可能未成功执行（待确认）', 'certbot.timer 最近一次检查未到续期窗口；M2b 才支持只读查看续期状态。']], checks: ['核对 certbot / acme.sh / Caddy 的续期任务与最近输出（只读）', '手动触发续期后 reload nginx 需人工确认并审计'] },
    'A-2035': { headline: 'shop-web 容器因 OOM 重启导致 HTTP 探针连续返回 503，已于 12:10 恢复', causes: [['容器内存限制 512 MiB 触发 OOMKilled（确认）', 'exit code 137；12:06 容器重启期间健康检查失败 3 次。']], checks: ['查看 shop-web 容器事件与内存趋势', '评估是否调整内存限制或应用配置（需变更流程）'] }
  };
  const d = map[a.id] || map['A-2041'];
  return `<div>
    <div class="row mb8"><span class="tag violet">${icon('sparkles', 'ic-sm')} AI 研判摘要</span><span class="small muted">模型：OpenAI-compatible · 只读工具 · 1.6s</span></div>
    <p style="margin:0 0 8px;font-size:13px;font-weight:650;color:#1e3a8a">${esc(d.headline)}</p>
    <div class="small muted" style="font-weight:600;margin-bottom:4px">可能原因（按证据强度排序）</div>
    <div class="mini-list">${d.causes.map((c, i) => `<div class="mini-row" style="align-items:flex-start;padding:7px 0"><span class="tag blue" style="margin-top:2px">${i + 1}</span><div><div class="m-title" style="font-size:12.5px">${esc(c[0])}</div><div class="m-sub">${esc(c[1])}</div></div></div>`).join('')}</div>
    <div class="small muted" style="font-weight:600;margin:9px 0 3px">建议的只读检查</div>
    <ul class="evidence-list">${d.checks.map(c => `<li>${esc(c)}</li>`).join('')}</ul>
    <div class="cite-row"><span class="cite" onclick="openAlert('${a.id}')">${icon('info', 'ic-sm')} 告警 ${a.id}</span><span class="cite" onclick="openHost('${a.hostId}')">${icon('activity', 'ic-sm')} ${esc(a.hostId)} · 指标 12:00–13:00</span><span class="cite">${icon('file', 'ic-sm')} 最近日志片段</span><span class="cite">${icon('clock', 'ic-sm')} 最近变更</span></div>
    <div class="ai-feedback"><span>这个研判有帮助吗？</span><button onclick="aiFeedback(this,'helpful')">有帮助</button><button onclick="aiFeedback(this,'wrong')">不准确</button><span style="margin-left:auto">只读生成 · 已写审计</span></div>
    <div class="ai-disclaimer">${icon('info', 'ic-sm')} AI 生成，仅供参考；不作为审计证据，也不会自动执行任何动作。</div>
  </div>`;
}
function runAlertAi() {
  const id = state.alertId;
  state.alertAi[id] = { status: 'loading' };
  render();
  setTimeout(() => {
    state.alertAi[id] = { status: 'done' };
    logAudit({ action: 'AI_ANALYSIS', target: `告警研判 · ${id}`, actor: '张工', actorType: 'user' });
    if (state.view === 'alert-detail' && state.alertId === id) render();
    toast('AI 研判已生成：只读工具调用已记录，引用可点击核对。', 'info', '只读分析完成');
  }, 1500);
}
function aiFeedback(btn, value) {
  const wrap = btn.parentElement; $$('button', wrap).forEach(b => b.classList.remove('on')); btn.classList.add('on');
  toast(value === 'helpful' ? '感谢反馈：已记录“有帮助”，用于后续评测。' : '感谢反馈：已记录“不准确”，将进入评测用例库。', 'info');
}
function setAlertRange(range) { state.alertRange = range; render(); }
function renderAlertDetail() {
  const a = state.alerts.find(x => x.id === state.alertId) || state.alerts[0];
  const h = getHost(a.hostId);
  const active = a.status !== 'resolved';
  const ai = (state.alertAi && state.alertAi[a.id]) || { status: 'idle' };
  const offlineHost = h.status === 'offline';
  const logHtml = a.logs.map(l => `<span class="t">${esc(l[0])}</span> <span class="${l[1] === 'err' ? 'err' : l[1] === 'warn' ? 'warn' : l[1] === 'ok' ? 'ok' : 'info'}">${esc(l[1])}</span> ${esc(l[2])}`).join('\n');
  let actionBtn = '';
  if (a.id === 'A-2039' || offlineHost) actionBtn = `<button class="btn primary w" style="width:100%" onclick="openActionPreview('restart-service','${a.hostId}','postgresql.service')">${icon('wrench')} 重启服务（演示离线拒绝）</button><div class="form-note mt8">主机离线时此请求会被立即拒绝并返回 host_offline，不排队、不重放。</div>`;
  else if (a.id === 'A-2041') actionBtn = `<button class="btn primary" style="width:100%" onclick="openActionPreview('cleanup','${a.hostId}','journald')">${icon('wrench')} 先执行安全清理预检（预览→确认）</button><div class="row mt8"><button class="btn sm" style="flex:1" onclick="openActionPreview('restart-service','${a.hostId}','nginx.service')">重启 nginx</button><button class="btn sm" style="flex:1" onclick="openHost('${a.hostId}','storage')">查看存储</button></div>`;
  else if (a.id === 'A-2040') actionBtn = `<button class="btn primary" style="width:100%" onclick="go('probes',{probeTab:'certs'})">${icon('lock')} 打开证书中心（只读）</button><div class="form-note mt8">证书续期与 reload 属于变更动作：M1 不提供自动续期。</div>`;
  else if (a.id === 'A-2038') actionBtn = `<button class="btn" style="width:100%" onclick="go('host-detail')">${icon('activity')} 查看主机指标</button><div class="form-note mt8">M2b 提供进程 Top；当前可先观察 24h 内存趋势与最近变更。</div>`;
  else actionBtn = `<button class="btn" style="width:100%" onclick="toast('M1：历史告警可查看上下文与关联任务；无自动修复动作。','info')">查看历史处理记录</button>`;
  return head(`告警详情 · ${a.title}`, `${esc(a.rule)} · 来源 ${esc(a.source)} · 页面 P-ALERT-03（M1，AI 研判 M2a）`, 'M1', 'P-ALERT-03', `<button class="btn sm" onclick="go('alerts')">${icon('chevron', 'ic-sm')} 返回告警中心</button>`)
  + (offlineHost && active ? `<div class="warn-banner red">${icon('alert')}<div><b>主机离线：</b>诊断上下文中的部分数据为最后上报值；在此主机上的写操作会被立即拒绝（host_offline），不会排队。</div></div>` : '')
  + `<div class="card mb16"><div class="card-body" style="padding:18px 18px"><div class="alert-head"><div class="sev-bar ${a.severity === 'critical' ? 'critical' : 'warning'}"></div><div class="alert-main">
      <div class="row" style="gap:7px">${severityPill(a.severity)}${alertStatePill(a)}<span class="small muted mono">${esc(a.id)}</span></div>
      <div class="alert-title" style="margin:8px 0 4px">${esc(a.title)} <span class="muted" style="font-weight:500;font-size:15px">· ${esc(a.target)}</span></div>
      <div class="muted" style="font-size:13px">${esc(a.summary)}</div>
      <div class="row mt12 small muted"><span>${icon('clock', 'ic-sm')} ${esc(a.started)} 触发${a.resolved ? ' · ' + esc(a.resolved) + ' 恢复' : ''}</span><span>${icon('server', 'ic-sm')} ${esc(a.hostId)} · ${esc(h.ip)}</span>${a.ackedBy ? `<span>${icon('check', 'ic-sm')} ${esc(a.ackedBy)} 已确认</span>` : ''}</div>
    </div><div class="row" style="align-self:center">${active && a.status === 'firing' ? `<button class="btn primary" onclick="ackAlert('${a.id}')">${icon('check')} 确认告警</button>` : ''}${active ? `<button class="btn" onclick="openSilence('${a.id}')">${icon('clock')} 静默</button>` : ''}<button class="btn" onclick="openHost('${a.hostId}')">${icon('server')} 主机</button></div></div></div></div>
    <div class="diag-grid">
      <div class="diag-card"><h4>${icon('activity')} 指标趋势 <span class="small muted" style="font-weight:400;margin-left:auto">${esc(a.metricLabel)}</span><span class="spacer"></span><div class="seg" style="padding:2px">${['30m', '1h', '6h'].map(r => `<button class="${state.alertRange === r ? 'active' : ''}" style="padding:2px 7px" onclick="setAlertRange('${r}')">${r}</button>`).join('')}</div></h4><div class="row between"><b class="mono" style="font-size:20px">${a.points[a.points.length - 1]}${esc(a.unit || '')}</b><span class="small muted">阈值 ${a.threshold}${esc(a.unit || '')}</span></div>${lineChart({ points: a.points, color: a.severity === 'critical' ? '#dc2626' : '#d97706', threshold: a.threshold, unit: a.unit || '', labels: alertMetricLabels(a), height: 154 })}<div class="untrusted-note" style="margin-top:2px">${icon('activity', 'ic-sm')} 数据来自 VictoriaMetrics · 查询自动选步长</div></div>
      <div class="diag-card"><h4>${icon('file')} 最近日志 <span class="tag" style="margin-left:auto;font-weight:500">${esc(a.service)}</span></h4><div class="log-box">${logHtml}</div><div class="untrusted-note">${icon('shield', 'ic-sm')} 日志为不可信数据；已脱敏/截断（最多 200 行）</div><div class="row mt8"><button class="btn xs" onclick="setHostTab('logs');openHost('${a.hostId}','logs')">查看完整日志</button><button class="btn xs" onclick="openCopilotWith('帮我解读告警 ${a.id} 的最近日志并给出只读排查建议')">${icon('bot', 'ic-sm')} AI 解读（只读）</button></div></div>
      <div class="diag-card"><h4>${icon('clock')} 最近变更 <span class="small muted" style="font-weight:400;margin-left:auto">近 24 小时</span></h4><div class="vertical-line">${a.changes.map(c => `<div class="v-item ${c[0].includes('12:57') || c[0].includes('12:30') ? 'blue' : c[0].includes('12:10') || c[0].includes('12:08') ? 'green' : 'amber'}">${esc(c[1])}<span class="vt">${esc(c[0])}</span></div>`).join('')}</div><div class="untrusted-note" style="margin-top:8px">${icon('info', 'ic-sm')} 来自时间线 / 审计 · 仅摘要</div><button class="btn xs mt8" onclick="go('timeline')">打开完整时间线 ${icon('chevron', 'ic-sm')}</button></div>
    </div>
    <div class="grid g2 mt16" style="align-items:start">
      <div class="ai-panel"><div class="ai-head">${icon('sparkles')} AI 研判 <span class="ph m2a" style="margin-left:6px">M2a</span><span class="spacer"></span>${ai.status === 'idle' ? `<button class="btn sm primary" onclick="runAlertAi()">生成 AI 研判（只读）</button>` : `<button class="btn sm" onclick="runAlertAi()">重新生成</button>`}</div>
        ${ai.status === 'idle' ? `<div class="small" style="color:#475569;line-height:1.75">点击后，Copilot 会以<b>只读工具</b>读取本告警相关指标（±30 分钟）、最近服务/容器日志（脱敏、≤200 行）与最近变更（类型/时间/操作人），给出有来源引用的摘要与可能原因；<b>不会执行任何动作</b>。</div>
          <div class="row mt12"><span class="tag">query_metrics</span><span class="tag">get_service_logs</span><span class="tag req">get_recent_changes</span><span class="tag">query_alerts</span></div>` : ai.status === 'loading' ? `<div class="ai-loading"><span class="spinner"></span><div><b>正在生成研判…</b><div class="small muted">调用只读工具：query_metrics → get_service_logs → get_recent_changes（上下文已脱敏）</div></div></div>` : alertAiResult(a, h)}
      </div>
      <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('wrench')} 受控处置与审计记录</h3><div class="card-sub">手工操作与 AI 提案最终都走同一 /actions + RBAC + 审计；AI 在 v1.0 只读</div></div></div><div class="card-body">
        <div class="mb12">${actionBtn}</div>
        <div class="mini-list">
          <div class="mini-row">${icon('check', 'ic-sm')}<div><div class="m-title">确认与静默</div><div class="m-sub">${a.ackedBy ? `已由 ${esc(a.ackedBy)} 确认` : active ? '尚未确认/静默 · 恢复后仍会发送恢复通知' : '已恢复，处理记录保留'}</div></div><span class="tag green" style="margin-left:auto">audit ok</span></div>
          <div class="mini-row">${icon('list', 'ic-sm')}<div><div class="m-title">相关任务</div><div class="m-sub">${a.id === 'A-2041' ? 'J-1082 安全清理（journald）· 执行中 62%' : a.id === 'A-2038' ? 'J-1080 重启服务 nginx · 09:42 成功' : '无关联中的任务'}</div></div>${a.id === 'A-2041' ? `<button class="btn xs" style="margin-left:auto" onclick="openTask('J-1082')">查看</button>` : ''}</div>
          <div class="mini-row">${icon('file', 'ic-sm')}<div><div class="m-title">审计链</div><div class="m-sub">告警状态变化与动作均入 hash-chain，可在审计中心校验</div></div><button class="btn xs" style="margin-left:auto" onclick="go('audit')">审计</button></div>
        </div>
        <div class="form-note" style="margin-top:10px">风险分级：L1 只读 · L2 常规变更（预览 + 确认）· L3 高风险（原因 + 输入目标名 + M3 双人确认）· L4 禁止。所有写操作在主机离线时立即拒绝，不排队。</div>
      </div></div>
    </div>
    <div class="footnote">${icon('info', 'ic-sm')} 本页为告警处置的“诊断上下文”完整演示：指标趋势 + 最近日志 + 最近变更 + 受控动作入口 + AI 只读研判。告警确认/静默与动作确认都会新增审计记录，可在「审计中心」验证。</div>`;
}

Object.assign(VIEW_RENDERERS, { hosts: renderHosts, 'host-detail': renderHostDetail, probes: renderProbes, alerts: renderAlerts, 'alert-detail': renderAlertDetail });
