import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const htmlPath = path.join(here, 'micromanagement-demo.html');
const fileUrl = 'file:///' + htmlPath.replace(/\\/g, '/') + '#map';
const shotsDir = path.join(here, 'shots');
fs.mkdirSync(shotsDir, { recursive: true });
const chromeExe = 'C:/Program Files/Google/Chrome/Application/chrome.exe';
const port = 9333;
const profile = path.join(process.env.TEMP || 'C:/Windows/Temp', 'mmr-demo-cdp-' + Date.now());
const chrome = spawn(chromeExe, ['--headless=new', '--disable-gpu', '--hide-scrollbars', '--no-first-run', '--disable-extensions', '--disable-background-networking', `--remote-debugging-port=${port}`, '--window-size=1440,1000', `--user-data-dir=${profile}`, fileUrl], { stdio: 'ignore' });
const sleep = (ms) => new Promise(r => setTimeout(r, ms));
async function getTarget() {
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(`http://127.0.0.1:${port}/json/list`); const arr = await r.json(); const t = arr.find(x => x.type === 'page' && x.url.includes('micromanagement-demo')); if (t) return t; } catch (e) { }
    await sleep(250);
  }
  throw new Error('chrome target not found');
}
const target = await getTarget();
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
let seq = 0; const pending = new Map(); const exceptions = []; const consoleErrors = [];
ws.onmessage = ev => {
  const msg = JSON.parse(ev.data);
  if (msg.id && pending.has(msg.id)) { const p = pending.get(msg.id); pending.delete(msg.id); msg.error ? p.rej(new Error(JSON.stringify(msg.error))) : p.res(msg.result); return; }
  if (msg.method === 'Runtime.exceptionThrown') { exceptions.push(msg.params.exceptionDetails.exception?.description || msg.params.exceptionDetails.text); }
  if (msg.method === 'Runtime.consoleAPICalled' && msg.params.type === 'error') { consoleErrors.push(msg.params.args.map(a => a.value || a.description).join(' ')); }
};
const send = (method, params = {}) => new Promise((res, rej) => { const id = ++seq; pending.set(id, { res, rej }); ws.send(JSON.stringify({ id, method, params })); });
async function ev(expression) {
  const r = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true, userGesture: true });
  if (r.exceptionDetails) throw new Error('EVAL ERROR: ' + (r.exceptionDetails.exception?.description || r.exceptionDetails.text) + '\n' + expression.slice(0, 200));
  return r.result.value;
}
async function shot(name) {
  const r = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
  fs.writeFileSync(path.join(shotsDir, name), Buffer.from(r.data, 'base64'));
}
await send('Runtime.enable'); await send('Page.enable'); await send('Log.enable');
await sleep(600);
const report = { views: [], failures: [], notes: [] };
const views = ['map', 'compare', 'dashboard', 'selfmon', 'timeline', 'hosts', 'host-detail', 'probes', 'network', 'threats', 'alerts', 'alert-detail', 'runbooks', 'batch', 'tasks', 'ssh', 'disk', 'backup', 'security', 'iam', 'audit', 'copilot'];
const shotViews = { map: '01-map.png', compare: '02-compare.png', dashboard: '03-dashboard.png', hosts: '04-hosts.png', 'host-detail': '05-host-detail.png', probes: '06-probes.png', alerts: '07-alerts.png', 'alert-detail': '08-alert-detail.png', runbooks: '09-runbooks.png', tasks: '10-tasks.png', ssh: '11-ssh.png', backup: '12-backup.png', audit: '13-audit.png', copilot: '14-copilot.png', iam: '15-iam.png', security: '16-security.png', selfmon: '17-selfmon.png', timeline: '18-timeline.png', batch: '19-batch.png', disk: '20-disk.png', network: '45-network-topology.png', threats: '48-threats.png' };
for (const v of views) {
  try {
    await ev(`go('${v}')`); await sleep(180);
    const info = await ev(`({ title: (document.querySelector('#view h1')||{}).innerText||'', cards: document.querySelectorAll('#view .card').length, textLen: (document.querySelector('#view')||{}).innerText.length, crumb: document.querySelector('#crumbView').innerText, bell: document.querySelector('#bellCount').innerText })`);
    if (!info.title || info.textLen < 200) report.failures.push(`view ${v} rendered too little: ${JSON.stringify(info)}`);
    report.views.push({ view: v, ...info });
    if (v === 'dashboard') {
      const dashAddHost = await ev(`Array.from(document.querySelectorAll('#view button')).some(b => (b.innerText||'').includes('接入主机'))`);
      if (dashAddHost) report.failures.push('dashboard should not have 接入主机 button');
      else report.notes.push('dashboard has no 接入主机 button');
    }
    if (v === 'hosts') {
      const hostsAddHost = await ev(`Array.from(document.querySelectorAll('#view button')).some(b => (b.innerText||'').includes('接入主机'))`);
      if (!hostsAddHost) report.failures.push('hosts page lost 接入主机 button'); else report.notes.push('hosts page keeps 接入主机 button');
    }
    if (shotViews[v]) await shot(shotViews[v]);
  } catch (e) { report.failures.push(`view ${v}: ${e.message}`); }
}
// extra views / tabs
try {
  await ev(`openHost('docker-01','containers')`); await sleep(150); await shot('21-docker-containers.png');
  await ev(`go('host-detail'); setHostTab('services')`); await sleep(150); await shot('22-host-services.png');
  await ev(`go('host-detail'); setHostTab('metrics')`); await sleep(150); await shot('23-host-metrics.png');
  await ev(`go('network'); setNetworkTab('traffic')`); await sleep(150); await shot('45-network-traffic.png');
  const tview = await ev(`({ hasNic: !!document.querySelector('#hostNicTable'), hasNicTable: Array.from(document.querySelectorAll('#view thead')).some(th => th.innerText.includes('网卡')) })`);
  if (tview.hasNic || tview.hasNicTable) report.failures.push('per-NIC realtime table should not be on main traffic tab');
  await ev(`openHost('web-01','metrics')`); await sleep(150);
  const hnic = await ev(`({ rows: document.querySelectorAll('#hostNicTable tbody tr').length, txt: document.querySelector('#view').innerText })`);
  if (hnic.rows < 2 || !hnic.txt.includes('每网卡实时流量 · web-01') || !hnic.txt.includes('仅本机主机网卡') && !hnic.txt.includes('仅本主机网卡')) report.failures.push('per-NIC realtime table missing from host metrics: ' + JSON.stringify({ rows: hnic.rows }));
  else report.notes.push('per-NIC realtime table moved to host detail → metrics (web-01: ' + hnic.rows + ' NICs)');
  await ev(`go('network'); setNetworkTab('ports')`); await sleep(150); await shot('46-network-ports.png');
  await ev(`openHost('docker-01','network')`); await sleep(150);
  const hn = await ev(`({ title: (document.querySelector('#view h1')||{}).innerText||'', rows: document.querySelectorAll('#hostPortsTable tbody tr').length, flowRows: document.querySelectorAll('#flowTable tbody tr').length, txt: document.querySelector('#view').innerText })`);
  if (hn.rows !== 3 || !hn.txt.includes('8080/TCP') || hn.txt.includes('445/TCP') || !hn.txt.includes('均按主机独立维护')) report.failures.push('host network tab binding wrong: ' + JSON.stringify({ title: hn.title, rows: hn.rows, has8080: hn.txt.includes('8080/TCP'), has445: hn.txt.includes('445/TCP') }));
  else if (hn.flowRows < 3 || !hn.txt.includes('实时访问') || !hn.txt.includes('198.51.100.66:4444') || !hn.txt.includes('谁访问了我')) report.failures.push('host network live flows missing/wrong: ' + JSON.stringify({ flowRows: hn.flowRows }));
  else report.notes.push('host network tab: only its 3 ports + host-scoped live flows (source/dest, packets, duration)');
  await shot('54-host-network-access.png');
  await ev(`document.querySelector('#hostPortsTable').scrollIntoView({block:'center'})`); await sleep(120); await shot('50-host-network.png');
  await ev(`window.scrollTo(0,0); setHostFlowDir('in')`); await sleep(160);
  const hf = await ev(`({ rows: document.querySelectorAll('#flowTable tbody tr').length, txt: document.querySelector('#flowTable').innerText, exp: state.flows.filter(f=>f.hostId==='docker-01' && f.direction==='in').length })`);
  if (hf.rows !== hf.exp || hf.txt.includes('198.51.100.66:4444')) report.failures.push('host flow direction filter wrong: ' + JSON.stringify({ rows: hf.rows, exp: hf.exp }));
  else report.notes.push('host flow direction filter (inbound) hides outbound C2 flow');
  await ev(`setHostFlowDir('all')`);
  await ev(`go('hosts'); setHostGroup('all'); setHostQuickFilter('all'); setHostSearch('docker-01')`); await sleep(150);
  const hostNetBtn = await ev(`Array.from(document.querySelectorAll('#view button')).some(b => b.getAttribute('onclick') === "openHost('docker-01','network')")`);
  if (!hostNetBtn) report.failures.push('hosts list network shortcut button missing'); else report.notes.push('hosts list has direct network-tab shortcut per host');
  await ev(`resetHostFilters()`);
  // host processes tab
  await ev(`openHost('web-01','processes')`); await sleep(180);
  const hp = await ev(`({ rows: document.querySelectorAll('#procTable tbody tr').length, txt: document.querySelector('#view').innerText, first: (document.querySelector('#procTable tbody tr')||{dataset:{}}).dataset.pid })`);
  if (hp.rows !== 12 || !hp.txt.includes('进程采集') || !hp.txt.includes('nginx') || !hp.txt.includes('php-fpm') || !hp.txt.includes('systemd') || !hp.txt.includes('采样') || !hp.txt.includes('15s')) report.failures.push('host processes tab wrong: ' + JSON.stringify({ rows: hp.rows }));
  else report.notes.push('host processes tab: /proc snapshot with service/container/port mapping (web-01 12 sample processes, incl. rsync)');
  await ev(`setProcSort('mem')`); await sleep(140);
  const hpm = await ev(`({ rows: document.querySelectorAll('#procTable tbody tr').length, first: (document.querySelector('#procTable tbody tr')||{dataset:{}}).dataset.pid, txt: (document.querySelector('#procTable')||{}).innerText||'' })`);
  if (hpm.rows !== 12 || hpm.first !== '2011') report.failures.push('proc sort by mem wrong: ' + JSON.stringify(hpm));
  else report.notes.push('process sort by memory puts php-fpm master (PID 2011) first');
  await ev(`setProcSort('cpu'); window.scrollTo(0,0)`); await sleep(150);
  await ev(`(() => { const r = document.getElementById('toastRoot'); if (r) r.innerHTML=''; })()`); await shot('53-host-processes.png');
  await ev(`openProcessModal('web-01',1842)`); await sleep(120);
  const pd = await ev(`({ modal: !!document.querySelector('.modal'), txt: (document.querySelector('.modal')||{}).innerText||'' })`);
  if (!pd.modal || !pd.txt.includes('进程详情') || !pd.txt.includes('nginx') || !pd.txt.includes('当前实时会话') || !pd.txt.includes('0.0.0.0:80')) report.failures.push('process detail modal wrong: ' + JSON.stringify({ modal: pd.modal }));
  else report.notes.push('process detail modal shows cmdline, listening ports and live connections');
  await ev(`closeModal()`);
  // protected PID cannot be killed; non-protected process kill is controlled and audited
  await ev(`openKillProcess('web-01',812)`); await sleep(80);
  const pkProt = await ev(`({ modal: !!document.querySelector('.modal'), exists: (state.processes['web-01']||[]).some(p=>p.pid===812) })`);
  if (pkProt.modal || !pkProt.exists) report.failures.push('protected process kill should be refused: ' + JSON.stringify(pkProt));
  else report.notes.push('protected process (sshd PID 812) refuses kill');
  await ev(`openKillProcess('web-01',2012)`); await sleep(90);
  const k0 = await ev(`({ goDisabled: $('#killGo').disabled, modal: !!document.querySelector('.modal') })`);
  if (!k0.modal || !k0.goDisabled) report.failures.push('kill process preview/disabled state wrong: ' + JSON.stringify(k0));
  await ev(`$('#killReason').value='php-fpm pool 进程异常占满内存，先结束单个 worker'; $('#killConfirm').checked=true; document.getElementById('killGo').disabled=false; confirmKillProcess('web-01',2012)`); await sleep(1750);
  const k1 = await ev(`({ removed: !(state.processes['web-01']||[]).some(p=>p.pid===2012), job: state.jobs[0].id, jobStatus: state.jobs[0].status, jobType: state.jobs[0].type, audit0: state.audit[0].action, audit1: state.audit[1].action, txt: (document.querySelector('#procTable')||{}).innerText||'' })`);
  if (!k1.removed || k1.jobStatus !== 'success' || !String(k1.jobType).includes('结束进程') || k1.audit0 !== 'JOB_RESULT' || k1.audit1 !== 'ACTION_EXECUTE') report.failures.push('kill process flow wrong: ' + JSON.stringify(k1));
  else report.notes.push('end process preview → SIGTERM job → success + audit (' + k1.job + ')');
  // offline host process snapshot
  await ev(`openHost('db-01','processes')`); await sleep(150);
  const pdOff = await ev(`({ txt: document.querySelector('#view').innerText, disabled: Array.from(document.querySelectorAll('#view button')).some(b => b.disabled && b.innerText.includes('刷新快照')) })`);
  if (!pdOff.txt.includes('离线') || !pdOff.txt.includes('最后快照') || !pdOff.txt.includes('postgres') || !pdOff.disabled) report.failures.push('offline host process snapshot wrong');
  else report.notes.push('offline host shows last process snapshot (db-01 postgres) and disables refresh');
  // offline host network view must stay frozen (no live timestamp / graph refresh)
  await ev(`openHost('db-01','network')`); await sleep(150);
  const offNet0 = await ev(`({ txt: document.querySelector('#view').innerText, liveStamp: !!document.querySelector('#flowGraphUpdated'), updatedId: !!document.querySelector('#flowUpdatedAt'), graph: (document.querySelector('#flowGraphSlot')||{}).innerHTML||'' })`);
  await sleep(2300);
  const offNet1 = await ev(`({ liveStamp: !!document.querySelector('#flowGraphUpdated'), graph: (document.querySelector('#flowGraphSlot')||{}).innerHTML||'' })`);
  if (!offNet0.txt.includes('离线 · 最后快照') || offNet0.liveStamp || offNet0.updatedId || offNet1.liveStamp || offNet0.graph !== offNet1.graph) report.failures.push('offline host network view should stay frozen: ' + JSON.stringify({ live0: offNet0.liveStamp, live1: offNet1.liveStamp, sameGraph: offNet0.graph === offNet1.graph }));
  else report.notes.push('offline host network view stays frozen on last snapshot (no live timestamp / graph refresh)');
} catch (e) { report.failures.push('host tabs: ' + e.message); }

// 1) AI alert analysis
try {
  await ev(`openAlert('A-2041')`); await sleep(120);
  await ev(`runAlertAi()`); await sleep(1800);
  const aiOk = await ev(`(state.alertAi['A-2041'] && state.alertAi['A-2041'].status==='done') && document.querySelector('.ai-panel').innerText.includes('根分区')`);
  if (!aiOk) report.failures.push('alert AI analysis did not complete/show'); else report.notes.push('alert AI analysis OK');
  await shot('24-alert-ai-done.png');
} catch (e) { report.failures.push('alert AI: ' + e.message); }

// 2) Action preview -> confirm -> job -> audit
try {
  await ev(`openActionPreview('cleanup','web-01','journald')`); await sleep(120);
  const before = await ev(`({ modal: !!document.querySelector('.modal'), disabled: document.querySelector('#actGo').disabled, title: (document.querySelector('.modal-head h3')||{}).innerText })`);
  if (!before.modal || !before.disabled) report.failures.push('action preview modal/disabled state wrong: ' + JSON.stringify(before));
  await shot('25-action-preview.png');
  await ev(`(() => { const c=document.querySelector('#actConfirm'); c.checked=true; c.dispatchEvent(new Event('change',{bubbles:true})); })()`); await sleep(80);
  const enabled = await ev(`document.querySelector('#actGo').disabled === false`);
  if (!enabled) report.failures.push('action confirm button did not enable after checkbox');
  await ev(`document.querySelector('#actGo').click()`); await sleep(200);
  const afterClick = await ev(`({ modal: !!document.querySelector('#modalRoot .modal'), firstJob: state.jobs[0].id, firstStatus: state.jobs[0].status, audit0: state.audit[0].action })`);
  if (afterClick.modal || !afterClick.firstJob || afterClick.firstStatus !== 'running' || afterClick.audit0 !== 'ACTION_EXECUTE') report.failures.push('after action confirm state wrong: ' + JSON.stringify(afterClick));
  await ev(`go('tasks')`); await sleep(160); await shot('26-tasks-new-job.png');
  await sleep(2600);
  const done = await ev(`({ status: state.jobs[0].status, audit0: state.audit[0].action, audit1: state.audit[1].action })`);
  if (done.status !== 'success') report.failures.push('action job did not complete: ' + JSON.stringify(done)); else report.notes.push('action preview → confirm → job success → audit OK: ' + JSON.stringify(done));
  await shot('27-tasks-after-success.png');
} catch (e) { report.failures.push('action flow: ' + e.message); }

// 3) offline host action rejection
try {
  await ev(`openActionPreview('restart-service','db-01','postgresql.service')`); await sleep(100);
  const off = await ev(`({ disabled: document.querySelector('#actGo').disabled, text: document.querySelector('.risk-banner.l3')?.innerText||'' })`);
  if (!off.disabled || !off.text.includes('host_offline')) report.failures.push('offline action should be disabled with host_offline: ' + JSON.stringify(off));
  await ev(`closeModal()`); report.notes.push('offline host action rejected in preview OK');
} catch (e) { report.failures.push('offline flow: ' + e.message); }

// 4) audit verify, tamper, verify fail
try {
  await ev(`go('audit')`); await sleep(120);
  await ev(`verifyAudit()`); await sleep(120);
  const v1 = await ev(`state.auditVerify.ok`);
  await ev(`tamperAudit()`); await sleep(80);
  await ev(`verifyAudit()`); await sleep(120);
  const v2 = await ev(`({ ok: state.auditVerify.ok, msg: state.auditVerify.msg })`);
  if (v1 !== true || v2.ok !== false) report.failures.push('audit tamper test failed: ' + JSON.stringify({ v1, v2 }));
  else report.notes.push('audit chain verify OK then tamper detected: ' + v2.msg.slice(0, 48));
  await shot('28-audit-tamper.png');
  await ev(`untamperAudit()`); await sleep(80);
} catch (e) { report.failures.push('audit: ' + e.message); }

// 5) Copilot: insufficient data + disk answer
try {
  await ev(`go('copilot')`); await sleep(150); await shot('29-copilot-chat.png');
  await ev(`sendChat('shadow-01 为什么慢？')`); await sleep(1300);
  const bad = await ev(`({ kind: state.chat[state.chat.length-1].kind, text: state.chat[state.chat.length-1].text, busy: state.chatBusy })`);
  if (bad.kind !== 'bad' || !bad.text.includes('数据不足')) report.failures.push('copilot insufficient-data reply wrong: ' + JSON.stringify(bad));
  await ev(`sendChat('web-01 的磁盘告警可能是什么原因？')`); await sleep(1300);
  const ok = await ev(`({ cites: (state.chat[state.chat.length-1].cites||[]).length, tools: (state.chat[state.chat.length-1].tools||[]).length, text: state.chat[state.chat.length-1].text.slice(0,40) })`);
  if (ok.cites < 2 || ok.tools < 2) report.failures.push('copilot disk reply lacks citations/tools: ' + JSON.stringify(ok));
  else report.notes.push('Copilot read-only dialogue with tools + citations + refusal OK');
  await shot('30-copilot-answer.png');
  await ev(`setCopilotTab('model')`); await sleep(150); await shot('31-copilot-model.png');
  await ev(`setCopilotTab('kb')`); await sleep(150); await shot('32-copilot-kb.png');
} catch (e) { report.failures.push('copilot: ' + e.message); }

// 6) SSH gate
try {
  await ev(`go('ssh')`); await sleep(160); await shot('33-ssh-gated.png');
  await ev(`(() => { const r=document.querySelector('#sshReason'); r.value='排查磁盘写入失败'; const a=document.querySelector('#sshAck'); a.checked=true; })()`);
  await ev(`sshAuthorize()`); await sleep(200);
  const on = await ev(`({ enabled: state.sshEnabled, input: !!document.querySelector('#sshInput') })`);
  if (!on.enabled || !on.input) report.failures.push('ssh authorize failed: ' + JSON.stringify(on));
  await ev(`(() => { const i=document.querySelector('#sshInput'); i.value='df -h'; i.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true})); })()`); await sleep(120);
  const typed = await ev(`document.querySelector('#sshBody').innerText.includes('/dev/vda1')`);
  if (!typed) report.failures.push('ssh terminal command demo did not render output');
  await shot('34-ssh-terminal.png');
  await ev(`sshDisconnect()`); await sleep(120);
  report.notes.push('Web SSH gate → authorize → demo terminal → disconnect OK');
} catch (e) { report.failures.push('ssh: ' + e.message); }

// 7) hosts wizard + approve pending
try {
  await ev(`go('hosts')`); await sleep(150); await shot('35-hosts.png');
  await ev(`openSetupWizard()`); await sleep(100); await shot('36-setup-wizard.png'); await ev(`closeModal()`);
  await ev(`approveHost('edge-01')`); await sleep(150);
  const ap = await ev(`state.hosts.find(h=>h.id==='edge-01').status`);
  if (ap !== 'online') report.failures.push('approveHost edge-01 failed: ' + ap);
  await shot('37-hosts-after-approve.png');
  await ev(`go('dashboard')`); await sleep(150); await shot('38-dashboard-after-changes.png');
} catch (e) { report.failures.push('hosts: ' + e.message); }

// 8) batch flow
try {
  await ev(`go('batch')`); await sleep(140);
  await ev(`state.batchRunbook='health'; state.batchSelected=['web-01','docker-01']; render(); openBatchPreview()`); await sleep(120);
  await shot('39-batch-preview.png');
  await ev(`(() => { const c=document.querySelector('#batchConfirm'); c.checked=true; c.dispatchEvent(new Event('change',{bubbles:true})); document.querySelector('#batchGo').click(); })()`); await sleep(200);
  const b1 = await ev(`({ view: state.view, first: state.jobs[0].type, status: state.jobs[0].status })`);
  await sleep(3000);
  const b2 = await ev(`({ status: state.jobs[0].status, results: (state.jobs[0].targetResults||[]).length })`);
  if (b1.view !== 'tasks' || b2.status !== 'success' || b2.results !== 2) report.failures.push('batch flow wrong: ' + JSON.stringify({ b1, b2 })); else report.notes.push('batch preview → execute → tasks OK');
  await shot('40-batch-job-result.png');
} catch (e) { report.failures.push('batch: ' + e.message); }

// 8b) probe SSRF literal rejection + valid demo create
try {
  await ev(`go('probes'); openProbeModal(); $('#probeName').value='ssrf-test'; $('#probeTarget').value='http://169.254.169.254/latest/meta-data'; saveProbeDemo()`); await sleep(120);
  const rej = await ev(`({ count: DATA.probes.length, modalOpen: !!document.querySelector('.modal'), hasProbe: DATA.probes.some(p=>p.name==='ssrf-test') })`);
  if (rej.count !== 5 || !rej.modalOpen || rej.hasProbe) report.failures.push('SSRF metadata target was not rejected: ' + JSON.stringify(rej));
  await ev(`$('#probeTarget').value='https://demo.example.com/health'; saveProbeDemo()`); await sleep(120);
  const okp = await ev(`({ count: DATA.probes.length, modalOpen: !!document.querySelector('.modal') })`);
  if (okp.count !== 6 || okp.modalOpen) report.failures.push('valid probe create failed: ' + JSON.stringify(okp));
  else report.notes.push('probe SSRF metadata literal rejected; valid demo probe created');
} catch (e) { report.failures.push('probe SSRF: ' + e.message); }

// 8d) live access graph + host-scoped flow sessions
try {
  await ev(`go('network'); setNetworkTab('access'); setFlowHost('all'); setFlowDir('all'); setFlowPaused(false); window.scrollTo(0,0)`); await sleep(220);
  const la = await ev(`({ txt: document.querySelector('#view').innerText, rows: document.querySelectorAll('#flowTable tbody tr').length, exp: state.flows.length, tab: state.networkTab, hasExample: document.querySelector('#view').innerText.includes('10.0.10.31:50889') && document.querySelector('#view').innerText.includes('10.0.10.211:22') })`);
  if (la.tab !== 'access' || la.rows !== la.exp || !la.hasExample || !la.txt.includes('实时访问关系图') || !la.txt.includes('持续时长') || !la.txt.includes('入站 · 谁访问了主机')) report.failures.push('live access view wrong: ' + JSON.stringify({ tab: la.tab, rows: la.rows, exp: la.exp, hasExample: la.hasExample }));
  else report.notes.push('live access view: source→dest sessions incl. 10.0.10.31:50889 → 10.0.10.211:22 with packets/duration');
  const f0 = await ev(`(() => { const f = state.flows.find(x=>x.id==='FL-01'); return { dur: f.durationSec, pk: f.packetsIn + f.packetsOut }; })()`);
  await sleep(2300);
  const f1 = await ev(`(() => { const f = state.flows.find(x=>x.id==='FL-01'); return { dur: f.durationSec, pk: f.packetsIn + f.packetsOut, shown: document.querySelector('#flowTable').innerText.includes('10.0.10.31:50889') }; })()`);
  if (f1.dur <= f0.dur || f1.pk <= f0.pk || !f1.shown) report.failures.push('live flow counters did not increase: ' + JSON.stringify({ f0, f1 }));
  else report.notes.push('live flow updates every 2s (FL-01 duration/packets increase)');
  await ev(`setFlowPaused(true)`); await sleep(150);
  const p0 = await ev(`(() => { const f = state.flows.find(x=>x.id==='FL-01'); return f.durationSec + ':' + (f.packetsIn + f.packetsOut); })()`);
  await sleep(2300);
  const p1 = await ev(`(() => { const f = state.flows.find(x=>x.id==='FL-01'); return f.durationSec + ':' + (f.packetsIn + f.packetsOut); })()`);
  if (p0 !== p1) report.failures.push('flow pause did not freeze counters: ' + p0 + ' vs ' + p1); else report.notes.push('pause refresh freezes live counters');
  await ev(`setFlowPaused(false); setFlowHost('web-01'); setFlowDir('all')`); await sleep(180);
  const fh = await ev(`({ rows: document.querySelectorAll('#flowTable tbody tr').length, exp: state.flows.filter(f=>f.hostId==='web-01').length, txt: document.querySelector('#view').innerText, labels: Array.from(document.querySelectorAll('#flowTable tbody tr td:nth-child(2)')).map(td=>td.innerText) })`);
  if (fh.rows !== fh.exp || fh.txt.includes('198.51.100.66:4444') || fh.labels.some(t => !['10.0.10.31', '10.0.10.18', '203.0.113.45', '10.0.10.211', '10.0.10.221'].some(ip => t.includes(ip)))) report.failures.push('global flow host filter wrong: ' + JSON.stringify({ rows: fh.rows, exp: fh.exp }));
  else report.notes.push('global flow host filter (web-01) excludes docker-01 C2 flow');
  await ev(`setFlowDir('out')`); await sleep(180);
  const fo = await ev(`({ rows: document.querySelectorAll('#flowTable tbody tr').length, exp: state.flows.filter(f=>f.hostId==='web-01' && f.direction==='out').length, txt: document.querySelector('#flowTable').innerText })`);
  if (fo.rows !== fo.exp || !fo.txt.includes('48722')) report.failures.push('global flow direction filter wrong: ' + JSON.stringify({ rows: fo.rows, exp: fo.exp }));
  else report.notes.push('global flow direction filter (outbound) shows web-01 → db-01:5432');
  await ev(`setFlowHost('all'); setFlowDir('all')`); await sleep(180);
  await ev(`openFlow('FL-01')`); await sleep(120);
  const fd = await ev(`({ modal: !!document.querySelector('.modal'), txt: (document.querySelector('.modal')||{}).innerText||'' })`);
  if (!fd.modal || !fd.txt.includes('10.0.10.31:50889') || !fd.txt.includes('10.0.10.211:22') || !fd.txt.includes('持续时长') || !fd.txt.includes('数据包')) report.failures.push('flow detail modal wrong: ' + JSON.stringify({ modal: fd.modal }));
  else report.notes.push('flow detail modal shows 5-tuple, packets/bytes and duration');
  await ev(`closeModal()`);
  await ev(`(() => { const r = document.getElementById('toastRoot'); if (r) r.innerHTML=''; })()`); await shot('52-network-access.png');
} catch (e) { report.failures.push('live access: ' + e.message); }

// 9) guide + search + reset-able state
// 8c) network/ports + threats flow
try {
  await ev(`go('threats')`); await sleep(150);
  const t0 = await ev(`({ open: state.threats.filter(t=>t.status==='open').length, selected: state.threatId })`);
  if (t0.open !== 6) report.failures.push('initial open threats expected 6, got ' + t0.open);
  await ev(`syncThreatIntel()`); await sleep(1350);
  const t1 = await ev(`({ open: state.threats.filter(t=>t.status==='open').length, hasNew: state.threats.some(t=>t.id==='T-9007'), syncAt: state.threatSyncAt })`);
  if (t1.open !== 7 || !t1.hasNew) report.failures.push('threat sync did not add T-9007: ' + JSON.stringify(t1));
  await ev(`ackThreat('T-9007'); selectThreat('T-9001'); openFalsePositive('T-9001'); $('#fpReason').value='内部演练测试文件'; confirmFalsePositive('T-9001')`); await sleep(150);
  const t2 = await ev(`({ t9007: state.threats.find(t=>t.id==='T-9007').status, t9001: state.threats.find(t=>t.id==='T-9001').status, audit: state.audit[0].action })`);
  if (t2.t9007 !== 'acked' || t2.t9001 !== 'false_positive' || t2.audit !== 'THREAT_FALSE_POSITIVE') report.failures.push('threat ack/false-positive flow wrong: ' + JSON.stringify(t2));
  await ev(`go('network'); setNetworkTab('ports'); setPortHost('web-01'); state.portFilter='all'; render()`); await sleep(130);
  const pf = await ev(`({ rows: document.querySelectorAll('#portsTable tbody tr').length, label: (document.querySelector('#view .kpi-label')||{}).innerText||'', txt: document.querySelector('#view').innerText })`);
  if (pf.rows !== 3 || !pf.label.includes('web-01') || pf.txt.includes('8080/TCP')) report.failures.push('global ports host filter wrong: ' + JSON.stringify({ rows: pf.rows, label: pf.label }));
  else report.notes.push('global ports host filter (web-01) shows exactly 3 ports, excludes 8080');
  await sleep(4700); // let prior toast notifications auto-dismiss so the screenshot is clean
  await shot('51-ports-host-filter.png');
  await ev(`setPortHost('all'); state.portFilter='nonbase'; render(); openSetBaseline('PT-04'); $('#baselineReason').value='shop-web 发布需要对外提供 8080，已评审'; confirmSetBaseline('PT-04')`); await sleep(180);
  const t3 = await ev(`({ port: state.ports.find(p=>p.id==='PT-04').baseline, threat: state.threats.find(t=>t.id==='T-9006').status, audit: state.audit[0].action, nonbaseLeft: state.ports.filter(p=>!p.baseline).length })`);
  if (t3.port !== true || t3.threat !== 'acked' || t3.audit !== 'THREAT_ACK' || t3.nonbaseLeft !== 1) report.failures.push('port baseline flow wrong: ' + JSON.stringify(t3));
  else report.notes.push('threat sync → ack/false-positive; port baseline set → linked threat acked; network/ports tabs OK');
  await ev(`go('threats')`); await sleep(150); await shot('49-threats-after-actions.png');
} catch (e) { report.failures.push('threats/network flow: ' + e.message); }

// 8e) host-to-host live traffic topology (A → B, clickable)
try {
  await ev(`go('network'); setNetworkTab('topology'); window.scrollTo(0,0)`); await sleep(220);
  const tp = await ev(`({ tab: state.networkTab, txt: document.querySelector('#view').innerText, edges: topoEdges().length, nodes: document.querySelectorAll('#topoGraphBox svg .topo-node').length, lines: document.querySelectorAll('#topoGraphBox svg .topo-edge').length, tableRows: document.querySelectorAll('#topoEdgeTable tbody tr').length, nodeClick: (document.querySelector('#topoGraphBox svg .topo-node')||{getAttribute:()=>''}).getAttribute('onclick')||'' })`);
  const we = await ev(`(() => { const e = topoEdges().find(x => x.src==='web-01' && x.dst==='db-01'); return e ? { connections:e.connections, ids:e.flows.map(f=>f.id) } : null; })()`);
  if (tp.tab !== 'topology' || tp.edges < 4 || tp.nodes < 5 || tp.lines < 4 || tp.tableRows !== tp.edges || !tp.txt.includes('主机间实时流量拓扑') || !tp.txt.includes('web-01 → docker-01') || !tp.txt.includes('web-01 → nas-01') || !tp.nodeClick.includes("openHost('")) report.failures.push('topology view wrong: ' + JSON.stringify({ tab: tp.tab, edges: tp.edges, nodes: tp.nodes, lines: tp.lines, rows: tp.tableRows, nodeClick: tp.nodeClick }));
  else if (!we || !we.ids.includes('FL-04') || we.ids.includes('FL-10')) report.failures.push('topology dedupe wrong: ' + JSON.stringify(we));
  else report.notes.push('host-to-host topology: ' + tp.edges + ' A→B edges / ' + tp.nodes + ' clickable nodes; two-sided flow deduped (FL-04 kept, FL-10 not double counted)');
  const t0 = await ev(`(() => { const e=topoEdges().find(x=>x.src==='web-01'&&x.dst==='docker-01'); return e ? {bytes:e.bytes, pk:e.packets} : null; })()`);
  await sleep(2300);
  const t1 = await ev(`(() => { const e=topoEdges().find(x=>x.src==='web-01'&&x.dst==='docker-01'); return e ? {bytes:e.bytes, pk:e.packets} : null; })()`);
  if (!t0 || !t1 || t1.bytes <= t0.bytes || t1.pk <= t0.pk) report.failures.push('topology live counter did not grow: ' + JSON.stringify({ t0, t1 }));
  else report.notes.push('topology updates live every 2s (web-01 → docker-01 packets/bytes increase)');
  await ev(`openTopoEdge('web-01','docker-01')`); await sleep(120);
  const tpm = await ev(`({ modal: !!document.querySelector('.modal'), txt: (document.querySelector('.modal')||{}).innerText||'' })`);
  if (!tpm.modal || !tpm.txt.includes('主机间流向详情') || !tpm.txt.includes('web-01 → docker-01') || !tpm.txt.includes('10.0.10.211:43812') || !tpm.txt.includes('10.0.10.231:8080') || !tpm.txt.includes('nginx')) report.failures.push('topology edge detail wrong: ' + JSON.stringify({ modal: tpm.modal }));
  else report.notes.push('topology edge click → flow detail (web-01 → docker-01, reverse proxy to shop-web 8080)');
  await ev(`closeModal()`);
  await ev(`(() => { const r = document.getElementById('toastRoot'); if (r) r.innerHTML=''; })()`); await shot('56-network-topology.png');
  await ev(`document.querySelector('#topoGraphBox').scrollIntoView({block:'center'})`); await sleep(150); await shot('58-topology-graph.png'); await ev(`window.scrollTo(0,0)`);
} catch (e) { report.failures.push('topology: ' + e.message); }

// 8f) port access policy: local / whitelist / blacklist by IP & host groups + controlled Job/audit
try {
  await ev(`go('network'); setNetworkTab('ports'); setPortHost('all'); state.portFilter='all'; render()`); await sleep(180);
  const pv = await ev(`({ txt: document.querySelector('#view').innerText, p04: (document.querySelector('#portsTable')||{}).innerText||'' })`);
  if (!pv.txt.includes('访问策略') || !pv.txt.includes('仅本机 / 白名单 / 黑名单') || !pv.txt.includes('名单组管理') || !pv.p04.includes('白名单')) report.failures.push('ports ACL column missing');
  else report.notes.push('port table shows access-policy column + group management entry');
  await ev(`openAclGroupsModal('PT-04')`); await sleep(150);
  const g0 = await ev(`({ rows: document.querySelectorAll('#aclGroupTable tbody tr').length, txt: document.querySelector('.modal').innerText })`);
  if (g0.rows < 8 || !g0.txt.includes('运维工作站') || !g0.txt.includes('主机组 · 生产·应用') || !g0.txt.includes('保存新组')) report.failures.push('ACL group manager missing groups/create form: ' + JSON.stringify({ rows: g0.rows }));
  else report.notes.push('ACL group manager lists IP & host groups + create form');
  await ev(`$('#aclGroupName').value='临时测试组'; $('#aclGroupType').value='ip'; toggleAclGroupForm(); $('#aclGroupCidrs').value='10.88.0.0/24'; saveAclGroup('PT-04')`); await sleep(160);
  const g1 = await ev(`({ exists: (state.aclGroups||[]).some(g=>g.name==='临时测试组' && (g.cidrs||[]).includes('10.88.0.0/24')), group: (state.aclGroups||[]).find(g=>g.name==='临时测试组')||null, audit: state.audit[0].action, modal: document.querySelector('.modal') ? document.querySelector('.modal').innerText : '' })`);
  if (!g1.exists || !g1.group || g1.audit !== 'ACL_GROUP_CREATE' || !g1.modal.includes('临时测试组')) report.failures.push('create ACL group wrong: ' + JSON.stringify({ exists: g1.exists, audit: g1.audit }));
  else { report.notes.push('new IP group saved (10.88.0.0/24) + ACL_GROUP_CREATE audit'); await ev(`deleteAclGroup('${g1.group.id}','PT-04')`); await sleep(140); const g2 = await ev(`({ gone: !(state.aclGroups||[]).some(g=>g.name==='临时测试组'), audit: state.audit[0].action })`); if (!g2.gone || g2.audit !== 'ACL_GROUP_DELETE') report.failures.push('delete ACL group wrong: ' + JSON.stringify(g2)); else report.notes.push('custom ACL group removed + audit'); }
  await ev(`closeModal(); openPortAcl('PT-04')`); await sleep(140);
  const a0 = await ev(`({ txt: document.querySelector('.modal').innerText, mode: $('#aclMode').value, office: $('#acl_allow_grp-office').checked, ops: $('#acl_allow_grp-ops').checked, goDisabled: $('#aclGo').disabled })`);
  if (a0.mode !== 'allowlist' || !a0.office || !a0.ops || !a0.txt.includes('端口访问策略') || !a0.txt.includes('白名单来源组') || !a0.txt.includes('仅叠加 drop') || !a0.goDisabled) report.failures.push('ACL modal initial state wrong: ' + JSON.stringify({ mode: a0.mode, office: a0.office, ops: a0.ops, goDisabled: a0.goDisabled }));
  await ev(`document.querySelectorAll('#acl_allow_box input[type=checkbox]').forEach(cb=>cb.checked=false); updateAclPreview(); $('#aclReason').value='测试：白名单为空应被拒绝'; $('#aclConfirm').checked=true; $('#aclGo').disabled=false; confirmPortAcl('PT-04')`); await sleep(120);
  const a1 = await ev(`({ jobs: state.jobs.filter(j=>String(j.type).includes('端口访问策略')).length, modal: !!document.querySelector('.modal'), mode: state.portAcls['PT-04'].mode })`);
  if (a1.jobs !== 0 || !a1.modal || a1.mode !== 'allowlist') report.failures.push('ACL allowlist-empty validation failed: ' + JSON.stringify(a1));
  else report.notes.push('allowlist policy requires ≥1 allow group (rejected before Job)');
  await ev(`$('#acl_allow_grp-office').checked=true; $('#acl_allow_grp-ops').checked=true; $('#acl_deny_grp-partner').checked=true; $('#aclReason').value='8080 仅允许办公网与运维，拒绝合作方'; $('#aclConfirm').checked=true; updateAclPreview(); document.getElementById('aclGo').disabled=false`); await sleep(80);
  const aPrev = await ev(`({ txt: $('#aclRuleText').innerText, denyVisible: getComputedStyle($('#acl_deny_box')).display !== 'none' })`);
  if (!aPrev.txt.includes('ip saddr') || !aPrev.txt.includes('10.0.10.0/24') || !aPrev.txt.includes('203.0.113.0/24') || !aPrev.txt.includes('drop') || !aPrev.txt.includes('meta nfproto ipv6') || !aPrev.denyVisible) report.failures.push('ACL rule preview wrong (IPv4/IPv6 coverage): ' + aPrev.txt.slice(0,160));
  await ev(`confirmPortAcl('PT-04')`); await sleep(1750);
  const a2 = await ev(`({ mode: state.portAcls['PT-04'].mode, allow: state.portAcls['PT-04'].allowGroups, deny: state.portAcls['PT-04'].denyGroups, job: state.jobs[0].id, jobType: state.jobs[0].type, jobStatus: state.jobs[0].status, audit0: state.audit[0].action, audit1: state.audit[1].action })`);
  if (a2.mode !== 'allowlist' || !a2.allow.includes('grp-office') || !a2.allow.includes('grp-ops') || !a2.deny.includes('grp-partner') || a2.jobStatus !== 'success' || !String(a2.jobType).includes('端口访问策略') || a2.audit0 !== 'JOB_RESULT' || a2.audit1 !== 'ACTION_EXECUTE') report.failures.push('ACL allowlist+deny apply flow wrong: ' + JSON.stringify(a2));
  else report.notes.push('port ACL allowlist by groups + extra deny group applied → Job success + audit (' + a2.job + ')');
  await ev(`openPortAcl('PT-03')`); await sleep(120);
  await ev(`$('#aclMode').value='local_only'; updateAclPreview(); $('#aclReason').value='443 临时仅本机可访问（维护演练）'; $('#aclConfirm').checked=true; document.getElementById('aclGo').disabled=false`); await sleep(80);
  const lprev = await ev(`$('#aclRuleText').innerText`);
  if (!lprev.includes('iifname != "lo"') || !lprev.includes('drop')) report.failures.push('local_only rule preview wrong');
  await ev(`confirmPortAcl('PT-03')`); await sleep(1750);
  const a3 = await ev(`({ mode: state.portAcls['PT-03'].mode, jobStatus: state.jobs[0].status, jobType: state.jobs[0].type, audit0: state.audit[0].action })`);
  if (a3.mode !== 'local_only' || a3.jobStatus !== 'success' || !String(a3.jobType).includes('端口访问策略') || a3.audit0 !== 'JOB_RESULT') report.failures.push('ACL local_only flow wrong: ' + JSON.stringify(a3));
  else report.notes.push('port ACL local-only applied on PT-03 (443) → Job success + audit');
  await ev(`openPortAcl('PT-06')`); await sleep(150);
  const offAcl = await ev(`({ txt: document.querySelector('.modal').innerText, disabled: $('#aclGo').disabled })`);
  if (!offAcl.txt.includes('主机离线') || !offAcl.disabled) report.failures.push('offline ACL modal should be disabled');
  else report.notes.push('offline host DB-01 port policy modal disabled (host_offline)');
  await ev(`closeModal()`);
  await ev(`openPortAcl('PT-04')`); await sleep(140);
  await ev(`(() => { const r = document.getElementById('toastRoot'); if (r) r.innerHTML=''; })()`); await shot('57-port-acl-policy.png');
  await ev(`closeModal()`);
} catch (e) { report.failures.push('port ACL: ' + e.message); }

// 9) guide + search + reset-able state
try {
  await ev(`go('map')`); await sleep(120); await ev(`showGuide()`); await sleep(100); await shot('41-guide.png');
  const guideItems = await ev(`document.querySelectorAll('.modal .mini-list .mini-row').length`);
  if (guideItems < 8) report.failures.push('guide step count too small: ' + guideItems);
  await ev(`closeModal(); showSearch(); $('#globalSearchInput').value='审计'; filterSearch()`); await sleep(100);
  const res = await ev(`document.querySelectorAll('#searchResults .search-item').length`);
  if (res < 1) report.failures.push('search results empty for 审计');
  await shot('42-search.png'); await ev(`closeModal()`);
  report.notes.push('guide + search OK');
} catch (e) { report.failures.push('guide/search: ' + e.message); }

// 10) mobile responsive shot
try {
  await send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
  await ev(`go('map')`); await sleep(180); await shot('43-mobile-map.png');
  await ev(`go('dashboard')`); await sleep(180); await shot('44-mobile-dashboard.png');
  await send('Emulation.clearDeviceMetricsOverride'); await sleep(100);
  report.notes.push('mobile screenshots captured');
} catch (e) { report.failures.push('mobile: ' + e.message); }

// 11) 120 / 300 host scale verification (dashboard summary, caps, search, pagination, host page, batch, ACL host picker)
try {
  await ev(`closeModal(); setFleetScale(120); go('dashboard'); (() => { const r = document.getElementById('toastRoot'); if (r) r.innerHTML=''; })()`); await sleep(260); await shot('60-dashboard-120.png');
  const snapFn = `(() => {
    const hs = state.hosts, idx = fleetRiskIndex(), rmap = {};
    hs.forEach(h => rmap[h.id] = fleetRiskOf(h, idx));
    const attn = hs.filter(h => h.status !== 'pending' && rmap[h.id].hasIssue);
    const counts = { total: hs.length, online: hs.filter(h => h.status === 'online').length, offline: hs.filter(h => h.status === 'offline').length, pending: hs.filter(h => h.status === 'pending').length, activeAlerts: state.alerts.filter(a => a.status !== 'resolved').length };
    const pagerEl = document.querySelector('#dashAllHosts + .card .pager');
    return {
      scale: state.fleetScale, counts, attentionTotal: attn.length,
      cards: document.querySelectorAll('#dashHostGrid .host-card').length,
      attnCards: document.querySelectorAll('#dashAttentionGrid .attn-card').length,
      groups: document.querySelectorAll('#dashGroupHealth .group-tile').length,
      groupsExpected: FLEET_GROUPS.filter(g => hs.some(h => h.groupKey === g.key)).length,
      allHostCardsInView: document.querySelectorAll('#view .host-card').length,
      alertRows: document.querySelectorAll('#view .card.span2 .mini-list .mini-row').length,
      addBtn: Array.from(document.querySelectorAll('#view button')).some(b => (b.innerText || '').includes('接入主机')),
      riskText: (document.querySelector('.risk-strip') || { innerText: '' }).innerText,
      pager: pagerEl ? pagerEl.innerText : '',
      bodyHeight: document.body.scrollHeight, textLen: document.querySelector('#view').innerText.length
    };
  })()`;
  const d120 = await ev(snapFn);
  if (d120.scale !== 120 || d120.counts.total !== 120) report.failures.push('scale 120 host count wrong: ' + JSON.stringify(d120.counts));
  if (d120.counts.online + d120.counts.offline + d120.counts.pending !== 120) report.failures.push('scale 120 status counts do not sum');
  if (d120.cards !== 20) report.failures.push('scale 120 dashboard cards should be capped at 20, got ' + d120.cards);
  if (d120.attnCards !== Math.min(6, d120.attentionTotal)) report.failures.push('scale 120 attention cards wrong: ' + d120.attnCards + ' / total ' + d120.attentionTotal);
  if (d120.allHostCardsInView !== d120.cards + d120.attnCards) report.failures.push('scale 120 view contains unexpected host cards: ' + d120.allHostCardsInView);
  if (d120.groups !== 6 || d120.groups !== d120.groupsExpected) report.failures.push('scale 120 group summary count wrong: ' + d120.groups);
  if (d120.alertRows > 5) report.failures.push('scale 120 active-alert preview should cap at 5, got ' + d120.alertRows);
  if (d120.addBtn) report.failures.push('scale 120 dashboard must not have 接入主机 button');
  if (!d120.riskText.includes(String(d120.counts.online)) || !d120.riskText.includes(d120.counts.offline + ' 台离线') || !d120.riskText.includes(d120.counts.pending + ' 待批准')) report.failures.push('scale 120 risk strip counts not dynamic: ' + d120.riskText);
  const approved120 = d120.counts.total - d120.counts.pending;
  if (!d120.pager.includes('共 ' + approved120 + ' 台')) report.failures.push('scale 120 dashboard pager total wrong: ' + d120.pager);

  // "查看全部 needs attention" → hosts list filtered, server-side-style page of 20
  await ev(`openAttentionHosts()`); await sleep(160);
  const attnHosts = await ev(`({ view: state.view, quick: state.hostQuickFilter, rows: document.querySelectorAll('#hostsTable tbody tr').length, pagerText: (document.querySelector('#view .pager') || { innerText: '' }).innerText })`);
  if (attnHosts.view !== 'hosts' || attnHosts.quick !== 'attention' || attnHosts.rows !== Math.min(20, d120.attentionTotal) || !attnHosts.pagerText.includes('共 ' + d120.attentionTotal + ' 台')) report.failures.push('attention host list wrong: ' + JSON.stringify(attnHosts));

  // dynamic counts update after approving edge-01 (dashboard re-render)
  await ev(`resetHostFilters(); go('dashboard')`); await sleep(140);
  await ev(`approveHost('edge-01')`); await sleep(160);
  const d120b = await ev(snapFn);
  if (d120b.counts.pending !== d120.counts.pending - 1 || d120b.counts.online !== d120.counts.online + 1) report.failures.push('scale 120 counts did not update after approval: ' + JSON.stringify(d120b.counts));
  if (!d120b.riskText.includes(String(d120.counts.online + 1)) || !d120b.riskText.includes(d120b.counts.pending + ' 待批准')) report.failures.push('risk strip not dynamic after approval: ' + d120b.riskText);

  // filter + search on dashboard
  await ev(`setDashHostFilter('offline')`); await sleep(110);
  const off = await ev(`({ cards: document.querySelectorAll('#dashHostGrid .host-card').length, pager: (document.querySelector('#dashAllHosts + .card .pager') || { innerText: '' }).innerText })`);
  if (off.cards !== d120b.counts.offline || !off.pager.includes('筛选后')) report.failures.push('dashboard offline filter wrong: ' + JSON.stringify(off));
  await ev(`setDashHostFilter('all'); setDashHostSearch('web-01')`); await sleep(130);
  const s1 = await ev(`({ cards: document.querySelectorAll('#dashHostGrid .host-card').length, txt: (document.querySelector('#dashHostGrid') || { innerText: '' }).innerText })`);
  if (s1.cards !== 1 || !s1.txt.includes('web-01')) report.failures.push('dashboard host search wrong: ' + JSON.stringify(s1));
  await ev(`resetDashHostFilters(); setDashHostFilter('alerts')`); await sleep(110);
  const al = await ev(`({ cards: document.querySelectorAll('#dashHostGrid .host-card').length, expected: state.hosts.filter(h => h.status !== 'pending' && fleetRiskOf(h, fleetRiskIndex()).active > 0).length, pager: (document.querySelector('#dashAllHosts + .card .pager') || { innerText: '' }).innerText })`);
  if (al.cards !== Math.min(20, al.expected) || !al.pager.includes('筛选后')) report.failures.push('dashboard active-alert host filter wrong: ' + JSON.stringify(al));
  await ev(`resetDashHostFilters()`); await sleep(80);
  // risk strip "主机在线" must reset any residual host-page filters and show all hosts
  await ev(`state.hostGroup='prod-core'; state.hostQuickFilter='offline'; state.hostSearch='web'; state.hostPage=3; go('dashboard')`); await sleep(140);
  await ev(`document.querySelector('.risk-strip .risk-item.amber').click()`); await sleep(160);
  const riskJump = await ev(`({ view: state.view, tab: state.hostFilter, group: state.hostGroup, quick: state.hostQuickFilter, search: state.hostSearch, page: state.hostPage, rows: document.querySelectorAll('#hostsTable tbody tr').length, pager: (document.querySelector('#view .pager') || { innerText: '' }).innerText })`);
  if (riskJump.view !== 'hosts' || riskJump.tab !== 'all' || riskJump.group !== 'all' || riskJump.quick !== 'all' || riskJump.search !== '' || riskJump.page !== 1 || riskJump.rows !== 20 || !riskJump.pager.includes('共 ' + d120b.counts.total + ' 台')) report.failures.push('risk strip host-online jump kept residual filters: ' + JSON.stringify(riskJump));

  // group tile click → hosts page filtered by group
  await ev(`go('dashboard')`); await sleep(120);
  await ev(`openGroupHosts('prod-core')`); await sleep(160);
  const grp = await ev(`({ view: state.view, group: state.hostGroup, sel: (document.getElementById('hostGroupSel') || {}).value, rows: document.querySelectorAll('#hostsTable tbody tr').length, expected: state.hosts.filter(h => h.groupKey === 'prod-core').length, pager: (document.querySelector('#view .pager') || { innerText: '' }).innerText })`);
  if (grp.view !== 'hosts' || grp.group !== 'prod-core' || grp.sel !== 'prod-core' || grp.rows !== Math.min(20, grp.expected) || !grp.pager.includes('共 ' + grp.expected + ' 台')) report.failures.push('group summary click → hosts filter wrong: ' + JSON.stringify(grp));
  report.notes.push('120-host dashboard: ' + d120.cards + ' cards + ' + d120.attnCards + ' attention cards (of ' + d120.attentionTotal + ') + ' + d120.groups + ' groups; dynamic counts; search/filter/group click OK');

  // 300 host scale
  await ev(`setFleetScale(300)`); await sleep(280);
  const render300 = await ev(`(() => { const t = performance.now(); go('dashboard'); return +(performance.now() - t).toFixed(1); })()`); await sleep(200);
  const d300 = await ev(snapFn);
  if (d300.scale !== 300 || d300.counts.total !== 300) report.failures.push('scale 300 host count wrong: ' + JSON.stringify(d300.counts));
  if (d300.cards !== 20) report.failures.push('scale 300 dashboard cards should be capped at 20, got ' + d300.cards);
  if (d300.attnCards !== 6 || d300.attentionTotal < 6) report.failures.push('scale 300 attention cards wrong: ' + d300.attnCards + ' / total ' + d300.attentionTotal);
  if (d300.allHostCardsInView !== 26) report.failures.push('scale 300 view contains unexpected host cards: ' + d300.allHostCardsInView);
  if (d300.groups !== 6) report.failures.push('scale 300 group summary count wrong: ' + d300.groups);
  if (d300.alertRows > 5) report.failures.push('scale 300 active-alert preview should cap at 5, got ' + d300.alertRows);
  if (d300.addBtn) report.failures.push('scale 300 dashboard must not have 接入主机 button');
  if (!d300.riskText.includes(String(d300.counts.offline) + ' 台离线') || !d300.riskText.includes(d300.counts.pending + ' 待批准')) report.failures.push('scale 300 risk strip counts not dynamic');
  if (!d300.pager.includes('共 ' + (d300.counts.total - d300.counts.pending) + ' 台')) report.failures.push('scale 300 dashboard pager total wrong: ' + d300.pager);
  if (Math.abs(d300.bodyHeight - d120.bodyHeight) > 80) report.failures.push('page height grows with scale: 120=' + d120.bodyHeight + ' 300=' + d300.bodyHeight);
  if (render300 > 1000) report.failures.push('300-host dashboard render too slow: ' + render300 + 'ms');

  // 300: dashboard page 2 + search
  await ev(`dashHostPageGo(2)`); await sleep(150);
  const p2 = await ev(`({ page: state.dashHostPage, cards: document.querySelectorAll('#dashHostGrid .host-card').length, x: window.scrollY })`);
  if (p2.page !== 2 || p2.cards !== 20) report.failures.push('300-host dashboard page 2 wrong: ' + JSON.stringify(p2));
  await ev(`dashHostPageGo(1); setDashHostSearch('qa-10')`); await sleep(160);
  const q300 = await ev(`({ cards: document.querySelectorAll('#dashHostGrid .host-card').length, txt: (document.querySelector('#dashHostGrid') || { innerText: '' }).innerText, pager: (document.querySelector('#dashAllHosts + .card .pager') || { innerText: '' }).innerText })`);
  if (q300.cards !== 1 || !q300.txt.includes('qa-10') || !q300.pager.includes('共 1 台')) report.failures.push('300-host dashboard search wrong: ' + JSON.stringify(q300));

  // 300: hosts page pagination / search / offline filter
  await ev(`go('hosts', { hostFilter: 'all', hostGroup: 'all', hostQuickFilter: 'all', hostSearch: '', hostPage: 1 })`); await sleep(170);
  const hp1 = await ev(`({ rows: document.querySelectorAll('#hostsTable tbody tr').length, pager: (document.querySelector('#view .pager') || { innerText: '' }).innerText, total: state.hosts.length })`);
  if (hp1.rows !== 20 || !hp1.pager.includes('共 300 台') || !hp1.pager.includes('15 页')) report.failures.push('300-host hosts page first page wrong: ' + JSON.stringify(hp1));
  await ev(`hostsPageGo(15)`); await sleep(150);
  const hp15 = await ev(`({ page: state.hostPage, rows: document.querySelectorAll('#hostsTable tbody tr').length, pager: (document.querySelector('#view .pager') || { innerText: '' }).innerText })`);
  if (hp15.page !== 15 || hp15.rows !== 20 || !hp15.pager.includes('15')) report.failures.push('300-host hosts page last page wrong: ' + JSON.stringify(hp15));
  await ev(`setHostFilter('approved'); hostsPageGo(1); setHostSearch('app-01')`); await sleep(160);
  const hq = await ev(`({ rows: document.querySelectorAll('#hostsTable tbody tr').length, txt: (document.querySelector('#hostsTable') || { innerText: '' }).innerText, pager: (document.querySelector('#view .pager') || { innerText: '' }).innerText })`);
  if (hq.rows !== 1 || !hq.txt.includes('app-01') || !hq.pager.includes('共 1 台')) report.failures.push('300-host hosts search wrong: ' + JSON.stringify(hq));
  await ev(`resetHostFilters(); setHostFilter('all'); setHostQuickFilter('offline'); hostsPageGo(1)`); await sleep(160);
  const ho = await ev(`({ rows: document.querySelectorAll('#hostsTable tbody tr').length, expected: state.hosts.filter(h => h.status === 'offline').length, txt: (document.querySelector('#hostsTable') || { innerText: '' }).innerText })`);
  if (ho.rows !== ho.expected || ho.rows > 20 || !ho.txt.includes('离线')) report.failures.push('300-host hosts offline filter wrong: ' + JSON.stringify(ho));
  await ev(`resetHostFilters()`); await sleep(70);

  // synthetic host detail tabs do not crash and still have per-NIC metrics
  await ev(`openHost('app-01','metrics')`); await sleep(150);
  const sm = await ev(`({ h1: (document.querySelector('#view h1') || { innerText: '' }).innerText, nicRows: document.querySelectorAll('#hostNicTable tbody tr').length })`);
  if (!sm.h1.includes('app-01') || sm.nicRows !== 2) report.failures.push('synthetic host metrics tab wrong: ' + JSON.stringify(sm));
  await ev(`setHostTab('processes')`); await sleep(90);
  await ev(`setHostTab('network')`); await sleep(90);
  const sn = await ev(`({ portsTable: !!document.querySelector('#hostPortsTable'), txtLen: document.querySelector('#view').innerText.length })`);
  if (!sn.portsTable || sn.txtLen < 300) report.failures.push('synthetic host network tab broken: ' + JSON.stringify(sn));

  // batch picker + ACL host picker scale (search / pagination)
  await ev(`go('batch')`); await sleep(160);
  const b300 = await ev(`({ hasSearch: !!document.getElementById('batchHostSearch'), rows: document.querySelectorAll('#view .card .card-body .mini-list .mini-row').length, pager: (document.querySelector('#view .pager') || { innerText: '' }).innerText })`);
  if (!b300.hasSearch || b300.rows !== 20 || !b300.pager.includes('共 299 台')) report.failures.push('300-host batch picker wrong: ' + JSON.stringify(b300));
  await ev(`setBatchHostSearch('docker-01')`); await sleep(130);
  const bq = await ev(`({ rows: document.querySelectorAll('#view .card .card-body .mini-list .mini-row').length, txt: (document.querySelector('#view .card .card-body .mini-list') || { innerText: '' }).innerText })`);
  if (bq.rows !== 1 || !bq.txt.includes('docker-01')) report.failures.push('batch picker search wrong: ' + JSON.stringify(bq));
  await ev(`setBatchHostSearch('')`); await sleep(80);

  await ev(`go('network', { networkTab: 'ports' }); openAclGroupsModal('')`); await sleep(200);
  const acl = await ev(`({ total: document.querySelectorAll('#aclGroupHostBox .acl-group-item').length, countText: (document.getElementById('aclHostCount') || { innerText: '' }).innerText })`);
  await ev(`filterAclGroupHosts('qa-0')`); await sleep(80);
  const aclF = await ev(`({ visible: Array.from(document.querySelectorAll('#aclGroupHostBox .acl-group-item')).filter(el => el.style.display !== 'none').length, countText: (document.getElementById('aclHostCount') || { innerText: '' }).innerText })`);
  if (acl.total !== 299 || !acl.countText.includes('299') || aclF.visible <= 0 || aclF.visible >= acl.total || !aclF.countText.includes('匹配')) report.failures.push('ACL host picker filter wrong: ' + JSON.stringify({ acl, aclF }));
  await ev(`closeModal()`); await sleep(80);

  // 300 screenshots: top of dashboard, all-hosts section, hosts page
  await ev(`setFleetScale(300); go('dashboard'); (() => { const r = document.getElementById('toastRoot'); if (r) r.innerHTML=''; })()`); await sleep(260); await shot('61-dashboard-300.png');
  await ev(`window.scrollTo(0, document.querySelector('#dashAllHosts').getBoundingClientRect().top + window.scrollY - 78)`); await sleep(160); await shot('62-dashboard-300-all-hosts.png');
  await ev(`go('hosts', { hostFilter: 'all', hostGroup: 'all', hostQuickFilter: 'all', hostSearch: '', hostPage: 1 })`); await sleep(180); await ev(`window.scrollTo(0, 0)`); await shot('63-hosts-300.png');

  report.scale = {
    '120': { counts: d120.counts, attentionTotal: d120.attentionTotal, cards: d120.cards, attnCards: d120.attnCards, groups: d120.groups, bodyHeight: d120.bodyHeight, textLen: d120.textLen },
    '300': { counts: d300.counts, attentionTotal: d300.attentionTotal, cards: d300.cards, attnCards: d300.attnCards, groups: d300.groups, bodyHeight: d300.bodyHeight, textLen: d300.textLen, renderMs: render300 }
  };
  report.notes.push('300-host scale: 20 cards + 6 attention cards (of ' + d300.attentionTotal + ') + 6 groups; page height ' + d120.bodyHeight + '→' + d300.bodyHeight + 'px; dashboard render ' + render300 + 'ms; paging/search/group/host tabs/batch/ACL host filter OK');

  // leave a clean default view/scale for anyone opening the artifact after tests
  await ev(`setFleetScale(120); go('dashboard')`); await sleep(220);
} catch (e) { report.failures.push('scale: ' + e.message); }

report.exceptions = exceptions; report.consoleErrors = consoleErrors;
fs.writeFileSync(path.join(here, 'verify-report.json'), JSON.stringify(report, null, 2));
console.log(JSON.stringify({ views: report.views.length, failures: report.failures, exceptions, consoleErrors, notes: report.notes }, null, 2));
ws.close();
try { spawnSync('taskkill', ['/PID', String(chrome.pid), '/T', '/F'], { stdio: 'ignore' }); } catch (e) { }
setTimeout(() => process.exit(report.failures.length || exceptions.length || consoleErrors.length ? 1 : 0), 400);
