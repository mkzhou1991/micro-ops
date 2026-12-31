/* ==========================================================================
   MicroOps Demo · more ops: runbooks, batch, tasks, ssh, disk, backup, security, iam, audit, selfmon, timeline
   ========================================================================== */
'use strict';

function planningToast(feature) { toast(`「${esc(feature)}」为规划中的能力，当前演示仅展示预览；不会执行任何真实操作。`, 'info', '规划中 · 未上线'); }

/* ------------------------------ Runbooks ------------------------------ */
function renderRunbooks() {
  const rb = [
    { id: 'health', phase: 'M1', risk: 'L1', icon: 'activity', color: 'cyan', title: '服务与容器检查', desc: '只读巡检：逐主机汇总关键 systemd 单元、容器状态、磁盘使用率与最近错误日志。不会修改主机。', steps: ['读取主机资产与在线状态', '检查关键服务与容器状态', '汇总磁盘 / inode / 负载', '输出结构化摘要 + 截断日志片段'], cta: '试运行（只读）', onclick: "simulateRunbook('health')" },
    { id: 'restart', phase: 'M1', risk: 'L2', icon: 'power', color: 'blue', title: '重启指定服务', desc: '在主机能力与 helper 白名单均允许的单元上执行 restart；预览当前状态，确认后执行并在 3 秒后复查。', steps: ['unit 白名单校验（控制面 + helper）', '显示当前 active 状态与影响', '确认后 systemctl restart', 'post-check 3 秒后复查'], cta: '预览并确认重启', onclick: "openActionPreview('restart-service','web-01','nginx.service')" },
    { id: 'cleanup', phase: 'M1', risk: 'L2', icon: 'archive', color: 'amber', title: '安全清理（journald / 包缓存）', desc: '固定命令模板清理旧 journald 日志与包管理器缓存。先 dry-run 给出预计释放空间，确认后执行并复查磁盘。', steps: ['dry-run 预检体积与目录', '固定模板执行 journald vacuum', '可选 apt/dnf 缓存清理', '复查根分区使用率'], cta: '打开安全清理预览', onclick: "openActionPreview('cleanup','web-01','journald')" }
  ];
  const cards = rb.map(r => `<div class="card"><div class="card-head"><div class="feat-ic ${r.color}" style="width:36px;height:36px">${icon(r.icon)}</div><div><h3 class="card-title">${esc(r.title)}</h3><div class="card-sub">${r.id === 'health' ? '只读 · 可在批量执行中选择' : '受控动作 · 需要人工确认 + 审计'}</div></div><span class="ph ${r.phase.toLowerCase()}" style="margin-left:auto">${r.phase === 'M1' ? 'M1 · 可用版' : r.phase}</span></div><div class="card-body" style="padding-top:8px"><p class="small" style="margin:0 0 10px;color:var(--muted);line-height:1.7">${esc(r.desc)}</p><div class="row mb12"><span class="tag ${r.risk === 'L1' ? 'green' : 'blue'}">风险 ${r.risk}</span><span class="tag">参数 JSON Schema</span><span class="tag">${r.risk === 'L1' ? '无需确认' : '预览 + 确认'}</span></div><div class="mini-list" style="margin-bottom:12px">${r.steps.map((s, i) => `<div class="mini-row" style="padding:5px 0"><span class="tag" style="width:21px;justify-content:center">${i + 1}</span><span class="small">${esc(s)}</span></div>`).join('')}</div><div class="row"><button class="btn primary" onclick="${r.onclick}">${icon('play', 'ic-sm')} ${r.cta}</button>${r.id === 'health' ? `<button class="btn" onclick="go('batch',{batchRunbook:'health'})">批量使用 ${icon('chevron', 'ic-sm')}</button>` : ''}</div></div></div>`).join('');
  return head('剧本与受控动作', '所有写操作都经统一的 /actions 通道：参数校验 → 预览 → 确认 → Job → 执行 → 后置检查 → 审计。剧本是结构化步骤，不是任意脚本。', 'M1', 'P-AUTO-01 / P-AUTO-02', `<button class="btn sm" onclick="showRunbookPolicy()">${icon('info')} 查看动作规范</button>`)
  + `<div class="warn-banner blue">${icon('shield')}<div><b>不可绕过的四层：</b>用户 RBAC ∩ 主机能力 ∩ helper 本地策略 ∩ 固定参数 schema。没有通用 shell、raw command API、任意脚本上传或脚本市场；黑名单只是纵深防御的最后一步，不是安全边界。</div></div>
  <div class="grid g3" style="align-items:stretch">${cards}</div>
  <div class="grid g2 mt16" style="align-items:stretch">
    <div class="card" style="border-style:dashed;background:linear-gradient(180deg,#fff,#fbfcfe)"><div class="card-head"><div class="feat-ic slate" style="width:36px;height:36px">${icon('layers')}</div><div><h3 class="card-title">自定义类型化剧本 <span class="ph m2b">M2b · 规划</span></h3><div class="card-sub">仅由系统已有步骤类型组合，人工审核后启用</div></div></div><div class="card-body" style="padding-top:8px"><div class="row mb12"><span class="tag">只读检查</span><span class="tag">动作引用</span><span class="tag">条件判断</span><span class="tag">变量 / 前序结果</span></div><p class="small muted" style="line-height:1.7;margin:0 0 10px">支持「从 AI 草案创建」：M2a 中 AI 仅在对话里返回结构化草案文本（不落库）；M2b 由管理员带入 P-AUTO-01 审核、编辑并人工确认后保存为停用草稿，再由管理员启用。不生成任意 shell，也不允许脚本上传。</p><div class="row"><button class="btn" onclick="planningToast('自定义类型化剧本')">查看规划</button><button class="btn" onclick="go('copilot')">去看 AI 草案演示（M2a） ${icon('chevron', 'ic-sm')}</button></div></div></div>
    <div class="card"><div class="card-head"><div class="feat-ic rose" style="width:36px;height:36px">${icon('lock')}</div><div><h3 class="card-title">安全边界验证 · 负向用例</h3><div class="card-sub">点击尝试被禁止的操作，观察 helper 与审计的反应（不会修改任何主机）</div></div></div><div class="card-body" style="padding-top:8px"><div class="row mb12"><button class="btn danger" onclick="tryForbiddenAction('unit')">${icon('x', 'ic-sm')} 尝试重启白名单外服务 sshd.service</button><button class="btn danger" onclick="tryForbiddenAction('exec')">${icon('x', 'ic-sm')} 尝试 docker exec（容器 Tab）</button></div><div class="checked-list"><div class="check-line"><svg class="ic"><use href="#i-check"></use></svg><span>白名单外 systemd 单元 → helper 拒绝，返回结构化错误并写本地/平台审计。</span></div><div class="check-line"><svg class="ic"><use href="#i-check"></use></svg><span>Docker exec / create / run → helper 协议中不存在此 RPC；Agent 未持有 Docker socket。</span></div><div class="check-line"><svg class="ic"><use href="#i-check"></use></svg><span>离线主机写动作 → 立即返回 <code>host_offline</code>，不排队、不重放。</span></div><div class="check-line"><svg class="ic"><use href="#i-check"></use></svg><span>AI Copilot v1.0 未注册任何写工具，无法调用 /actions。</span></div></div></div></div>
  </div>
  <div class="footnote">${icon('info', 'ic-sm')} 点击任意「预览并确认」会打开动作弹窗：确认后生成 Job 写入任务中心，并同步写入审计链。可前往「任务中心」与「审计中心」验证闭环。</div>`;
}
function simulateRunbook(kind) {
  openModal(`<div class="modal wide" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>试运行 · 服务与容器检查（只读）</h3><div class="m-sub">内置剧本 rb-health · 风险 L1 · 目标：4 台在线主机 · 并发 4 / 超时 30 秒</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body" id="rbResult"><div class="ai-loading"><span class="spinner"></span><div><b>正在执行只读检查…</b><div class="small muted">通过 Agent 读取状态；不执行写操作，不调用 shell。</div></div></div></div><div class="modal-foot"><button class="btn" onclick="closeModal()">关闭</button><button class="btn primary" onclick="openTask('J-1081')">查看类似批量任务 J-1081 ${icon('chevron', 'ic-sm')}</button></div></div>`);
  setTimeout(() => {
    const el = $('#rbResult'); if (!el) return;
    el.innerHTML = `<div class="warn-banner blue">${icon('check')}<div>试运行完成（演示，耗时 4.2s）：4/4 台在线主机检查成功，无写操作。</div></div>
      <div class="table-wrap inside"><table class="table"><thead><tr><th>主机</th><th>关键服务</th><th>容器</th><th>磁盘 /</th><th>摘要</th></tr></thead><tbody>
        <tr><td class="strong">web-01</td><td>${pill('nginx active', 'ok', true)} ${pill('php-fpm active', 'ok', true)}</td><td class="muted">未启用 Docker</td><td><b class="mono">91%</b></td><td class="small">根分区告警 A-2041；建议执行安全清理预检</td></tr>
        <tr><td class="strong">docker-01</td><td>${pill('docker active', 'ok', true)}</td><td>3 个：2 running · 1 restarting</td><td><b class="mono">57%</b></td><td class="small">worker-1 近期重启（exit 137）</td></tr>
        <tr><td class="strong">cache-01</td><td>${pill('redis active', 'ok', true)}</td><td class="muted">—</td><td><b class="mono">38%</b></td><td class="small">运行正常</td></tr>
        <tr><td class="strong">nas-01</td><td>${pill('smb active', 'ok', true)}</td><td class="muted">—</td><td><b class="mono">63%</b></td><td class="small">备份盘余量充足</td></tr>
      </tbody></table></div>
      <div class="small muted mt12">输出按主机截断为结构化摘要 + 关键日志片段；原始输出上限 256KB/目标。db-01 离线未纳入本次，提交批量时会显示为拒绝。</div>`;
    logAudit({ action: 'RUNBOOK_DRYRUN', target: 'rb-health · 服务与容器检查 · 4 台在线主机' });
  }, 900);
}
function showRunbookPolicy() {
  openModal(`<div class="modal" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>受控动作规范</h3><div class="m-sub">来自《02-技术实现方案》5.6 / 6.4 / 9.5</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body"><dl class="kv">
    <dt>统一入口</dt><dd><code>POST /actions/preview</code> → <code>POST /actions</code>（必带 Idempotency-Key 与确认字段）</dd>
    <dt>动作定义</dt><dd>type、风险级别 L1–L3、参数 JSON Schema、所需权限与能力、前置检查、执行器、超时、是否可取消/幂等。</dd>
    <dt>幂等</dt><dd>同一用户 + Idempotency-Key 返回同一 Job；Agent 侧按 job_id 去重（TTL 24 小时），避免重复重启。</dd>
    <dt>离线语义</dt><dd>目标主机离线或待批准：提交时直接拒绝并列出，不排队、不延迟执行、不自动重放。</dd>
    <dt>结果未知</dt><dd>执行中连接中断 → 标记 <code>unknown</code> 并提示人工确认；不会自动重试写操作。</dd>
    <dt>L4 禁止</dt><dd>任意 shell / raw command、容器 create/run/exec/build、文件写入、自动修复/补丁/封禁——没有入口、没有 API、没有 AI 工具。</dd>
  </dl></div><div class="modal-foot"><button class="btn primary" onclick="closeModal()">知道了</button></div></div>`);
}

/* ------------------------------ Batch ------------------------------ */
function toggleBatchHost(id, checked) {
  if (checked) { if (!state.batchSelected.includes(id)) state.batchSelected.push(id); }
  else state.batchSelected = state.batchSelected.filter(x => x !== id);
}
function setBatchRunbook(v) { state.batchRunbook = v; render(); }
function openBatchPreview() {
  const online = state.hosts.filter(h => state.batchSelected.includes(h.id) && h.status === 'online');
  if (!online.length) { toast('请至少选择一台在线主机。', 'warn'); return; }
  const rb = state.batchRunbook;
  const titleMap = { health: '批量健康检查', restart: '批量重启服务', cleanup: '批量安全清理' };
  const risk = rb === 'health' ? 'L1' : 'L2';
  const params = rb === 'restart' ? 'unit=nginx.service（仅允许主机白名单内单元）' : rb === 'cleanup' ? 'components=journald · keep_days=7' : '只读检查：服务 / 容器 / 磁盘 / 近期错误';
  state.batchPreview = { rb, online: online.map(h => h.id), risk };
  openModal(`<div class="modal" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>批量执行 · 预览确认</h3><div class="m-sub">${esc(titleMap[rb])} · ${risk === 'L1' ? 'L1 只读' : 'L2 常规变更'} · 并发 5 · 单主机超时 60 秒</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body">
    <div class="risk-banner ${risk === 'L1' ? 'info' : 'l2'}">${icon('alert')}<div>${risk === 'L1' ? '只读巡检：不会修改主机，但仍生成 Job 与审计记录。' : '<b>L2 常规变更：</b>将对多台主机执行同一受控剧本；每台主机单独校验权限与能力，失败主机不重试，按所选失败策略继续或中止。'}</div></div>
    <div class="small muted mb8">目标主机（${online.length} 台在线）</div>${online.map(h => `<div class="preview-target"><span class="status-dot online"></span><span class="pt-name">${esc(h.id)}</span><span class="small muted">${esc(h.role)}</span><span class="tag green" style="margin-left:auto">能力检查通过</span></div>`).join('')}
    <div class="small muted" style="margin:10px 0 6px">离线 / 未选中的目标</div><div class="preview-target offline">${icon('alert', 'ic-sm')}<span class="small">db-01 离线，已在提交前被拒绝（不会排队）；其余主机未选择。</span></div>
    <dl class="kv mt12"><dt>剧本</dt><dd>${esc(titleMap[rb])}（${esc(rb)}）</dd><dt>参数</dt><dd><code>${esc(params)}</code></dd><dt>失败策略</dt><dd>继续执行其他主机并逐台汇总（可改为中止）</dd></dl>
    <label class="check-line mt12"><input type="checkbox" id="batchConfirm" onchange="document.getElementById('batchGo').disabled=!this.checked"><span>我已核对目标（${online.length} 台）与参数，确认发起批量任务并写入审计。</span></label>
  </div><div class="modal-foot"><span class="left-note">${icon('lock', 'ic-sm')} 批量也走同一 /actions 通道</span><button class="btn" onclick="closeModal()">取消</button><button class="btn primary" id="batchGo" disabled onclick="executeBatch()">确认执行 · 生成 Job</button></div></div>`);
}
function executeBatch() {
  const bp = state.batchPreview; if (!bp) return;
  const id = 'J-' + (1083 + (state.jobs.filter(j => Number(String(j.id).replace(/\D/g, '')) >= 1083).length));
  const titleMap = { health: '批量健康检查', restart: '批量重启服务', cleanup: '批量安全清理' };
  const job = { id, type: titleMap[bp.rb] || '批量执行', targetText: `${bp.online.length} 台主机`, targets: bp.online, status: 'running', progress: 18, risk: bp.risk, requestedBy: '张工', startedAt: '今天 ' + nowTime(), duration: '进行中', params: bp.rb === 'restart' ? 'unit=nginx.service · 并发 5 · 超时 60s' : bp.rb === 'cleanup' ? 'components=journald · keep=7d · 并发 5 · 超时 60s' : '只读健康检查 · 并发 5 · 超时 60s', output: [`[批量] ${bp.online.length} 台在线目标已受理，并行度 5（演示）`, `[批量] 离线目标 db-01 在提交前被拒绝，未入队`], targetResults: bp.online.map(t => ({ host: t, status: 'running' })), stage: 'M2a' };
  state.jobs.unshift(job); state.selectedJobId = id;
  logAudit({ action: 'BATCH_EXECUTE', target: `${job.type} · ${bp.online.join(', ')}`, result: '已受理', job: id, level: bp.risk });
  closeModal(); go('tasks');
  toast(`批量任务 ${id} 已创建，可在任务中心查看逐主机结果。`, 'success', '已生成 Job');
  setTimeout(() => {
    const j = state.jobs.find(x => x.id === id); if (!j) return;
    j.status = bp.rb === 'health' ? 'success' : 'success'; j.progress = 100; j.duration = '4.8 秒';
    j.targetResults = bp.online.map((t, i) => ({ host: t, status: i === bp.online.length - 1 && bp.rb !== 'health' ? 'failed' : 'success', note: i === bp.online.length - 1 && bp.rb !== 'health' ? 'exit 1 · 未在白名单或服务不存在（不重试）' : 'post-check 通过' }));
    j.output.push('[批量] 完成：' + (bp.rb === 'health' ? `${bp.online.length}/${bp.online.length} 成功` : `${bp.online.length - 1}/${bp.online.length} 成功，1 台失败（不重试，不影响其他主机）`));
    logAudit({ action: 'JOB_RESULT', target: `${id} · ${job.type} · 批量完成`, result: bp.rb === 'health' ? '成功' : '部分成功', job: id, level: bp.risk });
    if (state.view === 'tasks') render();
    toast(`批量任务 ${id} 完成${bp.rb === 'health' ? '' : '（1 台失败已记录）'}。`, 'success', 'Job 完成');
  }, 2800);
}
function setBatchHostSearch(v) {
  state.batchHostSearch = v || ''; state.batchHostPage = 1; render();
  const el = document.getElementById('batchHostSearch');
  if (el) { el.focus(); try { el.setSelectionRange(el.value.length, el.value.length); } catch (e) { } }
}
function batchHostPageGo(p) { state.batchHostPage = Number(p) || 1; render(); }
function renderBatch() {
  const online = state.hosts.filter(h => h.status === 'online');
  const offline = state.hosts.filter(h => h.status === 'offline');
  const pending = state.hosts.filter(h => h.status === 'pending');
  const rb = state.batchRunbook;
  const candAll = state.hosts.filter(h => h.status !== 'pending');
  const candFiltered = candAll.filter(h => fleetHostMatches(h, state.batchHostSearch)).sort((a, b) => (a.status === 'online' ? 0 : 1) - (b.status === 'online' ? 0 : 1) || a.id.localeCompare(b.id));
  const pages = Math.max(1, Math.ceil(candFiltered.length / HOST_PAGE_SIZE));
  const page = Math.min(Math.max(1, Number(state.batchHostPage) || 1), pages);
  state.batchHostPage = page;
  const pageRows = candFiltered.slice((page - 1) * HOST_PAGE_SIZE, page * HOST_PAGE_SIZE);
  const targetsHtml = pageRows.map(h => {
    const on = h.status === 'online', checked = state.batchSelected.includes(h.id);
    return `<label class="mini-row" style="cursor:${on ? 'pointer' : 'not-allowed'};opacity:${on ? 1 : 0.65};padding:9px 4px"><input type="checkbox" style="accent-color:var(--primary);width:15px;height:15px" ${checked ? 'checked' : ''} ${on ? '' : 'disabled'} onchange="toggleBatchHost('${h.id}', this.checked)"><span class="status-dot ${h.status}"></span><div><div class="m-title">${esc(h.id)} <span class="muted" style="font-weight:400">· ${esc(h.role)} · ${esc(h.group)}</span></div><div class="m-sub">${on ? `在线 · CPU ${h.cpu}% · 磁盘 ${h.diskPct}% · 写能力：${h.caps.serviceManage ? 'service.manage 已开启' : 'service.manage 未开启（L2 动作会在提交前校验）'}` : '离线：写操作立即拒绝并返回 host_offline，不排队'}</div></div>${on ? '' : '<span class="tag amber" style="margin-left:auto">不可选</span>'}</label>`;
  }).join('');
  return head('批量执行', `${state.hosts.length} 台规模下按搜索 / 分页选择目标（每页 20 台）；仅在线主机可执行写操作，统一预览与确认，离线目标提交前拒绝。`, 'M2a', 'P-AUTO-02 · M2a · 演示可用', `<button class="btn sm" onclick="go('runbooks')">${icon('wrench')} 查看剧本库</button>`)
  + `<div class="grid g2" style="align-items:start"><div class="card"><div class="card-head"><div><h3 class="card-title">${icon('server')} 选择目标主机</h3><div class="card-sub">仅在线主机可执行写操作；离线主机仍会列出但不可选择 · 已选主机跨页保留</div></div><span class="pill info">已选 ${state.batchSelected.filter(id => online.some(h => h.id === id)).length} 台</span></div><div class="card-body" style="padding-top:4px">
    <div class="dash-tools" style="margin-bottom:6px"><div class="search-box" style="max-width:none">${icon('search', 'ic-sm')}<input class="input" id="batchHostSearch" type="search" value="${esc(state.batchHostSearch)}" placeholder="搜索主机 / IP / 角色 / 分组" oninput="setBatchHostSearch(this.value)" aria-label="搜索批量目标主机"></div></div>
    <div class="mini-list">${targetsHtml || '<div class="small muted" style="padding:20px 4px;text-align:center">没有匹配的主机；可清空搜索词或切换演示规模。</div>'}</div>
    ${fleetPagerHtml(candFiltered.length, page, HOST_PAGE_SIZE, 'batchHostPageGo', '筛选后 · ')}
    <div class="small muted mt8">待批准主机${pending.length ? ` ${pending.map(h => esc(h.id)).join('、')} ` : ''}不在列表：批准前无任何执行能力。当前库中共 ${candAll.length} 台已批准主机（在线 ${online.length} / 离线 ${offline.length}）。</div></div></div>
  <div class="stack"><div class="card"><div class="card-head"><div><h3 class="card-title">${icon('wrench')} 剧本与参数</h3><div class="card-sub">统一 /actions 通道 · JSON Schema 校验</div></div></div><div class="card-body">
    <div class="field"><label>选择剧本</label><select class="input" onchange="setBatchRunbook(this.value)"><option value="health" ${rb === 'health' ? 'selected' : ''}>服务与容器检查（L1 · 只读）</option><option value="restart" ${rb === 'restart' ? 'selected' : ''}>重启指定服务（L2 · 常规变更）</option><option value="cleanup" ${rb === 'cleanup' ? 'selected' : ''}>安全清理 journald（L2 · 常规变更）</option></select></div>
    ${rb === 'restart' ? `<div class="field"><label>服务单元</label><select class="input"><option>nginx.service（白名单）</option><option>php8.3-fpm.service（白名单）</option></select></div>` : ''}${rb === 'cleanup' ? `<div class="field"><label>保留天数</label><select class="input"><option>保留最近 7 天</option><option>保留最近 3 天</option><option>保留最近 14 天</option></select></div>` : ''}
    <div class="grid g2"><div class="field"><label>并发上限</label><select class="input"><option>5（默认）</option><option>10（最大）</option><option>2</option></select></div><div class="field"><label>单主机超时</label><select class="input"><option>60 秒</option><option>30 秒</option><option>120 秒</option></select></div></div>
    <div class="field"><label>失败策略</label><select class="input"><option>继续执行其他主机，逐台汇总</option><option>遇到失败即中止剩余目标</option></select></div>
    <div class="field"><label>执行原因（写入审计）</label><textarea class="input" id="batchReason" rows="2" placeholder="例如：例行巡检 / 处理告警后的批量复查">例行巡检 · 演示批量任务</textarea></div>
    <button class="btn primary" style="width:100%" onclick="openBatchPreview()">${icon('play')} 下一步：预览并确认</button>
    <div class="form-note mt8">离线目标在提交前被拒绝，不排队；写操作不自动重试；结果未知需人工确认。</div>
  </div></div>
  <div class="note-card"><h4>${icon('shield')} 批量执行的安全底线</h4><p>对每个目标单独校验用户权限与主机能力；任一目标不满足时该目标被拒并汇总，不悄悄跳过。批量执行属于 M2a；M3 才会对生产批量/高危动作启用双人确认（确认人 ≠ 发起人、不同账号）。</p></div></div></div>`;
}

/* ------------------------------ Tasks ------------------------------ */
function jobResultsHtml(j) {
  if (j.targetResults) return j.targetResults.map(t => `<div class="mini-row"><span class="status-dot ${t.status === 'success' ? 'online' : t.status === 'failed' ? 'offline' : 'pending'}"></span><div><div class="m-title mono">${esc(t.host)}</div><div class="m-sub">${esc(t.note || t.status)}</div></div><span style="margin-left:auto">${jobStatusPill(t.status)}</span></div>`).join('');
  return j.targets.map(t => `<div class="mini-row"><span class="status-dot ${j.status === 'success' ? 'online' : j.status === 'failed' ? 'offline' : 'pending'}"></span><div><div class="m-title mono">${esc(t)}</div><div class="m-sub">${j.id} · ${esc(j.type)} · ${j.status === 'running' ? '执行中' : j.status === 'unknown' ? '结果未知，需人工确认' : j.status === 'failed' ? '失败（未自动重试）' : '完成'}</div></div><span style="margin-left:auto">${jobStatusPill(j.status)}</span></div>`).join('');
}
function renderTasks() {
  const j = state.jobs.find(x => x.id === state.selectedJobId) || state.jobs[0];
  return head('任务中心', '所有异步操作（动作、批量、备份、分析、部署）统一为 Job：状态机、逐主机结果、流式输出、取消与审计。结果未知不自动重放，写操作不自动重试。', 'M1', 'P-TASK-01', `<button class="btn sm" onclick="toast('任务列表已刷新（演示）','info')">${icon('refresh')} 刷新</button>`)
  + `<div class="grid g3 mb16"><div class="kpi"><div class="kpi-ic blue">${icon('list')}</div><div><div class="kpi-label">任务总数（当前会话）</div><div class="kpi-val">${state.jobs.length}</div><div class="kpi-note">含新创建的演示任务</div></div></div><div class="kpi"><div class="kpi-ic amber">${icon('activity')}</div><div><div class="kpi-label">执行中</div><div class="kpi-val">${state.jobs.filter(x => x.status === 'running').length}</div><div class="kpi-note">并发上限默认 8 · 每主机写 Job 1</div></div></div><div class="kpi"><div class="kpi-ic slate">${icon('alert')}</div><div><div class="kpi-label">结果未知 / 需人工确认</div><div class="kpi-val">${state.jobs.filter(x => x.status === 'unknown').length}</div><div class="kpi-note">不自动重放，人工核对后闭环</div></div></div></div>
  <div class="grid" style="grid-template-columns:minmax(0,1.45fr) minmax(0,1fr);align-items:start;gap:16px">
    <div class="table-wrap"><table class="table"><thead><tr><th>任务</th><th>目标</th><th>风险</th><th>发起人</th><th>状态 / 进度</th><th>开始时间</th><th>耗时</th></tr></thead><tbody>
      ${state.jobs.map(x => `<tr class="clickable" style="${x.id === j.id ? 'background:#eff6ff' : ''}" onclick="selectTask('${x.id}')"><td><div class="strong">${esc(x.type)}</div><div class="sub mono">${x.id} · ${x.stage || 'M1'}</div></td><td>${esc(x.targetText || (x.targets || []).join(', '))}</td><td><span class="tag ${x.risk === 'L1' ? 'green' : 'blue'}">${x.risk}</span></td><td>${esc(x.requestedBy)}</td><td>${jobStatusPill(x.status)}${x.status === 'running' ? `<div style="width:86px;margin-top:5px">${bar(x.progress || 0, '')}</div><span class="small mono muted">${x.progress || 0}%</span>` : ''}</td><td class="small muted">${esc(x.startedAt)}</td><td class="mono small">${esc(x.duration)}</td></tr>`).join('')}
    </tbody></table></div>
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('list')} ${esc(j.type)} <span class="mono small muted">${j.id}</span></h3><div class="card-sub">${esc(j.requestedBy)} · ${esc(j.startedAt)} · ${esc(j.duration)}</div></div><span style="margin-left:auto">${jobStatusPill(j.status)}</span></div><div class="card-body">
      ${j.status === 'running' ? `<div class="mb12"><div class="row between small"><span>执行进度（SSE 推送）</span><b class="mono">${j.progress || 0}%</b></div><div class="mt8">${bar(j.progress || 0, '')}</div></div>` : ''}
      ${j.note ? `<div class="warn-banner ${j.status === 'failed' ? 'red' : ''}">${icon('alert')}<div>${esc(j.note)}</div></div>` : ''}
      <dl class="kv mb12"><dt>任务类型</dt><dd>${esc(j.type)}</dd><dt>风险级别</dt><dd><span class="tag ${j.risk === 'L1' ? 'green' : 'blue'}">${j.risk}</span>${j.risk === 'L2' ? ' 常规变更（预览 + 确认 + 审计）' : ' 只读'}</dd><dt>参数</dt><dd><code>${esc(j.params || '—')}</code></dd><dt>幂等</dt><dd>job_id ${j.id} · Agent 侧去重 TTL 24 小时</dd></dl>
      <div class="small muted mb8" style="font-weight:600">逐主机结果与输出（截断上限 256KB/目标）</div><div class="mini-list" style="margin-bottom:12px">${jobResultsHtml(j)}</div>
      <div class="log-box" style="max-height:135px">${(j.output || []).map(l => esc(l)).join('\n')}</div>
      <div class="row mt12">${j.status === 'running' ? `<button class="btn danger sm" onclick="cancelJob('${j.id}')">${icon('x', 'ic-sm')} 取消任务</button><span class="small muted">取消会向 Agent 下发 Cancel；不可取消动作在定义中标注</span>` : ''}${j.status === 'unknown' ? `<button class="btn sm primary" onclick="confirmUnknownJob('${j.id}')">${icon('check', 'ic-sm')} 人工核对：按失败闭环</button><span class="small muted">不自动重放</span>` : ''}${j.status === 'success' ? `<span class="signal good"><i></i>完成 · 已写入审计</span>` : ''}${j.status === 'cancelled' ? `<span class="signal mid"><i></i>已取消 · 已写入审计</span>` : ''}</div>
    </div></div>
  </div>
  <div class="note-grid mt16">
    <div class="note-card"><h4>${icon('refresh')} 幂等与断线恢复</h4><p>同一用户 + Idempotency-Key 返回同一 Job；Agent 按 job_id 去重（TTL 24h）。控制端重启后，执行中的任务进入 <code>unknown</code> 并对账，仍不确定则需人工确认，不自动重放写操作。</p></div>
    <div class="note-card"><h4>${icon('x')} 写任务不自动重试</h4><p>只有只读 / 幂等任务允许重试。失败原因逐主机记录（错误码与摘要），不影响同批次中其他主机（默认继续策略）。</p></div>
    <div class="note-card"><h4>${icon('file')} 审计联动</h4><p>任务创建、执行结果、取消与人工确认全部写入审计；任务详情与审计记录通过 job_id 关联，可在审计中心校验 hash-chain。</p></div>
  </div>`;
}
function cancelJob(id) {
  const j = state.jobs.find(x => x.id === id); if (!j || (j.status !== 'running' && j.status !== 'queued')) return;
  j.status = 'cancelled'; j.duration = '已取消'; j.output = (j.output || []).concat(['[control] 已向 Agent 下发 ActionCancel，任务标记为 cancelled']);
  logAudit({ action: 'JOB_CANCEL', target: `${j.id} · ${j.type}`, result: '已取消', job: j.id, level: j.risk });
  toast(`任务 ${j.id} 已取消（演示），取消记录已写入审计。`, 'info'); render();
}
function confirmUnknownJob(id) {
  const j = state.jobs.find(x => x.id === id); if (!j || j.status !== 'unknown') return;
  j.status = 'failed'; j.note = '人工核对：确认未完成，按失败闭环；不会自动重放该写操作。'; j.duration = '人工确认';
  logAudit({ action: 'JOB_CONFIRM_UNKNOWN', target: `${j.id} · 人工确认结果未知任务`, result: '按失败闭环', job: j.id, level: j.risk });
  toast('已将结果未知的任务按失败闭环，并写入审计（演示）。', 'info'); render();
}

/* ------------------------------ Web SSH ------------------------------ */
function sshAuthorize() {
  const reasonEl = $('#sshReason'), ackEl = $('#sshAck');
  if (!reasonEl || !ackEl) return;
  const reason = reasonEl.value.trim();
  if (reason.length < 4) { toast('请填写至少 4 个字的原因（会写入审计）。', 'warn'); return; }
  if (!ackEl.checked) { toast('请先勾选确认：已知晓终端未做命令过滤并会完整录像。', 'warn'); return; }
  state.sshEnabled = true; state.sshReason = reason;
  state.sshLines = [
    { cls: 'td', text: 'MicroOps 演示终端 · 未连接真实主机 · 会话 T-210' },
    { cls: 'tp', text: 'ops@web-01:~$ ', cmd: 'echo 演示沙箱：命令不会发送到任何真实服务器' },
    { cls: 'td', text: '演示沙箱：命令不会发送到任何真实服务器' },
    { cls: 'td', text: '提示：输入 help 查看可演示的命令；所有输入输出将被录像（未做命令过滤）。' }
  ];
  logAudit({ action: 'TERMINAL_OPEN', target: `web-01 · Web SSH 会话 T-210 · 原因：${reason}` });
  toast('Web SSH 已开启（演示）。请留意：终端以真实 OS 用户身份运行，平台不做命令过滤，全程录像。', 'success', '会话已建立'); render();
  setTimeout(() => { const inp = $('#sshInput'); if (inp) inp.focus(); }, 80);
}
function sshDisconnect() {
  if (!state.sshEnabled) return;
  state.sshEnabled = false;
  logAudit({ action: 'TERMINAL_CLOSE', target: 'web-01 · Web SSH 会话 T-210 · 录像已加密保存' });
  toast('会话已断开，录像已加密保存（默认保留 30 天，演示）。', 'info', '已断开'); render();
}
function sshHtmlLines() {
  return state.sshLines.map(l => {
    if (l.cmd) return `<div><span class="tp">ops@web-01:~$</span> ${esc(l.cmd)}</div>`;
    return `<div class="${l.cls || ''}">${esc(l.text)}</div>`;
  }).join('');
}
function sshKey(e) {
  if (e.key !== 'Enter') return;
  e.preventDefault();
  const inp = e.currentTarget; const cmd = inp.value.trim(); inp.value = '';
  if (!cmd) return;
  if (cmd === 'clear') { state.sshLines = []; }
  else {
    state.sshLines.push({ cmd });
    if (cmd === 'help') state.sshLines.push({ cls: 'td', text: '演示命令：help / whoami / df -h / free -m / systemctl status nginx / ls /var/log / exit' });
    else if (cmd === 'whoami') state.sshLines.push({ cls: 'td', text: 'ops（由主机 helper 策略 terminal_users 配置的真实 OS 用户）' });
    else if (cmd === 'df -h') state.sshLines.push({ cls: 'td', text: 'Filesystem      Size  Used Avail Use% Mounted on\n/dev/vda1        80G   71G  4.8G  91% /\n/dev/vdb        160G   90G   64G  57% /var/lib/docker\n/dev/vdc        500G  409G   79G  82% /data' });
    else if (cmd === 'free -m') state.sshLines.push({ cls: 'td', text: '              total        used        free      shared  buff/cache   available\nMem:          15884       10322        1024         212        4538        4820\nSwap:          2047         120        1927' });
    else if (cmd === 'systemctl status nginx') state.sshLines.push({ cls: 'td', text: '● nginx.service - A high performance web server and a reverse proxy server\n     Loaded: loaded (/lib/systemd/system/nginx.service; enabled)\n     Active: active (running) since Thu 2026-12-31 09:42:33 UTC' });
    else if (cmd === 'ls /var/log') state.sshLines.push({ cls: 'td', text: 'auth.log  journal  nginx  syslog  worked  (演示数据，未读取真实主机)' });
    else if (cmd === 'exit') { state.sshLines.push({ cls: 'td', text: '演示沙箱：点击右侧「断开并结束会话」以结束并保存录像。' }); }
    else state.sshLines.push({ cls: 'td', text: `bash: ${cmd}: 演示沙箱不会执行真实命令（未连接到主机）。输入 help 查看可用演示命令。` });
    state.sshLines.push({ cls: 'td', text: '— 以上为演示输出，未对真实主机执行任何操作 —' });
  }
  const body = $('#sshBody'); if (body) { body.innerHTML = sshHtmlLines(); body.scrollTop = body.scrollHeight; }
}
function renderSsh() {
  const enabled = state.sshEnabled;
  const session = enabled ? `<div class="terminal"><div class="term-bar"><span class="term-dots"><i></i><i></i><i></i></span><span>ops@web-01 · T-210 · 演示沙箱</span><span class="rec">REC 录像中</span></div><div class="term-body" id="sshBody">${sshHtmlLines()}</div><div class="term-input-row"><span>ops@web-01:~$</span><input id="sshInput" autocomplete="off" spellcheck="false" placeholder="输入演示命令，例如 help / df -h / systemctl status nginx" onkeydown="sshKey(event)"></div></div>` : `<div class="terminal" style="opacity:.96"><div class="term-bar"><span class="term-dots"><i></i><i></i><i></i></span><span>ops@web-01 · 未建立会话</span><span class="rec" style="background:rgba(148,163,184,.12);color:#94a3b8">LOCKED</span></div><div class="term-body" style="display:flex;align-items:center;justify-content:center;text-align:center;padding:30px"><div><div style="width:52px;height:52px;border-radius:14px;background:rgba(59,130,246,.14);color:#93c5fd;display:grid;place-items:center;margin:0 auto 12px">${icon('lock', 'ic-lg')}</div><b style="color:#e2e8f0;font-family:var(--sans);font-size:14px">Web SSH 默认关闭</b><div class="small" style="color:#94a3b8;font-family:var(--sans);margin-top:6px;line-height:1.8;max-width:340px">需管理员按「主机 × 角色」开启 <code style="background:#1e293b;color:#93c5fd">terminal</code> 能力，填写原因并确认后才可建立会话。<br>终端不做命令过滤；所有输入输出完整录像。</div></div></div></div>`;
  return head('Web SSH', '浏览器终端是逃生舱，不是受控动作通道：M2a 才提供，默认关闭，按主机 × 角色授权，必须填写原因，完整录像并支持 Kill Switch。', 'M2a', 'P-TERM-01 / P-HOST-11 · M2a · 演示可用', `<button class="btn sm" onclick="go('audit',{auditTab:'rec'})">${icon('file')} 会话录像</button>`)
  + `<div class="warn-banner">${icon('alert')}<div><b>明确的安全边界：</b>终端以被管主机上的<b>真实 OS 用户</b>运行；平台<b>不在终端层做命令过滤或黑名单</b>（会被编码/内建命令/脚本绕过，造成虚假安全感）。页面与会话录像显著标注“未做命令过滤”。非受控的高风险操作请限制在可信运维角色，默认关闭。</div></div>
  <div class="term-gate">
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('lock')} 会话门禁</h3><div class="card-sub">P-TERM-01 · 授权、原因与会话限制</div></div>${enabled ? pill('已授权 · 会话中', 'ok', true) : pill('未授权 · 已关闭', 'neutral', true)}</div><div class="card-body">
      <div class="switch-row"><div><div class="sr-t">web-01 的 terminal 能力 <span class="ph m2a">M2a</span></div><div class="sr-d">${enabled ? '本次演示会话已由管理员显式开启（仅演示）' : '默认关闭。需管理员在主机能力中开启；只读与普通运维无入口。'}</div></div><label class="switch"><input type="checkbox" id="sshCapToggle" ${enabled ? 'checked' : ''} onchange="sshToggleCap(this.checked)"><span></span></label></div>
      ${enabled ? `<div class="risk-banner l2" style="margin-top:12px">${icon('terminal')}<div><b>会话 T-210 进行中：</b>用户 张工 · 主机 web-01 · OS 用户 ops · 原因：${esc(state.sshReason)}。完整输入/输出正在录像；空闲 30 分钟自动断开。可随时点 Kill Switch 结束全部会话。</div></div><div class="row"><button class="btn danger" onclick="sshDisconnect()">${icon('power')} 断开并结束会话（保存录像）</button><button class="btn" onclick="toast('演示：录像列表见审计中心 → 终端录像 Tab。','info')">查看录像</button></div>` : `<div class="field mt12"><label for="sshReason">访问原因（必填，写入审计）</label><textarea class="input" id="sshReason" rows="2" placeholder="例如：排查 nginx 与磁盘写入失败，需人工确认配置">${esc(state.sshReason || '')}</textarea></div><label class="check-line" style="cursor:pointer"><input type="checkbox" id="sshAck"><span>我已知晓：终端以真实 OS 用户运行，平台<strong>未做命令过滤</strong>，会话全程录像，所有输入输出会被记录。</span></label><div class="row mt12"><button class="btn primary" onclick="sshAuthorize()">${icon('terminal')} 授权并开启终端（演示）</button><span class="small muted">演示沙箱不会连接真实主机</span></div>`}
      <hr class="hr"><div class="state-grid" style="grid-template-columns:repeat(2,minmax(0,1fr))"><div class="state-item"><span>${icon('lock')}</span><div><b>主机 × 角色授权</b><small>管理员/运维 + 主机 terminal 能力 + 原因</small></div></div><div class="state-item"><span>${icon('clock')}</span><div><b>会话限制</b><small>空闲 30 分钟断开 · 每用户并发 2 · 总并发 5–10</small></div></div><div class="state-item"><span>${icon('file')}</span><div><b>录像</b><small>输入/输出流 + 时间戳；加密存储，默认保留 30 天</small></div></div><div class="state-item"><span>${icon('eye')}</span><div><b>回放审计</b><small>回放/下载需权限并再次记审计；页面标注未做命令过滤</small></div></div></div>
    </div></div>
    <div class="stack">${session}<div class="note-card"><h4>${icon('info')} 为什么终端无法纳入“受控动作”白名单</h4><p>交互式 shell 可以执行任意命令、编码绕过、调用脚本或容器运行时。Web SSH 与 /actions 是两条独立通道：后者有固定 schema 与风险分级；前者靠真实 OS 用户权限、显式授权、录像与 Kill Switch 收敛风险。</p></div></div>
  </div>`;
}
function sshToggleCap(checked) {
  if (checked) { toast('请在下方填写原因并勾选知情确认，再点击「授权并开启终端」。', 'info'); }
  else { if (state.sshEnabled) { state.sshEnabled = false; logAudit({ action: 'TERMINAL_CLOSE', target: 'web-01 · Web SSH 会话 T-210 · 管理员关闭能力' }); } toast('已关闭 web-01 的 terminal 能力（演示）。', 'info'); render(); }
}

/* ------------------------------ Disk & files ------------------------------ */
function renderDisk() {
  const dirs = [['/var/log', '12.4 GB', 100, 'red'], ['/var/lib/docker/overlay2', '8.1 GB', 65, 'amber'], ['/var/lib/apt/lists', '1.9 GB', 16, 'blue'], ['/usr/lib', '1.6 GB', 13, 'blue'], ['/home/ops/cache', '0.9 GB', 8, 'blue']];
  return head('磁盘与文件', 'M2b 规划：异步磁盘分析（Top 目录/大文件，限流限时，不跟随符号链接）；M3 规划：白名单根目录只读文件浏览。文件编辑、上传、下载、压缩解压明确不做。', 'M2b', 'P-FILE-01（M2b） / P-FILE-02（M3） · 规划预览', `<span class="ph m3">M3 · 只读浏览 · 规划</span>`)
  + `<div class="warn-banner gray">${icon('info')}<div><b>规划预览（未上线）：</b>当前页面仅展示界面与安全边界，按钮不会执行真实扫描或读取真实文件。M2b 才上线磁盘分析；M3 才上线只读文件浏览。</div></div>
  <div class="grid g2" style="align-items:start">
    <div class="card"><div class="card-head"><div class="feat-ic amber" style="width:34px;height:34px">${icon('disk')}</div><div><h3 class="card-title">磁盘分析 <span class="ph m2b">M2b</span></h3><div class="card-sub">异步扫描 · 预配置根目录白名单 · 限 IO / 限时</div></div><span style="margin-left:auto">${pill('预览数据', 'neutral')}</span></div><div class="card-body">
      <div class="row mb12"><span class="tag blue">web-01</span><span class="tag">扫描根：/var/log /var/lib/docker /home /opt /srv</span><span class="tag">超时 2 分钟</span></div>
      <div class="mini-list">${dirs.map(d => `<div class="mini-row"><div style="min-width:180px;flex:1"><div class="m-title mono" style="font-size:11.5px">${esc(d[0])}</div><div class="mt8">${bar(d[2], d[3])}</div></div><b class="mono" style="width:64px;text-align:right">${esc(d[1])}</b></div>`).join('')}</div>
      <div class="row mt12"><button class="btn" onclick="planningToast('磁盘分析')">${icon('play', 'ic-sm')} 重新扫描（M2b 规划）</button><span class="small muted">不扫描 /proc /sys /dev；不跟随 symlink；结果保留 7 天</span></div>
      <div class="footnote" style="margin-top:14px;padding-top:10px;border-top:1px solid var(--line)">${icon('info', 'ic-sm')} 扫描在 helper 中以限流方式执行；用户只填预配置目录白名单内路径，不接受任意根目录。</div>
    </div></div>
    <div class="card"><div class="card-head"><div class="feat-ic slate" style="width:34px;height:34px">${icon('file')}</div><div><h3 class="card-title">只读文件浏览 <span class="ph m3">M3</span></h3><div class="card-sub">白名单根目录内 · realpath 校验 · 禁止 symlink 逃逸</div></div><span style="margin-left:auto">${pill('预览数据', 'neutral')}</span></div><div class="card-body">
      <div class="code-block" style="background:#f8fafc;color:#334155;border:1px solid var(--line);padding:9px 11px">/var/log/nginx/  <span class="muted">·  只读</span></div>
      <table class="table mt8" style="min-width:0"><thead><tr><th>名称</th><th>大小</th><th>修改时间</th><th>类型</th></tr></thead><tbody>
        <tr><td class="mono">access.log</td><td>3.1 GB</td><td>今天 13:12</td><td><span class="tag">文本</span></td></tr>
        <tr><td class="mono">error.log</td><td>812 MB</td><td>今天 12:48</td><td><span class="tag">文本</span></td></tr>
        <tr><td class="mono">nginx.conf</td><td>3.2 KB</td><td>12 月 29 日</td><td><span class="tag">配置</span></td></tr>
        <tr><td class="mono">../sites-enabled/</td><td>—</td><td>—</td><td><span class="tag">目录</span></td></tr>
      </tbody></table>
      <div class="row mt12"><button class="btn" onclick="planningToast('只读文件浏览')">${icon('eye', 'ic-sm')} 只读预览前 8KB（M3 规划）</button><button class="btn danger" onclick="toast('明确不做：文件编辑 / 上传 / 下载 / 压缩解压（请使用 SFTP/SSH 并遵循变更流程）。','info')">${icon('x', 'ic-sm')} 编辑 / 上传（不做）</button></div>
      <div class="row mt8"><span class="tag green">仅白名单根目录</span><span class="tag green">不跟随 symlink</span><span class="tag amber">单文件读取上限可配</span></div>
    </div></div>
  </div>
  <div class="note-grid mt16">
    <div class="note-card"><h4>${icon('shield')} 安全边界</h4><p>磁盘分析与文件浏览只读；任何路径先做 realpath 校验并在白名单根目录内。文件编辑、上传、下载、压缩解压（含 zip slip 风险）整体不在产品范围——用 SFTP/SSH 完成。</p></div>
    <div class="note-card"><h4>${icon('archive')} 与安全清理的关系</h4><p>M1 的「安全清理（journald / 包缓存）」是固定命令模板的受控动作，在 dry-run 后执行；它不依赖磁盘分析 UI。磁盘分析只是定位占用来源的只读工具（M2b）。</p></div>
    <div class="note-card"><h4>${icon('clock')} 性能与限流</h4><p>异步 Job 执行：nice/ionice 降低优先级，限制扫描时长（默认 2 分钟，可配至 10 分钟）与并发；不阻塞采集与告警主链路。</p></div>
  </div>`;
}

/* ------------------------------ Backup & restore ------------------------------ */
function runBackupNow() {
  if (state.backupBusy) return;
  state.backupBusy = true; render();
  setTimeout(() => {
    state.backupBusy = false; state.backupDone = true;
    if (!state.backupAdded) {
      state.backupAdded = true;
      DATA.backups.unshift({ id: 'B-20261231-02', type: '平台自身备份（手动触发）', target: '本地加密卷 + 离线副本', size: '187 MB', time: '今天 ' + nowTime(), status: 'success', checksum: 'sha256: ' + simpleHash('backup' + Date.now()).slice(0, 4) + '…' + simpleHash('end' + Date.now()).slice(0, 4), includes: '4 个 SQLite 库 + VM 快照 + CA / 主密钥材料' });
    }
    logAudit({ action: 'BACKUP_RUN', target: '平台自身备份 · 手动触发 · 187 MB · 校验通过', actorType: 'user' });
    toast('平台备份完成并加密（演示）：187 MB，校验通过，已写审计。', 'success', '备份成功');
    if (state.view === 'backup') render();
  }, 1300);
}
function completeDrill() {
  const pending = state.drillSteps.some(s => !s.done);
  if (!pending) { toast('恢复演练已全部完成（演示）。', 'info'); return; }
  state.drillSteps.forEach(s => { s.done = true; s.plan = false; });
  logAudit({ action: 'RESTORE_DRILL', target: '平台自身恢复演练 · 全链检查通过（演示）', actorType: 'user' });
  toast('恢复演练全链检查通过（演示）：重装 → 恢复 → 审计链校验 → Agent 重握手 → 历史密文可读，已写审计。', 'success', '恢复演练完成');
  render();
}
function verifyBackupChecksum(id) {
  const b = DATA.backups.find(x => x.id === id); if (!b) return;
  if (b.status === 'failed') { toast('该备份失败，无可校验产物。', 'warn'); return; }
  logAudit({ action: 'BACKUP_VERIFY', target: `${id} · 校验和匹配` });
  toast(`${id} 校验和匹配，清单完整（演示）。`, 'success', '校验通过');
}
function retryBackup(id) {
  logAudit({ action: 'BACKUP_RETRY', target: `${id} · 失败重试已入队` });
  toast('已加入重试队列（演示）：失败原因「目标目录不可写」需先修复。', 'info');
}
function renderBackup() {
  const steps = state.drillSteps;
  const allDone = steps.every(s => s.done);
  return head('备份与恢复', 'M1：平台自身备份 + 真实恢复演练（验收硬项）。M2b 规划：业务数据备份到本地 / S3，恢复必须到新目录。备份含 CA 与主密钥材料，使用独立备份密钥加密。', 'M1', 'P-BAK-01 / P-BAK-02', `<button class="btn sm" onclick="toast('备份加密口令与备份包分开保存（密码管理器/离线介质）。演示环境不展示真实密钥。','info')">${icon('key')} 密钥存放说明</button>`)
  + `<div class="grid g4 mb16">
      <div class="kpi"><div class="kpi-ic green">${icon('archive')}</div><div><div class="kpi-label">最近平台备份</div><div class="kpi-val" style="font-size:18px">今天 10:05</div><div class="kpi-note">186 MB · 校验通过 · 含密钥材料</div></div></div>
      <div class="kpi"><div class="kpi-ic blue">${icon('clock')}</div><div><div class="kpi-label">下次计划</div><div class="kpi-val" style="font-size:18px">明日 03:00</div><div class="kpi-note">每日 · 保留 30 份 / 14 天（可配）</div></div></div>
      <div class="kpi"><div class="kpi-ic amber">${icon('lock')}</div><div><div class="kpi-label">加密方式</div><div class="kpi-val" style="font-size:18px">AES-256-GCM</div><div class="kpi-note">备份密钥与备份包分离 · 不存同机同目录</div></div></div>
      <div class="kpi"><div class="kpi-ic ${allDone ? 'green' : 'slate'}">${icon(allDone ? 'check' : 'alert')}</div><div><div class="kpi-label">恢复演练（M1 硬项）</div><div class="kpi-val" style="font-size:18px">${allDone ? '全链通过 ✓' : steps.filter(s => s.done).length + ' / ' + steps.length + ' 步待办'}</div><div class="kpi-note">没有验证过的备份 = 没有备份</div></div></div>
    </div>
    <div class="grid g2" style="align-items:start">
      <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('archive')} 平台自身备份 · M1</h3><div class="card-sub">备份内容与恢复要素</div></div><span class="ph m1" style="margin-left:auto">M1 · 可用版</span></div><div class="card-body">
        <div class="grid g2" style="gap:8px 16px"><div class="mini-list"><div class="mini-row">${icon('database', 'ic-sm')}<div><div class="m-title">SQLite 四个库</div><div class="m-sub">config / jobs / audit（hash-chain）/ ai（M2a）；VACUUM INTO</div></div></div><div class="mini-row">${icon('activity', 'ic-sm')}<div><div class="m-title">VictoriaMetrics 快照</div><div class="m-sub">vmbackup / snapshot · 30 天原始保留不降采样</div></div></div><div class="mini-row">${icon('lock', 'ic-sm')}<div><div class="m-title">CA 私钥 + 主密钥（加密）</div><div class="m-sub">重装后 Agent 无需重装即可重握手；密文可解密</div></div></div></div>
        <div class="mini-list"><div class="mini-row">${icon('file', 'ic-sm')}<div><div class="m-title">配置与服务清单</div><div class="m-sub">config.yaml、版本、schema 迁移版本、锚点文件</div></div></div><div class="mini-row">${icon('shield', 'ic-sm')}<div><div class="m-title">加密与校验</div><div class="m-sub">独立口令派生密钥（Argon2id → AES-256-GCM），manifest SHA-256</div></div></div><div class="mini-row">${icon('alert', 'ic-sm')}<div><div class="m-title">告警</div><div class="m-sub">失败 / 超期未成功进入平台自监控与通知；保留份数可配</div></div></div></div></div>
        <div class="row mt12"><button class="btn primary" onclick="runBackupNow()" ${state.backupBusy ? 'disabled' : ''}>${state.backupBusy ? '<span class="spinner" style="border-top-color:#fff;border-color:rgba(255,255,255,.3);width:13px;height:13px"></span> 正在备份并加密…' : icon('archive') + ' 立即备份（演示）'}</button><span class="small muted">计划任务每日 03:00；手动触发会写审计。</span></div>
      </div></div>
      <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('refresh')} 真实恢复演练 · 全链检查表</h3><div class="card-sub">M1 必须实际执行一次，不只是点击按钮</div></div><span class="pill ${allDone ? 'ok' : 'warn'}"><i></i>${allDone ? '已完成' : '待完成'}</span></div><div class="card-body">
        <ul class="backup-check">${steps.map((s, i) => `<li class="${s.done ? '' : 'off'}">${icon(s.done ? 'check' : 'clock')}<div><b>${i + 1}. ${esc(s.t)}</b><div class="small muted">${esc(s.d)}</div></div></li>`).join('')}</ul>
        <div class="warn-banner gray mt12" style="margin-bottom:10px">${icon('info')}<div>M1 验证已有密文（通知渠道密钥 / S3 凭据等）；从 M2a 起追加验证历史 AI 会话解密与终端录像回放。</div></div>
        <div class="row"><button class="btn primary" onclick="completeDrill()">${allDone ? '演练已完成' : '模拟完成恢复演练（演示）'}</button><button class="btn" onclick="toast('演练应在隔离环境进行：重装 → 解密导入备份 → 恢复 SQLite + VM → 校验审计链 → Agent 重握手 → 历史密文可读。','info','操作规程')">查看操作规程</button></div>
      </div></div>
    </div>
    <div class="section-head"><h2>备份记录</h2><p>平台自身（M1）+ 业务数据（M2b，规划预览）。校验和、加密状态与失败原因均留痕。</p></div>
    <div class="table-wrap"><table class="table"><thead><tr><th>备份 ID</th><th>类型</th><th>目标</th><th>大小</th><th>时间</th><th>状态</th><th>校验和</th><th>操作</th></tr></thead><tbody>${DATA.backups.map(b => { const planned = b.type.includes('业务备份'); return `<tr><td><div class="strong mono">${esc(b.id)}</div><div class="sub">${esc(b.includes)}</div></td><td>${esc(b.type)}${planned ? ' <span class="ph m2b">M2b 规划</span>' : ''}</td><td>${esc(b.target)}</td><td>${esc(b.size)}</td><td>${esc(b.time)}</td><td>${b.status === 'success' ? pill('成功', 'ok', true) : planned ? pill('失败 · 示例', 'crit', true) : pill('失败', 'crit', true)}</td><td class="mono small">${esc(b.checksum)}</td><td><div class="actions">${planned ? `<button class="btn xs" onclick="planningToast('业务数据备份')">规划演示</button>` : b.status === 'success' ? `<button class="btn xs" onclick="verifyBackupChecksum('${b.id}')">校验</button>` : `<button class="btn xs" onclick="retryBackup('${b.id}')">重试</button>`}</div></td></tr>`; }).join('')}</tbody></table></div>
    <div class="grid g2 mt16" style="align-items:start">
      <div class="card" style="border-style:dashed;background:linear-gradient(180deg,#fff,#fbfcfe)"><div class="card-head"><div class="feat-ic amber" style="width:34px;height:34px">${icon('database')}</div><div><h3 class="card-title">业务数据备份与恢复 <span class="ph m2b">M2b · 规划</span></h3><div class="card-sub">路径 tar / MySQL / PostgreSQL dump → 本地或 S3 兼容；恢复到新目录</div></div></div><div class="card-body" style="padding-top:8px"><div class="row mb12"><span class="tag">保留份数 / 天数</span><span class="tag">失败重试 2 次 + 告警</span><span class="tag">恢复到新目录（禁止覆盖原路径）</span><span class="tag">凭据加密、不经命令行明文</span></div><p class="small muted" style="line-height:1.7;margin:0 0 10px">备份上传由控制端执行；helper 只生成本地备份文件与校验和（不联网）。恢复为 L3 动作：填写原因 + 二次确认，M3 可在生产环境启用双人确认。</p><div class="row"><button class="btn" onclick="planningToast('业务数据备份')">新建备份策略（M2b 规划）</button><button class="btn" onclick="planningToast('恢复到新目录')">恢复向导预览（M2b 规划）</button></div></div></div>
      <div class="note-card"><h4>${icon('shield')} 备份安全底线</h4><p>① 备份包必须包含恢复所需的 CA 与主密钥材料；② 备份加密密钥与备份包分开存放（否则加密没有意义）；③ 恢复演练使用隔离环境，避免覆盖生产数据目录；④ S3 endpoint 等出站目标同样经过 SSRF 守卫与管理员显式配置。</p></div>
    </div>`;
}

/* ------------------------------ Security baseline (M3) ------------------------------ */
function renderSecurity() {
  const score = 72;
  return head('安全基线 · 补丁与漏洞（只读）', 'M3 规划：对主机做只读安全基线与待更新包摘要，给出评分与建议；可由管理员显式导入外部扫描器结果。不自动修复、不自动打补丁、不自动封禁。', 'M3', 'P-SEC-01 / P-SEC-02 / P-SEC-03 · M3 · 规划预览', `<span class="demo-flag" title="M3 规划页，未上线">规划预览 · 不会修复</span>`)
  + `<div class="warn-banner gray">${icon('info')}<div><b>M3 规划页（未上线）：</b>以下为只读检查的界面预览与模拟结果；页面不提供“一键修复”按钮。真正的修复仍需人工评估并通过受控动作 / 变更流程完成。WAF、EDR、防篡改、漏洞扫描引擎明确不做。</div></div>
  <div class="grid g4 mb16">
    <div class="kpi"><div class="kpi-ic amber">${icon('shield')}</div><div><div class="kpi-label">只读基线评分（web-01）</div><div class="kpi-val">${score}<small> / 100</small></div><div class="kpi-note">仅建议，不自动修复</div></div></div>
    <div class="kpi"><div class="kpi-ic green">${icon('lock')}</div><div><div class="kpi-label">SSH / 防火墙</div><div class="kpi-val" style="font-size:18px">2 / 2 通过</div><div class="kpi-note">root 登录禁用 · 密码登录禁用 · ufw 启用</div></div></div>
    <div class="kpi"><div class="kpi-ic amber">${icon('alert')}</div><div><div class="kpi-label">待复核项</div><div class="kpi-val">2</div><div class="kpi-note">sudoers NOPASSWD · 3 个安全更新</div></div></div>
    <div class="kpi"><div class="kpi-ic slate">${icon('file')}</div><div><div class="kpi-label">外部扫描报告</div><div class="kpi-val" style="font-size:18px">只读导入</div><div class="kpi-note">M3：手动上传 JSON/CSV 或对接现有扫描器</div></div></div>
  </div>
  <div class="grid g2" style="align-items:start">
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('shield')} 基线检查项 · web-01</h3><div class="card-sub">全部只读采集；管理员可查看原始只读证据</div></div><span class="ph m3" style="margin-left:auto">M3 · 规划</span></div><div class="card-body" style="padding-top:4px"><div class="mini-list">
      ${[['SSH：root 登录禁用、密码登录禁用、端口非默认', '通过', 'ok'], ['防火墙：ufw 启用，默认拒绝入站；仅放行 22/80/443', '通过', 'ok'], ['sudoers：发现 1 条 NOPASSWD 规则（/usr/bin/systemctl）', '建议复核', 'warn'], ['SUID 文件：较基线新增 0 个', '通过', 'ok'], ['开放端口：22 / 80 / 443 / 8443（8443 仅内网）', '符合预期', 'ok'], ['系统更新：3 个安全更新待安装（openssl / nginx / curl）', '待评估', 'warn']].map(r => `<div class="mini-row"><span class="signal ${r[2] === 'ok' ? 'good' : 'mid'}"><i></i></span><div><div class="m-title">${esc(r[0])}</div><div class="m-sub">只读检查 · 结果写入时间线</div></div><span class="tag ${r[2] === 'ok' ? 'green' : 'amber'}" style="margin-left:auto">${esc(r[1])}</span></div>`).join('')}
    </div></div></div>
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('file')} 待更新包摘要（只读）</h3><div class="card-sub">只展示可读查询结果，不自动升级</div></div><span class="ph m3" style="margin-left:auto">M3 · 规划</span></div><div class="card-body"><div class="table-wrap inside"><table class="table" style="min-width:0"><thead><tr><th>包</th><th>当前版本</th><th>可用更新</th><th>类型</th></tr></thead><tbody>
      <tr><td class="strong">openssl</td><td class="mono small">3.0.13-0ubuntu0.4</td><td class="mono small">3.0.13-0ubuntu0.5</td><td>${pill('安全', 'crit')}</td></tr>
      <tr><td class="strong">nginx</td><td class="mono small">1.24.0-2ubuntu7.2</td><td class="mono small">1.24.0-2ubuntu7.3</td><td>${pill('安全', 'crit')}</td></tr>
      <tr><td class="strong">curl</td><td class="mono small">8.5.0-2ubuntu10.2</td><td class="mono small">8.5.0-2ubuntu10.3</td><td>${pill('安全', 'crit')}</td></tr>
      <tr><td class="strong">vim</td><td class="mono small">9.1.0016-1ubuntu7.2</td><td class="mono small">9.1.0016-1ubuntu7.3</td><td><span class="tag">普通更新</span></td></tr>
    </tbody></table></div><div class="row mt12"><button class="btn" disabled>生成升级建议（M3 之后）</button><span class="small muted">不自动修复 · 不自动打补丁</span></div></div></div>
  </div>
  <div class="note-grid mt16">
    <div class="note-card"><h4>${icon('x')} 不做的东西</h4><p>WAF、EDR、防篡改、病毒查杀、自动封禁 IP、自动打补丁、自动修复。项目定位是受控运维台，不做主机安全全套产品。</p></div>
    <div class="note-card"><h4>${icon('users')} 与云安全中心 / 宝塔的差别</h4><p>云安全中心与宝塔企业版提供更完整的主机安全能力矩阵。我们的安全页仅提供只读检查与建议，用于日常运维风险提示，不替代专业安全产品。</p></div>
    <div class="note-card"><h4>${icon('lock')} 只读采集边界</h4><p>基线采集通过 helper 的固定只读检查方法；新增检查项需安全评审与负向测试，不允许变成任意文件读取或命令执行通道。</p></div>
  </div>`;
}

/* ------------------------------ IAM ------------------------------ */
function iamUsers() {
  if (!state.iamUsers) state.iamUsers = [
    { name: '张工', role: '管理员', scope: '全部主机', twofa: '强制 · 已绑定', status: '启用', last: '今天 13:05', color: '张' },
    { name: '李工', role: '运维', scope: '生产 · 数据 / 应用', twofa: '强制 · 已绑定', status: '启用', last: '今天 11:42', color: '李' },
    { name: '王工', role: '只读', scope: '全部主机（不可读原始日志）', twofa: '可选 · 已绑定', status: '启用', last: '今天 09:12', color: '王' },
    { name: 'break-glass', role: '应急管理员（离线凭据）', scope: '全部主机', twofa: '离线封存', status: '未启用', last: '—', color: '!' }
  ];
  return state.iamUsers;
}
function iamTokens() {
  if (!state.iamTokens) state.iamTokens = [
    { id: 'tok-01', name: 'grafana-readonly', scopes: 'hosts:read, metrics:read, alerts:read', expires: '30 天后过期', created: '2026-12-01', status: '有效', prefix: 'mmr_pat_7f3a…' },
    { id: 'tok-02', name: 'ci-smoke-check', scopes: 'hosts:read, actions:read, runbooks.read（无写）', expires: '90 天后过期', created: '2026-12-20', status: '有效', prefix: 'mmr_pat_c9d2…' }
  ];
  return state.iamTokens;
}
function openInviteUser() {
  openModal(`<div class="modal" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>添加用户（演示）</h3><div class="m-sub">P-IAM-01 · M1 · 写权限账号必须绑定 TOTP</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body"><div class="field"><label>姓名 / 用户名</label><input class="input" id="newUserName" placeholder="例如：赵工"></div><div class="grid g2"><div class="field"><label>角色</label><select class="input" id="newUserRole"><option>运维</option><option>只读</option><option>管理员</option></select></div><div class="field"><label>主机范围</label><select class="input" id="newUserScope"><option>全部主机</option><option>生产分组</option><option>生产 · 数据</option></select></div></div><div class="risk-banner info">${icon('lock')}<div>用户首次登录会被强制设置强密码并绑定 TOTP；运维 / 管理员未绑定 TOTP 前无法进入业务页面。角色与范围变更会写审计。</div></div></div><div class="modal-foot"><button class="btn" onclick="closeModal()">取消</button><button class="btn primary" onclick="saveInviteUser()">创建用户（演示）</button></div></div>`);
}
function saveInviteUser() {
  const name = ($('#newUserName').value || '').trim() || '新用户';
  const role = $('#newUserRole').value; const scope = $('#newUserScope').value;
  iamUsers().push({ name, role, scope, twofa: role === '只读' ? '可选 · 待绑定' : '强制 · 待绑定', status: '待首次登录', last: '—', color: name.slice(0, 1) });
  logAudit({ action: 'USER_CREATE', target: `${name} · ${role} · ${scope}` });
  closeModal(); toast(`已创建用户「${esc(name)}」（${role}），首次登录将强制改密与绑定 TOTP（演示）。`, 'success', '用户已创建'); render();
}
function revokeToken(id) {
  const t = iamTokens().find(x => x.id === id); if (!t) return;
  t.status = '已吊销';
  logAudit({ action: 'TOKEN_REVOKE', target: `API Token ${t.name} (${t.prefix})` });
  toast(`Token「${esc(t.name)}」已吊销，立即生效（演示）。`, 'info'); render();
}
function openTokenModal() {
  openModal(`<div class="modal" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>创建 API Token（演示）</h3><div class="m-sub">P-IAM-03 · M2a · scope 白名单 + 短过期</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body"><div class="field"><label>名称</label><input class="input" id="tkName" placeholder="例如：monitoring-bot"></div><div class="field"><label>作用域（白名单）</label><select class="input" id="tkScope"><option>只读：hosts:read, metrics:read, alerts:read</option><option>只读 + 告警写：alerts:read, alerts:write（低风险）</option><option>审计只读：audit:read</option></select></div><div class="field"><label>有效期</label><select class="input" id="tkExp"><option>30 天</option><option>90 天（最长）</option><option>7 天</option></select></div><div class="risk-banner info">${icon('shield')}<div>Token 不能授予终端、批量、恢复、用户管理等高风险作用域；写 Token 也无法通过 TOTP，因此只允许低风险结构化动作。Token 明文仅在创建时显示一次。</div></div></div><div class="modal-foot"><button class="btn" onclick="closeModal()">取消</button><button class="btn primary" onclick="saveTokenDemo()">创建 Token（演示）</button></div></div>`);
}
function saveTokenDemo() {
  const name = ($('#tkName').value || '').trim() || 'demo-token';
  const scopes = $('#tkScope').value; const exp = $('#tkExp').value;
  const raw = 'mmr_pat_' + simpleHash(name + Date.now());
  iamTokens().unshift({ id: 'tok-' + (iamTokens().length + 1), name, scopes, expires: exp + '后过期', created: '今天', status: '有效（明文仅显示一次）', prefix: raw.slice(0, 18) + '…' });
  logAudit({ action: 'TOKEN_CREATE', target: `API Token ${name} · ${scopes}` });
  closeModal(); toast(`Token「${esc(name)}」已创建，明文：${raw}（仅显示一次，请立即保存；演示值不可用于真实系统）。`, 'success', 'Token 已创建', 'API Token'); render();
}
function renderIam() {
  const users = iamUsers(), tokens = iamTokens();
  return head('用户与权限', '本地账号 + 三角色 RBAC；写权限 / 终端账号强制 TOTP（无关闭开关）；M2a 支持主机 / 分组范围与受控 API Token；M3 才规划 OIDC / Passkey 与自定义角色。', 'M1', 'P-IAM-01 / P-IAM-02 / P-IAM-03', `<button class="btn sm" onclick="openInviteUser()">${icon('plus')} 添加用户</button>`)
  + `<div class="grid g4 mb16">
      <div class="kpi"><div class="kpi-ic violet">${icon('lock')}</div><div><div class="kpi-label">强制 TOTP</div><div class="kpi-val" style="font-size:18px">写权限账号必选</div><div class="kpi-note">管理员 / 运维无关闭开关；提供恢复码</div></div></div>
      <div class="kpi"><div class="kpi-ic blue">${icon('users')}</div><div><div class="kpi-label">角色</div><div class="kpi-val">3<small> 内置角色</small></div><div class="kpi-note">管理员 / 运维 / 只读；M3 自定义角色</div></div></div>
      <div class="kpi"><div class="kpi-ic amber">${icon('key')}</div><div><div class="kpi-label">应急管理员</div><div class="kpi-val" style="font-size:18px">离线 break-glass</div><div class="kpi-note">启用需原因并全渠道告警，事后轮换</div></div></div>
      <div class="kpi"><div class="kpi-ic slate">${icon('shield')}</div><div><div class="kpi-label">会话策略</div><div class="kpi-val" style="font-size:18px">30 分钟空闲</div><div class="kpi-note">绝对 12 小时 · 登录失败 5 次锁定 5 分钟</div></div></div>
    </div>
    <div class="split">
      <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('users')} 用户</h3><div class="card-sub">角色 / 主机范围 / TOTP 状态</div></div><span class="small muted">${users.length} 个账号</span></div><div class="card-body" style="padding-top:4px"><div class="table-wrap inside" style="border:0;box-shadow:none"><table class="table" style="min-width:640px"><thead><tr><th>用户</th><th>角色</th><th>主机范围</th><th>TOTP</th><th>状态 / 最近登录</th><th>操作</th></tr></thead><tbody>${users.map((u, i) => `<tr><td><div class="row" style="flex-wrap:nowrap"><div class="avatar" style="${u.role.includes('应急') ? 'background:linear-gradient(135deg,#f59e0b,#b45309)' : ''}">${esc(u.color)}</div><div><div class="strong">${esc(u.name)}</div><div class="sub">${i === 0 ? '演示账号 · 当前登录' : '本地账号'}</div></div></div></td><td><span class="tag ${u.role === '管理员' ? 'blue' : u.role === '运维' ? 'green' : 'amber'}">${esc(u.role)}</span></td><td class="small">${esc(u.scope)}</td><td><span class="tag ${u.twofa.includes('强制') || u.twofa.includes('封存') ? 'green' : 'amber'}">${esc(u.twofa)}</span></td><td>${u.status === '启用' ? pill('启用', 'ok', true) : pill(u.status, 'neutral', true)}<div class="sub">${esc(u.last)}</div></td><td><button class="btn xs" onclick="toast('演示：不可查看用户密码或 TOTP secret；管理员只能重置与强制重新绑定。','info')">重置 2FA</button></td></tr>`).join('')}</tbody></table></div></div></div>
      <div class="stack"><div class="card"><div class="card-head"><div><h3 class="card-title">${icon('shield')} 角色能力速览</h3><div class="card-sub">不存在任何可绕过动作白名单 / 确认 / 审计的角色</div></div></div><div class="card-body" style="padding-top:4px"><div class="mini-list">
        <div class="mini-row" style="align-items:flex-start"><span class="tag blue" style="margin-top:2px">管理员</span><div><div class="m-title">全部管理能力</div><div class="m-sub">用户 / 角色 / 系统设置 / 主机接入与能力 / 备份恢复 / 审计导出 · 强制 TOTP</div></div></div>
        <div class="mini-row" style="align-items:flex-start"><span class="tag green" style="margin-top:2px">运维</span><div><div class="m-title">按主机范围执行</div><div class="m-sub">查看指标/日志（logs.read）/ 确认与静默告警 / L2 受控动作（需能力与范围）/ Web SSH（如授权）· 强制 TOTP</div></div></div>
        <div class="mini-row" style="align-items:flex-start"><span class="tag amber" style="margin-top:2px">只读</span><div><div class="m-title">只读视图</div><div class="m-sub">总览 / 主机 / 指标 / 告警 / 证书；默认不可读原始日志；可安全使用 AI（继承范围）</div></div></div>
      </div></div></div>
      <div class="note-card"><h4>${icon('key')} 应急与治理</h4><p>break-glass 管理员凭据仅离线保存；启用需填写原因并触发全渠道告警，事后必须禁用并轮换。API 写 Token 不能通过 TOTP，因此不授予终端 / 批量 / 恢复 / 用户管理 scope；建议全部设置短过期并可即时吊销。</p></div></div>
    </div>
    <div class="section-head"><h2>API Token <span class="ph m2a" style="margin-left:6px">M2a · 演示</span></h2><p>限作用域、短过期、可吊销；明文只在创建时显示一次。</p><div class="right-tools"><button class="btn sm primary" onclick="openTokenModal()">${icon('plus', 'ic-sm')} 创建 Token（演示）</button></div></div>
    <div class="table-wrap"><table class="table"><thead><tr><th>名称</th><th>Token 前缀</th><th>作用域</th><th>有效期</th><th>状态</th><th>操作</th></tr></thead><tbody>${tokens.map(t => `<tr><td class="strong">${esc(t.name)}</td><td class="mono small">${esc(t.prefix)}</td><td class="small">${esc(t.scopes)}</td><td>${esc(t.expires)}</td><td>${t.status === '有效' || t.status.startsWith('有效') ? pill('有效', 'ok', true) : pill('已吊销', 'neutral', true)}</td><td><button class="btn xs ${t.status === '有效' || t.status.startsWith('有效') ? 'danger' : ''}" ${t.status === '已吊销' ? 'disabled' : ''} onclick="revokeToken('${t.id}')">吊销</button></td></tr>`).join('')}</tbody></table></div>
    <div class="warn-banner gray mt16">${icon('info')}<div><b>M3 规划：</b>OIDC（Keycloak / Authentik 等）、Passkey 无密码登录、自定义角色；当前不提供。M1 仅本地账号 + 三角色 + 强制 TOTP + break-glass 预案。</div></div>`;
}

/* ------------------------------ Audit ------------------------------ */
function setAuditTab(k) { state.auditTab = k; render(); }
function auditVerifyResultHtml() {
  const v = state.auditVerify; if (!v) return '';
  if (v.ok) return `<div class="warn-banner blue" style="margin-bottom:12px;background:#ecfdf5;border-color:#a7f3d0;color:#065f46">${icon('shield')}<div><b>校验通过（tamper-evident）：</b>${esc(v.msg)}</div></div>`;
  return `<div class="warn-banner red" style="margin-bottom:12px">${icon('alert')}<div><b>校验失败：</b>${esc(v.msg)} <span class="small">（可发现篡改，不等同于绝对防篡改；生产环境请同时外发每日头哈希锚点。）</span></div></div>`;
}
function verifyAudit() {
  const chronological = state.audit.slice().reverse();
  let expectedPrev = 'genesis'; let fail = null;
  for (const ev of chronological) {
    const computed = simpleHash(expectedPrev + JSON.stringify([ev.time, ev.actor, ev.action, ev.target, ev.result]));
    if (ev.hash !== computed) { fail = ev; break; }
    expectedPrev = ev.hash;
  }
  if (fail) {
    state.auditVerify = { ok: false, msg: `从 seq ${fail.seq}（${fail.time} · ${fail.action}）起哈希不匹配，链在此断裂。已定位到被修改的记录：${fail.target}。`, seq: fail.seq };
    logAudit({ action: 'AUDIT_VERIFY', target: 'hash-chain 校验', result: '失败（检测到篡改）' });
    toast(`审计链校验失败：seq ${fail.seq} 起不匹配。`, 'error', '发现篡改');
  } else {
    state.auditVerify = { ok: true, msg: `已校验 ${state.audit.length} 条记录，hash-chain 连续；最新头哈希 ${state.audit[0].hash.slice(0, 16)}…；每日锚点文件与头哈希一致。` };
    logAudit({ action: 'AUDIT_VERIFY', target: 'hash-chain 校验', result: '通过' });
    toast('审计链校验通过（演示）：所有记录哈希连续，锚点一致。', 'success', '校验通过');
  }
  render();
}
function tamperAudit() {
  const chronological = state.audit.slice().reverse();
  const target = chronological.find(e => e.seq === 105) || chronological[Math.min(5, chronological.length - 1)];
  target.result = '成功（已被篡改）';
  state.tamperedSeq = target.seq; state.auditVerify = null; state.auditTamperedBackup = true;
  toast(`已模拟篡改 seq ${target.seq} 的 result 字段（未更新 hash）。点击「校验审计链」验证能否发现。`, 'warn', '演示：模拟篡改');
  render();
}
function untamperAudit() {
  initAuditChain(); state.tamperedSeq = null; state.auditVerify = null;
  toast('已恢复初始演示审计记录（新增的演示记录也会被重置）。', 'info'); render();
}
function replayDemo(id) {
  openModal(`<div class="modal wide" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>终端录像回放 · ${esc(id)}</h3><div class="m-sub">P-AUD-03 · 只读回放 · 回放行为已记审计 · 页面标注“未做命令过滤”</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body"><div class="warn-banner" style="margin-bottom:12px">${icon('alert')}<div><b>未做命令过滤：</b>录像完整记录使用者在真实 OS 用户权限下的输入与输出；不要将终端误认为结构化受控动作。</div></div><div class="terminal"><div class="term-bar"><span class="term-dots"><i></i><i></i><i></i></span><span>回放 ${esc(id)} · ops@web-01 · 04:32</span><span class="rec" style="background:rgba(59,130,246,.16);color:#93c5fd">REPLAY ×1</span></div><div class="term-body"><span class="td"># 2026-12-31 09:40:12 UTC · 用户 张工 · 原因：排查磁盘写入失败</span>\n<span class="tp">ops@web-01:~$</span> df -h\nFilesystem      Size  Used Avail Use% Mounted on\n/dev/vda1        80G   71G  4.8G  91% /\n<span class="tp">ops@web-01:~$</span> systemctl status nginx --no-pager\n● nginx.service - A high performance web server\n     Active: active (running)\n<span class="tp">ops@web-01:~$</span> tail -n 20 /var/log/nginx/error.log\n2026/12/31 12:48:02 [crit] write() failed (28: No space left on device)\n<span class="td"># 录像结束 · 09:44:44 UTC · 输入/输出流 1.2 MB · 加密存储</span></div></div></div><div class="modal-foot"><span class="left-note">${icon('lock', 'ic-sm')} 回放/下载需审计权限，且再次写入审计</span><button class="btn" onclick="closeModal()">关闭</button></div></div>`);
  logAudit({ action: 'RECORDING_REPLAY', target: `${id} · 终端录像回放` });
}
function renderAudit() {
  const tab = state.auditTab || 'op';
  const tabs = [['op', '操作审计', state.audit.length], ['login', '登录审计 <span class="ph m2a">M2a</span>', DATA.loginAudit.length], ['ai', 'AI 交互审计 <span class="ph m2a">M2a</span>', DATA.aiAudit.length], ['rec', '终端录像 <span class="ph m2a">M2a</span>', DATA.recordings.length]];
  let body = '';
  if (tab === 'op') {
    body = auditVerifyResultHtml() + `<div class="row mb12"><button class="btn primary" onclick="verifyAudit()">${icon('shield')} 校验审计链</button>${state.tamperedSeq ? `<button class="btn" onclick="untamperAudit()">${icon('refresh')} 恢复演示数据</button><span class="tag amber">演示：已篡改 seq ${state.tamperedSeq}</span>` : `<button class="btn danger" onclick="tamperAudit()">${icon('alert')} 模拟篡改一条审计（看校验效果）</button>`}<button class="btn" onclick="toast('演示：导出 JSONL/CSV 需 audit.export 权限，导出本身也记审计。','info')">${icon('download')} 导出（演示）</button><div class="spacer"></div><span class="small muted">${icon('lock', 'ic-sm')} 只追加 · UI 无改删接口 · 每日锚点 2026-12-31: ${state.audit[0].hash.slice(0, 12)}…</span></div>`
    + `<div class="table-wrap"><table class="table"><thead><tr><th>seq</th><th>时间</th><th>操作人（类型）</th><th>动作</th><th>目标 / 结果</th><th>级别</th><th>Job</th><th>来源 IP</th><th>链哈希（存储值）</th></tr></thead><tbody>${state.audit.map(ev => `<tr style="${ev.seq === state.tamperedSeq ? 'background:#fef2f2' : ''}"><td class="mono small">${ev.seq}${ev.seq === state.tamperedSeq ? ' <span class="tag amber">已篡改</span>' : ''}</td><td class="mono small nowrap">${esc(ev.time)}</td><td><div class="strong">${esc(ev.actor)}</div><div class="sub">${esc(ev.actorType)}</div></td><td><span class="tag">${esc(ev.action)}</span></td><td><div>${esc(ev.target)}</div><div class="sub">${ev.result === '成功' ? '<span class="signal good"><i></i>成功</span>' : ev.result.includes('拒绝') || ev.result.includes('失败') || ev.result.includes('篡改') ? `<span class="signal bad"><i></i>${esc(ev.result)}</span>` : esc(ev.result)}</div></td><td class="small">${esc(ev.level)}</td><td class="mono small">${esc(ev.job)}</td><td class="mono small">${esc(ev.ip)}</td><td class="mono small">${esc(ev.hash.slice(0, 12))}…</td></tr>`).join('')}</tbody></table></div>`;
  } else if (tab === 'login') {
    body = `<div class="warn-banner blue">${icon('info')}<div>登录成功/失败、2FA 结果与会话管理均写入审计。M2a 增加登录异常提醒（新 IP / 短时多次失败）——只提醒，不自动封禁。</div></div><div class="table-wrap"><table class="table"><thead><tr><th>时间</th><th>账号</th><th>来源 IP</th><th>结果</th><th>认证方式</th><th>详情</th></tr></thead><tbody>${DATA.loginAudit.map(l => `<tr><td class="mono small">${esc(l.time)}</td><td class="strong">${esc(l.user)}</td><td class="mono small">${esc(l.ip)}</td><td>${l.result === '成功' ? pill('成功', 'ok', true) : pill('拒绝', 'crit', true)}</td><td>${esc(l.method)}</td><td class="small muted">${esc(l.detail)}</td></tr>`).join('')}</tbody></table></div>`;
  } else if (tab === 'ai') {
    body = `<div class="warn-banner violet" style="background:#f5f3ff;border-color:#ddd6fe;color:#5b21b6">${icon('bot')}<div><b>AI 交互审计：</b>记录用户发起的 AI 请求、工具名与参数摘要、模型、token 与估算成本；不默认保存原始未脱敏上下文。AI 生成内容与模型回答<b>不作为审计证据</b>，最终执行记录以 /actions 的审计为准。</div></div><div class="table-wrap"><table class="table"><thead><tr><th>时间</th><th>用户</th><th>模型</th><th>工具调用</th><th>tokens</th><th>估算成本</th><th>场景 / 备注</th></tr></thead><tbody>${DATA.aiAudit.map(a => `<tr><td class="mono small">${esc(a.time)}</td><td class="strong">${esc(a.user)}</td><td>${esc(a.model)}</td><td class="mono small">${esc(a.tool)}</td><td class="mono">${esc(a.tokens)}</td><td>${esc(a.cost)}</td><td class="small muted">${esc(a.note)}</td></tr>`).join('')}</tbody></table></div>`;
  } else {
    body = `<div class="warn-banner">${icon('terminal')}<div><b>终端录像（M2a）：</b>完整记录输入输出流与时间戳，加密存储，默认保留 30 天；回放或下载本身也写审计。录像页面显著标注<b>“未做命令过滤”</b>，不要将其当作受控动作通道。</div></div><div class="table-wrap"><table class="table"><thead><tr><th>会话</th><th>用户</th><th>主机</th><th>开始</th><th>时长</th><th>大小</th><th>访问原因</th><th>操作</th></tr></thead><tbody>${DATA.recordings.map(r => `<tr><td class="mono strong">${esc(r.id)}</td><td>${esc(r.user)}</td><td>${esc(r.host)}</td><td>${esc(r.start)}</td><td class="mono">${esc(r.dur)}</td><td>${esc(r.size)}</td><td class="small">${esc(r.reason)}</td><td><button class="btn xs" onclick="replayDemo('${r.id}')">${icon('play', 'ic-sm')} 回放（演示）</button></td></tr>`).join('')}</tbody></table></div>`;
  }
  return head('审计中心', 'hash-chain 只追加审计：M1 操作审计 + M2a 扩展（登录 / AI 交互 / 终端录像）。tamper-evident（可发现篡改），不是绝对防篡改；每日头哈希锚点本地归档并可选外发；到期清理前先归档并生成续链锚点（base_hash）。保留默认 180 天（可配 30–365）。', 'M1', 'P-AUD-01（M1）；P-AUD-02/03/04（M2a）', `<button class="btn sm" onclick="toast('保留策略：审计 180 天 · 录像 30 天 · AI 会话 90 天；清理前先归档并生成续链锚点（02 §7.2）。','info')">${icon('clock')} 保留策略</button>`)
  + `<div class="tabs">${tabs.map(([k, l, c]) => `<button class="tab ${tab === k ? 'active' : ''}" onclick="setAuditTab('${k}')">${l}<span class="count">${c}</span></button>`).join('')}</div>`
  + body;
}

/* ------------------------------ Self-monitoring ------------------------------ */
function renderSelfmon() {
  const metrics = [['micromgr_ingest_points_total{result="ok"}', '4.61M / 天', [32, 36, 41, 39, 44, 42, 47, 45, 49, 46, 51, 48], '#2563eb'], ['micromgr_vm_query_duration_seconds p95', '128 ms', [180, 150, 142, 135, 158, 129, 122, 131, 119, 124, 128, 127], '#0891b2'], ['micromgr_agents_connected', '5 / 5', [5, 5, 5, 5, 4, 4, 5, 5, 5, 5, 5, 5], '#10b981'], ['micromgr_jobs_active', '1', [0, 1, 2, 1, 1, 0, 0, 1, 1, 1, 1, 1], '#d97706']];
  return head('平台自监控', '监控系统自己也要被监控：Agent 在线数、任务积压、SQLite / VM 磁盘、最近备份、CA 到期与自监控指标。监控系统自己挂掉没人知道，就缺了一半。', 'M1', 'P-DASH-02', `<button class="btn sm" onclick="toast('自监控指标已刷新（演示）：/metrics 暴露 Prometheus 格式。','info')">${icon('refresh')} 刷新指标</button>`)
  + `<div class="grid g4 mb16">
      <div class="kpi"><div class="kpi-ic blue">${icon('server')}</div><div><div class="kpi-label">Agent 连接</div><div class="kpi-val">5<small> / 6 在线</small></div><div class="kpi-note">1 待批准 · 0 已批准离线 · 1 主机离线（db-01）</div></div></div>
      <div class="kpi"><div class="kpi-ic green">${icon('cpu')}</div><div><div class="kpi-label">控制端 Go 进程 RSS（示意）</div><div class="kpi-val">318<small> MB</small></div><div class="kpi-note">120 台档目标 ≤2GB（不含 VM / PostgreSQL）· GOMEMLIMIT 1–2GiB</div></div></div>
      <div class="kpi"><div class="kpi-ic amber">${icon('archive')}</div><div><div class="kpi-label">VM 数据目录磁盘</div><div class="kpi-val">62<small>%</small></div><div class="kpi-note">保留 30d · 预计日增 0.1–0.3GB · 余量告警 &lt; 20%</div></div></div>
      <div class="kpi"><div class="kpi-ic slate">${icon('clock')}</div><div><div class="kpi-label">最近成功备份</div><div class="kpi-val" style="font-size:19px">今天 10:05</div><div class="kpi-note">186 MB · 超期未成功将触发告警</div></div></div>
    </div>
    <div class="grid g2" style="align-items:start">
      <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('activity')} 关键自监控指标</h3><div class="card-sub">Prometheus 文本格式（/metrics）· 仅内网抓取 · 演示值</div></div></div><div class="card-body"><div class="grid g2">${metrics.map(m => `<div class="diag-card" style="padding:11px 12px"><div class="small muted mono" style="font-size:10.5px;word-break:break-all">${esc(m[0])}</div><div class="row between mt8"><div><b class="mono" style="font-size:16px">${esc(m[1])}</b></div><div style="width:120px">${sparkline(m[2], m[3], 34)}</div></div></div>`).join('')}</div>
        <div class="state-grid mt12" style="grid-template-columns:repeat(2,minmax(0,1fr))"><div class="state-item"><span>${icon('check')}</span><div><b>任务队列</b><small>1 个执行中 · 0 积压 · 最长等待 0s</small></div></div><div class="state-item"><span>${icon('check')}</span><div><b>SQLite WAL</b><small>audit 1.8MB · jobs 0.4MB · 正常</small></div></div><div class="state-item"><span>${icon('check')}</span><div><b>通知渠道</b><small>飞书 / 邮件 / Webhook 最近发送成功</small></div></div><div class="state-item warn"><span>${icon('clock')}</span><div><b>CA 证书到期</b><small>2027-03-01（60 天）· 提前 30 天提醒</small></div></div></div>
      </div></div>
      <div class="stack">
        <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('refresh')} 平台升级 <span class="ph m2a">M2a</span></h3><div class="card-sub">备份 → 验签 → 迁移 → 健康检查；失败自动回滚</div></div></div><div class="card-body"><div class="mini-list" style="margin-bottom:12px"><div class="mini-row"><span class="tag">1</span><div class="m-title">自动完整备份（SQLite + VM + 密钥）</div></div><div class="mini-row"><span class="tag">2</span><div class="m-title">校验发布包 Ed25519 签名与 SHA-256</div></div><div class="mini-row"><span class="tag">3</span><div class="m-title">只向前 schema migration（失败停止）</div></div><div class="mini-row"><span class="tag">4</span><div class="m-title">/readyz + 冒烟（DB / VM / gRPC）</div></div><div class="mini-row"><span class="tag">5</span><div class="m-title">失败回滚到旧版本并恢复升级前备份</div></div></div><div class="row"><button class="btn primary" onclick="checkUpdateDemo()">${icon('refresh', 'ic-sm')} 检查更新（演示）</button><span class="small muted">当前：v1.0.0-demo</span></div></div></div>
        <div class="note-card"><h4>${icon('alert')} 自监控告警（系统内置，可调阈值）</h4><p>Agent 离线率 · 平台磁盘余量 &lt; 20% / &lt; 10% · 备份超期未成功 · 任务积压 &gt; 100 · 通知连续失败 · CA / 控制端证书 30 天内到期 · VM 写入失败。当前 0 条严重自监控告警（演示）。</p></div>
      </div>
    </div>`;
}
function checkUpdateDemo() {
  openModal(`<div class="modal narrow" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>检查更新</h3><div class="m-sub">P-SYS-03 · 手动触发，不自动升级</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body"><div class="ai-loading"><span class="spinner"></span><div><b>正在检查发布通道…</b><div class="small muted">仅演示，不会联网下载或安装任何内容</div></div></div></div><div class="modal-foot"><button class="btn primary" onclick="closeModal()">关闭</button></div></div>`);
  setTimeout(() => { if (!$('#modalRoot') || !$('#modalRoot').innerHTML) return; closeModal(); toast('当前已是最新版本 v1.0.0-demo；未发现可用更新。', 'info', '检查完成'); }, 1100);
}

/* ------------------------------ Timeline ------------------------------ */
function setTimelineFilter(k) { state.timelineFilter = k; render(); }
function runTimelineSummary() {
  state.timelineSummary = 'loading'; render();
  setTimeout(() => {
    state.timelineSummary = 'done';
    logAudit({ action: 'AI_TIMELINE_SUMMARY', target: '故障时间线摘要 · 12:00–13:20 · 只读' });
    if (state.view === 'timeline') render();
  }, 1400);
}
function renderTimeline() {
  const filters = [['all', '全部事件'], ['alert', '告警'], ['job', '动作 / 任务'], ['backup', '备份'], ['host', '主机 / Agent']];
  const items = DATA.timeline.filter(t => state.timelineFilter === 'all' || t.type === state.timelineFilter);
  const summaryHtml = state.timelineSummary === 'loading' ? `<div class="ai-panel mb16"><div class="ai-loading"><span class="spinner"></span><div><b>正在收集 12:00–13:20 的告警、指标与变更上下文…</b><div class="small muted">调用只读工具 query_alerts / get_recent_changes；不发送任何写请求</div></div></div></div>` : state.timelineSummary === 'done' ? `<div class="ai-panel mb16"><div class="ai-head">${icon('sparkles')} AI 故障摘要 <span class="ph m2a" style="margin-left:6px">M2a</span><span class="spacer"></span><button class="btn sm" onclick="runTimelineSummary()">重新生成</button></div><p style="margin:0 0 6px;font-weight:650;color:#1e3a8a;font-size:13px">12:41 起 web-01 出现日志写入失败，随后触发磁盘告警；db-01 在 12:58 离线是独立事件。</p><ul class="evidence-list"><li><b>web-01：</b>日志显示 “No space left on device”，12:48 磁盘使用率 91% 触发 A-2041（高置信）；12:52 内存 88% 触发 A-2038。</li><li><b>db-01：</b>12:53:42 gRPC 超时，12:58 被标记离线（A-2039）；与 web-01 磁盘无直接关联，需先确认主机/网络。</li><li><b>建议：</b>先对 web-01 执行已预检的「安全清理」并人工确认（预计释放 1.8 GB）；db-01 恢复链路后再查看 Agent 日志。</li></ul><div class="cite-row"><span class="cite">告警 A-2041 / A-2038 / A-2039</span><span class="cite">web-01 日志 12:41–12:48</span><span class="cite">最近变更 12:20–13:12</span></div><div class="ai-disclaimer">${icon('info', 'ic-sm')} AI 生成，仅供参考；不作为审计证据，也不会自动执行动作。</div></div>` : '';
  return head('变更与故障时间线', '按时间合并告警、动作、备份、主机上下线与登录异常，形成可复盘的事件线；既是审计入口，也是 AI 故障摘要的数据来源。', 'M2a', 'P-OPS-01 · M2a', `<button class="btn primary" onclick="runTimelineSummary()">${icon('sparkles')} AI 生成故障摘要</button>`)
  + `<div class="chips mb12">${filters.map(([k, l]) => `<button class="chip ${state.timelineFilter === k ? 'active' : ''}" onclick="setTimelineFilter('${k}')">${l}</button>`).join('')}<span class="chip" style="pointer-events:none;background:#f8fafc">时间窗：今天 09:00 – 13:20</span></div>`
  + summaryHtml
  + `<div class="card"><div class="card-body" style="padding:18px 20px 10px"><div class="timeline">${items.map(t => `<div class="tl-item"><div class="tl-time">${esc(t.time)}</div><div class="tl-axis"><div class="tl-dot ${t.kind}">${icon(t.icon)}</div></div><div class="tl-content"><div class="row between"><div><span class="tt">${esc(t.title)}</span> <span class="tag" style="margin-left:6px">${esc(t.type)}</span></div><span class="small muted mono">${esc(t.ref)}</span></div><div class="tm">${esc(t.desc)}</div></div></div>`).join('') || '<div class="muted">此类型下暂无事件</div>'}</div></div></div>
  <div class="footnote">${icon('info', 'ic-sm')} 时间线默认保留 90 天（可配）；只读查询；合并仅展示摘要，详情点击关联页面。登录异常与新 IP 提醒为 M2a 能力，当前演示未触发。</div>`;
}

Object.assign(VIEW_RENDERERS, { runbooks: renderRunbooks, batch: renderBatch, tasks: renderTasks, ssh: renderSsh, disk: renderDisk, backup: renderBackup, security: renderSecurity, iam: renderIam, audit: renderAudit, selfmon: renderSelfmon, timeline: renderTimeline });
