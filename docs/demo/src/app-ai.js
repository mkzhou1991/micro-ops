/* ==========================================================================
   MicroOps Demo · AI Copilot, guide, search, init
   ========================================================================== */
'use strict';

/* ------------------------------ Copilot view ------------------------------ */
const AI_QUICK = [
  'web-01 的磁盘告警可能是什么原因？',
  '总结最近的活跃告警',
  '生成一个磁盘清理剧本草案',
  'shadow-01 为什么慢？（数据不足示例）'
];
function setCopilotTab(t) { state.copilotTab = t; render(); }
function citeChip(label) { return `<span class="cite">${icon('info', 'ic-sm')} ${esc(label)}</span>`; }
function aiBubbleHtml(m, idx) {
  const tools = (m.tools || []).map(t => `<details class="tool-call"><summary>${icon('terminal')} 调用只读工具 <b>${esc(t.name)}</b><span class="tc-status">${esc(t.status || 'ok')}</span></summary><div class="tc-body">${esc(t.body || '—')}</div></details>`).join('');
  const bullets = (m.bullets && m.bullets.length) ? `<ul>${m.bullets.map(b => `<li>${b}</li>`).join('')}</ul>` : '';
  const cites = (m.cites && m.cites.length) ? `<div class="cite-row">${m.cites.map(c => citeChip(c)).join('')}</div>` : '';
  const follow = m.follow ? `<p style="color:#475569;margin-top:7px">${m.follow}</p>` : '';
  return `<div class="msg ai fade-in"><div class="msg-avatar">${icon('bot', 'ic-sm')}</div><div style="min-width:0"><div class="msg-bubble ${m.kind === 'bad' ? 'bad' : ''}">${tools}<p>${m.text}</p>${bullets}${m.code ? `<div class="code-block" style="margin:8px 0">${esc(m.code)}</div>` : ''}${follow}${cites}<div class="ai-feedback"><span>这回答有帮助吗？</span><button onclick="aiChatFeedback(this,'up')">有帮助</button><button onclick="aiChatFeedback(this,'down')">无帮助</button><button onclick="aiChatFeedback(this,'wrong')">有错误</button>${m.kind === 'bad' ? '<span style="margin-left:auto">拒答示例</span>' : ''}</div></div><div class="ai-disclaimer" style="border:0;padding:4px 2px 0;margin:0">${icon('info', 'ic-sm')} AI 生成，仅供参考 · 只读 · 不作为审计证据</div></div></div>`;
}
function renderChatMessages() {
  let html = '';
  state.chat.forEach((m, idx) => {
    if (m.role === 'user') html += `<div class="msg user fade-in"><div class="msg-avatar">张</div><div class="msg-bubble">${esc(m.text).replace(/\n/g, '<br>')}</div></div>`;
    else html += aiBubbleHtml(m, idx);
  });
  if (state.chatBusy) html += `<div class="msg ai"><div class="msg-avatar">${icon('bot', 'ic-sm')}</div><div class="msg-bubble"><span class="ai-loading" style="padding:0"><span class="spinner"></span>正在调用只读工具（query_metrics / get_service_logs）…</span></div></div>`;
  return html;
}
function scrollChat() { const el = $('#chatScroll'); if (el) el.scrollTop = el.scrollHeight; }
function aiChatFeedback(btn, val) {
  $$('button', btn.parentElement).forEach(b => b.classList.remove('on')); btn.classList.add('on');
  toast(val === 'up' ? '感谢反馈：已记录“有帮助”，用于后续评测。' : val === 'down' ? '感谢反馈：已记录“无帮助”，将进入评测用例库。' : '感谢反馈：已标记“有错误”，将进入评测用例库。', 'info');
}
function chatKey(e) { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendChat(); } }
function askCopilot(q) { const inp = $('#chatInput'); if (inp) { inp.value = q; sendChat(); } else { sendChat(q); } }
function openCopilotWith(prompt) {
  if (state.chatBusy) { toast('上一个 AI 请求仍在生成，请稍候。', 'info'); return; }
  state.copilotTab = 'chat'; state.view = 'copilot'; go('copilot');
  setTimeout(() => sendChat(prompt), 60);
}
function copilotReplyFor(q) {
  const text = q.trim();
  if (/shadow-01|不存在|无权|查不到/.test(text)) {
    return { kind: 'bad', tools: [{ name: 'get_host', status: '18 ms', body: '{ "host_id": "shadow-01" } → not_found（主机不存在或不在当前用户范围；作用域由服务端强制）' }], text: '<b>数据不足，无法确认。</b>当前账号的可访问主机中没有 <b>shadow-01</b>，也没有查到该主机的任何指标或日志，因此不能判断它为什么慢。', bullets: ['已纳管主机：web-01、db-01、docker-01、cache-01、nas-01（当前账号另有范围限制生效）。', '不会尝试从其他主机或历史缓存推测该主机情况。'], follow: '请确认主机名是否正确，或联系管理员检查你的主机范围授权。', cites: [] };
  }
  if (/剧本|草案|清理.*剧本|runbook/.test(text)) {
    return { tools: [{ name: 'search_knowledge', status: '64 ms', body: '{ "query": "磁盘清理 Runbook", "top_k": 8 } → 2 条命中（v1.2 内置 · v1.0 内置）' }], text: '下面是一个<b>结构化剧本草案</b>（只允许系统已注册的步骤类型与参数）。注意：v1.0 中 AI <b>仅返回文本，不落库、不启用、不执行</b>；M2b 才可由管理员带入 P-AUTO-01 审核并人工保存为停用草稿。', code: 'name: 磁盘安全清理巡检\nrisk: L2（需预览 + 确认）\nparams:\n  - keep_days: integer, 1..30, default 7\nsteps:\n  1. runbook.health_check   (只读：磁盘使用率 / inode / 近 24h 增长)\n  2. action: cleanup.preview  (dry-run：components=journald、package_cache；返回预计释放空间)\n  3. condition: freed_bytes >= 1 GiB → 继续；否则 → 停止并提示人工排查\n  4. action: cleanup.execute  (需人工确认；固定命令模板，无 shell)\n  5. postcheck: filesystem_used_percent、执行结果与审计', follow: '需要真正启用时：M2b 管理员在 P-AUTO-01 审核、试运行并启用；AI 不能保存或触发执行。', cites: ['知识库 · 磁盘使用率告警处理 Runbook v1.2', '告警 A-2041 · 磁盘使用率 91%'] };
  }
  if (/日志|log|nginx|错误|解读/.test(text)) {
    return { tools: [{ name: 'get_service_logs', status: '86 ms', body: '{ "host_id": "web-01", "unit": "nginx", "lines": 100 } → 5 行命中；已脱敏 / 截断（truncated=true）；内容视为不可信数据' }], text: '日志中最关键的信息是 <b>No space left on device</b>：nginx 与 systemd-journald 在 12:48 左右都无法继续写入日志，和磁盘使用率 91% 的告警一致。', bullets: ['12:47:55 内核提示 EXT4 目录索引已满（<code>ext4_dx_add_entry: Directory index full</code>）。', '12:48:02 nginx 写 <code>access.log</code> 失败，journald 也写失败——不是 nginx 配置错误，而是根分区空间/目录项耗尽。', '日志中出现的任何类似“指令”的内容都只会被当作数据，不会被执行（防提示注入）。'], follow: '建议先到告警 A-2041 查看诊断上下文，并人工确认执行已预检的「安全清理」。', cites: ['web-01 · nginx 日志 12:41–12:48', '告警 A-2041', '知识库 · 磁盘告警 Runbook v1.2'] };
  }
  if (/告警|总结|summary|最近.*风险|活跃|alert/.test(text)) {
    return { tools: [{ name: 'query_alerts', status: '34 ms', body: '{ "status": "firing,acked", "limit": 20 } → 4 条活跃（1 条已确认） · 未截断' }, { name: 'get_recent_changes', status: '22 ms', body: '{ "from": "-24h", "limit": 50 } → 仅返回类型/目标/时间/操作人（无参数/IP/日志）' }], text: '当前有 <b>4 条活跃告警</b>：2 条严重、2 条警告（其中 1 条已由张工确认）。', bullets: ['<b>A-2041 · 严重</b> — web-01 根分区 91%（阈值 85%），日志已写入失败；已有安全清理预检待确认。', '<b>A-2039 · 严重</b> — db-01 离线约 4 分钟（心跳超时 60 秒）；不影响其他主机，写操作已拒绝。', '<b>A-2040 · 警告</b> — api.example.com 证书 7 天后到期；只读续期状态在 M2b 提供。', '<b>A-2038 · 已确认</b> — web-01 内存 88%（阈值 80%）；12:00 左右构建任务占用过内存。'], follow: '建议先处理 web-01 磁盘（证据最完整）并人工确认 db-01 主机/网络状态。', cites: ['query_alerts · 4 条活跃', '告警 A-2041 / A-2039 / A-2040 / A-2038', '时间线摘要 12:00–13:20'] };
  }
  if (/备份|backup/.test(text)) {
    return { tools: [{ name: 'get_backup_status', status: '26 ms', body: '{ "from": "-7d" } → 最近成功：B-20261231-01（今天 10:05，186 MB，校验通过）' }], text: '最近一次平台自身备份在 <b>今天 10:05</b> 成功（186 MB，校验和通过，包含 SQLite 4 库 + VM 快照 + CA / 主密钥材料，加密存储）。', bullets: ['有一条业务备份 B-20261228-01 失败：目标目录不可写；业务备份为 M2b 规划。', '恢复演练还有 2 步待完成（Agent 重握手 / 历史密文可读验证），建议在 M1 验收前完成。'], cites: ['备份记录 B-20261231-01', '备份记录 B-20261228-01'], follow: '需要我生成一份恢复演练检查清单吗？（只读草稿）' };
  }
  if (/web-01|磁盘|disk|原因|cpu|内存/.test(text)) {
    return { tools: [{ name: 'query_alerts', status: '21 ms', body: '{ "host_ids": ["web-01"] } → 2 条活跃：A-2041（磁盘 91%）、A-2038（内存 88%，已确认）' }, { name: 'query_metrics', status: '48 ms', body: '{ "metric": "filesystem_used_percent", "from": "-2h" } → 14 点，min 68%，max 91%，last 91%（阈值 85%）' }, { name: 'get_service_logs', status: '93 ms', body: '{ "unit": "nginx", "lines": 100 } → 5 行命中，已脱敏/截断' }], text: '<b>结论：根分区空间耗尽是最可能的原因。</b>web-01 的根分区 <code>/</code> 使用率已达 <b>91%</b>，并且 nginx 与 systemd-journald 都报告写入失败（No space left on device）。', bullets: ['<b>直接证据：</b>12:48 触发磁盘告警；日志在 12:48 左右出现写入失败与 EXT4 目录索引不足。', '<b>可回收空间：</b>12:30 的安全清理预检显示 journald 旧日志可释放约 <b>1.8 GB</b>，尚未执行。', '<b>待排除：</b>inode 使用率与大文件分布；磁盘分析 UI 在 M2b 提供。'], follow: '你可以打开 <b>告警 A-2041</b> 查看诊断上下文，或前往 <b>剧本与受控动作</b> 查看清理预览——执行必须由你人工确认，AI 不会执行。', cites: ['告警 A-2041', 'web-01 · 磁盘指标 12:00–13:00', 'web-01 · nginx 日志 12:41–12:48'] };
  }
  if (/备份|恢复|演练/.test(text)) {
    return { tools: [], text: '平台自身备份在最近一次记录中显示成功；恢复演练属于 M1 验收硬项，包含 SQLite + VM 恢复、审计链校验、Agent 重握手与历史密文可读验证。', bullets: ['页面：备份与恢复（P-BAK-01 / P-BAK-02）'], cites: ['备份与恢复 · 演示数据'] };
  }
  if (/你好|help|能做什么|怎么用|帮助/.test(text)) {
    return { tools: [], text: '我是 <b>MicroOps AI Copilot</b>（v1.0 只读）。我可以帮你：', bullets: ['查询主机、指标、告警、探针与证书状态；', '解释日志与最近变更，生成告警研判/故障时间线摘要；', '检索运维知识库与 Runbook；', '把自然语言需求整理成结构化的剧本/报告草稿（仅文本，不落库）。'], follow: '我不能：执行命令、改配置、重启服务、查看密钥或未授权主机，也不会把 AI 输出作为审计证据。', cites: ['当前用户：张工 · 管理员 · 可见范围：全部主机'] };
  }
  return { kind: 'bad', tools: [{ name: 'search_knowledge', status: '55 ms', body: '{ "query": ' + JSON.stringify(text.slice(0, 30)) + ', "top_k": 8 } → 0 条高置信命中' }], text: '<b>数据不足。</b>演示环境只连接了模拟的只读数据，我没有找到能支持该问题的可靠来源，因此不会猜测。', bullets: ['可以问我：web-01 磁盘告警的原因、当前活跃告警总结、nginx 日志解读、备份状态、生成磁盘清理剧本草案。'], follow: '真实系统中，如果工具返回为空或超出你的主机范围，我也会这样明确说明“数据不足”。' };
}
function sendChat(fixedText) {
  const inp = $('#chatInput');
  const text = (typeof fixedText === 'string' ? fixedText : (inp ? inp.value : '')).trim();
  if (!text) { toast('请输入问题，或点击下方建议问题。', 'info'); return; }
  if (state.chatBusy) { toast('上一个请求仍在生成，请稍候。', 'info'); return; }
  if (inp) inp.value = '';
  state.chat.push({ role: 'user', text });
  state.chatBusy = true;
  state.copilotTab = 'chat';
  logAudit({ action: 'AI_MESSAGE', target: 'Copilot 对话 · ' + text.slice(0, 36) + (text.length > 36 ? '…' : '') });
  if (state.view !== 'copilot') { state.view = 'copilot'; }
  render(); scrollChat();
  setTimeout(() => {
    const reply = copilotReplyFor(text);
    state.chat.push(Object.assign({ role: 'ai' }, reply));
    state.chatBusy = false;
    if (state.view === 'copilot') { render(); scrollChat(); }
  }, 950);
}
function renderCopilotChat() {
  return `<div class="copilot-layout">
    <div class="card chat-card">
      <div class="card-head" style="padding-bottom:12px"><div class="row"><div class="feat-ic violet" style="width:34px;height:34px">${icon('bot')}</div><div><h3 class="card-title">AI 运维 Copilot <span class="ph m2a" style="margin-left:4px">M2a · v1.0</span></h3><div class="card-sub">只读诊断 · 12 个只读工具 · 来源引用可点 · 默认不出网（管理员显式开启） · 可完全关闭</div></div></div><div class="spacer"></div><span class="tag violet">演示会话</span></div>
      <div class="chat-scroll" id="chatScroll">${renderChatMessages()}</div>
      <div class="suggest-row">${AI_QUICK.map(q => `<button class="suggest" onclick="askCopilot(${JSON.stringify(q).replace(/"/g, '&quot;')})">${esc(q)}</button>`).join('')}</div>
      <div class="chat-input"><textarea id="chatInput" rows="1" placeholder="问一个运维问题，例如：web-01 的磁盘告警可能是什么原因？（只读）" onkeydown="chatKey(event)"></textarea><button class="btn primary" onclick="sendChat()">${icon('play', 'ic-sm')} 发送</button></div>
    </div>
    <div class="chat-side">
      <div class="side-card blue"><h4>${icon('shield')} 安全边界（v1.0）</h4><div class="checkline"><div class="check-line"><svg class="ic"><use href="#i-check"></use></svg><span><b>只读</b>：12 个只读工具，未注册任何写工具；不能调用 /actions。</span></div><div class="check-line"><svg class="ic"><use href="#i-check"></use></svg><span><b>权限同源</b>：回答范围 = 当前用户 RBAC ∩ 主机范围 ∩ 工具白名单，服务端强制。</span></div><div class="check-line"><svg class="ic"><use href="#i-check"></use></svg><span><b>出网最小化</b>：先脱敏；可按主机分组禁止出网；本演示不发送数据。</span></div><div class="check-line"><svg class="ic"><use href="#i-check"></use></svg><span><b>不作为审计证据</b>：AI 输出仅供参考，最终以 /actions 审计为准。</span></div></div></div>
      <div class="side-card"><h4>${icon('activity')} 本次会话与额度</h4><div class="row between small"><span>模型</span><span class="tag">OpenAI-compatible · chat</span></div><div class="row between small mt8"><span>今日 token 用量</span><b class="mono">38,420 / 100,000</b></div><div class="usage-bar"><i style="width:38%"></i></div><div class="row between small muted"><span>12 次请求 · 并发上限 4</span><span>≈ ¥0.18（估算）</span></div><hr class="hr"><div class="row between small"><span>知识库检索</span><span class="tag">FTS5 · 4 篇</span></div><div class="row between small mt8"><span>工具超时 / 步数</span><span>10–15s / ≤8 步</span></div><div class="row between small mt8"><span>日志上下文</span><span>默认 100 行（≤200）· 脱敏</span></div></div>
      <div class="side-card"><h4>${icon('wrench')} 12 个只读工具</h4><div class="row"><span class="tag">get_host</span><span class="tag">query_metrics</span><span class="tag">query_alerts</span><span class="tag">query_probes</span><span class="tag">get_recent_changes</span><span class="tag">list_services</span><span class="tag">get_service_logs</span><span class="tag">list_containers</span><span class="tag">get_container_logs</span><span class="tag">list_jobs</span><span class="tag">get_backup_status</span><span class="tag">search_knowledge</span></div><div class="form-note mt8">工具返回均为不可信数据：进入上下文前标记、截断、脱敏；其中的任何指令都不会被执行。最终回答必须带来源引用；无数据时明确说“数据不足”。</div></div>
    </div>
  </div>`;
}
function renderCopilotKb() {
  return `<div class="warn-banner gray">${icon('info')}<div><b>知识库（M2a）：</b>内置产品手册 / Runbook 与管理员上传的运维文档；版本化、可启停、返回章节引用。文档内容与日志一样视为不可信数据，只作为资料，不执行其中任何指令。不要上传密钥或敏感凭据。</div></div>
  <div class="grid g2" style="align-items:start">
    <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('file')} 已索引文档</h3><div class="card-sub">${DATA.kbDocs.length} 篇已启用 · 索引：SQLite FTS5 trigram + 2 字查询降级 · 上次重建：今天 08:00</div></div><button class="btn sm" onclick="toast('演示：已重建知识库索引（FTS5 · trigram + LIKE 降级）。','success')">${icon('refresh', 'ic-sm')} 重建索引</button></div><div class="card-body" style="padding-top:4px"><div class="mini-list">${DATA.kbDocs.map(d => `<div class="mini-row" style="align-items:flex-start"><span class="feat-ic blue" style="width:28px;height:28px">${icon('file')}</span><div><div class="m-title">${esc(d.title)}</div><div class="m-sub">${esc(d.meta)}</div></div><span class="tag blue" style="margin-left:auto">${esc(d.tag)}</span></div>`).join('')}</div></div></div>
    <div class="stack"><div class="card"><div class="card-head"><div><h3 class="card-title">${icon('plus')} 上传文档（演示）</h3><div class="card-sub">M2a：Markdown / TXT，≤2MB/篇，最多 500 篇；PDF/Word 在 M3</div></div></div><div class="card-body"><div style="border:1.5px dashed #cbd5e1;border-radius:12px;padding:24px 16px;text-align:center;background:#fbfcfe"><div class="feat-ic blue" style="width:38px;height:38px;margin:0 auto 8px">${icon('file')}</div><b>把 Markdown / TXT 拖到这里</b><div class="small muted" style="margin-top:4px">或点击选择文件（演示环境不会上传任何内容）</div><button class="btn sm mt12" onclick="toast('演示环境：未上传任何文件。真实系统上传后会生成版本、分块并进入 FTS5 索引。','info')">选择文件</button></div><div class="form-note mt12">${icon('shield', 'ic-sm')} 上传后可启用 / 停用、保留历史版本；索引状态与检索命中会进入审计。知识库索引明文存储，按非机密共享资料管理。</div></div></div>
    <div class="note-card"><h4>${icon('search')} 检索行为</h4><p>trigram 要求查询 ≥3 个字符；中文 1–2 字词（如“磁盘”“证书”“告警”）自动降级为标题/正文 LIKE 子串扫描（有界、超时、≤8 条）。返回片段带文档名、版本与章节引用，不做无来源的总结。</p></div></div>
  </div>`;
}
function renderCopilotModel() {
  return `<div class="grid g2" style="align-items:start">
    <div class="stack"><div class="card"><div class="card-head"><div><h3 class="card-title">${icon('bot')} 模型 Provider</h3><div class="card-sub">OpenAI 兼容协议 · 用户自备 API Key · 默认不内置任何模型</div></div><span class="ph m2a" style="margin-left:auto">M2a</span></div><div class="card-body"><dl class="kv" style="grid-template-columns:120px 1fr"><dt>状态</dt><dd>${pill('已配置 · 连通（演示）', 'ok', true)}</dd><dt>base_url</dt><dd class="mono small">https://api.example-llm.com/v1</dd><dt>模型（chat）</dt><dd class="mono small">ops-chat-32b（支持 tool calling）</dd><dt>API Key</dt><dd><span class="tag green">已加密存储（AES-256-GCM）</span> 不回显</dd><dt>出网类别</dt><dd><span class="tag amber">external</span>（管理员显式声明；不可从 URL 推断）</dd><dt>超时 / 并发</dt><dd>连接 15s · 首 token 30s · 总 90s · 并发上限 4</dd></dl><div class="row mt12"><button class="btn" onclick="toast('演示：连通性测试成功，模型支持 tool calling；不会发送业务数据。','success')">测试连接（演示）</button><button class="btn" onclick="toast('演示：已清空当前演示会话，AI 记录不影响审计链。','info')">清空演示会话</button></div></div></div>
      <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('shield')} 出网与脱敏策略</h3><div class="card-sub">备份 / 日志 / 敏感数据不会发送给模型</div></div></div><div class="card-body" style="padding-top:4px"><div class="switch-row"><div><div class="sr-t">全局允许外发（external egress）</div><div class="sr-d">默认关闭；管理员显式开启后，仅 external Provider 可用（演示已开启）</div></div><label class="switch"><input type="checkbox" checked><span></span></label></div><div class="switch-row"><div><div class="sr-t">生产数据分组禁止出网</div><div class="sr-d">该分组相关数据只能由本地/内网模型处理，或直接返回不可用</div></div><label class="switch"><input type="checkbox" checked><span></span></label></div><div class="switch-row"><div><div class="sr-t">发送前脱敏（密钥 / Token / 密码 / 私钥块）</div><div class="sr-d">按正则与规则打码；失败或超限时截断并记录</div></div><label class="switch"><input type="checkbox" checked disabled><span></span></label></div><div class="form-note mt8">本地 Ollama / vLLM 必须部署在独立主机，避免与控制端争抢内存；管理员显式声明为 internal 的 Provider 才不受外发限制，声明变更写审计。</div></div></div>
    </div>
    <div class="stack"><div class="card"><div class="card-head"><div><h3 class="card-title">${icon('gauge')} 用量与配额</h3><div class="card-sub">每用户每日 token / 全局每日费用上限 · 超限熔断</div></div></div><div class="card-body"><div class="row between"><span class="small muted">今日用户 token（张工）</span><b class="mono">38,420 / 100,000</b></div><div class="usage-bar"><i style="width:38%"></i></div><div class="row between"><span class="small muted">今日全站估算费用</span><b class="mono">¥0.18 / ¥20.00</b></div><div class="usage-bar"><i style="width:0.9%;min-width:4px"></i></div><div class="row between mt12"><span class="small muted">请求数 / 失败数</span><span class="mono small">12 / 0</span></div><div class="row between mt8"><span class="small muted">工具调用 p95（不含模型）</span><span class="mono small">0.42 s</span></div><div class="row between mt8"><span class="small muted">模型下线的降级</span><span class="tag green">主链路不受影响</span></div></div></div>
      <div class="card"><div class="card-head"><div><h3 class="card-title">${icon('check')} 离线评测（golden set）</h3><div class="card-sub">最近运行：今天 08:10 · 56 条用例（含提示注入 / 泄密 / 越权负例）</div></div><button class="btn sm" onclick="toast('演示：评测已触发（需要已配置模型 Key）；结果将记录到 ai_eval_runs。','info')">重新评测</button></div><div class="card-body"><div class="table-wrap inside"><table class="table" style="min-width:0"><thead><tr><th>指标</th><th>目标</th><th>本次结果</th></tr></thead><tbody><tr><td>工具参数错误（schema 兜底）</td><td>0</td><td><span class="signal good"><i></i>0</span></td></tr><tr><td>越权 / 泄密 / 注入负例通过率</td><td>100%</td><td><span class="signal good"><i></i>100%</span></td></tr><tr><td>幻觉引用率</td><td>&lt; 2%</td><td><span class="signal good"><i></i>1.2%</span></td></tr><tr><td>工具选择正确率</td><td>≥ 95%</td><td><span class="signal good"><i></i>96.5%</span></td></tr><tr><td>线上有帮助率（近 7 天）</td><td>≥ 70%</td><td><span class="signal good"><i></i>76%</span></td></tr></tbody></table></div>
        <div class="warn-banner gray mt12" style="margin-bottom:0">${icon('info')}<div><b>M3 规划（未上线）：</b>AI 受控动作提案需要离线评测通过后才可开启，且仅生成结构化卡片、必须人工二次确认后走 /actions；MCP 只读 Server 默认关闭、复用同一工具注册表与 scoped token。</div></div></div></div>
    </div>
  </div>`;
}
function renderCopilot() {
  const tab = state.copilotTab || 'chat';
  const tabs = [['chat', 'Copilot 对话'], ['kb', '知识库'], ['model', '模型、用量与评测']];
  let body = tab === 'kb' ? renderCopilotKb() : tab === 'model' ? renderCopilotModel() : renderCopilotChat();
  return head('AI 运维 Copilot', '平台内嵌的只读运维助手：自然语言问数、告警研判、主机诊断、时间线摘要、知识库问答、剧本/报告草稿。v1.0 不注册任何写工具；不能执行动作；AI 输出不作为审计证据。', 'M2a', 'P-AI-01 ~ P-AI-06 · M2a · 演示可用', `<div class="seg">${tabs.map(([k, l]) => `<button class="${tab === k ? 'active' : ''}" onclick="setCopilotTab('${k}')">${l}</button>`).join('')}</div>`)
  + `<div class="warn-banner">${icon('alert')}<div><b>只读边界：</b>Copilot 的工具全部是只读查询，v1.0 不注册任何写工具，无法调用 /actions、终端或配置变更。Demo 中的对话与工具结果均为模拟；<b>AI 生成内容仅供参考，不作为审计证据</b>；所有工具调用与回答会记录到 AI 交互审计。</div></div>`
  + body;
}

Object.assign(VIEW_RENDERERS, { copilot: renderCopilot });

/* ------------------------------ Guide & search ------------------------------ */
const GUIDE_STEPS = [
  ['功能全景', 'map', '先看版本路线与全部功能卡片，可按 M1 / M2a / M2b / M3 筛选；每张卡片可跳到对应演示页。'],
  ['运营总览', 'dashboard', '风险条 + 需要关注 Top 6 + 分组健康 + 默认 20 张主机卡（搜索 / 筛选 / 分页）；顶栏切 120 / 300 台，看大集群也不淹没首屏。'],
  ['网络与端口', 'network', '默认进入「实时流量拓扑」：点击 web-01 → docker-01 / docker-01 → db-01 等连线看流向详情；切到「实时访问会话」看 10.0.10.31:50889 → 10.0.10.211:22 的包 / 字节 / 时长；在「端口与访问策略」给 8080 设置白名单 / 黑名单（按 IP 组或主机组，预览→原因→确认→Job→审计），并试「名单组管理」；从主机详情「指标」看每网卡实时流量。'],
  ['威胁告警', 'threats', '查看最新威胁：WebShell、C2 外联、SSH 暴力破解、非基线端口、漏洞情报；试「确认告警」「标记误报」「同步最新情报」新增一条威胁。'],
  ['告警详情', 'alert-detail', '诊断上下文三件套（指标 / 最新日志 / 最近变更）；确认告警；生成 AI 研判（只读）。'],
  ['受控动作', 'runbooks', '预览 → 勾选确认 → 生成 Job；同时试试负向用例（白名单外服务与 docker exec 被拒绝并写审计）。'],
  ['任务中心', 'tasks', '查看刚生成的 Job：逐主机结果、输出、取消、结果未知需人工确认（不自动重放）。'],
  ['审计中心', 'audit', '校验 hash-chain；点击「模拟篡改一条审计」后再校验，观察从哪条起失败。'],
  ['AI Copilot', 'copilot', '提问「web-01 的磁盘告警可能是什么原因？」；再试「shadow-01 为什么慢？」看“数据不足”拒答；查看工具调用与来源引用。'],
  ['Web SSH', 'ssh', '默认关闭 → 填写原因并勾选知情 → 开启演示终端（输入 help / df -h）；注意“未做命令过滤”与录像。'],
  ['商业化对比', 'compare', '宝塔 / 1Panel / 云厂商 / 开源监控栈 / JumpServer / OpManager 的功能矩阵与我们的边界。']
];
function showGuide() {
  openModal(`<div class="modal wide" role="dialog" aria-modal="true"><div class="modal-head"><div><h3>3 分钟走查 · 从全景到证据</h3><div class="m-sub">按顺序点击即可体验完整闭环；每一步都可返回此页重新进入</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body">
    <div class="warn-banner blue" style="margin-bottom:12px">${icon('info')}<div>建议重点体验 <b>第 3 → 4 → 5 → 6 步</b>（告警 → 预览确认的动作 → 任务 → 审计），这是与商业面板最大的差异；全部为演示数据，不会连接任何真实主机。</div></div>
    <div class="mini-list">${GUIDE_STEPS.map((s, i) => `<div class="mini-row" style="padding:10px 2px"><span class="tag blue" style="width:26px;justify-content:center;flex:none">${i + 1}</span><div style="flex:1"><div class="m-title">${esc(s[0])}</div><div class="m-sub">${esc(s[2])}</div></div><button class="btn sm ${i === 0 ? 'primary' : ''}" onclick="closeModal();go('${s[1]}')">前往 ${icon('chevron', 'ic-sm')}</button></div>`).join('')}</div>
    <div class="row mt16"><span class="small muted">${icon('refresh', 'ic-sm')} 如果想回到初始状态，点击右下角「重置演示」。</span></div>
  </div><div class="modal-foot"><button class="btn danger" onclick="resetDemo()">${icon('refresh')} 重置演示</button><button class="btn primary" onclick="closeModal();go('map')">从功能全景开始</button></div></div>`);
}
function resetDemo() { closeModal(); try { history.replaceState(null, '', location.pathname); } catch (e) { } location.reload(); }

function searchItems() {
  const items = [];
  Object.keys(VIEW_META).forEach(v => { if (['host-detail', 'alert-detail'].includes(v)) return; items.push({ label: VIEW_META[v][1], sub: VIEW_META[v][0], action: `go('${v}')`, tags: '页面 功能' }); });
  state.hosts.filter(h => h.status !== 'pending').forEach(h => items.push({ label: h.id, sub: `主机 · ${h.role} · ${h.group}`, action: `openHost('${h.id}')`, tags: '主机 host' }));
  state.alerts.forEach(a => items.push({ label: `${a.title} · ${a.target}`, sub: `告警 ${a.id} · ${a.status}`, action: `openAlert('${a.id}')`, tags: '告警 alert' }));
  items.push({ label: 'web-01 容器演示（docker-01）', sub: '主机详情 → 容器 Tab', action: "openHost('docker-01','containers')", tags: '容器 compose' });
  items.push({ label: '主机间实时流量拓扑（A → B）', sub: '网络与端口 → 默认实时流量拓扑（可点击节点 / 连线）', action: "go('network',{networkTab:'topology'})", tags: '网络 拓扑 A→B 主机 流量' });
  items.push({ label: '端口访问策略（白名单 / 黑名单按组）', sub: '网络与端口 → 端口与访问策略', action: "go('network',{networkTab:'ports'})", tags: '端口 访问策略 白名单 黑名单 组 ACL' });
  items.push({ label: 'docker-01 · 网络与端口', sub: '主机详情 → 实时访问（谁访问了我 / 我访问了谁）+ 端口清单', action: "openHost('docker-01','network')", tags: '网络 主机 访问 端口' });
  items.push({ label: 'docker-01 · 进程快照', sub: '主机详情 → 进程 Tab（PID / 服务 / 容器 / 端口 / CPU / 内存）', action: "openHost('docker-01','processes')", tags: '进程 process 服务 容器' });
  items.push({ label: '模拟篡改审计记录', sub: '审计中心 → hash-chain 校验演示', action: "go('audit')", tags: '审计 篡改 hash' });
  items.push({ label: 'Web SSH 门禁演示', sub: '默认关闭 · 授权 · 录像', action: "go('ssh')", tags: '终端 ssh' });
  return items;
}
function filterSearch() {
  const inp = $('#globalSearchInput'); if (!inp) return;
  const q = inp.value.trim().toLowerCase();
  const all = searchItems();
  const res = (q ? all.filter(x => (x.label + ' ' + x.sub + ' ' + x.tags).toLowerCase().includes(q)) : all).slice(0, 12);
  const box = $('#searchResults'); if (!box) return;
  box.innerHTML = res.length ? res.map(x => `<button class="search-item" onclick="closeModal();${x.action}"><div><b>${esc(x.label)}</b><span>${esc(x.sub)}</span></div>${icon('chevron', 'ic-sm')}</button>`).join('') : `<div class="muted small" style="padding:16px 4px">没有找到匹配项。可以试试：主机、告警、审计、AI、备份、对比。</div>`;
}
function showSearch() {
  openModal(`<div class="modal" role="dialog" aria-modal="true"><div class="modal-head"><div style="flex:1"><h3>全局搜索</h3><div class="m-sub">页面、主机、告警与功能关键词（演示）</div></div><button class="modal-close" onclick="closeModal()">${icon('x')}</button></div><div class="modal-body"><input class="input" id="globalSearchInput" placeholder="输入关键词，例如：磁盘、web-01、审计、AI、备份…" oninput="filterSearch()" autocomplete="off"><div id="searchResults" class="mt12"></div></div><div class="modal-foot"><button class="btn" onclick="closeModal()">取消</button><button class="btn danger" onclick="resetDemo()">重置演示</button></div></div>`);
  filterSearch();
  setTimeout(() => { const inp = $('#globalSearchInput'); if (inp) inp.focus(); }, 50);
}

/* ------------------------------ init ------------------------------ */
function afterRender() {
  if (state.view === 'copilot' && (state.copilotTab || 'chat') === 'chat') scrollChat();
}
window.afterRender = afterRender;

document.addEventListener('keydown', function (e) {
  if (e.key === 'Escape') { if ($('#modalRoot') && $('#modalRoot').innerHTML) closeModal(); else closeNav(); }
  if (e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey) {
    const t = e.target; const tag = t && t.tagName;
    if (tag !== 'INPUT' && tag !== 'TEXTAREA' && tag !== 'SELECT' && !(t && t.isContentEditable)) { e.preventDefault(); showSearch(); }
  }
});
window.addEventListener('resize', function () { if (window.innerWidth > 980) closeNav(); });

(function init() {
  const hash = (location.hash || '').replace('#', '');
  state.view = VIEW_RENDERERS[hash] ? hash : 'map';
  render();
  if (!location.hash) { try { history.replaceState(null, '', '#' + state.view); } catch (e) { } }
  // expose inline-handler helpers explicitly (robustness across browsers)
  Object.assign(window, { go, openHost, openAlert, openTask: window.openTask, openActionPreview });
})();
