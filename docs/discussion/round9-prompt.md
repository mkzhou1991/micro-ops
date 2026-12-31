Round 9（端口主机归属修正终审；只读不改文件；中文简洁，≤700 字，只列必须修）。

用户反馈 U-009：“网络端口不和主机绑在一块吗？” 已做如下修正，请用 read/grep 核对是否真正自洽、无遗漏：

1. `docs/server-micromanagement/01-功能方案.md`：F-NET-02、P-HOST-07、4.14、5.13、§9.1 权限、11.3 验收已改为——端口强制 `host_id NOT NULL`；容器端口映射到宿主与容器；主机基线按主机维护；主机详情「网络与端口」Tab 只显示本机；全局端口页是聚合视图、按主机筛选；设为基线校验端口属于该 host。请核对有无残留“端口游离于主机”的表述或页面规格矛盾。
2. `docs/server-micromanagement/02-技术实现方案.md`：`host_ports(host_id NOT NULL REFERENCES hosts(id))`、`port_baseline_events.host_id NOT NULL`；REST 改为 `GET /hosts/{host_id}/network/traffic`、`GET /hosts/{host_id}/ports`、`GET /hosts/{host_id}/network/top-talkers`、`POST /hosts/{host_id}/ports/{port_id}/baseline`（服务端校验端口属于路径 host），全局 `GET /ports?host_id=&filter=` 返回项必带 host_id；SSE `port.changed` 等负载带 host_id；AI `list_ports(host_id)` 必须指定主机；离线保留最后快照。请核对 DB / REST / SSE / AI 工具口径一致，有无旧的无 host 路径或自相矛盾。
3. `docs/server-micromanagement/03-商业化功能对比.md` 矩阵行 26 与页面级网络行、`04-决策与假设登记.md` 的 U-009 / D-024 / 变更记录。
4. Demo 源码 `docs/server-micromanagement/demo/src/app-network.js`、`app-ops.js`、`app-core.js`：`state.portHost`；`netTabPorts()` 按 host 过滤并新增“所属主机”下拉；主机表按钮 `openHost(host,'network')`；`hostTabNetwork(h)` 只显示该主机端口；`renderHostDetail` Tab 列表新增 network（M2b 徽标）；`openSetBaseline` 仍按端口 id 且只改基线/关联威胁 acked/写审计。已构建 `demo/micromanagement-demo.html`，无头 Chrome 验证 22 视图 0 异常；新增测试：docker-01 网络 Tab 仅 3 行（8080/9000/9100、不含 445）、全局按 web-01 筛选 3 行且不含 8080。`demo/README.md` 已改主机详情 8 个 Tab。请核对 Demo 是否有端口在主机 Tab/全局筛选/基线操作上仍串主机或数据不一致的明显 bug（例如离线主机、切换筛选、基线计数/note 与筛选联动）。
5. 计数应仍为：01 唯一 P-ID 70 / M1 33；Demo 功能卡 42、视图 22、对比 20 行；04 ASM 9 / D 25 / Q 9 / U 9；M2b +4–6 周。检查文档内是否还有旧计数或“7 个 Tab”等过期表述。

只输出：结论（可交付 / 修后交付）+ 必须修（逐条：文件 + 定位 + 改法）。不要复述已做对的内容。
