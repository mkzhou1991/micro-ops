Round 8（v1.0.1 增补终审；请简洁，只列必须修，≤900 字）。

用户反馈：Demo 缺少网络管理（端口管理、整流量运行图）与最新威胁告警。我们已增补，请用 read/grep（只读）核对以下改动是否自洽：

1. `docs/server-micromanagement/01-功能方案.md`（v1.0.1）：新增 F-NET-01~03、F-THREAT-01；页面 P-NET-01~03、P-THREAT-01~03；4.14/4.15、5.13/5.14、权限矩阵、验收、M2b +4–6 周；页面总数声称 70、M1 33（请实际数一下唯一 P- ID 与 M1 行数是否一致）。
2. `docs/server-micromanagement/02-技术实现方案.md`：helper 只读方法 NetworkPortsList / NetworkConnectionsSample / ThreatSignals；数据表 host_ports、port_baseline_events、threat_alerts、threat_intel_entries 等；REST /network/*、/ports/*、/threats/*；SSE 新事件；AI M2b 4 个只读工具（v1.0 仍 12 个）；威胁模型 2 行；M2b +4–6 周；指标附录。
3. `docs/server-micromanagement/03-商业化功能对比.md`：矩阵 A 新增第 22 行改写、26/27 行；页面级对照新增网络与威胁告警行。
4. `docs/server-micromanagement/README.md` 与 `demo/README.md`：22 个视图、42 张功能卡、20 行对比、70 页面、25 条决策等计数。
5. Demo：`docs/server-micromanagement/demo/src/app-network.js` 与已构建的 `demo/micromanagement-demo.html`；已用无头 Chrome 验证 22 视图、威胁同步/确认/误报、端口设为基线→关联威胁 acked 等交互，0 JS 异常。

重点检查：
- 计数/阶段/术语是否与 01/02 口径一致（尤其 38→42 卡、20→22 视图、64→70 页面、M2b 3–5→4–6 周、25 条决策、9 条假设）；
- 是否把“威胁告警/端口管理/封禁隔离”越界写成可自动执行或已上线（必须仍为只读告警、不自动封禁，封禁/隔离仅 M3 规划）；
- 有无与既有“不做 WAF/EDR/抓包/DPI/自动修复”冲突；
- 明显技术/安全遗漏。
只输出「结论 + 必须修（逐条：文件 + 定位 + 改成什么）」。不改文件。
