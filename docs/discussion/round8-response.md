# 结论：修后交付

计数已核对无误：01 §3.2 唯一 P- ID = 70、M1 行 = 33；Demo 42 卡 / 22 视图 / 20 行对比；04 = 9 假设 / 25 决策 / 9 待拍板；M2b +4–6 周四处一致。只读边界（不自动封禁/隔离/修复、不做 WAF/EDR/抓包/DPI、封禁仅 M3）在 01/02/03/Demo 中均守住了。必须修以下 6 项：

## 必须修

1. **01 §9.1 权限矩阵（AI Copilot 列）** vs **01 §6.3 / 02 §9.3**：矩阵中「查看/确认/标记误报威胁告警」写「○（M2b 暂不注册）」，「查看网络流量/端口/连接」写「○」，但 §6.3 与 02 §9.3 明确 M2b 注册 `query_threats`、`query_network`、`list_ports`、`query_top_talkers`。改成「◐（M2b 只读工具，受当前用户 RBAC ∩ 主机范围 ∩ `network.read`/`threats.read` 约束）」。
2. **demo/src/app-core.js:625（HTML:1392）商业化对比提示**：写「完整 25 项矩阵见 03 文档」，03 矩阵 A 现有 27 行 → 改成「完整 27 项矩阵」。
3. **demo/src/app-network.js 端口管理「暴露面判定」与 T-9004 证据（HTML:2660、1046）**：声称「平台会显示防火墙只读快照」「防火墙只读快照：当前未见针对 445 的来源限制规则」，但 01 §5.13 / 02 §6.4 M2b 只读采集仅 `/proc/net/*`、sock_diag、conntrack/ss，无防火墙规则读取（防火墙只读在 M3 安全基线）→ 删除该快照表述，改为「是否可达需人工核对防火墙（M3 安全基线只读查看）」。
4. **demo/src/app-network.js `syncThreatIntel()` 新增 T-9007**：以「DNS 查询日志（systemd-resolved）」为检测证据，但 01 §4.15 与 02 §6.4 `ThreatSignals()` 未定义 DNS 日志采集（仅 sshd 失败计数、关键目录 mtime+SHA-256、版本字符串）→ 在 01 §4.15/5.14 与 02 §6.4 补「DNS 查询日志只读计数（若可读）」，或将 T-9007 证据改为 conntrack 远端 IP 情报命中。
5. **02 §7.2 `host_ports` vs §8.2 `POST /ports/{id}/baseline`**：表主键为复合键 `(host_id, proto, bind_addr, port)`，REST 却用单字段 `{id}`（Demo 用 `PT-04`）→ 给 `host_ports` 增 `id TEXT UNIQUE` 并作主键（复合键仍建唯一索引），或把 REST 改为复合键路径。
6. **02 §5.5 API Token scope 白名单**：示例未含 01 §9.1 已授予的 `network.read` / `threats.read` → 补这两个只读 scope，并显式禁止 `threats.intel.sync`、`ports.baseline.manage`、`threats.manage`。

（另 01 §5.13「命中情报的远端地标红」为笔误，宜改「远端 IP 标红」。）
