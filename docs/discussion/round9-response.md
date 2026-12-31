# 结论：修后交付

DB / REST / SSE / AI 工具 / 03 / 04 与计数（70 页面 / M1 33、42 卡 / 22 视图 / 20 行、9 假设 / 25 决策 / 9 问题 / U-009、M2b +4–6 周）均已自洽，端口强制归属主机在文档中无残留游离表述。必须修以下 5 项：

1. **01 §6.3 M2b 增补工具段**：`list_ports` 仍写「端口清单/暴露面/基线」，未注明必填 `host_id`，与 02 §9.3「`list_ports(host_id, ...)` 必须指定主机」不一致 → 改为「`list_ports(host_id, ...)`，必须指定主机并受主机范围约束」；`query_top_talkers` 同步标 `host_id`。
2. **02 §7.2 `threat_alerts.related_port`**：仍为无约束 `NULL`，未限定关联端口与告警同主机 → 改为 `related_port NULL REFERENCES host_ports(id)`，并注明服务端校验 `host_ports.host_id = threat_alerts.host_id`，防跨主机关联。
3. **demo/src/app-ops.js:76 `renderHosts()` 操作列**：只有「查看详情 / 日志」，**没有**声称的 `openHost(h.id,'network')` 快捷按钮 → 在非 pending 行补「网络」按钮（`openHost('${h.id}','network')`），或同步修正说明。
4. **demo/src/app-network.js:115 `netTabPorts()` 非基线 KPI note**：`hostScope === 'all'` 时硬编码「8080/TCP · 445/TCP · 已生成威胁告警」，设为基线后计数下降但文案不联动 → 由当前 `ports.filter(p => !p.baseline)` 动态生成端口列表，无则显示「当前范围无新增非基线端口」。
5. **demo/src/app-network.js:163 `confirmSetBaseline()`**：关联威胁过滤仅 `t.relatedPort === p.id && t.status === 'open'`，未校验 `t.hostId === p.host` → 补主机一致条件，与 REST `POST /hosts/{host_id}/ports/{port_id}/baseline` 的归属校验对齐。
