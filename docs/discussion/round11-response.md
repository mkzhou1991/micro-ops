# 结论：修后交付

拓扑去重/点击/暂停、每网卡归位、ACL 四模式与组校验、preview→confirm→Job→审计、离线拒绝、计数与旧文案均核对一致。必须修以下 3 项：

1. **02 §8.3 vs 附录 D（P-NET-02 行）SSE 事件名不一致**：§8.3 与附录 D P-HOST-07 用 `acl_changed|acl_drift`，附录 D P-NET-02 写 `port.acl_changed` → 统一为 `acl_changed`。

2. **02 §6.4 `PortAclApply` + 01 §4.14 + demo/src/app-network.js:420 `aclRulePreviewText()`：IPv6 可绕过端口白/黑名单**。专用表为 `inet` 族（同时处理 IPv4/IPv6），但白名单只生成 `ip saddr != { ... } ... drop`、黑名单只生成 `ip saddr { ... } ... drop`；对 IPv6 报文这两个表达式均不匹配，allowlist 形同虚设。→ 在 02 §6.4 明确 IPv6 处理（如 `meta nfproto ipv4 ip saddr != {...} drop` + 非 IPv4 来源一并 drop，或补充等价 `ip6 saddr` 规则），并在 demo 规则预览文本同步体现。

3. **demo/src/app-core.js:396 `portAcls` 中 PT-05 / PT-07 / PT-09**：这三条均为 `127.0.0.1` 回环监听端口，却设为 `local_only` 并写「回环监听，仅本机」，与 01 §4.14「127.0.0.1 仅回环端口无需额外策略」矛盾 → 改为 `mode: 'open'`（摘要自动显示「仅回环监听 · 无需附加策略」）。
