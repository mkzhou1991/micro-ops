# 服务器微管理平台 MicroOps · 项目文档

> **状态**：实施基线（v1.0.5，2026-12-31；U-014 拉模型；交付粒度到 Phase 0 / M1a / M1b / M2a / M2b b1/b2；目标规模 120–300 台；PostgreSQL 16 + VictoriaMetrics）｜**讨论方**：用户、lead、pi（本机 pi CLI，多轮讨论）
> **用途**：当前执行以 01、02、04、05 与 ADR-020 为准；02 已按 ADR-020 同步（v1.0.5）；03 仅归档内部参考，商业化对比页不实现。原“功能方案 + 技术实现方案”两份核心设计文档仍保留，实施顺序与门禁看 05。
>
> **▶ 可交互演示（仅原型）**：[打开 HTML 交互原型 Demo](./demo/micromanagement-demo.html)（单文件离线，数据全部模拟；含 22 个视图、商业化对比与 M3 规划预览，均不代表已实现、不进入产品导航/验收；说明见 [demo/README.md](./demo/README.md)）

---

## 1. 文档导航

| 文档 | 内容 | 用途 |
|---|---|---|
| [HTML 交互原型 Demo](./demo/micromanagement-demo.html) | 单文件离线原型：42 张功能卡、20 行商业化对比、22 个视图与 6/120/300 台模拟规模；所有数据/交互均为模拟，非交付范围 | 仅用于理解交互形态，不作为实现或验收证据 |
| [01-功能方案](./01-功能方案.md) | 定位、**71 个页面 ID** 与信息架构（含 M3 候选页）、核心页面规格、功能规则、AI Copilot 专章、权限矩阵、业务流程、v1.0.5 范围与验收 | **产品基线 ①**：范围与验收依据；阶段拆分看 05 |
| [02-技术实现方案](./02-技术实现方案.md) | 架构、技术选型、容量测算、数据模型、API/Agent、AI 与安全设计、压测与 WBS（v1.0.5，已按 ADR-020 同步 Agent 主动注册/Tunnel 拉取/无补发口径） | **架构基线 ②**：与 01/04/05/ADR-020 配套 |
| [03-商业化功能对比](./03-商业化功能对比.md) | 商业化功能与页面级对照（历史资料） | **仅归档内部参考，不再作为交付页；不实现，不进导航/验收** |
| [04-决策与假设登记](./04-决策与假设登记.md) | 用户已确认项、9 条假设、**34 条决策（D-001~D-034）**、待拍板问题、**14 条用户反馈（U-001~U-014）**、变更记录 | 变更与裁决追溯（U-014、D-032~D-034 为最新） |
| [05-阶段实施计划](./05-阶段实施计划.md) | Phase 0 → M1a → M1b → M2a → M2b b1/b2 的范围、页面/功能编号、依赖、DoD、证据与 GitHub 提交节点；M3/非目标不实施 | **执行计划与阶段门禁**：开发、测试、验收按此提交 |
| [ADR-020 Agent 拉模型](./adr/ADR-020-agent-pull.md) | Agent 主动注册、控制端经 Agent 出站长连接主动拉取、agent-proxy、无断线补发、PostgreSQL 16 + VictoriaMetrics 约束 | **架构裁决**：与 02 旧口径冲突时优先 |
| [discussion/](./discussion/round4-response.md) | 与 pi 的 Round 3 ~ Round 12 讨论实录（prompt + response）：方案收敛、终审、Demo 设计评审与终审、v1.0.1 网络/威胁增补终审、端口主机归属修正终审、实时访问与进程增补终审、A→B 拓扑与端口访问策略增补终审、v1.0.4 规模与总览终审 | 设计依据留档 |
| 历史版本 | [v0.1](../server-micromanagement-proposal-v0.1.md)、[v0.2](../server-micromanagement-proposal-v0.2.md)、[早期 pi 评审](../pi-discussion/round1-review.md) | 仅作历史参考；与新版冲突时以本目录 v1.0.5 及 ADR-020 为准 |

**阅读顺序**：本页 → 01 第 1–3 章（范围/页面）→ **05（阶段、页面/功能编号、DoD）** → **ADR-020（拉模型）** → 04（裁决记录）→ 02 相关章节按需；03 仅归档查阅。

---

## 2. 方案速览（TL;DR）

- **给谁用**：运维团队（不是给 AI Agent 用的工具层）；**120–300 台 Linux 规模**，单团队自托管、单控制端。
- **定位**：`告警 → 诊断上下文 → 受控处置 → 验证与恢复 → 审计` 的轻量服务器运维平台，内嵌**只读 AI 运维 Copilot**。
- **规模（U-013 确认）**：v1.0 生产目标 **120–300 台 Linux**（120 台入门 / 300 台上限，单控制端）。120 台 4C8G 起 / 8C16G 推荐；300 台 8C16G 起 / 16C32G 推荐（建议 PostgreSQL / VM 分机或独立卷）。**>300 台、多副本 / 高可用 / 多租户另行评审，不在本承诺内。**
- **版本路线（v1.0.5，阶段门禁与提交 tag 见 05）**：
  - `Phase 0`（约 2 周 / 2–3 PW，按 05 重估）：PostgreSQL 16 + 初始化/TOTP/RBAC + Agent 主动注册/批准 + agent-proxy 经出站长连接拉取入 VM + hash-chain 审计骨架 + 基础总览/主机页。
  - `M1a`（闭环可用）：完整 IAM、只读 helper/主机能力、主机概览/指标/日志/服务/容器/存储、总览与分页、审计校验/锚点。
  - `M1b`（运维闭环）：告警/通知、探针/证书、`/actions`+Job+3 内置剧本+受控 systemd/容器操作、平台备份+真实恢复演练、流量趋势、自监控、Kill Switch；**M1a+M1b 合计约 1 人 10–12 周 / 2 人 6–8 周（含 Phase 0）**。
  - `M2a = v1.0`（+5–7 周）：主机/分组范围权限、只读 Copilot（12 工具）、Web SSH 唯一受控终端例外、批量、API Token/OpenAPI、周期静默/聚合、登录审计/异常、时间线；**300 出站拉取目标 24h soak**；平台自升级后置 M3 候选不实施。
  - `M2b = v1.1`（+4–6 周，分 b1/b2）：**b1** 磁盘分析、业务路径备份/恢复新目录（本地）、Compose 只读/日志、证书续期状态、端口清单/基线、实时会话/A→B 拓扑、只读威胁+真实本地 IOC、4 个只读 AI 工具、全量服务只读；**b2** 进程快照+受保护 SIGTERM、端口 ACL（仅 drop、IP/主机组、4 模式、预览→原因→确认→Job→审计、nft 专用表、IPv4/6、原子替换/回滚、离线拒绝、真机矩阵）。
  - `M3`：**明确不实施**，仅保留未来候选（审批/双人确认/值班、SSO/Passkey、Compose 部署、反代 reload、文件浏览、定时任务/凭据、报表、基线/补丁只读、隔离/自动封禁、AI 提案、MCP、插件/CLI/HA）；后置项见 04 D-034。商业化对比页不实现，03 仅归档。
- **性能优先的推荐技术栈**：
  - 后端/Agent/helper：**Go**（模块化单体单二进制；Agent 拆非 root 核心 + root 最小 helper）。
  - 通信/采集（U-014 / ADR-020）：Agent 为每台服务器的监控客户端；先用一次性 Token+CSR **主动注册**（仅服务端认证 TLS），批准后发起并维持到控制端的**出站 mTLS Tunnel**；控制端内置 `agent-proxy` 参考 Prometheus 拉模型，仅经该 Tunnel 向已批准主机主动发起拉取并写入 VictoriaMetrics；Agent 不监听入站端口，控制端不主动拨入 Agent；**`online/offline` 以最近一次成功拉取判定**（默认离线超时 60s，可配 30–300s），`last_scrape_at/last_scrape_ok/last_scrape_error` 记录最近抓取尝试与失败原因（不另设“在线但采集失败”状态）；**无本地缓冲/断线补发**，正常网络不丢点，分区/停控制端期间指标缺口不补、恢复后从下一周期继续；浏览器 REST/JSON + SSE；Web SSH（M2a 唯一受控终端例外）为逻辑独立终端通道，复用同一 Tunnel/WebSocket，与 `/actions` 隔离。
  - 指标：**VictoriaMetrics 单节点（M1 起）**，保留 30 天（可配），不做自建降采样/双后端。
  - 控制面存储：**PostgreSQL 16（120–300 台生产档）**：`config` / `jobs` / `audit`(hash-chain) / `ai` schema，`pgx/v5`；Job 用 `FOR UPDATE SKIP LOCKED`；**不引入 Redis/MySQL/NATS/Kafka**，业务自备 MySQL/Redis 实例不属于控制面依赖；SQLite 四库仅保留给 ≤50 台轻量档 / 离线演示（ADR-018）。
  - 前端：**React + TypeScript + Vite**；TanStack Query/Table；uPlot（时序）+ ECharts（统计）；xterm.js（终端）。
  - AI：控制端内 **Go 薄编排层**（Tool Registry/Policy/审计/SSE）+ OpenAI 兼容 Provider；默认云端 API（BYOK、默认禁出网），本地 Ollama/vLLM 可选且独立部署；知识库 **PostgreSQL `pg_trgm` GIN**（轻量档 SQLite FTS5）；**v1.0 只读、无写工具**。
- **安全红线**：写/终端账号强制 TOTP；无通用 shell/raw command API/任意脚本上传/通用 Docker API；**唯一例外是 M2a Web SSH 受控交互终端**（默认关闭；账号 TOTP + `terminal.use` + 主机能力 `terminal` + 范围 + 原因 + 完整加密录像 + Kill Switch；逻辑独立终端通道，不属于 `/actions`，不供 AI/API Token 使用）；其余所有主机写操作经 `/actions` + 确认 + 审计；hash-chain 审计 + 每日锚点；备份含 CA/主密钥并用独立密钥加密；M1b 必须完成“重装→恢复→Agent 重新握手→历史密文可读”的真实恢复演练。
- **网络 / 访问 / 端口策略 / 进程 / 威胁红线**：网络流量趋势只用既有 M1 指标；端口清单 / 实时访问会话与拓扑 / 进程快照 / 威胁信号由 helper 只读采集；主网络页默认是**主机间 A→B 可点击实时流量拓扑**（节点 = 主机，边 = 实时速率 / 连接数，双端去重；外部对端仅在实时访问会话），2s 采样 conntrack / sock_diag / ss，**不做全流量抓包 / DPI / 载荷还原 / PCAP 存储**；短于采样间隔的连接可能漏采，精确建连时长属 M3 可选 eBPF 增强；每网卡实时流量表只在主机详情指标。**端口访问策略（M2b）**只允许人工按组配置：仅本机 / 白名单 / 黑名单 / 不限制，名单组为 IP 组（CIDR）或主机组（成员 IP 动态展开）；应用为 L2 受控动作 `port.acl.apply`（`ports.acl.manage` + 主机能力 `port.acl` + 原因 + 预览 + 确认 + Job + 审计），helper 只向 nftables 专用表 `inet micromgr_port_acl` 追加 drop 规则（lo 放行）；**不添加 accept、不放开现有防火墙、不改服务绑定、不接受任意 nft 脚本；失败回滚；离线拒绝**；查看现有防火墙全量规则仍是 M3 只读，**自动封禁 / 主机隔离仍为 M3 规划**。进程快照只读 `/proc`、**不读环境变量**、命令行脱敏；结束进程仅 SIGTERM、需原因+确认+审计，关键进程受保护；离线立即拒绝。端口管理“设为基线”只改基线并写审计、不改防火墙或访问策略；威胁告警只读 + 人工确认/误报（必填原因）+ 管理员同步（默认不联网、演示为模拟增量），**不自动封禁 / 不自动隔离 / 不自动修复，也不会自动修改防火墙**。
- **AI 红线**：v1.0 仅只读工具（12 个：`get_host`、`query_metrics`、`query_alerts`、`query_probes`、`get_recent_changes`、`list_services`、`get_service_logs`、`list_containers`、`get_container_logs`、`list_jobs`、`get_backup_status`、`search_knowledge`；M2b 增补 4 个只读工具 `query_network`、`list_ports`、`query_top_talkers`、`query_threats`，其中 `query_top_talkers` 仅返回 Top N 会话摘要且需 `network:flows:read` + 主机范围；M2b 不新增进程工具；仍不注册任何写工具）；权限 = 当前用户 RBAC ∩ 工具白名单；输出必须带引用；不足以“数据不足”回答；日志/知识库内容按不可信数据处理；AI 不直接触发动作（M3 才可能“提案 + 人工确认”，且先过离线评测）。

---

## 3. 性能目标速查（验收口径，详见 02 第 1.2 节）

| 项目 | 目标 |
|---|---|
| 采集/写入 | **正常网络下 120/300 台×40 序列×15s 拉取写入 24h 无丢点**（Phase 0 先验 120 链路；300 soak 在 M2a 前完成）；网络分区/控制端不可用期间产生指标缺口、恢复后下一周期继续，**不补历史**；控制端单批写入 VM p95 <200ms |
| 查询 | 120 台 7d/30d 聚合 p95 <1s；300 台 <1.5s（≤1500 点/序列，10 并发 query） |
| 告警 | 异常发生到通知 ≤30s；恢复通知不漏 |
| 资源 | 120 台 4C8G 起 / 8C16G 推荐；300 台 8C16G 起 / 16C32G 推荐（建议 PG / VM 分机或独立卷）；Agent <40MB；helper <20MB；PG / VM 内存按 02 预算 |
| 并发 | 300 Agent 出站长连接/拉取目标（agent-proxy 经出站通道主动拉取）；30 并发 Job 目标；20 SSE；10 终端（M2a） |
| **总览 / 列表** | `/dashboard/summary` p95 <300ms（300 台、10 并发）；主机分页 / 搜索 p95 <300ms；**总览固定：需要关注 ≤6 + 全部主机 ≤20 卡（分页 20/页）+ 分组摘要 ≤20 组 + 活跃告警预览 ≤5**；主机列表每页 20 行（最大 100）；DOM 主机卡 ≤26 张；120/300 台页面高度不随主机数增长 |
| 拓扑 / 端口策略（M2b） | A→B 拓扑在控制端内存 2s 聚合（全局流缓存上限 600k 条）；端口访问策略预览 p95 <300ms、helper 原子应用 <2s、失败回滚；只写 nftables 专用表 drop 规则 |
| 前端 | 首屏 <2s（局域网）；路由切换 <300ms；10k 点图表流畅；300 台不渲染全部主机 |
| 可用性 | 单控制端；RPO ≤24h（可配）、RTO ≤30 分钟；重启后状态恢复；不承诺 HA |
## 4. 实施顺序与提交门禁（详见 05）

1. **冻结口径**：以 01/02/04/05 + ADR-020 为准；02 已同步、03 仅归档、Demo 不计实现；04 剩余问题（Q-01/Q-03/Q-04/Q-07）不阻塞 Phase 0。
2. **Phase 0 真实纵切**：PostgreSQL 16 / pgx 迁移、初始化→强制 TOTP→登录/RBAC、Agent 主动注册/批准、agent-proxy 经出站长连接拉取入 VictoriaMetrics、hash-chain 审计骨架、基础总览/主机页；120 目标 loadgen 验证（仅性能夹具，不是产品数据）；完成后推送 tag `v0.0.1-phase0`。
3. **逐阶段提交**：M1a `v0.1.0-m1a` → M1b `v0.2.0-m1` → M2a `v1.0.0` → M2b b1 `v1.1.0-b1` → b2 `v1.1.0`；每阶段须 GitHub milestone/tag、PR 关联 F/P 编号、CI 全绿、真实环境证据（commit SHA、日期、命令、日志/截图/录像）；M3 不实施、无提交节点。

---

## 5. 需要你（用户）了解的两个解读

- **“his 管理”**：本方案按 **商业化 IT / 服务器运维管理产品** 理解并做对标页；若你指的是医院 HIS 业务系统管理，请告知，我们替换 03 的对比对象（01/02 主体基本不受影响）。
- **“Agent 功能”**：本方案同时覆盖两种理解——① 平台内嵌 **AI 运维 Copilot**（用户明确要的，主要落点，M2a 只读）；② 被管主机上的 **主机 Agent** 采集/受控执行能力（M1 起，01 第 7 章有矩阵）。
- **实施口径（U-014）**：主机 Agent 是每台服务器的监控客户端，agent-proxy 采用拉模型；Web SSH 是 M2a 唯一受控交互终端例外；商业化对比页不实现（03 归档）；M3 不实施；Demo 模拟数据不得充实现。

---

## 6. 讨论留档与工具说明

- pi 安装于本机 `C:\Users\zhouw\.pi\agent\bin\pi.cmd`（v1.12.0，不在系统 PATH，直接调用即可）。本轮采用 `pi -p` 非交互、只读工具模式（`read,grep,find,ls`）讨论，会话目录为 `docs/pi-discussion/sessions`；v1.0.4 终审为 Round 12；v1.0.5 为 U-014 用户/lead 直接裁决，未新增 pi 评审。
- 早期 v0.1/v0.2 的 Round 1/2 记录：`docs/pi-discussion/round1-review.md`、`round2-response.md`；方案 Round 3–5、Demo 设计评审 Round 6 与终审 Round 7、v1.0.1 网络/威胁 Round 8、端口主机归属 Round 9、实时访问与进程 Round 10、A→B 拓扑 / 端口策略 Round 11、规模与总览 Round 12 记录在本目录 `discussion/`。
- 通用化说明：所有对比资料来源与核对日期见 03 第 8 节；本方案不构成对第三方产品的采购建议或性能担保。

---

## 7. 文件清单

```text
docs/server-micromanagement/
├── README.md                        # 本页
├── 01-功能方案.md                    # 核心文档 ①
├── 02-技术实现方案.md                # 核心文档 ②
├── 03-商业化功能对比.md              # 仅归档内部参考（不实现/不交付）
├── 04-决策与假设登记.md              # 决策/假设/变更记录
├── 05-阶段实施计划.md                # 阶段范围/页面 ID/功能编号/DoD/GitHub 提交节点
├── adr/
│   └── ADR-020-agent-pull.md         # Agent 主动注册 + 控制端拉取（架构裁决）
├── demo/
│   ├── micromanagement-demo.html     # ★ 单文件离线 HTML 交互原型（直接双击打开）
│   ├── MicroOps-Demo.zip             # 打包版（Demo + README + 验证报告 + 关键截图）
│   ├── README.md                     # Demo 说明与 3 分钟走查（含 120/300 台规模验证口径）
│   ├── build.mjs / verify.mjs / mobile-check.mjs
│   ├── shots/                         # 页面截图（final-* 为干净版）
│   └── src/                          # Demo 源码（HTML 模板 / CSS / 5 个 JS 模块）
└── discussion/
    ├── round3-prompt.md
    ├── round3-response.md
    ├── round4-prompt.md
    ├── round4-response.md
    ├── round5-prompt.md
    ├── round5-response.md
    ├── round6-prompt.md
    ├── round6-response.md
    ├── round7-prompt.md
    ├── round7-response.md
    ├── round8-prompt.md
    ├── round8-response.md
    ├── round9-prompt.md
    ├── round9-response.md
    ├── round10-prompt.md
    ├── round10-response.md
    ├── round11-prompt.md
    ├── round11-response.md
    ├── round12-prompt.md
    └── round12-response.md
```

*上一版：[v0.2 收敛稿](../server-micromanagement-proposal-v0.2.md)（历史，已被本目录取代）。*
