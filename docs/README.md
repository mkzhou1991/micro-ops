# 服务器微管理平台 MicroOps · 项目文档

> **状态**：最终方案基线（v1.0.4，目标规模 120–300 台；总览聚合摘要 / 风险 Top 6 / 分组健康 / 默认 20 卡；PostgreSQL 16 生产档）｜**日期**：2026-12-31｜**讨论方**：用户、lead、pi（本机 pi CLI，多轮讨论）
> **用途**：作为后续项目开发的核心依据。两份核心文档：**功能方案** + **技术实现方案**。
>
> **▶ 可交互演示**：[打开 HTML 交互原型 Demo](./demo/micromanagement-demo.html)（单文件、离线打开、无外部依赖；**22 个视图 + 核心闭环交互**，顶栏可切换 **6 / 120 / 300 台**演示规模；总览为风险 Top 6 + 分组健康 + 默认 20 张主机卡（搜索 / 筛选 / 分页），主机列表每页 20 行；并含主机间 A→B 实时流量拓扑、实时访问会话、端口访问策略、主机进程 Tab 与最新威胁告警；说明见 [demo/README.md](./demo/README.md)）

---

## 1. 文档导航

| 文档 | 内容 | 用途 |
|---|---|---|
| [HTML 交互原型 Demo](./demo/micromanagement-demo.html) | 单文件离线页面：功能全景（42 张功能卡按 M1/M2a/M2b/M3 筛选）、商业化对比矩阵（20 行）、**22 个可切换视图**，顶栏 **6 / 120 / 300 台规模模拟**；总览动态风险条 + **关注 Top 6 + 分组健康 + 默认 20 卡搜索 / 筛选 / 分页**；主机列表服务端分页（20/页）；以及告警→预览确认→任务→审计、AI Copilot、Web SSH、批量执行、备份演练、**主机间 A→B 流量拓扑 / 实时访问会话 / 端口访问策略与名单组 / 进程 Tab / 每网卡实时流量 / 威胁告警**等可点击交互 | 直观看到“具体有哪些功能、用起来是什么样”；数据为模拟，不连接真实后端 |
| [01-功能方案](./01-功能方案.md) | 定位、**71 个页面 ID** 与信息架构、核心页面规格（含主机间流量拓扑、实时访问、端口访问策略、进程、网络与威胁告警）、14 个功能域规则、AI Copilot 专章、权限矩阵、业务流程、验收标准、里程碑 | **核心文档 ①**：产品/开发/测试的范围与验收依据 |
| [02-技术实现方案](./02-技术实现方案.md) | 架构、技术选型与 **19 条 ADR**、120–300 台性能与容量测算（**PostgreSQL 16 / VictoriaMetrics / Go / 前端 / AI**）、总览聚合摘要与分页 API、Agent+helper、数据模型、gRPC/REST/SSE 契约、AI 技术设计、安全架构、故障降级、部署、测试压测、WBS | **核心文档 ②**：工程实现与性能验收依据 |
| [03-商业化功能对比](./03-商业化功能对比.md) | 对照宝塔/1Panel/阿里云/腾讯云/华为云/开源监控栈/JumpServer/OpManager/Datadog/ServiceNow 的功能矩阵与页面级对照、可借鉴与明确不做清单 | 产品评审/立项/差异化参照（内部用） |
| [04-决策与假设登记](./04-决策与假设登记.md) | 用户已确认项、9 条假设、**31 条决策**、9 个待拍板问题、**13 条用户反馈**、变更记录、与 pi 讨论索引 | 变更管理与决策追溯 |
| [discussion/](./discussion/round4-response.md) | 与 pi 的 Round 3 ~ Round 12 讨论实录（prompt + response）：方案收敛、终审、Demo 设计评审与终审、v1.0.1 网络/威胁增补终审、端口主机归属修正终审、实时访问与进程增补终审、A→B 拓扑与端口访问策略增补终审、v1.0.4 规模与总览终审 | 设计依据留档 |
| 历史版本 | [v0.1](../server-micromanagement-proposal-v0.1.md)、[v0.2](../server-micromanagement-proposal-v0.2.md)、[早期 pi 评审](../pi-discussion/round1-review.md) | 仅作历史参考；与新版冲突时以本目录 v1.0.4 为准 |

**阅读顺序**：先看本页 → 01 第 1–3 章（范围/页面）→ 02 第 3–4 章（选型与性能）→ 01/02 相关章节按需 → 03 第 6 章（差异化）与第 7 章（结论）→ 04 确认待拍板项。

---

## 2. 方案速览（TL;DR）

- **给谁用**：运维团队（不是给 AI Agent 用的工具层）；**120–300 台 Linux 规模**，单团队自托管、单控制端。
- **定位**：`告警 → 诊断上下文 → 受控处置 → 验证与恢复 → 审计` 的轻量服务器运维平台，内嵌**只读 AI 运维 Copilot**。
- **规模（U-013 确认）**：v1.0 生产目标 **120–300 台 Linux**（120 台入门 / 300 台上限，单控制端）。120 台 4C8G 起 / 8C16G 推荐；300 台 8C16G 起 / 16C32G 推荐（建议 PostgreSQL / VM 分机或独立卷）。**>300 台、多副本 / 高可用 / 多租户另行评审，不在本承诺内。**
- **版本路线**：
  - `Phase 0`（**约 2 周 / 2–3 PW**）：gRPC+mTLS 骨架、**PostgreSQL 16 控制面 + VictoriaMetrics 120/300 台压测、总览聚合 / 分页原型**、helper 白名单骨架、AI 工具链假模型验证。
  - `M1`（可用版，含 Phase 0 **1 人 10–12 周 / 2 人 6–8 周**）：安全底座、**PostgreSQL 16 控制面**、主机+指标、**总览聚合摘要 / 关注 Top 6 / 分组健康 / 默认 20 卡分页主机列表**、**网络流量趋势与每网卡实时流量表**、告警/探针/证书、受控动作+任务中心+3 内置剧本、systemd/容器最小操作集、平台备份+真实恢复演练、平台自监控。
  - `M2a = v1.0`（**+5–7 周**）：**只读 AI Copilot**、Web SSH（默认关、录像）、批量执行、主机/分组范围权限、API Token/OpenAPI、平台自升级、周期静默/告警聚合、登录异常提醒；**300 台 24h soak 与总览 / 列表压测**。
  - `M2b = v1.1`（+4–6 周）：磁盘分析、业务备份与恢复到新目录、Compose 只读/日志聚合、自定义类型化剧本、证书续期状态、悬空镜像清理、**主机间 A→B 可点击实时流量拓扑 + 实时访问会话（源→目的、包/字节/时长、入站/出站/回环，2s 采样，不做载荷/DPI/PCAP）、端口访问策略（仅本机 / 白名单 / 黑名单；IP 组 + 主机组；`port.acl.apply` 受控动作只向 nftables 专用表叠加 drop，预览→原因→确认→Job→审计，不放宽现有防火墙 / 不改服务绑定；不自动封禁）、端口强制归属主机与暴露面基线、主机进程 Tab（/proc 快照、服务/容器/端口/实时会话关联、受控 SIGTERM + 审计）、只读威胁告警（情报/行为/暴露面，确认/误报/同步，不自动封禁/隔离/修复）**。每网卡实时流量表位于主机详情指标，不在主网络页重复。
  - `M3 = v1.x/v2.0`：审批/双人确认/值班升级、OIDC/Passkey、受控 Compose 部署、反代配置只读+reload、只读文件浏览、定时任务/凭据、报表、补丁/漏洞只读、AI 受控动作提案（严格前置）、MCP 只读 Server、插件/CLI、可选高可用。
- **性能优先的推荐技术栈**：
  - 后端/Agent/helper：**Go**（模块化单体单二进制；Agent 拆非 root 核心 + root 最小 helper）。
  - 通信：Agent↔控制端 **gRPC + Protobuf + mTLS 双向流**；浏览器 **REST/JSON + SSE**；终端 WebSocket（M2a）。
  - 指标：**VictoriaMetrics 单节点（M1 起）**，保留 30 天（可配），不做自建降采样/双后端。
  - 控制面存储：**PostgreSQL 16（120–300 台生产档）**：`config` / `jobs` / `audit`(hash-chain) / `ai` schema，`pgx/v5`；Job 用 `FOR UPDATE SKIP LOCKED`；**不引入 Redis/NATS/Kafka**；SQLite 四库仅保留给 ≤50 台轻量档 / 离线演示（ADR-018）。
  - 前端：**React + TypeScript + Vite**；TanStack Query/Table；uPlot（时序）+ ECharts（统计）；xterm.js（终端）。
  - AI：控制端内 **Go 薄编排层**（Tool Registry/Policy/审计/SSE）+ OpenAI 兼容 Provider；默认云端 API（BYOK、默认禁出网），本地 Ollama/vLLM 可选且独立部署；知识库 **PostgreSQL `pg_trgm` GIN**（轻量档 SQLite FTS5）；**v1.0 只读、无写工具**。
- **安全红线**：写/终端账号强制 TOTP；无通用 shell/raw command/任意脚本上传/通用 Docker API；所有写操作经 `/actions` + 确认 + 审计；hash-chain 审计 + 每日锚点；备份含 CA/主密钥并用独立密钥加密；M1 必须完成“重装→恢复→Agent 重握手→历史密文可读”的恢复演练。
- **网络 / 访问 / 端口策略 / 进程 / 威胁红线**：网络流量趋势只用既有 M1 指标；端口清单 / 实时访问会话与拓扑 / 进程快照 / 威胁信号由 helper 只读采集；主网络页默认是**主机间 A→B 可点击实时流量拓扑**（节点 = 主机，边 = 实时速率 / 连接数，双端去重；外部对端仅在实时访问会话），2s 采样 conntrack / sock_diag / ss，**不做全流量抓包 / DPI / 载荷还原 / PCAP 存储**；短于采样间隔的连接可能漏采，精确建连时长属 M3 可选 eBPF 增强；每网卡实时流量表只在主机详情指标。**端口访问策略（M2b）**只允许人工按组配置：仅本机 / 白名单 / 黑名单 / 不限制，名单组为 IP 组（CIDR）或主机组（成员 IP 动态展开）；应用为 L2 受控动作 `port.acl.apply`（`ports.acl.manage` + 主机能力 `port.acl` + 原因 + 预览 + 确认 + Job + 审计），helper 只向 nftables 专用表 `inet micromgr_port_acl` 追加 drop 规则（lo 放行）；**不添加 accept、不放开现有防火墙、不改服务绑定、不接受任意 nft 脚本；失败回滚；离线拒绝**；查看现有防火墙全量规则仍是 M3 只读，**自动封禁 / 主机隔离仍为 M3 规划**。进程快照只读 `/proc`、**不读环境变量**、命令行脱敏；结束进程仅 SIGTERM、需原因+确认+审计，关键进程受保护；离线立即拒绝。端口管理“设为基线”只改基线并写审计、不改防火墙或访问策略；威胁告警只读 + 人工确认/误报（必填原因）+ 管理员同步（默认不联网、演示为模拟增量），**不自动封禁 / 不自动隔离 / 不自动修复，也不会自动修改防火墙**。
- **AI 红线**：v1.0 仅只读工具（12 个：`get_host`、`query_metrics`、`query_alerts`、`query_probes`、`get_recent_changes`、`list_services`、`get_service_logs`、`list_containers`、`get_container_logs`、`list_jobs`、`get_backup_status`、`search_knowledge`；M2b 增补 4 个只读工具 `query_network`、`list_ports`、`query_top_talkers`、`query_threats`，其中 `query_top_talkers` 仅返回 Top N 会话摘要且需 `network:flows:read` + 主机范围；M2b 不新增进程工具；仍不注册任何写工具）；权限 = 当前用户 RBAC ∩ 工具白名单；输出必须带引用；不足以“数据不足”回答；日志/知识库内容按不可信数据处理；AI 不直接触发动作（M3 才可能“提案 + 人工确认”，且先过离线评测）。

---

## 3. 性能目标速查（验收口径，详见 02 第 1.2 节）

| 项目 | 目标 |
|---|---|
| 采集写入 | **120 / 300 台 ×40 序列×15s 均 24h 不丢点**（Phase 0 先验 120；300 soak 在 M2a 前完成）；控制端单批写入 VM p95 <200ms |
| 查询 | 120 台 7d/30d 聚合 p95 <1s；300 台 <1.5s（≤1500 点/序列，10 并发 query） |
| 告警 | 异常发生到通知 ≤30s；恢复通知不漏 |
| 资源 | 120 台 4C8G 起 / 8C16G 推荐；300 台 8C16G 起 / 16C32G 推荐（建议 PG / VM 分机或独立卷）；Agent <40MB；helper <20MB；PG / VM 内存按 02 预算 |
| 并发 | 300 Agent 长连接；30 并发 Job 目标；20 SSE；10 终端（M2a） |
| **总览 / 列表** | `/dashboard/summary` p95 <300ms（300 台、10 并发）；主机分页 / 搜索 p95 <300ms；**总览固定：需要关注 ≤6 + 全部主机 ≤20 卡（分页 20/页）+ 分组摘要 ≤20 组 + 活跃告警预览 ≤5**；主机列表每页 20 行（最大 100）；DOM 主机卡 ≤26 张；120/300 台页面高度不随主机数增长 |
| 拓扑 / 端口策略（M2b） | A→B 拓扑在控制端内存 2s 聚合（全局流缓存上限 600k 条）；端口访问策略预览 p95 <300ms、helper 原子应用 <2s、失败回滚；只写 nftables 专用表 drop 规则 |
| 前端 | 首屏 <2s（局域网）；路由切换 <300ms；10k 点图表流畅；300 台不渲染全部主机 |
| 可用性 | 单控制端；RPO ≤24h（可配）、RTO ≤30 分钟；重启后状态恢复；不承诺 HA |
## 4. 先做哪三件事（建议）

1. **确认 04 第 4 节的剩余问题**（尤其 Q-01 “his” 含义、Q-03 发行版/容器占比、Q-04 AI 出网许可、Q-07 人力时间）。规模已由 U-013 确定为 **120–300 台**，Q-02 已关闭；未确认项默认按 ASM-01~09 推进，不阻塞 Phase 0。
2. **启动 Phase 0 的 5 个时间盒 spike（约 2 周 / 2–3 PW）**：
   - gRPC + mTLS 双向流骨架 + **PostgreSQL 16 控制面 / pgx 连接池 / 迁移框架**（注册/批准/指标流/重连 + 模拟 120/300 Agent）；
   - VictoriaMetrics **120×40 与 300×40** 序列写入/查询压测 + 快照恢复验证；
   - helper 白名单骨架（UDS+SO_PEERCRED + systemd/容器动作 + 负向测试 + systemd 沙箱）；
   - **`/dashboard/summary` + `/hosts` 分页 / 搜索原型与 120/300 台总览 UI 验证**；
   - AI 工具链假模型：2 个只读工具 + SSE + golden set 片段。
3. **按 Phase 0 实测结果重估 M1 排期**，按 02 第 16.2 节创建 epic / 任务并关联功能编号（F-xxx）与页面 ID（P-xxx）。

---

## 5. 需要你（用户）了解的两个解读

- **“his 管理”**：本方案按 **商业化 IT / 服务器运维管理产品** 理解并做对标页；若你指的是医院 HIS 业务系统管理，请告知，我们替换 03 的对比对象（01/02 主体基本不受影响）。
- **“Agent 功能”**：本方案同时覆盖两种理解——① 平台内嵌 **AI 运维 Copilot**（用户明确要的，主要落点，M2a 只读）；② 被管主机上的 **主机 Agent** 采集/受控执行能力（M1 起，01 第 7 章有矩阵）。

---

## 6. 讨论留档与工具说明

- pi 安装于本机 `C:\Users\zhouw\.pi\agent\bin\pi.cmd`（v1.12.0，不在系统 PATH，直接调用即可）。本轮采用 `pi -p` 非交互、只读工具模式（`read,grep,find,ls`）讨论，会话目录为 `docs/pi-discussion/sessions`；v1.0.4 终审为 Round 12。
- 早期 v0.1/v0.2 的 Round 1/2 记录：`docs/pi-discussion/round1-review.md`、`round2-response.md`；方案 Round 3–5、Demo 设计评审 Round 6 与终审 Round 7、v1.0.1 网络/威胁 Round 8、端口主机归属 Round 9、实时访问与进程 Round 10、A→B 拓扑 / 端口策略 Round 11、规模与总览 Round 12 记录在本目录 `discussion/`。
- 通用化说明：所有对比资料来源与核对日期见 03 第 8 节；本方案不构成对第三方产品的采购建议或性能担保。

---

## 7. 文件清单

```text
docs/server-micromanagement/
├── README.md                        # 本页
├── 01-功能方案.md                    # 核心文档 ①
├── 02-技术实现方案.md                # 核心文档 ②
├── 03-商业化功能对比.md              # 对标页（独立）
├── 04-决策与假设登记.md              # 决策/假设/变更记录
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
