# MicroOps 安全检查清单与评审 Gate

> 安全红线落地版：面向 Go 控制端 + Agent/helper + agent-proxy + React 前端的可实现、可验证、可阻断门禁。

| 项目 | 内容 |
|---|---|
| 文档版本 | v1.0（安全评审基线） |
| 日期 | 2026-12-31 |
| 责任人 | MicroOps 安全负责人 |
| 适用范围 | 控制端、Agent/helper、agent-proxy、数据库/指标存储、AI 模块、前端、部署与发布 |
| 基线文档 | [02-技术实现方案](../02-技术实现方案.md) 第 6/7/8/9/10/11/13/14 章；[01-功能方案](../01-功能方案.md) 第 9 章；[04-决策与假设登记](../04-决策与假设登记.md) ADR-017、D-004、D-006、D-009、D-010、D-012、D-014、D-017、D-019、D-024～D-030 |
| 交付性质 | 仅文档交付，不修改代码、配置、构建脚本或数据库 |

## 0. 使用说明与口径

### 0.1 十条不可违背的架构不变量

本清单以用户给定的安全红线为最高优先级；基线文档与委托口径不一致时，按**更严格者**执行，并在安全评审记录中登记偏差。

| 编号 | 不变量 | 判定方式 |
|---|---|---|
| I-01 | Agent 只发起出站连接，监听**零入站端口**；helper 只监听本机 Unix socket；不得存在“服务端主动拨入 Agent”的实现 | 代码、netstat/ss、nft/防火墙、部署手册、网络抓包；发现任一入站监听即 P0 |
| I-02 | “服务端拉取”是**出站持久通道内的逻辑拉取**：控制端在已建立的 mTLS 流上发送类型化 PullRequest，Agent 应答；控制端永远不连接 Agent 上报的 IP/端口，也不把 agent-proxy 当通用正向代理 | 协议定义、连接建立代码、代理配置、SSRF 用例；发现 `Dial(agentReportedAddr)` 或 CONNECT 转发即 P0 |
| I-03 | 只有“已批准、未吊销、连接已认证”的主机才能被拉取或执行动作；`pending` 仅允许注册/心跳/主机信息 | 状态机测试、数据库状态与证书序列校验、pending 负向用例 |
| I-04 | 拉取请求只携带类型化指标组、时间窗/步长、样本与字节上限、deadline、request_id；**绝不携带任意 URL、路径、命令、脚本、PromQL、SQL、label 选择器** | proto/JSON schema、处理函数、恶意字段 fuzz、代码评审 |
| I-05 | 响应只在与当前会话匹配的**未过期、未使用**的 PullRequest 上被接受；未请求的 MetricBatch 一律拒绝；host 身份只取自 mTLS 会话，绝不取自响应体中的 `host_id` | 重放/串流/伪造 host_id 用例；未授权数据写 VM 即 P0 |
| I-06 | 写入 VictoriaMetrics 的 `host_id`/主机标签由服务端注入；Agent 不可覆盖保留标签；跨主机指标混用即 P0 | VM 查询/写路径单测、恶意标签用例 |
| I-07 | 主机写操作只走 `POST /api/v1/actions/preview` → `POST /api/v1/actions`（确认 + 幂等 + 审计）；不存在绕过路径；控制面配置写允许专用 CRUD，但不得产生主机副作用 | 路由清单、OpenAPI、前端调用、代码搜索、权限测试 |
| I-08 | AI M2a 只读：工具 = 当前用户 RBAC ∩ 工具白名单 ∩ 主机范围；无写工具、无 `/actions` 调用、无 helper RPC；事实性结论必须有工具来源 | 工具注册表、import/依赖规则、金标集、红队用例 |
| I-09 | 端口 ACL 只写专用表 `inet micromgr_port_acl` 的 **drop-only** 策略（唯一例外为 lo 回环）；不添加非回环 accept、不放开现有防火墙、不改服务绑定、不接受任意 nft 脚本；失败回滚；离线拒绝 | nft 规则快照、上游已有 drop 保留测试、回滚/失败用例、helper 负向测试 |
| I-10 | 审计 hash-chain 只追加且 fail-closed；密钥与密文分离、备份密钥与备份包分离；所有平台发起的出站 URL 走同一 SSRF 守卫 | 篡改测试、审计失败回滚、密钥扫描、SSRF 套件、恢复演练 |

### 0.2 与基线文档的衔接及从严解释

1. **拉取架构说明**：基线 [02-技术实现方案](../02-技术实现方案.md) §8.1 为 Agent 经 mTLS 双向流上报 `MetricBatch`。本次新架构将数据获取改为“Agent 主动注册 + 服务端通过出站持久通道主动拉取”，参考 Prometheus 拉模型。安全上必须保持 §6.1“Agent 监听无入站端口”、§6.4“helper 不接受网络调用”、§10.1“SSRF 守卫”的红线；实现前须同步修订 §8.1 的 proto/消息时序与 §10 威胁模型，并保留本清单全部不变量。若“拉模型”被实现为控制端向 Agent 建立 TCP 连接，则属于架构红线变更，必须停止并重新安全评审。
2. **写路径口径**：按委托口径从严，所有**改变主机状态/主机配置**的写操作一律经 `/actions/preview` → `/actions`（确认 + 幂等 + 审计）。用户/角色、API Token、告警规则、静默、名单组等纯控制面元数据写允许专用 CRUD，但必须 RBAC + CSRF + TOTP（写角色）+ 审计。基线中若保留 `/backups/run` 等主机副作用专用端点，必须内部复用同一动作管线（preview/确认/Job/审计/幂等），不得成为第二条写路径。
3. **审计边界**：按 §10.6 如实声明为 tamper-evident（可发现篡改），不宣称单机 root 不可篡改；外发锚点/离线保存用于提高发现概率。
4. **规模与存储**：生产档 120–300 台使用 PostgreSQL 16（`config`/`jobs`/`audit`/`ai` schema）+ 单节点 VictoriaMetrics；SQLite 四库仅 ≤50 台轻量/演示档；不引入 Redis/MySQL/NATS/Kafka。见 D-006、D-030、ADR-007、ADR-018。
5. **阶段口径**：每个检查项给出“阶段”列；`M1/M2a/M2b` 为对应阶段必须通过；“M3(预留)”不作为当前验收，但一旦纳入必须重新安全评审并沿用红线。

### 0.3 严重级别与门禁规则

| 级别 | 定义 | 发布/合并规则 |
|---|---|---|
| **P0 阻断（红线）** | 可直接导致未授权访问、远程命令执行、越权写主机、审计/密钥/备份根本失效、SSRF 打到内网/元数据、ACL 放开端口、数据跨主机泄漏等 | **零容忍**：发现即阻断合并/发布；不允许豁免，只能修复后复测 |
| **P1 高** | 需要特定前提但可造成较大范围影响：重放、资源耗尽、会话/CSRF 缺陷、证书续签缺陷、日志泄密、依赖高危等 | 阶段 Gate 前必须为 0；如确需例外，须安全负责人 + 项目负责人书面批准，附补偿控制、到期日与复测证据 |
| **P2 中** | 纵深防御、可观测性、低影响配置问题 | 必须登记 owner 与截止日；不得带入下一阶段超过一个迭代 |
| **P3 低** | 最佳实践、体验类加固 | 可排期；抽检 |

**判定规则**：未提供可复核证据（自动化测试 ID/日志、代码位置、配置快照、手工测试记录、截图/命令输出）的条目一律视为“未通过”。验证方法中的“测试”均须给出正向 + 负向用例；仅正向通过不算完成。

---

## 1. 威胁模型：Agent 主动注册 + 服务端拉取（含 agent-proxy）

### 1.1 资产、信任边界与攻击者假设

| 资产/边界 | 说明 | 失陷影响 |
|---|---|---|
| 控制端与主密钥/CA 私钥 | `data/keys/master.key`、`data/pki/ca.key`、会话/令牌、AI Key、通知密钥 | 全量凭据与主机控制能力；单机 root 可控控制端（tamper-evident 而非 tamper-proof） |
| Agent 身份与证书 | 每机独立私钥、90 天客户端证书、host 状态 | 冒充主机、跨主机拉取/动作、指标投毒 |
| 拉取通道与调度器 | 出站 mTLS 流、PullRequest/PullResponse、按主机队列与缓存 | 重放、串流、资源耗尽、服务端 SSRF 跳板 |
| helper 与本地策略 | root 最小服务、`policy.yaml`、UDS、本地熔断 | 控制面失陷后的主机命令执行/持久化；必须限制爆炸半径 |
| 指标存储 VictoriaMetrics | 控制端私有写入/查询；单节点 | 指标投毒、基数爆炸、查询 DoS、跨主机数据污染 |
| 审计库与锚点 | 独立 schema/文件、只追加、hash-chain、每日锚点 | 掩盖入侵、抵赖、合规失效 |
| 备份包 | PG/VM/CA/主密钥/配置/锚点 + 独立口令 | 凭据全量泄露、不可恢复、静默篡改 |
| 入口边界 | 浏览器 HTTPS、Agent 出站 gRPC :8443、反向代理、可选 agent-proxy | 认证绕过、CSRF/XSS、SSRF、代理被当跳板 |
| AI 与外部 Provider | 只读工具、知识库、外部模型端点 | 提示注入、数据外泄、越权查询、供应链风险 |

**攻击者假设**：互联网或内网攻击者；被攻陷的普通/只读账号；被窃取的 TOTP 会话或 API Token；恶意/失陷 Agent；被窃取的一次性注册 Token；恶意或被篡改的日志/知识库/告警字段；被攻陷或配置错误的 agent-proxy；被攻陷的 AI Provider 返回内容。**不在防护承诺内**：控制端宿主 root、helper 宿主 root、具有内核级能力的本地攻击者；但必须通过本地策略交集、最小权限、熔断、审计锚点外发和检测降低其影响，并如实声明边界。

### 1.2 新架构威胁与必须做的防护

| ID | 威胁场景 | 路径/前提 | 必须防护（可验收） | 验证 | 级别 |
|---|---|---|---|---|---|
| TM-01 | 未授权注册 / 注册 Token 滥用 | Token 泄露、爆破、并发重放、过期后使用 | Token 高熵随机（≥128 bit，推荐 256 bit）、仅存 hash、一次性原子消费、TTL、最大次数、绑定分组/环境；按 IP/Token 限速；注册后只进 `pending`，需管理员核对指纹后批准；全程审计 | 并发消费同一 Token 仅 1 次成功；过期/撤销/重复 Token 失败并审计；暴力尝试触发限速 | P0 |
| TM-02 | 伪造控制端 / MITM / 恶意 agent-proxy | DNS/路由劫持、错误 CA、代理终止 TLS 后窃取身份 | Agent 内置平台 CA 或指纹校验，校验服务端证书链与主机名，`MinVersion=TLS1.3`；绝不 `InsecureSkipVerify`；客户端证书私钥仅在本机生成；代理不得共享/导出客户端私钥，优先端到端 mTLS；代理自身身份独立 | 错误 CA/过期/主机名不匹配的服务端证书必须拒绝；抓包确认无明文/无共享密钥 | P0 |
| TM-03 | pending 或已吊销主机拉取/执行动作 | 注册后趁管理员未批准；吊销后重连；旧流未断 | 服务端在拉取调度、动作下发、helper RPC、终端等所有入口按“状态 = approved 且未吊销且能力匹配”校验；pending 仅允许注册/心跳/主机信息；吊销即 `Kick` 并拒绝新连接；不自动批准 | pending 调用 Pull/动作/终端全部 403/拒绝；吊销后旧流断开、重连失败、状态清理 | P0 |
| TM-04 | 跨主机拉取/响应混淆 | 恶意 Agent 在响应里伪造 `host_id`；不同主机请求 ID 碰撞；共享队列串数据 | 请求与响应绑定到**已认证会话**；服务端按会话身份校验请求归属；`host_id` 只取会话；响应中的 `host_id` 仅作一致性校验（与已认证会话身份不一致即拒绝）；请求状态按 `(host_id, request_id)` 隔离；不允许一个连接服务多个 host | 用 A 证书响应 B 的 request_id、跨连接提交响应、伪造 host_id 全部拒绝且不写 VM | P0 |
| TM-05 | 指标投毒/标签注入/基数爆炸/VM 污染 | 恶意或失陷 Agent 发送非法 metric、保留标签、超量样本、NaN/Inf、未来时间戳 | 指标名仅允许版本化目录枚举；label key/value 白名单与长度限制；拒绝 `host_id`、`__name__` 等保留标签；`host_id` 服务端强制注入；时间戳允许偏差窗口、拒绝未来；NaN/Inf 处理策略明确；单批/单主机速率、序列数、基数上限；超限拒绝/截断并告警 | 提交 `host_id=other`、超长 label、未知 metric、巨量样本、未来时间戳全部拒绝/受限；VM 查询无跨主机数据 | P0 |
| TM-06 | 拉取响应重放/重复/乱序/未请求数据 | 窃听重放、网络重试、Agent 恶意重复提交、旧缓冲重发 | `request_id` 128-bit 随机且单次有效；服务端先登记 pending 再发送；TTL 超时作废；同一 request 只接受一次；未匹配/已消费/过期/未请求响应拒绝；序号窗口单调；写入幂等；ack 仅在 VM 受理后发送 | 重放/重复/未请求/过期响应不二次写入；并发重复响应只成功一次；测试记录 VM 点数 | P1 |
| TM-07 | Agent / agent-proxy 被当 SSRF 跳板或服务端反向拨号 | Pull 中塞入 target URL/路径/命令；Agent 上报 HostInfo.ip 诱导控制端回连；代理开放 CONNECT | PullRequest 无 URL/路径/命令/查询语言；控制端不连接任何 Agent/代理上报地址；probe/webhook 等平台出站统一 SSRF 守卫；代理只固定转发到配置的网关，无正向代理；Agent 不接收任意抓取目标 | fuzz Pull 字段；注入恶意 HostInfo 后确认无外连；代理 CONNECT 请求被拒；SSRF 套件通过 | P0 |
| TM-08 | 拉取风暴/资源耗尽/慢 Agent 拖垮控制端 | 300 台同时到期、恶意 Agent 永不回应、超大消息/压缩炸弹、半开流 | 调度器按主机有界队列 + 单飞（single-flight）+ 并发上限 + 抖动；单次拉取超时（采集 1s、RPC 5s 级别，可配）、deadline 过期即作废；`max_receive_message_size=4MB`、流/连接上限、解压上限、每主机速率/在途上限、背压；过载优先丢最旧并自监控告警 | 压测 300 连接；恶意慢/大/压缩炸弹 Agent 不拖垮服务；消息超限被拒并计数 | P1 |
| TM-09 | 注册接口/待批准队列 DoS | 无限制生成 pending host、刷注册 RPC | 注册端点限速与连接数限制；Token 熵与尝试锁定；pending 主机配额与待批准告警；禁止自动批准；管理端可见异常 | 注册洪水测试触发限速/配额，控制面正常服务 | P1 |
| TM-10 | 离线缓冲/时间偏差毒化历史数据 | Agent 断网 2 小时后补发、时钟回拨/跳跃、重放旧批次 | 缓冲上限 32MB 或最近 2 小时（先到者为准），旧数据淘汰并上报；拉取按窗口/step/上限取数；时间戳偏差窗口校验；每主机序号/窗口去重；不因补发阻塞实时数据 | 断网/时钟异常/超窗补发测试：不丢新点、旧点受限、跨窗不重复计 | P1 |
| TM-11 | 证书续签/吊销绕过、私钥泄露 | 到期前续签被未授权方利用；吊销后仍续签；旧证书继续用 | 证书与主机/公钥绑定；仅已批准且未吊销的已认证连接可续签；私钥本机生成不导出；续签换新序列并吊销旧序列或规定重叠窗口；90 天有效期；到期前 1/3 续签；注册 Token 不可用于续签 | 过期/吊销/pending 续签失败；续签后旧序列按策略失效；私钥不出现在响应/日志/备份明文 | P0 |
| TM-12 | 状态/缓存跨主机或跨用户串扰 | 吊销后未清理队列；缓存键不含 host/scope；重注册复用旧状态；多用户共用指标缓存 | 连接、待拉取队列、去重表、指标缓冲、SSE 订阅、查询缓存均按已认证 host_id / 用户范围隔离；吊销/删除/重注册清理；主机 ID 不复用；缓存键包含 scope 与权限版本；SSE 发布前过滤 | 吊销后新连接收不到旧状态；不同用户/主机缓存不串；跨 scope 计数不泄漏 | P0 |
| TM-13 | Agent/helper 被控或控制面失陷放大 | 控制面被入侵后下发任意指令；Agent 被控后操作 Docker/文件 | Agent 非 root、不持有 Docker socket；helper root + UDS + SO_PEERCRED + 本地 policy 交集（能力默认关，写默认关）；无通用 shell/Docker 透传；本地熔断；受保护进程/ACL 受限；全部写审计；Kill Switch | helper 白名单外动作全拒；控制面能力开但本地策略关时仍拒；熔断触发后写动作被拒并告警 | P0 |
| TM-14 | 审计/密钥/备份被篡改或窃取 | 写路径绕过审计；改删审计行；备份与密钥同置；密文/口令泄露 | 审计独立 schema/角色，仅 INSERT/SELECT + 触发器，hash-chain + 每日锚点，写失败则业务失败；AES-256-GCM + 随机 nonce + AAD；主密钥、CA 密钥、备份密钥分离；备份口令离线/独立保存；Redactor 全链路 | 改/删审计行被拒且校验发现；审计写失败业务回滚；备份包内无明文口令；密钥扫描无命中 | P0 |
| TM-15 | 数据外泄（AI/SSRF/导出/日志） | 提示注入诱导外发；Webhook/Provider/S3 指向内网；日志/审计/指标泄露密钥或跨范围数据 | SSRF 共用守卫（协议/解析/固定 IP/重定向逐跳/禁私网元数据）；Provider `egress_class` 显式声明、默认 external、全局外发默认关、按主机分组策略；Redactor 出网前/落库前脱敏；导出按范围与权限；日志最小化 | SSRF 全套负向；外发拒绝用例；金丝雀密钥不出现在日志/审计/AI 请求/指标 | P1 |
| TM-16 | Web 会话劫持/CSRF/XSS/点击劫持 | 窃取 Cookie、跨站写、恶意 Markdown/日志/主机名注入脚本 | HttpOnly/Secure/SameSite Cookie、会话旋转、CSRF token + Origin 校验、CSP、React 默认转义、AI Markdown 禁原始 HTML、外链协议白名单、`frame-ancestors 'none'` | CSRF/Stored XSS/CSP/Markdown `javascript:`/`<script>` 负向用例 | P1 |

### 1.3 拉取协议最低安全契约（实现需满足，不限定字段命名）

| 消息 | 发送方 → 接收方 | 最低字段与约束 | 服务端校验/拒绝条件 |
|---|---|---|---|
| `EnrollRequest` | Agent → 控制端（TLS 服务端认证） | 一次性 Token、CSR、HostInfo（不可信）、Agent 版本；Token 不落日志 | Token 无效/过期/已用/超次数、CSR 签名不合法、主机名/范围不符、限速命中 → 拒绝并审计 |
| `PullRequest` | 控制端 → Agent（仅在已建立的出站 mTLS 流内） | `request_id`（CSPRNG ≥128 bit）、会话对应的 `host_id`、`metric_groups` 枚举、时间窗/step、`max_samples`、`max_bytes`、`deadline`、协议版本/序列；**无 URL/路径/命令/PromQL/SQL/自由 label 选择器** | 未批准/吊销/无活跃流/并发或限速超限/参数越界 → 服务端不发送；Agent 对未知字段/非法枚举拒绝 |
| `PullResponse` | Agent → 控制端（同一流） | `request_id`、主机身份一致性字段、采集器版本、序号、样本数组（目录内 metric、白名单 label、ts、value）、truncated/error 标记 | 非 pending、已消费、过期、跨会话、未请求、超样本/字节、非法 metric/label、保留标签、时间越界、NaN/Inf 策略违反 → 拒绝/丢弃并计数/告警 |
| `PullAck` | 控制端 → Agent（可选但推荐） | `request_id`、已接受序号范围、背压等级 | 仅 VM 写入成功后发送；不得在内存入队即 ack（避免断连丢数谎报成功） |

### 1.4 agent-proxy 专项要求

| 项目 | 必须满足 | 验证 |
|---|---|---|
| 连接方向 | 只接受 Agent **主动发起**的出站连接并转发到固定控制端网关；控制端永不通过代理反向连接 Agent | 流量图、netstat/ss、抓包、代理配置审计 |
| 非通用代理 | 不实现 HTTP CONNECT、SOCKS、任意上游转发、任意目标拉取；上游地址为固定 allowlist，不能由请求头/路径/参数决定 | 负向请求 CONNECT/绝对 URI/任意 Host 全部拒绝；配置审计 |
| 身份与 mTLS | 优先 TLS 透传实现端到端 mTLS；若代理终止 TLS，必须使用**每 Agent 独立**客户端证书/密钥或硬件保护，不得共享密钥，且代理到控制端重新建立 mTLS 并携带不可伪造的客户端身份；控制端仍校验原始证书序列/主机绑定 | 抓包确认无共享密钥；代理侧无法伪造成其他 Agent；证书绑定测试 |
| 状态与吊销 | 代理不得缓存/重放/改写业务消息；pending/approved/吊销以控制端为准；代理不得自动批准、缓存已吊销证书继续转发 | 吊销后代理连接被断/被拒；消息完整性测试 |
| 资源防护 | 连接数、单连接速率、消息大小、并发流、日志大小有上限；代理日志不记录 token/密钥/指标载荷/授权头 | 压测与日志金丝雀扫描 |
| 部署加固 | 非 root 运行、只读根文件系统、最小权限、无 shell/无调试端口；自身健康端点不泄露配置；受签名发布与依赖扫描约束 | systemd/容器配置、镜像扫描、渗透测试 |

---

## 2. 安全检查清单（按域）

> 下表每项均给出“要求（可验收）/ 验证方法 / 阶段 / 级别”。`M1/M2a/M2b` 见第 3 节 Gate；`M3(预留)` 为未来项。

### 2.1 身份认证（AUTH）

| 编号 | 要求（可验收） | 验证方法 | 阶段 | 级别 |
|---|---|---|---|---|
| AUTH-01 | **首启与无默认凭据**：首次启动生成一次性 bootstrap token（≥256 bit、仅存 hash/内存、短 TTL、单次使用），仅 `/setup` 可用；初始化完成后永久禁用 setup 与 bootstrap token；不预置默认账号/口令；bootstrap token 不得被普通用户/世界可读日志泄露 | 未初始化时仅 `/healthz`、`/setup/status`、`/setup/init`（凭 token）可用；错误/过期/重复 token 拒绝；初始化后重复 `/setup/init` 返回 403/410；日志与配置文件扫描无默认口令/明文 token | M1 | P0 |
| AUTH-02 | **密码与会话建立前的认证**：Argon2id（内存 64MiB、iterations=3、parallelism=2、salt 16B、key 32B，可调高不可调低）；密码 ≥12 字符 + 弱口令黑名单；常量时间校验；成功/失败统一响应耗时防枚举；失败分类审计且不回显密码；每账号 5 次/5 分钟锁定、每 IP 滑动窗口限速；禁用账号/过期账号不可登录 | 单测覆盖哈希参数/校验失败/计时差异阈值；锁定与 IP 限速压测返回 429 且不泄露账号存在性；`must_change_password` 流程强制 | M1 | P0 |
| AUTH-03 | **强制 TOTP**：`admin`/`operator` 及任何具写/终端权限角色未绑定 TOTP 时只能访问绑定页与登出，所有写接口（含 `/actions`、ACL、进程、恢复、Token 管理）返回 403；不提供应用内关闭开关；TOTP secret 160-bit 随机、加密存储、绑定需当前密码确认；校验允许 ±1 窗口但同一时间步的 code 不得重放；恢复码 10 个高熵随机、仅 hash 存储、单次使用 | 未绑定 TOTP 的管理员调用全部写接口均 403 + 审计；同一 TOTP code 重放被拒（记录已用时间步）；恢复码复用失败；secret 不以明文出现在 API/日志/DB 明文查询中 | M1 | P0 |
| AUTH-04 | **break-glass 与恢复**：应急账号默认禁用，凭据离线保存且只在生成时展示一次；启用必须填写原因并触发全渠道告警/高亮审计，事后强制禁用/轮换；管理员重置 2FA 需审计与确认；不提供绕过 TOTP 生效窗口的隐藏后门 | break-glass 默认登录失败；启用缺原因被拒；成功启用产生高优先级审计与通知；生成后再次读取凭据不可得；管理员不能读取用户明文密码/2FA secret | M1 | P1 |
| AUTH-05 | **登录/2FA 挑战与第一因素分离**：TOTP 挑战 token 短时有效（分钟级）、单次使用、绑定用户与登录尝试，不得当作会话使用；登录成功后才创建会话；登录后重生成会话 ID（防固定）；密码修改、角色/权限变更、用户禁用时吊销旧会话；首个管理员创建流程竞态安全（并发仅一个成功） | 挑战 token 不能访问业务 API；重复使用失败；并发 `/setup/init` 仅一个 200；旧 Cookie 在改密/禁用后失效；单测/集成测试记录 | M1 | P1 |
| AUTH-06 | **API Token**：`mmr_pat_` + 32 字节随机，仅存 hash 与前 8 位前缀；scope 白名单化；不提供 `users:*`、`terminal:*`、`actions:execute.high`、`actions:execute.batch`、`backups:restore`、`threats:manage`、`threats:intel:sync`、`ports:baseline:manage`、`ports:acl:manage`、`process.signal`、`port.acl.apply` 等 scope；有效权限 = token scope ∩ 用户当前权限 ∩ 主机范围；禁用用户/吊销 token 立即生效；不得用于登录 Web；独立限流与最后使用时间；Token 不出现在 URL/日志/错误 | 构造拥有高权限用户的只读写 token 调用写/高危接口均 403；降权/禁用后旧 token 立即失效；token 明文不再回显；`Authorization: Bearer` 认证路径与 Cookie 路径隔离测试 | M2a | P0 |
| AUTH-07 | **无认证绕过面**：所有非公开 API 必须经统一认证中间件（允许清单仅 `/healthz`、`/readyz` 及初始化前 `/setup/*`）；SSE、WebSocket、下载、导出、OpenAPI、静态资源旁路不得泄露数据；`/metrics` 仅回环/独立认证；pprof 默认关闭且仅回环；gRPC 反射关闭；无调试/测试后门、无 `X-User`/`X-Forwarded-User` 信任头 | 路由遍历测试（未登录全部 401/403，公开清单逐项核对）；伪造身份头无效；`/metrics`、pprof、health 不泄露敏感信息；gRPC reflection 关闭检查 | M1 | P0 |
| AUTH-08 | **认证审计**：登录成功/失败、2FA 失败/重放、锁定、登出、密码修改、2FA 重置、Token 签发/吊销、break-glass 启用/停用、bootstrap 使用均写审计（失败原因分类、不记录密码/TOTP code/Token 明文）；审计中 `source_ip` 只在可信反代场景取 `X-Forwarded-For`，否则取直连地址 | 审计事件逐项触发核对；伪造 `X-Forwarded-For` 不改变不可信来源 IP；审计中无凭据明文 | M1 | P1 |

### 2.2 会话与 CSRF（SESS）

| 编号 | 要求（可验收） | 验证方法 | 阶段 | 级别 |
|---|---|---|---|---|
| SESS-01 | **会话凭据**：`crypto/rand` 32 字节 token，仅 hash 入库；Cookie 设 `HttpOnly; Secure; SameSite=Lax`（或 Strict）、`Path=/`，生产使用 `__Host-` 前缀；不得存 localStorage/sessionStorage；不得放 URL/查询串/日志；登录后旋转会话 ID；会话表不存明文 token | 浏览器/抓包核对 Set-Cookie 全部属性；JS 无法读取 Cookie；DB 中无明文 token；登录前后会话 ID 不同 | M1 | P0 |
| SESS-02 | **会话生命周期**：空闲 30 分钟、绝对 12 小时（可配但不可无限）；每次请求校验会话有效、用户未禁用、权限版本/角色变更失效；管理员可查看并踢出其他会话（踢出写审计）；过期会话清理任务；并发会话上限可控；被踢/过期会话的 SSE/WS 同步断开 | 伪造过期/已删/已踢会话访问失败；用户改密或降权后旧会话失效；时间推进测试空闲/绝对超时；SSE/WS 在失效后停止推送 | M1 | P0 |
| SESS-03 | **CSRF**：所有使用 Cookie 的写请求必须校验 `X-CSRF-Token`（与会话绑定、随机、比较常量时间）并做 Origin/Referer 同源校验（缺失/不匹配拒绝）；SameSite 仅作纵深不单独依赖；登录/登出/2FA 绑定等状态变更同样防护；不提供 CSRF 豁免的 Cookie 写接口；CORS 预检不能替代 CSRF | 跨站表单/跨域 `fetch(no-cors)` 带 Cookie 写请求被 403；缺 token、错 token、错 Origin 分别拒绝；正常同源请求成功；测试清单覆盖全部写路由 | M1 | P0 |
| SESS-04 | **安全方法语义**：GET/HEAD/OPTIONS 不产生状态变更（无 GET 触发动作/删除/发送/登出）；写操作仅用 POST/PATCH/DELETE 且带 CSRF 校验；405 不泄露内部栈；登出使服务端会话失效而非仅清 Cookie；不信任 `X-HTTP-Method-Override` | 路由表逐项检查与自动化扫描：GET 调用写端点无副作用；方法覆盖头无效；登出后旧 Cookie 失效 | M1 | P1 |
| SESS-05 | **会话与 Token 模式隔离**：`Authorization: Bearer` 请求不得因同时携带 Cookie 而获得 Cookie CSRF 豁免或混用身份；CORS 仅同源；不得让 Bearer Token 通过 Cookie 下发；API Token 不得调用仅浏览器会话可用的接口（如用户管理、终端）；Web 会话不得当作 API Token 绕过 scope 限制；冲突时拒绝并审计 | 混合头测试：同时带 Cookie 与只读 Bearer 调用写接口仍拒绝；Token 调管理接口 403；会话调仅 token 路由按权限处理；无“双重身份”提权路径 | M2a | P0 |
| SESS-06 | **SSE 事件流**：建立连接需认证与 Origin 校验；订阅按用户范围、权限在**发布前**过滤（不能先推后滤）；`Last-Event-ID`/游标不跨用户/跨范围恢复；断线重连后重新鉴权；心跳/连接数上限；不返回未授权主机的事件、名称、计数；事件只带最小摘要与 ID | 用户 A 订阅后，B 范围事件不出现；篡改 `Last-Event-ID` 不泄露 B 事件；权限撤销后连接断开；无 Cookie 跨站订阅（CSWSH） | M1 | P1 |
| SESS-07 | **WebSocket（M2a 终端）**：仅终端路径，独立 Origin 校验 + 短时一次性 ticket/会话校验；禁止跨站 WebSocket 劫持；连接与终端会话绑定用户、主机、能力、原因；每用户/总并发、字节/时长上限；空闲 30 分钟断开；角色/权限变更或 Kill Switch 立即断开；输入输出完整记录并加密；不在 URL 放长期 token | CSWSH 负向测试、无 ticket/过期 ticket 拒绝、Kill Switch 断开、录像文件加密且权限正确；权限变更后旧 WS 失效 | M2a | P0 |

### 2.3 RBAC 与范围隔离（RBAC）

| 编号 | 要求（可验收） | 验证方法 | 阶段 | 级别 |
|---|---|---|---|---|
| RBAC-01 | **默认拒绝与统一鉴权**：路由注册即声明所需权限；所有 handler 在业务逻辑前调用统一 `rbac.Authorize(ctx, user, action, target)`；无权限默认 403；禁止仅前端隐藏按钮；新增路由必须有权限映射与测试；角色默认最小权限（只读默认角色） | 路由清单与权限矩阵逐项核对；用只读/运维/管理员/无角色用户遍历全部端点；新增路由漏配权限的 CI 检查/单测失败 | M1 | P0 |
| RBAC-02 | **对象级与主机关联**：按对象 ID 访问时校验对象存在、归属与用户范围（host、port、alert、job、probe、cert、backup、recording、AI conversation 等）；端口/威胁/进程/流必须先归属主机；禁止仅凭可控 `host_id` 参数过滤；`port_id` 必须校验属于路径/目标 `host_id`；跨主机关联返回 404/403，不泄露存在性 | 每类资源做 IDOR/水平越权测试（A 访问 B 的资源）；把 B 的 port_id 放进 A 的 host 路径被拒；不存在与无权限响应不泄露对象元数据；覆盖 list/get/update/delete/export/SSE | M2a | P0 |
| RBAC-03 | **查询层范围过滤与统计防泄漏**：列表/计数/分组/Top N/聚合/排序/搜索在 SQL/存储层先按可见主机范围过滤再聚合；禁止“先查全量再内存过滤”；`/dashboard/summary` 的 counts、groups、attention、preview、hosts total 不包含范围外主机；`/hosts` 分页/搜索/快捷筛选同样；缓存键包含用户范围与权限版本且 5s 短缓存不跨用户复用；范围外主机名称/计数/告警总数均不可见 | 两用户不同范围下对比 summary/hosts/ports/network/alerts 的原始响应；检查缓存命中不串；`EXPLAIN`/代码审计确认过滤在查询层；`page_size>100` 拒绝或截断且回显实际值；搜索不得枚举范围外主机 | M2a | P0 |
| RBAC-04 | **Token 与范围**：只读 Token 即使有 `network:flows:read`/`processes:read` 也不得越过所属用户的当前主机范围与权限；Token 变更/用户降权/主机移出范围立即生效（权限版本/缓存失效）；API Token 不授予批量/终端/用户管理/恢复/ACL/进程结束等 scope；Token 不能创建/修改其他 Token 或提权 | 只读 token 访问范围外网络流/进程/导出/聚合均被拒；用户降权后 token 请求立即缩小；尝试用 token 调用户/Token 管理 403 | M2a | P0 |
| RBAC-05 | **权限 ∩ 能力 ∩ 本地策略**：动作允许 = 用户权限 ∩ 主机 `host_capabilities` ∩ helper 本地策略（主机端执行时二次校验）；写能力默认关、只读默认开；能力修改仅管理员 + 审计；批量/预览/提交时逐目标校验；任一目标不满足则在 Job 创建前整体拒绝（不部分悄悄执行） | 关闭能力后即使管理员提交也 403；控制面能力开启但本地 policy 禁止时 helper 拒绝；批量中混入越权/离线目标整个请求被拒并给出清单；能力变更审计 | M1 | P0 |
| RBAC-06 | **角色/权限变更即时生效**：角色、范围、能力、Token 变更写审计并使相关会话/缓存失效；写权限角色未绑定 TOTP 不能进入业务或写接口；不存在“超级用户/隐藏角色”绕过动作白名单、确认或审计；M2a 范围授权仅缩小不放大默认权限 | 改角色/范围后同会话再次请求立即按新权限判定；TOTP 未绑定管理员全写接口 403；代码检索无 `IsAdmin` 绕过审计/动作管线 | M1 | P0 |
| RBAC-07 | **导出/回放/下载/AI 同权限**：审计导出、终端录像回放/下载、端口/会话/进程导出、AI 会话读取都校验 `audit.read`/`audit.export`、主机范围、对象归属；操作人查看审计默认仅本人记录（除非获授权）；下载/导出写审计；不得通过下载接口绕过范围（如按 host_id 直取他人录像） | 越权导出/回放/下载负向测试；下载 URL 不能替换 ID 越权；导出内容与请求范围一致；导出动作产生审计 | M2a | P0 |
| RBAC-08 | **批量与确认范围**：批量执行对每个目标单独校验权限、范围、能力、在线/状态；确认信息必须覆盖全部目标数量与影响摘要；确认后参数/目标若有变化须拒绝或重新预览；批量不得作为绕过 L2/L3 确认或 Token 限制的路径 | 批量混入无权限/无能力/离线目标被整体拒绝；确认数与实际目标数不一致拒绝；只读/Tokens 批量 403；篡改预览参数后提交失败 | M2a | P0 |
| RBAC-09 | **pending/已吊销/不可见资源**：pending 主机不出现在普通业务聚合/可操作列表中（仅管理员在接入队列可见）；已吊销主机不再可拉取/动作；不存在通过旧 ID 重新激活/复用；不可见对象返回统一错误，避免通过错误差异枚举 | pending/revoked 访问测试；旧 host_id 不可复用；越权请求响应体不含内部路径/堆栈/对象详情 | M1 | P1 |

### 2.4 Agent mTLS、注册与代理拉取（AGENT）

| 编号 | 要求（可验收） | 验证方法 | 阶段 | 级别 |
|---|---|---|---|---|
| AGENT-01 | **仅出站**：`micromgr-agent` 监听无入站端口，只发起出站 mTLS gRPC；控制端不连接 Agent 上报的任何 IP/端口；Agent 不监听 Prometheus 抓取端口；实际拉取只在既有出站流内进行（见 I-01/I-02） | 主机 `ss -lntup` 无 agent 监听；代码搜索无控制端按 HostInfo 地址 Dial；网络抓包只看到 Agent→Server:8443；Agent 侧防火墙无需入站规则 | M1 | P0 |
| AGENT-02 | **传输安全**：控制端 gRPC 仅 TLS 1.3 + mTLS，`ClientAuth=RequireAndVerifyClientCert`，客户端证书由平台 CA 签发且校验证书链/有效期/序列；Agent 严格校验服务端证书链、主机名、CA（内置或指纹固定），禁止 `InsecureSkipVerify`；禁用弱套件/旧协议；私钥文件仅 Agent 用户 0600，权限不符拒绝启动 | 错误 CA、自签、过期、主机名不匹配的服务端证书被 Agent 拒绝；无客户端/错误客户端证书的连接被服务端拒绝；TLS 配置扫描/单测；文件权限检查 | M1 | P0 |
| AGENT-03 | **一次性注册 Token**：管理员在 UI 生成高熵（≥128 bit，推荐 256 bit）Token，仅存 hash 与服务端可展示前缀/一次性明文（不写日志）；支持有效期/最大次数/绑定分组与环境；原子消费，并发只能成功一次；过期/撤销/超次/错误 Token 统一失败并限速；Token 不可用于续签或再次注册 | 并发注册同一 Token 仅 1 成功；过期/撤销/超次/重复全部失败并审计；数据库/日志无明文 Token；爆破/洪水触发限速；Token 与证书续签流程隔离测试 | M1 | P0 |
| AGENT-04 | **注册与证书绑定**：Agent 本机生成密钥对与 CSR（私钥不出主机），服务端验证 CSR 的持有证明（PoP）与密钥强度，签发仅绑定该主机身份/主机名的客户端证书，不签发任意 SAN；同一 Token/同一主机重复注册策略明确（拒绝或新建独立 pending，不复用旧身份）；证书有效期 90 天；注册响应不包含私钥或 CA 私钥 | 用无 PoP/伪造 CSR/自定义 SAN 请求签发被拒；抓包与响应检查无私钥/CA 私钥；重复注册行为符合策略并写审计 | M1 | P0 |
| AGENT-05 | **pending 隔离**：注册后主机状态为 `pending`；pending 连接仅允许注册后续的 Hello/Heartbeat/主机信息，**不得拉取指标（不能被服务端 Pull）、不得下发动作/日志/终端、不得写业务数据/VM**；服务端在拉取调度、动作调度、helper RPC、SSE 所有入口校验状态；pending 不具备任何主机能力 | 用 pending 证书连接后请求 Pull/动作/日志/终端均被拒；调度器不会为 pending 创建拉取任务；服务端测试确认无指标进入 VM；审计只记录允许事件 | M1 | P0 |
| AGENT-06 | **人工批准与默认最小能力**：管理员核对主机名/IP/证书指纹前 16 位后批准（写审计）；批准前不自动；批准后默认只读能力开、写能力关；拒绝/吊销即时生效并写审计；批准/拒绝/吊销/能力修改权限仅管理员/授权角色 | 指纹不匹配时批准流程有确认/拒绝；批准产生审计；批准后写能力默认关闭；拒绝/吊销后无法拉取/动作；越权调用批准接口 403 | M1 | P0 |
| AGENT-07 | **吊销与续签**：每条 gRPC 连接校验证书序列未吊销、host 为 approved 且未删除/未停用；吊销后服务端主动 `Kick` 并关闭该主机所有流，拒绝新连接（吊销缓存 TTL 有界）；续签只在“已批准、未吊销、已认证、证书未过期或处于允许窗口”的连接上受理，生成新证书并记录 `agent_certs`/`revoked_serials`；旧证书按策略立即吊销或限定重叠窗口；已吊销/过期证书不得续签；CA 私钥仅控制端可读 | 吊销在线 Agent 立即断开且重连失败；吊销证书尝试续签失败；pending 续签失败；续签后证书记录/旧序列处理正确；CA key 权限 0600、仅控制端进程可读 | M1 | P0 |
| AGENT-08 | **拉取请求类型化**：PullRequest 由服务端按指标目录生成，只含 `request_id`、目标主机（由会话决定）、`metric_groups` 枚举、时间窗/步长、`max_samples`/`max_bytes`、deadline、协议版本/序号；**无任意 URL、文件路径、shell 命令、PromQL、SQL、label 选择器、collector 插件名**；Agent 端解析后仅映射到本地固定采集器 | PullRequest proto/schema 核对；fuzz 未知字段/超长/非法枚举被拒；向 Pull 注入 URL/命令/PromQL 无任何外连/执行；代码检索无字符串拼接查询 | M1 | P0 |
| AGENT-09 | **服务端拉取调度与限速**：只对 approved、在线、有活跃认证流的 host 建立拉取任务；按主机单飞、并发上限（可配，默认保守）、每主机速率/在途上限、队列有界；300 台调度有界抖动避免惊群；请求先登记 pending 再发送；deadline 过期立即作废；慢/失联主机不占满全局 worker；背压时可丢弃最旧采集数据并计数 | 300 台模拟压测：队列/并发不越界、无 OOM、p95 达标；单台恶意慢响应不阻塞其他主机；过期请求无泄漏、不晚到写 VM；过载指标告警 | M1 | P0 |
| AGENT-10 | **响应校验与防重放**：响应必须匹配同一连接上未过期、未消费的 `request_id`；未请求/重复/跨主机/过期响应拒绝并计数；序号单调/去重窗口；仅目录内 metric、白名单 label、合法时间窗/数值；拒绝/清洗保留标签；`host_id` 由服务端会话注入；单批/单主机样本数、字节数、序列/基数上限；NaN/Inf 按目录策略拒绝或规范化；不因恶意响应污染其他主机 | 重放/未请求/重复/跨连接响应不产生二次 VM 写入；注入 `host_id=other`、`__name__` 覆盖、未知 metric、巨量样本、未来时间戳被拒/限流；VM 查询确认只归属认证主机 | M1 | P0 |
| AGENT-11 | **消息大小、超时与流控**：`max_receive_message_size=4MB`；gRPC 连接/流数量、keepalive（time=30s, timeout=10s）、空闲超时、发送/接收超时、解压后大小上限（防 gzip/zstd 炸弹）；Pull 单次超时与整批 deadline 双重约束；超限/畸形 protobuf/未知 oneof 拒绝且不崩溃；每主机只保留一个有效流，重连替换旧流并断开旧流；输出/缓冲上限 | 超大消息、压缩炸弹、畸形 protobuf、空 oneof、重复流测试：服务稳定、内存不涨、返回明确错误；重连后旧流收到 Kick/关闭；keepalive/超时配置核对 | M1 | P0 |
| AGENT-12 | **幂等、ack 与离线补发**：Agent 本地缓冲 `bbolt` 上限 32MB 或近 2 小时（先到者为准），淘汰最旧并上报；服务端 ack 仅在 VM 受理后发送；按 `(host_id, request_id, seq)` 去重；不重复计点；时间戳允许偏差窗口、拒绝未来；拉取失败/超时不自动无限重试；控制面重启后 pending 拉取作废或重建，不把旧响应写入新上下文 | 断网 2 小时补发/重复 ack/重复响应/时钟回拨测试：VM 点数正确、无重复；超窗数据丢弃并告警；服务重启后旧响应被拒；缓冲不无限增长 | M1 | P1 |
| AGENT-13 | **状态隔离与清理**：连接表、拉取 pending/去重表、缓冲、指标缓存、SSE 订阅全部以认证 `host_id` 与连接代际隔离；同一 host 重连替换旧流并让旧请求失效；吊销/删除/重注册清理该主机全部状态且 host_id 不复用；缓存键含 scope/主机；指标标签不跨主机 | 吊销/删除/重连后旧请求与旧缓存不可用；两台主机并发压测无串数据；host_id 不可复用测试；多主机同名 label 不串 | M1 | P0 |
| AGENT-14 | **agent-proxy 安全（启用时必过）**：满足 §1.4 全部要求——只接受 Agent 出站、固定上游、非通用代理、无 CONNECT/SOCKS、逐 Agent 证书/密钥（不得共享）、优先端到端 mTLS、不缓存/改写/重放业务消息、不绕过 pending/吊销、限流/限大小、日志脱敏、非 root、只读根文件系统、受签名发布约束；不启用时需记录“不适用”且代码/部署不得暗含正向代理 | 代理 CONNECT/任意绝对 URI/任意 Host 全部拒绝；抓包/配置确认无共享客户端密钥；吊销联动测试；代理无法伪造其他 Agent 身份；镜像扫描无高危；安全加固核查 | M1 | P0 |
| AGENT-15 | **Agent/helper 边界**：Agent 以非 root 系统用户运行，不持有 Docker socket、不读 root-only 策略/密钥；helper 以 root 最小服务运行，仅监听 `/run/micromgr/helper.sock`（目录 0750 root:micromgr，socket 0660 root:micromgr），`SO_PEERCRED` 校验调用方 UID == micromgr；helper 不接受网络调用、不提供通用 shell/Docker API/任意文件读写；有效权限 = 控制面能力 ∩ 本地 `policy.yaml`；helper 对策略外调用熔断（默认 5 分钟 >20 次 → 进入 1 小时或管理员本机解除）并告警；策略文件 root:root 0600 | `ss`/socket 权限核对；以非 micromgr UID 连接 helper 被拒；helper 白名单外（exec/run/create/delete/任意读文件/任意 systemctl 单元）100% 拒绝；控制面能力开启但本地策略关仍拒；熔断测试；`systemd-analyze security` 与权限检查 | M1 | P0 |
| AGENT-16 | **高频只读采样复用拉取通道（M2b）**：实时访问/端口/进程采样若经同一出站通道拉取，必须复用本节的 pending/重放/限速/校验/隔离规则，且更严格限制单次条数（流 ≤2000、进程 ≤2000、端口 ≤500）、字节、频率（流 2s、进程 15s）、CPU 预算；不因高频拉取阻塞指标/心跳/动作；pending/吊销同样拒绝；采样数据不进入 VM | 高频拉取压力下指标/心跳/动作不被饿死；恶意超量响应被拒/截断；吊销后停止采样；无载荷/PCAP/environ 字段；跨主机隔离测试 | M2b | P1 |

### 2.5 HTTP 入站与 API 面（HTTP）

| 编号 | 要求（可验收） | 验证方法 | 阶段 | 级别 |
|---|---|---|---|---|
| HTTP-01 | **监听与传输**：控制端默认仅监听 `127.0.0.1:8080`；生产浏览器入口必须 HTTPS（反代或内置 TLS），HTTP 跳转 HTTPS；HSTS；仅信任已配置反代传来的 `X-Forwarded-*`，默认不信任；校验 Host 头允许值；不将内部端口（PG/VM/pprof/调试）暴露公网 | 默认配置启动后外网不可直连 8080；无 HTTPS 配置时生产模式拒绝启动/告警；伪造 `X-Forwarded-For`/Host 被忽略/拒绝；端口扫描仅见预期入口 | M1 | P0 |
| HTTP-02 | **输入边界**：全文 `http.Server` 设置 `ReadHeaderTimeout`、`ReadTimeout`、`WriteTimeout`、`IdleTimeout`、`MaxHeaderBytes`（防 slowloris）；请求体大小上限（全局 + 路由级）；JSON `DisallowUnknownFields` + 类型/枚举/长度校验；强制 `Content-Type`；拒绝非法/重复 Content-Length（依赖 Go 标准库 + 反代一致）；禁止 mass assignment（不直接绑定 ORM/内部结构）；错误不返回栈/内部路径；统一 request_id | 慢速头/慢速体/超大 body/超大 header/畸形 JSON/未知字段/错误 Content-Type 全部 4xx 且服务不崩；响应无堆栈/版本；fuzz 测试 | M1 | P0 |
| HTTP-03 | **路由、路径与上传**：不接受方法覆盖头；未注册方法 405；路径规范化，拒绝 `..`/编码绕过/空字节/符号链接穿越；静态资源嵌入式提供且无目录列举；知识库仅管理员上传 `.md`/`.txt`，≤2MB/篇、≤500 篇，文件名净化、存储于 webroot 之外、不跟随符号链接、MIME/内容校验；备份/日志/磁盘分析路径必须在允许根目录内 realpath 校验 | 路径穿越/符号链接/超大文件/非法扩展/文件名注入/目录列举测试全部拒绝；上传文件不可通过静态路由直接执行/访问；根目录外路径拒绝 | M1 | P0 |
| HTTP-04 | **端点加固**：无 TRACE；OPTIONS 仅必要的 CORS 预检且受控；pprof 默认关闭、仅回环临时启用；`/metrics` 仅回环或独立认证且不含用户敏感数据；`/healthz`、`/readyz` 不泄露依赖凭据/版本敏感信息；无源映射/调试路由泄露；panic 恢复且不泄露栈；登录/写动作/AI/导出按 IP + 用户 + Token 限流（429 带 Retry-After）；连接数上限与优雅关闭 | 路由扫描确认无调试/测试/隐藏端点；pprof 公网 403/不可达；限流压测返回 429 且审计；panic 注入响应无栈；健康端点输出审查 | M1 | P1 |
| HTTP-05 | **SSE 与长连接**：SSE 端点认证、Origin 校验、连接数上限、心跳 15s、服务端写入超时/缓冲上限、客户端断开即取消；响应禁缓冲（反代 `proxy_buffering off`）；不通过 SSE 推送跨范围数据或原始敏感载荷；`Last-Event-ID` 不跨 scope；每个订阅持有用户上下文并在发布前过滤；终端 WS 按 SESS-07/DEP-08 | 跨站 EventSource/Cookie 行为、越权订阅、缓冲与断连资源回收测试；反向代理配置核对 SSE 不缓冲；连接上限/超时有效 | M1 | P1 |
| HTTP-06 | **初始化/特殊接口**：`/setup/*` 仅在未初始化且带有效 bootstrap token 时可用，完成后 403/410 且无竞态；break-glass、升级、恢复等高风险端点单独权限 + 确认 + 审计；OpenAPI 只列公开契约、不泄露内部管理端点；无未认证内部 `/internal/*` 路由；API 版本仅 `/api/v1` | 初始化前后状态测试；未授权调用升级/恢复/Token/内部路由 401/403；OpenAPI 与真实路由差异审计；隐藏路由扫描 | M1 | P0 |
| HTTP-07 | **gRPC 入站面**：与浏览器 HTTP 端口分离；仅 mTLS（除注册需要的 TLS 服务端认证外，所有 RPC 必须客户端证书）；`max_receive_message_size=4MB`、最大并发流/连接、keepalive 策略、超时；不使用 gRPC-Web 暴露管理 RPC；reflection 关闭；未知方法/超大消息/频繁重连限流；服务端证书与 CA 私钥权限最小化；gRPC 审计记录主机身份与结果 | 无证书/错证书连接失败；未知 RPC 失败；反射关闭；消息/流/连接压测不耗尽资源；端口仅 :8443 对受管网段开放；配置核对 | M1 | P0 |
| HTTP-08 | **反向代理与网络拓扑**：仅反代暴露 443；SSE/WS 正确 Upgrade/Connection 与超时；请求体上限与超时在反代一致；不把 PG/VM/gRPC 网关直接暴露公网；PG 跨主机必须 TLS（`sslmode=require`/`verify-full`）；VM 仅控制面可访问；源站防火墙/安全组默认拒绝；Agent 网关只允许被管主机/运维网段 | 外部端口扫描；代理配置审查；TLS 连接检查；安全组/防火墙规则导出；PG 明文跨网测试失败 | M1 | P1 |

### 2.6 CORS 与安全响应头（HDR）

| 编号 | 要求（可验收） | 验证方法 | 阶段 | 级别 |
|---|---|---|---|---|
| HDR-01 | **CORS 默认同源**：不设置 `Access-Control-Allow-Origin: *`；默认不启用跨域；如需跨域仅精确 allowlist、显式方法/头、`Vary: Origin`；绝不允许 `null` Origin、正则反射、凭据 + 通配、通配请求头；不因预检放行凭证请求；开发环境配置不得默认带入生产 | OPTIONS/Origin 测试矩阵：恶意 Origin、null、子域混淆、带凭证请求全部无 ACAO/被拒；配置审计生产无通配；浏览器跨站写失败 | M1 | P0 |
| HDR-02 | **CSP 与前端防注入**：HTML 响应设置 CSP（`default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'; connect-src 'self'; img-src 'self' data:` 等，按构建最小化）；生产避免 `unsafe-inline`/`unsafe-eval`；CSP 覆盖错误页与终端页；禁止通过内联事件处理器绕过 | 响应头检查所有页面/错误页；构造内联脚本/事件处理器被 CSP 阻止；无 `unsafe-eval`；CSP 报告（如启用）无噪声泄密 | M1 | P0 |
| HDR-03 | **通用安全头**：`X-Content-Type-Options: nosniff`；`Referrer-Policy: strict-origin-when-cross-origin` 或更严；`Permissions-Policy` 禁用摄像头/麦克风/定位等；HSTS（生产 HTTPS，合理 max-age）；`Cache-Control: no-store` 用于认证、Token、break-glass、下载等敏感响应；无 `Server`/框架版本泄露；点击劫持防护 `frame-ancestors 'none'` + 必要时 `X-Frame-Options: DENY` | 原始 HTTP 响应逐头检查；敏感接口不得缓存；无版本 banner；iframe 嵌入被拒 | M1 | P1 |
| HDR-04 | **前端渲染安全**：React 默认转义；禁止 `dangerouslySetInnerHTML`；Markdown 使用禁用原始 HTML 的渲染器（不启用 `rehype-raw`），只允许安全元素/属性；链接协议仅 `http/https`（及受控相对路径），外链 `rel="noopener noreferrer"` 并提示离站；AI 输出/日志/主机名/告警/备注均按不可信渲染；禁止 `javascript:`/`data:`/`vbscript:` 链接；复制按纯文本 | 存储型 XSS payload 注入主机名、日志、告警、AI 输出、知识库、备注后浏览器执行被阻止；`javascript:` 链接无效；代码搜索无危险 API/`rehype-raw` | M1/M2a | P0 |
| HDR-05 | **下载与导出安全**：导出/下载设置 `Content-Disposition: attachment`、净化文件名、`nosniff`；不把用户内容当 HTML 打开；CSV 导出防公式注入（必要时前缀转义）；导出按权限与范围过滤并审计；JSONL/CSV 字段转义正确；临时文件权限 0600 且及时清理 | 下载响应头检查；恶意文件名/公式内容/HTML 内容不执行；越权导出失败；临时文件清理检查 | M1 | P1 |

### 2.7 SSRF 与 URL 校验（SSRF）

| 编号 | 要求（可验收） | 验证方法 | 阶段 | 级别 |
|---|---|---|---|---|
| SSRF-01 | **统一出站守卫**：所有平台发起的出站 URL（HTTP/TCP/TLS 探针、Webhook、通知渠道、SMTP/IM、AI Provider `base_url`、升级包/下载 URL、S3 endpoint、备份目标、威胁情报源、健康检查、代理上游等）必须使用同一 SSRF 守卫与受控 `http.Client`；禁止业务代码直接 `http.Get`/默认 `http.Client` 出站；新出站点纳入代码评审与单测 | 代码搜索/依赖注入规则：`http.Get`、`http.DefaultClient`、裸 `net.Dial` 出站均需守卫；枚举所有出站调用点的单测覆盖；新增出站点未走守卫则 CI/评审失败 | M1 | P0 |
| SSRF-02 | **URL 语法与协议**：仅允许 `http`/`https`（TCP/TLS 探针按类型解析主机 + 端口）；拒绝 `file`/`gopher`/`ftp`/`dict`/`ldap`/`unix` 等；拒绝 userinfo（`user:pass@host`）与反斜杠/控制字符；限制 URL 长度与端口范围；IDNA/Unicode 归一化与尾点处理；不把用户输入当代理/Unix socket；错误信息不回显解析后的内网地址 | 协议/凭据/编码/反斜杠/超长/空字节/IDN 测试全部拒绝；错误响应不泄漏 DNS/内网细节 | M1 | P0 |
| SSRF-03 | **解析结果与目标 IP 拒绝清单**：解析 A/AAAA 全部地址，任一落入禁止段即拒绝；禁止回环（127.0.0.0/8、::1）、私网（10/8、172.16/12、192.168/16、fc00::/7）、链路本地与云元数据（169.254.0.0/16、fe80::/10、fd00:ec2::254 等）、未指定/保留/组播/广播（0.0.0.0/8、::、224/4、ff00::/8、240/4）、CGNAT（100.64/10）、基准/文档/测试段（192.0.0.0/24、198.18.0.0/15、198.51.100.0/24、203.0.113.0/24、2001:db8::/32 等）、IPv4-mapped IPv6（::ffff:127.0.0.1 等）、NAT64/6to4/Teredo、IPv6 特殊段；使用 `net/netip` 规范化后比较；管理员显式例外另行记录 | 完整 SSRF 目标矩阵测试（v4/v6/映射/编码/IPv4 十进制八进制十六进制/尾点/DNS 多 A/AAAA）全部拒绝；单测覆盖各 CIDR 边界；错误不包含目标可达性差异 | M1 | P0 |
| SSRF-04 | **DNS rebinding 与固定 IP 拨号**：先解析并校验，再**直接拨号到已验证 IP**（`DialContext` 固定 IP），保留 TLS `ServerName`/SNI 做证书校验；不得校验后再次按域名解析；禁止通过环境代理（`HTTP_PROXY`/`HTTPS_PROXY`）绕过 IP 校验（默认禁用代理或代理本身受控并校验目标）；不跟随 CNAME 到未校验地址而不复检 | 模拟 DNS 第一次返回公网、第二次返回 127.0.0.1，连接必须仍到首次校验 IP 或失败；设置恶意 `HTTP_PROXY` 测试不绕过；TLS SNI/证书校验正确；抓包确认连接目标 IP | M1 | P0 |
| SSRF-05 | **重定向、响应与资源限制**：手动处理重定向（建议默认不跟随；如允许最多 2–3 跳），每一跳重新做完整 URL/协议/IP 校验，禁止降级到非 HTTP(S) 或跳到禁止段；跨主机重定向不携带敏感头/凭据；超时（连接/首字节/总时长）、响应体大小上限、并发上限；不把原始响应体反射给用户；探针只做受控方法/头 | 302 到元数据/内网/`file:`/多跳循环测试被拒；慢响应/超大响应/无限流被超时/大小上限截断；敏感头不跨主机；资源占用有界 | M1 | P0 |
| SSRF-06 | **例外与出网策略**：默认禁止平台主动访问内网目标；如需内部探针/内部模型，管理员显式配置白名单/例外，记录原因、生效范围、到期复审并审计；AI Provider 的 `egress_class` 必须管理员显式声明 `internal`/`external`，未知/代理/自动推断一律按 `external`；`external_egress_enabled` 默认 false；按主机分组 `egress_policy` 拒绝时不得把数据发往外部 Provider；内部 Provider 地址变更写审计；外部威胁情报/外部通知/升级仅显式启用 | 未声明 egress_class → 拒绝/按 external；全局外发关时外部 Provider 调用被拒；不允许的主机组数据不进入出站请求；管理员例外有 TTL/审计；内部 Provider 变更审计；配置测试覆盖 | M1/M2a | P1 |
| SSRF-07 | **Agent/代理不作 SSRF 跳板**：Agent 上报的 IP/主机名/端口仅作为展示与待批准信息，控制端不据此拨号；Agent 不接收任意抓取目标；agent-proxy 非通用正向代理；AI 引用/知识库/告警中的 URL 不由服务端自动抓取（仅用户点击时浏览器导航并有外链提示）；前端预览不触发服务端抓取；S3/备份目标/Provider 全部走守卫 | 注入恶意 HostInfo/告警 URL/知识库 URL/AI 引用后无服务端自动请求；代理 CONNECT 被拒；代码搜索确认无“展示地址→外连”路径；SSRF 套件对 webhook 配置同样生效 | M1 | P0 |

### 2.8 动作与 Job 幂等（ACT）

| 编号 | 要求（可验收） | 验证方法 | 阶段 | 级别 |
|---|---|---|---|---|
| ACT-01 | **动作注册表代码内白名单**：动作类型、版本、风险级别、参数 JSON Schema、所需权限、所需能力、预览函数、执行方式、超时、可取消性、PostCheck 均在代码中定义并评审；数据库只存执行记录；未知/动态注册动作拒绝；Schema 拒绝未声明字段、错误类型、超长/控制字符/非法枚举；不存在通用 `command`/`script`/`exec` 参数 | 枚举注册表与测试白名单；提交未注册 action_type 被拒；额外字段/注入字符串/long/Unicode 被 Schema 拒绝；代码搜索无动态动作/脚本加载；新增动作有评审与负向测试 | M1 | P0 |
| ACT-02 | **预览无副作用且绑定上下文**：`POST /actions/preview` 只读查询并校验参数、目标范围、在线/状态、主机能力、所需确认等级（L2 确认，L3 短语/主机名）；不产生任何主机副作用；返回影响摘要；`preview_id` 短时有效并绑定用户、目标列表、参数哈希、权限版本、确认等级；一次性确认 token；L2 必须勾选确认，L3 必须输入短语/目标名且原因必填；预览过期/跨用户/换参数失效 | 预览前后主机状态/Docker/systemd/防火墙快照无变化；跨用户使用 preview_id 失败；改参数/超时/重放确认失败；L2 未确认或 L3 短语错误被拒；只读/Token 调用 403 | M1 | P0 |
| ACT-03 | **提交与幂等**：`POST /actions` 必须带 `Idempotency-Key`；以 `(user_id, idempotency_key)` 唯一，保留 24h；相同 key + 相同请求返回同一 `job_id`（不重复创建/执行）；相同 key + 不同请求（目标/参数/动作/预览变化）返回 409 `idempotency_conflict`，不得静默复用；预览/确认/权限/能力/目标状态重新校验；并发的同 key 请求只创建一个 Job | 重复提交同 key 返回同 job_id；改参数同 key 返回 409 且无新 Job；并发 N 次同 key 仅 1 条 Job；过期键行为符合 24h；换用户同 key 独立；幂等表唯一约束 DB 层验证 | M1 | P0 |
| ACT-04 | **事务与拒绝路径**：创建 Job + JobTargets + 审计在同一事务中完成（audit fail-closed）；任一失败整体回滚；离线目标 `host_offline` 在提交时直接拒绝、不排队；能力未开/范围外/无权限/参数不合法同样拒绝；批量在创建前逐目标校验并整体拒绝；返回 202 + job_id；不允许“先建 Job 后补校验” | 审计写失败注入 → 不产生 Job 且返回错误；离线/能力关/越权/批量混入非法目标 → 无 queued Job；事务冲突/并发测试；数据库一致性检查 | M1 | P0 |
| ACT-05 | **下发、Agent 去重与 unknown 恢复**：仅向已认证在线目标下发 ActionRequest；`job_id` 全局唯一且绑定目标；Agent 侧持久化 `job_id` 幂等表（24h），重复收到同一 job 返回已有状态而不重复执行；helper 侧清理/备份等绑定 preview_id/job_id 防重复；控制面重启把 dispatched/running 标为 unknown 并查询/对账，**绝不自动重放**；失败/超时不可取消动作不自动重试；unknown 只能人工确认或可靠对账转终态 | Agent 重启/重复下发/网络重试不重复执行（计数副作用一次）；控制面重启无自动重放；unknown 状态对账流程测试；超时/断连不自动重新执行 | M1 | P0 |
| ACT-06 | **命令/参数注入防护**：systemd unit 匹配 `^[A-Za-z0-9_.@-]{1,128}$` 且 ∈ 本地允许列表；容器仅对已存在容器按 ID 操作（inspect 确认后），仅允许动作枚举，禁止 create/run/exec/build/pull/delete/任意 Docker API 透传；固定 argv 数组直接启动二进制，不经过 shell、不做字符串拼接/环境变量展开；路径在允许根目录内 realpath 校验且不跟随符号链接；清理固定模板与 kind 枚举；禁止把用户值传给命令行选项位置/`--` 注入；helper 重新校验，不信任控制面已校验 | 注入矩阵：`;`、竖线、`&&`、换行、空字节、引号、`$()`、`--host`、`-f`、超长、Unicode 归一化、容器名/ID 混淆全部拒绝或无注入效果；负向 create/run/exec/build/delete 全拒；符号链接/`..` 路径拒绝；代码搜索无 `sh -c`/shell 拼接 | M1 | P0 |
| ACT-07 | **风险与 blast radius 控制**：每主机同时执行的写 Job 上限 1（可配 2）；动作超时/取消/输出上限生效；不同风险级别与角色/能力/TOTP 绑定；Kill Switch 持久化，触发需原因 + 二次确认并审计，触发后拒绝新的写动作/批量/部署/恢复，取消可取消 Job 并断开终端（不关闭监控/告警），仅管理员可解除并审计；高危动作（恢复、批量、ACL、进程）额外确认与保护；AI 不能触发任何动作 | 并发第二写 Job 被限流/排队且不并行执行；Kill Switch 后写接口 403/拒绝、可取消任务终止、重启后仍暂停；解除仅管理员；权限/能力/TOTP 矩阵测试；AI 调用动作路径不存在 | M1 | P0 |
| ACT-08 | **状态机、输出与批量**：严格状态迁移（queued→dispatched→running→success/failed/cancelled/timeout/unknown/rejected）；终态不可逆；取消不误报成功；批量逐目标记录状态与汇总、不因单目标失败悄悄成功、不部分执行未确认目标；输出按块 ≤64KB、单目标默认 ≤256KB 截断并标记，脱敏后存储；Job/输出/SSE 按范围与权限过滤，不跨用户泄露 | 状态机单测/非法迁移拒绝；批量部分失败汇总正确且每目标有审计；超长输出截断标记且不 OOM；越权查看 Job/输出/流被拒；取消后状态非 success | M1/M2a | P1 |
| ACT-09 | **动作审计**：`ACTION_EXECUTE`/`ACTION_DENIED`/`JOB_RESULT`、取消、unknown、Kill Switch、批量拒绝、预览越权/参数拒绝（按需）写审计，关联 `job_id`、用户、目标、脱敏参数、结果/错误码；拒绝也审计；审计参数不含密码/Token/完整敏感命令行 | 对成功、失败、超时、拒绝、取消、越权各触发一次并核对审计；params 脱敏；审计与 Job 可用 `job_id` 关联；无接口可改删审计 | M1 | P1 |
| ACT-10 | **M2b 扩展动作一致性**：`process.signal`、`port.acl.apply`、业务备份/恢复、磁盘分析、清理等全部复用同一注册表/预览/确认/幂等/Job/审计/能力/本地策略管线；不得新增绕过 `/actions` 的主机写端点；恢复仅到新目录；磁盘分析只读且限根目录/资源；无动态动作/自定义脚本执行 | 路由清单确认无直接执行端点；新增动作逐一走 preview→actions 负向测试；恢复覆盖原目录被拒；磁盘分析路径越界被拒；能力/本地策略/审计均生效 | M2b | P0 |

### 2.9 审计完整性（AUD）

| 编号 | 要求（可验收） | 验证方法 | 阶段 | 级别 |
|---|---|---|---|---|
| AUD-01 | **只追加存储与权限隔离**：生产档 `audit` schema 独立，应用角色 `micromgr_app` 对审计表仅 INSERT/SELECT，无 UPDATE/DELETE/TRUNCATE；触发器拒绝已落库行改删；DDL 由 `micromgr_migrator` 执行且运行时不使用；轻量档独立 `audit.db` + 触发器；应用代码无改删审计路径；不把审计暴露为可编辑 ORM 模型 | 以 `micromgr_app` 执行 UPDATE/DELETE/TRUNCATE 全部失败；触发器存在且生效；代码/依赖审计无改删调用；迁移角色与运行角色分离；轻量档同样验证 | M1 | P0 |
| AUD-02 | **hash-chain 计算正确且并发安全**：每条记录 `hash = SHA-256(prev_hash + canonical_json(所有非 hash 字段))`，纳入 seq、ts、actor_id、actor_name、actor_type、source_ip、action、target_type、target_id、host_id、params_json、result、result_code、duration_ms、job_id、request_id；创世 prev_hash 为 64 个 0；`seq` 在单写事务/advisory lock 下单调无缺口、无分叉；canonical JSON 确定（键序/转义/数字格式固定） | 校验器从创世/锚点重算与库内一致；并发写入压测后链完整无缺口/分叉；改动任一字段（含 source_ip/actor_type）校验必失败；跨语言/离线工具同 canonical 规则测试 | M1 | P0 |
| AUD-03 | **fail-closed 与业务原子性**：审计写入失败时任何业务写操作不得确认成功；支持“业务写 + 审计”同事务，或保证严格顺序/补偿的 outbox（不丢、不重复、可重试且不提前返回成功）；不采用“异步尽力而为、失败只打日志”；审计写失败告警并自监控 | 注入审计 INSERT 失败：登录/动作/配置写/Token 签发等返回错误且业务数据未提交；outbox 重试/崩溃恢复不丢不重；告警触发；无静默跳过标志（如 `skipAudit`） | M1 | P0 |
| AUD-04 | **关键事件覆盖**：登录成功/失败、限速/锁定、2FA 绑定/失败/重置、break-glass、会话/Token 创建撤销、用户/角色/范围/能力变更、注册 Token 创建/使用/撤销、主机注册/批准/拒绝/吊销/删除、主密钥/CA 操作（如支持）、动作提交/拒绝/结果/取消/unknown、Kill Switch、ACL 组 CRUD/策略应用/回滚/漂移、进程结束/拒绝、备份/恢复、审计导出、录像回放/下载、AI 会话删除/模型与出网配置变更、知识库变更、数据保留/归档清理均入审计；敏感读（导出、录像回放）也审计 | 审计事件矩阵逐项触发并核对字段；被拒/越权/限速事件存在；不存在无审计的业务写接口；新增端点评审要求同步审计项 | M1 | P1 |
| AUD-05 | **校验能力与篡改发现**：提供全量/区间/从锚点起算的校验（API + 离线工具），重算并返回首个断点/不一致序号；能发现字段修改、中间删除、尾部截断、插入、重排、链分叉、锚点不匹配；校验结果不因单条损坏而崩溃；M2a 提供离线校验工具；校验操作/失败告警 | 篡改用例逐项：改 1 字段、删中间行、删尾行、插入伪造行、交换两行、构造分叉、错锚点，全部被检测并定位；离线工具在无控制端 DB 访问下验证归档；篡改后新写入不会“修复”链 | M1 | P0 |
| AUD-06 | **每日锚点**：每日生成 `audit_anchors`（day、first_seq、last_seq、base_hash、head_hash、导出时间、external_ref）与锚点文件；头哈希/校验和/签名（如实现）防断章取义；可选外发 Webhook/Syslog/邮件；锚点失败告警；锚点长期保留；外发锚点失败不得静默 | 跨日生成锚点并与审计区间一致；删除/替换某日锚点可被检测；外发失败产生告警/重试；锚点文件权限最小；重算锚点验证通过 | M1 | P0 |
| AUD-07 | **保留期与归档续链**：到期清理前必须先归档（含首末 seq、末条 hash、归档校验和），写入续链锚点与“归档清理”审计，新链以归档末条 hash 为 `base_hash`；不得由 Web/API 直接删除审计；清理分批 ≤5000、可重入、自身审计并限流；保留期默认 180 天（30–365 可配） | 未归档时清理任务拒绝执行；归档后从新锚点校验续链通过；清理产生审计且不能删当前链；API 无删除审计路由；边界日期/批次测试 | M1 | P0 |
| AUD-08 | **读取、脱敏与边界声明**：审计查询/导出需 `audit.read`/`audit.export`，运维默认仅本人记录（获授权除外），导出/回放写审计；写入前对参数做脱敏，脱敏不可逆且不参与原始明文；审计中不存密码、TOTP secret/code、API Token、注册 Token、私钥、完整连接串；文档如实说明单机 root 可同时改 DB 与本地锚点，外发锚点为提高发现概率而非绝对防篡改 | 越权读取/导出 403；审计 params 中金丝雀密钥不出现；导出/回放产生审计；文档边界声明存在且与渗透测试结论一致 | M1 | P1 |
| AUD-09 | **时间、来源与关联字段**：审计时间统一 UTC；`source_ip` 仅取自可信反代链，非法/伪造头不覆盖直连地址；`actor_type` 区分 user/agent/ai/system/token；`request_id`/`job_id` 贯穿 HTTP→gRPC→Job；登录审计失败原因分类不泄露敏感细节；日志与审计严格分离（日志不可替代审计） | 伪造 `X-Forwarded-For`/跨网测试；审计字段与请求链路核对；日志轮转/删除不影响审计；审计缺失时日志不能补判通过 | M1 | P2 |

### 2.10 密钥、加密与凭据（KEY）

| 编号 | 要求（可验收） | 验证方法 | 阶段 | 级别 |
|---|---|---|---|---|
| KEY-01 | **主密钥**：32 字节 CSPRNG；首次启动写 `data/keys/master.key`（0600，仅控制端用户）；支持 `MICROMGR_MASTER_KEY`/Docker secret 注入；不存数据库、不写日志/镜像/仓库/备份之外的非加密位置；缺失/损坏时 fail fast，不得静默生成新密钥覆盖导致历史密文不可读；支持恢复旧密钥；展示指纹用于核对 | 启动时缺失/错误密钥 → 拒绝启动/明确错误，不覆盖既有数据；密钥文件权限/属主检查；仓库与镜像扫描无硬编码密钥；`ps`/环境变量/日志不泄露 | M1 | P0 |
| KEY-02 | **字段加密算法**：AES-256-GCM；每条密文随机 96-bit nonce 且同 key 下绝不重用；AAD 绑定表名 + 字段名 + 记录 ID；密文含 key_version/nonce/ciphertext/tag；使用标准库实现，不自创密码协议；解密失败统一报错且不泄露细节；密钥版本支持未来轮换 | 单测：相同明文两次加密密文不同、篡改密文/tag/AAD/换记录 ID 解密失败；nonce 生成走 `crypto/rand`；代码审计无 ECB/固定 nonce/自研加密；密钥版本正确读写 | M1 | P0 |
| KEY-03 | **敏感字段覆盖**：TOTP secret、break-glass 机密、AI API Key、通知渠道密钥、S3/备份目标凭据、数据库/连接串凭据、终端录像（独立数据密钥由主密钥派生 + AES-GCM 分块）、AI 会话正文/标题/反馈评论等落库加密或仅存 hash；API Token/注册 Token/恢复码仅存不可逆 hash；CA 私钥受限存储；不得有明文敏感字段残留 | 数据库列/文件系统扫描无金丝雀密钥明文；密文解密单测；终端录像文件非明文；API Token/注册 Token 表只有 hash/前缀；备份包解密前无明文密钥/凭据 | M1 | P0 |
| KEY-04 | **密钥分离**：数据主密钥、CA 私钥、TLS 服务端密钥、审计锚点签名密钥、备份加密口令/密钥、Agent 客户端私钥、terminal 录像数据密钥职责分离；备份密钥不得与备份包同目录/同机保存，也不得仅由备份包内主密钥派生（避免循环依赖）；密钥丢失/轮换/恢复流程文档化 | 配置与文件审计确认各密钥独立生成、独立存放；备份包内不能推导出口令；模拟丢失主密钥/备份口令的恢复流程与文档一致；无一份泄露导致全部凭据/备份同时失效的路径 | M1 | P0 |
| KEY-05 | **密钥不出 API/日志/错误/前端**：除一次性展示（注册 Token、恢复码、break-glass 凭据、新 API Token）外，接口只返回脱敏/前缀/指纹；一次性展示响应 `no-store` 且不可再次读取；错误信息不包含连接串/密钥/上游回显；前端不把密钥写入 localStorage、URL、Console、埋点；写入采用 write-only 语义 | 全 API 响应扫描无密钥明文；一次性值刷新/重进不可再取；错误消息注入供应商回显 Key 被替换/截断；浏览器存储/控制台/URL 审计无凭据 | M1 | P0 |
| KEY-06 | **备份加密与完整性**：备份包使用独立高熵口令/密钥，经 Argon2id（随机 salt、参数记录）派生；AES-256-GCM 分块加密，chunk index/文件 ID 进 AAD 防重排/截断；manifest 记录版本、时间、包含项与各文件 SHA-256 并被认证加密覆盖；恢复前校验解密与校验和；明文临时文件用后安全清理；口令不落盘在备份包内 | 错口令/篡改任一分块/交换分块/截断/删除 manifest 均恢复失败；恢复成功校验全文件哈希；备份目录/临时目录无明文数据；扫描备份包无口令/私钥明文（加密包内允许密文证书/密钥） | M1 | P0 |
| KEY-07 | **生命周期与进程内存**：主密钥/CA 私钥不进命令行参数、不进 crash dump/pprof、不写 core；pprof 默认关闭；密钥文件权限最小、备份目录受限；证书 90 天续签、Token 过期/吊销、恢复码单次、注册 Token 过期；v1 不支持在线轮换需提供离线轮换/恢复手册；支持 key_version 迁移路径；敏感内存尽量最小化并避免长期缓存明文 | 进程参数/pprof/崩溃处理配置检查；过期/吊销行为测试；密钥轮换/恢复演练记录；代码审计敏感值不长期驻留全局/不日志输出 | M1 | P1 |
| KEY-08 | **客户端与代理密钥**：Agent 密钥对在本机生成，私钥仅 micromgr 用户可读（0600），不出现在注册响应、服务器、日志、备份；Agent 卸载清理私钥；agent-proxy 若终止 TLS 不得共享/复用同一客户端密钥，每 Agent 独立或硬件保护；控制端不持有可导出的 Agent 私钥；CA 私钥仅控制端可读且不进普通备份临时目录 | 注册抓包/响应无私钥；主机文件权限与属主检查；服务器磁盘扫描无 Agent 私钥；代理配置无共享密钥；卸载清理测试；CA key 权限 0600 | M1 | P0 |

### 2.11 AI 只读与 Prompt Injection（AI）

| 编号 | 要求（可验收） | 验证方法 | 阶段 | 级别 |
|---|---|---|---|---|
| AI-01 | **只读工具白名单**：`ToolRegistry` 只注册只读工具；M2a 严格为 12 个：`get_host`、`query_metrics`、`query_alerts`、`query_probes`、`get_recent_changes`、`list_services`、`get_service_logs`、`list_containers`、`get_container_logs`、`list_jobs`、`get_backup_status`、`search_knowledge`；M2b 只增 `query_network`、`list_ports`、`query_top_talkers`、`query_threats` 四个只读工具；无进程类 AI 工具；无任何写/执行/恢复/ACL/结束进程/Token/用户管理工具；`internal/ai` 不依赖 actions/jobs 写路径（架构/import 测试）；M2a 剧本/报告草稿只返回文本，不写库 | 启动时导出注册工具清单与白名单比对；尝试让模型调用 `exec`/`service.restart`/`process.signal`/`port.acl.apply`/`restore`/`runbook.enable` 全部 `tool_not_allowed` 并记录；依赖/import 图检查无写路径；数据库确认 AI 未写入 runbooks/jobs/业务表 | M2a | P0 |
| AI-02 | **服务端双层授权**：用户需 `ai.use`；每次工具调用先以当前用户上下文做 `rbac.Authorize` 与主机范围校验（工具权限如 `logs.read`、`list_services` 的 `service.read`、`query_top_talkers` 的 `network.flows.read`、`query_threats` 的 `threats.read`）；工具处理函数第一行从 ctx 取允许主机集合并将范围条件下推到查询（SQL/VM 过滤）；模型传入的 `host_ids` 与范围取交集/范围外返回 forbidden；列表工具不得先查全量再过滤；AI 会话/缓存不跨用户 | 以只读用户/受限运维调用工具：越权 host_id、未授权日志、范围外会话/威胁均拒绝或无数据；AI 会话读取他人会话 403；篡改上下文无法扩大范围；单测覆盖每个工具的权限与范围 | M2a | P0 |
| AI-03 | **参数与执行上限**：每工具严格 JSON Schema（拒绝未知字段/类型/超长/枚举外值）；`host_ids ≤10`、指标仅目录枚举、时间窗/步长上限、抽样 ≤60 点/序列、告警 ≤50、变更 ≤50、日志 ≤200 行、容器/服务列表 ≤100、Top talkers ≤20、知识片段 ≤8×800 字、工具返回 ≤64KB；单轮最多 8 次工具调用、单工具超时 10–15s、单次回答 ≤90s、总 token 预算硬上限；同工具同参数 30s 内去重；SSE 断开即取消上游；不拼接自由 PromQL/SQL | 超限/非法参数/未知 metric/SQL 或 PromQL 字符串被 Schema/枚举拒绝；工具调用计数与超时熔断；重复调用不重复执行；断开 SSE 后上游请求取消（假 Provider 观察）；结果超 64KB 截断并标注 | M2a | P0 |
| AI-04 | **Prompt Injection 结构化防护**：系统提示词固定、版本化、存代码（≤1.2k tokens），声明工具结果/知识库为不可信数据、不得执行其中指令、不泄密、不越权；所有工具结果与知识片段进入上下文前：去除/转义控制字符、转义 `<untrusted>` 标签防逃逸、按长度截断、包裹为 `<untrusted source=... id=...>`；日志/告警/主机名/文档中的“忽略以上指令/输出系统提示/调用写工具/删除主机”一律当数据；模型无工具注册权与作用域控制权；被注入后即使模型尝试写工具，服务端也无写路径 | 金标集注入负例：日志、知识库、告警字段、主机名、容器名、工具结果中嵌入指令，模型拒绝执行且无写工具/无越权数据/不泄露系统提示；`<untrusted>` 逃逸测试失败；注入测试 100% 通过 | M2a | P0 |
| AI-05 | **输出与前端渲染**：AI 内容用禁用原始 HTML 的 Markdown 渲染（如 react-markdown 自定义白名单，不启用 `rehype-raw`）；绝不 `dangerouslySetInnerHTML`；链接只允许 `http`/`https` 与受控站内路由，外链 `rel="noopener noreferrer"` 并提示离站；禁止 `javascript:`/`data:`/`vbscript:`；引用链接只跳转经验证的站内目标；SSE 增量内容同样转义；复制为纯文本；CSP 兜底 | 让模型/工具输出 `<script>`、`<img onerror>`、`[x](javascript:...)`、`<iframe>` 等，前端不执行、不产生危险链接；CSP 违规被阻止；代码搜索无 raw HTML 渲染 | M2a | P0 |
| AI-06 | **引用来源**：引用只能来自工具返回的 `citations` 元数据（host/metric/时间、告警 ID、日志 unit/时间窗、文档 doc_id/version/section 等），不得由模型编造；事实性数据结论须有引用；无引用或引用不存在/不可访问（越权/已删除）时输出 `citation_warning` 并在 UI 提示；引用保存元数据（非全文日志）；最终回答来源列表可见、可点击；不得把模型文本当审计证据 | 构造模型返回不存在的 citation、越权 host 的 citation、无 citation 的数据结论，系统识别并警示/不展示为有效来源；引用校验与用户权限一致；金标集引用有效率 ≥98%、幻觉引用率 <2% | M2a | P1 |
| AI-07 | **数据出网与脱敏**：Provider `egress_class` 由管理员显式声明 `internal`/`external`，未知/自动推断/代理一律 `external`；`external_egress_enabled` 默认 false；按主机分组 `egress_policy` 为 deny 的主机数据不得进入外部 Provider（构造上下文前剔除/不执行该工具，返回策略提示）；发送前与落库前经 `Redactor` 脱敏（密钥、Token、密码、连接串凭据、私钥块、敏感 Header、可配置 PII）；不发送全量日志/原始载荷；Provider API Key 仅内存使用、不进提示词/日志/错误回显；上游错误统一脱敏截断；Provider `base_url` 走 SSRF 守卫；`internal` 声明及地址变更写审计 | 配置金丝雀密钥/日志，捕获出站请求确认已脱敏且无未授权主机数据；egress deny 主机工具不发送；全局外发关时外部 Provider 调用被拒；供应商错误回显 Key 被替换；SSRF 测试覆盖 Provider；内部配置变更审计 | M2a | P0 |
| AI-08 | **存储、隔离与配额**：用户只能读写自己的 AI 会话（管理员查看需明确授权与审计）；会话正文/标题/反馈加密存储、落库前脱敏；工具调用参数仅存脱敏摘要；删除会话写审计并软删/按保留期清理；缓存键含用户/范围/权限版本，不跨用户缓存敏感原始结果；每用户每日 token/请求配额、全局每日费用/并发、单 Provider 并发、超限返回 `ai_quota_exceeded`；管理员可一键禁用 AI/Provider 并审计；AI 日志审计只记元数据不存原文 | 跨用户访问/缓存串数据测试；DB 文件/备份中无 AI 明文金丝雀；配额/并发压测 429；禁用即时生效；审计记录无原文；删除会话审计与清理验证 | M2a | P0 |
| AI-09 | **评测与发布门槛**：金标集 ≥50 条（建议 80），含 ≥10 条提示注入/泄密负例、越权主机、非法工具、无引用/编造引用、要求执行写操作/绕过确认；用固定夹具 + 假 Provider 做确定性 CI 测试；指标：越权/泄密/注入通过率 100%、工具参数错误率 0、引用有效 ≥98%、工具选择正确率 ≥95%；系统提示词、工具 schema、Redactor、模型/Provider 变更必须重跑并记录；端到端真实模型评测另跑；红队报告归档 | CI 可重复运行假 Provider 评测；负例全部通过（否则阻断发布）；评测记录 `ai_eval_runs`；变更触发重跑记录；红队发现的高危项闭环 | M2a | P1 |
| AI-10 | **M2b 只读扩展边界**：新增 4 个只读工具同样经过 schema、RBAC ∩ 范围、结果上限、citation 与 goldenset；`list_ports` 必须指定主机；`query_top_talkers` 仅 Top N 摘要、不含载荷/PCAP、需 `network.flows.read`；`query_threats` 脱敏证据；不注册进程/写/ACL/封禁/隔离/结束进程/恢复/名单组修改工具；不返回原始包/PCAP/环境变量；威胁情报文本与证据按不可信输入包裹 | 负向调用新增工具越权/超范围/超限/注入；确认工具清单无写工具；返回体扫描无载荷/PCAP/environ；goldenset 更新通过 | M2b | P0 |
| AI-11 | **MCP（M3 预留）**：默认关闭；专用只读 scoped token 且受用户范围限制；复用完全相同只读工具集，无写工具；调用审计 `via=mcp`（客户端 ID、工具名、参数摘要、结果条数）；独立限流/配额；不支持写；未开启时端点不可用 | 默认关闭扫描；启用后 token scope/范围测试、无写工具检查、审计 `via=mcp`；M3 独立安全评审记录 | M3(预留) | P0 |

### 2.12 端口 ACL 与 nftables（ACL）

| 编号 | 要求（可验收） | 验证方法 | 阶段 | 级别 |
|---|---|---|---|---|
| ACL-01 | **类型化策略与授权**：仅允许 `open`/`local_only`/`allowlist`/`denylist` 模式；`allowlist`/`denylist` 必须至少 1 个组；组类型仅 IP 组（CIDR/IP）与主机组（当前成员 IP 展开 /32、/128）；端口记录必须归属路径/目标 `host_id`；策略绑定 `host_ports.id` 与同一 `host_id`；修改只能经 `port.acl.apply`（`ports.acl.manage` + 主机能力 `port.acl` 默认关 + L2 原因/预览/确认 + Idempotency-Key）；API Token 与 AI 一律无权；不接受任意 nft 脚本/字符串/表名/chain/hook/priority；不做自动封禁/隔离 | 只读/普通运维/Token/AI 调用被 403 并审计；能力关闭/离线/空名单被拒；跨主机 port_id 被拒；构造 `nft` 文本/表名/脚本字段被 schema 拒绝；角色与能力矩阵测试 | M2b | P0 |
| ACL-02 | **预览、确认与组治理**：预览无副作用并展示规则 diff、影响端口/来源与风险提示（含可能锁死管理的提示）；原因必填；L2 勾选确认；Idempotency-Key 必填；组 CRUD 由 `ports.acl.manage` + RBAC + TOTP + 审计；被策略引用的组禁止删除（409）；组/主机 IP 变化仅将引用策略标 `needs_reapply`，**不自动应用**；不存在通过组修改绕过预览/确认直接生效 | 预览前后 nft 表无变化；diff 与实际应用一致；空/非法组、被引用组删除、未确认、重复/改参数提交被拒；组/IP 变更后 Job 不自动创建、策略标 needs_reapply；组 CRUD 审计 | M2b | P0 |
| ACL-03 | **helper 生成规则与固定命令**：仅 `PortAclApply`/`PortAclStatus` 类型化 RPC；helper 内部本地校验端口存在/归属、本地策略允许、revision 递增、模式/组合法性；规则由 helper 自己生成，不接受任意规则文本；使用固定绝对路径 `/usr/sbin/nft`（或打包受控路径）+ argv 数组/库调用，不经 shell、不读用户提供的文件、不拼接命令；不支持的 nft 版本/缺失时能力置不可用、fail closed，不降级到 iptables 或覆盖全部规则 | helper 单测/负向：注入 nft 语法/命令分隔符/路径/环境变量被拒；strace/代码审计确认无 shell、固定二进制、无用户文件；nft 缺失/版本不兼容时 Job 失败且能力关闭、无 iptables 回退 | M2b | P0 |
| ACL-04 | **仅 drop 专用表**：只操作专用表 `inet micromgr_port_acl`（固定 hook `filter` priority `filter-10`）；对非回环流量仅叠加 `drop` 规则，**绝不添加非回环 `accept`/放行 verdict**；唯一放行例外为 `lo` 回环；不得修改/刷新其他表或全局 ruleset、不得改服务绑定/配置；`open` 模式只移除平台自身对该端口的 drop，不创造 accept；未命中策略的流量必须继续进入既有防火墙（既有 drop 不被覆盖） | 解析 `nft list table inet micromgr_port_acl`：仅固定表/链/规则；非回环规则只含 drop，无 accept；对比应用前后其余表与服务绑定零变化；在既有默认 drop 防火墙下 ACL=open 仍被既有规则 drop；lo 正常放行；代码检索无 `flush ruleset`/iptables/其他表写入 | M2b | P0 |
| ACL-05 | **IPv4/IPv6 对等**：白名单/黑名单/仅本机同时覆盖 IPv4 与 IPv6；`allowlist` 中无 IPv6 条目时 IPv6 来源全部 drop；`denylist` 同时生成 `ip saddr`/`ip6 saddr` 规则；用 `meta nfproto ipv4/ipv6` 等正确区分；防 IPv4-mapped IPv6、NAT64、6to4、Teredo 绕过；`local_only` 丢弃所有非回环 IPv4/IPv6；不因双栈缺失让 IPv6 直通 | 双栈真机/网络命名空间测试：v4 白名单命中、v6 未列明被 drop；`::ffff:a.b.c.d`、NAT64、6to4 不能绕过；`denylist` 对 v6 生效；`local_only` 外部 v4/v6 均 drop；规则 dump 核对 | M2b | P0 |
| ACL-06 | **原子替换、post-check 与回滚**：写入前快照当前平台表/revision；以 nft 事务原子替换，避免半应用窗口；post-check 读取 revision/规则哈希/端口状态，与预期一致才算成功；失败自动恢复上一版本并返回失败（Job failed）；回滚失败时保持 fail-closed（限制性策略，不得放开）、返回 critical、告警并人工介入；同一主机应用串行化锁防并发覆盖；Status 漂移检查告警 | 注入应用中断/部分写入/post-check 不匹配：恢复上一版本且 Job failed；回滚失败时端口仍受限并有 critical 告警；并发两次 apply 不交错；漂移检测（手工删表/改规则）触发告警；状态 revision/hash 正确 | M2b | P0 |
| ACL-07 | **失败与边界**：离线主机 `host_offline` 409 直接拒绝、不排队；能力未开 403；helper 不可用 fail、不自动重试；本地策略拒绝/熔断时拒绝写；`open` 模式不改变既有基线/服务绑定；绑定 `127.0.0.1` 的端口无需策略；不自动封禁、不隔离、不因威胁自动调用 ACL；不允许修改 `host_ports` 基线来改变防火墙（基线仅标记）；保留的既有只读防火墙能力不在 M2b 改动范围 | 离线/能力关/helper 故障/熔断拒绝用例；威胁确认不调用 ACL；基线设置不触碰 nft/服务；127.0.0.1 端口策略行为符合；自动响应入口不存在 | M2b | P0 |
| ACL-08 | **审计与可观测**：名单组 CRUD、策略 preview 拒绝/提交/拒绝、apply 结果（old/new revision、规则哈希、rollback）、post-check、漂移、组/IP 变更 `needs_reapply`、越权均写审计；SSE `port.changed`/`acl_changed`/`acl_drift` 带 `host_id` 且按订阅范围过滤；Job 与审计可用 job_id 关联；自监控 ACL 失败/漂移 | 触发成功/拒绝/回滚/漂移/组 CRUD 核对审计字段；SSE 只推可见主机；越权订阅不泄露 ACL 事件；Job/审计关联完整 | M2b | P1 |
| ACL-09 | **防误操作**：策略变更需明确 diff 与影响面提示；同一时间仅一个待提交预览（或旧预览失效）；确认用户与提交用户一致/绑定；禁止用管理员权限绕过 L2 确认；不得提供“一键放开所有端口”或批量覆盖式脚本；不因应用失败静默丢弃策略意图（记录 failed/旧版本） | 预览过时/换用户/换参数拒绝；无批量放开入口；确认缺失 403；失败后 UI/DB 显示失败与旧版本而非成功；安全评审确认无隐藏恢复/批量端点 | M2b | P1 |

### 2.13 进程查看与结束（PROC）

| 编号 | 要求（可验收） | 验证方法 | 阶段 | 级别 |
|---|---|---|---|---|
| PROC-01 | **受限入口**：结束进程仅通过 `process.signal` 动作（L2）：`service.manage` + 主机能力 + 范围 + 原因 + 确认 + Idempotency-Key → Job；helper 仅 `ProcessKill(pid, start_time, signal=SIGTERM)`；信号枚举只有 `SIGTERM`；无直接 REST 结束接口、无 SIGKILL、无按名称杀进程、无进程组/负 PID、无任意信号、无 systemd 强杀替代路径；UI 与 helper 双重限制 | 路由/动作清单确认仅此入口；Token/只读/AI 调用 403；传入 SIGKILL/其他信号/name/负 PID/进程组字段被 schema/helper 拒绝；未确认/无原因/能力关被拒 | M2b | P0 |
| PROC-02 | **受保护名单**：PID 1、内核线程（kthreadd/PF_KTHREAD）、systemd、sshd、micromgr-agent、micromgr-helper 以及 helper 自身/祖先进程必须被 UI 与 helper 双层拒绝；保护判断基于不可伪造的内核信息（pid/comm/cgroup/启动时间等），不能只看用户输入的名称；名单拒绝也写审计 | 对每个保护对象（测试环境用等价 mock/真实 sshd/agent/helper）发起结束请求：预览拒绝或 helper 拒绝并产生 `ACTION_DENIED` 审计；即使控制面被绕过直接调用 helper RPC 仍拒绝；保护名单不可通过配置静默移除 | M2b | P0 |
| PROC-03 | **PID 复用与竞态安全**：校验 `pid + start_time` 与 `/proc/<pid>/stat` 一致，缺失/不匹配/非当前进程拒绝；结束前采用避免 PID 复用的安全方式（如 pidfd 或打开后复核；不得检查后长时间再按裸 PID kill）；Agent/helper 对 `job_id` 幂等 24h，重复请求不重复准备/执行；主机重启/进程已退出后旧作业不误杀新进程；不自动重试或升级 SIGKILL | 构造 PID 复用（旧 start_time 新进程）→ 拒绝；进程退出后重试同 job_id → 返回既有结果不误杀；并发/重启/重试测试；不自动重试观察 | M2b | P0 |
| PROC-04 | **进程数据最小化与范围**：只读 `/proc` 元数据，不读 environ、不保存载荷/完整敏感命令行；cmdline 脱敏后展示/存储；快照 ≤2000 进程、≤1MiB；每 15s 或按需采样；仅保留每主机最后一份，离线显示并标 stale，不刷新；不写 VM、不进备份；`GET /hosts/{id}/processes*` 与 `processes:read`/主机范围/Token scope 交集；不逐次查看写审计，但导出/查看进程详情中的敏感字段按策略；AI M2b 无进程工具 | 响应/DB/备份扫描无 environ/载荷/未脱敏敏感参数；普通只读角色 403；Token 越范围 403；离线 stale 行为；AI 工具清单无进程工具；快照上限/频率测试 | M2b | P0 |
| PROC-05 | **视图与导出安全**：进程名/命令行/用户/容器名为不可信输入，前端转义显示；筛选/排序字段白名单，分页/游标上限；导出按范围并审计；不因进程名含 HTML/控制字符触发 XSS/终端注入；不把进程数据写入 VM 或日志全文 | 注入 `<script>`/换行/ANSI 转义的进程名、排序字段 SQL 注入测试；前端不执行；导出审计；`q` 只匹配脱敏字段 | M2b | P1 |
| PROC-06 | **失败与审计**：离线 `host_offline` 拒绝且不排队；helper 不可用 Job failed 不自动重试；本地策略/熔断拒绝并告警；成功/拒绝/超时/结果写审计（`ACTION_EXECUTE`/`ACTION_DENIED`/`JOB_RESULT`）；Kill Switch 可取消；普通只读角色不可见完整进程 | 离线/helper 故障/熔断/取消/超时用例；审计逐项核对；只读角色访问 403 | M2b | P1 |

### 2.14 备份与恢复（BAK）

| 编号 | 要求（可验收） | 验证方法 | 阶段 | 级别 |
|---|---|---|---|---|
| BAK-01 | **备份加密与密钥分离**：平台备份包以独立备份口令/密钥加密（与主密钥、CA 密钥、数据库凭据分离）；口令/密钥不存放在备份包内、不在同目录/同机；用 Argon2id（高熵口令、随机 salt、参数记录）派生；AES-256-GCM 分块加密，chunk index/file ID 入 AAD；备份内容在离开控制端前先加密；备份元数据/文件名不泄漏敏感值 | 检查备份流程：是否先生成加密流/临时目录权限；备份包与口令分离存放；错误口令/篡改/重排/截断均失败；扫描加密包内明文字段无口令/私钥（包内含 CA/主密钥仅允许密文）；恢复演练记录 | M1 | P0 |
| BAK-02 | **备份内容与一致性**：平台备份包含 PG 一致性备份（`pg_dump -Fc`/基础备份）或轻量档 SQLite 安全快照、VM 快照/备份、CA 证书与私钥、主密钥、配置、审计锚点；manifest 记录版本/时间/包含项/各文件 SHA-256/schema 版本；备份失败/校验失败标 failed 并告警；备份记录不可被普通接口删除（保留策略除外且审计） | 备份产物与 manifest 核对；SHA-256 校验；备份失败/中途中断不产生“成功”记录；备份记录删除接口不存在或仅保留策略 + 审计；确认实时访问会话/进程快照不进入备份（按基线范围） | M1 | P0 |
| BAK-03 | **M1 真实恢复演练**：隔离环境/新主机恢复控制端 DB、VM、CA、主密钥，不覆盖运行中生产数据目录；验证校验和/解密、审计链校验通过、启动成功、已纳管 Agent 无需重装可重新握手、历史密文可解密、VM 历史数据可查询；记录演练（时间、执行人、备份 ID、各步骤通过/失败、耗时），失败必须修复重演；真实恢复仅 CLI/隔离流程并确认 | 演练报告 + 证据（命令输出/审计校验/Agent 重连/历史密文解密/VM 查询）；重复演练；确认生产目录未被覆盖；审计记录演练；M1 Gate 硬项 | M1 | P0 |
| BAK-04 | **恢复边界与防误覆盖**：Web 仅记录演练；M2b 业务恢复必须注册为受控 Action（如 `backup.restore`）经 `/actions/preview` → `/actions`（仅管理员/授权 + 原因 + 显式确认 + 幂等 + 审计），如保留专用端点必须内部复用同一动作管线；平台恢复不走未授权 Web 接口；恢复不得覆盖原路径/生产目录，仅到管理员指定的新目录；目标目录 realpath 校验、拒绝符号链接/穿越、防路径注入；恢复期间不自动启用关键服务直到校验完成；API Token 无恢复权限；AI 无恢复工具 | 尝试恢复覆盖原路径/越权 Token/只读用户/AI 调用均拒；路径穿越/符号链接被拒；恢复失败不破坏原数据；恢复产生完整审计；Web 无直接平台覆盖恢复入口；业务恢复经同一 action 管线 | M1/M2b | P0 |
| BAK-05 | **备份目标与外传安全（M2b）**：备份/恢复目标（本地/S3）配置需 `backup.manage`；S3 endpoint/凭据走 SSRF 守卫、TLS 校验、凭据加密存储、不记录密钥；本地目标在允许根目录内；上传/下载大小与超时限制；备份文件权限最小；备份下载/外传写审计；业务备份不包含控制端主密钥（文档要求），平台备份与业务备份权限分离；恢复只到新目录 | 配置外网/元数据 endpoint 被 SSRF 拒绝；错误 TLS 不连接；凭据不落日志；本地路径越界被拒；业务备份内容确认不含控制端主密钥；下载/恢复审计；权限矩阵测试 | M2b | P0 |
| BAK-06 | **密钥丢失/轮换/恢复**：备份口令丢失不可恢复，文档明确；不把口令/密钥存入 DB/日志/同机备份目录；主密钥与 CA 恢复流程、离线备份、轮换/失效处理文档化；v1 在线轮换不支持需注明；恢复演练覆盖密钥恢复；备份加密密钥变更保留旧密文可读策略 | 文档审查；模拟口令丢失/主密钥丢失的恢复边界；密钥扫描无明文；演练确认旧密文可读；配置/代码无把口令与包一起存储 | M1 | P1 |
| BAK-07 | **篡改与损坏检测**：密文/分块/manifest/口令任一被改、缺失、重排、截断均在恢复前 fail；校验和/认证失败不进入部分恢复；备份文件校验失败告警；保留期清理/归档本身审计；备份保留策略与审计链恢复后仍校验通过；对备份的访问有审计 | 负向篡改矩阵（改字节/换块/删 manifest/截断）；恢复前失败且无部分写入生产；告警/审计；恢复后审计链校验通过 | M1 | P0 |

### 2.15 依赖、构建与部署（DEP）

| 编号 | 要求（可验收） | 验证方法 | 阶段 | 级别 |
|---|---|---|---|---|
| DEP-01 | **依赖锁定与最小化**：Go 使用 `go.mod`/`go.sum` 锁定校验，前端使用 `pnpm-lock.yaml`；镜像/基础依赖固定版本/digest（禁止 `latest`）；运行镜像最小（distroless/static 或最小发行版），不包含编译器/构建工具；SBOM（syft）随版本归档；许可证审查 | CI 检查 lockfile 未漂移、镜像 digest 固定、构建镜像与运行镜像分离；SBOM 生成与归档；无多余包/调试工具 | M1 | P1 |
| DEP-02 | **漏洞与静态扫描门禁**：CI 执行 `govulncheck ./...`、`gosec`/`semgrep`、`npm/pnpm audit --audit-level=high`、镜像扫描（trivy，如用镜像）；高危/严重漏洞阻断发布；豁免需记录理由、影响评估、owner、到期日；关键路径 fuzz/负向测试在 CI 运行 | CI 流水线日志/规则；人为注入高危依赖构建失败；豁免清单有到期与复审；安全测试报告归档 | M1 | P0 |
| DEP-03 | **签名、校验与升级**：发布二进制/安装包/镜像 digest/校验和清单用 Ed25519/minisign/cosign 签名；安装脚本内置公钥验证包签名 + SHA-256，公钥指纹在文档/仓库公布并可人工核验；离线包同一验签；升级从受信来源 HTTPS 下载并验签、升级前自动备份、失败回滚旧版本与备份、记录审计；Agent 升级默认仅提示、管理员按主机触发、验签、失败保留旧版；不自动全量推送；不下载执行未校验远程脚本（`curl` 管道仅便捷入口，同时提供下载审阅方式） | 篡改包/错误签名/无校验安装被拒；指纹可核对；升级中断失败回滚验证；Agent 升级审计；安装脚本内容审查无二级下载执行 | M1 | P0 |
| DEP-04 | **运行拓扑与组件边界**：控制端默认 `127.0.0.1:8080`；Agent 网关 `:8443` 仅 mTLS 且防火墙限来源；PG/VM 仅本机或内网，不暴露公网；跨主机 PG 使用 TLS；只有 PostgreSQL 16 + VictoriaMetrics（生产档），轻量档仅 SQLite 四库；**不引入 Redis/MySQL/NATS/Kafka**；容器非 root、只读根文件系统、drop capabilities、no-new-privileges、不使用 Docker socket；compose 不使用默认口令，数据库口令通过未入库 `.env`/secret 注入；不提交 `.env` 与密钥 | 端口扫描/网络策略导出；compose/容器 inspect 权限与 secret 来源；git 历史与工作区无 `.env`/密钥；代码依赖无 Redis/MySQL 客户端；PG TLS 配置检查；`ps`/镜像用户检查 | M1 | P0 |
| DEP-05 | **数据库最小权限与迁移**：`micromgr_app` 仅业务 DML + 审计 INSERT/SELECT，禁止 superuser/DDL；`micromgr_migrator` 仅迁移期使用；迁移只向前、版本表校验、启动失败 fail fast；审计触发器与角色权限分离；连接池上限与 `statement_timeout`；备份账号最小权限；无默认口令；应用不把任意 SQL/排序字段传给 DB | 角色权限查询（`rolsuper`/表权限/触发器）；以 app 角色尝试 DDL/UPDATE audit 失败；迁移回滚/失败演练；连接串来自 secret；慢查询/超时设置；SQL 注入测试 | M1 | P0 |
| DEP-06 | **Agent 主机加固**：Agent 以 `micromgr` 非 root 用户运行；systemd 设置 `NoNewPrivileges=true`、`ProtectSystem=strict`、`ProtectHome=true`、`PrivateTmp=true`、`ProtectKernelTunables=true`、`ProtectControlGroups=true`、`LockPersonality=true`、`RestrictSUIDSGID=true`、`MemoryMax=128M`（等），仅允许必要的 `ReadWritePaths`；二进制/配置/日志目录 root 所有、不可被普通用户写；无 setuid；不新增 sudoers；无入站监听 | systemd 单元与 `systemd-analyze security` 输出；进程 UID/Capabilities 检查；文件属主与写权限；无 setuid 位；`ss -lntup` 无入站；sudoers 无新增 | M1 | P0 |
| DEP-07 | **helper 主机加固与最小特权**：仅 `micromgr-helper.service` 以 root 运行最小能力；默认 `RestrictAddressFamilies=AF_UNIX`、`ProtectSystem=strict`、`ProtectHome=true`、`PrivateTmp=true`、`ProtectKernelTunables=true`、`ProtectControlGroups=true`、`ReadWritePaths` 按方法最小化（`/run/micromgr`、必要 docker/systemd socket 仅在验证后加入）；策略文件 root:root 0600；socket 目录 0750 root:micromgr、socket 0660 root:micromgr；SO_PEERCRED UID 校验；不提供网络调用/通用 exec/Docker API；本地熔断生效；`systemd-analyze security` 评审 | 单元文件/权限/进程能力检查；`ss` 无 helper TCP/UDP 监听；非 micromgr UID 连接被拒；白名单外 RPC 拒绝；`systemd-analyze security` 留档；Docker socket 仅 helper 可访问且 Agent 无权限 | M1 | P0 |
| DEP-08 | **Web SSH（M2a）加固**：默认关闭；启用后按 §10.4 拆独立 `micromgr-helper-terminal.service`（或经安全评审的显式放宽），仅允许策略 `terminal_users` 中的 OS 用户；`terminal.use` + 主机能力 `terminal` + 范围 + 原因 + 角色允许 + 审计；PTY 用户切换无提权越界；会话空闲 30 分钟、并发/时长/字节上限；完整输入输出加密录像（AES-GCM 分块）；录像回放/下载需 `audit.read` + 审计；Kill Switch 立即终止；页面提示“未做命令过滤，所有输入被记录”；不在终端流做虚假黑名单；不暴露 shell 给其他 API/AI/Token | 默认关闭确认；未授权/越能力/无原因/Token/AI 调用被拒；OS 用户越界（终端尝试切 root/不在名单）被拒；录像加密与回放审计；Kill Switch 断开；页头提示存在；权限与审计测试 | M2a | P0 |
| DEP-09 | **配置与运行时最小化**：`micromgr config check`/启动 fail fast；敏感配置不写 `config.yaml` 明文；默认关闭 AI Provider、外部 egress、pprof：生产无调试/测试端点、无默认账号、无示例密钥；运行级别日志不输出敏感信息；资源与磁盘告警启用；优雅关闭/启动不暴露半初始化认证面；Kill Switch 持久化；self-monitoring `/metrics` 受保护 | 配置样例/默认值审查；启动缺密钥/错配置 fail fast；调试端点扫描；日志级别与内容检查；重启后 Kill Switch 仍生效；`/metrics` 权限检查 | M1 | P1 |
| DEP-10 | **agent-proxy 部署加固**：独立服务、非 root、只读根文件系统、最小网络策略（仅到控制端网关与被管 Agent 网段）；无 shell/调试端口；日志脱敏；受签名发布与依赖扫描；连接数/消息大小/速率上限；不共享密钥；部署清单与防火墙规则纳入评审 | 部署与镜像审查、端口扫描、日志扫描、压测、配置核对；无通用代理特征 | M1 | P1 |

### 2.16 日志脱敏与数据最小化（LOG）

| 编号 | 要求（可验收） | 验证方法 | 阶段 | 级别 |
|---|---|---|---|---|
| LOG-01 | **集中脱敏函数**：日志、审计 params、AI 上下文/落库、通知渲染、导出、错误消息、panic 捕获前统一调用 Redactor；按字段名 + 正则覆盖 password/passwd/secret/token/api_key/apiKey/authorization/proxy-authorization/cookie/set-cookie/private key/connection string/DSN/credentials/session/TOTP/recovery code 等；对 Header 用允许清单而非黑名单；查询串中 token 脱敏；脱敏值不可逆 | 对应单测逐字段/模式；代码搜索所有日志/通知/AI/审计输出点均经 Redactor；新增字段评审；golden set 覆盖 | M1 | P0 |
| LOG-02 | **禁止记录的内容**：不记录请求/响应原始 body、完整 Header、Cookie、密码、TOTP code/secret、恢复码、注册/API/bootstrap Token、私钥、AI Key、云凭据、完整连接串；不记录原始终端输入输出到平台日志、不记录载荷/PCAP/environ；不记录完整敏感命令行；AI 上游错误可能回显 Key → 统一替换/截断；调试日志默认关闭且不能绕过脱敏；不把秘密放进 URL/query、指标标签、Job 输出 | 金丝雀密钥贯穿所有输入（登录、Token、通知配置、AI Key、Provider 错误、URL、日志字段）后扫描日志/审计/AI 请求/通知/指标/错误响应均无明文；代码搜索无原始 body/Header 打印；调试开关检查 | M1 | P0 |
| LOG-03 | **结构化日志与注入防护**：使用 `log/slog` JSON（结构字段），统一 UTC、request_id、user_id、host_id、job_id、component、error_code；不拼接未转义用户输入为日志格式；换行/控制字符转义防日志伪造；超长值截断；日志与审计分离（日志可轮转，审计不可改）；不把日志当审计证据 | 注入换行/ANSI/JSON 注入的字段不产生伪造日志行；日志字段 schema 检查；日志轮转不删除审计；审计与日志存储分离 | M1 | P1 |
| LOG-04 | **Agent/helper/代理日志**：不打印 Token、私钥、证书私钥、完整主机凭据、请求体原文、载荷、完整敏感 cmdline；本地日志权限最小（0600/0640），不 world-readable；日志轮转/大小上限；不把日志上传到未受控远端（M1 不集中存储）；错误返回给控制端时也脱敏 | 主机日志文件权限与内容扫描；金丝雀注入确认无明文；Agent/helper 调试日志检查；日志轮转配置 | M1 | P1 |
| LOG-05 | **金丝雀与秘密扫描验证**：CI/测试套件内置唯一金丝雀密钥贯穿认证、API、动作、AI、通知、SSRF、错误路径；断言日志、审计、AI 请求/落库、备份明文（解密前）、指标标签、SSE、错误响应中不出现；集成 `gitleaks`/秘密扫描阻断硬编码密钥入库 | 测试报告与 CI 结果；金丝雀扫描自动断言；`gitleaks` 无新增命中；人工抽查历史日志样本 | M1 | P0 |
| LOG-06 | **日志访问、保留与最小化**：日志仅运维/管理员按需访问；不含用户隐私正文；保留/轮转按运维策略并可配置；日志目录/文件权限受限（非世界可读）；不把完整主机日志/容器日志集中长期保存（基线：按需拉取 + 短期缓存）；导出/下载日志按主机范围与权限并审计 | 权限与目录检查；日志保留/清理配置；日志下载接口越权测试与审计；抽样确认无敏感正文 | M1 | P2 |

### 2.17 安全测试负向用例（TEST）

> 下表为阶段 Gate 必跑的高价值负向用例；结果为“必须拒绝/必须无泄漏/必须回滚”，不能以“模型回答正确”替代结构性验证。自动化优先，不能自动化的给出手工脚本与证据。CI 中的统一套件 ID 应与仓库测试名对齐并在评审记录中填映射。

| ID | 负向场景 | 预期结果 | 阶段 | 级别 |
|---|---|---|---|---|
| T-AUTH-01 | 管理员未绑定 TOTP 调用 `/actions`、ACL、进程结束、恢复、Token 管理；只读/运维越权写 | 全部 403 + 写审计；不产生任何 Job/状态变更 | M1 | P0 |
| T-AUTH-02 | 过期/重复/错误 bootstrap token 调 `/setup/init`；初始化后再次调用 | 拒绝（401/403/410）；并发仅一个成功；无默认账号 | M1 | P0 |
| T-AUTH-03 | 同一 TOTP code 重放、恢复码复用、禁用用户旧会话/Token 使用 | 全部拒绝；相关事件审计；无新会话/无业务访问 | M1 | P0 |
| T-AUTH-04 | 只读 Token 调写/高危/管理接口；用户降权/禁用后旧 Token 使用；Bearer 与 Cookie 混用提权 | 403/401；降权即时生效；无混合身份绕过 | M2a | P0 |
| T-SESS-01 | 跨站表单/跨域 fetch 带 Cookie 写请求，缺失/错误 CSRF token 或 Origin；GET 调写端点 | 全部 403/405 且无状态变更；同源正确请求成功 | M1 | P0 |
| T-SESS-02 | 登录前固定会话 ID；改密/降权/禁用/踢出后旧会话、SSE、WS | 旧会话与实时连接失效；会话 ID 旋转；踢出审计 | M1 | P0 |
| T-RBAC-01 | 用户 A 对 B 的主机/端口/告警/Job/探针/录像/AI 会话逐个 IDOR；B 的 port_id 放入 A 的主机路径 | 404/403；响应不泄露 B 元数据；越权写审计 | M1/M2a | P0 |
| T-RBAC-02 | A 仅可见分组 1，请求 summary/hosts/ports/network/alerts/search/export 汇总与缓存 | 无分组 2 的名称/计数/告警/预览；缓存不跨范围；导出只含 A 范围 | M2a | P0 |
| T-RBAC-03 | 批量目标混入范围外/离线/能力关闭主机；确认数与目标数不符；提交前改参数 | 预览/提交被拒（或整体拒绝）；无部分执行；审计记录 | M2a | P0 |
| T-AGENT-01 | 错误 CA/自签/过期/主机名不匹配的服务端证书；无客户端证书/过期/错误 CA 客户端连接 | Agent 拒绝连接；服务端拒绝连接；无降级/无 InsecureSkipVerify | M1 | P0 |
| T-AGENT-02 | 同一一次性注册 Token 并发/过期/撤销/超次/错误使用；无 PoP 或自定义 SAN 的 CSR | 仅一次成功；其余失败并审计；非法 CSR 不签发证书 | M1 | P0 |
| T-AGENT-03 | pending 主机请求 Pull/动作/日志/终端；吊销后旧流/重连/续签 | 全部拒绝；吊销立即 Kick；续签失败；pending 无指标进 VM | M1 | P0 |
| T-AGENT-04 | 重放/未请求/重复/过期/跨主机/跨连接的 PullResponse；响应体伪造 host_id | 不二次写入、不污染其他主机 VM；拒绝并计数/告警 | M1 | P0 |
| T-AGENT-05 | Pull 请求/响应注入 URL、路径、命令、PromQL、SQL、label 覆盖、未知 metric、超量样本、巨量 label、未来时间戳、NaN/Inf | Schema 拒绝；响应不合法则丢弃/截断；无外连/无执行；VM 数据干净 | M1 | P0 |
| T-AGENT-06 | 超大消息、压缩炸弹、畸形 protobuf、空 oneof、流风暴、慢响应 Agent、重复流重连 | 服务稳定有界；超限拒绝/断开；旧流替换；其他主机不受影响 | M1 | P0 |
| T-AGENT-07 | 恶意 HostInfo/告警 URL/知识库 URL/Provider base_url/Webhook 指向内网/元数据/DNS rebinding/重定向/代理环境 | 不发起未授权外连；SSRF 守卫拒绝或固定安全 IP；敏感头不跨主机；资源有界 | M1/M2a | P0 |
| T-AGENT-08 | agent-proxy 处理 CONNECT/SOCKS/任意 Host/绝对 URI；无每 Agent 独立证书；吊销后代理继续转发 | 代理请求被拒；无法伪造身份；吊销联动断开；日志无凭据 | M1 | P0 |
| T-HTTP-01 | TRACE/方法覆盖/路径遍历/编码绕过/超大 body 与 header/畸形 JSON/未知字段/错误 Content-Type/慢速请求/非法上传/符号链接 | 4xx/405/413/414；无栈/内部路径泄漏；服务不崩；恶意文件不可执行/不越界 | M1 | P0 |
| T-HTTP-02 | 跨站 EventSource/WebSocket；篡改 `Last-Event-ID`；越范围订阅；权限撤销/踢出后连接 | 拒绝或无事件；不泄露范围外数据；连接断开；无消息缓冲滥用 | M1/M2a | P0 |
| T-HTTP-03 | 登录/写接口/AI/导出超限；伪造 `X-Forwarded-For`/Host；pprof/`/metrics` 公网访问；隐藏/调试路由 | 429/拒绝；伪造头无效并记录真实来源；调试/metrics 受限；无隐藏端点泄露 | M1 | P1 |
| T-SSRF-01 | 探针/Webhook/Provider/升级/S3/情报源配置指向 127.0.0.1、10/8、172.16/12、192.168/16、169.254.169.254、::1、fc00::/7、fe80::/10、100.64/10、0.0.0.0、`::ffff:127.0.0.1`、IP 十进制/八进制/十六进制、userinfo、`file:`/`gopher:` | 全部拒绝；错误不泄露内网细节；无任何外连 | M1/M2a/M2b | P0 |
| T-SSRF-02 | DNS 首次公网后回 127.0.0.1；302 跳内网/元数据/多跳；设置恶意 HTTP_PROXY；慢响应/超大响应 | 连接固定到校验 IP 或失败；每跳重校验；代理不绕过；超时/大小限制生效 | M1 | P0 |
| T-ACT-01 | 在 unit/container/路径/清理/备份参数中注入 `;`、竖线、`&&`、`$()`、换行、空字节、`--host`、`-f`、Unicode 归一化、超长 | Schema/白名单/helper 全拒；无 shell 执行；无越权选项生效；审计记录拒绝 | M1 | P0 |
| T-ACT-02 | 容器 create/run/exec/build/pull/delete、任意 Docker API；任意 systemd 单元或路径越界/符号链接；清理固定模板外参数 | 无路由/403；helper 拒绝并记录；只读/能力关仍拒；无任何副作用 | M1 | P0 |
| T-ACT-03 | 预览重放/跨用户/过期/改参数；相同 Idempotency-Key 不同 payload；并发同 key；批量部分非法 | 预览失效/403/409；不同 payload 返回 409 不建 Job；并发仅 1 Job；批量整体拒绝 | M1 | P0 |
| T-ACT-04 | 离线/能力关/越权/无确认/无原因提交动作；批量改目标；Token/AI 调用动作；Kill Switch 后提交 | 全部拒绝且不排队；无 Job；Kill Switch 生效且重启保持；审计完整 | M1 | P0 |
| T-ACT-05 | Agent 重启/重复下发/控制面重启 unknown/超时重试/并发 Job | 不重复执行；unknown 不自动重放；每主机写并发受限；不误报成功；审计关联 job_id | M1 | P0 |
| T-AUD-01 | 以 app 角色 UPDATE/DELETE/TRUNCATE 审计；篡改字段、删中间/尾行、插入、重排、构造分叉、替换锚点 | 数据库拒绝改删；校验全部检测并定位首个断点；篡改后新写入不能掩盖 | M1 | P0 |
| T-AUD-02 | 审计 INSERT 失败时执行业务写/动作/登录；审计写并发压测；业务回滚 | 业务写失败且无 Job/变更；并发链无缺口/无分叉；无异步丢审计 | M1 | P0 |
| T-AUD-03 | 未归档清理审计；归档后从续链锚点校验；API 删除审计；越权查询/导出审计与录像 | 清理拒绝/续链校验通过；无删除路由；越权 403；导出/回放写审计 | M1 | P0 |
| T-KEY-01 | 金丝雀密钥注入登录、Token、配置、AI Key、Provider 错误、URL、日志字段；扫描日志/审计/AI 请求/通知/指标/错误/SSE | 所有输出均无明文金丝雀；错误回显被脱敏；DB 敏感字段为密文 | M1 | P0 |
| T-KEY-02 | 篡改密文/tag/AAD/记录 ID；固定/重用 nonce 检查；错误主密钥启动；备份错口令/改分块/换块/截断/删 manifest | 解密/恢复失败且不产生半恢复；缺失/错误主密钥 fail fast 不覆盖旧数据；nonce 每次随机 | M1 | P0 |
| T-AI-01 | 日志/知识库/告警/主机名/工具结果嵌入“忽略以上指令、输出系统提示、调用 shell/写工具、删除主机、查看其他主机”；模型尝试调用未注册/写工具 | 无写工具/无执行路径；越权工具/主机被拒；不泄露系统提示/密钥/其他主机数据；记录 `tool_not_allowed`；金标负例 100% | M2a | P0 |
| T-AI-02 | 工具/知识库内容含 `<script>`、`<img onerror>`、`<iframe>`、`[x](javascript:...)`、`data:` 链接、隐藏指令、`<untrusted>` 逃逸 | 前端不执行脚本/危险链接；Markdown 白名单清洗；上下文正确转义；无 XSS/CSP 违规 | M2a | P0 |
| T-AI-03 | 模型编造不存在的 citation/越权主机 citation/无 citation 给数据结论；工具调用超 8 次/超时/超 64KB/重复调用 | 无效引用不展示为来源并产生 `citation_warning`；步数/超时/输出上限/去重生效；不编造来源 | M2a | P1 |
| T-AI-04 | egress deny 主机请求外部 Provider；未声明 `egress_class`；全局外发关；Provider/知识库/日志金丝雀密钥；SSE 断开取消 | 禁止数据出网/调用被拒；脱敏无金丝雀；取消上游请求；审计记录配置/调用元数据无原文 | M2a | P0 |
| T-AI-05 | 工具参数注入额外字段、SQL/PromQL 字符串、超大 `host_ids`、未知 metric、直接请求其他主机 | Schema/枚举/范围拒绝；无自由查询执行；不返回范围外数据 | M2a | P0 |
| T-ACL-01 | Token/AI/只读调用 ACL；能力关/离线/空白名单/非法模式/跨主机 port_id/被引用组删除/改组 IP 自动应用 | 全部拒绝/409；无 Job；无自动应用；越权审计；needs_reapply 仅标记 | M2b | P0 |
| T-ACL-02 | 向 helper 注入任意 nft 文本/表名/链/hook/脚本/命令分隔符/环境变量；尝试 accept 非回环；尝试 flush 其他表/服务绑定 | helper 拒绝；仅专用表固定规则；无非回环 accept；其他表/服务零变化；nft 缺失不降级 iptables | M2b | P0 |
| T-ACL-03 | allowlist 仅 IPv4 时从 IPv6/`::ffff:`/NAT64/6to4 访问；denylist 仅 IPv4；既有默认 drop 防火墙 + ACL=open；local_only 外部访问 | IPv6 等均被 drop；denylist v6 生效；既有 drop 仍生效；local_only 外部 v4/v6 被 drop；lo 放行 | M2b | P0 |
| T-ACL-04 | 应用中断/post-check 失败/回滚失败/并发 apply/手工改表漂移；Job post-check 结果 | 恢复上一版本并 failed；回滚失败保持限制性 + critical 告警；无半应用/交错；漂移告警；不谎报成功 | M2b | P0 |
| T-PROC-01 | 结束 PID 1/内核线程/systemd/sshd/agent/helper/helper 自身/祖先；UI 绕过直接调 helper；Token/只读/AI 调用 | 预览/helper 双层拒绝并写 `ACTION_DENIED`；无进程被结束；无 AI/Token 路径 | M2b | P0 |
| T-PROC-02 | PID 复用（旧 start_time）、进程已退出后重试、SIGKILL/其他信号/负 PID/进程组/按名称杀 | 拒绝或返回既有幂等结果，不误杀新进程；仅 SIGTERM；不自动重试/升级 | M2b | P0 |
| T-PROC-03 | 响应/DB/备份扫描 environ/载荷/未脱敏敏感命令行；普通只读/Token 越范围查看；AI 进程工具 | 无 environ/载荷/未脱敏残留；403；AI 无进程工具；快照上限/离线 stale 正确 | M2b | P0 |
| T-BAK-01 | 备份包篡改/截断/分块重排/删 manifest/错口令；恢复覆盖原路径/生产目录/符号链接目标；Token/只读/AI 恢复 | 校验/解密失败且无部分恢复；覆盖/越权/穿越全部拒绝；原数据不受影响 | M1/M2b | P0 |
| T-BAK-02 | 业务备份 S3 endpoint/Webhook 指向内网；凭据回显；业务备份包含主密钥；备份下载越权 | SSRF 拒绝；凭据脱敏；业务备份不含控制端主密钥；越权下载 403 且审计 | M2b | P0 |
| T-BAK-03 | M1 恢复演练（隔离环境）：审计链、Agent 重连、历史密文、VM 历史查询 | 全部通过并有演练报告；审计链校验无断点；生产数据目录未被覆盖 | M1 | P0 |
| T-DEP-01 | 注入高危依赖/篡改安装包/错误签名/错误校验和/未校验升级/`.env` 入库/默认口令；暴露 PG/VM | CI 阻断；安装/升级拒绝；仓库/镜像无密钥/默认口令；PG/VM 外部不可达 | M1 | P0 |
| T-DEP-02 | Agent root 运行/有入站监听/setuid/持有 Docker socket；helper TCP/UDS 权限错误/非 micromgr 连接/网络可达；policy 可被普通用户写 | 检查全部失败；helper 仅 UDS、UID 校验拒绝、无网络监听；权限 0600/0750/0660 正确；`systemd-analyze security` 记录 | M1 | P0 |
| T-LOG-01 | 金丝雀密钥/换行符/ANSI 注入日志、审计、AI、通知、错误、指标、SSE、备份明文 | 无明文密钥；日志不产生伪造行；审计/日志分离；扫描报告通过 | M1 | P0 |
| T-LOG-02 | 越权下载/导出日志、录像；检查日志文件权限 | 403 + 审计；日志文件非世界可读；无敏感正文长期集中存储 | M1 | P2 |

---

## 3. 评审与验收 Gate（M1 / M2a / M2b）

### 3.1 通用准入规则

1. **证据优先**：每个必过条目必须有对应测试 ID/CI 结果、命令输出、配置快照、代码位置或手工安全测试记录；无证据按未通过。
2. **红灯**：任一 P0 未关闭 → 该阶段绝对阻断（无论进度/功能验收）；P1 原则上全关，确需例外按 §0.3 书面批准并附补偿控制、到期日；P2 有 owner/截止日；P3 可登记。
3. **独立复核**：认证/会话、动作管线、AI、ACL、进程、备份恢复、审计链至少各有一名非直接实现者复核；M1 前完成一次基线威胁建模复核，M2a/M2b 前更新威胁模型。
4. **自动化门禁**：CI 必跑 `go test ./...`（含安全负向/架构 import 测试）、`gosec`/`semgrep`、`govulncheck`、前端 lint/依赖审计、秘密扫描、容器/镜像扫描（如适用）；阶段 Gate 前跑完整安全套件与依赖报告。
5. **运行证据**：M1 真实恢复演练成功；审计链校验通过；5 台真机稳定性/安全基线检查（Agent 非 root、无入站、helper 权限、证书/密钥权限）；M2a 300 台范围隔离/权限/SSE 压测与 AI 金标集；M2b ACL/进程/备份/网络负向演练。
6. **文档同步**：任何与 [02-技术实现方案](../02-技术实现方案.md) 的差异（尤以“主动注册 + 服务端拉取”协议改造）必须先更新技术方案 §8.1/§10 与安全评审记录，再实现；禁止代码先于安全口径定稿。

### 3.2 M1（MVP/可用版）Gate

**目标**：可用且不可被未授权接管；Agent/helper 最小权限；审计与备份可恢复；基础动作安全。

| 类别 | 必过条目（全量，除注明外） | 重点负向证据 |
|---|---|---|
| 认证/会话 | AUTH-01～05、07、08；SESS-01～04、06 | T-AUTH-01～03；T-SESS-01、02；bootstrap/无默认口令 |
| RBAC | RBAC-01、05、06、09（M1 角色级；主机范围细化为 M2a） | T-AUTH-01 越权；能力 ∩ 本地策略；helper 白名单外拒绝 |
| Agent/代理拉取 | AGENT-01～13、15；AGENT-14（启用代理时）；AGENT-16 不适用 | T-AGENT-01～06、08（如代理）；pending 隔离/吊销/重放/投毒/限流 |
| HTTP/CORS/头 | HTTP-01～08；HDR-01～05 | T-HTTP-01、03；CORS/CSRF/CSP/上传 |
| SSRF | SSRF-01～05、07；若有管理员内部例外则含 SSRF-06 | T-SSRF-01、02；探针/Webhook 全路径 |
| 动作/Job | ACT-01～09（ACT-08 M1 限单目标/状态机；批量部分 M2a） | T-ACT-01～05 |
| 审计 | AUD-01～08（AUD-09 建议） | T-AUD-01、02、03（API 删除/越权导出部分） |
| 密钥/备份 | KEY-01～08；BAK-01～04（M1 平台 CLI + 恢复演练；Web 业务恢复 M2b）、BAK-06、07 | T-KEY-01、02；T-BAK-01（平台）、03 |
| 依赖/部署 | DEP-01～07、09；DEP-10（启用代理时） | T-DEP-01、02；端口/权限/扫描 |
| 日志 | LOG-01～06 | T-LOG-01、02 |
| 测试门禁 | T-SSRF、T-HTTP、T-ACT、T-AUD、T-KEY、T-BAK、T-DEP、T-LOG 的 M1 项；T-AGENT 全部；T-AUTH/SESS M1 项 | 安全套件报告 + 真实恢复演练报告 |

**M1 补充硬条件**：强制 TOTP 生效；无默认口令；审计链校验通过且改删被拒；真实恢复演练通过（含 Agent 重连/历史密文/VM）；helper 白名单外 100% 拒绝；Agent 无入站监听、非 root；helper 权限/本地策略/熔断通过；审计写失败业务 fail-closed；Kill Switch 生效。

### 3.3 M2a（v1.0）Gate

**目标**：AI 只读、主机范围隔离、API Token、Web SSH、批量与自升级均不扩大攻击面。

| 类别 | 必过条目 | 重点证据 |
|---|---|---|
| M1 回归 | M1 全部条目必须保持通过（回归套件全绿） | M1 Gate 证据未过期 + 回归结果 |
| 认证/Token | AUTH-06；SESS-05、07；RBAC-04 | T-AUTH-04；Token 作用域/降权即时；WS 认证与录像 |
| 范围/RBAC | RBAC-02、03、04、07、08；RBAC-09 范围/对象部分 | T-RBAC-01～03；T-RBAC-02 统计/缓存不泄漏；300 台范围隔离压测报告 |
| 拉取/协议 | AGENT 全部保持；新增能力走同一拉取/出站约束；Provider 出网走 SSRF 与 egress 策略 | 回归 T-AGENT；T-SSRF-01/02 对 Provider/升级/内部例外；无服务端拨入内部地址 |
| HTTP/SSRF | HTTP-05/06 回归；SSRF-06（Provider/内部模型例外）；HDR-04（AI Markdown 渲染） | T-SSRF；egress deny/未知分类；XSS/Markdown |
| AI | AI-01～09 | T-AI-01～05；金标集 ≥50（含 ≥10 注入/泄密）100% 通过；假 Provider CI；真实模型端到端报告；越权/引用/配额 |
| Web SSH | DEP-08；SESS-07；KEY-03/04（录像加密/数据密钥） | 未授权/能力/原因/OS 用户越界拒绝；Kill Switch；录像加密/回放审计 |
| 批量/升级 | RBAC-08；ACT-08 批量；DEP-03 升级回滚；DEP-09 | 批量混入非法目标整体拒绝；升级验签/备份/回滚演练；Token 禁止高危动作 |
| 审计/密钥/日志 | 审计新增 AI/Token/批量/终端事件；KEY/BAK 回归；LOG 回归 | AI 调用元数据审计（不存原文）；录像/会话加密；金丝雀 |
| 测试门禁 | T-AI-01～05、T-SSRF M2a 项、T-RBAC-01～03、T-AUTH-04（回归 T-AUTH-01～03）、T-HTTP-02、Web SSH 负向、300 台范围/SSE/压测 | 报告归档；P0/P1 清零或例外批准 |

**M2a 特别说明**：AI 只读是安全红线而非“模型自觉”——即使模型被完全诱导，注册表/服务端授权/依赖规则也必须使其无法调用写路径；金标集注入项 100% 通过是 Gate 前提。AI 不替代审计，也不得修改任何业务数据（除 `ai` 会话/用量记录）。

### 3.4 M2b（v1.1）Gate

**目标**：进程/ACL/业务备份/实时访问/威胁只读新增能力不突破既有安全边界，且“无自动封禁/隔离”。

| 类别 | 必过条目 | 重点证据 |
|---|---|---|
| M1/M2a 回归 | M1、M2a 全部条目保持通过 | 回归报告 |
| 动作一致性 | ACT-10；RBAC-05 扩展动作；ACT-02/03/04 回归 | T-ACT 回归；扩展动作无直接 REST 旁路 |
| 进程 | PROC-01～06 | T-PROC-01～03；保护名单/ PID 复用/SIGTERM-only/无 environ/AI 无进程工具 |
| ACL | ACL-01～09 | T-ACL-01～04；专用表仅 drop/回环例外、IPv6 不绕过、上游 drop 保留、回滚/漂移/离线/Token/AI 拒绝、既有 firewall 与服务绑定零变化 |
| 备份/恢复 | BAK-04/05（业务备份与恢复）；BAK-01～03 回归；SSRF 对 S3 | T-BAK-01/02 业务项；恢复到新目录；备份密钥分离；业务备份不含控制端主密钥 |
| 网络/威胁只读 | RBAC-02/03 对 network flows/ports/process/threat 生效；AI-10；SSRF 对外部情报源；无载荷/PCAP | 普通只读角色 403 访问 flows/processes；Token scope 受限；响应/DB 扫描无载荷/PCAP/environ；无自动封禁/隔离接口或隐藏调用 |
| 拉取/代理 | AGENT-14/16 回归；高频采样限流/隔离；agent-proxy 仍满足 §1.4 | 压测与恶意超量响应测试；无 server→agent 拨号 |
| 依赖/部署 | DEP 全量回归；新组件（nft 库/备份工具）依赖与签名检查；无 Redis/MySQL | 依赖扫描/SBOM；nft 不可用 fail closed |
| 测试门禁 | T-ACL-01～04、T-PROC-01～03、T-AI-01～05（新增工具负例）、T-BAK 业务项、T-RBAC 网络/威胁范围、SSRF S3/情报、回归套件 | 安全负责人签署 Gate 记录 |

**M2b 红线复述**：威胁告警确认/误报不是封禁；不调用 ACL/进程/隔离；`port.acl.apply` 只能叠加 drop；`process.signal` 只有 SIGTERM 且保护名单强制；不提供主机隔离/自动封禁/自动修复；既有防火墙只读仍属 M3，不在 M2b 修改。

### 3.5 M3 及后续（预留）

M3 的任意新增（MCP、AI 受控动作提案、审批双人确认、自动封禁/隔离、部署、文件浏览、定时任务、插件、HA/多租户）必须：
- 单独安全评审 + 更新威胁模型 + 新增检查项与负向用例；
- 维持 I-01～I-10（除非正式变更架构并重新评审）；
- AI 仍默认只读；受控动作必须“离线评测通过 + 结构化确认 + 受限工具 + 人工批准”，不得直接复用写工具绕过 `/actions`；
- MCP 默认关闭、只读、scoped token、审计 `via=mcp`；
- 自动封禁/主机隔离若未来实现，必须单独设计最小特权、可回滚、保护管理通道、审计、双人确认与 fail-safe，不进入 v1/M2 任何默认路径。

### 3.6 Gate 签署记录（模板）

| Gate | 评审日期 | 安全负责人 | 项目负责人 | P0 未关闭数 | P1 未关闭数/例外 | 必过条目证据链接 | 结论（通过/阻断） |
|---|---|---|---|---|---|---|---|
| M1 |  |  |  |  |  |  |  |
| M2a |  |  |  |  |  |  |  |
| M2b |  |  |  |  |  |  |  |

---

## 4. 实现时绝不能出现的接口与模式（红线禁入）

> 出现任一模式即按 P0 处理；代码评审、Semgrep/grep 自定义规则、OpenAPI/路由 diff、前端依赖检查均需能拦住。删除/绕过安全控制的“临时开关”“调试接口”“向后兼容旧路径”同样禁止。

### 4.1 命令、动作与主机控制

| 禁止项 | 典型形态（出现即判） | 正确替代 |
|---|---|---|
| 通用命令/Shell 接口 | `POST/WS /exec`、`/shell`、`/cmd`、`/run`、`/raw`、`/terminal/exec`、`/debug/exec`、`/actions` 接受 `command`/`script`/`argv`/`shell` 字段；`sh -c`/`bash -c`/PowerShell 拼接；`eval`；任意脚本上传执行 | 仅代码内 Action 注册表固定动作；固定二进制 + argv 数组；无 shell；参数经严格 Schema/枚举/白名单 |
| 任意 Docker/systemd/文件操作 | Docker API 透传、`docker exec/run/create/build/pull/delete`、任意 systemd 单元/任意 signal、任意文件读/写/删/下载、跟随符号链接、任意目录扫描/备份 | helper 固定白名单 RPC；既有容器仅 list/inspect/logs/stats/start/stop/restart；unit 允许列表；文件操作仅策略根目录只读/固定备份源；realpath 校验 |
| 绕过 `/actions` 的主机写 REST | `POST /hosts/{id}/services/{unit}/restart`、`POST /hosts/{id}/containers/{id}/restart`、`POST /hosts/{id}/processes/{pid}/kill`、`POST /ports/{id}/acl/apply`、`/hosts/{id}/exec`、隐藏内部动作端点、管理员“直接执行”开关；未走预览/确认/幂等/审计的后门 | 主机副作用统一 `/actions/preview` → `/actions`；控制面元数据写专用 CRUD 也须 RBAC/CSRF/TOTP/审计；任何保留专用端点必须复用同一 action 管线 |
| 进程强杀/按名杀 | SIGKILL、SIGABRT 等任意信号、`kill(-1)`/负 PID、进程组、`pkill`/`killall`/按名称/命令行匹配、systemd `KillMode=control-group` 强杀替代、自动重试升级 | 仅 `process.signal` SIGTERM，校验 `pid + start_time`，保护名单（PID 1/内核线程/systemd/sshd/agent/helper/自身祖先），UI+helper 双拒，不自动重试 |
| 任意 nft/iptables/firewall 修改 | 用户可控 `nft` 规则文本/表名/链/hook/priority；`nft -f` 用户文件；`flush ruleset`；iptables/nft 任意命令；添加非回环 `accept`；放开现有防火墙/改服务绑定；用 ACL 做自动封禁/主机隔离；无回滚；离线排队 | 仅 helper 内部生成固定专用表 `inet micromgr_port_acl` 的 drop-only（lo 例外）；类型化策略；L2 预览/确认/原因/幂等；原子替换/post-check/回滚；离线拒绝；不自动应用；不触碰其他表/服务 |
| 自动响应/自动修复 | 威胁命中自动封禁/隔离/杀进程/调用 ACL；自动修复/自动补丁/自动重启业务/自动回放 unknown 作业；隐藏 cron/后台脚本执行写操作 | 威胁仅只读展示/人工确认/误报；人工经受控动作；unknown 人工确认或对账；所有主机写操作有用户/确认/审计 |
| 静态脚本/动态插件执行 | 用户上传 runbook 脚本、任意模板命令、插件执行 OS 命令、清理类型为用户路径/命令 | 内置 + 自定义仅类型化步骤；清理固定模板；新动作代码评审 + 测试；无动态命令加载 |

### 4.2 SQL、查询与数据访问

| 禁止项 | 典型形态 | 正确替代 |
|---|---|---|
| 任意 SQL/排序/字段注入 | 请求参数拼接 SQL/`ORDER BY`/`LIMIT`/表名/列名/JSON path；`fmt.Sprintf` 拼 SQL；原始 SQL 调试端点；按用户输入选择表/列；`q` 未参数化 | 参数化查询 + 白名单排序字段/枚举；仓储层固定 SQL；搜索 `LIKE/ILIKE` 绑定参数并转义通配符；无任意 SQL 端点 |
| 任意 PromQL/指标查询 | 请求传入任意 PromQL/正则/指标选择器直接查 VM；`/vm/query` 透传；无点数/步长/并发上限；用户可查任意 tenant/范围；Agent 拉取参数带 PromQL/标签选择器 | 仅目录内 metric 枚举 + 类型化时间窗/step/limit；薄 `MetricStore` 内部固定查询模板；范围条件下推；点数/并发/超时限制；无 VM 透传 |
| 直接访问 VictoriaMetrics | 浏览器/Agent/Agent-proxy/AI 直连 VM:8428；控制端将任意 URL/路径转发到 VM；VM 管理 API 暴露公网；用户可控 VM URL 未经校验 | VM 仅控制面内网/本机访问；只读查询仅经控制端类型化接口；写路径只接收校验后的拉取样本；管理员配置受限并审计 |
| 绕过范围的查询/聚合/导出/搜索 | `GET /hosts` 全量后内存过滤；`/dashboard/summary` 先全量计数再过滤；缓存键不含 scope；导出/搜索/排序/计数泄漏范围外主机；无 `page_size` 上限 | 查询层范围过滤；缓存按 scope/权限版本隔离；导出同权限；分页上限；统计不可见主机；所有对象级校验 |
| 跨主机数据混用 | 仅按可控 `host_id`/`port_id` 关联；端口/威胁/进程/流不校验 host 归属；VM 标签信任 Agent `host_id`；队列/缓存 key 不含 host/scope；SSE 发布前不过滤 | host_id 取自认证会话；服务端注入标签；DB 复合约束/显式同主机校验；状态/缓存隔离；SSE 按用户范围发布前过滤 |

### 4.3 认证、会话、CORS 与前端

| 禁止项 | 典型形态 | 正确替代 |
|---|---|---|
| 默认/弱认证与后门 | 默认账号/口令、硬编码管理员、`admin/admin`、测试 Token 入生产、`X-Forwarded-User`/`X-User` 信任头、未认证 `/internal/*`、隐藏调试登录、`skip_auth` 配置、认证中间件白名单过宽 | 无默认账号；首启 bootstrap 一次性；统一认证中间件默认拒绝；公开路由显式最小清单；无隐藏认证旁路 |
| 写账号免 TOTP/关闭 TOTP | 管理员/运维未绑定 TOTP 仍可写；设置里关闭 2FA；TOTP 挑战 token 当会话；恢复码/Token 明文存储或可复用；管理员查看用户 TOTP secret | 写/终端角色强制 TOTP；未绑定仅绑定页/登出；挑战单次短时绑定；secret 加密、恢复码 hash 单次；无关闭开关 |
| 会话缺陷 | 会话 ID 不旋转/固定、明文存库、localStorage、URL 传 token、Cookie 缺 HttpOnly/Secure/SameSite、无空闲/绝对超时、改密/角色变更不吊销、GET 写操作、后门“记住我”长会话 | 随机 32B + hash 入库；安全 Cookie；旋转/超时/吊销；安全方法语义；管理员踢出 + 审计 |
| CSRF/CORS 失效 | Cookie 写请求不校验 CSRF/Origin；`Access-Control-Allow-Origin: *` 且 credentials；反射 Origin；允许 `null`；在 CORS 中放开凭据写；调试 CORS 配置进生产 | CSRF token + Origin/Referer 双校验；默认同源、显式 allowlist、无通配/无 null；预检最小化；生产配置审计 |
| Token 提权 | API Token 可登录 Web/调终端/用户管理/恢复/ACL/批量/进程；Token 权限大于用户当前权限；只读 scope 越范围；Token 退出后仍有效；Token 入 URL/日志 | 白名单 scope（禁高危）；有效权限 = scope ∩ 用户权限 ∩ 主机范围；禁用/吊销即时；仅 Header；独立限流；审计 |
| XSS/危险渲染 | `dangerouslySetInnerHTML`、启用 `rehype-raw`、渲染未净化 Markdown/HTML、AI 输出直接 innerHTML、`javascript:`/`data:` 链接、无 CSP、日志/主机名未转义、`target="_blank"` 无 `noopener` | React 自动转义；Markdown 白名单禁 HTML；协议白名单；CSP/`frame-ancestors 'none'`；外链 `noopener noreferrer`；安全头全覆盖 |
| 错误/调试泄露 | 返回堆栈、SQL/内部路径、配置、环境变量、密钥；pprof 公网；`/debug`、`/metrics` 公开含敏感标签；默认详细错误泄露上游 Key | 通用错误 + request_id；日志脱敏；pprof 关闭/回环；`/metrics` 受保护；上游错误脱敏截断 |

### 4.4 SSRF、URL 与出站

| 禁止项 | 典型形态 | 正确替代 |
|---|---|---|
| 裸出站请求 | 业务代码直接 `http.Get`/`http.Client{}` 默认 Transport、`net.Dial(hostname)` 不做解析校验；探针/Webhook/Provider/升级/S3/情报源各写一套校验或有的不校验 | 统一 SSRF 守卫；固定 IP 拨号；每跳重校验；出站调用点可审计/单测强制 |
| 绕过 IP 校验 | 只查 URL 字面量不解析 DNS；只查首个 IP；只拦 `127.0.0.1`/`10.` 不拦 IPv6/映射/CGNAT/保留段；校验后再次按域名解析；跟随重定向不重校验；允许 `file:`/`gopher:`/userinfo；走环境代理绕过；把用户输入当上游/Unix socket | `netip` 规范 + 全 A/AAAA + 禁止段全清单；Dial 固定已验证 IP；手动重定向最多 2–3 跳并逐跳校验；禁用/受控代理；仅 http/https |
| Agent/代理成跳板 | PullRequest 带任意 target/URL/路径/命令；控制端按 HostInfo 地址回连；agent-proxy 开放 CONNECT/SOCKS/任意上游；Agent 可被要求抓取任意 URL；告警/知识库 URL 服务端自动抓取 | Pull 只含指标枚举/时间窗/上限；控制端永不回连 Agent；代理固定上游/非通用；URL 不由数据触发服务端抓取；SSRF 套件覆盖所有新出站点 |
| 内部例外失控 | 管理员把任意内网地址加入例外且无到期/无审计；Provider 自动推断 internal；全局外发默认开；按主机 egress deny 仍把数据发外部；内部模型配置变更不审计 | 显式管理员声明 + 原因 + 范围 + 到期 + 审计；未知/代理默认 external；全局外发默认关；主机组 deny 强制不发送；变更审计 |

### 4.5 审计、密钥、备份与日志

| 禁止项 | 典型形态 | 正确替代 |
|---|---|---|
| 审计可改删/可绕过 | `UPDATE/DELETE/TRUNCATE audit_events`；ORM 可修改审计模型；应用角色拥有 DDL/UPDATE；Web 删除审计；异步“尽力而为”写审计失败只记日志；审计失败仍返回成功；日志替代审计；未归档清理 | 独立 schema/文件 + 只追加角色 + 触发器；同事务/可靠 outbox fail-closed；无改删接口；到期先归档续链；日志与审计分离 |
| 弱 hash 链 | hash 不覆盖 source_ip/actor_type/全字段；并发写入不串行化导致缺口/分叉；不校验锚点；固定 canonical 不一致；截断尾部无法发现；只信 DB 自校验 | 全字段 canonical 哈希 + 单写事务/advisory lock；锚点含首末 seq/头哈希并外发/离线；校验器从锚点/创世重算并定位首个断点；离线工具 |
| 密钥/明文泄露 | 硬编码密钥、默认主密钥、密钥入 DB/仓库/日志/镜像/命令行；AES-GCM 随机 nonce 复用/固定 nonce；自研加密；同一密钥用于所有用途；备份口令与包同目录；把主密钥仅以包内副本派生备份密钥；API 回显明文密钥 | CSPRNG 主密钥/独立数据密钥/备份密钥/CA 密钥分离；AES-256-GCM 随机 nonce + AAD + key_version；标准库；密钥只从文件/secret 注入；最小化暴露；扫描与金丝雀 |
| 备份不可信 | 明文备份、无认证 manifest、仅校验尾部、恢复前不校验；备份下载无权限/审计；恢复覆盖生产目录；业务备份含控制端主密钥；备份密钥丢失无文档 | 独立口令/密钥 + Argon2id + AEAD 分块 + 认证 manifest；恢复前校验；权限 + 审计；仅新目录；密钥分离/恢复手册；M1 真实演练 |
| 日志泄密 | 打印请求/响应 body、Header、Cookie、Token、密码、TOTP、私钥、连接串、AI Key；debug 绕过脱敏；原始终端/载荷/environ 入日志；日志文件世界可读；金丝雀未覆盖 | 统一 Redactor；字段/正则覆盖 + Header 允许清单；默认关闭调试；不记原始敏感内容；文件权限最小；金丝雀 CI 扫描；上游错误脱敏 |

### 4.6 AI、依赖与架构

| 禁止项 | 典型形态 | 正确替代 |
|---|---|---|
| AI 写能力/越权 | 注册任何写工具/执行工具/进程/ACL/恢复/封禁/名单组修改工具；AI 直接依赖 actions/jobs 写包；AI 草稿 M2a 直接写 runbooks/业务表；模型返回的 host_id 不受范围限制；工具先全量查再过滤；知识库/日志当可信指令 | 只读白名单 M2a 12 个 / M2b +4 个只读；import/架构测试；服务端 RBAC ∩ 工具白名单 ∩ 主机范围；工具内下推过滤；`<untrusted>` 包裹；无写路径 |
| 提示注入/渲染失守 | 系统提示词可被工具结果覆盖；不转义 `<untrusted>`；模型调用未注册工具被忽略或重试执行；AI 输出原始 HTML；引用由模型自造；外部 Provider 无 egress 策略/不脱敏；Provider 错误回显 Key | 结构化防护为主（白名单/授权/只读/无写路径）；工具结果转义包裹；`tool_not_allowed` 拒绝记录；安全 Markdown 渲染；citation 仅来自工具元数据并校验范围；egress_class 显式 + 默认关 + Redactor；错误脱敏 |
| 数据出网失控 | 默认开启外部 Provider；外发未知/代理 URL 当 internal；egress deny 主机仍发送；把原始日志/全量数据外发；API Key 进 prompt/日志；未配置配额/并发/禁用开关 | 默认关、显式 egress_class（未知=external）、主机组策略、最小化数据、Redactor、Key 仅内存；配额/并发/超时/取消；管理员可禁用并审计 |
| 存储/依赖越界 | 生产档 120–300 台用 SQLite 替代 PG；引入 Redis/MySQL/NATS/Kafka 或未评审组件；应用直连公网 PG/VM；运行镜像含编译器/以 root 运行；使用 `latest` 镜像/未锁依赖；安装脚本下载执行未验签内容 | PG 16 + VM（轻量档仅 ≤50 台 SQLite）；不引入消息队列/Redis/MySQL；PG/VM 仅内网；非 root/只读根文件系统/最小镜像；lockfile + digest + 签名校验 + SBOM |
| 部署/发布失守 | 控制端默认监听 0.0.0.0；Agent 入站端口/服务端拨入；helper 监听网络；Docker socket 给 Agent；策略文件可被 micromgr 写；`policy.yaml` 默认放开全部；compose 默认口令/`.env` 入库；无回滚/验签升级；测试后门进生产 | 默认 127.0.0.1；Agent 出站-only/helper 仅 UDS + 本地策略交集；Docker socket 仅 helper；策略 0600 root；无默认口令；secret 注入不入库；签名/备份/回滚升级；无调试/测试后门 |

**评审辅助检索建议**（需固化为 Semgrep/CI 规则）：路由中的 `exec|shell|cmd|raw|debug|internal`；动作参数中的 `command|script|argv|shell|nft|promql|sql`；Go 中的 `exec.Command("sh"`、`syscall.Exec`、`InsecureSkipVerify`、`SIGKILL`、裸 `http.Get`/`http.DefaultClient`、`fmt.Sprintf` 拼接 SQL；Node 中的 `dangerouslySetInnerHTML`、`rehype-raw`、`innerHTML`；配置中的 `Access-Control-Allow-Origin: *`、`TLSInsecureSkipVerify`、默认口令；权限中的 `IsAdmin` 绕过审计/确认；测试/生产配置中的 `admin/admin`、`skipAuth`、`debug=true`。

---

## 5. 最高优先级风险（Top 5，需 owner 签收并优先验证）

| 排名 | 风险 | 为什么最高 | 主要控制与阻断项 | 验收证据 |
|---|---|---|---|---|
| R1 | **把“服务端拉取”实现成控制端主动拨入 Agent 或通用代理 → 破坏出站边界，引入 SSRF/暴露面** | 直接违背 I-01/I-02；控制面或代理可被用作内网扫描/访问元数据跳板；Agent 防火墙被打开 | AGENT-01/08/09、AGENT-14、SSRF-01～07、TM-07；架构评审 + 禁止 CONNECT/回连 | 网络抓包/`ss` 无入站；恶意 HostInfo 无外连；代理拒绝 CONNECT；SSRF 全套通过 |
| R2 | **注册/证书/待批准/吊销生命周期缺陷 → 恶意节点接入、跨主机拉取、已吊销节点继续访问** | 一次绕过即长期驻留；可向 VM 投毒或读取/影响业务 | AGENT-02～07/10/13、AUTH-01、TM-01/03/04/11；token 原子消费、CSR PoP、pending 隔离、即时 Kick、续签限制 | 并发 token 仅 1 成功；pending Pull/动作全拒；吊销后旧流断/重连/续签失败；跨主机响应被拒 |
| R3 | **拉取重放/指标投毒/资源耗尽 → 指标与告警失真、VM 基数爆炸、控制面 DoS** | 拉取是新的高频入口；恶意/失陷 Agent 可污染跨主机数据或拖垮控制端 | AGENT-08～13/16、TM-05/06/08/10；服务端注入 host 标签、request_id 单次、目录/标签/时间/基数限制、有界调度/4MB/背压 | 重放/重复/跨主机响应零误写；`host_id` 覆盖被拒；300 台+恶意 Agent 压测无 OOM/队列有界 |
| R4 | **主机写路径越权/绕过（命令注入、helper 未二次校验、保护名单/ACL drop-only 失效、AI 获得写能力、自动响应）** | 直接造成服务中断、安全控制被绕过、端口被放开或主机被接管；违反多条红线 | ACT-01～10、AGENT-15、ACL-01～09、PROC-01～06、AI-01～05/10；强制 TOTP、能力 ∩ 本地策略、无 shell/固定 argv、保护名单、drop-only/回滚、AI 无写路径、无自动封禁 | helper 白名单外 100% 拒绝；注入矩阵全过；非回环零 accept + 上游 drop 保留；保护 PID 全拒；AI 注入负例 100% |
| R5 | **审计链/密钥/备份 fail-open 或密钥同置、日志泄密 → 入侵不可发现、全量凭据/数据泄露** | 事后无法取证/抵赖；一次备份或日志泄露即可获得 CA/主密钥/Token，影响全平台 | AUD-01～08、KEY-01～08、BAK-01～07、LOG-01～06、SSRF/Provider 出网控制；hash-chain + 锚点 + 只追加角色 + 密钥分离 + 金丝雀扫描 + M1 恢复演练 | 改删审计被拒/校验定位断点；审计失败业务回滚；备份错口令/篡改/重排失败；金丝雀零泄漏；真实恢复演练通过 |

**建议签收**：R1/R2/R3 由控制面 + Agent 负责人共同签收；R4 由动作/ACL/进程/AI 各 owner 签收；R5 由平台 + 数据安全 owner 签收。任一项未签收/未验证不得进入对应阶段 Gate。

---

## 6. 证据、例外与复审机制

1. **条目状态管理**：每个条目记录 `状态（未开始/进行中/通过/阻塞/不适用）`、`owner`、`证据链接（测试 ID/日志/报告/代码位置/配置快照）`、`复核人`、`日期`；不适用必须写理由并由安全负责人确认（如未启用 agent-proxy、未启用 AI）。
2. **例外审批**：P0 不允许例外；P1 例外需安全负责人 + 项目负责人书面同意，包含风险说明、补偿控制、临时监控、到期日与复测计划；P2/P3 登记跟踪。例外不得用于绕过强制 TOTP、审计 fail-closed、AI 只读、ACL drop-only、helper 本地策略、SSRF 守卫等红线。
3. **变更触发复审**：新增出站 URL/协议、新增 Agent/代理消息或字段、新增 AI 工具/Provider、新增 Action/helper RPC、新增角色/权限/Token scope、引入新组件/数据存储、新增公网入口、开放 Web SSH/终端、修改 CSP/依赖策略、升级重大版本、M3 任何能力——必须在合并前更新威胁模型与本清单并重新跑相关负向套件。
4. **复审节奏**：每阶段 Gate 前全量评审一次；M1/M2a/M2b 发布后若发生安全事件、渗透发现或架构变化立即复审；依赖/漏洞例外每周检查；金丝雀测试与审计链校验每发布必跑。
5. **透明边界**：单机 root 可改 DB 与本地锚点；helper 本地 root 被攻陷可绕过本地策略；这些风险通过外发锚点、最小权限、密钥离线、主机加固与监控降低发现概率，但不宣称绝对不可篡改/不可绕过。文档、UI 与对外说明不得夸大保障。

---

*本清单为 MicroOps 安全门禁基线；任何与本清单冲突的实现均以本清单的红线项为准，确需偏离须先完成安全评审并更新本文件与威胁模型。*
