# ADR-020：Agent 主动注册，控制端经出站 mTLS Tunnel 主动拉取

- **状态**：Accepted（2026-12-31）
- **关系**：修订 ADR-003（保留 gRPC + Protobuf + mTLS，由“Agent 上行推送指标”改为“控制端在 Agent 发起的 Tunnel 内主动 Scrape”）；ADR-005（VictoriaMetrics）、ADR-007（不引入 Redis/MySQL/NATS/Kafka）、ADR-018（PostgreSQL 16 生产档）继续有效；与 D-032～D-034、05 阶段实施计划一致。03 仅归档内部参考，商业化对比页不实现。
- **协议与实现依据**：`proto/agent.proto`、`proto/helper.proto` 为协议唯一来源；代码结构、状态与迁移以仓库当前实现为准。

## 1. 背景

MicroOps 的目标规模为单控制端、120–300 台 Linux 主机；被管主机通常位于 NAT/防火墙之后，不能接受控制端主动入站连接，但可以主动访问控制端。原方案（ADR-003）使用 gRPC 双向流：Agent 每 15s 上行 `MetricBatch`，并在断网时写入 bbolt（32MB / 2h）后补发。

该方案存在以下问题：

1. Agent 自己决定采集和上报节奏，控制端无法按目标/周期主动“拉”，与 Prometheus 的拉模型心智不一致；断网补发、ack/背压、本地缓冲和时钟校正显著增加 Agent 复杂度。
2. 样本时间戳来自 Agent，主机时钟漂移会污染时序；标签由 Agent 上报，存在跨主机标签注入与基数风险。
3. 用户明确要求：**Agent 主动初始化注册（NAT 内可用），服务端按 Prometheus 拉模型主动取数**。需要在不引入 Prometheus Server 的前提下落地。
4. 当前仓库已按新方向实现 `Enrollment.Enroll` 与 `AgentProxy.Tunnel`，文档必须与 `proto/agent.proto` 对齐，避免双协议与错误验收口径。

## 2. 决策

### 2.1 Agent 注册与批准

1. 管理员在 UI 生成一次性注册 Token（存哈希、有有效期与最大使用次数）。
2. Agent 安装后主动调用 `Enrollment.Enroll(EnrollRequest) returns (EnrollResponse)`：传输为**仅服务端认证的 TLS**，请求携带 `bootstrap_token`、Agent 生成的密钥对应的 `csr_pem` 与 `HostInfo`。
3. 控制端校验 Token、用内部 CA 签发客户端证书（90 天，序列号绑定 `host_id`），创建 `config.hosts.status='pending'` 的主机并写入 `config.agent_certs` 与 `config.enrollment_tokens.used_count`；返回 `host_id`、客户端证书、CA 证书、`cert_serial`、`cert_not_after_unix`、`server_time`。
4. 管理员核对主机名/IP/证书指纹后**批准**：`pending → offline`，写入批准人与时间、审计；批准只表示允许接入，不代表在线。拒绝则 `pending → rejected` 并吊销该主机证书。`rejected` / `revoked` 主机不得建立 Tunnel。
5. Agent 在批准前以固定间隔重试 `AgentProxy.Tunnel`；未批准时控制端返回 `PermissionDenied`（`host_pending` 等），Agent 等待后重试。**`pending` 主机不能建立 Tunnel，也不能被抓取或接收动作。**
6. 当前 proto 没有独立自动续签 RPC；证书到期或吊销后的重签沿用管理员发放新 Token + `Enroll` 流程。若后续增加自动续签，必须新增 RPC 并经过评审。

### 2.2 Tunnel 与身份

- 批准的 Agent 只发起**出站**连接，调用 `AgentProxy.Tunnel(stream AgentMessage) returns (stream ServerMessage)`；传输为 **TLS 1.3 + mTLS**。Agent 监听**零入站端口**。生产对外端口默认 **443（可配）**；当前实现监听地址由 `MICROMGR_AGENT_ADDR` 配置，开发默认 `0.0.0.0:8443`，部署可通过环境变量或 L4/HTTP2 gRPC 反代改为 443。
- gRPC 传输层使用 `VerifyClientCertIfGiven`（以便同一端口服务无需客户端证书的 Enroll）；`Tunnel` 处理函数必须要求并校验客户端证书：按证书序列号查 `config.agent_certs`（未吊销、未过期）与 `config.hosts`，得到 `host_id`、`status` 与 `name`。**不得信任 `Hello.host_id` 或任何消息内的身份字段。**
- Agent 建立 Tunnel 后第一条消息必须是 `Hello`；控制端校验通过后发送 `Welcome`（含 `scrape_interval_seconds`），把主机纳入拉取目标。控制端每 10s 发送 `Ping`，Agent 回应 `Pong`；连续超过 `heartbeat_timeout`（默认 60s）无上行则断开并取消会话。新连接替换旧连接，旧连接被取消。
- **在线/离线判定（D-032 / 05）**：`hosts.status` 的 `online/offline` 以**最近一次成功拉取**为准（默认 60s 离线超时，可配 30–300s；当前实现使用 `MICROMGR_HEARTBEAT_TIMEOUT`，默认 60s）。批准后为 `offline`；成功抓取后转 `online`；超过离线超时没有成功抓取则转 `offline`（Tunnel 断开/心跳超时停止拉取，同样按该超时转 `offline`）。最近一次抓取尝试的结果单独记在 `last_scrape_at / last_scrape_ok / last_scrape_error`，不另设“在线但抓取失败”状态。
- 断线后 Agent 重试（当前实现 5s 间隔；后续可加退避/抖动）。控制端重启后所有 Tunnel 断开，Agent 自动重连；重启期间不补点。

### 2.3 服务端主动拉取（核心）

`agent-proxy` 是控制端内的逻辑模块（`internal/agentproxy`），不是独立部署的代理，也不是正向代理；控制端永远不主动拨号 `host:port` 连接 Agent。

1. 调度器按 `scrape_interval`（环境变量 `MICROMGR_SCRAPE_INTERVAL`，默认 15s）为每个 `online` 且已批准的主机派发 `ScrapeRequest{request_id, deadline_unix_ms}`。同一主机**同一时刻至多一个在途抓取**；若上一轮尚未返回则跳过本轮。断线恢复后从下一调度周期继续，**不补发、不突发补采**。
2. Agent 收到 `ScrapeRequest` 后按当前时刻采集（`/proc`、`statfs` 等），返回 `ScrapeResponse{request_id, prometheus_text, error, duration_ms, collected_at_unix_ms}`。文本为 Prometheus exposition 文本，**不携带样本时间戳**；`collected_at_unix_ms` 只作为 Agent 侧元数据，不作为样本时间。
3. 控制端校验 `request_id` 与本次请求匹配；解析文本并**忽略任何样本时间戳**；样本时间统一取控制端接收时刻。解析/校验逻辑位于 `internal/metrics`：拒绝非有限值，限制文本 4MiB、20,000 行、10,000 样本、单样本最多 24 个标签；只接受指标目录允许的 `micromgr_*` 指标与 `device`、`mountpoint`、`nic`、`mode`、`state` 标签。
4. 控制端注入 `host_id`、`host_name`、`instance`（忽略/剥离 Agent 自报的同名标签），将样本写成 VictoriaMetrics `/api/v1/import` 的 JSONL 批量（gzip），并更新 `config.host_metrics_latest`（CPU/内存/磁盘/负载/网络/uptime 最新值，供总览与主机列表快速读取）。不建立 `scrapes`/`scrape_results` 表，不因抓取写 Job 或审计。
5. 抓取失败（Agent 返回 `error`、超时、解析失败、无可接受样本或 VM 写入失败）只更新 `config.hosts.last_scrape_at / last_scrape_ok / last_scrape_error` 并计入自监控，不更新成功拉取时间；**超过离线超时没有成功抓取即转 `offline` 并触发离线告警**，不补点。界面/告警必须能看到失败原因；超时/失败的晚到响应按 `request_id` 丢弃。
6. 抓取是只读过程：不得经由 Scrape 链路触发主机写操作；查询侧的 PromQL/范围校验仍由控制端查询 VM 完成，Agent 不接收任意查询或命令。

### 2.4 同一 Tunnel 上的命令、动作与终端

`ServerMessage` 与 `AgentMessage` 复用同一 mTLS Tunnel（`oneof payload`）：

- **抓取**：`ScrapeRequest` ↔ `ScrapeResponse`（按 `request_id` 关联）。
- **类型化只读命令**：`CommandRequest{request_id, kind, args_json, deadline_unix_ms}` ↔ `CommandResponse{request_id, data_json, error_code, error, duration_ms}`；`kind` 为 Agent/helper 白名单内的类型化采集（如 `host.info`、`diagnostics.collect`），**不是 shell**。
- **受控动作**：`ActionRequest{job_id, action_type, params_json, reason, deadline_unix_ms}`、`ActionCancel{job_id}`、`ActionEvent{job_id, status, message, chunk, ts_unix_ms}`、`ActionResult{job_id, status, exit_code, error_code, message, result_json}`。动作仍走 `/actions/preview → /actions → Job → 审计`；按 `job_id` 幂等、不自动重放；离线目标在提交时拒绝（`host_offline`），不排队。
- **终端（M2a）**：`TerminalOpen/TerminalData/TerminalResize/TerminalClose` 由控制端在 Tunnel 下发，Agent 回 `TerminalData` / `TerminalClosed`；Agent 通过 helper 的独立 `Helper.Terminal` 双向流与 PTY 交互。默认关闭，须用户权限 + 主机能力 + 原因 + 录像。
- 心跳：`Ping` / `Pong`；`Hello` / `Welcome` 仅用于 Tunnel 握手与周期下发。

当前 `ServerMessage` 不含 `Kick`，吊销/断开由控制端取消 Tunnel 实现；Agent 重连时因证书已吊销或主机状态不符而被拒绝。请求/响应按 `request_id`（抓取/命令）或 `job_id`（动作）关联；未知/过期/错配响应必须丢弃。

### 2.5 Helper：UDS gRPC + 对端凭据 + 关闭白名单

- `micromgr-helper` 以 root 运行，仅监听本机 Unix Domain Socket；协议为 `proto/helper.proto` 的 `micromgr.helper.v1.Helper`：`Call(HelperRequest) returns (HelperResponse)` 与 `Terminal(stream TerminalFrame) returns (stream TerminalFrame)`。
- 每次调用通过 `SO_PEERCRED` 校验对端 UID（仅允许配置的 Agent 用户）；连接不经过任何网络接口。
- 方法名为**关闭白名单**，未登记的方法在分发前直接返回 `method_not_allowed`。当前白名单：
  - 只读：`host.info`、`diagnostics.collect`、`services.list`、`containers.list`、`containers.logs`、`logs.tail`、`processes.list`、`network.ports`、`network.flows`、`threat.signals`、`port.acl.status`、`disk.analyze`。
  - 受控写：`service.start/restart/stop`、`container.start/restart/stop`、`safe_cleanup.preview/execute`、`process.signal`、`port.acl.apply`、`terminal.open`（按里程碑与本地策略启用）。
- 有效权限 = 控制面权限 ∩ 主机能力 ∩ helper 本地策略（root 所有的策略文件）。不存在通用 `Exec`/`FileRead`、任意 Docker API、`environ` 读取、任意 nft 脚本或 `SIGKILL`；`port.acl.apply` 只写 `inet micromgr_port_acl` 的 drop-only 规则并失败回滚。

### 2.6 存储与服务边界

- 生产档继续使用 **PostgreSQL 16**（`config` / `jobs` / `audit` / `ai` schema）与 **VictoriaMetrics 单节点**；不引入 Prometheus Server、vmagent、Redis 或 MySQL。迁移位于 `internal/store/migrations`。
- 当前实现只提供 PostgreSQL 16 迁移；SQLite 轻量档沿用原规划，不纳入本次协议与交付范围。
- `agent-proxy` 的会话表、在途请求与调度状态在控制端进程内存中，符合单控制端、无 HA 的既定边界；控制端重启后由 Agent 重连恢复，不恢复在途抓取。未来多实例/HA 需单独评审（会引入会话粘滞或共享状态），不在本 ADR 范围。
- 状态字段：`config.hosts.status ∈ {pending, online, offline, rejected, revoked}`；`online/offline` 以最近一次成功拉取判定（默认 60s 超时，可配 30–300s）；`last_scrape_at`、`last_scrape_ok`、`last_scrape_error` 记录最近一次抓取尝试的结果/失败原因；`last_seen_at`/成功拉取时间用于离线判定。`pending` 不得抓取；`rejected/revoked` 为终态（重新注册为新主机）。

## 3. 失败语义与验收口径

1. **不补点**：删除 Agent 本地指标缓冲（bbolt / 32MB / 2h）与重连补发；断网、控制端不可达、控制端重启期间的采集缺口不会在恢复后回填。恢复后从下一采集周期继续，不突发补采。
2. “24h 不丢点”修订为：**正常网络条件下 120/300 台 × 40 序列 × 15s 不丢点；网络分区/重启期间的缺口按实际记录、不填 0、不重放历史，恢复后从下一采集周期继续**。压测/验收需同时检查正常窗口样本数与分区窗口的 Gap 断言；不得以 Agent 缓冲或事后补发虚增样本。
3. 主机离线以最近一次成功拉取判定（默认 60s 超时，可配 30–300s）；`last_scrape_ok=false/error` 保留最近失败原因用于展示与排障。离线期间写动作立即拒绝；恢复连接并成功抓取后回到 `online`，不从上一失败周期补拉。
4. VM 短时不可用：控制端 ingest 有界队列短暂重试，超限丢弃最旧并告警（不得静默丢弃）；不依赖 Agent 缓冲，不补历史点。

## 4. 影响与后果

**正面**：

- Agent 逻辑更简单：无本地指标缓冲、无 ack/补发状态机、无出站推送定时器；NAT 内仅需出站 TCP 443（可配；当前实现默认 8443，可经 L4/HTTP2 gRPC 透传）。
- 采集节奏、采集目标与标签由控制端统一决定；样本时间统一由控制端打戳，规避主机时钟漂移；`host_id` 不可被 Agent 伪造。
- 与 Prometheus 的拉模型语义对齐（周期、超时、目标状态、缺口），同时继续以 VictoriaMetrics 存储/查询。

**代价**：

- 失去断网 2 小时内的历史补点能力；依赖“不丢点”的业务方需接受 Gap 或另行评审有界回填（本 ADR 不做）。
- 增加控制端的调度/请求关联/超时/在途控制逻辑；单控制端进程内会话状态不可水平扩展（与现有单点边界一致）。
- 抓取与动作复用同一 Tunnel，长动作/终端若阻塞控制流会影响抓取；实现须并发处理消息并为发送队列设上限（当前发送队列 128 条，满时返回错误而非无限阻塞）。

## 5. 放弃的替代方案

1. **保留 Agent 推送 MetricBatch + bbolt 补发**：Agent 复杂、双协议并存、时钟与标签不可信，且不满足“服务端主动拉”的明确要求。
2. **引入 Prometheus Server / vmagent 直接抓 Agent**：Agent 在 NAT 内无入站端口，无法直接抓取；仍需反隧道代理，等于重复实现且多一个组件。VictoriaMetrics 继续只做存储与查询。
3. **独立部署 agent-proxy 微服务 + Redis/NATS**：当前 120–300 台、单控制端规模无需；会引入会话粘滞、共享状态、额外备份与运维组件。逻辑模块保留清晰的 `internal/agentproxy` 边界，未来确有 HA 需求再评审。
4. **WSS + JSON 轮询**：需要另写协议、压缩与流控，弃用既有 gRPC/mTLS 工具链；维持 gRPC。
5. **抓取失败时重试/补采**：会放大慢 Agent 与网络抖动的影响，且与“每次抓取代表当前值”的语义冲突；失败只记录并等下个周期。

## 6. 实现映射与验证

| 项目 | 依据 / 位置 |
|---|---|
| Agent 协议 | `proto/agent.proto`：`Enrollment.Enroll`、`AgentProxy.Tunnel`；`AgentMessage` / `ServerMessage`（`Hello/Welcome/Ping/Pong`、`ScrapeRequest/Response`、`CommandRequest/Response`、`ActionRequest/Cancel/Event/Result`、`Terminal*`） |
| Helper 协议 | `proto/helper.proto`：`Helper.Call`、`Helper.Terminal`；UDS + `SO_PEERCRED` |
| 控制端 | `cmd/micromgr`；`internal/agentproxy`（Enrollment、Tunnel、抓取调度、请求关联）、`internal/metrics`（解析/校验）、`internal/vmetrics`（VM 导入/查询） |
| Agent / helper | `cmd/micromgr-agent`、`internal/agent`、`internal/agent/state.go`（`agent.json` 仅存地址、主机 ID、CA 与客户端证书/私钥，0600）；`cmd/micromgr-helper`、`internal/helper`、`internal/helperclient` |
| 数据库迁移 | `internal/store/migrations/0001_init.sql`（PostgreSQL 16；`config.hosts.status` 五态与 `last_scrape_*`） |
| 安全 | `internal/pki`（内部 CA、TLS 1.3、客户端证书 90 天、证书序列号绑定）；`internal/secure`（主密钥/随机数）；Web 会话 Cookie + CSRF |
| 文档 | `docs/02-技术实现方案.md` 同步修订；01/04 的后续更新另行登记 |

**验证清单**：

- `pending` 主机调用 `Tunnel` 被拒；批准后为 `offline`，成功抓取后转 `online`；拒绝/吊销后不得连接；Tunnel 按证书序列号识别主机，伪造 `Hello.host_id` 无效。
- 控制端按周期发 `ScrapeRequest`，每主机在途至多 1 个；断网恢复后不补发、不突发、不填 0；超过离线超时无成功抓取转 `offline`；`last_scrape_*` 记录最近失败原因。
- 样本时间由控制端接收时刻决定，Agent 文本中的时间戳被忽略；`host_id/host_name/instance` 由控制端注入；非法指标/标签被拒绝。
- 抓取不产生 Job/审计；动作仍按 `job_id` 进入 Job/审计，离线拒绝；命令 `kind` 与 helper method 白名单外 100% 拒绝。
- 进程与实时流量等 M2b 数据不写 VM、不持久化历史（按原边界）；备份恢复后旧 Agent 证书仍可重连并接受下一轮 `ScrapeRequest`。
- 120/300 台模拟 Agent 压测按正常窗口“不丢点”与分区窗口“不补点”分别断言。

## 7. 参考

- `docs/02-技术实现方案.md` §2、§4.2、§5.1、§6、§8.1、§10、§11、§14、附录 B/C
- `docs/04-决策与假设登记.md`（后续登记 ADR-020 / D-032）
- `proto/agent.proto`、`proto/helper.proto`
- `internal/agentproxy/server.go`、`internal/agentproxy/scrape.go`、`internal/metrics/parse.go`、`internal/metrics/catalog.go`、`internal/vmetrics/client.go`、`internal/store/migrations/0001_init.sql`
