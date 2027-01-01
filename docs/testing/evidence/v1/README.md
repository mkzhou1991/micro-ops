# MicroOps v1.0 验收证据（10.0.10.31 真机环境）

- **验收版本**：`1.0.0`（server / agent / helper / micromgrctl；Web dist 构建自同一提交）
- **执行日期**：2027-01-01（Asia/Shanghai）
- **测试目标**：`http://10.0.10.31:18083`（host31 本机独立 v1.0.0 测试栈）
- **主机地址**：`10.0.10.31`（host31，CentOS 7，8C / 16GB，主机 ID `h_755a6606e40d3f0a23b31f38`）

## 1. 测试环境部署

| 组件 | 版本/镜像 | 说明 |
|---|---|---|
| 控制面 `micromgr` | 1.0.0（Linux amd64 静态二进制） | 端口 `18083:8080`、`18446:8443`；`/data`、`/backups` 绑定宿主 `/data/micro-ops/v1` |
| Agent / helper | 1.0.0 | systemd 托管在 host31；`micromgr-agent` 非 root，`micromgr-helper` root + UDS 策略（写操作开关全部关闭） |
| PostgreSQL | 16.16（`postgres:16-alpine`） | 独立数据库/容器 `micro-ops-v1-postgres`；仅 Compose 网络可达 |
| Prometheus | 3.5.0（`prom/prometheus:v3.5.0`） | 独立容器 `micro-ops-v1-prometheus`；`remote-write-receiver`、`admin-api`、`retention=400d`；数据 `/data/micro-ops/v1/prometheus` 同时只读挂载给控制面用于备份 |
| 指标抓取 | 5s（测试加速值） | 生产默认 15s；Prometheus 自抓取控制面 `/metrics`（Bearer 令牌）成功，targets 均为 `up` |
| 指标后端 | `prometheus` | `MICROMGR_METRICS_BACKEND=prometheus`，`MICROMGR_TSDB_URL=http://prometheus:9090` |
| 保留策略 | 指标 400 天 / 告警 400 天 | `MICROMGR_METRICS_RETENTION_DAYS=400`、`MICROMGR_ALERT_RETENTION_DAYS=400` |

测试环境仅用于验证：采集间隔 5s、评估周期 2s、探针出口允许 `127.0.0.1/32,10.0.0.0/8,172.16.0.0/12`、AI 开启本地只读诊断；生产默认值不同（15s、AI 关闭、默认仅回环抓取 `/metrics`）。  
在 CentOS 7 + Docker 20.10 的旧内核上 PostgreSQL 16 容器需要 `--security-opt seccomp=unconfined` 才能初始化（测试宿主机兼容项；现代内核无需该选项）。

### 历史/告警种子数据（仅测试库，不进入迁移种子）

- **指标**：用 `promtool tsdb create-blocks-from openmetrics` 预置 host31 最近 **91 天**、每 **5 分钟**的 12 条序列（`micromgr_cpu_usage_percent`、`memory_used_percent`、`filesystem_used_percent`、`node_filesystem_avail_bytes`、网络速率、TCP 连接、内存/负载等，带 `host_id/host_name/instance` 标签）。样本间隔特意设为 5 分钟以匹配 Prometheus 默认 lookback delta；生产 15s 采集远密于此。
- **告警**：在测试数据库插入 3 条已恢复历史告警 fixtures 及事件：`al_hist_80d`（80 天前）、`al_hist_100d`（100 天前）、`al_hist_200d`（200 天前），用于验证 90/180/365 天与自定义窗口。

## 2. 自动化结果总览

| 套件 | 结果 | 原始记录 |
|---|---|---|
| Go 单元/组件/集成测试 + `go vet` | 全部通过（`go test ./...` / `go vet ./...`） | 源码 `*_test.go`；CI 同命令 |
| API 验收套件 | **27 / 27 通过，0 失败** | [`api-results.json`](api-results.json) |
| Playwright Chromium UI E2E | **28 / 28 通过，0 失败，0 page error，0 API error** | [`ui-results.json`](ui-results.json) |
| 截图 | 15 张（登录、总览、指标中心 90 天、告警历史 180 天、告警详情、时间线联动、时间线 180 天指标叠加、主机指标 90 天、自监控、备份、4 个模块页、移动端） | [`shots/`](shots/) |
| 全平台备份（Prometheus 快照） | 成功：2,303,697 字节加密备份，清单 `metrics_backend=prometheus` | [`backup-restore.md`](backup-restore.md) |
| Web 恢复演练 | **11 / 11 步骤 passed**（含临时库恢复、审计链、Prometheus 快照归档校验） | [`backup-restore.md`](backup-restore.md) |
| `micromgrctl` 异机恢复 | **12 / 12 步骤 passed**；恢复目录 12 个 blocks；以默认 nobody 启动 Prometheus 3.5.0 成功 | [`backup-restore.md`](backup-restore.md) |
| 恢复后历史查询 | 约 90 天前的 30 分钟窗口返回 **37 点**，90 天窗口返回 **360 点**（保持 400d retention 启动） | [`backup-restore.md`](backup-restore.md) |

## 3. API 验收覆盖（27 项）

| 功能域 | 用例与实测结果（摘自 `api-results.json`） |
|---|---|
| 认证与初始化 | 未初始化状态/Setup Token+管理员+TOTP 初始化（此前已执行）；`/me` 管理员会话；未认证 `/api/v1/hosts` 返回 401；`/setup/status` 已初始化且返回 64 位 CA 指纹 |
| 主机 | host31 `online`（Agent 1.0.0、`last_scrape_ok=true`）；详情 `raw_series=233`；服务 127、容器 15、日志可用（200）；主机范围/权限正常 |
| 主机指标趋势 | `/hosts/{id}/metrics/series?range=90d&metric=cpu_percent`：601 点、跨度 90.0 天；365d 有数据；`net_rx_bps` 有数据；非法指标/超范围返回 422 |
| 指标目录 | 81 项、7 分类、45 项可告警；后端 `prometheus`、保留期 400 天、抓取间隔 5s；主机选项 1 台 |
| 指标探索 90 天 | 361 点、步长 21600s、跨度 90.0 天、单位 `%`、固定模板查询 `micromgr_cpu_usage_percent{host_id=~"..."}`、耗时约 3ms |
| 自定义历史窗口 | `from=100 天前,to=85 天前` 查询 `filesystem_avail`：145 点，最旧点距今 **91.0 天**，含 `device/mountpoint/fstype` 标签 |
| 全范围步长 | 24h=288 点/5m；7d=337 点/30m；30d=361 点/2h；90d=361 点/6h；180d=183 点/12h；365d=92 点/1d（历史 91 天内） |
| 计数器与 CSV | `disk_read_bytes_total` 24h 返回 6 条序列、单位 `B/s`、rate 窗口 5m；7d CSV 337 行数据，表头与 Content-Disposition 正确，文件 32,189 字节 |
| 输入安全/边界 | 未知指标、999d 范围、非法 host_id、超保留期自定义窗口、倒置 from/to、max_points=9999、max_series=0、step=5 全部 422 且错误码符合预期（含 `range_exceeds_retention`） |
| 自监控与抓取认证 | `/metrics` 带正确 Bearer 令牌 200（6,227 字节，含 `metrics_store_up{backend="prometheus"} 1`、数据库/入库指标）；无令牌/错令牌 401；自监控 store=ok/prometheus、入库统计正常；`/readyz` = ready |
| 告警历史范围 | 90d 命中 80 天前；180d 命中 80+100 天前；365d 命中 80+100+200 天前；自定义 `110 天前→90 天前` 命中 `al_hist_100d`；告警详情事件 3 条按 firing→ack→resolved 排序、`events_truncated=false`；非法 range/severity/from-to 422 |
| 告警规则输入校验 | `disk_read_bytes_total`（counter）、`not_a_metric`、注入字符串全部 422 `validation_failed` |
| 告警全生命周期（新指标） | 创建 `memory_available > 0` 规则 → 1s 内 firing → ack（admin）→ silence 5 分钟 → 改阈值 `>1e18` → resolved；事件含 firing/ack/resolved/notification_suppressed；时间线出现触发/确认/恢复/通知抑制；删除规则成功 |
| 静默 CRUD | 创建主机静默 → 列表可见 → 删除 → 列表消失 |
| 探针 | 创建 HTTP 探针（`http://127.0.0.1:8080/healthz`，30s 间隔）→ `/test` 成功（latency 0.18ms、status 200）→ 结果列表有成功记录 → 禁用 → 删除；证书列表 200 |
| 受控动作/任务 | 6 个内置剧本；`diagnostics.collect` 预览成功 → 提交返回 202 job → 同一 Idempotency-Key 重放返回同一 job → 任务成功；`/jobs` 列表可见；时间线 `type=job` 出现任务事件；未知动作 404、未知任务 404 |
| 网络/端口/ACL 组 | 拓扑 1 节点、4 条实时会话、4 个接口；端口列表 20 个 host31 端口；端口 ACL 与修订历史 200；ACL 名单组创建（IP/CIDR）→ 修改 → 删除全部成功 |
| 进程 | host31 进程列表 20 条（总计 276），首个 PID 详情 200 |
| 威胁 | 24 条威胁、摘要接口、详情、情报列表；对一条 open 威胁执行 ack 成功（24→23 open） |
| IAM / Token / 审计 | 管理员创建 viewer（绑定 `grp_qa`）并禁用；创建仅 `metrics:read` 的 API Token：可读 `/metrics/catalog` 200，访问 `/alerts` 403；吊销后 401；审计链校验 `valid=true, checked=205`；审计 CSV 导出 39,559 字节；锚点列表 200 |
| AI（本地只读） | 开启 AI + 本地诊断，`effective_mode=local-rules`；创建会话并发送 “诊断 host31 CPU/内存/磁盘/文件系统与告警”；SSE 返回 28,925 字节，回答引用实时工具数据（host31 online、CPU/内存/磁盘等），消息 2 条，删除会话成功 |
| 终端能力门禁 | 会话列表/审计会话列表 200；关闭主机 `terminal` 能力后创建终端返回 **403 `capability_disabled`**；恢复能力设置 |
| 平台备份元数据 | 列出/读取成功备份，加密、manifest `metrics_backend=prometheus`、快照元数据与演练状态全部校验 |
| 总览 | `/dashboard/summary` 正常返回 counts（hosts_total=1, online=1, backups_last_status=success 等） |
| 统一时间线 | 180 天各类型：host 12、alert 11、threat 24、job 5、config 76、action 5；主机范围总计 133 条；自定义 `110→90 天前` 命中 al_hist_100d；非法 range/type/倒置时间 422 |

## 4. 浏览器 UI E2E 覆盖（28 项，全部通过）

| 测试 | 结果 |
|---|---|
| 登录（管理员+密码+TOTP） | 通过；进入仪表盘（标题「运营总览 · MicroOps 微管」） |
| 指标中心 `/observability` 90 天 | 4 个默认面板（CPU/内存/磁盘/网络）、81 项目录项可见、SVG 路径渲染、图例显示 host31、步长 6 小时、后端 Prometheus |
| 365 天切换 | 面板元信息显示步长 1 天、查询 2ms |
| 目录添加/移除图表 | 搜索 `inode_percent` → 添加出现新图 → 移除后仅剩 4 面板 |
| 自定义时间范围 | 切换到自定义显示起止输入；应用后正常；开始=结束触发客户端校验错误提示 |
| CSV 下载 | 下载 `micromgr_cpu_percent_90d.csv`（32,189 字节） |
| 告警历史筛选 | 90 天显示 "80 天前" 样本、不显示 "100 天前"；180 天同时显示 80/100 天前 |
| 告警详情 | 100 天前告警详情、事件时间线、历史快照显示正常 |
| 告警→时间线深链 | 点击「时间线排查」自动带自定义 from/to→时间线展示 3 条告警生命周期事件；100 天前窗口无指标数据时显示明确空状态（而非错误/图表） |
| 时间线 180 天 + 指标叠加 | 100 条事件（服务端 limit）、包含告警/威胁/任务/变更；顶部叠加图渲染 host31；切换 `memory_percent` 后 URL 与图例同步更新 |
| 时间线类型筛选 | `job` 显示任务事件、`alert` 显示已恢复告警 |
| 时间线→指标中心 | 深链 `/observability?metrics=memory_percent&hosts=...&range=180d` 正常渲染图表 |
| 主机详情 90 天指标 | 主机指标页正常，切换 90 天后图表渲染（11 个 SVG path），无错误 |
| 平台自监控 | 显示 Prometheus 指标存储、指标保留 400 天、告警保留 400 天、服务健康「全部正常」、数据库/备份正常 |
| 备份页 | 备份与恢复页面正常加载，含成功备份/演练记录 |
| 12 个模块页面冒烟 | `/hosts`、`/network`、`/probes`、`/runbooks`、`/batch`、`/jobs`、`/ssh`、`/threats`、`/audit`、`/iam`、`/ai`、`/settings` 全部渲染正常，无 `.error-state` 硬错误（0 个错误状态），无 pageerror/API error |
| 移动端 | 390×844 视口指标中心渲染正常，无水平溢出 |

截图：[`shots/`](shots/)（15 张）。失败/中间调试截图已清理；保留的 `ui-results.json` 为最终 1.0.0 运行记录（`page_errors=[]`, `api_errors=[]`）。

## 5. 未执行/受限项（如实说明）

以下功能受“安全默认、不破坏生产策略/共享测试主机”的约束未执行正向破坏式操作，或属于外部依赖；对应的只读/负向/边界路径已覆盖：

- **交互式 Web SSH 终端**：仅验证会话/审计列表与能力关闭时返回 403 `capability_disabled`；未打开真实交互 PTY 会话（host31 helper 策略 `allow_terminal=false`，不开启 root shell）。
- **真实 nftables 端口 ACL 应用**：ACL 名单组 CRUD、端口/ACL 查询与修订历史已覆盖；未在 host31 上实际下发 nft drop 规则（helper `allow_port_acl=false`，且 host31 为共享测试机）。
- **破坏性主机动作**：服务重启、安全清理、结束进程、容器管理、批量写操作未实际执行（helper 策略对应开关为 false）；已用只读 `diagnostics.collect` 验证预览→确认→Job→幂等→时间线全链路。
- **外部通知渠道**：未配置真实 SMTP/飞书/Webhook 出口发送；告警静默/通知抑制与通知入队逻辑通过单元测试与告警事件验证。
- **外部大模型 Provider**：未配置外部模型（生产默认关闭）；已验证 AI 本地只读规则诊断模式（SSE、引用工具数据、host31 诊断回答）。
- **证书探针/TLS 证书到期**：测试环境无可用公网 TLS 目标，证书列表接口 200（空列表）；证书告警规则与单元测试已覆盖。
- **Viewer 登录态**：验证了创建/禁用 viewer 账号、API Token 的 scope 交集限制（metrics 只读、访问 alerts 403、吊销后 401）；未做 viewer 浏览器登录会话的 UI 走查。
- **Prometheus 单节点 HA/故障切换**：v1.0 设计边界，不在本轮范围。

## 6. 关键文件

- [`api-results.json`](api-results.json) — 27 项 API 验收原始记录（无口令/令牌/Cookie）
- [`ui-results.json`](ui-results.json) — 28 项浏览器 E2E 原始记录与截图清单
- [`backup-restore.md`](backup-restore.md) — Prometheus 快照备份、Web 演练、异机恢复与恢复后历史查询证据
- [`shots/`](shots/) — UI 截图
- [v1.0.0 发布说明](../../../releases/v1.0.0.md) · [可观测性手册](../../../observability.md) · [README](../../../../README.md)
