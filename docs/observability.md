# MicroOps v1.0 可观测性运维手册

> 适用版本：v1.0.0。覆盖指标采集与目录、Prometheus/VictoriaMetrics 存储、指标中心、长期告警、统一时间线、自监控、Prometheus 快照备份恢复与容量规划。  
> 相关文件：[README](../README.md)、[v1.0.0 发布说明](releases/v1.0.0.md)、[默认 Compose](../deploy/docker-compose.yml)、[Prometheus 配置模板](../deploy/prometheus/prometheus.yml)、[部署指南](deployment.md)。

## 1. 架构与数据流

```text
micromgr-agent (每台被管主机，非 root)
   │  采集 /proc、/sys、/proc/net、/proc/diskstats（81 项目录，标签白名单）
   ▼  控制端经出站 mTLS 通道 ScrapeRequest 主动拉取（默认 15s）
micromgr 控制面
   │  ParsePrometheusText → ValidateAgentSamples（目录 + 标签 + 去重）
   ├─▶ Prometheus 3 /api/v1/write   （remote write 1.0：protobuf + Snappy，默认）
   │   或 VictoriaMetrics /api/v1/import（legacy 兼容）
   ├─▶ PostgreSQL config.host_metrics_latest（最新快照 raw，用于告警规则与主机摘要）
   └─▶ 查询走 Prometheus-compatible /api/v1/query_range /api/v1/query
         ├─ 指标中心 /observability
         ├─ 主机详情指标 Tab
         └─ 时间线「关联指标趋势」叠加图
```

- 默认部署打包 **PostgreSQL 16 + Prometheus 3.5 + 控制面**（可选 Agent profile）。Prometheus 承担长期指标存储与 PromQL 查询，不依赖外部托管服务。
- 控制面 `/metrics` 是 **Prometheus 抓取端点**（文本格式），不是前端页面；前端「指标中心」路径为 **`/observability`**。
- 控制面健康检查：`/healthz`（存活）、`/readyz`（数据库 + 指标存储；指标存储异常时返回 `degraded`）、`/api/v1/system/self-monitoring`。

## 2. 指标目录（81 项 / 7 类）

目录定义在 [`internal/metrics/catalog.go`](../internal/metrics/catalog.go)，通过 `GET /api/v1/metrics/catalog` 返回；Agent 仅可上报目录内指标，控制面按白名单丢弃其余样本。

| 分类 | 数量 | 代表指标 |
|---|---|---|
| CPU / 负载 | 6 | `micromgr_cpu_usage_percent`、`micromgr_cpu_mode_percent{mode}`、`micromgr_cpu_core_usage_percent{cpu}`、`micromgr_load1/5/15` |
| 内存 / Swap | 16 | `micromgr_memory_used_percent`、`micromgr_memory_available_bytes`、`node_memory_MemTotal_bytes`、`node_memory_MemFree_bytes`、`node_memory_Buffers_bytes`、`node_memory_Cached_bytes`、`node_memory_Active_bytes`、`node_memory_Dirty_bytes`、`node_memory_Writeback_bytes`、`node_memory_SwapTotal_bytes`、`node_memory_SwapFree_bytes`、`node_memory_Slab_bytes`、`node_memory_SReclaimable_bytes`、`node_memory_Shmem_bytes` 等 |
| 磁盘 I/O | 8 | `node_disk_reads_completed_total`、`node_disk_read_bytes_total`、`node_disk_read_time_seconds_total`、`node_disk_writes_completed_total`、`node_disk_written_bytes_total`、`node_disk_write_time_seconds_total`、`node_disk_io_now`、`node_disk_io_time_seconds_total`（标签 `device`） |
| 文件系统 | 8 | `micromgr_filesystem_used_percent`、`micromgr_filesystem_inode_used_percent`（兼容旧规则）；`node_filesystem_size_bytes`、`node_filesystem_avail_bytes`、`node_filesystem_free_bytes`、`node_filesystem_files`、`node_filesystem_files_free`、`node_filesystem_readonly`（`device,mountpoint,fstype`） |
| 网络 / TCP | 27 | 兼容速率 `micromgr_network_*_per_second{nic}`（字节/包/错误/丢包）；累计计数器 `node_network_receive_bytes_total`、`node_network_transmit_bytes_total`、`..._packets_total`、`..._errs_total`、`..._drop_total`；`node_network_up`、`node_network_mtu_bytes`；`micromgr_tcp_connections{state}`；`node_sockstat_*`；`node_nf_conntrack_entries*` |
| 系统内核 | 12 | `node_boot_time_seconds`、`node_entropy_available_bits`、`node_entropy_pool_size_bits`、`node_filefd_allocated`、`node_filefd_maximum`、`micromgr_filefd_used_percent`、`micromgr_procs_running`、`node_procs_blocked`、`node_context_switches_total`、`node_forks_total`、`node_intr_total`、`micromgr_uptime_seconds` |
| Agent | 4 | `micromgr_agent_info{version}`、`micromgr_agent_collect_duration_seconds`、`micromgr_agent_collect_errors_total`、`micromgr_agent_collect_success` |

**语义与约束**

- `Kind=gauge` 为瞬时值；`Kind=counter` 为单调累计计数器。指标中心对 counter 自动使用 `rate()` 并换算为单位速率（如 `B/s`、`/s`）；`Alertable=false` 的 counter 不可直接做阈值告警。
- 标签白名单：`device`、`mountpoint`、`fstype`、`nic`、`mode`、`cpu`、`state`、`version`。`host_id`、`host_name`、`instance` 由控制面注入并剥离 Agent 自报值；单样本最多 8 个标签。未知指标、未知标签、超长标签值（>128）与同批次重复序列会被拒绝并计入 `micromgr_ingest_samples_rejected_total`。
- 文件系统采集跳过伪文件系统、`/proc`、`/sys`、`/dev`、`/run`、`/var/lib/docker`、`/var/lib/kubelet` 等运行时树，单机最多 32 个挂载点；网络接口跳过 `veth*`、`docker*`、`virbr*`、`cali*`、`flannel*`、`cni*`、`kube-ipvs*` 等虚拟接口，单机最多 32 个接口；整盘仅采纳 `/sys/block` 中的整盘设备（跳过 loop/ram/zram/fd/sr），避免分区重复统计。
- 所有指标名与旧版 `micromgr_*` 保持兼容；新增主机指标沿用 node_exporter 命名习惯，便于复用 Prometheus 经验。

## 3. 存储配置

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `MICROMGR_METRICS_BACKEND` | `auto` | `prometheus` / `victoriametrics` / `auto`（探测 `/ -/healthy` 与 `/health`）；默认 Compose 显式设为 `prometheus` |
| `MICROMGR_TSDB_URL` | 按后端 `http://127.0.0.1:9090` 或 `:8428` | 指标存储基地址；兼容旧变量 `MICROMGR_VM_URL` |
| `MICROMGR_METRICS_RETENTION_DAYS` | `400` | 指标保留天数（1–3650）；默认 Compose 传给 Prometheus `--storage.tsdb.retention.time`，同时限制指标查询窗口与 `/metrics` 展示 |
| `MICROMGR_ALERT_RETENTION_DAYS` | `400` | 告警/通知/静默历史保留天数（0 表示关闭自动清理，最大 3650）；后台每 6 小时及启动时按 5000 行/批清理已恢复告警及终态投递 |
| `MICROMGR_METRICS_SCRAPE_TOKEN` | 无 | `/metrics` 的 Bearer 抓取令牌；Compose 用一次性 init 容器渲染进 Prometheus 配置，不写入仓库 |
| `MICROMGR_PROMETHEUS_DATA_DIR` | 无 | 控制面看到的 Prometheus 数据目录（Compose 中挂载命名卷 `/prometheus:ro`），供快照备份打包 |
| `MICROMGR_SCRAPE_INTERVAL` | `15s` | Agent 指标拉取间隔（测试环境使用 5s）；建议保持 ≤30s，远小于 Prometheus 默认 5m lookback |

默认 Compose 的 Prometheus 关键参数（见 [`deploy/docker-compose.yml`](../deploy/docker-compose.yml)）：

```text
--web.enable-remote-write-receiver            接收控制面 remote write
--web.enable-admin-api                        允许 POST /api/v1/admin/tsdb/snapshot（备份）
--storage.tsdb.retention.time=<N>d            默认 400d
--query.timeout=30s --query.max-concurrency=24
127.0.0.1:${MICROMGR_PROMETHEUS_PORT:-9090}   仅回环调试端口，不对外暴露
```

Prometheus 自身通过 `prometheus.yml` 模板抓取控制面 `/metrics`（Bearer 令牌）与自身；不要将带真实令牌的渲染结果提交到仓库。

## 4. 指标查询、指标中心与时间线

### 4.1 API

| 端点 | 说明 |
|---|---|
| `GET /api/v1/metrics/catalog` | 目录（81 项）、分类、支持的 range、存储后端/保留期/采集间隔 |
| `GET /api/v1/metrics/hosts` | 当前账号范围内容可见主机（轻量，不分页；用于跨主机筛选） |
| `GET /api/v1/metrics/explore` | 跨主机指标范围查询（单指标）；参数见下 |
| `GET /api/v1/hosts/{id}/metrics/series` | 主机详情趋势；`range=1h/6h/24h/7d/30d/90d/180d/365d`，支持 `metric` 重复或逗号分隔 |
| `GET /api/v1/timeline` | 统一事件时间线（见第 6 节） |

`/metrics/explore` 参数：

- `metric`（必填）：目录 key 或指标名（如 `cpu_percent` / `micromgr_cpu_usage_percent`）。
- `host_id` 或 `host_ids`：逗号分隔或重复；未提供时对全局账号查全部主机；受限账号始终与 `scope_groups` 求交集，不存在的/越权 ID 不会越权查询。
- `range`：`1h,6h,24h,7d,30d,90d,180d,365d`；或 `from`/`to`（RFC3339 或 Unix 秒/毫秒）自定义窗口。`to` 缺省为当前时间；`from`/`to` 均受保留周期约束。
- `step`：可选，整数秒（15–2592000）；服务端至少取自动步长，保证返回点数不超过 `max_points`。
- `max_points`：100–1500，默认 600；`max_series`：1–100，默认 50（前端默认 30）。
- `format=csv`：导出当前结果（`timestamp,unix_seconds,metric,host_id,host_name,labels,value`），响应带 `Content-Disposition` 与 `X-MicroOps-Truncated`（如截断）。

错误语义：参数非法/时间倒置/非法步长等返回 `422 validation_failed`；范围超出保留期返回 `422 range_exceeds_retention`；存储不可达或查询失败返回 `503 metrics_store_unavailable`。超时预算 25s，查询过程不使用任意用户输入的 PromQL。

### 4.2 固定 PromQL 模板

- 普通 gauge：`<metric>{host_id=~"<已校验主机ID>"}`；无主机过滤时省略标签选择器。
- 旧版网络速率（`micromgr_network_*`）：`sum by (host_id, host_name) (<metric>{...})`（按主机汇总网卡）。
- `micromgr_tcp_connections`：`sum by (host_id, host_name, state) (...)`。
- counter：`rate(<metric>{...}[<window>])`；`window = max(4×scrape_interval, step)`，最小 60s、最大 24h。响应返回 `rate_window` 与换算后的 `unit`（如 `B/s`）。

### 4.3 步长与返回点数

默认自动步长（600 点上限）经 `exploreNiceStep` 选取人类友好步长；实测：

| 范围 | 自动步长 | 点数（91 天种子 + 实时数据） |
|---|---|---|
| 24h | 5 分钟 | 289 |
| 7d | 30 分钟 | 337 |
| 30d | 2 小时 | 361 |
| 90d | 6 小时 | 361 |
| 180d | 12 小时 | 183（只有 91 天历史） |
| 365d | 1 天 | 92（只有 91 天历史） |

Prometheus 默认 lookback delta 为 5 分钟。生产采集间隔 15s（测试 5s）远小于 lookback，查询网格任一时刻都能取到最近样本；**若离线回灌历史数据，样本间隔必须 ≤5 分钟且与查询网格兼容**，否则会出现稀疏空点。超过 600 点时服务端不会静默截断点：会增大步长或返回 422；超过 `max_series` 时保留排序后的前 N 条并设置 `truncated=true` / `series_total`。

### 4.4 指标中心 `/observability`

- 左侧 81 项目标目录（分类、搜索、kind 标识）；点击添加最多 6 个图表，可移除。
- 顶部：时间范围（1h…365d / 自定义 datetime-local）、主机多选（全部主机 / 指定主机，可搜索、清除）、实时 30s 自动刷新（仅 1h/6h/24h）。
- 每图：SVG 折线图、单位格式化、序列图例最新值、元信息（窗口、步长、序列数/总数、查询耗时、后端、rate 窗口）、只读 PromQL 原文、序列统计表（最新/最小/平均/最大/点数）、CSV 导出、单主机时「时间线排查」入口。
- 截断时黄色提示，不会假装数据完整；空结果区分无数据/权限或输入错误；保留周期超限显示服务端错误信息。

## 5. 告警历史与长期查询

- `GET /api/v1/alerts` 新增 `range=24h|7d|30d|90d|180d|365d` 或 `from`/`to`（`to` 缺省当前时间）。窗口按 **告警生命周期与窗口重叠** 匹配：`started_at <= to AND (resolved_at IS NULL OR resolved_at >= from)`，因此仍活跃的老告警和窗口内恢复的历史告警都能查到；通知/告警事件不会因为当前状态为 resolved 而丢历史。
- `status` 仍支持 `active`（pending/firing/acked）、`pending`、`firing`、`acked`、`resolved`；可与 `severity`、`host_id`、分页组合。列表返回 `range/from/to` 和 `total`；按 `last_seen_at DESC, started_at DESC, id DESC` 排序并新增索引：
  - `alert_instances(last_seen_at DESC, id DESC)`、`(host_id, started_at DESC, id DESC)`、`resolved_at` 部分索引、`started_at` BRIN；
  - `alert_events(ts DESC, id DESC)` 与 BRIN。
- `GET /api/v1/alerts/{id}` 最多返回最近 1000 条事件（倒序取样后恢复时间正序），响应包含 `events_truncated` 并在页面提示；历史更早事件仍保留在数据库/统一时间线中。
- **指标规则扩展**：`condition_json.metric` 可填目录中 `alertable=true` 的任意 key 或指标名（统一规范化为 key）；累计计数器与未知指标被 422 拒绝。当前 45 项可告警 gauge，覆盖 CPU 分模式/单核、详细内存/Swap、文件系统容量/inode/只读、TCP/sockstat/conntrack、熵、阻塞进程等。多序列指标按规则方向取最坏值：`>`/`>=` 取最大，`<`/`<=` 取最小（如文件系统可用容量过低按最小挂载点触发；inode 使用率过高按最大挂载点触发）。规则只依据 `config.host_metrics_latest.raw` 最新快照，因此不需要额外写入时序库；采集失败时保留上一次有效状态而不是误恢复。
- **保留清理**：`MICROMGR_ALERT_RETENTION_DAYS` 控制，默认 400 天；后台 `retentionLoop` 启动时及每 6 小时以 5000 行/批、单轮最多 40 批清理：`status='resolved'` 且 `resolved_at < cutoff` 的告警实例（外键级联清理 `alert_events`）、`sent/failed` 终态通知投递、已过期静默。活跃告警与 pending/sending 投递永不在清理范围。`0` 关闭自动清理。
- 页面：告警中心「当前告警 / 历史告警」增加时间下拉（全部历史、24h、7d、30d、90d、180d、365d）；规则编辑器改为 `metric/offline/probe/cert` 类型选择，按类型给出正确条件模板并提示可告警目录指标。

## 6. 统一时间线与指标联动

`GET /api/v1/timeline` 聚合以下来源并按时间倒序合并（每源最多取 `limit` 条后合并截断，默认 100、最大 500）：

| 来源 | `type` 参数 | 内容 |
|---|---|---|
| 审计事件 `audit.audit_events` | `host` / `action` / `backup` / `config` / `audit`（既有分类） | 主机接入/变更、动作/任务/终端审计、备份、配置/权限、其它审计 |
| 告警生命周期 `alert_events` + `alert_instances` | `alert` | 待触发/触发/确认/抑制/通知入队/恢复，含告警摘要、规则名、主机与告警链接 |
| 威胁 `config.threat_alerts` | `threat` | 标题、严重度、类型/状态、描述、主机、威胁详情链接 |
| 受控任务 `jobs.jobs` | `job` | 标题、状态、目标数/成功数/失败数、单主机时关联主机、任务详情链接；范围限制遵循请求者本人或全部目标主机在范围内 |

- 时间窗口：`range=24h|7d|30d|90d|180d|365d` 或 `from`/`to`（from 必需，to 默认当前；跨度 ≤10 年）；相对窗口上界保留亚秒精度，当前秒写入的事件不会被漏掉。
- 作用域：受限账号仅能看到范围内主机的告警/威胁/任务和审计；无主机事件（如探测/平台级告警）保持既有可见规则。
- 主机过滤：`host_id` 对告警/威胁/任务/审计生效；`limit` 1–500。
- 页面：时间线支持 24h–365d/自定义范围、类型筛选、主机筛选；选中主机后出现「关联指标趋势」面板（同一时间窗口，通过 `/metrics/explore` 查询当前指标，默认 `cpu_percent`，可切换 81 项目录指标，单主机最多 8 条序列），带「在指标中心打开」深链；指标中心单主机图表也提供「时间线排查」链接；告警详情提供「时间线排查」链接自动带 `from/to` 覆盖告警前后 1 小时。
- 实测直方：在测试环境 `range=180d` 返回 100 条（服务端 limit 截断）覆盖 alert/threat/job/host/config/action 类型；`from=110 天前,to=90 天前,type=alert` 命中 100 天前历史告警 3 条事件。

## 7. 自监控与抓取认证

- `GET /metrics`：
  - 仅回环、已认证会话/API Token，或持有 `Authorization: Bearer <MICROMGR_METRICS_SCRAPE_TOKEN>` 的抓取器可访问；错误或缺失令牌返回 401（非回环）。
  - 指标族：`micromgr_build_info{version}`、`micromgr_start_time_seconds`、`micromgr_uptime_seconds`、`micromgr_scrape_interval_seconds`、`micromgr_hosts{status}`、`micromgr_hosts_total`、`micromgr_agents_online`、`micromgr_hosts_scrape_failing`、`micromgr_jobs{status}`、`micromgr_jobs_queued/active`、`micromgr_alerts{status,severity}`、`micromgr_alerts_active`、`micromgr_alert_rules{type,enabled}`、`micromgr_probes{enabled}`、`micromgr_probe_results_24h{success}`、`micromgr_notification_deliveries{status}`、`micromgr_notification_channels{enabled}`、`micromgr_backup_last_success_timestamp_seconds`、`micromgr_backup_last_run_success`、`micromgr_backup_last_size_bytes`、`micromgr_database_up`、`micromgr_database_ping_duration_seconds`、`micromgr_database_pool_connections{state}`、`micromgr_database_size_bytes`、`micromgr_metrics_store_up{backend}`、`micromgr_ingest_scrapes_total`、`micromgr_ingest_scrape_failures_total`、`micromgr_ingest_import_failures_total`、`micromgr_ingest_samples_accepted_total`、`micromgr_ingest_samples_rejected_total`、`micromgr_ingest_scrape_duration_seconds`。
  - 入库计数为进程内累计值，重启归零（与 Prometheus `counter` 语义一致）；用 `rate()` 查询。
- 自监控页「平台自监控」展示 Prometheus 存储状态、指标/告警保留周期、采集统计、服务组件（数据库、指标存储、备份、Agent 网关）与 `/system/health`、`/system/version`。`backup` 状态 `success`/`succeeded` 视为健康。
- Prometheus 抓取模板渲染：`prometheus-config` 一次性服务执行 `sed` 将 `__METRICS_SCRAPE_TOKEN__` 替换为环境变量，写入共享卷 `/etc/prometheus/prometheus.yml`。令牌应为 URL 安全随机串（建议 `openssl rand -hex 24`）。

## 8. 备份与恢复

### 8.1 平台备份

`POST /api/v1/backups/run {"passphrase":"..."}` 同步生成加密备份包 `.mobk`（`0600`），包含 PostgreSQL 自定义转储、PKI、主密钥、审计锚点与指标存储快照：

- **Prometheus 后端**：调用 `POST {MICROMGR_TSDB_URL}/api/v1/admin/tsdb/snapshot` 创建一致性 TSDB 快照（包含 head），确认快照名合法后，从只读数据卷 `MICROMGR_PROMETHEUS_DATA_DIR/snapshots/<name>` 读取快照目录，流式打成 gzip tar，以 `vm/export.native` 成员存入加密归档。备份清单新增：
  - `metrics_backend: "prometheus"`
  - `prometheus: {snapshot_name, archive_format:"tsdb-snapshot-tar.gz", export_bytes}`
  - 兼容旧字段 `include.vm_export=true` 与 `vm.export_bytes` 仍记录指标归档大小。
  - 快照在 Prometheus 数据目录下保留；请定期清理旧 `snapshots/` 以避免磁盘增长（控制面只读挂载，不自动删除）。
- **VictoriaMetrics 后端（legacy）**：沿用 `/api/v1/export/native` 生成 `vm/export.native` 与既有恢复路径。
- 指标存储不可用、数据目录不可访问、快照 API 未启用（`--web.enable-admin-api`）都会使备份失败并记录失败记录/审计，不会生成“成功但无指标”的假备份。

### 8.2 恢复演练与异机恢复

- Web 恢复演练 `POST /api/v1/backups/{id}/drill {"passphrase":"..."}`：解密、校验归档、在隔离临时数据库执行 `pg_restore`、核对表数量/审计链/主密钥解密/CA 指纹、验证 `vm/export.native` 大小与校验和；不会修改生产数据。Prometheus 备份的演练步骤显示快照归档校验信息。
- 异机恢复（`micromgrctl`）：

```bash
# Prometheus 备份：--prometheus-dir 必须是全新或空目录；恢复后以相同/兼容的 Prometheus 版本启动
micromgrctl restore --backup backup_xxx.mobk --passphrase env:MICROMGR_BACKUP_PASSPHRASE \
  --database-url 'postgres://micromgr:***@new-pg:5432/micromgr?sslmode=disable' \
  --data-dir /var/lib/micromgr --prometheus-dir /var/lib/prometheus \
  --yes

# VictoriaMetrics 备份：
micromgrctl restore ... --data-dir /var/lib/micromgr --vm-url http://new-vm:8428 --yes
```

- `--prometheus-dir` 省略时指标恢复步骤为 `skipped`（归档仍保留在备份包内）；目录非空、符号链接、归档路径穿越/特殊文件、超大小限制都会拒绝。恢复结果 `VMImport` 为 `prometheus_extracted`（字段名保留兼容旧脚本）。
- 恢复出的数据目录归 **UID/GID 65534:65534**（官方 Prometheus 镜像的 nobody 用户；可用 `--prometheus-uid/--prometheus-gid` 覆盖，二者为 0 时保持 root 所有）。恢复后以默认 nobody 启动 Prometheus 已验证可正常读取 blocks 并写入 WAL/lock。
- 已实测（host31 1.0.0，91 天历史 + 实时数据）：加密备份 **2,303,697 字节**、`prometheus_snapshot=20270101T033432Z-44696202d9960f5b`、归档 `vm/export.native` **2,186,890 字节**；Web 演练 **11 步全部 passed**（含临时库恢复/审计链/主密钥/CA/Prometheus 快照归档校验）；`micromgrctl restore --prometheus-dir` **12 步全部 passed**（解密、归档校验、空库校验、pg_restore、核心表、审计链、主密钥、CA/证书、数据文件、快照解包、清理），解包后 12 个 TSDB blocks；以 `--storage.tsdb.retention.time=400d` 启动恢复副本：`/-/healthy` 正常，约 90 天前 30 分钟窗口返回 **37 点**，90 天全窗口返回 **360 点**。详见 [v1.0 测试证据](testing/evidence/v1/README.md) 与 [backup-restore.md](testing/evidence/v1/backup-restore.md)。

> **恢复后启动务必带上原保留期参数**（例如 `--storage.tsdb.retention.time=400d`）。若以 Prometheus 默认 15 天启动，Prometheus 会立即删除超过 15 天的旧 blocks，历史查询为空看似“备份丢数据”；实测中已确认 12 个 blocks 在解包后完整存在，采用 400 天保留启动后 90 天历史查询完全恢复。另：`--prometheus-uid` 默认 65534，仅在使用非 root 的 Prometheus 运行用户时需要调整。

## 9. 容量、性能与边界

- **实测基线**（host31，8C/16GB，1 个根分区 + 其他挂载/磁盘，5s 采集间隔）：Agent 一次返回 **233 条有效序列**（raw_series），81 项目录；实时入库通过 remote write，单次 `/metrics/explore` 90 天查询（361 点）查询耗时约 **3–6 ms**（Prometheus 本地）。
- **规模估算**（按每主机 233 序列、采集 15s、Prometheus 压缩约 1.2–2 bytes/sample）：
  - 300 台 ≈ 69,900 active series ≈ 4,660 samples/s；
  - 90 天约 36.2×10⁹ samples ≈ 43–72 GB；400 天约 161×10⁹ samples ≈ 193–322 GB；
  - 120 台约为上述的 40%（90 天 ≈ 17–29 GB，400 天 ≈ 77–129 GB）。
  - 实际取决于 CPU 核数/挂载点/网卡/磁盘数量、抓取间隔和 Prometheus 版本压缩率；上线前按真实主机抽样并压测。建议为 Prometheus 配置独立数据盘、容量告警（80%/90%）与至少 20% 余量。
- **已知边界**：单节点 Prometheus（无 HA/多副本）；无自建降采样服务，历史图表由 Prometheus 原生块查询 + 自适应步长返回 ≤600/1500 点；浏览器侧最多 30 序列/图（API 可调至 100），超出给出截断标记与总数；Prometheus remote write 单次主机批次约 233 序列，远低于 body 限额；告警历史默认 400 天，早于保留期的已恢复告警会被清理，采集/通知积压需通过自监控与 `/metrics` 观察。
- Prometheus 需要支持的内核（推荐现代 Linux 发行版，容器 `prom/prometheus:v3.5.0`）；CentOS 7 + Docker 20.10 的旧内核上，本平台已在测试环境验证 Prometheus 可运行，但 PostgreSQL 16 容器需 `--security-opt seccomp=unconfined`（测试环境的兼容处理；新内核不受影响）。

## 10. 排障清单

1. `GET /readyz`：`status=ready` 且 `metrics_store.ok=true`；若 `degraded`，检查 Prometheus 容器健康、`MICROMGR_TSDB_URL`、网络别名与令牌。
2. `GET /api/v1/system/self-monitoring`：看 `metrics_store.backend`、`ingest.samples_accepted/rejected`、`scrapes_failed`、`import_failures`；持续为 0 表示采集未成功。
3. `GET /api/v1/hosts/{id}`：`last_scrape_ok`、`last_scrape_error`、`last_scrape_at`；Agent 离线/证书/出站 8443 连通性。
4. Prometheus 调试：`docker compose logs prometheus`；容器内 `wget -qO- http://127.0.0.1:9090/-/healthy`；`/api/v1/targets` 看 `micromgr` 抓取目标。
5. `/metrics` 401：确认请求带 `Authorization: Bearer $MICROMGR_METRICS_SCRAPE_TOKEN`（非回环）或从回环访问；确认 init 服务已成功渲染配置（`prometheus-config` 退出码 0）。
6. 历史数据为空：确认 `range/from/to` 未超出 `MICROMGR_METRICS_RETENTION_DAYS`；Prometheus 数据卷是否被替换；回灌数据是否满足 5 分钟 lookback（样本间隔 ≤5 分钟）。
7. 指标中心图表空白但 `/hosts/{id}` 正常：查看 `/metrics/explore` 响应 `series_total`、`truncated`、`step_seconds`；确认所选主机在线且采集未被标签白名单拒绝。
8. 告警历史缺少旧记录：检查 `MICROMGR_ALERT_RETENTION_DAYS` 与清理任务日志；历史查询是“区间重叠”，若告警已恢复且 `resolved_at < from` 不会出现在该窗口。
9. 备份失败：确认 Prometheus 已启用 `--web.enable-admin-api`、控制面挂载 `/prometheus:ro` 且 `MICROMGR_PROMETHEUS_DATA_DIR=/prometheus`、快照目录权限可读；检查 `config.backup_runs.error` 与审计。
10. 前端访问 `/metrics` 看到文本指标而非页面：这是 Prometheus 抓取端点；指标中心请访问 **`/observability`**。

## 11. 测试环境说明（10.0.10.31）

v1.0 验收在 `10.0.10.31`（host31，CentOS 7，8C/16GB）上以独立栈部署：PostgreSQL 16、**Prometheus 3.5.0**（`retention=400d`、remote write、admin snapshot）、控制面（`18083` / Agent 网关 `18446`）与本机 Agent（`micromgr-agent 1.0.0`）。验收数据：

- 指标历史：用 `promtool tsdb create-blocks-from openmetrics` 预置最近 **91 天**、每 **5 分钟**的 12 条序列（含主机 `host_id/instance` 标签），实时采样由 Agent 持续写入；`/metrics/explore?range=90d` 返回 360 步/361 点，`from=100 天前,to=85 天前` 可查到约 91 天前数据。
- 告警历史：在测试库预置 80/100/200 天前已恢复告警与事件 fixtures（仅测试库，不在迁移种子中），验证 90/180/365 天、自定义窗口、告警生命周期与时间线。
- 测试环境配置（5s 采集、2s 评估、允许 10/8 与 172.16/12 探针出口、AI 本地诊断）仅用于加速验收，不等同生产默认值；生产默认 15s 采集、5s 评估、AI 关闭、仅回环/显式允许出口。
- 完整结果与截图：[docs/testing/evidence/v1/README.md](testing/evidence/v1/README.md)。
