# MicroOps · 服务器微管理平台 v1.0

MicroOps 是面向运维团队的自托管服务器运维工作台：把 **主机接入、全面指标监控、告警、探针、受控动作、任务中心、审计、备份恢复、网络/端口、进程与只读 AI Copilot** 收进一个安全默认的控制面。

> **当前版本：v1.0.0（生产可用基线）**  
> 发布说明：[v1.0.0 Release Notes](docs/releases/v1.0.0.md)  
> 指标与排查指南：[Observability 运维手册](docs/observability.md)  
> v1.0 测试证据（10.0.10.31 真机）：[测试报告与截图](docs/testing/evidence/v1/README.md)

## v1.0 重点能力

- **81 项指标目录 / 7 大分类**：CPU 分模式与单核使用率、详细内存/Swap、磁盘 I/O（8 类计数器）、文件系统容量/inode、网络速率（兼容旧指标）+ Prometheus 风格累计计数器、TCP/sockstat/conntrack、文件句柄、熵、内核计数、Agent 自身采集质量；保留全部既有 `micromgr_*` 指标与旧告警规则。
- **Prometheus 3 一等存储后端**：默认 Compose 打包 PostgreSQL 16 + **Prometheus 3.5**（remote write receiver、admin snapshot API、默认 **400 天**保留）+ 控制面；VictoriaMetrics 继续支持（`MICROMGR_METRICS_BACKEND=victoriametrics` 与 `deploy/docker-compose.victoriametrics.yml`）。
- **指标中心 `/observability`**：跨主机叠加图表、90 天/180 天/365 天与自定义时间窗口、自适应步长与点数上限、序列截断提示、序列统计、CSV 导出、只读 PromQL 透明展示；浏览器只能选择目录指标 key 与主机范围，PromQL 由服务端固定模板生成。
- **长期告警历史**：告警列表支持最近 90/180/365 天与自定义窗口（告警存续区间与窗口重叠匹配），事件详情限制并标记截断；新增历史查询索引（含 BRIN）与可配置保留清理（默认 400 天，仅清理已恢复终态）；所有可告警 gauge（45 项）均可配置阈值规则，规则可按指标 key 或指标名填写。
- **统一时间线 + 指标联动**：时间线聚合审计、告警生命周期、威胁与任务事件，支持 24 小时–365 天/自定义窗口与来源筛选；选择主机后可叠加所选指标趋势图，并可从告警详情/指标中心双向跳转。
- **企业级打包与恢复**：Prometheus 快照纳入平台备份（加密 `.mobk`，清单记录 `metrics_backend` 与快照名），`micromgrctl restore --prometheus-dir` 可解包到全新 Prometheus 数据目录；`--vm-url` 保持 VictoriaMetrics 恢复路径。
- **自监控更完整**：`/metrics` 暴露主机/任务/告警/规则/探针/通知/备份/数据库连接池/入库计数等控制面指标，支持 Bearer 抓取令牌并默认仅回环/认证访问；自监控页展示存储后端、保留周期（指标/告警）与采集统计。

## 架构（v1.0）

```text
                    Browser (React + TypeScript)
                         │ REST/JSON + SSE/WebSocket
                         ▼
┌──────────────── micromgr (Go modular monolith) ─────────────────┐
│ Auth/TOTP/RBAC · Hosts · Dashboard · Alerts · Probes · Jobs     │
│ Metrics Center · Unified Timeline · agent-proxy (mTLS :8443)   │
│ audit hash-chain · backup · AI(RO) · /metrics                   │
│ PostgreSQL 16 (config/jobs/audit/ai)   Prometheus 3 :9090       │
│                                        (remote write + PromQL)  │
└───────────────▲─────────────────────────────────────────────────┘
                │ Agent 主动建立出站 mTLS 双向流；服务端发 ScrapeRequest / ActionRequest
        ┌───────┴────────┐
        │ micromgr-agent │  非 root，采集 81 项目录指标；不持有 Docker socket
        │  (UDS client)  │
        └───────┬────────┘
                │ Unix socket + SO_PEERCRED + 关闭方法白名单
        ┌───────▼────────┐
        │ micromgr-helper │  root 最小服务：systemd/容器/清理/进程/端口 ACL(nft drop-only)
        └────────────────┘
```

- **指标路径**：Agent 每次被拉取返回 Prometheus 文本 → 控制面按目录与标签白名单校验 → **Prometheus remote write 1.0（原生 protobuf + Snappy）** 批量写入；查询统一走 Prometheus-compatible `/api/v1/query_range`（VictoriaMetrics 同样兼容）。原 VictoriaMetrics JSONL 导入作为兼容后端保留。
- **拉模型语义**：Agent 主动注册与建连；控制端按 `ScrapeInterval` 主动拉取；断网期间不补点，恢复后从下一周期继续。
- **安全红线**：写操作经 `/actions` 预览 + 确认 + Job + 审计；无通用 shell/raw command API；AI 只读；ACL 只写专用 nftables 表且仅 drop；威胁不自动封禁/隔离；备份加密且密钥分离。`/metrics` 抓取需要独立令牌（Compose 自动渲染到 Prometheus 配置，不写入仓库）。

## 快速开始（Docker Compose，默认 Prometheus）

前置：Docker Engine + Compose v2。生成强随机口令（不要提交 `.env`）：

```bash
cp .env.example .env
# 编辑 .env：至少替换 MICROMGR_PG_PASSWORD、MICROMGR_SETUP_TOKEN、MICROMGR_METRICS_SCRAPE_TOKEN
# 建议：openssl rand -hex 24
docker compose --env-file .env -f deploy/docker-compose.yml up -d --build
docker compose --env-file .env -f deploy/docker-compose.yml ps
```

打开 <http://127.0.0.1:8080>，使用 `.env` 中的 `MICROMGR_SETUP_TOKEN` 完成首次初始化并绑定 TOTP。Prometheus 仅在控制面内部网络可达，调试端口默认只绑定 `127.0.0.1:9090`（可用 `MICROMGR_PROMETHEUS_PORT` 调整）。

- 默认保留：指标 **400 天**（`MICROMGR_METRICS_RETENTION_DAYS`），告警历史 **400 天**（`MICROMGR_ALERT_RETENTION_DAYS`）。请保持两处保留策略与你的查询范围预期一致。
- 平台备份：容器内挂载 Prometheus 数据卷只读路径 `/prometheus`，备份通过 Prometheus admin snapshot API 创建一致性快照并归档进加密备份包。恢复见 [Observability 运维手册](docs/observability.md#备份与恢复)。
- 历史 VictoriaMetrics 栈：`docker compose --env-file .env -f deploy/docker-compose.victoriametrics.yml up -d --build`（镜像与保留参数见文件）。

### 接入一台 Linux 主机

在控制台「主机与接入」创建一次性注册 Token，按页面给出的命令安装（或使用 `scripts/install-agent.sh`）：

```bash
sudo bash scripts/install-agent.sh \
  --binary-dir /path/to/bin \
  --server <control-plane>:8443 \
  --ca-url http://<control-plane>:8080/api/v1/pki/ca \
  --ca-sha256 <ca-fingerprint> \
  --token <one-time-enroll-token>
```

Agent 进入 `pending`，管理员核对后批准；控制面随后通过出站 mTLS 通道主动拉取指标。

## 开发与测试

前置：Go 1.24+、Node 24+（可选）本地 PostgreSQL 16 + Prometheus 3 或 VictoriaMetrics（旧 kiri 测试脚本仍可用）。

```bash
go test ./...
go vet ./...
npm --prefix web ci && npm --prefix web run build
```

- 服务端单元/组件测试覆盖指标目录与校验、Prometheus remote-write 编码、PromQL 模板、告警长期查询与清理、时间线、Prometheus 快照备份/恢复安全边界等；真实 Prometheus 集成测试可用 `MICROMGR_PROMETHEUS_TEST_URL` 启用。
- v1.0 真机验收：在 `10.0.10.31` 部署独立 v1.0 栈（Prometheus 400 天 + PostgreSQL + 控制面 + 主机 Agent），使用 91 天历史指标/告警种子数据验证 90 天查询、长期告警、时间线联动、备份与恢复。结果见 [v1.0 测试证据](docs/testing/evidence/v1/README.md)：**27/27 API 验收 + 28/28 浏览器 E2E（含 15 张截图）通过**。
- CI：`.github/workflows/ci.yml` 执行 `go vet`、`go test`、Linux 交叉编译与前端构建。

## 仓库结构

```text
cmd/                  micromgr / micromgr-agent / micromgr-helper / micromgrctl / micromgr-simagent
internal/             Go 模块（api/auth/audit/agent/agentproxy/vmetrics/metrics/alerts/iam/...）
deploy/               Docker Compose（默认 Prometheus + legacy VictoriaMetrics）、Dockerfile、systemd 单元
  prometheus/         Prometheus 抓取配置模板
docs/                 产品基线、ADR、部署/可观测性指南、发布说明、测试证据
proto/ gen/           AgentProxy Pull / helper gRPC 契约与生成代码
web/                  React + TypeScript + Vite 控制台
scripts/              安装脚本、kiri 测试环境脚本、QA 工具
```

## 设计与历史文档

- 产品/技术基线：[docs/01-功能方案.md](docs/01-功能方案.md)、[docs/02-技术实现方案.md](docs/02-技术实现方案.md)（历史设计基线，v1.0 实现差异以 README、[docs/releases/v1.0.0.md](docs/releases/v1.0.0.md) 与 [docs/observability.md](docs/observability.md) 为准）
- [ADR-020 Agent 拉模型](docs/adr/ADR-020-agent-pull.md)
- [部署指南](docs/deployment.md) · [运维 Runbook](docs/operations/runbook.md) · [安全检查清单](docs/security/security-checklist.md)
- `docs/demo` 为产品原型，不是产品后端。

## License

见 [LICENSE](LICENSE)。设计与商业对标材料仅作内部参考，不构成对第三方产品的采购建议或性能担保。
