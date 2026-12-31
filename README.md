# MicroOps · 服务器微管理平台

MicroOps 是面向运维团队的自托管服务器运维工作台：把 **主机接入、监控指标、告警、探针、受控动作、任务中心、审计、备份恢复、网络/端口、进程与只读 AI Copilot** 收进一个安全默认的控制面。

> 设计基线：[docs/01-功能方案.md](docs/01-功能方案.md)、[docs/02-技术实现方案.md](docs/02-技术实现方案.md)、[决策登记](docs/04-决策与假设登记.md)。
> **实施修订 ADR-020**：Agent 主动注册；服务端经 Agent 出站 mTLS 通道主动拉取指标（Prometheus 拉模型语义）；见 [docs/adr/ADR-020-agent-pull.md](docs/adr/ADR-020-agent-pull.md)。

## 当前状态

| 阶段 | 状态 | 说明 |
|---|---|---|
| Phase 0 基础纵切 | 已完成（已提交并有运行证据） | PostgreSQL 16 迁移、首次启动/TOTP/会话/CSRF、RBAC 基础、一次性注册 Token、Agent 主动 Enroll、批准/拒绝/吊销、mTLS Tunnel、服务端主动 `ScrapeRequest`、Prometheus 文本解析、VictoriaMetrics 入库、最新指标表、审计 hash-chain |
| M1a / M1b | 已实现（已提交，见验收证据） | 总览/主机、告警/探针证书、受控动作/Job/剧本、备份/恢复演练、网络趋势、自监控、前端全站页面 |
| M2a | 已实现（已提交，见验收证据） | 只读 AI Copilot（含本地只读规则诊断模式）、Web SSH（受控例外 + 加密录像 + Kill Switch）、批量、范围权限/API Token、时间线 |
| M2b | 已实现（已提交，见验收证据） | A→B 实时拓扑/会话语义、端口 ACL（仅 drop、专用 nftables 表）、进程、威胁告警等 |
| M3 | 不在本轮实现 | 审批/值班、OIDC/Passkey、受控部署、AI 提案、MCP、HA 等；商业化对比页不实现（`docs/03` 仅归档） |

真实实现状态与分阶段范围以 [docs/05-阶段实施计划.md](docs/05-阶段实施计划.md) 与测试证据为准；`docs/demo` 是产品原型，不是产品后端。M3 仍不在本轮范围；安全审计残余项（尤其数据库角色隔离、Argon2 参数、反向代理 HTTPS Cookie 配置、pidfd、ACL revision/nft 固定路径、依赖漏洞扫描与动态渗透）已记录在 [安全审计报告](docs/security/code-audit-m1.md)，生产上线前需逐项处理或书面接受。

## 架构（ADR-020 拉模型）

```text
                    Browser (React + TypeScript)
                         │ REST/JSON + SSE/WebSocket
                         ▼
┌──────────────── micromgr (Go modular monolith) ─────────────────┐
│ Auth/TOTP/RBAC · Hosts · Dashboard · Alerts · Probes · Jobs     │
│ agent-proxy (mTLS :8443) · audit hash-chain · backup · AI(RO)   │
│ PostgreSQL 16 (config/jobs/audit/ai)      VictoriaMetrics :8428 │
└───────────────▲─────────────────────────────────────────────────┘
                │ Agent 主动建立出站 mTLS 双向流；服务端发 ScrapeRequest / ActionRequest
        ┌───────┴────────┐
        │ micromgr-agent │  非 root，采集 Prometheus 文本；不持有 Docker socket
        │  (UDS client)  │
        └───────┬────────┘
                │ Unix socket + SO_PEERCRED + 关闭方法白名单
        ┌───────▼────────┐
        │ micromgr-helper │  root 最小服务：systemd/容器/清理/进程/端口 ACL(nft drop-only)
        └────────────────┘
```

- **为什么没有 Redis / MySQL**：按 ADR-007/018/020，本规模（120–300 台）使用 PostgreSQL 事务 + `FOR UPDATE SKIP LOCKED` Job 队列 + 进程内连接表；VictoriaMetrics 存指标。Redis/MySQL 会引入额外备份与一致性面而不解决单控制端问题。用户要求的“需要时自备”在本地 kiri 测试环境已验证可选 Redis 镜像，但产品运行时不依赖它。
- **拉模型语义**：Agent 主动注册与建连；控制端按 `ScrapeInterval` 主动 `ScrapeRequest`，Agent 返回 Prometheus 文本；控制端注入 `host_id/host_name`、接收时打戳并批量写 VM。断网期间不补点（指标缺口），恢复后从下一周期继续，不突发补发。
- **安全红线**：写操作经 `/actions` 预览 + 确认 + Job + 审计；无通用 shell/raw command API；AI 只读；ACL 只写专用 nftables 表且仅 drop；威胁不自动封禁/隔离；备份加密且密钥分离。

## 本地运行

前置：Go 1.24+、Node 24+、本地 Docker 兼容运行时（本项目测试使用 [kiri](https://kiri.dev)）或已有 PostgreSQL 16 + VictoriaMetrics。

### 1. 启动测试依赖（kiri）

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\kiri-test-env.ps1 up
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\kiri-test-env.ps1 verify
```

这在 `127.0.0.1:15432` 启动 PostgreSQL 16、`127.0.0.1:18428` 启动 VictoriaMetrics（可选 `-WithRedis`），不触碰其他容器。详见 [docs/testing/kiri-test-env.md](docs/testing/kiri-test-env.md)。

### 2. 构建并启动控制端

```powershell
npm --prefix web ci
npm --prefix web run build
go build -o bin/micromgr.exe ./cmd/micromgr

$env:PGPASSWORD = "micromgr_test_only_password"   # 仅本地测试
$env:MICROMGR_DATABASE_URL = "postgres://micromgr@127.0.0.1:15432/micromgr?sslmode=disable"
$env:MICROMGR_VM_URL = "http://127.0.0.1:18428"
$env:MICROMGR_SETUP_TOKEN = "replace-with-local-setup-token"
$env:MICROMGR_PUBLIC_URL = "http://127.0.0.1:8080"
$env:MICROMGR_AGENT_PUBLIC_ADDR = "127.0.0.1:8443"
.\bin\micromgr.exe
```

打开 <http://127.0.0.1:8080>，使用首次启动引导创建管理员并绑定 TOTP。首次启动 Token 来自 `MICROMGR_SETUP_TOKEN`；未设置时会随机生成并写入数据目录下权限为 0600 的 `setup-token.txt`（不再以明文打印到日志）。

### 3. 接入一台主机

在控制端 UI 的「主机与接入」生成一次性注册 Token 或调用 API，然后运行：

```bash
micromgr-agent \
  --server <control-plane>:8443 \
  --token <one-time-enroll-token> \
  --ca-url http://<control-plane>:8080/api/v1/pki/ca \
  --ca-sha256 <ca-fingerprint> \
  --data-dir /var/lib/micromgr-agent \
  --helper-socket /run/micromgr/helper.sock
```

Agent 主动注册后进入 `pending`，管理员核对名称/IP/证书指纹后批准，随后控制端通过已建立的出站 Tunnel 主动拉取指标。生产主机需以非 root 用户运行 agent，单独由 systemd 以 root 运行 helper，并将 `policy.json` 中 `agent_uid` 设置为 agent 用户 UID。

### 4. 一键部署（Docker Compose）

```bash
cp .env.example .env   # 填入强随机 PG 密码、初始化 token 等
docker compose --env-file .env -f deploy/docker-compose.yml up -d
```

镜像源可用 `MICROMGR_REGISTRY`/`MICROMGR_PG_IMAGE`/`MICROMGR_VM_IMAGE` 覆盖（国内环境默认使用 daocloud 镜像前缀）。生产环境请置于 TLS 反向代理之后并限制 `8443` 来源网段。

## 测试与质量门禁

```powershell
go test ./...
go vet ./...
npm --prefix web run build
```

- 单元/组件测试随各包提供；集成与验收证据见 [docs/testing/acceptance-plan.md](docs/testing/acceptance-plan.md) 与 `docs/testing/evidence/`。
- 真实运行证据：[M1 控制台 E2E（17 路由/4 公开页/4 交互/24 截图）](docs/testing/evidence/m1/README.md)、[kiri 真实 Linux 容器集成（Agent 拉取、备份恢复演练、Web SSH PTY、nftables ACL）](docs/testing/evidence/m1/linux-container/README.md)、[Phase 0 验收](docs/testing/evidence/phase0/73e4495/README.md)。
- 安全 checklist：[docs/security/security-checklist.md](docs/security/security-checklist.md)。
- CI：`.github/workflows/ci.yml` 在 Linux 上执行 Go vet/test、Linux 交叉编译与前端构建。

## 仓库结构

```text
cmd/                  micromgr / micromgr-agent / micromgr-helper / micromgr-simagent / micromgrctl
internal/             Go 模块（api/auth/audit/agent/agentproxy/helper/...）
proto/                agent.proto（AgentProxy Pull）/ helper.proto
gen/                  生成的 gRPC/Protobuf 代码
web/                  React + TypeScript + Vite 前端
deploy/               Dockerfile 与 compose 部署
scripts/              kiri 测试环境、安装与验收脚本
docs/                 产品/技术基线、ADR、测试、安全、原型
```

## License

见 [LICENSE](LICENSE)。设计与商业对标材料仅作内部参考，不构成对第三方产品的采购建议或性能担保。
