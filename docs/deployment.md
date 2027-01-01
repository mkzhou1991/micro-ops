# MicroOps 部署与运维指南

> **v1.0.0 部署变更（优先于下文历史基线）**：默认 Compose（[`deploy/docker-compose.yml`](../deploy/docker-compose.yml)）已切换为 **PostgreSQL 16 + Prometheus 3.5.0 + 控制面**，默认指标/告警保留 400 天；必填 `MICROMGR_METRICS_SCRAPE_TOKEN`，Prometheus 仅内部可达且调试端口绑定回环。Prometheus 快照备份通过只读挂载 `MICROMGR_PROMETHEUS_DATA_DIR=/prometheus` 完成，恢复用 `micromgrctl restore --prometheus-dir`。VictoriaMetrics 仍受支持，legacy 部署使用 [`deploy/docker-compose.victoriametrics.yml`](../deploy/docker-compose.victoriametrics.yml)。完整环境变量、容量与排障说明见 [Observability 手册](observability.md)；下文涉及旧版 VictoriaMetrics/30 天保留和旧 Compose 结构的描述作为历史基线保留，不再代表 v1.0 默认栈。
>
> **构建镜像代理**（受限网络/内网构建）：镜像构建阶段的 Go 模块与 npm 依赖下载可通过环境变量切换镜像源——`MICROMGR_GO_PROXY`（默认 `https://proxy.golang.org,direct`，国内可用 `https://goproxy.cn,direct`）与 `MICROMGR_NPM_REGISTRY`（默认 `https://registry.npmjs.org`，国内可用 `https://registry.npmmirror.com`）。写入 `.env` 后 `docker compose build` 即生效；详见 [`.env.example`](../.env.example)。

> 适用版本：与 [ADR-020 Agent 拉模型](adr/ADR-020-agent-pull.md) 及当前仓库实现一致。  
> 相关文件：[根 README 部署概述](../README.md)、[安全检查清单](security/security-checklist.md)、[策略示例](../deploy/policy.example.json)、[helper 单元](../deploy/systemd/micromgr-helper.service)、[agent 单元](../deploy/systemd/micromgr-agent.service)、[安装脚本](../scripts/install-agent.sh)、[运维 Runbook](operations/runbook.md)。  
> 本文命令默认在仓库根目录执行；Linux 主机命令以 root 或 `sudo` 执行。**不要提交 `.env`、Token、口令或任何密钥。**

## 1. 部署拓扑与网络边界

```text
运维浏览器 ──HTTPS/443──▶ TLS 反向代理 ──HTTP──▶ micromgr 127.0.0.1:8080
                                                    │
被管主机 ──出站 mTLS/8443──▶ micromgr agent-proxy ──┤
（micromgr-agent 无入站监听）                        ├─ PostgreSQL 16（仅内网）
                                                    └─ VictoriaMetrics（仅内网）

被管主机内部：micromgr-agent（非 root）──/run/micromgr/helper.sock──▶ micromgr-helper（root）
```

- **控制端**：单个 `micromgr` 进程同时提供浏览器 HTTP API（`8080`，含 SSE 与终端 WebSocket）和 Agent gRPC 网关（`8443`，TLS/mTLS）。`8443` 对 Agent 注册阶段提供仅服务端认证的 TLS，Tunnel RPC 必须持有平台 CA 签发的客户端证书。
- **数据库/指标**：PostgreSQL 16 与 VictoriaMetrics 只在控制端内网/Compose 网络可达，不发布宿主端口；跨主机部署 PostgreSQL 时必须启用 TLS（`sslmode=require`/`verify-full`）。
- **被管主机**：Agent 只发起出站连接，**无入站监听**，不需要在主机防火墙上放行任何入站端口；不持有 Docker socket。helper 以 root 运行，只监听本机 Unix socket，通过 `SO_PEERCRED` + `policy.json` 决定是否执行白名单内的操作。
- **权限交集**：有效权限 = 控制面权限（RBAC/角色）∩ 主机能力开关 ∩ helper 本地策略。控制面被攻陷也不能绕过本地 `policy.json` 中关闭的写开关。
- **无 Redis/MySQL**：控制面只依赖 PostgreSQL 16 与 VictoriaMetrics；kiri 测试环境中的可选 Redis 仅用于验证，不是产品依赖。

### 1.1 端口与暴露面

| 端口/通道 | 绑定 | 允许来源 | 用途 |
|---|---|---|---|
| `8080/tcp` | 默认 `127.0.0.1`（容器内 `0.0.0.0:8080`，宿主发布到 `127.0.0.1:8080`） | 仅本机反向代理 | Web/API/SSE/WebSocket |
| `443/tcp` | 反向代理 | 运维网段/VPN | 浏览器 HTTPS 入口 |
| `8443/tcp` | 控制端 | 仅被管主机网段/运维网段 | Agent 注册 + 出站 mTLS Tunnel |
| `5432/tcp`、`8428/tcp` | 仅 Compose 内部网络（或独立内网） | 仅控制端 | PostgreSQL 16 / VictoriaMetrics |

> **现有 Compose 注意**：[`deploy/docker-compose.yml`](../deploy/docker-compose.yml) 将 `8443` 发布为 `8443:8443`（所有网卡），而不是仅绑定管理网段；上线前必须在宿主防火墙/安全组把 `8443` 限制到被管网段，或在维护窗口由维护者改为绑定管理地址。`8080` 只发布在 `127.0.0.1`。

### 1.2 反向代理要求（SSE 与 WebSocket）

浏览器入口必须 HTTPS。反代需要：

- 关闭响应缓冲（SSE 端点如 `/api/v1/events/stream`、`/api/v1/jobs/{id}/stream` 以及 AI SSE），否则事件会延迟或卡住；
- 对终端 WebSocket `/api/v1/terminal/{id}/ws` 透传 `Upgrade`/`Connection`，并设置较长的读写超时；
- 不缓存 API 响应，保留原始 `Host`，限制请求体大小。

nginx 示例（按站点证书与本机端口调整）：

```nginx
map $http_upgrade $connection_upgrade { default upgrade; '' close; }

server {
    listen 443 ssl;
    server_name ops.example.com;
    ssl_certificate     /etc/nginx/tls/fullchain.pem;
    ssl_certificate_key /etc/nginx/tls/privkey.pem;
    add_header Strict-Transport-Security "max-age=31536000" always;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        client_max_body_size 10m;
    }
}
```

**当前实现的两个反代相关边界（只报告，不在本次修改范围）**：

1. `internal/api/auth.go` 仅在 `r.TLS != nil` 时给会话 Cookie 加 `Secure`。Go 控制端本身只监听明文 HTTP，在“TLS 终止于反向代理”的常见部署下，Cookie 不会带 `Secure`。在维护者支持可信代理协议头前，请务必只让 `8080` 绑定回环并限制反代访问，并把它视为待修复的安全加固项。
2. 后端目前不读取 `X-Forwarded-For`/`X-Forwarded-Proto`；经反代访问时审计中的来源 IP 可能是反代地址。不要在未受信网络直接暴露 `8080`。

## 2. 前置条件、密钥与配置

- 控制端：Linux + Docker Engine（含 Compose v2）；120 台规模建议 4C8G 起，300 台建议 8C16G 起并为 PostgreSQL / VictoriaMetrics 准备独立卷或独立主机（单控制端，无 HA）。
- 被管主机：带 systemd 的 Linux（amd64/arm64 均可，二进制需与本机架构一致），`shadow-utils`（`useradd`/`groupadd`）、`util-linux`（`setpriv` 或 `runuser`）；可选 `curl`/`wget`、`openssl`。
- 时间同步：控制端与所有被管主机启用 NTP/chrony（mTLS 证书有效期与 TOTP 都依赖正确时间）。

### 2.1 生成 `.env` 与密钥

```bash
umask 077
cp .env.example .env
chmod 600 .env

openssl rand -hex 24     # -> MICROMGR_PG_PASSWORD（避免 URL 特殊字符；仅放 .env，不入库）
openssl rand -hex 32     # -> MICROMGR_SETUP_TOKEN（一次性首启 token）
openssl rand -base64 32  # -> MICROMGR_MASTER_KEY（必须为 base64 的 32 字节；可留空自动生成 master.key）
```

- **主密钥**：`MICROMGR_MASTER_KEY` 非空时优先于文件使用；留空时首次启动生成 `data/keys/master.key`（容器内 `/var/lib/micromgr/keys/master.key`，`0600`）。两种方式都必须离线备份；丢失后历史加密字段（如 TOTP 密文）不可读。**不得在已有数据上随意更换或删除主密钥。**
- **Setup Token**：只在首次初始化时有效；未设置时随机生成并写入数据目录下权限为 `0600` 的 `setup-token.txt`（默认 `/var/lib/micromgr/setup-token.txt`，容器为 `/data/setup-token.txt`），不再以明文打印到日志。初始化完成后该接口对已初始化实例返回冲突/不可用，不可当作长期口令。优先通过 `MICROMGR_SETUP_TOKEN` 注入并在初始化后从 `.env` 移除；读取文件后请安全删除。
- **PG 密码**：只经环境变量 `.env`/secret 注入（Compose 同时用于 `POSTGRES_PASSWORD` 与 `PGPASSWORD`），代码不写入代码库或数据库。
- **备份口令**：独立于主密钥/CA 密钥，用高强度随机值离线保存；不要与 `.mobk` 备份包放在同一目录或同一台机器（详见 §3.4）。

### 2.2 环境变量表

“Compose 透传”指现有 [`deploy/docker-compose.yml`](../deploy/docker-compose.yml) 的 `environment` 是否已转发该变量；未透传项可通过 Compose override 文件或维护者更新 Compose 生效（本次未改 Compose）。

| 变量 | 默认值 | 说明 | Compose 透传 |
|---|---|---|---|
| `MICROMGR_ADDR` | `127.0.0.1:8080` | HTTP API 监听地址；容器内由 Compose 设为 `0.0.0.0:8080` | 固定覆盖 |
| `MICROMGR_AGENT_ADDR` | `0.0.0.0:8443` | Agent gRPC/mTLS 监听地址 | 是 |
| `MICROMGR_PUBLIC_URL` | `http://127.0.0.1:8080` | 浏览器访问根地址；用于生成安装命令与默认 CA URL | 是 |
| `MICROMGR_AGENT_PUBLIC_ADDR` | `127.0.0.1:8443` | 生成注册命令时提供给 Agent 的网关地址；生产必须设为被管主机可达的 `host:8443` | 是 |
| `MICROMGR_DATABASE_URL` | 本地 `postgres://micromgr@127.0.0.1:5432/micromgr?sslmode=disable` | PostgreSQL 连接串；Compose 内固定指向 `postgres:5432` | 固定覆盖 |
| `MICROMGR_PG_PASSWORD` | 无默认（Compose 必填） | PostgreSQL 密码，作为 `POSTGRES_PASSWORD`/`PGPASSWORD` 使用 | 必填 |
| `MICROMGR_VM_URL` | `http://127.0.0.1:8428` | VictoriaMetrics 地址 | 固定覆盖 |
| `MICROMGR_DATA_DIR` | `./data` | 控制端数据目录（`keys/`、`pki/`、`anchors/`） | `/var/lib/micromgr` |
| `MICROMGR_BACKUP_DIR` | `<dataDir>/backups` | 平台备份产物目录 | `/var/backups/micromgr` |
| `MICROMGR_SETUP_TOKEN` | 空（首次随机生成并只打印一次） | 首次初始化一次性 Token | 是 |
| `MICROMGR_MASTER_KEY` | 空 | base64 编码的 32 字节主密钥；空则使用/生成 `keys/master.key` | 是 |
| `MICROMGR_TLS_SAN` | `localhost,127.0.0.1,micromgr,host.docker.internal,host.kiri.internal` | 8443 服务端证书 SAN；必须包含 Agent 连接使用的主机名（或 Agent 指定 `--server-name`） | 是（Compose 默认值见文件） |
| `MICROMGR_SCRAPE_INTERVAL` | `15s` | 服务端主动拉取周期 | 是 |
| `MICROMGR_HEARTBEAT_TIMEOUT` | `60s` | 主机离线判定（30–300s 口径）；`.env.example` 列出但现有 Compose 未透传 | 否 |
| `MICROMGR_EVAL_INTERVAL` / `MICROMGR_PROBE_TICK` | `5s` | 告警评估/探针调度周期 | 否 |
| `MICROMGR_PROBE_ALLOWED_CIDRS` | 空 | 探针/出站 SSRF 的显式内网例外（逗号分隔 CIDR） | 否 |
| `MICROMGR_DB_MAX_CONNS` | `20` | PostgreSQL 连接池上限 | 否 |
| `MICROMGR_AI_ENABLED` | `false` | AI Copilot 开关，默认关闭 | 否 |
| `MICROMGR_LOG_LEVEL` | `info` | `debug` 开启调试日志 | 是 |
| `MICROMGR_BACKUP_PASSPHRASE` | 空 | 备份/演练页未输入口令时的服务端口令；建议按次输入而非常驻环境变量 | 否 |
| `MICROMGR_PG_DUMP` / `MICROMGR_PG_RESTORE` | `pg_dump` / `pg_restore` | 备份/恢复演练使用的外部工具路径（Compose 运行镜像为 `postgres:16-alpine`，已自带这两个工具） | 否 |

需要在现有 Compose 上调整未透传项时，可在**不修改仓库文件**的前提下创建 `deploy/docker-compose.override.yml`，启动时追加 `-f deploy/docker-compose.yml -f deploy/docker-compose.override.yml`，例如：

```yaml
services:
  micromgr:
    environment:
      MICROMGR_HEARTBEAT_TIMEOUT: "60s"
      MICROMGR_AI_ENABLED: "false"
```

### 2.3 CA 指纹（Agent 首次登记必须核对）

`ca_sha256` 是平台 CA 根证书 **DER 编码**的 SHA-256（64 位十六进制）。可从 `GET /api/v1/pki/ca` 计算，或在 Web 的初始化/接入向导中读取：

```bash
curl -fsS http://127.0.0.1:8080/api/v1/pki/ca | openssl x509 -outform DER | sha256sum | awk '{print $1}'
```

经 HTTPS 反代时把 URL 换为 `https://ops.example.com/api/v1/pki/ca`。Agent 还会校验证书链与服务端主机名；`ca_sha256` 是首次下载 CA 时的额外固定校验，不能省略。

## 3. Docker Compose 控制端

### 3.1 首次启动

1. 准备 `.env`（§2.1），至少设置 `MICROMGR_PG_PASSWORD`、`MICROMGR_PUBLIC_URL`、`MICROMGR_AGENT_PUBLIC_ADDR`、`MICROMGR_SETUP_TOKEN`；建议同时设置 `MICROMGR_TLS_SAN`，使其包含 Agent 将连接的主机名。
2. 启动：

```bash
docker compose --env-file .env -f deploy/docker-compose.yml up -d --build
docker compose --env-file .env -f deploy/docker-compose.yml ps
curl -fsS http://127.0.0.1:8080/healthz
docker compose --env-file .env -f deploy/docker-compose.yml logs --tail=100 micromgr
```

Compose 项目名为 `micro-ops`，数据卷为 `pg-data`（PostgreSQL）、`vm-data`（VictoriaMetrics）、`micromgr-data`（数据目录）、`micromgr-backups`（备份目录）、`agent-data`（仅可选 `agent` profile 使用）。

3. 打开 Web 完成初始化（§3.2），然后在“主机接入”生成一次性注册 Token，按 §4 接入主机。

升级前先完成一次平台备份并确认成功；升级命令为：

```bash
git pull
docker compose --env-file .env -f deploy/docker-compose.yml up -d --build
curl -fsS http://127.0.0.1:8080/healthz
```

启动时迁移只向前执行、失败即退出；不存在自动回滚。升级失败或迁移不兼容时，不要只回退镜像版本；按 §3.4 在干净实例恢复升级前备份，再切换服务。

### 3.2 首次初始化、TOTP 与登录

- 打开 `http://127.0.0.1:8080/`（经反代则为 `https://ops.example.com/`）。未初始化时会显示初始化入口，亦可直接访问 `/setup`。
- 输入一次性 Setup Token（即 `MICROMGR_SETUP_TOKEN`；若未设置，在控制端数据目录读取 `setup-token.txt`），创建首个 `admin` 账号。密码至少 12 个字符并通过弱口令校验。
- 页面返回 TOTP 密钥/二维码（`otpauth://` URI）：用 TOTP 应用扫码或手工导入，输入 6 位验证码完成绑定。绑定成功时**一次性显示 10 个恢复码**，请离线保存。
- 之后登录为“密码 + TOTP 验证码”。系统无默认账号、无 SSO/OIDC/Passkey；账号、角色、主机范围在控制台管理。
- 若 Setup Token 丢失：从未删除的 `setup-token.txt` 或 `MICROMGR_SETUP_TOKEN` 找回；若已完成初始化，`/setup/init` 会被拒绝，此时不必也不能再用旧 Token 重新初始化。不要删除数据库来重置。

### 3.3 备份内容与产物

平台备份由控制端执行（Web 备份页或 API），覆盖：

- PostgreSQL 逻辑转储（`pg_dump` 自定义格式，`db/micromgr.dump`）；
- VictoriaMetrics 原生导出（`vm/export.native`）；
- 平台 CA 证书与私钥、主密钥、最新审计锚点、脱敏后的配置摘要（`config/app.json`）；
- manifest（版本、条目、SHA-256）。

产物为加密的 `MOBK1` 容器：Argon2id（time=1、内存 64MiB、并行度 2）派生密钥 + AES-256-GCM，由独立备份口令保护，写入 `MICROMGR_BACKUP_DIR`（Compose 中为 `/var/backups/micromgr`，文件形如 `backup_<UTC时间>_<id>.mobk`）。备份包内包含主密钥与 CA 私钥（在密文内），因此**备份包和口令必须分开保存**，否则等同于同时泄露平台根信任与所有密文。

备份 API（需要登录会话、CSRF 与相应权限；优先使用 Web 页面）：

- `POST /api/v1/backups/run`：`backup.manage`；请求体可带 `{"passphrase":"..."}`，否则读取 `MICROMGR_BACKUP_PASSPHRASE`；
- `POST /api/v1/backups/{id}/drill`：对成功备份做恢复演练；口令来源同上；
- `GET /api/v1/backups`、`GET /api/v1/backups/{id}`、`GET /api/v1/backups/{id}/drills`：查看记录。

### 3.4 恢复演练与完整恢复

#### Web 恢复演练（不触碰生产数据）

在 Web 备份页对一条 `success` 备份触发演练。实现会解包到隔离临时目录，在**同一 PostgreSQL 实例**上创建并清理 `micromgr_restore_<12位随机>` 临时库，核对核心表、审计 hash-chain、主密钥能否解密历史 TOTP 密文、CA 证书与 `agent_certs` 指纹，并校验 VM 导出文件校验和。**它不会向生产 VictoriaMetrics 导入数据、不会替换生产数据目录，也不启动新控制端或验证 Agent 重连**；这些限制以记录的 steps/notes 为准。

演练需要：`pg_restore` 可用（或配置 `MICROMGR_PG_RESTORE`）；数据库用户具有 `CREATEDB` 权限（Compose 默认的 `micromgr` 用户是实例超级用户）；足够临时空间。演练失败必须在修复后重跑，不能把失败记录当成功。

#### 完整恢复（`micromgrctl restore` → 干净实例）

`micromgrctl` 目前**未包含在 `deploy/Dockerfile.server` 的最终镜像中**，请用仓库源码构建匹配版本的 CLI：

```bash
go build -o bin/micromgrctl ./cmd/micromgrctl
./bin/micromgrctl --help
```

完整恢复应面向**隔离/全新的环境**，不要覆盖正在运行的生产数据库或数据目录：

```bash
# 0) 准备：一个已存在且为空的 PostgreSQL 16 目标库、全新数据目录、可选的全新 VictoriaMetrics
#    （示例假设目标 DB 在 127.0.0.1:55432，目标 VM 在 127.0.0.1:18429；请按实际替换）
createdb -h 127.0.0.1 -p 55432 -U micromgr micromgr_restore
install -d -m 0700 /srv/micromgr-restore

# 1) 口令从环境变量读取，避免进入 shell history / argv
export MICROMGR_BACKUP_PASSPHRASE='[从离线口令库取出的备份口令]'
./bin/micromgrctl restore \
  --backup /path/to/backup_YYYYMMDDTHHMMSSZ_bkxxxx.mobk \
  --passphrase env:MICROMGR_BACKUP_PASSPHRASE \
  --database-url 'postgres://micromgr:<目标库密码>@127.0.0.1:55432/micromgr_restore?sslmode=disable' \
  --data-dir /srv/micromgr-restore \
  --vm-url http://127.0.0.1:18429 \
  --yes
unset MICROMGR_BACKUP_PASSPHRASE
```

- `--yes` 必填；目标数据库必须**已经存在且为空**（没有 `config/jobs/audit/ai` schema 与用户表），否则拒绝；目标数据目录必须为新目录，恢复写入 `pki/ca.crt`、`pki/ca.key`、`keys/master.key`、`anchors/latest.json` 等（`0600`），已有且内容不同的密钥/CA 文件绝不会被覆盖。
- 省略 `--vm-url` 会跳过 VM 原生导入并在结果中标注 `skipped`；需要完整指标历史时提供全新的 VictoriaMetrics。
- 输出包含逐步状态、审计链校验结果（`Audit chain: valid=...`）与表计数；任一步失败即非零退出，不得进入生产切换。
- 恢复成功后，用恢复出的数据目录与数据库启动新的控制端（先写一个只监听本机端口的临时配置）：

```bash
MICROMGR_DATA_DIR=/srv/micromgr-restore \
MICROMGR_DATABASE_URL='postgres://micromgr:<目标库密码>@127.0.0.1:55432/micromgr_restore?sslmode=disable' \
MICROMGR_VM_URL='http://127.0.0.1:18429' \
MICROMGR_ADDR=127.0.0.1:18080 \
MICROMGR_AGENT_ADDR=127.0.0.1:18443 \
MICROMGR_AGENT_PUBLIC_ADDR=127.0.0.1:18443 \
MICROMGR_TLS_SAN='localhost,127.0.0.1,ops.example.com' \
./bin/micromgr
```

- 不要设置 `MICROMGR_MASTER_KEY`（除非就是备份中同一把密钥），让服务使用恢复出的 `/srv/micromgr-restore/keys/master.key`。验证 `/healthz`、登录（原密码 + TOTP）、审计校验、规则/任务与指标历史；Agent 需能连接恢复实例的 `8443` 地址（必要时切换 DNS/入口地址），同一 CA 下既有客户端证书可继续握手；本流程不改变 Agent 证书有效期（90 天），过期仍需重新登记。
- 生产演练建议使用独立主机/网络与恢复后的 VM 端口，不要把恢复库暴露到生产入口。

## 4. 被管主机：Agent / Helper

### 4.1 构建或取得二进制

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/micromgr-agent ./cmd/micromgr-agent
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/micromgr-helper ./cmd/micromgr-helper
sha256sum bin/micromgr-agent bin/micromgr-helper
```

也可以从 `deploy/Dockerfile.server` 构建阶段的 `/out/` 复制同名二进制（该镜像目前默认 `GOARCH=amd64`）。本仓库当前不提供官方发布包 URL；远程分发时请自建 HTTPS 下载源，并把包放到目录 `.../<版本>/micromgr-agent`、`.../<版本>/micromgr-helper`。

### 4.2 推荐：安装脚本

将仓库（至少 `scripts/install-agent.sh` 与 `deploy/systemd/*.service`）和二进制放到目标主机后执行：

```bash
# 生产下载安装：必须提供两个 SHA-256；缺少校验和会退出
sudo bash ./scripts/install-agent.sh \
  --download-base-url https://downloads.example.com/microops --version v1.0.0 \
  --sha256-agent  <micromgr-agent 的 sha256> \
  --sha256-helper <micromgr-helper 的 sha256> \
  --server ops.example.com:8443 \
  --ca-url https://ops.example.com/api/v1/pki/ca \
  --ca-sha256 <64位 CA 指纹> \
  --token <一次性注册 Token>
```

```bash
# 本地二进制安装（默认取 <脚本目录>/../bin，也可显式 --binary-dir）
sudo bash ./scripts/install-agent.sh --binary-dir ./bin \
  --server ops.example.com:8443 \
  --ca-url https://ops.example.com/api/v1/pki/ca \
  --ca-sha256 <64位 CA 指纹> \
  --token <一次性注册 Token>
```

- `--version` 只是下载路径片段：最终 URL 为 `<download-base-url>/<version>/micromgr-agent` 与 `.../micromgr-helper`；省略 `--version` 则不追加该层。下载源必须为 HTTPS；除非显式 `--allow-unverified`（**仅测试**），否则缺少任一 SHA-256 或使用 HTTP 会直接拒绝安装。本地安装若提供 SHA 也会校验。
- 登记参数也可用环境变量：`MICROMGR_AGENT_SERVER`、`MICROMGR_AGENT_CA_URL`、`MICROMGR_AGENT_CA_SHA256`、`MICROMGR_ENROLL_TOKEN`。推荐用环境变量/交互读取 Token，避免 shell history：`read -rsp 'Token: ' MICROMGR_ENROLL_TOKEN; export MICROMGR_ENROLL_TOKEN` 后运行脚本，脚本结束后 `unset MICROMGR_ENROLL_TOKEN`。**Token 不会写入 unit、`agent.env` 或本仓库文件。**
- 脚本行为：
  1. 检查 root/systemd，创建系统用户/组 `micromgr`（nologin），目录 `/var/lib/micromgr-agent`（`0700 micromgr:micromgr`）、`/run/micromgr`（`0750 root:micromgr`）；
  2. 安装二进制到 `/usr/local/bin`，安装两个单元到 `/etc/systemd/system`，`daemon-reload`；
  3. 生成 `/etc/micromgr/policy.json`（`0600 root:root`，`agent_uid` = `id -u micromgr` 的真实值，全部写开关为 `false`，`allowed_units` 为示例四个服务，`terminal_users` 为空）；**若文件已存在则不覆盖**，并校验其 `agent_uid` 与当前 UID 一致，不一致则报错退出；
  4. 写入 `/etc/micromgr/agent.env`（`0600 root:micromgr`，只含 `MICROMGR_AGENT_SERVER/CA_URL/CA_SHA256`，**不含 Token**）；
  5. 启动并启用 `micromgr-helper.service`，等待 `/run/micromgr/helper.sock` 就绪；失败则不启用 agent；
  6. 若提供 Token：以 `micromgr` 身份在后台启动一次 `micromgr-agent`（Token 仅在该进程的环境中），轮询 `agent.json` 直到生成或达到 `--enroll-timeout`（默认 30 秒），随后 `SIGTERM` 该临时进程。成功后状态文件归 `micromgr` 所有（`0600`），启用并重启 `micromgr-agent.service`；失败时不启用 agent，打印脱敏后的日志（`/var/log/micromgr/agent-enroll.log`，`0600 root`）并给出排查方向。
  7. 若未提供 Token 且已有有效 `agent.json`：跳过登记并启动 agent；若两者都没有：只启动 helper，不启用 agent，并打印补登记步骤。

脚本为自包含 bash 实现，使用后台进程 + 状态文件轮询，不依赖 `timeout` 命令（但需要 `setpriv` 或 `runuser` 以非 root 身份登记）。

- 可选参数：`--helper-policy FILE`（使用自定义策略，须自行把 `agent_uid` 改成真实 UID）、`--enable-terminal --terminal-users ops,deploy`（仅对内置策略生效，会开启 `allow_terminal` 并设置用户白名单；**使用前需按 §4.4 调整 helper 沙箱**）、`--systemd-dir DIR`（脚本不在仓库内时指定单元目录）。`--help` 列出全部参数。
- 已有主机补登记（此前未给 Token）：用 `--binary-dir /usr/local/bin` 复用已安装二进制，再传 `--server/--ca-url/--ca-sha256` 与 Token 环境变量即可；不会覆盖已有策略。
- 若 Agent 必须用 IP 连接而服务端证书 SAN 不含该 IP：把该 IP/主机名加入控制端 `MICROMGR_TLS_SAN`，让控制端重新加载/签发包含该 SAN 的服务端证书后重试；不要把 `--ca-sha256` 置空或关闭证书校验。
- 远程来源被校验固定后，才可执行其中的二进制；脚本不会下载并执行未经校验的程序。
- 卸载（可选）：`sudo bash ./scripts/uninstall-agent.sh` 只停服务、删除单元与二进制；`--purge` 额外清理 `/var/lib/micromgr-agent`、`/etc/micromgr`、`/var/log/micromgr` 及 `micromgr` 用户/组。卸载前先在控制台吊销/删除主机。

### 4.3 手工安装步骤（等价于脚本）

```bash
# 1) 用户与目录
groupadd --system micromgr
useradd --system --gid micromgr --home-dir /var/lib/micromgr-agent --no-create-home \
  --shell /usr/sbin/nologin micromgr
install -d -m 0700 -o micromgr -g micromgr /var/lib/micromgr-agent
install -d -m 0750 -o root -g micromgr /run/micromgr
install -d -m 0755 -o root -g root /etc/micromgr /var/log/micromgr

# 2) 二进制（放入与目标架构一致的 micromgr-agent / micromgr-helper）
install -m 0755 -o root -g root bin/micromgr-agent  /usr/local/bin/micromgr-agent
install -m 0755 -o root -g root bin/micromgr-helper /usr/local/bin/micromgr-helper

# 3) 策略：复制示例并把 agent_uid 改为真实 UID（不要直接使用示例里的 1000）
uid="$(id -u micromgr)"
sed "s/\"agent_uid\": 1000/\"agent_uid\": ${uid}/" deploy/policy.example.json > /etc/micromgr/policy.json
chown root:root /etc/micromgr/policy.json && chmod 0600 /etc/micromgr/policy.json
python3 -m json.tool /etc/micromgr/policy.json >/dev/null   # 可选：校验 JSON 语法

# 4) 单元与非秘密 agent.env
install -m 0644 -o root -g root deploy/systemd/micromgr-helper.service /etc/systemd/system/
install -m 0644 -o root -g root deploy/systemd/micromgr-agent.service  /etc/systemd/system/
cat > /etc/micromgr/agent.env <<'EOF'
MICROMGR_AGENT_SERVER=ops.example.com:8443
MICROMGR_AGENT_CA_URL=https://ops.example.com/api/v1/pki/ca
MICROMGR_AGENT_CA_SHA256=<64位 CA 指纹>
EOF
chown root:micromgr /etc/micromgr/agent.env && chmod 0600 /etc/micromgr/agent.env
systemctl daemon-reload
systemctl enable --now micromgr-helper.service
ls -l /run/micromgr/helper.sock   # 期望 srw-rw---- root micromgr

# 5) 首次登记：在控制台生成一次性 Token；以下命令运行到出现 "enrollment accepted" 后按 Ctrl-C
#    推荐先 read -rsp 读入 token 再 export，避免明文进入 history；不要写入任何文件
sudo -u micromgr env MICROMGR_ENROLL_TOKEN="$MICROMGR_ENROLL_TOKEN" \
  /usr/local/bin/micromgr-agent \
  --server ops.example.com:8443 \
  --ca-url https://ops.example.com/api/v1/pki/ca \
  --ca-sha256 <64位 CA 指纹> \
  --data-dir /var/lib/micromgr-agent \
  --helper-socket /run/micromgr/helper.sock

# 6) 确认状态文件由 micromgr 所有且为 0600，再启用长期服务
sudo chown micromgr:micromgr /var/lib/micromgr-agent/agent.json
sudo chmod 0600 /var/lib/micromgr-agent/agent.json
sudo systemctl enable --now micromgr-agent.service
```

> 手工登记时 Token 通过 `env` 的参数传入，会短暂出现在本机进程列表；脚本自动登记把 Token 放在临时进程环境中，更可取。登记完成后在控制台核对主机名、IP 与证书指纹并**批准**，主机经历 `pending → approved/offline → online（首次成功拉取后）`。

验证命令：

```bash
systemctl status micromgr-helper.service micromgr-agent.service --no-pager
journalctl -u micromgr-helper.service -u micromgr-agent.service -n 50 --no-pager
ls -ld /run/micromgr && ls -l /run/micromgr/helper.sock
ls -l /var/lib/micromgr-agent/agent.json /etc/micromgr/policy.json /etc/micromgr/agent.env
```

`ss -lntup | grep micromgr` 在主机侧应看不到 Agent/helper 的任何 TCP/UDP 监听。

### 4.4 Helper 策略与服务加固

策略文件为 `/etc/micromgr/policy.json`，`root:root 0600`，JSON **不允许注释和未知字段**（未知字段会导致 helper 启动失败）。字段与示例值：

| 字段 | 示例/默认 | 含义与最小化建议 |
|---|---|---|
| `allow_service_manage` | `false` | 允许受控 systemd `start/stop/restart`（仅 `allowed_units` 中单元）；默认关 |
| `allow_container_manage` | `false` | 允许对已存在容器做 `start/stop/restart`；不允许 create/exec/delete；默认关 |
| `allow_cleanup` | `false` | 允许固定模板的安全清理（预览/执行）；默认关 |
| `allow_process_signal` | `false` | 允许 `process.signal`（仅 SIGTERM、PID+启动时间校验、保护名单）；默认关 |
| `allow_port_acl` | `false` | 允许向 nftables 专用表 `inet micromgr_port_acl` 写入 drop-only 规则；默认关 |
| `allow_terminal` | `false` | 允许 Web SSH 终端（另需 TOTP、`terminal.use`、主机能力 `terminal`、范围与原因）；默认关 |
| `allowed_units` | `nginx.service`、`docker.service`、`postgresql.service`、`redis.service` | 允许操作的 systemd 单元精确名称，不是前缀匹配；没有实际需要的单元请删除 |
| `terminal_users` | `[]` | 允许终端使用的 OS 用户名；即使 `allow_terminal=true`，不在该列表的用户也一律拒绝；不要包含服务/共享账号 |
| `agent_uid` | `1000` | **必须是 `id -u micromgr` 的真实 UID**（示例值仅占位）；helper 只接受 UID 0 或该 UID 的 `SO_PEERCRED` 对端 |
| `docker_socket` | `/var/run/docker.sock` | helper 访问 Docker Engine 的 Unix socket 路径；无容器功能可保留但不能留其他可写通用 socket |

**生产最小化建议**：所有动作开关默认 `false`；每开启一个开关都必须有对应业务需求并走变更评审（记录开启时间、原因、评审人、关闭计划），启用后重新加载 helper 并验证控制面能力与本地策略的交集；`allowed_units` 与 `terminal_users` 按需最小化；`docker.sock` 等价于宿主机 root 权限，只有确实需要容器受控动作时才开启 `allow_container_manage`。只读采集（指标、服务/容器/日志只读、进程/端口视图）不需要开启这些写开关。修改策略后：`systemctl restart micromgr-helper.service`，并建议 `systemctl restart micromgr-agent.service` 让 Agent 重新连接 helper；若 helper 起不来，`journalctl -u micromgr-helper -n 50 --no-pager` 查看 JSON 解析/权限错误。

**为什么 helper 是 root 且没有只留 `CAP_NET_ADMIN`**：终端需要 helper 以 root 身份 `setuid/setgid` 启动目标用户 shell，进程信号需要跨用户 `kill`，清理需要变更文件属主/删除，systemd 操作与 Docker socket 访问也需要 root/相应 DAC 权限。只保留 `CAP_NET_ADMIN` 会让上述功能失效，因此单元保持 `User=root`，依靠“无网络监听 + UDS + SO_PEERCRED + 关闭方法白名单 + 本地策略 + 审计”收敛爆炸半径。`NoNewPrivileges=true` 仍然安全有效：它只阻止通过 `execve` 获得新权限（setuid 二进制/文件 capability），root 父进程调用 `setuid()/setgid()` 切换凭据不受影响，而当前实现正是用 `os/exec` 的 `Credential` 直接切换（见 `internal/helper/terminal_linux.go`），不依赖 setuid 二进制或 sudo。

**默认加固档（随附单元）**：`ProtectSystem=strict`、`ProtectHome=true`、`PrivateTmp=true`、`ProtectKernelTunables=true`、`ProtectKernelModules=true`、`ProtectKernelLogs=true`、`ProtectControlGroups=true`、`ProtectClock=true`、`RestrictAddressFamilies=AF_UNIX AF_NETLINK`（helper 只用 UDS、D-Bus 与 nftables netlink）。这些限制不影响 helper 通过 D-Bus 调用 systemd（`systemctl`）、通过 Unix socket 访问 Docker Engine、读取 `/proc` 与执行 nft；可写路径只有 RuntimeDirectory 的 `/run/micromgr`。

**启用 Web 终端时（重要）**：终端 shell 是 helper 的子进程，会继承 helper 的挂载与网络命名空间。默认的 `ProtectHome=true` 会让 shell 看不到 `/home`，`ProtectSystem=strict` 会让 `/etc`、`/usr` 只读，`RestrictAddressFamilies` 还会阻止 shell 建立网络连接——这类组合下终端虽能启动但不可正常运维。启用 `allow_terminal` 前必须走变更评审，并用 drop-in 放宽到与终端用途相称的档位。例如 `sudo systemctl edit micromgr-helper.service`：

```ini
[Service]
# 终端用户切换依赖 root，NoNewPrivileges 可保留
ProtectHome=false
# 最小可用档：/etc 与 /usr 仍只读；需要修改系统配置时再评审改为 ProtectSystem=false
ProtectSystem=full
# 允许 shell 使用 IPv4/IPv6 网络
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
```

`sudo systemctl daemon-reload && sudo systemctl restart micromgr-helper.service`。如果终端还需要写 `/etc` 或使用主机 `/tmp`，需进一步评审 `ProtectSystem=false` 或精确的 `ReadWritePaths=`、`PrivateTmp=false`；这些放宽只应在启用受控 Web 终端的主机上使用，并在关闭终端后恢复默认加固。终端仍受 TOTP、`terminal.use`、主机 `terminal` 能力、`allow_terminal`、`terminal_users`、OS 用户存在性、原因必填和审计/录像约束。

## 5. 防火墙与强制访问控制

- 宿主防火墙默认拒绝入站；只放行运维入口 `443`（反代）、被管网段到 `8443`；`8080` 不对非回环接口开放。
- 示例（按实际网段与已有防火墙表调整，不要覆盖现有规则）：

```bash
# nftables（示例：假定已有 inet filter input 链）
nft add rule inet filter input tcp dport 8443 ip saddr { 10.20.0.0/16 } accept
nft add rule inet filter input tcp dport 8443 drop
# ufw（顺序：先放行被管网段，再拒绝其余）
ufw allow from 10.20.0.0/16 to any port 8443 proto tcp
ufw deny 8443/tcp
```

- 被管主机上 `micromgr-agent` / `micromgr-helper` 均无入站监听，不需要为它们开放入站端口；Agent 只需能出站访问控制端 `8443`，首次登记还需能访问 CA URL（通常为反代 `443` 或被限制的 `8080`）。

### SELinux / AppArmor

- **SELinux（enforcing）**：先看是否有拒绝：`ausearch -m avc -ts recent`、`getenforce`。若 helper/agent 自定义 systemd 服务被策略拒绝（例如对 `/run/micromgr`、`/var/lib/micromgr-agent` 或 `docker.sock` 的访问），按站点策略为这些路径设置正确的 file context（如 `/run/micromgr` 属 `var_run_t`、数据目录属 `var_lib_t`，必要时用 `semanage fcontext` + `restorecon -Rv`），不要用 `setenforce 0` 作为长期方案。需要时把 AVC 交给有权限的同事编写本地策略模块。
- **AppArmor**：`aa-status` 查看是否启用及对 `micromgr-agent`/`micromgr-helper` 的 profile；拒绝日志见 `dmesg | grep -i -E 'apparmor|DENIED'`。若发行版附加了约束 profile，按最小权限补充允许项（`/proc` 读取、`/run/micromgr/helper.sock`、`/var/lib/micromgr-agent/**`、Docker socket、systemd/dbus）；不要全局卸载 AppArmor。启用前在目标发行版实测：helper 启动、`systemctl restart` 一个白名单服务、容器只读列表、nft 状态查询（若启用 ACL）、终端登录（若启用）。

## 6. kiri 测试环境（开发/验证，不是生产）

以下命令与 [kiri 测试环境说明](testing/kiri-test-env.md) 一致，在 PowerShell 中执行：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\kiri-test-env.ps1 up
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\kiri-test-env.ps1 verify
# 可选：up -WithRedis（仅验证 Redis 实例，产品不依赖）
# 回收：down（保留卷）或 down -RemoveVolumes（同时删除测试卷）
```

默认仅在 `127.0.0.1:15432`（PostgreSQL 16）与 `127.0.0.1:18428`（VictoriaMetrics）启动隔离依赖；可选用 `-WithRedis` 在 `127.0.0.1:16379` 启动 Redis。脚本内使用测试专用默认口令，**绝不能用于生产**。随后按根 [README](../README.md) 的本地运行章节设置 `MICROMGR_DATABASE_URL`、`MICROMGR_VM_URL`、`MICROMGR_SETUP_TOKEN`、`MICROMGR_PUBLIC_URL`、`MICROMGR_AGENT_PUBLIC_ADDR` 并启动控制端。若 Agent 安装在另一台 Linux 主机/虚拟机上，`MICROMGR_AGENT_PUBLIC_ADDR` 与 `--ca-url` 不能写 `127.0.0.1`，要写该主机可达的控制端地址，且确保 8443 监听与防火墙可达。

## 7. 故障排查速查

更详细的分诊与升级步骤见 [运维 Runbook](operations/runbook.md)。

| 现象 | 可能原因 | 处置 |
|---|---|---|
| 控制端容器反复重启，日志 `database connection failed` | PostgreSQL 未就绪/密码或 URL 不匹配/卷损坏 | 先看 `docker compose ... logs postgres micromgr`；`main` 启动时最多重试 30 次（约 30 秒）后退出，这是预期 fail-fast；核对 `.env`、`dsn` 与 `pg_isready` |
| 控制端可启动但指标查询失败、`last_scrape_error` 显示 VM 错误 | VictoriaMetrics 不可用/重启/磁盘满 | 修复 VM 与磁盘；控制端对 VM 写入只有有限内存队列，恢复后不会补点；查看自监控/日志；不要期望 Agent 补发 |
| 新主机一直“待批准” | 尚未在控制台批准；pending 不允许 Tunnel/拉取/动作 | 管理员核对主机名/IP/证书指纹后批准；批准后成功抓取前状态仍为 `offline`，首个拉取周期后转 `online` |
| 已批准但主机离线 | Agent 进程退出、出站 8443 被阻断、证书过期/被吊销、控制端时间错误 | `systemctl status/journalctl -u micromgr-agent`；在被管主机上测试到 `ops.example.com:8443` 的 TCP 连通性；`openssl x509 -enddate` 查看 `agent.json` 中证书（90 天，无自动续签 RPC）；必要时重新登记 |
| Agent 日志 `helper socket unavailable; read-only local mode` 或动作报 `helper_unavailable` | helper 未运行、socket 不存在、目录/socket 属组不对、`agent_uid` 不匹配 | `systemctl status micromgr-helper`；`ls -ld /run/micromgr`（应 `drwxr-x--- root micromgr`）、`ls -l /run/micromgr/helper.sock`（应 `srw-rw---- root micromgr`）；`id -u micromgr` 与 `policy.json` 的 `agent_uid` 比对；修正后 `systemctl restart micromgr-helper micromgr-agent` |
| 登记报 `CA fingerprint mismatch` | `--ca-sha256` 非平台 CA 的 DER SHA-256，或 CA URL 指向了别的实例 | 重新按 §2.3 计算并与 Web 初始化页/接入向导核对；不要跳过校验。若控制端 CA 被更换，旧 Agent 需吊销并用新 Token/新指纹重新登记 |
| 登记失败：invalid/expired/used token 或超时 | Token 一次性/已过期/被使用；server 地址错误；8443 不通；CA URL 不可达 | 在控制台重新生成 Token；核对 `MICROMGR_AGENT_PUBLIC_ADDR`、防火墙与反代；查看 `/var/log/micromgr/agent-enroll.log`；确认无旧 `agent.json` 时才会重新登记 |
| 终端 403、WebSocket 断开或批准后无终端 | 缺少 TOTP/`terminal.use`/主机能力 `terminal`/`allow_terminal`/`terminal_users`/原因；OS 用户不存在；反代未透传 Upgrade；helper 沙箱仍为默认无终端档 | 逐项核对（§4.4、§1.2）；看 `journalctl -u micromgr-helper` 与浏览器网络面板中 `/api/v1/terminal/{id}/ws` 的握手状态；先按 §4.4 调整 helper 单元并重启 |
| 备份失败 `pg_dump_unavailable` / 演练失败 `pg_restore unavailable` | 运行镜像缺少 PG 客户端工具或 `MICROMGR_PG_DUMP/RESTORE` 指向错误 | Compose 运行镜像使用 `postgres:16-alpine` 已包含 `pg_dump/pg_restore`；检查容器内 `command -v pg_dump pg_restore` 与主机挂载/自定义镜像；按日志修复后重新执行，不要修改记录伪造成功 |
| 备份/演练报口令缺失或解密失败 | 未输入口令、`MICROMGR_BACKUP_PASSPHRASE` 未设置、口令错误、备份包被篡改 | 使用正确离线口令；核对备份包校验/传输完整性；错误口令与篡改同样会失败，这是预期行为；丢失口令无法恢复 |
| 审计链校验失败 | 数据被篡改/截断、恢复不完整或数据库异常 | 立即按 [Runbook](operations/runbook.md) 的“审计链校验失败”处置：保留证据、停止写入、核对锚点与备份；不要尝试改库“修复”链 |

## 8. 已知边界与部署注意

- **架构边界**：单控制端、无 HA；仅 PostgreSQL 16 + VictoriaMetrics，不引入 Redis/MySQL/NATS/Kafka；不提供通用 shell/raw command API；AI 只读且无写/终端工具；威胁不自动封禁/隔离，ACL 仅在启用后写专用表 `inet micromgr_port_acl` 的 drop-only 规则；无 SSO/OIDC/Passkey（本地账号 + TOTP）；`systemctl enable/disable` 等不在受支持写动作内。
- **Agent 边界**：仅出站 mTLS，无入站端口；指标无本地缓冲、不补发；证书 90 天且当前无自动续签 RPC（到期或吊销后由管理员发放新 Token 重新 `Enroll`）；Agent 必须在 `agent.json` 已生成后才能作为长期服务启用。
- **Web 终端是唯一交互例外**：默认关闭；需 TOTP、权限、主机能力、helper 策略、原因、审计/录像；`allow_terminal=true` 时务必同步评审 helper 沙箱放宽（§4.4）；终端层不做命令过滤，页面/回放应提示。
- **备份边界**：Web 恢复演练通过临时库/临时目录验证，不导入生产 VM、不启动新控制端、不验证 Agent 重连；完整恢复与切换使用 `micromgrctl restore` 对干净环境执行。
- **现有部署文件的问题（仅报告，不在本次改动范围）**：
  1. [`deploy/docker-compose.yml`](../deploy/docker-compose.yml) 的 `ports: "8443:8443"` 绑定所有网卡，不满足“8443 仅被管网段”的默认姿态；需宿主防火墙限制或由维护者改为绑定管理地址/网段。
  2. [`deploy/Dockerfile.server`](../deploy/Dockerfile.server) 只构建并复制 `micromgr`、`micromgr-agent`、`micromgr-helper`，**未包含 `micromgrctl`**，因此完整恢复要另建 CLI 二进制（§3.4）。
  3. [`deploy/docker-compose.yml`](../deploy/docker-compose.yml) 的 `agent` profile 只运行 Agent 容器，不提供 helper 容器/socket/策略文件，Agent 实际以只读本地模式运行（helper 不可用）；它在每次容器启动时传入 `--token=${MICROMGR_AGENT_ENROLL_TOKEN:-}` 且没有 `--ca-sha256` 固定服务端 CA，`micromgr-agent` 身份状态没有独立受保护卷策略说明。生产主机应按 §4 使用宿主机 systemd + helper，不要把该 profile 当完整主机接入方案。
  4. Compose 未透传 `.env.example` 中的 `MICROMGR_HEARTBEAT_TIMEOUT` 以及 `MICROMGR_DB_MAX_CONNS`、`MICROMGR_EVAL_INTERVAL`、`MICROMGR_PROBE_TICK`、`MICROMGR_PROBE_ALLOWED_CIDRS`、`MICROMGR_AI_ENABLED`、`MICROMGR_BACKUP_PASSPHRASE` 等变量；需要时用 override 追加。
  5. 反向代理终止 TLS 时，`internal/api/auth.go` 产生的会话 Cookie 不会带 `Secure`（仅当 Go 进程看到 `r.TLS != nil` 时设置），且后端不信任 `X-Forwarded-*`；这是需要维护者修复的部署安全项。
