# Kiri 隔离测试依赖环境（PostgreSQL 16 + VictoriaMetrics）

本文说明如何在 Windows + Kiri 上启动、验证和回收 MicroOps 的本地测试依赖。环境由
[`scripts/kiri-test-env.ps1`](../../scripts/kiri-test-env.ps1) 管理，适用于开发自测与集成测试，
**不是生产部署方案**。

- 仅创建、启动、停止名为 `micro-ops-test-*` 且带标签 `com.micro-ops.test-env=true` 的资源。
- 不引用、不修改既有 `gateway-demo-*` 容器、网络、卷（已实测其容器 ID、启动时间、网络与卷在测试前后保持一致）。
- 宿主端口只绑定 `127.0.0.1`，不对外网/局域网暴露。

## 1. 当前环境（2026-12-31 实测）

| 资源 | 名称 | 镜像（经 `docker.m.daocloud.io` 镜像源） | 宿主映射 | 说明 |
| --- | --- | --- | --- | --- |
| 容器 | `micro-ops-test-postgres` | `docker.m.daocloud.io/library/postgres:16-alpine` | `127.0.0.1:15432 -> 5432` | 库 `micromgr`、用户 `micromgr`；PostgreSQL **16.16**；卷 `micro-ops-test-pg-data` -> `/var/lib/postgresql/data`；Docker healthcheck `pg_isready` |
| 容器 | `micro-ops-test-victoriametrics` | `docker.m.daocloud.io/victoriametrics/victoria-metrics:v1.111.0` | `127.0.0.1:18428 -> 8428` | 单节点；卷 `micro-ops-test-vm-data` -> `/storage`；参数见 §6 |
| 容器（可选） | `micro-ops-test-redis` | `docker.m.daocloud.io/library/redis:7-alpine` | `127.0.0.1:16379 -> 6379` | 仅 `up -WithRedis` 创建；AOF；卷 `micro-ops-test-redis-data` -> `/data`；无密码（仅回环） |
| 网络 | `micro-ops-test-net` | — | — | bridge；供以后把控制端/测试容器接入，通过服务名互访 |
| 数据卷 | `micro-ops-test-pg-data`、`micro-ops-test-vm-data`、`micro-ops-test-redis-data` | — | — | 仅脚本创建/删除；带 `com.micro-ops.test-env=true` 标签 |

镜像已缓存在本机 Kiri（含 Redis；Redis 容器当前未运行）。镜像拉取统一走 `docker.m.daocloud.io/` 前缀，
直连 Docker Hub 在本机会超时。本次拉取/校验的镜像 ID：

- PostgreSQL：`sha256:f67ed0fd71923a18e1e67a6a1a3592056b3b85616fdff9c8dc17ef2ea0ebc729`
- VictoriaMetrics：`sha256:279d1b1f3d296a4d55234516ade61efd91cb5f724ce6fcf8c8d594bddc2421d2`
- Redis：`sha256:bb8953020f6597e47d5d699a9910a25d77a69608dbd58e0f722940598ed85fc0`

> 除 PostgreSQL 与 VictoriaMetrics 外，Redis 为可选验证项：已用 `up -WithRedis` + `verify` 实测通过
>（`redis-cli ping` -> `PONG`），随后已回收其容器与卷，当前默认环境不包含 Redis。

## 2. 前置条件

- Windows PowerShell 5.1+（脚本以 UTF-8 **带 BOM** 保存，避免中文在 PS 5.1 下乱码/解析异常；如手工编辑请保留 BOM）。
- 已安装并启动 Kiri，`docker` 指向 Kiri CLI（`docker context` 为 `kiri`）；`docker version` 可见 Server。
- 不需要宿主机安装 `psql`：验证使用 PostgreSQL 容器内的 `psql`；`verify` 的 HTTP 校验使用 .NET `HttpWebRequest`，不依赖 `curl.exe`。
- 若 PowerShell 执行策略禁止运行本地脚本，使用：
  `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\kiri-test-env.ps1 <action>`。

## 3. 快速开始

在仓库根目录 `E:\workspace\code\micro-ops` 执行：

```powershell
# 启动（默认只启动 PostgreSQL + VictoriaMetrics；可重复执行）
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\kiri-test-env.ps1 up

# 查看状态（全部健康时退出码 0，否则 1；默认密码源/自定义 env 密码均支持）
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\kiri-test-env.ps1 status

# 完整读写冒烟验证：PG 版本/加密方式/建库-连接-删库；VM /health + 写入一条样本并查询读回
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\kiri-test-env.ps1 verify

# 停止并移除容器 + 测试网络；默认保留数据卷
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\kiri-test-env.ps1 down

# 连同测试数据卷一起清理（仅 micro-ops-test-* 的 3 个卷）
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\kiri-test-env.ps1 down -RemoveVolumes

# 可选：启用 Redis（或在已有环境上补启）
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\kiri-test-env.ps1 up -WithRedis
```

参数（`scripts/kiri-test-env.ps1`）：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `Action`（位置参数） | `status` | `up` / `status` / `verify` / `down` |
| `-WithRedis` | 关 | `up` 时创建/启动可选 Redis 容器 |
| `-RemoveVolumes` | 关 | 仅 `down` 使用：同时删除本环境的 3 个数据卷 |
| `-AlwaysPull` | 关 | `up` 时强制重新 `docker pull` 镜像 |
| `-PostgresPort` | `15432` | 宿主回环端口（映射到容器 5432） |
| `-VmPort` | `18428` | 宿主回环端口（映射到容器 8428） |
| `-RedisPort` | `16379` | 可选 Redis 宿主回环端口（映射到容器 6379） |
| `-PgImage` / `-VmImage` / `-RedisImage` | 见 §1 | 镜像地址可覆盖（例如镜像源标签变化时） |

常用组合：

```powershell
# 端口冲突时改端口（会写入容器标签；之后的 status/verify 自动读取实际映射端口）
.\scripts\kiri-test-env.ps1 up -PostgresPort 25432 -VmPort 28428

# 强制刷新镜像
.\scripts\kiri-test-env.ps1 up -AlwaysPull

# 仅清理容器而保留数据；再次 up 会复用旧数据
.\scripts\kiri-test-env.ps1 down
.\scripts\kiri-test-env.ps1 up
```

## 4. 数据库密码与连接信息

### 4.1 密码来源（脚本不硬编码生产密码、不打印密码值）

脚本按以下优先级解析 PostgreSQL 密码：

1. 环境变量 `MICROMGR_TEST_PG_PASSWORD`（测试专用覆盖，优先）
2. 环境变量 `MICROMGR_PG_PASSWORD`（与 `docs/02-技术实现方案.md` §13.2 的命名一致）
3. 脚本内置的**仅测试用默认值**：`micromgr_test_only_password`

> ⚠️ `micromgr_test_only_password` 是公开的本地测试口令，只用于绑定 `127.0.0.1` 的隔离测试容器。
> **禁止**用于生产、预发、共享环境或任何可被非本机访问的实例。当前环境的数据卷就是用该默认值新初始化的。

自定义密码示例（只存在于当前 shell 环境，不写入仓库）：

```powershell
$env:MICROMGR_TEST_PG_PASSWORD = 'choose-a-local-test-password'
.\scripts\kiri-test-env.ps1 up
.\scripts\kiri-test-env.ps1 verify
```

注意：

- 密码只在 PostgreSQL 数据卷**首次初始化**时生效（`POSTGRES_PASSWORD`）。之后修改环境变量不会自动改库内密码；
  `status`/`verify` 会用当前环境解析出的密码做真实认证，不一致会报 `password authentication failed`。
- 忘记/需要更换初始密码：`down -RemoveVolumes` 后重新 `up`（会清空测试数据）；或把环境变量改回初始化时的密码。
- 应用进程需要读取密码时，使用同一个环境变量注入 `PGPASSWORD` / `MICROMGR_PG_PASSWORD`；连接串本身不必内嵌明文口令。
- 本仓库不生成 `.env`，不提交任何运行时密码/数据；`.gitignore` 已忽略 `.env`。

### 4.2 连接串

在 Windows 宿主上（控制端/测试进程）：

```text
MICROMGR_DATABASE_URL=postgres://micromgr@127.0.0.1:15432/micromgr?sslmode=disable
PGPASSWORD=<与 PG 容器初始化时一致的密码；默认见 4.1>
MICROMGR_VM_URL=http://127.0.0.1:18428
```

需要把口令写进单个 URI 的工具（URI 中如含特殊字符请百分号编码）：

```text
postgres://micromgr:<password>@127.0.0.1:15432/micromgr?sslmode=disable
```

可选 Redis（启用后）：

```text
redis://127.0.0.1:16379/0
```

如果测试进程本身运行在 `micro-ops-test-net` 网络中的容器里，使用服务名：

```text
postgres://micromgr@micro-ops-test-postgres:5432/micromgr?sslmode=disable
http://micro-ops-test-victoriametrics:8428
redis://micro-ops-test-redis:6379/0
```

`sslmode=disable` 仅因本地回环测试链路而使用；生产/跨主机必须按设计文档启用 TLS。

## 5. 验证与实测记录

### 5.1 一键验证（推荐）

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\kiri-test-env.ps1 verify
```

`verify` 实际执行并逐项打印 `[OK]`/`[FAIL]`：

1. `psql SELECT version()`：确认 `PostgreSQL 16.x`；
2. `SHOW password_encryption`：`scram-sha-256`；
3. `DROP DATABASE IF EXISTS micromgr_envcheck` -> `CREATE DATABASE micromgr_envcheck OWNER micromgr` ->
   连接新库查询 `current_database()|current_user` -> `DROP DATABASE micromgr_envcheck`（不残留测试库）；
4. `GET /health` 期望 `OK`；
5. `POST /api/v1/import/prometheus` 写入 `micro_ops_env_probe{source="kiri-test-env"} 1`（HTTP 204），
   再 `GET /api/v1/query` 轮询直到读回该序列且值为 `1`；
6. 可选 Redis 若在运行：`redis-cli ping` 期望 `PONG`。

本机实测输出（2026-12-31，节选）：

```text
[OK]   PostgreSQL 127.0.0.1:15432 -> 5432 (psql via container IP 172.18.0.2:5432); SELECT version() = PostgreSQL 16.16 on x86_64-pc-linux-musl, compiled by gcc (Alpine 15.2.0) 15.2.0, 64-bit
[OK]   PostgreSQL password auth enforced over non-loopback TCP and accepted (password_encryption = scram-sha-256)
[OK]   CREATE DATABASE micromgr_envcheck OWNER micromgr + connect + SELECT current_database()|current_user = micromgr_envcheck|micromgr
[OK]   dropped temporary database micromgr_envcheck (no leftover test database)
[OK]   VictoriaMetrics GET http://127.0.0.1:18428/health -> OK
[OK]   VictoriaMetrics write+query OK: POST /api/v1/import/prometheus 'micro_ops_env_probe{source="kiri-test-env"} 1' -> HTTP 204; GET /api/v1/query 'micro_ops_env_probe{source="kiri-test-env"}' -> micro_ops_env_probe{source="kiri-test-env"} = 1
[OK]   all verification checks passed.
```

`verify` 退出码：0 全部通过；1 任意失败。`status` 输出当前容器状态 + 认证/健康结果，退出码 0/1。

### 5.2 手工验证 PostgreSQL（可复制）

> 关键点：官方 `postgres` 镜像的 `pg_hba.conf` 中 `127.0.0.1/32` 与 `::1/128` 是 `trust`，
> 只有非回环来源才匹配 `host all all all scram-sha-256`。
> 因此**在容器内用 `-h 127.0.0.1` 不会真正校验密码**（这是实测发现的坑）；
> 脚本改为用容器在 `micro-ops-test-net` 上的 IP 连接，真正走 scram 校验。宿主机经发布端口
> `127.0.0.1:15432` 进入的连接对 PG 而言也属于非回环来源，需要密码。

```powershell
$ip = (docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' micro-ops-test-postgres).Trim()
$env:PGPASSWORD = 'micromgr_test_only_password'   # 若自定义了密码，换成你的测试密码

# 版本 / 当前库与用户
docker exec -i -e PGPASSWORD micro-ops-test-postgres psql -h $ip -U micromgr -d micromgr -X -Atc "SELECT version();"
docker exec -i -e PGPASSWORD micro-ops-test-postgres psql -h $ip -U micromgr -d micromgr -X -Atc "SELECT current_database() || ' | ' || current_user;"

# 建库、连接、删库
docker exec -i -e PGPASSWORD micro-ops-test-postgres psql -h $ip -U micromgr -d micromgr -X -v ON_ERROR_STOP=1 -c "CREATE DATABASE micromgr_envcheck OWNER micromgr;"
docker exec -i -e PGPASSWORD micro-ops-test-postgres psql -h $ip -U micromgr -d micromgr_envcheck -X -Atc "SELECT current_database() || '|' || current_user;"
docker exec -i -e PGPASSWORD micro-ops-test-postgres psql -h $ip -U micromgr -d micromgr -X -c "DROP DATABASE micromgr_envcheck;"

# 错误密码必须被拒绝（退出码 2，FATAL: password authentication failed）
$env:PGPASSWORD = 'definitely_wrong_password'
docker exec -i -e PGPASSWORD micro-ops-test-postgres psql -h $ip -U micromgr -d micromgr -X -Atc "SELECT 1;"
Remove-Item Env:PGPASSWORD
```

实测结果（2026-12-31）：

```text
PostgreSQL 16.16 on x86_64-pc-linux-musl, compiled by gcc (Alpine 15.2.0) 15.2.0, 64-bit
micromgr | micromgr
micromgr_envcheck|micromgr
错误密码：exit 2，FATAL: password authentication failed for user "micromgr"
数据库列表：micromgr、postgres、template0、template1（无 micromgr_envcheck 残留）
```

发布端口连通性实测：

- `Get-NetTCPConnection -State Listen` 显示 `127.0.0.1:15432` 与 `127.0.0.1:18428` 由 Kiri 监听（仅回环）。
- `TcpClient.Connect('127.0.0.1', 15432)` 成功；发送 PostgreSQL `SSLRequest` 收到 `0x4E`（`'N'`，本环境未启用 SSL），
  证明连接经发布端口到达 PostgreSQL 协议层。

### 5.3 手工验证 VictoriaMetrics（可复制）

```powershell
# 1) 健康检查 -> OK（HTTP 200）
curl.exe --noproxy '*' -sS -i http://127.0.0.1:18428/health

# 2) 写入测试样本（HTTP 204，无响应体）
#    注意：Windows PowerShell 5.1 传参给 curl.exe 时，参数里的双引号可能被剥离；
#    用临时文件传 body 最稳妥（也可直接用脚本 verify，它用 .NET 发送精确字节）
$sampleFile = Join-Path $env:TEMP 'micro_ops_env_probe.txt'
[System.IO.File]::WriteAllText($sampleFile, 'micro_ops_env_probe{source="kiri-test-env"} 1', [System.Text.UTF8Encoding]::new($false))
curl.exe --noproxy '*' -sS -o NUL -w "%{http_code}`n" -X POST --data-binary "@$sampleFile" http://127.0.0.1:18428/api/v1/import/prometheus
Remove-Item $sampleFile

# 3) 立即查询读回（PromQL 用 URL 编码，避免 PowerShell 引号问题）
curl.exe --noproxy '*' -sS 'http://127.0.0.1:18428/api/v1/query?query=micro_ops_env_probe%7Bsource%3D%22kiri-test-env%22%7D'
```

实测结果：

```text
HTTP/1.1 200 OK
OK
导入返回：204
查询返回：{"status":"success","data":{"resultType":"vector","result":[{"metric":{"__name__":"micro_ops_env_probe","source":"kiri-test-env"},"value":[...,"1"]}]},...}
```

排障提示：

- 若在 PowerShell 5.1 直接用 `curl.exe --data-binary 'micro_ops_env_probe{source="kiri-test-env"} 1'`，
  `curl.exe` 实际收到的双引号会被剥离，PromQL/导入可能报 422 或标签解析失败（实测踩过）。请用文件方式或 `verify`。
- 本测试环境给 VM 额外加了 `-search.latencyOffset=0s`，写入后立刻可被 `/api/v1/query` 查到
  （默认 30s 的延迟窗口会让刚写入的样本在即时查询中暂时不可见）。

### 5.4 本次实测覆盖的生命周期场景

- `up` 首次创建与重复执行（幂等复用已有容器/网络/卷）。
- `down`（默认）移除 3 类测试容器与 `micro-ops-test-net`，保留数据卷；再次 `up` 后 PG 数据与 VM 样本仍在
  （`micro_ops_env_probe{source="kiri-test-env"}` 在 `verify` 再次写入前即可查到）。
- `down -RemoveVolumes` 删除 3 个本环境数据卷；随后 `up` 从空卷重建成功。
- 密码来源实测：同时设置 `MICROMGR_TEST_PG_PASSWORD` 与 `MICROMGR_PG_PASSWORD` 时前者生效；
  仅设置 `MICROMGR_PG_PASSWORD` 时后者生效；二者都未设置时使用内置测试默认值；密码不一致时 `verify` 认证失败。
  （测试用的临时自定义密码未写入任何文件；测试后已 `down -RemoveVolumes` 并以默认测试口令重新初始化当前环境。）
- 可选 Redis：`up -WithRedis` 创建、`verify` 返回 `PONG`、`down` 回收；当前环境未运行 Redis。
- 隔离性：以上过程中 `gateway-demo-gateway-1` 容器 ID、`running/healthy` 状态、`StartedAt`、
  `gateway-demo_default` 网络 ID、`gateway-demo_gateway-data` 卷创建时间均保持不变。

## 6. 资源标签、参数与脚本行为

- 所有资源带 `com.micro-ops.test-env=true`；容器/网络/卷还带 `com.micro-ops.test-env.role=...`；
  容器带 `com.micro-ops.test-env.host-port=<实际宿主端口>`（`status`/`verify` 据此读取实际映射端口）。
- 若同名资源已存在但**没有**上述标签，脚本拒绝复用/删除并报错退出，避免误伤手工创建的资源。
- `up` 创建容器前用 `TcpListener` 探测宿主 `127.0.0.1:<port>` 是否被占用；冲突时提示用
  `-PostgresPort` / `-VmPort` / `-RedisPort` 改端口（或先找出占用进程）。
- `down` 先 `docker stop -t 20` 再 `docker rm`（失败才回退 `rm -f`），随后移除 `micro-ops-test-net`，
  默认不动卷；`-RemoveVolumes` 才逐个删除 3 个已带标签的卷。任何异常清理都不使用 `docker system prune`、
  `volume prune` 等全局命令。
- VM 参数（与 `docs/02-技术实现方案.md` §13.2 对齐，并增加测试可见性参数）：

  ```text
  -storageDataPath=/storage -retentionPeriod=30d -search.latencyOffset=0s
  -memory.allowedPercent=45 -httpListenAddr=:8428
  -maxConcurrentInserts=4 -search.maxConcurrentRequests=8 -search.maxQueryDuration=30s
  ```

- 容器重启策略 `unless-stopped`；PG 自带 healthcheck（`pg_isready -U micromgr -d micromgr`，5s 间隔）；
  VM 镜像不含 shell 健康检查工具，由脚本从宿主 HTTP `/health` 校验。

## 7. 注意事项与边界

1. **仅本地测试**：默认口令公开、端口仅回环、`sslmode=disable`；任何共享/生产环境不得复用本脚本的默认口令或端口暴露方式。
2. **不要动 `gateway-demo`**：脚本只按固定名称 `micro-ops-test-*` 工作；不要手工 `docker rm -f $(docker ps -aq)`、
   不要 `docker system prune`、`docker network prune`、`docker volume prune`。
3. **密码只在首次初始化生效**；更换密码请 `down -RemoveVolumes` 后重建，或设置回原密码。
4. **数据生命周期**：`down` 默认保留数据卷；测试数据无备份价值；`down -RemoveVolumes` 会永久删除这 3 个测试卷。
5. **Windows PowerShell 5.1 兼容性**：脚本以 UTF-8 BOM 保存；若手工编辑导致 BOM 丢失，中文可能乱码甚至解析失败，
   可重新以 UTF-8 BOM 保存，或改用 `powershell.exe -NoProfile -ExecutionPolicy Bypass -File ...` 运行。
6. **镜像源**：镜像均带 `docker.m.daocloud.io/` 前缀；若某标签不存在，先用
   `docker pull docker.m.daocloud.io/victoriametrics/victoria-metrics:latest` 试拉，再通过 `-VmImage` 覆盖，
   或更新脚本默认值并同步本文档。
7. **端口自定义**：若用非默认端口启动，`status`/`verify` 会自动读取容器标签中的实际端口；
   `up` 对已存在容器只做启动/复用，不会重新映射端口——要换端口需先 `down`（可保留卷）再以新端口 `up`。
8. 验证命令只在 `micro-ops-test-*` 容器/卷上写入测试数据：临时库 `micromgr_envcheck` 会被删除；VM 样本
   `micro_ops_env_probe{source="kiri-test-env"}` 会保留在测试卷中（`down -RemoveVolumes` 可清除）。
9. `.env` 不在本方案中自动加载；密码通过当前 shell 的环境变量或默认测试值传入。
