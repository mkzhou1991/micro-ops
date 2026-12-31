# Phase 0 验证证据（commit 73e4495）

- 日期：2026-12-31（Asia/Shanghai）
- 环境：Windows 本机控制端（Go 1.27.4 amd64）+ kiri 测试依赖（PostgreSQL 16.16、VictoriaMetrics v1.111.0）
- 说明：本目录记录真实产品链路的开发阶段冒烟结果，不包含任何口令、TOTP secret、私钥、会话 Cookie 或 Token 原文。运行数据位于仓库外/`.tmp`（不入 Git）。

## 已验证的真实链路

1. **数据库迁移与启动**：`micromgr` 启动后自动执行 `internal/store/migrations/0001_init.sql`；`/healthz` 返回 200；`/readyz` 验证数据库与 VictoriaMetrics 连通。
2. **首次启动与强制 TOTP**：`POST /api/v1/setup/init` 使用 `MICROMGR_SETUP_TOKEN` 创建管理员（Argon2id 哈希）；返回一次性 TOTP secret 与 challenge；`POST /api/v1/auth/2fa/verify` 验证 RFC 6238 验证码后启用 TOTP、生成 10 个恢复码并建立 HttpOnly 会话 Cookie；`GET /api/v1/me` 返回管理员身份、权限与 CSRF Token。
3. **Agent 主动注册**：管理员 `POST /api/v1/enrollment-tokens` 创建一次性注册 Token；Agent 使用自身生成的 ECDSA 密钥与 CSR 调用 `Enrollment.Enroll`，控制端签发 90 天客户端证书并创建 `pending` 主机；Agent 在批准前收到 `PermissionDenied(host_pending)`，不建立可抓取 Tunnel。
4. **批准与在线状态**：管理员 `POST /api/v1/hosts/{id}/approve` 后主机转为 `offline`；Agent 重连 Tunnel，收到 `Welcome(scrape_interval_seconds=5)`；控制端主动发出 `ScrapeRequest`，Agent 返回 Prometheus text，服务端解析后注入 `host_id/host_name/instance` 并写入 VictoriaMetrics 与 `config.host_metrics_latest`；成功后主机转 `online`。
   - 实测：`scrape_ok=true`、`status=online`、`scrape_status=connected`，`cpu_percent=1`、`memory_percent≈19.7`、`disk_percent=12.5`（Windows 本机 Agent 的可移植采集器，Linux `/proc` 采集器另行在 helper 验收中验证）。
   - VictoriaMetrics `/api/v1/series?match[]=micromgr_cpu_usage_percent` 返回带 `host_id`/`host_name` 的序列；`query_range` 可读回样本。
5. **审计 hash-chain**：`internal/audit` 重算全部事件通过（`valid=true`，`checked=5`：`SETUP_INIT`、`AUTH_LOGIN_SUCCESS`、`ENROLLMENT_TOKEN_CREATED`、`HOST_ENROLLED`、`HOST_APPROVED`）；直接 `UPDATE audit.audit_events` 被数据库触发器拒绝：`ERROR: audit events are append-only`。
6. **认证/CSRF 负向**：
   - 未认证 `GET /api/v1/hosts` → 401；
   - 携带会话 Cookie 但无 CSRF 头的 `POST /api/v1/enrollment-tokens` → 403 `csrf.invalid`；
   - 伪造 Bearer Token → 401。

## 自动化单元测试（本次提交）

```text
go test ./internal/...   # Phase 0 核心包
ok internal/audit
ok internal/auth
ok internal/helper
ok internal/metrics
ok internal/netguard
ok internal/pki
```

覆盖：Argon2id/TOTP RFC 6238 用例、RBAC 与 Token scope 白名单、审计参数递归脱敏与链式哈希（JSON 规范化、前序哈希敏感）、证书签发/重载/客户端 EKU 校验、Prometheus 文本解析与标签注入过滤、SSRF 分类与显式允许列表、helper 白名单与默认拒绝策略。

## 已知边界（后续阶段关闭）

- 本次验证在 Windows 本机直接运行控制端与 agent；Linux agent/helper 的 `/proc` 采集、`SO_PEERCRED`、systemd/容器动作、进程信号与 nftables 将在 M1/M2b 的 kiri Linux 容器/虚机验收中提供真实证据，不以本次结果替代。
- 未做 120/300 台小时级压测；`micromgr-simagent` 已加入仓库用于后续负载/规模测试（测试工具，不属于生产数据路径）。
- 当前 02/01/04/05 与 ADR-020 已同步拉取语义；断线不补发为已确认口径。
