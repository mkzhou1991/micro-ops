# M1 真实 Linux 控制端 + Agent + Helper 容器集成证据

- 日期：2026-12-31（Asia/Shanghai）
- 环境：kiri（Linux x86_64）内使用缓存镜像 `docker.m.daocloud.io/library/postgres:16-alpine`（PostgreSQL 16.16）、`docker.m.daocloud.io/library/alpine:3.20`、`docker.m.daocloud.io/victoriametrics/victoria-metrics:v1.111.0`；数据库为独立测试库 `micromgr_container`。
- 组件：Linux 控制端 `bin/micromgr-server-linux`、真实 `bin/micromgr-agent-linux`（非模拟）、真实 `bin/micromgr-helper-linux`（UDS + SO_PEERCRED，root 容器内测试策略 `agent_uid=0`）。
- 证据均为真实运行输出摘要；未记录口令、Token 原文、私钥、会话 Cookie 或终端完整输入输出。运行容器/数据库在验收后清理。

## 1. Agent 主动注册、批准与服务端拉取

1. 控制端容器启动并自动迁移 `config/jobs/audit/ai` schema；在 Windows 侧通过 `scripts/dev-session.py` 完成首次管理员创建与 TOTP 绑定。
2. 通过 `POST /api/v1/enrollment-tokens` 创建 5 次可用 Token（prefix `enroll_29569ac`）；Agent 容器（无入站端口）主动 `Enroll` 后状态 `pending`，日志显示等待管理员批准。
3. 管理员调用批准接口后，Agent 通过 mTLS Tunnel 重连；控制端主动 `ScrapeRequest`，Agent 返回真实 `/proc`、`statfs`、`/proc/net/dev` 等采集结果：
   - `host after scrape 200 online True cpu 0.5208 mem 6.6052 disk 5.6982`
   - `GET /hosts/{id}/processes?sort=mem&limit=10` 返回 `count=2, stale=False`，条目为 `(1, micromgr-agent-, protected=True)`、`(4, micromgr-helper, protected=True)`，来自 helper 真实读取 `/proc`。

## 2. Helper 能力与真实网络/端口采集

- 在 Alpine 测试容器（无 systemd、无 docker socket、无 journalctl）中：
  - `GET /hosts/{id}/services` → 200 `{available:false,message:"systemctl not found"}`（不伪造服务状态）；
  - `GET /hosts/{id}/containers` → 200 `{available:false,message:"docker socket not found..."}`；
  - `GET /hosts/{id}/logs` → 503 `logs_unavailable`（`journalctl not found on this host`）；
  - 启动 `nc -l -p 18080`/`18081` 后，helper `network.ports` 真实读取 `/proc/net*`，控制端轮询得到 `pt_dcc739...`（tcp/18080, nc, pid 23, exposed=true）与 `pt_ac8c2e...`（tcp/18081）；UDP 127.0.0.11:53 也正确标为非暴露。

## 3. 加密备份 + 真实隔离恢复演练（全部步骤通过）

- `POST /api/v1/backups/run` → 201：
  - `id=bk_d36d365e646c55170b0913cc`，`encrypted=true`；
  - 包含真实 `pg_dump -Fc` 数据库 dump、VictoriaMetrics `/api/v1/export/native`、CA 证书/私钥、主密钥、审计锚点与 manifest；
  - 备份文件（MOBK1）使用 Argon2id 派生密钥 + AES-256-GCM 加密，0600 权限。
- `POST /api/v1/backups/{id}/drill` → 201 `success`，步骤：
  `backup_decrypt: passed` → `archive_verify: passed`（6 files）→ `pg_restore_available: passed` → `temp_database_create: passed`（`micromgr_restore_*`）→ `pg_restore: passed` → `core_tables: passed`（users=1, hosts=1, agent_certs=1, schema_migrations>0 等）→ `audit_chain: passed`（checked=6, head_seq=6）→ `master_key_and_ciphertext: passed`（用恢复的主密钥成功解密历史 TOTP 密文）→ `ca_and_agent_certs: passed`（CA 自签名校验 + 1 条 agent 证书指纹与主机一致；DB 不存叶证书 PEM，无法离线重验）→ `vm_export: passed`（409239 字节，校验和与 manifest 一致）→ `cleanup: passed`（临时库/目录已清理）。
- 真实 VM 导入由 `cmd/micromgrctl restore --backup ... --passphrase env:... --database-url <空库> --data-dir <新目录> [--vm-url ...] --yes` 提供；Web 演练不向生产 VM 导入。

## 4. Web SSH 受控终端（真实 PTY + 录像）

- `POST /api/v1/hosts/{id}/terminal`（`os_user=root`、原因、100×30）→ 201，返回 `session_id` 与 `ws_url=/api/v1/terminal/{id}/ws`。
- Node `ws` 客户端携带会话 Cookie + 同源 Origin 建立 WebSocket：
  - 收到 `{"type":"ready"}` 与 PTY 输出；
  - 发送 resize 与 `{"type":"input","data":"echo MICROOPS_PTY_OK; whoami; id\n"}`；
  - 输出包含 `MICROOPS_PTY_OK`、`root`、`uid=0(root) ...`，验证真实 helper PTY、Agent 桥接、WebSocket 升级（`statusRecorder.Hijack`）与交互。
- 会话结束后：`status=closed`、`bytes=292`、`recording_available=true`；`GET /api/v1/audit/terminal-sessions/{id}/recording` 成功解密返回 10 个事件；`GET /api/v1/audit/terminal-sessions` 列出会话并显示 `actor_name=admin`、`encrypted=true`。
- 重启容器控制端后，遗留 active 会话被对账标记 `failed`、`error=server_restart`，不显示为可用。

## 5. 端口 ACL（nftables 专用表真实应用）

- 在测试 Agent 容器安装 `nftables 1.0.9-r2` 并以 `--cap-add NET_ADMIN` 启动；策略为测试用途（root agent/helper，`agent_uid=0`）。生产策略/安装脚本使用独立的非 root `micromgr` 用户。
- 先为 web 主机启用 `port.acl` 能力，然后：
  1. tcp/18080 预览 `allowlist`（组 `acl_office` 10.20.0.0/16）→ 提交 → Job **success**；
  2. tcp/18081 预览 `denylist`（组 `acl_partner` 203.0.113.0/24）→ 提交 → Job **success**；
  3. 两次策略各自 `GET /ports/{id}/acl` 返回对应 `mode/allow_group_ids/deny_group_ids/effective`，版本为 1；Job 结果与 `port_acl_revisions` 写入成功。
- helper 原子重建后的 `nft list table inet micromgr_port_acl` 实际内容：

```text
table inet micromgr_port_acl {
	chain ports {
		type filter hook input priority filter - 10; policy accept;
		iifname "lo" return
		tcp dport 18080 ip saddr != 10.20.0.0/16 drop
		tcp dport 18080 meta nfproto ipv6 drop
		tcp dport 18081 ip saddr 203.0.113.0/24 drop
	}
}
```

- 观察：第二次应用后第一条端口规则仍在（完整 entries 合并），仅写入专用表；没有非回环 accept 规则；白名单缺少 IPv6 来源时整类 IPv6 drop；回环为 `return`，链默认 `policy accept` 让未命中流量继续走主机现有防火墙。未修改其他 nft 表或服务绑定。
- 失败路径同样验证：模拟器不执行宿主动作时 `port.acl.apply` Job 失败 `helper_unavailable`，策略保持 `open`、版本 0。

## 6. 动态安全回归

- TOTP：同一 challenge 二次验证 → 401（challenge consumed）；新 challenge 复用同一 30 秒时间步验证码 → 401 `验证码已使用，请等待下一个动态验证码后重试`。
- 给管理员创建只读 scope Token（`alerts:read`）：
  - `GET /api/v1/me` 返回 `permissions: ["alerts.read"]`（不含 `*`）；
  - `GET /api/v1/hosts` → 403；`GET /api/v1/alerts` → 200；
  - `POST /api/v1/jobs/{id}/cancel` → 403（API Token 不能取消任务）。

## 7. 限制（诚实声明）

- 本环境无 systemd/Docker socket，因此没有在真机 systemd 下执行服务重启/容器动作、真实 nftables 之外的防火墙策略或 systemd unit 安装；相关 helper 方法已验证“明确报错、不伪造成功”，部署脚本与 unit 已通过 `bash -n`/结构检查，仍需一次性 Linux VM 做完整 systemd 实机演练。
- 容器内真实 ACL 验证仅在隔离测试容器内进行（Alpine + nftables 1.0.9 + NET_ADMIN）；未在目标 Ubuntu/Debian/Rocky 物理机做发行版矩阵验证。
- 备份演练未向独立新 VM 导入 VictoriaMetrics native 数据；仅验证导出文件非空/校验和/manifest，实际导入由 `micromgrctl` 的 `--vm-url` 路径完成（需在验收环境执行一次完整新环境恢复）。
- Web SSH 在测试容器以 root 会话验证 PTY/录像/审计；非 root 用户切换与 systemd 沙箱等行为依赖 Linux 实机部署验收。
