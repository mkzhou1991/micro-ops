# v1.0 Prometheus 备份 / 恢复演练证据（10.0.10.31）

测试环境为 `10.0.10.31` 上的独立 v1.0.0 栈（`micro-ops-v1-postgres`、`micro-ops-v1-prometheus` v3.5.0、`micro-ops-v1-server` 1.0.0、SQLite 无、`prometheus-data` 绑定在 `/data/micro-ops/v1/prometheus`）。Prometheus 以默认 nobody(65534:65534) 运行，启用 `--web.enable-admin-api`、`--web.enable-remote-write-receiver`、`--storage.tsdb.retention.time=400d`。

## 1. 平台备份（最终 1.0.0 版本）

`POST /api/v1/backups/run` 使用测试口令（不在仓库/本文中）生成加密备份：

| 字段 | 值 |
|---|---|
| 备份 ID | `bk_88ee91586e08188c3d501bf5` |
| 状态 | `success` |
| 密文大小 | `2,303,697` 字节 |
| 加密 | `true`（AES-GCM `.mobk`） |
| 应用版本 | `1.0.0` |
| 指标后端 | `prometheus` |
| 快照名 | `20270101T033432Z-44696202d9960f5b` |
| 快照归档格式 | `tsdb-snapshot-tar.gz`（归档成员 `vm/export.native`） |
| 快照归档大小 | `2,186,890` 字节 |
| 归档内容 | PostgreSQL dump、TSDB 快照（12 个 TSDB blocks + chunks_head + WAL）、CA 证书/私钥、主密钥、配置摘要 |

说明：备份是同步完成的（含 Prometheus admin snapshot API 调用、快照目录 tar.gz 流式打包、pg_dump 与加密）；Prometheus 快照目录位于数据卷 `snapshots/<name>`，控制面只读挂载、不自动清理，测试环境中保留供演练/恢复使用。

## 2. Web 恢复演练（`POST /api/v1/backups/{id}/drill`）

演练 ID：`rd_3ac926350027db808d486f91`，状态 `success`，耗时约 1.6 秒。所有步骤 passed：

1. `backup_decrypt` — 密文 2,303,697 字节解密成功
2. `archive_verify` — manifest 校验并解包 6 个文件到隔离临时目录
3. `pg_restore_available` — pg_restore 可用
4. `temp_database_create` — 创建隔离临时数据库
5. `pg_restore` — 恢复 PostgreSQL dump
6. `core_tables` — 关键表存在（users=6, hosts=1, agent_certs=1, jobs=5, audit_events=219, schema_migrations=7）
7. `audit_chain` — 审计 hash-chain 校验通过（checked=219）
8. `master_key_and_ciphertext` — 使用恢复的主密钥成功解密历史 TOTP 密文
9. `ca_and_agent_certs` — CA 证书解析/自签名验证及 agent 证书指纹核对通过
10. `vm_export` — `vm/export.native` 为 Prometheus TSDB 快照归档，大小 2,186,890 字节且校验和与 manifest 一致
11. `cleanup` — 清理临时数据库与临时目录

## 3. `micromgrctl` 异机恢复（最终 1.0.0 CLI）

命令（测试环境执行；口令通过参数传入未落盘，生产建议 `env:`）：

```text
micromgrctl restore --backup /backups/backup_20270101T033432Z_bk_88ee91586e08188c3d501bf5.mobk \
  --passphrase <test-passphrase> \
  --database-url postgres://micromgr:***@postgres:5432/micromgr_restore_final?sslmode=disable \
  --data-dir /restore-data --prometheus-dir /prom-restore --yes
```

目标为隔离空数据库 `micromgr_restore_final` 与全新空目录 `/data/micro-ops/v1/prom-restore-final`。输出 12 步全部 passed：

- `backup_decrypt`：2,303,697 字节密文解密成功
- `archive_verify`：manifest 校验、解包 6 个文件
- `target_database_empty`：空库校验通过
- `pg_restore_available`
- `database_restore`：成功恢复
- `core_tables`：users=6 hosts=1 agent_certs=1 jobs=5 audit_events=219 schema_migrations=7
- `audit_chain`：valid=true checked=219 head_seq=219
- `master_key_and_ciphertext`：历史 TOTP 密文可解密
- `ca_and_agent_certs`：CA 自签名与证书指纹核对通过
- `data_files`：写入 0600 的新数据目录（pki/ca.crt、pki/ca.key、keys/master.key）
- `vm_import`（兼容步骤名）：将 Prometheus TSDB 快照归档（2,186,890 字节）解包到新目录；`VMImport=prometheus_extracted`
- `cleanup`

解包后目录归属自动调整为 `nfsnobody:nfsnobody 755`（UID/GID 65534，可通过 `--prometheus-uid/--prometheus-gid` 覆盖），`blocks_extracted=12`。

> 交付前修复的缺陷：最初 `micromgrctl` 以 root 解包并保留 `0600/0700` 权限，导致官方 Prometheus 镜像（nobody）启动时报 `open /prometheus/queries.active: permission denied` 并退出。已在 `restore` 步骤增加归属调整并重新验证。

## 4. 恢复后的 Prometheus 启动与历史数据查询

使用全新的 `prom-restore-final` 目录启动一个独立 Prometheus 3.5.0 实例（127.0.0.1:19091，默认 nobody 用户）：

```text
--storage.tsdb.path=/prometheus --storage.tsdb.retention.time=400d --query.timeout=30s
```

结果：

- `/-/healthy` 返回 `Prometheus Server is Healthy.`
- 启动后查询约 90 天前的 30 分钟窗口（`start=1791003600 end=1791014400 step=300`，`query=micromgr_cpu_usage_percent{host_id!=""}`）：返回 **37 个点**，首点 `[1791003600, 66.5425]`，末点 `[1791014400, 59.214]`。
- 查询 90 天全窗口（`start=1790997000 end=1798773000 step=21600`）：返回 **360 个点**，首点 `[1790997000, 63.2054]`，末点 `[1798751400, 25.6762]`。
- 查询后恢复目录仍有 12 个 blocks（未丢失历史）。

**重要运维提示**：恢复后的 Prometheus 必须按原保留策略启动（如 `--storage.tsdb.retention.time=400d`）；若使用默认 15 天保留启动，Prometheus 会在启动后立即删除超过 15 天的旧 blocks，造成历史数据看似“丢失”。这是 Prometheus 的 retention 行为，不是快照不完整（实测恢复目录解包后立即检查为 12 blocks，包含 2026-10-02 至 2027-01-01 数据；用默认保留启动时 4 个最旧 blocks 被删除，之后按 400d 保留重新测试完整通过）。
