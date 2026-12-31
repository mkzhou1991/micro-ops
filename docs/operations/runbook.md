# MicroOps 运维 Runbook

> 配套 [部署与运维指南](../deployment.md)。原则：先保留证据与恢复服务，再定位根因；不绕过审计、不删除/修改审计记录、不通过关闭校验“修复”。主机写操作只走控制台预览 → 确认 → Job → 审计；不存在的“后门命令”不要现场发明。

## 1. 主机离线 / 指标缺口

**判断**

- 控制台主机状态为 `offline`，但 Agent 进程可能仍在运行；`online/offline` 以**最近一次成功拉取**判定，默认超过 `MICROMGR_HEARTBEAT_TIMEOUT`（60s，可配 30–300s）未成功抓取即离线。
- 区分：Agent 进程未运行 / Tunnel 断开 / Agent 运行但抓取失败（看 `last_scrape_at`、`last_scrape_ok`、`last_scrape_error`）。

**处置**

1. 控制端：`docker compose --env-file .env -f deploy/docker-compose.yml logs --tail=200 micromgr`，检查 `agent gateway listening`、该主机 Tunnel/抓取失败日志；核对控制端磁盘/时间。
2. 被管主机（具有 root 权限的运维通过既有 SSH/堡垒机登录）：

```bash
systemctl status micromgr-agent.service micromgr-helper.service --no-pager
journalctl -u micromgr-agent.service -n 100 --no-pager
ip route get <控制端IP>              # 出站路由
# 测试到 Agent 网关的 TCP 连通性（示例用 bash /dev/tcp，或使用 nc）
timeout 5 bash -c '</dev/tcp/ops.example.com/8443' && echo tcp-ok || echo tcp-failed
```

3. 修复网络/防火墙（确认被管网段可访问控制端 8443、DNS 正确）、重启 `micromgr-agent`（必要时按顺序重启 `micromgr-helper` 再重启 agent）、校正时间（NTP）。
4. 不能恢复时在主机上不做破坏性操作；离线期间写动作会被拒绝且不排队，不要反复提交。恢复后观察下一采集周期从 `offline → online`；**缺口不会补点**。

**验收**：主机状态回到 `online`，自监控中该主机最近成功抓取时间更新；若仍 `pending` 转 §2。

## 2. Agent pending 未批准 / 登记失败

1. 控制台“主机接入”查看待批准列表；核对主机名、IP 与证书指纹，确认是预期主机后批准（写审计）。未能核对来源的主机应拒绝/吊销而非批准。
2. 未出现在 pending 列表：确认 Agent 确实拿到 Token 并登记成功（`systemctl status`，`/var/log/micromgr/agent-enroll.log`；日志含 `enrollment accepted; host is pending administrator approval`）。检查控制面日志是否 token invalid/expired/used。
3. 登记失败时在控制台生成新的一次性 Token，再用脚本补登记（`read -rsp` 读入 `MICROMGR_ENROLL_TOKEN`，`--binary-dir /usr/local/bin` 复用已装二进制；详见 [部署指南 §4.2](../deployment.md#42-推荐安装脚本)）。不要手工往 `agent.json` 写内容。
4. `CA fingerprint mismatch` 按 [部署指南 §7](../deployment.md#7-故障排查速查) 重新核对 CA URL 与指纹；不要关闭校验。

## 3. CPU / 内存 / 磁盘告警

**判断**：在告警详情确认真实指标与时间窗，查看主机指标与日志、进程/服务；不要只看单点峰值。

**处置**

1. 只读排查优先：主机指标、服务/容器只读列表、日志、进程视图（如对应能力已启用）；确认是业务增长、异常进程、日志膨胀还是磁盘 inode 耗尽。
2. 需要释放磁盘时：优先人工在主机上处理或使用已启用的受控清理（`safe_cleanup.preview` 先行，再执行；需 `allow_cleanup`、控制面能力、原因与确认）。不删除审计/备份/数据库数据目录，不删除不认识的目录。
3. 需要重启服务时：仅当控制面能力与 helper `allow_service_manage`/`allowed_units` 同时允许，且服务明确在范围内，按“预览 → 确认 → Job → 审计”执行；否则按现有变更流程人工处理。不自动重试、不绕开确认。
4. 磁盘即将写满时优先保护 PostgreSQL、VictoriaMetrics、`/var/lib/micromgr`（控制端主机）。控制端备份目录满会导致备份失败；VM 磁盘满会导致指标写入失败。

**验收**：告警恢复（或按流程 ack/静默并记录原因），磁盘/CPU 回落，指标与日志连续。

## 4. 备份失败 / 恢复演练失败

**判断**：在“备份/恢复演练”页或 `GET /api/v1/backups/{id}` 查看失败状态与脱敏错误；失败记录不会伪装为成功。常见原因：未提供口令、`pg_dump`/`pg_restore` 不可用、数据库连接失败、磁盘空间不足、备份/演练锁被占用（`backup_in_progress` / `drill_in_progress`）、备份口令错误或包损坏。

**处置**

1. 在容器内确认工具与连接：

```bash
docker compose --env-file .env -f deploy/docker-compose.yml exec micromgr sh -c 'command -v pg_dump; command -v pg_restore'
docker compose --env-file .env -f deploy/docker-compose.yml exec micromgr sh -c 'pg_isready -d "$MICROMGR_DATABASE_URL"'
df -h    # 宿主与备份挂载所在磁盘
```

   注意备份/演练在服务进程内使用 `MICROMGR_DATABASE_URL` 与 `PGPASSWORD` 连接，宿主机 `pg_isready` 需按 `.env` 的实际主机/端口执行。
2. 确认备份卷 `/var/backups/micromgr`（或 `MICROMGR_BACKUP_DIR`）可写且空间充足；等待正在执行的备份/演练结束后重试。
3. Web/API 触发时如未在请求体传口令，确认服务环境变量 `MICROMGR_BACKUP_PASSPHRASE` 已设置为正确口令。口令错误/忘记无法通过“修复包”解决；应使用已离线保存的口令并复测。
4. 备份成功后立即对同一备份执行一次 Web 演练并核对 `success` 与各步骤；若演练在临时库/验证步骤失败，保留失败记录与日志，修复后再做新建备份与演练。不要把演练失败当成通过。
5. 完整恢复到干净环境必须使用 `micromgrctl restore`（见 [部署指南 §3.4](../deployment.md#34-恢复演练与完整恢复)）：准备空目标库与新数据目录，命令失败即停止切换，不覆盖生产库/数据目录。

**验收**：新备份状态 `success`，演练 `success`（页面/steps 真实记录），或在隔离环境完成 `restore` 且审计链校验通过、可登录、历史数据可读。

## 5. 证书即将过期 / 已过期

**背景**：Agent 客户端证书有效期 90 天（见 `internal/pki`），当前协议**没有自动续签 RPC**；证书到期或吊销后由管理员发放新 Token 重新 `Enroll`。平台 CA 与服务端证书也需按有效期提前规划；CA 私钥/证书与主密钥在备份中，但恢复演练、轮换与保管仍需演练。

1. 在主机上只读查看 Agent 证书到期时间（需要 `python3` 与 `openssl`）：

```bash
sudo python3 - <<'PY'
import json, subprocess
st = json.load(open('/var/lib/micromgr-agent/agent.json'))
cert = st['client_cert_pem'].encode()
p = subprocess.run(['openssl','x509','-noout','-subject','-enddate'], input=cert, capture_output=True, check=True)
print(p.stdout.decode())
print('host_id:', st['host_id'], 'server:', st['server'])
PY
```

2. 到期前在控制台为准备续期的主机生成新的一次性 Token；按同一主机的换证流程操作（通常登记会生成新的待批准主机记录，随后批准并在控制台处理旧记录/吊销，以实际控制台提示为准）。
3. 主机侧仅清除旧身份并重新登记：

```bash
sudo systemctl stop micromgr-agent.service
sudo mv /var/lib/micromgr-agent/agent.json /var/lib/micromgr-agent/agent.json.old-$(date +%s)
sudo chmod 600 /var/lib/micromgr-agent/agent.json.old-*
# 使用新的 Token 通过安装脚本（环境变量方式）或手工命令重新登记；成功后
sudo systemctl enable --now micromgr-agent.service
```

   `agent.json.old-*` 含旧私钥，确认新身份正常后仅留受控备份或安全删除（`shred`/受控介质销毁），不要随手复制到其他主机。
4. 若是**平台 CA 更换**（非单机到期）：所有主机都必须用新 CA 指纹重新登记，旧 Agent 不会自动信任新 CA；这是全量变更，需提前演练与分批窗口。
5. 若 Agent 因证书过期无法连接，登记/重新登记仍通过 `Enrollment.Enroll` 使用新 Token 完成，不依赖旧客户端证书。

**验收**：新证书 `notAfter` 覆盖下一周期，主机成功登记并经批准后 `online`，旧证书在控制台吊销/不再可用。

## 6. Agent 重装 / 主机迁移

**场景 A：仅重装二进制/单元，沿用主机身份（同一控制端、CA、证书仍有效）**

1. 保留 `/var/lib/micromgr-agent/agent.json`（`micromgr:micromgr 0600`）与 `/etc/micromgr/policy.json`；不要更换 `agent_uid` 与 Agent 用户。
2. 先停服务再替换二进制，避免半写状态：`systemctl stop micromgr-agent micromgr-helper`；安装匹配版本（校验 SHA-256）；可重新运行安装脚本并传 `--binary-dir <新二进制目录>`（脚本检测到有效状态会跳过登记并重启服务）。
3. 核对 `/etc/micromgr/agent.env`、策略与单元，`systemctl daemon-reload`、`systemctl restart micromgr-helper` 后 `systemctl restart micromgr-agent`。控制台不需要重新批准，状态应在后续抓取后回到 `online`。

**场景 B：换机/重装系统/需新身份**

1. 在控制台撤销或删除旧主机（吊销后其证书不可再建 Tunnel；写审计），记录旧 host_id 以便审计关联。
2. 新机按 [部署指南 §4](../deployment.md#4-被管主机agent--helper) 全新安装；生成新的一次性 Token 完成登记并核对指纹后批准。
3. 若旧机仍存活，先停用并卸载其 Agent（`uninstall-agent.sh`），避免两台主机争用同一身份/产生误导性指标。

**验收**：新机 `systemctl is-active` 正常，控制台为预期主机（场景 A 同 host_id；场景 B 为新 host_id 且旧主机为 revoked/已删除），指标恢复。

## 7. 审计链校验失败

审计是 tamper-evident（可发现篡改）而非单机 root 不可篡改的承诺。校验失败可能是真实篡改、数据库损坏、恢复/迁移不完整或时钟/数据异常，**不得尝试修改审计表、删除失败记录、重建链或绕过审计。**

1. **保留现场**：记录发现时间、操作人、页面/接口返回的首个不一致 `seq`/消息（以实际响应为准）、控制端与数据库状态；对数据库做只读快照/备份当前状态（不要覆盖现有备份）。
2. 触发/记录校验：Web 审计页链校验；或已登录管理员会话调用 `POST /api/v1/audit/verify`（cookie + CSRF，按现有 API 约定；不要用脚本绕过鉴权）。`GET /api/v1/audit/anchors` 查看本地锚点，`POST /api/v1/audit/anchors` 可在调查后生成新锚点但不会“修复”历史；不要用它掩盖问题。
3. **控制爆炸半径**：若怀疑控制面/数据库被入侵，按事件响应流程隔离控制端（阻断管理入口、保留内存/日志证据、限制出网），由安全负责人决定是否停用写入口、关闭主机写能力或停止服务；监控与告警可保持运行。当前代码中未检出全局 Kill Switch 接口，涉及停写/停服的操作以实际版本能力与应急流程为准，并记录决策。不要删除数据库或清空审计。
4. 对照最近一次已校验的备份与审计锚点：在隔离环境按 [部署指南 §3.4](../deployment.md#34-恢复演练与完整恢复) 用 `micromgrctl restore` 恢复上一个可信备份；恢复输出会打印 `Audit chain: valid=... checked=... head_seq=...`，只有链校验通过且业务数据核对无误后，才可按变更流程评估切换，并在事故记录中保留原始链失败证据。
5. 无法定位/修复时保持只读或停机调查，升级给安全负责人与项目负责人；不要将“校验失败但服务还能跑”当作已恢复。

**验收**：完成事件记录与根因定位；若切换恢复环境，新环境审计校验通过、登录与历史数据核对正常，原失败数据库/日志封存备查。
