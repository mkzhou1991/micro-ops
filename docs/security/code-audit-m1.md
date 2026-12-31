# MicroOps M1 安全与代码审计报告（红队视角，只读静态审计）

| 项目 | 内容 |
|---|---|
| 审计日期 | 2026-12-31 |
| 仓库基线 | `main` @ `73e449506e38e99b3fbe007364e92349a27551ba`，**工作区含大量未提交修改/新增模块（含本报告引用的新模块）**；以工作区实际代码为准 |
| 依据 | `docs/security/security-checklist.md`、`docs/02-技术实现方案.md`、`docs/adr/ADR-020-agent-pull.md` 与任务红线 |
| 方式 | 本地静态代码阅读 + 定向 grep + `go vet`/`gofmt`/只读单测；未运行数据库、未做外网请求、未做动态渗透与浏览器 E2E |
| 约束 | 仅新增本报告；未改代码、未改其它文档、未 commit |

## 1. 范围与覆盖声明

**已逐段阅读/重点审计**：`internal/auth`、`internal/api`、`internal/audit`、`internal/secure`、`internal/pki`、`internal/netguard`、`internal/agentproxy`、`internal/agent`、`internal/helper`、`internal/actions`（registry/preview/worker/jobs/service/hub）、`internal/iam`（users/tokens/audit）、`internal/probes`、`internal/processes`、`internal/threats`、`internal/alerts`（engine/channel_config/worker/handlers 关键路径）、`internal/terminal`（路由、WS、创建、录像）、`internal/dashboard`（路由与 system/scope 路径）、`web/src` 认证/渲染/危险操作关键文件与 `web/dist` 产物扫描。

**仅抽查（未逐行覆盖，结论不保证完备）**：`internal/ai`（约 7.6k 行，核查了工具注册表、Provider SSRF、会话归属、settings 路由；**未审计** evals 细节、prompt-injection 全量用例）、`internal/network`（约 4.2k 行，核查了路由/写边界/主机范围）、`internal/backup`（约 3k 行，核查了路由、口令处理、pg 工具调用、加密实现抽查）、`internal/terminal`（录像加密与生命周期抽查）。

**未覆盖**：`docs/demo`、`scripts`、CI 配置、依赖漏洞扫描（`govulncheck`/npm audit 未运行）、数据库实机权限与触发器、真实 Agent/helper 主机运行行为、性能/DoS 压测、备份恢复演练、`web/src` 全部页面的业务逻辑。

**基线检查结果**：`go vet ./...` **无输出（通过）**；`gofmt -l` 仅 `internal/netguard/netguard.go`（格式问题，另有被忽略的 `.tmp/verify_audit.go`）；`go test ./internal/auth ./internal/netguard ./internal/audit ./internal/pki ./internal/helper ./internal/actions` 全部 `ok`（只读单测，未触库）；`web/dist` 仅 3 个文件，未见第三方 CDN/外链脚本或硬编码密钥（命中的 `http://www.w3.org/...`、`https://api.example.com/healthz`、`https://llm.internal.example/v1`、reactjs 报错文档 URL 为规范/占位/文档字符串）。

## 2. 结论摘要

未发现可直接未认证 RCE 的 Critical 缺陷；但存在 **6 项 High（其中多项对应清单 P0）**：管理员只读 API Token 可借 `Role=="admin"` 直接判断越权取消任意任务/读取任意终端录像；`scope_groups` 为空被当作全局主机范围（非管理员可因此获得全部主机）；TOTP 第二步无尝试限速且同一验证码可在窗口内重放；首启 setup token 明文写日志且初始化存在并发竞态；应用 DB 角色对审计表无权限隔离、无 TRUNCATE 防护；helper 的 SO_PEERCRED 允许 UID 0。**按现行 Gate 规则（P0 零容忍），H-01～H-06 修复前不建议 push/阶段验收。**

## 3. 发现列表

### Critical
无已确认的 Critical 级发现（未做动态渗透，不等于不存在）。

### High

**H-01 [已确认｜阻断] 管理员只读 API Token 借 `p.Role=="admin"` 绕过 scope/所有者校验**
- 位置：`internal/actions/jobs.go:176`、`:380`、`:402`；`internal/actions/service.go:84`；`internal/actions/hub.go:67`；`internal/terminal/terminal.go:1112`（路由 `:69-70`）；`internal/api/auth.go:407-408`。
- 问题：`/api/v1/jobs/{id}/cancel` 仅要求 `actions.read`，而 `jobVisibleTo`/取消所有者判断使用 `p.Role=="admin"`，未区分 `AuthType=="token"`；`audit.read` 的 Token 还可命中 `GET /terminal/{id}/recording` 的 `p.Role != "admin" && ownerID != p.UserID` 判断。`/me` 对 admin Token 也返回 `permissions:["*"]`，前端会误显示全部能力。
- 影响：管理员签发的 `actions:read` 只读 Token 可对**任意用户**的任务执行取消（写操作）；`audit:read` Token 可读取/解密任意用户的终端录像（敏感主机会话内容），违反 AUTH-06/RBAC-04/SESS-05“Token 有效权限 = scope ∩ 角色 ∩ 范围”。
- 证据/复现思路：`TokenScopes["actions:read"]=actions.read`，`IntersectTokenPermissions("admin",["actions:read"])={actions.read}`；携该 Bearer 调 `POST /api/v1/jobs/{job_id}/cancel`（job 为他人创建）→ `Require(actions.read)` 通过 → `jobVisibleTo` 因 `Role=="admin"` 返回 true → 所有者判断 `p.Role != "admin"` 为 false → 取消成功并写 `JOB_CANCELLED` 审计。
- 修复：所有对象级/写操作判断改为基于 `AuthType` 与 `Can()` 的统一授权（如 `p.IsInteractiveAdmin()` 或 `authz.Allow(p, perm, target)`）；`/me` 按 `p.AuthType` 输出有效权限（Token 仅返回 scope∩角色）；取消任务需 `actions.execute.l2`（或新写权限），Token 永不可取消。

**H-02 [已确认｜阻断] 空 `scope_groups` 等价全局主机范围（默认不拒绝）**
- 位置：`internal/auth/context.go:45-46`；`internal/iam/users.go:109-146`（空数组合法且不校验存在性）；`internal/api/hosts.go:89-98`、`:128-134`。
- 问题：`HasGlobalScope()` 返回 `Role=="admin" || len(ScopeGroups)==0`。创建/修改 operator、viewer 时 `scope_groups: []` 可通过校验，随后所有主机查询/动作/终端/进程/威胁/告警范围过滤被跳过。
- 影响：管理员若按“空=无主机权限”直觉建号，实际授予**全部主机的读取范围**（operator 还叠加写动作权限）；违反 RBAC-02/03 默认拒绝与查询层范围过滤。
- 证据/复现思路：`POST /api/v1/users {role:"viewer",scope_groups:[]}` 成功 → 该用户 `GET /api/v1/hosts` 返回全部主机；`hasQueryFilter` 为 false。
- 修复：明确二选一并在 API/DB 层强制：非管理员必须有 ≥1 个 scope group（空=拒绝）；或引入显式 `all_hosts` 标志（仅管理员可设）并让空集恒为拒绝。所有 `HasGlobalScope()` 调用点同步改为显式字段。

**H-03 [已确认｜阻断] TOTP 第二步可无限尝试且同码可重放**
- 位置：`internal/api/auth.go:299-303`（失败不删除 challenge、无计数/锁定）；`:217-221`（限速只在密码步骤、内存态、key=username|IP）；`internal/auth/totp.go:44-56`（无已用时间步记录）。
- 问题：拿到合法密码后创建的 `challenge` 在 5 分钟有效期内对 `/auth/2fa/verify` 的 TOTP 错误**不设尝试上限**；`VerifyTOTP` 接受 ±1 步且不记录已用步长，同一 6 位码在 90 秒窗口内可重复使用；无按 IP 滑动窗口限速，进程重启清零。
- 影响：AUTH-02/03 P0 要求未满足；对已窃取密码的攻击者可在线爆破 TOTP；成功码重放/并发验证可重复建会话（此外验证成功时 DELETE challenge 未 `FOR UPDATE`，竞态可能创建多个会话）。
- 证据/复现思路：密码登录获取 challenge → 循环提交错误 code 无 429/401 之外的阻断，challenge 仍有效；用当前 code 成功后再用同 code 再次验证成功（同一 challenge 若未被竞态删除前）或在新 challenge 上重放同一 30s 码成功。
- 修复：`/auth/2fa/verify` 增加按 challenge+IP+用户的失败计数/锁定并审计；校验失败超阈值即删除 challenge；记录 `users.totp_last_step`（或 `totp_used_steps`）并拒绝 ≤ 已用步的 code；验证成功用 `SELECT ... FOR UPDATE`/条件 DELETE 原子消费 challenge；所有限速器持久化或至少共享存储（PG 表）。

**H-04 [已确认｜阻断] 首启 setup token 明文写入进程日志 + 192-bit 低于基线 + 初始化并发竞态**
- 位置：`internal/api/server.go:58-69`（`log.Warn("first-run setup token generated...", "setup_token", s.setupToken)`）；`internal/api/auth.go:129`（`secure.RandomToken(24)`，192 bit）；`:139-161`（事务内 `SELECT count(*) FROM config.users` 后 INSERT，无锁/无 SERIALIZABLE）。
- 影响：明文 bootstrap token 进入 stderr/journald，任何可读日志者可在首次初始化窗口接管管理员；两个并发 `/setup/init` 都可读到 count=0 并各建一个 admin（并发竞态），使“首个管理员唯一”和 token 一次性失效；AUTH-01/05。
- 证据/复现思路：首次启动观察日志出现 `setup_...`；并发两个 `POST /api/v1/setup/init`（不同 username）均返回 201 时即复现。
- 修复：首启 token 仅输出到受控 TTY/一次性文件（0600）或强制由 `MICROMGR_SETUP_TOKEN` 注入，禁止写日志；使用 32 字节随机（≥256 bit）；`/setup/init` 事务开头 `pg_advisory_xact_lock` + 条件 `INSERT ... WHERE NOT EXISTS (SELECT 1 FROM config.users)` 或唯一约束保证仅一次成功，完成后清除/禁用 setup token。

**H-05 [已确认｜阻断] 审计表与业务表同角色同库，缺少 AUD-01 要求的权限隔离与 TRUNCATE 防护**
- 位置：`internal/store/migrations/0001_init.sql:592-628`（仅 `BEFORE UPDATE OR DELETE` 行触发器，无 TRUNCATE/DDL 防护）；`internal/store/store.go:23-114`（应用连接池既跑迁移又跑业务，迁移中未创建/切换 `micromgr_app`/`micromgr_migrator` 角色或 GRANT/REVOKE）。
- 影响：运行期应用 DB 凭据即表 owner，可 `TRUNCATE audit.audit_events`、`ALTER TABLE ... DISABLE TRIGGER`、`DROP TRIGGER`，行触发器无法发现/阻止；SQL 注入或应用凭据泄露可抹除审计痕迹。AUD-01 为 P0。
- 证据/复现思路：以应用 DSN 连接执行 `TRUNCATE audit.audit_events;` 成功（owner 权限）。代码中无 `CREATE ROLE`/`GRANT`/`REVOKE`（全仓 grep 无命中）。
- 修复：迁移创建独立角色与最小权限（`micromgr_app` 对 audit 仅 INSERT/SELECT，其它表按需 DML；`micromgr_migrator` 仅迁移期使用并单独 DSN）；增加 `BEFORE TRUNCATE` 触发器或事件触发器拒绝 DDL/TRUNCATE；应用运行使用低权限账号；将触发器/角色纳入启动自检。

**H-06 [已确认｜阻断（清单 P0，实际权限低于 root）] helper SO_PEERCRED 允许 UID 0，无论 policy.AgentUID**
- 位置：`internal/helper/server.go:75-84`（`if uid != 0 && uid != s.policy.AgentUID`）；`internal/helper/policy.go:28-35`（`AgentUID` 默认 0，缺省 policy 文件不报错）。
- 影响：任何本机 root 进程（含容器化共享 PID/user namespace 场景）可绕过 `agent_uid` 限制直接调用 helper 全部白名单方法；若主机存在以 root 运行但能力受限/被入侵的服务，可获得 helper 的 systemd/docker/nft/终端能力；与清单 AGENT-15“调用方 UID == micromgr”和最小权限不符。
- 证据/复现思路：以 uid 0 连接 `/run/micromgr/helper.sock` 发 `service.restart`（policy allow 时）→ `authorizedPeer` 通过；以非 0 且非 AgentUID 连接被拒。
- 修复：严格 `uid == policy.AgentUID`（且启动时强制 `AgentUID != 0`、policy 必须 root-owned 0600）；缺省/缺失 policy 应 fail-closed 拒绝启动（systemd 仅部分缓解）；helper 侧记录调用者 UID/PID 审计。

### Medium

**M-01 [已确认｜建议阻断] Agent/helper 无 `job_id` 持久幂等，重复 ActionRequest 会重复执行**
- 位置：`internal/agent/client.go:371-385`、`:423-458`（每次收到 ActionRequest 直接 `handleAction`；无 jobId 去重）；`internal/helper/server.go:101-129`（`HelperRequest.JobId` 被忽略，未入库/去重）；`internal/helperclient/client.go:68-87` 虽传 JobId。
- 影响：ACT-05 要求 Agent 24h job_id 幂等；gRPC 重连/重放/重复下发或控制面缺陷会对 `service.restart`、`safe_cleanup`、`port.acl.apply` 再次执行（计数/重启/清理幂等性不成立，ACL revision 可能回滚）。控制面当前不自动重试，故非直接可利用。
- 修复：Agent 本地持久化 `(job_id, status/result)` 24h 表并在执行前查询/落账；helper 按 job_id 二次去重并返回既有结果（尤其 ACL/cleanup）；为 ACT-05 补负向单测。

**M-02 [已确认｜需环境验证] SSRF 守卫未覆盖清单要求的全部特殊网段，NAT64/6to4 等可绕过**
- 位置：`internal/netguard/netguard.go:55-91`（仅 IsLoopback/IsPrivate/IsLinkLocal/Multicast/Unspecified + 100.64/10、0/8、255、198.18/15、192.0.0/24、fc00::/7）；`:102-152`、`:158-214`。
- 影响：未拒绝 240.0.0.0/4、192.0.2.0/24、198.51.100.0/24、203.0.113.0/24、2001:db8::/32，以及 NAT64 `64:ff9b::/96`、6to4 `2002::/16`、Teredo `2001::/32`、IPv4-compatible IPv6。直连回环/私网/169.254 元数据已被拦截；但在存在 NAT64 网关的环境，`64:ff9b::a9fe:a9fe` 等可解析/路由到 169.254.169.254，绕过元数据封禁（SSRF-03 P0）。
- 复现思路：以 `netguard.NewHTTPClient` 请求 `http://[64:ff9b::a9fe:a9fe]/` 或 `http://240.0.0.1/`（NAT64 环境下）；单测未覆盖这些段。
- 修复：改用显式“仅允许公网”判定（拒绝所有非 Global Unicast 特殊段），补全 IPv6 特殊表（NAT64/6to4/Teredo/IPv4-compatible/文档/基准/CGNAT/保留）；为每个 CIDR 边界加正负单测；对 Allowlist 例外记录原因/TTL/审计。

**M-03 [已确认] PKI 在 CA 私钥缺失/不可读时静默生成新 CA 并覆盖 ca.crt**
- 位置：`internal/pki/pki.go:53-105`（`if err == nil && keyErr == nil { ... } else { generate new CA ... }`）。
- 影响：备份恢复不完整、权限错误或文件损坏时不是 fail-fast，而是生成新 CA 并覆盖已有 `ca.crt`，所有已注册 Agent 信任链失效、旧 CA 签发的证书被静默废弃；与 KEY-01/AGENT-07 行为相反，也可能掩盖运维事故。
- 修复：区分 NotExist（首次初始化）与其它错误/半缺失状态；只要任一 CA 文件存在而另一缺失/解析失败即拒绝启动并明确报错；新 CA 生成仅在目录为空时进行，并记录审计/告警。

**M-04 [已确认] 口令哈希参数与口令策略低于基线；登录存在计时枚举与限速缺陷**
- 位置：`internal/auth/password.go:16-20`（`argonTime=1`，清单 AUTH-02 要求 iterations=3）、`:60-79`（最小 10 位，清单 ≥12；无弱口令黑名单）；`internal/api/auth.go:222-228`（用户不存在直接短路返回，不经 Argon2；限速 key=`username|IP`，无按账号/按 IP 独立窗口，内存态）。
- 影响：离线破解成本降为 1/3；弱口令可注册；未知用户与存在用户响应耗时差异可用于枚举（返回文案相同但耗时不同）。
- 修复：`argon2.IDKey` time 提高至 ≥3（及可调高不可调低）、最小长度 ≥12 + 弱口令表；不存在用户时也执行一次 dummy Argon2；限速拆分为账号 5 次/5 分钟 + IP 滑动窗口并持久化/审计。

**M-05 [已确认] 会话 Cookie 依赖 `r.TLS` 设置 Secure；无空闲超时/无 `__Host-` 前缀**
- 位置：`internal/api/auth.go:365-370`（`Secure: r.TLS != nil`，`Name: "micromgr_session"`）；`internal/api/middleware.go:170-188`（只校验绝对过期 `expires_at`，`last_seen_at` 仅更新不强制空闲超时）。
- 影响：生产经 TLS 终止反代（文档允许的部署）时 Cookie 无 `Secure` 属性；会话在 12h 绝对期内永不空闲过期；SESS-01/02 不达标。缺少管理员踢出会话/并发上限（SESS-02）。
- 修复：由配置/可信代理头判定 HTTPS 并设置 `Secure`；采用 `__Host-` 前缀；增加 30 分钟空闲超时与服务端会话列表/撤销；权限版本变更时删除/拒绝旧会话。

**M-06 [已确认] 进程终止存在 PID 复用 TOCTOU；保护名单不覆盖祖先且依赖可伪造 comm**
- 位置：`internal/helper/ops_linux.go:793-813`（读取 `/proc/<pid>/stat` 与 `start_time`、检查保护名单后直接 `syscall.Kill(pid, SIGTERM)`，未用 pidfd 或二次复核）；`:456-470`（仅按进程名 comm、`ppid==os.Getpid()`/`pid` 判定，未沿 ppid 链保护祖先进程，未检查 kthreadd/内核线程标志）。
- 影响：检查与 kill 之间目标退出且 PID 被复用时，会向新进程发送 SIGTERM（虽 time_ticks 已比对但不能消除窗口）；helper/Agent 的祖先（非直接父进程）不在保护范围；仅凭 comm 判定可被 `prctl(PR_SET_NAME)` 规避/伪造。PROC-02/03（P0）。
- 修复：使用 `pidfd_open`+`pidfd_send_signal`（或打开 `/proc/pid` 后复核 start_time 再发信号）；沿父链遍历保护；结合 `PF_KTHREAD`、cgroup/unit、可执行路径与启动时间保护关键系统服务；补竞态/复用负向测试。

**M-07 [已确认] ACL helper 未校验 revision 单调递增；`nft` 使用 PATH 查找；新运行目录 0700 与 systemd 0750 不一致**
- 位置：`internal/helper/acl_linux.go:302`、`:268`（`exec.LookPath("nft")`）；`:316-373`（读取 `prevRevision` 但从未比较/拒绝 ≤ 旧 revision 的请求）；`:96-118`（缺省创建 `/run/micromgr` 为 0700）。
- 影响：控制面/Agent 被控后重放旧策略可把专用表回滚到更宽松版本（虽仍仅 drop 规则，但策略降低）；root helper 依 PATH 找 `nft` 不符 ACL-03 固定绝对路径；0700 目录下 agent 无法连接 socket（systemd 用 RuntimeDirectory=0750 缓解，裸跑会失败）。
- 修复：helper 内强制 `policy.Revision > prevRevision`（或明确只接受等于+1）；`nft` 使用固定 `/usr/sbin/nft` 并校验属主/非世界可写；运行目录创建为 0750 root:micromgr 或失败提示。

**M-08 [已确认] 审计锚点仅手工创建且校验不使用锚点，尾部截断/整体替换不可发现**
- 位置：`internal/iam/audit.go:483-534`（仅 POST 手工生成，无每日定时任务/外发/独立文件）；`internal/audit/audit.go:256-291`（`Verify` 仅从创世哈希全链重算，不比对 `audit.anchors`，无按锚点校验/离线工具）。
- 影响：删除尾部若干行或从中间截断后重建链，`Verify` 仍返回 valid；AUD-05/06（P0）缺失。锚点表本身也可被同一 DB 角色修改。
- 修复：定时任务每日生成+签名+外发锚点（失败告警）；`Verify` 支持锚点区间校验并检测 head 与最新锚点差异；提供只读离线校验工具与导出格式；锚点外发走 SSRF 守卫。

**M-09 [已确认] 审计 fail-closed 在认证拒绝路径上未落实**
- 位置：`internal/api/auth.go:251-260`（`auditAuthEvent` 失败仅 `s.Log.Error` 后继续）；`:283-303`（过期/错误 TOTP 路径）；`:391-402`（登出先删会话再 `_ = audit.Log`，非事务、忽略失败）。
- 影响：AUD-03 要求审计写失败不得确认成功；登录失败/TOTP 失败/登出在审计不可用时仍被接受，攻击者可利用 DB 审计写入故障掩盖尝试痕迹（若 DB 整体不可用登录本身也会失败，但审计表/触发器单独故障时不影响业务）。
- 修复：登出与会话删除+审计同事务；失败登录/2FA 审计失败时返回 5xx/503 并告警（至少对成功登录与登出严格 fail-closed）；为拒绝事件设计不依赖业务事务的受控降级策略并记录自监控。

**M-10 [已确认] 管理员重置 TOTP 直接返回新明文 secret 且无二次确认/原因**
- 位置：`internal/iam/users.go:567-626`（空请求体即可重置，响应返回 `totp_secret`；`totp_enabled` 直接置 true，旧会话删除）。
- 影响：管理员可获取任意用户 TOTP secret 并以其身份登录（若同时重置密码即可完全接管）；与 AUTH-04“管理员不能读取用户 2FA secret、重置需确认与审计”冲突；无原因/二次确认。
- 修复：改为一次性绑定流程（用户下次登录强制重新绑定，不向管理员展示 secret）；重置需输入原因+确认（必要时重新认证），并强制吊销该用户全部会话与 Token；审计记录完整。

**M-11 [已确认] 注册 Token 被放进命令行参数；Enroll 无限速；compose 以 HTTP 拉 CA**
- 位置：`internal/api/hosts.go:672-673`（安装命令 `--token <明文>`）；`deploy/docker-compose.yml` agent `--token=${MICROMGR_AGENT_ENROLL_TOKEN}`、`--ca-url=http://micromgr:8080/...`；`internal/agent/client.go:96-112`（HTTP 下载 CA，仅当显式传 fingerprint 才校验，未传则接受任意响应）；`internal/agentproxy/server.go:109-205`（Enroll 无 IP/Token 限速与失败审计）。
- 影响：token 暴露于 shell 历史、`ps`、docker inspect、CI 日志；首次引导若未带 `--ca-sha256` 可被中间人替换 CA；Enroll 可被用于 DoS（每次成功/部分失败均做 CSR 校验/签发）且无爆破限速，TM-01/AGENT-03 部分不达标。
- 修复：安装命令改为读取一次性文件/环境变量/交互输入；文档与 compose 强制 `--ca-sha256` 且 CA 走 HTTPS；Enroll 增加按 IP/Token 限速、失败审计与告警；token 展示后不回显。

**M-12 [已确认] 审计读取范围过宽：任何 viewer 可读全部“无 host_id”事件**
- 位置：`internal/iam/audit.go:139-143`（`e.host_id = '' OR ...`）；`internal/auth/rbac.go:51-54`（viewer 默认含 `audit.read`）。
- 影响：登录成功/失败（含用户名/IP）、用户/角色/Token 创建、系统设置变更等 `host_id=''` 事件对只读账号全部可见；AUD-08 默认仅本人记录的要求未落实。
- 修复：对非全局用户默认仅可见 `actor_id=self` 的事件；查看全量需显式授权（或管理员角色）；敏感事件（登录失败、Token 前缀）脱敏。

**M-13 [已确认] SSE 订阅在权限/范围变更后不重验，旧连接持续接收**
- 位置：`internal/actions/hub.go:45-106`（`Subscribe` 克隆 Principal 后长期持有；`Publish` 用旧快照判断）；`internal/actions/jobs.go:582-621`（连接期间不重查会话/权限版本）。
- 影响：用户被降权、移出分组或禁用后，已建立的 `/events/stream`、`/jobs/{id}/stream` 仍可接收事件直至断开（SESS-06 要求发布前按当前权限过滤、权限撤销即断开）。
- 修复：发布时对订阅者重查会话有效性/权限版本/范围（或权限变更时主动关闭其连接）；`/me`/权限变更触发会话失效与 SSE 关闭。

**M-14 [已确认，利用门槛高] 动作结果等待器仅按 `job_id` 索引，未绑定 hostID**
- 位置：`internal/agentproxy/server.go:397-410`、`:533-545`（`actionWaiters[jobID]` 单键；`handleMessage` 把发送方 `hostID` 仅传给回调）；使用方 `internal/actions/worker.go:352-353` 不校验结果发送方 host。
- 影响：若其他主机 Agent 获知/猜到目标 `job_id`，可抢先提交 `ActionResult` 污染目标结果（jobID 为 96-bit 随机，实际不可猜；但同机组/日志泄露时存在风险）。属 TM-04/AGENT-10 身份绑定要求缺口。
- 修复：等待器 key 改为 `(hostID, jobID)`，只接受目标主机会话发来的结果；并校验 `ActionResult.JobId` 与当前执行目标、action_type、attempt 一致；对不匹配事件计数/告警。

### Low

- **L-01 [已确认]** Agent 客户端 TLS `MinVersion: tls.VersionTLS12`（`internal/agent/client.go:136`、`internal/pki/pki.go:243`）；服务端强制 TLS1.3，实际协商仍为 1.3，但客户端未按 AGENT-02 固定 1.3。→ 改为 `tls.VersionTLS13` 并补负向测试。
- **L-02 [已确认]** `GET /system/health`、`/system/version`、`/system/self-monitoring` 无权限声明（`internal/dashboard/register.go:39-43`），仅靠外层 `requireAuth`；受限范围的 viewer 可看到全平台在线主机数、任务数、告警数等全局计数（RBAC-03 计数泄露）。→ 至少要求 `hosts.read` 且对统计按用户范围过滤，或仅管理员。
- **L-03 [已确认]** 备份 `pg_dump`/`pg_restore` 把数据库 DSN 作为 argv 参数（`internal/backup/tools.go:272`、`:300`；`--dbname=` 同上），若 DSN/口令经环境注入则可能出现在 `ps`；子进程继承完整环境（含 `MICROMGR_MASTER_KEY` 等）。→ 改用 `PGPASSWORD` 仅传非敏感参数/`--dbname` 由服务文件提供；子进程环境白名单化。
- **L-04 [待验证]** 审计 JSON 规范化与 PostgreSQL `jsonb` 数值归一化可能不一致（`internal/audit/audit.go:73-111`、`:170-185`；如参数含 `1e2`/`1.0` 等指数/浮点文本，写入 jsonb 后再读出重新序列化可能改变文本），导致 `Verify` 误报断链。→ 加 golden 测试覆盖各类数字/Unicode/转义；统一以 jsonb 规范输出后再计算 hash 或改为 text 存储。
- **L-05 [已确认，当前仅管理员可达]** `handlePatchHost`/`handlePatchCapabilities` 不校验主机范围（`internal/api/hosts.go:321-440`；capabilities 的 `SELECT 1` 结果被丢弃）；当前仅 `hosts.manage`（admin）可调用，属纵深防御缺失。→ 同样套用 scope 校验并检查 RowsAffected。
- **L-06 [已确认]** 请求/任务/预览 ID 使用 12 字节（96 bit）随机（`internal/ids/ids.go:9-15`），低于 AGENT-09/TM-06 对 `request_id` ≥128 bit 的要求。→ 提到 16 字节并保持前缀不变。
- **L-07 [已确认]** CSRF 校验用 `strings.EqualFold` 非常量时间、Origin 缺失直接放行、`sameOrigin` 不校验 scheme（`internal/api/middleware.go:209-234`）；当前依赖自定义头 + SameSite=Lax，仍建议补强。→ `subtle.ConstantTimeCompare`；写请求缺 Origin/Referer 时拒绝（或仅对 CLI 客户端豁免）；校验 scheme。
- **L-08 [已确认，环境卫生]** 工作区 `.tmp/server-data/keys/master.key`、`pki/ca.key`、`server.key` 为本地生成的明文密钥（`.gitignore` 已忽略 `.tmp/`，`git ls-files` 未跟踪）。→ 确认永不提交；清理/轮换开发密钥；CI 加 secret 扫描。
- **L-09 [已确认]** 终端 shell 不在允许列表时回退 `/bin/sh`（`internal/helper/terminal_common.go:29-35`）；若管理员把 `nologin`/`/bin/false` 账号加入 `terminal_users`，会以该用户启动可交互 `/bin/sh`。→ 对非允许 shell 拒绝而非回退；只允许显式允许 shell 对应的账号。
- **L-10 [Info/低]** `/metrics` 接受任意有效 Bearer Token（不校验 scope）或回环（`internal/api/server.go:153-161`）；仅返回计数，风险低。→ 可要求 `hosts.read` 或管理员。
- **L-11 [已确认-代码推断｜功能阻断]** `statusRecorder`（`internal/api/middleware.go:35-60`）未实现 `http.Hijacker`，而全局 `baseMiddleware` 用它包裹所有请求；`gorilla/websocket.Upgrader.Upgrade` 会对 `http.Hijacker` 做类型断言，故真实 `Router()` 链下 `GET /terminal/{id}/ws` 预计无法升级成功（终端功能不可用，安全校验无法被执行/验证）。`Flusher` 已显式实现，唯缺 `Hijack`。→ 为 `statusRecorder` 实现 `Hijack()` 透传底层（或改用 `http.NewResponseController`），并补经 `Router()` 的 WS 集成测试；本项以代码路径推断，建议实机复核。

### Info（非阻断，记录偏差）

- **I-01** API Token 前缀为 `mgr_`+8hex+`_`+32B（`internal/iam/tokens.go:41-45`），与设计文档/清单 `mmr_pat_` 不一致；建议统一文档或兼容旧前缀。
- **I-02** 恢复码在首次绑定 TOTP 时生成并展示（`internal/api/auth.go:312-329`），但全仓无恢复码校验端点，实际不可用（不构成绕过，功能未闭环）。
- **I-03** 前端 `ThreatsPage.tsx:565` 文案称“从平台已配置的情报源（外部源需管理员显式开启）同步”，后端 `threats.handleSync` 仅做本地确定性生成，无外部情报源；属文案过度承诺。
- **I-04** 清单要求的 P0/P1 项中，尚无 `govulncheck`/`gosec`/依赖审计与离线审计校验工具的运行证据（本次未运行）。
- **I-05** `gofmt -l` 报告 `internal/netguard/netguard.go` 未格式化；`go vet ./...` 通过。建议纳入 CI。
- **I-06** `deploy/systemd/micromgr-agent.service:20` 的 `ExecStartPre=/bin/sh -c '...'` 为固定常量脚本（等待 helper socket），不接收用户输入，**不构成通用 shell 注入**；红线搜索需按此豁免记录。
- **I-07** 威胁页与多处 UI 文案明确“只读检测，不自动封禁/隔离/修复”，与代码一致（无自动封禁/隔离路由）；`ThreatsPage` 文案与后端本地同步的差异见 I-03。

## 4. 红线合规检查表

| 红线项 | 结论 | 证据 |
|---|---|---|
| I-01 Agent 只出站、零入站监听 | **PASS** | `internal/agent`/`cmd/micromgr-agent` 无 `net.Listen`；仅 `grpc.NewClient` 出站（`internal/agent/client.go:176`、`:300`）；helper 仅 `unix` 监听（`cmd/micromgr-helper/main.go:50`） |
| I-02 拉取/命令均在既有出站 mTLS 流内，无反向拨号 | **PASS** | `internal/agentproxy/scrape.go:56-99` 只经 `sessions` 会话 `Scrape()`；未发现按 HostInfo IP `Dial`；代理无 CONNECT/SOCKS |
| I-03 pending/reb/revoked 不能拉取/动作/终端 | **PASS** | `internal/agentproxy/server.go:240-245`（pending 返回 PermissionDenied，rejected/revoked 拒绝）；`internal/actions/preview.go:218-224`；`internal/terminal/terminal.go:776-783` |
| I-04 ScrapeRequest 仅类型化字段 | **PASS** | `agentproxy/server.go:479-481` 仅 `request_id/deadline`；Agent 按本地采集器执行（`internal/agent/client.go:343-356`） |
| I-05 响应绑定请求/会话；host 身份取 mTLS | **PASS（抓取）/ 需补强（动作）** | 抓取按 `pendingScrape[request_id]`；证书序列号→host（`server.go:216-232`）；动作 waiter 未绑定 host（M-14） |
| I-06 VM `host_id/host_name/instance` 服务端注入并剥离同名标签 | **PASS** | `internal/vmetrics/client.go:47-63` 强制写入并跳过保留标签；`metrics.ValidateAgentSamples` 校验（ADR-020 映射） |
| I-07 主机写操作仅走 `/actions/preview`→`/actions`（确认+幂等+审计） | **PASS（已实现动作）** | `internal/actions/service.go:79-89`；注册表仅 6 个动作（`registry.go:63-108`）；未见其它主机写路由（网络 baseline/ACL 组仅为控制面 DB 变更）；`/backups/run` 为控制端平台备份，不触主机 |
| I-08 AI 只读、无写工具/无 action/helper 调用 | **PASS（抽查）** | `internal/ai/tools.go:361-525` 仅 12 个只读工具；`internal/ai` 无 `internal/actions`/`helper` 调用；`internal/ai/tools_ops.go:323` 仅 admin 绕过 job 列表范围（AI 路由要求 `ai.use`，Token 无此 scope） |
| I-09 ACL 仅 drop/lo 专用表、失败回滚 | **PASS（附修订缺失）** | `internal/helper/acl.go:434-456` 仅 `inet micromgr_port_acl`、`iifname "lo" return`、规则全部 `drop`；`acl_linux.go:320-373` 原子 `nft -f`+post-check+回滚；revision 未强制单调（M-07） |
| I-10 审计只追加 + 密钥/备份分离 + 统一 SSRF | **FAIL** | 审计 DB 权限/TRUNCATE 缺口（H-05）、锚点与尾部截断（M-08）、fail-open（M-09）；TOTP/通知配置/终端录像共用同一主密钥（KEY-03/04，未做独立数据密钥派生）；netguard 特殊网段缺口（M-02） |
| 无通用 shell / 无任意脚本执行 | **PASS** | helper 方法白名单（`helper/server.go:88-99`、`:109-112`）；无 `sh -c`/`bash -c` 拼接；交互终端为受控 M2a 功能（`exec.Command(shell,"-l")` 固定 argv，`terminal_linux.go:65`），需 `terminal.use`+能力+本机 `policy.allow_terminal`+`terminal_users`；Agent `handleAction` 透传任意 action_type 会被 helper 白名单拦截（`helper/server.go:109`） |
| Token 不继承 admin wildcard（`Principal.Can`） | **PASS（`Can` 本身）** | `internal/auth/context.go:36-38` 先判断 `AuthType=="token"` 只查 `Permissions`；`auth_test.go` 已修验证（本次单测通过） |
| Token 在其它对象授权处不继承 admin | **FAIL** | H-01：`actions/jobs.go`、`actions/hub.go`、`terminal.go`、`api/auth.go:/me` 仍用 `p.Role=="admin"` 绕过 scope/所有者 |
| SSRF 统一守卫覆盖所有出站点 | **FAIL（部分）** | probes/webhooks/feishu/AI 外网均走 `netguard`（`probes/executor.go:120`、`alerts/channel_config.go:541-561`、`ai/provider_client.go:201-320`）；SMTP 自实现解析+直连 IP 校验（`channel_config.go:627-656`，TLS Min 1.2、auto 模式可无 STARTTLS 降级）；Agent 拉 CA 用默认 HTTP 客户端（M-11）；netguard 网段不全（M-02） |
| 审计只追加（应用层） | **PASS（应用层）** | 无 UPDATE/DELETE 审计的 Go 代码路径；`audit.Insert` 使用 `pg_advisory_xact_lock(742001)` 串行化；但数据库层未强制（H-05） |
| 告警自动封禁/隔离/威胁自动处置 | **PASS（不存在）** | `internal/threats/service.go:46-57` 仅确认/误报/本地同步；前端文案明确只读；无自动调用 ACL/进程动作的路由 |
| 前端 XSS 危险 sink / 内置假数据 | **PASS** | `web/src` 无 `dangerouslySetInnerHTML`/`innerHTML`/`eval`；AI 内容纯文本渲染（`AiPage.tsx:136-140`）；引用外链仅 http(s)+`noopener noreferrer`（`:95-129`）；无 `localStorage/sessionStorage`/`console.log` 命中；未见 mock 数据；CSRF token 仅内存（`api/client.ts:6-15`） |

## 5. 已确认的强项（简要）

- **token scope 与 `Can`**：`internal/auth/context.go:34-42` 对 Token 先走显式权限集；`TokenScopes` 为关闭白名单，未暴露终端/恢复/用户/ACL/进程写 scope；`iam.principalCan` 也显式特判 Token（`iam/iam.go`）。
- **动作管线**：注册表关闭（仅 6 个动作）、参数白名单校验（拒绝未知字段、`signal` 字段、非 hex 容器 ID、非法 unit）、L2 原因必填、`confirmed=true`、预览绑定 user/targets/params/reason/expiry/summary 的 SHA-256 且 10 分钟一次性、提交重校验权限/目标/能力/参数、审计与 Job 同事务、idempotency `(requested_by, idempotency_key)` DB 唯一约束、未知结果不重放、每主机单写任务准入（`worker.go:96-136`）。幂等冲突场景有并发重读处理（`preview.go:802-818`）。
- **Agent 身份与证书**：Tunnel 仅按客户端证书序列号查 `agent_certs`（未吊销且未过期）再关联 host；`Hello.host_id` 不被信任；pending/rejected/revoked 在 Tunnel 入口拒绝；新连接替换旧连接并取消旧流（`agentproxy/server.go:240-262`、`:327-335`）；证书 90 天；CSR 校验签名并只签发固定 SAN、仅 ECDSA（`pki/pki.go:173-217`）。
- **采集侧**：抓取请求无 URL/命令/查询；解析/校验在 `internal/metrics`；样本时间由控制端打戳；保留标签被剥离（`internal/vmetrics/client.go:59-63`）；服务端不向 Agent 反向拨号。
- **ACL**：独立专用表、仅 `drop` 规则、显式 lo 放行、双栈对等（缺 v6 allow 时整族 drop）、原子 `nft -f` + post-check + 失败回滚 + 每进程互斥；未 `flush ruleset`/未触碰其它表。
- **helper**：方法关闭白名单（未知方法先拒绝）；systemd/容器/Docker API 使用固定 argv/固定路径与 ID 正则；进程终止仅 SIGTERM；终端固定 argv、固定环境变量、凭据降权（`Credential`）；本地 policy 默认写开关全关且双端二次校验。
- **加密**：`secure.Encrypt` 为 AES-256-GCM、`crypto/rand` 96-bit nonce、密文带版本；TOTP AAD=`config.users.totp_secret_enc:<userID>`、通知渠道 AAD 含 channel ID、终端录像 AAD 含 session ID（`secure.go:83-122`、`api/auth.go:124`、`alerts/channel_config.go:287-313`、`terminal/recording.go:24-26`）。
- **通知**：渠道配置整体加密且列表只返回掩码；Webhook/飞书经 `netguard` 校验与按 IP 直连，禁用环境代理，重定向每跳校验，响应体限 4KB；外部出网默认关；重试策略 4 次（1/5/30s）。
- **前端**：无危险 HTML 注入/内联脚本；CSRF Token 仅模块内存，GET `/me` 恢复；401 走全局事件；终端 WS URL 对相对路径绑定 `location.host`，WS 有 Origin 校验、归属仅创建者、会话时长/并发限制、录像加密与查看审计；`web/dist` 无外链 CDN。
- **部署**：compose 仅暴露 8080（回环）与 8443（Agent 网关），PG/VM 未发布端口；systemd 有 `NoNewPrivileges`、`ProtectSystem=strict`、`ProtectHome`、`RestrictAddressFamilies`、`MemoryMax` 等；Agent 非 root。

## 6. 对 lead 的集成门禁建议

**必须修复后才可 push/阶段验收（按清单 P0 及实际风险）**
1. **H-01**：所有对象级/写路径授权去掉裸 `p.Role=="admin"`，改用 `AuthType`+`Can`/统一 authz；`/jobs/{id}/cancel` 提升为写权限且 Token 拒绝；`/me` 按 Token 有效权限返回；补“admin 只读 Token 取消他人任务/读他人录像”负向单测。
2. **H-02**：修复空 `scope_groups` 语义（非管理员必须非空或显式全量标志），补默认拒绝单测。
3. **H-03**：补齐 2FA 尝试限速/锁定、challenge 原子消费、TOTP 时间步防重放；回归登录限速（账号+IP）与统一响应耗时。
4. **H-04**：移除 setup token 日志输出、提升至 256-bit、初始化加锁/条件插入并确保一次性；加并发初始化单测。
5. **H-05**：落地 DB 角色最小权限（audit 仅 INSERT/SELECT）+ TRUNCATE/DDL 防护，或至少在交付说明中将 AUD-01 标为未达 P0 并暂停 M1 Gate（清单不接受口头豁免）。
6. **H-06**：helper 严格 `uid == policy.AgentUID`（禁止 0 后门），policy 缺失/权限不符拒绝启动。

**建议同批修复（P1/纵深，否则需登记例外）**
- **M-01**（Agent/helper job_id 幂等，ACT-05 P0 项）、**M-02**（netguard 特殊 IPv6/240/4 段，SSRF-03 P0）、**M-04**（Argon2 t=3 与口令 ≥12）、**M-05**（Cookie Secure/空闲超时上线前明确前置反代配置）、**M-06**（pidfd 防 PID 复用）、**M-07**（ACL revision 单调 + 固定 nft 路径）、**M-08**（每日锚点+锚点校验；至少提供离线校验工具）、**M-09**（审计 fail-closed 关键路径）、**M-10**（TOTP 重置不再向管理员泄露 secret）。
- **M-03、M-11～M-14、L-01～L-09** 可排入 M1 收尾迭代；其中 **M-04/M-05/M-06/M-10** 涉及认证与主机安全，建议不要晚于 M1 验收。

**合入前证据要求**：每个修复附正向+负向单测/集成测试（含 token/scope 矩阵、2FA 并发与重放、setup 并发、SSRF 目标矩阵、helper peercred 非授权 UID 用例、ACL 旧 revision 重放、Agent/helper 重复 job_id）；本报告所列“已确认”项关闭前不要宣称 M1 Gate 通过；`go vet`/`gofmt`/`govulncheck`/前端依赖审计纳入 CI。

## 7. 说明与限制

- 本报告基于**工作区代码**（含未提交的新增模块）；未引用 `.tmp` 内容作为代码证据，仅作为环境卫生观察。
- 标“待验证”的条目（L-04 等）未做实机复现；其余“已确认”结论均给出代码位置与调用链，可据“证据/复现思路”复核。
- 本次未运行数据库相关集成测试（`internal/actions` 等集成用例）、未做真实 TLS/网络抓包与浏览器 E2E；因此“未发现”不代表安全，尤其 AI/网络/备份/终端的完整覆盖仍需后续专项审计。
- 设计取舍类（非缺陷）：Agent 会话状态在单控制端内存、API Token 前缀命名、worker 进程内队列/丢事件策略等，均按基线接受或另立 ADR，不列入缺陷；`statusRecorder` 缺 Hijacker 见 L-11（属缺陷而非取舍）。

## 8. 修复复核（lead，2026-12-31，工作区变更，未单独 commit）

本报告审计的是修复前工作区；以下为 lead 在合并前完成的修复，不改变原审计记录，供验收复核：

| 编号 | 状态 | 修复与验证 |
|---|---|---|
| H-01 | 已修复 | `internal/auth/context.go` 的 `Principal.Can` 对 Token 只查 scope 交集；`/me` 对 admin Token 不再返回 `["*"]`；取消任务强制交互式登录（拒绝 Token）；终端录像接口拒绝 Token；IAM 的 Token 管理/列表仍为 session-only。 |
| H-02 | 已修复 | `HasGlobalScope()` 仅管理员为全局；非管理员空 `scope_groups` 不再被当作全局范围（各模块统一通过 `HasGlobalScope` 获取范围），相应单测已更新并全部通过。 |
| H-03 | 已修复 | 迁移 `0020_security_hardening.sql` 增加 `users.last_totp_step` 与 `auth_challenges.attempts`；TOTP 验证增加 challenge+IP 尝试限速、单 challenge 5 次上限、时间步只能成功一次（`VerifyTOTPStep` + 事务内 `last_totp_step < step` 条件更新），并新增单测。 |
| H-04 | 已修复 | 首启 Token 改为 32 字节随机（≥256 bit）；不再写日志，改为写数据目录 `setup-token.txt`（0600，初始化日志仅输出文件路径）；`setup/init` 事务开头 `pg_advisory_xact_lock` 防并发创建多个管理员。部署文档与初始化页已同步。 |
| H-05 | 部分修复，残余风险 | 已新增 `BEFORE TRUNCATE` 审计触发器（`audit_events_no_truncate`），阻止 TRUNCATE；**尚未**在迁移/Compose 中强制建立独立的只读/只追加 DB 角色并让应用以非 owner 运行，当前开发/compose 连接仍使用 owner 角色。生产上线前须完成角色拆分并复验；在此之前不得宣称 AUD-01 达到生产 P0 完整闭环。 |
| H-06 | 已修复 | helper `authorizedPeer` 改为严格要求 `uid == policy.AgentUID`（不再无条件允许 UID 0；仅当策略显式为 0 时允许，如本地容器测试），部署策略示例要求填真实 `micromgr` UID。 |
| M-01 | 已修复（进程内） | Agent 增加按 `job_id` 的 24h 幂等执行缓存：执行中重复请求忽略，已完成重复请求直接返回缓存结果而不重放副作用，并新增单测；跨 Agent 重启的持久幂等仍不覆盖（需后续落盘/helper job 状态支持）。 |
| M-02 | 部分修复 | netguard 增加 240.0.0.0/4、文档/基准保留地址段（192.0.2/24、198.51.100/24、203.0.113/24）、NAT64 64:ff9b::/96 与 6to4 2002::/16 拦截；其他 IPv6 过渡形式仍需按清单继续覆盖。 |
| L-11 | 已修复并实测 | `statusRecorder` 增加 `Hijack`/`Unwrap`；在 kiri 真实 Linux 容器中通过 WebSocket 连接 `/api/v1/terminal/{id}/ws` 成功执行 `echo MICROOPS_PTY_OK; whoami; id`，输出 `uid=0(root)`，录像可解密查看并被审计。 |
| 其他 | 已修复 | PKI 在 `ca.crt` 与 `ca.key` 不匹配/缺失时拒绝启动，不再静默生成新 CA 覆盖旧证书；新增单测。 |

**仍未关闭（保留在验收清单，不得静默豁免）**：H-05 的数据库角色最小权限/只追加角色拆分；M-04（Argon2 参数与口令策略进一步强化）、M-05（反代 TLS 场景 Cookie Secure / 代理头策略）、M-06（pidfd/PID 复用彻底防护）、M-07（ACL revision 单调与固定 nft 二进制路径）、M-08/M-09/M-10 等 Medium/Low 项；`govulncheck`/依赖审计与动态渗透测试尚未执行。Phase 0/M1 发布前需由 lead 对上述残余项逐条决策（修复或书面风险接受）。

**本次动态验证补充**：在 kiri 真实 Linux 容器中，控制端 + Agent + helper 完成活跃拉取、真实 `/proc` 进程快照、加密备份（PostgreSQL dump + VM native export + CA/主密钥）及隔离临时库恢复演练（步骤全部 passed）、WebSocket 终端 PTY 与录像、以及两个端口 ACL 的真实 nftables 专用表应用（先 allowlist 后 denylist，完整 entries 合并保留前一条规则，规则只有 `iifname "lo" return` + drop 与链默认 `policy accept`，无其它 accept 规则）。详见 M1 验收记录。
