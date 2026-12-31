Round 10（v1.0.2：实时访问关系图 / 会话明细 + 进程采集 / 进程 Tab 终审；只读不改文件；中文简洁，≤700 字，只列必须修）。

用户反馈 U-010：“我需要的网络访问的实时图，比如 10.0.10.31:50889 访问 10.0.10.211:22 这样的图，我需要实时知道具体访问情况；从主机这里点入网络，要知道是谁访问了我、或者我访问了谁、发了多少个数据包、持续了多长时间；主机上的服务是一方面，还有进程呢？这些不采集起来？”

已完成改动（请用 read/grep 核对是否自洽）：

1. `docs/server-micromanagement/01-功能方案.md`（v1.0.2）：
   - F-NET-03 / P-NET-03 改为「实时访问关系图与会话明细」（2s 采样 conntrack/sock_diag/ss；源 IP:端口 → 目的 IP:端口；入站/出站/回环；进程/容器；收/发包与字节；持续时长自首次观测；速率；按主机/方向筛选；可暂停；点击详情；不做载荷/DPI/PCAP；短连接/精确建连时长列为 M3 可选 eBPF）。
   - P-HOST-07 增强为单机入站/出站/回环实时会话 + 端口清单。
   - 新增 P-HOST-13「主机详情-进程」与 §4.16；helper `/proc` 快照、不读环境变量、命令行脱敏、关联 unit/容器/端口/实时连接；受控结束进程仅 SIGTERM，需原因+确认+service.manage+主机能力，校验 pid+start_time，保护 PID 1/systemd/sshd/agent/helper；离线拒绝；成功/拒绝写审计。
   - 页面总数 71（M1 33）、F-SVC-02 更新、§4.14/5.5/5.13/6.3/7/9.1/9.2/10/11.3/12/13 更新；AI `query_top_talkers` 仅 Top N 摘要且需 `network.flows.read`，不新增进程 AI 工具。
2. `02-技术实现方案.md`：v1.0.2；`NetworkConnectionsSample` 每 2s 返回每条会话（五元组/方向/包/字节/首次与最近/时长/速率/进程/容器）；`ProcessList(limit≤2000)`/`ProcessKill(pid,start_time,SIGTERM)`；`host_process_snapshots` 只存最后一份；实时访问会话仅控制端内存 15 分钟滚动、不写盘/不进 VM/备份；REST `/network/flows`、`/network/flows/{flow_id}`、`/hosts/{host_id}/network/flows`、`/hosts/{id}/processes`、`/hosts/{id}/processes/{pid}`、`POST /actions` process.signal；Token scopes 增 `network:flows:read`、`processes:read`；威胁模型与 v1.0.2 安全测试；M2b WBS；附录 D。请核对 DB/REST/SSE/AI/权限/保留期口径一致，无旧 top-talkers 端点 / 15s 连接采样残留、无 SIGKILL 或非受控结束入口、进程不读 environ、离线最后快照语义一致。
3. `03-商业化功能对比.md`：矩阵 A 第 26 行更新 + 新增第 28 行进程（共 28 行），页面级对照、借鉴表、结论已更新；04：U-010、D-026（实时访问）、D-027（进程）、计数 9 ASM / 27 D / 9 Q / 10 U、v1.0.2 变更日志。`README.md` 与 `demo/README.md` 计数/描述已更新（71 页面、27 决策、9 Tab、22 视图、42 卡、20 行）。
4. Demo：`demo/src/app-core.js`（DATA.flows、incomingFlows、processes，hosts IP 统一 10.0.10.x，featureBtn 路由，状态，卡片/roadmap）；`app-network.js`（默认实时访问 Tab、flowGraph/flowTable/KPIs、2s tick + 暂停 + patchFlowView、openFlow、主机网络 Tab 入站/出站/回环 + 端口表 id `hostPortsTable`/`portsTable`）；`app-ops.js`（主机详情 9 Tab、进程 Tab、openProcessModal、openKillProcess/confirmKillProcess、refreshProcesses、受保护进程）；`app-ai.js` 走查/搜索；`verify.mjs` 新增：实时访问图含 10.0.10.31:50889 → 10.0.10.211:22、2s 计数递增、暂停冻结、全局/主机筛选、方向筛选、会话详情、主机网络 Tab 方向筛选、进程 Tab 11 样本/排序/详情/受保护拒绝/结束进程 Job+审计/离线快照；已运行 `node build.mjs; node verify.mjs`：22 视图、0 failures、0 exceptions、0 consoleErrors（见 `verify-report.json`）。请检查有无明显实现 bug（例如 timer 在切换视图/暂停/离线主机时行为、process 数据与 ports 的 PID/端口一致性、kill 后 job/audit 顺序、HTML/XSS 转义、旧 IP 或旧 tab 残留、文档断言与 Demo 不一致）。

只输出：结论（可交付 / 修后交付）+ 必须修（逐条：文件 + 定位 + 改法）。不要复述已做对的内容。
