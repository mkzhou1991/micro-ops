# M1 控制台 E2E 冒烟证据（MicroOps Web）

> **最终复跑更新（2026-12-31 20:36，+08:00）**：lead 修复总览「接入主机」入口与 `/hosts` 表格操作列宽度、AI 页面识别本地只读规则模式后，以同一命令重跑：**overall PASSED，17/17 路由、4/4 公开页、4/4 交互、2/2 规则全部通过；pageErrors=0、consoleErrors=0、reactWarnings=0、API 非预期错误=0、前端运行时缺陷=0、规则违规=0**。`docs/testing/evidence/m1/shots/` 下截图与 `.tmp/e2e-shots/e2e-report.json` 由该次通过运行更新（`ai.png` 现显示“本地只读诊断”模式，`hosts.png` 操作列完整显示，`dashboard.png` 不再含接入主机按钮）。
> 以下第 1–7 节保留**首次运行（20:22–20:23）**的原始记录，用于说明当时发现的问题；其中“总览接入主机按钮 FAIL”与“/hosts 操作列裁切”已在最终复跑中关闭。第 8 节限制仍然有效。

本次运行在 lead 完成全模块接线（ALERTS / ACTIONS / PROBES / IAM / DASHBOARD / PROCESSES / THREATS / NETWORK / AI / BACKUP / TERMINAL）并恢复控制端后进行。测试只做只读冒烟 + 一处经允许的真实写操作（创建 1 个接入令牌，未批准任何主机）。

| 项目 | 值 |
| --- | --- |
| 运行时间 | 2026-12-31 20:22:08 – 20:23:29（+08:00），耗时 81.1s |
| 被测地址 | `http://127.0.0.1:18080`（`/api/v1/setup/status` → `initialized=true`，`version=0.1.0-dev`） |
| 浏览器 | Playwright 1.66.1 自带 Chromium 161.0.8219.4（`channel=chromium`，headless，本次启动 19.7s） |
| 视口 | 桌面 1440×1000；移动 390×844（`isMobile=true`，DPR=1） |
| 退出码 | `1`（**仅因规则 `dashboardNoOnboardButton` 失败**；其余检查全部通过） |
| 路由 | **17 / 17 通过**，`pageErrors=0`、`consoleErrors=0`、`apiErrors=0` |
| 公开页 | **4 / 4 通过**（`/setup`、`/login` × 1440 / 390；390 下 `overflowX=0`；无 JS 异常、无 React 警告） |
| 交互 | **4 / 4 通过**（接入向导、IAM / 告警 / 探针 Tabs） |
| 规则 | 1 通过（侧栏 17 个导航链接 ≥ 15）/ 1 失败（总览存在“接入主机”按钮） |
| 运行时问题 | `pageErrors=0`，JS `consoleErrors=0`，`reactWarnings=0`，`requestFailures=0`，无白屏 / 启动屏卡住 |
| API 4xx/5xx | 仅未登录公开页的 `GET /api/v1/me → 401`（4 次，AuthProvider 静默会话探测，预期）；**无 404 / 501 / 5xx，无待后端实现接口** |
| 截图 | 24 张，见 `shots/`（本文末尾列出） |

## 复现命令

在仓库根目录执行（先确保控制端已启动、`tests/e2e` 依赖与 Chromium 已安装）：

```powershell
cd E:\workspace\code\micro-ops
node scripts/qa/e2e.mjs --shots docs/testing/evidence/m1/shots --report .tmp/e2e-shots/e2e-report.json
```

- 首次安装：`cd tests/e2e; npm install; npx playwright install chromium`（本次经 `HTTPS_PROXY=http://127.0.0.1:7897` 安装成功，依赖版本锁定在 `tests/e2e/package-lock.json`）。
- 脚本入口：`scripts/qa/e2e.mjs`（仓库根包装）→ `tests/e2e/e2e.mjs`（CLI）→ `tests/e2e/lib/smoke.mjs`（套件实现）；`tests/e2e/playwright.config.mjs` 与 `tests/e2e/specs/smoke.spec.mjs` 提供 `npx playwright test` 包装入口。
- 环境变量：`MICROMGR_URL`、`MICROMGR_ADMIN_USER`、`MICROMGR_ADMIN_PASSWORD`、`MICROMGR_TOTP_SECRET`、`SHOT_DIR`、`E2E_REPORT`、`MICROMGR_E2E_LAUNCH_TIMEOUT_MS`（默认 240000）、`MICROMGR_E2E_CREATE_TOKEN`、`MICROMGR_E2E_ALLOW_SETUP` 等，详见 `tests/e2e/README.md`。
- 本地未显式提供 TOTP secret 时，脚本从被忽略的 `.tmp/dev-session.json` 读取 `totp_secret`；密码使用测试默认值或 `MICROMGR_ADMIN_PASSWORD`。报告与日志不输出密码、TOTP secret、cookie、原始 token 或安装命令。
- 说明：本次实际执行通过本机 `DeepSeek Harness.exe`（`ELECTRON_RUN_AS_NODE=1`，Node v24.22.3）运行同一命令——本机 `pwsh` 启动极慢而该入口可用；在普通环境中直接用 `node` 即可。JSON 报告写在 `.tmp/e2e-shots/e2e-report.json`（运行时产物，按忽略规则不入库）；本目录只提交 README 与截图。本次运行日志见 `.tmp/e2e-run3.log`（ignored）。

## 1. 认证

- `/login` 输入管理员用户名/密码提交 → `POST /api/v1/auth/login` **200** → 出现 `#login-totp` → 用 HMAC-SHA1 生成 6 位 TOTP（当前时间窗，一次通过）→ `POST /api/v1/auth/2fa/verify` **200** → 进入 `/`，`GET /api/v1/me` **200**。
- 会话用户：`admin`（显示名“平台管理员”，`role=admin`，`auth_type=session`，权限 `["*"]`）。
- 登录后 `storageState` 仅保存到系统临时目录供移动端复用，运行结束即删除；未写入仓库。

## 2. 路由渲染冒烟（17 / 17 通过）

每页等待 `domcontentloaded` → `networkidle`（≤4.5s）→ 稳定 1s，截图 1440×1000；所有页面 `overflowX=0`、侧栏不遮挡主内容（`sidebarOverlapsMain=false`）。

| 路由 | h1 | textLen | pageErrors | consoleErrors | apiErrors | 结果 | 截图 |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| `/` | 运营总览 | 2493 | 0 | 0 | 0 | PASS | [dashboard.png](shots/dashboard.png) |
| `/hosts` | 主机与接入 | 1357 | 0 | 0 | 0 | PASS | [hosts.png](shots/hosts.png) |
| `/network` | 网络与端口 | 2245 | 0 | 0 | 0 | PASS | [network.png](shots/network.png) |
| `/alerts` | 告警中心 | 919 | 0 | 0 | 0 | PASS | [alerts.png](shots/alerts.png) |
| `/probes` | 探针与证书 | 551 | 0 | 0 | 0 | PASS | [probes.png](shots/probes.png) |
| `/runbooks` | 剧本与受控动作 | 1842 | 0 | 0 | 0 | PASS | [runbooks.png](shots/runbooks.png) |
| `/batch` | 批量执行 | 1481 | 0 | 0 | 0 | PASS | [batch.png](shots/batch.png) |
| `/jobs` | 任务中心 | 1332 | 0 | 0 | 0 | PASS | [jobs.png](shots/jobs.png) |
| `/ssh` | Web SSH | 1454 | 0 | 0 | 0 | PASS | [ssh.png](shots/ssh.png) |
| `/backup` | 备份与恢复 | 676 | 0 | 0 | 0 | PASS | [backup.png](shots/backup.png) |
| `/audit` | 审计中心 | 4182 | 0 | 0 | 0 | PASS | [audit.png](shots/audit.png) |
| `/iam` | 用户与权限 | 702 | 0 | 0 | 0 | PASS | [iam.png](shots/iam.png) |
| `/selfmon` | 平台自监控 | 1539 | 0 | 0 | 0 | PASS | [selfmon.png](shots/selfmon.png) |
| `/settings` | 系统设置 | 788 | 0 | 0 | 0 | PASS | [settings.png](shots/settings.png) |
| `/ai` | AI Copilot | 1270 | 0 | 0 | 0 | PASS | [ai.png](shots/ai.png) |
| `/timeline` | 时间线 | 10438 | 0 | 0 | 0 | PASS | [timeline.png](shots/timeline.png) |
| `/threats` | 威胁告警 | 3137 | 0 | 0 | 0 | PASS | [threats.png](shots/threats.png) |

页面数据状态（运行当时）：6 台主机在线、2 条触发中严重告警、10 条待处理威胁、探针 0 / 证书 0、备份 0、任务 3 条；`/ai` 显示“AI 当前不可用：尚未配置任何模型 Provider”（`ai_disabled`，输入框禁用，属预期的默认关闭状态）。这些空态/禁用态均正常渲染，无 JS 异常。

## 3. 公开页 @ 1440 与 390（4 / 4 通过）

| 目标 | 视口 | 最终路径 | overflowX | pageErrors | JS consoleErrors | React warnings | 截图 |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| `/setup` | 1440×1000 | `/login` | 0 | 0 | 0 | 0 | [setup-desktop.png](shots/setup-desktop.png) |
| `/login` | 1440×1000 | `/login` | 0 | 0 | 0 | 0 | [login.png](shots/login.png) |
| `/setup` | 390×844 | `/login` | 0 | 0 | 0 | 0 | [mobile-setup.png](shots/mobile-setup.png) |
| `/login` | 390×844 | `/login` | 0 | 0 | 0 | 0 | [mobile-login.png](shots/mobile-login.png) |

- 系统已初始化，`/setup` 被前端重定向至 `/login`，因此 `setup-desktop.png` / `mobile-setup.png` 实际内容与登录页相同（重定向行为已验证）；**初始化表单本身的渲染与提交未在本次覆盖**（见“限制”）。
- 两视口下 `document.documentElement.scrollWidth (390) <= window.innerWidth (390) + 2` 成立；控制台无 React 警告。

## 4. 关键交互（4 / 4 通过）

| 交互 | 实测结果 | 截图 |
| --- | --- | --- |
| `/hosts` 接入向导 | 点击页头“接入主机”打开对话框（标题“接入主机”）；步骤条含“生成接入令牌 / 等待并批准主机 / 完成”；分组选中“生产-应用 · prod”，备注填“E2E 自动化冒烟令牌（可清理）”；点击生成发起真实 `POST /api/v1/enrollment-tokens` → **201**，`prefix=enroll_fc0e049`，`max_uses=1`，`expires_at=2026-12-31T13:23:38Z`；进入第 2 步“待批准主机”，显示空态“尚未收到新的接入请求”（0 行、无批准按钮），点击“立即刷新”无异常；“完成接入”→“完成并刷新”正常关闭 | [hosts-wizard.png](shots/hosts-wizard.png)（生成前；含令牌的安装命令步骤未截图，避免原始 token 进入证据） |
| `/iam` Tabs | Tab 文案：`用户 1`、`角色与权限`、`API Token`、`个人中心`；全部可点击并选中，面板 textLen 分别 477 / 1613 / 434 / 568；无 JS 错误、无失败 API | [iam.png](shots/iam.png) |
| `/alerts` Tabs | Tab 文案：`当前告警`、`历史告警`、`规则`、`静默`、`通知渠道`；全部可点击并选中，面板 textLen 分别 695 / 313 / 880 / 263 / 276；无 JS 错误、无失败 API | [alerts.png](shots/alerts.png) |
| `/probes` Tabs | Tab 文案：`探针 0`、`证书 0`；均可点击并选中，空态 textLen 326 / 357；无 JS 错误、无失败 API | [probes.png](shots/probes.png) |

交互说明：

- **批准流程（空数据）**：向导第 2 步在无待批准主机时正确显示空态并持续轮询，无 `pageerror` / JS console error；“批准/拒绝”按钮仅在有 pending 主机时出现，本次没有可批准对象，未执行批准/拒绝写操作。
- **令牌写入**：本次真实创建了 1 个一次性接入令牌（备注“E2E 自动化冒烟令牌（可清理）”，1 次可用，60 分钟有效，至 21:23:38 +08:00 自动过期）。脚本仅记录 `prefix` 与过期时间/次数，未记录原始 token 与 `install_command`；令牌可稍后在“主机与接入”的令牌列表中吊销。未批准任何主机。
- **Playwright Test 包装验证**：`tests/e2e` 下的 `specs/smoke.spec.mjs` 也单独执行过一次（`node node_modules/@playwright/test/cli.js test`，59.5s）：登录、4 个公开页、17 条路由、4 个交互、移动端全部运行时检查通过，仅在同一条规则 `dashboardNoOnboardButton` 上按预期断言失败（1 failed，exit 1）；产物在 `.tmp/e2e-shots/pw/`（ignored）。该次运行额外真实创建了 1 个接入令牌（prefix `enroll_766a452`，同样 1 次可用、60 分钟有效，约 21:26 +08:00 自动过期），未批准任何主机。

## 5. 导航、规则与移动端

- **侧栏导航**：17 个主导航链接（运营 4、资产 3、自动化 4、数据保护 1、治理 4、智能 1），满足 ≥ 15 → **PASS**。
- **总览无“接入主机”按钮**：**FAIL**。在 `/` 的 `main` 内检测到 1 个可见按钮 `<button>接入主机</button>`（页面右上角、与 h1 同一工具条；桌面 [dashboard.png](shots/dashboard.png) 与移动端 [mobile-dashboard.png](shots/mobile-dashboard.png) 均可见）。来源为 `web/src/pages/DashboardPage.tsx:140`；该文件 `:162`（空态首台主机）、`:231`（空态提示）、`:343`（Top 列表空态）还有条件渲染的“接入主机”入口，当前有数据未命中，数据为空时会进一步违规。这是产品规则/UI 缺陷，不是 JS 运行时异常。
- **移动端 `/`（已登录，390×844）**：**PASS**。`scrollWidth=390`、`innerWidth=390`、`overflowX=0`；h1“运营总览”，内容卡片单列堆叠，无侧栏遮挡；点击 `aria-label="打开导航菜单"` 后 `aside.sidebar.open` 出现、17 个导航链接，点击遮罩后收起。见 [mobile-dashboard.png](shots/mobile-dashboard.png)、[mobile-dashboard-nav.png](shots/mobile-dashboard-nav.png)。

## 6. 前端运行时缺陷清单

**未发现**：`pageErrors=0`、JS `consoleErrors=0`、React 警告 0、`requestFailures=0`；无白屏、无启动屏卡住、无被重定向回 `/login`、无按钮无响应或导航不渲染。所有已测路由、Tabs、接入向导和移动端菜单均正常渲染与交互。

需要跟进的非运行时问题：

1. **[规则违反 / UI] 总览存在“接入主机”按钮**（见 §5）。若规则维持，应移除 `DashboardPage` 的入口按钮/链接（至少 `:140`；空态分支 `:162/:231/:343` 一并处理），修复后重跑本套件确认 `dashboardNoOnboardButton` 通过。
2. **[布局观察（非阻断）] `/hosts` 表格在 1440×1000 下最右侧“操作”列被裁切**：表格 `min-width=1180px` 超过内容区约 1124px，“查看”“网络”完整可见，第三个按钮只露出左侧边缘；需在表格内部横向滚动才能看全。页面级 `overflowX=0`，侧栏无遮挡。见 [hosts.png](shots/hosts.png)。

环境/数据相关观察（非前端缺陷）：`/selfmon` 显示指标存储“未配置 / 未返回地址”、备份组件 `unknown`（本机未接 VictoriaMetrics/备份目标）；`/jobs` 中 1 条历史 `port.acl.apply` 失败任务为其它测试遗留数据；`/ai` 的 `ai_disabled` 属默认关闭。

## 7. UI 走查（人工查看截图）

- **风格一致性：通过。** 深藏青侧栏（品牌区、分组标题、蓝色激活项、底部连接状态）与浅灰页面底 + 白色圆角卡片 + 蓝色主按钮一致；登录/初始化页为左深色品牌介绍 + 右浅色卡片（移动端上下堆叠）。警告/严重/成功/正常分别用琥珀、红、绿语义色与 Pill/Meter 呈现；顶栏“实时数据”胶囊、面包屑、告警铃铛计数在各页一致；弹窗遮罩与层级正常（[hosts-wizard.png](shots/hosts-wizard.png)）。
- **布局问题**：仅发现上述 `/hosts` 操作列裁切；其余 16 个路由截图未见文字溢出、侧栏遮挡、元素重叠或横向滚动条（含较长的 `/timeline`、`/threats`、`/network` 与 `/ai` 双栏页）。长列表页面在 1000px 视口高度下靠近底部的内容正常纵向滚动（截图按 `fullPage:false` 截取）。

## 8. 限制与说明

- **运行环境慢启动**：本机系统 Chrome headless 会挂起；Playwright 自带 Chromium 可正常工作，但首次冷启动约 70–95 秒（新二进制加载/终端防护扫描慢），热启动 20–32 秒或更短。脚本默认 `MICROMGR_E2E_LAUNCH_TIMEOUT_MS=240000`；如首次运行较慢请等待，不要误判为挂起。期间 `pwsh` 启动也很慢，本次通过本机 Harness 的 Node 模式执行同一条仓库命令。
- **运行期间的意外**：lead 重建控制端期间（约 19:56–20:08）曾导致一轮运行在登录阶段失败（页面显示“无法连接 MicroOps 服务”，`ECONNREFUSED`，非前端缺陷）；该轮已保留 `auth.failure` 并产出 `login-failed.png`，但随后被本次成功运行覆盖/清理。最终结论以全模块接线后的本次运行为准。
- **未覆盖范围**：由于系统已初始化，未能验证 `/setup` 初始化表单的三步提交（脚本保留 `MICROMGR_E2E_ALLOW_SETUP=1` + `MICROMGR_SETUP_TOKEN` 的可选自动初始化路径，供未初始化环境使用）；未执行主机批准/拒绝（无待批准数据）、终端连接、AI 对话（默认关闭）、备份创建、用户/令牌 CRUD 等更深流程。脚本结构已按“可扩展更多流程”组织。
- **未提交内容**：`tests/e2e/node_modules`、Playwright 浏览器缓存（`%LOCALAPPDATA%\ms-playwright`）、`storageState`、日志与 JSON 报告均不入库。`tests/e2e/.gitignore` 负责忽略本目录依赖与运行产物，根 `.gitignore` 未改动。未执行 `git commit`。

## 9. 证据文件清单

截图目录：`docs/testing/evidence/m1/shots/`（24 张，均为 1440×1000 或 390×844 PNG）：

- 公开页/登录：`login.png`、`setup-desktop.png`、`mobile-login.png`、`mobile-setup.png`
- 17 个路由：`dashboard.png`、`hosts.png`、`network.png`、`alerts.png`、`probes.png`、`runbooks.png`、`batch.png`、`jobs.png`、`ssh.png`、`backup.png`、`audit.png`、`iam.png`、`selfmon.png`、`settings.png`、`ai.png`、`timeline.png`、`threats.png`
- 交互与移动端：`hosts-wizard.png`、`mobile-dashboard.png`、`mobile-dashboard-nav.png`
- 完整诊断（每路由/每 Tab 的 `pageErrors`、`consoleErrors`、`apiErrors`、布局测量、截图绝对路径、汇总与 findings）：`.tmp/e2e-shots/e2e-report.json`（ignored；由 `--report` 生成）
- 运行日志：`.tmp/e2e-run3.log`（ignored）
- E2E 工程：`tests/e2e/`（`package.json`、`package-lock.json`、`e2e.mjs`、`lib/smoke.mjs`、`playwright.config.mjs`、`specs/smoke.spec.mjs`、`README.md`、`.gitignore`）与 `scripts/qa/e2e.mjs`
