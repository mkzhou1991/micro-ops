# MicroOps E2E（独立 Playwright 冒烟工程）

本目录是独立的前端 E2E 工程，**不复用 `web/` 的依赖与锁文件**。它通过真实浏览器访问已构建并由 Go 静态提供的控制台，覆盖：管理员密码 + TOTP 登录、17 条路由渲染冒烟、导航/总览规则、关键交互（接入向导、IAM/告警/探针 Tabs）以及 1440 与 390 两种视口的公开页。

## 目录结构

| 路径 | 说明 |
| --- | --- |
| `package.json` / `package-lock.json` | 独立依赖（`playwright` + `@playwright/test`，版本锁定于 `package-lock.json`：1.66.1） |
| `e2e.mjs` | 库模式 CLI 入口（主入口） |
| `lib/smoke.mjs` | 冒烟套件实现（登录、路由、交互、移动端、报告、汇总） |
| `playwright.config.mjs` | Playwright Test 配置 |
| `specs/smoke.spec.mjs` | Playwright Test 包装用例（调用同一套 `runSmoke`） |
| `../../scripts/qa/e2e.mjs` | 仓库根包装脚本，转发参数到 `e2e.mjs` |
| `.gitignore` | 忽略本目录 `node_modules/`、`storage-state*.json`、运行产物 |

浏览器二进制安装在 Playwright 缓存目录（如 `%LOCALAPPDATA%\ms-playwright`），不进入仓库；登录后的 `storageState` 只写入系统临时目录并在结束时删除。

## 安装

```powershell
cd tests/e2e
npm install
npx playwright install chromium
```

若 npm / 浏览器下载需要代理：

```powershell
$env:HTTPS_PROXY = 'http://127.0.0.1:7897'
$env:HTTP_PROXY  = 'http://127.0.0.1:7897'
$env:npm_config_update_notifier = 'false'
npm install
npx playwright install chromium
```

## 运行

从仓库根执行（默认截图目录 `.tmp/e2e-shots`，报告写在 `<截图目录>/e2e-report.json`）：

```powershell
node scripts/qa/e2e.mjs
# 写入证据截图目录，JSON 报告留在 .tmp（避免把可变报告提交进 docs）
node scripts/qa/e2e.mjs --shots docs/testing/evidence/m1/shots --report .tmp/e2e-shots/e2e-report.json
```

也可以直接运行 `node tests/e2e/e2e.mjs [--shots DIR] [--report FILE] [--url URL] [--headed]`，或在 `tests/e2e` 下执行 `npm test` / `npx playwright test`。

退出码：`0` 全部通过；`1` 有失败项（路由、公开页、交互、规则或移动端检查）；`2` 致命错误（如浏览器未启动）。

## 环境变量

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `MICROMGR_URL` | `http://127.0.0.1:18080` | 被测控制台地址 |
| `MICROMGR_ADMIN_USER` | `admin` | 管理员用户名 |
| `MICROMGR_ADMIN_PASSWORD` | 本地测试默认值（见 `lib/smoke.mjs`，仅本地） | 管理员密码，生产/共享环境务必用环境变量覆盖 |
| `MICROMGR_TOTP_SECRET` | 读取 `.tmp/dev-session.json` 的 `totp_secret`（仅本地） | Base32 TOTP secret；不会写入报告或日志 |
| `SHOT_DIR` / `--shots` | `.tmp/e2e-shots` | 截图目录；相对路径基于仓库根 |
| `E2E_REPORT` / `--report` | `<SHOT_DIR>/e2e-report.json` | JSON 报告路径；相对路径基于仓库根 |
| `MICROMGR_E2E_LAUNCH_TIMEOUT_MS` | `240000` | 浏览器启动超时；首次启动新二进制/终端防护扫描时可能需要 1–3 分钟 |
| `MICROMGR_E2E_CREATE_TOKEN=0` | 开启 | 跳过 `/hosts` 接入向导中真实的 `POST /api/v1/enrollment-tokens`（仅验证向导出现） |
| `MICROMGR_E2E_ALLOW_SETUP=1` | 关闭 | 当 `setup/status.initialized=false` 时自动走 `/setup`；还需 `MICROMGR_SETUP_TOKEN`，可选 `MICROMGR_SETUP_EMAIL` |
| `MICROMGR_BROWSER_CHANNEL` | `chromium` | Chromium 通道；设为空使用 Playwright 默认（headless shell） |
| `MICROMGR_BROWSER_EXE` | 未设置 | 显式指定浏览器可执行文件（覆盖通道） |

## 报告与判定口径

- 每个路由/公开页/交互阶段使用独立的诊断桶：`pageErrors`（未捕获异常）、`consoleErrors`、`consoleWarnings`、`apiErrors`（`/api/` 下的 4xx/5xx）、`requestFailures`。
- 浏览器针对失败请求自动打印的 `Failed to load resource...` 归入 `networkConsoleErrors`，**不当作 JS 异常**；API 4xx/5xx 单独汇总到 `summary.pendingApi` 并按状态分类（404/501 待后端实现，5xx 后端异常等），同时保留出现在哪些路由/阶段。
- 路由通过条件：无 `pageerror`、非空白/未停留在启动屏、最终路径与预期一致；错误空态或接口 404 仍算渲染成功。
- 公开页通过条件：无 `pageerror`、无 JS 级 console error、非空白；移动端额外要求 `document.documentElement.scrollWidth <= window.innerWidth + 2`。
- 交互通过条件：预期按钮/Tab 出现且可点击、模态框可打开并关闭、无 JS 运行时异常；不会把接口 404 当作前端交互失败（但会记录 API 结果）。
- `/hosts` 向导中真实创建令牌时，**只记录 `prefix`、过期时间、状态码和响应字段名**，原始 token / 安装命令 / 账号恢复码等一律不写入报告或日志。
- 报告中的截图条目同时包含相对路径（相对仓库根）和 `absolutePath`。

## 说明

- 默认使用 `channel: 'chromium'`（完整 Chromium 的新 headless 实现），因为本机 headless shell 首次启动更慢；启动超时默认 240s。
- 当系统未初始化时 `/setup` 会停留在初始化表单；若未设置 `MICROMGR_E2E_ALLOW_SETUP=1`，套件会记录 `auth.failure.stage='setup_required'` 并仍输出公开页证据与报告。
- 登录后只做冒烟所需的最小真实写入：创建一个带备注的接入令牌（不批准任何主机、不创建/修改用户）。
