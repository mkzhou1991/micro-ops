# 结论：修后交付

活跃文档已无 `≤20 台 / 50 台压测 / 1C2G` 漏改（仅历史 strikethrough 与讨论记录）；PG/SQLite 双档、120/300 台容量与预算数字自洽；Demo 120/300 规模切换、总览上限、分页、拓扑与样本说明均核对通过。必须修以下 2 项：

1. **02 §13.2 docker-compose 与附录 C `MICROMGR_DATABASE_URL` 缺数据库密码**：`postgres` 服务用 `POSTGRES_PASSWORD_FILE: /run/secrets/pg_password` 设置密码（PG16 默认 scram-sha-256 认证），但连接串 `postgres://micromgr@postgres:5432/micromgr?sslmode=disable` 未带密码也未配置 `PGPASSFILE`，控制端启动即鉴权失败 → 给 `micromgr` 挂载只读 `pgpass` 文件并设 `PGPASSFILE`（或将密码由 secret 注入连接串），附录 C 同步说明凭据来源。

2. **demo/src/app-core.js:1119 总览风险条「主机在线」跳转**：`onclick="go('hosts',{hostFilter:'all'})"` 只改 `hostFilter`，未清除上次在主机页留下的 `hostGroup` / `hostQuickFilter` / `hostSearch` / `hostPage`；从筛选后的主机页返回总览再点该卡片会落入残留筛选，与风险条显示的「120 / 120 在线」不符 → 改为调用统一重置函数（重置分组、快捷筛选、搜索与分页，并设 `hostFilter:'all'`）。
