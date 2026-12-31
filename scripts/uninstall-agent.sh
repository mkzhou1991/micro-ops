#!/usr/bin/env bash
# MicroOps 主机 Agent / Helper 卸载脚本（可选交付）
# 默认只移除 systemd 单元与二进制；--purge 额外删除状态、策略、agent.env、日志及系统用户/组。
set -euo pipefail

PURGE=0
AGENT_USER="micromgr"
AGENT_GROUP="micromgr"

usage() {
  cat <<'EOF'
用法: sudo bash ./scripts/uninstall-agent.sh [--purge]

  (无参数)   停止并禁用服务，删除 systemd 单元与 /usr/local/bin/micromgr-{agent,helper}；
             保留 /var/lib/micromgr-agent、/etc/micromgr 与 /var/log/micromgr，便于重装/排障。
  --purge    额外删除上述状态/策略/日志目录，并删除 micromgr 系统用户与组。
             删除后原主机身份与策略不可恢复；重新接入需新的注册 Token 并重新审批。
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --purge) PURGE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; echo "未知参数: $1" >&2; exit 2 ;;
  esac
done

[ "$(id -u)" -eq 0 ] || { echo "请以 root 运行（sudo）" >&2; exit 1; }
command -v systemctl >/dev/null 2>&1 || { echo "未找到 systemctl" >&2; exit 1; }

echo "[uninstall] 停止并禁用服务"
systemctl disable --now micromgr-agent.service micromgr-helper.service 2>/dev/null || true

echo "[uninstall] 移除 systemd 单元"
rm -f /etc/systemd/system/micromgr-helper.service \
      /etc/systemd/system/micromgr-agent.service
systemctl daemon-reload
systemctl reset-failed micromgr-agent.service micromgr-helper.service 2>/dev/null || true

echo "[uninstall] 移除二进制"
rm -f /usr/local/bin/micromgr-agent /usr/local/bin/micromgr-helper

if [ "$PURGE" -eq 1 ]; then
  echo "[uninstall] 清理状态、策略、配置与日志（--purge）"
  rm -rf -- /var/lib/micromgr-agent /etc/micromgr /var/log/micromgr
  if id -u "$AGENT_USER" >/dev/null 2>&1; then
    userdel "$AGENT_USER" 2>/dev/null || echo "[uninstall][WARN] userdel $AGENT_USER 失败（可能有残留进程），请手工处理" >&2
  fi
  if getent group "$AGENT_GROUP" >/dev/null 2>&1; then
    groupdel "$AGENT_GROUP" 2>/dev/null || echo "[uninstall][WARN] groupdel $AGENT_GROUP 失败，请手工处理" >&2
  fi
  echo "[uninstall] 已彻底清理。控制台中的旧主机记录需管理员另行吊销/删除。"
else
  echo "[uninstall] 已移除服务与二进制；保留以下数据（如需彻底清理请加 --purge）："
  echo "  /var/lib/micromgr-agent（Agent 身份/私钥，0600）"
  echo "  /etc/micromgr（policy.json、agent.env）"
  echo "  /var/log/micromgr（登记日志）"
  echo "  系统用户/组 $AGENT_USER"
fi
