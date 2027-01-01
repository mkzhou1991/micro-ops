#!/usr/bin/env bash
# MicroOps 主机 Agent / Helper 安装脚本
#
# 受支持环境：带 systemd 的 Linux（root 执行）。脚本做四件事：
#   1. 安装 micromgr-agent / micromgr-helper 到 /usr/local/bin（校验 SHA-256）；
#   2. 创建 micromgr 系统用户、目录与 root 所有的 helper 策略；
#   3. 安装 systemd 单元与 /etc/micromgr/agent.env（只含非秘密引导参数）；
#   4. 若提供一次性注册 Token：以 micromgr 用户后台完成首次登记（token 只存在于
#      该次登记进程的环境变量，不写入磁盘/unit/日志），确认状态文件生成后停止
#      该临时进程，再启用长期运行的 micromgr-agent.service。
#
# 不提供 Token 时只完成安装并打印后续登记步骤；不会启用未登记的 agent。

set -euo pipefail
umask 077

AGENT_USER="micromgr"
AGENT_GROUP="micromgr"
DATA_DIR="/var/lib/micromgr-agent"
STATE_FILE="$DATA_DIR/agent.json"
ETC_DIR="/etc/micromgr"
POLICY_FILE="$ETC_DIR/policy.json"
AGENT_ENV_FILE="$ETC_DIR/agent.env"
RUN_DIR="/run/micromgr"
HELPER_SOCKET="$RUN_DIR/helper.sock"
BIN_DIR="/usr/local/bin"
UNIT_DIR="/etc/systemd/system"
ENROLL_LOG_DIR="/var/log/micromgr"
ENROLL_LOG="$ENROLL_LOG_DIR/agent-enroll.log"

# CLI 与环境变量（环境变量作为默认值，命令行优先）
SERVER="${MICROMGR_AGENT_SERVER:-}"
CA_URL="${MICROMGR_AGENT_CA_URL:-}"
CA_SHA256="${MICROMGR_AGENT_CA_SHA256:-}"
TOKEN="${MICROMGR_ENROLL_TOKEN:-}"
BINARY_DIR="${MICROMGR_AGENT_BINARY_DIR:-}"
DOWNLOAD_BASE_URL=""
VERSION=""
SHA_AGENT=""
SHA_HELPER=""
ALLOW_UNVERIFIED=0
POLICY_SRC=""
ENABLE_TERMINAL=0
TERMINAL_USERS_IN=""
SYSTEMD_SRC=""
ENROLL_TIMEOUT="${MICROMGR_ENROLL_TIMEOUT:-30}"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
SCRIPT_PATH="$SCRIPT_DIR/$(basename -- "${BASH_SOURCE[0]}")"
POLICY_DEFAULT_UNITS='["nginx.service", "docker.service", "postgresql.service", "redis.service"]'
TMP_WORK=""

info() { printf '[install] %s\n' "$*"; }
warn() { printf '[install][WARN] %s\n' "$*" >&2; }

die() {
  printf '[install][ERROR] %s\n' "$*" >&2
  exit 1
}

cleanup() {
  if [ -n "${TMP_WORK:-}" ] && [ -d "$TMP_WORK" ]; then
    rm -rf -- "$TMP_WORK"
  fi
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
用法: sudo bash ./scripts/install-agent.sh [选项]

二进制来源（二选一；都未指定时默认 --binary-dir <脚本目录>/../bin）:
  --binary-dir DIR            从本地目录安装 micromgr-agent 与 micromgr-helper
  --download-base-url URL     从 URL 前缀下载这两个二进制（https://）
  --version TAG               与 --download-base-url 合用：下载地址变为 URL/TAG/micromgr-agent
  --sha256-agent HEX          期望的 micromgr-agent SHA-256（下载时必填）
  --sha256-helper HEX         期望的 micromgr-helper SHA-256（下载时必填）
  --allow-unverified          仅测试：允许下载时缺少校验和/使用 http（生产禁止）

登记参数（也可用同名环境变量：MICROMGR_AGENT_SERVER、MICROMGR_AGENT_CA_URL、
MICROMGR_AGENT_CA_SHA256、MICROMGR_ENROLL_TOKEN）:
  --server HOST:PORT          Agent 网关地址（控制端 8443 的对外可达地址）
  --ca-url URL                首次登记下载平台 CA 的地址（.../api/v1/pki/ca）
  --ca-sha256 HEX             平台 CA 证书 DER 的 SHA-256 指纹（64 位十六进制）
  --token TOKEN               一次性注册 Token；只用于本次登记，不落盘、不写 unit
  --enroll-timeout SECONDS    等待登记状态文件生成的上限（默认 30 秒）

安装选项:
  --helper-policy FILE        使用指定的本地 JSON 作为 /etc/micromgr/policy.json
                              （其中 agent_uid 必须等于实际 micromgr UID）
  --enable-terminal           生成内置策略时开启 allow_terminal（需配合 --terminal-users）
  --terminal-users LIST       逗号分隔的终端 OS 用户列表（如 ops,deploy）
  --systemd-dir DIR           指定 micromgr-helper.service / micromgr-agent.service 所在目录
                              （默认 <脚本目录>/../deploy/systemd）
  -h, --help                  显示本帮助

已安装主机补登记时可再用 --binary-dir /usr/local/bin 作为二进制来源。
系统策略文件已存在时不会被覆盖，脚本只校验其 agent_uid 并提示。
任何下载若未提供对应 SHA-256 或使用 http，脚本都会退出（除非显式 --allow-unverified）。
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --server)
      [ $# -ge 2 ] || die "--server 缺少参数"
      SERVER="$2"; shift 2 ;;
    --ca-url)
      [ $# -ge 2 ] || die "--ca-url 缺少参数"
      CA_URL="$2"; shift 2 ;;
    --ca-sha256)
      [ $# -ge 2 ] || die "--ca-sha256 缺少参数"
      CA_SHA256="$2"; shift 2 ;;
    --token)
      [ $# -ge 2 ] || die "--token 缺少参数"
      TOKEN="$2"; shift 2 ;;
    --binary-dir)
      [ $# -ge 2 ] || die "--binary-dir 缺少参数"
      BINARY_DIR="$2"; shift 2 ;;
    --download-base-url)
      [ $# -ge 2 ] || die "--download-base-url 缺少参数"
      DOWNLOAD_BASE_URL="$2"; shift 2 ;;
    --version)
      [ $# -ge 2 ] || die "--version 缺少参数"
      VERSION="$2"; shift 2 ;;
    --sha256-agent)
      [ $# -ge 2 ] || die "--sha256-agent 缺少参数"
      SHA_AGENT="$2"; shift 2 ;;
    --sha256-helper)
      [ $# -ge 2 ] || die "--sha256-helper 缺少参数"
      SHA_HELPER="$2"; shift 2 ;;
    --allow-unverified)
      ALLOW_UNVERIFIED=1; shift ;;
    --helper-policy)
      [ $# -ge 2 ] || die "--helper-policy 缺少参数"
      POLICY_SRC="$2"; shift 2 ;;
    --enable-terminal)
      ENABLE_TERMINAL=1; shift ;;
    --terminal-users)
      [ $# -ge 2 ] || die "--terminal-users 缺少参数"
      TERMINAL_USERS_IN="$2"; shift 2 ;;
    --systemd-dir)
      [ $# -ge 2 ] || die "--systemd-dir 缺少参数"
      SYSTEMD_SRC="$2"; shift 2 ;;
    --enroll-timeout)
      [ $# -ge 2 ] || die "--enroll-timeout 缺少参数"
      ENROLL_TIMEOUT="$2"; shift 2 ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      usage >&2
      die "未知参数: $1" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "请以 root 运行（sudo）"
command -v systemctl >/dev/null 2>&1 || die "本脚本要求 systemd（未找到 systemctl）"
command -v useradd >/dev/null 2>&1 || die "未找到 useradd（需要 shadow-utils）"
command -v install >/dev/null 2>&1 || die "未找到 install"
command -v sha256sum >/dev/null 2>&1 || die "未找到 sha256sum"

case "$ENROLL_TIMEOUT" in
  ''|*[!0-9]*) die "--enroll-timeout 必须是正整数" ;;
esac
[ "$ENROLL_TIMEOUT" -ge 1 ] || die "--enroll-timeout 必须 >= 1"

lower_hex() { printf '%s' "$1" | tr 'A-F' 'a-f'; }

normalize_sha() {
  local value name="$1" raw="$2"
  if [ -z "$raw" ]; then
    printf ''
    return 0
  fi
  value="$(lower_hex "$raw")"
  [[ "$value" =~ ^[0-9a-f]{64}$ ]] || die "$name 必须是 64 位十六进制 SHA-256"
  printf '%s' "$value"
}

SHA_AGENT="$(normalize_sha --sha256-agent "$SHA_AGENT")"
SHA_HELPER="$(normalize_sha --sha256-helper "$SHA_HELPER")"
CA_SHA256="$(normalize_sha --ca-sha256 "$CA_SHA256")"

if [ -n "$DOWNLOAD_BASE_URL" ] && [ -n "$BINARY_DIR" ]; then
  die "--download-base-url 与 --binary-dir 不能同时使用"
fi
if [ -n "$VERSION" ] && [ -z "$DOWNLOAD_BASE_URL" ]; then
  die "--version 只能与 --download-base-url 一起使用"
fi
if [ -n "$POLICY_SRC" ] && [ "$ENABLE_TERMINAL" -eq 1 ]; then
  die "--enable-terminal 只作用于内置生成策略；使用 --helper-policy 时请直接编辑该文件"
fi
if [ -n "$TERMINAL_USERS_IN" ] && [ "$ENABLE_TERMINAL" -ne 1 ]; then
  die "--terminal-users 需要同时指定 --enable-terminal"
fi

# 三个引导参数必须同时提供或全部留空（全部留空表示沿用已有 agent.env）。
if [ -n "$SERVER" ] || [ -n "$CA_URL" ] || [ -n "$CA_SHA256" ]; then
  [ -n "$SERVER" ] || die "缺少 --server（或环境变量 MICROMGR_AGENT_SERVER）"
  [ -n "$CA_URL" ] || die "缺少 --ca-url（或环境变量 MICROMGR_AGENT_CA_URL）"
  [ -n "$CA_SHA256" ] || die "缺少 --ca-sha256（或环境变量 MICROMGR_AGENT_CA_SHA256）"
  # Bash 4.2 (CentOS/RHEL 7) treats \[ inside a bracket expression differently
  # from newer Bash releases; use an alternation so IPv4/hostnames and bracketed
  # IPv6 literals are accepted there as well. A port is required.
  [[ "$SERVER" =~ ^([A-Za-z0-9._:-]+|\[[0-9A-Fa-f:]+\]):[0-9]+$ ]] || die "--server 格式不合法（应为 host:port）"
  [[ "$CA_URL" =~ ^https?://[^[:space:]\"\\]+$ ]] || die "--ca-url 应为 http(s):// URL 且不含空白/引号"
  if [[ "$CA_URL" == http://* ]]; then
    warn "CA 下载 URL 使用明文 HTTP；首次登记时依赖 --ca-sha256 指纹校验，生产建议改为 HTTPS 反向代理地址"
  fi
fi
if [ -n "$TOKEN" ]; then
  [ -n "$SERVER" ] || die "提供 --token/MICROMGR_ENROLL_TOKEN 时必须同时提供 --server、--ca-url、--ca-sha256"
fi

# ---- 解析并安装二进制 -------------------------------------------------------
if [ -n "$DOWNLOAD_BASE_URL" ]; then
  case "$DOWNLOAD_BASE_URL" in
    https://*) ;;
    http://*)
      [ "$ALLOW_UNVERIFIED" -eq 1 ] || die "下载地址必须为 https://（测试环境才可 --allow-unverified 使用 http）" ;;
    *) die "--download-base-url 必须是 http(s):// 地址" ;;
  esac
  if [ "$ALLOW_UNVERIFIED" -ne 1 ]; then
    [ -n "$SHA_AGENT" ] || die "远程下载需要 --sha256-agent（或显式 --allow-unverified，仅测试）"
    [ -n "$SHA_HELPER" ] || die "远程下载需要 --sha256-helper（或显式 --allow-unverified，仅测试）"
  else
    warn "已指定 --allow-unverified：跳过缺失的校验和要求，仅可用于测试！"
  fi
fi

TMP_WORK="$(mktemp -d "${TMPDIR:-/tmp}/micromgr-install.XXXXXX")"

fetch_file() {
  local url="$1" out="$2"
  case "$url" in
    https://*) ;;
    http://*) [ "$ALLOW_UNVERIFIED" -eq 1 ] || die "拒绝明文 HTTP 下载: $url" ;;
    *) die "不支持的下载地址: $url" ;;
  esac
  info "下载 $url"
  if command -v curl >/dev/null 2>&1; then
    if [ "$ALLOW_UNVERIFIED" -eq 1 ]; then
      curl -fsSL --retry 2 --connect-timeout 10 -o "$out" "$url" || die "下载失败: $url"
    else
      curl -fsSL --proto '=https' --tlsv1.2 --retry 2 --connect-timeout 10 -o "$out" "$url" || die "下载失败: $url"
    fi
  elif command -v wget >/dev/null 2>&1; then
    wget -q -T 20 -O "$out" "$url" || die "下载失败: $url"
  else
    die "需要 curl 或 wget 才能下载二进制"
  fi
}

if [ -n "$DOWNLOAD_BASE_URL" ]; then
  BASE="${DOWNLOAD_BASE_URL%/}"
  if [ -n "$VERSION" ]; then
    VERSION_CLEAN="${VERSION#/}"; VERSION_CLEAN="${VERSION_CLEAN%/}"
    [[ "$VERSION_CLEAN" =~ ^[A-Za-z0-9._-]+$ ]] || die "--version 只允许字母、数字、点、下划线和短横线"
    BASE="$BASE/$VERSION_CLEAN"
  fi
  fetch_file "$BASE/micromgr-agent" "$TMP_WORK/src-agent"
  fetch_file "$BASE/micromgr-helper" "$TMP_WORK/src-helper"
  SRC_AGENT="$TMP_WORK/src-agent"
  SRC_HELPER="$TMP_WORK/src-helper"
else
  if [ -z "$BINARY_DIR" ]; then
    BINARY_DIR="$SCRIPT_DIR/../bin"
    if [ ! -f "$BINARY_DIR/micromgr-agent" ] || [ ! -f "$BINARY_DIR/micromgr-helper" ]; then
      die "默认目录 $BINARY_DIR 中没有 micromgr-agent/micromgr-helper；请用 --binary-dir 指定，或先构建这两个二进制"
    fi
  fi
  SRC_AGENT="$BINARY_DIR/micromgr-agent"
  SRC_HELPER="$BINARY_DIR/micromgr-helper"
  [ -f "$SRC_AGENT" ] || die "找不到 $SRC_AGENT"
  [ -f "$SRC_HELPER" ] || die "找不到 $SRC_HELPER"
fi

verify_sha() {
  local file="$1" want="$2" name="$3"
  [ -n "$want" ] || return 0
  local got
  got="$(sha256sum "$file" | awk '{print $1}')"
  [ "$got" = "$want" ] || die "$name SHA-256 不匹配：期望 $want，实际 $got（拒绝安装）"
  info "$name SHA-256 校验通过"
}

verify_sha "$SRC_AGENT" "$SHA_AGENT" "micromgr-agent"
verify_sha "$SRC_HELPER" "$SHA_HELPER" "micromgr-helper"

# systemd 单元来源（先校验，避免装了一半才失败）。
if [ -z "$SYSTEMD_SRC" ]; then
  if [ -f "$SCRIPT_DIR/../deploy/systemd/micromgr-helper.service" ] && \
     [ -f "$SCRIPT_DIR/../deploy/systemd/micromgr-agent.service" ]; then
    SYSTEMD_SRC="$SCRIPT_DIR/../deploy/systemd"
  else
    die "找不到部署单元；请用 --systemd-dir 指定包含 micromgr-helper.service 与 micromgr-agent.service 的目录"
  fi
fi
[ -f "$SYSTEMD_SRC/micromgr-helper.service" ] || die "缺少 $SYSTEMD_SRC/micromgr-helper.service"
[ -f "$SYSTEMD_SRC/micromgr-agent.service" ] || die "缺少 $SYSTEMD_SRC/micromgr-agent.service"

# ---- 用户、组、目录 ---------------------------------------------------------
if ! getent group "$AGENT_GROUP" >/dev/null 2>&1; then
  groupadd --system "$AGENT_GROUP" || die "创建系统组 $AGENT_GROUP 失败"
  info "已创建系统组 $AGENT_GROUP"
fi
if ! id -u "$AGENT_USER" >/dev/null 2>&1; then
  NOLOGIN="$(command -v nologin || true)"
  [ -n "$NOLOGIN" ] || NOLOGIN="/bin/false"
  useradd --system --gid "$AGENT_GROUP" --home-dir "$DATA_DIR" --no-create-home \
    --shell "$NOLOGIN" --comment "MicroOps agent" "$AGENT_USER" || die "创建系统用户 $AGENT_USER 失败"
  info "已创建系统用户 $AGENT_USER"
fi
AGENT_UID="$(id -u "$AGENT_USER")"

install -d -m 0755 -o root -g root "$ETC_DIR"
install -d -m 0755 -o root -g root "$ENROLL_LOG_DIR"
install -d -m 0750 -o root -g "$AGENT_GROUP" "$RUN_DIR"
install -d -m 0700 -o "$AGENT_USER" -g "$AGENT_GROUP" "$DATA_DIR"
# 对已存在目录也强制修正权限/属主（install -d 不保证修正已有目录）。
chown root:"$AGENT_GROUP" "$RUN_DIR"
chmod 0750 "$RUN_DIR"
chown "$AGENT_USER:$AGENT_GROUP" "$DATA_DIR"
chmod 0700 "$DATA_DIR"

# ---- 安装二进制（同目录临时文件 + rename，运行中的旧进程不受影响） ----------
install_binary() {
  local src="$1" dest="$2" tmp
  tmp="$dest.micromgr-new.$$"
  install -m 0755 -o root -g root "$src" "$tmp"
  mv -f -- "$tmp" "$dest"
}

install_binary "$SRC_AGENT" "$BIN_DIR/micromgr-agent"
install_binary "$SRC_HELPER" "$BIN_DIR/micromgr-helper"
info "已安装 $BIN_DIR/micromgr-agent 与 $BIN_DIR/micromgr-helper"

# ---- helper 本地策略 --------------------------------------------------------
policy_uid_matches() {
  local file="$1"
  grep -Eq '"agent_uid"[[:space:]]*:[[:space:]]*'"$AGENT_UID"'([[:space:]]*[,}])' "$file"
}

USERS_JSON=""
if [ "$ENABLE_TERMINAL" -eq 1 ]; then
  [ -n "$TERMINAL_USERS_IN" ] || die "--enable-terminal 需要 --terminal-users（如 ops,deploy）"
  IFS=',' read -r -a _terminal_users <<< "$TERMINAL_USERS_IN"
  for raw_user in "${_terminal_users[@]}"; do
    user="${raw_user//[[:space:]]/}"
    [ -n "$user" ] || continue
    [[ "$user" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || die "--terminal-users 中的用户名不合法: $raw_user"
    if ! id -u "$user" >/dev/null 2>&1; then
      warn "终端用户 $user 当前不存在；在创建该 OS 用户前 Web 终端无法以其身份登录"
    fi
    if [ -n "$USERS_JSON" ]; then USERS_JSON="$USERS_JSON, "; fi
    USERS_JSON="$USERS_JSON\"$user\""
  done
  [ -n "$USERS_JSON" ] || die "--terminal-users 不能为空"
fi

if [ -e "$POLICY_FILE" ]; then
  info "$POLICY_FILE 已存在，保持不变（不覆盖）。"
  if ! policy_uid_matches "$POLICY_FILE"; then
    die "现有 $POLICY_FILE 的 agent_uid 不等于实际 micromgr UID ($AGENT_UID)；请手工修正后重跑（本脚本不覆盖现有策略）"
  fi
  if [ -n "$POLICY_SRC" ] || [ "$ENABLE_TERMINAL" -eq 1 ]; then
    warn "因策略文件已存在，本次的 --helper-policy / --enable-terminal 未生效；如需调整请手工编辑并重启 micromgr-helper"
  fi
else
  if [ -n "$POLICY_SRC" ]; then
    [ -f "$POLICY_SRC" ] || die "找不到 --helper-policy 文件: $POLICY_SRC"
    policy_uid_matches "$POLICY_SRC" || \
      die "--helper-policy 文件必须把 agent_uid 设为实际 micromgr UID ($AGENT_UID)；可用 id -u micromgr 确认"
    install -m 0600 -o root -g root "$POLICY_SRC" "$POLICY_FILE"
  else
    ENABLE_TERMINAL_BOOL="false"
    if [ "$ENABLE_TERMINAL" -eq 1 ]; then ENABLE_TERMINAL_BOOL="true"; fi
    cat > "$TMP_WORK/policy.json" <<EOF
{
  "allow_service_manage": false,
  "allow_container_manage": false,
  "allow_cleanup": false,
  "allow_process_signal": false,
  "allow_port_acl": false,
  "allow_terminal": $ENABLE_TERMINAL_BOOL,
  "allowed_units": $POLICY_DEFAULT_UNITS,
  "terminal_users": [$USERS_JSON],
  "agent_uid": $AGENT_UID,
  "docker_socket": "/var/run/docker.sock"
}
EOF
    install -m 0600 -o root -g root "$TMP_WORK/policy.json" "$POLICY_FILE"
  fi
  info "已写入 $POLICY_FILE（root:root 0600，agent_uid=$AGENT_UID；所有写开关初始为 false）"
fi

# ---- systemd 单元与 agent.env ----------------------------------------------
install -m 0644 -o root -g root "$SYSTEMD_SRC/micromgr-helper.service" "$UNIT_DIR/micromgr-helper.service"
install -m 0644 -o root -g root "$SYSTEMD_SRC/micromgr-agent.service" "$UNIT_DIR/micromgr-agent.service"
info "已安装 systemd 单元到 $UNIT_DIR"

if [ -n "$SERVER" ]; then
  {
    printf '# MicroOps agent bootstrap settings. Non-secret only; NEVER put enrollment tokens here.\n'
    printf 'MICROMGR_AGENT_SERVER=%s\n' "$SERVER"
    printf 'MICROMGR_AGENT_CA_URL=%s\n' "$CA_URL"
    printf 'MICROMGR_AGENT_CA_SHA256=%s\n' "$CA_SHA256"
  } > "$TMP_WORK/agent.env"
  install -m 0600 -o root -g "$AGENT_GROUP" "$TMP_WORK/agent.env" "$AGENT_ENV_FILE"
  info "已写入 $AGENT_ENV_FILE（root:$AGENT_GROUP 0600，不含 Token）"
elif [ ! -f "$AGENT_ENV_FILE" ]; then
  warn "未提供 --server/--ca-url/--ca-sha256，且 $AGENT_ENV_FILE 尚不存在；agent 服务在补齐前无法启动"
fi

systemctl daemon-reload

# ---- helper 启动（策略或 socket 失败时不继续启用 agent） --------------------
start_helper() {
  systemctl enable micromgr-helper.service >/dev/null 2>&1 || die "启用 micromgr-helper.service 失败"
  if ! systemctl restart micromgr-helper.service; then
    systemctl --no-pager --full status micromgr-helper.service >&2 || true
    die "micromgr-helper.service 启动失败（常见原因：策略 JSON 不合法、socket 目录权限、端口/单元错误）"
  fi
  local i=0
  while [ "$i" -lt 75 ]; do
    if [ -S "$HELPER_SOCKET" ]; then
      return 0
    fi
    sleep 0.2
    i=$((i + 1))
  done
  warn "等待 $HELPER_SOCKET 超时，helper 日志如下："
  journalctl -u micromgr-helper.service -n 30 --no-pager >&2 || true
  return 1
}

start_helper || die "helper socket 未就绪；未启用 micromgr-agent.service"

if [ "$ENABLE_TERMINAL" -eq 1 ]; then
  warn "已开启 allow_terminal，但随附的 micromgr-helper.service 仍是无终端加固档（ProtectHome=true、ProtectSystem=strict）。"
  warn "这会让终端看不到 /home 且无法修改 /etc；请按 docs/deployment.md 的“启用 Web 终端”调整 systemd 后再使用。"
fi

# ---- 登记状态检查 -----------------------------------------------------------
state_file_valid() {
  [ -s "$STATE_FILE" ] || return 1
  grep -q '"host_id"' "$STATE_FILE" || return 1
  grep -q '"client_cert_pem"' "$STATE_FILE" || return 1
  grep -q '"client_key_pem"' "$STATE_FILE" || return 1
  grep -q '"ca_cert_pem"' "$STATE_FILE" || return 1
  return 0
}

show_enroll_log() {
  [ -f "$ENROLL_LOG" ] || return 0
  printf '%s\n' '----- agent 登记日志（末 20 行，Token 已脱敏）-----' >&2
  tail -n 20 "$ENROLL_LOG" 2>/dev/null | while IFS= read -r line; do
    if [ -n "${TOKEN:-}" ]; then
      printf '%s\n' "${line//"$TOKEN"/***}" >&2
    else
      printf '%s\n' "$line" >&2
    fi
  done
  printf '%s\n' '------------------------------------------------' >&2
}

print_manual_steps() {
  local srv="${SERVER:-<control-plane-host>:8443}"
  local ca="${CA_URL:-http://<control-plane-host>:8080/api/v1/pki/ca}"
  local fp="${CA_SHA256:-<ca-sha256>}"
  cat <<EOF

[尚未登记] 未找到有效的 $STATE_FILE，因此没有启用 micromgr-agent.service。
下一步：
 1. 在 Web 控制台「主机接入」生成一次性注册 Token，并记下页面给出的 CA 指纹。
 2. 推荐用本脚本补登记（--binary-dir /usr/local/bin 复用已安装的二进制）：
      read -rsp 'Enrollment token: ' MICROMGR_ENROLL_TOKEN; echo; export MICROMGR_ENROLL_TOKEN
      sudo -E bash $SCRIPT_PATH --binary-dir /usr/local/bin \\
        --server '$srv' --ca-url '$ca' --ca-sha256 '$fp'
    （也可以直接把 --token 传给脚本；token 只用于本次登记，不写入 unit 或 agent.env。）
 3. 或手工登记（token 仅作为该进程的环境变量，命令结束后自动消失）：
      sudo -u $AGENT_USER env MICROMGR_ENROLL_TOKEN='<一次性token>' \\
        $BIN_DIR/micromgr-agent --server '$srv' --ca-url '$ca' --ca-sha256 '$fp' \\
        --data-dir '$DATA_DIR' --helper-socket '$HELPER_SOCKET'
    看到日志出现 "enrollment accepted"（主机进入 pending）后按 Ctrl-C；
    确认 $STATE_FILE 已生成且属主为 $AGENT_USER，然后执行：
      sudo systemctl enable --now micromgr-agent.service
 4. 在控制台核对名称/IP/证书指纹后批准待处理主机；批准后 agent 会自动建立出站 mTLS Tunnel。
EOF
}

run_enroll() {
  local as_agent=()
  # Prefer runuser: util-linux 2.23 on CentOS/RHEL 7 only accepts numeric IDs
  # for setpriv --reuid/--regid and lacks --init-groups.
  if command -v runuser >/dev/null 2>&1; then
    as_agent=(runuser -u "$AGENT_USER" --)
  elif command -v setpriv >/dev/null 2>&1; then
    AGENT_GID="$(id -g "$AGENT_USER")"
    as_agent=(setpriv --reuid="$AGENT_UID" --regid="$AGENT_GID" --clear-groups)
  else
    die "需要 util-linux 的 setpriv 或 runuser 才能以 $AGENT_USER 身份登记"
  fi

  : > "$ENROLL_LOG"
  chown root:root "$ENROLL_LOG"
  chmod 0600 "$ENROLL_LOG"
  info "以 $AGENT_USER 身份完成首次登记（Token 仅在本次进程环境中，最多等待 ${ENROLL_TIMEOUT}s）"

  (
    export MICROMGR_ENROLL_TOKEN="$TOKEN"
    export MICROMGR_AGENT_SERVER="$SERVER"
    export MICROMGR_AGENT_CA_URL="$CA_URL"
    export MICROMGR_AGENT_CA_SHA256="$CA_SHA256"
    export MICROMGR_AGENT_DATA_DIR="$DATA_DIR"
    export MICROMGR_HELPER_SOCKET="$HELPER_SOCKET"
    export HOME="$DATA_DIR"
    exec "${as_agent[@]}" "$BIN_DIR/micromgr-agent"
  ) >>"$ENROLL_LOG" 2>&1 &
  local pid=$!

  local waited=0
  local limit=$((ENROLL_TIMEOUT * 5))
  while kill -0 "$pid" 2>/dev/null; do
    if state_file_valid; then
      sleep 0.4
      break
    fi
    if [ "$waited" -ge "$limit" ]; then
      break
    fi
    sleep 0.2
    waited=$((waited + 1))
  done

  if kill -0 "$pid" 2>/dev/null; then
    kill -TERM "$pid" 2>/dev/null || true
    local j=0
    while kill -0 "$pid" 2>/dev/null && [ "$j" -lt 25 ]; do
      sleep 0.2
      j=$((j + 1))
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -KILL "$pid" 2>/dev/null || true
    fi
  fi
  wait "$pid" 2>/dev/null || true

  state_file_valid
}

start_agent() {
  [ -f "$AGENT_ENV_FILE" ] || die "缺少 $AGENT_ENV_FILE；请带 --server/--ca-url/--ca-sha256 重新运行以写入非秘密引导配置"
  [ -x "$BIN_DIR/micromgr-agent" ] || die "缺少可执行文件 $BIN_DIR/micromgr-agent"
  state_file_valid || die "缺少有效的 $STATE_FILE，拒绝启用 micromgr-agent.service"
  # 状态文件只存放 Agent 证书/私钥等身份数据，必须仅 micromgr 可读。
  chown "$AGENT_USER:$AGENT_GROUP" "$STATE_FILE"
  chmod 0600 "$STATE_FILE"

  systemctl enable micromgr-agent.service >/dev/null 2>&1 || die "启用 micromgr-agent.service 失败"
  if ! systemctl restart micromgr-agent.service; then
    journalctl -u micromgr-agent.service -n 30 --no-pager >&2 || true
    die "micromgr-agent.service 启动失败"
  fi
  sleep 1
  if ! systemctl is-active --quiet micromgr-agent.service; then
    journalctl -u micromgr-agent.service -n 30 --no-pager >&2 || true
    die "micromgr-agent.service 未保持运行"
  fi
  info "micromgr-agent.service 已启用并运行；首次登记后请在控制台核对指纹并批准（pending）"
}

if state_file_valid; then
  info "检测到有效登记状态 $STATE_FILE，跳过登记"
  if [ -n "$TOKEN" ]; then
    info "已存在登记状态，传入的一次性 Token 未被使用（不会写入任何文件）"
  fi
  start_agent
elif [ -n "$TOKEN" ]; then
  if [ -s "$STATE_FILE" ]; then
    warn "现有 $STATE_FILE 不完整，将重新登记并覆盖"
    rm -f -- "$STATE_FILE"
  fi
  if run_enroll; then
    info "登记成功：状态文件已生成（主机等待管理员批准）"
    start_agent
  else
    show_enroll_log
    warn "登记未完成：未生成有效 $STATE_FILE，micromgr-agent.service 未启用。"
    warn "请检查 Token 是否一次性/未过期、--server 与 --ca-url 是否可达、--ca-sha256 是否与控制台一致，然后重跑。"
    warn "登记日志：$ENROLL_LOG（root 0600）"
    exit 1
  fi
else
  print_manual_steps
fi
