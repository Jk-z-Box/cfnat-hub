#!/usr/bin/env bash
set -euo pipefail

REPO="${CFNAT_HUB_REPO:-Jk-z-Box/cfnat-hub}"
REF="${CFNAT_HUB_REF:-main}"
BASE_URL="https://raw.githubusercontent.com/${REPO}/${REF}/server"

APP_NAME="shodan-ip-panel"
APP_DIR="/opt/${APP_NAME}"
DATA_DIR="/var/lib/${APP_NAME}"
BIN_PATH="${APP_DIR}/cfnat-hub-server"
SERVICE_FILE="/etc/systemd/system/${APP_NAME}.service"
BIND="${SHODAN_PANEL_BIND:-0.0.0.0}"
PORT="${SHODAN_PANEL_PORT:-}"

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 运行：curl -fsSL https://raw.githubusercontent.com/${REPO}/${REF}/server/scripts/deploy-server.sh | sudo bash"
  exit 1
fi

if ! command -v systemctl >/dev/null 2>&1; then
  echo "错误：管理端当前仅支持 systemd Linux 服务器。"
  exit 1
fi

need_cmd() { command -v "$1" >/dev/null 2>&1; }

install_deps() {
  local missing=0
  for c in curl sha256sum tar; do
    need_cmd "$c" || missing=1
  done
  [ "$missing" -eq 0 ] && return 0
  if need_cmd apt-get; then
    apt-get update && apt-get install -y curl coreutils tar ca-certificates
  elif need_cmd dnf; then
    dnf install -y curl coreutils tar ca-certificates
  elif need_cmd yum; then
    yum install -y curl coreutils tar ca-certificates
  elif need_cmd apk; then
    apk add --no-cache curl coreutils tar ca-certificates
  else
    echo "缺少 curl/sha256sum/tar，请先手动安装。"
    exit 1
  fi
}

read_tty() {
  local prompt="$1" default="${2:-}" val=""
  if [ -r /dev/tty ]; then
    printf "%s" "$prompt" >/dev/tty
    IFS= read -r val </dev/tty || true
  fi
  if [ -z "$val" ]; then
    val="$default"
  fi
  printf '%s' "$val"
}

read_tty_secret() {
  local prompt="$1" val=""
  if [ -r /dev/tty ]; then
    printf "%s" "$prompt" >/dev/tty
    stty -echo </dev/tty 2>/dev/null || true
    IFS= read -r val </dev/tty || true
    stty echo </dev/tty 2>/dev/null || true
    printf "\n" >/dev/tty
  fi
  printf '%s' "$val"
}

json_get_str() {
  local file="$1" key="$2"
  sed -nE "s/.*\"${key}\"[[:space:]]*:[[:space:]]*\"([^\"]*)\".*/\1/p" "$file" | head -n1
}

json_get_num() {
  local file="$1" key="$2"
  sed -nE "s/.*\"${key}\"[[:space:]]*:[[:space:]]*([0-9]+).*/\1/p" "$file" | head -n1
}

install_deps

case "$(uname -m)" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  i386|i686) ARCH="386" ;;
  *) echo "不支持的 CPU 架构: $(uname -m)"; exit 1 ;;
esac

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

BIN_NAME="cfnat-hub-server-linux-${ARCH}"
echo "==> 正在下载管理端二进制 (${BIN_NAME})..."
curl -fsSL --retry 3 "${BASE_URL}/dist/${BIN_NAME}" -o "${TMP_DIR}/${BIN_NAME}"
curl -fsSL --retry 3 "${BASE_URL}/dist/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS"
(cd "$TMP_DIR" && grep "  ${BIN_NAME}$" SHA256SUMS | sha256sum -c -) || {
  echo "错误：SHA256 校验失败！"
  exit 1
}

curl -fsSL --retry 3 "${BASE_URL}/scripts/manager.sh" -o "${TMP_DIR}/manager.sh"
curl -fsSL --retry 3 "${BASE_URL}/scripts/uninstall.sh" -o "${TMP_DIR}/uninstall.sh"

mkdir -p "$APP_DIR" "$DATA_DIR/results" "$DATA_DIR/backups"
chmod 700 "$DATA_DIR"

CONFIG_PATH="${DATA_DIR}/config.json"
EXISTING=0
if [ -f "$CONFIG_PATH" ]; then
  EXISTING=1
  BACKUP_FILE="${DATA_DIR}/backups/pre-upgrade-cfnat-hub-$(date +%Y%m%d-%H%M%S).tar.gz"
  echo "==> 检测到已有 shodan-ip-panel 数据，自动备份至 ${BACKUP_FILE}..."
  tar -czf "$BACKUP_FILE" -C "$DATA_DIR" --exclude="backups" .
  chmod 600 "$BACKUP_FILE"
fi

# Stop running service cleanly before replacing binary
if systemctl is-active --quiet "${APP_NAME}.service" 2>/dev/null; then
  systemctl stop "${APP_NAME}.service" || true
fi

install -m 0755 "${TMP_DIR}/${BIN_NAME}" "$BIN_PATH"
install -m 0755 "${TMP_DIR}/manager.sh" "${APP_DIR}/manager.sh"
install -m 0755 "${TMP_DIR}/uninstall.sh" "${APP_DIR}/uninstall.sh"
ln -sf "${APP_DIR}/manager.sh" /usr/local/bin/shodan-ip-panel

PANEL_USER="${SHODAN_PANEL_USER:-}"
PANEL_PASS="${SHODAN_PANEL_PASS:-}"
EXISTING_HAS_AUTH=0

if [ "$EXISTING" -eq 1 ]; then
  EXISTING_PORT="$(json_get_num "$CONFIG_PATH" "panel_port" || true)"
  [ -z "$PORT" ] && PORT="${EXISTING_PORT:-8787}"
  EXISTING_USER="$(json_get_str "$CONFIG_PATH" "panel_username" || true)"
  EXISTING_HASH="$(json_get_str "$CONFIG_PATH" "panel_password_hash" || true)"
  [ -n "$EXISTING_HASH" ] && EXISTING_HAS_AUTH=1
  [ -z "$PANEL_USER" ] && PANEL_USER="${EXISTING_USER:-admin}"
  echo "==> 保留已有配置与账号密码 (端口: ${PORT}, 用户: ${PANEL_USER})"
else
  if [ -z "$PORT" ]; then
    PORT="$(read_tty "管理端 Web/API 端口 [8787]: " "8787")"
  fi
  if ! printf '%s' "$PORT" | grep -Eq '^[0-9]+$' || [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
    echo "无效端口: $PORT"
    exit 1
  fi
  if [ -z "$PANEL_USER" ]; then
    PANEL_USER="$(read_tty "面板用户名 [admin]: " "admin")"
  fi
  while [ -z "$PANEL_PASS" ]; do
    PANEL_PASS="$(read_tty_secret "面板密码: ")"
    if [ -z "$PANEL_PASS" ]; then
      echo "密码不能为空。" >&2
      [ -r /dev/tty ] || { echo "非交互模式请设置 SHODAN_PANEL_PASS 环境变量。"; exit 1; }
    fi
  done
  HASH_JSON="$(printf '%s\n' "$PANEL_PASS" | "$BIN_PATH" --hash-password)"
  SALT="$(printf '%s' "$HASH_JSON" | sed -nE 's/.*"panel_password_salt"[[:space:]]*:[[:space:]]*"([^"]*)".*/\1/p')"
  HASH="$(printf '%s' "$HASH_JSON" | sed -nE 's/.*"panel_password_hash"[[:space:]]*:[[:space:]]*"([^"]*)".*/\1/p')"
  cat > "$CONFIG_PATH" <<EOF
{
  "panel_username": "${PANEL_USER}",
  "panel_password_salt": "${SALT}",
  "panel_password_hash": "${HASH}",
  "panel_port": ${PORT},
  "active_profile": "default",
  "profiles": {
    "default": {
      "name": "default",
      "api_key": "",
      "ports": "443",
      "countries": "SG",
      "asns": "AS16509",
      "keywords": "cloudflare\nForbidden",
      "extra_filters": "",
      "raw_query": "",
      "fetch_count": 200,
      "download_enabled": false,
      "node_share_enabled": false,
      "schedule_enabled": false,
      "schedule_frequency": "daily",
      "schedule_time": "03:00",
      "schedule_weekday": "1",
      "schedule_monthday": "1"
    }
  }
}
EOF
  chmod 600 "$CONFIG_PATH"
fi

if [ "$EXISTING" -eq 1 ] && [ "$EXISTING_HAS_AUTH" -eq 0 ]; then
  echo "警告：检测到旧配置文件缺少密码哈希，请在 Web 界面或重新初始化前手动备份。"
fi

cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=cfnat-hub Management Server (Shodan IP Panel)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=SHODAN_PANEL_BIND=${BIND}
Environment=SHODAN_PANEL_PORT=${PORT}
Environment=SHODAN_PANEL_DATA_DIR=${DATA_DIR}
Environment=SHODAN_PANEL_SERVICE_FILE=${SERVICE_FILE}
WorkingDirectory=${APP_DIR}
ExecStart=${BIN_PATH}
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "${APP_NAME}.service" >/dev/null
systemctl restart "${APP_NAME}.service"

PUBLIC_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
[ -z "$PUBLIC_IP" ] && PUBLIC_IP="SERVER_IP"

echo
if [ "$EXISTING" -eq 1 ]; then
  echo "✅ cfnat-hub 管理端升级完成！（已兼容并保留原 shodan-ip-panel 数据）"
else
  echo "✅ cfnat-hub 管理端安装完成！"
fi
echo "管理面板地址: http://${PUBLIC_IP}:${PORT}"
echo "WebSocket 接口: ws://${PUBLIC_IP}:${PORT}/ws/node"
echo "面板用户名:   ${PANEL_USER}"
echo "管理命令菜单: shodan-ip-panel"
echo "数据目录:     ${DATA_DIR}"
echo "服务状态:     systemctl status ${APP_NAME}.service"
echo "卸载命令:     sudo ${APP_DIR}/uninstall.sh"
echo
echo "下一步：登录面板 ->「对接口令」启用口令 -> 在「Shodan 配置」中开启「是否被节点端获取」。"
