#!/bin/sh
if [ -z "${BASH_VERSION:-}" ]; then
  if [ -f /etc/openwrt_release ] && ! command -v bash >/dev/null 2>&1; then
    opkg update || true
    opkg install bash || true
  fi
  if command -v bash >/dev/null 2>&1; then
    exec bash "$0" "$@"
  fi
  echo "错误：需要 bash 环境来运行安装脚本。" >&2
  exit 1
fi
set -Eeuo pipefail

REPO="${CFNAT_HUB_REPO:-Jk-z-Box/cfnat-hub}"
REF="${CFNAT_HUB_REF:-main}"
BASE_URL="https://raw.githubusercontent.com/${REPO}/${REF}/node"

INSTALL_BIN="/usr/local/bin/cfnat"
CONFIG_DIR="/etc/cfnat"
CONFIG_PATH="${CONFIG_DIR}/config.json"
STATE_DIR="/var/lib/cfnat"
SERVICE_FILE="/etc/systemd/system/cfnat.service"
OPENWRT_SERVICE_FILE="/etc/init.d/cfnat"
WEB_RESTART_SERVICE_FILE="/etc/systemd/system/cfnat-web-restart.service"
WEB_RESTART_PATH_FILE="/etc/systemd/system/cfnat-web-restart.path"
HUB_UPDATE_SERVICE_FILE="/etc/systemd/system/cfnat-hub-update.service"
HUB_UPDATE_PATH_FILE="/etc/systemd/system/cfnat-hub-update.path"
HUB_NET_SERVICE_FILE="/etc/systemd/system/cfnat-hub-net.service"
HUB_NET_PATH_FILE="/etc/systemd/system/cfnat-hub-net.path"

die() { echo "错误: $*" >&2; exit 1; }
info() { echo "==> $*"; }

read_tty() {
  local prompt="$1" default="${2:-}" val=""
  if [ -r /dev/tty ]; then
    printf "%s" "$prompt" >/dev/tty
    IFS= read -r val </dev/tty || true
  fi
  [ -z "$val" ] && val="$default"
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

[[ "${EUID}" -eq 0 ]] || die "请使用 root 运行：curl -fsSL https://raw.githubusercontent.com/${REPO}/${REF}/node/scripts/deploy-node.sh | sudo bash"

if [[ -f /etc/openwrt_release ]]; then
  INIT_SYSTEM="openwrt"
  info "检测到 OpenWrt，使用 procd 服务管理"
  for pkg in ca-bundle ca-certificates curl coreutils-sha256sum coreutils-install coreutils-nohup grep sed gawk; do
    opkg list-installed "$pkg" >/dev/null 2>&1 || opkg install "$pkg" >/dev/null 2>&1 || true
  done
  RUN_USER="root"
  RUN_GROUP="root"
elif command -v systemctl >/dev/null 2>&1; then
  INIT_SYSTEM="systemd"
  if ! command -v curl >/dev/null 2>&1 || ! command -v sha256sum >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
      apt-get update && apt-get install -y curl coreutils ca-certificates
    elif command -v dnf >/dev/null 2>&1; then
      dnf install -y curl coreutils ca-certificates
    elif command -v yum >/dev/null 2>&1; then
      yum install -y curl coreutils ca-certificates
    elif command -v apk >/dev/null 2>&1; then
      apk add --no-cache curl coreutils ca-certificates
    fi
  fi
  RUN_USER="cfnat"
  RUN_GROUP="cfnat"
  if ! getent passwd cfnat >/dev/null 2>&1; then
    useradd --system --home-dir "${STATE_DIR}" --shell /usr/sbin/nologin cfnat
  fi
else
  die "当前系统暂只支持 systemd Linux 或 OpenWrt procd"
fi

case "$(uname -m)" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  i386|i686) ARCH="386" ;;
  *) die "不支持的 CPU 架构: $(uname -m)" ;;
esac

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

BIN_NAME="cfnat-linux-${ARCH}"
info "正在下载节点端二进制 (${BIN_NAME})..."
curl -fsSL --retry 3 "${BASE_URL}/dist/${BIN_NAME}" -o "${TMP_DIR}/${BIN_NAME}"
curl -fsSL --retry 3 "${BASE_URL}/dist/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS"
(cd "${TMP_DIR}" && grep "  ${BIN_NAME}$" SHA256SUMS | sha256sum -c -) || die "SHA256 校验失败"

curl -fsSL --retry 3 "${BASE_URL}/scripts/cfnatctl.sh" -o "${TMP_DIR}/cfnatctl.sh"
curl -fsSL --retry 3 "${BASE_URL}/scripts/apply-update.sh" -o "${TMP_DIR}/apply-update.sh"
curl -fsSL --retry 3 "${BASE_URL}/scripts/uninstall.sh" -o "${TMP_DIR}/uninstall.sh"

install -d -m 0755 /usr/local/bin /usr/local/lib/cfnat
install -d -o root -g "${RUN_GROUP}" -m 0750 "${CONFIG_DIR}"
install -d -o "${RUN_USER}" -g "${RUN_GROUP}" -m 0750 "${STATE_DIR}" "${STATE_DIR}/backups" "${STATE_DIR}/ip-cache" "${STATE_DIR}/hub-sources" "${STATE_DIR}/update-staging"

EXISTING=0
if [[ -f "${CONFIG_PATH}" ]]; then
  EXISTING=1
  BAK="${STATE_DIR}/backups/config-pre-cfnat-hub-$(date +%Y%m%d-%H%M%S).json"
  cp -a "${CONFIG_PATH}" "${BAK}"
  info "检测到已有 cfnat 配置，已备份至 ${BAK}"
fi

# Stop running service before binary replacement
if [[ "${INIT_SYSTEM}" == "systemd" ]]; then
  systemctl stop cfnat.service >/dev/null 2>&1 || true
else
  [ -x "${OPENWRT_SERVICE_FILE}" ] && "${OPENWRT_SERVICE_FILE}" stop >/dev/null 2>&1 || true
fi

install -m 0755 "${TMP_DIR}/${BIN_NAME}" "${INSTALL_BIN}"
install -m 0755 "${TMP_DIR}/cfnatctl.sh" /usr/local/bin/cfnatctl
install -m 0755 "${TMP_DIR}/apply-update.sh" /usr/local/lib/cfnat/apply-update.sh
install -m 0755 "${TMP_DIR}/uninstall.sh" "${STATE_DIR}/uninstall.sh"

if [[ "${EXISTING}" -eq 1 ]]; then
  info "执行配置平滑升级迁移 (migrate-config)..."
  "${INSTALL_BIN}" -config "${CONFIG_PATH}" migrate-config
  "${INSTALL_BIN}" -config "${CONFIG_PATH}" check-config
  chown "root:${RUN_GROUP}" "${CONFIG_PATH}" || true
  chmod 0660 "${CONFIG_PATH}" || true
else
  info "首次安装节点端，开始初始化配置..."
  LISTEN="${CFNAT_LISTEN:-$(read_tty "本地代理监听地址 [0.0.0.0:1234]: " "0.0.0.0:1234")}"
  IP_VER="${CFNAT_IP_VERSION:-$(read_tty "IP 版本 (4/6) [4]: " "4")}"
  [[ "${IP_VER}" == "6" ]] && IP_SRC="https://www.cloudflare.com/ips-v6" || { IP_VER="4"; IP_SRC="https://www.cloudflare.com/ips-v4"; }
  WEB_LISTEN="${CFNAT_WEB_LISTEN:-$(read_tty "节点端 Web 面板监听地址 [0.0.0.0:8787]: " "0.0.0.0:8787")}"
  WEB_USER="${CFNAT_WEB_USER:-$(read_tty "Web 用户名 [admin]: " "admin")}"
  WEB_PASS="${CFNAT_WEB_PASS:-}"
  while [[ -z "${WEB_PASS}" ]]; do
    WEB_PASS="$(read_tty_secret "Web 密码 (留空默认 admin): ")"
    if [[ -z "${WEB_PASS}" ]]; then
      WEB_PASS="admin"
      break
    fi
  done
  WEB_HASH="$(printf '%s' "${WEB_PASS}" | sha256sum | awk '{print $1}')"
  NODE_ID="$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  DEV_SUFFIX="$(head -c 3 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  cat > "${CONFIG_PATH}" <<EOF
{
  "config_version": 29,
  "listen": "${LISTEN}",
  "ip_version": ${IP_VER},
  "ip_sources": ["${IP_SRC}"],
  "ip_blacklist": [],
  "random_ips": true,
  "max_candidates": 2000,
  "valid_ip_count": 20,
  "pool_size": 10,
  "min_healthy_count": 5,
  "concurrency": 100,
  "scan_probe_concurrency": 20,
  "health_concurrency_enabled": true,
  "health_concurrency": 20,
  "recovery_concurrency_enabled": true,
  "recovery_concurrency": 10,
  "target_port": 443,
  "tls": true,
  "tls_server_name": "",
  "insecure_skip_verify": false,
  "availability_check_enabled": true,
  "check_url": "https://cloudflare.com/cdn-cgi/trace",
  "expected_status": 200,
  "probe_mode": "http",
  "scan_probe_mode": "http",
  "health_probe_mode": "http",
  "recovery_probe_mode": "http",
  "max_latency": "800ms",
  "dial_timeout": "3s",
  "colos": [],
  "scan_interval_enabled": true,
  "scan_interval": "6h",
  "latency_monitor_interval": "2s",
  "health_interval": "60s",
  "health_failures": 3,
  "recovery_cooldown": "5m",
  "recovery_successes": 2,
  "state_file": "/var/lib/cfnat/state.json",
  "source_cache_dir": "/var/lib/cfnat/ip-cache",
  "log_level": "info",
  "speed_test": {
    "enabled": false,
    "mode": "http",
    "url": "https://speed.cloudflare.com/__down?bytes=50000000",
    "token": "",
    "streams": 1,
    "warmup": "1500ms",
    "early_stop": true,
    "min_mbps": 5,
    "timeout": "10s",
    "max_candidates": 50,
    "concurrency": 3
  },
  "post_pool_speed_test": {
    "enabled": false,
    "min_mbps": 1,
    "timeout": "5s",
    "auto_blacklist": false,
    "blacklist_fail_threshold": 2,
    "blacklist_fail_window": "24h",
    "exempt_enabled": true,
    "exempt_list": [],
    "force_test_list": [],
    "exempt_direct_pool_enabled": true,
    "exempt_latency_filter_enabled": true,
    "exempt_max_latency": "800ms",
    "exempt_probe_mode": "tcp",
    "exempt_latency_concurrency": 20,
    "exempt_recovery_evict_enabled": true,
    "exempt_recovery_window": "24h",
    "exempt_recovery_max_ratio": 0.6,
    "exempt_recovery_min_samples": 20
  },
  "blacklist_speed_test": {
    "enabled": false,
    "interval": "24h",
    "timeout": "5s",
    "concurrency": 3
  },
  "management": {
    "password_enabled": false,
    "password_sha256": ""
  },
  "update": {
    "check_enabled": true,
    "check_interval": "6h",
    "auto_update_enabled": false,
    "repository": "${REPO}"
  },
  "web": {
    "enabled": true,
    "listen": "${WEB_LISTEN}",
    "username": "${WEB_USER}",
    "password_sha256": "${WEB_HASH}"
  },
  "shodan": {
    "enabled": false,
    "data_dir": "/var/lib/cfnat/shodan"
  },
  "node_hub": {
    "enabled": false,
    "node_id": "${NODE_ID}",
    "device_name": "cfnat-${DEV_SUFFIX}",
    "region": {
      "province": "",
      "city": "",
      "district": "",
      "isp": ""
    },
    "connection_mode": "port",
    "server_host": "",
    "server_port": 8787,
    "use_tls": false,
    "ws_path": "/ws/node",
    "sync_blacklist": true,
    "sync_exempt": true,
    "selected_profiles": []
  }
}
EOF
  chown "root:${RUN_GROUP}" "${CONFIG_PATH}"
  chmod 0660 "${CONFIG_PATH}"
fi

# Ensure permissions on state dir allow low-privilege cfnat service writes
chown -R "${RUN_USER}:${RUN_GROUP}" "${STATE_DIR}" || true

if [[ "${INIT_SYSTEM}" == "systemd" ]]; then
  cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=cfnat-hub Node (Cloudflare IP Optimizer & Forwarder)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${RUN_USER}
Group=${RUN_GROUP}
EnvironmentFile=-${CONFIG_DIR}/cfnat.env
ExecStart=${INSTALL_BIN} -config ${CONFIG_PATH} run
Restart=always
RestartSec=3
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

  cat > "${WEB_RESTART_SERVICE_FILE}" <<EOF
[Unit]
Description=Restart cfnat on Web request

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'rm -f ${STATE_DIR}/restart-request && systemctl restart cfnat.service'
EOF

  cat > "${WEB_RESTART_PATH_FILE}" <<EOF
[Unit]
Description=Watch cfnat Web restart request

[Path]
PathExists=${STATE_DIR}/restart-request

[Install]
WantedBy=multi-user.target
EOF

  cat > "${HUB_UPDATE_SERVICE_FILE}" <<EOF
[Unit]
Description=Apply cfnat-hub remote OTA update safely with rollback

[Service]
Type=oneshot
ExecStart=/usr/local/lib/cfnat/apply-update.sh
EOF

  cat > "${HUB_UPDATE_PATH_FILE}" <<EOF
[Unit]
Description=Watch cfnat-hub remote OTA update request

[Path]
PathExists=${STATE_DIR}/update-request
Unit=cfnat-hub-update.service

[Install]
WantedBy=multi-user.target
EOF

  cat > "${HUB_NET_SERVICE_FILE}" <<EOF
[Unit]
Description=Apply cfnat-hub host IPv6 network request safely

[Service]
Type=oneshot
ExecStart=${INSTALL_BIN} host-net apply-request
EOF

  cat > "${HUB_NET_PATH_FILE}" <<EOF
[Unit]
Description=Watch cfnat-hub host IPv6 network request

[Path]
PathExists=${STATE_DIR}/net-action-request
Unit=cfnat-hub-net.service

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable cfnat.service cfnat-web-restart.path cfnat-hub-update.path cfnat-hub-net.path >/dev/null 2>&1 || true
  systemctl restart cfnat.service
  systemctl restart cfnat-web-restart.path cfnat-hub-update.path cfnat-hub-net.path >/dev/null 2>&1 || true
else
  cat > "${OPENWRT_SERVICE_FILE}" <<'EOF'
#!/bin/sh /etc/rc.common
START=95
STOP=10
USE_PROCD=1

start_service() {
  procd_open_instance
  procd_set_param command /usr/local/bin/cfnat -config /etc/cfnat/config.json run
  procd_set_param respawn 3600 5 0
  procd_set_param stdout 1
  procd_set_param stderr 1
  procd_close_instance
}
EOF
  chmod 0755 "${OPENWRT_SERVICE_FILE}"
  "${OPENWRT_SERVICE_FILE}" enable >/dev/null 2>&1 || true
  "${OPENWRT_SERVICE_FILE}" restart
fi

WEB_SHOW="$(sed -nE 's/.*"listen"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' "${CONFIG_PATH}" | tail -n1 || echo "0.0.0.0:8787")"
echo
if [[ "${EXISTING}" -eq 1 ]]; then
  echo "✅ cfnat-hub 节点端升级完成！（已保留并迁移原 cfnat-linux 配置）"
else
  echo "✅ cfnat-hub 节点端安装完成！"
fi
echo "Web 管理面板监听: ${WEB_SHOW}"
echo "管理命令菜单:     cfnatctl"
echo "配置文件:         ${CONFIG_PATH}"
echo "下一步：打开节点端 Web 界面 ->「节点登记与管理端对接」-> 设置地区并输入管理端口令完成对接。"
