#!/usr/bin/env bash
set -euo pipefail

APP_NAME="shodan-ip-panel"
APP_DIR="/opt/${APP_NAME}"
DATA_DIR="/var/lib/${APP_NAME}"
CONFIG="${DATA_DIR}/config.json"
SERVICE="${APP_NAME}.service"

need_root() {
  if [ "$(id -u)" -ne 0 ]; then
    echo "请使用 root 运行：sudo shodan-ip-panel $*"
    exit 1
  fi
}

json_get() {
  local key="$1" def="$2"
  if [ -f "$CONFIG" ]; then
    local val
    val="$(sed -nE "s/.*\"${key}\"[[:space:]]*:[[:space:]]*\"?([^\",}]+)\"?.*/\1/p" "$CONFIG" | head -n1 || true)"
    [ -n "$val" ] && { printf '%s' "$val"; return; }
  fi
  printf '%s' "$def"
}

show_info() {
  local port user ver
  port="$(json_get panel_port 8787)"
  user="$(json_get panel_username admin)"
  ver="$("${APP_DIR}/cfnat-hub-server" --version 2>/dev/null || echo unknown)"
  echo "Version: ${ver}"
  echo "Panel:   http://127.0.0.1:${port}"
  echo "WS Path: /ws/node"
  echo "User:    ${user}"
  echo "Config:  ${CONFIG}"
  echo "Data:    ${DATA_DIR}"
}

create_backup() {
  need_root backup
  mkdir -p "${DATA_DIR}/backups"
  local path="${DATA_DIR}/backups/shodan-ip-panel-backup-$(date +%Y%m%d-%H%M%S).tar.gz"
  tar -czf "$path" -C "$DATA_DIR" --exclude="backups" .
  chmod 600 "$path"
  echo "$path"
}

set_port() {
  need_root port
  local port="${1:-}"
  if ! [[ "$port" =~ ^[0-9]+$ ]] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
    echo "Usage: shodan-ip-panel port <1-65535>"
    exit 1
  fi
  if [ -f "$CONFIG" ]; then
    sed -i.bak -E "s/\"panel_port\"[[:space:]]*:[[:space:]]*[0-9]+/\"panel_port\": ${port}/" "$CONFIG"
  fi
  sed -i.bak -E "s/Environment=SHODAN_PANEL_PORT=[0-9]+/Environment=SHODAN_PANEL_PORT=${port}/" "/etc/systemd/system/${SERVICE}"
  systemctl daemon-reload
  systemctl restart "$SERVICE"
  echo "端口已更新为: ${port}"
}

upgrade_self() {
  need_root upgrade
  curl -fsSL "https://raw.githubusercontent.com/Jk-z-Box/cfnat-hub/main/server/scripts/deploy-server.sh" | bash
}

menu() {
  while true; do
    clear || true
    echo "cfnat-hub 管理端菜单 (shodan-ip-panel)"
    echo "======================================"
    show_info
    echo
    echo "1) 运行状态"
    echo "2) 启动服务"
    echo "3) 停止服务"
    echo "4) 重启服务"
    echo "5) 查看日志"
    echo "6) 修改端口"
    echo "7) 创建备份"
    echo "8) 列出备份"
    echo "9) 在线升级"
    echo "10) 一键卸载"
    echo "0) 退出"
    printf "选择: "
    read -r choice
    case "$choice" in
      1) systemctl status "$SERVICE" --no-pager || true; read -rp "Enter 返回" _ ;;
      2) need_root start; systemctl start "$SERVICE" ;;
      3) need_root stop; systemctl stop "$SERVICE" ;;
      4) need_root restart; systemctl restart "$SERVICE" ;;
      5) journalctl -u "$SERVICE" -n 120 --no-pager; read -rp "Enter 返回" _ ;;
      6) read -rp "新端口: " p; set_port "$p"; read -rp "Enter 返回" _ ;;
      7) create_backup; read -rp "Enter 返回" _ ;;
      8) ls -lh "${DATA_DIR}/backups" 2>/dev/null || true; read -rp "Enter 返回" _ ;;
      9) upgrade_self; read -rp "Enter 返回" _ ;;
      10) need_root uninstall; "${APP_DIR}/uninstall.sh"; exit 0 ;;
      0) exit 0 ;;
    esac
  done
}

cmd="${1:-menu}"
shift || true
case "$cmd" in
  menu) menu ;;
  status|st) systemctl status "$SERVICE" --no-pager ;;
  start|on) need_root "$cmd"; systemctl start "$SERVICE" ;;
  stop|off) need_root "$cmd"; systemctl stop "$SERVICE" ;;
  restart|r) need_root "$cmd"; systemctl restart "$SERVICE" ;;
  enable) need_root "$cmd"; systemctl enable "$SERVICE" ;;
  disable) need_root "$cmd"; systemctl disable "$SERVICE" ;;
  logs|log) journalctl -u "$SERVICE" -f ;;
  port) set_port "${1:-}" ;;
  backup|bak) create_backup ;;
  backups) ls -lh "${DATA_DIR}/backups" 2>/dev/null || true ;;
  upgrade|update) upgrade_self ;;
  info) show_info ;;
  uninstall|remove) need_root "$cmd"; "${APP_DIR}/uninstall.sh" ;;
  help|-h|--help)
    echo "Usage: shodan-ip-panel [menu|status|start|stop|restart|logs|port <n>|backup|backups|upgrade|enable|disable|uninstall|info]"
    ;;
  *) echo "Unknown command: $cmd"; exit 1 ;;
esac
