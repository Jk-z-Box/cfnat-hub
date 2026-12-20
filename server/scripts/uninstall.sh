#!/usr/bin/env bash
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 运行。"
  exit 1
fi
systemctl stop shodan-ip-panel.service >/dev/null 2>&1 || true
systemctl disable shodan-ip-panel.service >/dev/null 2>&1 || true
rm -f /etc/systemd/system/shodan-ip-panel.service
rm -f /usr/local/bin/shodan-ip-panel
systemctl daemon-reload >/dev/null 2>&1 || true
rm -rf /opt/shodan-ip-panel /var/lib/shodan-ip-panel
echo "shodan-ip-panel (cfnat-hub 管理端) 已卸载。"
