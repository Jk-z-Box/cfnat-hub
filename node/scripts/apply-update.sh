#!/bin/sh
set -eu

STATE_DIR="/var/lib/cfnat"
CONFIG_PATH="/etc/cfnat/config.json"
INSTALL_BIN="/usr/local/bin/cfnat"
BACKUP_BIN="/usr/local/bin/cfnat.bak"
STAGED="${STATE_DIR}/update-staging/cfnat.bin"
REQ_JSON="${STATE_DIR}/update-request.json"
REQ_MARKER="${STATE_DIR}/update-request"
RES_JSON="${STATE_DIR}/update-result.json"
RUN_USER="cfnat"
RUN_GROUP="cfnat"

rm -f "${REQ_MARKER}"

json_str() {
  key="$1"
  sed -nE "s/.*\"${key}\"[[:space:]]*:[[:space:]]*\"([^\"]*)\".*/\1/p" "${REQ_JSON}" 2>/dev/null | head -n1
}

write_result() {
  status="$1"
  msg="$2"
  ver="${3:-}"
  safe_msg="$(printf '%s' "${msg}" | tr '\r\n"' '   ' | cut -c1-300)"
  cat > "${RES_JSON}.tmp" <<EOF
{"task_id":"${TASK_ID}","status":"${status}","version":"${ver}","error":"${safe_msg}"}
EOF
  chown "${RUN_USER}:${RUN_GROUP}" "${RES_JSON}.tmp" 2>/dev/null || true
  chmod 0640 "${RES_JSON}.tmp" 2>/dev/null || true
  mv -f "${RES_JSON}.tmp" "${RES_JSON}"
}

TASK_ID="$(json_str task_id || true)"
TARGET_VER="$(json_str version || true)"
EXPECTED_SHA="$(json_str sha256 | tr 'A-F' 'a-f' || true)"

if [ ! -f "${REQ_JSON}" ] || [ ! -f "${STAGED}" ] || [ -z "${EXPECTED_SHA}" ]; then
  write_result "failed" "update request or staged binary missing" "${TARGET_VER}"
  rm -f "${STAGED}" "${REQ_JSON}"
  exit 1
fi

ACTUAL_SHA="$(sha256sum "${STAGED}" | awk '{print $1}' | tr 'A-F' 'a-f')"
if [ "${ACTUAL_SHA}" != "${EXPECTED_SHA}" ]; then
  write_result "failed" "sha256 mismatch: expected ${EXPECTED_SHA}, got ${ACTUAL_SHA}" "${TARGET_VER}"
  rm -f "${STAGED}" "${REQ_JSON}"
  exit 1
fi

chmod 0755 "${STAGED}"

if ! "${STAGED}" version >/dev/null 2>&1; then
  write_result "failed" "staged binary failed version check" "${TARGET_VER}"
  rm -f "${STAGED}" "${REQ_JSON}"
  exit 1
fi

CHECK_CFG="${STATE_DIR}/update-staging/config.check.json"
cp -f "${CONFIG_PATH}" "${CHECK_CFG}"
"${STAGED}" -config "${CHECK_CFG}" migrate-config >/dev/null 2>&1 || true
if ! OUT="$("${STAGED}" -config "${CHECK_CFG}" check-config 2>&1)"; then
  rm -f "${CHECK_CFG}" "${STAGED}" "${REQ_JSON}"
  write_result "failed" "staged check-config failed: ${OUT}" "${TARGET_VER}"
  exit 1
fi
rm -f "${CHECK_CFG}"

if [ -f "${INSTALL_BIN}" ]; then
  cp -f "${INSTALL_BIN}" "${BACKUP_BIN}"
  chmod 0755 "${BACKUP_BIN}"
fi

systemctl stop cfnat.service >/dev/null 2>&1 || true

install -m 0755 "${STAGED}" "${INSTALL_BIN}"
"${INSTALL_BIN}" -config "${CONFIG_PATH}" migrate-config >/dev/null 2>&1 || true
chown "root:${RUN_GROUP}" "${CONFIG_PATH}" 2>/dev/null || true
chmod 0660 "${CONFIG_PATH}" 2>/dev/null || true

systemctl start cfnat.service >/dev/null 2>&1 || true
sleep 3

if ! systemctl is-active --quiet cfnat.service; then
  if [ -f "${BACKUP_BIN}" ]; then
    install -m 0755 "${BACKUP_BIN}" "${INSTALL_BIN}"
    systemctl restart cfnat.service >/dev/null 2>&1 || true
  fi
  write_result "failed" "new version failed to stay active, rolled back to previous binary" "${TARGET_VER}"
  rm -f "${STAGED}" "${REQ_JSON}"
  exit 1
fi

NEW_VER="$("${INSTALL_BIN}" version 2>/dev/null || printf '%s' "${TARGET_VER}")"
write_result "success" "" "${NEW_VER}"
rm -f "${STAGED}" "${REQ_JSON}"
exit 0
