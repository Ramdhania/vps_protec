#!/bin/bash
set -e

INSTALL_DIR="/opt/vps-guard"
ENV_FILE="${INSTALL_DIR}/.env"
NOTIFY=0

if [ "${1:-}" = "--notify" ]; then
    NOTIFY=1
fi

if [ "$EUID" -ne 0 ]; then
    echo "[ERROR] Jalankan update sebagai root: sudo vps-guard-update"
    exit 1
fi

send_tg() {
    local msg="$1"
    if [ "$NOTIFY" -eq 1 ] && [ -r "$ENV_FILE" ] && command -v curl >/dev/null 2>&1; then
        local tok cid
        tok=$(grep -E '^BOT_TOKEN=' "$ENV_FILE" | tail -n 1 | cut -d'=' -f2- | tr -d "\"'\r\n")
        cid=$(grep -E '^ADMIN_CHAT_ID=' "$ENV_FILE" | tail -n 1 | cut -d'=' -f2- | tr -d "\"'\r\n")
        if [ -n "$tok" ] && [ -n "$cid" ]; then
            curl -s --max-time 8 -X POST "https://api.telegram.org/bot${tok}/sendMessage" \
                -d chat_id="${cid}" \
                --data-urlencode "text=${msg}" \
                -d parse_mode="HTML" >/dev/null 2>&1 || true
        fi
    fi
}

on_error() {
    local sname
    sname=$(grep -E "^LOCAL_VPS_NAME=" "$ENV_FILE" 2>/dev/null | tail -n 1 | cut -d"=" -f2- | tr -d "\"'\r\n")
    [ -z "$sname" ] && sname=$(hostname)
    send_tg "❌ <b>[${sname}] UPDATE BOT GAGAL</b>\nPeriksa log di VPS: <code>tail -n 30 /var/log/vps-guard-update.log</code>"
}
trap on_error ERR

REPO_URL="https://github.com/Ramdhania/vps_protec.git"
REPO_BRANCH="main"

if [ -r "$ENV_FILE" ]; then
    CFG_URL=$(grep -E '^REPO_URL=' "$ENV_FILE" | tail -n 1 | cut -d'=' -f2- | tr -d "\"'\r\n")
    CFG_BR=$(grep -E '^REPO_BRANCH=' "$ENV_FILE" | tail -n 1 | cut -d'=' -f2- | tr -d "\"'\r\n")
    [ -n "$CFG_URL" ] && REPO_URL="$CFG_URL"
    [ -n "$CFG_BR" ] && REPO_BRANCH="$CFG_BR"
fi

if ! command -v git >/dev/null 2>&1; then
    apt-get update -y
    apt-get install -y git
fi

TMP_DIR="/tmp/vps-guard-update-$$"
rm -rf "$TMP_DIR"

echo "=== [1/4] Mengunduh versi terbaru dari ${REPO_URL} (${REPO_BRANCH}) ==="
git clone --depth 1 -b "$REPO_BRANCH" "$REPO_URL" "$TMP_DIR"
COMMIT_SHA=$(git -C "$TMP_DIR" rev-parse HEAD 2>/dev/null || true)

SRC_DIR="$TMP_DIR"
if [ ! -f "${SRC_DIR}/vps_guard.py" ]; then
    FOUND_MAIN=$(find "$TMP_DIR" -maxdepth 2 -name "vps_guard.py" | head -n 1)
    if [ -n "$FOUND_MAIN" ]; then
        SRC_DIR="$(dirname "$FOUND_MAIN")"
    else
        echo "[ERROR] File vps_guard.py tidak ditemukan di repository!"
        rm -rf "$TMP_DIR"
        exit 1
    fi
fi

echo "=== [2/4] Menyalin file terbaru ke ${INSTALL_DIR} ==="
mkdir -p "${INSTALL_DIR}"
cp "${SRC_DIR}/vps_guard.py" "${INSTALL_DIR}/"
cp "${SRC_DIR}/vps_manager.py" "${INSTALL_DIR}/"
cp "${SRC_DIR}/ui_helpers.py" "${INSTALL_DIR}/"
cp "${SRC_DIR}/requirements.txt" "${INSTALL_DIR}/"
[ -f "${SRC_DIR}/.env.example" ] && cp "${SRC_DIR}/.env.example" "${INSTALL_DIR}/"
[ -n "$COMMIT_SHA" ] && printf '%s\n' "$COMMIT_SHA" > "${INSTALL_DIR}/.last_commit"

if [ -f "${SRC_DIR}/scripts/update.sh" ]; then
    cp "${SRC_DIR}/scripts/update.sh" "${INSTALL_DIR}/update.sh"
    chmod 755 "${INSTALL_DIR}/update.sh"
    ln -sf "${INSTALL_DIR}/update.sh" /usr/local/bin/vps-guard-update
fi
if [ -f "${SRC_DIR}/scripts/security-guard.sh" ]; then
    cp "${SRC_DIR}/scripts/security-guard.sh" "${INSTALL_DIR}/security-guard.sh"
    chmod 755 "${INSTALL_DIR}/security-guard.sh"
fi
if [ -f "${SRC_DIR}/scripts/ssh-alert.sh" ]; then
    cp "${SRC_DIR}/scripts/ssh-alert.sh" /etc/profile.d/ssh-alert.sh
    chmod 755 /etc/profile.d/ssh-alert.sh
fi
if [ -f "${SRC_DIR}/systemd/vps-guard.service" ]; then
    cp "${SRC_DIR}/systemd/vps-guard.service" /etc/systemd/system/vps-guard.service
fi
if [ -f "${SRC_DIR}/systemd/vps-security-guard.service" ] && [ -f "${SRC_DIR}/systemd/vps-security-guard.timer" ]; then
    cp "${SRC_DIR}/systemd/vps-security-guard.service" /etc/systemd/system/vps-security-guard.service
    cp "${SRC_DIR}/systemd/vps-security-guard.timer" /etc/systemd/system/vps-security-guard.timer
fi

echo "=== [3/4] Update library Python & sinkronisasi .env ==="
if [ ! -d "${INSTALL_DIR}/venv" ]; then
    python3 -m venv "${INSTALL_DIR}/venv"
fi
"${INSTALL_DIR}/venv/bin/pip" install -q -r "${INSTALL_DIR}/requirements.txt"

if [ -f "${INSTALL_DIR}/.env" ] && [ -f "${INSTALL_DIR}/.env.example" ]; then
    python3 - "${INSTALL_DIR}/.env" "${INSTALL_DIR}/.env.example" <<'PYEOF'
import sys
env_path, example_path = sys.argv[1:3]
with open(env_path, "r", encoding="utf-8") as f:
    existing_lines = f.readlines()
existing_keys = set()
for line in existing_lines:
    s = line.strip()
    if s and not s.startswith("#") and "=" in s:
        existing_keys.add(s.split("=", 1)[0].strip())
added = []
with open(example_path, "r", encoding="utf-8") as f:
    for line in f:
        s = line.strip()
        if s and not s.startswith("#") and "=" in s:
            k = s.split("=", 1)[0].strip()
            if k not in existing_keys:
                added.append(line)
if added:
    if existing_lines and not existing_lines[-1].endswith("\n"):
        existing_lines.append("\n")
    existing_lines.append("\n# Ditambahkan otomatis saat update\n")
    existing_lines.extend(added)
    with open(env_path, "w", encoding="utf-8") as f:
        f.writelines(existing_lines)
PYEOF
    chmod 600 "${INSTALL_DIR}/.env"
fi

echo "=== [4/4] Me-restart service vps-guard & security-guard timer ==="
rm -rf "$TMP_DIR"
systemctl daemon-reload
if [ -f /etc/systemd/system/vps-security-guard.timer ]; then
    systemctl enable --now vps-security-guard.timer 2>/dev/null || true
fi
systemctl restart vps-guard
trap - ERR

echo "✅ Update VPS Guard Bot selesai! Cek status: systemctl status vps-guard"
