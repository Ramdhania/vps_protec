#!/bin/bash
# Wrapped in { ...; } so Bash loads the ENTIRE script into memory before executing line 1,
# AND every file (including update.sh itself) is replaced atomically via mv (new inode).
{
set -e
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
export GIT_TERMINAL_PROMPT=0
export DEBIAN_FRONTEND=noninteractive

INSTALL_DIR="/opt/vps-guard"
ENV_FILE="${INSTALL_DIR}/.env"
LOG_FILE="/var/log/vps-guard-update.log"
NOTIFY=1  # Selalu kirim notifikasi Telegram jika GAGAL (baik dari bot maupun terminal)

if [ "${1:-}" = "--quiet" ]; then
    NOTIFY=0
fi

if [ "$EUID" -ne 0 ]; then
    echo "[ERROR] Jalankan update sebagai root: sudo vps-guard-update"
    exit 1
fi

mkdir -p "$(dirname "$LOG_FILE")"
# Jika dijalankan interaktif di terminal, rekam juga output ke LOG_FILE agar error bisa dibaca & dikirim ke Telegram
if [ -t 1 ] && [ "${VG_TEE_ACTIVE:-0}" != "1" ]; then
    export VG_TEE_ACTIVE=1
    exec > >(tee -a "$LOG_FILE") 2>&1
fi

echo ""
echo "=================================================="
echo "[$(date '+%Y-%m-%d %H:%M:%S')] Memulai update VPS Guard Bot..."
echo "=================================================="

html_esc() {
    printf '%s' "$1" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g'
}

send_tg() {
    local msg="$1"
    if [ "$NOTIFY" -eq 1 ] && [ -r "$ENV_FILE" ] && command -v curl >/dev/null 2>&1; then
        local tok cid safe_tok
        tok=$( { grep -E '^BOT_TOKEN=' "$ENV_FILE" 2>/dev/null || true; } | tail -n 1 | cut -d'=' -f2- | tr -d "\"'\r\n")
        cid=$( { grep -E '^ADMIN_CHAT_ID=' "$ENV_FILE" 2>/dev/null || true; } | tail -n 1 | cut -d'=' -f2- | tr -d "\"'\r\n")
        if [ -n "$tok" ] && [ -n "$cid" ]; then
            safe_tok=$(printf '%s' "$tok" | tr -d '\r\n"\\')
            if ! printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$safe_tok" | \
                curl -sf --max-time 8 -K - -X POST \
                    -d chat_id="${cid}" \
                    --data-urlencode "text=${msg}" \
                    -d parse_mode="HTML" >/dev/null 2>&1; then
                local plain
                plain=$(printf '%s' "$msg" | sed -E 's/<[^>]+>//g')
                printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$safe_tok" | \
                    curl -s --max-time 8 -K - -X POST \
                        -d chat_id="${cid}" \
                        --data-urlencode "text=${plain}" >/dev/null 2>&1 || true
            fi
        fi
    fi
}

get_server_name() {
    local sname=""
    if [ -r "$ENV_FILE" ]; then
        sname=$( { grep -E "^LOCAL_VPS_NAME=" "$ENV_FILE" 2>/dev/null || true; } | tail -n 1 | cut -d"=" -f2- | tr -d "\"'\r\n")
    fi
    [ -z "$sname" ] && sname=$(hostname)
    printf '%s' "$sname"
}

TMP_DIR="/tmp/vps-guard-update-$$"
CURRENT_STAGE="Inisialisasi"

on_error() {
    local rc=$?
    sleep 0.1
    rm -rf "$TMP_DIR" "${INSTALL_DIR}"/*.vgnew 2>/dev/null || true
    local sname safe_sname safe_stage tail_log msg
    sname=$(get_server_name)
    safe_sname=$(html_esc "$sname")
    safe_stage=$(html_esc "$CURRENT_STAGE")
    tail_log=""
    if [ -r "$LOG_FILE" ]; then
        tail_log=$(tail -n 12 "$LOG_FILE" 2>/dev/null | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g' | head -c 1000 || true)
    fi
    msg="❌ <b>[${safe_sname}] UPDATE BOT GAGAL</b>
<code>━━━━━━━━━━━━━━━━━━━━</code>
• <b>Tahap Gagal:</b> <code>${safe_stage}</code>
• <b>Exit Code:</b> <code>${rc}</code>
• <b>Log VPS:</b> <code>tail -n 30 ${LOG_FILE}</code>"
    if [ -n "$tail_log" ]; then
        msg="${msg}

<b>Detail Error:</b>
<pre>${tail_log}</pre>"
    fi
    send_tg "$msg"
    echo "[ERROR] Update gagal pada tahap: ${CURRENT_STAGE} (exit ${rc})"
    exit "$rc"
}
trap on_error ERR

REPO_URL="https://github.com/Ramdhania/vps_protec.git"
REPO_BRANCH="main"

if [ -r "$ENV_FILE" ]; then
    CFG_URL=$( { grep -E '^REPO_URL=' "$ENV_FILE" 2>/dev/null || true; } | tail -n 1 | cut -d'=' -f2- | tr -d "\"'\r\n")
    CFG_BR=$( { grep -E '^REPO_BRANCH=' "$ENV_FILE" 2>/dev/null || true; } | tail -n 1 | cut -d'=' -f2- | tr -d "\"'\r\n")
    [ -n "$CFG_URL" ] && REPO_URL="$CFG_URL"
    [ -n "$CFG_BR" ] && REPO_BRANCH="$CFG_BR"
fi

CURRENT_STAGE="Memastikan Git terpasang"
if ! command -v git >/dev/null 2>&1; then
    apt-get update -y
    apt-get install -y git
fi

rm -rf "$TMP_DIR"

CURRENT_STAGE="Mengunduh repository GitHub (${REPO_BRANCH})"
echo "=== [1/5] Mengunduh versi terbaru dari ${REPO_URL} (${REPO_BRANCH}) ==="
timeout 90 git clone --depth 1 -b "$REPO_BRANCH" "$REPO_URL" "$TMP_DIR"
COMMIT_SHA=$(git -C "$TMP_DIR" rev-parse HEAD 2>/dev/null || true)

# Pilih folder yang memiliki vps_guard.py versi TERBARU (aman meski repo punya file lama di root & baru di subfolder)
CURRENT_STAGE="Mendeteksi direktori source terbaru"
SRC_DIR=$(python3 - "$TMP_DIR" <<'PYEOF'
import os, re, sys
root = sys.argv[1]
candidates = []
for cur, dirs, files in os.walk(root):
    rel_depth = os.path.relpath(cur, root).count(os.sep)
    if cur == root:
        rel_depth = 0
    if rel_depth > 2:
        dirs[:] = []
        continue
    dirs[:] = [d for d in dirs if d != ".git"]
    if "vps_guard.py" in files:
        p = os.path.join(cur, "vps_guard.py")
        txt = open(p, encoding="utf-8", errors="ignore").read(4000)
        m = re.search(r'BOT_VERSION\s*=\s*"v?([0-9]+(?:\.[0-9]+)*)"', txt)
        ver = tuple(int(x) for x in m.group(1).split(".")) if m else (0,)
        candidates.append((ver, -rel_depth, cur))
if not candidates:
    sys.exit(1)
candidates.sort(reverse=True)
print(candidates[0][2])
PYEOF
)

if [ -z "$SRC_DIR" ] || [ ! -f "${SRC_DIR}/vps_guard.py" ]; then
    echo "[ERROR] File vps_guard.py tidak ditemukan di repository!"
    exit 1
fi

NEW_VER=$( { grep -E '^BOT_VERSION[[:space:]]*=' "${SRC_DIR}/vps_guard.py" 2>/dev/null || true; } | head -n 1 | sed -E 's/.*"([^"]+)".*/\1/' || true)
[ -z "$NEW_VER" ] && NEW_VER="unknown"
echo "ℹ️  Source terdeteksi: ${SRC_DIR} (Versi: ${NEW_VER})"

CURRENT_STAGE="Validasi sintaks file Python terbaru"
python3 -m py_compile "${SRC_DIR}/vps_guard.py" "${SRC_DIR}/vps_manager.py" "${SRC_DIR}/ui_helpers.py"

CURRENT_STAGE="Menyalin file terbaru ke ${INSTALL_DIR}"
echo "=== [2/5] Menyalin file terbaru secara atomik ke ${INSTALL_DIR} ==="
mkdir -p "${INSTALL_DIR}"
atomic_install() {
    local src="$1"
    local dst="$2"
    local mode="${3:-644}"
    cp "$src" "${dst}.vgnew"
    chmod "$mode" "${dst}.vgnew"
    mv -f "${dst}.vgnew" "$dst"
}

atomic_install "${SRC_DIR}/vps_guard.py" "${INSTALL_DIR}/vps_guard.py" 755
atomic_install "${SRC_DIR}/vps_manager.py" "${INSTALL_DIR}/vps_manager.py" 644
atomic_install "${SRC_DIR}/ui_helpers.py" "${INSTALL_DIR}/ui_helpers.py" 644
atomic_install "${SRC_DIR}/requirements.txt" "${INSTALL_DIR}/requirements.txt" 644
[ -f "${SRC_DIR}/.env.example" ] && atomic_install "${SRC_DIR}/.env.example" "${INSTALL_DIR}/.env.example" 644
[ -n "$COMMIT_SHA" ] && printf '%s\n' "$COMMIT_SHA" > "${INSTALL_DIR}/.last_commit"

if [ -f "${SRC_DIR}/scripts/update.sh" ]; then
    atomic_install "${SRC_DIR}/scripts/update.sh" "${INSTALL_DIR}/update.sh" 755
    ln -sf "${INSTALL_DIR}/update.sh" /usr/local/bin/vps-guard-update
fi
if [ -f "${SRC_DIR}/scripts/uninstall.sh" ]; then
    atomic_install "${SRC_DIR}/scripts/uninstall.sh" "${INSTALL_DIR}/uninstall.sh" 755
    ln -sf "${INSTALL_DIR}/uninstall.sh" /usr/local/bin/vps-guard-uninstall
fi
if [ -f "${SRC_DIR}/scripts/security-guard.sh" ]; then
    atomic_install "${SRC_DIR}/scripts/security-guard.sh" "${INSTALL_DIR}/security-guard.sh" 755
fi
if [ -f "${SRC_DIR}/scripts/ssh-alert.sh" ]; then
    atomic_install "${SRC_DIR}/scripts/ssh-alert.sh" /etc/profile.d/ssh-alert.sh 755
fi
if [ -f "${SRC_DIR}/systemd/vps-guard.service" ]; then
    atomic_install "${SRC_DIR}/systemd/vps-guard.service" /etc/systemd/system/vps-guard.service 644
fi
if [ -f "${SRC_DIR}/systemd/vps-security-guard.service" ] && [ -f "${SRC_DIR}/systemd/vps-security-guard.timer" ]; then
    atomic_install "${SRC_DIR}/systemd/vps-security-guard.service" /etc/systemd/system/vps-security-guard.service 644
    atomic_install "${SRC_DIR}/systemd/vps-security-guard.timer" /etc/systemd/system/vps-security-guard.timer 644
fi

CURRENT_STAGE="Install dependensi Python & sinkronisasi .env"
echo "=== [3/5] Update library Python & sinkronisasi .env ==="
if [ ! -d "${INSTALL_DIR}/venv" ]; then
    python3 -m venv "${INSTALL_DIR}/venv"
fi
timeout 180 "${INSTALL_DIR}/venv/bin/pip" install -q -r "${INSTALL_DIR}/requirements.txt"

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

CURRENT_STAGE="Restart service vps-guard"
echo "=== [4/5] Me-restart service vps-guard & security-guard timer ==="
rm -rf "$TMP_DIR"
systemctl daemon-reload
if [ -f /etc/systemd/system/vps-security-guard.timer ]; then
    systemctl enable --now vps-security-guard.timer 2>/dev/null || true
fi
systemctl restart vps-guard

CURRENT_STAGE="Verifikasi kesehatan service setelah restart"
echo "=== [5/5] Verifikasi bot menyala normal (tunggu 3 detik)... ==="
sleep 3
if ! systemctl is-active --quiet vps-guard; then
    echo "[ERROR] Service vps-guard GAGAL menyala setelah restart!"
    JLOG=$(journalctl -u vps-guard -n 20 --no-pager 2>/dev/null || true)
    echo "$JLOG"
    sname=$(html_esc "$(get_server_name)")
    safe_ver=$(html_esc "$NEW_VER")
    JLOG_ESC=$(printf '%s' "$JLOG" | tail -n 12 | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g' | head -c 1200)
    send_tg "❌ <b>[${sname}] BOT GAGAL MENYALA SETELAH UPDATE (${safe_ver})</b>
<code>━━━━━━━━━━━━━━━━━━━━</code>
• <b>Status Service:</b> <code>$(systemctl is-active vps-guard 2>/dev/null || echo failed)</code>
• <b>Penyebab (journalctl):</b>
<pre>${JLOG_ESC}</pre>"
    trap - ERR
    exit 1
fi

trap - ERR
echo "✅ [$(date '+%Y-%m-%d %H:%M:%S')] Update VPS Guard Bot selesai! Versi: ${NEW_VER} | Status: active (running)"
exit 0
}
