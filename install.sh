#!/bin/bash
set -e

INSTALL_DIR="/opt/vps-guard"
SRC_DIR="$(cd "$(dirname "$0")" && pwd)"

if [ "$EUID" -ne 0 ]; then
    echo "[ERROR] Jalankan installer sebagai root (sudo bash install.sh)."
    exit 1
fi

echo "=== [1/6] Install dependensi sistem (Fail2Ban, UFW, Python, Unattended-Upgrades) ==="
mkdir -p "${INSTALL_DIR}"
TRACK_FILE="${INSTALL_DIR}/.installed_apt_pkgs"
REQ_PKGS="python3 python3-venv python3-pip ufw fail2ban curl git unattended-upgrades"
NEWLY_INSTALLED_PKGS=""
for pkg in $REQ_PKGS; do
    if ! dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q "install ok installed"; then
        NEWLY_INSTALLED_PKGS="${NEWLY_INSTALLED_PKGS} ${pkg}"
    fi
done

apt-get update -y
# shellcheck disable=SC2086
DEBIAN_FRONTEND=noninteractive apt-get install -y $REQ_PKGS

# Catat hanya paket yang BARU terpasang karena install.sh (dipakai oleh vps-guard-uninstall)
if [ -n "$NEWLY_INSTALLED_PKGS" ]; then
    touch "$TRACK_FILE"
    for pkg in $NEWLY_INSTALLED_PKGS; do
        if ! grep -qx "$pkg" "$TRACK_FILE" 2>/dev/null; then
            printf '%s\n' "$pkg" >> "$TRACK_FILE"
        fi
    done
fi

echo "=== [2/6] Menyalin file ke ${INSTALL_DIR} ==="
mkdir -p "${INSTALL_DIR}"
cp "${SRC_DIR}/vps_guard.py" "${INSTALL_DIR}/"
cp "${SRC_DIR}/vps_manager.py" "${INSTALL_DIR}/"
cp "${SRC_DIR}/ui_helpers.py" "${INSTALL_DIR}/"
cp "${SRC_DIR}/requirements.txt" "${INSTALL_DIR}/"
cp "${SRC_DIR}/.env.example" "${INSTALL_DIR}/"

if [ -d "${SRC_DIR}/.git" ]; then
    git -C "${SRC_DIR}" rev-parse HEAD > "${INSTALL_DIR}/.last_commit" 2>/dev/null || true
fi

if [ -f "${SRC_DIR}/scripts/update.sh" ]; then
    cp "${SRC_DIR}/scripts/update.sh" "${INSTALL_DIR}/update.sh.vgnew"
    chmod 755 "${INSTALL_DIR}/update.sh.vgnew"
    mv -f "${INSTALL_DIR}/update.sh.vgnew" "${INSTALL_DIR}/update.sh"
    ln -sf "${INSTALL_DIR}/update.sh" /usr/local/bin/vps-guard-update
fi

if [ -f "${SRC_DIR}/scripts/uninstall.sh" ]; then
    cp "${SRC_DIR}/scripts/uninstall.sh" "${INSTALL_DIR}/uninstall.sh.vgnew"
    chmod 755 "${INSTALL_DIR}/uninstall.sh.vgnew"
    mv -f "${INSTALL_DIR}/uninstall.sh.vgnew" "${INSTALL_DIR}/uninstall.sh"
    ln -sf "${INSTALL_DIR}/uninstall.sh" /usr/local/bin/vps-guard-uninstall
fi

if [ -f "${SRC_DIR}/scripts/security-guard.sh" ]; then
    cp "${SRC_DIR}/scripts/security-guard.sh" "${INSTALL_DIR}/security-guard.sh"
    chmod 755 "${INSTALL_DIR}/security-guard.sh"
fi

echo "=== [3/6] Membuat Python virtual environment & install library ==="
python3 -m venv "${INSTALL_DIR}/venv"
"${INSTALL_DIR}/venv/bin/pip" install --upgrade pip
"${INSTALL_DIR}/venv/bin/pip" install -r "${INSTALL_DIR}/requirements.txt"

if [ ! -f "${INSTALL_DIR}/.env" ]; then
    cp "${SRC_DIR}/.env.example" "${INSTALL_DIR}/.env"
    chmod 600 "${INSTALL_DIR}/.env"
    echo ""
    read -rp "Masukkan BOT_TOKEN dari @BotFather: " INPUT_TOKEN
    read -rp "Masukkan ADMIN_CHAT_ID (angka dari @userinfobot): " INPUT_CHAT_ID

    echo ""
    echo "--- Pengaturan Password Bot Terminal (BUKAN Password VPS) ---"
    TERM_PW=""
    while true; do
        read -rsp "Buat Password Bot Terminal (min 6 karakter, kosongkan untuk nonaktif): " PW1
        echo ""
        if [ -z "$PW1" ]; then
            echo "⚠️  Fitur Terminal VPS dinonaktifkan (bisa diatur nanti dengan --set-term-pass)."
            break
        fi
        if [ "${#PW1}" -lt 6 ]; then
            echo "❌ Minimal 6 karakter. Coba lagi."
            continue
        fi
        read -rsp "Ulangi Password Bot Terminal: " PW2
        echo ""
        if [ "$PW1" != "$PW2" ]; then
            echo "❌ Password tidak cocok. Coba lagi."
            continue
        fi
        TERM_PW="$PW1"
        break
    done

    TERM_HASH=""
    if [ -n "$TERM_PW" ]; then
        TERM_HASH=$(printf '%s' "$TERM_PW" | python3 "${INSTALL_DIR}/vps_guard.py" --hash-pass)
    fi

    python3 - "${INSTALL_DIR}/.env" "$INPUT_TOKEN" "$INPUT_CHAT_ID" "$TERM_HASH" <<'PYEOF'
import sys
env_path, token, chat_id, term_hash = sys.argv[1:5]
with open(env_path, "r", encoding="utf-8") as f:
    lines = f.readlines()
updates = {
    "BOT_TOKEN": token,
    "ADMIN_CHAT_ID": chat_id,
    "TERMINAL_PASSWORD_HASH": term_hash,
}
new_lines = []
for line in lines:
    replaced = False
    for k, v in updates.items():
        if line.strip().startswith(f"{k}="):
            new_lines.append(f"{k}={v}\n")
            replaced = True
            break
    if not replaced:
        new_lines.append(line)
with open(env_path, "w", encoding="utf-8") as f:
    f.writelines(new_lines)
PYEOF
    chmod 600 "${INSTALL_DIR}/.env"
else
    echo "ℹ️  File .env sudah ada — menyinkronkan variabel konfigurasi baru tanpa menimpa data lama..."
    python3 - "${INSTALL_DIR}/.env" "${SRC_DIR}/.env.example" <<'PYEOF'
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
    existing_lines.append("\n# Ditambahkan otomatis saat upgrade\n")
    existing_lines.extend(added)
    with open(env_path, "w", encoding="utf-8") as f:
        f.writelines(existing_lines)
PYEOF
    chmod 600 "${INSTALL_DIR}/.env"
fi

echo "=== [4/6] Memasang notifikasi login SSH ==="
cp "${SRC_DIR}/scripts/ssh-alert.sh" /etc/profile.d/ssh-alert.sh.vgnew
chmod 755 /etc/profile.d/ssh-alert.sh.vgnew
mv -f /etc/profile.d/ssh-alert.sh.vgnew /etc/profile.d/ssh-alert.sh

echo "=== [5/6] Memasang systemd service & timer security-guard (tiap 5 menit) ==="
cp "${SRC_DIR}/systemd/vps-guard.service" /etc/systemd/system/vps-guard.service
cp "${SRC_DIR}/systemd/vps-security-guard.service" /etc/systemd/system/vps-security-guard.service
cp "${SRC_DIR}/systemd/vps-security-guard.timer" /etc/systemd/system/vps-security-guard.timer

echo "=== [6/6] Mengaktifkan Fail2Ban, Unattended-Upgrades, Security-Guard Timer & Bot ==="
systemctl daemon-reload
systemctl enable fail2ban
systemctl restart fail2ban || systemctl start fail2ban
systemctl enable --now unattended-upgrades 2>/dev/null || true
systemctl enable --now vps-security-guard.timer
systemctl enable vps-guard
systemctl restart vps-guard

echo ""
echo "✅ Instalasi / Upgrade VPS Guard Bot v6.5.1 selesai!"
echo "Cek status bot     : systemctl status vps-guard"
echo "Cek timer 5 menit  : systemctl list-timers vps-security-guard.timer"
echo "Cek log bot        : journalctl -u vps-guard -f"
echo "Update cepat       : vps-guard-update  (atau /update di Telegram)"
echo "Uninstall bersih   : sudo vps-guard-uninstall"
echo "Ganti password bot : python3 /opt/vps-guard/vps_guard.py --set-term-pass"
