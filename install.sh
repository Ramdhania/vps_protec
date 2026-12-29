#!/bin/bash
set -e

INSTALL_DIR="/opt/vps-guard"
SRC_DIR="$(cd "$(dirname "$0")" && pwd)"

if [ "$EUID" -ne 0 ]; then
    echo "[ERROR] Jalankan installer sebagai root (sudo bash install.sh)."
    exit 1
fi

echo "=== [1/5] Install dependensi sistem ==="
apt-get update -y
apt-get install -y python3 python3-venv python3-pip ufw fail2ban curl git

echo "=== [2/5] Menyalin file ke ${INSTALL_DIR} ==="
mkdir -p "${INSTALL_DIR}"
cp "${SRC_DIR}/vps_guard.py" "${INSTALL_DIR}/"
cp "${SRC_DIR}/vps_manager.py" "${INSTALL_DIR}/"
cp "${SRC_DIR}/ui_helpers.py" "${INSTALL_DIR}/"
cp "${SRC_DIR}/requirements.txt" "${INSTALL_DIR}/"
cp "${SRC_DIR}/.env.example" "${INSTALL_DIR}/"

if [ -f "${SRC_DIR}/scripts/update.sh" ]; then
    cp "${SRC_DIR}/scripts/update.sh" "${INSTALL_DIR}/update.sh"
    chmod 755 "${INSTALL_DIR}/update.sh"
    ln -sf "${INSTALL_DIR}/update.sh" /usr/local/bin/vps-guard-update
fi

echo "=== [3/5] Membuat Python virtual environment & install library ==="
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

echo "=== [4/5] Memasang notifikasi login SSH ==="
cp "${SRC_DIR}/scripts/ssh-alert.sh" /etc/profile.d/ssh-alert.sh
chmod 755 /etc/profile.d/ssh-alert.sh

echo "=== [5/5] Mengaktifkan & me-restart systemd service ==="
cp "${SRC_DIR}/systemd/vps-guard.service" /etc/systemd/system/vps-guard.service
systemctl daemon-reload
systemctl enable fail2ban
systemctl restart fail2ban || systemctl start fail2ban
systemctl enable vps-guard
systemctl restart vps-guard

echo ""
echo "✅ Instalasi / Upgrade VPS Guard Bot v5 selesai!"
echo "Cek status bot     : systemctl status vps-guard"
echo "Cek log bot        : journalctl -u vps-guard -f"
echo "Update cepat       : vps-guard-update  (atau /update di Telegram)"
echo "Ganti password bot : python3 /opt/vps-guard/vps_guard.py --set-term-pass"
