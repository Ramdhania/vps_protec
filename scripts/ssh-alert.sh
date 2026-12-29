#!/bin/bash
# Notifikasi Telegram otomatis setiap ada login SSH berhasil
# Dipasang di /etc/profile.d/ssh-alert.sh

(
    ENV_FILE="/opt/vps-guard/.env"
    if [ -z "$SSH_CLIENT" ] || [ ! -r "$ENV_FILE" ] || ! command -v curl >/dev/null 2>&1; then
        exit 0
    fi

    BOT_TOKEN=$(grep -E '^BOT_TOKEN=' "$ENV_FILE" | tail -n 1 | cut -d'=' -f2- | tr -d "\"'\r\n")
    ADMIN_CHAT_ID=$(grep -E '^ADMIN_CHAT_ID=' "$ENV_FILE" | tail -n 1 | cut -d'=' -f2- | tr -d "\"'\r\n")
    LOCAL_VPS_NAME=$(grep -E '^LOCAL_VPS_NAME=' "$ENV_FILE" | tail -n 1 | cut -d'=' -f2- | tr -d "\"'\r\n")

    if [ -n "$BOT_TOKEN" ] && [ -n "$ADMIN_CHAT_ID" ]; then
        IP=$(echo "$SSH_CLIENT" | awk '{print $1}')
        HOST=$(hostname)
        SERVER_NAME="${LOCAL_VPS_NAME:-$HOST}"
        SERVER_IP=$(hostname -I 2>/dev/null | awk '{print $1}')
        [ -z "$SERVER_IP" ] && SERVER_IP="local"
        USER_LOGIN=$(whoami)
        TIME_NOW=$(date "+%Y-%m-%d %H:%M:%S")
        MSG="🔐 <b>[${SERVER_NAME}] LOGIN SSH TERDETEKSI</b>
<code>━━━━━━━━━━━━━━━━━━━━</code>
• <b>VPS:</b> <code>${SERVER_NAME}</code> (<code>${SERVER_IP}</code>)
• <b>Hostname:</b> <code>${HOST}</code>
• <b>User:</b> <code>${USER_LOGIN}</code>
• <b>IP Login:</b> <code>${IP}</code>
• <b>Waktu:</b> <code>${TIME_NOW}</code>"

        curl -s --max-time 5 -X POST "https://api.telegram.org/bot${BOT_TOKEN}/sendMessage" \
            -d chat_id="${ADMIN_CHAT_ID}" \
            --data-urlencode "text=${MSG}" \
            -d parse_mode="HTML" > /dev/null 2>&1
    fi
) &
