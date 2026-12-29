#!/bin/bash
# Notifikasi Telegram otomatis setiap ada login SSH berhasil
# Dipasang di /etc/profile.d/ssh-alert.sh
# Memakai double-subshell `( ( ... ) </dev/null >/dev/null 2>&1 & )` agar TIDAK
# masuk tabel job shell interaktif (menghilangkan pesan `[1]+ Done ...` di terminal).

if [ -n "${SSH_CLIENT:-${SSH_CONNECTION:-}}" ] && [ -r "/opt/vps-guard/.env" ] && command -v curl >/dev/null 2>&1; then
    ( (
        ENV_FILE="/opt/vps-guard/.env"
        html_esc() {
            printf '%s' "$1" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g'
        }
        tg_escape_cfg() {
            printf '%s' "$1" | tr -d '\r\n"\\'
        }

        BOT_TOKEN=$( { grep -E '^BOT_TOKEN=' "$ENV_FILE" 2>/dev/null || true; } | tail -n 1 | cut -d'=' -f2- | tr -d "\"'\r\n")
        ADMIN_CHAT_ID=$( { grep -E '^ADMIN_CHAT_ID=' "$ENV_FILE" 2>/dev/null || true; } | tail -n 1 | cut -d'=' -f2- | tr -d "\"'\r\n")
        LOCAL_VPS_NAME=$( { grep -E '^LOCAL_VPS_NAME=' "$ENV_FILE" 2>/dev/null || true; } | tail -n 1 | cut -d'=' -f2- | tr -d "\"'\r\n")

        if [ -n "$BOT_TOKEN" ] && [ -n "$ADMIN_CHAT_ID" ]; then
            SSH_RAW="${SSH_CLIENT:-${SSH_CONNECTION:-}}"
            IP=$(printf '%s' "$SSH_RAW" | awk '{print $1}')
            [ -z "$IP" ] && IP="unknown"
            HOST=$(hostname 2>/dev/null || echo "unknown")
            SERVER_NAME="${LOCAL_VPS_NAME:-$HOST}"
            SERVER_IP=$(hostname -I 2>/dev/null | awk '{print $1}')
            [ -z "$SERVER_IP" ] && SERVER_IP="local"
            USER_LOGIN=$(whoami 2>/dev/null || echo "unknown")
            TIME_NOW=$(date "+%Y-%m-%d %H:%M:%S")

            SAFE_SN=$(html_esc "$SERVER_NAME")
            SAFE_SIP=$(html_esc "$SERVER_IP")
            SAFE_HOST=$(html_esc "$HOST")
            SAFE_USER=$(html_esc "$USER_LOGIN")
            SAFE_IP=$(html_esc "$IP")
            SAFE_TOK=$(tg_escape_cfg "$BOT_TOKEN")

            MSG="🔐 <b>[${SAFE_SN}] LOGIN SSH TERDETEKSI</b>
<code>━━━━━━━━━━━━━━━━━━━━</code>
• <b>VPS:</b> <code>${SAFE_SN}</code> (<code>${SAFE_SIP}</code>)
• <b>Hostname:</b> <code>${SAFE_HOST}</code>
• <b>User:</b> <code>${SAFE_USER}</code>
• <b>IP Login:</b> <code>${SAFE_IP}</code>
• <b>Waktu:</b> <code>${TIME_NOW}</code>"

            if ! printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$SAFE_TOK" | \
                curl -sf --max-time 5 -K - -X POST \
                    -d chat_id="${ADMIN_CHAT_ID}" \
                    --data-urlencode "text=${MSG}" \
                    -d parse_mode="HTML" >/dev/null 2>&1; then
                PLAIN_MSG="LOGIN SSH TERDETEKSI [${SERVER_NAME}] (${SERVER_IP}) | Host: ${HOST} | User: ${USER_LOGIN} | IP: ${IP} | Waktu: ${TIME_NOW}"
                printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$SAFE_TOK" | \
                    curl -s --max-time 5 -K - -X POST \
                        -d chat_id="${ADMIN_CHAT_ID}" \
                        --data-urlencode "text=${PLAIN_MSG}" >/dev/null 2>&1 || true
            fi
        fi
        exit 0
    ) </dev/null >/dev/null 2>&1 & )
fi
