#!/bin/bash
# VPS Guard Independent Security Guard (dijalankan tiap 5 menit via systemd timer)
# Tetap menjaga VPS lokal dari backdoor, miner, & cron jahat meskipun bot sedang restart.

set -u
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"

INSTALL_DIR="/opt/vps-guard"
ENV_FILE="${INSTALL_DIR}/.env"
ACTIONS=""

add_act() {
    if [ -n "$ACTIONS" ]; then
        ACTIONS="${ACTIONS}
• $1"
    else
        ACTIONS="• $1"
    fi
}

# 1. Kill known miner processes & hapus binary di luar folder sistem
for m in xmrig minerd cpuminer ethminer nbminer t-rex kdevtmpfsi kinsing cache-sync nanominer gminer lolminer srbminer bzminer; do
    for pid in $(ps -eo pid=,comm= 2>/dev/null | awk -v m="$m" 'tolower($2)==m{print $1}'); do
        exe=$(readlink "/proc/${pid}/exe" 2>/dev/null || true)
        kill -9 "$pid" 2>/dev/null || true
        add_act "Kill miner ${m} (PID ${pid})"
        case "$exe" in
            ""|/usr/bin/*|/usr/sbin/*|/bin/*|/sbin/*|/usr/lib/*|/lib/*) ;;
            *)
                clean_exe="${exe% (deleted)}"
                if [ -f "$clean_exe" ]; then
                    chattr -ia "$clean_exe" 2>/dev/null || true
                    rm -f "$clean_exe" 2>/dev/null || true
                    add_act "Hapus binary miner: ${clean_exe}"
                fi
                ;;
        esac
    done
done

# 2. Hapus backdoor TAT / dj-fleet / svc-cache
if [ -f /root/.ssh/authorized_keys ] && grep -qi 'dj-fleet' /root/.ssh/authorized_keys 2>/dev/null; then
    chattr -ia /root/.ssh/authorized_keys 2>/dev/null || true
    grep -vi 'dj-fleet' /root/.ssh/authorized_keys > /root/.ssh/authorized_keys.tmp && mv /root/.ssh/authorized_keys.tmp /root/.ssh/authorized_keys
    chmod 600 /root/.ssh/authorized_keys
    add_act "Hapus SSH key backdoor dj-fleet"
fi

if [ -f /etc/ssh/sshd_config.d/00-000-dj.conf ]; then
    chattr -ia /etc/ssh/sshd_config.d/00-000-dj.conf 2>/dev/null || true
    rm -f /etc/ssh/sshd_config.d/00-000-dj.conf
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
    add_act "Hapus /etc/ssh/sshd_config.d/00-000-dj.conf"
fi

if id svc-cache >/dev/null 2>&1; then
    pkill -9 -u svc-cache 2>/dev/null || true
    userdel -rf svc-cache 2>/dev/null || true
    add_act "Hapus user backdoor svc-cache"
fi

for bad_dir in /opt/.cache-svc /root/.cache/.ssh; do
    if [ -d "$bad_dir" ]; then
        chattr -R -ia "$bad_dir" 2>/dev/null || true
        rm -rf "$bad_dir" 2>/dev/null || true
        add_act "Hapus folder backdoor ${bad_dir}"
    fi
done

# 3. Scan & hapus proses siluman dari /tmp, /var/tmp, /dev/shm, /run/shm (hormati whitelist.json)
WL_REGEX=""
if [ -f "${INSTALL_DIR}/whitelist.json" ] && command -v python3 >/dev/null 2>&1; then
    WL_REGEX=$(python3 -c 'import json,re; d=json.load(open("/opt/vps-guard/whitelist.json")); print("|".join(re.escape(x.lower()) for x in d.get("procs",[]) if x))' 2>/dev/null || true)
fi

for d in /proc/[0-9]*; do
    pid=${d#/proc/}
    [ "$pid" -le 2 ] 2>/dev/null && continue
    [ -r "$d/comm" ] || continue
    comm=$(cat "$d/comm" 2>/dev/null | tr -d '\r\n' || true)
    exe=$(readlink "$d/exe" 2>/dev/null || true)
    [ -z "$exe" ] && continue
    case "$(printf '%s' "$comm" | tr '[:upper:]' '[:lower:]')" in
        dns-vless-serve|dns-vless-hc-bi|dns-vless-1ft-b|dns-vless-bot) continue ;;
    esac
    if [ -n "$WL_REGEX" ] && printf '%s' "$comm" | tr '[:upper:]' '[:lower:]' | grep -Eq "^(${WL_REGEX})$"; then
        continue
    fi
    case "$exe" in
        /tmp/*|/var/tmp/*|/dev/shm/*|/run/shm/*)
            kill -9 "$pid" 2>/dev/null || true
            clean_exe="${exe% (deleted)}"
            if [ -f "$clean_exe" ]; then
                chattr -ia "$clean_exe" 2>/dev/null || true
                rm -f "$clean_exe" 2>/dev/null || true
            fi
            add_act "Kill & hapus siluman ${comm} (PID ${pid}): ${clean_exe}"
            ;;
    esac
done

# 4. Bersihkan baris cron jahat di root crontab, /etc/crontab, & /etc/cron.d/*
CRON_BAD_RE='((curl|wget)[^|]*\|[[:space:]]*(sh|bash)|xmrig|kdevtmpfsi|kinsing|cache-sync|stratum\+tcp|43\.128\.92\.200|43\.156\.140\.78)'
if command -v crontab >/dev/null 2>&1; then
    cur_cron=$(crontab -l 2>/dev/null || true)
    if [ -n "$cur_cron" ] && printf '%s\n' "$cur_cron" | grep -Eqi "$CRON_BAD_RE"; then
        printf '%s\n' "$cur_cron" | grep -Evi "$CRON_BAD_RE" | crontab - 2>/dev/null || true
        add_act "Hapus baris cron jahat dari root crontab"
    fi
fi

for cf in /etc/crontab /etc/cron.d/*; do
    [ -f "$cf" ] || continue
    if grep -Eqi "$CRON_BAD_RE" "$cf" 2>/dev/null; then
        chattr -ia "$cf" 2>/dev/null || true
        grep -Evi "$CRON_BAD_RE" "$cf" > "${cf}.vgtmp" && mv "${cf}.vgtmp" "$cf"
        add_act "Bersihkan cron jahat di ${cf}"
    fi
done

# 5. Kirim notifikasi Telegram jika ada tindakan pembersihan
if [ -n "$ACTIONS" ] && [ -r "$ENV_FILE" ] && command -v curl >/dev/null 2>&1; then
    BOT_TOKEN=$(grep -E '^BOT_TOKEN=' "$ENV_FILE" | tail -n 1 | cut -d'=' -f2- | tr -d "\"'\r\n")
    ADMIN_CHAT_ID=$(grep -E '^ADMIN_CHAT_ID=' "$ENV_FILE" | tail -n 1 | cut -d'=' -f2- | tr -d "\"'\r\n")
    LOCAL_VPS_NAME=$(grep -E '^LOCAL_VPS_NAME=' "$ENV_FILE" | tail -n 1 | cut -d'=' -f2- | tr -d "\"'\r\n")
    HOST=$(hostname)
    SNAME="${LOCAL_VPS_NAME:-$HOST}"
    if [ -n "$BOT_TOKEN" ] && [ -n "$ADMIN_CHAT_ID" ]; then
        MSG="🧹 <b>[${SNAME}] SECURITY-GUARD TIMER (5 MENIT)</b>
<code>━━━━━━━━━━━━━━━━━━━━</code>
Ancaman otomatis dibersihkan:
${ACTIONS}"
        curl -s --max-time 6 -X POST "https://api.telegram.org/bot${BOT_TOKEN}/sendMessage" \
            -d chat_id="${ADMIN_CHAT_ID}" \
            --data-urlencode "text=${MSG}" \
            -d parse_mode="HTML" >/dev/null 2>&1 || true
    fi
fi
