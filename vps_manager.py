#!/usr/bin/env python3
"""
Multi-VPS Node Manager for VPS Guard Bot v5.
- Local & Unlimited Remote VPS over SSH (Paramiko) with Fernet-encrypted Vault
- Smart IP Ownership & Safety Classifier (Telegram, Cloud Internal, Cloudflare, SSH, Miner, Attacker)
- Active SSH Session Parser & Instant Session Kick (Force Re-login)
- Real-Time Tencent Cloud TAT Agent Status, Kill/Mask, Log Inspection, & Artifact Cleaner
"""

from __future__ import annotations

import os
import io
import zipfile
import re
import html
import json
import time
import shlex
import base64
import socket
import hashlib
import secrets
import logging
import ipaddress
import threading
import subprocess
from collections import Counter, defaultdict

import psutil

try:
    import paramiko
except ImportError:
    paramiko = None

try:
    from cryptography.fernet import Fernet
except ImportError:
    Fernet = None

logger = logging.getLogger("vps_guard.manager")

SAFE_PATH_PREFIX = 'export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"; '

KNOWN_ATTACKER_IPS = {
    "43.128.92.200",
    "43.156.140.78",
}

# Proses SlowDNS/VLESS yang DIKECUALIKAN PERMANEN di SC (tidak pernah di-Auto-Kill / false-positive)
PERMANENT_SLOWDNS_PROCS = (
    "dns-vless-serve",
    "dns-vless-hc-bi",
    "dns-vless-1ft-b",
    "dns-vless-bot",
)

# 7 Port UFW wajib untuk layanan SlowDNS / VLESS / TLS / API Node
SLOWDNS_REQUIRED_UFW_PORTS = (
    ("53/udp", "DNS VLESS tunnel"),
    ("53/tcp", "DNS VLESS TCP fallback"),
    ("5300/udp", "DNS VLESS alias"),
    ("5300/tcp", "DNS VLESS alias TCP"),
    ("80/tcp", "DNS VLESS LetsEncrypt"),
    ("443/tcp", "DNS VLESS HTTPS/TLS"),
    ("8089/tcp", "DNS VLESS API"),
)

KNOWN_MINER_PROCS = {
    "xmrig",
    "minerd",
    "cpuminer",
    "ethminer",
    "nbminer",
    "t-rex",
    "kdevtmpfsi",
    "kinsing",
    "cache-sync",
    "nanominer",
    "gminer",
    "lolminer",
    "srbminer",
    "bzminer",
}

# Proses inti OS/service yang tidak pernah dimatikan oleh Auto-Kill High-CPU >= 95%
PROTECTED_SYSTEM_PROCS = {
    "systemd",
    "systemd-journal",
    "systemd-udevd",
    "systemd-resolve",
    "systemd-logind",
    "systemd-timesyn",
    "init",
    "kthreadd",
    "sshd",
    "ufw",
    "fail2ban-server",
    "python",
    "python3",
    "apt",
    "apt-get",
    "dpkg",
    "unattended-upgr",
    "dockerd",
    "containerd",
    "mysqld",
    "mariadbd",
    "postgres",
    "redis-server",
    "cron",
    "rsyslogd",
    "dbus-daemon",
}


def is_protected_system_proc(proc_name: str) -> bool:
    if not proc_name:
        return True
    p = proc_name.strip().lower()
    if not p or p == "unknown":
        return True
    return p in PROTECTED_SYSTEM_PROCS or p.startswith("kworker") or p.startswith("ksoftirqd")


def proc_matches_whitelist(proc_name: str, whitelist_procs: set) -> bool:
    """Cocokkan nama proses dengan whitelist + permanen SlowDNS (simetris 15-char Linux /proc/pid/comm)."""
    if not proc_name:
        return False
    p = proc_name.strip().lower()
    if not p or p == "unknown":
        return False
    combined = set(PERMANENT_SLOWDNS_PROCS)
    if whitelist_procs:
        combined.update(whitelist_procs)
    for raw in combined:
        w = raw.strip().lower()
        if not w:
            continue
        if p == w or (len(p) >= 15 and len(w) >= 15 and p[:15] == w[:15]):
            return True
    return False


def is_known_miner_proc(proc_name: str) -> bool:
    if not proc_name:
        return False
    p = proc_name.strip().lower()
    return any(m in p for m in KNOWN_MINER_PROCS)

TELEGRAM_NETS = [
    ipaddress.ip_network(cidr)
    for cidr in (
        "149.154.160.0/20",
        "91.108.4.0/22",
        "91.108.8.0/22",
        "91.108.12.0/22",
        "91.108.16.0/22",
        "91.108.20.0/22",
        "91.108.56.0/22",
        "91.105.192.0/23",
        "185.76.151.0/24",
        "2001:b28:f23d::/48",
        "2001:b28:f23f::/48",
        "2001:67c:4e8::/48",
    )
]

CLOUDFLARE_NETS = [
    ipaddress.ip_network(cidr)
    for cidr in (
        "1.1.1.1/32",
        "1.0.0.1/32",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "162.158.0.0/15",
        "188.114.96.0/20",
    )
]

GOOGLE_NETS = [
    ipaddress.ip_network(cidr)
    for cidr in (
        "8.8.8.8/32",
        "8.8.4.4/32",
        "142.250.0.0/15",
        "172.217.0.0/16",
        "216.58.192.0/19",
    )
]

GITHUB_NETS = [
    ipaddress.ip_network(cidr)
    for cidr in (
        "140.82.112.0/20",
        "185.199.108.0/22",
        "192.30.252.0/22",
    )
]

INDONESIA_ISP_NETS = [
    (ipaddress.ip_network("140.213.0.0/16"), "ISP Indonesia (Indosat / Tri)"),
    (ipaddress.ip_network("114.120.0.0/13"), "ISP Indonesia (Telkomsel)"),
    (ipaddress.ip_network("182.0.0.0/12"), "ISP Indonesia (Telkomsel / Indosat)"),
    (ipaddress.ip_network("112.215.0.0/16"), "ISP Indonesia (XL Axiata)"),
    (ipaddress.ip_network("125.160.0.0/13"), "ISP Indonesia (Telkom / IndiHome)"),
    (ipaddress.ip_network("36.64.0.0/11"), "ISP Indonesia (Telkom / IndiHome)"),
    (ipaddress.ip_network("180.240.0.0/12"), "ISP Indonesia (Telkom / IndiHome)"),
    (ipaddress.ip_network("103.0.0.0/8"), "Jaringan Asia-Pasifik / Indonesia (APNIC)"),
]

TAT_SUSPICIOUS_PATTERNS = (
    "dj-fleet",
    "00-000-dj",
    "svc-cache",
    "/opt/.cache-svc",
    "authorized_keys",
    "sshd_config",
    "fail2ban",
    "ufw allow",
    "chattr",
    "useradd",
    "passwd",
    "43.128.92.200",
    "43.156.140.78",
    "xmrig",
    "stratum",
)

# 100% POSIX /bin/sh compatible remote scripts
REMOTE_METRICS_SCRIPT = """
LC_ALL=C
hostname=$(hostname 2>/dev/null || echo "unknown")
read -r _ u1 n1 s1 i1 w1 q1 sq1 st1 _ < /proc/stat
sleep 1
read -r _ u2 n2 s2 i2 w2 q2 sq2 st2 _ < /proc/stat
tot1=$((u1+n1+s1+i1+w1+q1+sq1+st1))
tot2=$((u2+n2+s2+i2+w2+q2+sq2+st2))
idle1=$((i1+w1))
idle2=$((i2+w2))
dt=$((tot2-tot1))
di=$((idle2-idle1))
if [ "$dt" -gt 0 ]; then
    cpu=$(awk -v dt="$dt" -v di="$di" 'BEGIN {printf "%.1f", (dt-di)*100.0/dt}')
else
    cpu="0.0"
fi
read -r l1 l5 l15 _ < /proc/loadavg
read -r up_s _ < /proc/uptime
ram_line=$(LC_ALL=C free -m 2>/dev/null | awk '/^Mem:/ {print $2" "$3}')
disk_line=$(LC_ALL=C df -BG --output=size,used,pcent / 2>/dev/null | tail -n 1 | tr -d 'G%')
if [ -z "$disk_line" ]; then
    disk_line=$(LC_ALL=C df -Pk / 2>/dev/null | awk 'NR==2 {gsub(/%/,"",$5); printf "%d %d %s", $2/1048576, $3/1048576, $5}')
fi
echo "HOST=$hostname"
echo "CPU=$cpu"
echo "LOAD=$l1,$l5,$l15"
echo "UPTIME=${up_s%.*}"
echo "RAM=$ram_line"
echo "DISK=$disk_line"
"""

REMOTE_BW_SCRIPT = """
get_bytes() {
    awk 'NR>2 && $1 !~ /^lo:/ {rx+=$2; tx+=$10} END {printf "%.0f %.0f\\n", rx, tx}' /proc/net/dev
}
set -- $(get_bytes)
rx1=${1:-0}
tx1=${2:-0}
sleep 1
set -- $(get_bytes)
rx2=${1:-0}
tx2=${2:-0}
echo "$rx1 $tx1 $rx2 $tx2"
"""

REMOTE_BW_RAW_SCRIPT = """
awk 'NR>2 && $1 !~ /^lo:/ {rx+=$2; tx+=$10} END {printf "%.0f %.0f\\n", rx, tx}' /proc/net/dev
"""

REMOTE_CONN_SCRIPT = """
if command -v ss >/dev/null 2>&1; then
    ss -ntlpH 2>/dev/null | awk '{print "LS|"$4}'
    ss -ntupH 2>/dev/null | sed 's/^/SS|/'
elif command -v netstat >/dev/null 2>&1; then
    netstat -ntlp 2>/dev/null | tail -n +3 | awk '{print "LS|"$4}'
    netstat -ntup 2>/dev/null | tail -n +3 | sed 's/^/NS|/'
fi
"""

REMOTE_AUDIT_SCRIPT = """
hash_file() {
    p="$1"
    if [ -f "$p" ]; then
        h=$(sha256sum "$p" 2>/dev/null | awk '{print $1}')
        c=$(grep -Ev '^[[:space:]]*(#|$)' "$p" 2>/dev/null | wc -l)
        echo "${h}|${c}"
    else
        echo "MISSING|0"
    fi
}
emit_lines() {
    grp="$1"
    p="$2"
    if [ -f "$p" ]; then
        grep -Ev '^[[:space:]]*(#|$)' "$p" 2>/dev/null | head -n 150 | while IFS= read -r ln; do
            printf 'L|%s|%s\n' "$grp" "$ln"
        done
    fi
}
hash_dir_files() {
    d="$1"
    if [ -d "$d" ]; then
        list=$(find "$d" -maxdepth 1 -type f 2>/dev/null | LC_ALL=C sort)
        if [ -z "$list" ]; then
            echo "EMPTY|0"
        else
            cnt=$(printf '%s\\n' "$list" | wc -l)
            h=$(printf '%s\\n' "$list" | while IFS= read -r f; do sha256sum "$f" 2>/dev/null; done | sha256sum | awk '{print $1}')
            echo "${h}|${cnt}"
        fi
    else
        echo "MISSING|0"
    fi
}
emit_file_hash() {
    grp="$1"
    f="$2"
    if [ -f "$f" ] && [ ! -L "$f" ]; then
        fh=$(sha256sum "$f" 2>/dev/null | awk '{print $1}')
        [ -n "$fh" ] && printf 'F|%s|%s|%s\n' "$grp" "$f" "$fh"
    fi
}
echo "root_authorized_keys=$(hash_file /root/.ssh/authorized_keys)"
echo "etc_passwd=$(hash_file /etc/passwd)"
echo "etc_crontab=$(hash_file /etc/crontab)"
cron_out=$(crontab -l 2>/dev/null || true)
cron_h=$(printf '%s' "$cron_out" | sha256sum | awk '{print $1}')
if [ -z "$cron_out" ]; then
    cron_c=0
else
    cron_c=$(printf '%s\\n' "$cron_out" | grep -Ev '^[[:space:]]*(#|$)' | wc -l)
fi
echo "root_crontab=${cron_h}|${cron_c}"
sshd_h=$( ( [ -f /etc/ssh/sshd_config ] && sha256sum /etc/ssh/sshd_config 2>/dev/null; [ -d /etc/ssh/sshd_config.d ] && find /etc/ssh/sshd_config.d -maxdepth 1 -type f 2>/dev/null | LC_ALL=C sort | while IFS= read -r f; do sha256sum "$f" 2>/dev/null; done ) | sha256sum | awk '{print $1}' )
sshd_c=$( [ -d /etc/ssh/sshd_config.d ] && find /etc/ssh/sshd_config.d -maxdepth 1 -type f 2>/dev/null | wc -l || echo 0 )
echo "sshd_config_d=${sshd_h}|${sshd_c}"
sysd_list=$( [ -d /etc/systemd/system ] && find /etc/systemd/system -maxdepth 1 -type f \\( -name '*.service' -o -name '*.timer' \\) 2>/dev/null | LC_ALL=C sort || true )
if [ -z "$sysd_list" ]; then
    echo "systemd_units=EMPTY|0"
else
    sysd_c=$(printf '%s\\n' "$sysd_list" | wc -l)
    sysd_h=$(printf '%s\\n' "$sysd_list" | while IFS= read -r f; do sha256sum "$f" 2>/dev/null; done | sha256sum | awk '{print $1}')
    echo "systemd_units=${sysd_h}|${sysd_c}"
fi
echo "cron_d=$(hash_dir_files /etc/cron.d)"
sudo_h=$( ( [ -f /etc/sudoers ] && sha256sum /etc/sudoers 2>/dev/null; [ -d /etc/sudoers.d ] && find /etc/sudoers.d -maxdepth 1 -type f 2>/dev/null | LC_ALL=C sort | while IFS= read -r f; do sha256sum "$f" 2>/dev/null; done ) | sha256sum | awk '{print $1}' )
sudo_c=$( [ -d /etc/sudoers.d ] && find /etc/sudoers.d -maxdepth 1 -type f 2>/dev/null | wc -l || echo 0 )
echo "sudoers=${sudo_h}|${sudo_c}"

# Detail per-baris & per-file untuk analisa diff dan status keamanan (v6.3)
emit_lines root_authorized_keys /root/.ssh/authorized_keys
emit_lines etc_passwd /etc/passwd
emit_lines etc_crontab /etc/crontab
if [ -n "$cron_out" ]; then
    printf '%s\n' "$cron_out" | grep -Ev '^[[:space:]]*(#|$)' | head -n 100 | while IFS= read -r ln; do
        printf 'L|root_crontab|%s\n' "$ln"
    done
fi
emit_file_hash sshd_config_d /etc/ssh/sshd_config
if [ -d /etc/ssh/sshd_config.d ]; then
    find /etc/ssh/sshd_config.d -maxdepth 1 -type f 2>/dev/null | LC_ALL=C sort | while IFS= read -r f; do
        emit_file_hash sshd_config_d "$f"
    done
fi
if [ -n "$sysd_list" ]; then
    printf '%s\n' "$sysd_list" | while IFS= read -r f; do
        emit_file_hash systemd_units "$f"
    done
fi
if [ -d /etc/cron.d ]; then
    find /etc/cron.d -maxdepth 1 -type f 2>/dev/null | LC_ALL=C sort | while IFS= read -r f; do
        emit_file_hash cron_d "$f"
    done
fi
emit_file_hash sudoers /etc/sudoers
if [ -d /etc/sudoers.d ]; then
    find /etc/sudoers.d -maxdepth 1 -type f 2>/dev/null | LC_ALL=C sort | while IFS= read -r f; do
        emit_file_hash sudoers "$f"
    done
fi
"""

TAT_STATUS_SCRIPT = r"""
installed=0
if [ -d /usr/local/qcloud/tat_agent ] || systemctl list-unit-files 2>/dev/null | grep -q '^tat_agent'; then
    installed=1
fi
svc_active=$(systemctl is-active tat_agent 2>/dev/null | head -n 1 || true)
[ -z "$svc_active" ] && svc_active="inactive"
svc_enabled=$(systemctl is-enabled tat_agent 2>/dev/null | head -n 1 || true)
[ -z "$svc_enabled" ] && svc_enabled="not-found"
pids=$(ps -eo pid=,comm= 2>/dev/null | awk '$2=="tat_agent"{print $1}' | paste -sd, - 2>/dev/null || true)
art_dj_key=0
grep -qi 'dj-fleet' /root/.ssh/authorized_keys 2>/dev/null && art_dj_key=1
art_dj_conf=0
[ -f /etc/ssh/sshd_config.d/00-000-dj.conf ] && art_dj_conf=1
art_svc_user=0
id svc-cache >/dev/null 2>&1 && art_svc_user=1
art_cache_dir=0
[ -d /opt/.cache-svc ] && art_cache_dir=1
last_task=$(grep -oE 'invt-[A-Za-z0-9]+' /usr/local/qcloud/tat_agent/log/tat_agent.log 2>/dev/null | tail -n 1 || true)
echo "INSTALLED=$installed"
echo "ACTIVE=$svc_active"
echo "ENABLED=$svc_enabled"
echo "PIDS=$pids"
echo "ART_DJ_KEY=$art_dj_key"
echo "ART_DJ_CONF=$art_dj_conf"
echo "ART_SVC_USER=$art_svc_user"
echo "ART_CACHE_DIR=$art_cache_dir"
echo "LAST_TASK=$last_task"
other_agents=""
for ag in aliyun-service qemu-guest-agent amazon-ssm-agent oracle-cloud-agent hostguard google-osconfig-agent; do
    ag_a=$(systemctl is-active "$ag" 2>/dev/null | head -n 1 || true)
    ag_e=$(systemctl is-enabled "$ag" 2>/dev/null | head -n 1 || true)
    if [ "$ag_a" = "active" ] || [ "$ag_e" = "enabled" ] || [ "$ag_e" = "disabled" ] || [ "$ag_e" = "masked" ]; then
        [ -z "$ag_a" ] && ag_a="inactive"
        [ -z "$ag_e" ] && ag_e="unknown"
        other_agents="${other_agents}${ag}:${ag_a}:${ag_e},"
    fi
done
echo "OTHER_AGENTS=${other_agents%,}"
ci_state="missing"
if [ -d /etc/cloud ] || systemctl list-unit-files 2>/dev/null | grep -q '^cloud-init'; then
    ci_disabled_file=0
    [ -f /etc/cloud/cloud-init.disabled ] && ci_disabled_file=1
    ci_unmasked=0
    for cu in cloud-init cloud-init-local cloud-config cloud-final; do
        ce=$(systemctl is-enabled "$cu" 2>/dev/null | head -n 1 || true)
        ca=$(systemctl is-active "$cu" 2>/dev/null | head -n 1 || true)
        if [ "$ca" = "active" ] || { [ -n "$ce" ] && [ "$ce" != "masked" ] && [ "$ce" != "not-found" ]; }; then
            ci_unmasked=1
        fi
    done
    if [ "$ci_unmasked" -eq 0 ] && [ "$ci_disabled_file" -eq 1 ]; then
        ci_state="masked"
    else
        ci_state="unmasked"
    fi
fi
echo "CLOUD_INIT=$ci_state"
"""

TAT_KILL_MASK_SCRIPT = r"""
systemctl stop tat_agent 2>/dev/null || true
systemctl disable tat_agent 2>/dev/null || true
systemctl mask tat_agent 2>/dev/null || true
pkill -9 -x tat_agent 2>/dev/null || true
sleep 1
svc_active=$(systemctl is-active tat_agent 2>/dev/null | head -n 1 || true)
[ -z "$svc_active" ] && svc_active="inactive"
svc_enabled=$(systemctl is-enabled tat_agent 2>/dev/null | head -n 1 || true)
[ -z "$svc_enabled" ] && svc_enabled="masked"
pids=$(ps -eo pid=,comm= 2>/dev/null | awk '$2=="tat_agent"{print $1}' | paste -sd, - 2>/dev/null || true)
echo "ACTIVE=$svc_active|ENABLED=$svc_enabled|PIDS=$pids"
"""

TAT_CLEAN_ARTIFACTS_SCRIPT = """
cleaned=""
if [ -f /root/.ssh/authorized_keys ] && grep -qi 'dj-fleet' /root/.ssh/authorized_keys 2>/dev/null; then
    chattr -ia /root/.ssh/authorized_keys 2>/dev/null || true
    if { grep -vi 'dj-fleet' /root/.ssh/authorized_keys > /root/.ssh/authorized_keys.vgtmp || [ $? -eq 1 ]; }; then
        mv -f /root/.ssh/authorized_keys.vgtmp /root/.ssh/authorized_keys
        chmod 600 /root/.ssh/authorized_keys
    else
        rm -f /root/.ssh/authorized_keys.vgtmp
    fi
    cleaned="${cleaned}dj-fleet-key,"
fi
if [ -f /etc/ssh/sshd_config.d/00-000-dj.conf ]; then
    chattr -ia /etc/ssh/sshd_config.d/00-000-dj.conf 2>/dev/null || true
    rm -f /etc/ssh/sshd_config.d/00-000-dj.conf
    systemctl reload ssh 2>/dev/null || systemctl restart ssh 2>/dev/null || true
    cleaned="${cleaned}00-000-dj.conf,"
fi
if id svc-cache >/dev/null 2>&1; then
    pkill -9 -u svc-cache 2>/dev/null || true
    userdel -rf svc-cache 2>/dev/null || true
    cleaned="${cleaned}user:svc-cache,"
fi
if [ -d /opt/.cache-svc ]; then
    chattr -R -ia /opt/.cache-svc 2>/dev/null || true
    rm -rf /opt/.cache-svc
    cleaned="${cleaned}/opt/.cache-svc,"
fi
if [ -d /root/.cache/.ssh ]; then
    chattr -R -ia /root/.cache/.ssh 2>/dev/null || true
    rm -rf /root/.cache/.ssh
    cleaned="${cleaned}/root/.cache/.ssh,"
fi
echo "CLEANED=${cleaned%,}"
"""



CLOUD_INIT_MASK_SCRIPT = r"""
mkdir -p /etc/cloud 2>/dev/null || true
touch /etc/cloud/cloud-init.disabled 2>/dev/null || true
masked=""
for cu in cloud-init cloud-init-local cloud-config cloud-final; do
    systemctl stop "$cu" 2>/dev/null || true
    systemctl disable "$cu" 2>/dev/null || true
    systemctl mask "$cu" 2>/dev/null || true
    masked="${masked}${cu},"
done
echo "MASKED=${masked%,}"
"""

CLOUD_AGENTS_KILL_ALL_SCRIPT = r"""
killed=""
for ag in tat_agent aliyun-service qemu-guest-agent amazon-ssm-agent oracle-cloud-agent hostguard google-osconfig-agent cloud-init cloud-init-local cloud-config cloud-final; do
    ag_a=$(systemctl is-active "$ag" 2>/dev/null | head -n 1 || true)
    ag_e=$(systemctl is-enabled "$ag" 2>/dev/null | head -n 1 || true)
    if [ "$ag_a" = "active" ] || [ "$ag_e" = "enabled" ] || [ "$ag_e" = "disabled" ] || [ "$ag" = "tat_agent" ]; then
        systemctl stop "$ag" 2>/dev/null || true
        systemctl disable "$ag" 2>/dev/null || true
        systemctl mask "$ag" 2>/dev/null || true
        pkill -9 -x "$ag" 2>/dev/null || true
        killed="${killed}${ag},"
    fi
done
mkdir -p /etc/cloud 2>/dev/null || true
touch /etc/cloud/cloud-init.disabled 2>/dev/null || true
echo "KILLED=${killed%,}"
"""

SECURITY_GUARD_CLEAN_SCRIPT = r"""
# 1. Kill known miner processes & hapus binary di luar folder sistem
for m in xmrig minerd cpuminer ethminer nbminer t-rex kdevtmpfsi kinsing cache-sync nanominer gminer lolminer srbminer bzminer; do
    for pid in $(ps -eo pid=,comm= 2>/dev/null | awk -v m="$m" 'tolower($2)==m{print $1}'); do
        exe=$(readlink "/proc/${pid}/exe" 2>/dev/null || true)
        kill -9 "$pid" 2>/dev/null || true
        echo "ACT|Kill miner ${m} (PID ${pid})"
        case "$exe" in
            ""|/usr/bin/*|/usr/sbin/*|/bin/*|/sbin/*|/usr/lib/*|/lib/*) ;;
            *)
                clean_exe="${exe% (deleted)}"
                if [ -f "$clean_exe" ]; then
                    chattr -ia "$clean_exe" 2>/dev/null || true
                    rm -f "$clean_exe" 2>/dev/null || true
                    echo "ACT|Hapus binary miner: ${clean_exe}"
                fi
                ;;
        esac
    done
done

# 2. Hapus backdoor TAT / dj-fleet / svc-cache
if [ -f /root/.ssh/authorized_keys ] && grep -qi 'dj-fleet' /root/.ssh/authorized_keys 2>/dev/null; then
    chattr -ia /root/.ssh/authorized_keys 2>/dev/null || true
    if { grep -vi 'dj-fleet' /root/.ssh/authorized_keys > /root/.ssh/authorized_keys.vgtmp || [ $? -eq 1 ]; }; then
        mv -f /root/.ssh/authorized_keys.vgtmp /root/.ssh/authorized_keys
        chmod 600 /root/.ssh/authorized_keys
    else
        rm -f /root/.ssh/authorized_keys.vgtmp
    fi
    echo "ACT|Hapus SSH key backdoor dj-fleet"
fi
if [ -f /etc/ssh/sshd_config.d/00-000-dj.conf ]; then
    chattr -ia /etc/ssh/sshd_config.d/00-000-dj.conf 2>/dev/null || true
    rm -f /etc/ssh/sshd_config.d/00-000-dj.conf
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
    echo "ACT|Hapus /etc/ssh/sshd_config.d/00-000-dj.conf"
fi
if id svc-cache >/dev/null 2>&1; then
    pkill -9 -u svc-cache 2>/dev/null || true
    userdel -rf svc-cache 2>/dev/null || true
    echo "ACT|Hapus user backdoor svc-cache"
fi
for bad_dir in /opt/.cache-svc /root/.cache/.ssh; do
    if [ -d "$bad_dir" ]; then
        chattr -R -ia "$bad_dir" 2>/dev/null || true
        rm -rf "$bad_dir" 2>/dev/null || true
        echo "ACT|Hapus folder backdoor ${bad_dir}"
    fi
done

# 3. Kill & hapus proses siluman dari /tmp, /var/tmp, /dev/shm, /run/shm (kecuali whitelist)
for d in /proc/[0-9]*; do
    pid=${d#/proc/}
    [ "$pid" -le 2 ] 2>/dev/null && continue
    [ -r "$d/comm" ] || continue
    comm=$(cat "$d/comm" 2>/dev/null | tr -d '\r\n' || true)
    exe=$(readlink "$d/exe" 2>/dev/null || true)
    [ -z "$exe" ] && continue
    if [ -n "${VG_WL_RE:-}" ] && printf '%s' "$comm" | tr '[:upper:]' '[:lower:]' | grep -Eq "^(${VG_WL_RE})$"; then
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
            echo "ACT|Kill & hapus siluman ${comm} (PID ${pid}): ${clean_exe}"
            ;;
    esac
done

# 4. Bersihkan cron jahat (root crontab, /etc/crontab, /etc/cron.d/*)
CRON_BAD_RE='((curl|wget)[^|]*\|[[:space:]]*(sh|bash)|xmrig|kdevtmpfsi|kinsing|cache-sync|stratum\+tcp|43\.128\.92\.200|43\.156\.140\.78)'
if command -v crontab >/dev/null 2>&1; then
    cur_cron=$(crontab -l 2>/dev/null || true)
    if [ -n "$cur_cron" ] && printf '%s\n' "$cur_cron" | grep -Eqi "$CRON_BAD_RE"; then
        { printf '%s\n' "$cur_cron" | grep -Evi "$CRON_BAD_RE" || true; } | crontab - 2>/dev/null || true
        echo "ACT|Hapus baris cron jahat dari root crontab"
    fi
fi
for cf in /etc/crontab /etc/cron.d/*; do
    [ -f "$cf" ] || continue
    if grep -Eqi "$CRON_BAD_RE" "$cf" 2>/dev/null; then
        chattr -ia "$cf" 2>/dev/null || true
        if { grep -Evi "$CRON_BAD_RE" "$cf" > "${cf}.vgtmp" || [ $? -eq 1 ]; }; then
            if [ -s "${cf}.vgtmp" ] || [ "$cf" = "/etc/crontab" ]; then
                mv -f "${cf}.vgtmp" "$cf"
            else
                rm -f "$cf" "${cf}.vgtmp"
            fi
            echo "ACT|Bersihkan cron jahat di ${cf}"
        else
            rm -f "${cf}.vgtmp"
        fi
    fi
done
"""

WATCHDOG_CHECK_SCRIPT = r"""
LC_ALL=C
if command -v ufw >/dev/null 2>&1; then
    ufw_out=$(ufw status 2>/dev/null | head -n 1 || true)
    case "$ufw_out" in
        *inactive*) ufw_st="inactive" ;;
        *active*) ufw_st="active" ;;
        *) ufw_st="unknown" ;;
    esac
else
    ufw_st="missing"
fi

if command -v fail2ban-client >/dev/null 2>&1 || systemctl list-unit-files 2>/dev/null | grep -q '^fail2ban'; then
    f2b_a=$(systemctl is-active fail2ban 2>/dev/null | head -n 1 || true)
    f2b_e=$(systemctl is-enabled fail2ban 2>/dev/null | head -n 1 || true)
    [ -z "$f2b_a" ] && f2b_a="inactive"
    [ -z "$f2b_e" ] && f2b_e="unknown"
else
    f2b_a="missing"
    f2b_e="missing"
fi

ssh_pw="unknown"
ssh_port="22"
if command -v sshd >/dev/null 2>&1; then
    t_out=$(sshd -T 2>/dev/null || true)
    if [ -n "$t_out" ]; then
        pw_val=$(printf '%s\n' "$t_out" | awk '$1=="passwordauthentication"{print $2; exit}')
        pt_val=$(printf '%s\n' "$t_out" | awk '$1=="port"{print $2; exit}')
        [ -n "$pw_val" ] && ssh_pw="$pw_val"
        [ -n "$pt_val" ] && ssh_port="$pt_val"
    fi
fi

auth_keys=0
if [ -f /root/.ssh/authorized_keys ]; then
    auth_keys=$(grep -Ec '^(ssh-|ecdsa-|sk-)' /root/.ssh/authorized_keys 2>/dev/null || echo 0)
fi

echo "UFW=$ufw_st"
echo "F2B_ACTIVE=$f2b_a"
echo "F2B_ENABLED=$f2b_e"
echo "SSH_PW=$ssh_pw"
echo "SSH_PORT=$ssh_port"
echo "AUTH_KEYS=$auth_keys"
"""

STEALTH_PROC_SCRIPT = r"""
for d in /proc/[0-9]*; do
    pid=${d#/proc/}
    [ "$pid" -le 2 ] 2>/dev/null && continue
    [ -r "$d/comm" ] || continue
    comm=$(cat "$d/comm" 2>/dev/null | tr -d '\r\n' || true)
    exe=$(readlink "$d/exe" 2>/dev/null || true)
    [ -z "$exe" ] && continue
    reason=""
    case "$exe" in
        /tmp/*|/var/tmp/*|/dev/shm/*|/run/shm/*)
            reason="Eksekusi dari folder temp/shm"
            ;;
        */.*)
            reason="Eksekusi dari folder/file tersembunyi (dot-path)"
            ;;
    esac
    case "$exe" in
        *" (deleted)")
            case "$exe" in
                /usr/bin/*|/usr/sbin/*|/usr/lib/*|/lib/*|/bin/*|/sbin/*)
                    ;;
                *)
                    if [ -n "$reason" ]; then
                        reason="${reason} + binary terhapus"
                    else
                        reason="Binary sudah dihapus saat berjalan (deleted)"
                    fi
                    ;;
            esac
            ;;
    esac
    if [ -n "$reason" ]; then
        uid=$(awk '/^Uid:/{print $2; exit}' "$d/status" 2>/dev/null || echo "0")
        echo "${pid}|${comm}|${uid}|${exe}|${reason}"
    fi
done
"""

LISTEN_PORTS_SCRIPT = r"""
if command -v ss >/dev/null 2>&1; then
    ss -tulnpH 2>/dev/null | awk '{print "SS|"$1"|"$5"|"$7}'
elif command -v netstat >/dev/null 2>&1; then
    netstat -tulnp 2>/dev/null | tail -n +3 | awk '{print "NS|"$1"|"$4"|"$7}'
fi
"""

PATCH_STATUS_SCRIPT = r"""
LC_ALL=C
ua_active=$(systemctl is-active unattended-upgrades 2>/dev/null | head -n 1 || true)
[ -z "$ua_active" ] && ua_active="inactive"
total_upg=0
sec_upg=0
if [ -x /usr/lib/update-notifier/apt-check ]; then
    ac=$(/usr/lib/update-notifier/apt-check 2>&1 || true)
    total_upg=$(printf '%s' "$ac" | cut -d';' -f1 | tr -cd '0-9')
    sec_upg=$(printf '%s' "$ac" | cut -d';' -f2 | tr -cd '0-9')
elif command -v apt-get >/dev/null 2>&1; then
    sim=$(apt-get -s upgrade 2>/dev/null | grep '^Inst ' || true)
    if [ -n "$sim" ]; then
        total_upg=$(printf '%s\n' "$sim" | wc -l)
        sec_upg=$(printf '%s\n' "$sim" | grep -ci 'security' || echo 0)
    fi
fi
[ -z "$total_upg" ] && total_upg=0
[ -z "$sec_upg" ] && sec_upg=0
reboot_req=0
[ -f /var/run/reboot-required ] && reboot_req=1
echo "UA_ACTIVE=$ua_active"
echo "TOTAL_UPG=$total_upg"
echo "SEC_UPG=$sec_upg"
echo "REBOOT_REQ=$reboot_req"
"""



SLOWDNS_DIAG_SCRIPT = r"""
LC_ALL=C
if command -v ufw >/dev/null 2>&1; then
    ufw_raw=$(ufw status 2>/dev/null || true)
    ufw_first=$(printf '%s\n' "$ufw_raw" | head -n 1)
    case "$ufw_first" in
        *inactive*) echo "UFW_STATUS=inactive" ;;
        *active*) echo "UFW_STATUS=active" ;;
        *) echo "UFW_STATUS=unknown" ;;
    esac
    printf '%s\n' "$ufw_raw" | while IFS= read -r ln; do
        printf 'UFW_LINE|%s\n' "$ln"
    done
else
    echo "UFW_STATUS=missing"
fi
for svc in dns-vless-server dns-vless-hc dns-vless-1ft dns-vless-bot; do
    if systemctl list-unit-files 2>/dev/null | grep -q "^${svc}\.service"; then
        st=$(systemctl is-active "$svc" 2>/dev/null | head -n 1 || true)
        [ -z "$st" ] && st="inactive"
        echo "SVC|${svc}|${st}"
    fi
done
"""


def _esc(text) -> str:
    return html.escape(str(text))


def _safe_float(val, default: float = 0.0) -> float:
    try:
        return float(str(val).strip())
    except (ValueError, TypeError):
        return default


def _safe_int(val, default: int = 0) -> int:
    try:
        return int(float(str(val).strip()))
    except (ValueError, TypeError):
        return default


def is_telegram_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip_obj in net for net in TELEGRAM_NETS)


def is_vital_ip(ip_str: str) -> bool:
    """IP yang tidak boleh di-ban otomatis/tidak sengaja agar bot & sistem cloud tidak mati."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_private:
        return True
    return any(ip_obj in net for net in TELEGRAM_NETS)


def classify_ip_connection(
    ip_str: str,
    count: int,
    rports: set,
    lports: set,
    procs: set,
    mining_ports: set,
    conn_threshold: int,
    whitelist_procs: set = None,
    whitelist_ports: set = None,
    whitelist_ips: set = None,
) -> dict:
    """
    Mengembalikan pemilik/fungsi IP dan status keamanannya untuk menu 🔌 Koneksi IP.
    """
    proc_list = sorted(p for p in procs if p and p != "unknown")
    proc_hint = ", ".join(proc_list[:2]) if proc_list else ""

    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return {
            "owner": "Alamat IP Tidak Dikenal",
            "status": "🟡 PERIKSA",
            "level": "warn",
            "vital": False,
        }

    # 1. Known Attacker IP
    if ip_str in KNOWN_ATTACKER_IPS:
        return {
            "owner": "IP Penyerang Dikenal (Tencent TAT / SSH)",
            "status": "🔴 BERBAHAYA (Segera Ban!)",
            "level": "danger",
            "vital": False,
        }

    wl_procs = whitelist_procs or set()
    wl_ports = whitelist_ports or set()
    wl_ips = whitelist_ips or set()

    # 1b. IP Whitelist Pengguna
    if ip_str in wl_ips:
        suffix = f" ({proc_hint})" if proc_hint else ""
        return {
            "owner": f"IP Pengecualian / Whitelist{suffix}",
            "status": "🟢 AMAN (Whitelist)",
            "level": "safe",
            "vital": False,
        }

    # 2. Mining Pool Port / Known Miner Process (dengan pengecualian Whitelist)
    effective_mining_ports = set(mining_ports) - set(wl_ports)
    all_procs_whitelisted = bool(proc_list) and all(
        proc_matches_whitelist(p, wl_procs) and not is_known_miner_proc(p) for p in proc_list
    )
    has_known_miner = any(is_known_miner_proc(p) for p in proc_list)
    matched_mining = sorted(p for p in rports if p in effective_mining_ports)

    if has_known_miner or (matched_mining and not all_procs_whitelisted):
        p_str = ",".join(str(p) for p in matched_mining[:2]) if matched_mining else "Miner"
        suffix = f" • {proc_hint}" if proc_hint else ""
        return {
            "owner": f"Indikasi Pool Mining (Port {p_str}{suffix})",
            "status": "🔴 BERBAHAYA (Miner!)",
            "level": "danger",
            "vital": False,
        }

    if all_procs_whitelisted:
        return {
            "owner": f"Layanan Terpercaya / Whitelist ({proc_hint})",
            "status": "🟢 AMAN (Whitelist Proses)",
            "level": "safe",
            "vital": False,
        }

    # 3. Official Telegram API
    if any(ip_obj in net for net in TELEGRAM_NETS):
        return {
            "owner": "Server Resmi Telegram (api.telegram.org)",
            "status": "🟢 AMAN (Jangan di-ban)",
            "level": "safe",
            "vital": True,
        }

    # 4. Internal Cloud Link-Local (Tencent / AWS / GCP metadata & agent)
    if ip_obj.is_link_local:
        return {
            "owner": "Internal Cloud / Metadata VPS (Link-Local)",
            "status": "🟢 AMAN (Sistem Internal)",
            "level": "safe",
            "vital": True,
        }

    # 5. Private LAN / Docker / LXC
    if ip_obj.is_private or ip_obj.is_loopback:
        suffix = f" ({proc_hint})" if proc_hint else ""
        return {
            "owner": f"Jaringan Internal / Private LAN{suffix}",
            "status": "🟢 AMAN (Lokal/Internal)",
            "level": "safe",
            "vital": True,
        }

    # 6. Flood / DDoS threshold
    if count >= conn_threshold:
        suffix = f" ({proc_hint})" if proc_hint else ""
        return {
            "owner": f"Indikasi Flood / DDoS{suffix}",
            "status": "🔴 BERBAHAYA (Flood!)",
            "level": "danger",
            "vital": False,
        }

    # 7. Trusted Infrastructure CIDRs (Cloudflare, Google, GitHub)
    if any(ip_obj in net for net in CLOUDFLARE_NETS):
        return {
            "owner": "Cloudflare CDN / DNS",
            "status": "🟢 AMAN",
            "level": "safe",
            "vital": False,
        }
    if any(ip_obj in net for net in GOOGLE_NETS):
        return {
            "owner": "Google Cloud / DNS",
            "status": "🟢 AMAN",
            "level": "safe",
            "vital": False,
        }
    if any(ip_obj in net for net in GITHUB_NETS):
        return {
            "owner": "GitHub (Repository / Update)",
            "status": "🟢 AMAN",
            "level": "safe",
            "vital": False,
        }

    # 8. Deteksi ISP Indonesia jika cocok
    isp_label = ""
    for net, label in INDONESIA_ISP_NETS:
        if ip_obj in net:
            isp_label = label
            break

    # 9. SSH Session (sshd / port 22)
    if "sshd" in procs or 22 in lports:
        owner = f"Sesi SSH — {isp_label}" if isp_label else "Sesi Login SSH (sshd)"
        return {
            "owner": owner,
            "status": "🟡 PERIKSA (Pastikan IP Anda)",
            "level": "warn",
            "vital": False,
        }

    # 10. System NTP / APT Update
    if 123 in rports or any(p in procs for p in ("systemd-timesyn", "apt", "apt-get", "unattended-upgr")):
        return {
            "owner": f"Update Sistem / NTP ({proc_hint or 'sistem'})",
            "status": "🟢 AMAN",
            "level": "safe",
            "vital": False,
        }

    # 11. Layanan VPN / Web / Aplikasi
    service_procs = [p for p in proc_list if any(k in p.lower() for k in ("xray", "nginx", "haproxy", "dropbear", "dnstt", "zivpn", "openvpn", "wireguard", "python", "node"))]
    if service_procs:
        svc_str = ", ".join(service_procs[:2])
        owner = f"{isp_label} ({svc_str})" if isp_label else f"Klien Layanan ({svc_str})"
        return {
            "owner": owner,
            "status": "🟡 PERIKSA (Traffic Klien/App)",
            "level": "warn",
            "vital": False,
        }

    # 12. Koneksi Eksternal Umum
    port_hint = f"Port {next(iter(rports))}" if rports else ""
    if isp_label:
        owner = f"{isp_label}" + (f" ({proc_hint or port_hint})" if (proc_hint or port_hint) else "")
    else:
        detail = proc_hint or port_hint or "Eksternal"
        owner = f"Koneksi Eksternal ({detail})"

    return {
        "owner": owner,
        "status": "🟡 PERIKSA (Cek jika asing)",
        "level": "warn",
        "vital": False,
    }


def inspect_tat_log_line(line: str) -> dict | None:
    """
    Memeriksa baris log tat_agent.log untuk mendeteksi task eksekusi baru atau payload mencurigakan.
    Termasuk decode otomatis payload base64 di dalam log TAT.
    """
    if not line or not line.strip():
        return None
    low = line.lower()

    # Hanya periksa baris terkait task / eksekusi / perintah TAT
    is_task_line = any(
        k in line
        for k in (
            "invt-",
            "InvocationTaskId",
            "KickTask",
            "RunCommand",
            "on_report",
            "Command",
            "Content",
        )
    )
    if not is_task_line:
        return None

    # Abaikan baris upload log biasa yang tidak membawa indikasi baru jika hanya status kosong
    decoded_snippets = []
    # Cari string base64 panjang (minimal 20 char) di dalam JSON/log
    for b64_cand in re.findall(r'"([A-Za-z0-9+/]{20,}={0,2})"', line):
        try:
            raw = base64.b64decode(b64_cand, validate=True)
            txt = raw.decode("utf-8", errors="ignore").strip()
            if txt and sum(32 <= ord(c) <= 126 or c in "\r\n\t" for c in txt) / max(1, len(txt)) > 0.75:
                decoded_snippets.append(txt)
        except Exception:
            continue

    combined = line + "\n" + "\n".join(decoded_snippets)
    combined_low = combined.lower()

    matched_patterns = [pat for pat in TAT_SUSPICIOUS_PATTERNS if pat in combined_low]
    is_new_exec = any(k in line for k in ("KickTask", "RunCommand", "start task", "task:`invt-", "InvocationTaskId"))

    if not matched_patterns and not is_new_exec:
        return None

    # Ekstrak task ID & semua IPv4 eksternal yang muncul di log/decoded payload
    m_task = re.search(r"(invt-[A-Za-z0-9]+)", combined)
    task_id = m_task.group(1) if m_task else "unknown"

    found_ips = []
    for ip_cand in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", combined):
        try:
            ip_obj = ipaddress.ip_address(ip_cand)
            if not is_vital_ip(str(ip_obj)) and str(ip_obj) not in found_ips:
                found_ips.append(str(ip_obj))
        except ValueError:
            continue

    snippet = (decoded_snippets[0] if decoded_snippets else line.strip())[:300]
    return {
        "task_id": task_id,
        "matched": matched_patterns,
        "ips": found_ips,
        "snippet": snippet,
    }


def _load_pkey(key_text: str, passphrase: str = ""):
    if paramiko is None:
        raise RuntimeError("Library paramiko belum terpasang.")
    if not key_text or not key_text.strip():
        raise ValueError("SSH Private Key kosong.")
    pw = passphrase if passphrase else None
    key_classes = [paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey]
    if hasattr(paramiko, "DSSKey"):
        key_classes.append(paramiko.DSSKey)

    last_err = None
    for cls in key_classes:
        try:
            buf = io.StringIO(key_text.strip() + "\n")
            return cls.from_private_key(buf, password=pw)
        except Exception as e:
            last_err = e
    raise ValueError(f"Format Private Key tidak valid atau passphrase salah ({last_err})")


class EncryptedVault:
    """Menyimpan daftar VPS remote dan kredensial SSH secara terenkripsi (Fernet)."""

    def __init__(self, base_dir: str):
        self.key_file = os.path.join(base_dir, ".vault.key")
        self.data_file = os.path.join(base_dir, "vps_nodes.enc")
        self._fernet = self._init_fernet()

    def _init_fernet(self):
        if Fernet is None:
            raise RuntimeError("Library cryptography belum terpasang.")
        if os.path.exists(self.key_file):
            with open(self.key_file, "rb") as f:
                key = f.read().strip()
        else:
            key = Fernet.generate_key()
            with open(self.key_file, "wb") as f:
                f.write(key)
            try:
                os.chmod(self.key_file, 0o600)
            except OSError:
                pass
        return Fernet(key)

    def load(self) -> list:
        if not os.path.exists(self.data_file):
            return []
        try:
            with open(self.data_file, "rb") as f:
                token = f.read()
            raw = self._fernet.decrypt(token)
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, list) else []
        except Exception as e:
            logger.error(f"Gagal membaca vault VPS: {e}")
            return []

    def save(self, nodes: list):
        raw = json.dumps(nodes, indent=2).encode("utf-8")
        token = self._fernet.encrypt(raw)
        with open(self.data_file, "wb") as f:
            f.write(token)
        try:
            os.chmod(self.data_file, 0o600)
        except OSError:
            pass


class MultiVPSManager:
    """Mengelola Local VPS + Remote VPS (SSH Key & Password)."""

    def __init__(self, base_dir: str, monitored_services: list, fail2ban_log: str):
        self.base_dir = base_dir
        self.monitored_services = monitored_services
        self.fail2ban_log = fail2ban_log
        self.vault = EncryptedVault(base_dir)
        self.audit_file = os.path.join(base_dir, "audit_state_v3.json")
        self.ports_file = os.path.join(base_dir, "ports_baseline.json")
        self.panic_file = os.path.join(base_dir, "panic_state.json")
        self.auth_keys_file = os.path.join(base_dir, "auth_keys_whitelist.json")
        self.watchdog_prefs_file = os.path.join(base_dir, "watchdog_prefs.json")
        self._lock = threading.Lock()
        self._remote_nodes = self.vault.load()
        self._active_node_id = "local"
        self._cwds = {"local": os.path.expanduser("~")}
        self._f2b_last_lines = {}
        self._tat_last_tasks = {}
        self._local_name_override = os.getenv("LOCAL_VPS_NAME", "").strip()[:24]
        self._local_ip_cache = self._detect_local_ip()

    @staticmethod
    def _detect_local_ip() -> str:
        # 1. Coba deteksi IP utama interface (cepat, offline-safe)
        try:
            res = subprocess.run(
                ["hostname", "-I"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=2,
            )
            if res.returncode == 0:
                for tok in res.stdout.strip().split():
                    try:
                        ip_obj = ipaddress.ip_address(tok)
                        if ip_obj.version == 4 and not ip_obj.is_loopback and not ip_obj.is_link_local:
                            if not ip_obj.is_private:
                                return str(ip_obj)
                    except ValueError:
                        continue
        except Exception:
            pass
        # 2. Coba ambil IP publik via ifconfig.me / api.ipify.org (timeout singkat 2.5d)
        for url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
            try:
                res = subprocess.run(
                    ["curl", "-4", "-s", "--max-time", "2.5", url],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=3.5,
                )
                cand = (res.stdout or "").strip()
                if res.returncode == 0 and cand:
                    ip_obj = ipaddress.ip_address(cand)
                    if ip_obj.version == 4:
                        return str(ip_obj)
            except Exception:
                continue
        # 3. Fallback ke IP interface lokal non-loopback atau 127.0.0.1
        try:
            res = subprocess.run(["hostname", "-I"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=2)
            for tok in (res.stdout or "").strip().split():
                try:
                    ip_obj = ipaddress.ip_address(tok)
                    if ip_obj.version == 4 and not ip_obj.is_loopback:
                        return str(ip_obj)
                except ValueError:
                    continue
        except Exception:
            pass
        return "127.0.0.1"

    def set_local_name(self, new_name: str) -> str:
        clean = new_name.strip()[:24]
        with self._lock:
            self._local_name_override = clean
        return self._local_node()["name"]

    def rename_node(self, node_id: str, new_name: str) -> tuple[bool, str]:
        clean = new_name.strip()[:24]
        if not clean:
            return False, "Nama server tidak boleh kosong."
        if node_id == "local":
            final_name = self.set_local_name(clean)
            return True, final_name
        with self._lock:
            for n in self._remote_nodes:
                if n["id"] == node_id:
                    n["name"] = clean
                    self.vault.save(self._remote_nodes)
                    return True, clean
        return False, "Server tidak ditemukan."

    def _local_node(self) -> dict:
        custom_name = self._local_name_override
        display_name = custom_name if custom_name else f"Local ({socket.gethostname()[:16]})"
        return {
            "id": "local",
            "name": display_name,
            "type": "local",
            "host": self._local_ip_cache or "127.0.0.1",
            "port": 22,
            "username": os.getenv("USER", "root"),
            "auth_type": "local",
        }

    def list_nodes(self) -> list:
        with self._lock:
            return [self._local_node()] + [dict(n) for n in self._remote_nodes]

    def get_node(self, node_id: str) -> dict | None:
        if node_id == "local":
            return self._local_node()
        with self._lock:
            for n in self._remote_nodes:
                if n["id"] == node_id:
                    return dict(n)
        return None

    def get_active_node(self) -> dict:
        with self._lock:
            aid = self._active_node_id
        node = self.get_node(aid)
        if node:
            return node
        with self._lock:
            self._active_node_id = "local"
        return self._local_node()

    def set_active_node(self, node_id: str) -> dict | None:
        node = self.get_node(node_id)
        if not node:
            return None
        with self._lock:
            self._active_node_id = node_id
        return node

    def get_cwd(self, node_id: str) -> str:
        with self._lock:
            if node_id not in self._cwds:
                if node_id == "local":
                    self._cwds[node_id] = os.path.expanduser("~")
                else:
                    node = next((n for n in self._remote_nodes if n["id"] == node_id), None)
                    uname = node["username"] if node else "root"
                    self._cwds[node_id] = "/root" if uname == "root" else f"/home/{uname}"
            return self._cwds[node_id]

    def set_cwd(self, node_id: str, new_cwd: str):
        with self._lock:
            self._cwds[node_id] = new_cwd

    def add_remote_node(
        self,
        name: str,
        host: str,
        port: int,
        username: str,
        auth_type: str,
        password: str = "",
        private_key: str = "",
        passphrase: str = "",
    ) -> dict:
        node_id = "v" + secrets.token_hex(3)
        uname = username.strip()
        node = {
            "id": node_id,
            "name": name.strip()[:24],
            "type": "remote",
            "host": host.strip(),
            "port": int(port),
            "username": uname,
            "auth_type": auth_type,
            "password": password,
            "private_key": private_key,
            "passphrase": passphrase,
            "added_at": int(time.time()),
        }
        with self._lock:
            self._remote_nodes.append(node)
            self.vault.save(self._remote_nodes)
            self._cwds[node_id] = "/root" if uname == "root" else f"/home/{uname}"
        return dict(node)

    def remove_remote_node(self, node_id: str) -> bool:
        if node_id == "local":
            return False
        with self._lock:
            before = len(self._remote_nodes)
            self._remote_nodes = [n for n in self._remote_nodes if n["id"] != node_id]
            if len(self._remote_nodes) == before:
                return False
            self.vault.save(self._remote_nodes)
            if self._active_node_id == node_id:
                self._active_node_id = "local"
            self._cwds.pop(node_id, None)
            self._f2b_last_lines.pop(node_id, None)
            self._tat_last_tasks.pop(node_id, None)
        return True

    # -------------------------------------------------------------------------
    # SSH CONNECTION & EXECUTION
    # -------------------------------------------------------------------------
    def _open_ssh(self, node: dict, timeout: int = 10):
        if paramiko is None:
            raise RuntimeError("Paramiko belum terpasang.")
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        kwargs = {
            "hostname": node["host"],
            "port": int(node.get("port", 22)),
            "username": node["username"],
            "timeout": timeout,
            "banner_timeout": timeout,
            "auth_timeout": timeout,
            "allow_agent": False,
            "look_for_keys": False,
        }
        if node.get("auth_type") == "key":
            pkey = _load_pkey(node.get("private_key", ""), node.get("passphrase", ""))
            kwargs["pkey"] = pkey
        else:
            kwargs["password"] = node.get("password", "")

        client.connect(**kwargs)
        return client

    def test_connection(self, node: dict) -> tuple[bool, str]:
        if node["type"] == "local":
            return True, f"Local host aktif ({socket.gethostname()})"
        try:
            client = self._open_ssh(node, timeout=10)
            try:
                _, stdout, _ = client.exec_command("hostname && whoami && uname -sr", timeout=8)
                stdout.channel.settimeout(8)
                out = stdout.read().decode("utf-8", errors="replace").strip().replace("\n", " | ")
                return True, out or "Koneksi SSH berhasil"
            finally:
                client.close()
        except Exception as e:
            return False, str(e)

    def run_cmd(self, node: dict, cmd: str, cwd: str = None, timeout: int = 20) -> tuple[int, str]:
        if node["type"] == "local":
            use_cwd = cwd if (cwd and os.path.isdir(cwd)) else os.path.expanduser("~")
            env = os.environ.copy()
            env["TERM"] = "dumb"
            env["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:" + env.get("PATH", "")
            res = subprocess.run(
                ["/bin/bash", "-c", cmd],
                cwd=use_cwd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=timeout,
                env=env,
            )
            return res.returncode, (res.stdout or "").replace("\x00", "")

        client = self._open_ssh(node, timeout=10)
        try:
            full_cmd = SAFE_PATH_PREFIX + cmd
            if cwd:
                full_cmd = SAFE_PATH_PREFIX + f"cd {shlex.quote(cwd)} 2>/dev/null || cd ~; {cmd}"
            _, stdout, stderr = client.exec_command(full_cmd, timeout=timeout)
            stdout.channel.settimeout(timeout)
            out_bytes = stdout.read()
            err_bytes = stderr.read()
            rc = stdout.channel.recv_exit_status()
            combined = (out_bytes + err_bytes).decode("utf-8", errors="replace").replace("\x00", "")
            return rc, combined
        finally:
            client.close()

    # -------------------------------------------------------------------------
    # NODE METRICS & OPERATIONS
    # -------------------------------------------------------------------------
    def get_status(self, node: dict) -> dict:
        if node["type"] == "local":
            cpu = psutil.cpu_percent(interval=1)
            ram = psutil.virtual_memory()
            disk = psutil.disk_usage("/")
            l1, l5, l15 = os.getloadavg()
            uptime_sec = int(time.time() - psutil.boot_time())
            return {
                "online": True,
                "hostname": socket.gethostname(),
                "cpu": float(cpu),
                "load": f"{l1:.2f}, {l5:.2f}, {l15:.2f}",
                "ram_pct": float(ram.percent),
                "ram_used_mb": ram.used // (1024**2),
                "ram_total_mb": ram.total // (1024**2),
                "disk_pct": float(disk.percent),
                "disk_used_gb": disk.used // (1024**3),
                "disk_total_gb": disk.total // (1024**3),
                "uptime_sec": uptime_sec,
            }

        try:
            _, out = self.run_cmd(node, REMOTE_METRICS_SCRIPT, timeout=12)
            kv = {}
            for line in out.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    kv[k.strip()] = v.strip()

            ram_parts = kv.get("RAM", "1 0").split()
            ram_total = max(1, _safe_int(ram_parts[0], 1)) if ram_parts else 1
            ram_used = _safe_int(ram_parts[1], 0) if len(ram_parts) > 1 else 0
            ram_pct = (ram_used / ram_total) * 100.0

            disk_parts = kv.get("DISK", "0 0 0").split()
            disk_total = _safe_int(disk_parts[0], 0) if disk_parts else 0
            disk_used = _safe_int(disk_parts[1], 0) if len(disk_parts) > 1 else 0
            disk_pct = _safe_float(disk_parts[2], 0.0) if len(disk_parts) > 2 else 0.0

            return {
                "online": True,
                "hostname": kv.get("HOST", node["host"]),
                "cpu": _safe_float(kv.get("CPU", "0.0"), 0.0),
                "load": kv.get("LOAD", "0, 0, 0").replace(",", ", "),
                "ram_pct": ram_pct,
                "ram_used_mb": ram_used,
                "ram_total_mb": ram_total,
                "disk_pct": disk_pct,
                "disk_used_gb": disk_used,
                "disk_total_gb": disk_total,
                "uptime_sec": _safe_int(kv.get("UPTIME", "0"), 0),
            }
        except Exception as e:
            return {"online": False, "error": str(e)}

    def get_top_processes(self, node: dict, limit: int = 5) -> list:
        if node["type"] == "local":
            for _ in psutil.process_iter(["pid", "name", "cpu_percent"]):
                pass
            time.sleep(1)
            procs = []
            for p in psutil.process_iter(["pid", "name", "username", "cpu_percent", "memory_percent"]):
                try:
                    info = p.info
                    procs.append({
                        "pid": int(info["pid"]),
                        "name": str(info["name"] or "unknown"),
                        "username": str(info["username"] or "?"),
                        "cpu": float(info["cpu_percent"] or 0.0),
                        "ram": float(info["memory_percent"] or 0.0),
                    })
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            return sorted(procs, key=lambda x: x["cpu"], reverse=True)[:limit]

        cmd = f"LC_ALL=C ps -eo pid,user,%cpu,%mem,comm --sort=-%cpu --no-headers | head -n {int(limit)}"
        _, out = self.run_cmd(node, cmd, timeout=10)
        procs = []
        for line in out.splitlines():
            parts = line.strip().split(None, 4)
            if len(parts) >= 5 and parts[0].isdigit():
                procs.append({
                    "pid": int(parts[0]),
                    "username": parts[1],
                    "cpu": _safe_float(parts[2], 0.0),
                    "ram": _safe_float(parts[3], 0.0),
                    "name": parts[4].strip(),
                })
        return procs

    def get_bandwidth(self, node: dict) -> dict:
        if node["type"] == "local":
            n1 = psutil.net_io_counters()
            time.sleep(1)
            n2 = psutil.net_io_counters()
            rx1, tx1, rx2, tx2 = n1.bytes_recv, n1.bytes_sent, n2.bytes_recv, n2.bytes_sent
        else:
            _, out = self.run_cmd(node, REMOTE_BW_SCRIPT, timeout=10)
            parts = out.strip().split()
            if len(parts) != 4:
                raise RuntimeError("Gagal membaca statistik jaringan remote.")
            rx1, tx1, rx2, tx2 = [_safe_int(x, 0) for x in parts]

        rx_kbps = max(0.0, (rx2 - rx1) / 1024.0)
        tx_kbps = max(0.0, (tx2 - tx1) / 1024.0)
        return {
            "rx_kbps": rx_kbps,
            "tx_kbps": tx_kbps,
            "rx_mbps": (rx_kbps * 8) / 1024.0,
            "tx_mbps": (tx_kbps * 8) / 1024.0,
            "total_rx_gb": rx2 / (1024**3),
            "total_tx_gb": tx2 / (1024**3),
        }

    def get_connections_detailed(
        self,
        node: dict,
        mining_ports: set,
        conn_threshold: int = 100,
        whitelist_procs: set = None,
        whitelist_ports: set = None,
        whitelist_ips: set = None,
    ) -> tuple[list, list]:
        """
        Mengembalikan:
        - detailed_ips: list dict {ip, count, owner, status, level, vital, procs}
        - mining_hits: list dict {ip, port, pid, name, reason} (sudah difilter inbound & whitelist)
        """
        wl_procs = whitelist_procs or set()
        wl_ports = whitelist_ports or set()
        wl_ips = whitelist_ips or set()
        effective_mining_ports = set(mining_ports) - set(wl_ports)

        ip_counts = Counter()
        ip_rports = defaultdict(set)
        ip_lports = defaultdict(set)
        ip_procs = defaultdict(set)
        listen_ports = set()
        mining_hits = []
        seen_hit_keys = set()

        def _maybe_record_mining(rip: str, rport: int, lport: int, pid: int, pname: str, is_outbound_state: bool):
            if not is_outbound_state:
                return
            if rip in wl_ips:
                return
            is_inbound = lport in listen_ports
            known_miner = is_known_miner_proc(pname)
            if not known_miner:
                if is_inbound:
                    return
                if rport not in effective_mining_ports:
                    return
                if proc_matches_whitelist(pname, wl_procs):
                    return

            hkey = (rip, rport, pid, pname)
            if hkey in seen_hit_keys:
                return
            seen_hit_keys.add(hkey)
            reason = "Proses miner dikenal terdeteksi!" if known_miner else "Outbound ke port mining terdeteksi!"
            mining_hits.append({
                "ip": rip,
                "port": rport,
                "pid": pid,
                "name": pname,
                "reason": reason,
            })

        if node["type"] == "local":
            try:
                conns = psutil.net_connections(kind="inet")
            except psutil.AccessDenied:
                conns = []
            for c in conns:
                if c.status == "LISTEN" and c.laddr and c.laddr.port:
                    listen_ports.add(c.laddr.port)
            pid_name_cache = {}
            for c in conns:
                if not c.raddr:
                    continue
                rip = c.raddr.ip.replace("::ffff:", "")
                rport = c.raddr.port
                lport = c.laddr.port if c.laddr else 0
                if rip in ("127.0.0.1", "::1"):
                    continue
                ip_counts[rip] += 1
                if rport:
                    ip_rports[rip].add(rport)
                if lport:
                    ip_lports[rip].add(lport)
                pid = c.pid or 0
                pname = "unknown"
                if pid:
                    if pid not in pid_name_cache:
                        try:
                            pid_name_cache[pid] = psutil.Process(pid).name()
                        except Exception:
                            pid_name_cache[pid] = "unknown"
                    pname = pid_name_cache[pid]
                    if pname != "unknown":
                        ip_procs[rip].add(pname)
                _maybe_record_mining(
                    rip, rport, lport, pid, pname,
                    c.status in ("ESTABLISHED", "SYN_SENT"),
                )
        else:
            _, out = self.run_cmd(node, REMOTE_CONN_SCRIPT, timeout=10)
            raw_lines = out.splitlines()
            for raw_line in raw_lines:
                if raw_line.startswith("LS|"):
                    _, lp = self._split_host_port(raw_line[3:].strip())
                    if lp:
                        listen_ports.add(lp)

            for raw_line in raw_lines:
                if raw_line.startswith("SS|"):
                    parts = raw_line[3:].split()
                    if len(parts) < 6:
                        continue
                    state = parts[1]
                    local_addr = parts[4]
                    peer = parts[5]
                    proc_col = " ".join(parts[6:]) if len(parts) >= 7 else ""
                elif raw_line.startswith("NS|"):
                    parts = raw_line[3:].split()
                    if len(parts) < 6:
                        continue
                    local_addr = parts[3]
                    peer = parts[4]
                    if parts[0].startswith("tcp") and len(parts) >= 7:
                        state = parts[5]
                        proc_col = parts[6]
                    else:
                        state = "UNCONN"
                        proc_col = parts[5]
                else:
                    continue

                if peer in ("*:*", "0.0.0.0:*", "[::]:*"):
                    continue
                rip, rport = self._split_host_port(peer)
                _, lport = self._split_host_port(local_addr)
                if not rip or rip in ("127.0.0.1", "::1"):
                    continue
                ip_counts[rip] += 1
                if rport:
                    ip_rports[rip].add(rport)
                if lport:
                    ip_lports[rip].add(lport)

                pid = 0
                pname = "unknown"
                if "pid=" in proc_col:
                    m_pid = re.search(r"pid=(\d+)", proc_col)
                    if m_pid:
                        pid = int(m_pid.group(1))
                    m_name = re.search(r'"([^"]+)"', proc_col)
                    if m_name:
                        pname = m_name.group(1)
                elif "/" in proc_col:
                    p_part, n_part = proc_col.split("/", 1)
                    if p_part.isdigit():
                        pid = int(p_part)
                    pname = n_part.strip() or "unknown"

                if pname != "unknown":
                    ip_procs[rip].add(pname)
                _maybe_record_mining(
                    rip, rport, lport, pid, pname,
                    state in ("ESTAB", "SYN-SENT", "ESTABLISHED", "SYN_SENT"),
                )

        detailed = []
        for ip, cnt in ip_counts.most_common(10):
            info = classify_ip_connection(
                ip_str=ip,
                count=cnt,
                rports=ip_rports[ip],
                lports=ip_lports[ip],
                procs=ip_procs[ip],
                mining_ports=mining_ports,
                conn_threshold=conn_threshold,
                whitelist_procs=wl_procs,
                whitelist_ports=wl_ports,
                whitelist_ips=wl_ips,
            )
            detailed.append({
                "ip": ip,
                "count": cnt,
                "owner": info["owner"],
                "status": info["status"],
                "level": info["level"],
                "vital": info["vital"],
                "procs": sorted(ip_procs[ip]),
            })
        return detailed, mining_hits

    def get_connections(self, node: dict, mining_ports: set) -> tuple[list, list]:
        detailed, mining_hits = self.get_connections_detailed(node, mining_ports)
        return [(d["ip"], d["count"]) for d in detailed], mining_hits

    @staticmethod
    def _split_host_port(addr: str) -> tuple[str, int]:
        addr = addr.strip()
        if addr.startswith("[") and "]:" in addr:
            host, port_s = addr[1:].rsplit("]:", 1)
        elif ":" in addr:
            host, port_s = addr.rsplit(":", 1)
        else:
            return "", 0
        host = host.replace("::ffff:", "")
        port = int(port_s) if port_s.isdigit() else 0
        return host, port

    # -------------------------------------------------------------------------
    # ACTIVE SSH SESSIONS & KICK (FORCE RE-LOGIN)
    # -------------------------------------------------------------------------
    def get_ssh_sessions(self, node: dict) -> list:
        """Mengembalikan daftar sesi SSH aktif dari `who -u`."""
        _, out = self.run_cmd(node, "LC_ALL=C who -u 2>/dev/null || who 2>/dev/null", timeout=8)
        sessions = []
        for raw in out.splitlines():
            line = raw.strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) < 4:
                continue
            user = parts[0]
            tty = parts[1]
            # Format: user tty YYYY-MM-DD HH:MM [idle] [pid] [(ip)]
            login_time = f"{parts[2]} {parts[3]}"
            ip_match = re.search(r"\(([^)]+)\)", line)
            ip_addr = ip_match.group(1).strip() if ip_match else "local"
            pid = 0
            # Cari angka PID di antara waktu dan (ip)
            mid_tokens = parts[4:]
            for tok in mid_tokens:
                if tok.isdigit():
                    pid = int(tok)
                    break
            sessions.append({
                "user": user,
                "tty": tty,
                "time": login_time,
                "pid": pid,
                "ip": ip_addr,
            })
        return sessions

    def kick_ssh_session(self, node: dict, tty: str) -> tuple[bool, str]:
        """Memutus paksa sesi SSH berdasarkan TTY (misal pts/0) agar user wajib login ulang."""
        tty_clean = tty.strip().replace("_", "/")
        if not re.match(r"^(pts/\d+|tty[A-Za-z0-9]+)$", tty_clean):
            return False, "Format TTY tidak valid."

        cmd = (
            f"pkill -9 -t {shlex.quote(tty_clean)} 2>/dev/null || true; "
            f"for p in $(ps -t {shlex.quote(tty_clean)} -o pid= 2>/dev/null); do kill -9 \"$p\" 2>/dev/null || true; done; "
            f"sleep 0.5; "
            f"if who | awk '{{print $2}}' | grep -Fxq {shlex.quote(tty_clean)}; then echo STILL_ACTIVE; else echo KICKED; fi"
        )
        try:
            _, out = self.run_cmd(node, cmd, timeout=10)
            if "KICKED" in out:
                return True, f"Sesi <code>{_esc(tty_clean)}</code> di <b>{_esc(node['name'])}</b> berhasil di-kick. User tersebut harus login ulang."
            return False, f"Sesi <code>{_esc(tty_clean)}</code> masih terdeteksi aktif (coba ulangi atau matikan PID sshd)."
        except Exception as e:
            return False, _esc(e)

    def kick_all_ssh_sessions(self, node: dict) -> tuple[bool, str]:
        """Memutus paksa seluruh sesi PTY/SSH aktif di server target."""
        sessions = self.get_ssh_sessions(node)
        if not sessions:
            return True, f"Tidak ada sesi SSH aktif di <b>{_esc(node['name'])}</b>."
        kicked = 0
        for s in sessions:
            tty = s["tty"]
            if re.match(r"^(pts/\d+|tty[A-Za-z0-9]+)$", tty):
                ok, _ = self.kick_ssh_session(node, tty)
                if ok:
                    kicked += 1
        return True, f"Berhasil me-kick <b>{kicked}/{len(sessions)}</b> sesi SSH di <b>{_esc(node['name'])}</b>. Semua user harus login ulang."

    # -------------------------------------------------------------------------
    # TENCENT CLOUD TAT AGENT GUARD (LIVE STATUS, KILL/MASK, CLEAN, MONITOR)
    # -------------------------------------------------------------------------
    def get_tat_status(self, node: dict) -> dict:
        try:
            _, out = self.run_cmd(node, TAT_STATUS_SCRIPT, timeout=10)
            kv = {}
            for line in out.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    kv[k.strip()] = v.strip()

            installed = kv.get("INSTALLED", "0") == "1"
            active_str = kv.get("ACTIVE", "inactive")
            enabled_str = kv.get("ENABLED", "not-found")
            pids = [p for p in kv.get("PIDS", "").split(",") if p.strip().isdigit()]

            is_active = (active_str == "active") or bool(pids)
            is_masked = enabled_str == "masked"

            artifacts = []
            if kv.get("ART_DJ_KEY") == "1":
                artifacts.append("SSH Key dj-fleet di /root/.ssh/authorized_keys")
            if kv.get("ART_DJ_CONF") == "1":
                artifacts.append("/etc/ssh/sshd_config.d/00-000-dj.conf")
            if kv.get("ART_SVC_USER") == "1":
                artifacts.append("User backdoor svc-cache")
            if kv.get("ART_CACHE_DIR") == "1":
                artifacts.append("Folder /opt/.cache-svc")

            if not installed and not is_active and not artifacts:
                badge = "🟢 Tidak Ada"
                status_text = "🟢 TIDAK TERPASANG (Aman)"
            elif is_active:
                badge = "🔴 AKTIF!"
                status_text = "🔴 AKTIF & RENTAN (Bisa Disusupi via TAT API!)"
            elif is_masked:
                badge = "🟢 Mati & Mask"
                status_text = "🟢 MATI & TERKUNCI (MASKED — Aman)"
            else:
                badge = "🟡 Mati (Unmasked)"
                status_text = "🟡 NONAKTIF (Belum di-mask)"

            other_agents = []
            raw_other = kv.get("OTHER_AGENTS", "").strip()
            if raw_other:
                for entry in raw_other.split(","):
                    parts = entry.split(":")
                    if len(parts) == 3 and parts[0]:
                        other_agents.append({
                            "name": parts[0],
                            "active": parts[1],
                            "enabled": parts[2],
                            "is_active": parts[1] == "active",
                            "is_masked": parts[2] == "masked",
                        })
            ci_state = kv.get("CLOUD_INIT", "missing")
            ci_unmasked = ci_state == "unmasked"
            other_active = [a for a in other_agents if a["is_active"]]
            if not is_active and (other_active or ci_unmasked):
                warn_cnt = len(other_active) + (1 if ci_unmasked else 0)
                badge = f"🟡 {warn_cnt} Agent Aktif"

            return {
                "online": True,
                "installed": installed,
                "is_active": is_active,
                "is_masked": is_masked,
                "active_str": active_str,
                "enabled_str": enabled_str,
                "pids": pids,
                "artifacts": artifacts,
                "other_agents": other_agents,
                "other_active_count": len(other_active),
                "cloud_init_state": ci_state,
                "cloud_init_unmasked": ci_unmasked,
                "last_task": kv.get("LAST_TASK", "") or "-",
                "badge": badge,
                "status_text": status_text,
            }
        except Exception as e:
            return {
                "online": False,
                "installed": False,
                "is_active": False,
                "is_masked": False,
                "active_str": "error",
                "enabled_str": "error",
                "pids": [],
                "artifacts": [],
                "other_agents": [],
                "other_active_count": 0,
                "cloud_init_state": "error",
                "cloud_init_unmasked": False,
                "last_task": "-",
                "badge": "⚪ Offline",
                "status_text": f"⚪ Gagal cek ({e})",
            }

    def kill_and_mask_tat(self, node: dict) -> tuple[bool, str]:
        try:
            _, out = self.run_cmd(node, TAT_KILL_MASK_SCRIPT, timeout=12)
            st = self.get_tat_status(node)
            if not st["is_active"] and st["is_masked"]:
                return True, f"<code>tat_agent</code> berhasil <b>dimatikan, dinonaktifkan, &amp; di-mask</b> di <b>{_esc(node['name'])}</b>."
            if not st["is_active"]:
                return True, f"<code>tat_agent</code> sudah berhenti di <b>{_esc(node['name'])}</b> (status: <code>{_esc(st['enabled_str'])}</code>)."
            return False, f"<code>tat_agent</code> masih terdeteksi berjalan ({_esc(out.strip())})."
        except Exception as e:
            return False, _esc(e)

    def clean_tat_artifacts(self, node: dict) -> tuple[bool, str]:
        try:
            _, out = self.run_cmd(node, TAT_CLEAN_ARTIFACTS_SCRIPT, timeout=15)
            cleaned = ""
            for line in out.splitlines():
                if line.startswith("CLEANED="):
                    cleaned = line.split("=", 1)[1].strip()
            if cleaned:
                return True, f"Artefak backdoor TAT dibersihkan di <b>{_esc(node['name'])}</b>:\n<code>{_esc(cleaned)}</code>"
            return True, f"Tidak ada artefak backdoor TAT (dj-fleet / svc-cache) yang ditemukan di <b>{_esc(node['name'])}</b>."
        except Exception as e:
            return False, _esc(e)

    def poll_remote_tat_log(self, node: dict) -> list:
        """Cek task baru di tat_agent.log pada Remote VPS."""
        if node["type"] == "local":
            return []
        nid = node["id"]
        cmd = "tail -n 30 /usr/local/qcloud/tat_agent/log/tat_agent.log 2>/dev/null || true"
        _, out = self.run_cmd(node, cmd, timeout=8)
        if not out.strip():
            return []

        events = []
        seen_ids = set()
        for line in out.splitlines():
            ev = inspect_tat_log_line(line)
            if ev:
                key = f"{ev['task_id']}:{hashlib.md5(ev['snippet'].encode('utf-8', errors='ignore')).hexdigest()[:8]}"
                seen_ids.add(key)
                events.append((key, ev))

        with self._lock:
            if nid not in self._tat_last_tasks:
                self._tat_last_tasks[nid] = seen_ids
                return []
            prev = self._tat_last_tasks[nid]
            new_events = [ev for key, ev in events if key not in prev]
            if new_events:
                prev.update(seen_ids)
                if len(prev) > 300:
                    self._tat_last_tasks[nid] = seen_ids
            return new_events

    # -------------------------------------------------------------------------
    # SERVICES, KILL, BAN, REBOOT, SSH HOOK, AUDIT, FAIL2BAN
    # -------------------------------------------------------------------------
    def get_services(self, node: dict) -> list:
        results = []
        if node["type"] == "local":
            for svc in self.monitored_services:
                res = subprocess.run(
                    ["systemctl", "is-active", svc],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                results.append((svc, res.stdout.strip() or "unknown"))
            return results

        svcs = " ".join(shlex.quote(s) for s in self.monitored_services)
        cmd = f'for s in {svcs}; do echo "$s=$(systemctl is-active "$s" 2>/dev/null || echo unknown)"; done'
        _, out = self.run_cmd(node, cmd, timeout=10)
        for line in out.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                results.append((k.strip(), v.strip() or "unknown"))
        return results

    def kill_pid(self, node: dict, pid: int) -> tuple[bool, str]:
        if pid <= 1:
            return False, "Tidak diizinkan mematikan PID sistem (&lt;= 1)."
        if node["type"] == "local":
            try:
                p = psutil.Process(pid)
                name = p.name()
                p.kill()
                return True, f"Proses <code>{_esc(name)}</code> (PID <code>{pid}</code>) dimatikan."
            except psutil.NoSuchProcess:
                return False, f"PID <code>{pid}</code> sudah tidak berjalan."
            except Exception as e:
                return False, _esc(e)

        try:
            rc, out = self.run_cmd(node, f"kill -9 {int(pid)}", timeout=8)
            if rc == 0:
                return True, f"PID <code>{pid}</code> berhasil dimatikan di <b>{_esc(node['name'])}</b>."
            return False, _esc(out.strip() or f"Gagal mematikan PID {pid}.")
        except Exception as e:
            return False, _esc(e)

    def ufw_ban(self, node: dict, ip_str: str) -> tuple[bool, str]:
        try:
            valid_ip = str(ipaddress.ip_address(ip_str))
        except ValueError:
            return False, "Format IP tidak valid."
        if is_vital_ip(valid_ip):
            return False, f"IP <code>{_esc(valid_ip)}</code> adalah IP vital (Telegram / Localhost / Internal Cloud) dan dilindungi dari pemblokiran agar bot tidak mati."

        try:
            rc, out = self.run_cmd(node, f"ufw insert 1 deny from {shlex.quote(valid_ip)} to any", timeout=10)
            if rc == 0:
                return True, f"IP <code>{_esc(valid_ip)}</code> diblokir via UFW di <b>{_esc(node['name'])}</b>."
            return False, _esc(out.strip() or "Gagal menjalankan UFW (pastikan UFW terpasang & user root).")
        except Exception as e:
            return False, _esc(e)

    def ufw_unban(self, node: dict, ip_str: str) -> tuple[bool, str]:
        try:
            valid_ip = str(ipaddress.ip_address(ip_str))
        except ValueError:
            return False, "Format IP tidak valid."

        try:
            rc, out = self.run_cmd(node, f"ufw delete deny from {shlex.quote(valid_ip)} to any", timeout=10)
            if rc == 0:
                return True, f"Blokir IP <code>{_esc(valid_ip)}</code> dicabut di <b>{_esc(node['name'])}</b>."
            return False, _esc(out.strip() or "Gagal menjalankan UFW.")
        except Exception as e:
            return False, _esc(e)

    def reboot_node(self, node: dict) -> tuple[bool, str]:
        try:
            if node["type"] == "local":
                subprocess.Popen(["reboot"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
                return True, "Perintah reboot dikirim ke server lokal."
            self.run_cmd(node, "nohup sh -c 'sleep 1 && reboot' >/dev/null 2>&1 &", timeout=8)
            return True, f"Perintah reboot dikirim ke <b>{_esc(node['name'])}</b>."
        except Exception as e:
            return False, _esc(e)

    def install_ssh_alert_hook(self, node: dict, bot_token: str, admin_chat_id: int) -> tuple[bool, str]:
        if node["type"] == "local":
            return True, "Hook SSH Alert lokal sudah terpasang via install.sh."

        safe_label = re.sub(r"[^A-Za-z0-9 ._\-()]", "", node["name"]).strip() or "Remote-VPS"
        safe_host = re.sub(r"[^A-Za-z0-9.:\-]", "", str(node.get("host", ""))).strip() or "remote"
        safe_tok = re.sub(r"[\r\n\"'\\]", "", str(bot_token or "")).strip()
        safe_cid = re.sub(r"[^0-9\-]", "", str(admin_chat_id or "")).strip()
        if not safe_tok or not safe_cid:
            return False, "BOT_TOKEN atau ADMIN_CHAT_ID tidak valid."

        env_content = (
            f"BOT_TOKEN={safe_tok}\n"
            f"ADMIN_CHAT_ID={safe_cid}\n"
            f"VPS_LABEL={safe_label}\n"
            f"VPS_HOST={safe_host}\n"
        )
        hook_script = r"""#!/bin/bash
# Dipasang oleh VPS Guard Bot — kredensial disimpan terpisah di /etc/vps-guard-ssh-alert.env (chmod 600)
# Memakai double-subshell agar tidak memunculkan `[1]+ Done ...` di terminal interaktif.
if [ -n "${SSH_CLIENT:-${SSH_CONNECTION:-}}" ] && [ -r "/etc/vps-guard-ssh-alert.env" ] && command -v curl >/dev/null 2>&1; then
    ( (
        ENV_FILE="/etc/vps-guard-ssh-alert.env"
        html_esc() {
            printf '%s' "$1" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g'
        }
        BOT_TOKEN=$( { grep -E '^BOT_TOKEN=' "$ENV_FILE" 2>/dev/null || true; } | tail -n 1 | cut -d'=' -f2- | tr -d "\"'\r\n")
        ADMIN_CHAT_ID=$( { grep -E '^ADMIN_CHAT_ID=' "$ENV_FILE" 2>/dev/null || true; } | tail -n 1 | cut -d'=' -f2- | tr -d "\"'\r\n")
        VPS_LABEL=$( { grep -E '^VPS_LABEL=' "$ENV_FILE" 2>/dev/null || true; } | tail -n 1 | cut -d'=' -f2- | tr -d "\"'\r\n")
        VPS_HOST=$( { grep -E '^VPS_HOST=' "$ENV_FILE" 2>/dev/null || true; } | tail -n 1 | cut -d'=' -f2- | tr -d "\"'\r\n")
        if [ -n "$BOT_TOKEN" ] && [ -n "$ADMIN_CHAT_ID" ]; then
            SSH_RAW="${SSH_CLIENT:-${SSH_CONNECTION:-}}"
            IP=$(printf '%s' "$SSH_RAW" | awk '{print $1}')
            [ -z "$IP" ] && IP="unknown"
            HOST=$(hostname 2>/dev/null || echo "unknown")
            USER_LOGIN=$(whoami 2>/dev/null || echo "unknown")
            TIME_NOW=$(date "+%Y-%m-%d %H:%M:%S")
            SAFE_LBL=$(html_esc "${VPS_LABEL:-$HOST}")
            SAFE_HST=$(html_esc "${VPS_HOST:-remote}")
            SAFE_HOST=$(html_esc "$HOST")
            SAFE_USER=$(html_esc "$USER_LOGIN")
            SAFE_IP=$(html_esc "$IP")
            SAFE_TOK=$(printf '%s' "$BOT_TOKEN" | tr -d '\r\n"\\')
            MSG="🔐 <b>[${SAFE_LBL}] LOGIN SSH TERDETEKSI</b>
<code>━━━━━━━━━━━━━━━━━━━━</code>
• <b>VPS:</b> <code>${SAFE_LBL}</code> (<code>${SAFE_HST}</code>)
• <b>Hostname:</b> <code>${SAFE_HOST}</code>
• <b>User:</b> <code>${SAFE_USER}</code>
• <b>IP Login:</b> <code>${SAFE_IP}</code>
• <b>Waktu:</b> <code>${TIME_NOW}</code>"
            printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$SAFE_TOK" | \
                curl -sf --max-time 5 -K - -X POST \
                    -d chat_id="${ADMIN_CHAT_ID}" \
                    --data-urlencode "text=${MSG}" \
                    -d parse_mode="HTML" >/dev/null 2>&1 || \
            printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$SAFE_TOK" | \
                curl -s --max-time 5 -K - -X POST \
                    -d chat_id="${ADMIN_CHAT_ID}" \
                    --data-urlencode "text=LOGIN SSH TERDETEKSI [${VPS_LABEL:-$HOST}] | User: ${USER_LOGIN} | IP: ${IP} | Waktu: ${TIME_NOW}" >/dev/null 2>&1 || true
        fi
        exit 0
    ) </dev/null >/dev/null 2>&1 & )
fi
"""
        cmd = (
            "umask 077 && cat <<'SSHENVEOF' > /etc/vps-guard-ssh-alert.env.vgnew\n"
            + env_content
            + "SSHENVEOF\n"
            "chmod 600 /etc/vps-guard-ssh-alert.env.vgnew && mv -f /etc/vps-guard-ssh-alert.env.vgnew /etc/vps-guard-ssh-alert.env && "
            "umask 022 && mkdir -p /etc/profile.d && cat <<'SSHHOOKEOF' > /etc/profile.d/ssh-alert.sh.vgnew\n"
            + hook_script
            + "SSHHOOKEOF\n"
            "chmod 755 /etc/profile.d/ssh-alert.sh.vgnew && mv -f /etc/profile.d/ssh-alert.sh.vgnew /etc/profile.d/ssh-alert.sh"
        )
        try:
            rc, out = self.run_cmd(node, cmd, timeout=12)
            if rc == 0:
                return True, f"Notifikasi Login SSH aman dipasang di <b>{_esc(node['name'])}</b> (token terisolasi <code>chmod 600</code> &amp; tanpa output <code>[1]+ Done</code>)."
            return False, _esc(out.strip() or "Gagal menulis /etc/profile.d/ssh-alert.sh (pastikan user punya izin root).")
        except Exception as e:
            return False, _esc(e)

    def _load_all_audit_baselines(self) -> dict:
        if os.path.exists(self.audit_file):
            try:
                with open(self.audit_file, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
        return {}

    def _save_all_audit_baselines(self, data: dict):
        try:
            with open(self.audit_file, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
        except Exception as e:
            logger.error(f"Gagal menyimpan audit baseline: {e}")

    def collect_audit_snapshot(self, node: dict) -> dict:
        if node["type"] == "local":
            snap = {}
            targets = [
                ("root_authorized_keys", "/root/.ssh/authorized_keys"),
                ("etc_passwd", "/etc/passwd"),
                ("etc_crontab", "/etc/crontab"),
            ]
            for key, path in targets:
                if os.path.exists(path):
                    try:
                        with open(path, "r", encoding="utf-8", errors="ignore") as f:
                            data = f.read()
                        active_lines = [l.strip() for l in data.splitlines() if l.strip() and not l.strip().startswith("#")]
                        snap[key] = {
                            "hash": hashlib.sha256(data.encode("utf-8", errors="ignore")).hexdigest(),
                            "lines": len(active_lines),
                            "entries": active_lines[:150],
                        }
                    except Exception:
                        snap[key] = {"hash": "ERROR", "lines": 0, "entries": []}
                else:
                    snap[key] = {"hash": "MISSING", "lines": 0, "entries": []}

            try:
                res = subprocess.run(["crontab", "-l"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                cron_text = res.stdout if res.returncode == 0 else ""
            except FileNotFoundError:
                cron_text = ""
            cron_lines = [l.strip() for l in cron_text.splitlines() if l.strip() and not l.strip().startswith("#")]
            snap["root_crontab"] = {
                "hash": hashlib.sha256(cron_text.encode("utf-8", errors="ignore")).hexdigest(),
                "lines": len(cron_lines),
                "entries": cron_lines[:100],
            }

            def _hash_paths_with_map(paths: list) -> tuple[str, dict]:
                h = hashlib.sha256()
                fmap = {}
                for fp in sorted(paths):
                    if os.path.isfile(fp) and not os.path.islink(fp):
                        try:
                            with open(fp, "rb") as rf:
                                fh = hashlib.sha256(rf.read()).hexdigest()
                            h.update(f"{fh}  {fp}\n".encode("utf-8"))
                            fmap[fp] = fh
                        except Exception:
                            h.update(f"ERR  {fp}\n".encode("utf-8"))
                            fmap[fp] = "ERR"
                return h.hexdigest(), fmap

            sshd_files = []
            if os.path.isfile("/etc/ssh/sshd_config") and not os.path.islink("/etc/ssh/sshd_config"):
                sshd_files.append("/etc/ssh/sshd_config")
            sshd_d_count = 0
            if os.path.isdir("/etc/ssh/sshd_config.d"):
                d_entries = [
                    os.path.join("/etc/ssh/sshd_config.d", fn)
                    for fn in os.listdir("/etc/ssh/sshd_config.d")
                    if os.path.isfile(os.path.join("/etc/ssh/sshd_config.d", fn)) and not os.path.islink(os.path.join("/etc/ssh/sshd_config.d", fn))
                ]
                sshd_d_count = len(d_entries)
                sshd_files.extend(d_entries)
            h_sshd, m_sshd = _hash_paths_with_map(sshd_files)
            snap["sshd_config_d"] = {"hash": h_sshd if sshd_files else "MISSING", "lines": sshd_d_count, "files": m_sshd}

            sysd_files = []
            if os.path.isdir("/etc/systemd/system"):
                for fn in os.listdir("/etc/systemd/system"):
                    fp = os.path.join("/etc/systemd/system", fn)
                    if (fn.endswith(".service") or fn.endswith(".timer")) and os.path.isfile(fp) and not os.path.islink(fp):
                        sysd_files.append(fp)
            h_sysd, m_sysd = _hash_paths_with_map(sysd_files)
            snap["systemd_units"] = {"hash": h_sysd if sysd_files else "EMPTY", "lines": len(sysd_files), "files": m_sysd}

            crond_files = []
            if os.path.isdir("/etc/cron.d"):
                for fn in os.listdir("/etc/cron.d"):
                    fp = os.path.join("/etc/cron.d", fn)
                    if os.path.isfile(fp) and not os.path.islink(fp):
                        crond_files.append(fp)
            h_crond, m_crond = _hash_paths_with_map(crond_files)
            snap["cron_d"] = {"hash": h_crond if crond_files else "EMPTY", "lines": len(crond_files), "files": m_crond}

            sudo_files = []
            if os.path.isfile("/etc/sudoers") and not os.path.islink("/etc/sudoers"):
                sudo_files.append("/etc/sudoers")
            sudo_d_count = 0
            if os.path.isdir("/etc/sudoers.d"):
                sd_entries = [
                    os.path.join("/etc/sudoers.d", fn)
                    for fn in os.listdir("/etc/sudoers.d")
                    if os.path.isfile(os.path.join("/etc/sudoers.d", fn)) and not os.path.islink(os.path.join("/etc/sudoers.d", fn))
                ]
                sudo_d_count = len(sd_entries)
                sudo_files.extend(sd_entries)
            h_sudo, m_sudo = _hash_paths_with_map(sudo_files)
            snap["sudoers"] = {"hash": h_sudo if sudo_files else "MISSING", "lines": sudo_d_count, "files": m_sudo}
            return snap

        _, out = self.run_cmd(node, REMOTE_AUDIT_SCRIPT, timeout=14)
        snap = {}
        entries_map = defaultdict(list)
        files_map = defaultdict(dict)
        for line in out.splitlines():
            if line.startswith("L|"):
                parts = line.split("|", 2)
                if len(parts) == 3 and parts[2].strip():
                    entries_map[parts[1].strip()].append(parts[2].strip())
            elif line.startswith("F|"):
                parts = line.split("|", 3)
                if len(parts) == 4:
                    files_map[parts[1].strip()][parts[2].strip()] = parts[3].strip()
            elif "=" in line and "|" in line:
                k, val = line.split("=", 1)
                h, c = val.split("|", 1)
                snap[k.strip()] = {"hash": h.strip(), "lines": _safe_int(c.strip(), 0)}

        for k in ("root_authorized_keys", "etc_passwd", "etc_crontab", "root_crontab"):
            if k in snap:
                snap[k]["entries"] = entries_map.get(k, [])[:150]
        for k in ("sshd_config_d", "systemd_units", "cron_d", "sudoers"):
            if k in snap:
                snap[k]["files"] = files_map.get(k, {})
        return snap

    def _read_file_preview(self, node: dict, filepath: str, max_lines: int = 30) -> str:
        """Membaca potongan isi file (maks 30 baris) untuk analisa perubahan keamanan."""
        if not filepath or not filepath.startswith("/"):
            return ""
        if node["type"] == "local":
            if not os.path.isfile(filepath):
                return ""
            try:
                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    lines = []
                    for _ in range(max_lines):
                        ln = f.readline()
                        if not ln:
                            break
                        lines.append(ln)
                    return "".join(lines)
            except Exception:
                return ""
        try:
            _, out = self.run_cmd(node, f"head -n {int(max_lines)} {shlex.quote(filepath)} 2>/dev/null || true", timeout=8)
            return out
        except Exception:
            return ""

    def _get_recent_dir_files(self, node: dict, category: str, limit: int = 2) -> list:
        """Fallback jika baseline lama (v6.2) belum punya peta file: cari file paling baru diubah di kategori tsb."""
        dir_map = {
            "sshd_config_d": "/etc/ssh/sshd_config.d",
            "systemd_units": "/etc/systemd/system",
            "cron_d": "/etc/cron.d",
            "sudoers": "/etc/sudoers.d",
        }
        target_dir = dir_map.get(category)
        if not target_dir:
            return []
        if node["type"] == "local":
            if not os.path.isdir(target_dir):
                return []
            cands = []
            for fn in os.listdir(target_dir):
                fp = os.path.join(target_dir, fn)
                if not os.path.isfile(fp) or os.path.islink(fp):
                    continue
                if category == "systemd_units" and not (fn.endswith(".service") or fn.endswith(".timer")):
                    continue
                try:
                    cands.append((os.path.getmtime(fp), fp))
                except OSError:
                    continue
            cands.sort(reverse=True)
            return [fp for _, fp in cands[:limit]]
        try:
            if category == "systemd_units":
                cmd = f"ls -1t {shlex.quote(target_dir)}/*.service {shlex.quote(target_dir)}/*.timer 2>/dev/null | head -n {int(limit)}"
            else:
                cmd = f"ls -1t {shlex.quote(target_dir)}/* 2>/dev/null | head -n {int(limit)}"
            _, out = self.run_cmd(node, cmd, timeout=8)
            return [l.strip() for l in out.splitlines() if l.strip().startswith("/")]
        except Exception:
            return []

    @staticmethod
    def _assess_file_content(category: str, filepath: str, change_kind: str, content: str) -> dict:
        """
        Menganalisa 1 file yang berubah (ditambah/dimodifikasi/dihapus) dan memberi vonis:
        level: 'safe' (🟢 AMAN), 'warn' (🟡 PERLU DIPERIKSA), 'danger' (🔴 BERBAHAYA)
        """
        fname = os.path.basename(filepath)
        low = (content or "").lower()
        active_lines = [l.strip() for l in (content or "").splitlines() if l.strip() and not l.strip().startswith("#")]
        summary_lines = "; ".join(active_lines[:3])[:140]

        danger_re = re.compile(
            r"(dj-fleet|00-000-dj|svc-cache|/opt/\.cache-svc|/tmp/|/var/tmp/|/dev/shm/|xmrig|kdevtmpfsi|kinsing|cache-sync|stratum\+tcp|43\.128\.92\.200|43\.156\.140\.78|(?:curl|wget)[^|\n]*\|\s*(?:sh|bash)|base64\s+-d)",
            re.IGNORECASE,
        )

        # 1. File dihapus
        if change_kind == "removed":
            if any(b in fname.lower() for b in ("00-000-dj", "dj-", "cache-svc")):
                return {
                    "level": "safe",
                    "badge": "🟢 AMAN",
                    "title": f"File backdoor dihapus: {fname}",
                    "reason": "File mencurigakan/backdoor berhasil dibersihkan.",
                }
            return {
                "level": "warn",
                "badge": "🟡 PERLU DIPERIKSA",
                "title": f"File dihapus: {filepath}",
                "reason": "Pastikan penghapusan file konfigurasi ini dilakukan oleh Anda.",
            }

        # 2. Pola malware/backdoor eksplisit -> BERBAHAYA
        m_bad = danger_re.search(fname + "\n" + (content or ""))
        if m_bad:
            return {
                "level": "danger",
                "badge": "🔴 BERBAHAYA",
                "title": f"{'File baru' if change_kind == 'added' else 'Dimodifikasi'}: {fname}",
                "reason": f"Indikasi backdoor/malware ({m_bad.group(0)})! Isi: {summary_lines or '-'}",
            }

        # 3. Kategori sshd_config_d
        if category == "sshd_config_d":
            if re.search(r"^\s*(passwordauthentication|permitrootlogin)\s+yes\b", content or "", re.IGNORECASE | re.MULTILINE):
                return {
                    "level": "danger",
                    "badge": "🔴 BERBAHAYA",
                    "title": f"{'File baru' if change_kind == 'added' else 'Dimodifikasi'}: {fname}",
                    "reason": f"Membuka login Password/Root SSH! Isi: {summary_lines}",
                }
            if re.search(r"^\s*authorizedkeysfile\s+.*(?:/\.|/tmp|/opt)", content or "", re.IGNORECASE | re.MULTILINE):
                return {
                    "level": "danger",
                    "badge": "🔴 BERBAHAYA",
                    "title": f"{'File baru' if change_kind == 'added' else 'Dimodifikasi'}: {fname}",
                    "reason": f"Mengalihkan AuthorizedKeysFile ke folder mencurigakan! Isi: {summary_lines}",
                }
            if fname == "00-00-vpsguard.conf" and "passwordauthentication no" in low:
                return {
                    "level": "safe",
                    "badge": "🟢 AMAN",
                    "title": f"File hardening VPS Guard: {fname}",
                    "reason": "Dibuat otomatis oleh bot untuk mematikan login Password SSH (Key-Only).",
                }
            return {
                "level": "warn",
                "badge": "🟡 PERLU DIPERIKSA",
                "title": f"{'File baru' if change_kind == 'added' else 'Dimodifikasi'}: {fname}",
                "reason": f"Konfigurasi SSH berubah ({summary_lines or 'kosong'}). Pastikan ini tindakan Anda.",
            }

        # 4. Kategori systemd_units
        if category == "systemd_units":
            exec_lines = [l for l in active_lines if l.lower().startswith("execstart")]
            exec_hint = exec_lines[0][:110] if exec_lines else (summary_lines[:110] or "-")
            if fname in ("vps-guard.service", "vps-security-guard.service", "vps-security-guard.timer"):
                if (not exec_lines) or all("/opt/vps-guard/" in el for el in exec_lines):
                    return {
                        "level": "safe",
                        "badge": "🟢 AMAN",
                        "title": f"Service resmi bot: {fname}",
                        "reason": "Diperbarui otomatis saat install/update VPS Guard Bot.",
                    }
                return {
                    "level": "danger",
                    "badge": "🔴 BERBAHAYA",
                    "title": f"Service bot dimodifikasi tidak wajar: {fname}",
                    "reason": f"ExecStart mengarah ke luar /opt/vps-guard: {exec_hint}",
                }
            return {
                "level": "warn",
                "badge": "🟡 PERLU DIPERIKSA",
                "title": f"{'Unit baru' if change_kind == 'added' else 'Unit diubah'}: {fname}",
                "reason": f"Periksa apakah Anda baru install/update layanan ini ({exec_hint}).",
            }

        # 5. Kategori sudoers
        if category == "sudoers":
            if "nopasswd" in low and "all" in low:
                return {
                    "level": "danger",
                    "badge": "🔴 BERBAHAYA",
                    "title": f"{'File baru' if change_kind == 'added' else 'Dimodifikasi'}: {fname}",
                    "reason": f"Memberi akses root NOPASSWD: ALL ({summary_lines})",
                }
            return {
                "level": "warn",
                "badge": "🟡 PERLU DIPERIKSA",
                "title": f"{'File baru' if change_kind == 'added' else 'Dimodifikasi'}: {fname}",
                "reason": f"Aturan sudo berubah ({summary_lines or '-'}).",
            }

        # 6. Kategori cron_d
        return {
            "level": "warn",
            "badge": "🟡 PERLU DIPERIKSA",
            "title": f"{'Cron baru' if change_kind == 'added' else 'Cron diubah'}: {fname}",
            "reason": f"Jadwal cron berubah ({summary_lines or '-'}). Pastikan sah.",
        }

    @staticmethod
    def _assess_line_diff(category: str, added_lines: list, removed_lines: list) -> list:
        findings = []
        danger_re = re.compile(
            r"(dj-fleet|svc-cache|/opt/\.cache-svc|/tmp/|/dev/shm/|xmrig|kdevtmpfsi|kinsing|cache-sync|stratum\+tcp|43\.128\.92\.200|43\.156\.140\.78|(?:curl|wget)[^|\n]*\|\s*(?:sh|bash)|base64\s+-d)",
            re.IGNORECASE,
        )

        for ln in added_lines[:5]:
            short = ln[:100]
            if danger_re.search(ln):
                findings.append({
                    "level": "danger",
                    "badge": "🔴 BERBAHAYA",
                    "title": f"Baris mencurigakan ditambah di {category}",
                    "reason": f"Indikasi backdoor/malware: {short}",
                })
            elif category == "root_authorized_keys":
                findings.append({
                    "level": "danger",
                    "badge": "🔴 WASPADA (SSH KEY BARU)",
                    "title": f"SSH Key baru ditambah: {MultiVPSManager.describe_ssh_key(ln)}",
                    "reason": "Jika bukan key Anda sendiri, segera hapus atau jalankan Auto-Heal SSH Keys!",
                })
            elif category == "etc_passwd":
                parts = ln.split(":")
                uname = parts[0] if parts else "?"
                uid = parts[2] if len(parts) > 2 else "?"
                shell = parts[6] if len(parts) > 6 else ""
                if uid == "0":
                    findings.append({
                        "level": "danger",
                        "badge": "🔴 BERBAHAYA",
                        "title": f"User baru berhak ROOT (UID 0): {uname}",
                        "reason": f"Akun backdoor UID 0 terdeteksi ({short})!",
                    })
                elif shell and not any(s in shell for s in ("nologin", "false")):
                    findings.append({
                        "level": "warn",
                        "badge": "🟡 PERLU DIPERIKSA",
                        "title": f"User login baru ditambah: {uname} (UID {uid})",
                        "reason": f"Shell aktif: {shell}. Pastikan Anda yang membuat user ini.",
                    })
                else:
                    findings.append({
                        "level": "safe",
                        "badge": "🟢 AMAN",
                        "title": f"User sistem baru: {uname} (nologin)",
                        "reason": "Biasanya dibuat otomatis saat install paket baru (mis. fail2ban/nginx).",
                    })
            else:
                findings.append({
                    "level": "warn",
                    "badge": "🟡 PERLU DIPERIKSA",
                    "title": f"Baris baru di {category}",
                    "reason": f"+ {short}",
                })

        for ln in removed_lines[:3]:
            if danger_re.search(ln):
                findings.append({
                    "level": "safe",
                    "badge": "🟢 AMAN",
                    "title": f"Baris berbahaya dihapus dari {category}",
                    "reason": "Artefak mencurigakan telah dibersihkan.",
                })
            elif category == "root_authorized_keys":
                findings.append({
                    "level": "warn",
                    "badge": "🟡 PERLU DIPERIKSA",
                    "title": f"SSH Key dihapus: {MultiVPSManager.describe_ssh_key(ln)}",
                    "reason": "Pastikan penghapusan SSH key ini dilakukan oleh Anda.",
                })
            else:
                findings.append({
                    "level": "warn",
                    "badge": "🟡 PERLU DIPERIKSA",
                    "title": f"Baris dihapus dari {category}",
                    "reason": f"- {ln[:100]}",
                })

        return findings

    def analyze_audit_changes(self, node: dict, changes: list, baseline: dict, current: dict) -> dict:
        """
        Menghasilkan ringkasan rinci APA yang berubah dan vonis apakah AMAN / PERLU DIPERIKSA / BERBAHAYA.
        """
        findings = []
        for cat, old_l, new_l in changes:
            base_val = baseline.get(cat, {})
            cur_val = current.get(cat, {})

            if cat in ("root_authorized_keys", "etc_passwd", "etc_crontab", "root_crontab"):
                if "entries" in base_val and "entries" in cur_val:
                    b_set = set(base_val["entries"])
                    c_set = set(cur_val["entries"])
                    added = [x for x in cur_val["entries"] if x not in b_set]
                    removed = [x for x in base_val["entries"] if x not in c_set]
                    cat_findings = self._assess_line_diff(cat, added, removed)
                    if cat_findings:
                        findings.extend(cat_findings)
                    else:
                        findings.append({
                            "level": "safe",
                            "badge": "🟢 AMAN",
                            "title": f"Format/komentar berubah di {cat}",
                            "reason": f"Baris aktif tetap sama ({old_l} → {new_l}), hanya komentar/spasi berubah.",
                        })
                else:
                    findings.append({
                        "level": "warn",
                        "badge": "🟡 PERLU DIPERIKSA",
                        "title": f"{cat} berubah ({old_l} → {new_l} baris)",
                        "reason": "Baseline versi lama belum menyimpan isi baris. Setelah Reset Baseline, diff detail otomatis aktif.",
                    })
            else:
                b_files = base_val.get("files")
                c_files = cur_val.get("files", {})
                if isinstance(b_files, dict):
                    added_f = sorted(p for p in c_files if p not in b_files)
                    removed_f = sorted(p for p in b_files if p not in c_files)
                    mod_f = sorted(p for p in c_files if p in b_files and c_files[p] != b_files[p])

                    for fp in added_f[:4]:
                        preview = self._read_file_preview(node, fp)
                        findings.append(self._assess_file_content(cat, fp, "added", preview))
                    for fp in mod_f[:4]:
                        preview = self._read_file_preview(node, fp)
                        findings.append(self._assess_file_content(cat, fp, "modified", preview))
                    for fp in removed_f[:3]:
                        findings.append(self._assess_file_content(cat, fp, "removed", ""))
                else:
                    # Fallback cerdas untuk baseline lama (v6.2) yang belum punya peta file:
                    # periksa 2 file yang paling terakhir dimodifikasi di direktori kategori tersebut!
                    recent = self._get_recent_dir_files(node, cat, limit=2)
                    if recent:
                        for fp in recent:
                            preview = self._read_file_preview(node, fp)
                            kind = "added" if new_l > old_l else "modified"
                            findings.append(self._assess_file_content(cat, fp, kind, preview))
                    else:
                        findings.append({
                            "level": "warn",
                            "badge": "🟡 PERLU DIPERIKSA",
                            "title": f"{cat} berubah ({old_l} → {new_l} file)",
                            "reason": "Baseline lama belum mencatat nama file. Klik Reset Baseline setelah verifikasi agar diff detail aktif.",
                        })

        levels = [f["level"] for f in findings]
        if "danger" in levels:
            overall_level = "danger"
            overall_verdict = "🔴 BERBAHAYA — Terdeteksi indikasi backdoor/perubahan berisiko! JANGAN Reset Baseline sebelum diperiksa & dibersihkan."
        elif "warn" in levels or not findings:
            overall_level = "warn"
            overall_verdict = "🟡 PERLU DIPERIKSA — Tidak ditemukan pola malware, namun pastikan perubahan di atas memang dilakukan oleh Anda."
        else:
            overall_level = "safe"
            overall_verdict = "🟢 AMAN — Seluruh perubahan berasal dari komponen resmi VPS Guard Bot / sistem normal. Anda aman klik Reset Baseline."

        return {
            "overall_level": overall_level,
            "overall_verdict": overall_verdict,
            "findings": findings,
        }

    def check_audit(self, node: dict) -> tuple[list, dict]:
        nid = node["id"]
        all_base = self._load_all_audit_baselines()
        current = self.collect_audit_snapshot(node)
        if nid not in all_base:
            all_base[nid] = current
            self._save_all_audit_baselines(all_base)
            return [], current

        baseline = all_base[nid]
        changes = []
        migrated = False
        for k, cur_val in current.items():
            if k not in baseline:
                baseline[k] = cur_val
                migrated = True
                continue
            base_val = baseline[k]
            if base_val.get("hash") != cur_val.get("hash"):
                changes.append((k, base_val.get("lines", 0), cur_val.get("lines", 0)))
            else:
                # Silent backfill peta files/entries pada baseline lama yang hash-nya masih cocok
                if ("files" in cur_val and "files" not in base_val) or ("entries" in cur_val and "entries" not in base_val):
                    baseline[k] = cur_val
                    migrated = True
        if migrated:
            all_base[nid] = baseline
            self._save_all_audit_baselines(all_base)
        return changes, current

    def check_audit_detailed(self, node: dict) -> tuple[list, dict, dict]:
        nid = node["id"]
        all_base = self._load_all_audit_baselines()
        old_baseline = dict(all_base.get(nid, {}))
        changes, current = self.check_audit(node)
        if not changes:
            return [], current, {"overall_level": "safe", "overall_verdict": "🟢 AMAN — Tidak ada perubahan file sensitif.", "findings": []}
        analysis = self.analyze_audit_changes(node, changes, old_baseline, current)
        return changes, current, analysis

    def reset_audit_baseline(self, node: dict):
        all_base = self._load_all_audit_baselines()
        all_base[node["id"]] = self.collect_audit_snapshot(node)
        self._save_all_audit_baselines(all_base)

    # -------------------------------------------------------------------------
    # PER-VPS WATCHDOG MUTE PREFERENCES (Khusus Notif SSH PasswordAuth: YES)
    # -------------------------------------------------------------------------
    def _load_watchdog_prefs(self) -> dict:
        if os.path.exists(self.watchdog_prefs_file):
            try:
                with open(self.watchdog_prefs_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                return data if isinstance(data, dict) else {}
            except Exception:
                pass
        return {}

    def _save_watchdog_prefs(self, data: dict):
        try:
            with open(self.watchdog_prefs_file, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
        except Exception as e:
            logger.error(f"Gagal menyimpan watchdog_prefs.json: {e}")

    def is_ssh_pw_muted(self, node_id: str) -> bool:
        with self._lock:
            prefs = self._load_watchdog_prefs()
            return bool(prefs.get(node_id, {}).get("mute_ssh_pw", False))

    def set_ssh_pw_muted(self, node_id: str, muted: bool) -> bool:
        with self._lock:
            prefs = self._load_watchdog_prefs()
            entry = prefs.get(node_id, {})
            entry["mute_ssh_pw"] = bool(muted)
            prefs[node_id] = entry
            self._save_watchdog_prefs(prefs)
            return bool(muted)

    def toggle_ssh_pw_muted(self, node_id: str) -> bool:
        with self._lock:
            prefs = self._load_watchdog_prefs()
            entry = prefs.get(node_id, {})
            new_val = not bool(entry.get("mute_ssh_pw", False))
            entry["mute_ssh_pw"] = new_val
            prefs[node_id] = entry
            self._save_watchdog_prefs(prefs)
            return new_val

    def poll_remote_fail2ban(self, node: dict) -> list:
        if node["type"] == "local":
            return []
        nid = node["id"]
        cmd = f"tail -n 25 {shlex.quote(self.fail2ban_log)} 2>/dev/null | grep ' Ban ' || true"
        _, out = self.run_cmd(node, cmd, timeout=8)
        lines = [l.strip() for l in out.splitlines() if " Ban " in l]

        with self._lock:
            if nid not in self._f2b_last_lines:
                self._f2b_last_lines[nid] = set(lines)
                return []
            seen = self._f2b_last_lines[nid]
            new_bans = [l for l in lines if l not in seen]
            if new_bans:
                seen.update(new_bans)
                if len(seen) > 200:
                    self._f2b_last_lines[nid] = set(lines)
            return new_bans

    # -------------------------------------------------------------------------
    # v6.0: MULTI-CLOUD AGENT GUARD, WATCHDOG, STEALTH SCAN, PORTS, PANIC, PATCH, BACKUP
    # -------------------------------------------------------------------------
    def kill_and_mask_all_cloud_agents(self, node: dict) -> tuple[bool, str]:
        try:
            _, out = self.run_cmd(node, CLOUD_AGENTS_KILL_ALL_SCRIPT, timeout=15)
            killed = ""
            for line in out.splitlines():
                if line.startswith("KILLED="):
                    killed = line.split("=", 1)[1].strip()
            if killed:
                return True, f"Cloud agent dimatikan &amp; di-mask di <b>{_esc(node['name'])}</b>:\n<code>{_esc(killed)}</code>"
            return True, f"Tidak ada cloud remote-exec agent aktif di <b>{_esc(node['name'])}</b>."
        except Exception as e:
            return False, _esc(e)

    def get_bandwidth_counters(self, node: dict) -> tuple[int, int]:
        """Pembacaan cepat 1x counter byte RX/TX (tanpa sleep) untuk auto-alert bandwidth remote."""
        if node["type"] == "local":
            n = psutil.net_io_counters()
            return int(n.bytes_recv), int(n.bytes_sent)
        _, out = self.run_cmd(node, REMOTE_BW_RAW_SCRIPT, timeout=8)
        parts = out.strip().split()
        if len(parts) >= 2:
            return _safe_int(parts[0], 0), _safe_int(parts[1], 0)
        raise RuntimeError("Gagal membaca counter bandwidth remote.")

    def get_watchdog_status(self, node: dict) -> dict:
        try:
            _, out = self.run_cmd(node, WATCHDOG_CHECK_SCRIPT, timeout=10)
            kv = {}
            for line in out.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    kv[k.strip()] = v.strip()
            ufw_st = kv.get("UFW", "unknown")
            f2b_a = kv.get("F2B_ACTIVE", "unknown")
            f2b_e = kv.get("F2B_ENABLED", "unknown")
            ssh_pw = kv.get("SSH_PW", "unknown")
            ssh_port = _safe_int(kv.get("SSH_PORT", "22"), 22)
            if not (1 <= ssh_port <= 65535):
                ssh_port = 22
            auth_keys = _safe_int(kv.get("AUTH_KEYS", "0"), 0)

            issues = []
            if ufw_st != "active":
                issues.append(f"UFW Firewall: {ufw_st}")
            if f2b_a != "active":
                issues.append(f"Fail2Ban: {f2b_a} ({f2b_e})")
            if ssh_pw == "yes":
                issues.append("SSH PasswordAuthentication: YES (rentan brute-force)")

            return {
                "online": True,
                "ufw": ufw_st,
                "f2b_active": f2b_a,
                "f2b_enabled": f2b_e,
                "ssh_pw": ssh_pw,
                "ssh_port": ssh_port,
                "auth_keys": auth_keys,
                "issues": issues,
            }
        except Exception as e:
            return {
                "online": False,
                "ufw": "error",
                "f2b_active": "error",
                "f2b_enabled": "error",
                "ssh_pw": "unknown",
                "ssh_port": 22,
                "auth_keys": 0,
                "issues": [],
                "error": str(e),
            }

    def heal_watchdog(self, node: dict, fix_ufw: bool = True, fix_f2b: bool = True, fix_ssh_pw: bool = False) -> tuple[bool, list]:
        wd = self.get_watchdog_status(node)
        if not wd.get("online"):
            return False, [f"Gagal terhubung: {_esc(wd.get('error', 'offline'))}"]

        actions = []
        ssh_port = wd["ssh_port"]

        if fix_ufw and wd["ufw"] == "inactive":
            # Pastikan port SSH diizinkan dulu agar tidak pernah terkunci keluar!
            cmd = f"ufw allow {ssh_port}/tcp >/dev/null 2>&1; ufw --force enable"
            rc, out = self.run_cmd(node, cmd, timeout=12)
            if rc == 0:
                actions.append(f"✅ UFW berhasil diaktifkan kembali (port SSH <code>{ssh_port}/tcp</code> diizinkan).")
            else:
                actions.append(f"⚠️ Gagal mengaktifkan UFW: <code>{_esc(out.strip()[:120])}</code>")

        if fix_f2b and wd["f2b_active"] not in ("active", "missing"):
            cmd = "systemctl unmask fail2ban 2>/dev/null || true; systemctl enable fail2ban 2>/dev/null || true; systemctl restart fail2ban"
            rc, out = self.run_cmd(node, cmd, timeout=12)
            if rc == 0:
                actions.append("✅ Fail2Ban berhasil di-unmask &amp; dijalankan kembali.")
            else:
                actions.append(f"⚠️ Gagal menyalakan Fail2Ban: <code>{_esc(out.strip()[:120])}</code>")

        if fix_ssh_pw and wd["ssh_pw"] == "yes":
            if wd["auth_keys"] <= 0:
                actions.append("⚠️ SSH PasswordAuth TIDAK dimatikan karena <code>/root/.ssh/authorized_keys</code> kosong (mencegah terkunci keluar).")
            else:
                cmd = (
                    "mkdir -p /etc/ssh/sshd_config.d && "
                    "printf 'PasswordAuthentication no\\nKbdInteractiveAuthentication no\\n' > /etc/ssh/sshd_config.d/00-00-vpsguard.conf && "
                    "sshd -t && (systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || systemctl restart ssh)"
                )
                rc, out = self.run_cmd(node, cmd, timeout=12)
                if rc == 0:
                    actions.append("🔒 SSH <code>PasswordAuthentication no</code> berhasil dipulihkan &amp; diterapkan.")
                else:
                    actions.append(f"⚠️ Gagal hardening SSH: <code>{_esc(out.strip()[:120])}</code>")

        if not actions:
            actions.append("✅ Semua proteksi Watchdog sudah dalam kondisi aman.")
        return True, actions

    def scan_stealth_processes(self, node: dict, whitelist_procs: set = None) -> list:
        """Memindai proses siluman di /tmp, /dev/shm, folder tersembunyi, binary (deleted), & nama miner."""
        wl_procs = whitelist_procs or set()
        findings = []
        seen_pids = set()

        try:
            _, out = self.run_cmd(node, STEALTH_PROC_SCRIPT, timeout=12)
            for line in out.splitlines():
                parts = line.strip().split("|", 4)
                if len(parts) < 5 or not parts[0].isdigit():
                    continue
                pid = int(parts[0])
                name = parts[1].strip() or "unknown"
                uid = parts[2].strip()
                exe = parts[3].strip()
                reason = parts[4].strip()
                if not is_known_miner_proc(name) and proc_matches_whitelist(name, wl_procs):
                    continue
                if pid in seen_pids:
                    continue
                seen_pids.add(pid)
                findings.append({
                    "pid": pid,
                    "name": name,
                    "uid": uid,
                    "exe": exe,
                    "reason": reason,
                })
        except Exception as e:
            logger.debug(f"Stealth scan error ({node['name']}): {e}")

        # Cek juga proses dengan nama miner dikenal (apa pun path-nya)
        try:
            _, ps_out = self.run_cmd(node, "LC_ALL=C ps -eo pid=,comm=,user= 2>/dev/null", timeout=8)
            for line in ps_out.splitlines():
                parts = line.strip().split(None, 2)
                if len(parts) >= 2 and parts[0].isdigit():
                    pid = int(parts[0])
                    name = parts[1].strip()
                    user = parts[2].strip() if len(parts) > 2 else "?"
                    if is_known_miner_proc(name) and pid not in seen_pids:
                        seen_pids.add(pid)
                        findings.append({
                            "pid": pid,
                            "name": name,
                            "uid": user,
                            "exe": name,
                            "reason": "Nama proses crypto miner dikenal!",
                        })
        except Exception:
            pass

        return findings

    # -------------------------------------------------------------------------
    # NEW OPEN PORT (LISTEN) MONITOR
    # -------------------------------------------------------------------------
    def get_listening_ports(self, node: dict) -> list:
        _, out = self.run_cmd(node, LISTEN_PORTS_SCRIPT, timeout=10)
        ports_map = {}
        for raw in out.splitlines():
            parts = raw.strip().split("|", 3)
            if len(parts) < 4:
                continue
            src, proto, addr, proc_col = parts
            proto_clean = "tcp" if proto.lower().startswith("tcp") else ("udp" if proto.lower().startswith("udp") else proto.lower())
            _, port = self._split_host_port(addr)
            if not port:
                continue
            pid = 0
            pname = "unknown"
            if src == "SS":
                m_pid = re.search(r"pid=(\d+)", proc_col)
                if m_pid:
                    pid = int(m_pid.group(1))
                m_name = re.search(r'"([^"]+)"', proc_col)
                if m_name:
                    pname = m_name.group(1)
            elif "/" in proc_col:
                p_part, n_part = proc_col.split("/", 1)
                if p_part.isdigit():
                    pid = int(p_part)
                pname = n_part.strip() or "unknown"
            key = f"{proto_clean}:{port}:{pname}"
            if key not in ports_map:
                ports_map[key] = {"key": key, "proto": proto_clean, "port": port, "pid": pid, "name": pname}
        return sorted(ports_map.values(), key=lambda x: (x["port"], x["proto"]))

    def _load_ports_baselines(self) -> dict:
        if os.path.exists(self.ports_file):
            try:
                with open(self.ports_file, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
        return {}

    def _save_ports_baselines(self, data: dict):
        try:
            with open(self.ports_file, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
        except Exception as e:
            logger.error(f"Gagal menyimpan ports baseline: {e}")

    def check_new_listen_ports(self, node: dict, whitelist_procs: set = None) -> tuple[list, list]:
        nid = node["id"]
        wl_procs = whitelist_procs or set()
        current = self.get_listening_ports(node)
        all_base = self._load_ports_baselines()
        cur_keys = sorted({p["key"] for p in current})

        if nid not in all_base:
            all_base[nid] = cur_keys
            self._save_ports_baselines(all_base)
            return [], current

        known = set(all_base[nid])
        new_items = [
            p for p in current
            if p["key"] not in known and (is_known_miner_proc(p["name"]) or not proc_matches_whitelist(p["name"], wl_procs))
        ]
        return new_items, current

    def reset_ports_baseline(self, node: dict) -> list:
        current = self.get_listening_ports(node)
        all_base = self._load_ports_baselines()
        all_base[node["id"]] = sorted({p["key"] for p in current})
        self._save_ports_baselines(all_base)
        return current

    # -------------------------------------------------------------------------
    # LOCKDOWN / PANIC MODE 1-KLIK
    # -------------------------------------------------------------------------
    def _load_panic_states(self) -> dict:
        if os.path.exists(self.panic_file):
            try:
                with open(self.panic_file, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
        return {}

    def _save_panic_states(self, data: dict):
        try:
            with open(self.panic_file, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
        except Exception as e:
            logger.error(f"Gagal menyimpan panic state: {e}")

    def get_panic_state(self, node_id: str) -> dict:
        return self._load_panic_states().get(node_id, {"active": False})

    def activate_panic_mode(self, node: dict, whitelist_ips: set, bot_server_ip: str = "") -> tuple[bool, str]:
        nid = node["id"]
        wd = self.get_watchdog_status(node)
        if not wd.get("online"):
            return False, f"Server offline: {_esc(wd.get('error', 'unreachable'))}"
        ssh_port = wd["ssh_port"]

        # 1. Kick semua sesi SSH aktif
        _, kick_msg = self.kick_all_ssh_sessions(node)

        # 2. Kumpulkan IP yang tetap diizinkan (Whitelist IP + IP server bot utama jika target remote)
        allowed = []
        for ip_cand in sorted(whitelist_ips or set()):
            try:
                allowed.append(str(ipaddress.ip_address(ip_cand)))
            except ValueError:
                continue
        if node["type"] == "remote" and bot_server_ip and bot_server_ip != "127.0.0.1":
            try:
                bip = str(ipaddress.ip_address(bot_server_ip))
                if bip not in allowed:
                    allowed.append(bip)
            except ValueError:
                pass

        # 3. Terapkan aturan UFW lockdown: deny port SSH di atas, lalu allow IP whitelist di atas deny
        cmds = [
            "ufw --force enable >/dev/null 2>&1 || true",
            f"ufw delete deny proto tcp from any to any port {ssh_port} >/dev/null 2>&1 || true",
            f"ufw insert 1 deny proto tcp from any to any port {ssh_port}",
        ]
        for aip in allowed:
            cmds.append(f"ufw insert 1 allow proto tcp from {shlex.quote(aip)} to any port {ssh_port}")

        rc, out = self.run_cmd(node, " && ".join(cmds), timeout=15)
        if rc != 0:
            return False, f"Gagal mengaktifkan aturan UFW Panic Mode: <code>{_esc(out.strip()[:180])}</code>"

        states = self._load_panic_states()
        states[nid] = {
            "active": True,
            "ssh_port": ssh_port,
            "allowed_ips": allowed,
            "at": int(time.time()),
        }
        self._save_panic_states(states)

        allow_txt = ", ".join(f"<code>{_esc(x)}</code>" for x in allowed) if allowed else "<i>Tidak ada (semua SSH publik diblokir)</i>"
        return True, (
            f"🚨 <b>PANIC MODE AKTIF di {_esc(node['name'])}!</b>\n"
            f"• {kick_msg}\n"
            f"• Port SSH <code>{ssh_port}/tcp</code> dikunci dari publik.\n"
            f"• IP Diizinkan: {allow_txt}\n"
            f"• Klik <b>Nonaktifkan Panic Mode</b> di bot untuk memulihkan SSH normal."
        )

    def deactivate_panic_mode(self, node: dict) -> tuple[bool, str]:
        nid = node["id"]
        states = self._load_panic_states()
        st = states.get(nid, {})
        ssh_port = _safe_int(st.get("ssh_port", 22), 22)
        allowed = st.get("allowed_ips", [])

        cmds = [
            f"ufw delete deny proto tcp from any to any port {ssh_port} >/dev/null 2>&1 || true",
            f"ufw allow {ssh_port}/tcp >/dev/null 2>&1 || true",
        ]
        for aip in allowed:
            cmds.append(f"ufw delete allow proto tcp from {shlex.quote(str(aip))} to any port {ssh_port} >/dev/null 2>&1 || true")

        rc, out = self.run_cmd(node, "; ".join(cmds), timeout=15)
        states[nid] = {"active": False}
        self._save_panic_states(states)
        return True, f"✅ <b>Panic Mode dinonaktifkan di {_esc(node['name'])}.</b> Akses SSH port <code>{ssh_port}/tcp</code> telah dipulihkan."

    # -------------------------------------------------------------------------
    # OS SECURITY PATCH MANAGER
    # -------------------------------------------------------------------------
    def get_patch_status(self, node: dict) -> dict:
        try:
            _, out = self.run_cmd(node, PATCH_STATUS_SCRIPT, timeout=20)
            kv = {}
            for line in out.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    kv[k.strip()] = v.strip()
            return {
                "online": True,
                "ua_active": kv.get("UA_ACTIVE", "inactive") == "active",
                "ua_str": kv.get("UA_ACTIVE", "inactive"),
                "total_upg": _safe_int(kv.get("TOTAL_UPG", "0"), 0),
                "sec_upg": _safe_int(kv.get("SEC_UPG", "0"), 0),
                "reboot_req": kv.get("REBOOT_REQ", "0") == "1",
            }
        except Exception as e:
            return {"online": False, "error": str(e)}

    def enable_auto_patch(self, node: dict) -> tuple[bool, str]:
        cmd = (
            "DEBIAN_FRONTEND=noninteractive apt-get update -qq && "
            "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq unattended-upgrades && "
            "systemctl enable --now unattended-upgrades"
        )
        try:
            rc, out = self.run_cmd(node, cmd, timeout=90)
            if rc == 0:
                return True, f"✅ <code>unattended-upgrades</code> (Auto-Security Patch) aktif di <b>{_esc(node['name'])}</b>."
            return False, f"Gagal mengaktifkan unattended-upgrades: <code>{_esc(out.strip()[-300:])}</code>"
        except Exception as e:
            return False, _esc(e)

    def run_security_patch(self, node: dict) -> tuple[bool, str]:
        cmd = (
            "DEBIAN_FRONTEND=noninteractive apt-get update -qq && "
            "DEBIAN_FRONTEND=noninteractive apt-get -y "
            "-o Dpkg::Options::='--force-confdef' -o Dpkg::Options::='--force-confold' "
            "upgrade"
        )
        try:
            rc, out = self.run_cmd(node, cmd, timeout=180)
            tail = "\n".join(out.strip().splitlines()[-8:]) if out.strip() else "Selesai."
            if rc == 0:
                return True, f"✅ Security update OS selesai di <b>{_esc(node['name'])}</b>.\n<pre>{_esc(tail[:1200])}</pre>"
            return False, f"Update selesai dengan exit code <code>{rc}</code>:\n<pre>{_esc(tail[:1200])}</pre>"
        except Exception as e:
            return False, _esc(e)

    # -------------------------------------------------------------------------
    # ENCRYPTED BOT CONFIG BACKUP & RESTORE
    # -------------------------------------------------------------------------
    def create_encrypted_backup(self) -> tuple[bytes, str, str]:
        """Membungkus konfigurasi penting bot + aturan UFW ke arsip ZIP terenkripsi Fernet."""
        if Fernet is None:
            raise RuntimeError("Library cryptography belum terpasang.")

        buf = io.BytesIO()
        files_to_pack = [
            ".env",
            ".vault.key",
            "vps_nodes.enc",
            "whitelist.json",
            "audit_state_v3.json",
            "ports_baseline.json",
            "panic_state.json",
            "auth_keys_whitelist.json",
            "backup_state.json",
            "watchdog_prefs.json",
        ]
        packed_list = []
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for fname in files_to_pack:
                fp = os.path.join(self.base_dir, fname)
                if os.path.isfile(fp):
                    zf.write(fp, fname)
                    packed_list.append(fname)
            # Lampirkan snapshot aturan UFW lokal
            try:
                rc, ufw_out = self.run_cmd(self._local_node(), "ufw status numbered 2>/dev/null || echo 'ufw unavailable'", timeout=8)
                zf.writestr("ufw_rules_local.txt", ufw_out or "")
                packed_list.append("ufw_rules_local.txt")
            except Exception:
                pass
            zf.writestr("manifest.json", json.dumps({"version": "v6.5.1", "created_at": int(time.time()), "files": packed_list}, indent=2))

        backup_key = Fernet.generate_key()
        encrypted_bytes = Fernet(backup_key).encrypt(buf.getvalue())
        ts = time.strftime("%Y%m%d-%H%M%S")
        filename = f"vps-guard-backup-{ts}.vgbackup"
        return encrypted_bytes, filename, backup_key.decode("ascii")

    # -------------------------------------------------------------------------
    # v6.1: MASK CLOUD-INIT, SECURITY-GUARD 5M, AUTHORIZED_KEYS AUTO-HEAL, SMART UPDATE CHECK
    # -------------------------------------------------------------------------
    def mask_cloud_init(self, node: dict) -> tuple[bool, str]:
        try:
            _, out = self.run_cmd(node, CLOUD_INIT_MASK_SCRIPT, timeout=15)
            st = self.get_tat_status(node)
            if not st.get("cloud_init_unmasked"):
                return True, f"<code>cloud-init</code> berhasil di-mask &amp; dinonaktifkan (<code>/etc/cloud/cloud-init.disabled</code>) di <b>{_esc(node['name'])}</b>."
            return False, f"Sebagian unit cloud-init masih terdeteksi aktif ({_esc(out.strip())})."
        except Exception as e:
            return False, _esc(e)

    def disable_auto_patch(self, node: dict) -> tuple[bool, str]:
        cmd = "systemctl disable --now unattended-upgrades 2>/dev/null || true"
        try:
            rc, out = self.run_cmd(node, cmd, timeout=15)
            return True, f"🛑 <code>unattended-upgrades</code> (Auto-Security Patch OS) dimatikan di <b>{_esc(node['name'])}</b>."
        except Exception as e:
            return False, _esc(e)

    def run_security_guard(self, node: dict, whitelist_procs: set = None) -> list:
        """Menjalankan security-guard (hapus backdoor, miner, siluman /tmp, & cron jahat)."""
        wl_procs = whitelist_procs or set()
        # Buat regex aman (hanya huruf/angka/._-+) untuk proses yang di-whitelist
        safe_pats = []
        for p in wl_procs:
            clean = re.sub(r"[^A-Za-z0-9._\-+]", "", str(p).strip().lower())
            if clean and not is_known_miner_proc(clean):
                safe_pats.append(re.escape(clean))
                if len(clean) > 15:
                    safe_pats.append(re.escape(clean[:15]))
        wl_re = "|".join(sorted(set(safe_pats)))
        prefix = f"VG_WL_RE={shlex.quote(wl_re)}; export VG_WL_RE;\n" if wl_re else "VG_WL_RE=''; export VG_WL_RE;\n"
        try:
            _, out = self.run_cmd(node, prefix + SECURITY_GUARD_CLEAN_SCRIPT, timeout=25)
            actions = []
            for line in out.splitlines():
                if line.startswith("ACT|"):
                    act = line[4:].strip()
                    if act:
                        actions.append(act)
            return actions
        except Exception as e:
            logger.debug(f"run_security_guard error ({node['name']}): {e}")
            return []

    # -------------------------------------------------------------------------
    # WHITELIST AUTHORIZED_KEYS & AUTO-HEAL
    # -------------------------------------------------------------------------
    def _load_auth_keys_whitelists(self) -> dict:
        if os.path.exists(self.auth_keys_file):
            try:
                with open(self.auth_keys_file, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
        return {}

    def _save_auth_keys_whitelists(self, data: dict):
        try:
            with open(self.auth_keys_file, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            try:
                os.chmod(self.auth_keys_file, 0o600)
            except OSError:
                pass
        except Exception as e:
            logger.error(f"Gagal menyimpan auth_keys_whitelist.json: {e}")

    @staticmethod
    def _parse_valid_ssh_keys(raw_text: str) -> list:
        keys = []
        for line in raw_text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if re.match(r"^(ssh-|ecdsa-|sk-ssh-|sk-ecdsa-)", s):
                if s not in keys:
                    keys.append(s)
        return keys

    @staticmethod
    def describe_ssh_key(key_line: str) -> str:
        parts = key_line.strip().split()
        ktype = parts[0] if parts else "ssh-key"
        comment = parts[2] if len(parts) >= 3 else "(tanpa label)"
        fp = hashlib.sha256(key_line.strip().encode("utf-8", errors="ignore")).hexdigest()[:12]
        return f"{comment} ({ktype}, #{fp})"

    def get_current_ssh_keys(self, node: dict) -> list:
        if node["type"] == "local":
            p = "/root/.ssh/authorized_keys"
            if not os.path.isfile(p):
                return []
            try:
                with open(p, "r", encoding="utf-8", errors="ignore") as f:
                    return self._parse_valid_ssh_keys(f.read())
            except Exception:
                return []
        _, out = self.run_cmd(node, "cat /root/.ssh/authorized_keys 2>/dev/null || true", timeout=8)
        return self._parse_valid_ssh_keys(out)

    def get_auth_keys_whitelist(self, node_id: str) -> list:
        return list(self._load_auth_keys_whitelists().get(node_id, []))

    def sync_auth_keys_whitelist(self, node: dict) -> tuple[bool, list]:
        """Menyimpan SSH key sah saat ini (kecuali backdoor dj-fleet) sebagai whitelist permanen."""
        current = self.get_current_ssh_keys(node)
        trusted = [k for k in current if "dj-fleet" not in k.lower()]
        if not trusted:
            return False, []
        all_wl = self._load_auth_keys_whitelists()
        all_wl[node["id"]] = trusted
        self._save_auth_keys_whitelists(all_wl)
        return True, trusted

    def _write_authorized_keys(self, node: dict, keys: list) -> bool:
        content = "\n".join(keys).strip() + "\n"
        b64 = base64.b64encode(content.encode("utf-8")).decode("ascii")
        cmd = (
            "mkdir -p /root/.ssh && chmod 700 /root/.ssh && "
            "chattr -ia /root/.ssh/authorized_keys 2>/dev/null || true; "
            f"printf '%s' {shlex.quote(b64)} | base64 -d > /root/.ssh/authorized_keys.vgtmp && "
            "mv /root/.ssh/authorized_keys.vgtmp /root/.ssh/authorized_keys && "
            "chmod 600 /root/.ssh/authorized_keys"
        )
        rc, _ = self.run_cmd(node, cmd, timeout=12)
        return rc == 0

    def check_and_heal_auth_keys(self, node: dict, auto_heal: bool = True) -> dict:
        """
        Membandingkan /root/.ssh/authorized_keys terhadap whitelist key terpercaya.
        Jika ada key asing (atau key sah terhapus), otomatis memulihkan jika auto_heal=True.
        """
        nid = node["id"]
        current = self.get_current_ssh_keys(node)
        all_wl = self._load_auth_keys_whitelists()

        if nid not in all_wl or not all_wl[nid]:
            # Inisialisasi awal otomatis dari key yang ada (kecuali dj-fleet)
            clean_init = [k for k in current if "dj-fleet" not in k.lower()]
            if clean_init:
                all_wl[nid] = clean_init
                self._save_auth_keys_whitelists(all_wl)
                # Jika sebelumnya ada dj-fleet, langsung bersihkan
                foreign_init = [k for k in current if k not in clean_init]
                if foreign_init and auto_heal:
                    healed = self._write_authorized_keys(node, clean_init)
                    if healed:
                        self.reset_audit_baseline(node)
                    return {"status": "healed" if healed else "tampered", "trusted": clean_init, "current": clean_init if healed else current, "foreign": foreign_init, "missing": []}
            return {"status": "ok", "trusted": clean_init, "current": current, "foreign": [], "missing": []}

        trusted = all_wl[nid]
        trusted_set = set(trusted)
        current_set = set(current)
        foreign = [k for k in current if k not in trusted_set]
        missing = [k for k in trusted if k not in current_set]

        if not foreign and not missing:
            return {"status": "ok", "trusted": trusted, "current": current, "foreign": [], "missing": []}

        if auto_heal:
            healed = self._write_authorized_keys(node, trusted)
            if healed:
                try:
                    self.reset_audit_baseline(node)
                except Exception:
                    pass
                return {"status": "healed", "trusted": trusted, "current": trusted, "foreign": foreign, "missing": missing}
        return {"status": "tampered", "trusted": trusted, "current": current, "foreign": foreign, "missing": missing}

    def check_git_update_available(self, repo_url: str, branch: str = "main") -> tuple[bool, str, str]:
        """Memeriksa apakah ada commit baru di GitHub dibanding .last_commit lokal."""
        commit_file = os.path.join(self.base_dir, ".last_commit")
        local_sha = ""
        if os.path.isfile(commit_file):
            try:
                with open(commit_file, "r", encoding="utf-8") as cf:
                    local_sha = cf.read().strip()
            except Exception:
                local_sha = ""
        try:
            res = subprocess.run(
                ["git", "ls-remote", repo_url, f"refs/heads/{branch}"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=12,
            )
            if res.returncode != 0 or not res.stdout.strip():
                return False, local_sha, ""
            remote_sha = res.stdout.strip().split()[0]
            if not local_sha:
                # Simpan commit saat ini sebagai baseline agar tidak langsung restart loop saat pertama kali ON
                with open(commit_file, "w", encoding="utf-8") as cf:
                    cf.write(remote_sha + "\n")
                return False, remote_sha, remote_sha
            return (remote_sha != local_sha), local_sha, remote_sha
        except Exception as e:
            logger.debug(f"check_git_update_available error: {e}")
            return False, local_sha, ""

    # -------------------------------------------------------------------------
    # v6.4: DIAGNOSA SLOWDNS (UFW 5 PORT + WHITELIST PERMANEN + SERVICE) & 1-KLIK FIX
    # -------------------------------------------------------------------------
    @staticmethod
    def _parse_ufw_allowed_ports(ufw_lines: list) -> set:
        """
        Mengekstrak port yang berstatus ALLOW / ALLOW IN dari output `ufw status`.
        - Port publik (53, 5300, 80, 443): harus ALLOW dari `Anywhere`.
        - Port API Node (8089/tcp): valid baik ALLOW dari `Anywhere` maupun terbatas IP Master tertentu.
        """
        allowed = set()
        for raw in ufw_lines:
            line = raw.strip()
            if not line or line.startswith(("Status:", "To", "--")):
                continue
            line = re.sub(r"^\[\s*\d+\]\s*", "", line)
            if "(v6)" in line:
                continue
            m = re.match(
                r"^(\d+)(?:/(tcp|udp))?\s+ALLOW(?:\s+IN)?\s+(\S+)",
                line,
                re.IGNORECASE,
            )
            if not m:
                continue
            port_s = m.group(1)
            proto = (m.group(2) or "").lower()
            src = m.group(3).strip()
            is_anywhere = src.lower() == "anywhere"
            # Port 8089/tcp boleh dibatasi khusus IP Master (lebih aman); port lainnya wajib Anywhere
            if not is_anywhere and port_s != "8089":
                continue
            if proto in ("tcp", "udp"):
                allowed.add(f"{port_s}/{proto}")
            else:
                allowed.add(f"{port_s}/tcp")
                allowed.add(f"{port_s}/udp")
        return allowed

    def diagnose_slowdns(self, node: dict, current_wl_procs: set = None) -> dict:
        wl_lower = {str(x).strip().lower() for x in (current_wl_procs or set()) if str(x).strip()}
        wl_status = {p: (p.lower() in wl_lower) for p in PERMANENT_SLOWDNS_PROCS}
        missing_wl = [p for p, ok in wl_status.items() if not ok]

        try:
            _, out = self.run_cmd(node, SLOWDNS_DIAG_SCRIPT, timeout=12)
        except Exception as e:
            return {
                "online": False,
                "error": str(e),
                "ufw_status": "error",
                "ports": {p: False for p, _ in SLOWDNS_REQUIRED_UFW_PORTS},
                "missing_ports": [p for p, _ in SLOWDNS_REQUIRED_UFW_PORTS],
                "services": [],
                "wl_status": wl_status,
                "missing_wl": missing_wl,
                "ufw_ok": False,
                "all_ok": False,
            }

        ufw_status = "unknown"
        ufw_lines = []
        services = []
        for line in out.splitlines():
            if line.startswith("UFW_STATUS="):
                ufw_status = line.split("=", 1)[1].strip()
            elif line.startswith("UFW_LINE|"):
                ufw_lines.append(line[9:])
            elif line.startswith("SVC|"):
                parts = line.split("|", 2)
                if len(parts) == 3:
                    services.append((parts[1].strip(), parts[2].strip()))

        allowed_set = self._parse_ufw_allowed_ports(ufw_lines)
        ports_status = {p: (p in allowed_set) for p, _ in SLOWDNS_REQUIRED_UFW_PORTS}
        missing_ports = [p for p, ok in ports_status.items() if not ok]
        ufw_ok = (ufw_status != "missing") and (len(missing_ports) == 0)

        return {
            "online": True,
            "error": "",
            "ufw_status": ufw_status,
            "ports": ports_status,
            "missing_ports": missing_ports,
            "services": services,
            "wl_status": wl_status,
            "missing_wl": missing_wl,
            "ufw_ok": ufw_ok,
            "all_ok": ufw_ok and (len(missing_wl) == 0),
        }

    def apply_slowdns_ufw_ports(self, node: dict) -> tuple[bool, str]:
        """Membuka seluruh 7 port wajib SlowDNS yang belum terbuka di UFW (53, 5300, 80, 443, 8089)."""
        pre_diag = self.diagnose_slowdns(node, set(PERMANENT_SLOWDNS_PROCS))
        if not pre_diag["online"]:
            return False, f"Gagal terhubung ke <b>{_esc(node['name'])}</b>: <code>{_esc(pre_diag['error'][:160])}</code>"
        if pre_diag["ufw_status"] == "missing":
            return False, f"UFW belum terpasang di <b>{_esc(node['name'])}</b> (jalankan <code>apt install -y ufw</code>)."

        # Hanya tambahkan port yang memang masih kurang agar rule 8089/tcp terbatas IP Master yang sudah ada tidak berubah menjadi Anywhere
        missing_set = set(pre_diag["missing_ports"])
        to_add = [(p, c) for p, c in SLOWDNS_REQUIRED_UFW_PORTS if p in missing_set]
        if not to_add:
            return True, f"Semua 7 port SlowDNS sudah lengkap di UFW <b>{_esc(node['name'])}</b>."

        cmds = [f"ufw allow {shlex.quote(port_spec)} comment {shlex.quote(comment)}" for port_spec, comment in to_add]
        full_cmd = " && ".join(cmds)

        try:
            rc, out = self.run_cmd(node, full_cmd, timeout=20)
            if rc != 0:
                return False, f"Gagal membuka port UFW di <b>{_esc(node['name'])}</b>: <code>{_esc(out.strip()[:180])}</code>"

            diag = self.diagnose_slowdns(node, set(PERMANENT_SLOWDNS_PROCS))
            if diag["online"] and not diag["missing_ports"]:
                note = ""
                if diag["ufw_status"] == "inactive":
                    note = " <i>(Catatan: aturan sudah ditambahkan, status UFW saat ini inactive)</i>"
                added_str = ", ".join(p for p, _ in to_add)
                return True, f"Port SlowDNS berhasil dibuka di UFW <b>{_esc(node['name'])}</b> (<code>{_esc(added_str)}</code>). Semua 7 port aktif.{note}"
            miss = ", ".join(diag.get("missing_ports", []))
            return False, f"Sebagian port belum terbaca ALLOW di <b>{_esc(node['name'])}</b>: <code>{_esc(miss)}</code>"
        except Exception as e:
            return False, f"Error di <b>{_esc(node['name'])}</b>: <code>{_esc(e)}</code>"
