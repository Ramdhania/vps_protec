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


def proc_matches_whitelist(proc_name: str, whitelist_procs: set) -> bool:
    """Cocokkan nama proses dengan whitelist (simetris untuk pemotongan 15-char Linux /proc/pid/comm)."""
    if not proc_name or not whitelist_procs:
        return False
    p = proc_name.strip().lower()
    if not p or p == "unknown":
        return False
    for raw in whitelist_procs:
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
    grep -vi 'dj-fleet' /root/.ssh/authorized_keys > /root/.ssh/authorized_keys.tmp && mv /root/.ssh/authorized_keys.tmp /root/.ssh/authorized_keys
    chmod 600 /root/.ssh/authorized_keys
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
        self._lock = threading.Lock()
        self._remote_nodes = self.vault.load()
        self._active_node_id = "local"
        self._cwds = {"local": os.path.expanduser("~")}
        self._f2b_last_lines = {}
        self._tat_last_tasks = {}

    def _local_node(self) -> dict:
        return {
            "id": "local",
            "name": f"Local ({socket.gethostname()[:16]})",
            "type": "local",
            "host": "127.0.0.1",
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

            return {
                "online": True,
                "installed": installed,
                "is_active": is_active,
                "is_masked": is_masked,
                "active_str": active_str,
                "enabled_str": enabled_str,
                "pids": pids,
                "artifacts": artifacts,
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
                "last_task": "-",
                "badge": "⚪ Offline",
                "status_text": f"⚪ Gagal cek ({e})",
            }

    def kill_and_mask_tat(self, node: dict) -> tuple[bool, str]:
        try:
            _, out = self.run_cmd(node, TAT_KILL_MASK_SCRIPT, timeout=12)
            st = self.get_tat_status(node)
            if not st["is_active"] and st["is_masked"]:
                return True, f"<code>tat_agent</code> berhasil <b>dimatikan, dinonaktifkan, & di-mask</b> di <b>{_esc(node['name'])}</b>."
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
                subprocess.Popen(["reboot"])
                return True, "Perintah reboot dikirim ke server lokal."
            self.run_cmd(node, "nohup sh -c 'sleep 1 && reboot' >/dev/null 2>&1 &", timeout=8)
            return True, f"Perintah reboot dikirim ke <b>{_esc(node['name'])}</b>."
        except Exception as e:
            return False, _esc(e)

    def install_ssh_alert_hook(self, node: dict, bot_token: str, admin_chat_id: int) -> tuple[bool, str]:
        if node["type"] == "local":
            return True, "Hook SSH Alert lokal sudah terpasang via install.sh."

        safe_label = re.sub(r"[^A-Za-z0-9 ._\-()]", "", node["name"]).strip() or "Remote-VPS"
        hook_lines = [
            "#!/bin/bash",
            'if [ -n "$SSH_CLIENT" ] && command -v curl >/dev/null 2>&1; then',
            '    IP=$(echo "$SSH_CLIENT" | awk \'{print $1}\')',
            "    HOST=$(hostname)",
            "    USER_LOGIN=$(whoami)",
            '    TIME_NOW=$(date "+%Y-%m-%d %H:%M:%S")',
            '    MSG="🔐 <b>LOGIN SSH TERDETEKSI</b>',
            "<code>━━━━━━━━━━━━━━━━━━━━</code>",
            f"• <b>Server:</b> <code>{_esc(safe_label)}</code> (<code>${{HOST}}</code>)",
            "• <b>User:</b> <code>${USER_LOGIN}</code>",
            "• <b>IP:</b> <code>${IP}</code>",
            '• <b>Waktu:</b> <code>${TIME_NOW}</code>"',
            f'    curl -s --max-time 5 -X POST "https://api.telegram.org/bot{bot_token}/sendMessage" \\',
            f'        -d chat_id="{admin_chat_id}" \\',
            '        --data-urlencode "text=${MSG}" \\',
            '        -d parse_mode="HTML" > /dev/null 2>&1 &',
            "fi",
        ]
        hook_script = "\n".join(hook_lines)
        cmd = (
            "mkdir -p /etc/profile.d && "
            "cat <<'SSHHOOKEOF' > /etc/profile.d/ssh-alert.sh\n"
            + hook_script
            + "\nSSHHOOKEOF\nchmod 755 /etc/profile.d/ssh-alert.sh"
        )
        try:
            rc, out = self.run_cmd(node, cmd, timeout=12)
            if rc == 0:
                return True, f"Notifikasi Login SSH berhasil dipasang di <b>{_esc(node['name'])}</b>."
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
                        snap[key] = {
                            "hash": hashlib.sha256(data.encode("utf-8", errors="ignore")).hexdigest(),
                            "lines": len([l for l in data.splitlines() if l.strip() and not l.strip().startswith("#")]),
                        }
                    except Exception:
                        snap[key] = {"hash": "ERROR", "lines": 0}
                else:
                    snap[key] = {"hash": "MISSING", "lines": 0}

            res = subprocess.run(["crontab", "-l"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            cron_text = res.stdout if res.returncode == 0 else ""
            snap["root_crontab"] = {
                "hash": hashlib.sha256(cron_text.encode("utf-8", errors="ignore")).hexdigest(),
                "lines": len([l for l in cron_text.splitlines() if l.strip() and not l.strip().startswith("#")]),
            }
            return snap

        _, out = self.run_cmd(node, REMOTE_AUDIT_SCRIPT, timeout=10)
        snap = {}
        for line in out.splitlines():
            if "=" in line and "|" in line:
                k, val = line.split("=", 1)
                h, c = val.split("|", 1)
                snap[k.strip()] = {"hash": h.strip(), "lines": _safe_int(c.strip(), 0)}
        return snap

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
        for k, cur_val in current.items():
            base_val = baseline.get(k)
            if not base_val or base_val.get("hash") != cur_val.get("hash"):
                changes.append((k, base_val.get("lines", 0) if base_val else 0, cur_val.get("lines", 0)))
        return changes, current

    def reset_audit_baseline(self, node: dict):
        all_base = self._load_all_audit_baselines()
        all_base[node["id"]] = self.collect_audit_snapshot(node)
        self._save_all_audit_baselines(all_base)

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
