#!/usr/bin/env python3
"""
VPS Guard Telegram Bot v5 — Multi-VPS & Anti-TAT Guard Edition
- Modern Dashboard UI with Visual Progress Bars & In-Place Navigation
- Real-Time Tencent TAT Agent Guard (Live Status, 1-Click Kill/Mask, Auto-Detect & Auto-Block Intrusion)
- Smart IP Connection Inspector (Owner / Function + Safety Status + Vital IP Protection)
- Active SSH User Manager with Instant Kick (Force Re-Login)
- Built-in Self-Update Command (`/update` & `vps-guard-update`)
- Telegram Slash Command Auto-Complete Menu (`set_my_commands`)
- Multi-VPS Management (Local + Remote SSH Key/Password + Fernet Encrypted Vault)
- Strict Auto-Lock VPS Terminal (1 Custom PBKDF2-SHA256 Bot Password, NOT VPS Password)
"""

from __future__ import annotations

import os
import io
import re
import json
import zipfile
import sys
import hmac
import time
import shlex
import socket
import getpass
import hashlib
import secrets
import logging
import traceback
import functools
import urllib.request
import urllib.parse
import ipaddress
import threading
import subprocess
from datetime import datetime

BOT_VERSION = "v6.5.1"

# =============================================================================
# ENV LOADER & PBKDF2 PASSWORD HASHING (Tanpa dependency pihak ketiga)
# =============================================================================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ENV_PATH = os.path.join(BASE_DIR, ".env")


def load_env(filepath=ENV_PATH):
    if not os.path.exists(filepath):
        return
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            os.environ.setdefault(key, val)


def hash_terminal_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), 200_000)
    return f"pbkdf2_sha256${salt}${dk.hex()}"


def verify_terminal_password(candidate: str, stored_hash: str, stored_plain: str) -> bool:
    if stored_hash:
        parts = stored_hash.split("$")
        if len(parts) == 3 and parts[0] == "pbkdf2_sha256":
            _, salt_hex, expected_hex = parts
            try:
                dk = hashlib.pbkdf2_hmac(
                    "sha256",
                    candidate.encode("utf-8"),
                    bytes.fromhex(salt_hex),
                    200_000,
                )
                return hmac.compare_digest(dk.hex(), expected_hex)
            except Exception:
                return False
        sha_hex = hashlib.sha256(candidate.encode("utf-8")).hexdigest()
        return hmac.compare_digest(sha_hex, stored_hash)
    if stored_plain:
        return hmac.compare_digest(candidate, stored_plain)
    return False


def update_env_key(key: str, value: str, filepath=ENV_PATH):
    lines = []
    found = False
    if os.path.exists(filepath):
        with open(filepath, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip().startswith(f"{key}="):
                    lines.append(f"{key}={value}\n")
                    found = True
                else:
                    lines.append(line)
    if not found:
        if lines and not lines[-1].endswith("\n"):
            lines.append("\n")
        lines.append(f"{key}={value}\n")
    with open(filepath, "w", encoding="utf-8") as f:
        f.writelines(lines)
    try:
        os.chmod(filepath, 0o600)
    except OSError:
        pass


def cli_set_terminal_password():
    print("=== Atur Password Bot Terminal VPS ===")
    print("Password ini KHUSUS untuk akses terminal di bot Telegram (BUKAN password VPS).")
    print("Berlaku sebagai 1 kunci utama untuk semua VPS (otomatis mengunci saat pindah VPS / keluar terminal).")
    while True:
        pw1 = getpass.getpass("Masukkan password bot baru (minimal 6 karakter): ").strip()
        if len(pw1) < 6:
            print("❌ Terlalu pendek. Minimal 6 karakter.")
            continue
        pw2 = getpass.getpass("Ulangi password bot baru: ").strip()
        if pw1 != pw2:
            print("❌ Password tidak cocok. Coba lagi.")
            continue
        hashed = hash_terminal_password(pw1)
        update_env_key("TERMINAL_PASSWORD_HASH", hashed)
        update_env_key("TERMINAL_PASSWORD", "")
        print("✅ Password bot terminal berhasil disimpan (PBKDF2-SHA256) di .env.")
        print("Restart bot agar berlaku: sudo systemctl restart vps-guard")
        return


if "--set-term-pass" in sys.argv:
    cli_set_terminal_password()
    sys.exit(0)

if "--hash-pass" in sys.argv:
    raw = sys.stdin.read().strip()
    if not raw:
        sys.exit(1)
    print(hash_terminal_password(raw))
    sys.exit(0)


def cli_restore_backup(backup_path: str):
    from cryptography.fernet import Fernet
    if not os.path.isfile(backup_path):
        print(f"[ERROR] File backup tidak ditemukan: {backup_path}")
        sys.exit(1)
    print("=== Restore Backup Terenkripsi VPS Guard ===")
    key_str = getpass.getpass("Masukkan Recovery Key backup: ").strip()
    if not key_str:
        print("❌ Recovery Key kosong.")
        sys.exit(1)
    try:
        with open(backup_path, "rb") as bf:
            enc_bytes = bf.read()
        raw_zip = Fernet(key_str.encode("ascii")).decrypt(enc_bytes)
    except Exception as e:
        print(f"❌ Gagal dekripsi backup (Recovery Key salah atau file rusak): {e}")
        sys.exit(1)

    allowed_files = {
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
        "ufw_rules_local.txt",
        "manifest.json",
    }
    sensitive_files = {".env", ".vault.key", "vps_nodes.enc"}
    restored = []
    with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zf:
        for member in zf.namelist():
            norm = os.path.normpath(member)
            if norm.startswith("..") or os.path.isabs(norm) or norm not in allowed_files:
                continue
            dest = os.path.join(BASE_DIR, norm)
            with zf.open(member, "r") as src, open(dest, "wb") as dst:
                dst.write(src.read())
            if norm in sensitive_files:
                try:
                    os.chmod(dest, 0o600)
                except OSError:
                    pass
            restored.append(norm)
    print(f"✅ Berhasil restore {len(restored)} file ke {BASE_DIR}: {', '.join(restored)}")
    print("Jalankan: sudo systemctl restart vps-guard")


if "--restore" in sys.argv:
    idx = sys.argv.index("--restore")
    if idx + 1 >= len(sys.argv):
        print("Gunakan: sudo /opt/vps-guard/venv/bin/python /opt/vps-guard/vps_guard.py --restore /path/file.vgbackup")
        sys.exit(1)
    cli_restore_backup(sys.argv[idx + 1])
    sys.exit(0)

import psutil
import telebot
from telebot import types

from ui_helpers import (
    esc,
    progress_bar,
    format_card,
    QUICK_TERM_COMMANDS,
    build_dashboard_keyboard,
    build_back_refresh_keyboard,
    build_tat_keyboard,
    build_terminal_keyboard,
    build_vps_list_keyboard,
    build_vps_manage_keyboard,
    build_vps_detail_keyboard,
    build_whitelist_keyboard,
    build_whitelist_delete_keyboard,
    build_security_hub_keyboard,
    build_auth_keys_keyboard,
    build_panic_keyboard,
    build_patch_keyboard,
    build_backup_keyboard,
    build_update_keyboard,
    build_slowdns_diag_keyboard,
)
from vps_manager import MultiVPSManager, inspect_tat_log_line, KNOWN_ATTACKER_IPS, PERMANENT_SLOWDNS_PROCS, SLOWDNS_REQUIRED_UFW_PORTS, proc_matches_whitelist, is_known_miner_proc, is_protected_system_proc

load_env(ENV_PATH)


def _env_int(key: str, default: int) -> int:
    raw = os.getenv(key, "").strip()
    if not raw:
        return default
    try:
        return int(float(raw))
    except (ValueError, TypeError):
        return default


def _env_float(key: str, default: float) -> float:
    raw = os.getenv(key, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except (ValueError, TypeError):
        return default


def _send_raw_telegram_alert(text: str):
    """Fallback pengiriman darurat via urllib (plain text) jika bot/HTML sedang error/crash."""
    tok = os.getenv("BOT_TOKEN", "").strip()
    cid = os.getenv("ADMIN_CHAT_ID", "").strip()
    if not tok or not cid:
        return
    try:
        payload = urllib.parse.urlencode({"chat_id": cid, "text": text[:4000]}).encode("utf-8")
        req = urllib.request.Request(f"https://api.telegram.org/bot{tok}/sendMessage", data=payload)
        urllib.request.urlopen(req, timeout=8)
    except Exception:
        pass


# =============================================================================
# KONFIGURASI
# =============================================================================
BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
ADMIN_CHAT_ID_RAW = os.getenv("ADMIN_CHAT_ID", "0").strip()

if not BOT_TOKEN or not ADMIN_CHAT_ID_RAW.lstrip("-").isdigit() or int(ADMIN_CHAT_ID_RAW) == 0:
    print("[ERROR] BOT_TOKEN atau ADMIN_CHAT_ID belum diatur di file .env!")
    sys.exit(1)

ADMIN_CHAT_ID = int(ADMIN_CHAT_ID_RAW)

CPU_THRESHOLD = _env_float("CPU_THRESHOLD", 85.0)
CONN_THRESHOLD = _env_int("CONN_THRESHOLD", 100)
BW_THRESHOLD_MBPS = _env_float("BW_THRESHOLD_MBPS", 150.0)
AUTO_BAN_DDOS = os.getenv("AUTO_BAN_DDOS", "false").lower() == "true"
AUTO_BLOCK_TAT = os.getenv("AUTO_BLOCK_TAT", "true").lower() == "true"
AUTO_HEAL_WATCHDOG = os.getenv("AUTO_HEAL_WATCHDOG", "true").lower() == "true"
AUTO_HARDEN_SSH_KEYONLY = os.getenv("AUTO_HARDEN_SSH_KEYONLY", "false").lower() == "true"
AUTO_HEAL_AUTH_KEYS = os.getenv("AUTO_HEAL_AUTH_KEYS", "true").lower() == "true"
AUTO_KILL_MINER = os.getenv("AUTO_KILL_MINER", "true").lower() == "true"
AUTO_KILL_HIGH_CPU = os.getenv("AUTO_KILL_HIGH_CPU", "true").lower() == "true"
AUTO_KILL_CPU_THRESHOLD = _env_float("AUTO_KILL_CPU_THRESHOLD", 95.0)
SECURITY_GUARD_INTERVAL = max(60, _env_int("SECURITY_GUARD_INTERVAL", 300))
ALERT_COOLDOWN = max(10, _env_int("ALERT_COOLDOWN", 300))
DAILY_REPORT_HOUR = _env_int("DAILY_REPORT_HOUR", 8) % 24
REMOTE_POLL_INTERVAL = max(10, _env_int("REMOTE_POLL_INTERVAL", 30))

REPO_URL = os.getenv("REPO_URL", "https://github.com/Ramdhania/vps_protec.git").strip()
REPO_BRANCH = os.getenv("REPO_BRANCH", "main").strip() or "main"
AUTO_UPDATE_BOT = os.getenv("AUTO_UPDATE_BOT", "false").lower() == "true"
AUTO_UPDATE_INTERVAL_HOURS = max(1, _env_int("AUTO_UPDATE_INTERVAL_HOURS", 24))

# Auto-Backup: jadwal HANYA bisa diset saat ON; jika ON tapi interval=0 -> otomatis dianggap OFF
AUTO_BACKUP_ENABLED = os.getenv("AUTO_BACKUP_ENABLED", "false").lower() == "true"
AUTO_BACKUP_INTERVAL_SEC = max(0, _env_int("AUTO_BACKUP_INTERVAL_SEC", 0))
AUTO_BACKUP_LABEL = os.getenv("AUTO_BACKUP_LABEL", "").strip()
if AUTO_BACKUP_ENABLED and AUTO_BACKUP_INTERVAL_SEC <= 0:
    AUTO_BACKUP_ENABLED = False
    AUTO_BACKUP_LABEL = ""
BACKUP_STATE_FILE = os.path.join(BASE_DIR, "backup_state.json")

TERMINAL_PASSWORD_HASH = os.getenv("TERMINAL_PASSWORD_HASH", "").strip()
TERMINAL_PASSWORD = os.getenv("TERMINAL_PASSWORD", "").strip()
TERMINAL_SESSION_TIMEOUT = max(60, _env_int("TERMINAL_SESSION_TIMEOUT", 600))
TERMINAL_MAX_FAILS = max(1, _env_int("TERMINAL_MAX_FAILS", 3))
TERMINAL_LOCKOUT_SEC = max(60, _env_int("TERMINAL_LOCKOUT_SEC", 600))
TERMINAL_CMD_TIMEOUT = max(5, _env_int("TERMINAL_CMD_TIMEOUT", 30))

INTERACTIVE_BLOCKED_CMDS = {"nano", "vim", "vi", "htop", "top", "less", "more", "tmux", "screen", "mc"}

MONITORED_SERVICES = [
    s.strip() for s in os.getenv("MONITORED_SERVICES", "ssh,ufw,fail2ban").split(",") if s.strip()
]

MINING_PORTS = {
    int(p.strip()) for p in os.getenv(
        "MINING_PORTS", "3333,3334,4444,14433,14444,14445,45560,45700"
    ).split(",") if p.strip().isdigit()
}

DEFAULT_WHITELIST_PROCS = [
    s.strip() for s in os.getenv(
        "WHITELIST_PROCS",
        "dns-vless-serve,dns-vless-hc-bi,dns-vless-1ft-b,dns-vless-bot,xray,v2ray,sing-box,dnstt-server,nginx,haproxy,dropbear",
    ).split(",") if s.strip()
]

DEFAULT_WHITELIST_PORTS = [
    int(p.strip()) for p in os.getenv(
        "WHITELIST_PORTS",
        "8888,7777,9999,5555",
    ).split(",") if p.strip().isdigit()
]

DEFAULT_WHITELIST_IPS = [
    ip.strip() for ip in os.getenv("WHITELIST_IPS", "").split(",") if ip.strip()
]

WHITELIST_FILE = os.path.join(BASE_DIR, "whitelist.json")

FAIL2BAN_LOG = os.getenv("FAIL2BAN_LOG", "/var/log/fail2ban.log")
TAT_LOG_FILE = os.getenv("TAT_LOG_FILE", "/usr/local/qcloud/tat_agent/log/tat_agent.log")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("vps_guard")

bot = telebot.TeleBot(BOT_TOKEN, parse_mode="HTML", num_threads=4)
manager = MultiVPSManager(BASE_DIR, MONITORED_SERVICES, FAIL2BAN_LOG)

# =============================================================================
# STATE GLOBAL
# =============================================================================
state_lock = threading.Lock()
last_cpu_alert = {}
last_bw_alert = {}
last_ddos_alert = {}
last_miner_port_alert = {}
last_tat_alert = {}
last_watchdog_alert = {}
last_stealth_alert = {}
last_port_alert = {}
last_stranger_alert = {}
node_health_state = {}  # nid -> {"fails": int, "down": bool, "down_since": float}
prev_remote_net = {}    # nid -> (timestamp, rx_bytes, tx_bytes)
high_cpu_proc_streaks = {}  # (nid, pid) -> consecutive count >= AUTO_KILL_CPU_THRESHOLD
last_sec_guard_run = {}     # nid -> timestamp
last_autokill_alert = {}    # key -> timestamp
last_error_alert = {}       # sig -> timestamp
last_auto_update_check = time.time()
ban_history_timestamps = []
tat_status_cache = {}  # node_id -> (timestamp, status_dict)

_now_boot = datetime.now()
last_daily_report_date = _now_boot.strftime("%Y-%m-%d") if _now_boot.hour >= DAILY_REPORT_HOUR else ""

term_state = {
    "awaiting_pw": False,
    "mode_active": False,
    "unlocked_until": 0.0,
    "node_id": None,
    "fail_count": 0,
    "locked_until": 0.0,
}

add_vps_wizard = {
    "step": None,
    "data": {},
}

wl_wizard = {
    "kind": None,  # proc | port | ip
}

rename_vps_wizard = {
    "node_id": None,
}

backup_wizard = {
    "awaiting_interval": False,
}

whitelist_data = {
    "procs": [],
    "ports": [],
    "ips": [],
}


def load_whitelist() -> dict:
    with state_lock:
        loaded = False
        if os.path.exists(WHITELIST_FILE):
            try:
                with open(WHITELIST_FILE, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                whitelist_data["procs"] = sorted({str(x).strip() for x in raw.get("procs", []) if str(x).strip()})
                whitelist_data["ports"] = sorted({int(x) for x in raw.get("ports", []) if str(x).isdigit()})
                whitelist_data["ips"] = sorted({str(x).strip() for x in raw.get("ips", []) if str(x).strip()})
                loaded = True
            except Exception as e:
                logger.error(f"Gagal membaca whitelist.json: {e}")

        if not loaded:
            whitelist_data["procs"] = sorted(set(DEFAULT_WHITELIST_PROCS) | set(PERMANENT_SLOWDNS_PROCS))
            whitelist_data["ports"] = sorted(set(DEFAULT_WHITELIST_PORTS))
            whitelist_data["ips"] = sorted(set(DEFAULT_WHITELIST_IPS))
            _save_whitelist_unlocked()
            return {k: list(v) for k, v in whitelist_data.items()}

        # Pastikan seluruh proses SlowDNS permanen selalu ada di whitelist.json (otomatis saat upgrade!)
        cur_lower = {p.lower() for p in whitelist_data["procs"]}
        missing_perm = [p for p in PERMANENT_SLOWDNS_PROCS if p.lower() not in cur_lower]
        if missing_perm:
            whitelist_data["procs"] = sorted(set(whitelist_data["procs"]) | set(PERMANENT_SLOWDNS_PROCS))
            _save_whitelist_unlocked()
        return {k: list(v) for k, v in whitelist_data.items()}


def ensure_slowdns_whitelist() -> tuple[bool, list]:
    """Memastikan seluruh proses SlowDNS permanen tersimpan rapi di whitelist.json."""
    with state_lock:
        cur_lower = {p.lower() for p in whitelist_data["procs"]}
        added = [p for p in PERMANENT_SLOWDNS_PROCS if p.lower() not in cur_lower]
        if added:
            whitelist_data["procs"] = sorted(set(whitelist_data["procs"]) | set(PERMANENT_SLOWDNS_PROCS))
        _save_whitelist_unlocked()
        return True, added


def _save_whitelist_unlocked():
    try:
        with open(WHITELIST_FILE, "w", encoding="utf-8") as f:
            json.dump(whitelist_data, f, indent=2)
    except Exception as e:
        logger.error(f"Gagal menyimpan whitelist.json: {e}")


def get_whitelist_sets() -> tuple[set, set, set]:
    with state_lock:
        return set(whitelist_data["procs"]) | set(PERMANENT_SLOWDNS_PROCS), set(whitelist_data["ports"]), set(whitelist_data["ips"])


def get_whitelist_snapshot() -> dict:
    with state_lock:
        return {
            "procs": list(whitelist_data["procs"]),
            "ports": list(whitelist_data["ports"]),
            "ips": list(whitelist_data["ips"]),
            "permanent_procs": list(PERMANENT_SLOWDNS_PROCS),
        }


def add_whitelist_item(kind: str, raw_val: str) -> tuple[bool, str]:
    val = raw_val.strip()
    if not val:
        return False, "Nilai tidak boleh kosong."
    with state_lock:
        if kind == "proc":
            clean = re.sub(r"[^A-Za-z0-9._\-+]", "", val)[:32]
            if not clean:
                return False, "Nama proses tidak valid."
            if is_known_miner_proc(clean):
                return False, f"Proses <code>{esc(clean)}</code> dikenal sebagai crypto miner sehingga tidak bisa di-whitelist."
            if clean not in whitelist_data["procs"]:
                whitelist_data["procs"] = sorted(set(whitelist_data["procs"]) | {clean})
                _save_whitelist_unlocked()
            return True, f"Proses <code>{esc(clean)}</code> ditambahkan ke Whitelist (tidak akan memicu alert mining/CPU palsu)."
        if kind == "port":
            if not val.isdigit() or not (1 <= int(val) <= 65535):
                return False, "Port tidak valid (masukkan angka 1–65535)."
            p = int(val)
            if p not in whitelist_data["ports"]:
                whitelist_data["ports"] = sorted(set(whitelist_data["ports"]) | {p})
                _save_whitelist_unlocked()
            return True, f"Port <code>{p}</code> ditambahkan ke Whitelist (dikecualikan dari deteksi pool mining)."
        if kind == "ip":
            valid_ip = _extract_valid_ip(val)
            if not valid_ip:
                return False, "Format IP tidak valid."
            if valid_ip not in whitelist_data["ips"]:
                whitelist_data["ips"] = sorted(set(whitelist_data["ips"]) | {valid_ip})
                _save_whitelist_unlocked()
            return True, f"IP <code>{esc(valid_ip)}</code> ditambahkan ke Whitelist (dikecualikan dari alert flood/mining)."
    return False, "Tipe whitelist tidak dikenal."


def remove_whitelist_item(kind: str, idx: int) -> tuple[bool, str]:
    key_map = {"proc": "procs", "port": "ports", "ip": "ips"}
    k = key_map.get(kind)
    if not k:
        return False, "Tipe tidak valid."
    perm_lower = {p.lower() for p in PERMANENT_SLOWDNS_PROCS}
    with state_lock:
        arr = whitelist_data[k]
        if idx < 0 or idx >= len(arr):
            return False, "Item sudah dihapus atau tidak ditemukan."
        if k == "procs" and str(arr[idx]).strip().lower() in perm_lower:
            return False, f"🔒 Proses <code>{esc(arr[idx])}</code> adalah <b>Whitelist Permanen SlowDNS</b> bawaan SC sehingga tidak dapat dihapus."
        removed = arr.pop(idx)
        _save_whitelist_unlocked()
        return True, f"Item <code>{esc(removed)}</code> dihapus dari Whitelist."


# =============================================================================
# REGISTER SLASH COMMAND MENU (Muncul otomatis saat user ketik `/`)
# =============================================================================
def register_bot_commands():
    commands = [
        types.BotCommand("start", "Buka Dashboard Utama VPS Guard"),
        types.BotCommand("menu", "Tampilkan Menu Tombol Interaktif"),
        types.BotCommand("status", "Cek CPU, RAM, Disk & Uptime"),
        types.BotCommand("tat", "Cloud Agents & Proteksi TAT Agent"),
        types.BotCommand("security", "Security Hub (Siluman/Port/Watchdog/Patch)"),
        types.BotCommand("slowdns", "Diagnosa Port UFW & Whitelist SlowDNS"),
        types.BotCommand("keys", "Whitelist authorized_keys & Auto-Heal"),
        types.BotCommand("guard", "Jalankan Security-Guard Bersih Instan"),
        types.BotCommand("panic", "Panic Mode / Lockdown SSH 1-Klik"),
        types.BotCommand("backup", "Backup Terenkripsi Konfigurasi Bot"),
        types.BotCommand("top", "Top 5 Proses CPU (Deteksi Miner)"),
        types.BotCommand("net", "Monitor Traffic Bandwidth Real-Time"),
        types.BotCommand("conn", "Daftar Koneksi IP & Status Keamanan"),
        types.BotCommand("who", "Cek User Login SSH & Tombol Kick"),
        types.BotCommand("services", "Cek Status Service Penting"),
        types.BotCommand("audit", "Audit File Sensitif (SHA-256)"),
        types.BotCommand("whitelist", "Kelola Pengecualian (Proses/Port/IP)"),
        types.BotCommand("vps", "Kelola Multi-VPS (Tambah / Pindah)"),
        types.BotCommand("term", "Buka Terminal VPS (Password Bot)"),
        types.BotCommand("lock", "Kunci Sesi Terminal Sekarang"),
        types.BotCommand("update", "Update Bot Terbaru dari GitHub"),
        types.BotCommand("reboot", "Reboot Darurat VPS"),
        types.BotCommand("ban", "Blokir IP via UFW (/ban IP)"),
        types.BotCommand("unban", "Buka Blokir IP (/unban IP)"),
        types.BotCommand("kill", "Matikan Proses (/kill PID)"),
    ]
    try:
        bot.set_my_commands(commands)
        logger.info(f"Berhasil mendaftarkan {len(commands)} menu slash command Telegram.")
    except Exception as e:
        logger.warning(f"Gagal mendaftarkan menu command Telegram: {e}")


# =============================================================================
# HELPER UTILITIES
# =============================================================================
def lock_terminal_session():
    with state_lock:
        term_state["awaiting_pw"] = False
        term_state["mode_active"] = False
        term_state["unlocked_until"] = 0.0
        term_state["node_id"] = None


def is_auto_backup_effective() -> bool:
    """Auto-Backup hanya aktif jika ON DAN jadwal interval sudah diset (> 0)."""
    return bool(AUTO_BACKUP_ENABLED and AUTO_BACKUP_INTERVAL_SEC > 0)


def enforce_auto_backup_rule():
    """Jika Auto-Backup ON tetapi jadwal belum diset (0), otomatis kembalikan ke OFF."""
    global AUTO_BACKUP_ENABLED, AUTO_BACKUP_LABEL
    if AUTO_BACKUP_ENABLED and AUTO_BACKUP_INTERVAL_SEC <= 0:
        AUTO_BACKUP_ENABLED = False
        AUTO_BACKUP_LABEL = ""
        update_env_key("AUTO_BACKUP_ENABLED", "false")
        update_env_key("AUTO_BACKUP_INTERVAL_SEC", "0")
        update_env_key("AUTO_BACKUP_LABEL", "")


def parse_backup_interval(raw_text: str) -> tuple[bool, int, str]:
    """
    Parse input jadwal backup (jam atau hari).
    Mendukung: 6j, 6 jam, 12h, 12 hours, 1d, 1 hari, 3 hari, 7 days.
    Batas aman: minimal 1 jam, maksimal 365 hari.
    """
    s = raw_text.strip().lower()
    m = re.match(r"^(\d+)\s*(j|jam|h|hr|hour|hours|d|hari|day|days)$", s)
    if not m:
        return False, 0, "Format tidak dikenali. Contoh valid: <code>6 jam</code>, <code>6j</code>, <code>1 hari</code>, <code>3d</code>."
    num = int(m.group(1))
    unit = m.group(2)
    if num <= 0:
        return False, 0, "Angka harus lebih dari 0."
    if unit in ("j", "jam", "h", "hr", "hour", "hours"):
        if num > 8760:
            return False, 0, "Maksimal 8760 jam (365 hari)."
        return True, num * 3600, f"{num} Jam"
    if num > 365:
        return False, 0, "Maksimal 365 hari."
    return True, num * 86400, f"{num} Hari"


def get_last_auto_backup_ts() -> float:
    if os.path.isfile(BACKUP_STATE_FILE):
        try:
            with open(BACKUP_STATE_FILE, "r", encoding="utf-8") as f:
                return float(json.load(f).get("last_backup_ts", 0.0))
        except Exception:
            pass
    return 0.0


def set_last_auto_backup_ts(ts: float):
    try:
        with open(BACKUP_STATE_FILE, "w", encoding="utf-8") as f:
            json.dump({"last_backup_ts": float(ts)}, f, indent=2)
    except Exception as e:
        logger.error(f"Gagal menyimpan backup_state.json: {e}")


def send_encrypted_backup_now(is_auto: bool = False) -> tuple[bool, str]:
    try:
        enc_bytes, fname, rec_key = manager.create_encrypted_backup()
        bio = io.BytesIO(enc_bytes)
        bio.name = fname
        local_n = manager.get_node("local")
        tag = f"AUTO-BACKUP ({AUTO_BACKUP_LABEL})" if is_auto else "BACKUP TERENKRIPSI SIAP"
        caption = (
            f"💾 <b>[{esc(local_n['name'])}] {esc(tag)}</b>\n"
            f"🔑 <b>Recovery Key (tap untuk lihat):</b>\n"
            f'<span class="tg-spoiler"><code>{esc(rec_key)}</code></span>\n\n'
            f"<i>Restore di VPS baru:</i>\n"
            f"<code>sudo /opt/vps-guard/venv/bin/python /opt/vps-guard/vps_guard.py --restore {esc(fname)}</code>"
        )
        bot.send_document(ADMIN_CHAT_ID, bio, caption=caption)
        set_last_auto_backup_ts(time.time())
        return True, fname
    except Exception as e:
        return False, str(e)


def reset_wizards(lock_terminal: bool = True, keep_backup_pending: bool = False):
    with state_lock:
        add_vps_wizard["step"] = None
        add_vps_wizard["data"] = {}
        wl_wizard["kind"] = None
        rename_vps_wizard["node_id"] = None
        backup_wizard["awaiting_interval"] = False
        term_state["awaiting_pw"] = False
        term_state["mode_active"] = False
        if lock_terminal:
            term_state["unlocked_until"] = 0.0
            term_state["node_id"] = None
    if not keep_backup_pending:
        enforce_auto_backup_rule()


def _extract_valid_ip(candidate: str) -> str | None:
    try:
        return str(ipaddress.ip_address(candidate.strip()))
    except ValueError:
        return None


def get_cached_tat_status(node: dict, force_live: bool = False) -> dict:
    nid = node["id"]
    now = time.time()
    ttl = 3.0 if node["type"] == "local" else 15.0
    if not force_live:
        with state_lock:
            cached = tat_status_cache.get(nid)
            if cached and (now - cached[0]) < ttl:
                return cached[1]
    st = manager.get_tat_status(node)
    with state_lock:
        tat_status_cache[nid] = (now, st)
    return st


def notify_stranger(user, action_desc: str):
    uid = user.id if user else 0
    now = time.time()
    with state_lock:
        if now - last_stranger_alert.get(uid, 0) < 120:
            return
        last_stranger_alert[uid] = now
    uname = f"@{user.username}" if (user and user.username) else "(tidak ada username)"
    fname = f"{user.first_name or ''} {user.last_name or ''}".strip() if user else "Unknown"
    local_n = manager.get_node("local")
    card = format_card(
        f"🚨 [{esc(local_n['name'])}] AKSES BOT ASING",
        "Seseorang selain Admin mencoba mengakses bot",
        f"{node_label_line(local_n)}\n"
        f"• <b>User ID:</b> <code>{uid}</code>\n"
        f"• <b>Nama:</b> {esc(fname)}\n"
        f"• <b>Username:</b> <code>{esc(uname)}</code>\n"
        f"• <b>Aksi:</b> <code>{esc(action_desc[:120])}</code>",
        "Akses otomatis ditolak oleh VPS Guard.",
    )
    safe_send(card)


def is_admin_msg(message) -> bool:
    if message.chat.id == ADMIN_CHAT_ID:
        return True
    notify_stranger(message.from_user, f"Chat: {message.text or '[non-text]'}")
    return False


def is_admin_call(call) -> bool:
    if call.from_user.id == ADMIN_CHAT_ID:
        return True
    notify_stranger(call.from_user, f"Klik tombol: {call.data}")
    return False


def is_terminal_configured() -> bool:
    return bool(TERMINAL_PASSWORD_HASH or TERMINAL_PASSWORD)


def is_terminal_unlocked(expected_node_id: str | None = None) -> bool:
    with state_lock:
        if time.time() >= term_state["unlocked_until"]:
            if term_state["unlocked_until"] > 0:
                term_state["unlocked_until"] = 0.0
                term_state["mode_active"] = False
                term_state["node_id"] = None
            return False
        if expected_node_id is not None and term_state["node_id"] != expected_node_id:
            term_state["unlocked_until"] = 0.0
            term_state["mode_active"] = False
            term_state["node_id"] = None
            return False
        return True


def refresh_terminal_session():
    with state_lock:
        term_state["unlocked_until"] = time.time() + TERMINAL_SESSION_TIMEOUT


def record_ban_event():
    now = time.time()
    with state_lock:
        ban_history_timestamps.append(now)
        cutoff = now - 86400
        ban_history_timestamps[:] = [t for t in ban_history_timestamps if t >= cutoff]


def get_bans_last_24h() -> int:
    cutoff = time.time() - 86400
    with state_lock:
        ban_history_timestamps[:] = [t for t in ban_history_timestamps if t >= cutoff]
        return len(ban_history_timestamps)


def _strip_html_tags(text: str) -> str:
    return re.sub(r"</?(?:b|i|u|s|code|pre|blockquote|a\b[^>]*|span\b[^>]*)>", "", str(text))


def safe_send(text: str, reply_markup=None):
    try:
        return bot.send_message(ADMIN_CHAT_ID, text, reply_markup=reply_markup)
    except Exception as e:
        logger.error(f"Gagal mengirim pesan Telegram (HTML): {e}")
        # Fallback plain-text agar pesan tidak pernah hilang diam-diam bila HTML ditolak Telegram
        try:
            plain = _strip_html_tags(text)[:4000]
            return bot.send_message(ADMIN_CHAT_ID, plain, reply_markup=reply_markup, parse_mode="")
        except Exception as e2:
            logger.error(f"Gagal mengirim pesan Telegram (Plain): {e2}")
            _send_raw_telegram_alert(f"⚠️ Gagal kirim pesan bot: {e}\n\n{_strip_html_tags(text)[:1500]}")
            return None


def report_process_error(process_name: str, exc: Exception, node: dict = None, cooldown_sec: int = 0):
    """
    Kirim notifikasi error terstruktur ke Telegram setiap kali suatu proses/tombol/perintah gagal.
    cooldown_sec > 0 dipakai untuk background loop agar tidak spam jika error berulang terus.
    """
    exc_type = type(exc).__name__
    exc_msg = str(exc).strip() or "(tidak ada pesan detail)"
    tb_lines = traceback.format_exception(type(exc), exc, exc.__traceback__)
    short_tb = "".join(tb_lines[-4:]) if tb_lines else f"{exc_type}: {exc_msg}"
    logger.error(f"[ERROR:{process_name}] {exc_type}: {exc_msg}\n{short_tb}")

    if cooldown_sec > 0:
        sig = f"{process_name}:{exc_type}:{exc_msg[:80]}"
        now = time.time()
        with state_lock:
            if now - last_error_alert.get(sig, 0) < cooldown_sec:
                return
            last_error_alert[sig] = now

    try:
        target = node or manager.get_active_node()
        srv_name = target.get("name", "Local")
        srv_host = target.get("host", "local")
    except Exception:
        srv_name, srv_host = "Local", "local"

    card = format_card(
        f"❌ [{esc(srv_name)}] PROSES GAGAL",
        f"VPS: {esc(srv_name)} ({esc(srv_host)}) • Error Terdeteksi",
        f"• <b>Proses:</b> <code>{esc(process_name)}</code>\n"
        f"• <b>Tipe Error:</b> <code>{esc(exc_type)}</code>\n"
        f"• <b>Penyebab:</b> <code>{esc(exc_msg[:400])}</code>\n\n"
        f"<b>Detail Trace:</b>\n<pre>{esc(short_tb[-1200:])}</pre>",
        datetime.now().strftime("⏱️ %d %b %Y • %H:%M:%S"),
    )
    res = safe_send(card, reply_markup=build_back_refresh_keyboard("m:home"))
    if res is None:
        _send_raw_telegram_alert(f"❌ [{srv_name}] PROSES GAGAL: {process_name}\n{exc_type}: {exc_msg}")


def guard_handler(label: str):
    """Decorator untuk menangkap & melaporkan SEMUA error tak terduga dari command/callback/text ke Telegram."""
    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            try:
                return fn(*args, **kwargs)
            except Exception as e:
                detail = label
                if args:
                    obj = args[0]
                    if hasattr(obj, "data") and obj.data:
                        detail = f"{label} ({obj.data})"
                    elif hasattr(obj, "text") and obj.text:
                        detail = f"{label} ({str(obj.text)[:40]})"
                report_process_error(detail, e, cooldown_sec=0)
        return wrapper
    return deco


def safe_delete(chat_id: int, message_id: int):
    try:
        bot.delete_message(chat_id, message_id)
    except Exception:
        pass


def safe_answer_callback(call_id: str, text: str = None, show_alert: bool = False):
    try:
        bot.answer_callback_query(call_id, text=text, show_alert=show_alert)
    except Exception:
        pass


def render_screen(chat_id: int, text: str, reply_markup=None, edit_msg_id: int = None):
    if edit_msg_id:
        try:
            bot.edit_message_text(
                text,
                chat_id=chat_id,
                message_id=edit_msg_id,
                reply_markup=reply_markup,
            )
            return
        except Exception as e:
            low = str(e).lower()
            if "message is not modified" in low:
                return
            logger.warning(f"render_screen edit gagal ({e}), fallback kirim pesan baru...")
    safe_send(text, reply_markup=reply_markup)


def fmt_uptime(sec: int) -> str:
    days, rem = divmod(max(0, sec), 86400)
    hours, rem = divmod(rem, 3600)
    mins, _ = divmod(rem, 60)
    return f"{days}h {hours}j {mins}m"


def node_label_line(node: dict) -> str:
    """Identitas seragam server untuk ditampilkan di setiap notifikasi."""
    return f"• <b>VPS:</b> <code>{esc(node['name'])}</code> (<code>{esc(node['host'])}</code>)"


# =============================================================================
# TAT INTRUSION AUTO-BLOCK HANDLER
# =============================================================================
def handle_tat_intrusion(node: dict, reason: str, task_id: str = "-", ips: list = None, snippet: str = ""):
    """
    Saat terdeteksi akses root / task baru lewat tat_agent:
    1. Langsung matikan & mask tat_agent (jika AUTO_BLOCK_TAT aktif)
    2. Langsung blokir IP penyerang via UFW
    3. Bersihkan artefak backdoor dj-fleet / svc-cache jika terlanjur tertulis
    4. Kirim alert prioritas tinggi ke Telegram
    """
    nid = node["id"]
    now = time.time()
    akey = f"{nid}:{task_id}:{reason[:24]}"
    with state_lock:
        if now - last_tat_alert.get(akey, 0) < 60:
            return
        last_tat_alert[akey] = now

    actions = []
    banned_ips = []
    target_ips = list(ips or [])

    if AUTO_BLOCK_TAT:
        ok_kill, msg_kill = manager.kill_and_mask_tat(node)
        actions.append(f"{'✅' if ok_kill else '⚠️'} {msg_kill}")

        for ip in target_ips:
            ok_b, _ = manager.ufw_ban(node, ip)
            if ok_b:
                record_ban_event()
                banned_ips.append(ip)
        if banned_ips:
            actions.append(f"🚫 Auto-Ban UFW IP penyerang: <code>{esc(', '.join(banned_ips))}</code>")

        st = get_cached_tat_status(node, force_live=True)
        if st.get("artifacts"):
            ok_c, msg_c = manager.clean_tat_artifacts(node)
            actions.append(f"{'🧹' if ok_c else '⚠️'} {msg_c}")
    else:
        actions.append("⚠️ Mode Auto-Block TAT sedang OFF. Klik tombol di bawah untuk mematikan manual!")

    body_lines = [
        node_label_line(node),
        f"• <b>Deteksi:</b> {esc(reason)}",
        f"• <b>Task ID:</b> <code>{esc(task_id)}</code>",
    ]
    if target_ips:
        body_lines.append(f"• <b>IP Terdeteksi:</b> <code>{esc(', '.join(target_ips))}</code>")
    if snippet:
        body_lines.append(f"\n<b>Cuplikan Log / Perintah:</b>\n<pre>{esc(snippet[:600])}</pre>")
    body_lines.append("\n<b>Tindakan Otomatis:</b>\n" + "\n".join(actions))

    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        types.InlineKeyboardButton("🛑 Matikan & Mask TAT", callback_data=f"tat:kill:{nid}"),
        types.InlineKeyboardButton("🧹 Bersihkan Backdoor", callback_data=f"tat:clean:{nid}"),
    )
    kb.add(
        types.InlineKeyboardButton("🛡️ Panel TAT Guard", callback_data="m:tat"),
        types.InlineKeyboardButton("🔍 Audit File", callback_data="m:audit"),
    )

    card = format_card(
        f"🚨 [{esc(node['name'])}] SERANGAN ROOT TAT_AGENT",
        f"VPS: {esc(node['name'])} ({esc(node['host'])}) • Auto-Proteksi Anti-TAT",
        "\n".join(body_lines),
        datetime.now().strftime("⏱️ %d %b %Y • %H:%M:%S"),
    )
    safe_send(card, reply_markup=kb)


# =============================================================================
# SCREEN BUILDERS (MODERN DASHBOARD VIEWS)
# =============================================================================
def get_dashboard_view() -> tuple[str, types.InlineKeyboardMarkup]:
    active = manager.get_active_node()
    nodes = manager.list_nodes()
    mode_tag = "🏠 Local Host" if active["type"] == "local" else f"🌐 {active['host']}:{active['port']} ({active['auth_type'].upper()})"
    unlocked = is_terminal_unlocked(active["id"])
    term_status = "🔓 Terbuka" if unlocked else "🔒 Terkunci (Wajib Password)"

    tat_st = get_cached_tat_status(active, force_live=False)
    auto_tat = "ON ✅" if AUTO_BLOCK_TAT else "OFF ❌"
    auto_wd = "ON ✅" if AUTO_HEAL_WATCHDOG else "OFF ❌"
    panic_st = manager.get_panic_state(active["id"])
    panic_active = bool(panic_st.get("active"))
    panic_line = "• <b>🚨 Panic Mode:</b> <b>AKTIF (SSH Terkunci!)</b>\n" if panic_active else ""

    body = (
        f"• <b>Server Aktif:</b> <code>{esc(active['name'])}</code>\n"
        f"• <b>Koneksi:</b> <code>{esc(mode_tag)}</code>\n"
        f"• <b>Total Server:</b> <code>{len(nodes)} VPS</code> terhubung\n"
        f"{panic_line}"
        f"• <b>Cloud Agents:</b> {esc(tat_st['badge'])}  <i>(Auto-TAT: {auto_tat})</i>\n"
        f"• <b>Auto-Kill:</b> Miner {'ON' if AUTO_KILL_MINER else 'OFF'} | CPU≥{int(AUTO_KILL_CPU_THRESHOLD)}% {'ON' if AUTO_KILL_HIGH_CPU else 'OFF'}\n"
        f"• <b>Auto-Backup:</b> {'🟢 ' + esc(AUTO_BACKUP_LABEL) if is_auto_backup_effective() else '🔴 OFF'}  |  <b>Auto-Update:</b> {'🟢 ON' if AUTO_UPDATE_BOT else '🔴 OFF'}\n"
        f"• <b>Watchdog:</b> {auto_wd}  |  <b>Terminal:</b> {term_status}\n"
        f"• <b>Blokir (24j):</b> <code>{get_bans_last_24h()} IP</code>\n\n"
        f"<blockquote>💡 Pilih menu di bawah atau buka <b>🧰 Security Hub</b> untuk scan siluman, port baru, watchdog, &amp; patch OS.</blockquote>"
    )
    text = format_card(
        f"🛡️ VPS GUARD PRO  •  {BOT_VERSION}",
        "Multi-VPS Hardened Security Console",
        body,
        datetime.now().strftime("⏱️ %d %b %Y • %H:%M"),
    )
    kb = build_dashboard_keyboard(active["name"], len(nodes), unlocked, tat_st["badge"], panic_active)
    return text, kb


def get_tat_view(node: dict) -> tuple[str, types.InlineKeyboardMarkup]:
    st = get_cached_tat_status(node, force_live=True)
    pids_str = ", ".join(st["pids"]) if st["pids"] else "Tidak ada"
    auto_str = "🟢 AKTIF (Otomatis kill/mask &amp; ban IP jika ada akses TAT)" if AUTO_BLOCK_TAT else "🔴 NONAKTIF"

    lines = [
        f"• <b>Status Live:</b> <b>{esc(st['status_text'])}</b>",
        f"• <b>Systemd Active:</b> <code>{esc(st['active_str'])}</code>",
        f"• <b>Systemd Enabled:</b> <code>{esc(st['enabled_str'])}</code>",
        f"• <b>PID Berjalan:</b> <code>{esc(pids_str)}</code>",
        f"• <b>Task Terakhir di Log:</b> <code>{esc(st['last_task'])}</code>",
        f"• <b>Auto-Block Serangan:</b> {auto_str}",
    ]

    if st["artifacts"]:
        art_list = "\n".join(f"  ⚠️ <code>{esc(a)}</code>" for a in st["artifacts"])
        lines.append(f"\n<b>🚨 Artefak Backdoor Terdeteksi:</b>\n{art_list}")
    else:
        lines.append("\n✅ <b>Cek Backdoor TAT:</b> Bersih (tidak ada <code>dj-fleet</code>, <code>00-000-dj.conf</code>, atau <code>svc-cache</code>).")

    other_agents = st.get("other_agents", [])
    if other_agents:
        ag_lines = []
        for ag in other_agents:
            ic = "🔴" if ag["is_active"] else ("🟢" if ag["is_masked"] else "🟡")
            ag_lines.append(f"  {ic} <code>{esc(ag['name'])}</code> — {esc(ag['active'])} ({esc(ag['enabled'])})")
        lines.append("\n<b>☁️ Cloud Agent Lain Terdeteksi:</b>\n" + "\n".join(ag_lines))
    else:
        lines.append("\n✅ <b>Cloud Agent Lain:</b> Tidak ada (<code>aliyun</code>, <code>qemu-guest-agent</code>, <code>ssm</code>, dll. bersih).")

    ci_st = st.get("cloud_init_state", "missing")
    if ci_st == "masked":
        ci_txt = "🟢 MASKED &amp; DISABLED (Aman)"
    elif ci_st == "unmasked":
        ci_txt = "🟡 AKTIF / BELUM DI-MASK (Bisa menimpa SSH key saat reboot)"
    else:
        ci_txt = "🟢 Tidak Terpasang"
    lines.append(f"• <b>cloud-init:</b> {ci_txt}")

    if st["is_active"]:
        lines.append("\n<blockquote>⚠️ <b>PERINGATAN:</b> <code>tat_agent</code> masih aktif! Klik tombol <b>🛑 Matikan &amp; Mask tat_agent</b> di bawah sekarang untuk menutup celah eksekusi root jarak jauh.</blockquote>")

    text = format_card(
        f"🛡️ CLOUD AGENT GUARD (LIVE) — {esc(node['name'])}",
        "Proteksi Tencent TAT &amp; Multi-Cloud Remote-Exec Agent",
        "\n".join(lines),
        datetime.now().strftime("Live check %H:%M:%S"),
    )
    kb = build_tat_keyboard(
        node_id=node["id"],
        is_active=st["is_active"],
        is_masked=st["is_masked"],
        has_artifacts=bool(st["artifacts"]),
        auto_block=AUTO_BLOCK_TAT,
        other_active_count=st.get("other_active_count", 0),
        cloud_init_unmasked=st.get("cloud_init_unmasked", False),
    )
    return text, kb


def get_status_view(node: dict) -> tuple[str, types.InlineKeyboardMarkup]:
    st = manager.get_status(node)
    if not st.get("online"):
        text = format_card(
            f"🔴 SERVER OFFLINE — {esc(node['name'])}",
            f"{esc(node['host'])}:{node['port']}",
            f"<blockquote>Gagal terhubung ke VPS:\n<code>{esc(st.get('error', 'Unknown error'))}</code></blockquote>",
        )
        return text, build_back_refresh_keyboard("m:status")

    tat_st = get_cached_tat_status(node, force_live=False)
    body = (
        f"<b>⚡ CPU Usage</b>\n"
        f"{progress_bar(st['cpu'])}\n"
        f"<i>Load Avg:</i> <code>{esc(st['load'])}</code>\n\n"
        f"<b>🧠 RAM Memory</b>\n"
        f"{progress_bar(st['ram_pct'])}\n"
        f"<i>Terpakai:</i> <code>{st['ram_used_mb']} MB / {st['ram_total_mb']} MB</code>\n\n"
        f"<b>💾 Storage (/)</b>\n"
        f"{progress_bar(st['disk_pct'])}\n"
        f"<i>Terpakai:</i> <code>{st['disk_used_gb']} GB / {st['disk_total_gb']} GB</code>\n\n"
        f"• <b>Hostname:</b> <code>{esc(st['hostname'])}</code>\n"
        f"• <b>Uptime:</b> <code>{fmt_uptime(st['uptime_sec'])}</code>\n"
        f"• <b>TAT Agent:</b> {esc(tat_st['badge'])}\n"
        f"• <b>IP Diblokir (24j):</b> <code>{get_bans_last_24h()}</code>"
    )
    text = format_card(
        f"📊 STATUS SERVER — {esc(node['name'])}",
        f"🟢 ONLINE • {esc(node['host'])}",
        body,
        datetime.now().strftime("Diperbarui %H:%M:%S"),
    )
    return text, build_back_refresh_keyboard("m:status")


def get_top_view(node: dict) -> tuple[str, types.InlineKeyboardMarkup]:
    try:
        procs = manager.get_top_processes(node, limit=5)
    except Exception as e:
        return format_card("🔥 TOP PROSES", esc(node["name"]), f"❌ Error: <code>{esc(e)}</code>"), build_back_refresh_keyboard("m:top")

    lines = []
    for idx, p in enumerate(procs, 1):
        lines.append(
            f"<b>{idx}.</b> <code>{esc(p['name'])}</code>  (PID <code>{p['pid']}</code> • {esc(p['username'])})\n"
            f"    CPU: <b>{p['cpu']:.1f}%</b>  |  RAM: <code>{p['ram']:.1f}%</code>"
        )
    body = "\n".join(lines) if lines else "Tidak ada data proses."
    text = format_card(
        f"🔥 TOP 5 PROSES CPU — {esc(node['name'])}",
        "Klik tombol di bawah untuk mematikan proses mencurigakan",
        body,
    )

    kb = types.InlineKeyboardMarkup(row_width=2)
    btns = [
        types.InlineKeyboardButton(
            f"🔪 Kill {p['pid']} ({p['name'][:9]})",
            callback_data=f"k:{node['id']}:{p['pid']}",
        )
        for p in procs if p["pid"] > 1
    ]
    if btns:
        kb.add(*btns)
    kb.add(
        types.InlineKeyboardButton("🔄 Refresh", callback_data="m:top"),
        types.InlineKeyboardButton("🏠 Dashboard", callback_data="m:home"),
    )
    return text, kb


def get_bandwidth_view(node: dict) -> tuple[str, types.InlineKeyboardMarkup]:
    try:
        bw = manager.get_bandwidth(node)
    except Exception as e:
        return format_card("🌐 BANDWIDTH", esc(node["name"]), f"❌ Error: <code>{esc(e)}</code>"), build_back_refresh_keyboard("m:net")

    body = (
        f"<b>⬇️ Download (RX)</b>\n"
        f"• Speed: <code>{bw['rx_kbps']:.1f} KB/s</code>  (<b>{bw['rx_mbps']:.2f} Mbps</b>)\n"
        f"• Total: <code>{bw['total_rx_gb']:.2f} GB</code>\n\n"
        f"<b>⬆️ Upload (TX)</b>\n"
        f"• Speed: <code>{bw['tx_kbps']:.1f} KB/s</code>  (<b>{bw['tx_mbps']:.2f} Mbps</b>)\n"
        f"• Total: <code>{bw['total_tx_gb']:.2f} GB</code>"
    )
    text = format_card(
        f"🌐 TRAFFIC BANDWIDTH — {esc(node['name'])}",
        "Sampling real-time 1 detik",
        body,
    )
    return text, build_back_refresh_keyboard("m:net")


def get_connections_view(node: dict) -> tuple[str, types.InlineKeyboardMarkup]:
    try:
        wl_procs, wl_ports, wl_ips = get_whitelist_sets()
        detailed, mining_hits = manager.get_connections_detailed(
            node, MINING_PORTS, CONN_THRESHOLD, wl_procs, wl_ports, wl_ips
        )
    except Exception as e:
        return format_card("🔌 KONEKSI IP", esc(node["name"]), f"❌ Error: <code>{esc(e)}</code>"), build_back_refresh_keyboard("m:conn")

    if not detailed:
        body = "✅ Tidak ada koneksi eksternal aktif saat ini."
    else:
        blocks = []
        for idx, item in enumerate(detailed, 1):
            blocks.append(
                f"<b>{idx}.</b> <code>{esc(item['ip'])}</code>  —  <b>{item['count']}</b> koneksi\n"
                f"   • <b>Pemilik / Fungsi:</b> {esc(item['owner'])}\n"
                f"   • <b>Status:</b> {item['status']}"
            )
        body = "\n\n".join(blocks)

    if mining_hits:
        body += f"\n\n<blockquote>⛏️ <b>Terdeteksi {len(mining_hits)} koneksi ke port mining!</b></blockquote>"

    text = format_card(
        f"🔌 TOP KONEKSI AKTIF — {esc(node['name'])}",
        f"Analisis Pemilik &amp; Keamanan • Batas flood: {CONN_THRESHOLD} koneksi/IP",
        body,
        "IP vital (Telegram / Cloud Internal) dilindungi agar tidak ter-ban.",
    )
    kb = types.InlineKeyboardMarkup(row_width=2)
    bannable = [item for item in detailed if not item["vital"]]
    btns = [
        types.InlineKeyboardButton(f"🚫 Ban {item['ip']}", callback_data=f"b:{node['id']}:{item['ip']}")
        for item in bannable[:6]
    ]
    if btns:
        kb.add(*btns)
    kb.add(
        types.InlineKeyboardButton("🔄 Refresh", callback_data="m:conn"),
        types.InlineKeyboardButton("🏠 Dashboard", callback_data="m:home"),
    )
    return text, kb


def get_who_view(node: dict) -> tuple[str, types.InlineKeyboardMarkup]:
    try:
        sessions = manager.get_ssh_sessions(node)
    except Exception as e:
        return format_card("👤 USER SSH", esc(node["name"]), f"❌ Error: <code>{esc(e)}</code>"), build_back_refresh_keyboard("m:who")

    if not sessions:
        body = "✅ Tidak ada sesi login SSH aktif saat ini."
    else:
        lines = []
        for idx, s in enumerate(sessions, 1):
            pid_info = f" • PID <code>{s['pid']}</code>" if s["pid"] else ""
            lines.append(
                f"<b>{idx}.</b> <code>{esc(s['user'])}</code> @ <code>{esc(s['tty'])}</code>{pid_info}\n"
                f"   • <b>IP Asal:</b> <code>{esc(s['ip'])}</code>\n"
                f"   • <b>Login:</b> <code>{esc(s['time'])}</code>"
            )
        body = "\n\n".join(lines)
        body += "\n\n<blockquote>👢 Klik tombol <b>Kick</b> di bawah untuk memutus paksa sesi user agar wajib login ulang.</blockquote>"

    text = format_card(
        f"👤 SESI LOGIN SSH — {esc(node['name'])}",
        f"Total sesi aktif: {len(sessions)}",
        body,
    )

    kb = types.InlineKeyboardMarkup(row_width=1)
    for s in sessions[:6]:
        tty_safe = s["tty"].replace("/", "_")
        ip_short = s["ip"][:16]
        kb.add(
            types.InlineKeyboardButton(
                f"👢 Kick {s['user']}@{s['tty']} ({ip_short})",
                callback_data=f"sk:{node['id']}:{tty_safe}",
            )
        )
    if len(sessions) > 1:
        kb.add(
            types.InlineKeyboardButton(
                f"👢 Kick Semua Sesi SSH ({len(sessions)})",
                callback_data=f"ska:{node['id']}",
            )
        )
    kb.add(
        types.InlineKeyboardButton("🔄 Refresh", callback_data="m:who"),
        types.InlineKeyboardButton("🏠 Dashboard", callback_data="m:home"),
    )
    return text, kb


def get_services_view(node: dict) -> tuple[str, types.InlineKeyboardMarkup]:
    try:
        svcs = manager.get_services(node)
    except Exception as e:
        return format_card("⚙️ SERVICES", esc(node["name"]), f"❌ Error: <code>{esc(e)}</code>"), build_back_refresh_keyboard("m:svc")

    lines = []
    for svc, status in svcs:
        icon = "🟢" if status == "active" else "🔴"
        lines.append(f"{icon} <code>{esc(svc)}</code>  —  <b>{esc(status.upper())}</b>")
    body = "\n".join(lines) if lines else "Tidak ada service dikonfigurasi."
    text = format_card(
        f"⚙️ STATUS SERVICES — {esc(node['name'])}",
        "Layanan vital sistem",
        body,
    )
    return text, build_back_refresh_keyboard("m:svc")


def format_audit_findings_html(analysis: dict) -> str:
    findings = analysis.get("findings", [])
    if not findings:
        return ""
    blocks = [f"<b>📋 Kesimpulan:</b>\n{esc(analysis.get('overall_verdict', ''))}"]
    detail_lines = []
    for f in findings[:6]:
        detail_lines.append(
            f"• {esc(f['badge'])} — <b>{esc(f['title'])}</b>\n"
            f"   <i>{esc(f['reason'])}</i>"
        )
    if len(findings) > 6:
        detail_lines.append(f"<i>...dan {len(findings) - 6} perubahan lainnya.</i>")
    blocks.append("<b>🔎 Detail Perubahan:</b>\n" + "\n".join(detail_lines))
    return "\n\n".join(blocks)


def get_audit_view(node: dict) -> tuple[str, types.InlineKeyboardMarkup]:
    try:
        changes, current, analysis = manager.check_audit_detailed(node)
    except Exception as e:
        return format_card("🔍 AUDIT KEAMANAN", esc(node["name"]), f"❌ Error: <code>{esc(e)}</code>"), build_back_refresh_keyboard("m:audit")

    labels = {
        "root_authorized_keys": "SSH Keys (/root/.ssh/authorized_keys)",
        "etc_passwd": "Daftar User (/etc/passwd)",
        "etc_crontab": "System Cron (/etc/crontab)",
        "root_crontab": "Root Crontab (crontab -l)",
        "sshd_config_d": "SSH Config (/etc/ssh/sshd_config.d)",
        "systemd_units": "Systemd Services &amp; Timers (/etc/systemd/system)",
        "cron_d": "Cron Directory (/etc/cron.d)",
        "sudoers": "Sudoers (/etc/sudoers &amp; sudoers.d)",
    }
    changed_keys = {c[0] for c in changes}
    lines = []
    for k, label in labels.items():
        info = current.get(k, {})
        if k in changed_keys:
            lines.append(f"⚠️ <b>BERUBAH:</b> {label} (<code>{info.get('lines', 0)}</code> item)")
        else:
            lines.append(f"✅ <b>Aman:</b> {label} (<code>{info.get('lines', 0)}</code> item)")

    if changes:
        lines.append("\n" + format_audit_findings_html(analysis))

    text = format_card(
        f"🔍 AUDIT FILE SENSITIF — {esc(node['name'])}",
        "Integritas SHA-256 &amp; Analisa Keamanan Perubahan",
        "\n".join(lines),
    )
    kb = types.InlineKeyboardMarkup(row_width=2)
    if changes:
        kb.add(types.InlineKeyboardButton("✅ Tandai Aman (Reset Baseline)", callback_data=f"ar:{node['id']}"))
    kb.add(
        types.InlineKeyboardButton("🔄 Refresh", callback_data="m:audit"),
        types.InlineKeyboardButton("🏠 Dashboard", callback_data="m:home"),
    )
    return text, kb


def get_whitelist_view() -> tuple[str, types.InlineKeyboardMarkup]:
    wl = get_whitelist_snapshot()
    perm_set = {x.lower() for x in wl.get("permanent_procs", [])}
    procs_str = ", ".join(
        (f"🔒<code>{esc(p)}</code>" if p.lower() in perm_set else f"<code>{esc(p)}</code>")
        for p in wl["procs"]
    ) if wl["procs"] else "<i>(kosong)</i>"
    ports_str = ", ".join(f"<code>{p}</code>" for p in wl["ports"]) if wl["ports"] else "<i>(kosong)</i>"
    ips_str = ", ".join(f"<code>{esc(ip)}</code>" for ip in wl["ips"]) if wl["ips"] else "<i>(kosong)</i>"

    eff_ports = sorted(MINING_PORTS - set(wl["ports"]))
    eff_ports_str = ", ".join(str(p) for p in eff_ports) if eff_ports else "-"

    body = (
        f"<b>⚙️ Proses Dikecualikan ({len(wl['procs'])}):</b>\n{procs_str}\n\n"
        f"<b>🔌 Port Dikecualikan ({len(wl['ports'])}):</b>\n{ports_str}\n\n"
        f"<b>🌐 IP Dikecualikan ({len(wl['ips'])}):</b>\n{ips_str}\n\n"
        f"• <b>Port Mining Aktif Diawasi:</b> <code>{esc(eff_ports_str)}</code>\n\n"
        f"<blockquote>💡 Item di daftar ini tidak akan memicu alert palsu pada layanan milik Anda sendiri (seperti VPN/VLESS/Proxy), sementara proses miner asli (<code>xmrig</code>, dll.) tetap selalu terdeteksi.</blockquote>"
    )
    text = format_card(
        "✅ WHITELIST &amp; PENGECUALIAN",
        "Kelola Proses, Port, &amp; IP Terpercaya",
        body,
    )
    deletable_procs = [p for p in wl["procs"] if p.lower() not in perm_set]
    has_items = bool(deletable_procs or wl["ports"] or wl["ips"])
    return text, build_whitelist_keyboard(has_items)


def get_slowdns_diag_view() -> tuple[str, types.InlineKeyboardMarkup]:
    nodes = manager.list_nodes()
    active = manager.get_active_node()
    wl_procs, _, _ = get_whitelist_sets()

    # Cek Whitelist Permanen SlowDNS
    wl_lower = {p.lower() for p in wl_procs}
    wl_items_lines = []
    missing_wl = []
    for proc in PERMANENT_SLOWDNS_PROCS:
        ok_p = proc.lower() in wl_lower
        if not ok_p:
            missing_wl.append(proc)
        wl_items_lines.append(f"  {'✅ 🔒' if ok_p else '❌'} <code>{esc(proc)}</code>")

    # Diagnosa UFW 5 Port & Service SlowDNS di SEMUA VPS terdaftar
    node_blocks = []
    active_needs_ufw = False
    any_needs_ufw = False

    for n in nodes:
        diag = manager.diagnose_slowdns(n, wl_procs)
        is_act = " <i>(Aktif)</i>" if n["id"] == active["id"] else ""
        if not diag["online"]:
            any_needs_ufw = True
            if n["id"] == active["id"]:
                active_needs_ufw = True
            node_blocks.append(
                f"🔴 <b>{esc(n['name'])}</b> (<code>{esc(n['host'])}</code>){is_act}\n"
                f"   • Gagal konek: <code>{esc(diag['error'][:120])}</code>"
            )
            continue

        ufw_st = diag["ufw_status"]
        ufw_ic = "🟢" if ufw_st == "active" else ("🟡" if ufw_st == "inactive" else "🔴")
        port_chips = []
        for p_spec, _ in SLOWDNS_REQUIRED_UFW_PORTS:
            ok_pt = diag["ports"].get(p_spec, False)
            port_chips.append(f"{'✅' if ok_pt else '❌'}<code>{p_spec}</code>")

        needs_fix = (ufw_st == "missing") or bool(diag["missing_ports"])
        if needs_fix:
            any_needs_ufw = True
            if n["id"] == active["id"]:
                active_needs_ufw = True

        svc_txt = ""
        if diag["services"]:
            s_chips = [
                f"{'🟢' if st == 'active' else '🔴'}<code>{esc(sn)}</code>"
                for sn, st in diag["services"]
            ]
            svc_txt = "\n   • <b>Service:</b> " + " ".join(s_chips)

        status_hdr = "✅" if not needs_fix else "⚠️"
        node_blocks.append(
            f"{status_hdr} <b>{esc(n['name'])}</b> (<code>{esc(n['host'])}</code>){is_act}\n"
            f"   • <b>UFW:</b> {ufw_ic} <code>{esc(ufw_st.upper())}</code>\n"
            f"   • <b>Port:</b> {' '.join(port_chips)}{svc_txt}"
        )

    overall = (
        "🟢 <b>SEMUA SIAP!</b> Seluruh port UFW SlowDNS &amp; Whitelist permanen sudah aktif di semua VPS."
        if (not any_needs_ufw and not missing_wl)
        else "⚠️ <b>BELUM LENGKAP!</b> Klik tombol perbaikan 1-klik di bawah untuk langsung menerapkan semuanya."
    )

    body = (
        f"{overall}\n\n"
        f"<b>1️⃣ Status 7 Port UFW SlowDNS ({len(nodes)} VPS):</b>\n"
        + "\n\n".join(node_blocks)
        + "\n\n<b>2️⃣ Whitelist Proses SlowDNS (Permanen di SC):</b>\n"
        + "\n".join(wl_items_lines)
        + "\n\n<blockquote>ℹ️ Jangan lupa pastikan port <b>UDP/TCP 53, 5300</b> serta <b>TCP 80, 443, 8089</b> juga sudah dibuka di <b>Firewall Panel Provider</b> (Tencent Cloud / DigitalOcean).</blockquote>"
    )
    text = format_card(
        "🩺 DIAGNOSA SLOWDNS — UFW &amp; WHITELIST",
        f"Cek Otomatis Semua VPS ({len(nodes)} Server)",
        body,
        datetime.now().strftime("⏱️ %H:%M:%S"),
    )
    kb = build_slowdns_diag_keyboard(
        active_node_id=active["id"],
        active_node_name=active["name"],
        active_needs_ufw=active_needs_ufw,
        any_needs_ufw=any_needs_ufw,
        total_nodes=len(nodes),
        needs_wl=bool(missing_wl),
    )
    return text, kb


def get_security_hub_view(node: dict) -> tuple[str, types.InlineKeyboardMarkup]:
    wd = manager.get_watchdog_status(node)
    if not wd.get("online"):
        text = format_card(
            f"🔴 SERVER OFFLINE — {esc(node['name'])}",
            f"{esc(node['host'])}:{node['port']}",
            f"<blockquote>Gagal terhubung ke VPS:\n<code>{esc(wd.get('error', 'offline'))}</code></blockquote>",
        )
        return text, build_back_refresh_keyboard("m:sec")

    ufw_ic = "🟢" if wd["ufw"] == "active" else "🔴"
    f2b_ic = "🟢" if wd["f2b_active"] == "active" else "🔴"
    ssh_ic = "🟢" if wd["ssh_pw"] == "no" else ("🔴" if wd["ssh_pw"] == "yes" else "🟡")
    panic_st = manager.get_panic_state(node["id"])
    panic_txt = "🔴 AKTIF (Lockdown)" if panic_st.get("active") else "🟢 Normal"

    ak_wl_cnt = len(manager.get_auth_keys_whitelist(node["id"]))
    body = (
        f"<b>🛡️ Ringkasan Pertahanan ({esc(node['name'])}):</b>\n"
        f"• {ufw_ic} <b>UFW Firewall:</b> <code>{esc(wd['ufw'].upper())}</code>\n"
        f"• {f2b_ic} <b>Fail2Ban:</b> <code>{esc(wd['f2b_active'].upper())}</code> ({esc(wd['f2b_enabled'])})\n"
        f"• {ssh_ic} <b>SSH Password Login:</b> <code>{esc(wd['ssh_pw'].upper())}</code> (Port <code>{wd['ssh_port']}</code>)\n"
        f"• 🔑 <b>SSH Keys Auto-Heal:</b> {'🟢 ON' if AUTO_HEAL_AUTH_KEYS else '🔴 OFF'} (<code>{ak_wl_cnt}</code> key terpercaya)\n"
        f"• 🤖 <b>Auto-Kill Miner:</b> {'🟢 ON' if AUTO_KILL_MINER else '🔴 OFF'} | <b>CPU≥{int(AUTO_KILL_CPU_THRESHOLD)}%:</b> {'🟢 ON' if AUTO_KILL_HIGH_CPU else '🔴 OFF'}\n"
        f"• 🧹 <b>Security-Guard:</b> Otomatis tiap <code>{SECURITY_GUARD_INTERVAL // 60} menit</code>\n"
        f"• <b>Panic Mode:</b> {panic_txt}"
    )
    text = format_card(
        f"🧰 SECURITY HUB — {esc(node['name'])}",
        f"VPS: {esc(node['name'])} ({esc(node['host'])})",
        body,
        datetime.now().strftime("⏱️ %H:%M:%S"),
    )
    return text, build_security_hub_keyboard(
        node["id"],
        AUTO_HEAL_WATCHDOG,
        AUTO_KILL_MINER,
        AUTO_KILL_HIGH_CPU,
        AUTO_KILL_CPU_THRESHOLD,
    )


def get_watchdog_view(node: dict) -> tuple[str, types.InlineKeyboardMarkup]:
    wd = manager.get_watchdog_status(node)
    if not wd.get("online"):
        return format_card("🛡️ WATCHDOG", esc(node["name"]), f"❌ Offline: <code>{esc(wd.get('error', ''))}</code>"), build_back_refresh_keyboard("m:sec")

    nid = node["id"]
    ssh_muted = manager.is_ssh_pw_muted(nid)
    ufw_ic = "🟢" if wd["ufw"] == "active" else "🔴"
    f2b_ic = "🟢" if wd["f2b_active"] == "active" else "🔴"
    ssh_ic = "🟢" if wd["ssh_pw"] == "no" else ("🔕" if ssh_muted else ("🔴" if wd["ssh_pw"] == "yes" else "🟡"))
    auto_txt = "🟢 ON (Otomatis pulihkan UFW &amp; Fail2Ban jika dimatikan)" if AUTO_HEAL_WATCHDOG else "🔴 OFF"
    mute_txt = "🔴 DIMATIKAN (Khusus VPS ini; VPS lain tetap aktif)" if ssh_muted else "🟢 AKTIF"

    lines = [
        node_label_line(node),
        f"• {ufw_ic} <b>UFW Firewall:</b> <code>{esc(wd['ufw'].upper())}</code>",
        f"• {f2b_ic} <b>Fail2Ban:</b> <code>{esc(wd['f2b_active'].upper())}</code> (enabled: <code>{esc(wd['f2b_enabled'])}</code>)",
        f"• {ssh_ic} <b>SSH PasswordAuth:</b> <code>{esc(wd['ssh_pw'].upper())}</code> (Port <code>{wd['ssh_port']}</code>)",
        f"• 🔕 <b>Notif SSH PW (VPS Ini):</b> {mute_txt}",
        f"• 🔑 <b>SSH Authorized Keys:</b> <code>{wd['auth_keys']}</code> key terdaftar",
        f"• 🤖 <b>Auto-Heal Watchdog:</b> {auto_txt}",
    ]
    visible_issues = [i for i in wd["issues"] if not (ssh_muted and "SSH PasswordAuthentication" in i)]
    if visible_issues:
        lines.append("\n<b>⚠️ Masalah Aktif:</b>\n" + "\n".join(f"  • {esc(i)}" for i in visible_issues))
    elif ssh_muted and wd["ssh_pw"] == "yes":
        lines.append("\n✅ <b>UFW &amp; Fail2Ban aman.</b> Notif <code>SSH PasswordAuthentication: YES</code> sedang dimatikan khusus untuk VPS ini.")
    else:
        lines.append("\n✅ <b>Semua pertahanan inti dalam kondisi aman &amp; aktif.</b>")

    text = format_card(
        f"🛡️ ANTI-TAMPER WATCHDOG — {esc(node['name'])}",
        "Proteksi UFW, Fail2Ban, &amp; SSH Hardening",
        "\n".join(lines),
    )
    kb = types.InlineKeyboardMarkup(row_width=2)
    if wd["ufw"] != "active" or wd["f2b_active"] != "active":
        kb.add(types.InlineKeyboardButton("🛠️ Pulihkan UFW &amp; Fail2Ban", callback_data=f"sec:wdheal:{nid}"))
    if wd["ssh_pw"] == "yes":
        kb.add(types.InlineKeyboardButton("🔒 Matikan Password SSH Sekarang", callback_data=f"sec:wdssh:{nid}"))
    mute_btn_lbl = "🔔 Aktifkan Notif SSH PW (VPS Ini)" if ssh_muted else "🔕 Matikan Notif SSH PW (VPS Ini)"
    kb.add(types.InlineKeyboardButton(mute_btn_lbl, callback_data=f"sec:wdmutetog:{nid}"))
    kb.add(
        types.InlineKeyboardButton(
            f"🔑 Auto-SSH Key-Only (Global): {'ON ✅' if AUTO_HARDEN_SSH_KEYONLY else 'OFF ❌'}",
            callback_data="sec:sshtoggle",
        )
    )
    kb.add(
        types.InlineKeyboardButton("⬅️ Security Hub", callback_data="m:sec"),
        types.InlineKeyboardButton("🏠 Dashboard", callback_data="m:home"),
    )
    return text, kb


def get_auth_keys_view(node: dict) -> tuple[str, types.InlineKeyboardMarkup]:
    nid = node["id"]
    try:
        current = manager.get_current_ssh_keys(node)
    except Exception as e:
        return format_card("🔑 SSH KEYS GUARD", esc(node["name"]), f"❌ Error: <code>{esc(e)}</code>"), build_back_refresh_keyboard("m:sec")

    trusted = manager.get_auth_keys_whitelist(nid)
    trusted_set = set(trusted)
    foreign = [k for k in current if k not in trusted_set] if trusted else []
    missing = [k for k in trusted if k not in set(current)] if trusted else []

    t_lines = [f"  ✅ <code>{esc(manager.describe_ssh_key(k))}</code>" for k in trusted[:6]] or ["  <i>(belum disinkronkan — klik Sync Key Saat Ini)</i>"]
    lines = [
        node_label_line(node),
        f"• <b>Auto-Heal authorized_keys:</b> {'🟢 ON (Otomatis hapus key asing &amp; pulihkan key Anda)' if AUTO_HEAL_AUTH_KEYS else '🔴 OFF'}",
        f"• <b>Key Aktif di Server:</b> <code>{len(current)}</code> | <b>Key Whitelist:</b> <code>{len(trusted)}</code>",
        "\n<b>🔑 Daftar Whitelist SSH Key Terpercaya:</b>\n" + "\n".join(t_lines),
    ]
    if foreign:
        f_lines = "\n".join(f"  🚨 <code>{esc(manager.describe_ssh_key(k))}</code>" for k in foreign[:5])
        lines.append(f"\n<b>⚠️ Key Asing Terdeteksi ({len(foreign)}):</b>\n{f_lines}")
    if missing:
        lines.append(f"\n⚠️ <b>{len(missing)}</b> key terpercaya hilang dari server!")
    if not foreign and not missing and trusted:
        lines.append("\n✅ <b>authorized_keys cocok 100% dengan Whitelist Anda.</b>")

    text = format_card(
        f"🔑 SSH AUTHORIZED_KEYS GUARD — {esc(node['name'])}",
        "Whitelist Key Terpercaya &amp; Auto-Heal",
        "\n".join(lines),
    )
    return text, build_auth_keys_keyboard(nid, AUTO_HEAL_AUTH_KEYS, bool(trusted))


def get_stealth_view(node: dict) -> tuple[str, types.InlineKeyboardMarkup]:
    wl_procs, _, _ = get_whitelist_sets()
    findings = manager.scan_stealth_processes(node, wl_procs)
    nid = node["id"]

    if not findings:
        body = (
            f"{node_label_line(node)}\n\n"
            "✅ <b>Bersih!</b> Tidak ditemukan proses mencurigakan yang berjalan dari <code>/tmp</code>, <code>/dev/shm</code>, folder tersembunyi (<code>/.</code>), binary <code>(deleted)</code>, maupun nama miner dikenal."
        )
    else:
        blocks = [node_label_line(node)]
        for idx, f in enumerate(findings[:8], 1):
            blocks.append(
                f"<b>{idx}.</b> <code>{esc(f['name'])}</code> (PID <code>{f['pid']}</code>)\n"
                f"   • <b>Path:</b> <code>{esc(f['exe'][:80])}</code>\n"
                f"   • <b>Alasan:</b> {esc(f['reason'])}"
            )
        body = "\n\n".join(blocks)

    text = format_card(
        f"🕵️ SCAN PROSES SILUMAN — {esc(node['name'])}",
        "Deteksi /tmp, /dev/shm, hidden dot-path &amp; binary (deleted)",
        body,
    )
    kb = types.InlineKeyboardMarkup(row_width=2)
    for f in findings[:4]:
        row = [types.InlineKeyboardButton(f"🔪 Kill PID {f['pid']}", callback_data=f"k:{nid}:{f['pid']}")]
        clean_p = re.sub(r"[^A-Za-z0-9._\-+]", "", f["name"])[:24]
        if clean_p and not is_known_miner_proc(clean_p):
            row.append(types.InlineKeyboardButton(f"✅ Abaikan {clean_p[:11]}", callback_data=f"wl:ap:{clean_p}"))
        kb.add(*row)
    kb.add(
        types.InlineKeyboardButton("🔄 Scan Ulang", callback_data=f"sec:stealth:{nid}"),
        types.InlineKeyboardButton("⬅️ Security Hub", callback_data="m:sec"),
    )
    return text, kb


def get_ports_view(node: dict) -> tuple[str, types.InlineKeyboardMarkup]:
    wl_procs, _, _ = get_whitelist_sets()
    nid = node["id"]
    try:
        new_items, current = manager.check_new_listen_ports(node, wl_procs)
    except Exception as e:
        return format_card("🔓 PORT LISTEN", esc(node["name"]), f"❌ Error: <code>{esc(e)}</code>"), build_back_refresh_keyboard("m:sec")

    new_keys = {p["key"] for p in new_items}
    lines = [node_label_line(node), f"• <b>Total Port LISTEN:</b> <code>{len(current)}</code>  |  <b>Baru:</b> <code>{len(new_items)}</code>\n"]
    for p in current[:20]:
        tag = "🚨 <b>BARU!</b> " if p["key"] in new_keys else "✅ "
        pid_s = f" (PID {p['pid']})" if p["pid"] else ""
        lines.append(f"{tag}<code>{p['proto'].upper()}/{p['port']}</code> — <code>{esc(p['name'])}</code>{pid_s}")
    if len(current) > 20:
        lines.append(f"<i>...dan {len(current) - 20} port lainnya.</i>")

    text = format_card(
        f"🔓 MONITOR PORT LISTEN — {esc(node['name'])}",
        "Deteksi Port Server Baru (Bind Shell / Rogue Proxy)",
        "\n".join(lines),
    )
    kb = types.InlineKeyboardMarkup(row_width=2)
    for p in new_items[:3]:
        if p["pid"] > 1:
            kb.add(types.InlineKeyboardButton(f"🔪 Kill {p['name'][:10]} (:{p['port']})", callback_data=f"k:{nid}:{p['pid']}"))
    if new_items:
        kb.add(types.InlineKeyboardButton("✅ Tandai Semua Port Aman (Reset Baseline)", callback_data=f"sec:portsrst:{nid}"))
    kb.add(
        types.InlineKeyboardButton("🔄 Refresh", callback_data=f"sec:ports:{nid}"),
        types.InlineKeyboardButton("⬅️ Security Hub", callback_data="m:sec"),
    )
    return text, kb


def get_patch_view(node: dict) -> tuple[str, types.InlineKeyboardMarkup]:
    st = manager.get_patch_status(node)
    if not st.get("online"):
        return format_card("🩹 SECURITY PATCH OS", esc(node["name"]), f"❌ Error: <code>{esc(st.get('error', ''))}</code>"), build_back_refresh_keyboard("m:sec")

    ua_ic = "🟢 AKTIF" if st["ua_active"] else "🟡 NONAKTIF"
    reb_txt = "⚠️ Ya (disarankan reboot setelah update)" if st["reboot_req"] else "✅ Tidak"
    body = (
        f"{node_label_line(node)}\n\n"
        f"• <b>Update Paket Tersedia:</b> <code>{st['total_upg']}</code> paket\n"
        f"• <b>Security Update:</b> <code>{st['sec_upg']}</code> paket\n"
        f"• <b>Auto-Security Patch (unattended-upgrades):</b> {ua_ic}\n"
        f"• <b>Perlu Reboot:</b> {reb_txt}\n\n"
        f"<blockquote>💡 Menjaga paket sistem &amp; OpenSSH tetap terbaru menutup celah keamanan kernel/SSH.</blockquote>"
    )
    text = format_card(
        f"🩹 SECURITY PATCH OS — {esc(node['name'])}",
        "Manajemen Update Keamanan Ubuntu/Debian",
        body,
    )
    return text, build_patch_keyboard(node["id"], st["ua_active"])


def get_panic_view(node: dict) -> tuple[str, types.InlineKeyboardMarkup]:
    nid = node["id"]
    pst = manager.get_panic_state(nid)
    is_panic = bool(pst.get("active"))
    _, _, wl_ips = get_whitelist_sets()
    wl_txt = ", ".join(f"<code>{esc(x)}</code>" for x in sorted(wl_ips)) if wl_ips else "<i>(belum ada — tambahkan IP Anda di ✅ Whitelist jika tetap ingin bisa SSH)</i>"

    if is_panic:
        allowed_txt = ", ".join(f"<code>{esc(x)}</code>" for x in pst.get("allowed_ips", [])) or "<i>Semua SSH publik diblokir</i>"
        body = (
            f"{node_label_line(node)}\n\n"
            f"• <b>Status:</b> 🔴 <b>PANIC MODE AKTIF (LOCKDOWN)</b>\n"
            f"• <b>Port SSH Terkunci:</b> <code>{pst.get('ssh_port', 22)}/tcp</code>\n"
            f"• <b>IP Diizinkan:</b> {allowed_txt}\n\n"
            f"<blockquote>✅ Klik <b>NONAKTIFKAN PANIC MODE</b> di bawah jika kondisi sudah aman untuk membuka akses SSH kembali.</blockquote>"
        )
    else:
        body = (
            f"{node_label_line(node)}\n\n"
            f"• <b>Status:</b> 🟢 Normal\n"
            f"• <b>IP Whitelist Anda:</b> {wl_txt}\n\n"
            f"<b>Apa yang dilakukan Panic Mode?</b>\n"
            f"1. Memutus paksa (<b>Kick</b>) semua sesi SSH aktif.\n"
            f"2. Mengunci sesi Terminal bot seketika.\n"
            f"3. Menutup port SSH dari seluruh publik via UFW (hanya mengizinkan IP Whitelist &amp; server bot utama).\n\n"
            f"<blockquote>⚠️ Anda tetap bisa mengontrol &amp; membuka lockdown kapan saja lewat bot Telegram ini.</blockquote>"
        )

    text = format_card(
        f"🚨 PANIC MODE / LOCKDOWN — {esc(node['name'])}",
        "Tombol Darurat 1-Klik Saat Terjadi Pembobolan",
        body,
    )
    return text, build_panic_keyboard(nid, is_panic)


def get_backup_view() -> tuple[str, types.InlineKeyboardMarkup]:
    local_n = manager.get_node("local")
    last_ts = get_last_auto_backup_ts()
    last_str = datetime.fromtimestamp(last_ts).strftime("%d %b %Y %H:%M") if last_ts > 0 else "Belum pernah"

    if is_auto_backup_effective():
        next_ts = (last_ts + AUTO_BACKUP_INTERVAL_SEC) if last_ts > 0 else (time.time() + AUTO_BACKUP_INTERVAL_SEC)
        next_str = datetime.fromtimestamp(next_ts).strftime("%d %b %Y %H:%M")
        auto_status = f"🟢 <b>AKTIF</b> — Setiap <code>{esc(AUTO_BACKUP_LABEL)}</code>"
        extra_note = f"• <b>Backup Terakhir:</b> <code>{last_str}</code>\n• <b>Jadwal Berikutnya:</b> <code>{next_str}</code>"
    elif AUTO_BACKUP_ENABLED:
        auto_status = "🟡 <b>MENUNGGU JADWAL</b> (<i>Belum diset = OFF!</i>)"
        extra_note = (
            f"• <b>Backup Terakhir:</b> <code>{last_str}</code>\n\n"
            f"<blockquote>⚠️ Pilih jadwal di bawah (<b>6 Jam</b>, <b>12 Jam</b>, <b>1–7 Hari</b>, atau <b>Custom</b>). Jika Anda keluar tanpa memilih jadwal, Auto-Backup otomatis dianggap <b>OFF</b>.</blockquote>"
        )
    else:
        auto_status = "🔴 <b>OFF</b> (<i>Jadwal hanya bisa diset saat ON</i>)"
        extra_note = f"• <b>Backup Terakhir:</b> <code>{last_str}</code>"

    body = (
        f"{node_label_line(local_n)}\n\n"
        f"• <b>Auto-Backup Terjadwal:</b> {auto_status}\n"
        f"{extra_note}\n\n"
        f"<b>Isi File Backup Terenkripsi (.vgbackup):</b>\n"
        f"• <code>.env</code>, <code>.vault.key</code>, <code>vps_nodes.enc</code>\n"
        f"• Whitelist proses/port/IP &amp; <code>authorized_keys</code>\n"
        f"• Baseline Audit/Port &amp; aturan Firewall UFW"
    )
    text = format_card(
        "💾 BACKUP TERENKRIPSI BOT",
        "Auto-Backup Fleksibel (Jam/Hari) &amp; Restore Cepat",
        body,
    )
    return text, build_backup_keyboard(AUTO_BACKUP_ENABLED, AUTO_BACKUP_INTERVAL_SEC)


def get_update_view() -> tuple[str, types.InlineKeyboardMarkup]:
    auto_str = f"🟢 ON (Cek commit baru tiap {AUTO_UPDATE_INTERVAL_HOURS} jam)" if AUTO_UPDATE_BOT else "🔴 OFF (Update manual saja)"
    body = (
        f"• <b>Versi Saat Ini:</b> <code>{BOT_VERSION}</code>\n"
        f"• <b>Sumber Repo:</b> <code>{esc(REPO_URL)}</code>\n"
        f"• <b>Branch:</b> <code>{esc(REPO_BRANCH)}</code>\n"
        f"• <b>Auto-Update Bot:</b> {auto_str}\n\n"
        f"<blockquote>💡 Jika <b>Auto-Update Bot ON</b>, bot hanya melakukan update &amp; restart otomatis apabila terdeteksi commit baru di GitHub—token, password, vault VPS, dan whitelist Anda tetap aman.</blockquote>"
    )
    text = format_card(
        "⬆️ UPDATE VPS GUARD BOT",
        "Manual &amp; Auto-Update dari GitHub Repository",
        body,
        "Atau jalankan di terminal VPS: vps-guard-update",
    )
    return text, build_update_keyboard(AUTO_UPDATE_BOT)


def trigger_self_update(chat_id: int):
    update_script = os.path.join(BASE_DIR, "update.sh")
    if not os.path.exists(update_script):
        safe_send(
            "❌ File <code>/opt/vps-guard/update.sh</code> tidak ditemukan.\n"
            "Jalankan instalasi ulang 1 perintah dari GitHub untuk memasang modul update.",
            reply_markup=build_back_refresh_keyboard("m:home"),
        )
        return
    safe_send(
        "⏳ <b>Proses update dimulai...</b>\n"
        "Bot akan mengunduh versi terbaru dari GitHub dan me-restart otomatis. Tunggu ~15–30 detik hingga Dashboard baru muncul."
    )

    unit_name = f"vps-guard-updater-{int(time.time())}"
    log_path = "/var/log/vps-guard-update.log"
    try:
        if os.path.exists("/usr/bin/systemd-run") or os.path.exists("/bin/systemd-run"):
            res = subprocess.run(
                [
                    "systemd-run",
                    f"--unit={unit_name}",
                    "--no-block",
                    "--collect",
                    f"--property=StandardOutput=append:{log_path}",
                    f"--property=StandardError=append:{log_path}",
                    "/bin/bash",
                    update_script,
                    "--notify",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10,
            )
            if res.returncode == 0:
                logger.info(f"Updater dijalankan via transient systemd unit: {unit_name}")
                return
            logger.warning(f"systemd-run gagal ({res.stderr.strip()}), fallback ke nohup...")
    except Exception as e:
        logger.warning(f"systemd-run error ({e}), fallback ke nohup...")

    try:
        log_fh = open(log_path, "ab")
        try:
            subprocess.Popen(
                ["nohup", "/bin/bash", update_script, "--notify"],
                stdin=subprocess.DEVNULL,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                close_fds=True,
            )
        finally:
            log_fh.close()
    except Exception as e:
        report_process_error("Menjalankan update.sh", e, cooldown_sec=0)


# =============================================================================
# TERMINAL ENGINE (STRICT AUTO-LOCK + 1 BOT PASSWORD UNTUK SEMUA VPS)
# =============================================================================
def prompt_terminal_access(chat_id: int, edit_msg_id: int = None):
    active = manager.get_active_node()
    if not is_terminal_configured():
        card = format_card(
            "⚠️ TERMINAL BELUM DIAKTIFKAN",
            "Password bot terminal belum diatur",
            "Atur password khusus bot (BUKAN password VPS) dengan perintah ini di VPS utama:\n"
            "<pre>sudo python3 /opt/vps-guard/vps_guard.py --set-term-pass</pre>",
        )
        render_screen(chat_id, card, build_back_refresh_keyboard("m:term"), edit_msg_id)
        return

    now = time.time()
    with state_lock:
        locked_until = term_state["locked_until"]
    if now < locked_until:
        mins, secs = divmod(int(locked_until - now), 60)
        card = format_card(
            "🚫 TERMINAL DIKUNCI SEMENTARA",
            "Terlalu banyak percobaan password salah",
            f"Coba lagi dalam <code>{mins}m {secs}d</code>.",
        )
        render_screen(chat_id, card, build_back_refresh_keyboard("m:home"), edit_msg_id)
        return

    lock_terminal_session()
    with state_lock:
        add_vps_wizard["step"] = None
        add_vps_wizard["data"] = {}
        term_state["awaiting_pw"] = True
        term_state["mode_active"] = False

    kb = types.InlineKeyboardMarkup()
    kb.add(types.InlineKeyboardButton("❌ Batal", callback_data="t:cancel"))
    card = format_card(
        "🔐 AUTENTIKASI TERMINAL BOT",
        f"Target: {esc(active['name'])} ({esc(active['host'])})",
        "Masukkan <b>Password Bot Terminal</b> Anda sekarang (<i>bukan password VPS</i>).\n\n"
        "<blockquote>🛡️ Pesan password Anda akan langsung dihapus otomatis. Sesi terminal juga otomatis mengunci kembali saat Anda keluar atau pindah VPS.</blockquote>",
    )
    render_screen(chat_id, card, kb, edit_msg_id)


def execute_terminal_command(chat_id: int, raw_cmd: str):
    cmd = raw_cmd.strip()
    if not cmd:
        return

    node = manager.get_active_node()
    nid = node["id"]

    if not is_terminal_unlocked(expected_node_id=nid):
        card = format_card(
            "🔒 TERMINAL TERKUNCI",
            esc(node["name"]),
            "Sesi terminal terkunci (pindah VPS / auto-lock).\nKlik <b>💻 Terminal VPS</b> untuk memasukkan password bot kembali.",
        )
        safe_send(card, reply_markup=build_back_refresh_keyboard("m:home"))
        return

    refresh_terminal_session()
    logger.info(f"[TERMINAL EXEC] node={node['name']} cmd={cmd}")

    try:
        tokens = shlex.split(cmd)
    except ValueError:
        tokens = cmd.split()

    if tokens:
        first_cmd = os.path.basename(tokens[0])
        if first_cmd in INTERACTIVE_BLOCKED_CMDS:
            card = format_card(
                "⚠️ PERINTAH INTERAKTIF DIBLOKIR",
                esc(node["name"]),
                f"Perintah <code>{esc(first_cmd)}</code> membutuhkan TTY interaktif.\n"
                f"Gunakan alternatif seperti <code>cat</code>, <code>tail -n 30</code>, atau <code>top -bn1 | head -n 20</code>.",
            )
            safe_send(card, reply_markup=build_terminal_keyboard(nid))
            return

    cur_cwd = manager.get_cwd(nid)

    # Kirim indikator progres langsung agar user tahu perintah sedang diproses
    try:
        bot.send_chat_action(chat_id, "typing")
    except Exception:
        pass

    restart_hint = ""
    if any(k in cmd for k in ("vps-guard-update", "restart vps-guard", "stop vps-guard")):
        restart_hint = "\n<i>ℹ️ Perintah ini akan me-restart bot; tunggu ~5–15 detik hingga Dashboard muncul kembali.</i>"

    progress_msg = safe_send(
        f"⏳ <b>Menjalankan perintah di {esc(node['name'])}...</b>\n"
        f"<code>{esc(cur_cwd)}$ {esc(cmd[:300])}</code>{restart_hint}"
    )
    prog_id = progress_msg.message_id if progress_msg else None

    # Tangani `cd` sederhana agar direktori aktif tersimpan per VPS
    is_simple_cd = (
        (cmd == "cd" or cmd.startswith("cd "))
        and not any(op in cmd for op in ("&&", "||", ";", "|", "\n"))
    )
    if is_simple_cd:
        target = tokens[1] if len(tokens) >= 2 else "~"
        if node["type"] == "local":
            expanded = os.path.expanduser(target)
            new_path = expanded if os.path.isabs(expanded) else os.path.normpath(os.path.join(cur_cwd, expanded))
            if os.path.isdir(new_path):
                manager.set_cwd(nid, new_path)
                render_screen(
                    chat_id,
                    f"📂 <b>[{esc(node['name'])}]</b> Direktori aktif:\n<code>{esc(new_path)}</code>",
                    build_terminal_keyboard(nid),
                    prog_id,
                )
            else:
                render_screen(
                    chat_id,
                    f"❌ Direktori tidak ditemukan: <code>{esc(new_path)}</code>",
                    build_terminal_keyboard(nid),
                    prog_id,
                )
        else:
            try:
                cd_expr = "cd ~" if target == "~" else f"cd {shlex.quote(target)}"
                rc, out = manager.run_cmd(node, f"{cd_expr} && pwd", cwd=cur_cwd, timeout=10)
                if rc == 0 and out.strip():
                    new_path = out.strip().splitlines()[-1]
                    manager.set_cwd(nid, new_path)
                    render_screen(
                        chat_id,
                        f"📂 <b>[{esc(node['name'])}]</b> Direktori aktif:\n<code>{esc(new_path)}</code>",
                        build_terminal_keyboard(nid),
                        prog_id,
                    )
                else:
                    render_screen(
                        chat_id,
                        f"❌ Gagal pindah direktori:\n<pre>{esc(out.strip())}</pre>",
                        build_terminal_keyboard(nid),
                        prog_id,
                    )
            except Exception as e:
                render_screen(
                    chat_id,
                    f"❌ Error SSH: <code>{esc(e)}</code>",
                    build_terminal_keyboard(nid),
                    prog_id,
                )
        return

    t0 = time.monotonic()
    try:
        rc, output = manager.run_cmd(node, cmd, cwd=cur_cwd, timeout=TERMINAL_CMD_TIMEOUT)
        elapsed = time.monotonic() - t0
        output = output or "(tidak ada output)"
        rc_badge = "✅" if rc == 0 else "⚠️"
        header = (
            f"💻 <b>[{esc(node['name'])}]</b> <code>{esc(cur_cwd)}$ {esc(cmd)}</code>\n"
            f"{rc_badge} Exit: <code>{rc}</code>  •  ⏱️ <code>{elapsed:.1f}d</code>\n"
        )
        escaped_output = esc(output)

        if len(header) + len(escaped_output) + 20 > 3900:
            preview_raw = output[:900] + "\n...\n[Output panjang — versi lengkap dilampirkan sebagai file .txt]\n...\n" + output[-900:]
            preview_esc = esc(preview_raw)[:3200]
            render_screen(
                chat_id,
                f"{header}<pre>{preview_esc}</pre>",
                build_terminal_keyboard(nid),
                prog_id,
            )
            bio = io.BytesIO(output.encode("utf-8", errors="replace"))
            bio.name = f"terminal_{nid}_{int(time.time())}.txt"
            bot.send_document(chat_id, bio, caption=f"📄 Output lengkap [{esc(node['name'][:60])}]: {esc(cmd[:60])}")
        else:
            render_screen(
                chat_id,
                f"{header}<pre>{escaped_output}</pre>",
                build_terminal_keyboard(nid),
                prog_id,
            )
    except (subprocess.TimeoutExpired, socket.timeout, TimeoutError):
        elapsed = time.monotonic() - t0
        render_screen(
            chat_id,
            f"⏱️ <b>Timeout ({TERMINAL_CMD_TIMEOUT}d / {elapsed:.1f}d):</b> Perintah dihentikan otomatis.\n"
            f"<code>{esc(cur_cwd)}$ {esc(cmd[:200])}</code>",
            build_terminal_keyboard(nid),
            prog_id,
        )
    except Exception as e:
        render_screen(
            chat_id,
            f"❌ Error menjalankan perintah di <b>{esc(node['name'])}</b>:\n<code>{esc(e)}</code>",
            build_terminal_keyboard(nid),
            prog_id,
        )


# =============================================================================
# WIZARD TAMBAH VPS (SSH KEY & PASSWORD)
# =============================================================================
def start_add_vps_wizard(chat_id: int, edit_msg_id: int = None):
    reset_wizards(lock_terminal=True)
    with state_lock:
        add_vps_wizard["step"] = "name"
        add_vps_wizard["data"] = {}
    kb = types.InlineKeyboardMarkup()
    kb.add(types.InlineKeyboardButton("❌ Batal", callback_data="v:cancel"))
    card = format_card(
        "➕ TAMBAH VPS BARU  •  Langkah 1/5",
        "Remote SSH (Key / Password)",
        "Masukkan <b>Nama Label</b> untuk VPS baru ini.\n"
        "<i>Contoh:</i> <code>VPS-SG-2</code> atau <code>Server-Web</code>",
    )
    render_screen(chat_id, card, kb, edit_msg_id)


def finalize_add_vps(chat_id: int):
    with state_lock:
        d = dict(add_vps_wizard["data"])
        add_vps_wizard["step"] = None
        add_vps_wizard["data"] = {}

    lock_terminal_session()

    testing_msg = safe_send(f"⏳ Menguji koneksi SSH ke <code>{esc(d['host'])}:{d['port']}</code>...")
    temp_node = {
        "id": "tmp",
        "name": d["name"],
        "type": "remote",
        "host": d["host"],
        "port": d["port"],
        "username": d["username"],
        "auth_type": d["auth_type"],
        "password": d.get("password", ""),
        "private_key": d.get("private_key", ""),
        "passphrase": d.get("passphrase", ""),
    }
    ok, info = manager.test_connection(temp_node)
    if testing_msg:
        safe_delete(chat_id, testing_msg.message_id)

    if not ok:
        kb = types.InlineKeyboardMarkup(row_width=2)
        kb.add(
            types.InlineKeyboardButton("🔄 Coba Tambah Lagi", callback_data="v:add"),
            types.InlineKeyboardButton("🏠 Dashboard", callback_data="m:home"),
        )
        card = format_card(
            "❌ KONEKSI SSH GAGAL",
            f"{esc(d['name'])} ({esc(d['host'])}:{d['port']})",
            f"VPS tidak disimpan karena gagal login SSH:\n<blockquote><code>{esc(info)}</code></blockquote>\n"
            f"Pastikan IP, Port, Username, serta Password / Private Key sudah benar.",
        )
        safe_send(card, reply_markup=kb)
        return

    saved = manager.add_remote_node(
        name=d["name"],
        host=d["host"],
        port=d["port"],
        username=d["username"],
        auth_type=d["auth_type"],
        password=d.get("password", ""),
        private_key=d.get("private_key", ""),
        passphrase=d.get("passphrase", ""),
    )
    manager.set_active_node(saved["id"])

    threading.Thread(target=lambda: manager.check_audit(saved), daemon=True).start()

    auth_label = "🔑 SSH Private Key" if saved["auth_type"] == "key" else "🔐 Password"
    card = format_card(
        "✅ VPS BERHASIL DITAMBAHKAN",
        f"Sekarang aktif: {esc(saved['name'])}",
        f"• <b>Host:</b> <code>{esc(saved['host'])}:{saved['port']}</code>\n"
        f"• <b>User:</b> <code>{esc(saved['username'])}</code>\n"
        f"• <b>Metode Login:</b> {auth_label}\n"
        f"• <b>Info Server:</b> <code>{esc(info)}</code>\n\n"
        f"<blockquote>🛡️ Kredensial tersimpan terenkripsi (Fernet Vault). Klik <b>Pasang SSH Alert</b> di bawah agar login SSH ke VPS ini juga mengirim notifikasi Telegram.</blockquote>",
    )
    safe_send(card, reply_markup=build_vps_detail_keyboard(saved["id"]))


# =============================================================================
# COMMAND HANDLERS
# =============================================================================
@bot.message_handler(commands=["start", "help", "menu"])
@guard_handler("cmd_menu")
def cmd_menu(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_dashboard_view()
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["keys", "authkeys"])
@guard_handler("cmd_keys")
def cmd_keys(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_auth_keys_view(manager.get_active_node())
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["guard"])
@guard_handler("cmd_guard")
def cmd_guard(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    node = manager.get_active_node()
    wl_procs, _, _ = get_whitelist_sets()
    acts = manager.run_security_guard(node, wl_procs)
    ak_res = manager.check_and_heal_auth_keys(node, auto_heal=AUTO_HEAL_AUTH_KEYS)
    if ak_res["status"] == "healed":
        acts.append(f"Auto-Heal authorized_keys (hapus {len(ak_res['foreign'])} key asing, pulihkan {len(ak_res['missing'])} key)")
    body = (
        f"{node_label_line(node)}\n\n"
        + ("\n".join(f"• ✅ {esc(a)}" for a in acts) if acts else "✅ <b>Bersih!</b> Tidak ditemukan backdoor, miner, siluman, cron jahat, maupun SSH key asing.")
    )
    card = format_card(f"🧹 [{esc(node['name'])}] SECURITY-GUARD SCAN", "Pemindaian &amp; Pembersihan Instan", body)
    bot.reply_to(message, card, reply_markup=build_back_refresh_keyboard("m:sec"))


@bot.message_handler(commands=["slowdns", "sddiag"])
@guard_handler("cmd_slowdns")
def cmd_slowdns(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_slowdns_diag_view()
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["security", "sec"])
@guard_handler("cmd_security")
def cmd_security(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_security_hub_view(manager.get_active_node())
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["panic"])
@guard_handler("cmd_panic")
def cmd_panic(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_panic_view(manager.get_active_node())
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["backup"])
@guard_handler("cmd_backup")
def cmd_backup(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_backup_view()
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["tat"])
@guard_handler("cmd_tat")
def cmd_tat(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_tat_view(manager.get_active_node())
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["update"])
@guard_handler("cmd_update")
def cmd_update(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_update_view()
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["vps"])
@guard_handler("cmd_vps")
def cmd_vps(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    nodes = manager.list_nodes()
    active = manager.get_active_node()
    card = format_card(
        "🖥️ DAFTAR SERVER VPS",
        f"Server aktif: {esc(active['name'])}",
        "Klik salah satu server untuk berpindah target kontrol (terminal otomatis mengunci ulang saat pindah VPS), atau klik <b>➕ Tambah VPS Baru</b>.",
    )
    bot.reply_to(message, card, reply_markup=build_vps_list_keyboard(nodes, active["id"]))


@bot.message_handler(commands=["term", "terminal"])
@guard_handler("cmd_terminal")
def cmd_terminal(message):
    if not is_admin_msg(message):
        return
    prompt_terminal_access(message.chat.id)


@bot.message_handler(commands=["lock"])
@guard_handler("cmd_lock")
def cmd_lock(message):
    if not is_admin_msg(message):
        return
    lock_terminal_session()
    text, kb = get_dashboard_view()
    bot.reply_to(message, "🔒 <i>Sesi Terminal VPS telah dikunci.</i>\n\n" + text, reply_markup=kb)


@bot.message_handler(commands=["sh"])
@guard_handler("cmd_sh")
def cmd_sh(message):
    if not is_admin_msg(message):
        return
    parts = message.text.split(maxsplit=1)
    if len(parts) < 2:
        bot.reply_to(message, "Gunakan: <code>/sh perintah</code>")
        return
    active = manager.get_active_node()
    if not is_terminal_unlocked(expected_node_id=active["id"]):
        bot.reply_to(message, "🔒 Terminal terkunci. Klik tombol <b>💻 Terminal VPS</b> atau kirim <code>/term</code> untuk memasukkan password bot dulu.")
        return
    execute_terminal_command(message.chat.id, parts[1])


@bot.message_handler(commands=["status"])
@guard_handler("cmd_status")
def cmd_status(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_status_view(manager.get_active_node())
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["top"])
@guard_handler("cmd_top")
def cmd_top(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_top_view(manager.get_active_node())
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["net"])
@guard_handler("cmd_net")
def cmd_net(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_bandwidth_view(manager.get_active_node())
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["conn"])
@guard_handler("cmd_conn")
def cmd_conn(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_connections_view(manager.get_active_node())
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["who"])
@guard_handler("cmd_who")
def cmd_who(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_who_view(manager.get_active_node())
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["services"])
@guard_handler("cmd_services")
def cmd_services(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_services_view(manager.get_active_node())
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["whitelist", "wl"])
@guard_handler("cmd_whitelist")
def cmd_whitelist(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_whitelist_view()
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["audit"])
@guard_handler("cmd_audit")
def cmd_audit(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_audit_view(manager.get_active_node())
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["kill"])
@guard_handler("cmd_kill")
def cmd_kill(message):
    if not is_admin_msg(message):
        return
    parts = message.text.split()
    if len(parts) != 2 or not parts[1].isdigit():
        bot.reply_to(message, "Format salah. Gunakan: <code>/kill 1234</code>")
        return
    ok, msg = manager.kill_pid(manager.get_active_node(), int(parts[1]))
    bot.reply_to(message, f"{'✅' if ok else '❌'} {msg}")


@bot.message_handler(commands=["ban"])
@guard_handler("cmd_ban")
def cmd_ban(message):
    if not is_admin_msg(message):
        return
    parts = message.text.split()
    if len(parts) != 2:
        bot.reply_to(message, "Format salah. Gunakan: <code>/ban 1.2.3.4</code>")
        return
    ok, msg = manager.ufw_ban(manager.get_active_node(), parts[1])
    if ok:
        record_ban_event()
    bot.reply_to(message, f"{'🚫' if ok else '❌'} {msg}")


@bot.message_handler(commands=["unban"])
@guard_handler("cmd_unban")
def cmd_unban(message):
    if not is_admin_msg(message):
        return
    parts = message.text.split()
    if len(parts) != 2:
        bot.reply_to(message, "Format salah. Gunakan: <code>/unban 1.2.3.4</code>")
        return
    ok, msg = manager.ufw_unban(manager.get_active_node(), parts[1])
    bot.reply_to(message, f"{'✅' if ok else '❌'} {msg}")


@bot.message_handler(commands=["reboot"])
@guard_handler("cmd_reboot")
def cmd_reboot(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    node = manager.get_active_node()
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        types.InlineKeyboardButton("⚠️ Ya, Reboot", callback_data=f"rb:c:{node['id']}"),
        types.InlineKeyboardButton("❌ Batal", callback_data="m:home"),
    )
    card = format_card(
        "⚠️ KONFIRMASI REBOOT DARURAT",
        esc(node["name"]),
        f"Anda yakin ingin me-restart server <b>{esc(node['name'])}</b> (<code>{esc(node['host'])}</code>)?",
    )
    bot.reply_to(message, card, reply_markup=kb)


# =============================================================================
# INLINE CALLBACK HANDLER (SMOOTH IN-PLACE DASHBOARD)
# =============================================================================
@bot.callback_query_handler(func=lambda call: True)
@guard_handler("handle_callbacks")
def handle_callbacks(call):
    global AUTO_BLOCK_TAT, AUTO_HEAL_WATCHDOG, AUTO_HARDEN_SSH_KEYONLY, AUTO_HEAL_AUTH_KEYS, AUTO_KILL_MINER, AUTO_KILL_HIGH_CPU, AUTO_UPDATE_BOT, AUTO_BACKUP_ENABLED, AUTO_BACKUP_INTERVAL_SEC, AUTO_BACKUP_LABEL
    if not is_admin_call(call):
        safe_answer_callback(call.id, "⛔ Akses ditolak.", show_alert=True)
        return

    data = call.data or ""
    msg_id = call.message.message_id if call.message else None
    safe_answer_callback(call.id)

    if data.startswith("m:") and data != "m:term":
        reset_wizards(lock_terminal=True, keep_backup_pending=(data == "m:backup"))

    active = manager.get_active_node()

    # --- Dashboard & Monitoring Menus ---
    if data == "m:home":
        text, kb = get_dashboard_view()
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "m:tat":
        text, kb = get_tat_view(active)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "m:wl":
        reset_wizards(lock_terminal=True)
        text, kb = get_whitelist_view()
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "wl:delmenu":
        wl = get_whitelist_snapshot()
        perm_set = {x.lower() for x in wl.get("permanent_procs", [])}
        has_del = bool([p for p in wl["procs"] if p.lower() not in perm_set] or wl["ports"] or wl["ips"])
        body_del = (
            "Setelah dihapus, item tersebut akan kembali dipantau secara normal.\n"
            "<i>(Proses SlowDNS bertanda 🔒 bersifat permanen &amp; tidak ditampilkan di sini.)</i>"
            if has_del
            else "ℹ️ Tidak ada item whitelist tambahan yang bisa dihapus (hanya tersisa Whitelist Permanen SlowDNS 🔒)."
        )
        card = format_card(
            "🗑️ HAPUS ITEM WHITELIST",
            "Klik item yang ingin dicabut dari pengecualian",
            body_del,
        )
        render_screen(ADMIN_CHAT_ID, card, build_whitelist_delete_keyboard(wl), msg_id)
    elif data.startswith("wl:add:"):
        kind = data.split(":", 2)[2]
        if kind not in ("proc", "port", "ip"):
            return
        reset_wizards(lock_terminal=True)
        with state_lock:
            wl_wizard["kind"] = kind
        prompts = {
            "proc": ("⚙️ TAMBAH WHITELIST PROSES", "Masukkan <b>nama proses</b> yang ingin dikecualikan.\n<i>Contoh:</i> <code>dns-vless-serve</code> atau <code>xray</code>"),
            "port": ("🔌 TAMBAH WHITELIST PORT", "Masukkan <b>nomor port</b> (1–65535) yang ingin dikecualikan dari alert mining.\n<i>Contoh:</i> <code>8888</code>"),
            "ip": ("🌐 TAMBAH WHITELIST IP", "Masukkan <b>alamat IP</b> terpercaya yang ingin dikecualikan.\n<i>Contoh:</i> <code>140.213.140.140</code>"),
        }
        title, body_p = prompts[kind]
        kb = types.InlineKeyboardMarkup()
        kb.add(types.InlineKeyboardButton("❌ Batal", callback_data="m:wl"))
        render_screen(ADMIN_CHAT_ID, format_card(title, "Kirim nilai di chat ini", body_p), kb, msg_id)
    elif data.startswith("wl:ap:"):
        proc_val = data.split(":", 2)[2]
        ok, msg = add_whitelist_item("proc", proc_val)
        safe_send(f"{'✅' if ok else '❌'} {msg}")
    elif data.startswith("wl:ao:"):
        port_val = data.split(":", 2)[2]
        ok, msg = add_whitelist_item("port", port_val)
        safe_send(f"{'✅' if ok else '❌'} {msg}")
    elif data.startswith("wl:ai:"):
        ip_val = data.split(":", 2)[2]
        ok, msg = add_whitelist_item("ip", ip_val)
        safe_send(f"{'✅' if ok else '❌'} {msg}")
    elif data.startswith("wl:dp:") or data.startswith("wl:do:") or data.startswith("wl:di:"):
        prefix, idx_s = data.rsplit(":", 1)
        kind_map = {"wl:dp": "proc", "wl:do": "port", "wl:di": "ip"}
        if idx_s.isdigit():
            ok, msg = remove_whitelist_item(kind_map[prefix], int(idx_s))
            safe_send(f"{'🗑️' if ok else '❌'} {msg}")
        text, kb = get_whitelist_view()
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "m:update":
        text, kb = get_update_view()
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "upd:confirm":
        trigger_self_update(ADMIN_CHAT_ID)
    elif data == "m:status":
        text, kb = get_status_view(active)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "m:top":
        text, kb = get_top_view(active)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "m:net":
        text, kb = get_bandwidth_view(active)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "m:conn":
        text, kb = get_connections_view(active)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "m:who":
        text, kb = get_who_view(active)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "m:svc":
        text, kb = get_services_view(active)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "m:audit":
        text, kb = get_audit_view(active)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "m:reboot":
        kb = types.InlineKeyboardMarkup(row_width=2)
        kb.add(
            types.InlineKeyboardButton("⚠️ Ya, Reboot Sekarang", callback_data=f"rb:c:{active['id']}"),
            types.InlineKeyboardButton("❌ Batal", callback_data="m:home"),
        )
        card = format_card(
            "⚠️ KONFIRMASI REBOOT DARURAT",
            esc(active["name"]),
            f"Anda yakin ingin me-restart <b>{esc(active['name'])}</b> (<code>{esc(active['host'])}</code>)?",
        )
        render_screen(ADMIN_CHAT_ID, card, kb, msg_id)
    elif data == "m:term":
        prompt_terminal_access(ADMIN_CHAT_ID, msg_id)

    # --- TAT Guard Actions ---
    elif data == "tat:toggle":
        AUTO_BLOCK_TAT = not AUTO_BLOCK_TAT
        update_env_key("AUTO_BLOCK_TAT", "true" if AUTO_BLOCK_TAT else "false")
        text, kb = get_tat_view(active)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    # --- Security Hub, Watchdog, Stealth Scan, Ports, Patch, Panic Mode, Backup ---
    elif data == "m:sddiag":
        text, kb = get_slowdns_diag_view()
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data.startswith("sd:ufw:"):
        nid = data.split(":", 2)[2]
        node = manager.get_node(nid) or active
        ok, msg = manager.apply_slowdns_ufw_ports(node)
        safe_send(f"{'✅' if ok else '❌'} {msg}")
        text, kb = get_slowdns_diag_view()
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "sd:ufwall":
        results = []
        for n in manager.list_nodes():
            ok, msg = manager.apply_slowdns_ufw_ports(n)
            results.append(f"{'✅' if ok else '❌'} {msg}")
        safe_send("🌐 <b>Hasil Buka 7 Port SlowDNS (Semua VPS):</b>\n" + "\n".join(results))
        text, kb = get_slowdns_diag_view()
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "sd:wl":
        ensure_slowdns_whitelist()
        procs_html = ", ".join(f"<code>{esc(p)}</code>" for p in PERMANENT_SLOWDNS_PROCS)
        safe_send(f"✅ <b>Whitelist SlowDNS Permanen aktif!</b>\nProses terlindungi: {procs_html}")
        text, kb = get_slowdns_diag_view()
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "sd:fixall":
        ensure_slowdns_whitelist()
        results = ["✅ Whitelist Permanen SlowDNS (<code>dns-vless-serve, dns-vless-hc-bi, dns-vless-1ft-b, dns-vless-bot</code>) tersinkronkan."]
        for n in manager.list_nodes():
            ok, msg = manager.apply_slowdns_ufw_ports(n)
            results.append(f"{'✅' if ok else '❌'} {msg}")
        safe_send("⚡ <b>Hasil Perbaikan Lengkap SlowDNS:</b>\n" + "\n".join(results))
        text, kb = get_slowdns_diag_view()
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "m:sec":
        text, kb = get_security_hub_view(active)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "m:panic":
        text, kb = get_panic_view(active)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "m:backup":
        text, kb = get_backup_view()
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "bk:run":
        ok, res = send_encrypted_backup_now(is_auto=False)
        if not ok:
            safe_send(f"❌ Gagal membuat backup: <code>{esc(res)}</code>")
    elif data == "bk:toggle":
        with state_lock:
            backup_wizard["awaiting_interval"] = False
        if AUTO_BACKUP_ENABLED:
            # Matikan Auto-Backup & reset jadwal agar selalu wajib set saat ON kembali
            AUTO_BACKUP_ENABLED = False
            AUTO_BACKUP_INTERVAL_SEC = 0
            AUTO_BACKUP_LABEL = ""
            update_env_key("AUTO_BACKUP_ENABLED", "false")
            update_env_key("AUTO_BACKUP_INTERVAL_SEC", "0")
            update_env_key("AUTO_BACKUP_LABEL", "")
        else:
            # Aktifkan sementara (menunggu user pilih jadwal; jika tidak diset -> tetap dianggap OFF!)
            AUTO_BACKUP_ENABLED = True
        text, kb = get_backup_view()
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data.startswith("bk:set:"):
        if not AUTO_BACKUP_ENABLED:
            safe_send("⚠️ Aktifkan <b>Auto-Backup (ON)</b> terlebih dahulu untuk mengatur jadwal.")
            return
        preset = data.split(":", 2)[2]
        ok, sec, label = parse_backup_interval(preset)
        if not ok:
            safe_send(f"❌ {label}")
            return
        AUTO_BACKUP_INTERVAL_SEC = sec
        AUTO_BACKUP_LABEL = label
        update_env_key("AUTO_BACKUP_ENABLED", "true")
        update_env_key("AUTO_BACKUP_INTERVAL_SEC", str(sec))
        update_env_key("AUTO_BACKUP_LABEL", label)
        if get_last_auto_backup_ts() <= 0:
            set_last_auto_backup_ts(time.time())
        text, kb = get_backup_view()
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "bk:custom":
        if not AUTO_BACKUP_ENABLED:
            safe_send("⚠️ Aktifkan <b>Auto-Backup (ON)</b> terlebih dahulu untuk mengatur jadwal.")
            return
        reset_wizards(lock_terminal=True, keep_backup_pending=True)
        with state_lock:
            backup_wizard["awaiting_interval"] = True
        kb = types.InlineKeyboardMarkup()
        kb.add(types.InlineKeyboardButton("❌ Batal", callback_data="m:backup"))
        card = format_card(
            "⌨️ ATUR JADWAL AUTO-BACKUP CUSTOM",
            "Bebas pilih setiap berapa jam maupun hari",
            "Ketik interval backup yang Anda inginkan di chat ini:\n"
            "• <b>Per Jam:</b> <code>4 jam</code>, <code>6j</code>, <code>12 jam</code>, <code>18j</code>\n"
            "• <b>Per Hari:</b> <code>1 hari</code>, <code>2d</code>, <code>5 hari</code>, <code>14 hari</code>\n\n"
            "<blockquote>ℹ️ Minimal 1 jam, maksimal 365 hari. Jika dibatalkan tanpa jadwal, Auto-Backup otomatis kembali OFF.</blockquote>",
        )
        render_screen(ADMIN_CHAT_ID, card, kb, msg_id)
    elif data == "upd:toggle":
        AUTO_UPDATE_BOT = not AUTO_UPDATE_BOT
        update_env_key("AUTO_UPDATE_BOT", "true" if AUTO_UPDATE_BOT else "false")
        text, kb = get_update_view()
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "sec:akmtoggle":
        AUTO_KILL_MINER = not AUTO_KILL_MINER
        update_env_key("AUTO_KILL_MINER", "true" if AUTO_KILL_MINER else "false")
        text, kb = get_security_hub_view(active)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "sec:akctoggle":
        AUTO_KILL_HIGH_CPU = not AUTO_KILL_HIGH_CPU
        update_env_key("AUTO_KILL_HIGH_CPU", "true" if AUTO_KILL_HIGH_CPU else "false")
        text, kb = get_security_hub_view(active)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "sec:sshtoggle":
        AUTO_HARDEN_SSH_KEYONLY = not AUTO_HARDEN_SSH_KEYONLY
        update_env_key("AUTO_HARDEN_SSH_KEYONLY", "true" if AUTO_HARDEN_SSH_KEYONLY else "false")
        text, kb = get_watchdog_view(active)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "sec:aktoggle":
        AUTO_HEAL_AUTH_KEYS = not AUTO_HEAL_AUTH_KEYS
        update_env_key("AUTO_HEAL_AUTH_KEYS", "true" if AUTO_HEAL_AUTH_KEYS else "false")
        text, kb = get_auth_keys_view(active)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data.startswith("sec:ak:"):
        nid = data.split(":", 2)[2]
        node = manager.get_node(nid) or active
        text, kb = get_auth_keys_view(node)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data.startswith("sec:aksync:"):
        nid = data.split(":", 2)[2]
        node = manager.get_node(nid) or active
        ok, keys = manager.sync_auth_keys_whitelist(node)
        if ok:
            safe_send(f"✅ Berhasil menyimpan <b>{len(keys)}</b> SSH key terpercaya di <b>{esc(node['name'])}</b>.")
        else:
            safe_send(f"⚠️ Tidak ditemukan SSH public key valid di <code>/root/.ssh/authorized_keys</code> pada <b>{esc(node['name'])}</b>.")
        text, kb = get_auth_keys_view(node)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data.startswith("sec:akheal:"):
        nid = data.split(":", 2)[2]
        node = manager.get_node(nid) or active
        res = manager.check_and_heal_auth_keys(node, auto_heal=True)
        if res["status"] == "healed":
            safe_send(
                f"🔑 <b>[{esc(node['name'])}] Auto-Heal authorized_keys selesai!</b>\n"
                f"• Key asing dihapus: <code>{len(res['foreign'])}</code>\n"
                f"• Key sah dipulihkan: <code>{len(res['missing'])}</code>"
            )
        else:
            safe_send(f"✅ <b>[{esc(node['name'])}]</b> <code>authorized_keys</code> sudah bersih &amp; sesuai whitelist.")
        text, kb = get_auth_keys_view(node)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data.startswith("sec:guard:"):
        nid = data.split(":", 2)[2]
        node = manager.get_node(nid) or active
        wl_procs, _, _ = get_whitelist_sets()
        acts = manager.run_security_guard(node, wl_procs)
        ak_res = manager.check_and_heal_auth_keys(node, auto_heal=AUTO_HEAL_AUTH_KEYS)
        if ak_res["status"] == "healed":
            acts.append(f"Auto-Heal authorized_keys (hapus {len(ak_res['foreign'])} key asing)")
        body = (
            f"{node_label_line(node)}\n\n"
            + ("\n".join(f"• ✅ {esc(a)}" for a in acts) if acts else "✅ <b>Bersih!</b> Tidak ditemukan backdoor, miner, proses siluman, cron jahat, maupun SSH key asing.")
        )
        card = format_card(f"🧹 [{esc(node['name'])}] SECURITY-GUARD SCAN", "Pemindaian &amp; Pembersihan Instan", body)
        render_screen(ADMIN_CHAT_ID, card, build_back_refresh_keyboard("m:sec"), msg_id)
    elif data.startswith("sec:uadisable:"):
        nid = data.split(":", 2)[2]
        node = manager.get_node(nid) or active
        ok, msg = manager.disable_auto_patch(node)
        safe_send(msg if ok else f"❌ {msg}")
        text, kb = get_patch_view(node)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data.startswith("tat:ci:"):
        nid = data.split(":", 2)[2]
        node = manager.get_node(nid) or active
        ok, msg = manager.mask_cloud_init(node)
        safe_send(f"{'✅' if ok else '❌'} {msg}")
        text, kb = get_tat_view(node)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "sec:wdtoggle":
        AUTO_HEAL_WATCHDOG = not AUTO_HEAL_WATCHDOG
        update_env_key("AUTO_HEAL_WATCHDOG", "true" if AUTO_HEAL_WATCHDOG else "false")
        text, kb = get_security_hub_view(active)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data.startswith("sec:stealth:"):
        nid = data.split(":", 2)[2]
        node = manager.get_node(nid) or active
        text, kb = get_stealth_view(node)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data.startswith("sec:ports:"):
        nid = data.split(":", 2)[2]
        node = manager.get_node(nid) or active
        text, kb = get_ports_view(node)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data.startswith("sec:portsrst:"):
        nid = data.split(":", 2)[2]
        node = manager.get_node(nid) or active
        try:
            manager.reset_ports_baseline(node)
            safe_send(f"✅ Baseline Port LISTEN untuk <b>{esc(node['name'])}</b> telah diperbarui.")
            text, kb = get_ports_view(node)
            render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
        except Exception as e:
            safe_send(f"❌ Gagal reset baseline port: <code>{esc(e)}</code>")
    elif data.startswith("sec:wd:"):
        nid = data.split(":", 2)[2]
        node = manager.get_node(nid) or active
        text, kb = get_watchdog_view(node)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data.startswith("sec:wdheal:"):
        nid = data.split(":", 2)[2]
        node = manager.get_node(nid) or active
        _, acts = manager.heal_watchdog(node, fix_ufw=True, fix_f2b=True, fix_ssh_pw=False)
        safe_send(f"🛠️ <b>[{esc(node['name'])}] Hasil Watchdog Heal:</b>\n" + "\n".join(acts))
        text, kb = get_watchdog_view(node)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data.startswith("sec:wdssh:"):
        nid = data.split(":", 2)[2]
        node = manager.get_node(nid) or active
        _, acts = manager.heal_watchdog(node, fix_ufw=False, fix_f2b=False, fix_ssh_pw=True)
        safe_send(f"🔒 <b>[{esc(node['name'])}] SSH Hardening:</b>\n" + "\n".join(acts))
        text, kb = get_watchdog_view(node)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data.startswith("sec:wdmute:"):
        nid = data.split(":", 2)[2]
        node = manager.get_node(nid)
        if not node:
            return
        manager.set_ssh_pw_muted(nid, True)
        kb = types.InlineKeyboardMarkup(row_width=2)
        kb.add(
            types.InlineKeyboardButton("🔔 Aktifkan Kembali", callback_data=f"sec:wdmutetog:{nid}"),
            types.InlineKeyboardButton("🛡️ Panel Watchdog", callback_data=f"sec:wd:{nid}"),
        )
        card = format_card(
            f"🔕 [{esc(node['name'])}] NOTIF SSH PASSWORD DIMATIKAN",
            f"VPS: {esc(node['name'])} ({esc(node['host'])}) • Pengaturan Per-VPS",
            f"{node_label_line(node)}\n\n"
            f"• Notifikasi <code>⚠️ SSH PasswordAuthentication: YES</code> <b>dimatikan khusus untuk VPS ini saja</b>.\n"
            f"• Notifikasi pada <b>VPS lain tetap aktif</b> seperti biasa.\n"
            f"• Notifikasi <b>UFW</b> &amp; <b>Fail2Ban</b> pada VPS ini tetap aktif.\n\n"
            f"<blockquote>💡 Anda bisa menyalakannya kembali kapan saja lewat tombol di bawah atau menu <b>🧰 Security Hub → 🛡️ Watchdog</b>.</blockquote>",
        )
        safe_send(card, reply_markup=kb)
    elif data.startswith("sec:wdmutetog:"):
        nid = data.split(":", 2)[2]
        node = manager.get_node(nid) or active
        now_muted = manager.toggle_ssh_pw_muted(node["id"])
        if now_muted:
            safe_send(
                f"🔕 Notifikasi <code>SSH PasswordAuthentication: YES</code> <b>dimatikan khusus untuk {esc(node['name'])}</b>. "
                f"VPS lain tetap aktif, dan alert UFW/Fail2Ban di VPS ini tetap berjalan."
            )
        else:
            safe_send(f"🔔 Notifikasi <code>SSH PasswordAuthentication: YES</code> <b>diaktifkan kembali</b> untuk <b>{esc(node['name'])}</b>.")
        text, kb = get_watchdog_view(node)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data.startswith("sec:patch:"):
        nid = data.split(":", 2)[2]
        node = manager.get_node(nid) or active
        text, kb = get_patch_view(node)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data.startswith("sec:uaenable:"):
        nid = data.split(":", 2)[2]
        node = manager.get_node(nid) or active
        pmsg = safe_send(f"⏳ Mengaktifkan <code>unattended-upgrades</code> di <b>{esc(node['name'])}</b>...")
        ok, msg = manager.enable_auto_patch(node)
        render_screen(ADMIN_CHAT_ID, f"{'✅' if ok else '❌'} {msg}", build_back_refresh_keyboard(f"sec:patch:{node['id']}"), pmsg.message_id if pmsg else None)
    elif data.startswith("sec:patchrun:"):
        nid = data.split(":", 2)[2]
        node = manager.get_node(nid) or active
        pmsg = safe_send(f"⏳ <b>Menjalankan Security Update OS di {esc(node['name'])}...</b>\n<i>Proses apt upgrade dapat memakan waktu 30–180 detik.</i>")
        ok, msg = manager.run_security_patch(node)
        render_screen(ADMIN_CHAT_ID, f"{'✅' if ok else '⚠️'} {msg}", build_back_refresh_keyboard(f"sec:patch:{node['id']}"), pmsg.message_id if pmsg else None)
    elif data.startswith("pn:ask:"):
        nid = data.split(":", 2)[2]
        node = manager.get_node(nid) or active
        kb = types.InlineKeyboardMarkup(row_width=2)
        kb.add(
            types.InlineKeyboardButton("🚨 YA, LOCKDOWN SEKARANG", callback_data=f"pn:on:{node['id']}"),
            types.InlineKeyboardButton("❌ Batal", callback_data="m:panic"),
        )
        card = format_card(
            f"🚨 KONFIRMASI PANIC MODE — {esc(node['name'])}",
            f"VPS: {esc(node['name'])} ({esc(node['host'])})",
            "Tindakan ini akan langsung <b>me-kick semua sesi SSH</b>, mengunci terminal bot, dan <b>menutup port SSH dari publik</b> (hanya IP Whitelist yang diizinkan).\n\nYakin aktifkan sekarang?",
        )
        render_screen(ADMIN_CHAT_ID, card, kb, msg_id)
    elif data.startswith("pn:on:"):
        nid = data.split(":", 2)[2]
        node = manager.get_node(nid) or active
        lock_terminal_session()
        _, _, wl_ips = get_whitelist_sets()
        bot_ip = manager.get_node("local")["host"]
        ok, msg = manager.activate_panic_mode(node, wl_ips, bot_ip)
        safe_send(msg if ok else f"❌ {msg}")
        text, kb = get_panic_view(node)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data.startswith("pn:off:"):
        nid = data.split(":", 2)[2]
        node = manager.get_node(nid) or active
        ok, msg = manager.deactivate_panic_mode(node)
        safe_send(msg if ok else f"❌ {msg}")
        text, kb = get_panic_view(node)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data.startswith("tat:killall:"):
        nid = data.split(":", 2)[2]
        node = manager.get_node(nid) or active
        ok, msg = manager.kill_and_mask_all_cloud_agents(node)
        safe_send(f"{'✅' if ok else '❌'} {msg}")
        text, kb = get_tat_view(node)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data.startswith("tat:kill:"):
        parts = data.split(":", 2)
        if len(parts) != 3:
            return
        node = manager.get_node(parts[2])
        if not node:
            return
        ok, msg = manager.kill_and_mask_tat(node)
        # Sekalian blokir IP penyerang TAT yang dikenal
        for bad_ip in KNOWN_ATTACKER_IPS:
            ok_b, _ = manager.ufw_ban(node, bad_ip)
            if ok_b:
                record_ban_event()
        safe_send(f"{'✅' if ok else '❌'} {msg}")
        text, kb = get_tat_view(node)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data.startswith("tat:clean:"):
        parts = data.split(":", 2)
        if len(parts) != 3:
            return
        node = manager.get_node(parts[2])
        if not node:
            return
        ok, msg = manager.clean_tat_artifacts(node)
        safe_send(f"{'🧹' if ok else '❌'} {msg}")
        text, kb = get_tat_view(node)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)

    # --- SSH Session Kick Actions ---
    elif data.startswith("sk:"):
        parts = data.split(":", 2)
        if len(parts) != 3:
            return
        _, nid, tty_safe = parts
        node = manager.get_node(nid)
        if not node:
            return
        ok, msg = manager.kick_ssh_session(node, tty_safe)
        safe_send(f"{'👢' if ok else '❌'} {msg}")
        text, kb = get_who_view(node)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data.startswith("ska:"):
        parts = data.split(":", 1)
        if len(parts) != 2:
            return
        node = manager.get_node(parts[1])
        if not node:
            return
        kb = types.InlineKeyboardMarkup(row_width=2)
        kb.add(
            types.InlineKeyboardButton("👢 Ya, Kick Semua", callback_data=f"skac:{node['id']}"),
            types.InlineKeyboardButton("❌ Batal", callback_data="m:who"),
        )
        card = format_card(
            "👢 KONFIRMASI KICK SEMUA SESI SSH",
            esc(node["name"]),
            "Semua koneksi terminal SSH aktif di server ini akan diputus paksa dan wajib login ulang.\nLanjutkan?",
        )
        render_screen(ADMIN_CHAT_ID, card, kb, msg_id)
    elif data.startswith("skac:"):
        parts = data.split(":", 1)
        if len(parts) != 2:
            return
        node = manager.get_node(parts[1])
        if not node:
            return
        ok, msg = manager.kick_all_ssh_sessions(node)
        safe_send(f"{'👢' if ok else '❌'} {msg}")
        text, kb = get_who_view(node)
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)

    # --- Multi-VPS Management ---
    elif data == "v:list":
        reset_wizards(lock_terminal=True)
        nodes = manager.list_nodes()
        card = format_card(
            "🖥️ PILIH &amp; KELOLA VPS",
            f"Total: {len(nodes)} server • Aktif: {esc(active['name'])}",
            "Klik server untuk berpindah target kontrol (terminal otomatis mengunci ulang saat pindah VPS), atau tambahkan VPS baru.",
        )
        render_screen(ADMIN_CHAT_ID, card, build_vps_list_keyboard(nodes, active["id"]), msg_id)
    elif data == "v:manage":
        reset_wizards(lock_terminal=True)
        nodes = manager.list_nodes()
        remote_count = len([n for n in nodes if n["type"] != "local"])
        body = (
            f"Terdapat <b>{remote_count}</b> VPS remote tersimpan.\n"
            "Pilih <b>Info</b> untuk tes SSH / pasang alert login, atau <b>Hapus</b> untuk menghapus server."
            if remote_count > 0
            else "Belum ada VPS remote yang ditambahkan. Klik <b>➕ Tambah VPS</b> untuk memulai."
        )
        card = format_card("🛠️ KELOLA VPS REMOTE", "Encrypted SSH Vault", body)
        render_screen(ADMIN_CHAT_ID, card, build_vps_manage_keyboard(nodes), msg_id)
    elif data.startswith("v:ren:"):
        parts = data.split(":", 2)
        if len(parts) != 3:
            return
        nid = parts[2]
        node = manager.get_node(nid)
        if not node:
            return
        reset_wizards(lock_terminal=True)
        with state_lock:
            rename_vps_wizard["node_id"] = nid
        kb = types.InlineKeyboardMarkup()
        kb.add(types.InlineKeyboardButton("❌ Batal", callback_data="v:manage"))
        card = format_card(
            "✏️ UBAH NAMA LABEL VPS",
            f"Saat ini: {esc(node['name'])} ({esc(node['host'])})",
            "Kirim <b>Nama Baru</b> untuk VPS ini (maksimal 24 karakter).\n"
            "<i>Contoh:</i> <code>VPS-Tencent-Utama</code> atau <code>SD-DO-SG</code>\n\n"
            "<blockquote>💡 Nama ini akan otomatis tampil di judul setiap notifikasi bot agar Anda langsung tahu alert berasal dari VPS mana.</blockquote>",
        )
        render_screen(ADMIN_CHAT_ID, card, kb, msg_id)
    elif data.startswith("v:sel:"):
        parts = data.split(":", 2)
        if len(parts) != 3:
            return
        reset_wizards(lock_terminal=True)
        chosen = manager.set_active_node(parts[2])
        if chosen:
            text, kb = get_dashboard_view()
            render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data.startswith("v:info:"):
        parts = data.split(":", 2)
        if len(parts) != 3:
            return
        nid = parts[2]
        node = manager.get_node(nid)
        if not node:
            return
        auth_label = "🔑 SSH Private Key" if node.get("auth_type") == "key" else "🔐 Password"
        card = format_card(
            f"🔎 DETAIL SERVER — {esc(node['name'])}",
            "Remote VPS Node",
            f"• <b>Host / IP:</b> <code>{esc(node['host'])}</code>\n"
            f"• <b>Port SSH:</b> <code>{node['port']}</code>\n"
            f"• <b>Username:</b> <code>{esc(node['username'])}</code>\n"
            f"• <b>Autentikasi:</b> {auth_label}",
        )
        render_screen(ADMIN_CHAT_ID, card, build_vps_detail_keyboard(nid), msg_id)
    elif data.startswith("v:test:"):
        parts = data.split(":", 2)
        if len(parts) != 3:
            return
        nid = parts[2]
        node = manager.get_node(nid)
        if not node:
            return
        ok, info = manager.test_connection(node)
        status_title = "🟢 KONEKSI SSH SUKSES" if ok else "🔴 KONEKSI SSH GAGAL"
        card = format_card(
            status_title,
            f"{esc(node['name'])} ({esc(node['host'])}:{node['port']})",
            f"<pre>{esc(info)}</pre>",
        )
        render_screen(ADMIN_CHAT_ID, card, build_vps_detail_keyboard(nid), msg_id)
    elif data.startswith("v:sshhook:"):
        parts = data.split(":", 2)
        if len(parts) != 3:
            return
        nid = parts[2]
        node = manager.get_node(nid)
        if not node:
            return
        ok, msg = manager.install_ssh_alert_hook(node, BOT_TOKEN, ADMIN_CHAT_ID)
        card = format_card(
            "🔔 PASANG SSH LOGIN ALERT",
            esc(node["name"]),
            f"{'✅' if ok else '❌'} {msg}",
        )
        render_screen(ADMIN_CHAT_ID, card, build_vps_detail_keyboard(nid), msg_id)
    elif data.startswith("v:delask:"):
        parts = data.split(":", 2)
        if len(parts) != 3:
            return
        nid = parts[2]
        node = manager.get_node(nid)
        if not node:
            return
        kb = types.InlineKeyboardMarkup(row_width=2)
        kb.add(
            types.InlineKeyboardButton("🗑️ Ya, Hapus", callback_data=f"v:delok:{nid}"),
            types.InlineKeyboardButton("❌ Batal", callback_data="v:manage"),
        )
        card = format_card(
            "🗑️ KONFIRMASI HAPUS VPS",
            esc(node["name"]),
            f"Hapus <b>{esc(node['name'])}</b> (<code>{esc(node['host'])}</code>) dari daftar bot?\n"
            "<i>Ini hanya menghapus koneksi dari bot, tidak menghapus data di server VPS Anda.</i>",
        )
        render_screen(ADMIN_CHAT_ID, card, kb, msg_id)
    elif data.startswith("v:delok:"):
        parts = data.split(":", 2)
        if len(parts) != 3:
            return
        lock_terminal_session()
        manager.remove_remote_node(parts[2])
        nodes = manager.list_nodes()
        card = format_card("✅ VPS DIHAPUS", "Server dihapus dari vault bot", "Pilih server lain atau tambahkan VPS baru.")
        render_screen(ADMIN_CHAT_ID, card, build_vps_manage_keyboard(nodes), msg_id)
    elif data == "v:add":
        start_add_vps_wizard(ADMIN_CHAT_ID, msg_id)
    elif data == "v:cancel":
        reset_wizards(lock_terminal=True)
        text, kb = get_dashboard_view()
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "v:auth:password":
        with state_lock:
            add_vps_wizard["data"]["auth_type"] = "password"
            add_vps_wizard["step"] = "password"
            vname = add_vps_wizard["data"].get("name", "VPS Baru")
        kb = types.InlineKeyboardMarkup()
        kb.add(types.InlineKeyboardButton("❌ Batal", callback_data="v:cancel"))
        card = format_card(
            "🔐 INPUT PASSWORD SSH  •  Langkah 5/5",
            esc(vname),
            "Kirim <b>Password SSH</b> VPS tersebut sekarang.\n"
            "<blockquote>🛡️ Pesan password Anda akan langsung dihapus otomatis dan disimpan terenkripsi.</blockquote>",
        )
        render_screen(ADMIN_CHAT_ID, card, kb, msg_id)
    elif data == "v:auth:key":
        with state_lock:
            add_vps_wizard["data"]["auth_type"] = "key"
            add_vps_wizard["step"] = "key"
            vname = add_vps_wizard["data"].get("name", "VPS Baru")
        kb = types.InlineKeyboardMarkup()
        kb.add(types.InlineKeyboardButton("❌ Batal", callback_data="v:cancel"))
        card = format_card(
            "🔑 INPUT SSH PRIVATE KEY  •  Langkah 5/5",
            esc(vname),
            "Anda bisa <b>paste teks Private Key</b> (<code>-----BEGIN OPENSSH PRIVATE KEY-----</code>) atau <b>kirim langsung file key</b> (<code>id_ed25519</code> / <code>.pem</code>).\n"
            "<blockquote>🛡️ Pesan/file key Anda akan langsung dihapus otomatis dari chat dan disimpan terenkripsi.</blockquote>",
        )
        render_screen(ADMIN_CHAT_ID, card, kb, msg_id)
    elif data == "v:key:nopass":
        with state_lock:
            if add_vps_wizard["step"] != "passphrase":
                return
            add_vps_wizard["data"]["passphrase"] = ""
        finalize_add_vps(ADMIN_CHAT_ID)

    # --- Terminal Actions ---
    elif data == "t:cancel":
        reset_wizards(lock_terminal=True)
        text, kb = get_dashboard_view()
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
    elif data == "t:lock":
        lock_terminal_session()
        text, kb = get_dashboard_view()
        render_screen(ADMIN_CHAT_ID, "🔒 <i>Terminal dikunci.</i>\n\n" + text, kb, msg_id)
    elif data.startswith("tc:"):
        if not is_terminal_unlocked(expected_node_id=active["id"]):
            safe_send("🔒 Sesi terminal terkunci. Klik <b>💻 Terminal VPS</b> untuk memasukkan password bot kembali.")
            return
        idx_s = data.split(":", 1)[1]
        if idx_s.isdigit() and 0 <= int(idx_s) < len(QUICK_TERM_COMMANDS):
            execute_terminal_command(ADMIN_CHAT_ID, QUICK_TERM_COMMANDS[int(idx_s)][1])

    # --- Quick Security Actions ---
    elif data.startswith("k:"):
        parts = data.split(":", 2)
        if len(parts) != 3:
            return
        _, nid, pid_s = parts
        node = manager.get_node(nid)
        if node and pid_s.isdigit():
            ok, msg = manager.kill_pid(node, int(pid_s))
            safe_send(f"{'✅' if ok else '❌'} <b>[{esc(node['name'])}]</b> {msg}")
    elif data.startswith("b:"):
        parts = data.split(":", 2)
        if len(parts) != 3:
            return
        _, nid, ip_s = parts
        node = manager.get_node(nid)
        if node:
            ok, msg = manager.ufw_ban(node, ip_s)
            if ok:
                record_ban_event()
            safe_send(f"{'🚫' if ok else '❌'} {msg}")
    elif data.startswith("u:"):
        parts = data.split(":", 2)
        if len(parts) != 3:
            return
        _, nid, ip_s = parts
        node = manager.get_node(nid)
        if node:
            ok, msg = manager.ufw_unban(node, ip_s)
            safe_send(f"{'✅' if ok else '❌'} {msg}")
    elif data.startswith("ar:"):
        parts = data.split(":", 1)
        if len(parts) != 2:
            return
        node = manager.get_node(parts[1])
        if node:
            try:
                manager.reset_audit_baseline(node)
                safe_send(f"✅ Baseline audit keamanan untuk <b>{esc(node['name'])}</b> telah diperbarui.")
            except Exception as e:
                safe_send(f"❌ Gagal reset baseline: <code>{esc(e)}</code>")
    elif data.startswith("rb:c:"):
        parts = data.split(":", 2)
        if len(parts) != 3:
            return
        node = manager.get_node(parts[2])
        if node:
            ok, msg = manager.reboot_node(node)
            safe_send(f"🔄 {msg}" if ok else f"❌ {msg}")


# =============================================================================
# DOCUMENT HANDLER (UPLOAD FILE PRIVATE KEY SSH)
# =============================================================================
@bot.message_handler(content_types=["document"])
@guard_handler("handle_document")
def handle_document(message):
    if not is_admin_msg(message):
        return
    with state_lock:
        step = add_vps_wizard["step"]
    if step != "key":
        return

    safe_delete(message.chat.id, message.message_id)
    try:
        file_info = bot.get_file(message.document.file_id)
        if file_info.file_size and file_info.file_size > 65536:
            safe_send("❌ File terlalu besar untuk sebuah SSH Private Key.")
            return
        downloaded = bot.download_file(file_info.file_path)
        key_text = downloaded.decode("utf-8", errors="strict").strip()
        if "PRIVATE KEY" not in key_text:
            safe_send("❌ File tidak terlihat seperti SSH Private Key yang valid.")
            return
        with state_lock:
            add_vps_wizard["data"]["private_key"] = key_text
            add_vps_wizard["step"] = "passphrase"
        kb = types.InlineKeyboardMarkup(row_width=1)
        kb.add(
            types.InlineKeyboardButton("⏭️ Tanpa Passphrase (Langsung Simpan)", callback_data="v:key:nopass"),
            types.InlineKeyboardButton("❌ Batal", callback_data="v:cancel"),
        )
        card = format_card(
            "🔑 PASSPHRASE PRIVATE KEY",
            "Opsional",
            "Private key berhasil diterima &amp; pesan file sudah dihapus.\n"
            "Jika key Anda memakai <b>passphrase</b>, kirim sekarang. Jika tidak, klik tombol di bawah.",
        )
        safe_send(card, reply_markup=kb)
    except Exception as e:
        safe_send(f"❌ Gagal membaca file key: <code>{esc(e)}</code>")


# =============================================================================
# FREE-TEXT HANDLER
# =============================================================================
@bot.message_handler(func=lambda m: True, content_types=["text"])
@guard_handler("handle_text_messages")
def handle_text_messages(message):
    if not is_admin_msg(message):
        return

    text = (message.text or "").strip()
    if not text:
        return

    with state_lock:
        wiz_step = add_vps_wizard["step"]
        wl_kind = wl_wizard["kind"]
        ren_nid = rename_vps_wizard["node_id"]
        bk_await = backup_wizard["awaiting_interval"]
        awaiting_pw = term_state["awaiting_pw"]
        mode_active = term_state["mode_active"]

    # Abaikan teks diawali "/" kecuali sedang di Mode Terminal aktif (mis. /opt/script.sh) atau input password
    if text.startswith("/") and not (mode_active or awaiting_pw or wiz_step in ("password", "key", "passphrase")):
        return

    if bk_await:
        global AUTO_BACKUP_ENABLED, AUTO_BACKUP_INTERVAL_SEC, AUTO_BACKUP_LABEL
        with state_lock:
            backup_wizard["awaiting_interval"] = False
        if not AUTO_BACKUP_ENABLED:
            safe_send("⚠️ Auto-Backup sedang OFF. Aktifkan dulu di menu <b>💾 Backup Bot</b>.")
            return
        ok, sec, label = parse_backup_interval(text)
        if not ok:
            with state_lock:
                backup_wizard["awaiting_interval"] = True
            kb = types.InlineKeyboardMarkup()
            kb.add(types.InlineKeyboardButton("❌ Batal", callback_data="m:backup"))
            safe_send(f"❌ {label}", reply_markup=kb)
            return
        AUTO_BACKUP_INTERVAL_SEC = sec
        AUTO_BACKUP_LABEL = label
        update_env_key("AUTO_BACKUP_ENABLED", "true")
        update_env_key("AUTO_BACKUP_INTERVAL_SEC", str(sec))
        update_env_key("AUTO_BACKUP_LABEL", label)
        if get_last_auto_backup_ts() <= 0:
            set_last_auto_backup_ts(time.time())
        safe_send(f"✅ Jadwal <b>Auto-Backup</b> diatur setiap <b>{esc(label)}</b>.")
        b_txt, b_kb = get_backup_view()
        safe_send(b_txt, reply_markup=b_kb)
        return

    if ren_nid:
        with state_lock:
            rename_vps_wizard["node_id"] = None
        ok, res = manager.rename_node(ren_nid, text)
        if ok:
            if ren_nid == "local":
                update_env_key("LOCAL_VPS_NAME", res)
                extra = "\n<i>Nama VPS lokal juga disimpan ke .env sehingga notifikasi Login SSH lokal otomatis memakai nama baru ini.</i>"
            else:
                extra = "\n<i>Jika VPS ini memakai SSH Login Alert, klik tombol <b>🔔 Pasang SSH Alert</b> di detail VPS agar label login SSH ikut diperbarui.</i>"
            safe_send(f"✅ Nama server berhasil diubah menjadi <b>{esc(res)}</b>.{extra}")
        else:
            safe_send(f"❌ {esc(res)}")
        dash_txt, dash_kb = get_dashboard_view()
        safe_send(dash_txt, reply_markup=dash_kb)
        return

    if wl_kind:
        with state_lock:
            wl_wizard["kind"] = None
        ok, msg = add_whitelist_item(wl_kind, text)
        safe_send(f"{'✅' if ok else '❌'} {msg}")
        wl_txt, wl_kb = get_whitelist_view()
        safe_send(wl_txt, reply_markup=wl_kb)
        return

    if wiz_step:
        cancel_kb = types.InlineKeyboardMarkup()
        cancel_kb.add(types.InlineKeyboardButton("❌ Batal", callback_data="v:cancel"))

        if wiz_step == "name":
            with state_lock:
                add_vps_wizard["data"]["name"] = text[:24]
                add_vps_wizard["step"] = "host"
            card = format_card(
                "➕ TAMBAH VPS BARU  •  Langkah 2/5",
                f"Nama: {esc(text[:24])}",
                "Masukkan <b>IP Address atau Domain</b> VPS.\n<i>Contoh:</i> <code>103.150.10.25</code>",
            )
            safe_send(card, reply_markup=cancel_kb)
            return

        if wiz_step == "host":
            if any(ch.isspace() for ch in text) or len(text) > 253:
                safe_send("❌ IP/Domain tidak valid (tidak boleh mengandung spasi). Coba lagi:", reply_markup=cancel_kb)
                return
            with state_lock:
                add_vps_wizard["data"]["host"] = text
                add_vps_wizard["step"] = "port"
            card = format_card(
                "➕ TAMBAH VPS BARU  •  Langkah 3/5",
                f"Host: {esc(text)}",
                "Masukkan <b>Port SSH</b> VPS.\n<i>Contoh:</i> <code>22</code>",
            )
            safe_send(card, reply_markup=cancel_kb)
            return

        if wiz_step == "port":
            if not text.isdigit() or not (1 <= int(text) <= 65535):
                safe_send("❌ Port tidak valid. Masukkan angka 1–65535 (misal: <code>22</code>).", reply_markup=cancel_kb)
                return
            with state_lock:
                add_vps_wizard["data"]["port"] = int(text)
                add_vps_wizard["step"] = "username"
            card = format_card(
                "➕ TAMBAH VPS BARU  •  Langkah 4/5",
                f"Port SSH: {text}",
                "Masukkan <b>Username SSH</b> VPS.\n<i>Contoh:</i> <code>root</code> atau <code>ubuntu</code>",
            )
            safe_send(card, reply_markup=cancel_kb)
            return

        if wiz_step == "username":
            if any(ch.isspace() for ch in text) or len(text) > 64:
                safe_send("❌ Username tidak valid. Coba lagi:", reply_markup=cancel_kb)
                return
            with state_lock:
                add_vps_wizard["data"]["username"] = text
                add_vps_wizard["step"] = "auth_type"
            kb = types.InlineKeyboardMarkup(row_width=2)
            kb.add(
                types.InlineKeyboardButton("🔑 SSH Private Key", callback_data="v:auth:key"),
                types.InlineKeyboardButton("🔐 Password SSH", callback_data="v:auth:password"),
            )
            kb.add(types.InlineKeyboardButton("❌ Batal", callback_data="v:cancel"))
            card = format_card(
                "➕ TAMBAH VPS BARU  •  Langkah 5/5",
                f"User: {esc(text)}",
                "Pilih <b>Metode Login SSH</b> yang digunakan VPS ini:",
            )
            safe_send(card, reply_markup=kb)
            return

        if wiz_step == "password":
            safe_delete(message.chat.id, message.message_id)
            with state_lock:
                add_vps_wizard["data"]["password"] = text
            finalize_add_vps(message.chat.id)
            return

        if wiz_step == "key":
            safe_delete(message.chat.id, message.message_id)
            if "PRIVATE KEY" not in text:
                safe_send("❌ Teks tidak terlihat seperti SSH Private Key. Pastikan menyalin dari <code>-----BEGIN ... PRIVATE KEY-----</code> sampai <code>-----END ... PRIVATE KEY-----</code>.", reply_markup=cancel_kb)
                return
            with state_lock:
                add_vps_wizard["data"]["private_key"] = text
                add_vps_wizard["step"] = "passphrase"
            kb = types.InlineKeyboardMarkup(row_width=1)
            kb.add(
                types.InlineKeyboardButton("⏭️ Tanpa Passphrase (Langsung Simpan)", callback_data="v:key:nopass"),
                types.InlineKeyboardButton("❌ Batal", callback_data="v:cancel"),
            )
            card = format_card(
                "🔑 PASSPHRASE PRIVATE KEY",
                "Opsional",
                "Private key berhasil diterima &amp; pesan teks sudah dihapus.\n"
                "Jika key Anda memakai <b>passphrase</b>, kirim sekarang. Jika tidak, klik tombol di bawah.",
            )
            safe_send(card, reply_markup=kb)
            return

        if wiz_step == "passphrase":
            safe_delete(message.chat.id, message.message_id)
            with state_lock:
                add_vps_wizard["data"]["passphrase"] = text
            finalize_add_vps(message.chat.id)
            return

    if awaiting_pw:
        safe_delete(message.chat.id, message.message_id)
        if verify_terminal_password(text, TERMINAL_PASSWORD_HASH, TERMINAL_PASSWORD):
            active = manager.get_active_node()
            with state_lock:
                term_state["awaiting_pw"] = False
                term_state["mode_active"] = True
                term_state["fail_count"] = 0
                term_state["locked_until"] = 0.0
                term_state["unlocked_until"] = time.time() + TERMINAL_SESSION_TIMEOUT
                term_state["node_id"] = active["id"]
            cwd = manager.get_cwd(active["id"])
            card = format_card(
                f"🔓 TERMINAL VPS TERBUKA — {esc(active['name'])}",
                f"Auto-lock: {TERMINAL_SESSION_TIMEOUT // 60} menit / saat keluar / pindah VPS",
                f"• <b>Direktori:</b> <code>{esc(cwd)}</code>\n\n"
                f"<blockquote>Ketik perintah Linux langsung di chat ini atau klik tombol cepat di bawah.</blockquote>",
            )
            safe_send(card, reply_markup=build_terminal_keyboard(active["id"]))
        else:
            with state_lock:
                term_state["fail_count"] += 1
                fails = term_state["fail_count"]
                remaining = TERMINAL_MAX_FAILS - fails
                if fails >= TERMINAL_MAX_FAILS:
                    term_state["awaiting_pw"] = False
                    term_state["fail_count"] = 0
                    term_state["locked_until"] = time.time() + TERMINAL_LOCKOUT_SEC
            if remaining <= 0:
                card = format_card(
                    "🚨 AKSES TERMINAL DIKUNCI",
                    f"Password bot salah {TERMINAL_MAX_FAILS}x berturut-turut",
                    f"Terminal dikunci selama <code>{TERMINAL_LOCKOUT_SEC // 60} menit</code>.",
                )
                safe_send(card, reply_markup=build_back_refresh_keyboard("m:home"))
            else:
                kb = types.InlineKeyboardMarkup()
                kb.add(types.InlineKeyboardButton("❌ Batal", callback_data="t:cancel"))
                safe_send(f"❌ <b>Password bot salah.</b> Sisa percobaan: <code>{remaining}</code>. Coba lagi:", reply_markup=kb)
        return

    if mode_active:
        active = manager.get_active_node()
        if not is_terminal_unlocked(expected_node_id=active["id"]):
            card = format_card(
                "🔒 SESI TERMINAL HABIS",
                "Auto-lock aktif demi keamanan",
                "Klik tombol <b>💻 Terminal VPS</b> di Dashboard untuk memasukkan password bot kembali.",
            )
            safe_send(card, reply_markup=build_back_refresh_keyboard("m:home"))
            return
        execute_terminal_command(message.chat.id, text)


# =============================================================================
# BACKGROUND MONITORS (ALL VPS NODES + REAL-TIME TAT AGENT GUARD)
# =============================================================================
def inspect_node_security(node: dict, cpu_streaks: dict, last_audit_map: dict):
    nid = node["id"]
    now = time.time()

    st = manager.get_status(node)
    if not st.get("online"):
        if node["type"] == "remote":
            with state_lock:
                hs = node_health_state.setdefault(nid, {"fails": 0, "down": False, "down_since": 0.0})
                hs["fails"] += 1
                trigger_down = (hs["fails"] >= 2) and (not hs["down"])
                if trigger_down:
                    hs["down"] = True
                    hs["down_since"] = now
            if trigger_down:
                card = format_card(
                    f"🔴 [{esc(node['name'])}] VPS OFFLINE / TIDAK MERESPONS",
                    f"VPS: {esc(node['name'])} ({esc(node['host'])}:{node['port']})",
                    f"{node_label_line(node)}\n"
                    f"• <b>Status:</b> Gagal terhubung 2x berturut-turut\n"
                    f"• <b>Error:</b> <code>{esc(st.get('error', 'unreachable')[:200])}</code>\n\n"
                    f"<blockquote>⚠️ Segera periksa apakah VPS mati, terkena DDoS, atau akses SSH diubah!</blockquote>",
                    datetime.now().strftime("⏱️ %d %b %Y • %H:%M:%S"),
                )
                safe_send(card)
        return

    # Heartbeat Recovery Alert jika sebelumnya DOWN
    if node["type"] == "remote":
        recovered_dur = None
        with state_lock:
            hs = node_health_state.setdefault(nid, {"fails": 0, "down": False, "down_since": 0.0})
            if hs["down"]:
                recovered_dur = max(1, int(now - hs["down_since"]))
            hs["fails"] = 0
            hs["down"] = False
            hs["down_since"] = 0.0
        if recovered_dur is not None:
            mins, secs = divmod(recovered_dur, 60)
            card = format_card(
                f"🟢 [{esc(node['name'])}] VPS KEMBALI ONLINE",
                f"VPS: {esc(node['name'])} ({esc(node['host'])}) • Recovery",
                f"{node_label_line(node)}\n"
                f"• <b>Durasi Offline:</b> <code>{mins}m {secs}d</code>\n"
                f"• <b>CPU:</b> <code>{st['cpu']:.1f}%</code> | <b>RAM:</b> <code>{st['ram_pct']:.1f}%</code>",
                datetime.now().strftime("⏱️ %d %b %Y • %H:%M:%S"),
            )
            safe_send(card)

    cpu = st["cpu"]
    if cpu >= CPU_THRESHOLD:
        cpu_streaks[nid] = cpu_streaks.get(nid, 0) + 1
    else:
        cpu_streaks[nid] = 0

    wl_procs, wl_ports, wl_ips = get_whitelist_sets()

    needed_streak = 3 if node["type"] == "local" else 2

    # Cek Auto-Kill Miner & Proses High-CPU >= 95% (jika CPU sistem tinggi atau >= threshold)
    if (AUTO_KILL_MINER or AUTO_KILL_HIGH_CPU) and cpu >= min(CPU_THRESHOLD, AUTO_KILL_CPU_THRESHOLD):
        try:
            top_p = manager.get_top_processes(node, limit=5)
            active_keys = set()
            for p in top_p:
                pid = p["pid"]
                pname = p["name"]
                pcpu = p["cpu"]
                if pid <= 1:
                    continue
                # 1. Auto-Kill Known Miner langsung!
                if AUTO_KILL_MINER and is_known_miner_proc(pname):
                    ok_k, msg_k = manager.kill_pid(node, pid)
                    ak_key = f"miner:{nid}:{pid}"
                    if ok_k and (now - last_autokill_alert.get(ak_key, 0) > 60):
                        card = format_card(
                            f"⛏️ [{esc(node['name'])}] AUTO-KILL CRYPTO MINER",
                            f"VPS: {esc(node['name'])} ({esc(node['host'])}) • Miner Dimatikan Otomatis",
                            f"{node_label_line(node)}\n"
                            f"• <b>Proses:</b> <code>{esc(pname)}</code> (PID <code>{pid}</code>)\n"
                            f"• <b>CPU:</b> <code>{pcpu:.1f}%</code>\n"
                            f"• <b>Status:</b> ✅ {msg_k}",
                        )
                        safe_send(card)
                        last_autokill_alert[ak_key] = now
                    continue

                # 2. Auto-Kill Proses Umum High-CPU >= 95% (non-whitelist, non-sistem inti, bertahan >= needed_streak)
                if (
                    AUTO_KILL_HIGH_CPU
                    and pcpu >= AUTO_KILL_CPU_THRESHOLD
                    and not proc_matches_whitelist(pname, wl_procs)
                    and not is_protected_system_proc(pname)
                ):
                    pkey = (nid, pid)
                    active_keys.add(pkey)
                    high_cpu_proc_streaks[pkey] = high_cpu_proc_streaks.get(pkey, 0) + 1
                    if high_cpu_proc_streaks[pkey] >= needed_streak:
                        ok_k, msg_k = manager.kill_pid(node, pid)
                        high_cpu_proc_streaks.pop(pkey, None)
                        ak_key = f"cpu:{nid}:{pname}"
                        if ok_k and (now - last_autokill_alert.get(ak_key, 0) > 60):
                            kb = types.InlineKeyboardMarkup()
                            clean_p = re.sub(r"[^A-Za-z0-9._\-+]", "", pname)[:24]
                            if clean_p:
                                kb.add(types.InlineKeyboardButton(f"✅ Whitelist {clean_p[:14]}", callback_data=f"wl:ap:{clean_p}"))
                            card = format_card(
                                f"⚡ [{esc(node['name'])}] AUTO-KILL HIGH-CPU (≥ {int(AUTO_KILL_CPU_THRESHOLD)}%)",
                                f"VPS: {esc(node['name'])} ({esc(node['host'])}) • Proses Berat Dimatikan",
                                f"{node_label_line(node)}\n"
                                f"• <b>Proses:</b> <code>{esc(pname)}</code> (PID <code>{pid}</code>)\n"
                                f"• <b>CPU Proses:</b> <b>{pcpu:.1f}%</b>\n"
                                f"• <b>Tindakan:</b> ✅ {msg_k}\n\n"
                                f"<blockquote>💡 Jika ini adalah proses sah milik Anda, klik <b>✅ Whitelist</b> agar tidak di-kill lagi.</blockquote>",
                            )
                            safe_send(card, reply_markup=kb)
                            last_autokill_alert[ak_key] = now
            # Bersihkan streak PID yang sudah turun CPU-nya
            for stale_k in [k for k in list(high_cpu_proc_streaks) if k[0] == nid and k not in active_keys]:
                high_cpu_proc_streaks.pop(stale_k, None)
        except Exception as e:
            logger.debug(f"Auto-kill check skip ({node['name']}): {e}")

    if cpu_streaks[nid] >= needed_streak and (now - last_cpu_alert.get(nid, 0) > ALERT_COOLDOWN):
        procs = manager.get_top_processes(node, limit=3)
        suspicious_heavy = [
            p for p in procs
            if (p["cpu"] >= 25.0) and (is_known_miner_proc(p["name"]) or not proc_matches_whitelist(p["name"], wl_procs))
        ]
        if suspicious_heavy or not procs:
            detail = "\n".join(
                f"• PID <code>{p['pid']}</code> (<code>{esc(p['name'])}</code>) — <b>{p['cpu']:.1f}%</b>"
                for p in procs
            )
            kb = types.InlineKeyboardMarkup(row_width=2)
            for p in procs:
                if p["pid"] > 1:
                    row_btns = [
                        types.InlineKeyboardButton(
                            f"🔪 Kill {p['name'][:10]} ({p['pid']})",
                            callback_data=f"k:{nid}:{p['pid']}",
                        )
                    ]
                    clean_p = re.sub(r"[^A-Za-z0-9._\-+]", "", p["name"])[:24]
                    if clean_p and not is_known_miner_proc(clean_p) and not proc_matches_whitelist(clean_p, wl_procs):
                        row_btns.append(
                            types.InlineKeyboardButton(
                                f"✅ Abaikan {clean_p[:11]}",
                                callback_data=f"wl:ap:{clean_p}",
                            )
                        )
                    kb.add(*row_btns)
            cpu_body = f"{node_label_line(node)}\n\n" + (detail or "Tidak dapat mengambil daftar proses.")
            card = format_card(
                f"⚠️ [{esc(node['name'])}] CPU TINGGI ({cpu:.1f}%)",
                f"VPS: {esc(node['name'])} ({esc(node['host'])}) • Indikasi Miner / Beban Tinggi",
                cpu_body,
            )
            safe_send(card, reply_markup=kb)
            last_cpu_alert[nid] = now
        cpu_streaks[nid] = 0

    try:
        detailed, mining_hits = manager.get_connections_detailed(
            node, MINING_PORTS, CONN_THRESHOLD, wl_procs, wl_ports, wl_ips
        )
        for hit in mining_hits:
            if AUTO_KILL_MINER and hit["pid"] > 1 and is_known_miner_proc(hit["name"]):
                manager.kill_pid(node, hit["pid"])
            akey = f"{nid}:{hit['ip']}:{hit['port']}"
            if now - last_miner_port_alert.get(akey, 0) > ALERT_COOLDOWN:
                kb = types.InlineKeyboardMarkup(row_width=2)
                row1 = [types.InlineKeyboardButton(f"🚫 Ban {hit['ip']}", callback_data=f"b:{nid}:{hit['ip']}")]
                if hit["pid"] > 1:
                    row1.insert(0, types.InlineKeyboardButton(f"🔪 Kill PID {hit['pid']}", callback_data=f"k:{nid}:{hit['pid']}"))
                kb.add(*row1)

                row2 = []
                clean_p = re.sub(r"[^A-Za-z0-9._\-+]", "", hit["name"])[:24]
                if clean_p and clean_p != "unknown" and not is_known_miner_proc(clean_p):
                    row2.append(types.InlineKeyboardButton(f"✅ Abaikan {clean_p[:12]}", callback_data=f"wl:ap:{clean_p}"))
                if hit["port"]:
                    row2.append(types.InlineKeyboardButton(f"✅ Abaikan Port {hit['port']}", callback_data=f"wl:ao:{hit['port']}"))
                if row2:
                    kb.add(*row2)

                card = format_card(
                    f"⛏️ [{esc(node['name'])}] KONEKSI POOL MINING",
                    f"VPS: {esc(node['name'])} ({esc(node['host'])}) • {hit.get('reason', 'Outbound ke port mining!')}",
                    f"{node_label_line(node)}\n"
                    f"• <b>Tujuan:</b> <code>{esc(hit['ip'])}:{hit['port']}</code>\n"
                    f"• <b>Proses:</b> <code>{esc(hit['name'])}</code> (PID <code>{hit['pid']}</code>)\n\n"
                    f"<blockquote>💡 Jika ini adalah layanan Anda sendiri, klik <b>✅ Abaikan</b> di bawah agar tidak muncul lagi.</blockquote>",
                )
                safe_send(card, reply_markup=kb)
                last_miner_port_alert[akey] = now

        for item in detailed:
            if item["vital"] or item["ip"] in wl_ips:
                continue
            ip, cnt = item["ip"], item["count"]
            dkey = f"{nid}:{ip}"
            if cnt >= CONN_THRESHOLD and (now - last_ddos_alert.get(dkey, 0) > ALERT_COOLDOWN):
                kb = types.InlineKeyboardMarkup(row_width=2)
                if AUTO_BAN_DDOS:
                    ok, res_msg = manager.ufw_ban(node, ip)
                    if ok:
                        record_ban_event()
                    action_text = res_msg
                    kb.add(
                        types.InlineKeyboardButton(f"✅ Unban {ip}", callback_data=f"u:{nid}:{ip}"),
                        types.InlineKeyboardButton("✅ Whitelist IP", callback_data=f"wl:ai:{ip}"),
                    )
                else:
                    action_text = "Klik tombol di bawah untuk memblokir atau mengecualikan IP ini:"
                    kb.add(
                        types.InlineKeyboardButton(f"🚫 Blokir IP {ip}", callback_data=f"b:{nid}:{ip}"),
                        types.InlineKeyboardButton("✅ Whitelist IP", callback_data=f"wl:ai:{ip}"),
                    )
                card = format_card(
                    f"🚨 [{esc(node['name'])}] INDIKASI FLOOD / DDOS",
                    f"VPS: {esc(node['name'])} ({esc(node['host'])}) • {cnt} koneksi dari {esc(ip)}",
                    f"{node_label_line(node)}\n"
                    f"• <b>IP Penyerang:</b> <code>{esc(ip)}</code> (<b>{cnt}</b> koneksi)\n"
                    f"• <b>Pemilik / Fungsi:</b> {esc(item['owner'])}\n{action_text}",
                )
                safe_send(card, reply_markup=kb)
                last_ddos_alert[dkey] = now
    except Exception as e:
        logger.debug(f"Skip conn check {node['name']}: {e}")

    # Cek TAT Agent hidup kembali / artefak baru / task log remote
    try:
        tat_st = get_cached_tat_status(node, force_live=(node["type"] == "remote"))
        if AUTO_BLOCK_TAT and tat_st.get("is_active"):
            handle_tat_intrusion(
                node,
                reason="Proses tat_agent terdeteksi AKTIF / menyala kembali!",
                task_id=tat_st.get("last_task", "-"),
                snippet=f"PID aktif: {', '.join(tat_st.get('pids', [])) or 'systemd active'}",
            )
        elif tat_st.get("artifacts"):
            handle_tat_intrusion(
                node,
                reason="Artefak backdoor TAT (dj-fleet / svc-cache) terdeteksi!",
                task_id=tat_st.get("last_task", "-"),
                snippet="\n".join(tat_st["artifacts"]),
            )
        if node["type"] == "remote":
            new_tat_events = manager.poll_remote_tat_log(node)
            for ev in new_tat_events:
                handle_tat_intrusion(
                    node,
                    reason="Eksekusi perintah root masuk via Tencent TAT API!",
                    task_id=ev["task_id"],
                    ips=ev["ips"],
                    snippet=ev["snippet"],
                )
    except Exception as e:
        logger.debug(f"Skip TAT check {node['name']}: {e}")

    if now - last_audit_map.get(nid, 0) >= 90:
        last_audit_map[nid] = now
        try:
            changes, _, analysis = manager.check_audit_detailed(node)
            if changes:
                summary_lines = "\n".join(
                    f"• <code>{esc(k)}</code> (item: {old_l} → {new_l})" for k, old_l, new_l in changes
                )
                verdict_html = format_audit_findings_html(analysis)
                ov_lvl = analysis.get("overall_level", "warn")
                icon_hdr = "🚨" if ov_lvl == "danger" else ("✅" if ov_lvl == "safe" else "🛡️")
                sub_tag = (
                    "TERDETEKSI PERUBAHAN BERBAHAYA!"
                    if ov_lvl == "danger"
                    else ("Perubahan Resmi Bot / Aman" if ov_lvl == "safe" else "Perlu Pemeriksaan Admin")
                )
                kb = types.InlineKeyboardMarkup(row_width=1)
                kb.add(types.InlineKeyboardButton("✅ Tandai Aman (Reset Baseline)", callback_data=f"ar:{nid}"))
                card = format_card(
                    f"{icon_hdr} [{esc(node['name'])}] PERUBAHAN FILE SISTEM",
                    f"VPS: {esc(node['name'])} ({esc(node['host'])}) • {sub_tag}",
                    f"{node_label_line(node)}\n\n"
                    f"<b>📂 Kategori Berubah:</b>\n{summary_lines}\n\n"
                    f"{verdict_html}",
                )
                safe_send(card, reply_markup=kb)
                last_audit_map[nid] = now + 540
        except Exception as e:
            logger.debug(f"Skip audit check {node['name']}: {e}")

    # 5. Remote Bandwidth Spike Auto-Alert
    if node["type"] == "remote":
        try:
            rx_b, tx_b = manager.get_bandwidth_counters(node)
            prev_bw = prev_remote_net.get(nid)
            prev_remote_net[nid] = (now, rx_b, tx_b)
            if prev_bw:
                dt_bw = max(now - prev_bw[0], 1.0)
                r_rx_mbps = max(0.0, ((rx_b - prev_bw[1]) * 8) / (dt_bw * 1024 * 1024))
                r_tx_mbps = max(0.0, ((tx_b - prev_bw[2]) * 8) / (dt_bw * 1024 * 1024))
                if (r_rx_mbps >= BW_THRESHOLD_MBPS or r_tx_mbps >= BW_THRESHOLD_MBPS) and (now - last_bw_alert.get(nid, 0) > ALERT_COOLDOWN):
                    card = format_card(
                        f"📈 [{esc(node['name'])}] LONJAKAN BANDWIDTH",
                        f"VPS: {esc(node['name'])} ({esc(node['host'])}) • > {BW_THRESHOLD_MBPS} Mbps",
                        f"{node_label_line(node)}\n"
                        f"• <b>RX:</b> <code>{r_rx_mbps:.1f} Mbps</code>\n• <b>TX:</b> <code>{r_tx_mbps:.1f} Mbps</code>",
                    )
                    safe_send(card)
                    last_bw_alert[nid] = now
        except Exception as e:
            logger.debug(f"Skip remote bw check {node['name']}: {e}")

    # 6. Anti-Tamper Watchdog (UFW, Fail2Ban, SSH PasswordAuth), Stealth Process & New LISTEN Port (tiap 90d)
    if now - last_audit_map.get(f"v6:{nid}", 0) >= 90:
        last_audit_map[f"v6:{nid}"] = now
        # 6a. Watchdog (mendukung mute khusus SSH PasswordAuth: YES per-VPS)
        try:
            wd = manager.get_watchdog_status(node)
            ssh_muted = manager.is_ssh_pw_muted(nid)
            active_issues = [
                i for i in wd.get("issues", [])
                if not (ssh_muted and "SSH PasswordAuthentication" in i)
            ]
            if wd.get("online") and active_issues and (now - last_watchdog_alert.get(nid, 0) > ALERT_COOLDOWN):
                heal_notes = []
                ufw_or_f2b_bad = (wd["ufw"] != "active") or (wd["f2b_active"] != "active")
                do_fix_ufw_f2b = AUTO_HEAL_WATCHDOG and (wd["ufw"] == "inactive" or wd["f2b_active"] not in ("active", "missing"))
                do_fix_ssh = (not ssh_muted) and AUTO_HARDEN_SSH_KEYONLY and wd["ssh_pw"] == "yes"
                if do_fix_ufw_f2b or do_fix_ssh:
                    _, heal_notes = manager.heal_watchdog(node, fix_ufw=do_fix_ufw_f2b, fix_f2b=do_fix_ufw_f2b, fix_ssh_pw=do_fix_ssh)
                issue_str = "\n".join(f"• ⚠️ {esc(i)}" for i in active_issues)
                heal_str = ("\n\n<b>Tindakan Auto-Heal:</b>\n" + "\n".join(heal_notes)) if heal_notes else ""
                kb = types.InlineKeyboardMarkup(row_width=1)
                if ufw_or_f2b_bad:
                    kb.add(types.InlineKeyboardButton("🛠️ Pulihkan UFW/F2B", callback_data=f"sec:wdheal:{nid}"))
                if wd["ssh_pw"] == "yes" and not ssh_muted:
                    kb.add(types.InlineKeyboardButton("🔒 Matikan Password SSH", callback_data=f"sec:wdssh:{nid}"))
                    kb.add(types.InlineKeyboardButton("🔕 Matikan Notif SSH PW (VPS Ini)", callback_data=f"sec:wdmute:{nid}"))
                card = format_card(
                    f"🛡️ [{esc(node['name'])}] ANTI-TAMPER WATCHDOG",
                    f"VPS: {esc(node['name'])} ({esc(node['host'])}) • Perubahan Keamanan Inti!",
                    f"{node_label_line(node)}\n\n{issue_str}{heal_str}",
                )
                safe_send(card, reply_markup=kb)
                last_watchdog_alert[nid] = now
        except Exception as e:
            logger.debug(f"Skip watchdog {node['name']}: {e}")

        # 6b. Stealth Process Scanner
        try:
            stealth_hits = manager.scan_stealth_processes(node, wl_procs)
            for hit in stealth_hits[:3]:
                skey = f"{nid}:{hit['pid']}:{hit['name']}"
                if now - last_stealth_alert.get(skey, 0) > ALERT_COOLDOWN:
                    kb = types.InlineKeyboardMarkup(row_width=2)
                    row = [types.InlineKeyboardButton(f"🔪 Kill PID {hit['pid']}", callback_data=f"k:{nid}:{hit['pid']}")]
                    clean_p = re.sub(r"[^A-Za-z0-9._\-+]", "", hit["name"])[:24]
                    if clean_p and not is_known_miner_proc(clean_p):
                        row.append(types.InlineKeyboardButton(f"✅ Abaikan {clean_p[:11]}", callback_data=f"wl:ap:{clean_p}"))
                    kb.add(*row)
                    card = format_card(
                        f"🕵️ [{esc(node['name'])}] PROSES SILUMAN TERDETEKSI",
                        f"VPS: {esc(node['name'])} ({esc(node['host'])}) • {esc(hit['reason'])}",
                        f"{node_label_line(node)}\n"
                        f"• <b>Proses:</b> <code>{esc(hit['name'])}</code> (PID <code>{hit['pid']}</code>)\n"
                        f"• <b>Path:</b> <code>{esc(hit['exe'][:120])}</code>",
                    )
                    safe_send(card, reply_markup=kb)
                    last_stealth_alert[skey] = now
        except Exception as e:
            logger.debug(f"Skip stealth scan {node['name']}: {e}")

        # 6c. New Open Port LISTEN Monitor
        try:
            new_ports, _ = manager.check_new_listen_ports(node, wl_procs)
            if new_ports and (now - last_port_alert.get(nid, 0) > ALERT_COOLDOWN):
                p_lines = [
                    f"• <code>{p['proto'].upper()}/{p['port']}</code> — <code>{esc(p['name'])}</code> (PID <code>{p['pid']}</code>)"
                    for p in new_ports[:6]
                ]
                kb = types.InlineKeyboardMarkup(row_width=2)
                for p in new_ports[:2]:
                    if p["pid"] > 1:
                        kb.add(types.InlineKeyboardButton(f"🔪 Kill {p['name'][:10]} (:{p['port']})", callback_data=f"k:{nid}:{p['pid']}"))
                kb.add(types.InlineKeyboardButton("✅ Tandai Port Aman (Reset Baseline)", callback_data=f"sec:portsrst:{nid}"))
                card = format_card(
                    f"🔓 [{esc(node['name'])}] PORT LISTEN BARU",
                    f"VPS: {esc(node['name'])} ({esc(node['host'])}) • {len(new_ports)} port baru terbuka!",
                    f"{node_label_line(node)}\n\n" + "\n".join(p_lines),
                )
                safe_send(card, reply_markup=kb)
                last_port_alert[nid] = now
        except Exception as e:
            logger.debug(f"Skip new port check {node['name']}: {e}")

    # 7. Security-Guard tiap 5 menit (hapus backdoor/miner/siluman/cron jahat + Auto-Heal authorized_keys)
    if now - last_sec_guard_run.get(nid, 0) >= SECURITY_GUARD_INTERVAL:
        last_sec_guard_run[nid] = now
        try:
            guard_actions = manager.run_security_guard(node, wl_procs)
            if guard_actions:
                body = f"{node_label_line(node)}\n\n<b>Tindakan Pembersihan Otomatis:</b>\n" + "\n".join(
                    f"• ✅ {esc(a)}" for a in guard_actions
                )
                card = format_card(
                    f"🧹 [{esc(node['name'])}] SECURITY-GUARD (5 MENIT)",
                    f"VPS: {esc(node['name'])} ({esc(node['host'])}) • Ancaman Dibersihkan!",
                    body,
                    datetime.now().strftime("⏱️ %d %b %Y • %H:%M:%S"),
                )
                safe_send(card)
        except Exception as e:
            logger.debug(f"Skip 5m security guard {node['name']}: {e}")

        try:
            ak_res = manager.check_and_heal_auth_keys(node, auto_heal=AUTO_HEAL_AUTH_KEYS)
            if ak_res["status"] in ("healed", "tampered"):
                f_txt = "\n".join(f"  • <code>{esc(manager.describe_ssh_key(k))}</code>" for k in ak_res["foreign"][:5])
                title_ak = (
                    f"🔑 [{esc(node['name'])}] AUTO-HEAL AUTHORIZED_KEYS"
                    if ak_res["status"] == "healed"
                    else f"🚨 [{esc(node['name'])}] SSH KEY ASING TERDETEKSI"
                )
                lines_ak = [node_label_line(node)]
                if ak_res["foreign"]:
                    lines_ak.append(f"• <b>Key Asing ({len(ak_res['foreign'])}):</b>\n{f_txt}")
                if ak_res["missing"]:
                    lines_ak.append(f"• <b>Key Sah Hilang/Dipulihkan:</b> <code>{len(ak_res['missing'])}</code>")
                if ak_res["status"] == "healed":
                    lines_ak.append("\n✅ <code>/root/.ssh/authorized_keys</code> otomatis dipulihkan ke daftar Whitelist Anda!")
                else:
                    lines_ak.append("\n⚠️ Auto-Heal SSH Keys sedang OFF. Klik tombol di bawah untuk memulihkan.")
                kb = types.InlineKeyboardMarkup()
                kb.add(types.InlineKeyboardButton("🔑 Buka SSH Keys Guard", callback_data=f"sec:ak:{nid}"))
                card = format_card(
                    title_ak,
                    f"VPS: {esc(node['name'])} ({esc(node['host'])}) • Proteksi SSH Key",
                    "\n".join(lines_ak),
                )
                safe_send(card, reply_markup=kb)
        except Exception as e:
            logger.debug(f"Skip auth_keys auto-heal {node['name']}: {e}")

    if node["type"] == "remote":
        try:
            new_bans = manager.poll_remote_fail2ban(node)
            for line in new_bans:
                tokens = line.split()
                ip = _extract_valid_ip(tokens[-1]) if tokens else None
                if not ip:
                    continue
                record_ban_event()
                kb = types.InlineKeyboardMarkup()
                kb.add(types.InlineKeyboardButton(f"🚫 Ban Permanen (UFW) {ip}", callback_data=f"b:{nid}:{ip}"))
                card = format_card(
                    f"🛡️ [{esc(node['name'])}] FAIL2BAN ALERT",
                    f"VPS: {esc(node['name'])} ({esc(node['host'])}) • Brute-force SSH diblokir",
                    f"{node_label_line(node)}\n"
                    f"• <b>IP Penyerang:</b> <code>{esc(ip)}</code>\n<pre>{esc(line)}</pre>",
                )
                safe_send(card, reply_markup=kb)
        except Exception as e:
            logger.debug(f"Skip remote f2b {node['name']}: {e}")


def system_monitor_loop():
    global last_daily_report_date
    cpu_streaks = {}
    last_audit_map = {}
    last_remote_poll = 0.0
    prev_net = psutil.net_io_counters()
    prev_net_time = time.time()

    while True:
        try:
            now = time.time()
            nodes = manager.list_nodes()
            local_node = nodes[0]

            inspect_node_security(local_node, cpu_streaks, last_audit_map)

            cur_net = psutil.net_io_counters()
            cur_net_time = time.time()
            dt = max(cur_net_time - prev_net_time, 1.0)
            rx_mbps = max(0.0, ((cur_net.bytes_recv - prev_net.bytes_recv) * 8) / (dt * 1024 * 1024))
            tx_mbps = max(0.0, ((cur_net.bytes_sent - prev_net.bytes_sent) * 8) / (dt * 1024 * 1024))
            prev_net, prev_net_time = cur_net, cur_net_time
            if (rx_mbps >= BW_THRESHOLD_MBPS or tx_mbps >= BW_THRESHOLD_MBPS) and (now - last_bw_alert.get("local", 0) > ALERT_COOLDOWN):
                card = format_card(
                    f"📈 [{esc(local_node['name'])}] LONJAKAN BANDWIDTH",
                    f"VPS: {esc(local_node['name'])} ({esc(local_node['host'])}) • > {BW_THRESHOLD_MBPS} Mbps",
                    f"{node_label_line(local_node)}\n"
                    f"• <b>RX:</b> <code>{rx_mbps:.1f} Mbps</code>\n• <b>TX:</b> <code>{tx_mbps:.1f} Mbps</code>",
                )
                safe_send(card)
                last_bw_alert["local"] = now

            if len(nodes) > 1 and (now - last_remote_poll >= REMOTE_POLL_INTERVAL):
                last_remote_poll = now
                for rnode in nodes[1:]:
                    try:
                        inspect_node_security(rnode, cpu_streaks, last_audit_map)
                    except Exception as e:
                        logger.debug(f"Remote monitor error ({rnode['name']}): {e}")

            now_dt = datetime.now()
            today_str = now_dt.strftime("%Y-%m-%d")
            if now_dt.hour == DAILY_REPORT_HOUR and last_daily_report_date != today_str:
                last_daily_report_date = today_str
                summary_lines = []
                for n in nodes:
                    st = manager.get_status(n)
                    if st.get("online"):
                        tst = get_cached_tat_status(n, force_live=False)
                        summary_lines.append(
                            f"🟢 <b>{esc(n['name'])}</b> (<code>{esc(n['host'])}</code>) • {esc(tst['badge'])}\n"
                            f"   CPU <code>{st['cpu']:.1f}%</code> | RAM <code>{st['ram_pct']:.1f}%</code> | Disk <code>{st['disk_pct']:.1f}%</code> | Up <code>{fmt_uptime(st['uptime_sec'])}</code>"
                        )
                    else:
                        summary_lines.append(f"🔴 <b>{esc(n['name'])}</b> (<code>{esc(n['host'])}</code>) — <i>Offline</i>")
                summary_lines.append(f"\n🛡️ Total IP diblokir (24j): <code>{get_bans_last_24h()}</code>")
                card = format_card(
                    "📅 LAPORAN HARIAN MULTI-VPS",
                    today_str,
                    "\n".join(summary_lines),
                )
                safe_send(card)

            # Jadwal Auto-Backup Terenkripsi (hanya jalan jika ON DAN interval > 0)
            if is_auto_backup_effective():
                last_bk = get_last_auto_backup_ts()
                if (now - last_bk) >= AUTO_BACKUP_INTERVAL_SEC:
                    ok_bk, res_bk = send_encrypted_backup_now(is_auto=True)
                    if not ok_bk:
                        report_process_error("Auto-Backup Terjadwal", RuntimeError(res_bk), local_node, cooldown_sec=300)

            # Jadwal Auto-Update Bot (hanya jalan jika AUTO_UPDATE_BOT ON & ada commit baru di GitHub)
            global last_auto_update_check
            if AUTO_UPDATE_BOT and (now - last_auto_update_check >= AUTO_UPDATE_INTERVAL_HOURS * 3600):
                last_auto_update_check = now
                has_new, old_sha, new_sha = manager.check_git_update_available(REPO_URL, REPO_BRANCH)
                if has_new:
                    safe_send(
                        f"⬆️ <b>[{esc(local_node['name'])}] AUTO-UPDATE BOT TERDETEKSI</b>\n"
                        f"Commit baru ditemukan di GitHub (<code>{esc(old_sha[:7])}</code> → <code>{esc(new_sha[:7])}</code>). Memulai update otomatis..."
                    )
                    trigger_self_update(ADMIN_CHAT_ID)

            time.sleep(4)
        except Exception as e:
            report_process_error("Background System Monitor", e, cooldown_sec=300)
            time.sleep(5)


def local_tat_watcher_loop():
    """Memantau /usr/local/qcloud/tat_agent/log/tat_agent.log lokal secara real-time."""
    while True:
        if not os.path.exists(TAT_LOG_FILE):
            time.sleep(15)
            continue
        try:
            with open(TAT_LOG_FILE, "r", encoding="utf-8", errors="ignore") as f:
                f.seek(0, os.SEEK_END)
                last_inode = os.fstat(f.fileno()).st_ino
                while True:
                    line = f.readline()
                    if not line:
                        time.sleep(1.5)
                        try:
                            if os.stat(TAT_LOG_FILE).st_ino != last_inode:
                                break
                        except FileNotFoundError:
                            break
                        continue

                    ev = inspect_tat_log_line(line)
                    if ev:
                        local_node = manager.get_node("local")
                        handle_tat_intrusion(
                            local_node,
                            reason="Percobaan eksekusi perintah root masuk via Tencent TAT API!",
                            task_id=ev["task_id"],
                            ips=ev["ips"],
                            snippet=ev["snippet"],
                        )
        except Exception as e:
            report_process_error("TAT Log Watcher", e, cooldown_sec=300)
            time.sleep(10)


def local_fail2ban_watcher_loop():
    while True:
        if not os.path.exists(FAIL2BAN_LOG):
            time.sleep(15)
            continue
        try:
            with open(FAIL2BAN_LOG, "r", encoding="utf-8", errors="ignore") as f:
                f.seek(0, os.SEEK_END)
                last_inode = os.fstat(f.fileno()).st_ino
                while True:
                    line = f.readline()
                    if not line:
                        time.sleep(2)
                        try:
                            if os.stat(FAIL2BAN_LOG).st_ino != last_inode:
                                break
                        except FileNotFoundError:
                            break
                        continue

                    if " Ban " in line:
                        tokens = line.strip().split()
                        ip = _extract_valid_ip(tokens[-1]) if tokens else None
                        if not ip:
                            continue
                        record_ban_event()
                        kb = types.InlineKeyboardMarkup()
                        kb.add(types.InlineKeyboardButton(f"🚫 Ban Permanen (UFW) {ip}", callback_data=f"b:local:{ip}"))
                        local_n = manager.get_node("local")
                        card = format_card(
                            f"🛡️ [{esc(local_n['name'])}] FAIL2BAN ALERT",
                            f"VPS: {esc(local_n['name'])} ({esc(local_n['host'])}) • Brute-force SSH diblokir",
                            f"{node_label_line(local_n)}\n"
                            f"• <b>IP Penyerang:</b> <code>{esc(ip)}</code>\n<pre>{esc(line.strip())}</pre>",
                        )
                        safe_send(card, reply_markup=kb)
        except Exception as e:
            report_process_error("Fail2Ban Log Watcher", e, cooldown_sec=300)
            time.sleep(10)


if __name__ == "__main__":
    try:
        load_whitelist()
        local_boot = manager.get_node("local")
        try:
            manager.check_audit(local_boot)
        except Exception as e:
            report_process_error("Startup Audit Baseline", e, local_boot, cooldown_sec=0)
        try:
            manager.check_new_listen_ports(local_boot)
        except Exception as e:
            logger.warning(f"Skip startup ports baseline: {e}")
        try:
            manager.check_and_heal_auth_keys(local_boot, auto_heal=False)
        except Exception as e:
            logger.warning(f"Skip startup auth_keys baseline: {e}")

        register_bot_commands()

        text, kb = get_dashboard_view()
        safe_send(text, reply_markup=kb)

        threading.Thread(target=system_monitor_loop, daemon=True).start()
        threading.Thread(target=local_tat_watcher_loop, daemon=True).start()
        threading.Thread(target=local_fail2ban_watcher_loop, daemon=True).start()

        logger.info(f"VPS Guard Bot {BOT_VERSION} (Multi-VPS + Anti-TAT Guard) berjalan...")
        bot.infinity_polling(timeout=60, long_polling_timeout=30, skip_pending=True)
    except KeyboardInterrupt:
        logger.info("Bot dihentikan oleh KeyboardInterrupt.")
    except Exception as fatal_exc:
        tb_txt = traceback.format_exc()
        logger.critical(f"FATAL CRASH di VPS Guard Bot:\n{tb_txt}")
        _send_raw_telegram_alert(
            f"💥 BOT CRASH ({BOT_VERSION})\n"
            f"Tipe: {type(fatal_exc).__name__}\n"
            f"Error: {fatal_exc}\n\n"
            f"Detail:\n{tb_txt[-1500:]}"
        )
        raise
