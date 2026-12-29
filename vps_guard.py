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
import sys
import hmac
import time
import shlex
import socket
import getpass
import hashlib
import secrets
import logging
import ipaddress
import threading
import subprocess
from datetime import datetime

BOT_VERSION = "v5.3"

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
)
from vps_manager import MultiVPSManager, inspect_tat_log_line, KNOWN_ATTACKER_IPS, proc_matches_whitelist, is_known_miner_proc

load_env(ENV_PATH)

# =============================================================================
# KONFIGURASI
# =============================================================================
BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
ADMIN_CHAT_ID_RAW = os.getenv("ADMIN_CHAT_ID", "0").strip()

if not BOT_TOKEN or not ADMIN_CHAT_ID_RAW.lstrip("-").isdigit() or int(ADMIN_CHAT_ID_RAW) == 0:
    print("[ERROR] BOT_TOKEN atau ADMIN_CHAT_ID belum diatur di file .env!")
    sys.exit(1)

ADMIN_CHAT_ID = int(ADMIN_CHAT_ID_RAW)

CPU_THRESHOLD = float(os.getenv("CPU_THRESHOLD", "85.0"))
CONN_THRESHOLD = int(os.getenv("CONN_THRESHOLD", "100"))
BW_THRESHOLD_MBPS = float(os.getenv("BW_THRESHOLD_MBPS", "150.0"))
AUTO_BAN_DDOS = os.getenv("AUTO_BAN_DDOS", "false").lower() == "true"
AUTO_BLOCK_TAT = os.getenv("AUTO_BLOCK_TAT", "true").lower() == "true"
ALERT_COOLDOWN = int(os.getenv("ALERT_COOLDOWN", "300"))
DAILY_REPORT_HOUR = int(os.getenv("DAILY_REPORT_HOUR", "8"))
REMOTE_POLL_INTERVAL = int(os.getenv("REMOTE_POLL_INTERVAL", "30"))

REPO_URL = os.getenv("REPO_URL", "https://github.com/Ramdhania/vps_protec.git").strip()
REPO_BRANCH = os.getenv("REPO_BRANCH", "main").strip() or "main"

TERMINAL_PASSWORD_HASH = os.getenv("TERMINAL_PASSWORD_HASH", "").strip()
TERMINAL_PASSWORD = os.getenv("TERMINAL_PASSWORD", "").strip()
TERMINAL_SESSION_TIMEOUT = int(os.getenv("TERMINAL_SESSION_TIMEOUT", "600"))
TERMINAL_MAX_FAILS = int(os.getenv("TERMINAL_MAX_FAILS", "3"))
TERMINAL_LOCKOUT_SEC = int(os.getenv("TERMINAL_LOCKOUT_SEC", "600"))
TERMINAL_CMD_TIMEOUT = int(os.getenv("TERMINAL_CMD_TIMEOUT", "30"))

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
        "dns-vless-serve,xray,v2ray,sing-box,dnstt-server,nginx,haproxy,dropbear",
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
last_stranger_alert = {}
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

whitelist_data = {
    "procs": [],
    "ports": [],
    "ips": [],
}


def load_whitelist() -> dict:
    with state_lock:
        if os.path.exists(WHITELIST_FILE):
            try:
                with open(WHITELIST_FILE, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                whitelist_data["procs"] = sorted({str(x).strip() for x in raw.get("procs", []) if str(x).strip()})
                whitelist_data["ports"] = sorted({int(x) for x in raw.get("ports", []) if str(x).isdigit()})
                whitelist_data["ips"] = sorted({str(x).strip() for x in raw.get("ips", []) if str(x).strip()})
                return {k: list(v) for k, v in whitelist_data.items()}
            except Exception as e:
                logger.error(f"Gagal membaca whitelist.json: {e}")

        whitelist_data["procs"] = sorted(set(DEFAULT_WHITELIST_PROCS))
        whitelist_data["ports"] = sorted(set(DEFAULT_WHITELIST_PORTS))
        whitelist_data["ips"] = sorted(set(DEFAULT_WHITELIST_IPS))
        _save_whitelist_unlocked()
        return {k: list(v) for k, v in whitelist_data.items()}


def _save_whitelist_unlocked():
    try:
        with open(WHITELIST_FILE, "w", encoding="utf-8") as f:
            json.dump(whitelist_data, f, indent=2)
    except Exception as e:
        logger.error(f"Gagal menyimpan whitelist.json: {e}")


def get_whitelist_sets() -> tuple[set, set, set]:
    with state_lock:
        return set(whitelist_data["procs"]), set(whitelist_data["ports"]), set(whitelist_data["ips"])


def get_whitelist_snapshot() -> dict:
    with state_lock:
        return {k: list(v) for k, v in whitelist_data.items()}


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
    with state_lock:
        arr = whitelist_data[k]
        if idx < 0 or idx >= len(arr):
            return False, "Item sudah dihapus atau tidak ditemukan."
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
        types.BotCommand("tat", "Status Live & Proteksi TAT Agent"),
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


def reset_wizards(lock_terminal: bool = True):
    with state_lock:
        add_vps_wizard["step"] = None
        add_vps_wizard["data"] = {}
        wl_wizard["kind"] = None
        term_state["awaiting_pw"] = False
        term_state["mode_active"] = False
        if lock_terminal:
            term_state["unlocked_until"] = 0.0
            term_state["node_id"] = None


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
    card = format_card(
        "🚨 PERCOBAAN AKSES BOT ASING",
        "Seseorang selain Admin mencoba mengakses bot",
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


def safe_send(text: str, reply_markup=None):
    try:
        return bot.send_message(ADMIN_CHAT_ID, text, reply_markup=reply_markup)
    except Exception as e:
        logger.error(f"Gagal mengirim pesan Telegram: {e}")
        return None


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
            if "message is not modified" in str(e).lower():
                return
    safe_send(text, reply_markup=reply_markup)


def fmt_uptime(sec: int) -> str:
    days, rem = divmod(max(0, sec), 86400)
    hours, rem = divmod(rem, 3600)
    mins, _ = divmod(rem, 60)
    return f"{days}h {hours}j {mins}m"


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
        f"• <b>Server:</b> <code>{esc(node['name'])}</code>",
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
        f"🚨 SERANGAN AKSES ROOT TAT_AGENT — {esc(node['name'])}",
        "Auto-Proteksi Anti-TAT Terpicu!",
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

    body = (
        f"• <b>Server Aktif:</b> <code>{esc(active['name'])}</code>\n"
        f"• <b>Koneksi:</b> <code>{esc(mode_tag)}</code>\n"
        f"• <b>Total Server:</b> <code>{len(nodes)} VPS</code> terhubung\n"
        f"• <b>TAT Agent (Live):</b> {tat_st['badge']}  <i>(Auto-Block: {auto_tat})</i>\n"
        f"• <b>Terminal Bot:</b> {term_status}\n"
        f"• <b>Blokir (24j):</b> <code>{get_bans_last_24h()} IP</code>\n\n"
        f"<blockquote>💡 Pilih menu di bawah untuk memantau server aktif. Ketik <code>/</code> untuk melihat daftar cepat semua perintah.</blockquote>"
    )
    text = format_card(
        f"🛡️ VPS GUARD PRO  •  {BOT_VERSION}",
        "Multi-VPS Security & Anti-TAT Console",
        body,
        datetime.now().strftime("⏱️ %d %b %Y • %H:%M"),
    )
    kb = build_dashboard_keyboard(active["name"], len(nodes), unlocked, tat_st["badge"])
    return text, kb


def get_tat_view(node: dict) -> tuple[str, types.InlineKeyboardMarkup]:
    st = get_cached_tat_status(node, force_live=True)
    pids_str = ", ".join(st["pids"]) if st["pids"] else "Tidak ada"
    auto_str = "🟢 AKTIF (Otomatis kill/mask & ban IP jika ada akses TAT)" if AUTO_BLOCK_TAT else "🔴 NONAKTIF"

    lines = [
        f"• <b>Status Live:</b> <b>{st['status_text']}</b>",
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

    if st["is_active"]:
        lines.append("\n<blockquote>⚠️ <b>PERINGATAN:</b> <code>tat_agent</code> masih aktif! Klik tombol <b>🛑 Matikan & Mask tat_agent</b> di bawah sekarang untuk menutup celah eksekusi root jarak jauh.</blockquote>")

    text = format_card(
        f"🛡️ TAT AGENT GUARD (LIVE) — {esc(node['name'])}",
        "Proteksi Anti-Backdoor Tencent Cloud TAT API",
        "\n".join(lines),
        datetime.now().strftime("Live check %H:%M:%S"),
    )
    kb = build_tat_keyboard(
        node_id=node["id"],
        is_active=st["is_active"],
        is_masked=st["is_masked"],
        has_artifacts=bool(st["artifacts"]),
        auto_block=AUTO_BLOCK_TAT,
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
        f"• <b>TAT Agent:</b> {tat_st['badge']}\n"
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
        f"Analisis Pemilik & Keamanan • Batas flood: {CONN_THRESHOLD} koneksi/IP",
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


def get_audit_view(node: dict) -> tuple[str, types.InlineKeyboardMarkup]:
    try:
        changes, current = manager.check_audit(node)
    except Exception as e:
        return format_card("🔍 AUDIT KEAMANAN", esc(node["name"]), f"❌ Error: <code>{esc(e)}</code>"), build_back_refresh_keyboard("m:audit")

    labels = {
        "root_authorized_keys": "SSH Keys (/root/.ssh/authorized_keys)",
        "etc_passwd": "Daftar User (/etc/passwd)",
        "etc_crontab": "System Cron (/etc/crontab)",
        "root_crontab": "Root Crontab (crontab -l)",
    }
    changed_keys = {c[0] for c in changes}
    lines = []
    for k, label in labels.items():
        info = current.get(k, {})
        if k in changed_keys:
            lines.append(f"⚠️ <b>BERUBAH:</b> {esc(label)} (<code>{info.get('lines', 0)}</code> baris)")
        else:
            lines.append(f"✅ <b>Aman:</b> {esc(label)} (<code>{info.get('lines', 0)}</code> baris)")

    if changes:
        lines.append("\n<blockquote>Jika perubahan ini sah, klik tombol <b>Reset Baseline</b> di bawah.</blockquote>")

    text = format_card(
        f"🔍 AUDIT FILE SENSITIF — {esc(node['name'])}",
        "Integritas SHA-256 file penting sistem",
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
    procs_str = ", ".join(f"<code>{esc(p)}</code>" for p in wl["procs"]) if wl["procs"] else "<i>(kosong)</i>"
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
        "✅ WHITELIST & PENGECUALIAN",
        "Kelola Proses, Port, & IP Terpercaya",
        body,
    )
    has_items = bool(wl["procs"] or wl["ports"] or wl["ips"])
    return text, build_whitelist_keyboard(has_items)


def get_update_view() -> tuple[str, types.InlineKeyboardMarkup]:
    body = (
        f"• <b>Versi Saat Ini:</b> <code>{BOT_VERSION}</code>\n"
        f"• <b>Sumber Repo:</b> <code>{esc(REPO_URL)}</code>\n"
        f"• <b>Branch:</b> <code>{esc(REPO_BRANCH)}</code>\n\n"
        f"<blockquote>💡 Update akan mengunduh script terbaru dari GitHub, menyinkronkan library & <code>.env</code> tanpa menghapus token/password/daftar VPS Anda, lalu me-restart bot otomatis.</blockquote>"
    )
    text = format_card(
        "⬆️ UPDATE VPS GUARD BOT",
        "Auto-Update dari GitHub Repository",
        body,
        "Atau jalankan di terminal VPS: vps-guard-update",
    )
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        types.InlineKeyboardButton("⬆️ Ya, Update Sekarang", callback_data="upd:confirm"),
        types.InlineKeyboardButton("🏠 Dashboard", callback_data="m:home"),
    )
    return text, kb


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
    subprocess.Popen(
        ["nohup", "/bin/bash", update_script, "--notify"],
        stdout=open("/var/log/vps-guard-update.log", "ab"),
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )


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
            bot.send_document(chat_id, bio, caption=f"📄 Output lengkap [{node['name']}]: {cmd[:60]}")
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
def cmd_menu(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_dashboard_view()
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["tat"])
def cmd_tat(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_tat_view(manager.get_active_node())
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["update"])
def cmd_update(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_update_view()
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["vps"])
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
def cmd_terminal(message):
    if not is_admin_msg(message):
        return
    prompt_terminal_access(message.chat.id)


@bot.message_handler(commands=["lock"])
def cmd_lock(message):
    if not is_admin_msg(message):
        return
    lock_terminal_session()
    text, kb = get_dashboard_view()
    bot.reply_to(message, "🔒 <i>Sesi Terminal VPS telah dikunci.</i>\n\n" + text, reply_markup=kb)


@bot.message_handler(commands=["sh"])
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
def cmd_status(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_status_view(manager.get_active_node())
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["top"])
def cmd_top(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_top_view(manager.get_active_node())
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["net"])
def cmd_net(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_bandwidth_view(manager.get_active_node())
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["conn"])
def cmd_conn(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_connections_view(manager.get_active_node())
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["who"])
def cmd_who(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_who_view(manager.get_active_node())
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["services"])
def cmd_services(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_services_view(manager.get_active_node())
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["whitelist", "wl"])
def cmd_whitelist(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_whitelist_view()
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["audit"])
def cmd_audit(message):
    if not is_admin_msg(message):
        return
    reset_wizards(lock_terminal=True)
    text, kb = get_audit_view(manager.get_active_node())
    bot.reply_to(message, text, reply_markup=kb)


@bot.message_handler(commands=["kill"])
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
def handle_callbacks(call):
    global AUTO_BLOCK_TAT
    if not is_admin_call(call):
        safe_answer_callback(call.id, "⛔ Akses ditolak.", show_alert=True)
        return

    data = call.data or ""
    msg_id = call.message.message_id if call.message else None
    safe_answer_callback(call.id)

    if data.startswith("m:") and data != "m:term":
        reset_wizards(lock_terminal=True)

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
        card = format_card(
            "🗑️ HAPUS ITEM WHITELIST",
            "Klik item yang ingin dicabut dari pengecualian",
            "Setelah dihapus, item tersebut akan kembali dipantau secara normal.",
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
            "🖥️ PILIH & KELOLA VPS",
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
            "Private key berhasil diterima & pesan file sudah dihapus.\n"
            "Jika key Anda memakai <b>passphrase</b>, kirim sekarang. Jika tidak, klik tombol di bawah.",
        )
        safe_send(card, reply_markup=kb)
    except Exception as e:
        safe_send(f"❌ Gagal membaca file key: <code>{esc(e)}</code>")


# =============================================================================
# FREE-TEXT HANDLER
# =============================================================================
@bot.message_handler(func=lambda m: True, content_types=["text"])
def handle_text_messages(message):
    if not is_admin_msg(message):
        return

    text = (message.text or "").strip()
    if not text:
        return

    with state_lock:
        wiz_step = add_vps_wizard["step"]
        wl_kind = wl_wizard["kind"]
        awaiting_pw = term_state["awaiting_pw"]
        mode_active = term_state["mode_active"]

    # Abaikan teks diawali "/" kecuali sedang di Mode Terminal aktif (mis. /opt/script.sh) atau input password
    if text.startswith("/") and not (mode_active or awaiting_pw or wiz_step in ("password", "key", "passphrase")):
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
                "Private key berhasil diterima & pesan teks sudah dihapus.\n"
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
        return

    cpu = st["cpu"]
    if cpu >= CPU_THRESHOLD:
        cpu_streaks[nid] = cpu_streaks.get(nid, 0) + 1
    else:
        cpu_streaks[nid] = 0

    wl_procs, wl_ports, wl_ips = get_whitelist_sets()

    needed_streak = 3 if node["type"] == "local" else 2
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
            card = format_card(
                f"⚠️ CPU TINGGI ({cpu:.1f}%) — {esc(node['name'])}",
                "Indikasi Crypto Miner / Beban Berlebih",
                detail or "Tidak dapat mengambil daftar proses.",
            )
            safe_send(card, reply_markup=kb)
            last_cpu_alert[nid] = now
        cpu_streaks[nid] = 0

    try:
        detailed, mining_hits = manager.get_connections_detailed(
            node, MINING_PORTS, CONN_THRESHOLD, wl_procs, wl_ports, wl_ips
        )
        for hit in mining_hits:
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
                    f"⛏️ KONEKSI POOL MINING — {esc(node['name'])}",
                    hit.get("reason", "Outbound ke port mining terdeteksi!"),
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
                    f"🚨 INDIKASI FLOOD / DDOS — {esc(node['name'])}",
                    f"IP {esc(ip)} membuka {cnt} koneksi bersamaan",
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
            changes, _ = manager.check_audit(node)
            if changes:
                details = "\n".join(
                    f"• <code>{esc(k)}</code> (baris: {old_l} → {new_l})" for k, old_l, new_l in changes
                )
                kb = types.InlineKeyboardMarkup()
                kb.add(types.InlineKeyboardButton("✅ Tandai Aman (Reset Baseline)", callback_data=f"ar:{nid}"))
                card = format_card(
                    f"🛡️ PERUBAHAN FILE SISTEM — {esc(node['name'])}",
                    "File sensitif baru saja dimodifikasi!",
                    f"{details}\n\n<blockquote>Periksa segera apakah perubahan ini dilakukan oleh Anda.</blockquote>",
                )
                safe_send(card, reply_markup=kb)
                last_audit_map[nid] = now + 540
        except Exception as e:
            logger.debug(f"Skip audit check {node['name']}: {e}")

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
                    f"🛡️ FAIL2BAN ALERT — {esc(node['name'])}",
                    "Percobaan brute-force SSH diblokir",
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
                    f"📈 LONJAKAN BANDWIDTH — {esc(local_node['name'])}",
                    f"Melebihi ambang {BW_THRESHOLD_MBPS} Mbps",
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
                            f"🟢 <b>{esc(n['name'])}</b> ({tst['badge']})\n"
                            f"   CPU <code>{st['cpu']:.1f}%</code> | RAM <code>{st['ram_pct']:.1f}%</code> | Disk <code>{st['disk_pct']:.1f}%</code> | Up <code>{fmt_uptime(st['uptime_sec'])}</code>"
                        )
                    else:
                        summary_lines.append(f"🔴 <b>{esc(n['name'])}</b> — <i>Offline</i>")
                summary_lines.append(f"\n🛡️ Total IP diblokir (24j): <code>{get_bans_last_24h()}</code>")
                card = format_card(
                    "📅 LAPORAN HARIAN MULTI-VPS",
                    today_str,
                    "\n".join(summary_lines),
                )
                safe_send(card)

            time.sleep(4)
        except Exception as e:
            logger.error(f"Error di system_monitor_loop: {e}")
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
            logger.error(f"Error di local_tat_watcher_loop: {e}")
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
                        card = format_card(
                            "🛡️ FAIL2BAN ALERT — Local",
                            "Percobaan brute-force SSH diblokir",
                            f"• <b>IP Penyerang:</b> <code>{esc(ip)}</code>\n<pre>{esc(line.strip())}</pre>",
                        )
                        safe_send(card, reply_markup=kb)
        except Exception as e:
            logger.error(f"Error di local_fail2ban_watcher_loop: {e}")
            time.sleep(10)


if __name__ == "__main__":
    load_whitelist()
    manager.check_audit(manager.get_node("local"))
    register_bot_commands()

    text, kb = get_dashboard_view()
    safe_send(text, reply_markup=kb)

    threading.Thread(target=system_monitor_loop, daemon=True).start()
    threading.Thread(target=local_tat_watcher_loop, daemon=True).start()
    threading.Thread(target=local_fail2ban_watcher_loop, daemon=True).start()

    logger.info(f"VPS Guard Bot {BOT_VERSION} (Multi-VPS + Anti-TAT Guard) berjalan...")
    bot.infinity_polling(timeout=60, long_polling_timeout=30, skip_pending=True)
