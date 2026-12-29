#!/usr/bin/env python3
"""
VPS Guard Telegram Bot v4 — Multi-VPS Edition (Audited & Hardened)
- Modern Dashboard UI with Visual Progress Bars & In-Place Navigation
- Multi-VPS Management via Telegram (Local + Unlimited Remote VPS via SSH Key / Password)
- Encrypted Credential Vault (Fernet) + Auto-Delete Sensitive Chat Inputs
- Anti-Miner, Anti-DDoS, Fail2Ban Alert, Security Audit, Bandwidth Monitor, Daily Report
- Strict Auto-Lock VPS Terminal (1 Custom PBKDF2-SHA256 Bot Password, NOT VPS Password):
  * Auto-locks immediately when switching VPS
  * Auto-locks immediately when leaving Terminal / opening Dashboard or other menus
  * Always prompts for Bot Terminal Password every time Terminal is accessed
  * Auto-locks after inactivity timeout & locks out 10m after 3 wrong attempts
- Unauthorized Telegram Access Alert
"""

from __future__ import annotations

import os
import io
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
    build_terminal_keyboard,
    build_vps_list_keyboard,
    build_vps_manage_keyboard,
    build_vps_detail_keyboard,
)
from vps_manager import MultiVPSManager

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
ALERT_COOLDOWN = int(os.getenv("ALERT_COOLDOWN", "300"))
DAILY_REPORT_HOUR = int(os.getenv("DAILY_REPORT_HOUR", "8"))
REMOTE_POLL_INTERVAL = int(os.getenv("REMOTE_POLL_INTERVAL", "30"))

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
        "MINING_PORTS", "3333,4444,5555,7777,8888,9999,14433,14444,45560,45700"
    ).split(",") if p.strip().isdigit()
}

FAIL2BAN_LOG = os.getenv("FAIL2BAN_LOG", "/var/log/fail2ban.log")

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
last_stranger_alert = {}
ban_history_timestamps = []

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


# =============================================================================
# HELPER UTILITIES
# =============================================================================
def lock_terminal_session():
    """Mengunci sesi terminal secara instan."""
    with state_lock:
        term_state["awaiting_pw"] = False
        term_state["mode_active"] = False
        term_state["unlocked_until"] = 0.0
        term_state["node_id"] = None


def reset_wizards(lock_terminal: bool = True):
    """Mereset wizard aktif dan otomatis mengunci sesi terminal."""
    with state_lock:
        add_vps_wizard["step"] = None
        add_vps_wizard["data"] = {}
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
# SCREEN BUILDERS (MODERN DASHBOARD VIEWS)
# =============================================================================
def get_dashboard_view() -> tuple[str, types.InlineKeyboardMarkup]:
    active = manager.get_active_node()
    nodes = manager.list_nodes()
    mode_tag = "🏠 Local Host" if active["type"] == "local" else f"🌐 {active['host']}:{active['port']} ({active['auth_type'].upper()})"
    unlocked = is_terminal_unlocked(active["id"])
    term_status = "🔓 Terbuka" if unlocked else "🔒 Terkunci (Wajib Password)"

    body = (
        f"• <b>Server Aktif:</b> <code>{esc(active['name'])}</code>\n"
        f"• <b>Koneksi:</b> <code>{esc(mode_tag)}</code>\n"
        f"• <b>Total Server:</b> <code>{len(nodes)} VPS</code> terhubung\n"
        f"• <b>Terminal Bot:</b> {term_status}\n"
        f"• <b>Blokir (24j):</b> <code>{get_bans_last_24h()} IP</code>\n\n"
        f"<blockquote>💡 Pilih menu di bawah untuk memantau server aktif, atau klik <b>Server</b> untuk pindah / tambah VPS. Terminal otomatis mengunci setiap kali keluar atau pindah VPS.</blockquote>"
    )
    text = format_card(
        "🛡️ VPS GUARD PRO  •  v4.0",
        "Multi-VPS Security & Monitoring Console",
        body,
        datetime.now().strftime("⏱️ %d %b %Y • %H:%M"),
    )
    kb = build_dashboard_keyboard(active["name"], len(nodes), unlocked)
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
        top_ips, mining_hits = manager.get_connections(node, MINING_PORTS)
    except Exception as e:
        return format_card("🔌 KONEKSI IP", esc(node["name"]), f"❌ Error: <code>{esc(e)}</code>"), build_back_refresh_keyboard("m:conn")

    if not top_ips:
        body = "✅ Tidak ada koneksi eksternal aktif saat ini."
    else:
        lines = []
        for idx, (ip, cnt) in enumerate(top_ips, 1):
            warn = " 🚨" if cnt >= CONN_THRESHOLD else ""
            lines.append(f"<b>{idx}.</b> <code>{esc(ip)}</code>  —  <b>{cnt}</b> koneksi{warn}")
        body = "\n".join(lines)

    if mining_hits:
        body += f"\n\n<blockquote>⛏️ <b>Terdeteksi {len(mining_hits)} koneksi ke port mining!</b></blockquote>"

    text = format_card(
        f"🔌 TOP KONEKSI AKTIF — {esc(node['name'])}",
        f"Ambang batas flood: {CONN_THRESHOLD} koneksi/IP",
        body,
    )
    kb = types.InlineKeyboardMarkup(row_width=2)
    btns = [
        types.InlineKeyboardButton(f"🚫 Ban {ip}", callback_data=f"b:{node['id']}:{ip}")
        for ip, _ in top_ips[:4]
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
        who_out = manager.get_who(node)
    except Exception as e:
        who_out = f"Error: {e}"
    text = format_card(
        f"👤 SESI LOGIN SSH — {esc(node['name'])}",
        "Daftar user yang sedang terhubung",
        f"<pre>{esc(who_out)}</pre>",
    )
    return text, build_back_refresh_keyboard("m:who")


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
                safe_send(f"📂 <b>[{esc(node['name'])}]</b> Direktori aktif:\n<code>{esc(new_path)}</code>", reply_markup=build_terminal_keyboard(nid))
            else:
                safe_send(f"❌ Direktori tidak ditemukan: <code>{esc(new_path)}</code>", reply_markup=build_terminal_keyboard(nid))
        else:
            try:
                cd_expr = "cd ~" if target == "~" else f"cd {shlex.quote(target)}"
                rc, out = manager.run_cmd(node, f"{cd_expr} && pwd", cwd=cur_cwd, timeout=10)
                if rc == 0 and out.strip():
                    new_path = out.strip().splitlines()[-1]
                    manager.set_cwd(nid, new_path)
                    safe_send(f"📂 <b>[{esc(node['name'])}]</b> Direktori aktif:\n<code>{esc(new_path)}</code>", reply_markup=build_terminal_keyboard(nid))
                else:
                    safe_send(f"❌ Gagal pindah direktori:\n<pre>{esc(out.strip())}</pre>", reply_markup=build_terminal_keyboard(nid))
            except Exception as e:
                safe_send(f"❌ Error SSH: <code>{esc(e)}</code>", reply_markup=build_terminal_keyboard(nid))
        return

    try:
        rc, output = manager.run_cmd(node, cmd, cwd=cur_cwd, timeout=TERMINAL_CMD_TIMEOUT)
        output = output or "(tidak ada output)"
        header = f"💻 <b>[{esc(node['name'])}]</b> <code>{esc(cur_cwd)}$ {esc(cmd)}</code>\nExit code: <code>{rc}</code>\n"
        escaped_output = esc(output)

        if len(header) + len(escaped_output) + 20 > 3900:
            preview_raw = output[:900] + "\n...\n[Output panjang — versi lengkap dilampirkan sebagai file .txt]\n...\n" + output[-900:]
            preview_esc = esc(preview_raw)[:3200]
            safe_send(f"{header}<pre>{preview_esc}</pre>", reply_markup=build_terminal_keyboard(nid))
            bio = io.BytesIO(output.encode("utf-8", errors="replace"))
            bio.name = f"terminal_{nid}_{int(time.time())}.txt"
            bot.send_document(chat_id, bio, caption=f"📄 Output lengkap [{node['name']}]: {cmd[:60]}")
        else:
            safe_send(f"{header}<pre>{escaped_output}</pre>", reply_markup=build_terminal_keyboard(nid))
    except (subprocess.TimeoutExpired, socket.timeout, TimeoutError):
        safe_send(f"⏱️ <b>Timeout ({TERMINAL_CMD_TIMEOUT}d):</b> Perintah dihentikan otomatis.", reply_markup=build_terminal_keyboard(nid))
    except Exception as e:
        safe_send(f"❌ Error menjalankan perintah di <b>{esc(node['name'])}</b>:\n<code>{esc(e)}</code>", reply_markup=build_terminal_keyboard(nid))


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
    if not is_admin_call(call):
        safe_answer_callback(call.id, "⛔ Akses ditolak.", show_alert=True)
        return

    data = call.data or ""
    msg_id = call.message.message_id if call.message else None
    safe_answer_callback(call.id)

    if data.startswith("m:") and data != "m:term":
        reset_wizards(lock_terminal=True)

    active = manager.get_active_node()

    if data == "m:home":
        text, kb = get_dashboard_view()
        render_screen(ADMIN_CHAT_ID, text, kb, msg_id)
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
# DOCUMENT HANDLER (UPLOAD FILE PRIVATE KEY SSH UNTUK WIZARD TAMBAH VPS)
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
# FREE-TEXT HANDLER (WIZARD TAMBAH VPS, PASSWORD TERMINAL, PERINTAH TERMINAL)
# =============================================================================
@bot.message_handler(func=lambda m: True, content_types=["text"])
def handle_text_messages(message):
    if not is_admin_msg(message):
        return

    text = (message.text or "").strip()
    if not text or text.startswith("/"):
        return

    with state_lock:
        wiz_step = add_vps_wizard["step"]
        awaiting_pw = term_state["awaiting_pw"]
        mode_active = term_state["mode_active"]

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
# BACKGROUND MONITORS (ALL VPS NODES: LOCAL + REMOTE)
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

    needed_streak = 3 if node["type"] == "local" else 2
    if cpu_streaks[nid] >= needed_streak and (now - last_cpu_alert.get(nid, 0) > ALERT_COOLDOWN):
        procs = manager.get_top_processes(node, limit=3)
        detail = "\n".join(
            f"• PID <code>{p['pid']}</code> (<code>{esc(p['name'])}</code>) — <b>{p['cpu']:.1f}%</b>"
            for p in procs
        )
        kb = types.InlineKeyboardMarkup(row_width=1)
        for p in procs:
            if p["pid"] > 1:
                kb.add(types.InlineKeyboardButton(
                    f"🔪 Matikan {p['name'][:14]} (PID {p['pid']})",
                    callback_data=f"k:{nid}:{p['pid']}",
                ))
        card = format_card(
            f"⚠️ CPU TINGGI ({cpu:.1f}%) — {esc(node['name'])}",
            "Indikasi Crypto Miner / Beban Berlebih",
            detail or "Tidak dapat mengambil daftar proses.",
        )
        safe_send(card, reply_markup=kb)
        last_cpu_alert[nid] = now
        cpu_streaks[nid] = 0

    try:
        top_ips, mining_hits = manager.get_connections(node, MINING_PORTS)
        for hit in mining_hits:
            akey = f"{nid}:{hit['ip']}:{hit['port']}"
            if now - last_miner_port_alert.get(akey, 0) > ALERT_COOLDOWN:
                kb = types.InlineKeyboardMarkup(row_width=2)
                btns = [types.InlineKeyboardButton(f"🚫 Ban {hit['ip']}", callback_data=f"b:{nid}:{hit['ip']}")]
                if hit["pid"] > 1:
                    btns.insert(0, types.InlineKeyboardButton(f"🔪 Kill PID {hit['pid']}", callback_data=f"k:{nid}:{hit['pid']}"))
                kb.add(*btns)
                card = format_card(
                    f"⛏️ KONEKSI POOL MINING — {esc(node['name'])}",
                    "Outbound ke port mining terdeteksi!",
                    f"• <b>Tujuan:</b> <code>{esc(hit['ip'])}:{hit['port']}</code>\n"
                    f"• <b>Proses:</b> <code>{esc(hit['name'])}</code> (PID <code>{hit['pid']}</code>)",
                )
                safe_send(card, reply_markup=kb)
                last_miner_port_alert[akey] = now

        for ip, cnt in top_ips:
            dkey = f"{nid}:{ip}"
            if cnt >= CONN_THRESHOLD and (now - last_ddos_alert.get(dkey, 0) > ALERT_COOLDOWN):
                kb = types.InlineKeyboardMarkup()
                if AUTO_BAN_DDOS:
                    ok, res_msg = manager.ufw_ban(node, ip)
                    if ok:
                        record_ban_event()
                    action_text = res_msg
                    kb.add(types.InlineKeyboardButton(f"✅ Unban {ip}", callback_data=f"u:{nid}:{ip}"))
                else:
                    action_text = "Klik tombol di bawah untuk memblokir IP ini:"
                    kb.add(types.InlineKeyboardButton(f"🚫 Blokir IP {ip}", callback_data=f"b:{nid}:{ip}"))
                card = format_card(
                    f"🚨 INDIKASI FLOOD / DDOS — {esc(node['name'])}",
                    f"IP {esc(ip)} membuka {cnt} koneksi bersamaan",
                    action_text,
                )
                safe_send(card, reply_markup=kb)
                last_ddos_alert[dkey] = now
    except Exception as e:
        logger.debug(f"Skip conn check {node['name']}: {e}")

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
                        summary_lines.append(
                            f"🟢 <b>{esc(n['name'])}</b>\n"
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
    manager.check_audit(manager.get_node("local"))

    text, kb = get_dashboard_view()
    safe_send(text, reply_markup=kb)

    threading.Thread(target=system_monitor_loop, daemon=True).start()
    threading.Thread(target=local_fail2ban_watcher_loop, daemon=True).start()

    logger.info("VPS Guard Bot v4 (Multi-VPS) berjalan...")
    bot.infinity_polling(timeout=60, long_polling_timeout=30, skip_pending=True)
