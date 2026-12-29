#!/usr/bin/env python3
"""
Modern Telegram UI Helpers for VPS Guard Bot v5.3.
Provides sleek cards, visual progress bars, status badges, and clean inline keyboards.
"""

from __future__ import annotations

import html
from telebot import types

DIVIDER = "━━━━━━━━━━━━━━━━━━━━"

QUICK_TERM_COMMANDS = [
    ("📂 ls -la", "ls -la"),
    ("💾 df -h", "df -h"),
    ("🧠 free -m", "free -m"),
    ("🛡️ ufw status", "ufw status numbered"),
    ("📋 ss -tulnp", "ss -tulnp"),
    ("📜 auth.log", "tail -n 20 /var/log/auth.log 2>/dev/null || journalctl -u ssh -n 20 --no-pager"),
]


def esc(text) -> str:
    return html.escape(str(text))


def progress_bar(percent: float, length: int = 10) -> str:
    pct = max(0.0, min(100.0, float(percent)))
    filled = int(round((pct / 100.0) * length))
    bar = "▰" * filled + "▱" * (length - filled)
    if pct >= 85:
        dot = "🔴"
    elif pct >= 65:
        dot = "🟡"
    else:
        dot = "🟢"
    return f"{dot} <code>[{bar}]</code> <b>{pct:.1f}%</b>"


def format_card(title: str, subtitle: str, body: str, footer: str = "") -> str:
    lines = [
        f"<b>{title}</b>",
        f"<i>{subtitle}</i>",
        f"<code>{DIVIDER}</code>",
        body.strip(),
    ]
    if footer:
        lines.append(f"<code>{DIVIDER}</code>")
        lines.append(f"<i>{footer}</i>")
    return "\n".join(lines)


def build_dashboard_keyboard(
    active_node_name: str,
    total_nodes: int,
    terminal_unlocked: bool,
    tat_short_badge: str = "Cek Status",
) -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=2)

    # Baris 1: Selector VPS
    kb.add(
        types.InlineKeyboardButton(
            f"🖥️ Server: {active_node_name} ({total_nodes} VPS) ▾",
            callback_data="v:list",
        )
    )

    # Baris 2: Live TAT Agent Guard
    kb.add(
        types.InlineKeyboardButton(
            f"🛡️ TAT Guard  •  {tat_short_badge}",
            callback_data="m:tat",
        )
    )

    # Baris 3-6: Monitoring & Keamanan (simetris 2 kolom)
    kb.add(
        types.InlineKeyboardButton("📊 Status VPS", callback_data="m:status"),
        types.InlineKeyboardButton("🔥 Top Proses", callback_data="m:top"),
    )
    kb.add(
        types.InlineKeyboardButton("🌐 Bandwidth", callback_data="m:net"),
        types.InlineKeyboardButton("🔌 Koneksi IP", callback_data="m:conn"),
    )
    kb.add(
        types.InlineKeyboardButton("👤 User SSH", callback_data="m:who"),
        types.InlineKeyboardButton("⚙️ Services", callback_data="m:svc"),
    )
    kb.add(
        types.InlineKeyboardButton("🔍 Audit File", callback_data="m:audit"),
        types.InlineKeyboardButton("🔄 Reboot VPS", callback_data="m:reboot"),
    )

    # Baris 7: Terminal VPS
    term_badge = "🔓 Aktif" if terminal_unlocked else "🔒 Terkunci"
    kb.add(
        types.InlineKeyboardButton(
            f"💻 Terminal VPS  •  {term_badge}",
            callback_data="m:term",
        )
    )

    # Baris 8: Whitelist Pengecualian & Update Bot
    kb.add(
        types.InlineKeyboardButton("✅ Whitelist", callback_data="m:wl"),
        types.InlineKeyboardButton("⬆️ Update Bot", callback_data="m:update"),
    )
    kb.add(
        types.InlineKeyboardButton("🔄 Refresh Dashboard", callback_data="m:home"),
    )
    return kb


def build_back_refresh_keyboard(refresh_cb: str) -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        types.InlineKeyboardButton("🔄 Refresh", callback_data=refresh_cb),
        types.InlineKeyboardButton("🏠 Dashboard", callback_data="m:home"),
    )
    return kb


def build_tat_keyboard(
    node_id: str,
    is_active: bool,
    is_masked: bool,
    has_artifacts: bool,
    auto_block: bool,
) -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=2)

    if is_active or not is_masked:
        kb.add(
            types.InlineKeyboardButton(
                "🛑 Matikan & Mask tat_agent Sekarang",
                callback_data=f"tat:kill:{node_id}",
            )
        )

    if has_artifacts:
        kb.add(
            types.InlineKeyboardButton(
                "🧹 Bersihkan Backdoor TAT (dj/svc-cache)",
                callback_data=f"tat:clean:{node_id}",
            )
        )

    auto_label = "🤖 Auto-Block TAT: ON ✅" if auto_block else "🤖 Auto-Block TAT: OFF ❌"
    kb.add(types.InlineKeyboardButton(auto_label, callback_data="tat:toggle"))

    kb.add(
        types.InlineKeyboardButton("🔄 Refresh Live", callback_data="m:tat"),
        types.InlineKeyboardButton("🏠 Dashboard", callback_data="m:home"),
    )
    return kb


def build_terminal_keyboard(node_id: str) -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=3)
    row1 = [
        types.InlineKeyboardButton(QUICK_TERM_COMMANDS[i][0], callback_data=f"tc:{i}")
        for i in range(3)
    ]
    row2 = [
        types.InlineKeyboardButton(QUICK_TERM_COMMANDS[i][0], callback_data=f"tc:{i}")
        for i in range(3, 6)
    ]
    kb.add(*row1)
    kb.add(*row2)
    kb.add(
        types.InlineKeyboardButton("🔒 Kunci Terminal", callback_data="t:lock"),
        types.InlineKeyboardButton("🏠 Dashboard", callback_data="m:home"),
    )
    return kb


def build_vps_list_keyboard(nodes: list, active_id: str) -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=1)
    for n in nodes:
        nid = n["id"]
        name = n["name"]
        is_active = nid == active_id
        badge = "✅ " if is_active else "⚪ "
        tag = "LOCAL" if n["type"] == "local" else f"{n['host']}:{n['port']}"
        auth_icon = "🏠" if n["type"] == "local" else ("🔑" if n.get("auth_type") == "key" else "🔐")
        kb.add(
            types.InlineKeyboardButton(
                f"{badge}{auth_icon} {name}  ({tag})",
                callback_data=f"v:sel:{nid}",
            )
        )

    kb.add(
        types.InlineKeyboardButton("➕ Tambah VPS Baru", callback_data="v:add"),
        types.InlineKeyboardButton("🛠️ Kelola / Hapus VPS", callback_data="v:manage"),
    )
    kb.add(types.InlineKeyboardButton("🏠 Dashboard", callback_data="m:home"))
    return kb


def build_vps_manage_keyboard(nodes: list) -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=2)
    remote_nodes = [n for n in nodes if n["type"] != "local"]
    for n in remote_nodes:
        nid = n["id"]
        name = n["name"][:14]
        kb.add(
            types.InlineKeyboardButton(f"🔎 Info {name}", callback_data=f"v:info:{nid}"),
            types.InlineKeyboardButton(f"🗑️ Hapus {name}", callback_data=f"v:delask:{nid}"),
        )
    kb.add(
        types.InlineKeyboardButton("➕ Tambah VPS", callback_data="v:add"),
        types.InlineKeyboardButton("⬅️ Daftar VPS", callback_data="v:list"),
    )
    kb.add(types.InlineKeyboardButton("🏠 Dashboard", callback_data="m:home"))
    return kb


def build_vps_detail_keyboard(node_id: str) -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        types.InlineKeyboardButton("📡 Tes Koneksi SSH", callback_data=f"v:test:{node_id}"),
        types.InlineKeyboardButton("🔔 Pasang SSH Alert", callback_data=f"v:sshhook:{node_id}"),
    )
    kb.add(
        types.InlineKeyboardButton("✅ Jadikan Aktif", callback_data=f"v:sel:{node_id}"),
        types.InlineKeyboardButton("🗑️ Hapus VPS", callback_data=f"v:delask:{node_id}"),
    )
    kb.add(
        types.InlineKeyboardButton("⬅️ Kelola VPS", callback_data="v:manage"),
        types.InlineKeyboardButton("🏠 Dashboard", callback_data="m:home"),
    )
    return kb


def build_whitelist_keyboard(has_items: bool) -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=3)
    kb.add(
        types.InlineKeyboardButton("➕ Proses", callback_data="wl:add:proc"),
        types.InlineKeyboardButton("➕ Port", callback_data="wl:add:port"),
        types.InlineKeyboardButton("➕ IP", callback_data="wl:add:ip"),
    )
    if has_items:
        kb.add(types.InlineKeyboardButton("🗑️ Hapus Item Whitelist", callback_data="wl:delmenu"))
    kb.add(
        types.InlineKeyboardButton("🔄 Refresh", callback_data="m:wl"),
        types.InlineKeyboardButton("🏠 Dashboard", callback_data="m:home"),
    )
    return kb


def build_whitelist_delete_keyboard(wl_data: dict) -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=2)
    btns = []
    for idx, p in enumerate(wl_data.get("procs", [])[:12]):
        btns.append(types.InlineKeyboardButton(f"❌ Proc: {p[:14]}", callback_data=f"wl:dp:{idx}"))
    for idx, port in enumerate(wl_data.get("ports", [])[:10]):
        btns.append(types.InlineKeyboardButton(f"❌ Port: {port}", callback_data=f"wl:do:{idx}"))
    for idx, ip in enumerate(wl_data.get("ips", [])[:8]):
        btns.append(types.InlineKeyboardButton(f"❌ IP: {ip[:16]}", callback_data=f"wl:di:{idx}"))
    if btns:
        kb.add(*btns)
    kb.add(
        types.InlineKeyboardButton("⬅️ Kembali Whitelist", callback_data="m:wl"),
        types.InlineKeyboardButton("🏠 Dashboard", callback_data="m:home"),
    )
    return kb
