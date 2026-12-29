#!/usr/bin/env python3
"""
Modern Telegram UI Helpers for VPS Guard Bot v6.5.1.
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
    panic_active: bool = False,
) -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=2)

    # Baris 1: Selector VPS
    kb.add(
        types.InlineKeyboardButton(
            f"🖥️ Server: {active_node_name} ({total_nodes} VPS) ▾",
            callback_data="v:list",
        )
    )

    # Baris 2: Cloud Agents & Security Hub
    kb.add(
        types.InlineKeyboardButton(f"🛡️ Cloud Guard • {tat_short_badge}", callback_data="m:tat"),
        types.InlineKeyboardButton("🧰 Security Hub", callback_data="m:sec"),
    )

    # Baris 3-6: Monitoring & Keamanan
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
    panic_btn_text = "🚨 Panic: AKTIF!" if panic_active else "🚨 Panic Mode"
    kb.add(
        types.InlineKeyboardButton("🔍 Audit File", callback_data="m:audit"),
        types.InlineKeyboardButton(panic_btn_text, callback_data="m:panic"),
    )

    # Baris 7: Terminal VPS
    term_badge = "🔓 Aktif" if terminal_unlocked else "🔒 Terkunci"
    kb.add(
        types.InlineKeyboardButton(
            f"💻 Terminal VPS  •  {term_badge}",
            callback_data="m:term",
        )
    )

    # Baris 8: Whitelist & Backup
    kb.add(
        types.InlineKeyboardButton("✅ Whitelist", callback_data="m:wl"),
        types.InlineKeyboardButton("💾 Backup Bot", callback_data="m:backup"),
    )

    # Baris 9: Update & Reboot
    kb.add(
        types.InlineKeyboardButton("⬆️ Update Bot", callback_data="m:update"),
        types.InlineKeyboardButton("🔄 Reboot VPS", callback_data="m:reboot"),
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


def build_security_hub_keyboard(
    node_id: str,
    auto_heal: bool,
    auto_kill_miner: bool,
    auto_kill_cpu: bool,
    cpu_kill_thr: float = 95.0,
) -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        types.InlineKeyboardButton("🩺 Diagnosa SlowDNS (UFW & Whitelist)", callback_data="m:sddiag"),
    )
    kb.add(
        types.InlineKeyboardButton("🕵️ Scan Siluman", callback_data=f"sec:stealth:{node_id}"),
        types.InlineKeyboardButton("🔓 Port LISTEN", callback_data=f"sec:ports:{node_id}"),
    )
    kb.add(
        types.InlineKeyboardButton("🛡️ Watchdog", callback_data=f"sec:wd:{node_id}"),
        types.InlineKeyboardButton("🔑 SSH Keys Guard", callback_data=f"sec:ak:{node_id}"),
    )
    kb.add(
        types.InlineKeyboardButton("🧹 Run Guard 5m", callback_data=f"sec:guard:{node_id}"),
        types.InlineKeyboardButton("🩹 Security Patch", callback_data=f"sec:patch:{node_id}"),
    )
    kb.add(
        types.InlineKeyboardButton(
            f"🤖 Auto-Kill Miner: {'ON ✅' if auto_kill_miner else 'OFF ❌'}",
            callback_data="sec:akmtoggle",
        ),
        types.InlineKeyboardButton(
            f"⚡ Kill CPU≥{int(cpu_kill_thr)}%: {'ON ✅' if auto_kill_cpu else 'OFF ❌'}",
            callback_data="sec:akctoggle",
        ),
    )
    heal_label = "🤖 Auto-Heal Watchdog: ON ✅" if auto_heal else "🤖 Auto-Heal Watchdog: OFF ❌"
    kb.add(types.InlineKeyboardButton(heal_label, callback_data="sec:wdtoggle"))
    kb.add(
        types.InlineKeyboardButton("🔄 Refresh", callback_data="m:sec"),
        types.InlineKeyboardButton("🏠 Dashboard", callback_data="m:home"),
    )
    return kb


def build_auth_keys_keyboard(node_id: str, auto_heal_ak: bool, has_wl: bool) -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        types.InlineKeyboardButton("🔄 Sync Key Saat Ini", callback_data=f"sec:aksync:{node_id}"),
    )
    if has_wl:
        kb.add(
            types.InlineKeyboardButton("🛠️ Auto-Heal Keys Sekarang", callback_data=f"sec:akheal:{node_id}"),
        )
    kb.add(
        types.InlineKeyboardButton(
            f"🤖 Auto-Heal SSH Keys: {'ON ✅' if auto_heal_ak else 'OFF ❌'}",
            callback_data="sec:aktoggle",
        )
    )
    kb.add(
        types.InlineKeyboardButton("⬅️ Security Hub", callback_data="m:sec"),
        types.InlineKeyboardButton("🏠 Dashboard", callback_data="m:home"),
    )
    return kb


def build_tat_keyboard(
    node_id: str,
    is_active: bool,
    is_masked: bool,
    has_artifacts: bool,
    auto_block: bool,
    other_active_count: int = 0,
    cloud_init_unmasked: bool = False,
) -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=2)

    if is_active or not is_masked:
        kb.add(
            types.InlineKeyboardButton(
                "🛑 Matikan & Mask tat_agent Sekarang",
                callback_data=f"tat:kill:{node_id}",
            )
        )

    if cloud_init_unmasked:
        kb.add(
            types.InlineKeyboardButton(
                "🛑 Mask & Nonaktifkan cloud-init",
                callback_data=f"tat:ci:{node_id}",
            )
        )

    if other_active_count > 0 or cloud_init_unmasked:
        kb.add(
            types.InlineKeyboardButton(
                "🛑 Mask Semua Cloud Agent + cloud-init",
                callback_data=f"tat:killall:{node_id}",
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


def build_panic_keyboard(node_id: str, panic_active: bool) -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=2)
    if panic_active:
        kb.add(
            types.InlineKeyboardButton(
                "✅ NONAKTIFKAN PANIC MODE (Pulihkan SSH)",
                callback_data=f"pn:off:{node_id}",
            )
        )
    else:
        kb.add(
            types.InlineKeyboardButton(
                "🚨 AKTIFKAN PANIC MODE (Lockdown)",
                callback_data=f"pn:ask:{node_id}",
            )
        )
    kb.add(
        types.InlineKeyboardButton("🔄 Refresh", callback_data="m:panic"),
        types.InlineKeyboardButton("🏠 Dashboard", callback_data="m:home"),
    )
    return kb


def build_patch_keyboard(node_id: str, ua_active: bool) -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        types.InlineKeyboardButton("🩹 Pasang Update OS Sekarang", callback_data=f"sec:patchrun:{node_id}"),
    )
    if ua_active:
        kb.add(
            types.InlineKeyboardButton("🛑 Matikan Auto-Security Patch OS", callback_data=f"sec:uadisable:{node_id}"),
        )
    else:
        kb.add(
            types.InlineKeyboardButton("⚙️ Aktifkan Auto-Security Patch OS", callback_data=f"sec:uaenable:{node_id}"),
        )
    kb.add(
        types.InlineKeyboardButton("⬅️ Security Hub", callback_data="m:sec"),
        types.InlineKeyboardButton("🏠 Dashboard", callback_data="m:home"),
    )
    return kb


def build_backup_keyboard(auto_enabled: bool, interval_sec: int) -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=3)
    if auto_enabled and interval_sec > 0:
        toggle_txt = "🤖 Auto-Backup: ON ✅ (Klik untuk OFF)"
    elif auto_enabled:
        toggle_txt = "🟡 Auto-Backup: ON (Pilih Jadwal / Klik OFF)"
    else:
        toggle_txt = "🤖 Auto-Backup: OFF ❌ (Klik untuk ON)"

    kb.add(types.InlineKeyboardButton(toggle_txt, callback_data="bk:toggle"))

    # Jadwal HANYA bisa diset saat Auto-Backup ON!
    if auto_enabled:
        kb.add(
            types.InlineKeyboardButton("⏱️ 6 Jam", callback_data="bk:set:6h"),
            types.InlineKeyboardButton("⏱️ 12 Jam", callback_data="bk:set:12h"),
            types.InlineKeyboardButton("📅 1 Hari", callback_data="bk:set:1d"),
        )
        kb.add(
            types.InlineKeyboardButton("📅 3 Hari", callback_data="bk:set:3d"),
            types.InlineKeyboardButton("📅 7 Hari", callback_data="bk:set:7d"),
            types.InlineKeyboardButton("⌨️ Custom", callback_data="bk:custom"),
        )

    kb.add(
        types.InlineKeyboardButton("💾 Backup Sekarang", callback_data="bk:run"),
        types.InlineKeyboardButton("🏠 Dashboard", callback_data="m:home"),
    )
    return kb


def build_update_keyboard(auto_update_on: bool) -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=2)
    auto_lbl = "🤖 Auto-Update Bot: ON ✅" if auto_update_on else "🤖 Auto-Update Bot: OFF ❌"
    kb.add(types.InlineKeyboardButton(auto_lbl, callback_data="upd:toggle"))
    kb.add(
        types.InlineKeyboardButton("⬆️ Update Sekarang", callback_data="upd:confirm"),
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
        types.InlineKeyboardButton("✏️ Ubah Nama VPS Lokal", callback_data="v:ren:local"),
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
        types.InlineKeyboardButton("✏️ Ubah Nama VPS", callback_data=f"v:ren:{node_id}"),
        types.InlineKeyboardButton("✅ Jadikan Aktif", callback_data=f"v:sel:{node_id}"),
    )
    kb.add(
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
    perm_set = {x.lower() for x in wl_data.get("permanent_procs", [])}
    deletable_procs = [
        (idx, p)
        for idx, p in enumerate(wl_data.get("procs", []))
        if p.lower() not in perm_set
    ]
    for idx, p in deletable_procs[:12]:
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


def build_slowdns_diag_keyboard(
    active_node_id: str,
    active_node_name: str,
    active_needs_ufw: bool,
    any_needs_ufw: bool,
    total_nodes: int,
    needs_wl: bool,
) -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=2)

    if any_needs_ufw or needs_wl:
        kb.add(
            types.InlineKeyboardButton(
                "⚡ Perbaiki Semua (UFW Semua VPS + Whitelist)",
                callback_data="sd:fixall",
            )
        )

    if active_needs_ufw:
        kb.add(
            types.InlineKeyboardButton(
                f"🔓 Buka 7 Port UFW ({active_node_name[:16]})",
                callback_data=f"sd:ufw:{active_node_id}",
            )
        )

    if total_nodes > 1 and any_needs_ufw:
        kb.add(
            types.InlineKeyboardButton(
                f"🌐 Buka 7 Port UFW di SEMUA VPS ({total_nodes})",
                callback_data="sd:ufwall",
            )
        )

    if needs_wl:
        kb.add(
            types.InlineKeyboardButton(
                "✅ Pasang Whitelist SlowDNS Permanen",
                callback_data="sd:wl",
            )
        )
    else:
        kb.add(
            types.InlineKeyboardButton("✅ Lihat Daftar Whitelist", callback_data="m:wl"),
        )

    kb.add(
        types.InlineKeyboardButton("🔄 Diagnosa Ulang", callback_data="m:sddiag"),
        types.InlineKeyboardButton("⬅️ Security Hub", callback_data="m:sec"),
    )
    kb.add(types.InlineKeyboardButton("🏠 Dashboard", callback_data="m:home"))
    return kb
