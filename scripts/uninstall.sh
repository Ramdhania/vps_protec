#!/bin/bash
# Wrapped in { ...; } so Bash loads the ENTIRE script into memory before execution,
# allowing clean self-deletion of /opt/vps-guard/uninstall.sh and /usr/local/bin/vps-guard-uninstall!
{
set -u
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
export DEBIAN_FRONTEND=noninteractive

INSTALL_DIR="/opt/vps-guard"
TRACK_FILE="${INSTALL_DIR}/.installed_apt_pkgs"
PANIC_FILE="${INSTALL_DIR}/panic_state.json"
NODES_FILE="${INSTALL_DIR}/vps_nodes.enc"
LOG_FILE="/var/log/vps-guard-update.log"
SSH_HARDEN_CONF="/etc/ssh/sshd_config.d/00-00-vpsguard.conf"
SSH_ALERT_HOOK="/etc/profile.d/ssh-alert.sh"
SSH_ALERT_ENV="/etc/vps-guard-ssh-alert.env"

AUTO_YES=0
PURGE_DEPS_MODE="auto"  # auto | all | keep
DRY_RUN=0

for arg in "$@"; do
    case "$arg" in
        -y|--yes) AUTO_YES=1 ;;
        --purge-deps) PURGE_DEPS_MODE="all" ;;
        --keep-deps) PURGE_DEPS_MODE="keep" ;;
        --dry-run) DRY_RUN=1 ;;
        -h|--help)
            echo "Pemakaian: sudo vps-guard-uninstall [OPSI]"
            echo ""
            echo "Opsi:"
            echo "  -y, --yes       Langsung jalankan uninstall tanpa prompt konfirmasi"
            echo "  --purge-deps    Paksa hapus juga paket dependensi opsional (fail2ban, unattended-upgrades, python3-venv, python3-pip)"
            echo "  --keep-deps     Hanya hapus file/service/config bot, pertahankan semua paket APT"
            echo "  --dry-run       Simulasi daftar yang akan dihapus tanpa menghapus apapun"
            exit 0
            ;;
        *)
            echo "[ERROR] Opsi tidak dikenal: $arg (gunakan --help)" >&2
            exit 1
            ;;
    esac
done

if [ "$DRY_RUN" -eq 0 ] && [ "$EUID" -ne 0 ]; then
    echo "[ERROR] Jalankan uninstall sebagai root: sudo vps-guard-uninstall" >&2
    exit 1
fi

run_cmd() {
    if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] $*"
    else
        "$@"
    fi
}

echo "============================================================"
echo "  🗑️  UNINSTALL BERSIH VPS GUARD BOT (v6.5.1)"
echo "============================================================"
echo "Item yang akan dihapus secara bersih:"
echo "  1. Service & Timer Systemd : vps-guard, vps-security-guard.{service,timer}, vps-guard-updater-*"
echo "  2. Direktori Bot & Venv    : ${INSTALL_DIR} (seluruh kode, venv, .env, vault, whitelist, state, backup)"
echo "  3. Perintah Terminal       : /usr/local/bin/vps-guard-update & /usr/local/bin/vps-guard-uninstall"
echo "  4. Hook Login SSH          : ${SSH_ALERT_HOOK}"
echo "  5. Config Hardening Bot    : ${SSH_HARDEN_CONF} (jika ada)"
echo "  6. Log & File Sementara    : ${LOG_FILE}, /tmp/vps-guard-update-*, /tmp/vps_protec"
if [ "$PURGE_DEPS_MODE" = "keep" ]; then
    echo "  7. Paket APT               : Dipertahankan (--keep-deps)"
elif [ "$PURGE_DEPS_MODE" = "all" ]; then
    echo "  7. Paket APT               : Purge paket terlacak + opsional (fail2ban, unattended-upgrades, python3-venv, python3-pip)"
elif [ -s "$TRACK_FILE" ]; then
    echo "  7. Paket APT (terlacak)    : $(tr '\n' ' ' < "$TRACK_FILE")"
else
    echo "  7. Paket APT               : Tidak ada catatan paket baru dari install.sh (gunakan --purge-deps jika ingin ikut hapus fail2ban/unattended-upgrades)"
fi
echo "============================================================"

if [ "$AUTO_YES" -eq 0 ] && [ "$DRY_RUN" -eq 0 ]; then
    printf "\n⚠️  Semua data bot (.env, vault Multi-VPS, whitelist, baseline) akan terhapus permanen.\n"
    read -rp "Ketik 'HAPUS' (atau 'y') untuk melanjutkan uninstall bersih: " CONFIRM
    case "$CONFIRM" in
        HAPUS|hapus|y|Y|yes|YES) ;;
        *)
            echo "❌ Uninstall dibatalkan. Tidak ada perubahan yang dilakukan."
            exit 0
            ;;
    esac
fi

HAS_REMOTE_NODES=0
[ -f "$NODES_FILE" ] && HAS_REMOTE_NODES=1

# -----------------------------------------------------------------------------
# [1/7] Pulihkan Panic Mode lokal jika masih aktif (mencegah terkunci keluar SSH!)
# -----------------------------------------------------------------------------
echo ""
echo "=== [1/7] Memeriksa status Panic Mode lokal ==="
if [ -f "$PANIC_FILE" ] && command -v python3 >/dev/null 2>&1 && command -v ufw >/dev/null 2>&1; then
    PANIC_INFO=$(python3 - "$PANIC_FILE" <<'PYEOF' 2>/dev/null || true
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    st = d.get("local", {})
    if st.get("active"):
        port = int(st.get("ssh_port", 22))
        ips = " ".join(str(x) for x in st.get("allowed_ips", []))
        print(f"ACTIVE|{port}|{ips}")
except Exception:
    pass
PYEOF
)
    if [ -n "$PANIC_INFO" ]; then
        P_PORT=$(printf '%s' "$PANIC_INFO" | cut -d'|' -f2)
        P_IPS=$(printf '%s' "$PANIC_INFO" | cut -d'|' -f3)
        echo "  ↪ Panic Mode lokal terdeteksi aktif di port ${P_PORT}/tcp — memulihkan akses SSH..."
        run_cmd ufw delete deny proto tcp from any to any port "$P_PORT" >/dev/null 2>&1 || true
        run_cmd ufw allow "${P_PORT}/tcp" >/dev/null 2>&1 || true
        for aip in $P_IPS; do
            run_cmd ufw delete allow proto tcp from "$aip" to any port "$P_PORT" >/dev/null 2>&1 || true
        done
    fi
fi

# -----------------------------------------------------------------------------
# [2/7] Menghentikan & menghapus semua service/timer systemd VPS Guard
# -----------------------------------------------------------------------------
echo "=== [2/7] Menghentikan & menghapus service serta timer systemd ==="
if command -v systemctl >/dev/null 2>&1; then
    for unit in vps-guard.service vps-security-guard.timer vps-security-guard.service; do
        run_cmd systemctl stop "$unit" >/dev/null 2>&1 || true
        run_cmd systemctl disable "$unit" >/dev/null 2>&1 || true
    done
    for u in $(systemctl list-units --type=service --all --no-legend 2>/dev/null | awk '/^vps-guard-updater-/{print $1}' || true); do
        run_cmd systemctl stop "$u" >/dev/null 2>&1 || true
    done
fi

run_cmd rm -f \
    /etc/systemd/system/vps-guard.service \
    /etc/systemd/system/vps-security-guard.service \
    /etc/systemd/system/vps-security-guard.timer

if command -v systemctl >/dev/null 2>&1; then
    run_cmd systemctl daemon-reload >/dev/null 2>&1 || true
    run_cmd systemctl reset-failed vps-guard.service vps-security-guard.service vps-security-guard.timer >/dev/null 2>&1 || true
fi

if [ "$DRY_RUN" -eq 0 ]; then
    pkill -f '/opt/vps-guard/vps_guard\.py' 2>/dev/null || true
    pkill -f '/opt/vps-guard/security-guard\.sh' 2>/dev/null || true
else
    echo "[DRY-RUN] pkill -f /opt/vps-guard/vps_guard.py & security-guard.sh"
fi

# -----------------------------------------------------------------------------
# [3/7] Menghapus hook Login SSH & config SSH hardening buatan bot
# -----------------------------------------------------------------------------
echo "=== [3/7] Menghapus hook Login SSH & config hardening buatan bot ==="
if [ -f "$SSH_ALERT_HOOK" ]; then
    run_cmd rm -f "$SSH_ALERT_HOOK"
    echo "  ✅ Dihapus: ${SSH_ALERT_HOOK}"
fi
if [ -f "$SSH_ALERT_ENV" ]; then
    run_cmd rm -f "$SSH_ALERT_ENV"
    echo "  ✅ Dihapus: ${SSH_ALERT_ENV}"
fi

if [ -f "$SSH_HARDEN_CONF" ]; then
    run_cmd rm -f "$SSH_HARDEN_CONF"
    echo "  ✅ Dihapus: ${SSH_HARDEN_CONF}"
    if [ "$DRY_RUN" -eq 0 ] && command -v sshd >/dev/null 2>&1 && sshd -t 2>/dev/null; then
        systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
    fi
fi

# -----------------------------------------------------------------------------
# [4/7] Menghapus paket APT yang dipasang oleh install.sh (dengan pengaman OS)
# -----------------------------------------------------------------------------
echo "=== [4/7] Membersihkan paket APT yang terpasang karena install.sh ==="
PKGS_TO_PURGE=""

# Paket inti OS/SSH/SlowDNS yang DILARANG dihapus agar server tidak rusak
is_core_protected_pkg() {
    case "$1" in
        python3|python3-minimal|openssh-server|openssh-client|systemd|curl|git|ufw|iptables) return 0 ;;
        *) return 1 ;;
    esac
}

if [ "$PURGE_DEPS_MODE" = "keep" ]; then
    echo "  ℹ️  Paket APT dipertahankan sesuai opsi --keep-deps."
else
    CANDIDATE_PKGS=""
    if [ -s "$TRACK_FILE" ]; then
        CANDIDATE_PKGS=$(tr '\n' ' ' < "$TRACK_FILE")
    fi

    if [ "$PURGE_DEPS_MODE" = "all" ]; then
        CANDIDATE_PKGS="${CANDIDATE_PKGS} fail2ban unattended-upgrades python3-venv python3-pip"
    elif [ -z "$CANDIDATE_PKGS" ] && [ "$AUTO_YES" -eq 0 ] && [ "$DRY_RUN" -eq 0 ]; then
        printf "  ℹ️  Catatan paket dari instalasi awal tidak ditemukan (diinstall sebelum v6.5).\n"
        read -rp "  Apakah ingin ikut menghapus fail2ban & unattended-upgrades? [y/N]: " RM_OPT
        case "$RM_OPT" in
            y|Y|yes|YES)
                CANDIDATE_PKGS="fail2ban unattended-upgrades"
                ;;
        esac
    fi

    for pkg in $CANDIDATE_PKGS; do
        [ -n "$pkg" ] || continue
        if is_core_protected_pkg "$pkg"; then
            continue
        fi
        if dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q "install ok installed"; then
            case " $PKGS_TO_PURGE " in
                *" $pkg "*) ;;
                *) PKGS_TO_PURGE="${PKGS_TO_PURGE} ${pkg}" ;;
            esac
        fi
    done

    if [ -n "$PKGS_TO_PURGE" ] && command -v apt-get >/dev/null 2>&1; then
        echo "  ↪ Menghapus paket APT terpasang: ${PKGS_TO_PURGE}"
        for pkg in $PKGS_TO_PURGE; do
            if [ "$pkg" = "fail2ban" ] || [ "$pkg" = "unattended-upgrades" ]; then
                run_cmd systemctl disable --now "$pkg" >/dev/null 2>&1 || true
            fi
        done
        # shellcheck disable=SC2086
        run_cmd apt-get purge -y $PKGS_TO_PURGE || true
        run_cmd apt-get autoremove -y --purge || true
        case " $PKGS_TO_PURGE " in
            *" fail2ban "*)
                run_cmd rm -rf /etc/fail2ban /var/lib/fail2ban /var/log/fail2ban.log* 2>/dev/null || true
                ;;
        esac
    else
        echo "  ℹ️  Tidak ada paket APT tambahan yang perlu di-purge."
    fi
fi

# -----------------------------------------------------------------------------
# [5/7] Menghapus log, cache, dan direktori sementara
# -----------------------------------------------------------------------------
echo "=== [5/7] Menghapus log & file sementara ==="
run_cmd rm -f "$LOG_FILE"
run_cmd rm -rf /tmp/vps-guard-update-* /tmp/vps_protec

# -----------------------------------------------------------------------------
# [6/7] Menghapus symlink perintah terminal & seluruh direktori /opt/vps-guard
# -----------------------------------------------------------------------------
echo "=== [6/7] Menghapus perintah terminal & seluruh folder ${INSTALL_DIR} ==="
run_cmd rm -f /usr/local/bin/vps-guard-update /usr/local/bin/vps-guard-uninstall
run_cmd rm -rf "$INSTALL_DIR"

# -----------------------------------------------------------------------------
# [7/7] Verifikasi akhir
# -----------------------------------------------------------------------------
echo "=== [7/7] Verifikasi kebersihan sistem ==="
if [ "$DRY_RUN" -eq 1 ]; then
    echo "✅ [DRY-RUN] Simulasi uninstall selesai tanpa mengubah sistem."
    exit 0
fi

LEFTOVER=0
for p in "$INSTALL_DIR" /usr/local/bin/vps-guard-update /usr/local/bin/vps-guard-uninstall "$SSH_ALERT_HOOK" /etc/systemd/system/vps-guard.service /etc/systemd/system/vps-security-guard.service /etc/systemd/system/vps-security-guard.timer "$LOG_FILE"; do
    if [ -e "$p" ] || [ -L "$p" ]; then
        echo "  ⚠️ Masih tersisa: $p"
        LEFTOVER=1
    fi
done

if [ "$LEFTOVER" -eq 0 ]; then
    echo ""
    echo "✅ UNINSTALL BERSIH SELESAI! Tidak ada file, service, timer, atau symlink VPS Guard yang tersisa."
else
    echo ""
    echo "⚠️ Uninstall selesai dengan beberapa file yang masih tersisa (lihat daftar di atas)."
fi

if [ "$HAS_REMOTE_NODES" -eq 1 ]; then
    echo ""
    echo "ℹ️  Catatan VPS Remote: Jika Anda sebelumnya memasang SSH Login Alert pada VPS remote (mis. SD DO),"
    echo "   hapus hook-nya di masing-masing VPS remote dengan perintah:"
    echo "   sudo rm -f /etc/profile.d/ssh-alert.sh /etc/vps-guard-ssh-alert.env"
fi

exit 0
}
