#!/usr/bin/env python3
"""
Multi-VPS Node Manager for VPS Guard Bot v4.
Manages the Local VPS and unlimited Remote VPS servers over SSH (Paramiko),
supporting both SSH Private Key (Ed25519/RSA/ECDSA + optional passphrase)
and Password authentication, with Fernet-encrypted credential storage.
"""

from __future__ import annotations

import os
import io
import re
import html
import json
import time
import shlex
import socket
import hashlib
import secrets
import logging
import ipaddress
import threading
import subprocess
from collections import Counter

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

# 100% POSIX /bin/sh compatible remote scripts (no bashisms like <<<)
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
    ss -ntupH 2>/dev/null | sed 's/^/SS|/'
elif command -v netstat >/dev/null 2>&1; then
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
        return True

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

    def get_connections(self, node: dict, mining_ports: set) -> tuple[list, list]:
        remote_ips = []
        mining_hits = []

        if node["type"] == "local":
            try:
                conns = psutil.net_connections(kind="inet")
            except psutil.AccessDenied:
                conns = []
            for c in conns:
                if not c.raddr:
                    continue
                rip, rport = c.raddr.ip, c.raddr.port
                if rip in ("127.0.0.1", "::1"):
                    continue
                remote_ips.append(rip)
                if rport in mining_ports and c.status in ("ESTABLISHED", "SYN_SENT"):
                    pid = c.pid or 0
                    pname = "unknown"
                    if pid:
                        try:
                            pname = psutil.Process(pid).name()
                        except Exception:
                            pass
                    mining_hits.append({"ip": rip, "port": rport, "pid": pid, "name": pname})
            return Counter(remote_ips).most_common(10), mining_hits

        _, out = self.run_cmd(node, REMOTE_CONN_SCRIPT, timeout=10)
        for raw_line in out.splitlines():
            if raw_line.startswith("SS|"):
                parts = raw_line[3:].split()
                if len(parts) < 6:
                    continue
                state = parts[1]
                peer = parts[5]
                proc_col = " ".join(parts[6:]) if len(parts) >= 7 else ""
            elif raw_line.startswith("NS|"):
                parts = raw_line[3:].split()
                if len(parts) < 6:
                    continue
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
            if not rip or rip in ("127.0.0.1", "::1"):
                continue
            remote_ips.append(rip)
            if rport in mining_ports and state in ("ESTAB", "SYN-SENT", "ESTABLISHED", "SYN_SENT"):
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
                mining_hits.append({"ip": rip, "port": rport, "pid": pid, "name": pname})

        return Counter(remote_ips).most_common(10), mining_hits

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

    def get_who(self, node: dict) -> str:
        _, out = self.run_cmd(node, "who", timeout=8)
        return out.strip() or "Tidak ada sesi login SSH aktif."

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
        if valid_ip in ("127.0.0.1", "::1"):
            return False, "Tidak bisa memblokir localhost."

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
