# 🛡️ VPS Guard Telegram Bot v5 — Multi-VPS & Anti-TAT Guard Edition

Bot Telegram modern (v5.3) untuk memantau, mengamankan, dan mengontrol **banyak VPS Linux sekaligus dari 1 bot Telegram**—dilengkapi **Anti-TAT Agent Guard (live status + auto-block serangan root Tencent TAT)**, **analisis pemilik & keamanan IP koneksi**, **tombol Kick user SSH aktif**, **perintah update otomatis**, **menu slash `/` otomatis di Telegram**, serta **Terminal VPS berpassword khusus bot dengan Strict Auto-Lock**.

---

## ✨ Fitur Utama v5

### 1. 🛡️ Anti-TAT Agent Guard (Live Status & Auto-Block Serangan Root)
- **Status Real-Time (Live):** Langsung tampil di Dashboard dan panel **`🛡️ TAT Guard`** (`/tat`) — menampilkan status live `tat_agent` (`🟢 Mati & Mask`, `🟡 Nonaktif`, atau `🔴 AKTIF & RENTAN`), PID proses yang berjalan, task ID terakhir, serta deteksi artefak backdoor (`dj-fleet`, `00-000-dj.conf`, `svc-cache`, `/opt/.cache-svc`).
- **Tombol 1-Klik `🛑 Matikan & Mask tat_agent`:** Langsung menjalankan `stop`, `disable`, `mask`, `pkill -9 tat_agent`, serta memblokir IP penyerang yang dikenal (`43.128.92.200`, `43.156.140.78`) via UFW.
- **Auto-Detect & Auto-Block Real-Time (`AUTO_BLOCK_TAT=true`):** Memantau log `/usr/local/qcloud/tat_agent/log/tat_agent.log` (termasuk *auto-decode* payload Base64) dan proses `tat_agent` di semua VPS. Jika penyerang mencoba menyuntikkan perintah root lewat TAT API atau menyalakan `tat_agent` kembali, bot **langsung mematikan & me-mask `tat_agent`, memblokir IP penyerang di UFW, membersihkan artefak backdoor**, dan mengirim notifikasi darurat ke Telegram.

### 1b. ✅ Smart Anti-Miner & Whitelist Pengecualian (`/whitelist`)
- **Deteksi Pintar (Anti False Positive VPN/Proxy):** Port generik (`8888`, `7777`, `9999`, `5555`) tidak lagi memicu alarm palsu pada layanan VPN/tunnel (`dns-vless-serve`, `xray`, `dnstt-server`, dll.), koneksi *inbound* ke port server `LISTEN` otomatis disaring, dan proses miner asli (`xmrig`, `kdevtmpfsi`, `cache-sync`, dll.) tetap selalu terdeteksi.
- **Tombol 1-Klik `✅ Abaikan Proses` / `✅ Abaikan Port` / `✅ Whitelist IP`:** Tersedia langsung di bawah setiap alert dan dapat dikelola kapan saja lewat tombol **`✅ Whitelist`** (`/whitelist`).

### 2. 🔌 Koneksi IP Cerdas (Pemilik / Fungsi & Status Keamanan)
- Di menu **`🔌 Koneksi IP`** (`/conn`), setiap IP yang terhubung menampilkan:
  - **Pemilik / Fungsi:** Otomatis mengenali Server Resmi Telegram (`api.telegram.org`), Internal Cloud (`169.254.0.0/16`), Private LAN, Cloudflare, Google, GitHub, ISP Indonesia (Indosat/Tri, Telkomsel, XL, Telkom), sesi `sshd`, layanan VPN/web (`xray`, `nginx`, `dnstt`, dll.), hingga indikasi **Pool Mining** atau **IP Penyerang**.
  - **Status Keamanan:** `🟢 AMAN (Jangan di-ban)`, `🟡 PERIKSA`, atau `🔴 BERBAHAYA`.
- **Anti Salah Ban:** IP vital (Server Telegram, Localhost, dan Internal Cloud) dilindungi otomatis sehingga tidak bisa ter-ban dan bot tidak akan terputus.

### 3. 👢 Kick User SSH Aktif (Paksa Login Ulang)
- Menu **`👤 User SSH`** (`/who`) menampilkan daftar sesi login aktif lengkap dengan user, TTY (`pts/0`), PID, IP asal, dan waktu login.
- Dilengkapi tombol **`👢 Kick <user>@<tty> (<IP>)`** untuk memutus paksa sesi tertentu (plus tombol **`👢 Kick Semua Sesi SSH`** dengan konfirmasi) sehingga user tersebut langsung terputus dan wajib login ulang.

### 4. ⬆️ Auto-Update 1 Perintah (Telegram & Terminal)
- **Dari Telegram:** Kirim **`/update`** atau klik tombol **`⬆️ Update Bot`** → konfirmasi → bot otomatis mengunduh update terbaru dari GitHub, update library, merge `.env` tanpa menimpa token/password/vault, dan me-restart diri sendiri.
- **Dari Terminal VPS:** Cukup jalankan satu perintah global:
  ```bash
  sudo vps-guard-update
  ```

### 5. ⚡ Menu Command Otomatis Saat Ketik `/` di Telegram
- Bot otomatis mendaftarkan seluruh daftar perintah (`/start`, `/menu`, `/status`, `/tat`, `/top`, `/net`, `/conn`, `/who`, `/services`, `/audit`, `/vps`, `/term`, `/lock`, `/update`, `/reboot`, `/ban`, `/unban`, `/kill`) melalui Telegram Bot API `set_my_commands`, sehingga langsung muncul saat Anda mengetik `/`.

### 6. 🖥️ Multi-VPS Terpusat + Terminal Strict Auto-Lock
- Tambah VPS remote langsung dari Telegram via **🔑 SSH Private Key** (paste teks / upload file key, dengan/tanpa passphrase) atau **🔐 Password SSH**, tersimpan terenkripsi di **Fernet Vault** (`vps_nodes.enc`).
- **1 Password Bot Terminal (PBKDF2-SHA256, bukan password VPS):** Otomatis mengunci saat pindah VPS, keluar ke Dashboard, idle 10 menit, dan selalu meminta password bot setiap kali masuk terminal (pesan password otomatis terhapus dari chat), lengkap dengan **indikator progres real-time (`⏳ Menjalankan perintah...`)**, durasi eksekusi, dan dukungan path berawalan `/`.
- Dilengkapi pula: Anti-Miner CPU & Pool Mining, Anti-DDoS/Flood, Fail2Ban Real-Time Alert, Audit Integritas File SHA-256, Alert Akun Telegram Asing, Monitor Bandwidth Real-Time, dan Laporan Harian Multi-VPS.

---

## 🚀 Cara Instalasi 1 Perintah (VPS Utama Ubuntu/Debian)

```bash
sudo apt-get update -y && sudo apt-get install -y git && rm -rf /tmp/vps_protec && git clone https://github.com/Ramdhania/vps_protec.git /tmp/vps_protec && if [ -f /tmp/vps_protec/install.sh ]; then sudo bash /tmp/vps_protec/install.sh; else sudo bash /tmp/vps_protec/vps_protec-main/install.sh; fi && rm -rf /tmp/vps_protec
```

Masukkan **`BOT_TOKEN`**, **`ADMIN_CHAT_ID`**, dan buat **Password Bot Terminal** saat diminta.

---

## 🔄 Cara Update Jika Ada Versi Baru di GitHub

* **Lewat Telegram:** Klik tombol **`⬆️ Update Bot`** atau kirim **`/update`**.
* **Lewat Terminal VPS:**
  ```bash
  sudo vps-guard-update
  ```

---

## 🔐 Cara Mengganti Password Bot Terminal

```bash
sudo python3 /opt/vps-guard/vps_guard.py --set-term-pass
sudo systemctl restart vps-guard
```

---

## 🛠️ Manajemen Service & Log

```bash
sudo systemctl status vps-guard      # Cek status bot
sudo journalctl -u vps-guard -f      # Lihat log real-time
sudo systemctl restart vps-guard     # Restart bot
```

---

## 📁 Struktur File

```text
vps_protec-main/
├── vps_guard.py            # Main bot, slash commands, handler, & background watchers (TAT/F2B/CPU)
├── vps_manager.py          # Multi-VPS Engine, IP Classifier, SSH Kick, TAT Guard, & Fernet Vault
├── ui_helpers.py           # Komponen Dashboard UI modern & inline keyboard
├── install.sh              # Installer & upgrader otomatis + symlink vps-guard-update
├── requirements.txt        # pyTelegramBotAPI, psutil, paramiko, cryptography
├── .env.example            # Template konfigurasi bersih
├── .gitignore              # Melindungi .env, .vault.key, dan vps_nodes.enc
├── LICENSE                 # Lisensi MIT
├── README.md               # Dokumentasi lengkap
├── scripts/
│   ├── ssh-alert.sh        # Notifikasi Telegram otomatis setiap login SSH
│   └── update.sh           # Script auto-update dari GitHub (vps-guard-update)
└── systemd/
    └── vps-guard.service   # Unit systemd 24/7
```
