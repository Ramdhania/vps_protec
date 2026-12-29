# 🛡️ VPS Guard Telegram Bot v6.2 — Ultimate Multi-VPS Security Suite

Bot Telegram modern untuk memantau, mengamankan, dan mengontrol **banyak VPS Linux sekaligus hanya dari 1 bot Telegram**. Dirancang khusus sebagai benteng pertahanan berlapis terhadap pembobolan SSH, eksekusi jarak jauh *cloud agent* (`tat_agent` / `cloud-init`), *crypto miner* siluman, modifikasi *persistence* (`cron`/`systemd`/`sshd_config`), pemadaman paksa firewall/Fail2Ban, lonjakan traffic/DDoS, hingga *lockdown* darurat 1-klik.

---

## 📑 Daftar Isi

1. [Penjelasan Lengkap Semua Fitur (Lama & Baru)](#1--penjelasan-lengkap-semua-fitur-lama--baru)
2. [Arsitektur & Struktur File](#2--arsitektur--struktur-file)
3. [Persiapan Sebelum Instalasi](#3--persiapan-sebelum-instalasi)
4. [Cara Instalasi Otomatis (1 Perintah)](#4--cara-instalasi-otomatis-1-perintah)
5. [Cara Upgrade dari Versi Lama & Auto-Update](#5--cara-upgrade-dari-versi-lama--auto-update)
6. [Cara Menambah, Mengubah Nama & Mengelola Multi-VPS](#6--cara-menambah-mengubah-nama--mengelola-multi-vps)
7. [Cara Menggunakan Terminal VPS & Mengganti Password Bot](#7--cara-menggunakan-terminal-vps--mengganti-password-bot)
8. [Cara Mengatur Auto-Backup (Jam/Hari) & Restore](#8--cara-mengatur-auto-backup-jamhari--restore)
9. [Daftar Lengkap Tombol & 24 Perintah Slash Telegram](#9--daftar-lengkap-tombol--24-perintah-slash-telegram)
10. [Referensi Lengkap Variabel `.env`](#10--referensi-lengkap-variabel-env)
11. [Manajemen Service, Timer 5 Menit, Log & Uninstall](#11--manajemen-service-timer-5-menit-log--uninstall)
12. [Troubleshooting (Solusi Masalah Umum)](#12--troubleshooting-solusi-masalah-umum)

---

## 1. ✨ Penjelasan Lengkap Semua Fitur (Lama & Baru)

### 🏷️ 1.1 Identitas Server `[Nama VPS]` & IP di Setiap Notifikasi
- **Fungsi:** Memastikan Anda langsung tahu dari VPS mana setiap notifikasi berasal—bahkan dari pratinjau layar kunci HP.
- **Penjelasan:** Semua alert otomatis diawali badge **`[Nama VPS]`** di judul serta baris **`• VPS: Nama (IP)`**. VPS utama otomatis mendeteksi IP publik/server-nya, dan Anda bisa mengubah nama VPS lokal maupun remote kapan saja melalui **`🖥️ Server` → `🛠️ Kelola / Hapus VPS` → `✏️ Ubah Nama VPS`**.

### 🖥️ 1.2 Multi-VPS Terpusat (1 Bot untuk Banyak Server)
- **Fungsi:** Mengontrol VPS utama (Lokal) sekaligus VPS lain tanpa batas (Remote) hanya lewat 1 bot Telegram (mencegah konflik token *409 Conflict*).
- **Penjelasan:**
  - Tambah VPS langsung dari chat Telegram (**`➕ Tambah VPS Baru`**) menggunakan **🔑 SSH Private Key** (*paste* teks key atau kirim file `id_ed25519`/`.pem`, mendukung *passphrase*) atau **🔐 Password SSH**.
  - Kredensial VPS remote disimpan terenkripsi menggunakan **Fernet (AES-128-CBC + HMAC-SHA256)** pada `vps_nodes.enc` (kunci `.vault.key` berizin `chmod 600`), dan chat berisi password/key langsung dihapus otomatis.
  - Pemantauan latar belakang berjalan serentak untuk **seluruh VPS yang terdaftar** (bukan hanya VPS yang sedang dipilih di menu).
  - Tersedia tombol **`🔔 Pasang SSH Alert`** 1-klik untuk memasang notifikasi login SSH real-time (`/etc/profile.d/ssh-alert.sh`) pada setiap VPS remote.

### 🛡️ 1.3 Multi-Cloud Agent Guard & Mask `cloud-init` / `tat_agent` (`/tat`)
- **Fungsi:** Menutup celah eksekusi perintah `root` jarak jauh bawaan penyedia cloud/panel reseller (seperti Tencent Cloud TAT API) dan mencegah `cloud-init` menimpa ulang SSH key saat reboot.
- **Penjelasan:**
  - Menampilkan **status live real-time** untuk **`tat_agent`**, **`cloud-init`** (`cloud-init`, `cloud-init-local`, `cloud-config`, `cloud-final`, serta `/etc/cloud/cloud-init.disabled`), dan 6 cloud agent lain (`aliyun-service`, `qemu-guest-agent`, `amazon-ssm-agent`, `oracle-cloud-agent`, `hostguard`, `google-osconfig-agent`).
  - Memantau log `/usr/local/qcloud/tat_agent/log/tat_agent.log` secara real-time lengkap dengan **auto-decode payload Base64**.
  - Dengan **`AUTO_BLOCK_TAT=true`** (toggle ON/OFF), jika ada percobaan akses root via TAT atau `tat_agent` menyala kembali, bot langsung mematikan & me-mask `tat_agent`, memblokir IP penyerang di UFW, membersihkan backdoor (`dj-fleet`, `00-000-dj.conf`, `svc-cache`, `/opt/.cache-svc`), dan mengirim alert darurat.
  - Tombol cepat 1-klik: **`🛑 Matikan & Mask tat_agent`**, **`🛑 Mask & Nonaktifkan cloud-init`**, **`🛑 Mask Semua Cloud Agent + cloud-init`**, dan **`🧹 Bersihkan Backdoor TAT`**.

### 🧹 1.4 Security-Guard Tiap 5 Menit (Hapus Backdoor, Miner & Cron Jahat) (`/guard`)
- **Fungsi:** Pembersihan otomatis berkala setiap **5 menit** terhadap malware, miner, backdoor, dan cronjob berbahaya.
- **Penjelasan:** Berjalan pada **2 lapis pertahanan sekaligus**:
  1. **Di dalam Bot (Multi-VPS — Lokal & Remote):** Menjalankan pembersihan otomatis tiap `300 detik` (`SECURITY_GUARD_INTERVAL`) di semua server terdaftar dan bisa dijalankan instan kapan saja lewat **`🧰 Security Hub` → `🧹 Run Guard 5m`** atau `/guard`.
  2. **Timer Systemd Independen di VPS Lokal (`vps-security-guard.timer`):** Tetap berjalan otomatis tiap 5 menit lewat `/opt/vps-guard/security-guard.sh` meskipun bot sedang restart atau dihentikan, lalu mengirim laporan ke Telegram bila ada ancaman yang dibersihkan.
  - **Target Pembersihan:** Proses miner dikenal (`xmrig`, `minerd`, `cpuminer`, `kdevtmpfsi`, `kinsing`, `cache-sync`, `nbminer`, dll.) beserta file binary-nya; artefak backdoor (`dj-fleet`, `00-000-dj.conf`, `svc-cache`, `/opt/.cache-svc`, `/root/.cache/.ssh`); proses siluman di `/tmp`, `/var/tmp`, `/dev/shm`, `/run/shm` (menghormati Whitelist Anda); serta baris cron jahat (`curl|sh`, `wget|bash`, `stratum+tcp`, miner/IP penyerang) di *root crontab*, `/etc/crontab`, dan `/etc/cron.d/*`.

### ⚡ 1.5 Auto-Kill Crypto Miner & Proses High-CPU ≥ 95%
- **Fungsi:** Menghentikan otomatis proses miner atau proses mencurigakan yang menghabiskan CPU server hingga ≥ 95%.
- **Penjelasan:**
  - **`AUTO_KILL_MINER` (Toggle ON/OFF):** Proses dengan signature crypto miner dikenal langsung di-`kill -9` seketika (tanpa menunggu CPU tinggi) beserta notifikasi Telegram.
  - **`AUTO_KILL_HIGH_CPU` (Toggle ON/OFF, ambang `AUTO_KILL_CPU_THRESHOLD=95.0`):** Jika suatu proses umum mencapai **CPU ≥ 95%** secara terus-menerus (3x cek lokal / 2x cek remote), bot langsung mematikannya otomatis dan melapor ke Telegram lengkap dengan tombol **`✅ Whitelist`**.
  - **Perlindungan Anti Salah Kill:** Proses inti OS (`systemd`, `sshd`, `ufw`, `fail2ban-server`, `python3`, `apt`, `dpkg`, `dockerd`, `mysqld`, `postgres`, `cron`, dll.) serta seluruh proses di **Whitelist Anda** (`dns-vless-serve`, `xray`, `dnstt-server`, `nginx`, dll.) **tidak akan pernah di-auto-kill**.
  - Peringatan dini CPU tinggi (`CPU_THRESHOLD=85.0`) tetap mengirim notifikasi informasi bila beban mulai melonjak.

### 🔑 1.6 Whitelist `authorized_keys` & Auto-Heal (`/keys`)
- **Fungsi:** Menjaga `/root/.ssh/authorized_keys` agar hanya berisi SSH Public Key sah milik Anda.
- **Penjelasan:**
  - Menyimpan daftar SSH key sah per VPS di `auth_keys_whitelist.json` (bisa diperbarui kapan saja dengan tombol **`🔄 Sync Key Saat Ini`**).
  - Dengan **`AUTO_HEAL_AUTH_KEYS=true`** (toggle ON/OFF), jika penyusup menyisipkan SSH key asing (atau menghapus key asli Anda), bot otomatis menjalankan `chattr -ia`, menghapus seluruh key asing, memulihkan hanya key Whitelist Anda (`chmod 600`), dan mengirim notifikasi **`🔑 [Nama VPS] AUTO-HEAL AUTHORIZED_KEYS`**.
  - *Pengaman:* Jika whitelist suatu VPS masih kosong (0 key), Auto-Heal tidak akan menghapus `authorized_keys` agar Anda tidak pernah terkunci keluar.

### 🛡️ 1.7 Anti-Tamper Watchdog (UFW, Fail2Ban & SSH Key-Only)
- **Fungsi:** Mencegah penyusup mematikan firewall, me-mask Fail2Ban, atau mengaktifkan kembali login password SSH.
- **Penjelasan:**
  - Memeriksa berkala status **UFW Firewall**, **Fail2Ban**, dan konfigurasi **`sshd -T` (`PasswordAuthentication`)** di semua VPS.
  - **`AUTO_HEAL_WATCHDOG` (Toggle ON/OFF):** Jika UFW tiba-tiba *inactive* atau Fail2Ban mati/di-mask, bot otomatis mengizinkan port SSH aktif lalu mengaktifkan kembali UFW serta me-unmask & me-restart Fail2Ban.
  - **`AUTO_HARDEN_SSH_KEYONLY` (Toggle ON/OFF) + Tombol 1-Klik `🔒 Matikan Password SSH`:** Mematikan `PasswordAuthentication` menjadi `no` (hanya jika `authorized_keys` memiliki minimal 1 key valid) disertai validasi `sshd -t` sebelum reload.

### 🔍 1.8 Audit Persistence Lengkap (8 Target SHA-256) (`/audit`)
- **Fungsi:** Mendeteksi setiap perubahan tidak sah pada file konfigurasi sistem & jalur *persistence* backdoor.
- **Penjelasan:** Memantau hash SHA-256 pada 8 target di seluruh VPS:
  1. `/root/.ssh/authorized_keys`
  2. `/etc/passwd`
  3. `/etc/crontab`
  4. Root Crontab (`crontab -l`)
  5. `/etc/ssh/sshd_config` & `/etc/ssh/sshd_config.d/*`
  6. `/etc/systemd/system/*.service` & `*.timer`
  7. `/etc/cron.d/*`
  8. `/etc/sudoers` & `/etc/sudoers.d/*`

### 🕵️ 1.9 Scanner Proses Siluman & 🔓 Monitor Port `LISTEN` Baru (`/security`)
- **Scanner Proses Siluman (`🕵️ Scan Siluman`):** Memindai `/proc/*/exe` untuk menangkap proses yang dijalankan dari `/tmp`, `/var/tmp`, `/dev/shm`, folder bertitik tersembunyi (`/.`), binary yang sudah dihapus saat berjalan `(deleted)`, dan nama miner dikenal.
- **Monitor Port `LISTEN` Baru (`🔓 Port LISTEN`):** Menyimpan baseline port *listening* sah (`ports_baseline.json`) per VPS. Jika ada proses baru membuka port *bind shell* atau *rogue proxy*, bot langsung mengirim alert lengkap dengan tombol **`🔪 Kill`** dan **`✅ Reset Baseline`**.

### 🚨 1.10 Panic Mode / Lockdown Darurat 1-Klik (`/panic`)
- **Fungsi:** Mengunci server seketika dalam 1 klik (konfirmasi 2 langkah) saat terjadi insiden pembobolan.
- **Penjelasan:** Begitu diaktifkan pada VPS target:
  1. Memutus paksa (**Kick**) seluruh sesi SSH aktif.
  2. Mengunci sesi Terminal bot.
  3. Memblokir port SSH dari seluruh publik via UFW (hanya menyisakan akses bagi IP di **Whitelist Anda** dan IP server bot utama agar bot tetap bisa membuka kunci).
  - Klik **`✅ NONAKTIFKAN PANIC MODE`** untuk memulihkan akses SSH normal kapan saja.

### 💓 1.11 Heartbeat VPS Offline/Recovery & Auto-Alert Bandwidth Lokal/Remote
- **Heartbeat Offline & Recovery:** Jika VPS remote gagal dijangkau **2x berturut-turut**, bot langsung mengirim **`🔴 [Nama VPS] VPS OFFLINE / TIDAK MERESPONS`**, dan saat menyala kembali otomatis mengirim **`🟢 [Nama VPS] VPS KEMBALI ONLINE`** lengkap dengan total durasi *downtime*.
- **Monitor & Alert Bandwidth (`/net`):** Menampilkan kecepatan RX/TX real-time (KB/s & Mbps), total pemakaian sejak boot, serta peringatan otomatis lonjakan traffic (`BW_THRESHOLD_MBPS`) untuk **VPS lokal maupun semua VPS remote**.

### 🔌 1.12 Koneksi IP Cerdas, Fail2Ban Real-Time, Anti-DDoS & Whitelist 1-Klik
- **Koneksi IP Cerdas (`/conn`):** Setiap IP ditampilkan lengkap dengan **Pemilik / Fungsi** (Server Resmi Telegram, Internal Cloud `169.254.x.x`, Private LAN, Cloudflare, Google, GitHub, ISP Indonesia seperti Indosat/Tri, Telkomsel, XL, Telkom, sesi `sshd`, layanan VPN/web, hingga indikasi Miner/Penyerang) serta **Status Keamanan** (`🟢 AMAN`, `🟡 PERIKSA`, `🔴 BERBAHAYA`). IP vital (Telegram/Localhost/Internal Cloud) dilindungi agar tidak pernah bisa ter-ban.
- **Fail2Ban Alert & Anti-DDoS:** Notifikasi instan saat Fail2Ban memblokir IP *brute-force* SSH atau saat ada IP membuka koneksi berlebihan (`CONN_THRESHOLD`), dilengkapi tombol **`🚫 Ban Permanen (UFW)`** dan opsi `AUTO_BAN_DDOS`.
- **Smart Whitelist (`/whitelist`):** Mengecualikan proses, port, dan IP milik Anda sendiri (misal `dns-vless-serve`, `xray`, `dnstt-server`, port `8888`) lewat tombol 1-klik **`✅ Abaikan`** di bawah alert atau lewat menu `/whitelist`.

### 👢 1.13 User SSH Aktif + Tombol Kick (`/who`) & Notifikasi Login SSH
- Menampilkan daftar sesi SSH aktif (`who -u`: user, TTY, PID, IP asal, waktu login) beserta tombol **`👢 Kick <user>@<tty>`** dan **`👢 Kick Semua Sesi SSH`** untuk memutus paksa sesi agar wajib login ulang.
- Script `/etc/profile.d/ssh-alert.sh` mengirim notifikasi Telegram otomatis setiap kali ada login SSH berhasil.

### 💻 1.14 Terminal VPS dengan Strict Auto-Lock & Indikator Progres (`/term`)
- Menggunakan **1 Password Khusus Bot Terminal** (hash **PBKDF2-SHA256** 200.000 iterasi, terpisah dari password SSH tiap VPS).
- **Strict Auto-Lock:** Otomatis mengunci saat pindah VPS, keluar ke Dashboard/menu lain, idle 10 menit, atau klik `🔒 Kunci Terminal`; selalu meminta password bot setiap kali membuka terminal; pesan password langsung dihapus otomatis; salah 3x kena *lockout* 10 menit.
- Dilengkapi **indikator progres real-time (`⏳ Menjalankan perintah...`)**, durasi eksekusi, tombol perintah cepat, penyimpanan folder `cd` per VPS, dukungan perintah berawalan `/`, pemblokiran perintah TTY interaktif (`nano`, `htop`, dll.), dan lampiran `.txt` otomatis untuk output panjang.

### 🩹 1.15 Security Patch OS, ⬆️ Auto-Update Bot (ON/OFF) & 💾 Auto-Backup Fleksibel (Jam/Hari)
- **Security Patch OS (`🧰 Security Hub` → `🩹 Security Patch`):** Cek jumlah update & security patch `apt`, tombol 1-klik **`🩹 Pasang Update OS Sekarang`**, dan toggle ON/OFF **`unattended-upgrades`** (otomatis terpasang saat `install.sh`).
- **Auto-Update Bot (`/update`):** Toggle **ON/OFF** bebas Anda atur (`AUTO_UPDATE_BOT`). Saat ON, bot otomatis mengecek commit baru di GitHub secara berkala dan hanya melakukan update + restart jika ada pembaruan baru, tanpa menimpa `.env`, vault VPS, maupun whitelist. Tersedia juga tombol update manual dan perintah terminal `sudo vps-guard-update`.
- **Backup & Auto-Backup Terenkripsi (`/backup`):** Membungkus seluruh konfigurasi bot, vault VPS, whitelist, baseline audit/port, dan aturan UFW ke file terenkripsi **Fernet** (`.vgbackup`) + **Recovery Key** tersembunyi (*spoiler*). Dilengkapi **toggle ON/OFF** serta pengaturan jadwal fleksibel **setiap berapa jam maupun hari** (hanya bisa diset saat ON; jika ON tetapi jadwal belum diset, maka otomatis dianggap OFF).

### 🚨 1.15b Notifikasi Error Otomatis untuk Semua Proses (`v6.2`)
- **Fungsi:** Mencegah bot diam/"bengong" tanpa penjelasan saat ada proses yang gagal.
- **Penjelasan:** Setiap perintah, tombol, input, background monitor, proses `vps-guard-update` / `/update`, hingga crash startup dibungkus pelapor error otomatis yang mengirim kartu **`❌ [Nama VPS] PROSES GAGAL`** lengkap dengan nama proses, tipe error, penyebab, dan cuplikan detail log/trace langsung ke Telegram (dilengkapi fallback *plain-text* jika HTML ditolak Telegram). `update.sh` juga memverifikasi status aktif `vps-guard` 3 detik setelah restart.

### 📅 1.16 Laporan Harian Multi-VPS, Alert Akses Bot Asing & Menu Slash `/` Otomatis
- **Laporan Harian Multi-VPS:** Dikirim otomatis tiap pagi (`DAILY_REPORT_HOUR=8`) berisi ringkasan seluruh server (status online/offline, Cloud Guard badge, CPU, RAM, Disk, Uptime, dan total IP diblokir 24 jam).
- **Alert Akses Bot Asing:** Jika akun Telegram selain `ADMIN_CHAT_ID` mengechat atau mengklik tombol bot, akses langsung ditolak dan bot melapor ke Anda (User ID, nama, username, dan aksinya).
- **24 Menu Slash `/` Otomatis:** Didaftarkan via Telegram `set_my_commands`, langsung muncul saat Anda mengetik `/`.

---

## 2. 📁 Arsitektur & Struktur File

```text
vps_protec-main/
├── vps_guard.py                     # Main bot, handler, terminal, scheduler & watcher loops
├── vps_manager.py                   # Multi-VPS Engine, Watchdog, Stealth/Port Scan, Auto-Heal, Backup
├── ui_helpers.py                    # Komponen Dashboard UI modern & inline keyboards
├── install.sh                       # Installer & upgrader otomatis (Fail2Ban, UFW, Timer 5m, Patch OS)
├── requirements.txt                 # pyTelegramBotAPI, psutil, paramiko, cryptography
├── .env.example                     # Template lengkap konfigurasi (jangan commit .env!)
├── .gitignore                       # Melindungi .env, .vault.key, vps_nodes.enc, backup, & state JSON
├── LICENSE                          # Lisensi MIT
├── README.md                        # Dokumentasi lengkap ini
├── scripts/
│   ├── ssh-alert.sh                 # Notifikasi Telegram otomatis setiap login SSH
│   ├── security-guard.sh            # Script pembersih independen tiap 5 menit (backdoor/miner/cron)
│   └── update.sh                    # Auto-updater dari GitHub (symlink: /usr/local/bin/vps-guard-update)
└── systemd/
    ├── vps-guard.service            # Service bot 24/7
    ├── vps-security-guard.service   # Service oneshot untuk security-guard.sh
    └── vps-security-guard.timer     # Timer systemd setiap 5 menit
```

---

## 3. 📋 Persiapan Sebelum Instalasi

1. **Buat Bot di `@BotFather`:** Kirim `/newbot`, salin **`BOT_TOKEN`**, lalu buka chat bot baru Anda dan klik **Start** sekali.
2. **Ambil User ID di `@userinfobot`:** Klik **Start** dan catat angka **`ADMIN_CHAT_ID`** Anda.

---

## 4. 🚀 Cara Instalasi Otomatis (1 Perintah)

Login SSH ke VPS utama (Ubuntu 20.04/22.04/24.04 atau Debian 11/12) sebagai `root`, lalu jalankan:

```bash
sudo apt-get update -y && sudo apt-get install -y git && rm -rf /tmp/vps_protec && git clone https://github.com/Ramdhania/vps_protec.git /tmp/vps_protec && if [ -f /tmp/vps_protec/install.sh ]; then sudo bash /tmp/vps_protec/install.sh; else sudo bash /tmp/vps_protec/vps_protec-main/install.sh; fi && rm -rf /tmp/vps_protec
```

Installer otomatis memasang `fail2ban`, `ufw`, `unattended-upgrades`, `vps-security-guard.timer` (5 menit), `vps-guard-update`, dan meminta Anda memasukkan:
1. **`BOT_TOKEN`** dari `@BotFather`
2. **`ADMIN_CHAT_ID`** dari `@userinfobot`
3. **Password Bot Terminal** (minimal 6 karakter — ketikan disembunyikan; kosongkan jika ingin menonaktifkan terminal)

**Verifikasi:** Jalankan `sudo systemctl status vps-guard` dan `sudo systemctl list-timers vps-security-guard.timer`. Jika aktif, Dashboard **`v6.2`** langsung masuk di Telegram Anda.

---

## 5. 🔄 Cara Upgrade dari Versi Lama & Auto-Update

- **Lewat Telegram:** Klik **`⬆️ Update Bot`** (`/update`) → **`⬆️ Update Sekarang`**.
- **Aktifkan Auto-Update (Opsional):** Di menu **`⬆️ Update Bot`**, klik toggle **`🤖 Auto-Update Bot: OFF ❌`** menjadi **`ON ✅`**. Bot hanya akan update otomatis jika ada commit baru di GitHub.
- **Lewat Terminal VPS:**
  ```bash
  sudo vps-guard-update
  ```
*(Semua konfigurasi `.env`, vault Multi-VPS, whitelist, dan baseline Anda tetap aman dan tidak tertimpa.)*

---

## 6. 🌐 Cara Menambah, Mengubah Nama & Mengelola Multi-VPS

1. Klik **`🖥️ Server: ... ▾`** → **`➕ Tambah VPS Baru`**.
2. Isi Nama Label, IP/Domain, Port SSH, Username SSH, lalu pilih **🔑 SSH Private Key** (paste teks / upload file key, dengan/tanpa passphrase) atau **🔐 Password SSH**.
3. Setelah tes SSH berhasil, klik **`🔔 Pasang SSH Alert`** agar login SSH di VPS remote juga mengirim alert ke Telegram.
4. **Ubah Nama Server:** Buka **`🖥️ Server`** → **`🛠️ Kelola / Hapus VPS`** → pilih **`✏️ Ubah Nama VPS Lokal`** atau buka **`🔎 Info`** VPS remote lalu klik **`✏️ Ubah Nama VPS`**.

---

## 7. 💻 Cara Menggunakan Terminal VPS & Mengganti Password Bot

1. Pilih VPS target di **`🖥️ Server`**, lalu klik **`💻 Terminal VPS`** (atau `/term`).
2. Masukkan **Password Bot Terminal** (pesan otomatis terhapus dari chat).
3. Ketik perintah Linux bebas (indikator `⏳ Menjalankan perintah...` akan langsung muncul) atau gunakan tombol cepat.
4. Terminal otomatis mengunci kembali saat Anda keluar ke Dashboard, pindah VPS, klik `🔒 Kunci Terminal`, atau idle 10 menit.

**Ganti / Reset Password Bot Terminal (jika lupa):**
```bash
sudo python3 /opt/vps-guard/vps_guard.py --set-term-pass
sudo systemctl restart vps-guard
```

---

## 8. 💾 Cara Mengatur Auto-Backup (Jam/Hari) & Restore

### Mengatur Jadwal Auto-Backup
1. Buka menu **`💾 Backup Bot`** (`/backup`).
2. Saat status **OFF**, tombol pengatur jadwal terkunci/disembunyikan.
3. Klik **`🤖 Auto-Backup: OFF ❌ (Klik untuk ON)`**.
4. Pilih jadwal preset (**`⏱️ 6 Jam`**, **`⏱️ 12 Jam`**, **`📅 1 Hari`**, **`📅 3 Hari`**, **`📅 7 Hari`**) atau klik **`⌨️ Custom`** lalu ketik bebas, contoh:
   - Per jam: `4 jam`, `6j`, `18 jam`
   - Per hari: `2 hari`, `5d`, `14 hari`
5. **Aturan Ketat:** Jika Anda menyalakan ON tetapi keluar tanpa memilih jadwal, Auto-Backup otomatis kembali **OFF**. Jika Anda mengubah toggle ke **OFF**, jadwal otomatis direset.

### Cara Restore Backup di VPS Baru
Salin file `.vgbackup` dari Telegram ke VPS baru, lalu jalankan:
```bash
sudo /opt/vps-guard/venv/bin/python /opt/vps-guard/vps_guard.py --restore /path/vps-guard-backup-XXXX.vgbackup
sudo systemctl restart vps-guard
```
Masukkan **Recovery Key** (dari spoiler caption Telegram) saat diminta.

---

## 9. 🎛️ Daftar Lengkap Tombol & 24 Perintah Slash Telegram

### Tombol Dashboard Utama
| Tombol | Fungsi |
| :--- | :--- |
| `🖥️ Server: ... ▾` | Pilih VPS aktif, tambah VPS baru, ubah nama, pasang SSH Alert, atau hapus VPS |
| `🛡️ Cloud Guard` | Status live `tat_agent`, `cloud-init`, & cloud agent lain + tombol mask/clean/auto-block |
| `🧰 Security Hub` | Pusat Scan Siluman, Port LISTEN, Watchdog, SSH Keys Guard, Run Guard 5m, Patch OS, & Toggle Auto-Kill |
| `📊 Status VPS` | Progress bar visual CPU, RAM, Disk, Load Average, Uptime, & status Cloud Guard |
| `🔥 Top Proses` | Top 5 proses CPU terbesar + tombol 1-klik `🔪 Kill PID` |
| `🌐 Bandwidth` | Kecepatan RX/TX real-time (KB/s & Mbps) & total traffic sejak boot |
| `🔌 Koneksi IP` | Top 10 IP aktif lengkap dengan Pemilik/Fungsi, Status Aman/Bahaya, & tombol Ban aman |
| `👤 User SSH` | Daftar sesi SSH aktif + tombol `👢 Kick` per sesi & `👢 Kick Semua` |
| `⚙️ Services` | Cek status service systemd vital (`ssh`, `ufw`, `fail2ban`, dll.) |
| `🔍 Audit File` | Audit integritas SHA-256 pada 8 target persistence sistem |
| `🚨 Panic Mode` | Lockdown darurat 1-klik (kick semua SSH + kunci port SSH publik via UFW) |
| `💻 Terminal VPS` | Shell VPS berpassword khusus bot dengan Strict Auto-Lock & indikator progres |
| `✅ Whitelist` | Kelola pengecualian Proses, Port, & IP terpercaya |
| `💾 Backup Bot` | Backup manual & Auto-Backup terenkripsi (ON/OFF + jadwal jam/hari) |
| `⬆️ Update Bot` | Update manual dari GitHub & toggle ON/OFF Auto-Update Bot |
| `🔄 Reboot VPS` | Restart darurat VPS dengan konfirmasi 2 langkah |

### Daftar 24 Perintah Slash (`/`)
`/start`, `/menu`, `/status`, `/tat`, `/security`, `/keys`, `/guard`, `/panic`, `/backup`, `/top`, `/net`, `/conn`, `/who`, `/services`, `/audit`, `/whitelist`, `/vps`, `/term`, `/lock`, `/sh <cmd>`, `/update`, `/reboot`, `/ban <IP>`, `/unban <IP>`, `/kill <PID>`.

---

## 10. ⚙️ Referensi Lengkap Variabel `.env`

File konfigurasi tersimpan di `/opt/vps-guard/.env` (`chmod 600`). Setelah edit manual, jalankan `sudo systemctl restart vps-guard`.

| Variabel | Default | Fungsi |
| :--- | :--- | :--- |
| `BOT_TOKEN` | *(wajib)* | Token bot Telegram dari `@BotFather` |
| `ADMIN_CHAT_ID` | *(wajib)* | User ID Telegram (angka) milik admin |
| `LOCAL_VPS_NAME` | *(kosong)* | Nama label khusus VPS Utama (tampil di semua notifikasi) |
| `TERMINAL_PASSWORD_HASH` | *(kosong)* | Hash PBKDF2-SHA256 Password Bot Terminal |
| `TERMINAL_SESSION_TIMEOUT` | `600` | Waktu auto-lock terminal saat idle (detik) |
| `TERMINAL_MAX_FAILS` | `3` | Batas salah password terminal sebelum lockout |
| `TERMINAL_LOCKOUT_SEC` | `600` | Durasi lockout terminal (detik) |
| `TERMINAL_CMD_TIMEOUT` | `30` | Batas waktu eksekusi 1 perintah terminal (detik) |
| `AUTO_BLOCK_TAT` | `true` | Otomatis matikan/mask `tat_agent`, ban IP & bersihkan backdoor saat ada akses TAT |
| `AUTO_HEAL_WATCHDOG` | `true` | Otomatis hidupkan kembali UFW & Fail2Ban jika dimatikan |
| `AUTO_HARDEN_SSH_KEYONLY` | `false` | Otomatis ubah SSH ke key-only jika `PasswordAuthentication yes` & ada SSH key valid |
| `AUTO_HEAL_AUTH_KEYS` | `true` | Otomatis hapus SSH key asing & pulihkan whitelist `authorized_keys` |
| `AUTO_KILL_MINER` | `true` | Otomatis `kill -9` proses crypto miner dikenal |
| `AUTO_KILL_HIGH_CPU` | `true` | Otomatis `kill -9` proses umum non-whitelist yang CPU-nya ≥ `AUTO_KILL_CPU_THRESHOLD` |
| `AUTO_KILL_CPU_THRESHOLD` | `95.0` | Ambang batas CPU (%) untuk auto-kill proses umum |
| `SECURITY_GUARD_INTERVAL` | `300` | Interval pembersihan Security-Guard di bot (300 detik = 5 menit) |
| `REPO_URL` / `REPO_BRANCH` | `.../vps_protec.git` / `main` | Repository & branch sumber untuk update bot |
| `AUTO_UPDATE_BOT` | `false` | Toggle ON/OFF auto-update bot otomatis bila ada commit baru di GitHub |
| `AUTO_UPDATE_INTERVAL_HOURS` | `24` | Jeda pengecekan commit baru untuk Auto-Update Bot (jam) |
| `AUTO_BACKUP_ENABLED` | `false` | Toggle ON/OFF Auto-Backup terenkripsi (wajib disertai interval > 0) |
| `AUTO_BACKUP_INTERVAL_SEC` | `0` | Jadwal Auto-Backup dalam detik (`0` = belum diset / OFF) |
| `AUTO_BACKUP_LABEL` | *(kosong)* | Label jadwal backup yang ditampilkan (misal `12 Jam`, `1 Hari`) |
| `CPU_THRESHOLD` | `85.0` | Ambang batas CPU (%) untuk mengirim notifikasi peringatan |
| `CONN_THRESHOLD` | `100` | Ambang jumlah koneksi per IP untuk alert flood/DDoS |
| `BW_THRESHOLD_MBPS` | `150.0` | Ambang lonjakan bandwidth (Mbps) untuk alert lokal & remote |
| `AUTO_BAN_DDOS` | `false` | Otomatis ban IP flood via UFW jika `true` |
| `ALERT_COOLDOWN` | `300` | Jeda minimal antar alert sejenis agar tidak spam (detik) |
| `REMOTE_POLL_INTERVAL` | `30` | Interval pemantauan otomatis VPS remote (detik) |
| `DAILY_REPORT_HOUR` | `8` | Jam pengiriman Laporan Harian Multi-VPS (0–23 waktu server) |
| `MONITORED_SERVICES` | `ssh,ufw,fail2ban` | Daftar service systemd yang dipantau |
| `MINING_PORTS` | `3333,3334,4444,...` | Daftar port pool mining yang diawasi |
| `WHITELIST_PROCS` / `PORTS` / `IPS` | *(lihat `.env.example`)* | Daftar pengecualian awal (bisa diubah langsung dari `/whitelist`) |
| `FAIL2BAN_LOG` / `TAT_LOG_FILE` | *(standar)* | Lokasi file log Fail2Ban & Tencent TAT Agent |

---

## 11. 🛠️ Manajemen Service, Timer 5 Menit, Log & Uninstall

```bash
# Status bot & timer security-guard 5 menit
sudo systemctl status vps-guard
sudo systemctl list-timers vps-security-guard.timer

# Lihat log real-time bot & log security-guard
sudo journalctl -u vps-guard -f
sudo journalctl -u vps-security-guard.service -n 30 --no-pager

# Restart bot
sudo systemctl restart vps-guard
```

### Uninstall Lengkap
```bash
sudo systemctl disable --now vps-guard vps-security-guard.timer
sudo rm -f /etc/systemd/system/vps-guard.service /etc/systemd/system/vps-security-guard.service /etc/systemd/system/vps-security-guard.timer
sudo rm -f /etc/profile.d/ssh-alert.sh /usr/local/bin/vps-guard-update
sudo systemctl daemon-reload
sudo rm -rf /opt/vps-guard
```

---

## 12. 🧯 Troubleshooting (Solusi Masalah Umum)

| Masalah | Penyebab & Solusi |
| :--- | :--- |
| **Auto-Backup kembali OFF setelah saya klik ON** | Jadwal belum dipilih sebelum keluar dari menu Backup. Klik **`🤖 Auto-Backup: OFF ❌`**, lalu langsung pilih **`⏱️ 6 Jam` / `📅 1 Hari` / `⌨️ Custom`** agar status berubah menjadi **`🟢 AKTIF`**. |
| **Layanan VPN/proxy sendiri terdeteksi di alert** | Klik tombol **`✅ Abaikan <proses>`** langsung di bawah pesan alert, atau tambahkan di menu **`✅ Whitelist`** (`/whitelist`). |
| **Baru menambah SSH Key baru lalu otomatis terhapus oleh Auto-Heal** | Buka **`🧰 Security Hub` → `🔑 SSH Keys Guard`** (atau `/keys`), matikan sementara Auto-Heal, tambahkan SSH key baru Anda, lalu klik **`🔄 Sync Key Saat Ini`** dan nyalakan Auto-Heal lagi. |
| **Bot tidak merespons atau muncul `409 Conflict`** | Pastikan bot hanya berjalan di **1 VPS utama** (VPS lain ditambahkan lewat `➕ Tambah VPS Baru`) dan cek `sudo journalctl -u vps-guard -n 50`. |
| **Gagal Panic Mode / Ban IP di VPS remote** | Pastikan paket `ufw` terpasang di VPS remote (`apt install -y ufw`) dan koneksi SSH memakai user `root`. |
