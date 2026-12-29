# 🛡️ VPS Guard Telegram Bot v4 — Multi-VPS Edition

Bot Telegram modern untuk memantau, mengamankan, dan mengontrol **banyak VPS Linux sekaligus hanya dari 1 bot Telegram**. Dirancang khusus untuk mencegah penyusupan *crypto miner*, menahan *flood/DDoS* ringan, memantau *brute-force* SSH via Fail2Ban, mengaudit file sistem sensitif, serta menyediakan **akses Terminal VPS langsung dari Telegram** yang terproteksi **password khusus bot** (terpisah dari password VPS).

---

## 📑 Daftar Isi

1. [Penjelasan Lengkap Semua Fitur](#-penjelasan-lengkap-semua-fitur)
2. [Arsitektur & Struktur File](#-arsitektur--struktur-file)
3. [Persiapan Sebelum Instalasi](#-persiapan-sebelum-instalasi)
4. [Cara Instalasi di VPS Utama](#-cara-instalasi-di-vps-utama)
5. [Cara Upgrade dari Versi Lama](#-cara-upgrade-dari-versi-lama)
6. [Cara Menambah & Mengelola Multi-VPS](#-cara-menambah--mengelola-multi-vps)
7. [Cara Menggunakan Terminal VPS & Keamanan Auto-Lock](#-cara-menggunakan-terminal-vps--keamanan-auto-lock)
8. [Cara Mengganti / Menonaktifkan Password Bot Terminal](#-cara-mengganti--menonaktifkan-password-bot-terminal)
9. [Daftar Tombol & Perintah Telegram](#-daftar-tombol--perintah-telegram)
10. [Referensi Lengkap Konfigurasi `.env`](#-referensi-lengkap-konfigurasi-env)
11. [Manajemen Service, Log & Uninstall](#-manajemen-service-log--uninstall)
12. [Pengamanan SSH Tambahan yang Disarankan](#-pengamanan-ssh-tambahan-yang-disarankan)
13. [Troubleshooting (Solusi Masalah Umum)](#-troubleshooting-solusi-masalah-umum)

---

## ✨ Penjelasan Lengkap Semua Fitur

### 1. 🖥️ Multi-VPS Terpusat (1 Bot untuk Banyak Server)
- **Cukup Install di 1 VPS Utama:** Bot hanya berjalan di satu server utama (agar tidak terjadi konflik token Telegram *409 Conflict*). VPS lain dikontrol secara aman melalui protokol SSH (`paramiko`).
- **Tambah VPS Langsung dari Telegram (`➕ Tambah VPS Baru`):** Dilengkapi *wizard* 5 langkah langsung di chat Telegram untuk menambahkan VPS baru.
- **Mendukung 2 Metode Login SSH:**
  - **🔑 SSH Private Key:** Mendukung Ed25519, RSA, ECDSA — bisa *paste* teks private key langsung atau **upload file key** (`id_ed25519`, `.pem`), dengan atau tanpa *passphrase*.
  - **🔐 Password SSH:** Cukup kirim password SSH server target.
- **Penyimpanan Terenkripsi (`Fernet Vault`):** Semua data VPS remote (IP, username, password, private key) dienkripsi menggunakan **Fernet (AES-128-CBC + HMAC-SHA256)** ke file `vps_nodes.enc` dengan kunci `.vault.key` berizin `chmod 600`.
- **1-Klik Pasang SSH Login Alert:** Di halaman detail VPS remote, tombol **`🔔 Pasang SSH Alert`** otomatis memasang script `/etc/profile.d/ssh-alert.sh` ke server target agar setiap login SSH ke VPS tersebut juga melapor ke Telegram Anda.

### 2. 🎨 Tampilan Dashboard Modern & Interaktif
- **Visual Progress Bars:** Indikator CPU, RAM, dan Disk menggunakan bar visual (`🟢 [▰▰▰▱▱▱▱▱▱▱] 31.2%`) dengan kode warna otomatis (`🟢` < 65%, `🟡` 65–84%, `🔴` ≥ 85%).
- **Navigasi In-Place:** Klik tombol menu memperbarui kartu tampilan di tempat (*edit message*) sehingga chat Telegram tetap rapi tanpa spam pesan menu.
- **Kontrol 100% Berbasis Tombol:** Hampir seluruh aksi — pindah VPS, cek status, matikan proses (*Kill PID*), blokir IP (*Ban UFW*), audit file, reboot, hingga perintah cepat terminal — cukup dilakukan lewat tombol klik.

### 3. 🛡️ Keamanan Berlapis & Deteksi Otomatis (Semua VPS)
- **Akses Eksklusif Admin + Alert Penyusup Bot:** Hanya `ADMIN_CHAT_ID` milik Anda yang dapat mengontrol bot. Jika ada akun Telegram asing yang mengirim pesan atau menekan tombol, akses langsung ditolak dan bot mengirim notifikasi **`🚨 PERCOBAAN AKSES BOT ASING`** berisi User ID, nama, username, dan isi aksinya.
- **Anti-Miner (CPU Monitor):** Memantau penggunaan CPU di semua VPS. Jika CPU melampaui ambang batas (default `85%`) secara terus-menerus, bot otomatis mengirim peringatan beserta 3 proses terberat dan tombol **1-klik `🔪 Matikan Proses`**.
- **Deteksi Koneksi Pool Mining:** Memantau koneksi keluar (*outbound*) ke port-port umum *crypto mining pool* (`3333`, `4444`, `5555`, `7777`, `8888`, `9999`, `14433`, `14444`, `45560`, `45700`), lengkap dengan tombol `🔪 Kill PID` dan `🚫 Ban IP`.
- **Anti-DDoS / Flood Koneksi:** Mendeteksi IP yang membuka terlalu banyak koneksi bersamaan (default `>= 100` koneksi). Tersedia tombol `🚫 Blokir IP` via UFW, atau bisa diaktifkan mode blokir otomatis (`AUTO_BAN_DDOS=true`).
- **Fail2Ban Real-Time Alert:** Memantau `/var/log/fail2ban.log` (real-time di VPS lokal & polling berkala di VPS remote). Setiap ada IP yang diblokir karena *brute-force* SSH, bot mengirim alert lengkap dengan tombol **`🚫 Ban Permanen (UFW)`**.
- **Notifikasi Login SSH Real-Time:** Setiap kali ada sesi SSH berhasil login ke server, bot langsung mengirim pesan berisi nama server, user, IP asal, dan waktu login.
- **Audit Integritas File Sensitif (`/audit`):** Menghitung hash SHA-256 pada `/root/.ssh/authorized_keys`, `/etc/passwd`, `/etc/crontab`, dan *root crontab* untuk setiap VPS. Jika ada perubahan (misalnya *backdoor* menanam SSH key atau *cronjob* baru), bot langsung melapor.
- **Monitor Bandwidth Real-Time (`/net`):** Menampilkan kecepatan RX/TX saat ini (KB/s & Mbps), total pemakaian sejak boot, serta peringatan otomatis jika terjadi lonjakan bandwidth ekstrem.
- **Laporan Harian Multi-VPS:** Setiap pagi (default jam `08:00`), bot mengirim ringkasan status seluruh VPS (CPU, RAM, Disk, Uptime, Online/Offline) dan total IP yang diblokir dalam 24 jam terakhir.

### 4. 💻 Terminal VPS dengan Strict Auto-Lock & Password Khusus Bot
- **1 Password Khusus Bot (Bukan Password VPS):** Anda membuat sendiri 1 password khusus untuk membuka fitur Terminal di Telegram. Password disimpan sebagai hash **PBKDF2-SHA256** (200.000 iterasi + salt acak) di `.env`.
- **Otomatis Mengunci Ulang (Strict Auto-Lock):**
  - **Otomatis terkunci** setiap kali Anda **pindah VPS**.
  - **Otomatis terkunci** setiap kali Anda **keluar dari terminal** (kembali ke Dashboard atau membuka menu lain).
  - **Selalu meminta password bot** setiap kali Anda menekan **`💻 Terminal VPS`** atau mengirim **`/term`**.
  - **Otomatis terkunci** setelah tidak ada aktivitas selama `10 menit` (`TERMINAL_SESSION_TIMEOUT=600`).
  - **Kunci Instan:** Tersedia tombol **`🔒 Kunci Terminal`** (atau `/lock`).
- **Auto-Delete Chat Password:** Pesan password yang Anda kirim langsung dihapus otomatis dari riwayat chat Telegram.
- **Anti Brute-Force Terminal:** Salah memasukkan password bot 3 kali berturut-turut otomatis mengunci akses terminal selama 10 menit.
- **Perlindungan Eksekusi Shell:**
  - Mencegah perintah TTY interaktif (`nano`, `vim`, `htop`, `top`, `less`, `tmux`, `screen`) agar bot tidak hang.
  - Batas waktu (*timeout*) 30 detik per perintah.
  - Menyimpan direktori kerja (`cd /path`) secara terpisah untuk tiap VPS.
  - Output panjang (> 3.900 karakter setelah escaping) otomatis dikirim sebagai file lampiran `.txt`.

---

## 📁 Arsitektur & Struktur File

```text
vps-guard-bot/
├── vps_guard.py            # Script utama bot Telegram, handler tombol, terminal, & monitor loop
├── vps_manager.py          # Engine Multi-VPS (Local + Remote SSH Paramiko + Fernet Vault)
├── ui_helpers.py           # Komponen UI modern (card, progress bar, inline keyboard)
├── install.sh              # Installer & upgrader otomatis Ubuntu/Debian
├── requirements.txt        # Dependensi Python (pyTelegramBotAPI, psutil, paramiko, cryptography)
├── .env.example            # Template konfigurasi (jangan pernah commit file .env!)
├── .gitignore              # Melindungi .env, .vault.key, vps_nodes.enc, audit_state*.json
├── LICENSE                 # Lisensi MIT
├── README.md               # Dokumentasi lengkap ini
├── scripts/
│   └── ssh-alert.sh        # Hook notifikasi login SSH (/etc/profile.d/ssh-alert.sh)
└── systemd/
    └── vps-guard.service   # Unit systemd agar bot berjalan 24/7 dan auto-start saat reboot
```

> **Keamanan GitHub:** File `.env`, `.vault.key`, `vps_nodes.enc`, dan `audit_state*.json` sudah otomatis dikecualikan di `.gitignore` agar token bot, password hash, dan kredensial SSH Anda tidak pernah ikut ter-upload ke GitHub.

---

## 📋 Persiapan Sebelum Instalasi

Sebelum memasang bot di VPS utama (Ubuntu 20.04/22.04/24.04 atau Debian 11/12), siapkan 2 hal berikut:

1. **Buat Bot & Ambil `BOT_TOKEN`:**
   - Buka Telegram, cari **`@BotFather`**.
   - Kirim `/newbot`, lalu ikuti instruksi penamaan bot.
   - Salin token yang diberikan (contoh: `7123456789:AAHxxxxxxxxxxxxxxxxxxxxxxxxxxxx`).
   - **Penting:** Buka chat bot baru Anda lalu klik **Start** sekali agar bot bisa mengirimi Anda pesan.

2. **Ambil `ADMIN_CHAT_ID` (User ID Telegram Anda):**
   - Buka Telegram, cari **`@userinfobot`** (atau `@RawDataBot`).
   - Klik **Start**, lalu catat angka **Id** Anda (contoh: `123456789`).

---

## 🚀 Cara Instalasi di VPS Utama

### Langkah 1: Upload ke GitHub (Opsional jika ingin simpan di repo pribadi/publik)
Ekstrak file ZIP di komputer Anda, lalu upload isi folder `vps-guard-bot/` ke repository GitHub Anda.

### Langkah 2: Clone Repository ke VPS Utama
Login SSH ke VPS utama Anda sebagai `root`, lalu jalankan:
```sudo apt-get update -y && sudo apt-get install -y git && rm -rf /tmp/vps_protec && git clone https://github.com/Ramdhania/vps_protec.git /tmp/vps_protec && if [ -f /tmp/vps_protec/install.sh ]; then sudo bash /tmp/vps_protec/install.sh; else sudo bash /tmp/vps_protec/vps-guard-bot/install.sh; fi && rm -rf /tmp/vps_protec
```

Installer akan otomatis melakukan 5 tahap:
1. Menginstall paket sistem (`python3`, `python3-venv`, `ufw`, `fail2ban`, `curl`).
2. Menyalin semua script ke `/opt/vps-guard/`.
3. Membuat *virtual environment* Python dan menginstall library dari `requirements.txt`.
4. Meminta Anda mengisi secara interaktif:
   - **`BOT_TOKEN`** dari `@BotFather`
   - **`ADMIN_CHAT_ID`** dari `@userinfobot`
   - **Password Bot Terminal** (minimal 6 karakter — ketikan tidak tampil di layar demi keamanan; tekan Enter kosong jika ingin menonaktifkan fitur terminal)
5. Memasang `/etc/profile.d/ssh-alert.sh` serta mengaktifkan & menjalankan service `fail2ban` dan `vps-guard`.

### Langkah 3: Verifikasi Instalasi
Pastikan service berjalan normal:
```bash
sudo systemctl status vps-guard
```
Jika statusnya **`active (running)`**, buka chat bot Telegram Anda — Dashboard **`🛡️ VPS GUARD PRO • v4.0`** otomatis sudah masuk!

---

## 🔄 Cara Upgrade dari Versi Lama

Jika Anda sebelumnya sudah memasang v1, v2, atau v3 di `/opt/vps-guard`:

```bash
cd NAMA_REPO
git pull
sudo bash install.sh
```
Installer v4 **tidak akan menimpa** `BOT_TOKEN`, `ADMIN_CHAT_ID`, atau `TERMINAL_PASSWORD_HASH` Anda di `/opt/vps-guard/.env`. Installer otomatis menambahkan variabel baru yang belum ada, menginstall library baru (`paramiko`, `cryptography`), dan langsung me-restart service `vps-guard`.

---

## 🌐 Cara Menambah & Mengelola Multi-VPS

Anda tidak perlu menginstall bot di VPS lain. Cukup tambahkan langsung dari Telegram:

1. Di Dashboard bot, klik tombol **`🖥️ Server: Local (...) ▾`**.
2. Klik **`➕ Tambah VPS Baru`**.
3. Ikuti 5 langkah wizard:
   - **Langkah 1 — Nama Label:** Contoh `VPS-SG-2` atau `Server-Web`.
   - **Langkah 2 — IP / Domain:** Contoh `103.150.10.25`.
   - **Langkah 3 — Port SSH:** Contoh `22`.
   - **Langkah 4 — Username SSH:** Contoh `root` atau `ubuntu`.
   - **Langkah 5 — Metode Login SSH:**
     - Pilih **`🔑 SSH Private Key`** → paste isi teks private key (`-----BEGIN OPENSSH PRIVATE KEY----- ...`) **atau** kirim langsung file key-nya (`id_ed25519` / `.pem`), lalu pilih **Tanpa Passphrase** atau kirim passphrase-nya.
     - Atau pilih **`🔐 Password SSH`** → kirim password SSH VPS tersebut.
4. Pesan password/key di chat otomatis dihapus, bot menguji koneksi SSH, dan jika sukses VPS langsung tersimpan terenkripsi di Fernet Vault.
5. *(Opsional)* Klik **`🔔 Pasang SSH Alert`** agar setiap ada login SSH ke VPS remote tersebut, notifikasi juga masuk ke Telegram Anda.

### Pindah & Hapus VPS
- **Pindah VPS:** Klik **`🖥️ Server: ... ▾`** → pilih server target. Semua menu (`Status`, `Top Proses`, `Bandwidth`, `Koneksi IP`, `User SSH`, `Services`, `Audit`, `Reboot`, dan `Terminal`) otomatis mengarah ke VPS terpilih.
- **Hapus VPS:** Klik **`🖥️ Server: ... ▾`** → **`🛠️ Kelola / Hapus VPS`** → **`🗑️ Hapus`** → konfirmasi. *(Menghapus dari bot tidak menghapus data apa pun di VPS Anda).*

---

## 💻 Cara Menggunakan Terminal VPS & Keamanan Auto-Lock

1. Pastikan server target sudah dipilih di Dashboard (`🖥️ Server: ...`).
2. Klik tombol **`💻 Terminal VPS • 🔒 Terkunci`** (atau kirim `/term`).
3. Bot akan meminta **Password Bot Terminal** (bukan password VPS).
4. Ketik password bot Anda lalu kirim — **pesan password Anda akan langsung terhapus otomatis dari chat**.
5. Setelah terbuka (`🔓 TERMINAL VPS TERBUKA`):
   - Ketik perintah Linux bebas langsung di chat (misal: `ls -la`, `cd /var/log`, `tail -n 30 syslog`, `systemctl status nginx`).
   - Atau klik tombol cepat (`📂 ls -la`, `💾 df -h`, `🧠 free -m`, `🛡️ ufw status`, `📋 ss -tulnp`, `📜 auth.log`).
6. **Kapan Terminal Mengunci Otomatis?**
   - Begitu Anda menekan **`🏠 Dashboard`** atau membuka menu lain.
   - Begitu Anda **pindah ke VPS lain**.
   - Begitu Anda menekan **`🔒 Kunci Terminal`** atau mengirim `/lock`.
   - Begitu tidak ada aktivitas selama 10 menit.
   - Setiap kali Anda membuka **`💻 Terminal VPS`** atau `/term` kembali, bot **selalu menanyakan password bot** terlebih dahulu.

---

## 🔐 Cara Mengganti / Menonaktifkan Password Bot Terminal

### 1. Mengganti Password Bot Terminal (Cara Paling Aman)
Login ke VPS utama via SSH, lalu jalankan:
```bash
sudo python3 /opt/vps-guard/vps_guard.py --set-term-pass
```
Masukkan password bot baru (minimal 6 karakter) dan konfirmasi ulang. Password otomatis di-hash dengan **PBKDF2-SHA256** dan disimpan ke `/opt/vps-guard/.env`.

Setelah itu, wajib restart bot agar password baru langsung berlaku:
```bash
sudo systemctl restart vps-guard
```

### 2. Lupa Password Bot Terminal?
Cukup jalankan ulang perintah `--set-term-pass` di atas — perintah tersebut langsung menimpa hash lama tanpa perlu mengetahui password sebelumnya, lalu restart bot.

### 3. Menonaktifkan Fitur Terminal Sepenuhnya
Jika suatu saat ingin mematikan fitur terminal:
```bash
sudo nano /opt/vps-guard/.env
```
Kosongkan nilai `TERMINAL_PASSWORD_HASH=` dan `TERMINAL_PASSWORD=`, simpan (`Ctrl + O`, Enter, `Ctrl + X`), lalu restart bot:
```bash
sudo systemctl restart vps-guard
```

---

## 🎛️ Daftar Tombol & Perintah Telegram

### Tombol Dashboard Utama
| Tombol | Fungsi |
| :--- | :--- |
| `🖥️ Server: ... ▾` | Melihat daftar semua VPS, pindah server aktif, tambah/hapus VPS |
| `📊 Status VPS` | Menampilkan progress bar CPU, RAM, Disk, Load Average, & Uptime |
| `🔥 Top Proses` | Menampilkan 5 proses CPU terbesar + tombol 1-klik `🔪 Kill PID` |
| `🌐 Bandwidth` | Kecepatan download/upload real-time (KB/s & Mbps) + total traffic |
| `🔌 Koneksi IP` | Top 10 IP dengan koneksi terbanyak + tombol 1-klik `🚫 Ban IP` |
| `👤 User SSH` | Melihat siapa saja yang sedang login SSH saat ini (`who`) |
| `⚙️ Services` | Cek status service penting (`ssh`, `ufw`, `fail2ban`, dll.) |
| `🔍 Audit File` | Cek perubahan integritas SHA-256 `authorized_keys`, `passwd`, & `crontab` |
| `🔄 Reboot VPS` | Restart VPS darurat dengan tombol konfirmasi 2 langkah |
| `💻 Terminal VPS` | Membuka akses shell VPS setelah memasukkan Password Bot Terminal |

### Perintah Slash (Opsional)
- `/start` atau `/menu` — Membuka Dashboard utama (dan mengunci terminal).
- `/vps` — Membuka daftar & pengelola Multi-VPS.
- `/term` — Memulai autentikasi Password Bot Terminal.
- `/sh <perintah>` — Menjalankan 1 perintah saat sesi terminal sedang terbuka.
- `/lock` — Mengunci sesi terminal sekarang juga.
- `/status`, `/top`, `/net`, `/conn`, `/who`, `/services`, `/audit`, `/reboot` — Pintasan langsung ke masing-masing menu.
- `/kill <PID>` — Mematikan proses tertentu di server aktif.
- `/ban <IP>` / `/unban <IP>` — Memblokir atau mencabut blokir IP di UFW server aktif.

---

## ⚙️ Referensi Lengkap Konfigurasi `.env`

File konfigurasi berada di `/opt/vps-guard/.env`. Setelah mengedit file ini, selalu jalankan `sudo systemctl restart vps-guard`.

| Variabel | Default | Penjelasan |
| :--- | :--- | :--- |
| `BOT_TOKEN` | *(wajib)* | Token bot Telegram dari `@BotFather` |
| `ADMIN_CHAT_ID` | *(wajib)* | Telegram User ID (angka) milik admin tunggal |
| `TERMINAL_PASSWORD_HASH` | *(kosong)* | Hash PBKDF2-SHA256 password khusus bot terminal |
| `TERMINAL_PASSWORD` | *(kosong)* | Fallback plaintext (biarkan kosong, gunakan `--set-term-pass`) |
| `TERMINAL_SESSION_TIMEOUT` | `600` | Waktu auto-lock sesi terminal saat idle (detik, 600 = 10 menit) |
| `TERMINAL_MAX_FAILS` | `3` | Batas salah password bot sebelum kena lockout sementara |
| `TERMINAL_LOCKOUT_SEC` | `600` | Durasi lockout terminal setelah gagal 3x (detik) |
| `TERMINAL_CMD_TIMEOUT` | `30` | Batas maksimal waktu eksekusi 1 perintah terminal (detik) |
| `CPU_THRESHOLD` | `85.0` | Ambang batas CPU (%) untuk memicu alert anti-miner |
| `CONN_THRESHOLD` | `100` | Jumlah koneksi bersamaan per IP untuk memicu alert flood/DDoS |
| `BW_THRESHOLD_MBPS` | `150.0` | Ambang batas lonjakan bandwidth (Mbps) untuk alert traffic |
| `AUTO_BAN_DDOS` | `false` | Ubah ke `true` jika ingin IP flood langsung di-ban otomatis via UFW |
| `ALERT_COOLDOWN` | `300` | Jeda minimal antar alert sejenis agar tidak spam (detik) |
| `REMOTE_POLL_INTERVAL` | `30` | Jeda pengecekan otomatis untuk VPS remote (detik) |
| `DAILY_REPORT_HOUR` | `8` | Jam pengiriman Laporan Harian Multi-VPS (0–23 waktu server) |
| `MONITORED_SERVICES` | `ssh,ufw,fail2ban` | Daftar service systemd yang dipantau (pisahkan dengan koma) |
| `MINING_PORTS` | `3333,4444,...` | Daftar port *mining pool* yang diawasi |
| `FAIL2BAN_LOG` | `/var/log/fail2ban.log` | Lokasi file log Fail2Ban |

---

## 🛠️ Manajemen Service, Log & Uninstall

```bash
# Cek status bot
sudo systemctl status vps-guard

# Lihat log bot secara real-time (keluar: Ctrl + C)
sudo journalctl -u vps-guard -f

# Restart bot (setelah edit .env atau ganti password)
sudo systemctl restart vps-guard

# Hentikan bot sementara
sudo systemctl stop vps-guard
```

### Cara Uninstall Lengkap
```bash
sudo systemctl disable --now vps-guard
sudo rm -f /etc/systemd/system/vps-guard.service
sudo rm -f /etc/profile.d/ssh-alert.sh
sudo systemctl daemon-reload
sudo rm -rf /opt/vps-guard
```

---

## 🔒 Pengamanan SSH Tambahan yang Disarankan

Agar VPS Anda benar-benar kebal dari pembobolan password & miner:
1. **Aktifkan Firewall UFW:**
   ```bash
   sudo ufw default deny incoming
   sudo ufw default allow outgoing
   sudo ufw allow 22/tcp   # Sesuaikan jika port SSH diubah
   sudo ufw enable
   ```
2. **Gunakan SSH Key & Matikan Login Password:**
   - Buat key di PC Anda (`ssh-keygen -t ed25519`) lalu salin ke `~/.ssh/authorized_keys` di VPS.
   - Tes login tanpa password terlebih dahulu sampai berhasil.
   - Edit `/etc/ssh/sshd_config`:
     ```text
     PasswordAuthentication no
     PermitRootLogin prohibit-password
     ```
   - Validasi & restart SSH: `sudo sshd -t && sudo systemctl restart ssh`.

---

## 🧯 Troubleshooting (Solusi Masalah Umum)

| Masalah | Penyebab & Solusi |
| :--- | :--- |
| **Bot tidak membalas sama sekali** | Cek `sudo systemctl status vps-guard` dan `sudo journalctl -u vps-guard -n 50`. Pastikan `BOT_TOKEN` & `ADMIN_CHAT_ID` di `/opt/vps-guard/.env` sudah benar dan Anda sudah klik **Start** di chat bot. |
| **Error `409 Conflict: terminated by other getUpdates`** | Token bot yang sama sedang dijalankan di lebih dari 1 server. Jalankan bot hanya di **1 VPS utama**, lalu tambahkan VPS lain lewat tombol `➕ Tambah VPS Baru`. |
| **Gagal tambah VPS remote (Authentication failed)** | Pastikan IP, port, username benar. Jika pakai SSH Key, pastikan yang dikirim adalah **Private Key** (`id_ed25519` / `.pem`), bukan Public Key (`.pub`), dan masukkan passphrase jika key Anda ber-passphrase. |
| **Tombol `🚫 Ban IP` gagal di VPS remote** | Pastikan paket `ufw` sudah terpasang (`apt install -y ufw`) di VPS remote dan akun SSH yang dipakai adalah `root`. |
| **Notifikasi Fail2Ban tidak muncul** | Pastikan service `fail2ban` aktif (`systemctl status fail2ban`) dan file `/var/log/fail2ban.log` tersedia. |
| **Terminal selalu minta password saat pindah menu** | Ini adalah perilaku keamanan bawaan (*Strict Auto-Lock*). Terminal tetap terbuka selama Anda mengetik perintah di dalam mode terminal, dan otomatis mengunci saat Anda pindah VPS atau keluar ke Dashboard. |
