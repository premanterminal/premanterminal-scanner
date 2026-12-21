<div align="center">

# premanterminal-v3.2.sh

### Multi-Tool Web Vulnerability Scanner & OSINT Orchestrator untuk Kali Linux

*"With great scanning power, comes great reporting responsibility."*

![demo](demo-v3.1.1.svg)

*Contoh tampilan terminal dengan target contoh.com dan output tool simulasi.*

[![Bash](https://img.shields.io/badge/Bash-4EAA25?style=for-the-badge&logo=gnubash&logoColor=white)](https://www.gnu.org/software/bash/)
[![Kali Linux](https://img.shields.io/badge/Kali%20Linux-557C94?style=for-the-badge&logo=kalilinux&logoColor=white)](https://www.kali.org/)
[![License](https://img.shields.io/badge/License-GPLv3-blue?style=for-the-badge)](LICENSE)
[![Dashboard](https://img.shields.io/badge/Dashboard-Rust-DEA584?style=for-the-badge&logo=rust&logoColor=black)](preman-dashboard/README.dashboard.md)

</div>

---

## Apa itu ini?

**premanterminal-v3.2.sh** adalah script orkestrasi yang menjalankan 26 tool recon, OSINT, dan security testing favorit di Kali Linux secara berurutan — jadi kamu nggak perlu buka tab terminal satu-satu buat `nikto`, `nuclei`, `nmap`, `subfinder`, `trufflehog`, dan kawan-kawannya.

Terinspirasi dari tool seperti **RapidScan**, tapi dengan tambahan tool modern (Nuclei dengan template yang selalu up-to-date), **OSINT yang hasilnya benar-benar dipakai untuk scan berikutnya**, tampilan berwarna dengan verdict per tool, dan laporan yang rapi: log detail per tool **dan** executive summary.

> **Disclaimer penting**: Tool ini dibuat untuk pengujian keamanan terhadap sistem yang **kamu miliki sendiri** atau yang kamu **punya izin tertulis** untuk mengujinya. Scanning tanpa izin terhadap sistem orang lain adalah tindakan ilegal. Gunakan dengan tanggung jawab — kamu bukan villain di sini.

---

## Fitur

| Kategori | Tool yang Dijalankan |
|---|---|
| **Recon** | wafw00f, whatweb |
| **OSINT pasif** | whois, ASN (Team Cymru), crt.sh, subfinder, assetfinder, amass, gau, waybackurls, Shodan InternetDB, theHarvester |
| **OSINT lanjutan** | dnsrecon, fierce, Shodan API (subdomain & eksposur terindeks), trufflehog (GitHub org), HIBP (kebocoran kredensial), metadata dokumen (exiftool) |
| **Probe & Infrastruktur** | httpx, nmap, sslscan |
| **Aplikasi Web** | nuclei, nikto, ffuf, wpscan, wapiti, zap-baseline |

**Highlight lainnya:**
- **Output berwarna + verdict per tool** — `OK / INFO / LOW / MEDIUM / HIGH / CRITICAL / SKIP / ERROR`, bukan sekadar spinner
- Spinner dengan timer dan penanda progres `[03/18]` selama tool berjalan
- **OSINT nyambung ke scan:** semua subdomain dari berbagai sumber digabung & didedup, lalu di-probe `httpx` jadi daftar host hidup
- Mode `--expand`: Nuclei ikut memindai semua host hidup hasil OSINT (dengan konfirmasi scope dulu)
- Hasil otomatis terorganisir per bulan (`2026-12-Desember/`, dst)
- Executive summary dengan verdict per tool, severity Nuclei, dan rekomendasi remediasi ringkas
- **Baru di v3.2:** laporan **HTML bergaya k6** dan **PDF** otomatis, lengkap dengan **saran tindakan untuk case berat** (HIGH/CRITICAL) dan rencana aksi berprioritas
- API key dibaca dari file config (`chmod 600`), bukan ditulis di command line
- Privasi: log **tidak menyimpan isi secret** (trufflehog) maupun **alamat email** (HIBP)
- Tool yang belum terinstall atau syaratnya belum terpenuhi otomatis di-**SKIP** dengan alasan jelas, script nggak crash

---

## Dashboard Web (Rust)

Selain lewat terminal, premanterminal bisa dijalankan dari **dashboard web lokal** yang dibuat dengan Rust dan Tailwind. Isi target, centang tool, lalu pantau progres, grafik verdict, temuan, dan laporan langsung dari browser. Server hanya mendengarkan `127.0.0.1`.

[![Tampilan dashboard Premanterminal](dashboard-demo.svg)](preman-dashboard/README.dashboard.md)

Cara install, variabel lingkungan, daftar fitur, tangkapan layar, dan catatan keamanan dashboard ada di satu tempat: **[preman-dashboard/README.dashboard.md](preman-dashboard/README.dashboard.md)**.

---

## Instalasi

```bash
git clone https://github.com/premanterminal/premanterminal-scanner.git
cd premanterminal-scanner
chmod +x premanterminal-v3.2.sh
```

Bagian ini untuk pemakaian lewat terminal. Kalau ingin memakai dashboard web, ikuti [panduan install dashboard](preman-dashboard/README.dashboard.md).

### Dependencies

Sebagian besar tool sudah pre-installed di Kali Linux. Kalau ada yang belum:

```bash
# Paket dari repo Kali
sudo apt update
sudo apt install nikto whatweb wapiti wpscan dnsrecon fierce theharvester wafw00f \
                 sslscan nmap amass whois curl jq libimage-exiftool-perl zaproxy

# Tool Go (ProjectDiscovery & lainnya) — butuh Go terinstall
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/tomnomnom/assetfinder@latest
go install -v github.com/tomnomnom/waybackurls@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest

# trufflehog: ikuti panduan install resmi di https://github.com/trufflesecurity/trufflehog
```

**Opsional, untuk laporan PDF bertampilan penuh** (cukup salah satu):

```bash
sudo apt install chromium          # paling akurat, dipakai pertama kali
sudo apt install weasyprint        # alternatif ringan tanpa browser
sudo apt install wkhtmltopdf       # alternatif lama
```

Kalau ketiganya tidak ada, script tetap membuat PDF berisi teks sederhana (tanpa dependency tambahan) supaya laporan PDF selalu tersedia.

> **Catatan `httpx`:** di Kali ada paket lain bernama `httpx` (klien HTTP Python). Script ini otomatis mencari `httpx-toolkit` atau `httpx` milik ProjectDiscovery. Kalau tool yang salah yang terinstall, `--httpx` akan di-SKIP.

### Konfigurasi API key (opsional)

```bash
./premanterminal-v3.2.sh --init-config     # membuat ~/.premanterminal.conf (chmod 600)
nano ~/.premanterminal.conf
```

| Key | Dipakai oleh | Keterangan |
|---|---|---|
| `HIBP_API_KEY` | `--hibp` | Domain harus sudah terverifikasi di akun HIBP kamu |
| `GITHUB_TOKEN` | `--trufflehog` | Token read-only cukup; menghindari rate limit |
| `WPSCAN_API_TOKEN` | `--wpscan` | Tanpa token, data kerentanan plugin/tema terbatas |
| `SHODAN_API_KEY` | `--shodan` | Endpoint DNS dan pencarian bergantung pada plan akun Shodan dan dapat memakai query credit |

Kalau key kosong, tool terkait di-SKIP — tool lain tetap jalan. Pakai `--config <file>` untuk lokasi lain.

---

## Cara Pakai

```bash
# Tampilkan semua opsi yang tersedia
./premanterminal-v3.2.sh -h

# Cek tool mana yang sudah/belum terinstall di OS kamu (tanpa scan, tanpa target)
./premanterminal-v3.2.sh --list

# OSINT pasif saja (tidak menyentuh server target secara langsung)
./premanterminal-v3.2.sh -u https://targetmu.com --osint

# Jalankan SEMUA scan sekaligus
./premanterminal-v3.2.sh -u https://targetmu.com --all

# OSINT ke domain induk, plus cek host hidup
./premanterminal-v3.2.sh -u https://www.targetmu.com -d targetmu.com --osint --httpx

# OSINT lalu Nuclei ke semua subdomain hidup (minta konfirmasi scope)
./premanterminal-v3.2.sh -u https://targetmu.com --osint --expand --nuclei

# Scan tertentu saja
./premanterminal-v3.2.sh -u https://targetmu.com --nmap --sslscan --nikto

# Cek secret bocor di GitHub organisasi
./premanterminal-v3.2.sh -u https://targetmu.com --trufflehog --github-org namaorgmu

# Cek WordPress site
./premanterminal-v3.2.sh -u https://targetmu.com --wpscan

# Scan tanpa membuat laporan PDF (HTML dan txt tetap dibuat)
./premanterminal-v3.2.sh -u https://targetmu.com --nmap --sslscan --no-pdf

# Subdomain & eksposur via Shodan API (butuh SHODAN_API_KEY)
./premanterminal-v3.2.sh -u https://targetmu.com --shodan
```

### Opsi Lengkap

```
OPSI WAJIB:
  -u, --url <target>      URL atau domain target, mis. https://contoh.com

OPSI TAMBAHAN:
  -d, --domain <apex>     Domain induk untuk OSINT (default: host dari -u)
  --github-org <org>      Organisasi GitHub (untuk --trufflehog)
  --expand                Nuclei juga memindai semua subdomain HIDUP hasil OSINT
                          (otomatis mengaktifkan --httpx; minta konfirmasi scope)
  -y, --yes               Lewati konfirmasi (mode non-interaktif/cron)
  --config <file>         File konfigurasi API key (default ~/.premanterminal.conf)
  --init-config           Buat template file konfigurasi lalu keluar
  --no-color              Matikan warna
  --list                  Cek tool yang sudah/belum terinstall lalu keluar (tanpa -u)
  --no-html               Jangan buat laporan HTML (gaya k6)
  --no-pdf                Jangan buat laporan PDF

RECON:
  --wafw00f               Deteksi WAF
  --whatweb               Fingerprint teknologi

OSINT PASIF:
  --whois                 Info registrasi domain (registrar, tanggal expired)
  --asn                   ASN & range IP (Team Cymru)
  --crtsh                 Subdomain dari Certificate Transparency (crt.sh)
  --subfinder             Subdomain pasif
  --assetfinder           Subdomain pasif
  --amass                 Enumerasi subdomain pasif
  --gau                   URL historis
  --waybackurls           URL arsip Wayback Machine
  --internetdb            Port/CVE terindeks Shodan InternetDB (tanpa API key)
  --theharvester          OSINT email & host dari sumber publik
  --spiderfoot            Framework OSINT lengkap (spiderfoot)

OSINT LANJUTAN (butuh kredensial / kontak ke DNS target):
  --dnsrecon              Enumerasi DNS (record, zone transfer)
  --fierce                Enumerasi DNS/subdomain tambahan
  --shodan                Subdomain & eksposur terindeks via Shodan API (butuh SHODAN_API_KEY)
  --trufflehog            Secret bocor di repo GitHub organisasi
  --gitleaks              Secret bocor di repo Git lokal (--repo)
  --hibp                  Akun domain yang ada di breach (butuh HIBP_API_KEY)
  --metadata              Metadata dokumen publik (pdf/docx/xlsx) via exiftool

PROBE & INFRASTRUKTUR:
  --httpx                 Probe host hidup dari daftar subdomain
  --nmap                  Port scan + deteksi versi service
  --sslscan               Konfigurasi SSL/TLS

APLIKASI WEB:
  --nuclei                CVE & exposure berbasis template
  --nikto                 Misconfiguration web server
  --ffuf                  Directory & file brute-force (ffuf, pakai --wordlist)
  --gobuster              Directory & file brute-force (gobuster, pakai --wordlist)
  --wpscan                Scan WordPress
  --wapiti                Black-box web vuln scan (SQLi, XSS, dll)
  --zap                   Baseline scan (zap-baseline.py)

AUTENTIKASI & PERFORMA:
  --cookie <cookie>       Cookie sesi untuk authenticated scan
  --auth-header <hdr>     Header autentikasi tambahan (mis. Authorization: Bearer ...)
  --parallel              Jalankan fase OSINT secara paralel (4 worker)
  -j, --jobs <n>          Jumlah worker paralel untuk fase OSINT (default: 1)

GABUNGAN:
  --osint                 Semua OSINT pasif: whois asn crtsh subfinder assetfinder
                          amass gau waybackurls internetdb theharvester spiderfoot
  --all                   SEMUA opsi (yang syaratnya belum terpenuhi di-SKIP)
```

> `--osint` sengaja hanya berisi sumber pasif. `--dnsrecon`, `--fierce`, `--httpx`, dan `--metadata` berinteraksi langsung dengan infrastruktur target, sedangkan `--shodan`, `--trufflehog`, dan `--hibp` butuh kredensial/input tambahan, jadi harus dipilih sendiri (atau lewat `--all`).

---

## Laporan HTML dan PDF (Gaya k6)

Mulai v3.2, setiap scan menghasilkan **tiga jenis laporan** sekaligus: log dan summary `.txt` seperti sebelumnya, ditambah laporan `.html` dan `.pdf` yang mengikuti gaya dashboard **k6**: kartu statistik di atas, bar sebaran hasil, tabel per tool dengan pill verdict dan bar durasi, serta cuplikan output yang bisa dibuka-tutup.

> Semua tangkapan layar di bawah berasal dari scan **simulasi** ke `contoh.com` dengan output tool tiruan, bukan hasil scan sungguhan.

### Contoh tampilan laporan HTML

**Ringkasan:** banner tingkat risiko, kartu statistik, dan sebaran verdict.

![Ringkasan laporan HTML](report-html-1-ringkasan.png)

**Case berat dan saran tindakan:** tiap temuan HIGH/CRITICAL punya kartu sendiri berisi temuan, target waktu, dan langkah perbaikan yang spesifik untuk jenis temuannya.

![Case berat dan saran tindakan](report-html-2-case-berat.png)

**Rencana aksi prioritas:** semua temuan LOW ke atas diurutkan dari yang paling mendesak.

![Rencana aksi prioritas](report-html-3-rencana-aksi.png)

**Hasil per tool:** verdict, detail, durasi, dan cuplikan output (di contoh ini `dnsrecon` dan `nmap` sedang dibuka).

![Hasil per tool](report-html-4-hasil-per-tool.png)

Pratinjau halaman pertama laporan PDF:

![Halaman pertama laporan PDF](report-pdf-halaman-1.png)

### Isi laporan

| Bagian | Keterangan |
|---|---|
| Header + banner risiko | Target, waktu mulai, durasi, domain OSINT, operator, dan tingkat risiko tertinggi (KRITIS / TINGGI / MENENGAH / RENDAH / tidak ada temuan signifikan) |
| Kartu statistik | Jumlah tool, case berat, temuan yang perlu ditinjau, subdomain unik, host hidup, skip/error |
| Ringkasan verdict | Bar sebaran OK / INFO / LOW / MEDIUM / HIGH / CRITICAL / ERROR / SKIP |
| Case berat dan saran tindakan | Kartu per temuan HIGH/CRITICAL beserta langkah perbaikan bernomor |
| Rencana aksi prioritas | Tabel P0 sampai P3 berisi tindakan remediasi per tool |
| Hasil per tool | Verdict, detail, bar durasi, dan cuplikan 40 baris pertama output tiap tool |
| Severity Nuclei | Bar Critical / High / Medium / Low / Info (hanya jika `--nuclei` dijalankan) |
| OSINT | Daftar subdomain dan host hidup (maksimal 100 baris masing-masing) |
| Catatan | Batasan heuristik, data OSINT yang bisa usang, dan cakupan scan |

### Prioritas dan target waktu

| Verdict | Prioritas | Target waktu |
|---|---|---|
| CRITICAL | P0 | Segera, 0-24 jam |
| HIGH | P1 | 1-7 hari |
| MEDIUM | P2 | Maksimal 30 hari |
| LOW (dan INFO yang punya rekomendasi) | P3 | Siklus perawatan berikutnya |

Saran rinci untuk case berat tersedia untuk: `trufflehog`, `nuclei`, `nmap`, `sslscan`, `dnsrecon`, `internetdb`, `shodan`, `hibp`, `wpscan`, `whois`, dan `zap`. Beberapa saran menyesuaikan isi temuan, misalnya `sslscan` menambahkan langkah khusus kalau yang terdeteksi Heartbleed atau sertifikat expired. Untuk tool lain, saran memakai rekomendasi remediasi ringkas yang sama dengan di executive summary.

### Cara PDF dibuat

PDF dirender dari laporan HTML yang sama (semua cuplikan output dibuka), memakai renderer pertama yang tersedia:

1. `chromium`, `chromium-browser`, `google-chrome`, atau `chrome`
2. `weasyprint`
3. `wkhtmltopdf`
4. Fallback bawaan: PDF teks sederhana (executive summary + saran case berat) tanpa dependency tambahan

Renderer yang dipakai ditampilkan di akhir scan, misalnya `(via chromium)`.

### Catatan laporan

- File HTML **mandiri**: CSS ada di dalam file, tanpa CDN maupun font eksternal, jadi aman dibuka offline atau dikirim lewat email.
- Laporan memuat nama host, subdomain, dan cuplikan output tool. Perlakukan sebagai dokumen rahasia, sama seperti log `.txt`.
- Aturan privasi tetap berlaku: isi secret `trufflehog` dan alamat email `HIBP` tidak pernah masuk ke log, sehingga juga tidak masuk ke laporan.
- Gunakan `--no-html` atau `--no-pdf` kalau salah satunya tidak dibutuhkan. Dengan `--no-html`, PDF tetap dibuat tanpa menyimpan file HTML-nya.

---

## Cek Tool yang Terinstall (`--list`)

Sebelum scan pertama, jalankan `--list` untuk melihat tool mana yang sudah ada di OS kamu. Opsi ini tidak butuh `-u` dan tidak menjalankan scan apa pun.

```bash
./premanterminal-v3.2.sh --list
```

Contoh keluaran:

```
Pemeriksaan tool premanterminal v3.2
OS: Kali GNU/Linux Rolling  |  PATH dicek lewat 'command -v'

      OPSI             BINARY                     SYARAT TAMBAHAN
  ✔   --wafw00f        wafw00f
  ✔   --subfinder      subfinder
  ✖   --amass          amass
      cara pasang: sudo apt install amass
  ✔   --shodan         curl jq                    SHODAN_API_KEY kosong
  ✖   --waybackurls    waybackurls
      cara pasang: go install -v github.com/tomnomnom/waybackurls@latest

Pendukung laporan dan sistem
  ✔   curl
  ✔   jq
  ✔   renderer PDF: chromium weasyprint
  File config API key: /home/kamu/.premanterminal.conf (ada)

  24 dari 26 opsi siap dipakai, 2 belum lengkap (otomatis di-SKIP saat scan).
```

Yang diperiksa:

- Setiap opsi scan: binary yang dibutuhkan ada di `PATH` atau tidak, beserta perintah pemasangannya kalau belum ada.
- Syarat tambahan: status API key (`terisi` atau `kosong`, isinya tidak pernah ditampilkan), kebutuhan `--github-org`, dan ketergantungan `--metadata` pada hasil `--gau`/`--waybackurls`.
- Pendukung: `curl`, `jq`, `getent`, `iconv`, `timeout`, renderer PDF yang tersedia, dan keberadaan file config.

Opsi dengan tanda `✖` tetap aman dipilih: saat scan, tool tersebut otomatis di-SKIP dengan alasan jelas.

---

## Arti Verdict

| Verdict | Warna | Arti |
|---|---|---|
| ${\color{#2ea44f}\blacksquare}$ **OK** | hijau | Tidak ada temuan / hasil baik |
| ${\color{#17a2b8}\blacksquare}$ **INFO** | cyan | Informasi saja (daftar subdomain, teknologi terdeteksi, dll) |
| ${\color{#3b82f6}\blacksquare}$ **LOW** | biru | Temuan ringan, perlu ditinjau |
| ${\color{#e3b341}\blacksquare}$ **MEDIUM** | kuning | Temuan menengah |
| ${\color{#ff8700}\blacksquare}$ **HIGH** | oranye | Temuan serius, prioritaskan |
| ${\color{#d70000}\blacksquare}$ **CRITICAL** | merah | Temuan kritis, tangani segera |
| ${\color{#7a7f8c}\blacksquare}$ **SKIP** | abu-abu | Dilewati (tool belum terinstall / syarat belum terpenuhi) |
| ${\color{#dc3545}\blacksquare}$ **ERROR** | merah | Tool gagal dijalankan (lihat log) |

Contoh tampilan di terminal:

```
  [01/18] Deteksi WAF (wafw00f)                      OK       [00:04] WAF terdeteksi: Cloudflare
  [05/18] Subdomain Pasif (subfinder)                INFO     [00:09] 14 subdomain (12 baru)
  [08/18] Enumerasi DNS (dnsrecon)                   HIGH     [00:06] ZONE TRANSFER (AXFR) TERBUKA!
  [11/18] Secret Bocor GitHub Org (trufflehog)       CRITICAL [00:31] 1 secret TERVERIFIKASI aktif!
  [12/18] Kebocoran Kredensial (HIBP)                SKIP     [00:00] butuh HIBP_API_KEY di ~/.premanterminal.conf
```

> Verdict **selain Nuclei** bersifat **heuristik** (berdasarkan pola output tool). Tetap verifikasi manual sebelum dianggap kerentanan nyata.

---

## Urutan Scan (Kalau Dijalankan Satu Per Satu)

Script mengeksekusi tool dalam urutan di bawah ini, baik lewat `--all` maupun saat kamu memilih beberapa opsi sekaligus. Polanya: **dari yang paling pasif/ringan → paling aktif/berat**, supaya hasil tahap awal bisa dipakai buat memutuskan tahap berikutnya (mis. kalau bukan WordPress, `wpscan` bisa di-skip).

| # | Fase | Tool | Opsi | Kenapa di urutan ini? |
|---|------|------|------|------------------------|
| 1 | Recon | wafw00f | `--wafw00f` | Cek WAF dulu — menentukan seberapa agresif scan berikutnya |
| 2 | Recon | whatweb | `--whatweb` | Fingerprint teknologi (CMS, framework, server) |
| 3 | OSINT pasif | whois | `--whois` | Info registrar & tanggal expired domain |
| 4 | OSINT pasif | ASN | `--asn` | Pemilik & range IP, supaya scope jelas |
| 5 | OSINT pasif | crt.sh | `--crtsh` | Subdomain dari sertifikat SSL, tanpa API key |
| 6 | OSINT pasif | subfinder | `--subfinder` | Subdomain dari banyak sumber pasif |
| 7 | OSINT pasif | assetfinder | `--assetfinder` | Pelengkap subfinder |
| 8 | OSINT pasif | amass | `--amass` | Enumerasi subdomain pasif (paling lambat di grup ini) |
| 9 | OSINT lanjutan | dnsrecon | `--dnsrecon` | Record DNS & cek zone transfer (bertanya ke DNS target) |
| 10 | OSINT lanjutan | fierce | `--fierce` | Pelengkap enumerasi DNS |
| 11 | OSINT pasif | theHarvester | `--theharvester` | Email & host dari sumber publik |
| 12 | OSINT pasif | gau | `--gau` | URL historis (endpoint lama, file backup) |
| 13 | OSINT pasif | waybackurls | `--waybackurls` | URL arsip Wayback Machine |
| 14 | OSINT pasif | InternetDB | `--internetdb` | Port/CVE terindeks Shodan tanpa menyentuh target |
| 15 | OSINT lanjutan | Shodan API | `--shodan` | Subdomain & service terindeks lewat API Shodan (butuh API key) |
| 16 | OSINT lanjutan | trufflehog | `--trufflehog` | Secret bocor di repo GitHub organisasi |
| 17 | OSINT lanjutan | HIBP | `--hibp` | Akun domain yang muncul di data breach |
| 18 | OSINT lanjutan | metadata | `--metadata` | Metadata dokumen publik (butuh hasil gau/wayback sebelumnya) |
| 19 | Probe | httpx | `--httpx` | Menggabungkan semua subdomain lalu mencari host yang hidup |
| 20 | Infrastruktur | nmap | `--nmap` | Port scan + versi service (mulai berinteraksi langsung) |
| 21 | Infrastruktur | sslscan | `--sslscan` | Cek konfigurasi SSL/TLS |
| 22 | Web App | nuclei | `--nuclei` | Scan CVE & exposure berbasis template — cepat dan terarah |
| 23 | Web App | nikto | `--nikto` | Misconfiguration web server (cukup berisik di log target) |
| 24 | Web App | wpscan | `--wpscan` | **Kondisional** — relevan kalau langkah 2 mendeteksi WordPress |
| 25 | Web App | wapiti | `--wapiti` | Black-box fuzzing (SQLi, XSS) — lebih lama & agresif |
| 26 | Web App | zap-baseline | `--zap` | Terakhir karena paling berat dan memakan waktu |

### Contoh: jalan per fase

```bash
# Fase 1 — Recon
./premanterminal-v3.2.sh -u https://targetmu.com --wafw00f --whatweb

# Fase 2 — OSINT pasif (aman dijalankan lebih dulu)
./premanterminal-v3.2.sh -u https://targetmu.com --osint

# Fase 3 — OSINT lanjutan (butuh API key / kontak ke DNS target)
./premanterminal-v3.2.sh -u https://targetmu.com --dnsrecon --fierce --shodan --hibp --metadata
./premanterminal-v3.2.sh -u https://targetmu.com --trufflehog --github-org namaorgmu

# Fase 4 — Probe & infrastruktur
./premanterminal-v3.2.sh -u https://targetmu.com --osint --httpx --nmap --sslscan

# Fase 5 — Aplikasi web (aktif/berat)
./premanterminal-v3.2.sh -u https://targetmu.com --nuclei --nikto --wpscan --wapiti --zap
```

> **Tips:** Karena subdomain dan URL dikumpulkan **selama satu kali jalan**, `--httpx` dan `--metadata` paling berguna kalau dijalankan bersamaan dengan sumber OSINT-nya (mis. `--osint --httpx --metadata`). Cek hasil WAF (langkah 1) sebelum masuk fase 5; kalau target di belakang WAF, pertimbangkan menurunkan intensitas scan atau koordinasikan dulu dengan pemilik sistem supaya IP kamu nggak diblokir.

---

## Struktur Output

Setiap scan menghasilkan folder per bulan secara otomatis dengan format `Tahun-Bulan-NamaBulan`:

```
2026-12-Desember/
 ├── targetmu.com_scan_20261211_143000.txt        ← Log detail tiap tool
 ├── targetmu.com_summary_20261211_143000.txt     ← Executive summary + verdict
 ├── targetmu.com_report_20261211_143000.html     ← Laporan HTML gaya k6 + saran case berat
 ├── targetmu.com_report_20261211_143000.pdf      ← Laporan PDF
 ├── targetmu.com_subdomains_20261211_143000.txt  ← Gabungan subdomain semua sumber
 └── targetmu.com_alive_20261211_143000.txt       ← Host hidup hasil httpx
```

File `subdomains` dan `alive` hanya dibuat kalau memang ada hasilnya. File `report` `.html` dan `.pdf` dibuat kecuali dimatikan dengan `--no-html` atau `--no-pdf`.

> **Upgrade dari v3.1:** nama folder berubah dari `2026-12 Desember` (pakai spasi) menjadi `2026-12-Desember`. Folder lama tidak dihapus atau dipindah otomatis, jadi hasil scan lama tetap aman. Pindahkan manual kalau ingin digabung.

Contoh isi **executive summary**:

```
==================================================================
 EXECUTIVE SUMMARY (premanterminal v3.2)
==================================================================
 Target    : https://targetmu.com
 Tanggal   : 2026-12-11 14:30:00   (durasi 412 detik)

------------------------------------------------------------------
 VERDICT PER TOOL (heuristik — kecuali Nuclei; wajib verifikasi manual)
------------------------------------------------------------------
 wafw00f       : OK       : WAF terdeteksi: Cloudflare
 subfinder     : INFO     : 14 subdomain (12 baru)
 gau           : LOW      : 8420 URL arsip, 3 URL berpola sensitif (verifikasi manual)
 nmap          : HIGH     : 4 port terbuka (22,80,443,3306) — ada service sensitif...
 nuclei        : HIGH     : C:0 H:2 M:5 L:8 I:12

------------------------------------------------------------------
 RINGKASAN SEVERITY (dari Nuclei, klasifikasi template resmi)
------------------------------------------------------------------
 Critical    : 0
 High        : 2
 Medium      : 5
 Low         : 8
 Info        : 12

------------------------------------------------------------------
 REKOMENDASI REMEDIASI RINGKAS PER KATEGORI
------------------------------------------------------------------
 [gau] Cek URL sensitif historis (backup, .env, .git, dump)...
 [nmap] Tutup port yang tidak diperlukan, batasi service administratif...
 [nuclei] Prioritaskan patch CVE severity critical/high...
```

---

## Keamanan & Privasi

- **Konfirmasi scope** muncul di awal setiap scan. Mode non-interaktif (mis. cron) wajib memakai `--yes`.
- **`--expand`** menampilkan daftar semua host yang akan dipindai dan meminta konfirmasi lagi — hasil OSINT sering memuat aset pihak ketiga (CDN, SaaS) yang tidak boleh kamu scan.
- **Metadata dokumen** hanya diunduh dari domain target, bukan dari domain pihak ketiga yang kebetulan ada di arsip URL.
- **trufflehog:** log hanya memuat nama detector, repo, file, dan link — **isi secret tidak disimpan**. Kalau ada temuan terverifikasi, segera revoke dan rotasi.
- **HIBP:** log hanya memuat jumlah akun dan nama breach, **tanpa alamat email**.
- **Shodan:** log hanya memuat host, port, produk, versi, dan CVE; banner mentah tidak disimpan. API key dikirim lewat konfigurasi stdin ke `curl`, jadi tidak muncul di daftar proses maupun di log.
- **File config** API key sebaiknya `chmod 600` dan jangan di-commit ke git (script memperingatkan kalau izinnya terlalu longgar).
- OSINT atas karyawan atau individu (email pribadi, akun sosial) menyentuh data pribadi — batasi pada hal yang tercakup dalam scope engagement.

---

## Roadmap

- [x] OSINT: subdomain multi-sumber, URL historis, InternetDB, secret leak, breach check, metadata
- [x] Output berwarna dengan verdict per tool
- [x] File config API key
- [x] Shodan API (subdomain & eksposur terindeks)
- [x] Export laporan ke format HTML/PDF (gaya k6, lengkap dengan saran case berat)
- [x] Mode authenticated scan (dengan session/cookie login via `--cookie` / `--auth-header`)
- [x] Integrasi directory brute-force (ffuf)
- [x] Integrasi directory brute-force (gobuster)
- [ ] Integrasi Censys / SecurityTrails
- [x] Integrasi `gitleaks`
- [x] Opsi framework OSINT lengkap (`spiderfoot`)
- [x] Parallel execution supaya scan lebih cepat (`--parallel` / `--jobs`)
- [x] Docker image (`Dockerfile`)

---

## Catatan Versi 3.2

- Nama folder hasil berubah dari `Tahun-Bulan NamaBulan` menjadi `Tahun-Bulan-NamaBulan` (contoh: `2026-12-Desember`).
- Laporan **HTML bergaya k6** dan **PDF** dibuat otomatis, lengkap dengan banner risiko, kartu statistik, tabel per tool, dan cuplikan output.
- Bagian **case berat dan saran tindakan** untuk temuan HIGH/CRITICAL, plus **rencana aksi prioritas** P0 sampai P3.
- Opsi baru `--no-html` dan `--no-pdf`.
- Opsi baru `--list` untuk mengecek tool yang sudah/belum terinstall beserta cara pemasangannya.
- Pemilihan renderer PDF otomatis (Chromium, WeasyPrint, wkhtmltopdf) dengan fallback PDF teks tanpa dependency.
- Semua opsi, urutan scan, verdict, log `.txt`, dan executive summary dari v3.1 berjalan sama seperti sebelumnya.

---

## Kontribusi

Pull request selalu diterima! Kalau mau nambah tool baru atau perbaiki bug:

1. Fork repo ini
2. Buat branch baru (`git checkout -b fitur-keren`)
3. Commit perubahanmu (`git commit -m 'Tambah fitur keren'`)
4. Push ke branch (`git push origin fitur-keren`)
5. Buka Pull Request

Menambah tool baru cukup mendaftarkannya di `ORDER`, `TITLES`, `NEEDS`, fungsi `launch()`, `analyze()` (untuk verdict-nya), dan `remediation_for()`. Kalau verdict tool tersebut bisa mencapai HIGH atau CRITICAL, tambahkan juga langkah perbaikannya di `heavy_steps_for()` supaya muncul di bagian case berat laporan HTML dan PDF. Tambahkan juga opsinya di teks bantuan dan di README ini.

Sebelum membuat pull request, baca `AGENTS.md` lalu jalankan `bash scripts/antislop-check.sh`. Skrip itu memastikan tidak ada komentar di file `*.sh` dan tidak ada emoji di file `*.md`.

---

## Legal

Script ini dibuat untuk tujuan edukasi dan pengujian keamanan yang **sah dan terotorisasi**. Penulis tidak bertanggung jawab atas penyalahgunaan tool ini terhadap sistem yang tidak memiliki izin pengujian. Selalu dapatkan izin tertulis sebelum melakukan pentest terhadap sistem apa pun yang bukan milikmu.

---

## Lisensi

Project ini dilisensikan di bawah [GNU General Public License v3.0 atau yang lebih baru (GPL-3.0-or-later)](LICENSE).

---

<div align="center">

**Dibuat dengan kopi dan rasa penasaran tingkat tinggi**

*Your friendly neighborhood pentester*

</div>
