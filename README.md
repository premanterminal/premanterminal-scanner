<div align="center">

# premanterminal-v3.1.1.sh

### Multi-Tool Web Vulnerability Scanner & OSINT Orchestrator untuk Kali Linux

*"With great scanning power, comes great reporting responsibility."*

![demo](demo-v3.1.1.svg)

*Contoh tampilan terminal dengan target contoh.com dan output tool simulasi.*

[![Bash](https://img.shields.io/badge/Bash-4EAA25?style=for-the-badge&logo=gnubash&logoColor=white)](https://www.gnu.org/software/bash/)
[![Kali Linux](https://img.shields.io/badge/Kali%20Linux-557C94?style=for-the-badge&logo=kalilinux&logoColor=white)](https://www.kali.org/)
[![License](https://img.shields.io/badge/License-GPLv3-blue?style=for-the-badge)](LICENSE)

</div>

---

## Apa itu ini?

**premanterminal-v3.1.sh** adalah script orkestrasi yang menjalankan 26 tool recon, OSINT, dan security testing favorit di Kali Linux secara berurutan — jadi kamu nggak perlu buka tab terminal satu-satu buat `nikto`, `nuclei`, `nmap`, `subfinder`, `trufflehog`, dan kawan-kawannya.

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
| **Aplikasi Web** | nuclei, nikto, wpscan, wapiti, zap-baseline |

**Highlight lainnya:**
- **Output berwarna + verdict per tool** — `OK / INFO / LOW / MEDIUM / HIGH / CRITICAL / SKIP / ERROR`, bukan sekadar spinner
- Spinner dengan timer dan penanda progres `[03/18]` selama tool berjalan
- **OSINT nyambung ke scan:** semua subdomain dari berbagai sumber digabung & didedup, lalu di-probe `httpx` jadi daftar host hidup
- Mode `--expand`: Nuclei ikut memindai semua host hidup hasil OSINT (dengan konfirmasi scope dulu)
- Hasil otomatis terorganisir per bulan (`2026-12 Desember/`, dst)
- Executive summary dengan verdict per tool, severity Nuclei, dan rekomendasi remediasi ringkas
- API key dibaca dari file config (`chmod 600`), bukan ditulis di command line
- Privasi: log **tidak menyimpan isi secret** (trufflehog) maupun **alamat email** (HIBP)
- Tool yang belum terinstall atau syaratnya belum terpenuhi otomatis di-**SKIP** dengan alasan jelas, script nggak crash

---

## Instalasi

```bash
git clone https://github.com/premanterminal/premanterminal-scanner.git
cd premanterminal-scanner
chmod +x premanterminal-v3.1.sh
```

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

> **Catatan `httpx`:** di Kali ada paket lain bernama `httpx` (klien HTTP Python). Script ini otomatis mencari `httpx-toolkit` atau `httpx` milik ProjectDiscovery. Kalau tool yang salah yang terinstall, `--httpx` akan di-SKIP.

### Konfigurasi API key (opsional)

```bash
./premanterminal-v3.1.sh --init-config     # membuat ~/.premanterminal.conf (chmod 600)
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
./premanterminal-v3.1.sh -h

# OSINT pasif saja (tidak menyentuh server target secara langsung)
./premanterminal-v3.1.sh -u https://targetmu.com --osint

# Jalankan SEMUA scan sekaligus
./premanterminal-v3.1.sh -u https://targetmu.com --all

# OSINT ke domain induk, plus cek host hidup
./premanterminal-v3.1.sh -u https://www.targetmu.com -d targetmu.com --osint --httpx

# OSINT lalu Nuclei ke semua subdomain hidup (minta konfirmasi scope)
./premanterminal-v3.1.sh -u https://targetmu.com --osint --expand --nuclei

# Scan tertentu saja
./premanterminal-v3.1.sh -u https://targetmu.com --nmap --sslscan --nikto

# Cek secret bocor di GitHub organisasi
./premanterminal-v3.1.sh -u https://targetmu.com --trufflehog --github-org namaorgmu

# Cek WordPress site
./premanterminal-v3.1.sh -u https://targetmu.com --wpscan

# Subdomain & eksposur via Shodan API (butuh SHODAN_API_KEY)
./premanterminal-v3.1.sh -u https://targetmu.com --shodan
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

OSINT LANJUTAN (butuh kredensial / kontak ke DNS target):
  --dnsrecon              Enumerasi DNS (record, zone transfer)
  --fierce                Enumerasi DNS/subdomain tambahan
  --shodan                Subdomain & eksposur terindeks via Shodan API (butuh SHODAN_API_KEY)
  --trufflehog            Secret bocor di repo GitHub organisasi
  --hibp                  Akun domain yang ada di breach (butuh HIBP_API_KEY)
  --metadata              Metadata dokumen publik (pdf/docx/xlsx) via exiftool

PROBE & INFRASTRUKTUR:
  --httpx                 Probe host hidup dari daftar subdomain
  --nmap                  Port scan + deteksi versi service
  --sslscan               Konfigurasi SSL/TLS

APLIKASI WEB:
  --nuclei                CVE & exposure berbasis template
  --nikto                 Misconfiguration web server
  --wpscan                Scan WordPress
  --wapiti                Black-box web vuln scan (SQLi, XSS, dll)
  --zap                   Baseline scan (zap-baseline.py)

GABUNGAN:
  --osint                 Semua OSINT pasif: whois asn crtsh subfinder assetfinder
                          amass gau waybackurls internetdb theharvester
  --all                   SEMUA opsi (yang syaratnya belum terpenuhi di-SKIP)
```

> `--osint` sengaja hanya berisi sumber pasif. `--dnsrecon`, `--fierce`, `--httpx`, dan `--metadata` berinteraksi langsung dengan infrastruktur target, sedangkan `--shodan`, `--trufflehog`, dan `--hibp` butuh kredensial/input tambahan, jadi harus dipilih sendiri (atau lewat `--all`).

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
./premanterminal-v3.1.sh -u https://targetmu.com --wafw00f --whatweb

# Fase 2 — OSINT pasif (aman dijalankan lebih dulu)
./premanterminal-v3.1.sh -u https://targetmu.com --osint

# Fase 3 — OSINT lanjutan (butuh API key / kontak ke DNS target)
./premanterminal-v3.1.sh -u https://targetmu.com --dnsrecon --fierce --shodan --hibp --metadata
./premanterminal-v3.1.sh -u https://targetmu.com --trufflehog --github-org namaorgmu

# Fase 4 — Probe & infrastruktur
./premanterminal-v3.1.sh -u https://targetmu.com --osint --httpx --nmap --sslscan

# Fase 5 — Aplikasi web (aktif/berat)
./premanterminal-v3.1.sh -u https://targetmu.com --nuclei --nikto --wpscan --wapiti --zap
```

> **Tips:** Karena subdomain dan URL dikumpulkan **selama satu kali jalan**, `--httpx` dan `--metadata` paling berguna kalau dijalankan bersamaan dengan sumber OSINT-nya (mis. `--osint --httpx --metadata`). Cek hasil WAF (langkah 1) sebelum masuk fase 5; kalau target di belakang WAF, pertimbangkan menurunkan intensitas scan atau koordinasikan dulu dengan pemilik sistem supaya IP kamu nggak diblokir.

---

## Struktur Output

Setiap scan menghasilkan folder per bulan secara otomatis:

```
2026-12 Desember/
 ├── targetmu.com_scan_20261211_143000.txt        ← Log detail tiap tool
 ├── targetmu.com_summary_20261211_143000.txt     ← Executive summary + verdict
 ├── targetmu.com_subdomains_20261211_143000.txt  ← Gabungan subdomain semua sumber
 └── targetmu.com_alive_20261211_143000.txt       ← Host hidup hasil httpx
```

File `subdomains` dan `alive` hanya dibuat kalau memang ada hasilnya.

Contoh isi **executive summary**:

```
==================================================================
 EXECUTIVE SUMMARY (premanterminal v3.1)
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
- [ ] Export laporan ke format HTML/PDF
- [ ] Mode authenticated scan (dengan session/cookie login)
- [ ] Integrasi directory brute-force (ffuf/gobuster)
- [ ] Integrasi Censys / SecurityTrails / `gitleaks`
- [ ] Opsi framework OSINT lengkap (`spiderfoot` / `recon-ng`)
- [ ] Parallel execution supaya scan lebih cepat
- [ ] Docker image

---

## Kontribusi

Pull request selalu diterima! Kalau mau nambah tool baru atau perbaiki bug:

1. Fork repo ini
2. Buat branch baru (`git checkout -b fitur-keren`)
3. Commit perubahanmu (`git commit -m 'Tambah fitur keren'`)
4. Push ke branch (`git push origin fitur-keren`)
5. Buka Pull Request

Menambah tool baru cukup mendaftarkannya di `ORDER`, `TITLES`, `NEEDS`, fungsi `launch()`, `analyze()` (untuk verdict-nya), dan `remediation_for()`. Tambahkan juga opsinya di teks bantuan dan di README ini.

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
