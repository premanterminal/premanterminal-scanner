<div align="center">

# 🕷️ premanterminal.sh

### Multi-Tool Web Vulnerability Scanner untuk Kali Linux

*"With great scanning power, comes great reporting responsibility."*

![demo](demo.svg)

[![Bash](https://img.shields.io/badge/Bash-4EAA25?style=for-the-badge&logo=gnubash&logoColor=white)](https://www.gnu.org/software/bash/)
[![Kali Linux](https://img.shields.io/badge/Kali%20Linux-557C94?style=for-the-badge&logo=kalilinux&logoColor=white)](https://www.kali.org/)
[![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

</div>

---

## 🎯 Apa itu ini?

**premanterminal.sh** adalah script orkestrasi scanning yang menjalankan belasan tool security testing favorit di Kali Linux secara berurutan — jadi kamu nggak perlu buka tab terminal satu-satu buat `nikto`, `nuclei`, `nmap`, `wapiti`, dan kawan-kawannya.

Terinspirasi dari tool seperti **RapidScan**, tapi dengan tambahan tool modern (Nuclei dengan template yang selalu up-to-date) dan laporan yang lebih rapi: ada log detail per tool **dan** executive summary dengan klasifikasi severity.

> ⚠️ **Disclaimer penting**: Tool ini dibuat untuk pengujian keamanan terhadap sistem yang **kamu miliki sendiri** atau yang kamu **punya izin tertulis** untuk mengujinya. Scanning tanpa izin terhadap sistem orang lain adalah tindakan ilegal. Gunakan dengan tanggung jawab — kamu bukan villain di sini. 🕸️

---

## ✨ Fitur

| Kategori | Tool yang Dijalankan |
|---|---|
| 🔍 **Recon & OSINT** | whatweb, wafw00f, dnsrecon, amass, fierce, theHarvester |
| 🌐 **Infrastruktur** | nmap, sslscan |
| 🛡️ **Aplikasi Web** | nikto, nuclei, wapiti, wpscan, zap-baseline |

**Highlight lainnya:**
- 📁 Hasil otomatis terorganisir per bulan (`2026-12 Desember/`, dst) — nggak berantakan di satu folder
- 📊 Executive summary otomatis dengan klasifikasi **Critical / High / Medium / Low / Info**
- 💡 Rekomendasi remediasi ringkas per kategori temuan
- 🧩 Modular — jalankan semua tool sekaligus (`--all`) atau pilih sendiri satu per satu
- 🚫 Tool yang belum terinstall otomatis di-skip, nggak bikin script crash

---

## 📦 Instalasi

```bash
git clone https://github.com/premanterminal/premanterminal-scanner.git
cd premanterminal-scanner
chmod +x premanterminal.sh
```

### Dependencies

Sebagian besar tool sudah pre-installed di Kali Linux. Kalau ada yang belum:

```bash
sudo apt update
sudo apt install nikto whatweb wapiti wpscan dnsrecon fierce theharvester wafw00f sslscan nmap amass

# Nuclei (install via Go atau binary resmi ProjectDiscovery)
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

# OWASP ZAP (untuk zap-baseline.py)
sudo apt install zaproxy
```

---

## 🚀 Cara Pakai

```bash
# Tampilkan semua opsi yang tersedia
./premanterminal.sh -h

# Jalankan SEMUA scan sekaligus
./premanterminal.sh -u https://targetmu.com --all

# Jalankan scan tertentu saja
./premanterminal.sh -u https://targetmu.com --nmap --sslscan --nikto

# Cek WordPress site
./premanterminal.sh -u https://targetmu.com --wpscan
```

### Opsi Lengkap

```
OPSI SCAN — Recon & OSINT:
  --wafw00f             Deteksi WAF (Web Application Firewall)
  --dnsrecon            Enumerasi DNS (record, zone transfer, dll)
  --amass               Enumerasi subdomain (pasif)
  --fierce              Enumerasi DNS/subdomain tambahan
  --theharvester        OSINT email & subdomain dari sumber publik
  --whatweb             Fingerprint teknologi yang dipakai situs

OPSI SCAN — Infrastruktur:
  --nmap                Port scan + deteksi versi service
  --sslscan             Cek konfigurasi SSL/TLS

OPSI SCAN — Aplikasi Web:
  --nikto               Scan misconfiguration web server
  --nuclei              Scan CVE & exposure berbasis template
  --wapiti              Black-box web vuln scan (SQLi, XSS, dll)
  --wpscan              Scan WordPress plugin/tema
  --zap                 Baseline scan (zap-baseline.py)

GABUNGAN:
  --all                 Jalankan SEMUA opsi scan di atas sekaligus
```

---

## 🧭 Urutan Scan (Kalau Dijalankan Satu Per Satu)

Kalau kamu nggak pakai `--all` dan mau jalan manual per tool, ikuti urutan di bawah ini. Polanya: **dari yang paling pasif/ringan → paling aktif/berat**, supaya hasil tahap awal bisa dipakai buat memutuskan tahap berikutnya (misalnya: kalau ketahuan bukan WordPress, `wpscan` bisa di-skip).

| # | Fase | Tool | Perintah | Kenapa di urutan ini? |
|---|------|------|----------|------------------------|
| 1 | 🔍 Recon | wafw00f | `--wafw00f` | Cek dulu ada WAF atau nggak — ini menentukan seberapa agresif scan berikutnya |
| 2 | 🔍 Recon | whatweb | `--whatweb` | Fingerprint teknologi (CMS, framework, server) buat bahan keputusan tahap selanjutnya |
| 3 | 🔍 Recon | dnsrecon | `--dnsrecon` | Enumerasi record DNS & cek zone transfer |
| 4 | 🔍 Recon | amass | `--amass` | Cari subdomain secara pasif |
| 5 | 🔍 Recon | fierce | `--fierce` | Pelengkap enumerasi DNS/subdomain dari amass |
| 6 | 🔍 Recon | theHarvester | `--theharvester` | OSINT email & subdomain dari sumber publik |
| 7 | 🌐 Infrastruktur | nmap | `--nmap` | Port scan + versi service (mulai berinteraksi langsung dengan target) |
| 8 | 🌐 Infrastruktur | sslscan | `--sslscan` | Cek konfigurasi SSL/TLS pada port HTTPS yang ditemukan |
| 9 | 🛡️ Web App | nuclei | `--nuclei` | Scan CVE & exposure berbasis template — cepat dan terarah |
| 10 | 🛡️ Web App | nikto | `--nikto` | Misconfiguration web server (cukup berisik di log target) |
| 11 | 🛡️ Web App | wpscan | `--wpscan` | **Kondisional** — hanya jalankan kalau langkah 2 mendeteksi WordPress |
| 12 | 🛡️ Web App | wapiti | `--wapiti` | Black-box fuzzing (SQLi, XSS, dll) — lebih lama & agresif |
| 13 | 🛡️ Web App | zap-baseline | `--zap` | Terakhir karena paling berat dan memakan waktu |

### Contoh: jalan per fase

```bash
# Fase 1 — Recon (pasif/ringan)
./premanterminal.sh -u https://targetmu.com --wafw00f
./premanterminal.sh -u https://targetmu.com --whatweb
./premanterminal.sh -u https://targetmu.com --dnsrecon
./premanterminal.sh -u https://targetmu.com --amass
./premanterminal.sh -u https://targetmu.com --fierce
./premanterminal.sh -u https://targetmu.com --theharvester

# Fase 2 — Infrastruktur
./premanterminal.sh -u https://targetmu.com --nmap
./premanterminal.sh -u https://targetmu.com --sslscan

# Fase 3 — Aplikasi Web (aktif/berat)
./premanterminal.sh -u https://targetmu.com --nuclei
./premanterminal.sh -u https://targetmu.com --nikto
./premanterminal.sh -u https://targetmu.com --wpscan    # skip kalau bukan WordPress
./premanterminal.sh -u https://targetmu.com --wapiti
./premanterminal.sh -u https://targetmu.com --zap
```

Atau gabungkan per fase dalam satu perintah:

```bash
./premanterminal.sh -u https://targetmu.com --wafw00f --whatweb --dnsrecon --amass --fierce --theharvester
./premanterminal.sh -u https://targetmu.com --nmap --sslscan
./premanterminal.sh -u https://targetmu.com --nuclei --nikto --wapiti --zap
```

> 💡 **Tips:** Jangan lupa cek hasil WAF (langkah 1) sebelum lanjut ke fase 3. Kalau target di belakang WAF, pertimbangkan menurunkan intensitas scan atau koordinasikan dulu dengan pemilik sistem supaya IP kamu nggak diblokir.
>
> ⚠️ Urutan ini adalah **rekomendasi**, bukan keharusan. Urutan eksekusi saat memakai `--all` mengikuti implementasi di script.

---

## 📂 Struktur Output

Setiap scan menghasilkan folder per bulan secara otomatis:

```
📁 2026-12 Desember/
 ├── 📄 targetmu.com_scan_20261211_143000.txt      ← Log detail tiap tool
 └── 📄 targetmu.com_summary_20261211_143000.txt   ← Executive summary + severity
```

Contoh isi **executive summary**:

```
==================================================================
 EXECUTIVE SUMMARY
==================================================================
 Target    : https://targetmu.com
 Tanggal   : 2026-12-11 14:30:00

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
 [nikto] Perbaiki header keamanan, hapus file/direktori default...
 [nuclei] Prioritaskan patch untuk CVE severity critical/high...
```

---

## 🗺️ Roadmap

- [ ] Export laporan ke format HTML/PDF
- [ ] Mode authenticated scan (dengan session/cookie login)
- [ ] Integrasi directory brute-force (ffuf/gobuster)
- [ ] Parallel execution supaya scan lebih cepat
- [ ] Docker image

---

## 🤝 Kontribusi

Pull request selalu diterima! Kalau mau nambah tool baru atau perbaiki bug:

1. Fork repo ini
2. Buat branch baru (`git checkout -b fitur-keren`)
3. Commit perubahanmu (`git commit -m 'Tambah fitur keren'`)
4. Push ke branch (`git push origin fitur-keren`)
5. Buka Pull Request

---

## ⚖️ Legal

Script ini dibuat untuk tujuan edukasi dan pengujian keamanan yang **sah dan terotorisasi**. Penulis tidak bertanggung jawab atas penyalahgunaan tool ini terhadap sistem yang tidak memiliki izin pengujian. Selalu dapatkan izin tertulis sebelum melakukan pentest terhadap sistem apa pun yang bukan milikmu.

---

## 📜 Lisensi

Project ini dilisensikan di bawah [MIT License](LICENSE).

---

<div align="center">

**Dibuat dengan ☕ dan rasa penasaran tingkat tinggi**

*Your friendly neighborhood pentester* 🕸️

</div>
