<div align="center">

# 🕷️ premanterminal.sh

### Multi-Tool Web Vulnerability Scanner untuk Kali Linux

*"With great scanning power, comes great reporting responsibility."*

<!--
  GANTI BARIS DI BAWAH INI dengan link GIF Spider-Man favoritmu dari Giphy/Tenor.
  Contoh format: ![Spider-Man](https://media.giphy.com/media/XXXXXXX/giphy.gif)
-->
![demo-placeholder](https://www.google.com/search?sca_esv=b7e1ff300f63ba6a&sxsrf=AKL5yDhBaiyrEq8po8XooRDpSi9hGAILyA:1796956585478&udm=2&fbs=ACAhTvwjFlKdX3lnICaHecODoaDZ3z1gnGTKdekbSBP2wJj99NIohFDkGq_ynQVXaMGx6mE0klRDEnx66p1N7dCam-tSYd7IuFM3idhCqIdyXawDndv_Sae_V_KjvZI4JugLPnI0KUIk4ftt0ZguDGlv9CEf5ZvVX-jEboGA5vw0E8BDqFmbGvuWpFsp1cz4yEjTwdxIq8uoV_UI5KxuKfNFfceQvpxG0A&q=spiderman+chibi+gif&sa=X&ved=2ahUKEwijztD3qMqYAxULxTgGHXE0G-wQtKgLegQIFxAB&biw=1440&bih=705&dpr=2#sv=CAMSURoyKhBlLXlzcVo3bFVmeV9MTXlNMg55c3FaN2xVZnlfTE15TToOMHFGQmgxUTVFRUhXWE0gBCoXCgFzEhBlLXlzcVo3bFVmeV9MTXlNGAEwARgHIKjAmbACSggQAhgBIAIoAQ)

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
git clone https://github.com/USERNAME/premanterminal.git
cd premanterminal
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
