<div align="center">

# Premanterminal dashboard

### Dashboard web lokal (Rust + Tailwind) untuk menjalankan `premanterminal-v3.2.1.sh`

![Animasi dashboard: scan contoh.com berjalan, pita progres terisi, temuan muncul, lalu laporan siap diunduh](docs/dashboard-demo.svg)

*Animasi halaman "Hasil scan" dengan target contoh.com dan data simulasi.*

[![Rust](https://img.shields.io/badge/Rust-1.75%2B-DEA584?style=for-the-badge&logo=rust&logoColor=black)](https://www.rust-lang.org/)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind_CSS-06B6D4?style=for-the-badge&logo=tailwindcss&logoColor=white)](https://tailwindcss.com/)
[![Local only](https://img.shields.io/badge/Listen-127.0.0.1-557C94?style=for-the-badge)](#keamanan)

</div>

---

Server hanya mendengarkan `127.0.0.1`, jadi tidak bisa diakses dari jaringan. Dashboard ini membungkus skrip terminal (lihat [README utama](../README.md)) tanpa mengubah cara kerjanya: semua opsi, urutan scan, verdict, dan laporan tetap sama.

> Semua tangkapan layar di halaman ini berasal dari UI asli dengan data **simulasi** untuk `contoh.com`, bukan hasil scan sungguhan.

## Instalasi

```bash
git clone https://github.com/premanterminal/premanterminal-scanner.git
cd premanterminal-scanner/preman-dashboard
cargo run --release
# buka http://127.0.0.1:8787
```

Butuh Rust 1.75 atau lebih baru, `bash`, dan tool pentest yang ingin dipakai (cek di menu "Tool terpasang").
CSS, Chart.js, dan font sudah ikut di folder `assets/` sehingga tidak butuh internet atau Node saat dijalankan.

Cara memasang tool pentest (nuclei, subfinder, nmap, dan lainnya) sama seperti pemakaian lewat terminal. Lihat bagian Instalasi di [README utama](../README.md). Menu "Tool terpasang" menampilkan tool mana yang sudah ada beserta perintah pemasangannya.

Variabel lingkungan (opsional):

| Variabel | Bawaan | Fungsi |
|---|---|---|
| `PREMAN_PORT` | `8787` | port server |
| `PREMAN_DATA` | `./data` | folder hasil scan, log, laporan, dan pengaturan |
| `PREMAN_SCRIPT` | `./scripts/premanterminal-v3.2.1.sh` | lokasi skrip |

Contoh memakai port lain:

```bash
PREMAN_PORT=9000 cargo run --release
```

## Tampilan dashboard

Menu di sisi kiri: **Scan baru**, **Hasil scan**, **Riwayat**, **Tool terpasang**, **Bantuan**, dan **Pengaturan**.

### Scan baru

Isi target (`-u`), domain induk (`-d`), organisasi GitHub (`--github-org`), dan file konfigurasi (`--config`). Pilih tool per kelompok atau pakai tombol pintasan `--all` dan `--osint`. Kotak "Perintah setara di terminal" memperlihatkan perintah yang akan dijalankan, jadi bisa disalin ke terminal. Scan baru bisa dimulai setelah kotak izin dicentang.

![Halaman Scan baru](docs/dashboard-1-scan-baru.png)

### Hasil scan saat berjalan

Pita progres menampilkan satu kotak per tool. Kotak oranye berkedip adalah tool yang sedang berjalan, kotak lain diwarnai sesuai verdict. Grafik sebaran verdict dan waktu per tool ikut bertambah, dan temuan LOW ke atas langsung muncul di panel "Perlu ditindaklanjuti". Tombol "Lewati tool ini" sama dengan Ctrl+C sekali di terminal, "Hentikan semua" sama dengan Ctrl+C dua kali.

![Hasil scan yang sedang berjalan](docs/dashboard-2-hasil-berjalan.png)

### Hasil scan selesai

Risiko tertinggi, jumlah tool, durasi, dan jumlah subdomain ada di bagian atas. Tabel di bawahnya memuat verdict, durasi, dan detail tiap tool.

![Hasil scan selesai](docs/dashboard-3-hasil-selesai.png)

### Laporan, ringkasan eksekutif, dan log

Laporan HTML bisa dibuka langsung di tab baru, sedangkan PDF, ringkasan, log lengkap, daftar subdomain, dan host hidup bisa diunduh. Ringkasan eksekutif dan log langsung ditampilkan di halaman yang sama.

![Laporan, ringkasan eksekutif, dan log langsung](docs/dashboard-4-laporan-dan-log.png)

### Riwayat

Grafik perbandingan hasil 10 scan terakhir, daftar semua scan, serta tombol untuk membuka ulang atau menghapus scan beserta laporannya.

![Halaman Riwayat](docs/dashboard-5-riwayat.png)

### Tool terpasang

Hasil `--list` dalam bentuk tabel: status terpasang atau belum, binary yang dibutuhkan, syarat tambahan, dan cara pasang. Tool yang belum terpasang tetap aman dipilih, skrip akan melewatinya (SKIP) dengan alasan jelas.

![Halaman Tool terpasang](docs/dashboard-6-tool-terpasang.png)

### Pengaturan

API key disimpan lokal dan tidak pernah ditampilkan kembali. Kolom hanya memberi tahu apakah key sudah tersimpan. Tersedia juga tombol untuk membuat template `~/.premanterminal.conf` (`--init-config`).

![Halaman Pengaturan](docs/dashboard-7-pengaturan.png)

## Fitur

- Semua opsi skrip: `-u`, `-d`, `--github-org`, `--config`, `--expand`, `--no-html`, `--no-pdf`, `--init-config`, `--list`, `--help`, 26 tool, dan pintasan `--all` / `--osint`.
- Hasil langsung: pita progres per tool, grafik sebaran verdict, grafik waktu per tool, daftar temuan, tabel hasil, log langsung.
- Tombol "Lewati tool ini" sama dengan Ctrl+C sekali di terminal. "Hentikan semua" sama dengan Ctrl+C dua kali.
- Unduh atau buka laporan HTML, PDF, ringkasan, log lengkap, dan daftar subdomain.
- Riwayat scan dengan grafik perbandingan dan tombol hapus.
- API key (HIBP, GitHub, WPScan, Shodan) disimpan di `data/settings.json` (izin 600) dan diteruskan sebagai variabel lingkungan.

## Keamanan

- Argumen skrip disusun sebagai array tanpa shell, dan semua input divalidasi (target, domain, org, path, nama tool).
- Scan hanya jalan bila kotak "saya berwenang" dicentang. Hanya satu scan berjalan pada satu waktu.
- API menolak header `Host` selain `127.0.0.1` / `localhost` dan permintaan tulis tanpa header `X-Preman`, untuk mencegah halaman web lain mengendalikan dashboard lewat browser Anda.
- Unduhan dibatasi ke folder scan (path traversal ditolak) dan file HTML dilayani dengan `Content-Security-Policy: sandbox`.
- Jangan ekspos port ini lewat reverse proxy atau tunnel.

Gunakan hanya terhadap sistem yang Anda miliki atau yang Anda punya izin tertulis untuk mengujinya.

## Membangun ulang CSS

Hanya perlu kalau Anda mengubah `assets/index.html` atau `tailwind.config.js`:

```bash
npm install
npm run build:css
```
