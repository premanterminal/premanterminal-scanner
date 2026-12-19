# Premanterminal dashboard

Dashboard lokal (Rust + Tailwind) untuk menjalankan `premanterminal-v3.2.1.sh`.
Server hanya mendengarkan `127.0.0.1`, jadi tidak bisa diakses dari jaringan.

## Menjalankan

```bash
cargo run --release
# buka http://127.0.0.1:8787
```

Butuh Rust 1.75 atau lebih baru, `bash`, dan tool pentest yang ingin dipakai (cek di menu "Tool terpasang").
CSS, Chart.js, dan font sudah ikut di folder `assets/` sehingga tidak butuh internet atau Node saat dijalankan.

Variabel lingkungan (opsional):

| Variabel | Bawaan | Fungsi |
|---|---|---|
| `PREMAN_PORT` | `8787` | port server |
| `PREMAN_DATA` | `./data` | folder hasil scan, log, laporan, dan pengaturan |
| `PREMAN_SCRIPT` | `./scripts/premanterminal-v3.2.1.sh` | lokasi skrip |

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

## Membangun ulang CSS

Hanya perlu kalau Anda mengubah `assets/index.html` atau `tailwind.config.js`:

```bash
npm install
npm run build:css
```
