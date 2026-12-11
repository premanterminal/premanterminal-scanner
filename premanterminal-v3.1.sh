#!/bin/bash
#
# SPDX-License-Identifier: GPL-3.0-or-later
#
# premanterminal.sh — Orkestrasi scanning + OSINT modular untuk pentest
# Copyright (C) 2026  NAMA_ANDA
#
# Program ini adalah perangkat lunak bebas: Anda dapat mendistribusikan
# ulang dan/atau memodifikasinya di bawah ketentuan GNU General Public
# License sebagaimana diterbitkan oleh Free Software Foundation, baik
# versi 3 dari Lisensi, atau (sesuai pilihan Anda) versi yang lebih baru.
#
# Program ini didistribusikan dengan harapan bermanfaat, tetapi TANPA
# JAMINAN APA PUN; bahkan tanpa jaminan tersirat tentang
# KEMAMPUAN DIPERDAGANGKAN atau KESESUAIAN UNTUK TUJUAN TERTENTU.
# Lihat GNU General Public License untuk detail lebih lanjut.
#
# Anda seharusnya telah menerima salinan GNU General Public License
# bersama program ini. Jika belum, lihat <https://www.gnu.org/licenses/>.
#
# premanterminal.sh v3 — Orkestrasi scanning + OSINT modular untuk pentest
# situs sendiri. Output berwarna ala RapidScan, dengan verdict per tool
# (OK / INFO / LOW / MEDIUM / HIGH / CRITICAL / SKIP / ERROR).
#
# PENTING: Jalankan ini HANYA terhadap target yang memang milik Anda
# atau yang Anda punya izin tertulis untuk mengujinya.
#
# Pemakaian ringkas:
#   ./premanterminal.sh -u https://contoh.com --osint
#   ./premanterminal.sh -u https://contoh.com --all
#   ./premanterminal.sh -h        (daftar lengkap opsi)
#
# Hasil disimpan ke folder per bulan, mis. "2026-12 Desember/".
#

set -uo pipefail

VERSION="3.0"
TARGET=""
OSINT_DOMAIN=""
GITHUB_ORG=""
EXPAND=0
ASSUME_YES=0
USE_COLOR=1
INIT_CONFIG=0
CONFIG_FILE="${PREMAN_CONFIG:-$HOME/.premanterminal.conf}"
HIBP_API_KEY="${HIBP_API_KEY:-}"
GITHUB_TOKEN="${GITHUB_TOKEN:-}"
WPSCAN_API_TOKEN="${WPSCAN_API_TOKEN:-}"

# Urutan eksekusi: ringan/pasif -> berat/aktif
ORDER=(wafw00f whatweb whois asn crtsh subfinder assetfinder amass dnsrecon fierce theharvester gau waybackurls internetdb trufflehog hibp metadata httpx nmap sslscan nuclei nikto wpscan wapiti zap)
# Grup --osint: hanya sumber pasif (tidak menyentuh server target secara langsung)
OSINT_GROUP=(whois asn crtsh subfinder assetfinder amass gau waybackurls internetdb theharvester)

declare -A RUN
for k in "${ORDER[@]}"; do RUN[$k]=0; done

# ---------------------------------------------------------------------------
# Warna (otomatis mati kalau output bukan terminal / NO_COLOR di-set / --no-color)
# ---------------------------------------------------------------------------
setup_colors() {
    if [ "$USE_COLOR" -eq 1 ] && [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
        RST=$'\033[0m';  BOLD=$'\033[1m'
        RED=$'\033[1;31m'; GRN=$'\033[1;32m'; YEL=$'\033[1;33m'; BLU=$'\033[1;94m'
        MAG=$'\033[1;35m'; CYN=$'\033[1;36m'; WHT=$'\033[1;97m'
        ORG=$'\033[1;38;5;208m'; GRY=$'\033[0;90m'; CRIT=$'\033[1;97;41m'
    else
        RST=""; BOLD=""; RED=""; GRN=""; YEL=""; BLU=""; MAG=""; CYN=""; WHT=""; ORG=""; GRY=""; CRIT=""
    fi
}
setup_colors

print_usage() {
    cat << 'USAGE_EOF'
premanterminal.sh v3 — Orkestrasi scanning + OSINT modular untuk pentest situs sendiri

PERINGATAN:
  Jalankan HANYA terhadap target yang memang milik Anda, atau yang
  Anda punya izin tertulis untuk mengujinya. Scanning tanpa izin
  terhadap sistem orang lain melanggar hukum.

PEMAKAIAN:
  ./premanterminal.sh -u <url-atau-domain> [opsi scan...]
  ./premanterminal.sh -h | --help

OPSI WAJIB:
  -u, --url <target>      URL atau domain target, mis. https://contoh.com

OPSI TAMBAHAN:
  -d, --domain <apex>     Domain induk untuk OSINT (default: host dari -u).
                          Pakai ini kalau -u berupa www.contoh.com tapi
                          OSINT sebaiknya ke contoh.com
  --github-org <org>      Nama organisasi GitHub (untuk --trufflehog)
  --expand                Nuclei juga memindai semua subdomain HIDUP hasil
                          OSINT (otomatis mengaktifkan --httpx; akan minta
                          konfirmasi scope dulu)
  -y, --yes               Lewati konfirmasi (untuk mode non-interaktif/cron)
  --config <file>         File konfigurasi API key (default ~/.premanterminal.conf)
  --init-config           Buat template file konfigurasi (chmod 600) lalu keluar
  --no-color              Matikan warna

OPSI SCAN — Recon:
  --wafw00f               Deteksi WAF (Web Application Firewall)
  --whatweb               Fingerprint teknologi yang dipakai situs

OPSI SCAN — OSINT (pasif):
  --whois                 Info registrasi domain (registrar, tanggal expired)
  --asn                   ASN & range IP (Team Cymru)
  --crtsh                 Subdomain dari Certificate Transparency (crt.sh)
  --subfinder             Subdomain pasif (subfinder)
  --assetfinder           Subdomain pasif (assetfinder)
  --amass                 Enumerasi subdomain pasif (amass)
  --gau                   URL historis (gau)
  --waybackurls           URL arsip Wayback Machine
  --internetdb            Port/CVE terindeks Shodan InternetDB (tanpa API key)
  --theharvester          OSINT email & host dari sumber publik

OPSI SCAN — OSINT (butuh kredensial / kontak ke DNS target):
  --dnsrecon              Enumerasi DNS (record, zone transfer)
  --fierce                Enumerasi DNS/subdomain tambahan
  --trufflehog            Cari secret bocor di repo GitHub organisasi
                          (butuh --github-org; GITHUB_TOKEN disarankan)
  --hibp                  Akun domain yang ada di breach (butuh HIBP_API_KEY,
                          domain harus terverifikasi di akun HIBP Anda)
  --metadata              Metadata dokumen publik (pdf/docx/xlsx) via exiftool
                          (pakai URL dari --gau/--waybackurls)

OPSI SCAN — Probe & Infrastruktur:
  --httpx                 Probe host hidup dari daftar subdomain
  --nmap                  Port scan + deteksi versi service
  --sslscan               Cek konfigurasi SSL/TLS (cipher & protokol lemah)

OPSI SCAN — Aplikasi Web:
  --nuclei                Scan CVE & exposure berbasis template
  --nikto                 Scan misconfiguration web server
  --wpscan                Scan WordPress (otomatis diberi catatan jika bukan WP)
  --wapiti                Black-box web vuln scan (SQLi, XSS, dll)
  --zap                   Baseline scan (zap-baseline.py)

GABUNGAN:
  --osint                 Semua sumber OSINT pasif:
                          whois asn crtsh subfinder assetfinder amass gau
                          waybackurls internetdb theharvester
  --all                   Jalankan SEMUA opsi di atas (tool yang syaratnya
                          belum terpenuhi otomatis di-SKIP)

OPSI LAIN:
  -h, --help              Tampilkan bantuan ini lalu keluar

CONTOH:
  ./premanterminal.sh -u https://contoh.com --osint
  ./premanterminal.sh -u https://www.contoh.com -d contoh.com --osint --httpx
  ./premanterminal.sh -u https://contoh.com --osint --expand --nuclei
  ./premanterminal.sh -u https://contoh.com --nmap --sslscan --nikto
  ./premanterminal.sh -u https://contoh.com --trufflehog --github-org contohorg

ARTI VERDICT:
  OK        tidak ada temuan / hasil baik
  INFO      informasi saja (mis. daftar subdomain, teknologi terdeteksi)
  LOW       temuan ringan, perlu ditinjau
  MEDIUM    temuan menengah
  HIGH      temuan serius, prioritaskan
  CRITICAL  temuan kritis, tangani segera
  SKIP      dilewati (tool belum terinstall / syarat belum terpenuhi)
  ERROR     tool gagal dijalankan (lihat log)
  Verdict selain hasil Nuclei bersifat heuristik; verifikasi manual dulu.

OUTPUT:
  Folder per bulan ("YYYY-MM NamaBulan"), berisi:
    <domain>_scan_<ts>.txt        log detail tiap tool
    <domain>_summary_<ts>.txt     executive summary + verdict + remediasi
    <domain>_subdomains_<ts>.txt  gabungan subdomain dari semua sumber (jika ada)
    <domain>_alive_<ts>.txt       host hidup hasil httpx (jika ada)
USAGE_EOF
}

die_usage() {
    echo "${RED}Error:${RST} $1" >&2
    echo "Gunakan -h untuk bantuan." >&2
    exit 1
}

if [ $# -eq 0 ]; then
    print_usage
    exit 1
fi

while [ $# -gt 0 ]; do
    case "$1" in
        -u|--url)        [ $# -ge 2 ] || die_usage "$1 butuh nilai"; TARGET="$2"; shift 2 ;;
        -d|--domain)     [ $# -ge 2 ] || die_usage "$1 butuh nilai"; OSINT_DOMAIN="$2"; shift 2 ;;
        --github-org)    [ $# -ge 2 ] || die_usage "$1 butuh nilai"; GITHUB_ORG="$2"; shift 2 ;;
        --config)        [ $# -ge 2 ] || die_usage "$1 butuh nilai"; CONFIG_FILE="$2"; shift 2 ;;
        --init-config)   INIT_CONFIG=1; shift ;;
        --expand)        EXPAND=1; shift ;;
        -y|--yes)        ASSUME_YES=1; shift ;;
        --no-color)      USE_COLOR=0; setup_colors; shift ;;
        --osint)         for k in "${OSINT_GROUP[@]}"; do RUN[$k]=1; done; shift ;;
        --all)           for k in "${ORDER[@]}"; do RUN[$k]=1; done; shift ;;
        -h|--help)       print_usage; exit 0 ;;
        --*)
            key="${1#--}"
            if [ -n "${RUN[$key]+x}" ]; then
                RUN[$key]=1; shift
            else
                die_usage "Opsi tidak dikenal: $1"
            fi
            ;;
        *)               die_usage "Opsi tidak dikenal: $1" ;;
    esac
done

# ---------------------------------------------------------------------------
# Konfigurasi API key (dibaca per-baris, TIDAK di-source supaya aman)
# ---------------------------------------------------------------------------
init_config() {
    if [ -e "$CONFIG_FILE" ]; then
        echo "File sudah ada: $CONFIG_FILE (tidak ditimpa)"
        exit 1
    fi
    ( umask 077
      cat > "$CONFIG_FILE" << 'CONF_EOF'
# premanterminal — konfigurasi API key. Biarkan kosong untuk melewati tool terkait.
# File ini sebaiknya chmod 600 dan JANGAN di-commit ke git.

# Have I Been Pwned (https://haveibeenpwned.com/API/Key) — untuk --hibp
HIBP_API_KEY=

# GitHub token (read-only cukup) — untuk --trufflehog, menghindari rate limit
GITHUB_TOKEN=

# WPScan API token (https://wpscan.com/api) — data kerentanan plugin/tema di --wpscan
WPSCAN_API_TOKEN=
CONF_EOF
    )
    chmod 600 "$CONFIG_FILE"
    echo "Template dibuat: $CONFIG_FILE (chmod 600). Isi API key Anda di sana."
    exit 0
}

load_config() {
    [ -f "$CONFIG_FILE" ] || return 0
    local perm k v
    perm=$(stat -c '%a' "$CONFIG_FILE" 2>/dev/null || echo 600)
    if [ "${perm: -2}" != "00" ]; then
        echo "${YEL}⚠ Izin $CONFIG_FILE terlalu longgar ($perm). Jalankan: chmod 600 \"$CONFIG_FILE\"${RST}"
    fi
    for k in HIBP_API_KEY GITHUB_TOKEN WPSCAN_API_TOKEN; do
        v=$(grep -E "^[[:space:]]*${k}=" "$CONFIG_FILE" | tail -n1 | cut -d= -f2- \
            | sed -E "s/^[[:space:]]*[\"']?//; s/[\"']?[[:space:]]*\$//")
        [ -n "$v" ] && printf -v "$k" '%s' "$v"
    done
    return 0
}

[ "$INIT_CONFIG" -eq 1 ] && init_config

[ -n "$TARGET" ] || die_usage "target URL/domain wajib diisi dengan -u / --url"

# --expand membutuhkan daftar host hidup
if [ "$EXPAND" -eq 1 ]; then RUN[httpx]=1; fi

TOTAL_SELECTED=0
for k in "${ORDER[@]}"; do TOTAL_SELECTED=$((TOTAL_SELECTED + RUN[$k])); done
[ "$TOTAL_SELECTED" -gt 0 ] || die_usage "pilih minimal satu jenis scan (mis. --osint atau --all)"

load_config

# ---------------------------------------------------------------------------
# Target: URL penuh (tool HTTP), host polos (tool DNS/port), dan domain OSINT
# ---------------------------------------------------------------------------
if [[ "$TARGET" =~ ^https?:// ]]; then
    TARGET_URL="$TARGET"
else
    TARGET_URL="https://$TARGET"
fi
DOMAIN=$(echo "$TARGET_URL" | sed -E 's#^https?://##' | cut -d/ -f1)
HOST="${DOMAIN%%:*}"
FNAME="${DOMAIN//[:\/]/_}"
[ -n "$OSINT_DOMAIN" ] || OSINT_DOMAIN="$HOST"
OSINT_DOMAIN=$(echo "$OSINT_DOMAIN" | tr 'A-Z' 'a-z')
DOMAIN_RE="${OSINT_DOMAIN//./\\.}"
IS_IP=0
[[ "$HOST" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && IS_IP=1

# ---------------------------------------------------------------------------
# Folder laporan per bulan "YYYY-MM NamaBulan" + direktori kerja sementara
# ---------------------------------------------------------------------------
MONTH_NUM=$(date +"%m")
YEAR_NUM=$(date +"%Y")
BULAN_ID=("Januari" "Februari" "Maret" "April" "Mei" "Juni" "Juli" "Agustus" "September" "Oktober" "November" "Desember")
MONTH_NAME="${BULAN_ID[$((10#$MONTH_NUM - 1))]}"
REPORT_DIR="${YEAR_NUM}-${MONTH_NUM} ${MONTH_NAME}"

TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
LOGFILE="${REPORT_DIR}/${FNAME}_scan_${TIMESTAMP}.txt"
SUMMARY_FILE="${REPORT_DIR}/${FNAME}_summary_${TIMESTAMP}.txt"
SUBS_FILE="${REPORT_DIR}/${FNAME}_subdomains_${TIMESTAMP}.txt"
ALIVE_FILE="${REPORT_DIR}/${FNAME}_alive_${TIMESTAMP}.txt"
WAPITI_REPORT="${REPORT_DIR}/wapiti_${FNAME}_${TIMESTAMP}.txt"

WORKDIR=$(mktemp -d)
SUBS_RAW="$WORKDIR/subs_raw.txt";  : > "$SUBS_RAW"
URLS_RAW="$WORKDIR/urls_raw.txt";  : > "$URLS_RAW"

# State hasil per tool
declare -A TOOL_LEVEL TOOL_DETAIL TOOL_COUNT TOOL_TIME
CRIT_COUNT=0; HIGH_COUNT=0; MED_COUNT=0; LOW_COUNT=0; INFO_COUNT=0
CUR_IDX=0
SPINNER_PID=""

declare -A TITLES=(
    [wafw00f]="Deteksi WAF (wafw00f)"
    [whatweb]="Fingerprint Teknologi (whatweb)"
    [whois]="Info Registrasi Domain (whois)"
    [asn]="ASN & Range IP (Team Cymru)"
    [crtsh]="Subdomain via CT Logs (crt.sh)"
    [subfinder]="Subdomain Pasif (subfinder)"
    [assetfinder]="Subdomain Pasif (assetfinder)"
    [amass]="Enumerasi Subdomain (amass)"
    [dnsrecon]="Enumerasi DNS (dnsrecon)"
    [fierce]="Enumerasi DNS Tambahan (fierce)"
    [theharvester]="OSINT Email/Host (theHarvester)"
    [gau]="URL Historis (gau)"
    [waybackurls]="URL Arsip Wayback (waybackurls)"
    [internetdb]="Eksposur Internet (Shodan InternetDB)"
    [trufflehog]="Secret Bocor GitHub Org (trufflehog)"
    [hibp]="Kebocoran Kredensial (HIBP)"
    [metadata]="Metadata Dokumen Publik (exiftool)"
    [httpx]="Probe Host Hidup (httpx)"
    [nmap]="Port & Service Scan (nmap)"
    [sslscan]="Konfigurasi SSL/TLS (sslscan)"
    [nuclei]="Nuclei (CVE + Exposure)"
    [nikto]="Misconfiguration Web Server (nikto)"
    [wpscan]="WordPress Scan (wpscan)"
    [wapiti]="Web Vuln Scan (wapiti)"
    [zap]="ZAP Baseline Scan"
)

# Binary yang dibutuhkan tiap tool (httpx ditangani khusus)
declare -A NEEDS=(
    [wafw00f]="wafw00f" [whatweb]="whatweb" [whois]="whois" [asn]="whois getent"
    [crtsh]="curl jq" [subfinder]="subfinder" [assetfinder]="assetfinder" [amass]="amass"
    [dnsrecon]="dnsrecon" [fierce]="fierce" [theharvester]="theHarvester"
    [gau]="gau" [waybackurls]="waybackurls" [internetdb]="curl jq getent"
    [trufflehog]="trufflehog jq" [hibp]="curl jq" [metadata]="curl exiftool"
    [nmap]="nmap" [sslscan]="sslscan" [nuclei]="nuclei" [nikto]="nikto"
    [wpscan]="wpscan" [wapiti]="wapiti" [zap]="zap-baseline.py"
)

# Tool yang exit code non-nol-nya wajar saat ada temuan (ERROR hanya jika output kosong)
TOLERANT=" nikto wpscan wapiti zap whois "
# Tool yang butuh domain (bukan IP)
DOMAIN_ONLY=" crtsh subfinder assetfinder amass dnsrecon fierce theharvester gau waybackurls hibp metadata "
# Tool yang menampilkan remediasi walau verdict hanya INFO
REMED_ON_INFO=" amass fierce subfinder assetfinder crtsh theharvester httpx "

# Deteksi httpx milik ProjectDiscovery (di Kali ada paket lain bernama httpx)
HTTPX_BIN=""
if command -v httpx-toolkit >/dev/null 2>&1; then
    HTTPX_BIN="httpx-toolkit"
elif command -v httpx >/dev/null 2>&1 && httpx -version 2>&1 | grep -qi projectdiscovery; then
    HTTPX_BIN="httpx"
fi

remediation_for() {
    case "$1" in
        wafw00f)       echo "Jika belum ada WAF, pertimbangkan pasang WAF (mis. ModSecurity/Cloudflare) di depan aplikasi sebagai lapisan filter tambahan." ;;
        whatweb)       echo "Sembunyikan banner/versi server dan framework (ServerTokens, X-Powered-By) agar fingerprinting lebih sulit." ;;
        whois)         echo "Aktifkan domain lock & auto-renew, pastikan kontak registrar valid, dan perpanjang domain jauh sebelum expired." ;;
        crtsh|subfinder|assetfinder|amass|fierce|theharvester) echo "Audit subdomain/email yang ditemukan: nonaktifkan subdomain tak terpakai (cegah subdomain takeover) dan batasi informasi kontak karyawan yang mudah dipanen publik." ;;
        dnsrecon)      echo "Pastikan zone transfer (AXFR) dinonaktifkan untuk pihak tak dikenal, dan record DNS tidak membocorkan infrastruktur internal." ;;
        gau|waybackurls) echo "Cek URL sensitif historis (backup, .env, .git, dump). Hapus file yang masih ada, blokir aksesnya di server, dan ganti kredensial bila pernah terekspos." ;;
        internetdb)    echo "Tutup port yang tidak perlu dan patch service yang terindeks rentan; verifikasi versi aslinya karena InternetDB menebak dari banner." ;;
        trufflehog)    echo "Revoke & rotasi secret yang bocor SEGERA, bersihkan histori git, lalu aktifkan secret scanning/push protection di GitHub." ;;
        hibp)          echo "Paksa reset password akun terdampak, aktifkan MFA, dan edukasi pengguna agar tidak memakai ulang password." ;;
        metadata)      echo "Bersihkan metadata dokumen sebelum dipublikasikan (mis. exiftool -all= atau fitur Inspect Document di Office)." ;;
        httpx)         echo "Inventarisasi host hidup; matikan host/subdomain yang tak terpakai dan pastikan semuanya ikut patching & monitoring." ;;
        nmap)          echo "Tutup port yang tidak diperlukan, batasi service administratif (SSH/RDP/DB) hanya dari IP tepercaya, dan update versi service usang." ;;
        sslscan)       echo "Nonaktifkan protokol/cipher lemah (SSLv3, TLS 1.0/1.1, RC4/export), aktifkan HSTS, dan perbarui sertifikat bila mendekati expired." ;;
        nikto)         echo "Perbaiki header keamanan (X-Frame-Options, CSP, X-Content-Type-Options), hapus file/direktori default yang terekspos, dan update web server." ;;
        nuclei)        echo "Prioritaskan patch CVE severity critical/high; pastikan file config & panel admin yang terdeteksi tidak publik." ;;
        wapiti)        echo "Terapkan input validation & output encoding untuk cegah XSS/SQLi; gunakan prepared statement di query database." ;;
        wpscan)        echo "Update WordPress core, tema, dan plugin; hapus yang tak terpakai; batasi wp-admin dan nonaktifkan XML-RPC bila tak dibutuhkan." ;;
        zap)           echo "Tinjau tiap alert ZAP; umumnya terkait header keamanan, cookie flag (HttpOnly/Secure), dan validasi input pada form." ;;
        *)             echo "Tinjau manual hasil scan untuk menentukan langkah remediasi yang sesuai." ;;
    esac
}

# ---------------------------------------------------------------------------
# Fungsi tool yang butuh lebih dari satu perintah (dijalankan lewat run_section)
# ---------------------------------------------------------------------------
resolve_ip() { getent ahostsv4 "$1" 2>/dev/null | awk 'NR==1{print $1}'; }

tool_asn() {
    local ip
    ip=$(resolve_ip "$HOST")
    [ -n "$ip" ] || { echo "Tidak bisa resolve IP untuk $HOST"; return 1; }
    echo "IP: $ip"
    whois -h whois.cymru.com " -v $ip"
}

tool_crtsh() {
    local out="" try
    for try in 1 2 3; do
        out=$(curl -fsS --max-time 60 "https://crt.sh/?q=%25.${OSINT_DOMAIN}&output=json" 2>&1) && break
        out=""; sleep 3
    done
    [ -n "$out" ] || { echo "crt.sh tidak merespon (sering overload, coba lagi nanti)"; return 1; }
    printf '%s' "$out" | jq -r '.[].name_value' | sed 's/^\*\.//' | sort -u
}

tool_internetdb() {
    local ip body
    ip=$(resolve_ip "$HOST")
    [ -n "$ip" ] || { echo "Tidak bisa resolve IP untuk $HOST"; return 1; }
    body=$(curl -sS --max-time 20 "https://internetdb.shodan.io/${ip}") || return 1
    echo "IP: $ip"
    if ! printf '%s' "$body" | jq -e '.ports' >/dev/null 2>&1; then
        echo "Tidak ada data InternetDB untuk IP ini."
        return 0
    fi
    echo "Ports: $(printf '%s' "$body" | jq -r '.ports | join(",")')"
    echo "Hostnames: $(printf '%s' "$body" | jq -r '.hostnames | join(", ")')"
    echo "Tags: $(printf '%s' "$body" | jq -r '.tags | join(", ")')"
    echo "Vulns: $(printf '%s' "$body" | jq -r '.vulns | join(", ")')"
}

tool_trufflehog() {
    local args=(github --org="$GITHUB_ORG" --json --no-update)
    [ -n "$GITHUB_TOKEN" ] && args+=(--token="$GITHUB_TOKEN")
    # Hanya metadata temuan yang ditulis ke log — isi secret (field Raw) TIDAK disimpan.
    trufflehog "${args[@]}" 2>/dev/null | jq -c '{Detector:.DetectorName, Verified:.Verified, Repo:(.SourceMetadata.Data.Github.repository // ""), File:(.SourceMetadata.Data.Github.file // ""), Link:(.SourceMetadata.Data.Github.link // "")}'
}

tool_hibp() {
    local body code
    body=$(mktemp -p "$WORKDIR")
    code=$(curl -sS --max-time 30 -o "$body" -w '%{http_code}' \
        -H "hibp-api-key: ${HIBP_API_KEY}" -H "user-agent: premanterminal" \
        "https://haveibeenpwned.com/api/v3/breacheddomain/${OSINT_DOMAIN}") || return 1
    # Alamat email TIDAK dicetak/disimpan — hanya jumlah dan nama breach.
    case "$code" in
        200) echo "Akun_terdampak: $(jq 'length' "$body")"
             echo "Breach: $(jq -r '[.[][]] | unique | join(", ")' "$body")" ;;
        404) echo "Akun_terdampak: 0"; echo "Tidak ada akun domain ini di data breach HIBP." ;;
        401) echo "API key HIBP ditolak (HTTP 401)."; return 1 ;;
        403) echo "Domain belum terverifikasi pada akun HIBP Anda (HTTP 403)."; return 1 ;;
        429) echo "Rate limit HIBP (HTTP 429), coba lagi nanti."; return 1 ;;
        *)   echo "HTTP $code dari HIBP."; return 1 ;;
    esac
}

tool_metadata() {
    local dl="$WORKDIR/docs" urls u f n=0
    mkdir -p "$dl"
    # Hanya dokumen dari domain target (menghindari mengunduh dari pihak ketiga)
    urls=$(sort -u "$URLS_RAW" \
        | grep -Ei "^https?://([^/]*\.)?${DOMAIN_RE}(:[0-9]+)?/" \
        | grep -Ei '\.(pdf|docx?|xlsx?|pptx?|odt|ods)(\?|$)' | head -n 20)
    [ -n "$urls" ] || { echo "Dokumen_diperiksa: 0"; echo "Tidak ada URL dokumen publik di arsip."; return 0; }
    while IFS= read -r u; do
        f="$dl/doc_$((n + 1))"
        curl -fsSL --max-time 30 --max-filesize 20000000 -o "$f" "$u" 2>/dev/null || continue
        n=$((n + 1))
        echo "## $u"
        exiftool -S -Author -Creator -Producer -Software -LastModifiedBy -Company "$f" 2>/dev/null
    done <<< "$urls"
    echo "Dokumen_diperiksa: $n"
}

tool_httpx() {
    "$HTTPX_BIN" -l "$SUBS_FILE" -silent -status-code -title -tech-detect -no-color -timeout 10 -threads 25
}

# Gabungkan semua subdomain (dari tiap sumber) + host utama -> SUBS_FILE
merge_subdomains() {
    { echo "$OSINT_DOMAIN"; [ "$IS_IP" -eq 0 ] && [ "$HOST" != "$OSINT_DOMAIN" ] && echo "$HOST"; cat "$SUBS_RAW"; } \
        | tr 'A-Z' 'a-z' | grep -E '^[a-z0-9._-]+$' | sort -u > "$SUBS_FILE"
}

# ---------------------------------------------------------------------------
# Syarat tool: tool terinstall + prasyarat lain. Mengembalikan alasan SKIP (kosong = bisa jalan)
# ---------------------------------------------------------------------------
missing_reason() {
    local key="$1" b missing=""
    if [ "$key" = "httpx" ]; then
        [ -n "$HTTPX_BIN" ] || { echo "httpx (ProjectDiscovery) tidak terinstall"; return; }
    else
        for b in ${NEEDS[$key]}; do
            command -v "$b" >/dev/null 2>&1 || missing="$missing $b"
        done
        [ -z "$missing" ] || { echo "tidak terinstall:${missing}"; return; }
    fi
    if [ "$IS_IP" -eq 1 ] && [[ "$DOMAIN_ONLY" == *" $key "* ]]; then
        echo "target berupa IP, tool ini butuh domain"; return
    fi
    case "$key" in
        trufflehog) [ -n "$GITHUB_ORG" ] || echo "butuh --github-org <org>" ;;
        hibp)       [ -n "$HIBP_API_KEY" ] || echo "butuh HIBP_API_KEY di $CONFIG_FILE" ;;
        metadata)   [ -s "$URLS_RAW" ] || echo "butuh hasil --gau/--waybackurls terlebih dulu" ;;
    esac
}

# ---------------------------------------------------------------------------
# Verdict: level numerik -> label/ikon/warna
#   -2 SKIP | -1 ERROR | 0 OK | 1 INFO | 2 LOW | 3 MEDIUM | 4 HIGH | 5 CRITICAL
# ---------------------------------------------------------------------------
level_style() {
    case "$1" in
        -2) TAG="SKIP";     ICON="–"; COL="$GRY" ;;
        -1) TAG="ERROR";    ICON="✖"; COL="$RED" ;;
         0) TAG="OK";       ICON="✔"; COL="$GRN" ;;
         1) TAG="INFO";     ICON="ℹ"; COL="$CYN" ;;
         2) TAG="LOW";      ICON="●"; COL="$BLU" ;;
         3) TAG="MEDIUM";   ICON="▲"; COL="$YEL" ;;
         4) TAG="HIGH";     ICON="▲"; COL="$ORG" ;;
         *) TAG="CRITICAL"; ICON="‼"; COL="$CRIT" ;;
    esac
}

print_result() {   # level label detail secs
    level_style "$1"
    printf '  %s%s%s %-50s %s%-8s%s %s[%02d:%02d]%s %s\n' \
        "$COL" "$ICON" "$RST" "${2:0:50}" "$COL" "$TAG" "$RST" \
        "$GRY" "$(($4 / 60))" "$(($4 % 60))" "$RST" "$3"
}

# ---------------------------------------------------------------------------
# Spinner (hanya tampil di terminal interaktif)
# ---------------------------------------------------------------------------
SPINNER_CHARS='⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏'

start_spinner() {
    [ -t 1 ] || return 0
    local label="${1:0:50}" start_ts
    start_ts=$(date +%s)
    printf '\033[?25l'
    {
        local i=0 len=${#SPINNER_CHARS} elapsed
        while true; do
            elapsed=$(( $(date +%s) - start_ts ))
            printf "\r  %s%s%s %-50s %s%-8s%s %s[%02d:%02d]%s " \
                "$CYN" "${SPINNER_CHARS:$((i % len)):1}" "$RST" "$label" \
                "$GRY" "jalan..." "$RST" "$GRY" "$((elapsed / 60))" "$((elapsed % 60))" "$RST"
            i=$((i + 1))
            sleep 0.15
        done
    } &
    SPINNER_PID=$!
    disown "$SPINNER_PID" 2>/dev/null || true
}

stop_spinner() {
    if [ -n "$SPINNER_PID" ]; then
        kill "$SPINNER_PID" >/dev/null 2>&1
        wait "$SPINNER_PID" 2>/dev/null
        SPINNER_PID=""
        printf '\r\033[K\033[?25h'
    fi
}

cleanup() {
    stop_spinner
    [ -t 1 ] && printf '\033[?25h'
    rm -rf "$WORKDIR"
}
trap cleanup EXIT
trap 'echo; echo "${YEL}Dibatalkan oleh pengguna.${RST}"; exit 130' INT TERM

# ---------------------------------------------------------------------------
# Analisis hasil per tool -> V_LEVEL, V_DETAIL, V_COUNT
# ---------------------------------------------------------------------------
cnt() { local n; n=$(grep -Eic -- "$1" "$2" 2>/dev/null); echo "${n:-0}"; }

days_until() {   # $1 = string tanggal -> sisa hari (negatif = sudah lewat)
    local ts
    ts=$(date -d "$1" +%s 2>/dev/null) || return 1
    echo $(( (ts - $(date +%s)) / 86400 ))
}

extract_subs() { grep -Eoi "([a-z0-9_-]+\.)+${DOMAIN_RE}" "$1" 2>/dev/null | tr 'A-Z' 'a-z' | sort -u; }

analyze_subdomain_tool() {   # file
    local list total before after
    list=$(extract_subs "$1")
    if [ -z "$list" ]; then total=0; else total=$(printf '%s\n' "$list" | wc -l); fi
    before=$(sort -u "$SUBS_RAW" | wc -l)
    [ -n "$list" ] && printf '%s\n' "$list" >> "$SUBS_RAW"
    after=$(sort -u "$SUBS_RAW" | wc -l)
    V_COUNT=$total
    if [ "$total" -gt 0 ]; then
        V_LEVEL=1; V_DETAIL="$total subdomain ($((after - before)) baru)"
    else
        V_LEVEL=0; V_DETAIL="tidak ada subdomain ditemukan"
    fi
}

analyze() {
    local key="$1" f="$2" c h m l i n p t d
    V_LEVEL=0; V_DETAIL=""; V_COUNT=0
    case "$key" in
        wafw00f)
            if grep -qi 'is behind' "$f"; then
                n=$(grep -im1 'is behind' "$f" | sed -E 's/.*is behind[[:space:]]+//; s/[[:space:]]+WAF\.?[[:space:]]*$//; s/[[:space:]]*$//')
                V_LEVEL=0; V_COUNT=1; V_DETAIL="WAF terdeteksi: ${n:0:45}"
            elif grep -qi 'no waf detected' "$f"; then
                V_LEVEL=1; V_DETAIL="tidak ada WAF terdeteksi"
            else
                V_LEVEL=1; V_DETAIL="hasil tidak konklusif"
            fi ;;
        whatweb)
            n=$(grep -Ec '^\[ .+ \]$' "$f"); V_COUNT=$n
            d=$(grep -m1 '^Summary' "$f" | sed -E 's/^Summary[[:space:]]*:[[:space:]]*//' | cut -c1-60)
            V_LEVEL=1; V_DETAIL="$n teknologi${d:+ — $d}" ;;
        whois)
            d=$(grep -iE '^[[:space:]]*(Registrar|Sponsoring Registrar):' "$f" | head -n1 | sed -E 's/^[^:]*:[[:space:]]*//' | cut -c1-40)
            t=$(grep -iE 'Registry Expiry Date|Expiration Date|Expiry date|paid-till' "$f" | head -n1 | sed -E 's/^[^:]*:[[:space:]]*//')
            V_LEVEL=1; V_DETAIL="registrar: ${d:-?}"
            if [ -n "$t" ] && n=$(days_until "$t"); then
                if [ "$n" -lt 0 ]; then V_LEVEL=4; V_DETAIL="domain SUDAH expired (${t:0:10})"
                elif [ "$n" -lt 30 ]; then V_LEVEL=3; V_DETAIL="domain expired $n hari lagi (${t:0:10})"
                else V_DETAIL="$V_DETAIL, expired ${t:0:10} ($n hari)"; fi
            fi ;;
        asn)
            d=$(grep -E '^[0-9]+[[:space:]]*\|' "$f" | head -n1 | awk -F'|' '{gsub(/^ +| +$/,"",$1); gsub(/^ +| +$/,"",$7); print "AS"$1" "$7}')
            V_LEVEL=1; V_DETAIL="${d:-data ASN tidak tersedia}" ;;
        crtsh|subfinder|assetfinder|amass|fierce)
            analyze_subdomain_tool "$f" ;;
        dnsrecon)
            analyze_subdomain_tool "$f"
            n=$(cnt '^\[\*\][[:space:]]+(A|AAAA|MX|NS|TXT|SOA|CNAME|SRV|PTR)[[:space:]]' "$f")
            if grep -qiE 'zone transfer (was )?successful|AXFR.*success' "$f"; then
                V_LEVEL=4; V_DETAIL="ZONE TRANSFER (AXFR) TERBUKA! seluruh record DNS bisa diunduh"
            else
                V_LEVEL=1; V_DETAIL="$n record DNS, zone transfer ditolak"; V_COUNT=$n
            fi ;;
        theharvester)
            analyze_subdomain_tool "$f"
            n=$(grep -Eoi '[a-z0-9._%+-]+@[a-z0-9.-]*'"$DOMAIN_RE" "$f" | sort -u | wc -l)
            if [ "$n" -gt 0 ]; then
                V_LEVEL=2; V_COUNT=$n; V_DETAIL="$n email publik terpanen, ${V_DETAIL}"
            fi ;;
        gau|waybackurls)
            grep -Eo 'https?://[^[:space:]"<>]+' "$f" | sort -u >> "$URLS_RAW"
            n=$(grep -Eoc 'https?://' "$f"); V_COUNT=$n
            p=$(grep -Eic '\.(env|sql|bak|old|backup|zip|tar|gz|7z|log|git|svn|swp|conf|config|ini|ya?ml|pem|key|p12|pfx|dump)(\?|$)|/(\.git|\.svn|\.env|backup|phpinfo|wp-config|adminer|phpmyadmin)' "$f")
            if [ "$p" -ge 10 ]; then V_LEVEL=3
            elif [ "$p" -gt 0 ]; then V_LEVEL=2
            else V_LEVEL=1; fi
            V_DETAIL="$n URL arsip"
            [ "$p" -gt 0 ] && V_DETAIL="$V_DETAIL, $p URL berpola sensitif (verifikasi manual)" ;;
        internetdb)
            d=$(grep -m1 '^Ports:' "$f" | sed 's/^Ports:[[:space:]]*//')
            n=$(grep -m1 '^Vulns:' "$f" | sed 's/^Vulns:[[:space:]]*//' | tr ',' '\n' | grep -c 'CVE-')
            V_COUNT=$n
            if [ "$n" -gt 0 ]; then
                V_LEVEL=4; V_DETAIL="$n CVE terindeks pada IP ini (verifikasi versi), port: ${d:-?}"
            elif [ -n "$d" ]; then
                V_LEVEL=1; V_DETAIL="port terindeks: $d"
            else
                V_LEVEL=0; V_DETAIL="tidak ada data eksposur terindeks"
            fi ;;
        trufflehog)
            n=$(grep -c '^{"Detector"' "$f")
            c=$(grep -c '"Verified":true' "$f"); V_COUNT=$n
            if [ "$c" -gt 0 ]; then V_LEVEL=5; V_DETAIL="$c secret TERVERIFIKASI aktif! ($n total temuan)"
            elif [ "$n" -gt 0 ]; then V_LEVEL=3; V_DETAIL="$n kandidat secret (belum terverifikasi)"
            else V_LEVEL=0; V_DETAIL="tidak ada secret terdeteksi"; fi ;;
        hibp)
            n=$(grep -m1 '^Akun_terdampak:' "$f" | grep -oE '[0-9]+')
            n=${n:-0}; V_COUNT=$n
            if [ "$n" -gt 0 ]; then V_LEVEL=4; V_DETAIL="$n akun domain muncul di data breach"
            else V_LEVEL=0; V_DETAIL="tidak ada akun domain di data breach"; fi ;;
        metadata)
            d=$(grep -m1 '^Dokumen_diperiksa:' "$f" | grep -oE '[0-9]+'); d=${d:-0}
            n=$(grep -E '^(Author|LastModifiedBy):' "$f" | sort -u | wc -l)
            p=$(grep -E '^(Producer|Software|Creator):' "$f" | sort -u | wc -l)
            V_COUNT=$n
            if [ "$n" -gt 0 ]; then V_LEVEL=2; V_DETAIL="$d dokumen: $n nama pengguna & $p software terekspos di metadata"
            else V_LEVEL=1; V_DETAIL="$d dokumen diperiksa, tidak ada nama pengguna"; fi ;;
        httpx)
            grep -Eo '^https?://[^[:space:]]+' "$f" | sort -u > "$ALIVE_FILE"
            n=$(wc -l < "$ALIVE_FILE"); t=$(wc -l < "$SUBS_FILE"); V_COUNT=$n
            V_LEVEL=1; V_DETAIL="$n dari $t host hidup" ;;
        nmap)
            n=$(grep -Ec '^[0-9]+/tcp[[:space:]]+open' "$f"); V_COUNT=$n
            p=$(awk -F/ '/^[0-9]+\/tcp[ \t]+open/{print $1}' "$f" | paste -sd, -)
            if grep -Eq '^(21|23|135|139|445|1433|1521|2049|3306|3389|5432|5900|6379|9200|11211|27017)/tcp[[:space:]]+open' "$f"; then
                V_LEVEL=4; V_DETAIL="$n port terbuka (${p:0:40}) — ada service sensitif (FTP/Telnet/DB/RDP/SMB) terekspos"
            elif [ "$n" -gt 0 ] && grep -E '^[0-9]+/tcp[[:space:]]+open' "$f" | grep -Evq '^(80|443)/'; then
                V_LEVEL=2; V_DETAIL="$n port terbuka (${p:0:40}) — selain 80/443, tinjau perlu tidaknya"
            elif [ "$n" -gt 0 ]; then
                V_LEVEL=1; V_DETAIL="$n port terbuka (${p:0:40})"
            elif grep -qi 'host seems down' "$f"; then
                V_LEVEL=1; V_DETAIL="host tidak merespon"
            else
                V_LEVEL=0; V_DETAIL="tidak ada port terbuka terdeteksi"
            fi ;;
        sslscan)
            V_LEVEL=0; V_DETAIL=""
            if grep -qE 'vulnerable to heartbleed' "$f" && grep 'vulnerable to heartbleed' "$f" | grep -qv 'not vulnerable'; then
                V_LEVEL=5; V_DETAIL="RENTAN HEARTBLEED"
            elif grep -qE '^(SSLv2|SSLv3)[[:space:]]+enabled' "$f"; then
                V_LEVEL=4; V_DETAIL="SSLv2/SSLv3 aktif"
            elif grep -qE '^(TLSv1\.0|TLSv1\.1)[[:space:]]+enabled' "$f"; then
                V_LEVEL=3; V_DETAIL="TLS 1.0/1.1 masih aktif"
            elif grep -E 'Accepted' "$f" | grep -qE 'RC4|NULL|EXP|DES-CBC|3DES|ADH|aNULL'; then
                V_LEVEL=3; V_DETAIL="cipher lemah diterima (RC4/3DES/NULL/EXPORT)"
            fi
            t=$(grep -m1 'Not valid after' "$f" | sed -E 's/.*after:[[:space:]]*//')
            if [ -n "$t" ] && n=$(days_until "$t"); then
                if [ "$n" -lt 0 ]; then V_LEVEL=4; V_DETAIL="${V_DETAIL:+$V_DETAIL; }sertifikat SUDAH expired"
                elif [ "$n" -lt 30 ]; then
                    [ "$V_LEVEL" -lt 3 ] && V_LEVEL=3
                    V_DETAIL="${V_DETAIL:+$V_DETAIL; }sertifikat expired $n hari lagi"
                elif [ "$V_LEVEL" -eq 0 ]; then V_DETAIL="TLS modern, sertifikat valid $n hari lagi"; fi
            fi
            [ -n "$V_DETAIL" ] || V_DETAIL="konfigurasi TLS baik"
            V_COUNT=$V_LEVEL ;;
        nuclei)
            c=$(grep -Ec '\[critical\]' "$f"); h=$(grep -Ec '\[high\]' "$f"); m=$(grep -Ec '\[medium\]' "$f")
            l=$(grep -Ec '\[low\]' "$f");      i=$(grep -Ec '\[info\]' "$f")
            CRIT_COUNT=$((CRIT_COUNT + c)); HIGH_COUNT=$((HIGH_COUNT + h)); MED_COUNT=$((MED_COUNT + m))
            LOW_COUNT=$((LOW_COUNT + l));   INFO_COUNT=$((INFO_COUNT + i))
            V_COUNT=$((c + h + m + l + i))
            if   [ "$c" -gt 0 ]; then V_LEVEL=5
            elif [ "$h" -gt 0 ]; then V_LEVEL=4
            elif [ "$m" -gt 0 ]; then V_LEVEL=3
            elif [ "$l" -gt 0 ]; then V_LEVEL=2
            elif [ "$i" -gt 0 ]; then V_LEVEL=1
            else V_LEVEL=0; fi
            if [ "$V_COUNT" -eq 0 ]; then V_DETAIL="tidak ada temuan"
            else V_DETAIL="C:$c H:$h M:$m L:$l I:$i"; fi ;;
        nikto)
            n=$(grep -E '^\+ ' "$f" | grep -Evc '^\+ (Target|Start Time|End Time|[0-9]+ host|[0-9]+ requests|Server:|SSL Info|Subject|Ciphers|Issuer|No CGI|Scan terminated|Platform)')
            V_COUNT=$n
            if   [ "$n" -eq 0 ]; then V_LEVEL=0; V_DETAIL="tidak ada temuan"
            elif [ "$n" -ge 15 ] || grep -q 'CVE-' "$f"; then V_LEVEL=3; V_DETAIL="$n temuan (heuristik)"
            else V_LEVEL=2; V_DETAIL="$n temuan (heuristik)"; fi ;;
        wpscan)
            if grep -qiE 'does not seem to be running WordPress|not seem to be running WordPress' "$f"; then
                V_LEVEL=1; V_DETAIL="bukan situs WordPress"
            else
                n=$(grep -Ec '\[!\] Title:' "$f"); p=$(grep -Ec '\[!\]' "$f"); V_COUNT=$n
                if   [ "$n" -gt 0 ]; then V_LEVEL=4; V_DETAIL="$n kerentanan terdeteksi"
                elif [ "$p" -gt 0 ]; then V_LEVEL=3; V_DETAIL="$p peringatan (versi usang/konfigurasi)"
                else V_LEVEL=0; V_DETAIL="tidak ada temuan"; fi
                grep -qi 'No WPScan API Token' "$f" && V_DETAIL="$V_DETAIL (tanpa API token: data kerentanan terbatas)"
            fi ;;
        wapiti)
            n=$(cnt 'vulnerability' "$f")
            [ -f "$WAPITI_REPORT" ] && n=$((n + $(cnt 'vulnerability' "$WAPITI_REPORT")))
            V_COUNT=$n
            if [ "$n" -gt 0 ]; then V_LEVEL=3; V_DETAIL="$n indikasi kerentanan (verifikasi manual)"
            else V_LEVEL=0; V_DETAIL="tidak ada temuan"; fi ;;
        zap)
            h=$(grep -oE 'FAIL-NEW: [0-9]+' "$f" | tail -n1 | grep -oE '[0-9]+')
            m=$(grep -oE 'WARN-NEW: [0-9]+' "$f" | tail -n1 | grep -oE '[0-9]+')
            if [ -z "$h" ] && [ -z "$m" ]; then
                V_LEVEL=-1; V_DETAIL="ringkasan ZAP tidak ditemukan (cek log / Docker / izin)"
            else
                h=${h:-0}; m=${m:-0}; V_COUNT=$((h + m))
                if   [ "$h" -gt 0 ]; then V_LEVEL=4; V_DETAIL="FAIL:$h WARN:$m"
                elif [ "$m" -gt 0 ]; then V_LEVEL=3; V_DETAIL="WARN:$m"
                else V_LEVEL=0; V_DETAIL="semua rule lulus"; fi
            fi ;;
        *)
            V_COUNT=$(wc -l < "$f"); V_LEVEL=1; V_DETAIL="$V_COUNT baris output" ;;
    esac
}

# ---------------------------------------------------------------------------
# Jalankan satu tool: log, spinner, analisis, cetak verdict berwarna
# ---------------------------------------------------------------------------
run_section() {
    local key="$1" title="$2" reason tmp clean rc t0 dt label
    shift 2
    CUR_IDX=$((CUR_IDX + 1))
    label=$(printf '[%02d/%02d] %s' "$CUR_IDX" "$TOTAL_SELECTED" "$title")

    {
        echo ""
        echo "=================================================================="
        echo "[$(date '+%Y-%m-%d %H:%M:%S')] $title"
        echo "Command: $*"
        echo "=================================================================="
    } >> "$LOGFILE"

    reason=$(missing_reason "$key")
    if [ -n "$reason" ]; then
        echo "[SKIP] $reason" >> "$LOGFILE"
        TOOL_LEVEL[$key]=-2; TOOL_DETAIL[$key]="$reason"; TOOL_COUNT[$key]=0; TOOL_TIME[$key]=0
        print_result -2 "$label" "$reason" 0
        return 0
    fi

    tmp=$(mktemp -p "$WORKDIR"); clean="${tmp}.clean"
    t0=$(date +%s)
    start_spinner "$label"
    "$@" > "$tmp" 2>&1
    rc=$?
    stop_spinner
    dt=$(( $(date +%s) - t0 ))

    # Buang kode warna ANSI sebelum dianalisis
    sed -E 's/\x1b\[[0-9;?]*[a-zA-Z]//g' "$tmp" | tr -d '\r' > "$clean"

    analyze "$key" "$clean"

    if [ "$rc" -ne 0 ]; then
        if [[ "$TOLERANT" == *" $key "* ]] && [ -s "$clean" ]; then
            :   # exit non-nol wajar untuk tool ini bila ada output
        else
            V_LEVEL=-1
            V_DETAIL="exit $rc: $(grep -v '^[[:space:]]*$' "$clean" | tail -n1 | cut -c1-70)"
        fi
    fi

    # Log: untuk output raksasa (gau/wayback) simpan 500 baris pertama saja
    case "$key" in
        gau|waybackurls)
            head -n 500 "$tmp" >> "$LOGFILE"
            echo "... (dipotong: total $(wc -l < "$tmp") baris, 500 pertama disimpan)" >> "$LOGFILE" ;;
        *) cat "$tmp" >> "$LOGFILE" ;;
    esac
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] Selesai: $title  =>  verdict level $V_LEVEL — $V_DETAIL" >> "$LOGFILE"

    TOOL_LEVEL[$key]=$V_LEVEL; TOOL_DETAIL[$key]="$V_DETAIL"; TOOL_COUNT[$key]=$V_COUNT; TOOL_TIME[$key]=$dt
    print_result "$V_LEVEL" "$label" "$V_DETAIL" "$dt"
    rm -f "$tmp" "$clean"
}

# ---------------------------------------------------------------------------
# Banner, konfirmasi scope, preflight
# ---------------------------------------------------------------------------
print_banner() {
    echo "${RED}  ╔═╗╦═╗╔═╗╔╦╗╔═╗╔╗╔ ${YEL}╔╦╗╔═╗╦═╗╔╦╗╦╔╗╔╔═╗╦  ${RST}"
    echo "${RED}  ╠═╝╠╦╝║╣ ║║║╠═╣║║║ ${YEL} ║ ║╣ ╠╦╝║║║║║║║╠═╣║  ${RST}"
    echo "${RED}  ╩  ╩╚═╚═╝╩ ╩╩ ╩╝╚╝ ${YEL} ╩ ╚═╝╩╚═╩ ╩╩╝╚╝╩ ╩╩═╝${RST}  ${GRY}v${VERSION}${RST}"
    echo "${GRY}  Multi-tool web vulnerability scanner & OSINT orchestrator${RST}"
    echo ""
    echo "  Legenda: ${GRN}✔ OK${RST}  ${CYN}ℹ INFO${RST}  ${BLU}● LOW${RST}  ${YEL}▲ MEDIUM${RST}  ${ORG}▲ HIGH${RST}  ${CRIT}‼ CRITICAL${RST}  ${GRY}– SKIP${RST}  ${RED}✖ ERROR${RST}"
    echo ""
}

confirm_scope() {
    echo "${YEL}⚠  Pastikan Anda berwenang menguji: ${WHT}${DOMAIN}${YEL} (OSINT domain: ${WHT}${OSINT_DOMAIN}${YEL})${RST}"
    [ "$ASSUME_YES" -eq 1 ] && return 0
    if [ ! -t 0 ]; then
        echo "${RED}Mode non-interaktif terdeteksi: tambahkan --yes untuk mengonfirmasi bahwa Anda berwenang.${RST}"
        exit 1
    fi
    local ans
    read -r -p "   Ketik 'ya' untuk melanjutkan: " ans
    case "$ans" in
        ya|YA|Ya|y|Y|yes|YES) echo "" ;;
        *) echo "Dibatalkan."; exit 1 ;;
    esac
}

confirm_expand() {   # tampilkan daftar host hidup, minta konfirmasi scope
    local total
    total=$(wc -l < "$ALIVE_FILE")
    echo ""
    echo "${YEL}⚠  --expand: Nuclei akan memindai ${WHT}${total}${YEL} host hasil OSINT (bukan hanya target utama).${RST}"
    echo "${GRY}   Pastikan SEMUA host berikut ada dalam scope izin Anda (hindari CDN/SaaS pihak ketiga):${RST}"
    head -n 40 "$ALIVE_FILE" | sed 's/^/     - /'
    [ "$total" -gt 40 ] && echo "     ... dan $((total - 40)) lagi (lihat $ALIVE_FILE)"
    [ "$ASSUME_YES" -eq 1 ] && return 0
    [ -t 0 ] || return 1
    local ans
    read -r -p "   Lanjut scan semua host di atas? (ya/tidak): " ans
    case "$ans" in ya|YA|Ya|y|Y|yes|YES) return 0 ;; *) return 1 ;; esac
}

print_banner
confirm_scope

mkdir -p "$REPORT_DIR"

# Preflight: beri tahu tool terpilih yang akan di-skip (metadata & hibp dicek saat jalan)
PRE_SKIP=""
for key in "${ORDER[@]}"; do
    [ "${RUN[$key]}" -eq 1 ] || continue
    [ "$key" = "metadata" ] && continue
    r=$(missing_reason "$key")
    [ -n "$r" ] && PRE_SKIP="${PRE_SKIP}     ${GRY}– ${key}: ${r}${RST}"$'\n'
done

echo "  Target  : ${WHT}${TARGET_URL}${RST}"
echo "  Folder  : ${REPORT_DIR}"
echo "  Log     : ${LOGFILE}"
echo "  Tool    : ${TOTAL_SELECTED} dipilih"
if [ -n "$PRE_SKIP" ]; then
    echo "  ${YEL}Akan di-SKIP (syarat belum terpenuhi):${RST}"
    printf '%s' "$PRE_SKIP"
fi
echo ""

# Header file log
{
    echo "=================================================================="
    echo " LAPORAN SCAN (premanterminal v${VERSION})"
    echo " Target    : $TARGET_URL"
    echo " Domain    : $DOMAIN  (OSINT: $OSINT_DOMAIN)"
    echo " Mulai     : $(date '+%Y-%m-%d %H:%M:%S')"
    echo " Operator  : $(whoami)@$(hostname)"
    echo " Folder    : $REPORT_DIR"
    echo "=================================================================="
} > "$LOGFILE"

# ---------------------------------------------------------------------------
# Eksekusi sesuai urutan: recon -> OSINT pasif -> probe -> infra -> web app
# ---------------------------------------------------------------------------
launch() {
    local key="$1" T="${TITLES[$1]}"
    case "$key" in
        wafw00f)      run_section "$key" "$T" wafw00f "$TARGET_URL" ;;
        whatweb)      run_section "$key" "$T" whatweb -v "$TARGET_URL" ;;
        whois)        run_section "$key" "$T" whois "$OSINT_DOMAIN" ;;
        asn)          run_section "$key" "$T" tool_asn ;;
        crtsh)        run_section "$key" "$T" tool_crtsh ;;
        subfinder)    run_section "$key" "$T" subfinder -silent -d "$OSINT_DOMAIN" ;;
        assetfinder)  run_section "$key" "$T" assetfinder --subs-only "$OSINT_DOMAIN" ;;
        amass)        run_section "$key" "$T" amass enum -passive -d "$OSINT_DOMAIN" ;;
        dnsrecon)     run_section "$key" "$T" dnsrecon -d "$OSINT_DOMAIN" ;;
        fierce)       run_section "$key" "$T" fierce --domain "$OSINT_DOMAIN" ;;
        theharvester) run_section "$key" "$T" theHarvester -d "$OSINT_DOMAIN" -b all ;;
        gau)          run_section "$key" "$T" gau "$OSINT_DOMAIN" ;;
        waybackurls)  run_section "$key" "$T" waybackurls "$OSINT_DOMAIN" ;;
        internetdb)   run_section "$key" "$T" tool_internetdb ;;
        trufflehog)   run_section "$key" "$T" tool_trufflehog ;;
        hibp)         run_section "$key" "$T" tool_hibp ;;
        metadata)     run_section "$key" "$T" tool_metadata ;;
        httpx)        merge_subdomains; run_section "$key" "$T" tool_httpx ;;
        nmap)         run_section "$key" "$T" nmap -sV -Pn "$HOST" ;;
        sslscan)      run_section "$key" "$T" sslscan "$DOMAIN" ;;
        nuclei)
            local tmpl=(-t cves/ -t exposures/ -t misconfiguration/ -t vulnerabilities/)
            if [ "$EXPAND" -eq 1 ] && [ -s "$ALIVE_FILE" ] && confirm_expand; then
                run_section "$key" "$T (semua host hidup)" nuclei -nc -l "$ALIVE_FILE" "${tmpl[@]}"
            else
                [ "$EXPAND" -eq 1 ] && echo "${GRY}   (expand dibatalkan/tidak ada host hidup — hanya target utama)${RST}"
                run_section "$key" "$T" nuclei -nc -u "$TARGET_URL" "${tmpl[@]}"
            fi ;;
        nikto)        run_section "$key" "$T" nikto -h "$TARGET_URL" ;;
        wpscan)
            local wargs=(--url "$TARGET_URL" --no-banner)
            [ -n "$WPSCAN_API_TOKEN" ] && wargs+=(--api-token "$WPSCAN_API_TOKEN")
            run_section "$key" "$T" wpscan "${wargs[@]}" ;;
        wapiti)       run_section "$key" "$T" wapiti -u "$TARGET_URL" -f txt -o "$WAPITI_REPORT" ;;
        zap)          run_section "$key" "$T" zap-baseline.py -t "$TARGET_URL" ;;
    esac
}

SCAN_START=$(date +%s)
for key in "${ORDER[@]}"; do
    [ "${RUN[$key]}" -eq 1 ] && launch "$key"
done
SCAN_SECS=$(( $(date +%s) - SCAN_START ))

merge_subdomains
SUBS_TOTAL=$(wc -l < "$SUBS_FILE")
[ -s "$SUBS_RAW" ] || rm -f "$SUBS_FILE"
[ -s "$ALIVE_FILE" ] || rm -f "$ALIVE_FILE"

# ---------------------------------------------------------------------------
# Statistik verdict
# ---------------------------------------------------------------------------
declare -A STAT=([-2]=0 [-1]=0 [0]=0 [1]=0 [2]=0 [3]=0 [4]=0 [5]=0)
MAX_LEVEL=0
for key in "${ORDER[@]}"; do
    [ "${RUN[$key]}" -eq 1 ] || continue
    lv="${TOOL_LEVEL[$key]:--2}"
    STAT[$lv]=$(( ${STAT[$lv]} + 1 ))
    [ "$lv" -gt "$MAX_LEVEL" ] && MAX_LEVEL=$lv
done

# ---------------------------------------------------------------------------
# Executive summary (file teks polos)
# ---------------------------------------------------------------------------
verdict_label() { level_style "$1"; echo "$TAG"; }

{
    echo "=================================================================="
    echo " EXECUTIVE SUMMARY (premanterminal v${VERSION})"
    echo "=================================================================="
    echo " Target    : $TARGET_URL"
    echo " Domain OSINT : $OSINT_DOMAIN"
    echo " Tanggal   : $(date '+%Y-%m-%d %H:%M:%S')   (durasi ${SCAN_SECS} detik)"
    echo " Folder    : $REPORT_DIR"
    echo ""
    echo "------------------------------------------------------------------"
    echo " VERDICT PER TOOL (heuristik — kecuali Nuclei; wajib verifikasi manual)"
    echo "------------------------------------------------------------------"
    for key in "${ORDER[@]}"; do
        [ "${RUN[$key]}" -eq 1 ] || continue
        lv="${TOOL_LEVEL[$key]:--2}"
        printf " %-13s : %-8s : %s\n" "$key" "$(verdict_label "$lv")" "${TOOL_DETAIL[$key]:-}"
    done
    echo ""
    echo "------------------------------------------------------------------"
    echo " RINGKASAN SEVERITY (dari Nuclei, klasifikasi template resmi)"
    echo "------------------------------------------------------------------"
    printf " %-12s: %d\n" "Critical" "$CRIT_COUNT"
    printf " %-12s: %d\n" "High" "$HIGH_COUNT"
    printf " %-12s: %d\n" "Medium" "$MED_COUNT"
    printf " %-12s: %d\n" "Low" "$LOW_COUNT"
    printf " %-12s: %d\n" "Info" "$INFO_COUNT"
    echo ""
    if [ "$SUBS_TOTAL" -gt 0 ] && [ -s "$SUBS_RAW" ]; then
        echo "------------------------------------------------------------------"
        echo " OSINT: $SUBS_TOTAL subdomain unik (termasuk host utama) -> $(basename "$SUBS_FILE")"
        [ -s "$ALIVE_FILE" ] && echo "        $(wc -l < "$ALIVE_FILE") host hidup -> $(basename "$ALIVE_FILE")"
        echo "------------------------------------------------------------------"
        echo ""
    fi
    echo "------------------------------------------------------------------"
    echo " REKOMENDASI REMEDIASI RINGKAS PER KATEGORI"
    echo "------------------------------------------------------------------"
    ANY_REMED=0
    for key in "${ORDER[@]}"; do
        [ "${RUN[$key]}" -eq 1 ] || continue
        lv="${TOOL_LEVEL[$key]:--2}"
        if [ "$lv" -ge 2 ] || { [ "$lv" -ge 1 ] && [[ "$REMED_ON_INFO" == *" $key "* ]] && [ "${TOOL_COUNT[$key]:-0}" -gt 0 ]; }; then
            echo " [$key] $(remediation_for "$key")"
            ANY_REMED=1
        fi
    done
    [ "$ANY_REMED" -eq 1 ] || echo " (tidak ada temuan yang butuh remediasi dari tool yang dijalankan)"
    echo ""
    echo "------------------------------------------------------------------"
    echo " CATATAN"
    echo "------------------------------------------------------------------"
    echo " - Verdict selain Nuclei bersifat heuristik berbasis pola output tool;"
    echo "   false positive/negative mungkin terjadi. Validasi manual setiap temuan"
    echo "   (mis. lewat Burp Repeater) sebelum dianggap kerentanan nyata."
    echo " - Hasil OSINT pasif (arsip URL, InternetDB, CT log) bisa sudah usang."
    echo " - Log HIBP/trufflehog tidak menyimpan alamat email maupun isi secret."
    echo " - Scan ini tidak mencakup pengujian authenticated dan business logic"
    echo "   flaw (IDOR, broken access control, dll) — butuh pengujian manual."
    echo " - Detail lengkap tiap tool ada di file log: $(basename "$LOGFILE")"
    echo "=================================================================="
} > "$SUMMARY_FILE"

{
    echo ""
    echo "=================================================================="
    echo " Scan selesai pada: $(date '+%Y-%m-%d %H:%M:%S')"
    echo "=================================================================="
} >> "$LOGFILE"

# ---------------------------------------------------------------------------
# Rekap berwarna di terminal
# ---------------------------------------------------------------------------
echo ""
echo "${WHT}══════════════════════════ RINGKASAN HASIL ══════════════════════════${RST}"
printf '  %s✔ OK %d%s   %sℹ INFO %d%s   %s● LOW %d%s   %s▲ MEDIUM %d%s   %s▲ HIGH %d%s   %s‼ CRITICAL %d%s   %s– SKIP %d%s   %s✖ ERROR %d%s\n' \
    "$GRN" "${STAT[0]}" "$RST" "$CYN" "${STAT[1]}" "$RST" "$BLU" "${STAT[2]}" "$RST" \
    "$YEL" "${STAT[3]}" "$RST" "$ORG" "${STAT[4]}" "$RST" "$CRIT" "${STAT[5]}" "$RST" \
    "$GRY" "${STAT[-2]}" "$RST" "$RED" "${STAT[-1]}" "$RST"
echo ""

if [ "$MAX_LEVEL" -ge 2 ]; then
    echo "  ${WHT}Temuan utama (urut dari paling serius):${RST}"
    for lv in 5 4 3 2; do
        for key in "${ORDER[@]}"; do
            [ "${RUN[$key]}" -eq 1 ] || continue
            [ "${TOOL_LEVEL[$key]:--2}" -eq "$lv" ] || continue
            level_style "$lv"
            printf '   %s%s %-8s%s %-40s %s\n' "$COL" "$ICON" "$TAG" "$RST" "${TITLES[$key]:0:40}" "${TOOL_DETAIL[$key]}"
        done
    done
    echo ""
else
    echo "  ${GRN}Tidak ada temuan LOW ke atas dari tool yang dijalankan.${RST}"
    echo ""
fi

if [ "${TOOL_LEVEL[nuclei]:--2}" -ge 0 ]; then
    printf '  Nuclei : %sCritical %d%s  %sHigh %d%s  %sMedium %d%s  %sLow %d%s  %sInfo %d%s\n' \
        "$CRIT" "$CRIT_COUNT" "$RST" "$ORG" "$HIGH_COUNT" "$RST" "$YEL" "$MED_COUNT" "$RST" \
        "$BLU" "$LOW_COUNT" "$RST" "$CYN" "$INFO_COUNT" "$RST"
fi
if [ -s "$SUBS_RAW" ]; then
    echo "  OSINT  : ${WHT}${SUBS_TOTAL}${RST} subdomain unik$( [ -s "$ALIVE_FILE" ] && echo ", ${WHT}$(wc -l < "$ALIVE_FILE")${RST} host hidup" )"
fi
echo "  Durasi : $((SCAN_SECS / 60)) menit $((SCAN_SECS % 60)) detik"
echo ""
echo "  ${WHT}Log detail        :${RST} $LOGFILE"
echo "  ${WHT}Executive summary :${RST} $SUMMARY_FILE"
[ -f "$SUBS_FILE" ] && echo "  ${WHT}Daftar subdomain  :${RST} $SUBS_FILE"
[ -f "$ALIVE_FILE" ] && echo "  ${WHT}Host hidup        :${RST} $ALIVE_FILE"
echo ""
