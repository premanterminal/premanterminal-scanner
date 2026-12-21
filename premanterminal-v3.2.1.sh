#!/bin/bash

set -uo pipefail

VERSION="3.2.1"
TARGET=""
OSINT_DOMAIN=""
GITHUB_ORG=""
GITLEAKS_SRC=""
FFUF_WORDLIST=""
AUTH_COOKIE=""
AUTH_HEADER=""
JOBS=1
EXPAND=0
ASSUME_YES=0
USE_COLOR=1
INIT_CONFIG=0
MAKE_HTML=1
MAKE_PDF=1
LIST_TOOLS=0
CONFIG_FILE="${PREMAN_CONFIG:-$HOME/.premanterminal.conf}"
HIBP_API_KEY="${HIBP_API_KEY:-}"
GITHUB_TOKEN="${GITHUB_TOKEN:-}"
WPSCAN_API_TOKEN="${WPSCAN_API_TOKEN:-}"
SHODAN_API_KEY="${SHODAN_API_KEY:-}"

ORDER=(wafw00f whatweb whois asn crtsh subfinder assetfinder amass dnsrecon fierce theharvester spiderfoot gau waybackurls internetdb shodan trufflehog gitleaks hibp metadata httpx nmap sslscan nuclei nikto ffuf gobuster wpscan wapiti zap)
OSINT_GROUP=(whois asn crtsh subfinder assetfinder amass gau waybackurls internetdb theharvester spiderfoot)

declare -A RUN
for k in "${ORDER[@]}"; do RUN[$k]=0; done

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
premanterminal-v3.2.1.sh — Orkestrasi scanning + OSINT modular untuk pentest situs sendiri

PERINGATAN:
  Jalankan HANYA terhadap target yang memang milik Anda, atau yang
  Anda punya izin tertulis untuk mengujinya. Scanning tanpa izin
  terhadap sistem orang lain melanggar hukum.

PEMAKAIAN:
  ./premanterminal-v3.2.1.sh -u <url-atau-domain> [opsi scan...]
  ./premanterminal-v3.2.1.sh --list
  ./premanterminal-v3.2.1.sh -h | --help

OPSI WAJIB:
  -u, --url <target>      URL atau domain target, mis. https://contoh.com

OPSI TAMBAHAN:
  -d, --domain <apex>     Domain induk untuk OSINT (default: host dari -u).
                          Pakai ini kalau -u berupa www.contoh.com tapi
                          OSINT sebaiknya ke contoh.com
  --github-org <org>      Nama organisasi GitHub (untuk --trufflehog)
  --repo <path>           Path repo Git lokal untuk --gitleaks (default: .)
  --wordlist <file>       Path wordlist kustom (untuk --ffuf / --gobuster)
  --cookie <cookie>       Cookie sesi untuk authenticated scan (mis. "sid=abc")
  --auth-header <hdr>     Header autentikasi tambahan (mis. "Authorization: Bearer ...")
  --parallel              Jalankan fase OSINT secara paralel (4 worker)
  -j, --jobs <n>          Jumlah worker paralel untuk fase OSINT (default: 1)
  --expand                Nuclei juga memindai semua subdomain HIDUP hasil
                          OSINT (otomatis mengaktifkan --httpx; akan minta
                          konfirmasi scope dulu)
  -y, --yes               Lewati konfirmasi (untuk mode non-interaktif/cron)
  --config <file>         File konfigurasi API key (default ~/.premanterminal.conf)
  --init-config           Buat template file konfigurasi (chmod 600) lalu keluar
  --no-color              Matikan warna
  --list                  Cek tool yang sudah/belum terinstall di OS ini lalu keluar
                          (tidak butuh -u; menampilkan juga cara pemasangannya)
  --no-html               Jangan buat laporan HTML (gaya k6)
  --no-pdf                Jangan buat laporan PDF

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
  --spiderfoot            Framework OSINT lengkap (spiderfoot)

OPSI SCAN — OSINT (butuh kredensial / kontak ke DNS target):
  --dnsrecon              Enumerasi DNS (record, zone transfer)
  --fierce                Enumerasi DNS/subdomain tambahan
  --trufflehog            Cari secret bocor di repo GitHub organisasi
                          (butuh --github-org; GITHUB_TOKEN disarankan)
  --gitleaks              Cari secret bocor di repo Git lokal (--repo)
  --shodan                Subdomain & eksposur terindeks via Shodan API
                          (butuh SHODAN_API_KEY; memakai query credit)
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
  --ffuf                  Directory & file brute-force (ffuf)
  --gobuster              Directory & file brute-force (gobuster)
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
  ./premanterminal-v3.2.1.sh -u https://contoh.com --osint
  ./premanterminal-v3.2.1.sh -u https://www.contoh.com -d contoh.com --osint --httpx
  ./premanterminal-v3.2.1.sh -u https://contoh.com --osint --expand --nuclei
  ./premanterminal-v3.2.1.sh -u https://contoh.com --nmap --sslscan --nikto
  ./premanterminal-v3.2.1.sh -u https://contoh.com --trufflehog --github-org contohorg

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

KONTROL SAAT SCAN BERJALAN:
  Ctrl+C          lewati tool yang sedang berjalan, lanjut ke tool berikutnya
                  (output parsial yang sudah ada tetap disimpan; ditandai SKIP)
  Ctrl+C 2x       (dalam 2 detik) batalkan seluruh scan dan keluar

OUTPUT:
  Folder per bulan ("YYYY-MM-NamaBulan"), berisi:
    <domain>_scan_<ts>.txt        log detail tiap tool
    <domain>_summary_<ts>.txt     executive summary + verdict + remediasi
    <domain>_subdomains_<ts>.txt  gabungan subdomain dari semua sumber (jika ada)
    <domain>_alive_<ts>.txt       host hidup hasil httpx (jika ada)
    <domain>_report_<ts>.html     laporan HTML gaya k6 + saran case berat
    <domain>_report_<ts>.pdf      laporan PDF (Chromium/WeasyPrint/wkhtmltopdf,
                                  fallback PDF teks bila tidak ada renderer)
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
        --repo)          [ $# -ge 2 ] || die_usage "$1 butuh nilai"; GITLEAKS_SRC="$2"; shift 2 ;;
        --wordlist)      [ $# -ge 2 ] || die_usage "$1 butuh nilai"; FFUF_WORDLIST="$2"; shift 2 ;;
        --cookie)        [ $# -ge 2 ] || die_usage "$1 butuh nilai"; AUTH_COOKIE="$2"; shift 2 ;;
        --auth-header)   [ $# -ge 2 ] || die_usage "$1 butuh nilai"; AUTH_HEADER="$2"; shift 2 ;;
        --parallel)      JOBS=4; shift ;;
        -j|--jobs)       [ $# -ge 2 ] || die_usage "$1 butuh nilai"; [[ "$2" =~ ^[1-9][0-9]*$ ]] || die_usage "$1 harus angka >= 1"; JOBS="$2"; shift 2 ;;
        --config)        [ $# -ge 2 ] || die_usage "$1 butuh nilai"; CONFIG_FILE="$2"; shift 2 ;;
        --init-config)   INIT_CONFIG=1; shift ;;
        --expand)        EXPAND=1; shift ;;
        -y|--yes)        ASSUME_YES=1; shift ;;
        --no-color)      USE_COLOR=0; setup_colors; shift ;;
        --list)          LIST_TOOLS=1; shift ;;
        --no-html)       MAKE_HTML=0; shift ;;
        --no-pdf)        MAKE_PDF=0; shift ;;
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

init_config() {
    if [ -e "$CONFIG_FILE" ]; then
        echo "File sudah ada: $CONFIG_FILE (tidak ditimpa)"
        exit 1
    fi
    ( umask 077
      cat > "$CONFIG_FILE" << 'CONF_EOF'
HIBP_API_KEY=
GITHUB_TOKEN=
WPSCAN_API_TOKEN=
SHODAN_API_KEY=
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
    for k in HIBP_API_KEY GITHUB_TOKEN WPSCAN_API_TOKEN SHODAN_API_KEY; do
        v=$(grep -E "^[[:space:]]*${k}=" "$CONFIG_FILE" | tail -n1 | cut -d= -f2- \
            | sed -E "s/^[[:space:]]*[\"']?//; s/[\"']?[[:space:]]*\$//")
        [ -n "$v" ] && printf -v "$k" '%s' "$v"
    done
    return 0
}

[ "$INIT_CONFIG" -eq 1 ] && init_config

[ "$LIST_TOOLS" -eq 1 ] || [ -n "$TARGET" ] || die_usage "target URL/domain wajib diisi dengan -u / --url"

if [ "$EXPAND" -eq 1 ]; then RUN[httpx]=1; fi

TOTAL_SELECTED=0
for k in "${ORDER[@]}"; do TOTAL_SELECTED=$((TOTAL_SELECTED + RUN[$k])); done
[ "$LIST_TOOLS" -eq 1 ] || [ "$TOTAL_SELECTED" -gt 0 ] || die_usage "pilih minimal satu jenis scan (mis. --osint atau --all)"

load_config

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

MONTH_NUM=$(date +"%m")
YEAR_NUM=$(date +"%Y")
BULAN_ID=("Januari" "Februari" "Maret" "April" "Mei" "Juni" "Juli" "Agustus" "September" "Oktober" "November" "Desember")
MONTH_NAME="${BULAN_ID[$((10#$MONTH_NUM - 1))]}"
REPORT_DIR="${YEAR_NUM}-${MONTH_NUM}-${MONTH_NAME}"

TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
LOGFILE="${REPORT_DIR}/${FNAME}_scan_${TIMESTAMP}.txt"
SUMMARY_FILE="${REPORT_DIR}/${FNAME}_summary_${TIMESTAMP}.txt"
SUBS_FILE="${REPORT_DIR}/${FNAME}_subdomains_${TIMESTAMP}.txt"
ALIVE_FILE="${REPORT_DIR}/${FNAME}_alive_${TIMESTAMP}.txt"
HTML_FILE="${REPORT_DIR}/${FNAME}_report_${TIMESTAMP}.html"
PDF_FILE="${REPORT_DIR}/${FNAME}_report_${TIMESTAMP}.pdf"
WAPITI_REPORT="${REPORT_DIR}/wapiti_${FNAME}_${TIMESTAMP}.txt"

WORKDIR=$(mktemp -d)
SUBS_RAW="$WORKDIR/subs_raw.txt";  : > "$SUBS_RAW"
URLS_RAW="$WORKDIR/urls_raw.txt";  : > "$URLS_RAW"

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
    [spiderfoot]="OSINT Framework (spiderfoot)"
    [gau]="URL Historis (gau)"
    [waybackurls]="URL Arsip Wayback (waybackurls)"
    [internetdb]="Eksposur Internet (Shodan InternetDB)"
    [shodan]="Subdomain & Eksposur (Shodan API)"
    [trufflehog]="Secret Bocor GitHub Org (trufflehog)"
    [gitleaks]="Secret Bocor Repo Git (gitleaks)"
    [hibp]="Kebocoran Kredensial (HIBP)"
    [metadata]="Metadata Dokumen Publik (exiftool)"
    [httpx]="Probe Host Hidup (httpx)"
    [nmap]="Port & Service Scan (nmap)"
    [sslscan]="Konfigurasi SSL/TLS (sslscan)"
    [nuclei]="Nuclei (CVE + Exposure)"
    [nikto]="Misconfiguration Web Server (nikto)"
    [ffuf]="Directory Brute-Force (ffuf)"
    [gobuster]="Directory Brute-Force (gobuster)"
    [wpscan]="WordPress Scan (wpscan)"
    [wapiti]="Web Vuln Scan (wapiti)"
    [zap]="ZAP Baseline Scan"
)

declare -A NEEDS=(
    [wafw00f]="wafw00f" [whatweb]="whatweb" [whois]="whois" [asn]="whois getent"
    [crtsh]="curl jq" [subfinder]="subfinder" [assetfinder]="assetfinder" [amass]="amass"
    [dnsrecon]="dnsrecon" [fierce]="fierce" [theharvester]="theHarvester" [spiderfoot]="spiderfoot"
    [gau]="gau" [waybackurls]="waybackurls" [internetdb]="curl jq getent" [shodan]="curl jq"
    [trufflehog]="trufflehog jq" [gitleaks]="gitleaks jq" [hibp]="curl jq" [metadata]="curl exiftool"
    [nmap]="nmap" [sslscan]="sslscan" [nuclei]="nuclei" [nikto]="nikto"
    [ffuf]="ffuf" [gobuster]="gobuster" [wpscan]="wpscan" [wapiti]="wapiti" [zap]="zap-baseline.py"
)

TOLERANT=" nikto wpscan wapiti zap whois "
DOMAIN_ONLY=" crtsh subfinder assetfinder amass dnsrecon fierce theharvester gau waybackurls shodan hibp metadata "
REMED_ON_INFO=" amass fierce subfinder assetfinder crtsh theharvester httpx "

HTTPX_BIN=""
if command -v httpx-toolkit >/dev/null 2>&1; then
    HTTPX_BIN="httpx-toolkit"
elif command -v httpx >/dev/null 2>&1 && httpx -version 2>&1 | grep -qi projectdiscovery; then
    HTTPX_BIN="httpx"
fi

install_hint_for() {
    case "$1" in
        subfinder)   echo "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest" ;;
        assetfinder) echo "go install -v github.com/tomnomnom/assetfinder@latest" ;;
        gau)         echo "go install -v github.com/lc/gau/v2/cmd/gau@latest" ;;
        waybackurls) echo "go install -v github.com/tomnomnom/waybackurls@latest" ;;
        httpx)       echo "sudo apt install httpx-toolkit  (atau: go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest)" ;;
        nuclei)      echo "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest" ;;
        trufflehog)  echo "ikuti panduan resmi: https://github.com/trufflesecurity/trufflehog" ;;
        wafw00f)     echo "sudo apt install wafw00f" ;;
        whatweb)     echo "sudo apt install whatweb" ;;
        whois|asn)   echo "sudo apt install whois" ;;
        crtsh|internetdb|shodan|hibp) echo "sudo apt install curl jq" ;;
        amass)       echo "sudo apt install amass" ;;
        dnsrecon)    echo "sudo apt install dnsrecon" ;;
        fierce)      echo "sudo apt install fierce" ;;
        theharvester) echo "sudo apt install theharvester" ;;
        spiderfoot)  echo "sudo apt install spiderfoot  (atau: pipx install spiderfoot)" ;;
        gitleaks)    echo "sudo apt install gitleaks  (atau: go install github.com/gitleaks/gitleaks/v8@latest)" ;;
        ffuf)        echo "sudo apt install ffuf  (atau: go install -v github.com/ffuf/ffuf/v2@latest)" ;;
        gobuster)    echo "sudo apt install gobuster  (atau: go install github.com/OJ/gobuster/v3@latest)" ;;
        metadata)    echo "sudo apt install curl libimage-exiftool-perl" ;;
        nmap)        echo "sudo apt install nmap" ;;
        sslscan)     echo "sudo apt install sslscan" ;;
        nikto)       echo "sudo apt install nikto" ;;
        wpscan)      echo "sudo apt install wpscan" ;;
        wapiti)      echo "sudo apt install wapiti" ;;
        zap)         echo "sudo apt install zaproxy" ;;
        *)           echo "-" ;;
    esac
}

key_state() { [ -n "$1" ] && echo "terisi" || echo "kosong"; }

extra_req_for() {
    case "$1" in
        shodan)     echo "SHODAN_API_KEY $(key_state "$SHODAN_API_KEY")" ;;
        hibp)       echo "HIBP_API_KEY $(key_state "$HIBP_API_KEY")" ;;
        trufflehog) echo "butuh --github-org; GITHUB_TOKEN $(key_state "$GITHUB_TOKEN") (disarankan)" ;;
        gitleaks)   echo "scan repo lokal (--repo <path>, default: .)" ;;
        ffuf|gobuster) echo "butuh wordlist (--wordlist atau /usr/share/wordlists/...)" ;;
        wpscan)     echo "WPSCAN_API_TOKEN $(key_state "$WPSCAN_API_TOKEN") (opsional)" ;;
        metadata)   echo "butuh hasil --gau/--waybackurls" ;;
        *)          echo "" ;;
    esac
}

list_tools() {
    local key b missing extra n_ok=0 n_bad=0 total=0 bin found cfg_state
    echo ""
    echo "${WHT}Pemeriksaan tool premanterminal v${VERSION}${RST}"
    echo "${GRY}OS: $(. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-$ID}" || uname -s)  |  PATH dicek lewat 'command -v'${RST}"
    echo ""
    printf '  %-3s %-16s %-26s %s\n' "" "OPSI" "BINARY" "SYARAT TAMBAHAN"
    for key in "${ORDER[@]}"; do
        total=$((total + 1)); missing=""
        if [ "$key" = "httpx" ]; then
            [ -n "$HTTPX_BIN" ] || missing="httpx (ProjectDiscovery)"
            b="${HTTPX_BIN:-httpx-toolkit}"
        else
            b="${NEEDS[$key]}"
            for bin in $b; do
                command -v "$bin" >/dev/null 2>&1 || missing="$missing $bin"
            done
        fi
        extra=$(extra_req_for "$key")
        if [ -z "$missing" ]; then
            n_ok=$((n_ok + 1))
            printf '  %s✔%s   %-16s %-26s %s%s%s\n' "$GRN" "$RST" "--$key" "${b:0:26}" "$GRY" "$extra" "$RST"
        else
            n_bad=$((n_bad + 1))
            printf '  %s✖%s   %-16s %s%-26s%s %s%s%s\n' "$RED" "$RST" "--$key" "$RED" "${missing# }" "$RST" "$GRY" "$extra" "$RST"
            printf '      %scara pasang: %s%s\n' "$GRY" "$(install_hint_for "$key")" "$RST"
        fi
    done
    echo ""
    echo "${WHT}Pendukung laporan dan sistem${RST}"
    for bin in curl jq getent iconv timeout; do
        if command -v "$bin" >/dev/null 2>&1; then printf '  %s✔%s   %s\n' "$GRN" "$RST" "$bin"
        else printf '  %s✖%s   %s %s(dibutuhkan fitur tertentu)%s\n' "$RED" "$RST" "$bin" "$GRY" "$RST"; fi
    done
    found=""
    for bin in chromium chromium-browser google-chrome google-chrome-stable chrome weasyprint wkhtmltopdf; do
        command -v "$bin" >/dev/null 2>&1 && found="$found $bin"
    done
    if [ -n "$found" ]; then
        printf '  %s✔%s   renderer PDF:%s\n' "$GRN" "$RST" "$found"
    else
        printf '  %s–%s   renderer PDF: tidak ada (laporan PDF memakai fallback teks sederhana; pasang chromium atau weasyprint untuk tampilan penuh)\n' "$YEL" "$RST"
    fi
    if [ -f "$CONFIG_FILE" ]; then cfg_state="ada"; else cfg_state="belum ada, buat dengan --init-config"; fi
    echo "  File config API key: $CONFIG_FILE ($cfg_state)"
    echo ""
    echo "  ${WHT}${n_ok}${RST} dari ${total} opsi siap dipakai, ${WHT}${n_bad}${RST} belum lengkap (otomatis di-SKIP saat scan)."
    echo ""
    rm -rf "$WORKDIR"
    exit 0
}

[ "$LIST_TOOLS" -eq 1 ] && list_tools

remediation_for() {
    case "$1" in
        wafw00f)       echo "Jika belum ada WAF, pertimbangkan pasang WAF (mis. ModSecurity/Cloudflare) di depan aplikasi sebagai lapisan filter tambahan." ;;
        whatweb)       echo "Sembunyikan banner/versi server dan framework (ServerTokens, X-Powered-By) agar fingerprinting lebih sulit." ;;
        whois)         echo "Aktifkan domain lock & auto-renew, pastikan kontak registrar valid, dan perpanjang domain jauh sebelum expired." ;;
        crtsh|subfinder|assetfinder|amass|fierce|theharvester) echo "Audit subdomain/email yang ditemukan: nonaktifkan subdomain tak terpakai (cegah subdomain takeover) dan batasi informasi kontak karyawan yang mudah dipanen publik." ;;
        dnsrecon)      echo "Pastikan zone transfer (AXFR) dinonaktifkan untuk pihak tak dikenal, dan record DNS tidak membocorkan infrastruktur internal." ;;
        gau|waybackurls) echo "Cek URL sensitif historis (backup, .env, .git, dump). Hapus file yang masih ada, blokir aksesnya di server, dan ganti kredensial bila pernah terekspos." ;;
        internetdb)    echo "Tutup port yang tidak perlu dan patch service yang terindeks rentan; verifikasi versi aslinya karena InternetDB menebak dari banner." ;;
        shodan)        echo "Tutup service yang tidak perlu terekspos ke internet, patch versi yang terindeks rentan (verifikasi dulu karena data Shodan berasal dari banner dan bisa usang), dan batasi akses administratif lewat VPN atau allowlist IP." ;;
        trufflehog|gitleaks) echo "Revoke & rotasi secret yang bocor SEGERA, bersihkan histori git, lalu aktifkan secret scanning/push protection di GitHub." ;;
        spiderfoot)    echo "Tinjau entitas & subdomain yang ditemukan SpiderFoot; nonaktifkan aset tak terpakai dan batasi eksposur informasi publik." ;;
        ffuf|gobuster) echo "Hapus atau batasi akses ke path sensitif (.env, .git, backup, panel admin) dan matikan directory listing." ;;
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

shodan_call() {
    local out="$1" path="$2" extra="${3:-}" url
    url="https://api.shodan.io/${path}?key=${SHODAN_API_KEY}"
    [ -n "$extra" ] && url="${url}&${extra}"
    printf 'url = "%s"\n' "$url" | curl -sS --max-time 30 -K - -o "$out" -w '%{http_code}'
}

tool_shodan() {
    local body code ok=0
    [[ "$OSINT_DOMAIN" =~ ^[a-z0-9.-]+$ ]] || { echo "Domain tidak valid untuk query Shodan."; return 1; }
    [[ "$SHODAN_API_KEY" =~ ^[A-Za-z0-9]+$ ]] || { echo "Format SHODAN_API_KEY tidak valid."; return 1; }
    body=$(mktemp -p "$WORKDIR")

    code=$(shodan_call "$body" "api-info") || { echo "Gagal menghubungi Shodan API."; return 1; }
    case "$code" in
        200) echo "Plan: $(jq -r '.plan // "?"' "$body")"
             echo "Query_credits: $(jq -r '.query_credits // "?"' "$body")" ;;
        401) echo "API key Shodan ditolak (HTTP 401)."; return 1 ;;
        429) echo "Rate limit Shodan (HTTP 429), coba lagi nanti."; return 1 ;;
        *)   echo "HTTP $code dari Shodan api-info."; return 1 ;;
    esac

    sleep 1
    code=$(shodan_call "$body" "dns/domain/${OSINT_DOMAIN}") || code="000"
    case "$code" in
        200) jq -r --arg d "$OSINT_DOMAIN" '.subdomains[]? | select(length > 0) | "Subdomain: \(.).\($d)"' "$body"
             ok=1 ;;
        402|403) echo "DNS API Shodan tidak tersedia pada plan/kredit ini (HTTP $code)." ;;
        429) echo "Rate limit Shodan pada DNS API (HTTP 429)." ;;
        *)   echo "DNS API Shodan gagal (HTTP $code)." ;;
    esac

    sleep 1
    code=$(shodan_call "$body" "shodan/host/search" "query=hostname:${OSINT_DOMAIN}") || code="000"
    case "$code" in
        200) jq -r '.matches[]? | "Host: \(.ip_str):\(.port)/\(.transport // "tcp") \(.product // "-") \(.version // "") \((.hostnames // []) | join(","))"' "$body"
             echo "Host_terindeks: $(jq -r '[.matches[]?.ip_str] | unique | length' "$body")"
             echo "Port_terbuka: $(jq -r '[.matches[]?.port] | unique | sort | join(",")' "$body")"
             jq -r '[.matches[]? | (.vulns // {}) | if type == "object" then keys[] else .[] end] | unique | .[] | "Vuln: \(.)"' "$body"
             echo "Vuln_CVE: $(jq -r '[.matches[]? | (.vulns // {}) | if type == "object" then keys[] else .[] end] | unique | length' "$body")"
             ok=1 ;;
        402|403) echo "Pencarian Shodan tidak tersedia pada plan/kredit ini (HTTP $code)." ;;
        429) echo "Rate limit Shodan pada pencarian (HTTP 429)." ;;
        *)   echo "Pencarian Shodan gagal (HTTP $code)." ;;
    esac

    [ "$ok" -eq 1 ] || { echo "Tidak ada endpoint Shodan yang bisa dipakai pada plan ini."; return 1; }
}

tool_trufflehog() {
    local args=(github --org="$GITHUB_ORG" --json --no-update)
    [ -n "$GITHUB_TOKEN" ] && args+=(--token="$GITHUB_TOKEN")
    trufflehog "${args[@]}" 2>/dev/null | jq -c '{Detector:.DetectorName, Verified:.Verified, Repo:(.SourceMetadata.Data.Github.repository // ""), File:(.SourceMetadata.Data.Github.file // ""), Link:(.SourceMetadata.Data.Github.link // "")}'
}

tool_hibp() {
    local body code
    body=$(mktemp -p "$WORKDIR")
    code=$(curl -sS --max-time 30 -o "$body" -w '%{http_code}' \
        -H "hibp-api-key: ${HIBP_API_KEY}" -H "user-agent: premanterminal" \
        "https://haveibeenpwned.com/api/v3/breacheddomain/${OSINT_DOMAIN}") || return 1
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
    local hargs=(-l "$SUBS_FILE" -silent -status-code -title -tech-detect -no-color -timeout 10 -threads 25)
    [ -n "$AUTH_COOKIE" ] && hargs+=(-H "Cookie: $AUTH_COOKIE")
    [ -n "$AUTH_HEADER" ] && hargs+=(-H "$AUTH_HEADER")
    "$HTTPX_BIN" "${hargs[@]}"
}

resolve_wordlist() {
    local cand
    if [ -n "$FFUF_WORDLIST" ]; then
        [ -f "$FFUF_WORDLIST" ] && { echo "$FFUF_WORDLIST"; return 0; }
        return 1
    fi
    for cand in \
        /usr/share/wordlists/dirb/common.txt \
        /usr/share/seclists/Discovery/Web-Content/common.txt \
        /usr/share/wordlists/dirbuster/directory-list-2.3-small.txt; do
        [ -f "$cand" ] && { echo "$cand"; return 0; }
    done
    return 1
}

tool_ffuf() {
    local wl args
    wl=$(resolve_wordlist) || { echo "Wordlist tidak ditemukan."; return 1; }
    args=(-u "${TARGET_URL%/}/FUZZ" -w "$wl" -mc 200,204,301,302,307,401,403 -t 40 -s -noninteractive)
    [ -n "$AUTH_COOKIE" ] && args+=(-H "Cookie: $AUTH_COOKIE")
    [ -n "$AUTH_HEADER" ] && args+=(-H "$AUTH_HEADER")
    ffuf "${args[@]}"
}

tool_gobuster() {
    local wl args
    wl=$(resolve_wordlist) || { echo "Wordlist tidak ditemukan."; return 1; }
    args=(dir -u "$TARGET_URL" -w "$wl" -q -n --no-error)
    [ -n "$AUTH_COOKIE" ] && args+=(-c "$AUTH_COOKIE")
    [ -n "$AUTH_HEADER" ] && args+=(-H "$AUTH_HEADER")
    gobuster "${args[@]}"
}

tool_gitleaks() {
    local src="${GITLEAKS_SRC:-.}" out
    out=$(mktemp -p "$WORKDIR")
    gitleaks detect --source "$src" --no-banner --report-format json --report-path "$out" >/dev/null 2>&1
    local rc=$?
    if [ -s "$out" ]; then
        jq -c '.[] | {RuleID:.RuleID, File:.File, StartLine:.StartLine}' "$out"
    fi
    rm -f "$out"
    [ "$rc" -eq 0 ] || [ "$rc" -eq 1 ]
}

merge_subdomains() {
    { echo "$OSINT_DOMAIN"; [ "$IS_IP" -eq 0 ] && [ "$HOST" != "$OSINT_DOMAIN" ] && echo "$HOST"; cat "$SUBS_RAW"; } \
        | tr 'A-Z' 'a-z' | grep -E '^[a-z0-9._-]+$' | sort -u > "$SUBS_FILE"
}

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
        shodan)     [ -n "$SHODAN_API_KEY" ] || echo "butuh SHODAN_API_KEY di $CONFIG_FILE" ;;
        hibp)       [ -n "$HIBP_API_KEY" ] || echo "butuh HIBP_API_KEY di $CONFIG_FILE" ;;
        metadata)   [ -s "$URLS_RAW" ] || echo "butuh hasil --gau/--waybackurls terlebih dulu" ;;
        ffuf|gobuster) resolve_wordlist >/dev/null || echo "wordlist tidak ditemukan (pakai --wordlist <file>)" ;;
        gitleaks)
            local gsrc="${GITLEAKS_SRC:-.}"
            [ -d "$gsrc" ] || { echo "path repo tidak ditemukan: $gsrc"; return; }
            [ -n "$GITLEAKS_SRC" ] || git -C "$gsrc" rev-parse --is-inside-work-tree >/dev/null 2>&1 || echo "butuh --repo <path> (atau jalankan di folder git)" ;;
    esac
}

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

print_result() {
    level_style "$1"
    printf '  %s%s%s %-50s %s%-8s%s %s[%02d:%02d]%s %s\n' \
        "$COL" "$ICON" "$RST" "${2:0:50}" "$COL" "$TAG" "$RST" \
        "$GRY" "$(($4 / 60))" "$(($4 % 60))" "$RST" "$3"
}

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

CUR_PID=""      # PID (= PGID) tool yang sedang berjalan
SKIP_CUR=0      # 1 jika tool saat ini dilewati lewat Ctrl+C
LAST_INT=0      # waktu Ctrl+C terakhir (untuk deteksi Ctrl+C 2x)

kill_tool_group() {
    local sig="$1"
    [ -n "$CUR_PID" ] && kill "-$sig" -- "-$CUR_PID" >/dev/null 2>&1
    return 0
}

cleanup() {
    stop_spinner
    kill_tool_group KILL
    [ -t 1 ] && printf '\033[?25h'
    rm -rf "$WORKDIR"
}

# Ctrl+C: kalau ada tool berjalan -> lewati tool itu saja.
# Ctrl+C 2x dalam 2 detik (atau saat tidak ada tool berjalan) -> batalkan semua.
on_interrupt() {
    local now pid
    now=$(date +%s)
    if [ -z "$CUR_PID" ]; then
        stop_spinner
        echo; echo "${YEL}Dibatalkan oleh pengguna.${RST}"
        exit 130
    fi
    if [ "$LAST_INT" -gt 0 ] && [ $((now - LAST_INT)) -le 2 ]; then
        stop_spinner
        kill_tool_group KILL
        echo; echo "${YEL}Dibatalkan oleh pengguna (Ctrl+C 2x).${RST}"
        exit 130
    fi
    LAST_INT=$now
    SKIP_CUR=1
    pid="$CUR_PID"
    stop_spinner
    echo "${YEL}  » Ctrl+C: melewati tool ini, lanjut ke berikutnya (tekan lagi dalam 2 dtk untuk batalkan semua)${RST}"
    kill -TERM -- "-$pid" >/dev/null 2>&1
    # eskalasi ke KILL bila tool tidak mau berhenti
    ( sleep 3; kill -KILL -- "-$pid" >/dev/null 2>&1 ) >/dev/null 2>&1 &
    disown 2>/dev/null || true
}

on_terminate() {
    stop_spinner
    kill_tool_group KILL
    echo; echo "${YEL}Dibatalkan oleh pengguna.${RST}"
    exit 130
}

trap cleanup EXIT
trap on_interrupt INT
trap on_terminate TERM

cnt() { local n; n=$(grep -Eic -- "$1" "$2" 2>/dev/null); echo "${n:-0}"; }

days_until() {
    local ts
    ts=$(date -d "$1" +%s 2>/dev/null) || return 1
    echo $(( (ts - $(date +%s)) / 86400 ))
}

extract_subs() { grep -Eoi "([a-z0-9_-]+\.)+${DOMAIN_RE}" "$1" 2>/dev/null | tr 'A-Z' 'a-z' | sort -u; }

analyze_subdomain_tool() {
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
        theharvester|spiderfoot)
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
        shodan)
            analyze_subdomain_tool "$f"
            c=$V_COUNT; t="$V_DETAIL"
            h=$(grep -m1 '^Host_terindeks:' "$f" | grep -oE '[0-9]+'); h=${h:-0}
            n=$(grep -m1 '^Vuln_CVE:' "$f" | grep -oE '[0-9]+'); n=${n:-0}
            d=$(grep -m1 '^Port_terbuka:' "$f" | sed 's/^Port_terbuka:[[:space:]]*//')
            V_COUNT=$((h + c))
            V_DETAIL="$h host terindeks, $t"
            if [ "$n" -gt 0 ]; then
                V_LEVEL=4; V_DETAIL="$n CVE terindeks (verifikasi versi), $V_DETAIL"
            elif printf ',%s,' "$d" | grep -Eq ',(21|23|135|139|445|1433|1521|2049|3306|3389|5432|5900|6379|9200|11211|27017),'; then
                V_LEVEL=3; V_DETAIL="service sensitif terindeks (port ${d:0:30}), $V_DETAIL"
            elif [ "$h" -gt 0 ] || [ "$c" -gt 0 ]; then
                V_LEVEL=1
            else
                V_LEVEL=0; V_DETAIL="tidak ada data Shodan untuk domain ini"
            fi ;;
        trufflehog)
            n=$(grep -c '^{"Detector"' "$f")
            c=$(grep -c '"Verified":true' "$f"); V_COUNT=$n
            if [ "$c" -gt 0 ]; then V_LEVEL=5; V_DETAIL="$c secret TERVERIFIKASI aktif! ($n total temuan)"
            elif [ "$n" -gt 0 ]; then V_LEVEL=3; V_DETAIL="$n kandidat secret (belum terverifikasi)"
            else V_LEVEL=0; V_DETAIL="tidak ada secret terdeteksi"; fi ;;
        gitleaks)
            n=$(grep -c '^{"RuleID"' "$f"); V_COUNT=$n
            if [ "$n" -gt 0 ]; then V_LEVEL=5; V_DETAIL="$n secret terdeteksi di repo Git!"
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
        ffuf|gobuster)
            n=$(grep -c '[^[:space:]]' "$f")
            p=$(grep -Eic '(^|/)(\.env|\.git|wp-config|config\.php|phpinfo|admin|phpmyadmin|adminer|backup|dump|db\.sql)' "$f")
            V_COUNT=$n
            if [ "$n" -eq 0 ]; then
                V_LEVEL=0; V_DETAIL="tidak ada path ditemukan"
            elif grep -Eiq '(^|/)(\.env|\.git|wp-config|dump|db\.sql)' "$f"; then
                V_LEVEL=4; V_DETAIL="$n path ditemukan ($p sensitif, berpotensi eksposur file/config)"
            elif [ "$p" -gt 0 ]; then
                V_LEVEL=3; V_DETAIL="$n path ditemukan ($p sensitif, tinjau akses)"
            else
                V_LEVEL=2; V_DETAIL="$n path ditemukan"
            fi ;;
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

run_section() {
    local key="$1" title="$2" reason tmp clean rc t0 dt label cmd_display secret
    shift 2
    CUR_IDX=$((CUR_IDX + 1))
    label=$(printf '[%02d/%02d] %s' "$CUR_IDX" "$TOTAL_SELECTED" "$title")
    cmd_display="$*"
    for secret in "${WPSCAN_API_TOKEN:-}" "${GITHUB_TOKEN:-}" "${SHODAN_API_KEY:-}" "${HIBP_API_KEY:-}" "${AUTH_COOKIE:-}" "${AUTH_HEADER:-}"; do
        [ -n "$secret" ] && cmd_display="${cmd_display//$secret/***}"
    done

    {
        echo ""
        echo "=================================================================="
        echo "[$(date '+%Y-%m-%d %H:%M:%S')] $title"
        echo "Command: $cmd_display"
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
    SKIP_CUR=0
    start_spinner "$label"
    # job control sementara: tiap tool jadi process group sendiri sehingga
    # Ctrl+C dari terminal hanya diterima skrip ini, lalu kita matikan group tool itu.
    set -m
    "$@" > "$tmp" 2>&1 < /dev/null &
    CUR_PID=$!
    set +m
    while :; do
        { wait "$CUR_PID"; } 2>/dev/null
        rc=$?
        if [ "$rc" -gt 128 ] && kill -0 "$CUR_PID" 2>/dev/null; then continue; fi
        break
    done
    kill_tool_group KILL   # bersihkan sisa proses anak (jika ada)
    CUR_PID=""
    stop_spinner
    dt=$(( $(date +%s) - t0 ))

    sed -E 's/\x1b\[[0-9;?]*[a-zA-Z]//g' "$tmp" | tr -d '\r' > "$clean"
    grep -v '^[[:space:]]*$' "$clean" | head -n 40 | cut -c1-220 > "$WORKDIR/excerpt_${key}.txt"

    analyze "$key" "$clean"
    PARTIAL_DETAIL="$V_DETAIL"

    if [ "$rc" -ne 0 ]; then
        if [[ "$TOLERANT" == *" $key "* ]] && [ -s "$clean" ]; then
            :
        else
            V_LEVEL=-1
            V_DETAIL="exit $rc: $(grep -v '^[[:space:]]*$' "$clean" | tail -n1 | cut -c1-70)"
        fi
    fi

    if [ "$SKIP_CUR" -eq 1 ]; then
        V_DETAIL="dilewati (Ctrl+C); parsial: ${PARTIAL_DETAIL:0:40}"
        V_LEVEL=-2
        echo "[SKIP] dilewati oleh pengguna (Ctrl+C); output parsial di bawah" >> "$LOGFILE"
    fi
    SKIP_CUR=0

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

confirm_expand() {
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
echo "  Laporan : txt$([ "$MAKE_HTML" -eq 1 ] && echo " html")$([ "$MAKE_PDF" -eq 1 ] && echo " pdf")"
echo "  ${GRY}Ctrl+C = lewati tool yang sedang jalan  |  Ctrl+C 2x (2 dtk) = batalkan semua${RST}"
if [ -n "$PRE_SKIP" ]; then
    echo "  ${YEL}Akan di-SKIP (syarat belum terpenuhi):${RST}"
    printf '%s' "$PRE_SKIP"
fi
echo ""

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

launch() {
    local key="$1" T="${TITLES[$1]}"
    case "$key" in
        wafw00f)      run_section "$key" "$T" wafw00f "$TARGET_URL" ;;
        whatweb)
            local wwhat=(-v "$TARGET_URL")
            [ -n "$AUTH_COOKIE" ] && wwhat+=(-H "Cookie: $AUTH_COOKIE")
            [ -n "$AUTH_HEADER" ] && wwhat+=(-H "$AUTH_HEADER")
            run_section "$key" "$T" whatweb "${wwhat[@]}" ;;
        whois)        run_section "$key" "$T" whois "$OSINT_DOMAIN" ;;
        asn)          run_section "$key" "$T" tool_asn ;;
        crtsh)        run_section "$key" "$T" tool_crtsh ;;
        subfinder)    run_section "$key" "$T" subfinder -silent -d "$OSINT_DOMAIN" ;;
        assetfinder)  run_section "$key" "$T" assetfinder --subs-only "$OSINT_DOMAIN" ;;
        amass)        run_section "$key" "$T" amass enum -passive -d "$OSINT_DOMAIN" ;;
        dnsrecon)     run_section "$key" "$T" dnsrecon -d "$OSINT_DOMAIN" ;;
        fierce)       run_section "$key" "$T" fierce --domain "$OSINT_DOMAIN" ;;
        theharvester) run_section "$key" "$T" theHarvester -d "$OSINT_DOMAIN" -b all ;;
        spiderfoot)   run_section "$key" "$T" spiderfoot -s "$OSINT_DOMAIN" -q -o tab ;;
        gau)          run_section "$key" "$T" gau "$OSINT_DOMAIN" ;;
        waybackurls)  run_section "$key" "$T" waybackurls "$OSINT_DOMAIN" ;;
        internetdb)   run_section "$key" "$T" tool_internetdb ;;
        shodan)       run_section "$key" "$T" tool_shodan ;;
        trufflehog)   run_section "$key" "$T" tool_trufflehog ;;
        gitleaks)     run_section "$key" "$T" tool_gitleaks ;;
        hibp)         run_section "$key" "$T" tool_hibp ;;
        metadata)     run_section "$key" "$T" tool_metadata ;;
        httpx)        merge_subdomains; run_section "$key" "$T" tool_httpx ;;
        nmap)         run_section "$key" "$T" nmap -sV -Pn "$HOST" ;;
        sslscan)      run_section "$key" "$T" sslscan "$DOMAIN" ;;
        nuclei)
            local tmpl=(-t cves/ -t exposures/ -t misconfiguration/ -t vulnerabilities/)
            [ -n "$AUTH_COOKIE" ] && tmpl+=(-H "Cookie: $AUTH_COOKIE")
            [ -n "$AUTH_HEADER" ] && tmpl+=(-H "$AUTH_HEADER")
            if [ "$EXPAND" -eq 1 ] && [ -s "$ALIVE_FILE" ] && confirm_expand; then
                run_section "$key" "$T (semua host hidup)" nuclei -nc -l "$ALIVE_FILE" "${tmpl[@]}"
            else
                [ "$EXPAND" -eq 1 ] && echo "${GRY}   (expand dibatalkan/tidak ada host hidup — hanya target utama)${RST}"
                run_section "$key" "$T" nuclei -nc -u "$TARGET_URL" "${tmpl[@]}"
            fi ;;
        nikto)
            local nargs=(-h "$TARGET_URL")
            [ -n "$AUTH_HEADER" ] && nargs+=(-Tuning x)
            run_section "$key" "$T" nikto "${nargs[@]}" ;;
        ffuf)         run_section "$key" "$T" tool_ffuf ;;
        gobuster)     run_section "$key" "$T" tool_gobuster ;;
        wpscan)
            local wargs=(--url "$TARGET_URL" --no-banner)
            [ -n "$WPSCAN_API_TOKEN" ] && wargs+=(--api-token "$WPSCAN_API_TOKEN")
            [ -n "$AUTH_COOKIE" ] && wargs+=(--cookie-string "$AUTH_COOKIE")
            run_section "$key" "$T" wpscan "${wargs[@]}" ;;
        wapiti)       run_section "$key" "$T" wapiti -u "$TARGET_URL" -f txt -o "$WAPITI_REPORT" ;;
        zap)          run_section "$key" "$T" zap-baseline.py -t "$TARGET_URL" ;;
    esac
}

PARALLEL_PHASE=" whois asn crtsh subfinder assetfinder amass dnsrecon fierce theharvester spiderfoot gau waybackurls internetdb shodan trufflehog gitleaks hibp "

run_parallel_worker() {
    local key="$1" idx="$2"
    LOGFILE="$WORKDIR/log_${key}.txt"
    SUBS_RAW="$WORKDIR/subs_${key}.txt"; : > "$SUBS_RAW"
    URLS_RAW="$WORKDIR/urls_${key}.txt"; : > "$URLS_RAW"
    : > "$LOGFILE"
    CUR_IDX=$((idx - 1))
    USE_COLOR=0; setup_colors
    launch "$key" >/dev/null
    {
        printf 'TOOL_LEVEL[%q]=%q\n' "$key" "${TOOL_LEVEL[$key]:--2}"
        printf 'TOOL_DETAIL[%q]=%q\n' "$key" "${TOOL_DETAIL[$key]:-}"
        printf 'TOOL_COUNT[%q]=%q\n' "$key" "${TOOL_COUNT[$key]:-0}"
        printf 'TOOL_TIME[%q]=%q\n' "$key" "${TOOL_TIME[$key]:-0}"
    } > "$WORKDIR/state_${key}.sh"
}

SCAN_START=$(date +%s)
if [ "$JOBS" -gt 1 ]; then
    P_KEYS=()
    S_KEYS=()
    for key in "${ORDER[@]}"; do
        [ "${RUN[$key]}" -eq 1 ] || continue
        if [[ "$PARALLEL_PHASE" == *" $key "* ]]; then P_KEYS+=("$key")
        else S_KEYS+=("$key"); fi
    done
    if [ "${#P_KEYS[@]}" -gt 0 ]; then
        echo "  ${CYN}Menjalankan ${#P_KEYS[@]} tool OSINT secara paralel (${JOBS} worker)...${RST}"
        P_PIDS=()
        for idx in "${!P_KEYS[@]}"; do
            key="${P_KEYS[$idx]}"
            CUR_IDX=$((CUR_IDX + 1))
            while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do sleep 0.2; done
            run_parallel_worker "$key" "$CUR_IDX" &
            P_PIDS+=($!)
        done
        for pid in "${P_PIDS[@]}"; do wait "$pid" 2>/dev/null || true; done
        for idx in "${!P_KEYS[@]}"; do
            key="${P_KEYS[$idx]}"
            [ -s "$WORKDIR/log_${key}.txt" ] && cat "$WORKDIR/log_${key}.txt" >> "$LOGFILE"
            [ -s "$WORKDIR/subs_${key}.txt" ] && cat "$WORKDIR/subs_${key}.txt" >> "$SUBS_RAW"
            [ -s "$WORKDIR/urls_${key}.txt" ] && cat "$WORKDIR/urls_${key}.txt" >> "$URLS_RAW"
            [ -f "$WORKDIR/state_${key}.sh" ] && source "$WORKDIR/state_${key}.sh"
            print_result "${TOOL_LEVEL[$key]:--2}" "$(printf '[%02d/%02d] %s' "$((idx + 1))" "$TOTAL_SELECTED" "${TITLES[$key]}")" "${TOOL_DETAIL[$key]:-}" "${TOOL_TIME[$key]:-0}"
        done
    fi
    for key in "${S_KEYS[@]}"; do launch "$key"; done
else
    for key in "${ORDER[@]}"; do
        [ "${RUN[$key]}" -eq 1 ] && launch "$key"
    done
fi
SCAN_SECS=$(( $(date +%s) - SCAN_START ))

merge_subdomains
SUBS_TOTAL=$(wc -l < "$SUBS_FILE")
[ -s "$SUBS_RAW" ] || rm -f "$SUBS_FILE"
[ -s "$ALIVE_FILE" ] || rm -f "$ALIVE_FILE"

declare -A STAT=([-2]=0 [-1]=0 [0]=0 [1]=0 [2]=0 [3]=0 [4]=0 [5]=0)
MAX_LEVEL=0
for key in "${ORDER[@]}"; do
    [ "${RUN[$key]}" -eq 1 ] || continue
    lv="${TOOL_LEVEL[$key]:--2}"
    STAT[$lv]=$(( ${STAT[$lv]} + 1 ))
    [ "$lv" -gt "$MAX_LEVEL" ] && MAX_LEVEL=$lv
done

verdict_label() { level_style "$1"; echo "$TAG"; }

hes() { sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g'; }
he() { printf '%s' "$1" | hes; }

lv_class() {
    case "$1" in
        -2) echo skip ;; -1) echo err ;; 0) echo ok ;; 1) echo info ;;
         2) echo low ;;   3) echo med ;; 4) echo high ;; *) echo crit ;;
    esac
}

lv_pct() { awk -v c="$1" -v t="$2" 'BEGIN{ if (t <= 0) t = 1; printf "%.2f", c * 100 / t }'; }

risk_info() {
    case "$1" in
        5) R_CLS=crit; R_TITLE="Risiko KRITIS"
           R_MSG="Ada temuan kritis. Tangani dalam 24 jam, lalu verifikasi ulang dengan scan." ;;
        4) R_CLS=high; R_TITLE="Risiko TINGGI"
           R_MSG="Ada case berat. Jadwalkan perbaikan dalam 7 hari dan ikuti saran tindakan di bawah." ;;
        3) R_CLS=med;  R_TITLE="Risiko MENENGAH"
           R_MSG="Tidak ada case berat, tetapi ada temuan menengah yang sebaiknya selesai dalam 30 hari." ;;
        2) R_CLS=low;  R_TITLE="Risiko RENDAH"
           R_MSG="Hanya temuan ringan. Tinjau dan masukkan ke siklus perawatan berikutnya." ;;
        *) R_CLS=ok;   R_TITLE="Tidak ada temuan signifikan"
           R_MSG="Tidak ada temuan LOW ke atas dari tool yang dijalankan. Tetap lakukan verifikasi manual berkala." ;;
    esac
}

when_for() {
    case "$1" in
        5) echo "P0|Segera, 0-24 jam" ;;
        4) echo "P1|1-7 hari" ;;
        3) echo "P2|Maksimal 30 hari" ;;
        *) echo "P3|Siklus perawatan berikutnya" ;;
    esac
}

heavy_steps_for() {
    local key="$1" detail="${2:-}"
    case "$key" in
        trufflehog)
            echo "Anggap secret yang terverifikasi sudah disalahgunakan: revoke dan rotasi sekarang di penyedia layanannya."
            echo "Periksa log audit penyedia (login, panggilan API, akses repo) sejak secret pertama kali di-commit."
            echo "Hapus secret dari histori git (git filter-repo atau BFG) dan minta semua kontributor mengganti clone lama."
            echo "Aktifkan secret scanning dan push protection di GitHub, tambahkan pre-commit hook."
            echo "Pindahkan secret ke secret manager atau variabel rahasia CI, jangan simpan di repo."
            ;;
        nuclei)
            echo "Verifikasi manual tiap temuan critical/high (lihat template ID di log) untuk menyingkirkan false positive."
            echo "Terapkan patch atau upgrade versi. Jika belum bisa, batasi akses (allowlist IP, matikan modul) atau pasang virtual patch di WAF."
            echo "Periksa log akses dan log aplikasi untuk tanda eksploitasi sebelumnya (webshell, akun baru, proses asing)."
            echo "Ganti kredensial dan token yang terekspos lewat file konfigurasi atau panel admin yang terdeteksi."
            echo "Jalankan ulang nuclei setelah perbaikan untuk memastikan temuan hilang."
            ;;
        nmap)
            echo "Tutup port yang tidak dibutuhkan di firewall dan terapkan default deny untuk lalu lintas masuk."
            echo "Service sensitif (SSH, RDP, SMB, database, Redis, Elasticsearch) hanya boleh lewat VPN atau allowlist IP, atau bind ke 127.0.0.1."
            echo "Pastikan autentikasi aktif dan kredensial default sudah diganti. Periksa log login gagal atau tidak dikenal."
            echo "Update versi service yang usang, lalu scan ulang dari luar jaringan untuk memastikan port benar-benar tertutup."
            ;;
        sslscan)
            [[ "$detail" == *HEARTBLEED* ]] && {
                echo "Heartbleed: update OpenSSL sekarang, terbitkan ulang sertifikat beserta private key, dan batalkan sesi aktif."
                echo "Anggap password dan token yang lewat server ini berpotensi bocor, paksa penggantian."
            }
            [[ "$detail" == *expired* ]] && echo "Sertifikat expired: perpanjang sekarang, lalu otomatiskan (certbot/ACME) dan pasang monitoring masa berlaku."
            [[ "$detail" == *SSLv* ]] && echo "Nonaktifkan SSLv2/SSLv3 di web server dan load balancer."
            echo "Aktifkan hanya TLS 1.2 dan 1.3, buang cipher RC4, 3DES, NULL, dan EXPORT."
            echo "Aktifkan HSTS setelah HTTPS stabil, lalu uji ulang dengan sslscan."
            ;;
        dnsrecon)
            echo "Batasi allow-transfer hanya ke IP name server sekunder (atau pakai TSIG)."
            echo "Tinjau zona yang sudah bisa diunduh: hapus record internal atau staging yang tidak seharusnya publik."
            echo "Cek subdomain yang tidak terpakai karena rawan subdomain takeover."
            echo "Uji ulang dengan dig AXFR ke tiap name server untuk memastikan transfer ditolak."
            ;;
        internetdb|shodan)
            echo "Verifikasi versi service yang sebenarnya di server (data indeks berasal dari banner dan bisa usang)."
            echo "Patch CVE yang terbukti valid, utamakan yang punya exploit publik (cek katalog CISA KEV)."
            echo "Tutup port yang tidak perlu terekspos, batasi akses administratif lewat VPN atau allowlist IP."
            echo "Sembunyikan banner dan versi service agar tidak mudah diindeks."
            ;;
        hibp)
            echo "Paksa reset password akun terdampak dan batalkan semua sesi aktif."
            echo "Wajibkan MFA, mulai dari akun admin dan karyawan."
            echo "Pantau credential stuffing (lonjakan login gagal, login dari lokasi tidak biasa)."
            echo "Blokir password yang pernah bocor saat pendaftaran dan penggantian password."
            echo "Pertimbangkan kewajiban notifikasi insiden sesuai regulasi yang berlaku (mis. UU PDP)."
            ;;
        wpscan)
            echo "Backup file dan database, lalu update core, tema, dan plugin yang rentan."
            echo "Hapus plugin dan tema tak terpakai. Jika plugin tidak punya patch, nonaktifkan atau ganti."
            echo "Cek integritas: user admin tak dikenal, file PHP baru di wp-content/uploads, perubahan pada file inti."
            echo "Batasi wp-login dan wp-admin, nonaktifkan XML-RPC bila tak dipakai, aktifkan MFA."
            ;;
        whois)
            if [[ "$detail" == *"SUDAH expired"* ]]; then
                echo "Domain sudah expired: perpanjang sekarang di registrar, atau hubungi registrar bila sudah masuk masa redemption."
            else
                echo "Perpanjang domain sekarang di registrar, jangan menunggu hari terakhir."
            fi
            echo "Aktifkan auto-renew dan registrar lock, pakai email kontak yang aktif."
            echo "Pastikan name server dan record DNS tidak berubah selama domain bermasalah."
            ;;
        zap)
            echo "Tinjau tiap alert FAIL di laporan ZAP dan urutkan berdasarkan risk."
            echo "Perbaiki header keamanan dan flag cookie (HttpOnly, Secure, SameSite)."
            echo "Terapkan validasi input dan output encoding pada form yang ditandai."
            ;;
        ffuf|gobuster)
            echo "Verifikasi path sensitif yang ditemukan (.env, .git, backup, dump, config) apakah benar-benar mengembalikan isi file."
            echo "Hapus file backup/dump dari web root dan blokir akses ke file dot/konfigurasi di konfigurasi web server."
            echo "Batasi endpoint admin dengan autentikasi kuat, MFA, dan allowlist IP atau VPN."
            ;;
        gitleaks)
            echo "Revoke dan rotasi secret yang terdeteksi di repositori Git SEGERA."
            echo "Bersihkan secret dari histori commit menggunakan git filter-repo atau BFG, lalu aktifkan push protection."
            ;;
        *)
            remediation_for "$key"
            ;;
    esac
}

build_html() {
    local out="$1" key lv cls n i maxdt pct ex tot_find started steps first when pri wtxt
    tot_find=$((STAT[4] + STAT[5]))
    started=$(date -d "@$SCAN_START" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || date '+%Y-%m-%d %H:%M:%S')
    risk_info "$MAX_LEVEL"
    maxdt=1
    for key in "${ORDER[@]}"; do
        [ "${RUN[$key]}" -eq 1 ] || continue
        [ "${TOOL_TIME[$key]:-0}" -gt "$maxdt" ] && maxdt=${TOOL_TIME[$key]}
    done

    {
        echo '<!DOCTYPE html>'
        echo '<html lang="id"><head><meta charset="utf-8">'
        echo '<meta name="viewport" content="width=device-width, initial-scale=1">'
        printf '<title>Laporan Scan %s - premanterminal v%s</title>\n' "$(he "$DOMAIN")" "$VERSION"
        cat << 'HTML_CSS_EOF'
<style>
*{box-sizing:border-box}
html{-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{margin:0;background:#f4f4fa;color:#1c1b33;font:14px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
.wrap{max-width:1120px;margin:0 auto;padding:0 24px}
.top{background:#1b1a38;color:#fff;padding:22px 0 30px}
.brand{font-size:13px;color:#b9b3ff;margin-bottom:6px}
.brand b{color:#fff}
h1{margin:0;font-size:26px;font-weight:650;line-height:1.25;word-break:break-word}
.meta{margin-top:10px;color:#c9c7e6;font-size:13px}
.meta span{display:inline-block;margin:0 22px 2px 0}
.meta strong{color:#fff;font-weight:600}
.verdict{background:#fff;border:1px solid #e3e2f0;border-left:8px solid #2ea44f;border-radius:8px;padding:16px 20px;margin:-16px 0 16px;box-shadow:0 1px 3px rgba(27,26,56,.08)}
.verdict h2{margin:0 0 2px;font-size:18px}
.verdict p{margin:0;color:#4a4966}
.v-ok{border-left-color:#2ea44f}.v-low{border-left-color:#3b82f6}.v-med{border-left-color:#e3b341}.v-high{border-left-color:#ff8700}.v-crit{border-left-color:#d70000}
.stats{margin:0 -6px 4px;font-size:0}
.stat{display:inline-block;vertical-align:top;width:16.666%;padding:0 6px 12px;font-size:14px}
.stat>div{background:#fff;border:1px solid #e3e2f0;border-radius:8px;padding:12px 14px}
.stat .n{font-size:28px;font-weight:650;line-height:1.15}
.stat .l{color:#6b6a8a;font-size:12px}
section{background:#fff;border:1px solid #e3e2f0;border-radius:8px;margin:0 0 16px}
section>h2{margin:0;padding:13px 18px;font-size:15px;border-bottom:1px solid #ecebf5}
section>h2 small{font-weight:400;color:#6b6a8a;font-size:12px;margin-left:8px}
.body{padding:16px 18px}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse}
th{text-align:left;font-weight:600;font-size:12px;color:#6b6a8a;padding:8px 12px;border-bottom:1px solid #ecebf5;background:#fafafe;white-space:nowrap}
td{padding:10px 12px;border-bottom:1px solid #f0eff7;vertical-align:top}
tr:last-child td{border-bottom:0}
td.tool{font-weight:600;white-space:nowrap}
td.tool small{display:block;font-weight:400;color:#6b6a8a;font-size:11.5px}
td.dur{white-space:nowrap;width:150px;color:#4a4966;font-size:12.5px}
.bar{display:block;height:6px;background:#ecebf5;border-radius:3px;margin-top:5px}
.bar i{display:block;height:6px;background:#7d64ff;border-radius:3px}
.pill{display:inline-block;margin-right:6px;min-width:76px;text-align:center;padding:2px 9px;border-radius:999px;font-size:11.5px;font-weight:700;color:#fff;background:#7a7f8c}
.p-ok{background:#2ea44f}.p-info{background:#17a2b8}.p-low{background:#3b82f6}.p-med{background:#e3b341;color:#3b2f00}.p-high{background:#ff8700;color:#2b1500}.p-crit{background:#d70000}.p-skip{background:#7a7f8c}.p-err{background:#dc3545}
tr.r-ok td:first-child{border-left:4px solid #2ea44f}tr.r-info td:first-child{border-left:4px solid #17a2b8}tr.r-low td:first-child{border-left:4px solid #3b82f6}tr.r-med td:first-child{border-left:4px solid #e3b341}tr.r-high td:first-child{border-left:4px solid #ff8700}tr.r-crit td:first-child{border-left:4px solid #d70000}tr.r-skip td:first-child{border-left:4px solid #7a7f8c}tr.r-err td:first-child{border-left:4px solid #dc3545}
.checks{font-size:0;height:16px;border-radius:8px;overflow:hidden;background:#ecebf5}
.checks i{display:inline-block;height:16px}
.legend{margin-top:12px;font-size:12.5px;color:#4a4966}
.legend span{display:inline-block;margin:0 16px 4px 0}
.legend em{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px;vertical-align:-1px}
.c-ok{background:#2ea44f}.c-info{background:#17a2b8}.c-low{background:#3b82f6}.c-med{background:#e3b341}.c-high{background:#ff8700}.c-crit{background:#d70000}.c-skip{background:#7a7f8c}.c-err{background:#dc3545}
.case{border:1px solid #e3e2f0;border-left:6px solid #ff8700;border-radius:8px;padding:14px 18px;margin-bottom:12px;page-break-inside:avoid}
.case.k-crit{border-left-color:#d70000;background:#fff7f7}
.case.k-high{background:#fffaf3}
.case h3{margin:0 0 4px;font-size:15px}
.case .ev{color:#4a4966;margin:0 0 8px}
.case .when{display:inline-block;font-size:12px;font-weight:600;color:#1b1a38;background:#ecebf5;border-radius:4px;padding:1px 8px;margin-left:8px}
.case ol{margin:6px 0 0 20px;padding:0}
.case li{margin-bottom:3px}
.good{background:#f0faf3;border:1px solid #c9e9d2;color:#1d6b36;border-radius:8px;padding:14px 18px}
.sev{margin:0 0 8px;font-size:13px}
.sev .name{display:inline-block;width:80px}
.sev .track{display:inline-block;width:60%;height:12px;background:#ecebf5;border-radius:6px;vertical-align:middle;overflow:hidden}
.sev .track i{display:block;height:12px}
.sev .val{display:inline-block;margin-left:10px;font-weight:600}
.prio{display:inline-block;min-width:34px;text-align:center;font-weight:700;border-radius:4px;padding:1px 6px;color:#fff;background:#7a7f8c}
.pr-P0{background:#d70000}.pr-P1{background:#ff8700;color:#2b1500}.pr-P2{background:#e3b341;color:#3b2f00}.pr-P3{background:#3b82f6}
details{margin-top:6px}
summary{cursor:pointer;color:#5b43e6;font-size:12px}
pre{margin:8px 0 0;padding:10px 12px;background:#14132b;color:#e7e6ff;border-radius:6px;font:11.5px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-all}
.cols div{display:inline-block;vertical-align:top;width:49%;padding-right:12px}
.cols h4{margin:0 0 6px;font-size:13px}
.note{color:#4a4966;margin:0 0 6px;font-size:13px}
.foot{color:#6b6a8a;font-size:12px;padding:6px 0 28px}
@media (max-width:860px){.stat{width:33.333%}.cols div{width:100%}}
@media (max-width:520px){.stat{width:50%}td,th{padding:8px}.wrap{padding:0 14px}}
@media print{@page{size:A4;margin:10mm}body{background:#fff}.wrap{max-width:none;padding:0 4px}.stat{width:33.333%}.case,tr,.stat{page-break-inside:avoid}.top{padding-bottom:26px}td.tool{white-space:normal;width:19%}td.dur{width:62px}th,td{padding:8px 8px}pre{font-size:10px}}
</style>
</head><body>
HTML_CSS_EOF
        echo '<div class="top"><div class="wrap">'
        printf '<div class="brand"><b>premanterminal</b> v%s &middot; laporan scan</div>\n' "$VERSION"
        printf '<h1>%s</h1>\n' "$(he "$TARGET_URL")"
        printf '<div class="meta"><span>Mulai <strong>%s</strong></span><span>Durasi <strong>%dm %ds</strong></span><span>Domain OSINT <strong>%s</strong></span><span>Operator <strong>%s</strong></span></div>\n' \
            "$started" "$((SCAN_SECS / 60))" "$((SCAN_SECS % 60))" "$(he "$OSINT_DOMAIN")" "$(he "$(whoami)@$(hostname)")"
        echo '</div></div>'
        echo '<div class="wrap">'

        printf '<div class="verdict v-%s"><h2>%s</h2><p>%s</p></div>\n' "$R_CLS" "$R_TITLE" "$R_MSG"

        echo '<div class="stats">'
        printf '<div class="stat"><div><div class="n">%d</div><div class="l">tool dijalankan</div></div></div>\n' "$TOTAL_SELECTED"
        printf '<div class="stat"><div><div class="n" style="color:%s">%d</div><div class="l">case berat (HIGH/CRITICAL)</div></div></div>\n' "$([ "$tot_find" -gt 0 ] && echo '#d70000' || echo '#2ea44f')" "$tot_find"
        printf '<div class="stat"><div><div class="n">%d</div><div class="l">perlu ditinjau (LOW/MEDIUM)</div></div></div>\n' "$((STAT[2] + STAT[3]))"
        printf '<div class="stat"><div><div class="n">%d</div><div class="l">subdomain unik</div></div></div>\n' "$([ -s "$SUBS_RAW" ] && echo "$SUBS_TOTAL" || echo 0)"
        printf '<div class="stat"><div><div class="n">%d</div><div class="l">host hidup</div></div></div>\n' "$([ -s "$ALIVE_FILE" ] && wc -l < "$ALIVE_FILE" || echo 0)"
        printf '<div class="stat"><div><div class="n">%d</div><div class="l">skip / error</div></div></div>\n' "$((STAT[-2] + STAT[-1]))"
        echo '</div>'

        echo '<section><h2>Ringkasan verdict<small>sebaran hasil dari semua tool</small></h2><div class="body">'
        echo '<div class="checks">'
        for lv in 0 1 2 3 4 5 -1 -2; do
            n=${STAT[$lv]}
            [ "$n" -gt 0 ] || continue
            printf '<i class="c-%s" style="width:%s%%"></i>' "$(lv_class "$lv")" "$(lv_pct "$n" "$TOTAL_SELECTED")"
        done
        echo '</div><div class="legend">'
        for lv in 0 1 2 3 4 5 -1 -2; do
            level_style "$lv"
            printf '<span><em class="c-%s"></em>%s %d</span>' "$(lv_class "$lv")" "$TAG" "${STAT[$lv]}"
        done
        echo '</div></div></section>'

        echo '<section><h2>Case berat dan saran tindakan<small>verdict HIGH dan CRITICAL</small></h2><div class="body">'
        first=1
        for lv in 5 4; do
            for key in "${ORDER[@]}"; do
                [ "${RUN[$key]}" -eq 1 ] || continue
                [ "${TOOL_LEVEL[$key]:--2}" -eq "$lv" ] || continue
                first=0
                level_style "$lv"
                when=$(when_for "$lv")
                printf '<div class="case k-%s"><h3><span class="pill p-%s">%s</span> %s<span class="when">%s: %s</span></h3>\n' \
                    "$(lv_class "$lv")" "$(lv_class "$lv")" "$TAG" "$(he "${TITLES[$key]}")" "${when%%|*}" "${when#*|}"
                printf '<p class="ev">Temuan: %s</p>\n<b>Saran tindakan</b><ol>\n' "$(he "${TOOL_DETAIL[$key]:-}")"
                while IFS= read -r steps; do
                    [ -n "$steps" ] && printf '<li>%s</li>\n' "$(he "$steps")"
                done < <(heavy_steps_for "$key" "${TOOL_DETAIL[$key]:-}")
                echo '</ol></div>'
            done
        done
        [ "$first" -eq 1 ] && echo '<div class="good">Tidak ada case berat (HIGH/CRITICAL) dari tool yang dijalankan.</div>'
        echo '</div></section>'

        echo '<section><h2>Rencana aksi prioritas<small>urut dari paling mendesak</small></h2><div class="body scroll">'
        n=0
        {
            for lv in 5 4 3 2 1; do
                for key in "${ORDER[@]}"; do
                    [ "${RUN[$key]}" -eq 1 ] || continue
                    [ "${TOOL_LEVEL[$key]:--2}" -eq "$lv" ] || continue
                    if [ "$lv" -ge 2 ] || { [[ "$REMED_ON_INFO" == *" $key "* ]] && [ "${TOOL_COUNT[$key]:-0}" -gt 0 ]; }; then
                        when=$(when_for "$lv")
                        pri="${when%%|*}"; wtxt="${when#*|}"
                        level_style "$lv"
                        printf '<tr><td><span class="prio pr-%s">%s</span></td><td>%s</td><td class="tool">%s</td><td><span class="pill p-%s">%s</span></td><td>%s</td></tr>\n' \
                            "$pri" "$pri" "$(he "$wtxt")" "$(he "$key")" "$(lv_class "$lv")" "$TAG" "$(he "$(remediation_for "$key")")"
                        n=$((n + 1))
                    fi
                done
            done
        } > "$WORKDIR/plan_rows.html"
        if [ -s "$WORKDIR/plan_rows.html" ]; then
            echo '<table><thead><tr><th>Prioritas</th><th>Target waktu</th><th>Tool</th><th>Verdict</th><th>Tindakan</th></tr></thead><tbody>'
            cat "$WORKDIR/plan_rows.html"
            echo '</tbody></table>'
        else
            echo '<div class="good">Tidak ada temuan yang butuh remediasi dari tool yang dijalankan.</div>'
        fi
        echo '</div></section>'

        echo '<section><h2>Hasil per tool<small>verdict heuristik kecuali Nuclei, wajib verifikasi manual</small></h2><div class="body scroll">'
        echo '<table><thead><tr><th>Tool</th><th>Verdict</th><th>Detail</th><th>Durasi</th></tr></thead><tbody>'
        i=0
        for key in "${ORDER[@]}"; do
            [ "${RUN[$key]}" -eq 1 ] || continue
            i=$((i + 1))
            lv="${TOOL_LEVEL[$key]:--2}"
            cls=$(lv_class "$lv")
            level_style "$lv"
            pct=$(lv_pct "${TOOL_TIME[$key]:-0}" "$maxdt")
            printf '<tr class="r-%s"><td class="tool">%s<small>%s</small></td><td><span class="pill p-%s">%s</span></td><td>%s' \
                "$cls" "$(he "$key")" "$(he "${TITLES[$key]}")" "$cls" "$TAG" "$(he "${TOOL_DETAIL[$key]:-}")"
            ex="$WORKDIR/excerpt_${key}.txt"
            if [ -s "$ex" ]; then
                printf '<details><summary>Cuplikan output</summary><pre>%s</pre></details>' "$(hes < "$ex")"
            fi
            printf '</td><td class="dur">%02d:%02d<span class="bar"><i style="width:%s%%"></i></span></td></tr>\n' \
                "$(( ${TOOL_TIME[$key]:-0} / 60 ))" "$(( ${TOOL_TIME[$key]:-0} % 60 ))" "$pct"
        done
        echo '</tbody></table></div></section>'

        if [ "${TOOL_LEVEL[nuclei]:--2}" -ge 0 ]; then
            local mx=1
            for n in "$CRIT_COUNT" "$HIGH_COUNT" "$MED_COUNT" "$LOW_COUNT" "$INFO_COUNT"; do
                [ "$n" -gt "$mx" ] && mx=$n
            done
            echo '<section><h2>Severity Nuclei<small>klasifikasi template resmi</small></h2><div class="body">'
            printf '<div class="sev"><span class="name">Critical</span><span class="track"><i class="c-crit" style="width:%s%%"></i></span><span class="val">%d</span></div>\n' "$(lv_pct "$CRIT_COUNT" "$mx")" "$CRIT_COUNT"
            printf '<div class="sev"><span class="name">High</span><span class="track"><i class="c-high" style="width:%s%%"></i></span><span class="val">%d</span></div>\n' "$(lv_pct "$HIGH_COUNT" "$mx")" "$HIGH_COUNT"
            printf '<div class="sev"><span class="name">Medium</span><span class="track"><i class="c-med" style="width:%s%%"></i></span><span class="val">%d</span></div>\n' "$(lv_pct "$MED_COUNT" "$mx")" "$MED_COUNT"
            printf '<div class="sev"><span class="name">Low</span><span class="track"><i class="c-low" style="width:%s%%"></i></span><span class="val">%d</span></div>\n' "$(lv_pct "$LOW_COUNT" "$mx")" "$LOW_COUNT"
            printf '<div class="sev"><span class="name">Info</span><span class="track"><i class="c-info" style="width:%s%%"></i></span><span class="val">%d</span></div>\n' "$(lv_pct "$INFO_COUNT" "$mx")" "$INFO_COUNT"
            echo '</div></section>'
        fi

        if [ -f "$SUBS_FILE" ] || [ -s "$ALIVE_FILE" ]; then
            echo '<section><h2>OSINT<small>aset yang ditemukan selama scan</small></h2><div class="body cols">'
            if [ -f "$SUBS_FILE" ]; then
                printf '<div><h4>Subdomain unik (%d)</h4><details><summary>Tampilkan daftar</summary><pre>%s</pre></details></div>\n' \
                    "$SUBS_TOTAL" "$(head -n 100 "$SUBS_FILE" | hes)"
            fi
            if [ -s "$ALIVE_FILE" ]; then
                printf '<div><h4>Host hidup (%d)</h4><details><summary>Tampilkan daftar</summary><pre>%s</pre></details></div>\n' \
                    "$(wc -l < "$ALIVE_FILE")" "$(head -n 100 "$ALIVE_FILE" | hes)"
            fi
            echo '</div></section>'
        fi

        echo '<section><h2>Catatan</h2><div class="body">'
        echo '<p class="note">Verdict selain Nuclei bersifat heuristik berbasis pola output tool. False positive dan false negative mungkin terjadi, jadi validasi manual setiap temuan sebelum dianggap kerentanan nyata.</p>'
        echo '<p class="note">Hasil OSINT pasif (arsip URL, InternetDB, CT log) bisa sudah usang. Log HIBP dan trufflehog tidak menyimpan alamat email maupun isi secret.</p>'
        echo '<p class="note">Scan ini tidak mencakup pengujian authenticated dan business logic flaw (IDOR, broken access control, dan sejenisnya) yang butuh pengujian manual.</p>'
        printf '<p class="note">Log lengkap tiap tool: <code>%s</code></p>\n' "$(he "$(basename "$LOGFILE")")"
        echo '</div></section>'
        printf '<div class="foot">Dibuat oleh premanterminal v%s pada %s. Gunakan hanya pada sistem yang Anda miliki atau yang Anda punya izin tertulis untuk mengujinya.</div>\n' "$VERSION" "$(date '+%Y-%m-%d %H:%M:%S')"
        echo '</div></body></html>'
    } > "$out"
}

plain_heavy_text() {
    local key lv first=1 steps when k=0
    echo ""
    echo "=================================================================="
    echo " CASE BERAT DAN SARAN TINDAKAN"
    echo "=================================================================="
    for lv in 5 4; do
        for key in "${ORDER[@]}"; do
            [ "${RUN[$key]}" -eq 1 ] || continue
            [ "${TOOL_LEVEL[$key]:--2}" -eq "$lv" ] || continue
            first=0; k=$((k + 1))
            level_style "$lv"
            when=$(when_for "$lv")
            echo ""
            echo " $k. [$TAG] ${TITLES[$key]}"
            echo "    Prioritas : ${when%%|*} (${when#*|})"
            echo "    Temuan    : ${TOOL_DETAIL[$key]:-}"
            echo "    Saran tindakan:"
            while IFS= read -r steps; do
                [ -n "$steps" ] && echo "      - $steps"
            done < <(heavy_steps_for "$key" "${TOOL_DETAIL[$key]:-}")
        done
    done
    [ "$first" -eq 1 ] && echo " Tidak ada case berat (HIGH/CRITICAL) dari tool yang dijalankan."
    echo "=================================================================="
}

text_pdf() {
    local src="$1" dst="$2"
    iconv -f UTF-8 -t ASCII//TRANSLIT < "$src" 2>/dev/null \
        | expand -t 4 | tr -c '\12\40-\176' '?' | fold -s -w 104 \
        | sed -e 's/\\/\\\\/g' -e 's/(/\\(/g' -e 's/)/\\)/g' \
        | LC_ALL=C awk '
        function emit(s) { printf "%s", s; pos += length(s) }
        { lines[n++] = $0 }
        END {
            per = 76
            pages = int((n + per - 1) / per); if (pages < 1) pages = 1
            emit("%PDF-1.4\n")
            off[1] = pos; emit("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
            kids = ""
            for (p = 0; p < pages; p++) kids = kids (4 + 2 * p) " 0 R "
            off[2] = pos; emit("2 0 obj\n<< /Type /Pages /Kids [ " kids "] /Count " pages " >>\nendobj\n")
            off[3] = pos; emit("3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n")
            for (p = 0; p < pages; p++) {
                po = 4 + 2 * p; co = po + 1
                s = "BT /F1 8 Tf 10 TL 40 802 Td\n"
                for (l = p * per; l < (p + 1) * per && l < n; l++) s = s "(" lines[l] ") Tj T*\n"
                s = s "ET\n"
                off[po] = pos
                emit(po " 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents " co " 0 R >>\nendobj\n")
                off[co] = pos
                emit(co " 0 obj\n<< /Length " length(s) " >>\nstream\n" s "endstream\nendobj\n")
            }
            total = 3 + 2 * pages
            xr = pos
            emit("xref\n0 " (total + 1) "\n")
            emit("0000000000 65535 f \n")
            for (i = 1; i <= total; i++) emit(sprintf("%010d 00000 n \n", off[i]))
            emit("trailer\n<< /Size " (total + 1) " /Root 1 0 R >>\nstartxref\n" xr "\n%%EOF\n")
        }' > "$dst"
    [ -s "$dst" ]
}

pdf_from_html() {
    local src="$1" dst="$2" abs out bin mode
    abs=$(readlink -f "$src")
    out=$(readlink -f "$dst")
    for bin in chromium chromium-browser google-chrome google-chrome-stable chrome; do
        command -v "$bin" >/dev/null 2>&1 || continue
        for mode in --headless=new --headless; do
            rm -f "$out"
            timeout 120 "$bin" "$mode" --no-sandbox --disable-gpu --user-data-dir="$WORKDIR/chrome-profile" \
                --no-pdf-header-footer --print-to-pdf="$out" "file://$abs" >/dev/null 2>&1
            if [ -s "$out" ]; then PDF_ENGINE="$bin"; return 0; fi
        done
    done
    if command -v weasyprint >/dev/null 2>&1; then
        rm -f "$out"
        weasyprint "$src" "$out" >/dev/null 2>&1
        if [ -s "$out" ]; then PDF_ENGINE="weasyprint"; return 0; fi
    fi
    if command -v wkhtmltopdf >/dev/null 2>&1; then
        rm -f "$out"
        wkhtmltopdf --quiet --enable-local-file-access -s A4 "$src" "$out" >/dev/null 2>&1
        if [ -s "$out" ]; then PDF_ENGINE="wkhtmltopdf"; return 0; fi
    fi
    return 1
}

generate_reports() {
    local src="$HTML_FILE" pdf_src plain
    PDF_NOTE=""; HTML_OK=0; PDF_OK=0; PDF_ENGINE=""
    [ "$MAKE_HTML" -eq 1 ] || [ "$MAKE_PDF" -eq 1 ] || return 0
    [ "$MAKE_HTML" -eq 1 ] || src="$WORKDIR/report.html"
    build_html "$src" && [ -s "$src" ] || return 0
    [ "$MAKE_HTML" -eq 1 ] && HTML_OK=1
    [ "$MAKE_PDF" -eq 1 ] || return 0
    pdf_src="$WORKDIR/report_pdf.html"
    sed 's/<details>/<details open>/g' "$src" > "$pdf_src"
    if pdf_from_html "$pdf_src" "$PDF_FILE"; then
        PDF_OK=1; PDF_NOTE="  (via ${PDF_ENGINE})"
        return 0
    fi
    plain="$WORKDIR/report_plain.txt"
    { cat "$SUMMARY_FILE"; plain_heavy_text; } > "$plain"
    if text_pdf "$plain" "$PDF_FILE"; then
        PDF_OK=1
        PDF_NOTE="  (PDF teks sederhana: pasang chromium/weasyprint untuk tampilan penuh)"
    fi
    return 0
}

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

generate_reports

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
[ "${HTML_OK:-0}" -eq 1 ] && echo "  ${WHT}Laporan HTML      :${RST} $HTML_FILE"
[ "${PDF_OK:-0}" -eq 1 ] && echo "  ${WHT}Laporan PDF       :${RST} ${PDF_FILE}${PDF_NOTE:-}"
[ "$MAKE_PDF" -eq 1 ] && [ "${PDF_OK:-0}" -eq 0 ] && echo "  ${YEL}Laporan PDF gagal dibuat (HTML tetap tersedia jika tidak memakai --no-html).${RST}"
[ -f "$SUBS_FILE" ] && echo "  ${WHT}Daftar subdomain  :${RST} $SUBS_FILE"
[ -f "$ALIVE_FILE" ] && echo "  ${WHT}Host hidup        :${RST} $ALIVE_FILE"
echo ""
