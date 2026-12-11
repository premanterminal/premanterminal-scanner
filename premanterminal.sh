#!/bin/bash
#
# premanterminal.sh — Orkestrasi scanning modular untuk pentest situs sendiri.
# Terinspirasi dari cakupan tool RapidScan (nmap, dnsrecon, wafw00f, sslyze/testssl,
# theharvester, amass, fierce, nikto, dll) + tambahan tool modern (nuclei, wapiti,
# wpscan, zap) yang template/signature-nya lebih sering di-update.
#
# PENTING: Jalankan ini HANYA terhadap target yang memang milik Anda
# atau yang Anda punya izin tertulis untuk mengujinya.
#
# Pemakaian:
#   chmod +x premanterminal.sh
#   ./premanterminal.sh -u <url-atau-domain> [opsi scan...]
#
# Opsi scan (bisa gabung beberapa):
#   --whatweb     Fingerprint teknologi
#   --wafw00f     Deteksi WAF (Web Application Firewall)
#   --dnsrecon    Enumerasi DNS (record, zone transfer, dll)
#   --amass       Enumerasi subdomain (pasif + aktif)
#   --fierce      Enumerasi DNS/subdomain tambahan
#   --theharvester Pengumpulan email/subdomain dari sumber publik (OSINT)
#   --nmap        Port scan + deteksi versi service
#   --sslscan     Cek konfigurasi SSL/TLS (cipher lemah, versi lawas)
#   --nikto       Scan misconfiguration web server
#   --nuclei      Scan CVE & exposure berbasis template (selalu update)
#   --wapiti      Black-box web vuln scan (SQLi, XSS, dll)
#   --wpscan      Scan WordPress plugin/tema (otomatis skip jika bukan WP)
#   --zap         Baseline scan (zap-baseline.py)
#   --all         Jalankan SEMUA scan di atas
#
# Contoh:
#   ./premanterminal.sh -u https://sumutcerdas.web.id --all
#   ./premanterminal.sh -u https://sumutcerdas.web.id --nmap --sslscan --nikto
#
# Hasil otomatis disimpan ke dalam folder per bulan, misal:
#   ./2026-12 Desember/sumutcerdas.web.id_scan_20261211_143000.txt
#

set -uo pipefail

TARGET=""
declare -A RUN
for opt in whatweb wafw00f dnsrecon amass fierce theharvester nmap sslscan nikto nuclei wapiti wpscan zap; do
    RUN[$opt]=0
done

print_usage() {
    cat << 'USAGE_EOF'
premanterminal.sh — Orkestrasi scanning modular untuk pentest situs sendiri

PERINGATAN:
  Jalankan HANYA terhadap target yang memang milik Anda, atau yang
  Anda punya izin tertulis untuk mengujinya. Scanning tanpa izin
  terhadap sistem orang lain melanggar hukum.

PEMAKAIAN:
  ./premanterminal.sh -u <url-atau-domain> [opsi scan...]
  ./premanterminal.sh -h | --help

OPSI WAJIB:
  -u, --url <target>    URL atau domain target, mis. https://contoh.com

OPSI SCAN — Recon & OSINT:
  --wafw00f             Deteksi WAF (Web Application Firewall)
  --dnsrecon            Enumerasi DNS (record, zone transfer, dll)
  --amass               Enumerasi subdomain (pasif)
  --fierce              Enumerasi DNS/subdomain tambahan
  --theharvester        OSINT email & subdomain dari sumber publik
  --whatweb             Fingerprint teknologi yang dipakai situs

OPSI SCAN — Infrastruktur:
  --nmap                Port scan + deteksi versi service
  --sslscan             Cek konfigurasi SSL/TLS (cipher & protokol lemah)

OPSI SCAN — Aplikasi Web:
  --nikto               Scan misconfiguration web server
  --nuclei              Scan CVE & exposure berbasis template (selalu update)
  --wapiti              Black-box web vuln scan (SQLi, XSS, dll)
  --wpscan              Scan WordPress plugin/tema (auto-skip jika bukan WP)
  --zap                 Baseline scan (zap-baseline.py)

GABUNGAN:
  --all                 Jalankan SEMUA opsi scan di atas sekaligus

OPSI LAIN:
  -h, --help            Tampilkan bantuan ini lalu keluar

CONTOH:
  ./premanterminal.sh -u https://sumutcerdas.web.id --all
  ./premanterminal.sh -u https://sumutcerdas.web.id --nmap --sslscan --nikto
  ./premanterminal.sh -u sumutcerdas.web.id --wpscan

OUTPUT:
  Hasil otomatis disimpan ke folder per bulan (format "YYYY-MM NamaBulan",
  dibuat sekali lalu dipakai ulang di bulan yang sama), berisi dua file:
    <domain>_scan_<timestamp>.txt      -> log detail tiap tool
    <domain>_summary_<timestamp>.txt   -> executive summary + severity
                                           (Critical/High/Medium/Low/Info)
                                           + rekomendasi remediasi ringkas

  Contoh path: "2026-12 Desember/sumutcerdas.web.id_scan_20261211_143000.txt"

CATATAN:
  Tool yang belum terinstall otomatis dilewati (tercatat sebagai SKIP
  di log), tidak menghentikan scan lainnya. Hasil scan otomatis tetap
  perlu diverifikasi manual sebelum dianggap kerentanan nyata.
USAGE_EOF
}

if [ $# -eq 0 ]; then
    print_usage
    exit 1
fi

while [ $# -gt 0 ]; do
    case "$1" in
        -u|--url)
            TARGET="$2"
            shift 2
            ;;
        --whatweb|--wafw00f|--dnsrecon|--amass|--fierce|--theharvester|--nmap|--sslscan|--nikto|--nuclei|--wapiti|--wpscan|--zap)
            key="${1#--}"
            RUN[$key]=1
            shift
            ;;
        --all)
            for k in "${!RUN[@]}"; do RUN[$k]=1; done
            shift
            ;;
        -h|--help)
            print_usage
            exit 0
            ;;
        *)
            echo "Opsi tidak dikenal: $1"
            print_usage
            exit 1
            ;;
    esac
done

if [ -z "$TARGET" ]; then
    echo "Error: target URL/domain wajib diisi dengan -u / --url"
    print_usage
    exit 1
fi

TOTAL_SELECTED=0
for k in "${!RUN[@]}"; do TOTAL_SELECTED=$((TOTAL_SELECTED + RUN[$k])); done
if [ "$TOTAL_SELECTED" -eq 0 ]; then
    echo "Error: pilih minimal satu jenis scan (atau --all)"
    print_usage
    exit 1
fi

# ---------------------------------------------------------------------------
# Siapkan target dalam 2 bentuk: URL penuh (untuk tool HTTP) dan domain polos
# (untuk tool DNS/subdomain/port scan)
# ---------------------------------------------------------------------------
if [[ "$TARGET" =~ ^https?:// ]]; then
    TARGET_URL="$TARGET"
else
    TARGET_URL="https://$TARGET"
fi
DOMAIN=$(echo "$TARGET_URL" | sed -E 's#^https?://##' | cut -d/ -f1)

# ---------------------------------------------------------------------------
# Siapkan folder laporan per bulan, format: "YYYY-MM NamaBulan" (Bahasa Indonesia)
# Tidak membuat ulang kalau foldernya sudah ada.
# ---------------------------------------------------------------------------
MONTH_NUM=$(date +"%m")
YEAR_NUM=$(date +"%Y")
BULAN_ID=("Januari" "Februari" "Maret" "April" "Mei" "Juni" "Juli" "Agustus" "September" "Oktober" "November" "Desember")
MONTH_NAME="${BULAN_ID[$((10#$MONTH_NUM - 1))]}"
REPORT_DIR="${YEAR_NUM}-${MONTH_NUM} ${MONTH_NAME}"

if [ -d "$REPORT_DIR" ]; then
    echo "Folder laporan bulan ini sudah ada: \"$REPORT_DIR\" (tidak dibuat ulang)"
else
    mkdir -p "$REPORT_DIR"
    echo "Folder laporan baru dibuat: \"$REPORT_DIR\""
fi

TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
LOGFILE="${REPORT_DIR}/${DOMAIN}_scan_${TIMESTAMP}.txt"
SUMMARY_FILE="${REPORT_DIR}/${DOMAIN}_summary_${TIMESTAMP}.txt"

# Counter temuan per tool, untuk executive summary
declare -A FINDING_COUNT
declare -A TOOL_STATUS
CRIT_COUNT=0; HIGH_COUNT=0; MED_COUNT=0; LOW_COUNT=0; INFO_COUNT=0

# ---------------------------------------------------------------------------
# Basis pengetahuan remediasi singkat per kategori tool (ringkas, bukan pengganti
# analisis manual — tetap perlu verifikasi tiap temuan sebelum dianggap valid)
# ---------------------------------------------------------------------------
remediation_for() {
    case "$1" in
        wafw00f)       echo "Jika belum ada WAF, pertimbangkan pasang WAF (mis. ModSecurity/Cloudflare) di depan aplikasi untuk lapisan filter tambahan." ;;
        dnsrecon)      echo "Pastikan zone transfer (AXFR) dinonaktifkan untuk pihak tak dikenal, dan record DNS tidak membocorkan infrastruktur internal." ;;
        amass|fierce|theharvester) echo "Audit subdomain/email yang ditemukan: nonaktifkan subdomain tak terpakai, dan batasi informasi kontak/karyawan yang mudah dipanen publik." ;;
        nmap)          echo "Tutup port yang tidak diperlukan, batasi akses service administratif (SSH/RDP/DB) hanya dari IP tepercaya, dan update versi service yang terdeteksi usang." ;;
        sslscan)       echo "Nonaktifkan protokol/cipher lemah (SSLv3, TLS 1.0/1.1, cipher RC4/export), aktifkan HSTS, dan perbarui sertifikat bila mendekati expired." ;;
        nikto)         echo "Perbaiki header keamanan (X-Frame-Options, CSP, X-Content-Type-Options), hapus file/direktori default yang terekspos, dan update versi web server." ;;
        nuclei)        echo "Prioritaskan patch untuk CVE dengan severity critical/high terlebih dulu; verifikasi exposure (file config, panel admin) yang ditemukan tidak publik." ;;
        wapiti)        echo "Terapkan input validation & output encoding untuk cegah XSS/SQLi; gunakan prepared statement di query database." ;;
        wpscan)        echo "Update WordPress core, tema, dan plugin ke versi terbaru; hapus plugin tak terpakai; batasi akses wp-admin dan nonaktifkan XML-RPC bila tak dibutuhkan." ;;
        zap)           echo "Tinjau tiap alert ZAP satu per satu; umumnya terkait header keamanan, cookie flag (HttpOnly/Secure), dan validasi input pada form." ;;
        *)             echo "Tinjau manual hasil scan untuk menentukan langkah remediasi yang sesuai." ;;
    esac
}

# ---------------------------------------------------------------------------
# Spinner animasi loading (mirip RapidScan) - berjalan di background selama
# tool sedang bekerja, supaya terlihat jelas prosesnya masih berjalan dan
# bukan hang/not responding.
# ---------------------------------------------------------------------------
SPINNER_CHARS='⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏'
SPINNER_PID=""

start_spinner() {
    local label="$1"
    local start_ts
    start_ts=$(date +%s)
    {
        local i=0
        local len=${#SPINNER_CHARS}
        while true; do
            local now elapsed mins secs
            now=$(date +%s)
            elapsed=$((now - start_ts))
            mins=$((elapsed / 60))
            secs=$((elapsed % 60))
            printf "\r  %s %-45s [%02d:%02d]  " "${SPINNER_CHARS:$((i % len)):1}" "$label" "$mins" "$secs"
            i=$((i + 1))
            sleep 0.15
        done
    } &
    SPINNER_PID=$!
    disown "$SPINNER_PID" 2>/dev/null || true
}

stop_spinner() {
    local status="$1"
    if [ -n "$SPINNER_PID" ]; then
        kill "$SPINNER_PID" >/dev/null 2>&1
        wait "$SPINNER_PID" 2>/dev/null
        SPINNER_PID=""
    fi
    # Bersihkan baris spinner, lalu tulis status akhir
    printf "\r\033[K"
    if [ "$status" == "ok" ]; then
        echo "  ✔ selesai"
    elif [ "$status" == "skip" ]; then
        echo "  ⚠ dilewati (tool tidak terinstall)"
    else
        echo "  ✖ error (cek log untuk detail)"
    fi
}

# Helper: tulis header section + jalankan command, log stdout+stderr, hitung temuan
run_section() {
    local key="$1"
    local title="$2"
    shift 2
    {
        echo ""
        echo "=================================================================="
        echo "[$(date '+%Y-%m-%d %H:%M:%S')] $title"
        echo "Command: $*"
        echo "=================================================================="
    } >> "$LOGFILE"

    if command -v "$1" >/dev/null 2>&1; then
        local tmp_out exit_code
        tmp_out=$(mktemp)

        start_spinner "$title"
        "$@" > "$tmp_out" 2>&1
        exit_code=$?
        if [ "$exit_code" -eq 0 ]; then
            stop_spinner "ok"
        else
            stop_spinner "error"
        fi

        cat "$tmp_out" >> "$LOGFILE"

        # Hitung severity dari output nuclei (format baku: [severity])
        if [ "$key" == "nuclei" ]; then
            local c h m l i
            c=$(grep -oc '\[critical\]' "$tmp_out" || true)
            h=$(grep -oc '\[high\]' "$tmp_out" || true)
            m=$(grep -oc '\[medium\]' "$tmp_out" || true)
            l=$(grep -oc '\[low\]' "$tmp_out" || true)
            i=$(grep -oc '\[info\]' "$tmp_out" || true)
            CRIT_COUNT=$((CRIT_COUNT + c)); HIGH_COUNT=$((HIGH_COUNT + h))
            MED_COUNT=$((MED_COUNT + m)); LOW_COUNT=$((LOW_COUNT + l)); INFO_COUNT=$((INFO_COUNT + i))
            FINDING_COUNT[$key]=$((c + h + m + l + i))
        elif [ "$key" == "nikto" ]; then
            FINDING_COUNT[$key]=$(grep -c '^+ ' "$tmp_out" || true)
        elif [ "$key" == "wapiti" ]; then
            FINDING_COUNT[$key]=$(grep -ic 'vulnerability' "$tmp_out" || true)
        else
            FINDING_COUNT[$key]=$(wc -l < "$tmp_out")
        fi
        TOOL_STATUS[$key]="SELESAI"
        rm -f "$tmp_out"
        echo "[$(date '+%Y-%m-%d %H:%M:%S')] Selesai: $title" >> "$LOGFILE"
    else
        echo "[SKIP] Tool '$1' tidak ditemukan di sistem. Lewati." >> "$LOGFILE"
        printf "  %-45s ⚠ dilewati (tool tidak terinstall)\n" "$title"
        TOOL_STATUS[$key]="SKIP (tidak terinstall)"
        FINDING_COUNT[$key]=0
    fi
}

# Header file log
{
    echo "=================================================================="
    echo " LAPORAN SCAN"
    echo " Target    : $TARGET_URL"
    echo " Domain    : $DOMAIN"
    echo " Mulai     : $(date '+%Y-%m-%d %H:%M:%S')"
    echo " Operator  : $(whoami)@$(hostname)"
    echo " Folder    : $REPORT_DIR"
    echo "=================================================================="
} > "$LOGFILE"

echo "Target : $TARGET_URL"
echo "Folder : $REPORT_DIR"
echo "Log    : $LOGFILE"
echo ""

# ---------------------------------------------------------------------------
# Recon & fingerprinting
# ---------------------------------------------------------------------------
[ "${RUN[whatweb]}" -eq 1 ]      && { echo "-> whatweb...";      run_section whatweb      "Fingerprint Teknologi (whatweb)" whatweb -v "$TARGET_URL"; }
[ "${RUN[wafw00f]}" -eq 1 ]      && { echo "-> wafw00f...";      run_section wafw00f      "Deteksi WAF (wafw00f)" wafw00f "$TARGET_URL"; }
[ "${RUN[dnsrecon]}" -eq 1 ]     && { echo "-> dnsrecon...";     run_section dnsrecon     "Enumerasi DNS (dnsrecon)" dnsrecon -d "$DOMAIN"; }
[ "${RUN[amass]}" -eq 1 ]        && { echo "-> amass...";        run_section amass        "Enumerasi Subdomain (amass)" amass enum -passive -d "$DOMAIN"; }
[ "${RUN[fierce]}" -eq 1 ]       && { echo "-> fierce...";       run_section fierce       "Enumerasi DNS Tambahan (fierce)" fierce --domain "$DOMAIN"; }
[ "${RUN[theharvester]}" -eq 1 ] && { echo "-> theHarvester..."; run_section theharvester "OSINT Email/Subdomain (theHarvester)" theHarvester -d "$DOMAIN" -b all; }

# ---------------------------------------------------------------------------
# Infrastruktur
# ---------------------------------------------------------------------------
[ "${RUN[nmap]}" -eq 1 ]         && { echo "-> nmap...";         run_section nmap         "Port & Service Scan (nmap)" nmap -sV -Pn "$DOMAIN"; }
[ "${RUN[sslscan]}" -eq 1 ]      && { echo "-> sslscan...";      run_section sslscan      "Cek Konfigurasi SSL/TLS (sslscan)" sslscan "$DOMAIN"; }

# ---------------------------------------------------------------------------
# Aplikasi web
# ---------------------------------------------------------------------------
[ "${RUN[nikto]}" -eq 1 ]        && { echo "-> nikto...";        run_section nikto        "Nikto Scan" nikto -h "$TARGET_URL"; }
[ "${RUN[nuclei]}" -eq 1 ]       && { echo "-> nuclei...";       run_section nuclei       "Nuclei Scan (CVEs + Exposures, template terkini)" nuclei -u "$TARGET_URL" -t cves/ -t exposures/ -t misconfiguration/ -t vulnerabilities/; }
[ "${RUN[wapiti]}" -eq 1 ]       && { echo "-> wapiti...";       run_section wapiti       "Wapiti Scan" wapiti -u "$TARGET_URL" -f txt -o "${REPORT_DIR}/wapiti_${DOMAIN}_${TIMESTAMP}.txt"; }
[ "${RUN[wpscan]}" -eq 1 ]       && { echo "-> wpscan...";       run_section wpscan       "WPScan (deteksi WordPress)" wpscan --url "$TARGET_URL" --no-banner; }
[ "${RUN[zap]}" -eq 1 ]          && { echo "-> ZAP baseline..."; run_section zap          "ZAP Baseline Scan" zap-baseline.py -t "$TARGET_URL"; }

# ---------------------------------------------------------------------------
# Susun Executive Summary (terpisah dari log mentah, format ringkas ala RapidScan)
# ---------------------------------------------------------------------------
{
    echo "=================================================================="
    echo " EXECUTIVE SUMMARY"
    echo "=================================================================="
    echo " Target    : $TARGET_URL"
    echo " Tanggal   : $(date '+%Y-%m-%d %H:%M:%S')"
    echo " Folder    : $REPORT_DIR"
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
    echo "------------------------------------------------------------------"
    echo " STATUS PER TOOL & JUMLAH BARIS TEMUAN (mentah, perlu verifikasi manual)"
    echo "------------------------------------------------------------------"
    for key in "${!TOOL_STATUS[@]}"; do
        printf " %-14s : %-22s : %s temuan/baris\n" "$key" "${TOOL_STATUS[$key]}" "${FINDING_COUNT[$key]:-0}"
    done
    echo ""
    echo "------------------------------------------------------------------"
    echo " REKOMENDASI REMEDIASI RINGKAS PER KATEGORI"
    echo "------------------------------------------------------------------"
    for key in "${!TOOL_STATUS[@]}"; do
        if [ "${TOOL_STATUS[$key]}" == "SELESAI" ] && [ "${FINDING_COUNT[$key]:-0}" -gt 0 ]; then
            echo " [$key] $(remediation_for "$key")"
        fi
    done
    echo ""
    echo "------------------------------------------------------------------"
    echo " CATATAN"
    echo "------------------------------------------------------------------"
    echo " - Jumlah temuan di atas bersifat mentah (jumlah baris/pola terdeteksi)."
    echo "   Khusus Nuclei, klasifikasi severity mengikuti template resmi project"
    echo "   (selalu sinkron ke versi terbaru sebelum scan untuk cakupan CVE terkini)."
    echo " - False positive mungkin terjadi; setiap temuan tetap perlu divalidasi"
    echo "   manual (mis. lewat Burp Repeater) sebelum dianggap kerentanan nyata."
    echo " - Scan ini tidak mencakup pengujian authenticated (setelah login) dan"
    echo "   business logic flaw (IDOR, broken access control, dll) - itu butuh"
    echo "   pengujian manual terpisah."
    echo " - Detail lengkap tiap tool ada di file log: $(basename "$LOGFILE")"
    echo "=================================================================="
} > "$SUMMARY_FILE"

# Footer log
{
    echo ""
    echo "=================================================================="
    echo " Scan selesai pada: $(date '+%Y-%m-%d %H:%M:%S')"
    echo "=================================================================="
} >> "$LOGFILE"

echo ""
echo "Selesai."
echo "Log detail     : $LOGFILE"
echo "Executive summary : $SUMMARY_FILE"
