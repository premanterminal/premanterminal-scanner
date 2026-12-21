FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    bash ca-certificates curl jq whois dnsutils git \
    nikto whatweb wafw00f dnsrecon fierce sslscan nmap amass \
    ffuf gobuster libimage-exiftool-perl weasyprint \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/premanterminal
COPY premanterminal-v3.2.1.sh /opt/premanterminal/premanterminal-v3.2.1.sh
RUN chmod +x /opt/premanterminal/premanterminal-v3.2.1.sh

WORKDIR /scans
ENTRYPOINT ["/opt/premanterminal/premanterminal-v3.2.1.sh"]
CMD ["--help"]
