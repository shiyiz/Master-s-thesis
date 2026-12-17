#!/bin/bash
# =====================================================================
# recon_recollect.sh — re-collect Recon_Nmap_Service / Recon_Nmap_OS / Recon_Web
# Run on VM1 (192.168.1.150). ONE class per run, so each class gets its own
# capture file on the Pi (no time-based labelling needed).
#
# Why: the old (v1) captures of these three classes contain only SYN windows
# (no ACK/PSH, no payload) — identical to Nmap_SYN/Masscan. Same issue the old
# Recon_VulScan had; VulScan was fixed by re-capturing with the new extractor
# and a focused port list. This script does the same for the other three.
#
# On the Pi BEFORE each run (new terminal, SSH not over the capture NIC if possible):
#     sudo python3 network_extractor_v2.py recon
# After each run: Ctrl+C the extractor, then rename the output, e.g.
#     mv features/device_150_DDMM.csv features/recon_service_v3.csv
#
# Usage:
#     bash recon_recollect.sh service 600      # 10-min pilot
#     bash recon_recollect.sh os      600
#     bash recon_recollect.sh web     600
#     bash recon_recollect.sh service 28800    # full run (8 h) after pilot check
#
# Port list = the same 10 service ports used for the re-collected VulScan.
# Includes closed ports (443, 8086 etc.) on purpose: nmap -O needs at least
# one open AND one closed port for a reliable fingerprint.
# =====================================================================
TARGET="192.168.1.215"
PORTS="21,22,23,80,443,2244,3000,5000,8080,8086"
CLASS="$1"
DURATION="${2:-600}"

log() { echo "[$(date +'%Y-%m-%d %H:%M:%S')] $*"; }

if [ -z "$CLASS" ]; then
    echo "Usage: bash $0 {service|os|web} [seconds]"; exit 1
fi

END=$((SECONDS + DURATION))
run=0
log "START class=$CLASS duration=${DURATION}s target=$TARGET"

case "$CLASS" in
  service)
    # Recon_Nmap_Service: SYN discovery + service/version probes (with payload)
    while [ $SECONDS -lt $END ]; do
        run=$((run+1))
        nmap -sV --version-intensity 5 -p $PORTS $TARGET -n -Pn > /dev/null 2>&1
    done ;;
  os)
    # Recon_Nmap_OS: OS fingerprint probes (TCP T1–T7, ICMP echo, UDP closed-port probe)
    while [ $SECONDS -lt $END ]; do
        run=$((run+1))
        sudo nmap -O --osscan-guess -p $PORTS $TARGET -n -Pn > /dev/null 2>&1
    done ;;
  web)
    # Recon_Web: same HTTP enumeration requests as the original script
    while [ $SECONDS -lt $END ]; do
        run=$((run+1))
        for p in / /admin /.env /config /robots.txt /backup /login /api; do
            curl -s -m 5 "http://$TARGET:5000$p" -o /dev/null
        done
        curl -s -m 5 "http://$TARGET:80/"   -o /dev/null
        curl -s -m 5 "http://$TARGET:8080/" -o /dev/null
    done ;;
  *)
    echo "Unknown class: $CLASS (use service|os|web)"; exit 1 ;;
esac

log "END class=$CLASS runs=$run"
