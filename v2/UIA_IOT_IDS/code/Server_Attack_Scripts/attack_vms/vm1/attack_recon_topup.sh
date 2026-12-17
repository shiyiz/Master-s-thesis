#!/bin/bash
# Recon Topup Script - 12hr version
# RECON_MODE must be True on RPi, disconnect SSH first!
TARGET="192.168.1.215"
BREAK=300

log() { echo "[$(date +'%H:%M:%S')] $1 - $2"; }
rest() { echo "  Resting 5min..."; sleep $BREAK; }

echo "========================================"
echo "Recon Topup Script (12hr)"
echo "Start: $(date)"
echo "========================================"

# [1] Nmap SYN - 7 runs ~3min → +46k → cap at 20k ✅
echo ""; echo "=== [1/5] Recon_Nmap_SYN ==="
log "Recon_Nmap_SYN" "start"
for i in 1 2 3 4 5 6 7; do
    nmap -sS -p- --min-rate 5000 -T4 $TARGET -n -Pn 2>/dev/null
done
log "Recon_Nmap_SYN" "end"
rest

# [2] Nmap Service - 5 runs ~10min → +20k → total ~24k ✅
echo ""; echo "=== [2/5] Recon_Nmap_Service ==="
log "Recon_Nmap_Service" "start"
for i in 1 2 3 4 5; do
    nmap -sV -p 1-10000 --version-intensity 5 $TARGET -n -Pn 2>/dev/null
done
log "Recon_Nmap_Service" "end"
rest

# [3] Nmap OS - 5 runs ~10min → +20k → total ~24k ✅
echo ""; echo "=== [3/5] Recon_Nmap_OS ==="
log "Recon_Nmap_OS" "start"
for i in 1 2 3 4 5; do
    sudo nmap -O --osscan-guess -p 1-10000 $TARGET -n -Pn 2>/dev/null
done
log "Recon_Nmap_OS" "end"
rest

# [4] Masscan - 3 runs ~2.5min → +8k → total ~24k ✅
echo ""; echo "=== [4/5] Recon_Masscan ==="
log "Recon_Masscan" "start"
for i in 1 2 3; do
    sudo masscan $TARGET -p 1-65535 --rate=10000 --wait=3 2>/dev/null
done
log "Recon_Masscan" "end"
rest

# [5] Web - 2000 iters ~33min → +20k → total ~22k ✅
echo ""; echo "=== [5/5] Recon_Web ==="
log "Recon_Web" "start"
for i in $(seq 1 2000); do
    curl -s "http://$TARGET:5000/" -o /dev/null
    curl -s "http://$TARGET:5000/admin" -o /dev/null
    curl -s "http://$TARGET:5000/.env" -o /dev/null
    curl -s "http://$TARGET:5000/config" -o /dev/null
    curl -s "http://$TARGET:5000/robots.txt" -o /dev/null
    curl -s "http://$TARGET:5000/backup" -o /dev/null
    curl -s "http://$TARGET:5000/login" -o /dev/null
    curl -s "http://$TARGET:5000/api" -o /dev/null
    curl -s "http://$TARGET:80/" -o /dev/null
    curl -s "http://$TARGET:8080/" -o /dev/null
done
log "Recon_Web" "end"
rest

# [6] Ping - remaining ~10hrs at 10/s → ~36k rows ✅
echo ""; echo "=== [6/6] Recon_Ping ==="
log "Recon_Ping" "start"
fping -c 36000 $TARGET > /dev/null 2>&1
log "Recon_Ping" "end"

echo ""
echo "========================================"
echo "Recon topup complete!"
echo "End: $(date)"
echo "========================================"
