#!/bin/bash
TARGET="192.168.1.215"
BREAK=300
log() { echo "[$(date +'%H:%M:%S')] $1 - $2"; }
rest() { echo "  Resting 5min..."; sleep $BREAK; }

echo "========================================"
echo "Recon Topup 2"
echo "Start: $(date)"
echo "========================================"

echo ""; echo "=== [1/3] Recon_Nmap_Service ==="
log "Recon_Nmap_Service" "start"
nmap -sV -p 1-10000 --version-intensity 5 $TARGET -n -Pn 2>/dev/null
log "Recon_Nmap_Service" "end"
rest

echo ""; echo "=== [2/3] Recon_Nmap_OS ==="
log "Recon_Nmap_OS" "start"
sudo nmap -O --osscan-guess -p 1-10000 $TARGET -n -Pn 2>/dev/null
log "Recon_Nmap_OS" "end"
rest

echo ""; echo "=== [3/3] Recon_Web ==="
log "Recon_Web" "start"
for i in $(seq 1 1600); do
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

echo ""; echo "Done! End: $(date)"
