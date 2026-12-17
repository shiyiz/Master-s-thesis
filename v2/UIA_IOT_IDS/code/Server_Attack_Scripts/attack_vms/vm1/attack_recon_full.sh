#!/bin/bash
# Full Recon Attack Script
# RECON_MODE must be True on RPi, disconnect SSH first!
TARGET="192.168.1.215"
BREAK=300

log() { echo "[$(date +'%H:%M:%S')] $1 - $2"; }
rest() { echo "  Resting 5min..."; sleep $BREAK; }

echo "========================================"
echo "Full Recon Attack Script"
echo "RECON_MODE must be ON, SSH disconnected!"
echo "Start: $(date)"
echo "========================================"

# 1. Nmap SYN - full port scan (~235 rows/s, 2 runs = ~21k rows)
echo ""; echo "=== [1/7] Recon_Nmap_SYN ==="
log "Recon_Nmap_SYN" "start"
for i in 1 2; do
    nmap -sS -p- --min-rate 5000 -T4 $TARGET -n -Pn 2>/dev/null
done
log "Recon_Nmap_SYN" "end"
rest

# 2. Nmap Service (~64 rows/s, 2 runs ~5min = ~20k rows)
echo ""; echo "=== [2/7] Recon_Nmap_Service ==="
log "Recon_Nmap_Service" "start"
for i in 1 2; do
    nmap -sV -p 1-10000 --version-intensity 5 $TARGET -n -Pn 2>/dev/null
done
log "Recon_Nmap_Service" "end"
rest

# 3. Nmap OS (~72 rows/s, 2 runs ~5min = ~20k rows)
echo ""; echo "=== [3/7] Recon_Nmap_OS ==="
log "Recon_Nmap_OS" "start"
for i in 1 2; do
    sudo nmap -O --osscan-guess -p 1-10000 $TARGET -n -Pn 2>/dev/null
done
log "Recon_Nmap_OS" "end"
rest

# 4. VulScan (~1 row/s, 8hr loop = ~20k rows)
echo ""; echo "=== [4/7] Recon_VulScan ==="
log "Recon_VulScan" "start"
END=$((SECONDS + 20000))
run=0
while [ $SECONDS -lt $END ]; do
    run=$((run+1))
    nmap -sV --script=/usr/share/nmap/scripts/vulscan.nse \
        -p 21,22,23,80,443,2244,3000,5000,8080,8086 \
        $TARGET -n -Pn 2>/dev/null
done
log "Recon_VulScan" "end"
rest

# 5. Ping (~1 row/s, 20k pings = ~20k rows)
echo ""; echo "=== [5/7] Recon_Ping ==="
log "Recon_Ping" "start"
fping -c 20000 $TARGET > /dev/null 2>&1
log "Recon_Ping" "end"
rest

# 6. Masscan (~27 rows/s, 5 runs ~12min = ~20k rows)
echo ""; echo "=== [6/7] Recon_Masscan ==="
log "Recon_Masscan" "start"
for i in 1 2 3 4 5; do
    sudo masscan $TARGET -p 1-65535 --rate=10000 --wait=3 2>/dev/null
done
log "Recon_Masscan" "end"
rest

# 7. Web (~8.3 rows/s, 2400 iters ~40min = ~20k rows)
echo ""; echo "=== [7/7] Recon_Web ==="
log "Recon_Web" "start"
for i in $(seq 1 2400); do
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

echo ""
echo "========================================"
echo "All Recon attacks complete!"
echo "End: $(date)"
echo "========================================"
