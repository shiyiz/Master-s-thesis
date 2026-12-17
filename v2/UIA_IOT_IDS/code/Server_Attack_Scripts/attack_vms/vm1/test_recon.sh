#!/bin/bash
# Reconnaissance test script
# RECON_MODE must be True on RPi, disconnect SSH first!
TARGET="192.168.1.215"
BREAK=60  # 1min break for testing

log() { echo "[$(date +'%H:%M:%S')] $1 - $2"; }
rest() { echo "  Resting 1min..."; sleep $BREAK; }

echo "========================================"
echo "Recon Test Script"
echo "RECON_MODE must be ON, SSH disconnected!"
echo "Start: $(date)"
echo "========================================"

# 1. Recon_Nmap_SYN - SYN scan all ports
echo ""; echo "=== [1/7] Recon_Nmap_SYN ==="
log "Recon_Nmap_SYN" "start"
nmap -sS -p- --min-rate 5000 -T4 $TARGET -n -Pn 2>/dev/null
log "Recon_Nmap_SYN" "end"
rest

# 2. Recon_Nmap_Service - Service version scan
echo ""; echo "=== [2/7] Recon_Nmap_Service ==="
log "Recon_Nmap_Service" "start"
nmap -sV -p 21,22,23,80,443,2244,3000,5000,8080,8086 --version-intensity 5 $TARGET -n -Pn 2>/dev/null
log "Recon_Nmap_Service" "end"
rest

# 3. Recon_Nmap_OS - OS fingerprinting
echo ""; echo "=== [3/7] Recon_Nmap_OS ==="
log "Recon_Nmap_OS" "start"
sudo nmap -O --osscan-guess $TARGET -n -Pn 2>/dev/null
log "Recon_Nmap_OS" "end"
rest

# 4. Recon_VulScan - Vulnerability scan with vulscan
echo ""; echo "=== [4/7] Recon_VulScan ==="
log "Recon_VulScan" "start"
nmap -sV --script=vulscan/vulscan.nse -p 21,22,23,80,5000 $TARGET -n -Pn 2>/dev/null || \
nmap -sV --script=vuln -p 21,22,23,80,5000 $TARGET -n -Pn 2>/dev/null
log "Recon_VulScan" "end"
rest

# 5. Recon_Ping - Ping sweep / host discovery
echo ""; echo "=== [5/7] Recon_Ping ==="
log "Recon_Ping" "start"
fping -c 10 $TARGET 2>/dev/null || ping -c 20 $TARGET
nmap -sn $TARGET 2>/dev/null
log "Recon_Ping" "end"
rest

# 6. Recon_Masscan - High speed port scan
echo ""; echo "=== [6/7] Recon_Masscan ==="
log "Recon_Masscan" "start"
sudo masscan $TARGET -p 1-65535 --rate=10000 --wait=3 2>/dev/null
log "Recon_Masscan" "end"
rest

# 7. Recon_Web - Web vulnerability scan
echo ""; echo "=== [7/7] Recon_Web (Nikto) ==="
log "Recon_Web" "start"
nikto -h http://$TARGET:5000 -maxtime 30s 2>/dev/null || \
curl -s "http://$TARGET:5000/robots.txt" -o /dev/null && \
curl -s "http://$TARGET:5000/admin" -o /dev/null && \
curl -s "http://$TARGET:5000/.env" -o /dev/null && \
curl -s "http://$TARGET:5000/config.php" -o /dev/null
log "Recon_Web" "end"

echo ""
echo "========================================"
echo "Recon test complete! Check features."
echo "End: $(date)"
echo "========================================"
