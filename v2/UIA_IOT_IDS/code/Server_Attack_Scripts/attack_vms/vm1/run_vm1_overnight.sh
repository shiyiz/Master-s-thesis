#!/bin/bash

RECOVERY=1800  # 30 minutes

echo "========================================="
echo "VM1 Overnight Attack Suite (RockyYou)"
echo "========================================="
echo "VM IP: $(hostname -I | awk '{print $1}')"
echo "Target: 192.168.1.215"
echo "Start time: $(date)"
echo ""
echo "Attack Schedule:"
echo "  1. Port Scan (2h) + Recovery (30min)"
echo "  2. SSH Brute Port 2244 w/ RockyYou (2h) + Recovery (30min)"
echo "  3. Telnet Brute Port 23 (2h)"
echo ""
echo "Total duration: ~7 hours"
echo "Expected completion: $(date -d '+7 hours' '+%Y-%m-%d %H:%M:%S')"
echo "Expected data: ~31,000 rows"
echo "========================================="
echo ""

# Attack 1: Port Scan
echo "[$(date)] Starting Attack 1/3: Port Scan (2h)"
./attack_01_portscan.sh
echo "[$(date)] Port Scan complete. Recovery (30min)..."
sleep $RECOVERY

# Attack 2: SSH Brute Force
echo ""
echo "[$(date)] Starting Attack 2/3: SSH Brute Port 2244 w/ RockyYou (2h)"
./attack_02_ssh_brute_2244.sh
echo "[$(date)] SSH Brute complete. Recovery (30min)..."
sleep $RECOVERY

# Attack 3: Telnet Brute Force
echo ""
echo "[$(date)] Starting Attack 3/3: Telnet Brute (2h)"
./attack_03_telnet_brute.sh
echo "[$(date)] Telnet Brute complete."

echo ""
echo "========================================="
echo "ALL ATTACKS COMPLETED!"
echo "End time: $(date)"
echo ""
echo "Check data on Raspberry Pi:"
echo "  ssh shiyiz@192.168.1.215"
echo "  wc -l ~/iot_project/features/device_150_*.csv"
echo "  awk -F',' 'NR>1 {print \$6}' ~/iot_project/features/device_150_*.csv | sort | uniq -c"
echo "========================================="
