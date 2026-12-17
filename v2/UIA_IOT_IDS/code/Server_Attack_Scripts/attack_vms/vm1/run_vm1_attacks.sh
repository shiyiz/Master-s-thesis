#!/bin/bash

RECOVERY_TIME=1800  # 30 minutes between attacks

echo "========================================="
echo "VM 1 Attack Suite - Sequential Execution"
echo "VM IP: $(hostname -I | awk '{print $1}')"
echo "Target: 192.168.1.215"
echo "========================================="
echo "Start time: $(date)"
echo ""
echo "Attack Schedule:"
echo "  1. Port Scan (2h) + Recovery (30min) = 2.5h"
echo "  2. SSH Brute (4h) + Recovery (30min) = 4.5h"  
echo "  3. Telnet Brute (2h) = 2h"
echo "Total expected: ~9 hours"
echo "========================================="
echo ""

# Attack 1: Port Scan
echo "[$(date)] Starting Attack 1/3: Port Scan"
./attack_01_portscan.sh
echo "[$(date)] Port Scan complete. Waiting 30min recovery..."
sleep $RECOVERY_TIME

# Attack 2: SSH Brute Force
echo ""
echo "[$(date)] Starting Attack 2/3: SSH Brute Force"
./attack_02_ssh_brute.sh
echo "[$(date)] SSH Brute Force complete. Waiting 30min recovery..."
sleep $RECOVERY_TIME

# Attack 3: Telnet Brute Force
echo ""
echo "[$(date)] Starting Attack 3/3: Telnet Brute Force"
./attack_03_telnet_brute.sh
echo "[$(date)] Telnet Brute Force complete."

echo ""
echo "========================================="
echo "All attacks completed!"
echo "End time: $(date)"
echo "Attack log: logs/attack_log.csv"
echo "========================================="
