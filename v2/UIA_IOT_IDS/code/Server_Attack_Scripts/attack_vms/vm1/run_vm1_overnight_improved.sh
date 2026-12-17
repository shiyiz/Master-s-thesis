#!/bin/bash

# =========================================
# VM1 Overnight Attack Suite (IMPROVED v2)
# =========================================
# Three-phase attack collection with breaks
# =========================================

TARGET="192.168.1.215"
VM_IP=$(hostname -I | awk '{print $1}')
EXPECTED_END=$(date -d '+6.5 hours' +"%Y-%m-%d %H:%M:%S")

echo "========================================="
echo "VM1 Overnight Attack Suite (IMPROVED v2)"
echo "========================================="
echo "VM IP: $VM_IP"
echo "Target: $TARGET"
echo "Start time: $(date)"
echo "Attack Schedule:"
echo "  1. Multi-Phase Port Scan (~95min) + Recovery (30min)"
echo "  2. SSH Brute Port 2244 w/ RockyYou (2h) + Recovery (30min)"
echo "  3. Telnet Brute Port 23 (2h)"
echo "Total duration: ~6.5 hours"
echo "Expected completion: $EXPECTED_END"
echo "Expected data: ~25,000 rows"
echo "========================================="

# ─────────────────────────────────────────
# Attack 1: Multi-Phase Port Scan (WITH BREAKS)
# ─────────────────────────────────────────
echo "[$(date)] Starting Attack 1/3: Multi-Phase Port Scan (~95min)"
bash "$HOME/iot_attacks/attack_01_portscan_improved.sh"
echo "[$(date)] Port Scan complete. Recovery (30min)..."
sleep 1800

# ─────────────────────────────────────────
# Attack 2: SSH Brute Force (Port 2244)
# ─────────────────────────────────────────
echo "[$(date)] Starting Attack 2/3: SSH Brute Force (2h)"
bash "$HOME/iot_attacks/attack_02_ssh_brute_2244.sh"
echo "[$(date)] SSH Brute complete. Recovery (30min)..."
sleep 1800

# ─────────────────────────────────────────
# Attack 3: Telnet Brute Force (Port 23)
# ─────────────────────────────────────────
echo "[$(date)] Starting Attack 3/3: Telnet Brute Force (2h)"
bash "$HOME/iot_attacks/attack_03_telnet_brute.sh"
echo "[$(date)] Telnet Brute complete."

echo ""
echo "========================================="
echo "ALL ATTACKS COMPLETE!"
echo "========================================="
echo "End: $(date)"
echo "Target: $TARGET"
echo ""
echo "CHECK RESULTS ON RASPBERRY PI:"
echo "  cd ~/iot_project/features"
echo "  wc -l device_150_*.csv"
echo "  awk -F',' 'NR>1 {print \$6}' device_150_*.csv | sort | uniq -c"
echo ""
echo "Attack Log:"
echo "  cat ~/iot_attacks/logs/attack_log.csv"
echo "========================================="
