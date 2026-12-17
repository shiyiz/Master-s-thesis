#!/bin/bash

# =========================================
# PRE-LAUNCH TEST SCRIPT
# =========================================
# Tests extractor + attacks before overnight run
# Duration: ~3 minutes
# =========================================

TARGET="192.168.1.215"
KALI_IP=$(hostname -I | awk '{print $1}')

echo "========================================="
echo "Pre-Launch Test Suite"
echo "========================================="
echo "Kali VM: $KALI_IP"
echo "Target:  $TARGET"
echo "Time:    $(date)"
echo "========================================="
echo ""

# Test 1: Quick port scan (30 seconds)
echo "[TEST 1/4] Quick port scan (30s)..."
timeout 30 nmap -sS -p 22,23,80,2244,5000,8080 --max-rate 50 $TARGET > /dev/null 2>&1
echo "  ✓ Port scan test complete"
sleep 5

# Test 2: SSH connection attempts (30 seconds)
echo "[TEST 2/4] SSH auth attempts (30s)..."
timeout 30 hydra -l pi -P /usr/share/wordlists/rockyou.txt -s 2244 -t 2 -w 5 $TARGET ssh > /dev/null 2>&1
echo "  ✓ SSH brute test complete"
sleep 5

# Test 3: Telnet connection attempts (30 seconds)
echo "[TEST 3/4] Telnet auth attempts (30s)..."
timeout 30 hydra -l admin -P /usr/share/wordlists/rockyou.txt -t 2 -w 5 $TARGET telnet > /dev/null 2>&1
echo "  ✓ Telnet brute test complete"
sleep 5

# Test 4: HTTP requests (30 seconds)
echo "[TEST 4/4] HTTP requests (30s)..."
for i in {1..10}; do
    curl -s http://$TARGET:5000/health > /dev/null 2>&1
    curl -s http://$TARGET:80/ > /dev/null 2>&1
    curl -s http://$TARGET:8080/ > /dev/null 2>&1
    sleep 2
done
echo "  ✓ HTTP test complete"

echo ""
echo "========================================="
echo "Test Complete! Waiting 40s for auto-save..."
echo "========================================="
sleep 40

echo ""
echo "========================================="
echo "CHECK RESULTS ON RASPBERRY PI:"
echo "========================================="
echo "Run these commands on RPi:"
echo ""
echo "# Check if CSV was created:"
echo "ls -lh ~/iot_project/features/"
echo ""
echo "# Count total rows:"
echo "wc -l ~/iot_project/features/device_*.csv"
echo ""
echo "# Check service breakdown:"
echo "awk -F',' 'NR>1 {print \$6}' ~/iot_project/features/device_*.csv | sort | uniq -c"
echo ""
echo "# Verify no device_215 (should only see device_150):"
echo "ls ~/iot_project/features/device_215* 2>&1 | grep 'No such file'"
echo ""
echo "# Check for self-talk (should be ZERO):"
echo "awk -F',' 'NR>1 && \$2==\$4 {print \"SELF-TALK:\", \$2, \$4}' ~/iot_project/features/device_*.csv"
echo ""
echo "# Check for port_0 noise (should be ZERO):"
echo "awk -F',' 'NR>1 && \$6==\"port_0\" {count++} END {print \"port_0 rows:\", count+0}' ~/iot_project/features/device_*.csv"
echo ""
echo "========================================="
echo "EXPECTED RESULTS:"
echo "  - device_150_2503.csv exists (10-50 rows)"
echo "  - NO device_215 file"
echo "  - NO self-talk rows"
echo "  - NO port_0 rows"
echo "  - Services: SSH-Custom, Telnet, HTTP, Flask/IoT"
echo "========================================="
