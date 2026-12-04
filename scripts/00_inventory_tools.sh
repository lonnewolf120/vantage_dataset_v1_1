#!/usr/bin/env bash
set -euo pipefail
mkdir -p artifacts/logs
OUT="artifacts/logs/inventory_$(date +%Y%m%d_%H%M%S).txt"
echo "Cyber Range Tool Inventory — $(date -u)" | tee $OUT

for host in labuser@203.0.113.66 labuser@203.0.113.64 labuser@203.0.113.65; do
  echo -e "\n=== $host ===" | tee -a $OUT
  ssh -o BatchMode=yes -o ConnectTimeout=8 "$host" \
    "hostname; uname -a; nproc; free -h | grep Mem; df -h / 2>/dev/null; \
     which nmap masscan hydra hping3 sqlmap nikto msfconsole tcpdump dumpcap 2>/dev/null; \
     echo '---docker---'; docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null | head -10" \
    2>/dev/null | tee -a $OUT
done

for host in labadmin@192.0.2.141 labadmin@192.0.2.142 labadmin@192.0.2.81; do
  echo -e "\n=== $host ===" | tee -a $OUT
  ssh -o BatchMode=yes -o ConnectTimeout=8 "$host" \
    "hostname; uname -a; nproc; free -h | grep Mem; df -h / 2>/dev/null; \
     which tcpdump 2>/dev/null; \
     docker ps --format '{{.Names}} {{.Ports}} {{.Status}}' 2>/dev/null | head -15" \
    2>/dev/null | tee -a $OUT
done

echo -e "\nInventory saved: $OUT"
