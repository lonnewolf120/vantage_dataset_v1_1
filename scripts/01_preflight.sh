#!/usr/bin/env bash
set -euo pipefail
LOG=artifacts/logs/preflight_$(date +%Y%m%d_%H%M%S).log
mkdir -p artifacts/logs
exec > >(tee -a "$LOG") 2>&1

PASS=0; FAIL=0; WARN=0
ok()   { echo "[PASS] $*"; ((PASS++)) || true; }
fail() { echo "[FAIL] $*"; ((FAIL++)) || true; }
warn() { echo "[WARN] $*"; ((WARN++)) || true; }

ATTACKERS=("labuser@203.0.113.66" "labuser@203.0.113.64" "labuser@203.0.113.65")
VICTIMS=("labadmin@192.0.2.141" "labadmin@192.0.2.142" "labadmin@192.0.2.81")

echo "========================================================"
echo " PREFLIGHT CHECK  $(date -u)"
echo "========================================================"

# 1. SSH connectivity
echo -e "\n--- SSH Connectivity ---"
for host in "${ATTACKERS[@]}" "${VICTIMS[@]}"; do
  if ssh -o ConnectTimeout=6 -o BatchMode=yes "$host" "echo ok" &>/dev/null; then
    ok "SSH $host"
  else
    fail "SSH $host — add key or check host"
  fi
done

# 2. NTP sync on all VMs
echo -e "\n--- NTP Synchronization ---"
for host in "${ATTACKERS[@]}" "${VICTIMS[@]}"; do
  sync=$(ssh -o BatchMode=yes "$host" "timedatectl show --property=NTPSynchronized --value 2>/dev/null || echo unknown" 2>/dev/null || echo 000)
  if [[ "$sync" == "yes" ]]; then
    ok "NTP $host"
  else
    fail "NTP $host — synchronized=$sync"
  fi
done

# 3. Disk space
echo -e "\n--- Disk Space ---"
kali_free=$(ssh -o BatchMode=yes labuser@203.0.113.66 "df --output=avail /data | tail -1" 2>/dev/null || echo 000)
siem_free=$(df --output=avail /data/dataset_generation/artifacts/pcaps 2>/dev/null | tail -1 || df --output=avail / | tail -1)
[[ ${kali_free:-0} -gt 10485760 ]] && ok "Kali /data: $((kali_free/1048576)) GB free" || fail "Kali /data low: $((${kali_free:-0}/1048576)) GB"
[[ ${siem_free:-0} -gt 52428800 ]] && ok "SIEM storage: $((siem_free/1048576)) GB free"  || fail "SIEM storage low: $((${siem_free:-0}/1048576)) GB"

# 4. Required tools on kali
echo -e "\n--- Attack Tools on Kali ---"
for tool in nmap masscan hydra hping3 sqlmap nikto tcpdump dumpcap; do
  if ssh -o BatchMode=yes labuser@203.0.113.66 "which $tool" &>/dev/null; then
    ok "kali: $tool"
  else
    fail "kali: $tool NOT FOUND"
  fi
done

# 5. CICFlowMeter
echo -e "\n--- CICFlowMeter ---"
CFM_JAR=$(cat config/capture_config.yaml | grep cicflowmeter_jar | awk '{print $2}')
if [[ -f "$CFM_JAR" ]]; then
  ok "CICFlowMeter jar: $CFM_JAR"
else
  fail "CICFlowMeter jar not found: $CFM_JAR — run: make build-cfm"
fi


# 6. Victim services
echo -e "
--- Victim Services ---"
for port in 8081 8082 8083; do
  code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 5 http://192.0.2.141:$port 2>/dev/null || echo 000)
  if [[ "$code" =~ ^(200|302|301|401|403)$ ]]; then
    ok "192.0.2.141:$port → HTTP $code"
  else
    fail "192.0.2.141:$port → HTTP $code (not reachable)"
  fi
done

for port in 8085 8086 8087; do
  if [ "$port" == "8085" ]; then
    if nc -z 192.0.2.142 8085 2>/dev/null; then
      ok "192.0.2.142:$port (LDAP) → TCP open"
    else
      fail "192.0.2.142:$port (LDAP) → TCP closed"
    fi
  else
    code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 5 http://192.0.2.142:$port 2>/dev/null || echo 000)
    if [[ "$code" =~ ^(200|302|301|400|401|403)$ ]]; then
      ok "192.0.2.142:$port → HTTP $code"
    else
      fail "192.0.2.142:$port → HTTP $code (not reachable)"
    fi
  fi
done



# 7. Attacker→victim reachability
echo -e "\n--- Attacker → Victim Connectivity ---"
for target in 192.0.2.141 192.0.2.142; do
  if ssh -o BatchMode=yes labuser@203.0.113.66 "ping -c1 -W3 $target" &>/dev/null; then
    ok "kali → $target"
  else
    fail "kali → $target unreachable"
  fi
done

# 8. dumpcap permissions on kali
echo -e "\n--- Capture Permissions ---"
if ssh -o BatchMode=yes labuser@203.0.113.66 "dumpcap -D" &>/dev/null; then
  ok "kali: dumpcap works without sudo"
else
  warn "kali: dumpcap needs sudo/wireshark group — run: sudo usermod -aG wireshark mist (on kali)"
fi

echo ""
echo "========================================================"
echo " RESULT: $PASS passed  $WARN warnings  $FAIL failed"
echo "========================================================"
[[ $FAIL -eq 0 ]] && exit 0 || exit 1
