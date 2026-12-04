#!/usr/bin/env bash
# Background watchdog: monitors disk, capture, containers, and rsync.
# Runs every 60s until killed.
source "$(dirname "$0")/common.sh"

KALI_USER="labuser@203.0.113.66"
SIEM_PCAP_DIR="$BASE_DIR/artifacts/pcaps"
MIN_KALI_GB=8
MIN_SIEM_GB=30
VICTIM_VMS=("labadmin@192.0.2.141" "labadmin@192.0.2.142")
CHECK_CONTAINERS=("modsecurity_dvwa" "modsecurity_bwapp" "vuln_waf")

info "Watchdog started (PID=$$)"

restart_dumpcap_if_dead() {
  local running
  running=$(ssh -o BatchMode=yes -o ConnectTimeout=5 "$KALI_USER" \
    "pgrep -x dumpcap > /dev/null && echo yes || echo no" 2>/dev/null)
  if [[ "$running" != "yes" ]]; then
    warn "dumpcap is DOWN — restarting..."
    ssh -o BatchMode=yes "$KALI_USER" \
      "nohup dumpcap -i eth1 \
        -w /data/pcaps/capture_${SESSION_ID}.pcapng \
        -b filesize:1048576 -b files:20 -q \
        >> /tmp/dumpcap.log 2>&1 &" 2>/dev/null
    warn "dumpcap restarted"
  fi
}

restart_rsync_if_dead() {
  local running
  running=$(ssh -o BatchMode=yes -o ConnectTimeout=5 "$KALI_USER" \
    "pgrep -f 'rsync.*pcaps' > /dev/null && echo yes || echo no" 2>/dev/null)
  if [[ "$running" != "yes" ]]; then
    warn "rsync transfer loop is DOWN — restarting..."
    ssh -o BatchMode=yes "$KALI_USER" \
      "nohup bash -c '
        while true; do
          rsync -aq \
            --exclude=\"capture_${SESSION_ID}.pcapng\" \
            --exclude=\"*.tmp\" \
            --min-size=1M \
            --remove-source-files \
            /data/pcaps/ labadmin@192.0.2.101:${SIEM_PCAP_DIR}/ 2>/tmp/rsync.log
          sleep 30
        done
      ' >> /tmp/rsync_loop.log 2>&1 &" 2>/dev/null
    warn "rsync loop restarted"
  fi
}

check_victim_containers() {
  for host in "${VICTIM_VMS[@]}"; do
    for ctr in "${CHECK_CONTAINERS[@]}"; do
      state=$(ssh -o BatchMode=yes -o ConnectTimeout=5 "$host" \
        "docker inspect -f '{{.State.Status}}' $ctr 2>/dev/null || echo missing" 2>/dev/null)
      if [[ "$state" != "running" ]]; then
        warn "$host: container $ctr is $state — restarting..."
        ssh -o BatchMode=yes "$host" "docker start $ctr 2>/dev/null || true" 2>/dev/null
      fi
    done
  done
}

while true; do
  # 1. Disk checks
  kali_free=$(ssh -o BatchMode=yes -o ConnectTimeout=5 "$KALI_USER" \
    "df --output=avail /data | tail -1 | awk '{printf \"%d\", \$1/1048576}'" 2>/dev/null)
  siem_free=$(check_disk_gb "$SIEM_PCAP_DIR")

  if (( kali_free < MIN_KALI_GB )); then
    warn "KALI DISK CRITICAL: ${kali_free}GB free — forcing PCAP transfer now"
    ssh -o BatchMode=yes "$KALI_USER" \
      "rsync -aq --remove-source-files \
        --exclude='capture_${SESSION_ID}.pcapng' \
        /data/pcaps/ labadmin@192.0.2.101:${SIEM_PCAP_DIR}/" 2>/dev/null || true
  fi

  if (( siem_free < MIN_SIEM_GB )); then
    error "SIEM DISK CRITICAL: ${siem_free}GB — stopping capture to prevent data loss"
    ssh -o BatchMode=yes "$KALI_USER" "pkill -x dumpcap || true" 2>/dev/null
    update_status "watchdog" "disk_critical" "SIEM only ${siem_free}GB free"
    exit 1
  fi

  # 2. Process health
  restart_dumpcap_if_dead
  restart_rsync_if_dead

  # 3. Container health (every 5 min — skip most iterations)
  TICK=$(( TICK + 1 ))
  if (( TICK % 5 == 0 )); then
    check_victim_containers
  fi

  # 4. Write health snapshot
  python3 -c "
import json, os
f = '$STATUS_FILE'
try: d = json.load(open(f))
except: d = {}
d['watchdog'] = {
  'last_check': '$(date -u +%Y-%m-%dT%H:%M:%SZ)',
  'kali_disk_gb': ${kali_free:-0},
  'siem_disk_gb': ${siem_free:-0},
}
json.dump(d, open(f,'w'), indent=2)
" 2>/dev/null || true

  sleep 60
done
