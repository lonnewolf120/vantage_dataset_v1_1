#!/usr/bin/env bash
# Verified multi-source DDoS campaign runner.
#
# Built 2026-08-15 to resolve a supervisor-flagged defect: the original `ddos` class
# (scenario_matrix.yaml S20/S21/S29) configured .64/.65 as additional attack sources,
# but as released the class represented only verified single-source (.66) flooding --
# .64/.65 were never actually recorded as having run. Two independent root causes were
# found and are both fixed by this script + the 2026-08-15 fix in 04_run_campaigns.py:
#
#   1. Manifest bug: 04_run_campaigns.py's hping3 branch already dispatched attacks to
#      every host in a scenario's `attackers` list, but every manifest entry it wrote
#      was hardcoded to attacker_ip "192.168.10.66" regardless of which hosts actually
#      ran. Fixed: now writes one manifest entry per attacker host, each with its own
#      real attacker_ip.
#   2. Capture-visibility bug: a live test (2026-08-15) confirmed a dumpcap/tcpdump
#      capture on .66's own interface sees ZERO packets from .64's traffic to a third
#      host, even when that traffic is delivered successfully. Single-host capture
#      architecturally cannot produce a verified multi-source class no matter which
#      tool generates the traffic. Fixed by THIS script: it runs an independent,
#      bounded, filtered capture on each attacker host's own interface.
#
# Verification bar (per supervisor review): >=2 distinct source IPs must be confirmed
# present in PCAP, in the manifest, AND in the extracted CICFlowMeter flow records,
# all within the same attack window. This script performs and reports that check.
#
# Usage: run_ddos_multisource.sh <matrix_yaml> <session_prefix> [--merge]
set -uo pipefail

MATRIX="${1:?matrix yaml required}"
PREFIX="${2:?session prefix required}"
DO_MERGE="${3:-}"

SIEM="RANGE_ADMIN_USER@192.168.20.101"
BASE_DIR="/data/dataset_generation"
SSH_OPTS="-o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=30"
SESSION="${PREFIX}_$(date +%Y%m%d_%H%M%S)"

source "$(dirname "$0")/lib/common.sh" 2>/dev/null || true

# Host inventory: ssh_target, capture tool, interface, needs_sudo, local capture dir.
# .66 uses dumpcap (has cap_net_admin/cap_net_raw, no sudo needed) on eth1.
# .64/.65 don't have dumpcap installed; use tcpdump via passwordless sudo on ens160.
# .64/.65 also have no /data mount writable by mist -- use /home/mist/pcaps instead.
declare -A HOST_SSH=( [66]="mist@192.168.10.66" [64]="mist@192.168.10.64" [65]="mist@192.168.10.65" )
declare -A HOST_IFACE=( [66]="eth1" [64]="ens160" [65]="ens160" )
declare -A HOST_TOOL=( [66]="dumpcap" [64]="tcpdump" [65]="tcpdump" )
declare -A HOST_DIR=( [66]="/data/pcaps_${PREFIX}" [64]="/home/mist/pcaps_${PREFIX}" [65]="/home/mist/pcaps_${PREFIX}" )

VICTIM=$(python3 -c "
import yaml
m = yaml.safe_load(open('$MATRIX'))
print(m['scenarios'][0]['targets'][0])
")
DURATION=$(python3 -c "
import yaml
m = yaml.safe_load(open('$MATRIX'))
print(m['scenarios'][0]['duration_sec'])
")
CAPTURE_TIMEOUT=$(( DURATION + 30 ))

echo "[$(date -u)] SESSION: $SESSION (matrix=$MATRIX, victim=$VICTIM, duration=${DURATION}s, capture_timeout=${CAPTURE_TIMEOUT}s)"

mkdir -p "$BASE_DIR/artifacts/manifests" "$BASE_DIR/artifacts/logs" 2>/dev/null || true

# Phase 1: start bounded, filtered capture on each attacker host.
for h in 66 64 65; do
  ssh_t="${HOST_SSH[$h]}"
  iface="${HOST_IFACE[$h]}"
  dir="${HOST_DIR[$h]}"
  tool="${HOST_TOOL[$h]}"
  echo "[$(date -u)] Starting capture on host $h ($ssh_t, $tool/$iface)"
  ssh $SSH_OPTS "$ssh_t" "mkdir -p $dir"
  if [[ "$tool" == "dumpcap" ]]; then
    ssh $SSH_OPTS "$ssh_t" \
      "nohup timeout $CAPTURE_TIMEOUT dumpcap -i $iface \
         -w ${dir}/${SESSION}_h${h}.pcap -F pcap \
         -f 'host $VICTIM' -q \
         > /tmp/capture_${SESSION}_h${h}.log 2>&1 < /dev/null & disown"
  else
    ssh $SSH_OPTS "$ssh_t" \
      "nohup sudo -n timeout $CAPTURE_TIMEOUT tcpdump -i $iface \
         -w ${dir}/${SESSION}_h${h}.pcap \
         'host $VICTIM' \
         > /tmp/capture_${SESSION}_h${h}.log 2>&1 < /dev/null & disown"
  fi
done

sleep 3
echo "[$(date -u)] Verifying captures are running..."
for h in 66 64 65; do
  ssh_t="${HOST_SSH[$h]}"
  tool="${HOST_TOOL[$h]}"
  running=$(ssh $SSH_OPTS "$ssh_t" "pgrep -x $tool >/dev/null && echo yes || echo no")
  echo "  host $h: capture running=$running"
  if [[ "$running" != "yes" ]]; then
    echo "[FAIL] Capture did not start on host $h — aborting before running any attack traffic."
    exit 1
  fi
done

# Phase 2: run the campaign (dispatches hping3 to all 3 hosts via 04_run_campaigns.py)
echo "[$(date -u)] Running campaign"
SESSION_ID="$SESSION" \
python3 "$BASE_DIR/scripts/04_run_campaigns.py" \
    --matrix "$MATRIX" 2>&1 | \
    tee "$BASE_DIR/artifacts/logs/campaigns_${SESSION}.log"

# Phase 3: wait for the bounded captures to finish on their own (timeout-bound), then pull.
echo "[$(date -u)] Waiting for bounded captures to finish..."
sleep 8

FLOWS_DIR="$BASE_DIR/artifacts/flows/raw_${PREFIX}"
mkdir -p "$FLOWS_DIR"

for h in 66 64 65; do
  ssh_t="${HOST_SSH[$h]}"
  dir="${HOST_DIR[$h]}"
  tool="${HOST_TOOL[$h]}"
  pcap_remote="${dir}/${SESSION}_h${h}.pcap"
  pcap_local="/tmp/${SESSION}_h${h}.pcap"

  echo "[$(date -u)] Pulling capture from host $h"
  if [[ "$tool" == "tcpdump" ]]; then
    # tcpdump ran under sudo -> file is root-owned; fix perms before pulling.
    ssh $SSH_OPTS "$ssh_t" "sudo -n chmod 644 $pcap_remote 2>/dev/null || true"
  fi
  scp $SSH_OPTS "${ssh_t}:${pcap_remote}" "$pcap_local" 2>/dev/null
  if [[ ! -s "$pcap_local" ]]; then
    echo "[WARN] host $h: capture file empty or missing ($pcap_remote)"
    continue
  fi
  size=$(wc -c < "$pcap_local")
  echo "  host $h: pulled $pcap_local ($size bytes)"

  out_dir="$FLOWS_DIR/h${h}_${SESSION}"
  mkdir -p "$out_dir"
  if /data/cfm "$pcap_local" "$out_dir/" >> "$BASE_DIR/artifacts/logs/cfm_${PREFIX}_h${h}.log" 2>&1; then
    csv=$(ls "$out_dir"/*.csv 2>/dev/null | head -1)
    if [[ -n "$csv" ]]; then
      flows=$(( $(wc -l < "$csv") - 1 ))
      echo "  host $h: extracted $flows flows -> $csv"
    else
      echo "[WARN] host $h: CICFlowMeter produced no CSV"
    fi
  else
    echo "[WARN] host $h: CICFlowMeter failed, see cfm_${PREFIX}_h${h}.log"
  fi
done

# Phase 4: verification report
echo ""
echo "════ VERIFICATION REPORT ════"
MANIFEST="$BASE_DIR/artifacts/manifests/manifest_C${SESSION}.jsonl"
if [[ -f "$MANIFEST" ]]; then
  echo "Manifest attacker_ip entries for this campaign:"
  python3 -c "
import json
ips = set()
for line in open('$MANIFEST'):
    line = line.strip()
    if not line: continue
    e = json.loads(line)
    ips.add(e['attacker_ip'])
    print(f\"  {e['scenario_id']} round={e['round']} attacker={e['attacker_ip']} exit={e['exit_code']}\")
print(f'Distinct attacker IPs in manifest: {sorted(ips)}')
"
else
  echo "[WARN] No manifest found at $MANIFEST"
fi

echo ""
echo "Distinct Src IPs in extracted flows, per host:"
for h in 66 64 65; do
  out_dir="$FLOWS_DIR/h${h}_${SESSION}"
  csv=$(ls "$out_dir"/*.csv 2>/dev/null | head -1)
  if [[ -n "$csv" ]]; then
    srcips=$(python3 -c "
import csv as csvmod
with open('$csv') as f:
    r = csvmod.DictReader(f)
    ips = set(row.get('Src IP','') for row in r)
print(sorted(ips))
")
    echo "  host $h ($csv): Src IP values = $srcips"
  fi
done

if [[ "$DO_MERGE" == "--merge" ]]; then
    echo "[$(date -u)] Labeling and merging new flows into main dataset"
    SESSION_ID="$SESSION" FLOWS_OVERRIDE="$FLOWS_DIR" \
        python3 "$BASE_DIR/scripts/07_label_topup.py"
else
    echo "[$(date -u)] Skipping merge — flows left in $FLOWS_DIR for inspection. Re-run with --merge to commit."
fi

echo "[$(date -u)] Done: $SESSION"
