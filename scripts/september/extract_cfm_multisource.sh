#!/usr/bin/env bash
set -uo pipefail
PCAP_DIR="${PROJECT_ROOT}/datasets/cyber_range_nids/pipeline_code/artifacts/pcaps_multisource"
OUT_DIR="${PROJECT_ROOT}/datasets/cyber_range_nids/pipeline_code/artifacts/flows_multisource/raw"
LOG="${PROJECT_ROOT}/datasets/cyber_range_nids/pipeline_code/artifacts/logs/cfm_extract_multisource.log"
CFM_DIR="${CFM_DIR:-${PROJECT_ROOT}/attackers/CICFlowMeter/build/install/CICFlowMeter}"
export LD_LIBRARY_PATH="$CFM_DIR/lib/native"
export JAVA_HOME=/usr/lib/jvm/java-11-openjdk-amd64
export CFM_OPTS="-Djava.library.path=$CFM_DIR/lib/native"
mkdir -p "$OUT_DIR"

TOTAL=0; SUCCESS=0; FAIL=0
for pcap in "$PCAP_DIR"/*.pcap*; do
  [[ -f "$pcap" ]] || continue
  base=$(basename "$pcap")
  out="$OUT_DIR/$base"
  mkdir -p "$out"
  ((TOTAL++)) || true
  echo "[$(date -u +%H:%M:%S)] [$TOTAL/97] Extracting $base" | tee -a "$LOG"
  if bash "$CFM_DIR/bin/cfm" "$pcap" "$out/" >> "$LOG" 2>&1; then
    csv=$(ls "$out"/*.csv 2>/dev/null | head -1)
    if [[ -n "$csv" ]]; then
      cols=$(head -1 "$csv" | tr ',' '\n' | wc -l)
      rows=$(wc -l < "$csv")
      if (( cols >= 80 )); then
        echo "  OK: $((rows-1)) flows, $cols cols" | tee -a "$LOG"
        ((SUCCESS++)) || true
      else
        echo "  WARN: only $cols cols" | tee -a "$LOG"
        ((FAIL++)) || true
      fi
    else
      echo "  WARN: no CSV produced (likely zero flows)" | tee -a "$LOG"
    fi
  else
    echo "  FAIL: cfm exited nonzero" | tee -a "$LOG"
    ((FAIL++)) || true
  fi
done
echo "=== DONE: $TOTAL total, $SUCCESS ok, $FAIL failed ===" | tee -a "$LOG"
