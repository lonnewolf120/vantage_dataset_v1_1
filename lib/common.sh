#!/usr/bin/env bash
# Shared logging, status, and utility functions

SESSION_ID="${SESSION_ID:-$(date +%Y%m%d_%H%M%S)}"
BASE_DIR="${BASE_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
STATUS_FILE="$BASE_DIR/artifacts/logs/status.json"
LOG_DIR="$BASE_DIR/artifacts/logs"
MANIFEST_DIR="$BASE_DIR/artifacts/manifests"

export JAVA_HOME=/usr/lib/jvm/java-11-openjdk-amd64
export PATH=$JAVA_HOME/bin:$PATH
export LD_LIBRARY_PATH=/data/CICFlowMeter/jnetpcap/linux/jnetpcap-1.4.r1425

mkdir -p "$LOG_DIR" "$MANIFEST_DIR" \
         "$BASE_DIR/artifacts/pcaps" \
         "$BASE_DIR/artifacts/flows/raw" \
         "$BASE_DIR/artifacts/flows" \
         "$BASE_DIR/artifacts/reports"

log() {
  local level="$1"; shift
  echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] [$level] $*" | tee -a "$LOG_DIR/pipeline_${SESSION_ID}.log"
}

info()    { log INFO  "$@"; }
warn()    { log WARN  "$@"; }
error()   { log ERROR "$@"; }
success() { log OK    "$@"; }

update_status() {
  local phase="$1" state="$2" msg="${3:-}"
  local ts; ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  python3 -c "
import json, os
f = '$STATUS_FILE'
try:
    d = json.load(open(f))
except: d = {'session': '$SESSION_ID', 'phases': {}}
d['last_update'] = '$ts'
d['current_phase'] = '$phase'
d['current_state'] = '$state'
d['phases']['$phase'] = {'state': '$state', 'ts': '$ts', 'msg': '''$msg'''}
json.dump(d, open(f,'w'), indent=2)
" 2>/dev/null || true
}

check_disk_gb() {
  local path="$1"
  df --output=avail "$path" 2>/dev/null | tail -1 | awk '{printf "%d", $1/1048576}'
}

# Run cmd with timeout and retries; returns exit code
run_with_retry() {
  local attempts="${1:-2}" timeout_sec="${2:-600}"
  shift 2
  local attempt=0
  while (( attempt < attempts )); do
    if timeout "$timeout_sec" "$@"; then return 0; fi
    ((attempt++))
    warn "Attempt $attempt/$attempts failed for: $*"
    sleep 5
  done
  return 1
}
