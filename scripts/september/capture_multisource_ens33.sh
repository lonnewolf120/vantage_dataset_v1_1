#!/usr/bin/env bash
# 28 September 2026 multi-source capture (transcribed from the command as run).
# Run on the container/control host. Captures on ens33 with the host filter below and rotates files every 300 s.
# Output directory and log are relative to the project root: set PROJECT_ROOT first.
set -eu
: "${PROJECT_ROOT:?set PROJECT_ROOT to the working tree}"
OUT="$PROJECT_ROOT/pipeline_code/artifacts/pcaps_multisource"
LOG="$PROJECT_ROOT/pipeline_code/artifacts/logs/tcpdump_multisource.log"
mkdir -p "$OUT" "$(dirname "$LOG")"
FILTER="${CAPTURE_FILTER:?set CAPTURE_FILTER to the host filter: the 12 hosts listed in README.md}"
cd "$OUT"
setsid nohup tcpdump -i ens33 -w 'capture_%Y%m%d_%H%M%S.pcap' -G 300 -C 500 -W 400 \
  "$FILTER" \
  > "$LOG" 2>&1 < /dev/null &
disown -a
echo "launched, pid tracking via file"
echo $! > "$OUT/../tcpdump_multisource.pid"
sleep 6
echo "=== files after 6s ==="
ls -la "$OUT"/
du -sh "$OUT"/
