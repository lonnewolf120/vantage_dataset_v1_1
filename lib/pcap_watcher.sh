#!/usr/bin/env bash
# DEPOSIT-SAFE VERSION. On the live capture host this watcher deleted each PCAP
# immediately after extraction (a disk-bounded rolling pipeline). That deletion
# is DISABLED here — a released archive must never destroy its retained captures.
# The `rm -f "$pcap"` below has been removed; this file is retained for reference.
#
# Continuous extraction watcher. Runs independently of any campaign's lifecycle,
# polling every 60s for completed PCAP chunks across ALL active pcaps_* directories
# and extracting+deleting them immediately, so no campaign can accumulate more than
# ~1 round's worth of PCAPs regardless of how long it runs. This replaces the
# previous design (extraction only at campaign end), which is fine for a short
# 12-round topup but caused disk exhaustion within 15 minutes of running four
# 25-40 hour campaigns.
#
# Heuristic for "completed": within each pcaps_* dir, every file EXCEPT the most
# recently modified one is assumed to be a closed ring-buffer chunk dumpcap has
# already rotated away from (dumpcap only ever actively writes to its current file).
#
# Disk guard: fixed 2026-07-13 -- a prior version skipped the entire extraction
# cycle whenever free space dropped below a threshold, on the theory that low
# disk was too risky to operate under. This was backwards: extraction is the
# ONLY thing that frees space here (every processed pcap is deleted after a
# smaller CSV replaces it), so skipping specifically when disk is low guaranteed
# it would never recover and just kept sliding to 100% full. The watcher now
# always attempts extraction regardless of free space; low-disk is logged as an
# informational note only, never a reason to skip.
set -uo pipefail
BASE_DIR="/data/dataset_generation"
LOG="$BASE_DIR/artifacts/logs/pcap_watcher.log"
LOW_DISK_NOTE_GB=5

log() { echo "[$(date -u +%FT%TZ)] $1" | tee -a "$LOG"; }

log "pcap_watcher starting"

while true; do
  free_gb=$(df --output=avail -BG / | tail -1 | tr -dc '0-9')
  if (( free_gb < LOW_DISK_NOTE_GB )); then
    log "NOTE: only ${free_gb}GB free -- extracting anyway, this is the only thing that frees space"
  fi

  for dir in "$BASE_DIR"/artifacts/pcaps_*/; do
    [[ -d "$dir" ]] || continue
    dirname=$(basename "$dir")
    # newest file in this dir = presumed still being written, skip it
    newest=$(ls -t "$dir"*.pcap 2>/dev/null | head -1)
    for pcap in "$dir"*.pcap; do
      [[ -f "$pcap" ]] || continue
      [[ "$pcap" == "$newest" ]] && continue
      base=$(basename "$pcap" .pcap)
      out_dir="$BASE_DIR/artifacts/flows/raw_${dirname#pcaps_}/$base"
      mkdir -p "$out_dir"
      if timeout 300 /data/cfm "$pcap" "$out_dir/" >> "$BASE_DIR/artifacts/logs/cfm_watcher_${base}.log" 2>&1; then
        csv=$(ls "$out_dir"/*.csv 2>/dev/null | head -1)
        if [[ -n "$csv" ]]; then
          cols=$(head -1 "$csv" | tr ',' '\n' | wc -l)
          if (( cols >= 80 )); then
            # deposit-safe: retained PCAP intentionally kept (live host did: rm -f "$pcap")
            log "extracted: $base ($(wc -l < "$csv") lines)"
          else
            log "BAD_COLS: $base -> $cols cols, leaving pcap for inspection"
          fi
        fi
      else
        log "FAIL: cfm failed on $base, leaving pcap for inspection"
      fi
    done
  done

  sleep 60
done
