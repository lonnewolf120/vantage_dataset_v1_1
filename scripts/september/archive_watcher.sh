#!/usr/bin/env bash
# Archive-on-extract watcher for the full-regeneration run.
#
# FIXED 2026-09-23: dumpcap (used by 02_start_capture.sh) writes PCAPNG format;
# CICFlowMeter (/data/cfm) silently rejects PCAPNG -- exits 0 with "Please select
# pcap file!" and produces no CSV at all. This went undetected for 4 days because
# the original version of this script had no else-branch logging that case. Fixed
# by converting via `tcpdump -r in.pcapng -w out.pcap` (classic format) before
# handing off to cfm, and by logging explicitly whenever cfm produces no CSV or an
# empty one, instead of silently doing nothing.
#
# Archives each successfully-extracted PCAP to the control host
# before deleting the local copy, since the processing host's disk (38GB) cannot
# hold a multi-day run's PCAP volume.
set -uo pipefail
BASE_DIR="/data/dataset_generation"
LOG="$BASE_DIR/artifacts/logs/archive_watcher.log"
ARCHIVE_HOST="${ARCHIVE_HOST:?set ARCHIVE_HOST to user@control-host}"
ARCHIVE_DIR="${ARCHIVE_DIR:?set ARCHIVE_DIR to the archive directory on the control host}"
CONVERT_DIR="/tmp/pcap_convert"
LOW_DISK_NOTE_GB=5

mkdir -p "$CONVERT_DIR"
ssh -o StrictHostKeyChecking=no -o BatchMode=yes "$ARCHIVE_HOST" "mkdir -p $ARCHIVE_DIR"

log() { echo "[$(date -u +%FT%TZ)] $1" | tee -a "$LOG"; }

log "archive_watcher starting (pcapng-conversion fix applied)"

while true; do
  free_gb=$(df --output=avail -BG / | tail -1 | tr -dc '0-9')
  if (( free_gb < LOW_DISK_NOTE_GB )); then
    log "NOTE: only ${free_gb}GB free -- extracting/archiving anyway"
  fi

  for dir in "$BASE_DIR"/artifacts/pcaps/ "$BASE_DIR"/artifacts/pcaps_*/; do
    [[ -d "$dir" ]] || continue
    dirname=$(basename "$dir")
    newest=$(ls -t "$dir"*.pcap* 2>/dev/null | head -1)
    for pcap in "$dir"*.pcap*; do
      [[ -f "$pcap" ]] || continue
      [[ "$pcap" == "$newest" ]] && continue
      base=$(basename "$pcap")
      base_noext="${base%.*}"
      out_dir="$BASE_DIR/artifacts/flows/raw_${dirname}/$base_noext"
      mkdir -p "$out_dir"

      # Convert to classic pcap format first -- cfm silently rejects pcapng.
      conv_pcap="$CONVERT_DIR/${base_noext}.pcap"
      if ! tcpdump -r "$pcap" -w "$conv_pcap" 2>>"$LOG"; then
        log "FAIL: tcpdump conversion failed on $base -- leaving pcap for inspection"
        continue
      fi

      if timeout 600 /data/cfm "$conv_pcap" "$out_dir/" >> "$BASE_DIR/artifacts/logs/cfm_archive_${base_noext}.log" 2>&1; then
        csv=$(ls "$out_dir"/*.csv 2>/dev/null | head -1)
        if [[ -z "$csv" ]]; then
          log "FAIL: cfm produced no CSV for $base_noext -- leaving pcap for inspection"
          rm -f "$conv_pcap"
          continue
        fi
        lines=$(wc -l < "$csv")
        cols=$(head -1 "$csv" | tr ',' '\n' | wc -l)
        if (( lines < 2 )); then
          log "ZERO_FLOWS: $base_noext -> 0 data rows (header only) -- archiving pcap anyway, not an error"
        elif (( cols < 80 )); then
          log "BAD_COLS: $base_noext -> $cols cols, leaving pcap for inspection"
          rm -f "$conv_pcap"
          continue
        fi
        # Archive the raw (original pcapng) pcap to the control host, verify, delete locally.
        if scp -o StrictHostKeyChecking=no -o BatchMode=yes -q "$pcap" "$ARCHIVE_HOST:$ARCHIVE_DIR/$base" 2>>"$LOG"; then
          remote_size=$(ssh -o StrictHostKeyChecking=no -o BatchMode=yes "$ARCHIVE_HOST" "stat -c%s '$ARCHIVE_DIR/$base' 2>/dev/null")
          local_size=$(stat -c%s "$pcap")
          if [[ "$remote_size" == "$local_size" ]]; then
            rm -f "$pcap" "$conv_pcap"
            log "archived+extracted: $base ($((lines-1)) flow rows, ${local_size}b verified)"
          else
            log "WARN: size mismatch archiving $base (local=$local_size remote=$remote_size) -- keeping local copy"
          fi
        else
          log "WARN: scp archive failed for $base -- keeping local copy, will retry next cycle"
        fi
      else
        log "FAIL: cfm timed out or errored on $base_noext -- leaving pcap for inspection"
        rm -f "$conv_pcap"
      fi
    done
  done

  sleep 60
done
