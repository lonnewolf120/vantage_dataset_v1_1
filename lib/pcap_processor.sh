#!/usr/bin/env bash
# Watches a pcap dir and runs CICFlowMeter on each new completed file.
#
# DEPOSIT-SAFE VERSION. On the live capture host this helper deleted each PCAP
# after extraction to keep disk usage flat. That deletion is DISABLED here: a
# released archive must never destroy its retained captures. The `rm -f "$pcap"`
# calls below have been removed; the file is retained for reference only.
source "$(dirname "$0")/common.sh"

PCAP_DIR="$BASE_DIR/artifacts/pcaps"
FLOWS_DIR="$BASE_DIR/artifacts/flows/raw"
DONE_DIR="$BASE_DIR/artifacts/logs/processed_pcaps.txt"
touch "$DONE_DIR"

info "PCAP processor started (PID=$$). Watching $PCAP_DIR"

process_pcap() {
  local pcap="$1"
  local base; base=$(basename "$pcap" .pcap)
  local out_dir="$FLOWS_DIR/$base"

  info "Extracting flows from: $(basename $pcap)"
  mkdir -p "$out_dir"

  if /data/cfm "$pcap" "$out_dir/" \
       >> "$LOG_DIR/cfm_${base}.log" 2>&1; then

    local csv; csv=$(ls "$out_dir"/*.csv 2>/dev/null | head -1)
    if [[ -n "$csv" ]]; then
      local cols; cols=$(head -1 "$csv" | tr ',' '\n' | wc -l)
      local flows; flows=$(wc -l < "$csv")
      if (( cols >= 80 )); then
        success "Extracted: $(basename $pcap) → $((flows-1)) flows, $cols cols"
        echo "$pcap" >> "$DONE_DIR"
        # deposit-safe: retained PCAP intentionally kept (live host did: rm -f "$pcap")
        return 0
      else
        warn "$(basename $pcap): only $cols columns — saved as incompatible"
        mv "$out_dir" "$BASE_DIR/artifacts/flows/incompatible_$base"
        # deposit-safe: retained PCAP intentionally kept (live host did: rm -f "$pcap")
        return 1
      fi
    fi
  else
    error "CICFlowMeter failed on $pcap — keeping for retry"
    return 1
  fi
}

while true; do
  # Find completed PCAPs (not currently open by dumpcap/rsync, >10MB)
  while IFS= read -r pcap; do
    [[ -f "$pcap" ]] || continue
    grep -qF "$pcap" "$DONE_DIR" 2>/dev/null && continue  # already done
    # Check file is not being written (not open by any process)
    if ! lsof "$pcap" 2>/dev/null | grep -qE "rsync|dumpcap"; then
      process_pcap "$pcap" || true
    fi
  done < <(find "$PCAP_DIR" -name "*.pcap" -size +10M 2>/dev/null | sort)

  sleep 30
done
