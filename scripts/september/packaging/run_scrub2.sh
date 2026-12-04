#!/usr/bin/env bash
# Scrub (spec §3-4) + zstd every raw PCAP set. Usage: run_scrub.sh   (idempotent: skips finished files)
ROOT=${PROJECT_ROOT}/datasets
R=$ROOT/cyber_range_nids/deposit_full_pcaps; BIN=$R/bin/pcap_scrub
export R BIN
job() {  # $1=src  $2=setname  $3=srcroot
  src=$1; set=$2; root=$3
  rel=${src#$root/}; rel=$(printf '%s' "$rel" | sed 's/10\.72\.100\./192.0.2./g; s/10\.72\.200\./203.0.113./g')
  out=$R/staging/$set/$rel.zst; mkdir -p "$(dirname "$out")"
  [ -f "$out.done" ] && exit 0
  $BIN "$src" - 2> "$out.json" | zstd -q -6 -T2 -f -o "$out.tmp"
  rc=${PIPESTATUS[0]}
  if [ "$rc" = 0 ]; then mv "$out.tmp" "$out" && touch "$out.done"; else echo "FAIL rc=$rc $src" >> $R/logs/failures.txt; rm -f "$out.tmp"; fi
}
export -f job
for spec in "c1r_all:$ROOT/cyber_range_nids/pipeline_code/artifacts/pcaps_victim" \
            "sept_multisource:$ROOT/cyber_range_nids/pipeline_code/artifacts/pcaps_multisource" \
            "sept_fullregen:$ROOT/e7cab9de/tmp/full_regen/pcap_archive"; do
  set=${spec%%:*}; root=${spec#*:}
  find "$root" -type f \( -name '*.pcap' -o -name '*.pcapng' -o -name '*.pcap[0-9]*' \) -print0 | xargs -0 -P 8 -I{} bash -c 'job "$1" "$2" "$3"' _ {} "$set" "$root"
  echo "SET DONE $set $(date -u +%FT%TZ)" >> $R/logs/progress.txt
done
echo "ALL DONE $(date -u +%FT%TZ)" >> $R/logs/progress.txt
