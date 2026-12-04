#!/usr/bin/env bash
# Scrub the remaining September full-regen files (incl. salvage of the truncated one), append to part13, record sums.
cd "$(dirname "$0")"; BIN=$PWD/bin/pcap_scrub; root=${PROJECT_ROOT}/datasets/e7cab9de/tmp/full_regen/pcap_archive
T=upload/vantage_pcaps_sept_fullregen_part13.tar; mkdir -p staging/rest
for f in $(cat logs/need.txt); do
  case $f in *01372*) echo "skip all-zero $f"; continue;; esac
  src=$(find $root -name "$f" | head -1); [ -z "$src" ] && { echo "nosrc $f"; continue; }
  o=staging/rest/sept_fullregen/$f.zst; mkdir -p $(dirname $o)
  $BIN "$src" - 2>$o.json | zstd -q -6 -T2 -f -o $o; [ ${PIPESTATUS[0]} = 0 ] || { echo "SCRUBFAIL $f"; continue; }
  sum=$(sha256sum $o | cut -d' ' -f1)
  tar -C staging/rest -rf $T sept_fullregen/$f.zst && echo "$sum  sept_fullregen/$f.zst" >> upload/MEMBER_SHA256SUMS.txt && rm -f $o && echo "added $f"
done; echo "REST DONE"
