#!/usr/bin/env bash
# Append one scrubbed .zst at a time to <=14.5 GB tars; delete a source only after tar -r exits 0 and the tar grew by >= its size.
cd "$(dirname "$0")"; n=1; tarf() { printf 'upload/vantage_pcaps_sept_fullregen_part%02d.tar' $1; }
find staging/sept_fullregen -name '*.zst' | sort | while read -r f; do
  t=$(tarf $n); [ -f "$t" ] && [ "$(stat -c%s "$t")" -gt 14500000000 ] && { touch "$t.done"; n=$((n+1)); t=$(tarf $n); }
  sz=$(stat -c%s "$f"); before=$( [ -f "$t" ] && stat -c%s "$t" || echo 0 )
  if tar -C staging -rf "$t" "${f#staging/}" 2>>logs/pack3.err && [ "$(stat -c%s "$t")" -ge $((before+sz-10240)) ]; then rm -f "$f"; else echo "FAIL $f" >> logs/pack3.err; echo "STOPPED at $f"; exit 1; fi
done && touch "$(tarf $n).done" && echo "PACK DONE"
