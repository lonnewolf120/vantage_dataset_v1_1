#!/usr/bin/env bash
# Pack scrubbed .zst files into <=14 GB plain tars (no recompression), checksum members first, remove sources as packed.
cd "$(dirname "$0")"; set -u
[ -f upload/MEMBER_SHA256SUMS.txt ] || { (cd staging && find . -name '*.zst' -print0 | sort -z | xargs -0 -P2 sha256sum) > upload/MEMBER_SHA256SUMS.txt.tmp && mv upload/MEMBER_SHA256SUMS.txt.tmp upload/MEMBER_SHA256SUMS.txt; echo "sums done $(date -u +%T)"; }
pack() { # name, listfile (relative to staging)
  [ -f upload/$1.tar.done ] && return
  tar -C staging --remove-files -cf upload/$1.tar -T $2 && touch upload/$1.tar.done && echo "packed $1 $(du -m upload/$1.tar|cut -f1)M"
}
(cd staging/c1r_all && find . -name '*.zst'|sed 's|^\./|c1r_all/|') > upload/l_c1r.txt; pack vantage_pcaps_c1r_oct_scrubbed upload/l_c1r.txt
(cd staging && find sept_multisource -name '*.zst'|sort) > upload/l_ms.txt; pack vantage_pcaps_sept_multisource_scrubbed upload/l_ms.txt
# fullregen in ~14 GB groups
(cd staging && find sept_fullregen -name '*.zst' -printf '%s %p\n'|sort -k2) | awk -v lim=14500000000 'BEGIN{n=1;s=0}{ if(s+$1>lim){n++;s=0} s+=$1; printf "%s\n",$2 > sprintf("upload/l_fr%02d.txt",n)}'
for l in upload/l_fr*.txt; do n=${l##*l_fr}; n=${n%.txt}; pack vantage_pcaps_sept_fullregen_part$n $l; done
echo "PACK DONE $(date -u +%T)"
