#!/usr/bin/env bash
cd "$(dirname "$0")"
for t in "$@"; do b=$(basename $t .tar); [ -f csv_parts/$b.done ] && continue; rm -f csv_parts/$b.csv.gz
  CFM_PART=$PWD/csv_parts/$b.csv.gz tar -xf upload/$t.tar --to-command=./cfm_member.sh && touch csv_parts/$b.done && echo "TAR DONE $b"
done; echo "WORKER DONE $*"
