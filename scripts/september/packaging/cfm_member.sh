#!/usr/bin/env bash
# called by tar --to-command: stdin = one .zst member; env TAR_FILENAME, CFM_PART (output part file)
D=$(dirname "$0"); cd "$D"; CFM=${PROJECT_ROOT}/attackers/CICFlowMeter/build/install/CICFlowMeter
W=cfm_work/$$; mkdir -p $W; name=$(basename "$TAR_FILENAME" .zst)
zstd -dq -o $W/$name || { echo "ZSTFAIL $name" >> logs/cfm_fail.txt; rm -rf $W; exit 0; }
case $name in *.pcapng) editcap -F pcap $W/$name $W/$name.pcap 2>/dev/null && mv $W/$name.pcap $W/$name;; esac
( cd $W && LD_LIBRARY_PATH=$CFM/lib/native java -Xmx6g -Duser.timezone=UTC -Djava.library.path=$CFM/lib/native -cp "$CFM/lib/*" cic.cs.unb.ca.ifm.Cmd $PWD/$name $PWD/ >/dev/null 2>&1 )
csv=$W/${name}_Flow.csv
if [ -s $csv ]; then tail -n +2 $csv | awk -v s="$name" '{print $0 "," s}' | gzip -6 >> "$CFM_PART"; echo "$name $(($(wc -l < $csv)-1))" >> logs/cfm_done.txt
else echo "NOCSV $name" >> logs/cfm_fail.txt; fi
rm -rf $W
