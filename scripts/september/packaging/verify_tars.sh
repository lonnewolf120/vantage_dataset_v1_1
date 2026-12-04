#!/usr/bin/env bash
cd "$(dirname "$0")/upload"
for t in *.tar; do tar -xf "$t" --to-command='printf "%s  %s\n" "$(sha256sum | cut -d" " -f1)" "$TAR_FILENAME"'; done | sort -k2 > ../logs/tar_member_sums.txt
sed 's|\./||' MEMBER_SHA256SUMS.txt | sort -k2 > ../logs/expected_sums.txt
if diff -q ../logs/tar_member_sums.txt ../logs/expected_sums.txt >/dev/null; then echo "MEMBERS OK $(wc -l < ../logs/expected_sums.txt)"; else echo "MEMBER MISMATCH"; diff ../logs/tar_member_sums.txt ../logs/expected_sums.txt | head; fi
md5sum *.tar > ../logs/tar_md5.txt; sha256sum *.tar > ../logs/tar_sha256.txt; echo "TAR SUMS DONE"
