#!/usr/bin/env bash
# CORS misconfiguration probe. Sends requests with attacker-controlled Origin
# headers (including a null origin and an arbitrary third-party domain) to check
# whether the API reflects the Origin back in Access-Control-Allow-Origin while
# also setting Access-Control-Allow-Credentials: true -- the combination that
# would let a malicious page make authenticated cross-origin requests.
TARGET=${1:-192.0.2.141}
echo "[CORS-Misconfig] Probing Origin reflection on sensitive endpoints..."
for origin in "https://evil-probe-example.test" "null" "http://localhost:1337"; do
  echo "--- Origin: $origin ---"
  curl -s -D - --max-time 8 "http://$TARGET:8083/api/bill-categories" \
    -H "Origin: $origin" -o /dev/null 2>&1 | grep -iE "access-control-allow"
  curl -s -D - --max-time 8 -X OPTIONS "http://$TARGET:8083/api/virtual-cards" \
    -H "Origin: $origin" -H "Access-Control-Request-Method: GET" -o /dev/null 2>&1 | grep -iE "access-control-allow"
done
