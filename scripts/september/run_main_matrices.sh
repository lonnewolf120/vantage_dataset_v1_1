#!/usr/bin/env bash
set -uo pipefail
cd /data/dataset_generation

MATRICES=(
  "scenario_matrix:C20260919main"
  "topup_matrix:Ctopup20260919"
  "modern_vectors_matrix:Cmodernvec20260919"
  "billpayments_matrix:Cbillpay20260919"
  "mass_assignment_matrix:Cmassassign20260919"
  "short_scenarios_matrix:Cshortscen20260919"
  "ddos_multisource_matrix:Cddosmulti20260919"
)

for entry in "${MATRICES[@]}"; do
  name="${entry%%:*}"
  session="${entry##*:}"
  echo "[$(date -u +%FT%TZ)] === Starting $name (session=$session) ==="
  SESSION_ID="$session" python3 scripts/04_run_campaigns.py --matrix "config/${name}.yaml" \
    > "artifacts/logs/run_${name}.out" 2>&1
  echo "[$(date -u +%FT%TZ)] === Finished $name (exit=$?) ==="
done

echo "[$(date -u +%FT%TZ)] === ALL MAIN MATRICES COMPLETE ==="
