#!/usr/bin/env python3
"""Validate output CSV against canonical CICFlowMeter 80-feature schema."""
import sys, pandas as pd
from pathlib import Path

BASE = Path(__file__).parent.parent
CSV  = BASE / "artifacts" / "flows" / "cyber_range_flows.csv"

CANONICAL_CORE = [
    "Flow Duration","Total Fwd Packet","Total Bwd packets",
    "Total Length of Fwd Packet","Total Length of Bwd Packet",
    "Fwd Packet Length Max","Fwd Packet Length Min","Fwd Packet Length Mean","Fwd Packet Length Std",
    "Bwd Packet Length Max","Bwd Packet Length Min","Bwd Packet Length Mean","Bwd Packet Length Std",
    "Flow Bytes/s","Flow Packets/s","Flow IAT Mean","Flow IAT Std","Flow IAT Max","Flow IAT Min",
    "Fwd IAT Total","Fwd IAT Mean","Fwd IAT Std","Fwd IAT Max","Fwd IAT Min",
    "Bwd IAT Total","Bwd IAT Mean","Bwd IAT Std","Bwd IAT Max","Bwd IAT Min",
    "Fwd PSH Flags","Bwd PSH Flags","Fwd URG Flags","Bwd URG Flags",
    "Fwd Header Length","Bwd Header Length","Fwd Packets/s","Bwd Packets/s",
    "Packet Length Min","Packet Length Max","Packet Length Mean","Packet Length Std","Packet Length Variance",
    "FIN Flag Count","SYN Flag Count","RST Flag Count","PSH Flag Count",
    "ACK Flag Count","URG Flag Count","CWR Flag Count","ECE Flag Count",
    "Down/Up Ratio","Average Packet Size","Fwd Segment Size Avg","Bwd Segment Size Avg",
    "Subflow Fwd Packets","Subflow Fwd Bytes","Subflow Bwd Packets","Subflow Bwd Bytes",
    "FWD Init Win Bytes","Bwd Init Win Bytes","Fwd Act Data Pkts","Fwd Seg Size Min",
    "Active Mean","Active Std","Active Max","Active Min",
    "Idle Mean","Idle Std","Idle Max","Idle Min","Label"
]

print("=" * 60)
print(" SCHEMA PARITY CHECK")
print("=" * 60)

if not CSV.exists():
    print(f"[FAIL] {CSV} not found")
    sys.exit(1)

df = pd.read_csv(CSV, nrows=5)
actual = set(df.columns.str.strip())
canonical = set(CANONICAL_CORE)

missing  = canonical - actual
extra    = actual - canonical - {"raw_label","attack_taxonomy","scenario_id",
                                   "campaign_id","tool_name","attacker_ip",
                                   "victim_ips","label_confidence","notes"}
matched  = canonical & actual

print(f"Canonical core features : {len(canonical)}")
print(f"Matched                 : {len(matched)}")
print(f"Missing                 : {len(missing)}")
print(f"Extra (non-CIC)         : {len(extra)}")

if missing:
    print(f"\n[FAIL] Missing core features:")
    for f in sorted(missing):
        print(f"  - {f}")
    # Save incompatible
    incompat = CSV.parent / f"incompatible_{CSV.name}"
    CSV.rename(incompat)
    print(f"\n[HALT] Dataset saved as {incompat} — do NOT use as main output")
    sys.exit(1)

if extra:
    print(f"\n[WARN] Extra columns (check for QKD or synthetic features):")
    for f in sorted(extra):
        print(f"  + {f}")

# Flow Duration unit check (should be in microseconds — large values expected)
fd_mean = pd.read_csv(CSV, usecols=["Flow Duration"])["Flow Duration"].mean()
if fd_mean < 1:
    print(f"\n[WARN] Flow Duration mean={fd_mean:.4f} — possibly in seconds, expected microseconds")
elif fd_mean > 1e9:
    print(f"\n[WARN] Flow Duration mean={fd_mean:.0f} — possibly in nanoseconds")
else:
    print(f"\n[OK] Flow Duration mean={fd_mean:.0f} μs — units look correct")

print(f"\n[PASS] Schema parity check complete — {len(matched)} core features present")
