#!/usr/bin/env python3
"""Generate dataset quality report."""
import sys, json
import pandas as pd
from pathlib import Path
from datetime import datetime, timezone

BASE = Path(__file__).parent.parent
CSV  = BASE / "artifacts" / "flows" / "cyber_range_flows.csv"
RPT  = BASE / "artifacts" / "reports" / f"quality_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
RPT.parent.mkdir(parents=True, exist_ok=True)

df = pd.read_csv(CSV, low_memory=False)

lines = [
    "# Cyber Range OOD Dataset — Quality Report",
    f"Generated: {datetime.now(timezone.utc).isoformat()}",
    "",
    "## Overview",
    f"- Total flows     : {len(df):,}",
    f"- Features        : {len(df.columns)}",
    f"- Scenarios       : {df['scenario_id'].nunique() if 'scenario_id' in df.columns else 'N/A'}",
    "",
    "## Label Distribution",
    "```",
    df["Label"].value_counts().to_string(),
    "```",
    "",
    "## Missing Values",
]
missing = df.isnull().sum()
missing = missing[missing > 0]
if missing.empty:
    lines.append("No missing values.")
else:
    lines.append("```")
    lines.append(missing.to_string())
    lines.append("```")

lines += [
    "",
    "## Infinite / NaN in Numeric Columns",
]
import numpy as np
numeric = df.select_dtypes(include=[np.number])
inf_cols = numeric.columns[(numeric == np.inf).any() | (numeric == -np.inf).any()].tolist()
lines.append(f"Columns with Inf: {inf_cols if inf_cols else 'None'}")

lines += [
    "",
    "## Class Imbalance",
    f"Majority class %: {df['Label'].value_counts(normalize=True).max()*100:.1f}%",
    f"Minority class %: {df['Label'].value_counts(normalize=True).min()*100:.2f}%",
    "",
    "## Threats to Validity",
    "- [ ] NTP drift verified on all VMs before capture",
    "- [ ] No traffic leaked between scenario windows (5s cool-down applied)",
    "- [ ] Raw PCAPs retained for independent re-extraction",
    "- [ ] No QKD or synthetic features present (schema_parity check passed)",
    "- [ ] Benign traffic is realistic (mixed HTTP/DNS/SSH, not just curl loops)",
]

report = "\n".join(lines)
RPT.write_text(report)
print(report)
print(f"\nReport saved: {RPT}")
