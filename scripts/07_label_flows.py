#!/usr/bin/env python3
"""
Memory-efficient streaming labeler — v3.
- Caps rows per CSV at MAX_ROWS_PER_PCAP (prevents DDoS CSVs from dominating)
- Intra-file dedup only (drop_duplicates within each CSV; no global set)
- Inter-file dedup at end on the compacted output file
- Fast vectorized timestamp parsing with explicit format
"""
import json, sys
import pandas as pd
import numpy as np
from pathlib import Path

BASE         = Path(__file__).parent.parent
FLOWS_DIR    = BASE / "artifacts" / "flows" / "raw"
MANIFEST_DIR = BASE / "artifacts" / "manifests"
OUT_DIR      = BASE / "artifacts" / "flows"
OUT_PATH     = OUT_DIR / "cyber_range_flows.csv"

# Cap per CSV: keeps dataset balanced, prevents 3M-row DDoS files from dominating
MAX_ROWS_PER_PCAP = 5000

TAXONOMY = {
    "Benign":             "benign",
    "Recon-Scan":         "reconnaissance",
    "Recon-DirBust":      "reconnaissance",
    "Recon-ServiceEnum":  "reconnaissance",
    "LDAPEnum":           "reconnaissance",
    "BruteForce-SSH":     "bruteforce",
    "BruteForce-Web":     "bruteforce",
    "BruteForce-FTP":     "bruteforce",
    "BruteForce-HTTP":    "bruteforce",
    "DoS-Slowloris":      "dos",
    "DoS-UDP":            "dos",
    "DoS-HTTP-Flood":     "dos",
    "DDoS-HTTP":          "ddos",
    "DDoS-SYN":           "ddos",
    "DDoS-ICMP":          "ddos",
    "SQLi-Auth":          "web_attack",
    "SQLi-DVWA":          "web_attack",
    "SQLi-GraphQL":       "web_attack",
    "SQLi-Blind":         "web_attack",
    "XSS-Reflected":      "web_attack",
    "XSS-Stored":         "web_attack",
    "CmdInjection":       "web_attack",
    "FileUpload":         "web_attack",
    "JWT-NoneAlg":        "web_attack",
    "JWT-WeakKey":        "web_attack",
    "BOLA-IDOR":          "web_attack",
    "SSRF":               "web_attack",
    "RateLimitBypass":    "web_attack",
    "PathTraversal":      "web_attack",
    "XXE-Injection":      "web_attack",
    "Log4Shell-RCE":      "exploit",
    "Log4Shell":          "exploit",
    "Shellshock":         "exploit",
    "Exploit-RFI":        "exploit",
    "Botnet-C2Beacon":    "botnet",
    "Botnet-Exfil":       "botnet",
    "PromptInjection":    "ai_attack",
}

REQUIRED_COLS = ["Flow Duration", "Flow Bytes/s", "Flow Packets/s",
                 "SYN Flag Count", "ACK Flag Count"]

# ── Load manifests ───────────────────────────────────────────────
manifests = []
for mf in sorted(MANIFEST_DIR.glob("manifest_*.jsonl")):
    with open(mf) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            m = json.loads(line)
            if not m.get("start_utc") or not m.get("end_utc"):
                continue
            m["_t_start"] = pd.Timestamp(m["start_utc"]).tz_convert("UTC")
            m["_t_end"]   = pd.Timestamp(m["end_utc"]).tz_convert("UTC")
            manifests.append(m)

print(f"[INFO] {len(manifests)} manifest entries loaded", flush=True)
manifests.sort(key=lambda m: m["_t_start"])

def label_chunk(df):
    df["Label"]             = "Benign"
    df["raw_label"]         = "Benign"
    df["attack_taxonomy"]   = "benign"
    df["scenario_id"]       = ""
    df["campaign_id"]       = ""
    df["tool_name"]         = ""
    df["attacker_ip"]       = ""
    df["round"]             = 0
    df["label_confidence"]  = "medium"
    df["source_dataset_id"] = "cyber_range_2026"

    if "_ts" not in df.columns:
        return df

    for m in manifests:
        t0, t1 = m["_t_start"], m["_t_end"]
        mask = (df["_ts"] >= t0) & (df["_ts"] <= t1) & (df["Label"] == "Benign")
        # Strict IP filter (fix applied 2026-07-12): the original labeler matched
        # purely on timestamp window, which let background/unrelated-host traffic
        # inherit attack labels (see VERIFIED_GROUND_TRUTH_AUDIT.md, Problem 3).
        # Require the flow's Dst IP to actually be in the manifest's victim_ips.
        victim_ips = m.get("victim_ips", [])
        if victim_ips and "Dst IP" in df.columns:
            mask = mask & df["Dst IP"].isin(victim_ips)
        if not mask.any():
            continue
        rl = m["raw_label"]
        df.loc[mask, "Label"]             = rl
        df.loc[mask, "raw_label"]         = rl
        df.loc[mask, "attack_taxonomy"]   = TAXONOMY.get(rl, "web_attack")
        df.loc[mask, "scenario_id"]       = m["scenario_id"]
        df.loc[mask, "campaign_id"]       = m["campaign_id"]
        df.loc[mask, "tool_name"]         = m["tool_name"]
        df.loc[mask, "attacker_ip"]       = m["attacker_ip"]
        df.loc[mask, "round"]             = m.get("round", 1)
        df.loc[mask, "label_confidence"]  = m.get("label_confidence", "high")
    return df

# ── Stream CSVs ──────────────────────────────────────────────────
csv_files   = sorted(FLOWS_DIR.rglob("*.csv"))
total_files = len(csv_files)
print(f"[INFO] {total_files} CSV files | cap={MAX_ROWS_PER_PCAP} rows/file", flush=True)

first_write   = True
total_written = 0
total_capped  = 0
total_inf     = 0
label_counts  = {}

rng_sample = np.random.default_rng(seed=42)

for i, csv_file in enumerate(csv_files, 1):
    try:
        df = pd.read_csv(csv_file, low_memory=False)
    except Exception as e:
        print(f"[WARN] {csv_file.name}: {e}", flush=True)
        continue

    if not any(c in df.columns for c in REQUIRED_COLS):
        continue

    # Drop Inf
    if "Flow Packets/s" in df.columns:
        inf_mask = df["Flow Packets/s"].isin([float("inf"), float("-inf")])
        total_inf += int(inf_mask.sum())
        df = df[~inf_mask]

    # Fill nulls
    if "Flow Bytes/s" in df.columns:
        df["Flow Bytes/s"] = df["Flow Bytes/s"].fillna(0)

    # Intra-file dedup
    if "Flow ID" in df.columns:
        df = df.drop_duplicates(subset=["Flow ID"])

    if df.empty:
        continue

    # Cap rows — random sample if over limit (preserves all unique flows in small files)
    if len(df) > MAX_ROWS_PER_PCAP:
        total_capped += len(df) - MAX_ROWS_PER_PCAP
        df = df.sample(n=MAX_ROWS_PER_PCAP, random_state=int(i))

    # Parse timestamps
    ts_col = next((c for c in df.columns if "timestamp" in c.lower()), None)
    if ts_col:
        df["_ts"] = pd.to_datetime(
            df[ts_col],
            format="%d/%m/%Y %I:%M:%S %p",
            errors="coerce"
        ).dt.tz_localize("UTC")

    # Label
    df = label_chunk(df)
    df.drop(columns=[c for c in df.columns if c.startswith("_")], inplace=True)

    for lbl, cnt in df["Label"].value_counts().items():
        label_counts[lbl] = label_counts.get(lbl, 0) + int(cnt)

    df.to_csv(OUT_PATH, mode="a", header=first_write, index=False)
    first_write    = False
    total_written += len(df)

    if i % 100 == 0 or i == total_files:
        print(f"[PROG] {i}/{total_files} | written={total_written:,} | "
              f"capped={total_capped:,} | inf={total_inf}", flush=True)

# ── Global dedup on compacted output (now manageable size) ───────
# NOTE (fixed 2026-07-12): include Timestamp alongside Flow ID. A genuine
# CICFlowMeter chunk-boundary duplicate shares the same Timestamp (it's the same
# physical flow split across output files), so this doesn't change within-session
# behavior. It avoids wrongly collapsing distinct flows that reuse the same
# src/dst/port 5-tuple at different times (see 07_label_topup.py for the case this
# was found in: merging a later capture session against fixed infrastructure).
print(f"\n[INFO] Global dedup on {total_written:,} rows...", flush=True)
df_out = pd.read_csv(OUT_PATH, low_memory=False)
before = len(df_out)
dedup_cols = [c for c in ["Flow ID", "Timestamp"] if c in df_out.columns]
if dedup_cols:
    df_out = df_out.drop_duplicates(subset=dedup_cols)
print(f"[INFO] Global dedup on {dedup_cols}: {before:,} → {len(df_out):,} (removed {before-len(df_out):,})", flush=True)

# ── Stratified train/val/test split ─────────────────────────────
rng = np.random.default_rng(seed=42)
split_col = np.full(len(df_out), "train", dtype=object)
for cls in df_out["attack_taxonomy"].unique():
    pos = np.where(df_out["attack_taxonomy"] == cls)[0]
    rng.shuffle(pos)
    n     = len(pos)
    n_val = max(1, int(n * 0.10))
    n_tst = max(1, int(n * 0.10))
    split_col[pos[:n_val]]            = "val"
    split_col[pos[n_val:n_val+n_tst]] = "test"
df_out["split"] = split_col
df_out.to_csv(OUT_PATH, index=False)

# ── Summary ──────────────────────────────────────────────────────
total_final = len(df_out)
print(f"\n[DONE] {total_final:,} flows → {OUT_PATH}", flush=True)
print(f"  Capped (DDoS overflow): {total_capped:,}")
print(f"  Inf dropped:            {total_inf:,}")

print(f"\nTaxonomy distribution:")
tax = {}
for lbl, cnt in label_counts.items():
    t = TAXONOMY.get(lbl, "benign" if lbl == "Benign" else "web_attack")
    tax[t] = tax.get(t, 0) + cnt
for t, cnt in sorted(tax.items(), key=lambda x: -x[1]):
    pct = 100 * cnt / max(sum(tax.values()), 1)
    print(f"  {t:<20} {cnt:>8,}  ({pct:.1f}%)")

print(f"\nFinal label counts (after global dedup):")
fc = df_out["Label"].value_counts()
for lbl, cnt in fc.items():
    print(f"  {lbl:<25} {cnt:>8,}")
