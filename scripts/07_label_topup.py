#!/usr/bin/env python3
"""
Label and merge top-up flows into the existing cyber_range_flows.csv.
Reads from FLOWS_OVERRIDE env var directory, labels against all manifests,
appends to the main CSV, re-applies global dedup and split.
"""
import json, os
import pandas as pd
import numpy as np
from pathlib import Path

BASE         = Path("/data/dataset_generation")
FLOWS_DIR    = Path(os.environ.get("FLOWS_OVERRIDE",
                    str(BASE / "artifacts" / "flows" / "raw_topup")))
MANIFEST_DIR = BASE / "artifacts" / "manifests"
MAIN_CSV     = BASE / "artifacts" / "flows" / "cyber_range_flows.csv"
BALANCED_CSV = BASE / "artifacts" / "flows" / "cyber_range_flows_balanced.csv"

TAXONOMY = {
    # Fixed 2026-08-15: this dict was stale relative to the actual released dataset --
    # it was missing every second-phase raw_label (MassAssignment-Register, SQLi-BOLA-
    # BillPayments, AccountEnum-Timing, DVWA-LFI/CSRF, JWT-AlgorithmConfusion,
    # SSRF-CloudMetadata, AuthBypass-PasswordReset, BOLA-VirtualCards, BFLA-AdminProbe,
    # RaceCondition-BillPayment, PinTimingAttack, FileUploadTraversal,
    # LoanBusinessLogicAbuse, CORS-Misconfiguration, RateLimitBypass-AIChat). The
    # currently-released dataset's correct labels for those came from a separate,
    # one-off relabel script, not this committed pipeline script -- meaning any future
    # incremental merge run through THIS file would have silently mislabeled those
    # raw_labels as "web_attack" (the TAXONOMY.get(rl, "web_attack") fallback below) if
    # they ever recurred. Brought back in sync with the verified full dataset here so
    # this script is safe to actually run again.
    "Benign": "benign",
    "Recon-Scan": "reconnaissance", "Recon-DirBust": "reconnaissance",
    "Recon-ServiceEnum": "reconnaissance", "LDAPEnum": "reconnaissance",
    "AccountEnum-Timing": "reconnaissance",
    "BruteForce-SSH": "bruteforce", "BruteForce-Web": "bruteforce",
    "BruteForce-FTP": "bruteforce", "BruteForce-HTTP": "bruteforce",
    "DoS-Slowloris": "dos", "DoS-UDP": "dos", "DoS-HTTP-Flood": "dos",
    "DDoS-HTTP": "ddos", "DDoS-SYN": "ddos", "DDoS-ICMP": "ddos",
    "DDoS-SYN-MultiSource": "ddos",
    "SQLi-Auth": "web_attack", "SQLi-DVWA": "web_attack", "SQLi-GraphQL": "web_attack",
    "SQLi-Blind": "web_attack", "XSS-Reflected": "web_attack", "XSS-Stored": "web_attack",
    "CmdInjection": "web_attack", "FileUpload": "web_attack",
    "JWT-NoneAlg": "web_attack", "JWT-WeakKey": "web_attack",
    "BOLA-IDOR": "web_attack", "SSRF": "web_attack", "RateLimitBypass": "web_attack",
    "PathTraversal": "web_attack", "XXE-Injection": "web_attack",
    "SSRF-CloudMetadata": "web_attack",
    "AuthBypass-PasswordReset": "web_attack",
    "BOLA-VirtualCards": "web_attack",
    "BFLA-AdminProbe": "web_attack",
    "MassAssignment-Register": "web_attack",
    "SQLi-BOLA-BillPayments": "web_attack",
    "RaceCondition-BillPayment": "web_attack",
    "PinTimingAttack": "web_attack",
    "FileUploadTraversal": "web_attack",
    "LoanBusinessLogicAbuse": "web_attack",
    "CORS-Misconfiguration": "web_attack",
    "RateLimitBypass-AIChat": "web_attack",
    "DVWA-LFI": "web_attack",
    "DVWA-CSRF": "web_attack",
    "Log4Shell-RCE": "exploit", "Log4Shell": "exploit", "Shellshock": "exploit",
    "Exploit-RFI": "exploit", "Exploit-SSTI": "exploit", "Exploit-Struts": "exploit",
    "Exploit-Heartbleed": "exploit", "Exploit-Deserialization": "exploit",
    "Exploit-LDAPi": "exploit",
    "JWT-AlgorithmConfusion": "exploit",
    "Botnet-C2Beacon": "botnet", "Botnet-Exfil": "botnet",
    "PromptInjection": "ai_attack",
    # New 2026-08-15 (matched benign control for ai_attack -- see
    # scripts/attacks/benign_chat_control.sh and SPOOFED_SOURCE_DIVERSITY_DESIGN.md's
    # sibling concern about ai_attack lacking matched controls):
    "BenignChatControl": "benign",
}

MAX_ROWS_PER_PCAP = 5000

# Load ALL manifests (including top-up)
manifests = []
for mf in sorted(MANIFEST_DIR.glob("manifest_*.jsonl")):
    with open(mf) as f:
        for line in f:
            line = line.strip()
            if not line: continue
            m = json.loads(line)
            if not m.get("start_utc") or not m.get("end_utc"): continue
            m["_t_start"] = pd.Timestamp(m["start_utc"]).tz_convert("UTC")
            m["_t_end"]   = pd.Timestamp(m["end_utc"]).tz_convert("UTC")
            manifests.append(m)
manifests.sort(key=lambda m: m["_t_start"])
print(f"[INFO] {len(manifests)} manifest entries", flush=True)

csv_files = sorted(FLOWS_DIR.rglob("*.csv"))
print(f"[INFO] {len(csv_files)} new CSV files in {FLOWS_DIR}", flush=True)

new_rows = []
for i, csv_file in enumerate(csv_files, 1):
    try:
        df = pd.read_csv(csv_file, low_memory=False)
    except Exception as e:
        continue

    if "Flow Packets/s" in df.columns:
        df = df[~df["Flow Packets/s"].isin([float("inf"), float("-inf")])]
    if "Flow Bytes/s" in df.columns:
        df["Flow Bytes/s"] = df["Flow Bytes/s"].fillna(0)
    if "Flow ID" in df.columns:
        df = df.drop_duplicates(subset=["Flow ID"])
    if df.empty: continue

    if len(df) > MAX_ROWS_PER_PCAP:
        df = df.sample(n=MAX_ROWS_PER_PCAP, random_state=i)

    ts_col = next((c for c in df.columns if "timestamp" in c.lower()), None)
    if ts_col:
        df["_ts"] = pd.to_datetime(df[ts_col],
                                   format="%d/%m/%Y %I:%M:%S %p",
                                   errors="coerce").dt.tz_localize("UTC")

    df["Label"]            = "Benign"
    df["raw_label"]        = "Benign"
    df["attack_taxonomy"]  = "benign"
    df["scenario_id"]      = ""
    df["campaign_id"]      = ""
    df["tool_name"]        = ""
    df["attacker_ip"]      = ""
    df["round"]            = 0
    df["label_confidence"] = "medium"
    df["source_dataset_id"] = "cyber_range_2026"

    if "_ts" in df.columns:
        for m in manifests:
            mask = (df["_ts"] >= m["_t_start"]) & (df["_ts"] <= m["_t_end"]) & (df["Label"] == "Benign")
            # Strict IP filter (fix applied 2026-07-12, see VERIFIED_GROUND_TRUTH_AUDIT.md
            # Problem 3): require Dst IP to actually be in the manifest's victim_ips,
            # instead of matching on timestamp window alone.
            victim_ips = m.get("victim_ips", [])
            if victim_ips and "Dst IP" in df.columns:
                mask = mask & df["Dst IP"].isin(victim_ips)
            if not mask.any(): continue
            rl = m["raw_label"]
            df.loc[mask, "Label"]            = rl
            df.loc[mask, "raw_label"]        = rl
            df.loc[mask, "attack_taxonomy"]  = TAXONOMY.get(rl, "web_attack")
            df.loc[mask, "scenario_id"]      = m["scenario_id"]
            df.loc[mask, "campaign_id"]      = m["campaign_id"]
            df.loc[mask, "tool_name"]        = m["tool_name"]
            df.loc[mask, "attacker_ip"]      = m["attacker_ip"]
            df.loc[mask, "round"]            = m.get("round", 1)
            df.loc[mask, "label_confidence"] = m.get("label_confidence", "high")

    df.drop(columns=[c for c in df.columns if c.startswith("_")], inplace=True)
    new_rows.append(df)

    if i % 20 == 0 or i == len(csv_files):
        total = sum(len(r) for r in new_rows)
        print(f"[PROG] {i}/{len(csv_files)} | new_rows={total:,}", flush=True)

if not new_rows:
    print("[WARN] No new rows — nothing to merge", flush=True)
    exit(0)

new_df = pd.concat(new_rows, ignore_index=True)
print(f"\n[INFO] New flows: {len(new_df):,}")
print("New taxonomy:", new_df["attack_taxonomy"].value_counts().to_dict())

# Load existing and merge
print(f"[INFO] Loading existing {MAIN_CSV}...", flush=True)
existing = pd.read_csv(MAIN_CSV, low_memory=False)
print(f"[INFO] Existing: {len(existing):,} rows")

# Drop all split columns before merge (will recompute split; the 4 supplementary
# split_*_v1 columns -- added 2026-08-13, see verified_stats.json addendum -- are
# NOT recomputed by this script. Dropping them here (rather than reindexing them
# through with NaN for new rows) is deliberate: a partial-NaN split_host_ood_v1
# column would silently look valid to a naive reader. Re-run
# scripts/09_build_splits.py after this script to rebuild all 4 whenever new rows
# have been merged in.
for col in ["split", "split_grouped_v1", "split_temporal_v1", "split_host_ood_v1", "split_scenario_ood_v1"]:
    if col in existing.columns:
        existing = existing.drop(columns=[col])
    if col in new_df.columns:
        new_df = new_df.drop(columns=[col])

# Align columns
all_cols = list(dict.fromkeys(list(existing.columns) + list(new_df.columns)))
existing = existing.reindex(columns=all_cols)
new_df   = new_df.reindex(columns=all_cols)

merged = pd.concat([existing, new_df], ignore_index=True)
print(f"[INFO] Merged: {len(merged):,} rows")

# Global dedup
# NOTE (fixed 2026-07-12): Flow ID alone is "{src_ip}-{dst_ip}-{src_port}-{dst_port}-
# {protocol}" with no timestamp component. It safely catches CICFlowMeter's own
# chunk-boundary duplicates within a single capture session (a genuinely duplicated
# flow shares the exact same recorded Timestamp, since it's the same physical flow
# split across output files). But when merging a NEW capture session recorded weeks
# later against fixed infrastructure (same attacker/victim/port), ephemeral source
# ports get reused across sessions, causing Flow-ID-only dedup to wrongly discard
# genuinely distinct flows from the new session as if they were duplicates of old
# ones. Including Timestamp in the key preserves the original within-session dedup
# behavior exactly while correctly keeping cross-session flows distinct.
dedup_cols = [c for c in ["Flow ID", "Timestamp"] if c in merged.columns]
if dedup_cols:
    before = len(merged)
    merged = merged.drop_duplicates(subset=dedup_cols)
    print(f"[INFO] Dedup on {dedup_cols}: {before:,} → {len(merged):,}")

# Re-apply stratified split
rng = np.random.default_rng(seed=42)
split_col = np.full(len(merged), "train", dtype=object)
for cls in merged["attack_taxonomy"].unique():
    pos = np.where(merged["attack_taxonomy"] == cls)[0]
    rng.shuffle(pos)
    n     = len(pos)
    n_val = max(1, int(n * 0.10))
    n_tst = max(1, int(n * 0.10))
    split_col[pos[:n_val]]            = "val"
    split_col[pos[n_val:n_val+n_tst]] = "test"
merged["split"] = split_col

merged.to_csv(MAIN_CSV, index=False)
print(f"\n[DONE] Updated {MAIN_CSV}: {len(merged):,} flows")

print("\nFinal taxonomy distribution:")
vc = merged["attack_taxonomy"].value_counts()
for t, c in vc.items():
    pct = 100*c/len(merged)
    print(f"  {t:<20} {c:>7,}  ({pct:.1f}%)")
print(f"\nImbalance ratio: {vc.max()/vc.min():.0f}:1")

# Rebuild balanced CSV
print("\n[INFO] Rebuilding balanced CSV...", flush=True)
CLASS_CAPS = {
    "dos": 15000, "ddos": 15000, "reconnaissance": 15000,
    "benign": 15000, "web_attack": None, "bruteforce": None,
    "botnet": None, "exploit": None,
}
parts = []
for cls in merged["attack_taxonomy"].unique():
    sub = merged[merged["attack_taxonomy"] == cls]
    cap = CLASS_CAPS.get(cls)
    if cap and len(sub) > cap:
        # Fixed 2026-07-12: previously grouped by split before sampling within each
        # group, which under some pandas versions silently produced NaN split values
        # for a large fraction of capped rows (found via VERIFIED_GROUND_TRUTH_AUDIT.md
        # -- 45.6% of the balanced file). Every row already carries a correct split
        # value from the full dataset, so a plain per-class sample preserves it exactly
        # with no grouping needed; proportions remain approximately stratified.
        sub = sub.sample(n=cap, random_state=42)
    parts.append(sub)
balanced = pd.concat(parts, ignore_index=True).sample(frac=1, random_state=42).reset_index(drop=True)
balanced.to_csv(BALANCED_CSV, index=False)
print(f"[DONE] Balanced CSV: {len(balanced):,} flows")
vc2 = balanced["attack_taxonomy"].value_counts()
for t, c in vc2.items():
    print(f"  {t:<20} {c:>7,}  ({100*c/len(balanced):.1f}%)")
print(f"Imbalance ratio: {vc2.max()/vc2.min():.0f}:1")
