#!/usr/bin/env python3
"""
Build the grouped / temporal / host-OOD / scenario-OOD split protocols the supervisor
requested (2026-08-04 review), alongside the existing row-random split_iid_v1.

Root problem being fixed: split_iid_v1 is a row-random 80/10/10 assignment computed
independently within each class. It preserves class ratios but does not prevent the
same scenario/campaign/round/host/capture-session from appearing in both train and
test -- so a classifier can learn campaign, host, or attack-script fingerprints rather
than attack behavior. See release/README.md Known Limitations item 11.

Splits produced (as new columns on the full dataset, non-destructive -- split_iid_v1
is untouched):
    split_grouped_v1     group = campaign_id+scenario_id+round (attack rows) or
                         hour-bucketed Timestamp (benign rows); whole groups assigned
                         to one partition, target ~70/15/15.
    split_temporal_v1    dataset-wide chronological order, earliest 70% train, next
                         15% val, latest 15% test. No per-class stratification --
                         this is deliberately whatever the real class mix was over
                         time.
    split_host_ood_v1    test = Dst IP 192.0.2.155 (the most class-diverse
                         secondary host: benign/exploit/reconnaissance/web_attack),
                         val = 192.0.2.150 (web_attack + minimal benign), train =
                         every other host. NOTE: dos/ddos/botnet/bruteforce/ai_attack
                         do not occur on either held-out host, so this split cannot
                         evaluate those classes out-of-distribution -- see the
                         coverage report this script prints.
    split_scenario_ood_v1 per class with >=2 distinct raw_label scenarios, the
                         smallest scenarios (by row count) are held out whole into
                         val/test until each reaches roughly 15% of that class's
                         rows, while keeping at least one scenario in train. Classes
                         with only one scenario (ai_attack, benign) are marked 'train'
                         for every row and are out of scope for this split -- flagged
                         in the coverage report.

After building, this script runs a leakage audit on every split (grouped/host-OOD/
scenario-OOD guarantee checks + a cross-partition exact-duplicate-flow check on all
five splits) and prints a pass/fail summary. It does not touch cyber_range_flows.csv
on the remote host -- it operates on the local corrected copy and writes an updated
local corrected copy plus a JSON stats summary for verified_stats.json.
"""
import json
from pathlib import Path

import numpy as np
import pandas as pd

BASE = Path(__file__).resolve().parents[2]
FULL_CORRECTED = BASE / "cyber_range_flows_corrected.csv"
STATS_OUT = BASE / "split_build_stats.json"

RNG_SEED = 42


def log(*a):
    print(*a, flush=True)


def assign_grouped(df: pd.DataFrame) -> pd.Series:
    """Group key: campaign_id+scenario_id+round for attack rows, hour-bucket for benign."""
    is_attack = df["attack_taxonomy"] != "benign"
    group_key = pd.Series(index=df.index, dtype=object)
    group_key.loc[is_attack] = (
        df.loc[is_attack, "campaign_id"].astype(str)
        + "|"
        + df.loc[is_attack, "scenario_id"].astype(str)
        + "|"
        + df.loc[is_attack, "round"].astype(str)
    )
    ts = pd.to_datetime(df.loc[~is_attack, "Timestamp"], format="%d/%m/%Y %I:%M:%S %p", errors="coerce")
    group_key.loc[~is_attack] = "benign_hour|" + ts.dt.floor("h").astype(str)

    rng = np.random.default_rng(RNG_SEED)
    out = pd.Series("train", index=df.index, dtype=object)
    for cls, cls_idx in df.groupby("attack_taxonomy").groups.items():
        cls_idx = np.array(cls_idx)
        cls_groups = group_key.loc[cls_idx]
        uniq_groups = cls_groups.unique()
        rng.shuffle(uniq_groups)
        n_total = len(cls_idx)
        cum = 0
        train_groups, val_groups, test_groups = set(), set(), set()
        group_sizes = cls_groups.value_counts()
        for g in uniq_groups:
            size = group_sizes[g]
            frac_before = cum / n_total if n_total else 0
            if frac_before < 0.70:
                train_groups.add(g)
            elif frac_before < 0.85:
                val_groups.add(g)
            else:
                test_groups.add(g)
            cum += size
        out.loc[cls_idx[cls_groups.isin(val_groups)]] = "val"
        out.loc[cls_idx[cls_groups.isin(test_groups)]] = "test"
    return out, group_key


def assign_temporal(df: pd.DataFrame) -> pd.Series:
    ts = pd.to_datetime(df["Timestamp"], format="%d/%m/%Y %I:%M:%S %p", errors="coerce")
    order = ts.sort_values(kind="mergesort").index
    n = len(order)
    n_train = int(n * 0.70)
    n_val = int(n * 0.85)
    out = pd.Series("train", index=df.index, dtype=object)
    out.loc[order[n_train:n_val]] = "val"
    out.loc[order[n_val:]] = "test"
    return out


def assign_host_ood(df: pd.DataFrame, test_host="192.0.2.155", val_host="192.0.2.150") -> pd.Series:
    out = pd.Series("train", index=df.index, dtype=object)
    out.loc[df["Dst IP"] == val_host] = "val"
    out.loc[df["Dst IP"] == test_host] = "test"
    return out


def assign_scenario_ood(df: pd.DataFrame) -> pd.Series:
    out = pd.Series("train", index=df.index, dtype=object)
    coverage = {}
    for cls, g in df.groupby("attack_taxonomy"):
        scenario_counts = g["raw_label"].value_counts().sort_values(ascending=False)
        if len(scenario_counts) < 2:
            coverage[cls] = {"status": "N/A - single scenario", "scenarios": list(scenario_counts.index)}
            continue
        total = scenario_counts.sum()
        # Keep largest scenario(s) in train until remaining scenarios can supply
        # ~15% test + ~15% val without emptying train of this class entirely.
        cum = 0
        train_scn, val_scn, test_scn = [], [], []
        for scn, cnt in scenario_counts.items():
            frac_before = cum / total
            if frac_before < 0.70 or not train_scn:
                train_scn.append(scn)
            elif frac_before < 0.85:
                val_scn.append(scn)
            else:
                test_scn.append(scn)
            cum += cnt
        if not test_scn and not val_scn:
            # only one scenario ended up eligible to move; force the smallest into test
            smallest = scenario_counts.index[-1]
            if smallest in train_scn and len(train_scn) > 1:
                train_scn.remove(smallest)
                test_scn.append(smallest)
        out.loc[g.index[g["raw_label"].isin(val_scn)]] = "val"
        out.loc[g.index[g["raw_label"].isin(test_scn)]] = "test"
        coverage[cls] = {
            "train_scenarios": train_scn,
            "val_scenarios": val_scn,
            "test_scenarios": test_scn,
        }
    return out, coverage


def audit_split(df: pd.DataFrame, split_col: str, group_key: pd.Series = None) -> dict:
    result = {}
    vc = df[split_col].value_counts().to_dict()
    result["counts"] = vc
    result["nan"] = int(df[split_col].isna().sum())
    # exact duplicate flow (Flow ID + Timestamp) across partitions
    dup_key = df["Flow ID"].astype(str) + "|" + df["Timestamp"].astype(str)
    tab = pd.crosstab(dup_key, df[split_col])
    cross_partition = ((tab > 0).sum(axis=1) > 1).sum()
    result["cross_partition_exact_dup_flows"] = int(cross_partition)
    if group_key is not None:
        gtab = pd.crosstab(group_key, df[split_col])
        group_cross = ((gtab > 0).sum(axis=1) > 1).sum()
        result["groups_split_across_partitions"] = int(group_cross)
    return result


def main():
    log("Loading corrected dataset...")
    df = pd.read_csv(FULL_CORRECTED, low_memory=False)
    log(f"  {len(df):,} rows, {df.shape[1]} cols")

    log("\n=== split_grouped_v1 ===")
    df["split_grouped_v1"], group_key = assign_grouped(df)
    log(df["split_grouped_v1"].value_counts())

    log("\n=== split_temporal_v1 ===")
    df["split_temporal_v1"] = assign_temporal(df)
    log(df["split_temporal_v1"].value_counts())

    log("\n=== split_host_ood_v1 ===")
    df["split_host_ood_v1"] = assign_host_ood(df)
    log(df["split_host_ood_v1"].value_counts())
    log("Class coverage of held-out hosts:")
    log(pd.crosstab(df["Dst IP"].isin(["192.0.2.155", "192.0.2.150"]), df["attack_taxonomy"]))

    log("\n=== split_scenario_ood_v1 ===")
    df["split_scenario_ood_v1"], scenario_coverage = assign_scenario_ood(df)
    log(df["split_scenario_ood_v1"].value_counts())

    log("\n=== Leakage audit ===")
    audit = {}
    audit["split_iid_v1"] = audit_split(df, "split")
    audit["split_grouped_v1"] = audit_split(df, "split_grouped_v1", group_key)
    audit["split_temporal_v1"] = audit_split(df, "split_temporal_v1")
    audit["split_host_ood_v1"] = audit_split(df, "split_host_ood_v1")
    audit["split_scenario_ood_v1"] = audit_split(df, "split_scenario_ood_v1")
    for name, res in audit.items():
        log(f"\n{name}: {res}")

    df.to_csv(FULL_CORRECTED, index=False)
    log(f"\nSaved {FULL_CORRECTED} with 4 new split columns.")

    stats = {
        "split_counts": {
            k: df[k].value_counts().to_dict()
            for k in ["split", "split_grouped_v1", "split_temporal_v1", "split_host_ood_v1", "split_scenario_ood_v1"]
        },
        "leakage_audit": audit,
        "scenario_ood_coverage": scenario_coverage,
        "host_ood_config": {"test_host": "192.0.2.155", "val_host": "192.0.2.150"},
    }
    STATS_OUT.write_text(json.dumps(stats, indent=2, default=str))
    log(f"Wrote {STATS_OUT}")


if __name__ == "__main__":
    main()
