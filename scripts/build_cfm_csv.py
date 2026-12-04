#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["pandas", "pyarrow", "numpy"]
# ///
"""Label CICFlowMeter-4.0 flow CSVs from the C1R canonical flow index and build the release CSVs.

Input
  --cfm-dir   CICFlowMeter output, one sub-dir per capture_session holding <pcap>_Flow.csv
              (run with -Duser.timezone=UTC so the Timestamp column is UTC; see 06_extract_flows.sh)
  --fi-dir    flow_index/*.parquet (the authoritative labels)
  --out-dir   where the release CSVs are written

Labeling (no time-window relabeling): each CFM row inherits the labels of the canonical flow-index
flow it overlaps, restricted to the SAME capture_session + pcap_file, the same canonical
(order-independent) 5-tuple, and overlapping time. CFM cuts flows at a 5 s activity timeout and
the index at 15 s idle, so a CFM row is normally a sub-flow of exactly one index flow. Timestamp is
whole-second, so a +/-1 s tolerance is applied. Rows with no overlapping index flow are labeled
`unlabeled` (never `benign`); rows overlapping index flows with conflicting labels keep the
largest-overlap flow's labels and are flagged match_status=ambiguous.

Outputs (in --out-dir)
  vantage_nids_c1r_cicflowmeter.csv.gz           every labeled CFM row + manifest + split columns
                                                 (every split is assigned per index flow)
  vantage_nids_c1r_cicflowmeter_capped.csv.gz    each class capped at CAP rows (seeded uniform
                                                 sample); `unlabeled` excluded
  cfm_label_report.json                          coverage / ambiguity / non-finite counts

Self-test: uv run build_cfm_csv.py --selftest
"""
from __future__ import annotations

import argparse
import glob
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow.parquet as pq

TOL_S = 1.0
CAP = 100_000
SEED = 20261111
BENIGN_BUCKET_S = 600
BLOCKS = 20
LABEL_COLS = ["flow_id", "attack_taxonomy", "attempt_outcome", "manifest_entry_id", "label_source"]


def canon_key(sip, sport, dip, dport, proto) -> pd.Series:
    """Vectorised flow_index.canon_5tuple: sort the two ip:port endpoints, append protocol."""
    a = sip.astype(str) + ":" + sport.astype("int64").astype(str)
    b = dip.astype(str) + ":" + dport.astype("int64").astype(str)
    lo = np.where(a <= b, a, b)
    hi = np.where(a <= b, b, a)
    return pd.Series(lo, index=sip.index) + "|" + pd.Series(hi, index=sip.index) + "|" + proto.astype("int64").astype(str)


def match(cfm: pd.DataFrame, fi: pd.DataFrame) -> pd.DataFrame:
    """Attach flow-index labels to CFM rows. cfm needs key,t0,t1; fi needs key,epoch_start,epoch_end
    + LABEL_COLS. Returns cfm with LABEL_COLS, match_status, n_candidates."""
    c = cfm[["key", "t0", "t1"]].copy()
    c["_row"] = np.arange(len(c))
    m = c.merge(fi[["key", "epoch_start", "epoch_end"] + LABEL_COLS], on="key", how="inner")
    lo = np.maximum(m["t0"] - TOL_S, m["epoch_start"])
    hi = np.minimum(m["t1"] + TOL_S, m["epoch_end"])
    m = m[hi >= lo].copy()
    m["_ov"] = (hi - lo).loc[m.index]
    out = cfm.copy()
    for col in LABEL_COLS:
        out[col] = None
    out["match_status"] = "unmatched"
    out["n_candidates"] = 0
    if len(m):
        m["_lab"] = (m["attack_taxonomy"].astype(object).fillna("") + "|"
                     + m["attempt_outcome"].astype(object).fillna(""))
        g = m.groupby("_row")
        ncand = g.size()
        nlab = g["_lab"].nunique()
        best = m.sort_values(["_row", "_ov"], ascending=[True, False]).drop_duplicates("_row")
        rows = best["_row"].to_numpy()
        for col in LABEL_COLS:
            out.iloc[rows, out.columns.get_loc(col)] = best[col].to_numpy()
        out.iloc[rows, out.columns.get_loc("n_candidates")] = ncand.loc[rows].to_numpy()
        status = np.where(nlab.loc[rows].to_numpy() > 1, "ambiguous", "matched")
        out.iloc[rows, out.columns.get_loc("match_status")] = status
    um = out["match_status"] == "unmatched"
    out.loc[um, "attack_taxonomy"] = "unlabeled"
    out.loc[um, "label_source"] = "cfm_unmatched"
    return out


def _units(df: pd.DataFrame) -> tuple[pd.Series, pd.Series]:
    """Every split is assigned per index flow, never per CSV row: one index flow can yield several
    CICFlowMeter rows (5 s activity timeout), and all of them must land in the same partition.
    unit = flow_id (or the row itself if unmatched); fepoch = earliest row epoch of that unit."""
    fid = df["flow_id"] if "flow_id" in df else pd.Series(None, index=df.index, dtype=object)
    unit = fid.astype(object).where(fid.notna(), "row:" + df.index.astype(str))
    return unit, df.groupby(unit)["epoch"].transform("min")


def _fill(groups: list, sizes: pd.Series, fracs: dict) -> dict:
    """Largest group to train, the rest greedily to the largest deficit; every non-train partition
    gets at least one group when there are enough groups."""
    total = sizes.sum()
    parts = {k: [] for k in fracs}
    parts["train"].append(groups[0])
    got = {k: 0 for k in fracs}
    got["train"] = sizes[groups[0]]
    for x in groups[1:]:
        k = max(fracs, key=lambda k: fracs[k] * total - got[k])
        parts[k].append(x)
        got[k] += sizes[x]
    for k in fracs:
        if k != "train" and not parts[k] and len(parts["train"]) > 1:
            x = min(parts["train"][1:], key=lambda y: sizes[y])
            parts["train"].remove(x)
            parts[k].append(x)
    return parts


def assign_grouped(df: pd.DataFrame, rng: np.random.Generator) -> pd.Series:
    """split_grouped_v1: per class, whole groups go to one partition (target ~70/15/15 by rows).
    group = attack run (manifest_entry_id). Classes with fewer than 3 runs (benign, ddos) cannot
    hold a run out, so their group is a contiguous time block (1/BLOCKS of the run's span, by the
    index flow's start) inside the run: this stops adjacent- and same-flow leakage but NOT
    run-level leakage (documented). Rows without a run id (unlabeled) use 10-minute buckets per
    capture session."""
    unit, fep = _units(df)
    run = df["manifest_entry_id"].astype(object)
    tb = (fep // BENIGN_BUCKET_S).astype("int64").astype(str)
    grp = run.where(run.notna(), df["capture_session"] + "|t" + tb)
    split = pd.Series("train", index=df.index, dtype=object)
    for cls, idx in df.groupby("attack_taxonomy").groups.items():
        g = grp.loc[idx]
        if run.loc[idx].notna().all() and run.loc[idx].nunique() < 3:
            ep = fep.loc[idx]
            r0 = ep.groupby(g).transform("min")
            span = (ep.groupby(g).transform("max") - r0).clip(lower=1.0)
            blk = np.minimum(((ep - r0) / span * BLOCKS).astype("int64"), BLOCKS - 1)
            g = g + "|b" + blk.astype(str)
        sizes = g.value_counts()
        groups = list(sizes.index)
        rng.shuffle(groups)
        groups.sort(key=lambda x: -sizes[x])
        parts = _fill(groups, sizes, {"train": 0.70, "val": 0.15, "test": 0.15})
        for k, v in parts.items():
            split.loc[idx[g.isin(v).to_numpy()]] = k
    return split


def assign_temporal(df: pd.DataFrame) -> pd.Series:
    """split_temporal_v1: within each class, index flows ordered by start time; the earliest ~70% of
    rows train, next ~15% val, last ~15% test (cut between flows, never inside one)."""
    unit, fep = _units(df)
    split = pd.Series("train", index=df.index, dtype=object)
    for cls, idx in df.groupby("attack_taxonomy").groups.items():
        u = pd.DataFrame({"unit": unit.loc[idx], "fep": fep.loc[idx]})
        w = u.groupby("unit").agg(fep=("fep", "first"), n=("fep", "size")).sort_values(["fep"], kind="stable")
        frac = w["n"].cumsum() / w["n"].sum()
        lab = np.where(frac <= 0.70, "train", np.where(frac <= 0.85, "val", "test"))
        split.loc[idx] = u["unit"].map(pd.Series(lab, index=w.index)).to_numpy()
    return split


def _holdout(df: pd.DataFrame, key: pd.Series, grouped: pd.Series, target: float) -> pd.Series:
    """Per class with >=2 values of `key`: test = the non-largest value whose row share is closest to
    `target`, train = the rest. Classes with one value fall back to split_grouped_v1 (val -> train)."""
    split = grouped.replace({"val": "train"}).astype(object)
    for cls, idx in df.groupby("attack_taxonomy").groups.items():
        k = key.loc[idx]
        if k.isna().any() or k.nunique() < 2:
            continue
        share = k.value_counts(normalize=True)
        cand = share.iloc[1:]
        held = (cand - target).abs().sort_index(ascending=False).sort_values(kind="stable").index[0]
        split.loc[idx] = np.where(k == held, "test", "train")
    return split


def assign_scenario_ood(df: pd.DataFrame, grouped: pd.Series) -> pd.Series:
    """split_scenario_ood_v1: per class, one whole scenario (scenario_id) is held out as test."""
    return _holdout(df, df["scenario_id"].astype(object), grouped, 0.20)


def assign_host_ood(df: pd.DataFrame, grouped: pd.Series) -> pd.Series:
    """split_host_ood_v1: per class, every row captured on one victim host is held out as test."""
    victim = df["pcap_file"].str.extract(r"^(\d+\.\d+\.\d+\.\d+)")[0]
    return _holdout(df, victim, grouped, 0.30)


def load_fi(fi_dir: Path) -> pd.DataFrame:
    cols = ["flow_id", "capture_session", "segments", "src_ip", "dst_ip", "src_port", "dst_port",
            "protocol", "epoch_start", "epoch_end", "manifest_entry_id", "label_source",
            "attack_taxonomy", "attempt_outcome"]
    parts = []
    for f in sorted(glob.glob(str(fi_dir / "*.parquet"))):
        t = pq.read_table(f, columns=cols).to_pandas()
        t["pcap_file"] = t["segments"].map(lambda s: s[0]["pcap_file"])
        parts.append(t.drop(columns="segments"))
    fi = pd.concat(parts, ignore_index=True)
    fi["key"] = canon_key(fi.src_ip, fi.src_port, fi.dst_ip, fi.dst_port, fi.protocol)
    return fi


def read_cfm(path: Path) -> pd.DataFrame:
    df = pd.read_csv(path, low_memory=False)
    df = df[df["Flow ID"] != "Flow ID"]  # guard against repeated headers
    ts = pd.to_datetime(df["Timestamp"], format="%d/%m/%Y %I:%M:%S %p", utc=True)
    df["epoch"] = (ts - pd.Timestamp(0, tz="UTC")).dt.total_seconds()  # resolution-independent
    dur = pd.to_numeric(df["Flow Duration"], errors="coerce").fillna(0) / 1e6
    df["t0"] = df["epoch"]
    df["t1"] = df["epoch"] + 1.0 + dur  # whole-second Timestamp: true start in [epoch, epoch+1)
    df["key"] = canon_key(df["Src IP"], pd.to_numeric(df["Src Port"]), df["Dst IP"],
                          pd.to_numeric(df["Dst Port"]), pd.to_numeric(df["Protocol"]))
    return df


MANIFEST_COLS = ["scenario_id", "raw_label", "tool_name", "round", "label_confidence"]


def load_manifests(man_dir: Path) -> pd.DataFrame:
    rows = [json.loads(line) for f in sorted(glob.glob(str(man_dir / "manifest_*.jsonl")))
            if not f.endswith(".sidecar.jsonl") for line in open(f) if line.strip()]
    m = pd.DataFrame(rows)[["entry_id"] + MANIFEST_COLS].drop_duplicates("entry_id")
    return m.rename(columns={"entry_id": "manifest_entry_id"})


def build(cfm_dir: Path, fi_dir: Path, out_dir: Path, man_dir: Path, build_info: dict) -> dict:
    fi = load_fi(fi_dir)
    pairs = fi.groupby(["capture_session", "pcap_file"]).size()
    report = {"per_pcap": [], "fi_rows": int(len(fi))}
    frames = []
    for (sess, pcap), n_fi in pairs.items():
        path = cfm_dir / sess / f"{pcap}_Flow.csv"
        if not path.exists():
            report["per_pcap"].append({"capture_session": sess, "pcap_file": pcap, "error": "missing cfm csv"})
            continue
        cfm = read_cfm(path)
        sub = fi[(fi.capture_session == sess) & (fi.pcap_file == pcap)]
        lab = match(cfm, sub)
        lab["capture_session"], lab["pcap_file"] = sess, pcap
        used = set(lab.loc[lab.match_status != "unmatched", "flow_id"])
        report["per_pcap"].append({
            "capture_session": sess, "pcap_file": pcap, "cfm_rows": int(len(lab)), "fi_rows": int(n_fi),
            "matched": int((lab.match_status == "matched").sum()),
            "ambiguous": int((lab.match_status == "ambiguous").sum()),
            "unmatched": int((lab.match_status == "unmatched").sum()),
            "fi_flows_covered": len(used),
            "fi_flows_uncovered_by_proto": sub[~sub.flow_id.isin(used)].protocol.value_counts().to_dict()})
        frames.append(lab.drop(columns=["key", "t0", "t1"]))
        print(f"{sess} {pcap}: cfm={len(lab)} fi={n_fi} matched={report['per_pcap'][-1]['matched']} "
              f"amb={report['per_pcap'][-1]['ambiguous']} unm={report['per_pcap'][-1]['unmatched']}", flush=True)
    df = pd.concat(frames, ignore_index=True)

    feat = [c for c in df.columns if c not in ("Flow ID", "Src IP", "Dst IP", "Timestamp", "Label",
                                                "epoch", "capture_session", "pcap_file", "match_status",
                                                "n_candidates") + tuple(LABEL_COLS)]
    nonfinite = {}
    for c in feat:
        v = pd.to_numeric(df[c], errors="coerce")
        bad = ~np.isfinite(v)
        if bad.any():
            nonfinite[c] = int(bad.sum())
        df[c] = v.where(~bad)  # non-finite (Infinity/NaN from zero-duration flows) -> empty cell
    report["nonfinite_set_empty"] = nonfinite

    df["Label"] = df["attack_taxonomy"]
    df = df.merge(load_manifests(man_dir), on="manifest_entry_id", how="left", validate="many_to_one")
    rng = np.random.default_rng(SEED)
    df["split_grouped_v1"] = assign_grouped(df, rng)
    df["split_temporal_v1"] = assign_temporal(df)
    df["split_scenario_ood_v1"] = assign_scenario_ood(df, df["split_grouped_v1"])
    df["split_host_ood_v1"] = assign_host_ood(df, df["split_grouped_v1"])
    split_cols = ["split_grouped_v1", "split_temporal_v1", "split_scenario_ood_v1", "split_host_ood_v1"]
    unit, _ = _units(df)
    report["split_flow_leakage"] = {c: int((df.groupby(unit)[c].nunique() > 1).sum()) for c in split_cols}
    assert not any(report["split_flow_leakage"].values()), report["split_flow_leakage"]
    order = [c for c in df.columns if c not in MANIFEST_COLS + split_cols + ["epoch"]]
    df = df[order + MANIFEST_COLS + split_cols]
    report["class_rows"] = df["attack_taxonomy"].value_counts().to_dict()
    report["class_outcome"] = df.groupby(["attack_taxonomy", "attempt_outcome"], dropna=False).size() \
        .rename("n").reset_index().astype(str).to_dict("records")
    report["match_status"] = df["match_status"].value_counts().to_dict()
    for c in split_cols:
        report[c] = df.groupby(["attack_taxonomy", c]).size().unstack(fill_value=0).to_dict("index")
    report["scenario_ood_test_scenario"] = df[df.split_scenario_ood_v1 == "test"].groupby("attack_taxonomy")["scenario_id"].unique().map(list).to_dict()
    report["host_ood_test_pcap"] = df[df.split_host_ood_v1 == "test"].groupby("attack_taxonomy")["pcap_file"].unique().map(list).to_dict()

    out_dir.mkdir(parents=True, exist_ok=True)
    full = out_dir / "vantage_nids_c1r_cicflowmeter.csv.gz"
    df.to_csv(full, index=False, compression={"method": "gzip", "mtime": 0})
    lab = df[df.attack_taxonomy != "unlabeled"]
    keep = []
    for cls, g in lab.groupby("attack_taxonomy"):
        keep.append(g.sample(n=min(len(g), CAP), random_state=SEED).index)
    cap = lab.loc[np.sort(np.concatenate(keep))]
    cap.to_csv(out_dir / "vantage_nids_c1r_cicflowmeter_capped.csv.gz", index=False,
               compression={"method": "gzip", "mtime": 0})
    report["rows_full"], report["rows_capped"] = int(len(df)), int(len(cap))
    report["capped_class_rows"] = cap["attack_taxonomy"].value_counts().to_dict()
    report["params"] = {"tol_s": TOL_S, "cap": CAP, "seed": SEED, "benign_bucket_s": BENIGN_BUCKET_S,
                         "blocks": BLOCKS, "cicflowmeter_build": build_info}
    (out_dir / "cfm_label_report.json").write_text(json.dumps(report, indent=1, default=str))
    return report


def selftest() -> None:
    fi = pd.DataFrame({
        "key": ["a:1|b:2|6", "a:1|b:2|6", "c:3|d:4|17", "e:5|f:6|6", "e:5|f:6|6"],
        "epoch_start": [100.0, 200.0, 100.0, 100.0, 104.0], "epoch_end": [150.0, 250.0, 101.0, 110.0, 120.0],
        "flow_id": ["F1", "F2", "F3", "F4", "F5"],
        "attack_taxonomy": ["ddos", "ddos", "benign", "exploit", "benign"],
        "attempt_outcome": ["partial", "partial", None, "success", None],
        "manifest_entry_id": ["m1", "m1", "b", "x", "b"], "label_source": ["manifest"] * 5})
    cfm = pd.DataFrame({
        # reversed direction of F2 / no-overlap tuple / unknown tuple / overlaps F4+F5 (F5 larger)
        "key": canon_key(pd.Series(["b", "c", "z", "e"]), pd.Series([2, 3, 9, 5]),
                         pd.Series(["a", "d", "y", "f"]), pd.Series([1, 4, 9, 6]), pd.Series([6, 17, 6, 6])),
        "t0": [210.0, 300.0, 100.0, 108.0], "t1": [215.0, 301.0, 101.0, 119.0]})
    r = match(cfm, fi)
    assert r.loc[0, "flow_id"] == "F2" and r.loc[0, "match_status"] == "matched", r.loc[0]
    assert r.loc[1, "attack_taxonomy"] == "unlabeled" and r.loc[1, "match_status"] == "unmatched"
    assert r.loc[2, "attack_taxonomy"] == "unlabeled", "unknown tuple must be unlabeled, never benign"
    assert r.loc[3, "flow_id"] == "F5" and r.loc[3, "match_status"] == "ambiguous" and r.loc[3, "n_candidates"] == 2
    # grouped split never puts one manifest entry in two partitions
    df = pd.DataFrame({"attack_taxonomy": ["web_attack"] * 12, "manifest_entry_id": list("aabbccddeeff"),
                       "capture_session": "s", "epoch": np.arange(12.0)})
    s = assign_grouped(df, np.random.default_rng(1))
    assert df.assign(s=s).groupby("manifest_entry_id")["s"].nunique().max() == 1
    assert set(s) == {"train", "val", "test"}
    # a class with < 3 runs is split by time blocks inside the run, still never mixing a block
    d2 = pd.DataFrame({"attack_taxonomy": "ddos", "manifest_entry_id": ["r1"] * 40 + ["r2"] * 20,
                       "capture_session": "s", "epoch": np.r_[np.arange(40.0), np.arange(20.0)]})
    s2 = assign_grouped(d2, np.random.default_rng(1))
    assert set(s2) == {"train", "val", "test"}, s2.value_counts()
    t = assign_temporal(df.assign(flow_id=None))
    assert list(t[:8]) == ["train"] * 8 and t.iloc[-1] == "test"
    # rows of one index flow never straddle partitions, whatever their own timestamps
    d3 = pd.DataFrame({"attack_taxonomy": "ddos", "manifest_entry_id": ["r1"] * 60,
                       "flow_id": [f"F{i // 3}" for i in range(60)], "capture_session": "s",
                       "pcap_file": "192.0.2.142.pcap", "scenario_id": "S21",
                       "epoch": np.r_[[float(i // 3 + (i % 3) * 7) for i in range(60)]]})
    for sp in (assign_grouped(d3, np.random.default_rng(3)), assign_temporal(d3)):
        assert d3.assign(s=sp).groupby("flow_id")["s"].nunique().max() == 1
    # scenario-/host-OOD hold out one whole scenario / victim per class
    d4 = pd.DataFrame({"attack_taxonomy": "exploit", "manifest_entry_id": list("abcdefgh"),
                       "flow_id": list("ABCDEFGH"), "capture_session": "s",
                       "pcap_file": ["192.0.2.149.pcap"] * 6 + ["192.0.2.150.pcap"] * 2,
                       "scenario_id": ["S34"] * 5 + ["S17"] * 2 + ["S18"], "epoch": np.arange(8.0)})
    g4 = assign_grouped(d4, np.random.default_rng(4))
    so, ho = assign_scenario_ood(d4, g4), assign_host_ood(d4, g4)
    assert set(d4.scenario_id[so == "test"]) == {"S17"} and set(so) == {"train", "test"}
    assert set(d4.pcap_file[ho == "test"]) == {"192.0.2.150.pcap"}
    ts = pd.to_datetime(pd.Series(["24/10/2026 01:12:36 PM"]), format="%d/%m/%Y %I:%M:%S %p", utc=True)
    assert abs((ts - pd.Timestamp(0, tz="UTC")).dt.total_seconds().iloc[0] - 1792847556.0) < 1e-6
    print("selftest OK")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--cfm-dir", type=Path)
    ap.add_argument("--fi-dir", type=Path)
    ap.add_argument("--out-dir", type=Path)
    ap.add_argument("--manifest-dir", type=Path, help="default: <fi-dir>/../manifests")
    ap.add_argument("--build-info", default="{}", help="JSON describing the CICFlowMeter build used")
    a = ap.parse_args()
    if a.selftest:
        selftest()
        sys.exit(0)
    rep = build(a.cfm_dir, a.fi_dir, a.out_dir, a.manifest_dir or a.fi_dir.parent / "manifests",
                json.loads(a.build_info))
    print(json.dumps({k: rep[k] for k in ("rows_full", "rows_capped", "match_status", "class_rows",
                                          "nonfinite_set_empty", "split_flow_leakage")}, indent=1, default=str))
