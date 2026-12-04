#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["pyyaml", "pyarrow"]
# ///
"""Build the C1 (c1r) canonical flow index over the pcaps_victim/ layout.

Thin driver around pipeline_code/lib/flow_index.py — same flow cutting, flow_id (D10), labeling
join (D11, incl. the v1.2.0 spoofed_sources relaxation), manifest-authoritative attempt_outcome,
and A1/A2 validation as build_flow_index.py, but discovers pcaps as pcaps_victim/<session>/<ip>.pcap
(session = directory name) instead of the old capture_*.pcapNNN layout, and labels against the UNION
of every manifest_c1r*.jsonl entry.

Usage:
  uv run pipeline_code/scripts/build_c1r_flow_index.py --sessions c1r-botnet-c2-s35,c1r-benign
  uv run pipeline_code/scripts/build_c1r_flow_index.py --all            # every session (slow: floods)
"""
from __future__ import annotations
import argparse, json, sys, glob, collections
from pathlib import Path

PIPE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PIPE / "lib"))
import flow_index as FI          # noqa: E402
import framework_enrich as FE    # noqa: E402
import outcome as O              # noqa: E402

PCAP_ROOT = PIPE / "artifacts" / "pcaps_victim"
MAN_DIR = PIPE / "artifacts" / "manifests"
OUT_DIR = PIPE / "artifacts" / "flow_index_c1r"

# Top-level session dirs excluded from the canonical index (superseded pilots, standalone
# retries, and the negative-control probe — none are in a c1r manifest, so they only add noise).
EXCLUDE_DIRS = {
    "c1r-ddos-s21",            # old single-source S21 pilot (superseded by c1r-ddos-ms-s21)
    "c1r-ddos-pilot",          # old single-source ICMP pilot (superseded by c1r-ddos-ms-s29)
    "c1r-webatk-sqli",         # standalone SQLi probe (superseded by the full c1r-webatk rounds)
    "c1r-ddos-ms-s21-sample",  # throwaway smoke-test sample
    "cap01",                   # negative-control probe (kept on disk, not part of the labeled index)
}


def _skip_pcap(rel_posix: str, name: str) -> bool:
    """Skip per-NIC split captures and stray web_attack retry dirs."""
    if ".ens" in name:                       # e.g. 192.0.2.142.ens160.pcap -> use the merged <ip>.pcap only
        return True
    if "_attempt1" in rel_posix:             # c1r-webatk/_attempt1_asymmetric_dvwa-r1/*
        return True
    parts = rel_posix.split("/")
    if len(parts) >= 3 and parts[1] == "r1": # c1r-webatk/r1/* (earlier un-named attempt)
        return True
    return False


def discover_sessions() -> dict:
    """Return {session_label: [pcap paths]} over pcaps_victim/, recursing into round subdirs.
    session_label is the pcap's parent dir relative to PCAP_ROOT (unique per capture round)."""
    groups: dict = {}
    for top in sorted(PCAP_ROOT.iterdir()):
        if not top.is_dir() or top.name in EXCLUDE_DIRS:
            continue
        for p in sorted(top.rglob("*.pcap")):
            rel = p.relative_to(PCAP_ROOT).as_posix()
            if _skip_pcap(rel, p.name):
                continue
            label = p.parent.relative_to(PCAP_ROOT).as_posix()
            groups.setdefault(label, []).append(p)
    return groups


def load_all_entries():
    raw = []
    for f in sorted(glob.glob(str(MAN_DIR / "manifest_c1r*.jsonl"))):
        if "sidecar" in f:
            continue
        for l in open(f):
            l = l.strip()
            if l:
                raw.append(json.loads(l))
    return FI.prepare_entries(raw)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sessions", default=None, help="comma-separated pcaps_victim/ subdir names")
    ap.add_argument("--all", action="store_true", help="process every session dir")
    ap.add_argument("--out-dir", type=Path, default=OUT_DIR)
    args = ap.parse_args()

    rules = O.load_rules(PIPE / "outcome_rules.yaml")
    matrix = O.load_matrix(PIPE / "config/scenario_matrix.yaml")
    fmap = FE.load_framework_map(PIPE / "config/framework_map.yaml")
    logs_dir = PIPE / "artifacts/logs"

    entries = load_all_entries()
    attack_entries = [e for e in entries if e["entry_type"] == "attack"]
    print(f"[manifest] {len(entries)} entries ({len(attack_entries)} attack, "
          f"{len(entries)-len(attack_entries)} benign)")

    groups = discover_sessions()
    if args.all:
        sessions = sorted(groups.keys())
    elif args.sessions:
        want = {s.strip() for s in args.sessions.split(",") if s.strip()}
        # allow passing either a full label (c1r-webatk/dvwa-r1) or a top-level dir (c1r-webatk)
        sessions = sorted(s for s in groups if s in want or s.split("/")[0] in want)
    else:
        ap.error("pass --sessions or --all")

    args.out_dir.mkdir(parents=True, exist_ok=True)
    grand = []
    for sess in sessions:
        pcaps = groups[sess]
        rows = []
        for p in pcaps:
            packets = FI.read_pcap_fields(p)
            flows = FI.cut_flows(packets, capture_session=sess)
            for fl in flows:
                row = FI.assemble_row(fl, entries, rules, matrix, logs_dir)
                FE.enrich_row(row, fmap)
                rows.append(row)
            print(f"  {sess}/{p.name}: {len(packets)} pkts -> {len(flows)} flows", flush=True)
        lab = collections.Counter((r["attack_taxonomy"], r["attempt_outcome"]) for r in rows)
        print(f"  [{sess}] {len(rows)} flows; label dist: {dict(lab)}")
        safe = sess.replace("/", "__")
        try:
            import pyarrow as pa, pyarrow.parquet as pq
            pq.write_table(pa.Table.from_pylist(rows), args.out_dir / f"{safe}.parquet")
        except Exception:
            (args.out_dir / f"{safe}.jsonl").write_text("".join(json.dumps(r)+"\n" for r in rows))
        grand.extend(rows)

    # A1/A2 over everything processed
    a1 = FI.validate_A1(grand, attack_entries)
    a2 = FI.validate_A2(grand, entries)
    print(f"\n[A1] every PROCESSED attack entry has >=1 flow: "
          f"{a1['entries_with_flow']}/{a1['total_attack_entries']} "
          f"({'PASS' if a1['passed'] else 'partial — only processed sessions counted'})")
    print(f"[A2] {json.dumps(a2)[:200]}")
    print(f"[total] {len(grand)} flows across {len(sessions)} session(s)")


if __name__ == "__main__":
    main()
