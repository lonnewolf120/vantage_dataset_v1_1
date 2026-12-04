# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "pyyaml",
#   "pyarrow",
# ]
# ///
"""Assemble the canonical VANTAGE-NIDS flow index over a manifest + its pcaps.

Reuses pipeline_code/lib/flow_index.py (flow cutting, flow_id, labeling join)
and pipeline_code/lib/outcome.py (attempt_outcome derivation) -- does not
reimplement either. Emits one Parquet table with the flow-index.spec.md §1
columns, then runs validation A1/A2 (spec §6) and prints the results.

Usage:
    uv run pipeline_code/scripts/build_flow_index.py \\
        --manifest pipeline_code/artifacts/manifests/manifest_Cmultisource_20260928_144529.jsonl \\
        --pcap-dir pipeline_code/artifacts/pcaps_multisource \\
        --sessions capture_20260928_143156,capture_20260928_143656,... \\
        --round 1 \\
        --out /tmp/flow_index.parquet

--sessions restricts which capture_* rotation groups to process (comma-
separated basenames, no .pcapNNN suffix); omit to process every session
found in --pcap-dir (slow -- the full multisource corpus is ~14 GB).
--round restricts to manifest entries from one round (omit for all rounds).
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import flow_index as FI  # noqa: E402
import framework_enrich as FE  # noqa: E402
import outcome as O  # noqa: E402


def discover_sessions(pcap_dir: Path) -> list[str]:
    seen = {}
    for p in sorted(pcap_dir.glob("capture_*.pcap*")):
        session = FI.capture_session_of(p)
        seen.setdefault(session, []).append(p)
    return seen


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", required=True, type=Path)
    ap.add_argument("--pcap-dir", required=True, type=Path)
    ap.add_argument("--sessions", default=None,
                     help="comma-separated capture_* session basenames to process")
    ap.add_argument("--round", type=int, default=None,
                     help="restrict manifest entries to this round")
    ap.add_argument("--logs-dir", default=None, type=Path)
    ap.add_argument("--rules", default=None, type=Path)
    ap.add_argument("--matrix", default=None, type=Path)
    ap.add_argument("--framework-map", default=None, type=Path,
                     help="framework_map.yaml for the additive framework-enrichment columns")
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()

    pipe_root = Path(__file__).resolve().parents[1]
    logs_dir = args.logs_dir or (pipe_root / "artifacts/logs")
    rules_path = args.rules or (pipe_root / "outcome_rules.yaml")
    matrix_path = args.matrix or (pipe_root / "config/scenario_matrix.yaml")

    rules = O.load_rules(rules_path)
    matrix = O.load_matrix(matrix_path)
    framework_map = FE.load_framework_map(args.framework_map)

    raw_entries = [json.loads(l) for l in args.manifest.read_text().splitlines() if l.strip()]
    if args.round is not None:
        raw_entries = [e for e in raw_entries if e.get("round") == args.round]
    entries = FI.prepare_entries(raw_entries)
    attack_entries = [e for e in entries if e["entry_type"] == "attack"]
    print(f"[manifest] {len(entries)} entries loaded "
          f"({len(attack_entries)} attack, {len(entries) - len(attack_entries)} benign)")

    all_sessions = discover_sessions(args.pcap_dir)
    if args.sessions:
        wanted = [s.strip() for s in args.sessions.split(",") if s.strip()]
    else:
        wanted = sorted(all_sessions.keys())
    print(f"[pcap] processing {len(wanted)} capture session(s)")

    # campaign fallback for unlabeled flows (spec §1: "campaign_id from the
    # matched entry, or of the capture if unlabeled"). One manifest -> one
    # campaign_id in every entry we loaded; use it as the capture's campaign.
    campaign_ids = {e["campaign_id"] for e in entries if e.get("campaign_id")}
    capture_campaign = next(iter(campaign_ids)) if len(campaign_ids) == 1 else None

    rows: list[dict] = []
    for session in wanted:
        segs = all_sessions.get(session)
        if not segs:
            print(f"  ! session {session!r} not found under {args.pcap_dir}", file=sys.stderr)
            continue
        packets = []
        for seg in sorted(segs):
            packets.extend(FI.read_pcap_fields(seg))
        flows = FI.cut_flows(packets, capture_session=session)
        for f in flows:
            row = FI.assemble_row(f, entries, rules, matrix, logs_dir,
                                   campaign_id=capture_campaign)
            # additive framework enrichment: joins framework_map.yaml on the
            # scenario id in manifest_entry_id, adds 7 NEW columns, leaves
            # attack_taxonomy / attempt_outcome untouched (D9).
            FE.enrich_row(row, framework_map)
            rows.append(row)
        print(f"  session {session}: {len(segs)} segment(s), {len(packets)} packets, "
              f"{len(flows)} flows", flush=True)

    # ── write Parquet ────────────────────────────────────────────────────────
    try:
        import pyarrow as pa
        import pyarrow.parquet as pq
        table = pa.Table.from_pylist(rows)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        pq.write_table(table, args.out)
        print(f"[write] {len(rows)} rows -> {args.out}")
    except ImportError:
        out_jsonl = args.out.with_suffix(".jsonl")
        with out_jsonl.open("w") as f:
            for r in rows:
                f.write(json.dumps(r) + "\n")
        print(f"[write] pyarrow unavailable; {len(rows)} rows -> {out_jsonl}")

    # ── A1 / A2 validation (spec §6) ─────────────────────────────────────────
    a1 = FI.validate_A1(rows, attack_entries)
    a2 = FI.validate_A2(rows, entries)
    print()
    print(f"A1 (every attack entry has >=1 matched flow): "
          f"{'PASS' if a1['passed'] else 'FAIL'} "
          f"({a1['entries_with_flow']}/{a1['total_attack_entries']} attack entries matched)")
    if not a1["passed"]:
        print(f"   missing: {a1['missing_entry_ids'][:10]}"
              f"{' ...' if len(a1['missing_entry_ids']) > 10 else ''}")
    print(f"A2 (first attacker->victim lag < {a2['max_lag_sec']}s): "
          f"{'PASS' if a2['passed'] else 'FAIL'} "
          f"({a2['checked'] - len(a2['violations'])}/{a2['checked']} entries within bound)")
    if not a2["passed"]:
        print(f"   violations: {a2['violations'][:10]}")

    tax_counts = Counter(r["attack_taxonomy"] for r in rows)
    print()
    print("flow counts by attack_taxonomy:")
    for tax, n in sorted(tax_counts.items(), key=lambda kv: -kv[1]):
        print(f"  {tax:18s} {n}")
    print(f"  {'TOTAL':18s} {len(rows)}")


if __name__ == "__main__":
    main()
