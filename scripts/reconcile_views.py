#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["pyyaml"]
# ///
"""Reconcile flow_index vs NetFlow vs Zeek views of one pcap -> short markdown report.

Usage: uv run scripts/reconcile_views.py <pcap> [-o report.md]
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import flow_index as FI  # noqa: E402
import extract_netflow as NF  # noqa: E402
import extract_zeek as ZK  # noqa: E402

COLUMNS = ["view", "status", "records", "unique_5tuples", "overlap_with_flow_index",
           "only_in_view", "only_in_flow_index"]


def _row(view, status, recs, keys, fi_keys):
    if keys is None:
        return {"view": view, "status": status, "records": None, "unique_5tuples": None,
                "overlap_with_flow_index": None, "only_in_view": None, "only_in_flow_index": None}
    return {"view": view, "status": status, "records": recs, "unique_5tuples": len(keys),
            "overlap_with_flow_index": len(keys & fi_keys),
            "only_in_view": len(keys - fi_keys), "only_in_flow_index": len(fi_keys - keys)}


def reconcile(pcap: "str | Path") -> list[dict]:
    pcap = Path(pcap)
    flows = FI.cut_flows(FI.read_pcap_fields(pcap), FI.capture_session_of(pcap))
    fi_keys = {FI.canon_5tuple(f["src_ip"], f["sport"], f["dst_ip"], f["dport"], f["proto"]) for f in flows}
    nf = NF.extract_netflow(pcap)
    zk = ZK.extract_zeek(pcap)
    zkeys = {r["canon_5tuple"] for r in zk["records"]} if zk["status"] == "ok" else None
    return [
        _row("flow_index", "ok", len(flows), fi_keys, fi_keys),
        _row("netflow", "ok", len(nf), {r["canon_5tuple"] for r in nf}, fi_keys),
        _row("zeek", zk["status"] if zk["status"] != "unavailable" else "zeek unavailable",
             len(zk["records"]), zkeys, fi_keys),
    ]


def write_report(rows: list[dict], pcap: "str | Path", out: "str | Path") -> None:
    lines = [f"# View reconciliation: `{Path(pcap).name}`", "",
             "| " + " | ".join(COLUMNS) + " |", "|" + "---|" * len(COLUMNS)]
    for r in rows:
        lines.append("| " + " | ".join("n/a" if r[c] is None else str(r[c]) for c in COLUMNS) + " |")
    lines += ["", "Keys are canonical 5-tuples (sorted endpoints + protocol). "
              "Record counts may differ from unique keys when a 5-tuple is split by timeouts."]
    Path(out).write_text("\n".join(lines) + "\n")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("-o", "--out", default=None)
    a = ap.parse_args()
    rows = reconcile(a.pcap)
    out = a.out or str(Path(a.pcap).with_suffix(".reconcile.md"))
    write_report(rows, a.pcap, out)
    for r in rows:
        print(r)
    print("wrote", out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
