#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["pyyaml"]
# ///
"""Build the class × outcome × failure-mode × fidelity audit over a C2 manifest.

Usage: uv run scripts/17_outcome_audit.py
Emits: audit/outcome_audit.csv (per-entry) + audit/outcome_matrix.md (aggregates)
Provenance: every number is `measured` from the 221 stdout logs via lib/outcome.py.
"""
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]           # pipeline_code/
ROOT = BASE.parent                                   # cyber_range_nids/
sys.path.insert(0, str(BASE / "lib"))
import outcome as O  # noqa: E402

MANIFEST = BASE / "artifacts/manifests/manifest_Cmultisource_20260928_144529.jsonl"
LOGS = BASE / "artifacts/logs"
RULES = BASE / "outcome_rules.yaml"
MATRIX = BASE / "config/scenario_matrix.yaml"
OUT = ROOT / "audit"


def main():
    rules = O.load_rules(RULES)
    matrix = O.load_matrix(MATRIX)
    rows = O.audit(MANIFEST, LOGS, rules, matrix)
    OUT.mkdir(exist_ok=True)

    # per-entry CSV
    with (OUT / "outcome_audit.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["scenario_id", "round", "attacker_ip", "tool_name", "declared_class",
                    "technique_class", "fidelity_match", "attempt_outcome", "failure_mode",
                    "objective_confirmed", "derived_from", "per_victim_outcome",
                    "delivered_victims", "evidence"])
        for r in rows:
            w.writerow([r["scenario_id"], r["round"], r["attacker_ip"], r["tool_name"],
                        r["declared_class"], r["technique_class"], r["fidelity_match"],
                        r["attempt_outcome"], r["failure_mode"], r["objective_confirmed"],
                        r["derived_from"], json.dumps(r["per_victim_outcome"]),
                        json.dumps(r["delivered_victims"]), r["evidence"]])

    # aggregates
    by_class_outcome = defaultdict(Counter)
    by_class_fail = defaultdict(Counter)
    fidelity_fail = Counter()
    per_scenario = defaultdict(lambda: {"n": 0, "rounds": set(), "outcome": Counter(),
                                        "class": None, "tool": None, "technique": None,
                                        "fid": True, "delivered_entries": 0,
                                        "confirmed": 0, "exit_only": 0, "delivered_rounds": set()})
    for r in rows:
        by_class_outcome[r["declared_class"]][r["attempt_outcome"]] += 1
        if r["attempt_outcome"] != "success" and r["failure_mode"]:
            by_class_fail[r["declared_class"]][r["failure_mode"]] += 1
        if not r["fidelity_match"]:
            fidelity_fail[r["scenario_id"]] += 1
        s = per_scenario[r["scenario_id"]]
        s["n"] += 1
        s["rounds"].add(r["round"])
        s["outcome"][r["attempt_outcome"]] += 1
        s["class"] = r["declared_class"]
        s["tool"] = r["tool_name"]
        s["technique"] = r["technique_class"]
        s["fid"] = r["fidelity_match"]
        if r["delivered_victims"]:                       # item A: per-victim traffic
            s["delivered_entries"] += 1
            s["delivered_rounds"].add(r["round"])
        if r["objective_confirmed"]:
            s["confirmed"] += 1
        if r["derived_from"] == "exit_code":             # item 2: hping3 no-log
            s["exit_only"] += 1

    th = rules["ship_threshold"]
    lines = ["# C2 outcome audit — class × outcome × failure-mode × fidelity",
             "", f"rule_id: `{rules['rule_id']}`  ·  entries: {len(rows)}  ·  provenance: measured",
             "", "## Class × outcome", "", "| class | success | partial | fail | n |", "|---|--:|--:|--:|--:|"]
    for c in sorted(by_class_outcome):
        o = by_class_outcome[c]
        lines.append(f"| {c} | {o['success']} | {o['partial']} | {o['fail']} | {sum(o.values())} |")

    lines += ["", "## Non-success failure-mode (per class)", "",
              "| class | target_declined | command_bug | service_down | misconfigured | unconfirmed |",
              "|---|--:|--:|--:|--:|--:|"]
    for c in sorted(by_class_fail):
        fm = by_class_fail[c]
        lines.append(f"| {c} | {fm['target_declined']} | {fm['command_bug']} | "
                     f"{fm['service_down']} | {fm['misconfigured']} | {fm['unconfirmed']} |")

    lines += ["", "## Per-scenario ship verdict (two bars — item C)",
              "- **ship_as_traffic**: real attack traffic on the wire for the T1/T3/control subset "
              f"(≥{th['min_delivered_entries']} entries with ≥1 delivered victim, over ≥{th['min_rounds']} rounds, fidelity ok). "
              "`PEND_A1` = hping3/flood whose only evidence is the hardcoded exit_code (no S-log) — "
              "unverified until A1 confirms flood-scale flow counts (item 2).",
              "- **objective_confirmed**: a log-verified `success` (creds/injection/leak in the response). "
              "A 2xx/delivery alone is `partial`, never confirmed.",
              "- NOTE: entry-count is a provisional proxy; the release bar is **delivered flows per class per split** "
              "once the flow index exists (C1-load-bearing).", "",
              "| sid | class | tool | technique | fid | succ | part | fail | deliv.entries | rounds | ship_as_traffic | obj_confirmed |",
              "|---|---|---|---|:-:|--:|--:|--:|--:|--:|:-:|:-:|"]
    for sid in sorted(per_scenario):
        s = per_scenario[sid]
        enough = (s["delivered_entries"] >= th["min_delivered_entries"]
                  and len(s["delivered_rounds"]) >= th["min_rounds"] and s["fid"])
        if not s["fid"]:
            traffic = "⚠FID"
        elif s["tool"] == "hping3":              # floods: no S-log, exit_code-only -> A1 must verify
            traffic = "PEND_A1" if len(s["rounds"]) >= th["min_rounds"] else "❌"
        elif enough:
            traffic = "✅"
        else:
            traffic = "❌"
        obj = "✅" if s["confirmed"] >= th["min_delivered_entries"] else ("part" if s["confirmed"] else "—")
        lines.append(f"| {sid} | {s['class']} | {s['tool']} | {s['technique']} | "
                     f"{'ok' if s['fid'] else 'MISMATCH'} | {s['outcome']['success']} | "
                     f"{s['outcome']['partial']} | {s['outcome']['fail']} | {s['delivered_entries']} | "
                     f"{len(s['rounds'])} | {traffic} | {obj} |")

    if fidelity_fail:
        lines += ["", "## Fidelity violations (A8 — technique ≠ declared class)", ""]
        for sid, n in sorted(fidelity_fail.items()):
            f = O.fidelity(sid, matrix)
            lines.append(f"- **{sid}** ({n} entries): {f['reason']}")

    (OUT / "outcome_matrix.md").write_text("\n".join(lines) + "\n")
    print(f"wrote {OUT/'outcome_audit.csv'} ({len(rows)} rows) and {OUT/'outcome_matrix.md'}")
    print("\n".join(lines[:40]))


if __name__ == "__main__":
    main()
