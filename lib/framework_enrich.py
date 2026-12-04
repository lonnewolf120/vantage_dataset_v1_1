# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "pyyaml",
# ]
# ///
"""VANTAGE-NIDS framework enrichment layer (additive).

Stamps each flow-index row with cybersecurity-framework identifiers by joining
`pipeline_code/config/framework_map.yaml` on the scenario id.

This module is **purely additive** and does NOT reimplement, modify, rename, or
fold into the existing `attack_taxonomy` / `attempt_outcome` columns -- those two
axes are kept rigidly orthogonal (advisor/SETTLED_DECISIONS.md D9). It only adds
seven NEW columns:

    kill_chain_phase   list<string>        (from YAML `kill_chain_phases`)
    mitre_tactics      list<struct id,name>
    mitre_techniques   list<struct id,name>
    owasp_2021         string | null
    cwe                list<string>
    capec              list<string>
    protocol_layer     string | null

Join key: a flow-index row carries `manifest_entry_id` of the form
    {campaign_id}:{scenario_id}:r{round}:{source_tag}:{seq:04d}
(flow-index.spec.md §3.1). The scenario id is the 2nd colon-delimited field
(e.g. `S05`). Enrichment is applied ONLY to rows with `label_source == "attack"`:
benign entries carry an arbitrary scenario_id string (manifest.schema.json) and
must never receive attack framework IDs; `label_source == "none"` rows have no
scenario id at all. Both non-attack cases get empty/null framework fields.

D6 nuance (S08): framework_map.yaml deliberately maps S08 to `reconnaissance`
(ATT&CK T1595.002) even though its filed taxonomy is `web_attack`. This layer
stamps whatever the map says for the scenario id verbatim -- it does NOT
reconcile against, or overwrite, the flow's `attack_taxonomy`. It is a pure
join by id.

Usage as a library:
    import framework_enrich as FE
    FE.enrich_row(row)                     # mutates row in place, returns it
    cols = FE.framework_columns("S05")     # just the 7-column dict

Usage as a CLI (per project uv/PEP723 convention):
    uv run pipeline_code/lib/framework_enrich.py S05
    uv run pipeline_code/lib/framework_enrich.py Cmultisource_...:S08:r1:68:0001
"""
from __future__ import annotations

import copy
from pathlib import Path

import yaml

# ── the seven additive columns (the ONLY keys this layer ever writes) ─────────
FRAMEWORK_COLUMNS = (
    "kill_chain_phase",
    "mitre_tactics",
    "mitre_techniques",
    "owasp_2021",
    "cwe",
    "capec",
    "protocol_layer",
)

# YAML field name -> output column name. The YAML uses the plural
# `kill_chain_phases`; the output column is the singular `kill_chain_phase`
# (it still holds a LIST -- e.g. S11 and S17 occupy two kill-chain phases).
_LIST_FIELDS = {
    "kill_chain_phases": "kill_chain_phase",
    "mitre_tactics": "mitre_tactics",
    "mitre_techniques": "mitre_techniques",
    "cwe": "cwe",
    "capec": "capec",
}
_STR_FIELDS = {
    "owasp_2021": "owasp_2021",
    "protocol_layer": "protocol_layer",
}

_DEFAULT_PATH = Path(__file__).resolve().parents[1] / "config" / "framework_map.yaml"

_MAP_CACHE: dict[str, dict] = {}


# ── loading (cached by resolved path, mirrors outcome.load_matrix style) ──────
def load_framework_map(path: "str | Path | None" = None) -> dict:
    """Parse framework_map.yaml once per resolved path and cache it. Returns the
    full parsed document (schema_version, source_files, scenarios, class_rollup)."""
    p = Path(path) if path else _DEFAULT_PATH
    key = str(p.resolve())
    if key not in _MAP_CACHE:
        _MAP_CACHE[key] = yaml.safe_load(p.read_text())
    return _MAP_CACHE[key]


# ── join-key extraction ───────────────────────────────────────────────────────
def scenario_id_from_entry_id(entry_id: "str | None") -> "str | None":
    """Scenario id = 2nd colon-delimited field of entry_id
    (`{campaign_id}:{scenario_id}:r{round}:{source_tag}:{seq}`). Returns None for
    a missing or malformed entry_id."""
    if not entry_id:
        return None
    parts = str(entry_id).split(":")
    if len(parts) >= 2 and parts[1]:
        return parts[1]
    return None


# ── the empty (no-scenario) column set ────────────────────────────────────────
def _empty_columns() -> dict:
    return {
        "kill_chain_phase": [],
        "mitre_tactics": [],
        "mitre_techniques": [],
        "owasp_2021": None,
        "cwe": [],
        "capec": [],
        "protocol_layer": None,
    }


# ── scenario -> framework columns ──────────────────────────────────────────────
def framework_columns(scenario_id: "str | None", framework_map: "dict | None" = None) -> dict:
    """Return exactly the seven framework columns for a scenario id.

    - falsy scenario_id, or a scenario id absent from the map -> empty/null
      columns (list fields `[]`, string fields `None`). (No YAML read is needed
      for the falsy case, so the no-scenario path is independent of the file.)
    - otherwise the mapped values, DEEP-COPIED so cached YAML objects are never
      shared across rows (a downstream mutation can't corrupt the cache).

    Only the seven whitelisted keys are ever returned; the scenario entry's
    `label`, `taxonomy` and `rationale` fields are deliberately NOT propagated
    (that `taxonomy` is the filed label and would contradict the D6 correction
    and the D9 orthogonality of `attack_taxonomy`)."""
    cols = _empty_columns()
    if not scenario_id:
        return cols

    doc = framework_map if framework_map is not None else load_framework_map()
    scenarios = (doc or {}).get("scenarios") or {}
    entry = scenarios.get(scenario_id)
    if not entry:
        return cols

    for yaml_key, col in _LIST_FIELDS.items():
        val = entry.get(yaml_key)
        cols[col] = copy.deepcopy(val) if val else []
    for yaml_key, col in _STR_FIELDS.items():
        val = entry.get(yaml_key)
        cols[col] = val if val else None
    return cols


# ── row enrichment (additive, in place) ────────────────────────────────────────
def enrich_row(row: dict, framework_map: "dict | None" = None) -> dict:
    """Add the seven framework columns to a flow-index row, in place, and return
    it. Enrichment applies only to `label_source == "attack"` rows; every other
    row (benign or none) gets empty/null framework columns so the output schema
    stays uniform. Never touches `attack_taxonomy` or `attempt_outcome`."""
    scenario_id = None
    if row.get("label_source") == "attack":
        scenario_id = scenario_id_from_entry_id(row.get("manifest_entry_id"))
    row.update(framework_columns(scenario_id, framework_map))
    return row


# ── CLI ────────────────────────────────────────────────────────────────────────
def _main(argv: "list[str] | None" = None) -> int:
    import argparse
    import json

    ap = argparse.ArgumentParser(description="Print framework columns for a scenario id or entry_id.")
    ap.add_argument("scenario_or_entry_id",
                    help="a scenario id (e.g. S05) or a full entry_id (campaign:S05:r1:68:0001)")
    ap.add_argument("--map", default=None, type=Path, help="override framework_map.yaml path")
    args = ap.parse_args(argv)

    token = args.scenario_or_entry_id
    sid = token if (":" not in token) else scenario_id_from_entry_id(token)
    doc = load_framework_map(args.map)
    print(json.dumps({"scenario_id": sid, **framework_columns(sid, doc)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
