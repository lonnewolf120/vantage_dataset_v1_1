#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["jsonschema>=4.20"]
# ///
"""Build manifest_c1r_benign.jsonl — positive benign traffic from attacker-DISJOINT sources.

Realistic browsing (varied legit paths + benign logins) generated from benign-src-90/91
(203.0.113.90/91) against victims .141/.142. These two sources were NEVER used as attackers
(the attacker pool is .61-66 VMs + .68/.69 attacker containers + .143 botnet origin), so source
address does not trivially separate benign from attack. entry_type=benign, attack_taxonomy=benign.
Run: uv run pipeline_code/scripts/build_benign_manifest.py
"""
from __future__ import annotations
import json, copy, hashlib, datetime, pathlib, sys

BASE = pathlib.Path(__file__).resolve().parents[1]
REPO = BASE.parent
MAN = BASE / "artifacts" / "manifests"
TMPL_FILE = MAN / "manifest_c1r_exploit_s17s33.jsonl"
SCHEMA = REPO / "advisor" / "manifest.schema.json"
OUT = MAN / "manifest_c1r_benign.jsonl"
SIDE = MAN / "manifest_c1r_benign.sidecar.jsonl"
NOW = datetime.datetime.now(datetime.timezone.utc).isoformat()
SOURCES = ["203.0.113.90", "203.0.113.91"]   # benign-src containers, disjoint from every attacker

def iso(ep: float) -> str:
    return datetime.datetime.fromtimestamp(ep, datetime.timezone.utc).isoformat()

BEN = [
    dict(victim="192.0.2.141", vtag="141", start=1792847554.789576, end=1792847769.370206,
         pkts=55458, reqs=3109),
    dict(victim="192.0.2.142", vtag="142", start=1792847556.099764, end=1792847766.161407,
         pkts=71474, reqs=3323),
]

tmpl = json.loads(TMPL_FILE.read_text().splitlines()[0])
entries, sidecars = [], []
for d in BEN:
    e = copy.deepcopy(tmpl)
    e["entry_id"] = f"c1r:BEN:r1:{d['vtag']}:0001"
    e["entry_type"] = "benign"
    e["campaign_id"] = "c1r"
    e["scenario_id"] = "BEN"
    e["round"] = 1
    e["start_utc"] = iso(d["start"])
    e["end_utc"] = iso(d["end"])
    e["victim_ips"] = [d["victim"]]
    e["source_ips"] = list(SOURCES)
    e["attacker_ip"] = SOURCES[0]            # nominal; benign "source", not an attacker
    e["tool_name"] = "curl"
    e["raw_label"] = "Benign"
    e["attack_taxonomy"] = "benign"
    e["label_confidence"] = 0.99
    e["exit_code"] = 0
    e["attempt_outcome"] = "success"         # benign traffic generated + served successfully
    e["notes"] = (f"positive benign browsing to {d['victim']} from DISJOINT sources {SOURCES} "
                  f"(never used as attackers): {d['pkts']} pkts captured, {d['reqs']} HTTP req/resp pairs; "
                  f"varied legit paths (/login.php, /setup.php, /instructions.php, /security.php, /about.php, "
                  f"/favicon.ico, /) + occasional valid logins. Fully bidirectional; 0 kernel drops. "
                  f"No attacker-source IP present in this capture (verified).")
    e["operator_type"] = "human_script"
    e["operator_id"] = "build_benign_manifest.py@RangeControl-2 (benign-src-90/91 docker exec)"
    e["technique_id"] = []                   # benign: no MITRE technique
    e["tactic_id"] = []
    e["tool_config"] = {"profile": "c1r-benign",
                        "args": ["curl", "realistic browsing loop (DVWA :8081 + bWAPP :8082, varied legit paths)"]}
    e["os_profile"] = {"base_image": "cyberrange-attacker:v4", "os": "benign-src container (non-attacker role)"}
    e["capture_topology"] = "container"
    e["source_profile_id"] = "container:benign-src-90-91"
    e["outcome_derivation"] = {"derived_from": "notes", "rule_id": "c1r-benign-generated-v1", "derived_utc": NOW}
    e["label_provenance"] = "regenerated"
    e["expected_capture_session"] = "c1r-benign"
    prov = {"written_by_host": "RangeControl-2", "written_utc": NOW,
            "entry_sha256": "", "offhost_replicated": False, "offhost_uri": None}
    e["provenance"] = prov
    blanked = copy.deepcopy(e); blanked["provenance"]["entry_sha256"] = ""
    prov["entry_sha256"] = hashlib.sha256(json.dumps(blanked, sort_keys=True).encode()).hexdigest()
    entries.append(e)
    sidecars.append({"entry_id": e["entry_id"], "victim": d["victim"], "sources": SOURCES,
                     "captured_pkts": d["pkts"], "http_req_resp_pairs": d["reqs"],
                     "source_disjoint_from_attackers": True,
                     "attacker_pool": "203.0.113.61-66 + .68/.69 containers + 192.0.2.143 botnet origin",
                     "note": "positive benign; source address does NOT separate benign from attack (by design)"})

OUT.write_text("".join(json.dumps(e) + "\n" for e in entries))
SIDE.write_text("".join(json.dumps(s) + "\n" for s in sidecars))

try:
    import jsonschema
    schema = json.loads(SCHEMA.read_text())
    ok = True
    for e in entries:
        try:
            jsonschema.validate(e, schema); print(f"VALID   {e['entry_id']}")
        except jsonschema.ValidationError as ex:
            ok = False; print(f"INVALID {e['entry_id']}: {ex.message}")
    print(f"\n{'ALL VALID' if ok else 'VALIDATION ERRORS'} — wrote {OUT.name} ({len(entries)}) + {SIDE.name}")
    sys.exit(0 if ok else 1)
except ImportError:
    print("jsonschema not available; wrote files without validation")
