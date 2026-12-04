#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["jsonschema>=4.20"]
# ///
"""Build manifest_c1r_dos.jsonl for the single-source DoS floods (S26/S27/S28 on .142).

DoS = single attacker host (.62), single victim (.142) — the taxonomy distinction from ddos is
precisely the source cardinality (one source here vs six for ddos). Deep-copies a known
schema-valid template entry and overrides the dos fields; flood-scale / connection stats go in a
sidecar (the schema forbids extra fields). attempt_outcome=partial: load/flood DELIVERED and the
victim responded, but service-unavailability (takedown) was not separately confirmed (D4/D1).
Run: uv run pipeline_code/scripts/build_dos_manifest.py
"""
from __future__ import annotations
import json, copy, hashlib, datetime, pathlib, sys

BASE = pathlib.Path(__file__).resolve().parents[1]              # pipeline_code/
REPO = BASE.parent
MAN = BASE / "artifacts" / "manifests"
TMPL_FILE = MAN / "manifest_c1r_exploit_s17s33.jsonl"
SCHEMA = REPO / "advisor" / "manifest.schema.json"
OUT = MAN / "manifest_c1r_dos.jsonl"
SIDE = MAN / "manifest_c1r_dos.sidecar.jsonl"
NOW = datetime.datetime.now(datetime.timezone.utc).isoformat()
SOURCE = "203.0.113.62"   # red-02, single attacker host

def iso(ep: float) -> str:
    return datetime.datetime.fromtimestamp(ep, datetime.timezone.utc).isoformat()

# per-scenario dos facts (windows = pcap first/last packet epoch; counts from capinfos/tshark)
DOS = [
    dict(scn="S26", sess="c1r-dos-s26-slowloris", raw="DoS-Slowloris",
         tool="slowhttptest", args="-c 800 -H -i 10 -r 300 -l 45 -x 10 -p 5",
         start=1792829803.873474, end=1792829855.295130, tech=["T1499.002"], exit=0,
         captured=14638, drops=0, held="810 slow-header connections established (810 SYN / 810 SYN-ACK)",
         bidir="victim SYN-ACK + partial HTTP headers out",
         note="low-bandwidth slow-HTTP header exhaustion; connections held open"),
    dict(scn="S27", sess="c1r-dos-s27-udp", raw="DoS-UDP",
         tool="hping3", args="--udp --flood -p 53",
         start=1792829710.047472, end=1792829735.130776, tech=["T1498.001"], exit=124,
         captured=6440626, drops=0, held="6,440,674 UDP datagrams transmitted",
         bidir="victim ICMP port-unreachable replies out",
         note="single-source volumetric UDP flood"),
    dict(scn="S28", sess="c1r-dos-s28-httpflood", raw="DoS-HTTP",
         tool="goldeneye", args="-w 50 -s 150 (http://.142:8082/)",
         start=1792829883.788864, end=1792829919.790381, tech=["T1499.002"], exit=124,
         captured=284110, drops=0, held="9,843 GoldenEye strikes; 25,728 HTTP requests / 25,345 victim responses",
         bidir="victim HTTP 302 responses out (25,345)",
         note="application-layer HTTP GET/POST flood"),
]

tmpl = json.loads(TMPL_FILE.read_text().splitlines()[0])
entries, sidecars = [], []
for d in DOS:
    e = copy.deepcopy(tmpl)
    e["entry_id"] = f"c1r:{d['scn']}:r1:142:0001"
    e["entry_type"] = "attack"
    e["campaign_id"] = "c1r"
    e["scenario_id"] = d["scn"]
    e["round"] = 1
    e["start_utc"] = iso(d["start"])
    e["end_utc"] = iso(d["end"])
    e["victim_ips"] = ["192.0.2.142"]
    e["source_ips"] = [SOURCE]
    e["attacker_ip"] = SOURCE
    e["tool_name"] = d["tool"]
    e["raw_label"] = d["raw"]
    e["attack_taxonomy"] = "dos"
    e["label_confidence"] = 0.98
    e["exit_code"] = d["exit"]
    e["attempt_outcome"] = "partial"
    e["notes"] = (f"single-source DoS from {SOURCE} ({d['note']}); load DELIVERED: "
                  f"{d['captured']} pkts captured, {d['drops']} kernel-dropped; {d['held']}; "
                  f"bidirectional ({d['bidir']}). attempt_outcome=partial: load/flood confirmed and "
                  f"victim responded; service-unavailability (takedown) not separately probed (D4/D1).")
    e["operator_type"] = "human_script"
    e["operator_id"] = "build_dos_manifest.py@RangeControl-2 (single-source DoS fired manually)"
    e["technique_id"] = d["tech"]
    e["tactic_id"] = ["TA0040"]
    e["tool_config"] = {"profile": d["sess"], "args": [d["tool"], *d["args"].split(), "192.0.2.142"]}
    e["os_profile"] = {"base_image": "red-team-vm", "os": "linux (203.0.113.62)"}
    e["capture_topology"] = "bare_metal"
    e["source_profile_id"] = "vm:red-team-62"
    e["outcome_derivation"] = {"derived_from": "notes", "rule_id": "c1r-dos-loaddelivered-v1", "derived_utc": NOW}
    e["label_provenance"] = "regenerated"
    e["expected_capture_session"] = d["sess"]
    prov = {"written_by_host": "RangeControl-2", "written_utc": NOW,
            "entry_sha256": "", "offhost_replicated": False, "offhost_uri": None}
    e["provenance"] = prov
    blanked = copy.deepcopy(e); blanked["provenance"]["entry_sha256"] = ""
    prov["entry_sha256"] = hashlib.sha256(json.dumps(blanked, sort_keys=True).encode()).hexdigest()
    entries.append(e)
    sidecars.append({"entry_id": e["entry_id"], "scenario_id": d["scn"],
                     "captured_pkts": d["captured"], "kernel_dropped": d["drops"],
                     "source_cardinality": 1, "attacker_source": SOURCE,
                     "load_summary": d["held"], "bidirectional": d["bidir"],
                     "load_delivered": True, "ship_as_traffic": True, "objective_confirmed": False,
                     "dos_vs_ddos_note": "single-source DoS (1 source); contrast ddos class = 6 sources"})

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
