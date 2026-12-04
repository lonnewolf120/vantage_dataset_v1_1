#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["jsonschema>=4.20"]
# ///
"""Build manifest_c1r_ddos.jsonl for the 6-source multi-source ddos floods (S20/S21/S29 on .142).

Deep-copies a known schema-valid template entry and overrides the ddos-specific fields, so the
result validates against advisor/manifest.schema.json. Flood-scale stats go in a sidecar
(the schema forbids extra fields). Run: uv run pipeline_code/scripts/build_ddos_manifest.py
"""
from __future__ import annotations
import json, copy, hashlib, datetime, pathlib, sys

BASE = pathlib.Path(__file__).resolve().parents[1]              # pipeline_code/
REPO = BASE.parent
MAN = BASE / "artifacts" / "manifests"
TMPL_FILE = MAN / "manifest_c1r_exploit_s17s33.jsonl"
SCHEMA = REPO / "advisor" / "manifest.schema.json"
OUT = MAN / "manifest_c1r_ddos.jsonl"
SIDE = MAN / "manifest_c1r_ddos.sidecar.jsonl"
NOW = datetime.datetime.now(datetime.timezone.utc).isoformat()

def iso(ep: float) -> str:
    return datetime.datetime.fromtimestamp(ep, datetime.timezone.utc).isoformat()

tmpl = json.loads(TMPL_FILE.read_text().splitlines()[0])

# per-scenario ddos facts. Windows are the RAW pcap first/last-packet epochs (capinfos -aeS),
# converted to UTC here. (A prior version hardcoded ISO strings transcribed from capinfos' LOCAL
# GMT+6 display but mislabeled +00:00 -> windows were 6h ahead and matched no flow; fixed 2026-10-24.)
DDOS = [
    dict(scn="S20", sess="c1r-ddos-ms-s20", raw="DDoS-HTTP", args="-S --flood -p 8082",
         start=iso(1792692107.612739), end=iso(1792692116.190029),
         tech=["T1499.001", "T1498.001"], captured=5237291, drops=1199,
         distinct_src="6 real (.61-.66)", bidir="victim SYN-ACK/RST out present"),
    dict(scn="S21", sess="c1r-ddos-ms-s21", raw="DDoS-SYN", args="-S --flood -p 8081 --rand-source",
         start=iso(1792692117.197302), end=iso(1792692126.008506),
         tech=["T1499.001", "T1498.001"], captured=3551580, drops=0,
         distinct_src="~281k spoofed (--rand-source) + 6 real launchers", bidir="victim SYN-ACK out to spoofed dsts"),
    dict(scn="S29", sess="c1r-ddos-ms-s29", raw="DDoS-ICMP", args="--icmp --flood",
         start=iso(1792691997.818080), end=iso(1792692006.699978),
         tech=["T1498.001"], captured=9784355, drops=3255168,
         distinct_src="6 real (.61-.66)", bidir="echo-request in ~= echo-reply out"),
]
SOURCES = [f"203.0.113.{o}" for o in range(61, 67)]

entries, sidecars = [], []
for d in DDOS:
    e = copy.deepcopy(tmpl)
    e["entry_id"] = f"c1r:{d['scn']}:r1:142:0001"
    e["entry_type"] = "attack"
    e["campaign_id"] = "c1r"
    e["scenario_id"] = d["scn"]
    if d["scn"] == "S21":                      # --rand-source spoofs the src addr on the wire
        e["spoofed_sources"] = True            # labeler matches on victim+time only for this entry (v1.2.0)
        e["manifest_schema_version"] = "1.2.0"
    e["round"] = 1
    e["start_utc"] = d["start"]
    e["end_utc"] = d["end"]
    e["victim_ips"] = ["192.0.2.142"]
    e["source_ips"] = list(SOURCES)
    e["attacker_ip"] = "203.0.113.61"
    e["tool_name"] = "hping3"
    e["raw_label"] = d["raw"]
    e["attack_taxonomy"] = "ddos"
    e["label_confidence"] = 0.98
    e["exit_code"] = 124                      # timeout -s INT = ran to completion (D4)
    e["attempt_outcome"] = "partial"          # flood-scale delivered; DoS service-impact not formally measured
    e["notes"] = (f"6-source distributed flood ({', '.join(SOURCES)}); flood-scale DELIVERED "
                  f"(A1 met): {d['captured']} pkts captured, {d['drops']} kernel-dropped; "
                  f"{d['distinct_src']}; bidirectional ({d['bidir']}). attempt_outcome=partial: "
                  f"flood-scale confirmed, service-unavailability not separately probed (D4/D1).")
    e["operator_type"] = "human_script"
    e["operator_id"] = "build_ddos_manifest.py@RangeControl-2 (floods fired manually, 6x hping3)"
    e["technique_id"] = d["tech"]
    e["tactic_id"] = ["TA0040"]
    e["tool_config"] = {"profile": d["sess"], "args": ["hping3", *d["args"].split(), "192.0.2.142"]}
    e["os_profile"] = {"base_image": "red-team-vm", "os": "linux (203.0.113.61-66)"}
    e["capture_topology"] = "bare_metal"      # Red-VM sources (full-OS hosts), victim-side tcpdump on .142 ens160
    e["source_profile_id"] = "vm:red-team-pool-61-66"
    e["outcome_derivation"] = {"derived_from": "notes", "rule_id": "c1r-ddos-floodscale-v1", "derived_utc": NOW}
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
                     "distinct_source_summary": d["distinct_src"], "bidirectional": d["bidir"],
                     "a1_floodscale": True, "ship_as_traffic": True, "objective_confirmed": False,
                     "victim_coverage_note": "ddos on .142 only; L3/L4 floods are host-independent so "
                                             "source variety (6 real + spoofed) carries the signal, not target variety"})

OUT.write_text("".join(json.dumps(e) + "\n" for e in entries))
SIDE.write_text("".join(json.dumps(s) + "\n" for s in sidecars))

# validate
try:
    import jsonschema
    schema = json.loads(SCHEMA.read_text())
    ok = True
    for e in entries:
        try:
            jsonschema.validate(e, schema)
            print(f"VALID   {e['entry_id']}")
        except jsonschema.ValidationError as ex:
            ok = False
            print(f"INVALID {e['entry_id']}: {ex.message}")
    print(f"\n{'ALL VALID' if ok else 'VALIDATION ERRORS'} — wrote {OUT.name} ({len(entries)}) + {SIDE.name}")
    sys.exit(0 if ok else 1)
except ImportError:
    print("jsonschema not available; wrote files without validation")
