#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["jsonschema>=4.20"]
# ///
"""Build manifest_c1r_botnet.jsonl for the botnet class: compromised-host-as-attacker.

Three scenarios, all sourced from an infiltrated internal host (192.0.2.143 / blue03-vulnweb):
  S35 Botnet-C2Beacon  -> external C2 203.0.113.63:8090 (TA0011 Command & Control)
  S36 Botnet-Exfil     -> external C2 203.0.113.63:8090 (TA0010 Exfiltration)
  SLAT Botnet-Lateral  -> east-west to peers .144/.145 (TA0008 Lateral Movement)

victim_ips holds the far-end of the attack flows (the join key for the labeler): the external C2 for
S35/S36, the peer victims for SLAT. source_ips is the compromised origin host. attempt_outcome=success:
C2/exfil beacons were answered HTTP 200 and confirmed on BOTH the victim pcap and the C2-side beacon log
(dual confirmation, D1/D2); lateral recon+web-attack landed with real responses.
Run: uv run pipeline_code/scripts/build_botnet_manifest.py
"""
from __future__ import annotations
import json, copy, hashlib, datetime, pathlib, sys

BASE = pathlib.Path(__file__).resolve().parents[1]
REPO = BASE.parent
MAN = BASE / "artifacts" / "manifests"
TMPL_FILE = MAN / "manifest_c1r_exploit_s17s33.jsonl"
SCHEMA = REPO / "advisor" / "manifest.schema.json"
OUT = MAN / "manifest_c1r_botnet.jsonl"
SIDE = MAN / "manifest_c1r_botnet.sidecar.jsonl"
NOW = datetime.datetime.now(datetime.timezone.utc).isoformat()
ORIGIN = "192.0.2.143"   # infiltrated internal host (bot node)
C2 = "203.0.113.63"        # external C2 / exfil listener (:8090)

def iso(ep: float) -> str:
    return datetime.datetime.fromtimestamp(ep, datetime.timezone.utc).isoformat()

BOT = [
    dict(scn="S35", sess="c1r-botnet-c2-s35", raw="Botnet-C2Beacon", tool="curl",
         far=[C2], start=1792832459.052084, end=1792832507.442270,
         tech=["T1071.001", "T1090"], tac=["TA0011"],
         args="HTTP GET/POST beacon loop -> 203.0.113.63:8090 (utm_source b64, /api/ping JSON, /cdn-cgi/trace Host-fronting, /tasks)",
         confirm="37 beacon requests, 37 HTTP 200 responses (victim pcap); 38 beacons logged C2-side",
         note="periodic HTTP C2 check-in from compromised host to external listener; server responded (successful C2)"),
    dict(scn="S36", sess="c1r-botnet-exfil-s36", raw="Botnet-Exfil", tool="curl",
         far=[C2], start=1792832554.304375, end=1792832594.844385,
         tech=["T1041", "T1048"], tac=["TA0010"],
         args="staged exfil -> 203.0.113.63:8090 (15x POST /submit creds, 8x POST /upload chunked, 25x GET slow-tunnel)",
         confirm="48 exfil requests, 48 HTTP 200 responses (victim pcap); 48 logged C2-side",
         note="three-stage data exfiltration from compromised host to external C2; all stages acknowledged (successful exfil)"),
    dict(scn="SLAT", sess="c1r-botnet-lateral", raw="Botnet-Lateral", tool="nmap+curl",
         far=["192.0.2.144", "192.0.2.145"], start=1792436334.133260, end=1792436355.873339,
         tech=["T1021", "T1046", "T1190"], tac=["TA0008"],
         args="east-west from bot node .143: 17-port SYN scan + authenticated DVWA/bWAPP SQLi + dir-bust on peers .144/.145",
         confirm="per-peer: 15 HTTP requests with 15 responses; SYN to 17 distinct ports (see c1r-botnet-lateral/RUN_NOTES.md)",
         note="compromised-host-as-attacker spreading east-west to internal peers (lateral movement); real round-trips, WAF did not block"),
]

tmpl = json.loads(TMPL_FILE.read_text().splitlines()[0])
entries, sidecars = [], []
for d in BOT:
    e = copy.deepcopy(tmpl)
    vtag = "144-145" if d["scn"] == "SLAT" else "263"
    e["entry_id"] = f"c1r:{d['scn']}:r1:{vtag}:0001"
    e["entry_type"] = "attack"
    e["campaign_id"] = "c1r"
    e["scenario_id"] = d["scn"]
    e["round"] = 1
    e["start_utc"] = iso(d["start"])
    e["end_utc"] = iso(d["end"])
    e["victim_ips"] = d["far"]          # far-end of the attack flows (labeler join key)
    e["source_ips"] = [ORIGIN]
    e["attacker_ip"] = ORIGIN
    e["tool_name"] = d["tool"]
    e["raw_label"] = d["raw"]
    e["attack_taxonomy"] = "botnet"
    e["label_confidence"] = 0.98
    e["exit_code"] = 0
    e["attempt_outcome"] = "success"
    e["notes"] = (f"compromised origin {ORIGIN}; {d['note']}. CONFIRMED: {d['confirm']}. "
                  f"attempt_outcome=success per dual-side confirmation (victim pcap + C2 log / peer responses), D1/D2.")
    e["operator_type"] = "human_script"
    e["operator_id"] = "build_botnet_manifest.py@RangeControl-2 (bot-node traffic fired manually from .143)"
    e["technique_id"] = d["tech"]
    e["tactic_id"] = d["tac"]
    e["tool_config"] = {"profile": d["sess"], "args": [d["tool"], d["args"]]}
    e["os_profile"] = {"base_image": "blue-vulnweb", "os": "linux (192.0.2.143 compromised)"}
    e["capture_topology"] = "bare_metal"
    e["source_profile_id"] = "host:compromised-blue03-143"
    e["outcome_derivation"] = {"derived_from": "notes", "rule_id": "c1r-botnet-dualconfirm-v1", "derived_utc": NOW}
    e["label_provenance"] = "regenerated"
    e["expected_capture_session"] = d["sess"]
    prov = {"written_by_host": "RangeControl-2", "written_utc": NOW,
            "entry_sha256": "", "offhost_replicated": False, "offhost_uri": None}
    e["provenance"] = prov
    blanked = copy.deepcopy(e); blanked["provenance"]["entry_sha256"] = ""
    prov["entry_sha256"] = hashlib.sha256(json.dumps(blanked, sort_keys=True).encode()).hexdigest()
    entries.append(e)
    sidecars.append({"entry_id": e["entry_id"], "scenario_id": d["scn"], "raw_label": d["raw"],
                     "compromised_origin": ORIGIN, "far_end": d["far"],
                     "c2_role": (C2 + ":8090 external C2/exfil listener (attacker-controlled, not a victim)")
                                 if d["scn"] != "SLAT" else "internal peers (east-west targets)",
                     "confirmation": d["confirm"], "dual_side_confirmed": True})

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
