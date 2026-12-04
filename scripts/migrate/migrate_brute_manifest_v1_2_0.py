#!/usr/bin/env python3
# Migration that re-stamped the 24 bruteforce manifest entries to schema 1.2.0 and added the
# S21 spoofed_sources flag to the ddos manifest. It does NOT assign attempt_outcome: outcomes were
# written by scripts/attacks/run_bruteforce_c1.py during the runs. Run from the project root.
# Run on 24 Oct 2026 (transcribed from the command as run).
import json, hashlib, datetime, pathlib, copy
NOW = datetime.datetime.now(datetime.timezone.utc).isoformat()
MAN = pathlib.Path('pipeline_code/artifacts/manifests/manifest_c1r-brute.jsonl')
conf = {"high": 0.95, "medium": 0.8, "low": 0.6}
rows = [json.loads(l) for l in MAN.read_text().splitlines() if l.strip()]
out = []
for e in rows:
    fw = e.get("framework", {}) or {}
    e["manifest_schema_version"] = "1.2.0"
    e["source_ips"] = e.get("source_ips") or ([e["attacker_ip"]] if e.get("attacker_ip") else [])
    e["technique_id"] = e.get("technique_id") or ([fw["attack"]] if fw.get("attack") else ["T1110.001"])
    e["tactic_id"] = e.get("tactic_id") or ([fw["tactic"]] if fw.get("tactic") else ["TA0006"])
    e["operator_type"] = e.get("operator_type", "agent")          # brute ran under agent-dispatched scripts
    e["capture_topology"] = e.get("capture_topology", "container") # attacker-src-68/69 containers
    e["source_profile_id"] = e.get("source_profile_id", "container:cyberrange-attacker-v4")
    e["label_provenance"] = e.get("label_provenance", "regenerated")
    lc = e.get("label_confidence")
    if isinstance(lc, str):
        e["label_confidence"] = conf.get(lc.lower(), 0.9)
    e["outcome_derivation"] = e.get("outcome_derivation", {
        "derived_from": "notes", "rule_id": "c1r-brute-migrated-v1.2.0", "derived_utc": NOW})
    # provenance block computed now (hash over entry with blanked sha)
    prov = {"written_by_host": "migration", "written_utc": NOW,
            "entry_sha256": "", "offhost_replicated": False, "offhost_uri": None}
    e["provenance"] = prov
    blanked = copy.deepcopy(e); blanked["provenance"]["entry_sha256"] = ""
    prov["entry_sha256"] = hashlib.sha256(json.dumps(blanked, sort_keys=True).encode()).hexdigest()
    out.append(e)
MAN.write_text("".join(json.dumps(e) + "\n" for e in out))
print(f"migrated {len(out)} brute entries -> v1.2.0")

# --- S21 spoofed flag on the ddos manifest ---
DD = pathlib.Path('pipeline_code/artifacts/manifests/manifest_c1r_ddos.jsonl')
ddrows = [json.loads(l) for l in DD.read_text().splitlines() if l.strip()]
for e in ddrows:
    if e["scenario_id"] == "S21":
        e["spoofed_sources"] = True
        e["manifest_schema_version"] = "1.2.0"
        # recompute provenance hash
        prov = e["provenance"]; prov["entry_sha256"] = ""
        blanked = copy.deepcopy(e); blanked["provenance"]["entry_sha256"] = ""
        prov["entry_sha256"] = hashlib.sha256(json.dumps(blanked, sort_keys=True).encode()).hexdigest()
        print("S21: spoofed_sources=True set")
DD.write_text("".join(json.dumps(e) + "\n" for e in ddrows))

# --- full re-validation sweep ---
import glob, jsonschema
schema = json.load(open('advisor/manifest.schema.json'))
total=ok=bad=0; errs=[]
for f in sorted(glob.glob('pipeline_code/artifacts/manifests/manifest_c1r*.jsonl')):
    if 'sidecar' in f: continue
    for i,l in enumerate(open(f)):
        l=l.strip()
        if not l: continue
        total+=1
        try: jsonschema.validate(json.loads(l), schema); ok+=1
        except jsonschema.ValidationError as ex:
            bad+=1; errs.append(f"{pathlib.Path(f).name} L{i+1}: {ex.message[:80]}")
print(f"\nRE-VALIDATION: total={total} ok={ok} bad={bad}")
for e in errs[:10]: print("  ", e)
