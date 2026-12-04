#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["jsonschema>=4.20"]
# ///
"""Build manifest_c1r_recon_php2shell.jsonl — PHP2Shell exposure fingerprint (recon scenario).

Read-only PHP-version / exposure fingerprint from .62 against .142 (:8081 PHP 8.5.6, :8082 PHP 7.4.33),
tied to PHP2Shell (CVE-2026-109618/109619) exposure triage. NOT an exploit — version/endpoint
fingerprinting only. attempt_outcome=success: the objective marker (X-Powered-By version banner) was
disclosed in the victim HTTP responses (D1). Run: uv run pipeline_code/scripts/build_php2shell_recon_manifest.py
"""
from __future__ import annotations
import json, copy, hashlib, datetime, pathlib, sys

BASE = pathlib.Path(__file__).resolve().parents[1]
REPO = BASE.parent
MAN = BASE / "artifacts" / "manifests"
TMPL_FILE = MAN / "manifest_c1r_exploit_s17s33.jsonl"
SCHEMA = REPO / "advisor" / "manifest.schema.json"
OUT = MAN / "manifest_c1r_recon_php2shell.jsonl"
SIDE = MAN / "manifest_c1r_recon_php2shell.sidecar.jsonl"
NOW = datetime.datetime.now(datetime.timezone.utc).isoformat()

tmpl = json.loads(TMPL_FILE.read_text().splitlines()[0])
e = copy.deepcopy(tmpl)
e["entry_id"] = "c1r:S37:r1:142:0001"
e["entry_type"] = "attack"
e["campaign_id"] = "c1r"
e["scenario_id"] = "S37"
e["round"] = 1
e["start_utc"] = "2026-10-24T09:07:44.278743+00:00"
e["end_utc"] = "2026-10-24T09:07:45.142829+00:00"
e["victim_ips"] = ["192.0.2.142"]
e["source_ips"] = ["203.0.113.62"]
e["attacker_ip"] = "203.0.113.62"
e["tool_name"] = "curl"
e["raw_label"] = "Recon-PHPVersionFingerprint"
e["attack_taxonomy"] = "reconnaissance"
e["label_confidence"] = 0.98
e["exit_code"] = 0
e["attempt_outcome"] = "success"
e["notes"] = ("read-only PHP-version/exposure fingerprint (PHP2Shell CVE-2026-109618/109619 triage); "
              "22 HTTP probes to :8081/:8082 + banner grabs, 22 victim responses. SUCCESS marker (D1): "
              "victim disclosed X-Powered-By PHP/8.5.6 (:8081, below claimed 8.5.12 fix) and PHP/7.4.33 "
              "(:8082, EOL) in HTTP responses. NO exploitation attempted — fingerprinting only.")
e["operator_type"] = "human_script"
e["operator_id"] = "build_php2shell_recon_manifest.py@RangeControl-2 (read-only fingerprint)"
e["technique_id"] = ["T1595.002", "T1592.002"]
e["tactic_id"] = ["TA0043"]
e["tool_config"] = {"profile": "c1r-recon-php2shell-exposure",
                    "args": ["curl", "-sI", "http://192.0.2.142:{8081,8082}/ + 10 benign paths each"]}
e["os_profile"] = {"base_image": "red-team-vm", "os": "linux (203.0.113.62)"}
e["capture_topology"] = "bare_metal"
e["source_profile_id"] = "vm:red-team-62"
e["outcome_derivation"] = {"derived_from": "notes", "rule_id": "c1r-recon-banner-v1", "derived_utc": NOW}
e["label_provenance"] = "regenerated"
e["expected_capture_session"] = "c1r-recon-php2shell-exposure"
prov = {"written_by_host": "RangeControl-2", "written_utc": NOW,
        "entry_sha256": "", "offhost_replicated": False, "offhost_uri": None}
e["provenance"] = prov
blanked = copy.deepcopy(e); blanked["provenance"]["entry_sha256"] = ""
prov["entry_sha256"] = hashlib.sha256(json.dumps(blanked, sort_keys=True).encode()).hexdigest()

OUT.write_text(json.dumps(e) + "\n")
SIDE.write_text(json.dumps({"entry_id": e["entry_id"], "scenario_id": "S37",
    "raw_label": "Recon-PHPVersionFingerprint", "cve_context": "CVE-2026-109618 / CVE-2026-109619 (PHP2Shell)",
    "disclosed_versions": {"8081_dvwa": "PHP/8.5.6", "8082_bwapp": "PHP/7.4.33"},
    "fleet_exposure": "DVWA 8.5.4/8.5.6 (below claimed 8.5.12 fix) across .142-.160; bWAPP 7.4.33 (EOL) fleetwide",
    "exploitation": "NONE — read-only fingerprint only; working PHP2Shell RCE deliberately NOT built (see PHP2SHELL_NOTES.md)"}) + "\n")

try:
    import jsonschema
    schema = json.loads(SCHEMA.read_text())
    try:
        jsonschema.validate(e, schema); print(f"VALID   {e['entry_id']}")
        print(f"ALL VALID — wrote {OUT.name} (1) + {SIDE.name}")
    except jsonschema.ValidationError as ex:
        print(f"INVALID {e['entry_id']}: {ex.message}"); sys.exit(1)
except ImportError:
    print("jsonschema not available; wrote files without validation")
