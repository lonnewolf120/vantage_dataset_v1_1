#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""C1 wave-2 reconnaissance campaign runner (campaign c1r, session c1r-recon).

Runs S01,S02,S22,S23,S08 from attacker containers (docker exec) against the recon victim shard,
one tool invocation per (scenario, round, victim) so every entry has its own UTC window, run-log
and per-victim outcome (SETTLED D5). Appends schema-1.1.0 manifest entries. Capture is separate:
start `capture_victim.py` first (see RUN_NOTES.md). NEVER sources from 203.0.113.22.

    uv run pipeline_code/scripts/run_recon_campaign.py --victims 145,146 --rounds 3 --gap 60
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import socket
import subprocess
import sys
import time
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
ART = BASE / "artifacts"
MANIFEST = ART / "manifests" / "manifest_c1r_recon.jsonl"
RUNLOGS = ART / "pcaps_victim" / "c1r-recon" / "runlogs"
SOURCES = {"attacker-src-68": "203.0.113.68", "attacker-src-69": "203.0.113.69"}
CAMPAIGN = "c1r"
SESSION = "c1r-recon"
FORBIDDEN_SRC = "203.0.113.22"

# scenario -> (raw_label, tool, argv template using {T}; matrix args from scenario_matrix.yaml,
#              with the two C1 corrections: S22 --force -b 404,403 ; S08 single -h on :8082), cap seconds
SCEN = {
    "S01": ("Recon-Scan", "nmap", "nmap -sV -p 8081,8082,8083,8085,8086 --open -T4 {T}", 120, ["T1595.002"]),
    "S02": ("Recon-Scan", "masscan", "masscan {T} -p 1-9999 --rate 2000", 60, ["T1595.002"]),
    "S22": ("Recon-DirBust", "gobuster",
            "gobuster dir -u http://{T}:8082 -w /usr/share/wordlists/dirb/common.txt -q -t 20 "
            "--force -b 404,403", 180, ["T1595.003"]),
    "S23": ("Recon-ServiceEnum", "nmap",
            "nmap -sV -sC -p 21,22,80,443,8081,8082,8083,8085,8086 --script=banner,http-title -T4 {T}",
            120, ["T1595.002"]),
    "S08": ("Recon-VulnScan-nikto", "nikto",
            "nikto -h http://{T}:8082 -Tuning 4 -timeout 3 -nointeractive", 180, ["T1595.002"]),
}
ORDER = ["S01", "S02", "S22", "S23", "S08"]


def utc() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="microseconds")


def sh(cmd: list[str], timeout: int) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"")
        out = out.decode(errors="replace") if isinstance(out, bytes) else out
        return 124, out


def derive(sid: str, rc: int, text: str, victim: str, tool_ver: str) -> tuple[str, str, str]:
    """-> (attempt_outcome, failure_mode, note) from the tool's RESPONSE-derived report (D1)."""
    import re
    t = text.replace("\r", "\n")
    refused = ("Connection refused" in t or "Host seems down" in t or "0 hosts up" in t
               or "Network is unreachable" in t or "no route to host" in t.lower())
    if sid in ("S01", "S23"):
        opens = re.findall(r"^(\d+)/tcp\s+open\s+(\S+)(?:\s+(.*))?$", t, re.M)
        if opens:
            ports = ",".join(o[0] for o in opens)
            extra = " +NSE" if sid == "S23" and re.search(r"(banner:|http-title:)", t) else ""
            return "success", "", f"open ports with service/version: {ports}{extra}"
        if refused or rc not in (0,):
            return "fail", "service_down", f"nmap rc={rc}; host/ports unreachable"
        return "partial", "no_findings", "nmap completed, no open ports reported"
    if sid == "S02":
        opens = re.findall(r"^Discovered open port (\d+)/tcp on ", t, re.M)
        if opens:
            return "success", "", f"masscan discovered open ports: {','.join(sorted(set(opens), key=int))}"
        if rc not in (0, 124):
            return "fail", "tool_error", f"masscan rc={rc}"
        return "partial", "no_findings", "masscan completed, no open ports"
    if sid == "S22":
        found = re.findall(r"^(\S+)\s+\(Status:\s*(?!403|404)(\d{3})\)", t, re.M)
        if found:
            return "success", "", f"gobuster discovered {len(found)} paths (non-403/404)"
        if rc != 0:
            return "fail", "abort", f"gobuster rc={rc}: {t.strip()[-120:]}"
        return "partial", "no_findings", "gobuster completed, 0 paths outside 403/404"
    if sid == "S08":
        items = re.findall(r"^\+ \[\d+\] \S", t, re.M)
        if items:
            return "success", "", f"nikto reported {len(items)} findings"
        if refused or "ERROR" in t:
            return "fail", "service_down", f"nikto rc={rc}: {t.strip()[-120:]}"
        return "partial", "no_findings", "nikto completed, no findings"
    return "fail", "unknown", ""


def canonical_sha(entry: dict) -> str:
    e = json.loads(json.dumps(entry))
    e["provenance"]["entry_sha256"] = ""
    return hashlib.sha256(json.dumps(e, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--victims", default="145,146")
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--gap", type=int, default=60, help="seconds between rounds (spacing)")
    ap.add_argument("--intra", type=int, default=8, help="seconds between consecutive runs")
    ap.add_argument("--dry", action="store_true")
    a = ap.parse_args(argv)
    victims = [f"192.0.2.{o}" for o in a.victims.split(",")]
    RUNLOGS.mkdir(parents=True, exist_ok=True)
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    seq: dict[tuple, int] = {}
    host = socket.gethostname()
    for rnd in range(1, a.rounds + 1):
        cont = "attacker-src-68" if rnd % 2 else "attacker-src-69"   # round-alternating source
        src = SOURCES[cont]
        assert src != FORBIDDEN_SRC
        print(f"=== round {rnd} source {cont} ({src}) ===", flush=True)
        for sid in ORDER:
            raw, tool, tmpl, cap, tech = SCEN[sid]
            for v in victims:
                octet = v.rsplit(".", 1)[1]
                k = (sid, rnd, octet)
                seq[k] = seq.get(k, 0) + 1
                eid = f"{CAMPAIGN}:{sid}:r{rnd}:{octet}:{seq[k]:04d}"
                cmd = tmpl.format(T=v)
                start = utc()
                rc, out = sh(["docker", "exec", cont, "timeout", str(cap), "sh", "-c", cmd], cap + 30)
                end = utc()
                text = out.replace("\r", "\n")
                (RUNLOGS / (eid.replace(":", "_") + ".txt")).write_text(
                    f"# {eid}\n# source={cont} {src}\n# cmd={cmd}\n# start={start}\n# end={end}\n# rc={rc}\n\n{text}")
                oc, fm, note = derive(sid, rc, text, v, "")
                entry = {
                    "manifest_schema_version": "1.1.0", "entry_id": eid, "entry_type": "attack",
                    "campaign_id": CAMPAIGN, "scenario_id": sid, "round": rnd,
                    "start_utc": start, "end_utc": end, "victim_ips": [v], "source_ips": [src],
                    "attacker_ip": src, "tool_name": tool, "raw_label": raw,
                    "attack_taxonomy": "reconnaissance", "label_confidence": 0.95,
                    "exit_code": rc,
                    "notes": f"{oc}" + (f"/{fm}" if fm else "") + f": {note}; src={cont}",
                    "operator_type": "human_script", "operator_id": f"run_recon_campaign.py@{host}",
                    "technique_id": tech, "tactic_id": ["TA0043"],
                    "tool_config": {"args": cmd.split()[1:], "profile": "c1r-matrix-args"},
                    "os_profile": {"base_image": "cyberrange-attacker:v4", "os": "debian-like container"},
                    "capture_topology": "container",
                    "source_profile_id": "container:cyberrange-attacker-v4",
                    "attempt_outcome": oc,
                    "outcome_derivation": {"derived_from": "notes", "rule_id": "c1r-recon-runlog-v1",
                                           "derived_utc": utc()},
                    "label_provenance": "regenerated", "expected_capture_session": SESSION,
                    "provenance": {"written_by_host": host, "written_utc": utc(),
                                   "entry_sha256": "0" * 64, "offhost_replicated": False,
                                   "offhost_uri": None},
                }
                entry["provenance"]["entry_sha256"] = canonical_sha(entry)
                with MANIFEST.open("a") as f:
                    f.write(json.dumps(entry) + "\n")
                print(f"{eid} {tool:8} rc={rc:<3} {oc:<7} {note}", flush=True)
                time.sleep(a.intra)
        if rnd < a.rounds:
            print(f"--- spacing {a.gap}s before next round ---", flush=True)
            time.sleep(a.gap)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
