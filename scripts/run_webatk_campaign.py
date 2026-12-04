#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["pyyaml"]
# ///
"""C1 wave-2 web_attack campaign orchestrator (campaign c1r, sessions c1r-webatk-r{N} -> pcaps_victim/c1r-webatk/r{N}/).

Per round:  preflight (which app answers where, from the attacker container)  ->  start victim-side capture
(capture_victim.py, fixed regime: ens160 + bidirectional host filter)  ->  run scripts/attacks/c1r_webatk/driver.py
INSIDE the attacker container (all 14 scenarios x every victim whose app is up)  ->  stop + collect capture  ->
pull the ModSecurity CRS audit slice (second label)  ->  append schema-1.1.0 manifest entries (one per scenario x victim, D5).

    uv run pipeline_code/scripts/run_webatk_campaign.py --rounds 3 --gap 120
    uv run pipeline_code/scripts/run_webatk_campaign.py --pilot --scenarios S06,S09,S14 --victims 142   # scratch, no manifest

NEVER sources from 203.0.113.22.  Success is decided by the driver from the RESPONSE body; tests/test_webattack_campaign.py
re-proves every success from the victim-side pcap.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import yaml

BASE = Path(__file__).resolve().parents[1]          # pipeline_code/
ART = BASE / "artifacts"
OUT = ART / "pcaps_victim" / "c1r-webatk"
MANIFEST = ART / "manifests" / "manifest_c1r_webatk.jsonl"
SECRET = BASE / "config" / ".modsec_secret"
DRIVER_DIR = BASE / "scripts" / "attacks" / "c1r_webatk"
CAPTURE = BASE / "scripts" / "capture_victim.py"
MATRIX = {m["id"]: m for m in yaml.safe_load((BASE / "config" / "scenario_matrix.yaml").read_text())["scenarios"]}
FRAMEWORK = yaml.safe_load((BASE / "config" / "framework_map.yaml").read_text())["scenarios"]
SOURCES = {"attacker-src-68": "203.0.113.68", "attacker-src-69": "203.0.113.69"}
FORBIDDEN_SRC = "203.0.113.22"
CAMPAIGN = "c1r"
TAG = "dvwa"
PORTS = [8081, 8082, 8083]
SCEN = ["S05", "S06", "S07", "S09", "S10", "S11", "S12", "S13", "S14", "S15", "S16", "S30", "S31", "S32"]
SQLMAP = {"S05", "S06"}
BATCHES = {"dvwa": "S06,S09,S10,S11,S30,S31,S32", "bank": "S05,S07,S12,S13,S14,S15,S16",
           "vulnbank": "S05,S07,S12,S13,S14,S15,S16"}
# tag -> separate output root / manifest / notes (vulnbank = the :8083-only batch; never collides with the dvwa batch).
# The capture SESSION (c1r-webatk-<tag>-r<N>) is staged beside OUT and moved into OUT/<tag>-r<N>, so it never nests in OUT.
TAG_LAYOUT = {"vulnbank": dict(out=ART / "pcaps_victim" / "c1r-webatk-vulnbank",
                               manifest=ART / "manifests" / "manifest_c1r_webatk_vulnbank.jsonl",
                               notes="RUN_NOTES.md", ports=[8083])}

# remote-side filter: keep only audit records from the attacker sources, slim them to the label fields
REMOTE_FILTER = r'''
import sys, json, calendar, time
SRC = set(sys.argv[1].split(","))
for line in sys.stdin:
    if not line.startswith('{"transaction"'):
        continue
    try:
        t = json.loads(line)["transaction"]
    except Exception:
        continue
    if t.get("client_ip") not in SRC:
        continue
    req, rsp = t.get("request", {}), t.get("response", {})
    msgs = t.get("messages", []) or []
    try:
        ep = calendar.timegm(time.strptime(t["time_stamp"], "%a %b %d %H:%M:%S %Y"))
    except Exception:
        ep = None
    print(json.dumps({"epoch": ep, "time_stamp": t.get("time_stamp"), "client_ip": t["client_ip"], "host_ip": t.get("host_ip"),
        "host_port": t.get("host_port"), "unique_id": t.get("unique_id"), "method": req.get("method"), "uri": req.get("uri"),
        "status": rsp.get("http_code"),
        "rule_ids": [m.get("details", {}).get("ruleId") for m in msgs],
        "messages": [{"id": m.get("details", {}).get("ruleId"), "msg": (m.get("message") or "")[:160],
                      "severity": m.get("details", {}).get("severity"), "tags": (m.get("details", {}).get("tags") or [])[:6]} for m in msgs]}))
'''


def utc() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def pw() -> str:
    return os.environ.get("MODSEC_SSH_PASS") or SECRET.read_text().strip()


def run(cmd, timeout=None, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)


def ssh(octet: int, cmd: str, timeout=240) -> subprocess.CompletedProcess:
    return subprocess.run(["sshpass", "-e", "ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                           "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=8", f"labadmin@192.0.2.{octet}", cmd],
                          capture_output=True, text=True, timeout=timeout, env={**os.environ, "SSHPASS": pw()})


def preflight(cont: str, victims: list[int]) -> dict:
    """HTTP status of / on each app port, probed from the attacker container (the real path)."""
    res = {}
    for o in victims:
        res[str(o)] = {}
        for p in PORTS:
            r = run(["docker", "exec", cont, "curl", "-s", "-o", "/dev/null", "-m", "6", "-w", "%{http_code}",
                     f"http://192.0.2.{o}:{p}/"], 20)
            res[str(o)][str(p)] = r.stdout.strip() or "000"
    return res


def apps_up(pre: dict) -> dict:
    return {o: [int(p) for p, c in ports.items() if c in ("200", "301", "302")] for o, ports in pre.items()}


def detect_extra_ifaces(victims: list[int]) -> list[str]:
    """Extra UP physical NICs on a multi-homed victim (.142 gained ens192: requests ingress there, replies leave ens160,
    so an ens160-only capture is half-blind).  Returns ['142:ens192', ...]."""
    out = []
    for o in victims:
        r = ssh(o, "ip -br a | awk '$2==\"UP\" && $1 ~ /^(ens|eth|enp)/ && $1 != \"ens160\" && $3 != \"\" {print $1}'", 30)
        for ifc in r.stdout.split():
            out.append(f"{o}:{ifc}")
    return out


def capture(action: str, session: str, hosts: str, duration: int | None = None, extra: list[str] | None = None) -> str:
    cmd = ["uv", "run", str(CAPTURE), action, "--session", session, "--hosts", hosts]
    if duration:
        cmd += ["--duration", str(duration)]
    for x in extra or []:
        cmd += ["--extra-iface", x]
    r = run(cmd, 600)
    return r.stdout + r.stderr


def pull_crs(octet: int, t0: float, t1: float, srcs: list[str]) -> list[dict]:
    """ModSecurity CRS audit-log slice (JSON audit log goes to the container's stdout => `docker logs --since/--until`)."""
    since = dt.datetime.fromtimestamp(t0 - 30, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    until = dt.datetime.fromtimestamp(t1 + 30, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    b64 = base64.b64encode(REMOTE_FILTER.encode()).decode()
    recs: list[dict] = []
    names = ssh(octet, "sudo -n docker ps --format '{{.Names}}' | grep -E '^(modsecurity_|vuln_waf)'").stdout.split()
    for n in names:
        cmd = (f"sudo -n docker logs --since {since} --until {until} {n} 2>&1 | "
               f"python3 -c \"import base64,sys;exec(base64.b64decode('{b64}'))\" {','.join(srcs)}")
        r = ssh(octet, cmd, 600)
        for line in r.stdout.splitlines():
            try:
                d = json.loads(line)
            except Exception:
                continue
            d["victim"] = f"192.0.2.{octet}"
            d["container"] = n
            recs.append(d)
    recs.sort(key=lambda d: (d.get("epoch") or 0, d.get("unique_id") or ""))
    return recs


def sha(entry: dict) -> str:
    e = json.loads(json.dumps(entry))
    e["provenance"]["entry_sha256"] = ""
    return hashlib.sha256(json.dumps(e, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def build_entry(rec: dict, cont: str, src: str, seq: dict, host: str) -> dict:
    sid, rnd, octet = rec["scenario"], rec["round"], rec["victim"]
    k = (sid, rnd, octet)
    seq[k] = seq.get(k, 0) + 1
    eid = f"{CAMPAIGN}:{sid}:r{rnd}:{octet}:{seq[k]:04d}"
    legs = rec["legs"]
    ev = " | ".join(f"[{l['app']}:{l['outcome']}] {l['evidence']}" for l in legs)
    fm = rec.get("failure_mode")
    notes = (f"{rec['outcome']}: " + (f"failure_mode={fm}; " if fm else "") + f"evidence={ev}; src={cont}; ua={rec['ua']}; "
             f"requests={rec['requests']}; nonce={rec['nonce']}")
    fw = FRAMEWORK[sid]
    tool = "sqlmap+python-http" if sid in SQLMAP else "python-http-driver"
    return {
        "manifest_schema_version": "1.1.0", "entry_id": eid, "entry_type": "attack", "campaign_id": CAMPAIGN,
        "scenario_id": sid, "round": rnd, "start_utc": rec["start_utc"], "end_utc": rec["end_utc"],
        "victim_ips": [f"192.0.2.{octet}"], "source_ips": [src], "attacker_ip": src, "tool_name": tool,
        "raw_label": MATRIX[sid]["label"], "attack_taxonomy": "web_attack", "label_confidence": 0.95, "exit_code": 0 if not rec.get("error") else 1,
        "notes": notes, "operator_type": "human_script", "operator_id": f"run_webatk_campaign.py@{host}",
        "technique_id": [t["id"] for t in fw["mitre_techniques"]], "tactic_id": [t["id"] for t in fw["mitre_tactics"]],
        "tool_config": {"args": [sid, f"apps={','.join(str(l['app']) for l in legs)}"], "profile": "c1r-webatk-driver"},
        "os_profile": {"base_image": "cyberrange-attacker:v4", "os": "debian-like container"},
        "capture_topology": "container", "source_profile_id": "container:cyberrange-attacker-v4",
        "attempt_outcome": rec["outcome"],
        "outcome_derivation": {"derived_from": "notes", "rule_id": "c1r-webatk-response-marker-v1", "derived_utc": utc()},
        "label_provenance": "regenerated", "expected_capture_session": f"c1r-webatk-{TAG}-r{rnd}",
        "provenance": {"written_by_host": host, "written_utc": utc(), "entry_sha256": "0" * 64,
                       "offhost_replicated": False, "offhost_uri": None},
    }


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--victims", default="141,142,144")
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--start-round", type=int, default=1)
    ap.add_argument("--gap", type=int, default=120)
    ap.add_argument("--tag", default="dvwa", choices=sorted(BATCHES), help="batch tag: namespaces session/dirs/preflight/notes")
    ap.add_argument("--scenarios", default=None)
    ap.add_argument("--uas", default="ff,chr,ff")
    ap.add_argument("--cap-duration", type=int, default=3000)
    ap.add_argument("--pilot", action="store_true", help="scratch run: out under /tmp scratch, no manifest, session c1r-webatk-pilot")
    ap.add_argument("--pilot-dir", default=None)
    ap.add_argument("--append-victims", action="store_true",
                    help="ADD victims to an existing round dir/manifest (merge files, never rmtree; per-victim preflight/extra-iface keys)")
    a = ap.parse_args(argv)
    global TAG, OUT, MANIFEST, PORTS
    TAG = a.tag
    lay = TAG_LAYOUT.get(TAG)
    NOTES_NAME = f"RUN_NOTES_{TAG}.md"
    if lay:
        OUT, MANIFEST, PORTS, NOTES_NAME = lay["out"], lay["manifest"], lay["ports"], lay["notes"]
    a.scenarios = a.scenarios or BATCHES[a.tag]
    victims = [int(x) for x in a.victims.split(",")]
    host = socket.gethostname()
    out_root = Path(a.pilot_dir) if a.pilot else OUT
    out_root.mkdir(parents=True, exist_ok=True)
    seq: dict = {}
    pre_all = {}
    pre_file = out_root / f"preflight_{TAG}.json"
    if pre_file.exists():
        pre_all = json.loads(pre_file.read_text())
    for rnd in range(a.start_round, a.start_round + a.rounds):
        cont = "attacker-src-68" if rnd % 2 else "attacker-src-69"
        src = SOURCES[cont]
        assert src != FORBIDDEN_SRC
        ua = a.uas.split(",")[(rnd - 1) % len(a.uas.split(","))]
        print(f"=== round {rnd} source {cont} ({src}) ua={ua} ===", flush=True)
        if run(["docker", "inspect", "-f", "{{.State.Running}}", cont]).stdout.strip() != "true":
            run(["docker", "start", cont])
        pre = preflight(cont, victims)
        if a.append_victims:
            pre_all.setdefault("rounds", {}).setdefault(f"r{rnd}", {}).update(pre)
        else:
            pre_all.setdefault("rounds", {})[f"r{rnd}"] = pre
        if "141" not in pre_all or rnd == 1:
            pre_all.update(pre)
        pre_file.write_text(json.dumps(pre_all, indent=1))
        up = apps_up(pre)
        print("preflight apps up:", json.dumps(up), flush=True)
        session = "c1r-webatk-pilot" if a.pilot else f"c1r-webatk-{TAG}-r{rnd}"
        hosts = ",".join(map(str, victims))
        extra = detect_extra_ifaces(victims)
        if a.append_victims:
            pre_all.setdefault("extra_ifaces", {}).setdefault(f"r{rnd}", [])
            pre_all["extra_ifaces"][f"r{rnd}"] = sorted(set(pre_all["extra_ifaces"][f"r{rnd}"]) | set(extra))
        else:
            pre_all.setdefault("extra_ifaces", {})[f"r{rnd}"] = extra
        pre_file.write_text(json.dumps(pre_all, indent=1))
        print("extra capture ifaces:", extra, flush=True)
        print(capture("start", session, hosts, a.cap_duration, extra), flush=True)
        time.sleep(3)
        # ship the driver into the container and run the whole round there
        run(["docker", "exec", cont, "mkdir", "-p", "/tmp/c1r_webatk"])
        for f in ("driver.py", "wlib.py"):
            run(["docker", "cp", str(DRIVER_DIR / f), f"{cont}:/tmp/c1r_webatk/{f}"])
        outj = f"/tmp/c1r_webatk/out_{TAG}_r{rnd}_{int(time.time())}.jsonl"
        t_run0 = time.time()
        r = run(["docker", "exec", cont, "timeout", str(a.cap_duration - 120), "python3", "/tmp/c1r_webatk/driver.py",
                 "--round", str(rnd), "--src-tag", src.rsplit(".", 1)[1], "--ua", ua, "--victims", a.victims,
                 "--apps", json.dumps({o: ps for o, ps in up.items()}), "--scenarios", a.scenarios, "--out", outj],
                a.cap_duration)
        t_run1 = time.time()
        (out_root / f"driver_{TAG}-r{rnd}.log").write_text(r.stdout + "\n--stderr--\n" + r.stderr)
        print(r.stdout[-3000:], flush=True)
        local_j = out_root / f"driver_{TAG}-r{rnd}.jsonl"
        local_j.write_text(run(["docker", "exec", cont, "cat", outj]).stdout)   # snap docker cannot cp into /tmp
        time.sleep(4)
        print(capture("stop", session, hosts), flush=True)
        time.sleep(2)
        print(capture("collect", session, hosts, extra=extra), flush=True)
        dest = out_root / f"{TAG}-r{rnd}"
        src_dir = OUT.parent / session
        if a.append_victims and dest.exists():
            for item in sorted(src_dir.iterdir()):          # merge: refuse to overwrite any existing artifact
                if (dest / item.name).exists():
                    raise SystemExit(f"--append-victims: {dest / item.name} already exists; refusing to overwrite")
                shutil.move(str(item), str(dest / item.name))
            shutil.rmtree(src_dir)
        else:
            if dest.exists():
                shutil.rmtree(dest)
            shutil.move(str(src_dir), str(dest))
        # bidirectionality guard: an earlier pilot once produced a capture with zero client->victim frames
        bad = []
        for o in victims:
            pc = dest / f"192.0.2.{o}.pcap"
            n_in = len(run(["tshark", "-r", str(pc), "-Y", f"ip.src=={src} && ip.dst==192.0.2.{o} && tcp.len>0"], 300).stdout.splitlines())
            n_out = len(run(["tshark", "-r", str(pc), "-Y", f"ip.dst=={src} && ip.src==192.0.2.{o} && tcp.len>0"], 300).stdout.splitlines())
            print(f"direction check .{o}: client->victim payload frames={n_in} victim->client={n_out}", flush=True)
            if n_in == 0 or n_out == 0:
                bad.append(o)
        if bad:
            print(f"CAPTURE_ASYMMETRIC on {bad}: round {rnd} NOT recorded; re-run with --start-round {rnd} --rounds 1", flush=True)
            return 3
        # CRS second label, pulled immediately after the round
        (out_root / "crs").mkdir(exist_ok=True)
        for o in victims:
            recs = pull_crs(o, t_run0, t_run1, [src])
            with (out_root / "crs" / f"{TAG}-r{rnd}_192.0.2.{o}.crs.jsonl").open("w") as f:
                for d in recs:
                    f.write(json.dumps(d) + "\n")
            print(f"CRS slice r{rnd} .{o}: {len(recs)} records", flush=True)
        recs = [json.loads(l) for l in local_j.read_text().splitlines() if l.strip()]
        if not a.pilot:
            MANIFEST.parent.mkdir(parents=True, exist_ok=True)
            with MANIFEST.open("a") as f:
                for rec in recs:
                    e = build_entry(rec, cont, src, seq, host)
                    e["provenance"]["entry_sha256"] = sha(e)
                    f.write(json.dumps(e) + "\n")
        if not a.pilot:
            with (out_root / NOTES_NAME).open("a") as nf:
                nf.write(f"\n### CHECKPOINT round {rnd} ({cont}, {src}, ua={ua}) -- manifest rows appended {utc()}\n")
                nf.write("| Scenario | Victim | Start UTC | End UTC | Outcome | failure_mode |\n|---|---|---|---|---|---|\n")
                for rec in recs:
                    nf.write(f"| {rec['scenario']} | .{rec['victim']} | {rec['start_utc']} | {rec['end_utc']} | {rec['outcome']} | {rec.get('failure_mode') or '-'} |\n")
        for rec in recs:
            print(f"  {rec['scenario']} r{rnd} .{rec['victim']} {rec['outcome']} {rec.get('failure_mode') or ''}", flush=True)
        if rnd < a.start_round + a.rounds - 1:
            print(f"--- spacing {a.gap}s ---", flush=True)
            time.sleep(a.gap)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
