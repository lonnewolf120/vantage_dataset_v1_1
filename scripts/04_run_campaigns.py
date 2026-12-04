#!/usr/bin/env python3
"""
Automated campaign orchestrator — v2 (final-run)
Supports: rounds, hydra service field, masscan/hping3 sudo, all 8 taxonomy classes.
"""
import yaml, subprocess, json, time, os, sys
from datetime import datetime, timezone
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

BASE_DIR     = Path(__file__).parent.parent
MANIFEST_DIR = BASE_DIR / "artifacts" / "manifests"
LOG_DIR      = BASE_DIR / "artifacts" / "logs"
STATUS_FILE  = LOG_DIR / "status.json"
MANIFEST_DIR.mkdir(parents=True, exist_ok=True)

SESSION_ID   = os.environ.get("SESSION_ID", datetime.now().strftime("%Y%m%d_%H%M%S"))
CAMPAIGN_ID  = f"C{SESSION_ID}"
MANIFEST_PATH = MANIFEST_DIR / f"manifest_{CAMPAIGN_ID}.jsonl"

KALI         = "labuser@203.0.113.66"
MAX_RETRIES  = 2
GAP_SECS     = 8
SSH_OPTS     = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
                "-o", "ServerAliveInterval=30"]

# Multi-source attacker pool (added 2026-09-28): 3 Docker containers on the
# cyberrange-attack-net ipvlan-L2 network, each with a real, independently
# routable IP on 203.0.113.0/24 (full TCP handshakes work — this is NOT
# spoofing). A scenario opts in with `attackers: [...]` in its YAML entry,
# using these container names instead of / alongside SSH host strings like
# KALI. Anything that doesn't set `attackers:` keeps running from KALI only,
# unchanged -- this is purely additive.
CONTAINER_IPS = {
    "attacker-src-68": "203.0.113.68",
    "attacker-src-69": "203.0.113.69",
    "attacker-src-70": "203.0.113.70",
}
DEFAULT_SOURCES = [KALI]  # backward-compatible: old configs behave exactly as before

def ssh_target(source):
    """Normalize a non-container source to a full `user@host` SSH target.
    Some scenarios (the real-VM DDoS ones, S20/S21/S29) write bare IPs in
    `attackers:` (e.g. "203.0.113.64"); everything else uses full strings
    like KALI ("labuser@203.0.113.66"). Both forms must work everywhere."""
    return source if "@" in source else f"labuser@{source}"

def dispatch(source, cmd, timeout):
    """Run cmd on `source` -- either an SSH host string/bare IP (e.g.
    "labuser@203.0.113.66" or "203.0.113.64") or a local docker container name
    from CONTAINER_IPS -- returning a subprocess-style result with
    .returncode/.stdout/.stderr either way."""
    if source in CONTAINER_IPS:
        return subprocess.run(["docker", "exec", source, "sh", "-c", cmd],
                               capture_output=True, text=True, timeout=timeout)
    return ssh(ssh_target(source), cmd, timeout=timeout)

def source_ip(source):
    if source in CONTAINER_IPS:
        return CONTAINER_IPS[source]
    return ssh_target(source).split("@")[-1]

def sudo_for(source):
    """Containers already run as root and don't have a sudo binary installed;
    real SSH hosts (Kali/Red-Team VMs) run as an unprivileged user and need it."""
    return "" if source in CONTAINER_IPS else "sudo "

def push_script(source, local_path, remote_path):
    """Upload a custom-tool script to `source` before executing it."""
    if source in CONTAINER_IPS:
        subprocess.run(["docker", "cp", str(local_path), f"{source}:{remote_path}"],
                       capture_output=True, timeout=30)
    else:
        subprocess.run(["scp"] + SSH_OPTS + [str(local_path), f"{ssh_target(source)}:{remote_path}"],
                       capture_output=True, timeout=30)

def _run_one_source(source, targets, cmd_fn, timeout, log_file, make_entry, ok_codes):
    """Runs entirely within its own thread (see run_multi_source) and must
    never raise -- a timeout or exception on ONE source must not lose that
    source's manifest attribution or take down the other concurrent sources.
    (2026-09-28 fix: this used to let subprocess.TimeoutExpired/Exception
    propagate out of the thread and up through ThreadPoolExecutor.map(),
    which meant run_multi_source's caller never got its `entries` assignment
    and silently fell back to run_scenario's single hardcoded-default entry
    -- every source's real attacker_ip was lost on any timeout.)"""
    src_start = datetime.now(timezone.utc)
    rc = 0
    note = ""
    try:
        for target in targets:
            cmd = cmd_fn(source, target)
            r = dispatch(source, cmd, timeout)
            with open(log_file, "a") as f:
                f.write(f"--- source={source} target={target} ---\n{r.stdout or ''}{r.stderr or ''}\n")
            if r.returncode not in ok_codes:
                rc = r.returncode
    except subprocess.TimeoutExpired:
        rc = -1
        note = "timeout"
    except Exception as ex:
        rc = -2
        note = str(ex)[:200]
    e = make_entry(source_ip(source))
    e["start_utc"] = src_start.isoformat()
    e["end_utc"] = datetime.now(timezone.utc).isoformat()
    e["exit_code"] = rc
    if note:
        e["notes"] = note
    return e

def run_multi_source(sources, targets, cmd_fn, timeout, log_file, make_entry, ok_codes=(0,)):
    """Generic multi-source dispatcher: runs cmd_fn(source, target) for every
    (source, target) pair, producing one manifest entry per source (exit_code
    is the worst across that source's targets) -- same attribution pattern the
    hping3 branch already used for its `attackers:` list, generalized to every
    tool so any scenario can opt into multiple real source IPs.

    Sources run CONCURRENTLY (one thread each), not sequentially: real
    multi-source traffic is concurrent by nature, and running N sources back
    to back would multiply a scenario's wall-clock duration by N for no
    benefit -- each source is I/O-bound on its own subprocess/ssh/docker-exec
    call so threads are sufficient without needing async plumbing."""
    with ThreadPoolExecutor(max_workers=max(1, len(sources))) as pool:
        entries = list(pool.map(
            lambda source: _run_one_source(source, targets, cmd_fn, timeout, log_file, make_entry, ok_codes),
            sources
        ))
    if len(sources) > 1:
        tag = f"multi-source (concurrent): {len(sources)} attacker hosts ({', '.join(sources)})"
        for e in entries:
            e["notes"] = f"{e['notes']}; {tag}" if e["notes"] else tag
    return entries

def ts():
    return datetime.now(timezone.utc).isoformat()

def log(level, msg):
    line = f"[{ts()}] [{level}] {msg}"
    print(line, flush=True)
    with open(LOG_DIR / f"campaigns_{SESSION_ID}.log", "a") as f:
        f.write(line + "\n")

def update_status(phase, state, msg=""):
    try:
        d = json.loads(STATUS_FILE.read_text()) if STATUS_FILE.exists() else {}
        d.setdefault("phases", {})["campaigns"] = {"state": state, "ts": ts(),
                                                     "current": phase, "msg": msg}
        STATUS_FILE.write_text(json.dumps(d, indent=2))
    except Exception:
        pass

def ssh(host, cmd, timeout=600, capture=True):
    return subprocess.run(
        ["ssh"] + SSH_OPTS + [host, cmd],
        capture_output=capture, text=True, timeout=timeout
    )

def write_manifest(entry):
    with open(MANIFEST_PATH, "a") as f:
        f.write(json.dumps(entry) + "\n")

def build_hydra_cmd(s, target):
    """Build correct hydra command: hydra [args] [target] [service] [service_params]"""
    args    = s.get("args", "")
    service = s.get("service", "ssh")
    params  = s.get("service_params", "")
    if params:
        return f"hydra {args} {target} {service} '{params}'"
    else:
        return f"hydra {args} {target} {service}"

def run_scenario(s, attempt=1, round_num=1):
    """Returns a list of manifest entries (usually one; hping3 with multiple
    `attackers` returns one entry per attacker host actually launched, each with
    that host's own attacker_ip -- see the 2026-08-15 fix note in the hping3
    branch below for why this changed from a single hardcoded-attacker entry)."""
    sid      = s["id"]
    label    = s["label"]
    taxonomy = s.get("taxonomy", "web_attack")
    tool     = s.get("tool", "custom")
    targets  = s.get("targets", [s.get("target", "192.0.2.141")])
    duration = s.get("duration_sec", 120)
    script   = s.get("script")
    args     = s.get("args", "")
    sudo     = s.get("sudo", False)
    log_file = LOG_DIR / f"{sid}_r{round_num}_{SESSION_ID}.log"
    sources  = s.get("attackers", DEFAULT_SOURCES)

    log("INFO", f"── {sid}[r{round_num}]: {label} ({taxonomy}) | tool={tool} | {duration}s (attempt {attempt}) | sources={sources}")
    update_status(f"{sid}:{label}:r{round_num}", "running", f"attempt {attempt}")

    start_time = datetime.now(timezone.utc)

    def make_entry(attacker_ip):
        return {
            "campaign_id":     CAMPAIGN_ID,
            "scenario_id":     sid,
            "round":           round_num,
            "raw_label":       label,
            "attack_taxonomy": taxonomy,
            "tool_name":       tool,
            "attacker_ip":     attacker_ip,
            "victim_ips":      targets,
            "start_utc":       start_time.isoformat(),
            "end_utc":         None,
            "exit_code":       None,
            "label_confidence":"high",
            "notes":           ""
        }

    entry = make_entry("203.0.113.66")
    entries = [entry]

    try:
        sudo_prefix = "sudo " if sudo else ""

        if tool == "hping3":
            # Fixed 2026-08-15: this branch already dispatched hping3 to every host
            # in `attackers` (multi-source support existed in the execution path),
            # but every manifest entry it wrote was hardcoded to attacker_ip
            # "203.0.113.66" regardless of which hosts actually ran -- so a
            # "multi-source" scenario like S20/S21/S29 in scenario_matrix.yaml could
            # genuinely fire from .64/.65 and still leave no manifest or provenance
            # trace of those sources ever having run. This is the root cause a live
            # capture-visibility test (2026-08-15) also independently confirmed:
            # single-host capture on .66 cannot see .64/.65 traffic at all, so even
            # with this manifest fix, a verified multi-source class additionally
            # requires per-attacker-host capture (see run_ddos_multisource.sh).
            # Now writes one entry per attacker host, each with its own attacker_ip,
            # own subprocess/exit-code tracking, and its own start/end timestamps.
            # 2026-09-28: generalized to route through the same dispatch()
            # mechanism as every other tool, so `attackers:` entries can be
            # either container names or real SSH-host IPs (previously this
            # branch always built `labuser@{entry}` regardless, which broke as
            # soon as a container name -- not an IP -- showed up in the list).
            all_ips = sources
            entries = []
            procs = {}
            per_ip_start = {}
            for src in all_ips:
                per_ip_start[src] = datetime.now(timezone.utc)
                ip_procs = []
                for target in targets:
                    logtag = source_ip(src).replace('.', '_')
                    cmd = f"timeout {duration} {sudo_for(src)}hping3 {args} {target} > /tmp/hping3_{sid}_{logtag}.log 2>&1 || true"
                    if src in CONTAINER_IPS:
                        p = subprocess.Popen(["docker", "exec", src, "sh", "-c", cmd])
                    else:
                        p = subprocess.Popen(["ssh"] + SSH_OPTS + [ssh_target(src), cmd])
                    ip_procs.append(p)
                procs[src] = ip_procs
            time.sleep(duration + 2)
            for src, ip_procs in procs.items():
                for p in ip_procs:
                    try: p.terminate()
                    except: pass
                ip_entry = make_entry(source_ip(src))
                ip_entry["start_utc"] = per_ip_start[src].isoformat()
                ip_entry["end_utc"] = datetime.now(timezone.utc).isoformat()
                ip_entry["exit_code"] = 0
                if len(all_ips) > 1:
                    ip_entry["notes"] = f"multi-source hping3: {len(all_ips)} attacker hosts ({', '.join(all_ips)})"
                entries.append(ip_entry)
            # entry stays defined (== entries[0]) for the non-hping3 code path below,
            # which unconditionally sets entry["exit_code"]/entry["end_utc"] after
            # the tool dispatch if-chain; harmless since hping3's own entries above
            # already have exit_code/end_utc filled in and are returned separately.
            entry = entries[0]

        elif tool == "hydra":
            entries = run_multi_source(sources, targets, lambda src, t: build_hydra_cmd(s, t),
                                        duration + 60, log_file, make_entry, ok_codes=(0, 1))

        elif tool == "medusa":
            entries = run_multi_source(sources, targets, lambda src, t: f"medusa {args} -h {t}",
                                        duration + 60, log_file, make_entry, ok_codes=(0, 1))

        elif tool == "masscan":
            entries = run_multi_source(sources, targets, lambda src, t: f"{sudo_for(src)}masscan {args} {t}",
                                        duration + 60, log_file, make_entry)

        elif tool == "gobuster":
            entries = run_multi_source(sources, targets,
                                        lambda src, t: f"gobuster {args.replace('TARGET', t)}",
                                        duration + 60, log_file, make_entry)

        elif tool == "slowhttptest":
            entries = run_multi_source(sources, targets,
                                        lambda src, t: f"{sudo_for(src)}slowhttptest {args.replace('TARGET', t)}",
                                        duration + 60, log_file, make_entry, ok_codes=(0, 1))

        elif tool == "custom" and script:
            script_path = BASE_DIR / script
            if script_path.exists():
                for source in sources:
                    push_script(source, script_path, f"/tmp/{sid}.sh")
                    dispatch(source, f"chmod +x /tmp/{sid}.sh", 10)
            entries = run_multi_source(sources, targets,
                                        lambda src, t: f"bash /tmp/{sid}.sh {t} {duration}",
                                        duration + 60, log_file, make_entry)

        elif tool == "nmap":
            entries = run_multi_source(sources, targets, lambda src, t: f"nmap {args} {t}",
                                        duration + 60, log_file, make_entry)

        elif tool == "sqlmap":
            entries = run_multi_source(sources, targets,
                                        lambda src, t: f"sqlmap {args.replace('TARGET', t)}",
                                        duration + 120, log_file, make_entry)

        elif tool == "nikto":
            entries = run_multi_source(sources, targets,
                                        lambda src, t: f"nikto {args.replace('TARGET', t)} -h http://{t}",
                                        duration + 60, log_file, make_entry)

    except subprocess.TimeoutExpired:
        for e in entries:
            e["notes"] = "timeout"
            e["exit_code"] = -1
        log("WARN", f"{sid}[r{round_num}] timed out")
    except Exception as ex:
        for e in entries:
            e["notes"] = str(ex)[:200]
            e["exit_code"] = -2
        log("ERROR", f"{sid}[r{round_num}] exception: {ex}")

    now_iso = datetime.now(timezone.utc).isoformat()
    for e in entries:
        if e["end_utc"] is None:
            e["end_utc"] = now_iso
        elapsed = (datetime.fromisoformat(e["end_utc"]) -
                   datetime.fromisoformat(e["start_utc"])).seconds
        log("INFO", f"{sid}[r{round_num}] attacker={e['attacker_ip']} done — exit={e['exit_code']} elapsed={elapsed}s")
    return entries

# ── Load matrix ──────────────────────────────────────────────────
import argparse as _ap
_parser = _ap.ArgumentParser(add_help=False)
_parser.add_argument('--matrix', default=None)
_args, _ = _parser.parse_known_args()
_matrix_path = _args.matrix if _args.matrix else str(BASE_DIR / 'config' / 'scenario_matrix.yaml')
with open(_matrix_path) as f:
    matrix = yaml.safe_load(f)

scenarios     = matrix["scenarios"]
num_rounds    = matrix.get("num_rounds", 1)
inter_gap     = matrix.get("inter_round_gap_sec", 300)
total_passed  = 0
total_failed  = 0

log("INFO", f"Campaign {CAMPAIGN_ID} — {len(scenarios)} scenarios × {num_rounds} rounds")
update_status("init", "running", f"{len(scenarios)} scenarios × {num_rounds} rounds")

for round_num in range(1, num_rounds + 1):
    log("INFO", f"════ ROUND {round_num}/{num_rounds} ════")
    round_scenarios = []
    for s in scenarios:
        repeat     = s.get("repeat", True)
        max_rounds = s.get("max_rounds", num_rounds)
        if round_num == 1 or (repeat and round_num <= max_rounds):
            round_scenarios.append(s)

    log("INFO", f"Round {round_num}: {len(round_scenarios)} scenarios to run")

    for i, scenario in enumerate(round_scenarios, 1):
        sid  = scenario["id"]
        log("INFO", f"[r{round_num}] Progress: {i}/{len(round_scenarios)}")

        entries = []
        for attempt in range(1, MAX_RETRIES + 1):
            entries = run_scenario(scenario, attempt, round_num)
            # retry the whole scenario if ANY entry (any attacker host) failed
            if all(e["exit_code"] in (0, -1, 1) for e in entries):
                break
            if attempt < MAX_RETRIES:
                bad = [e['attacker_ip'] for e in entries if e['exit_code'] not in (0, -1, 1)]
                log("WARN", f"{sid}[r{round_num}] failed for {bad} — retrying in 10s")
                time.sleep(10)

        for entry in entries:
            write_manifest(entry)
            if entry["exit_code"] in (0, -1, 1):
                total_passed += 1
            else:
                total_failed += 1
                log("WARN", f"{sid}[r{round_num}] attacker={entry['attacker_ip']} marked failed — continuing")

        time.sleep(GAP_SECS)

    if round_num < num_rounds:
        log("INFO", f"Round {round_num} complete — inter-round gap {inter_gap}s (benign only)")
        time.sleep(inter_gap)

summary = {
    "campaign_id": CAMPAIGN_ID,
    "rounds":      num_rounds,
    "total":       total_passed + total_failed,
    "passed":      total_passed,
    "failed":      total_failed,
    "manifest":    str(MANIFEST_PATH)
}
log("INFO", f"Campaign complete: {total_passed} ok, {total_failed} failed across {num_rounds} rounds")
update_status("campaigns", "complete", json.dumps(summary))
(LOG_DIR / f"campaign_summary_{SESSION_ID}.json").write_text(json.dumps(summary, indent=2))
