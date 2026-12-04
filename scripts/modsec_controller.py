#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["paramiko>=3.4"]
# ///
"""
ModSecurity fleet controller for the VulnWeb range (192.0.2.141-.160).

Each VulnWeb host runs one or more owasp/modsecurity-crs:nginx containers
(modsecurity_dvwa :8081, modsecurity_bwapp :8082, vuln_waf :8083, ...) that front
the deliberately-vulnerable apps. In blocking mode (SecRuleEngine On) CRS 403s the
attack tooling (scanner UA rule 913100, SQLi 942xxx, ...), which is why the C2
web_attack/exploit classes never landed. For NIDS dataset generation we want
SecRuleEngine DetectionOnly: the attack reaches the vulnerable app (real success
traffic) AND ModSecurity still logs every detection (free labels).

This controller SSHes to every host (labadmin), discovers the CRS containers, and
reads/sets SecRuleEngine across the fleet, safely and idempotently.

Subcommands
-----------
  status                 report the effective SecRuleEngine mode per container per host
  set {detection|on|off} set SecRuleEngine to DetectionOnly / On / Off (fleet-wide)
  verify                 send a scanner-UA probe to each container port; 403 => blocking,
                         non-403 => detection/off (confirms *effective* behaviour)

Safety: every `set` backs up the override, rewrites a single controller-managed block,
runs `nginx -t`, and only then `nginx -s reload`; if the config test fails it restores
the backup and reports the host as failed (never leaves a broken proxy).

Usage
-----
  uv run pipeline_code/scripts/modsec_controller.py status
  uv run pipeline_code/scripts/modsec_controller.py set detection
  uv run pipeline_code/scripts/modsec_controller.py set detection --hosts 141-145
  uv run pipeline_code/scripts/modsec_controller.py set on --dry-run
  uv run pipeline_code/scripts/modsec_controller.py verify

Password resolution (first hit wins): --password, $MODSEC_SSH_PASS,
pipeline_code/config/.modsec_secret. Never printed, never put on a command line.
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures as cf
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

import paramiko

# ── fleet configuration ──────────────────────────────────────────────────────
HOST_PREFIX = "192.0.2."
DEFAULT_OCTETS = list(range(141, 161))          # .141 .. .160
SSH_USER = "labadmin"
OVERRIDE = "/etc/modsecurity.d/modsecurity-override.conf"
BASECONF = "/etc/modsecurity.d/modsecurity.conf"
SECRET_FILE = Path(__file__).resolve().parents[1] / "config" / ".modsec_secret"

MODES = {"detection": "DetectionOnly", "on": "On", "off": "Off"}

# Which running containers are CRS proxies. Image OR name match, then we confirm the
# override file actually exists before touching anything.
CRS_IMAGE_RE = re.compile(r"modsecurity|owasp/modsecurity-crs", re.I)
CRS_NAME_RE = re.compile(r"modsec|waf", re.I)

START_MARK = "# >>> modsec-controller >>>"
END_MARK = "# <<< modsec-controller <<<"


# ── password / ssh ───────────────────────────────────────────────────────────
def resolve_password(cli_password: str | None) -> str:
    if cli_password:
        return cli_password
    env = os.environ.get("MODSEC_SSH_PASS")
    if env:
        return env
    if SECRET_FILE.exists():
        return SECRET_FILE.read_text().strip()
    sys.exit(f"No SSH password: pass --password, set $MODSEC_SSH_PASS, or create {SECRET_FILE}")


def connect(host: str, password: str, timeout: int) -> paramiko.SSHClient:
    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    cli.connect(host, username=SSH_USER, password=password, timeout=timeout,
                banner_timeout=timeout, auth_timeout=timeout, allow_agent=False,
                look_for_keys=False)
    return cli


def run(cli: paramiko.SSHClient, cmd: str, timeout: int = 60) -> tuple[int, str, str]:
    _in, out, err = cli.exec_command(cmd, timeout=timeout)
    rc = out.channel.recv_exit_status()
    return rc, out.read().decode(errors="replace"), err.read().decode(errors="replace")


def run_in_container(cli, container: str, script: str, timeout: int = 90) -> tuple[int, str, str]:
    """Run a shell script inside the container as root, passed base64 via stdin to
    sidestep all quoting. Returns (rc, stdout, stderr)."""
    b64 = base64.b64encode(script.encode()).decode()
    cmd = f"echo {b64} | base64 -d | docker exec -i -u 0 {container} sh"
    return run(cli, cmd, timeout)


# ── discovery ────────────────────────────────────────────────────────────────
def discover(cli) -> list[dict]:
    """Return [{name, image, port}] for CRS containers that have the override file."""
    rc, out, _ = run(cli, "docker ps --format '{{.Names}}|{{.Image}}|{{.Ports}}'")
    if rc != 0:
        return []
    found = []
    for line in out.splitlines():
        parts = line.split("|")
        if len(parts) < 2:
            continue
        name, image = parts[0].strip(), parts[1].strip()
        ports = parts[2] if len(parts) > 2 else ""
        if not (CRS_IMAGE_RE.search(image) or CRS_NAME_RE.search(name)):
            continue
        # confirm it is really a modsec proxy (override file present)
        _rc, o2, _ = run(cli, f"docker exec {name} sh -c 'test -f {OVERRIDE} && echo yes || echo no'")
        if "yes" not in o2:
            continue
        m = re.search(r"0\.0\.0\.0:(\d+)->", ports)
        found.append({"name": name, "image": image, "port": int(m.group(1)) if m else None})
    return found


def effective_mode(cli, container: str) -> str:
    """The last SecRuleEngine directive across base then override = the effective one."""
    rc, out, _ = run(
        cli,
        f"docker exec {container} sh -c "
        f"'cat {BASECONF} {OVERRIDE} 2>/dev/null | "
        f"grep -iE \"^[[:space:]]*SecRuleEngine\" | tail -1'",
    )
    m = re.search(r"SecRuleEngine\s+(\S+)", out, re.I)
    return m.group(1) if m else "unknown"


# ── set ──────────────────────────────────────────────────────────────────────
def _edit_script(mode_value: str) -> str:
    # Rewrite the override (as root): drop any prior SecRuleEngine line and any
    # controller/legacy managed markers, then append exactly one controller-managed
    # block. File ops only — nginx -t / reload run separately as the container's
    # default (nginx) user, because running them as root trips /tmp/nginx.pid.
    return f"""set -u
OVR={OVERRIDE}
test -f "$OVR" || {{ echo "NO_OVERRIDE"; exit 2; }}
BAK="$OVR.bak.$(date +%Y%m%d_%H%M%S)"
cp "$OVR" "$BAK" || {{ echo "BACKUP_FAILED"; exit 2; }}
awk '
  /{re.escape(START_MARK)}/ {{skip=1; next}}
  /{re.escape(END_MARK)}/   {{skip=0; next}}
  skip==1 {{next}}
  /Managed by set-modsecurity-detection-only.sh/ {{next}}
  /^[[:space:]]*SecRuleEngine/ {{next}}
  {{print}}
' "$OVR" > /tmp/ovr.$$ || {{ echo "AWK_FAILED"; cp "$BAK" "$OVR"; exit 2; }}
printf '%s\\nSecRuleEngine %s\\n%s\\n' '{START_MARK}' '{mode_value}' '{END_MARK}' >> /tmp/ovr.$$
cat /tmp/ovr.$$ > "$OVR"; rm -f /tmp/ovr.$$
echo "BAK=$BAK"
echo "EDIT_OK"
"""


def set_container(cli, container: str, mode_value: str, dry_run: bool) -> tuple[bool, str]:
    if dry_run:
        return True, f"would set SecRuleEngine {mode_value} (dry-run)"
    # phase 1 — edit the override as root
    rc, out, err = run_in_container(cli, container, _edit_script(mode_value))
    if "EDIT_OK" not in out:
        tail = (out + err).strip().splitlines()
        return False, f"edit failed ({tail[-1] if tail else f'rc={rc}'})"
    bak = next((ln[4:] for ln in out.splitlines() if ln.startswith("BAK=")), "")
    # phase 2 — validate + reload as the default (nginx) user
    rc2, out2, err2 = run(
        cli, f"docker exec {container} sh -c 'nginx -t && nginx -s reload && echo RELOAD_OK' 2>&1")
    if "RELOAD_OK" in out2:
        return True, f"set {mode_value}; nginx reloaded"
    # phase 3 — rollback as root (running config was never reloaded, so disk restore suffices)
    if bak:
        run_in_container(cli, container, f"cp '{bak}' '{OVERRIDE}'")
    nginx_err = next((ln for ln in (out2 + err2).splitlines() if "emerg" in ln or "error" in ln.lower()),
                     (out2 + err2).strip().splitlines()[-1] if (out2 + err2).strip() else "nginx failed")
    return False, f"nginx validate/reload failed, rolled back ({nginx_err[:120]})"


# ── verify (effective behaviour via a scanner-UA probe) ──────────────────────
def probe_block(host: str, port: int, timeout: int = 8) -> str:
    """CRS rule 913100 flags a scanner UA. Blocking => 403; detection/off => passes."""
    if not port:
        return "no-port"
    req = urllib.request.Request(f"http://{host}:{port}/",
                                 headers={"User-Agent": "sqlmap/1.7-probe"})
    try:
        r = urllib.request.urlopen(req, timeout=timeout)
        return f"{r.status} pass"
    except urllib.error.HTTPError as e:
        return f"{e.code} " + ("BLOCK" if e.code == 403 else "pass")
    except Exception as e:  # noqa: BLE001
        return f"err:{type(e).__name__}"


# ── per-host orchestration ───────────────────────────────────────────────────
def handle_host(octet: int, action: str, mode_value: str | None,
                dry_run: bool, password: str, timeout: int) -> dict:
    host = f"{HOST_PREFIX}{octet}"
    res = {"host": host, "ok": False, "containers": [], "error": None}
    try:
        cli = connect(host, password, timeout)
    except Exception as e:  # noqa: BLE001
        res["error"] = f"ssh: {type(e).__name__}: {e}"
        return res
    try:
        containers = discover(cli)
        if not containers:
            res["error"] = "no CRS containers found"
            res["ok"] = True
            return res
        for c in containers:
            row = {"name": c["name"], "port": c["port"]}
            if action == "status":
                row["mode"] = effective_mode(cli, c["name"])
            elif action == "set":
                ok, detail = set_container(cli, c["name"], mode_value, dry_run)
                row["result"] = detail
                row["mode"] = effective_mode(cli, c["name"]) if not dry_run else f"->{mode_value}"
                row["ok"] = ok
            elif action == "verify":
                row["probe"] = probe_block(host, c["port"])
                row["mode"] = effective_mode(cli, c["name"])
            res["containers"].append(row)
        res["ok"] = all(r.get("ok", True) for r in res["containers"])
    except Exception as e:  # noqa: BLE001
        res["error"] = f"{type(e).__name__}: {e}"
    finally:
        cli.close()
    return res


def parse_hosts(spec: str | None) -> list[int]:
    if not spec:
        return DEFAULT_OCTETS
    out: list[int] = []
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            out.extend(range(int(a), int(b) + 1))
        elif part:
            out.append(int(part))
    # normalise: accept full IPs or bare octets
    return [o if o < 256 else int(str(o).split(".")[-1]) for o in out]


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="ModSecurity fleet controller (.141-.160)")
    ap.add_argument("action", choices=["status", "set", "verify"])
    ap.add_argument("mode", nargs="?", choices=list(MODES), help="required for `set`")
    ap.add_argument("--hosts", help="octets/ranges e.g. 141-145,150 (default 141-160)")
    ap.add_argument("--password", help="SSH password (prefer $MODSEC_SSH_PASS / secret file)")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--timeout", type=int, default=15)
    ap.add_argument("--dry-run", action="store_true", help="for `set`: show, don't change")
    args = ap.parse_args(argv)

    if args.action == "set" and not args.mode:
        ap.error("`set` requires a mode: detection | on | off")
    mode_value = MODES.get(args.mode) if args.mode else None
    password = resolve_password(args.password)
    octets = parse_hosts(args.hosts)

    hdr = f"ModSecurity controller: {args.action}"
    if args.action == "set":
        hdr += f" {mode_value}" + (" (dry-run)" if args.dry_run else "")
    print(f"{hdr}  |  {len(octets)} hosts ({HOST_PREFIX}{octets[0]}..{octets[-1]})\n")

    results = []
    with cf.ThreadPoolExecutor(max_workers=args.workers) as pool:
        futs = {pool.submit(handle_host, o, args.action, mode_value,
                            args.dry_run, password, args.timeout): o for o in octets}
        for fut in cf.as_completed(futs):
            results.append(fut.result())

    results.sort(key=lambda r: int(r["host"].split(".")[-1]))
    ok_hosts = reachable = cont_total = cont_failed = 0
    for r in results:
        if r["error"] and not r["containers"]:
            print(f"  {r['host']:<16} ✗ {r['error']}")
            continue
        reachable += 1
        line = f"  {r['host']:<16}"
        for c in r["containers"]:
            cont_total += 1
            bits = [c["name"]]
            if "mode" in c:
                bits.append(f"mode={c['mode']}")
            if "probe" in c:
                bits.append(f"probe={c['probe']}")
            if "result" in c:
                bits.append(c["result"])
                if not c.get("ok"):
                    cont_failed += 1
            line += f"\n    - {' | '.join(bits)}"
        print(line)
        if r["ok"]:
            ok_hosts += 1

    print(f"\nsummary: {reachable}/{len(octets)} hosts reachable, "
          f"{cont_total} CRS containers, {cont_failed} failed, "
          f"{ok_hosts} hosts fully OK")
    return 0 if cont_failed == 0 and reachable > 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
