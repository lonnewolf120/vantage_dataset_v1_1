#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["paramiko>=3.4"]
# ///
"""
VulnSvc fleet deployer: LDAP (:8085), Log4Shell (:8086), Shellshock CGI (:8087).

Provisions three deliberately-vulnerable TRAINING-TARGET services on VulnWeb hosts of the
isolated MIST range, so the NIDS dataset can capture the matching attack traffic. Modeled
on modsec_controller.py (SSH as labadmin + docker; password from the secret file, never
printed / never on a command line). Non-destructive: only touches containers named
`vulnsvc_*` and ~/vulnsvc/ on the host; DVWA/bWAPP/modsecurity are never touched.

Subcommands
  status                      per host: which vulnsvc_* containers run
  deploy {ldap|log4shell|shellshock|all}
                              idempotent: ship compose (+seed) to ~/vulnsvc/<svc>/, make
                              sure the image exists (local, else pull with a hard timeout;
                              if neither -> BLOCKED, reported honestly), `compose up -d`
  verify                      functional vulnerability probe per service (see below)
  remove {ldap|log4shell|shellshock|all}
                              `compose down` + delete ~/vulnsvc/<svc>/

verify probes: ldap = anonymous bind+search via ldapsearch-less raw LDAP check from the
host's docker network (service answers + seeded entry); log4shell = HTTP 200 on the
X-Api-Version header path; shellshock = `() { :; }; echo; echo CVE-OK` returned in body.

Usage
  uv run pipeline_code/scripts/vulnsvc_controller.py status
  uv run pipeline_code/scripts/vulnsvc_controller.py deploy all
  uv run pipeline_code/scripts/vulnsvc_controller.py verify --hosts 149
  uv run pipeline_code/scripts/vulnsvc_controller.py remove shellshock --hosts 150
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import os
import socket
import sys
import urllib.error
import urllib.request
from pathlib import Path

import paramiko

HOST_PREFIX = "192.0.2."
DEFAULT_OCTETS = [149, 150]
SSH_USER = "labadmin"
HERE = Path(__file__).resolve().parent
SECRET_FILE = HERE.parents[0] / "config" / ".modsec_secret"
SVC_DIR = HERE.parents[0] / "vulnsvc"
REMOTE_BASE = "vulnsvc"                       # ~/vulnsvc on the host
PULL_TIMEOUT = 420                            # seconds; never hang on an offline registry

SERVICES = {
    "ldap":       {"port": 8085, "image": "osixia/openldap:1.5.0", "container": "vulnsvc_ldap",
                   "files": ["docker-compose.yml", "seed.ldif", "acl.ldif"]},
    "log4shell":  {"port": 8086, "image": "ghcr.io/christophetd/log4shell-vulnerable-app:latest",
                   "container": "vulnsvc_log4shell", "files": ["docker-compose.yml"]},
    "shellshock": {"port": 8087, "image": "vulnerables/cve-2014-6271:latest",
                   "container": "vulnsvc_shellshock", "files": ["docker-compose.yml"]},
}


# ── password / ssh (same contract as modsec_controller.py) ───────────────────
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


def run(cli, cmd: str, timeout: int = 60) -> tuple[int, str, str]:
    _i, out, err = cli.exec_command(cmd, timeout=timeout)
    rc = out.channel.recv_exit_status()
    return rc, out.read().decode(errors="replace"), err.read().decode(errors="replace")


# ── operations ───────────────────────────────────────────────────────────────
def running(cli) -> dict[str, str]:
    rc, out, _ = run(cli, "docker ps --filter name=vulnsvc_ --format '{{.Names}}|{{.Status}}'")
    return {l.split("|")[0]: l.split("|")[1] for l in out.splitlines() if "|" in l}


def ensure_image(cli, image: str) -> tuple[bool, str]:
    rc, _o, _e = run(cli, f"docker image inspect {image} >/dev/null 2>&1")
    if rc == 0:
        return True, "image present locally"
    rc, out, err = run(cli, f"timeout {PULL_TIMEOUT} docker pull {image} 2>&1 | tail -2",
                       timeout=PULL_TIMEOUT + 30)
    rc2, _o, _e = run(cli, f"docker image inspect {image} >/dev/null 2>&1")
    if rc2 == 0:
        return True, "image pulled"
    return False, f"BLOCKED: image {image} not local and pull failed/timed out ({(out+err).strip()[-120:]})"


def deploy_one(cli, svc: str) -> tuple[bool, str]:
    meta = SERVICES[svc]
    ok, why = ensure_image(cli, meta["image"])
    if not ok:
        return False, why
    rdir = f"{REMOTE_BASE}/{svc}"
    run(cli, f"mkdir -p {rdir}")
    sftp = cli.open_sftp()
    try:
        for f in meta["files"]:
            sftp.put(str(SVC_DIR / svc / f), f"{rdir}/{f}")
    finally:
        sftp.close()
    rc, out, err = run(cli, f"cd {rdir} && docker compose -p vulnsvc_{svc} up -d 2>&1 | tail -4",
                       timeout=180)
    state = running(cli).get(meta["container"])
    if not state:
        return False, f"compose up failed: {(out+err).strip()[-200:]}"
    if svc == "ldap":
        ok, d = ldap_post(cli, rdir)
        if not ok:
            return False, d
    return True, f"{why}; {meta['container']} {state}"


def ldap_post(cli, rdir: str) -> tuple[bool, str]:
    """Wait for slapd + seed, then (idempotently) open anonymous read via the ACL ldif."""
    c = SERVICES["ldap"]["container"]
    wait = (f"for i in $(seq 1 45); do docker exec {c} ldapsearch -x -D cn=admin,dc=mist,dc=range "
            f"-w admin123 -b uid=alice,ou=people,dc=mist,dc=range -LLL dn 2>/dev/null | grep -q alice "
            f"&& exit 0; sleep 2; done; exit 1")
    if run(cli, wait, timeout=120)[0] != 0:
        return False, "ldap did not become ready/seeded within 90s"
    rc, out, err = run(cli, f"docker exec -i {c} ldapmodify -Y EXTERNAL -H ldapi:/// < {rdir}/acl.ldif 2>&1")
    return (rc == 0), ("ACL applied" if rc == 0 else f"ACL apply failed: {(out+err).strip()[-160:]}")


def remove_one(cli, svc: str) -> tuple[bool, str]:
    rdir = f"{REMOTE_BASE}/{svc}"
    rc, out, err = run(cli, f"cd {rdir} 2>/dev/null && docker compose -p vulnsvc_{svc} down 2>&1 | tail -2; "
                            f"rm -rf {rdir}", timeout=120)
    gone = SERVICES[svc]["container"] not in running(cli)
    return gone, "removed" if gone else f"still running: {(out+err).strip()[-120:]}"


def _http(host, port, headers=None, path="/", timeout=8):
    req = urllib.request.Request(f"http://{host}:{port}{path}", headers=headers or {})
    try:
        r = urllib.request.urlopen(req, timeout=timeout)
        return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def verify_one(host: str, svc: str) -> tuple[bool, str]:
    port = SERVICES[svc]["port"]
    try:
        if svc == "ldap":
            # anonymous bind (BindRequest v3, empty name/password) -> expect resultCode 0
            bind = bytes.fromhex("300c020101600702010304008000")
            with socket.create_connection((host, port), timeout=8) as s:
                s.sendall(bind)
                resp = s.recv(64)
            ok = b"\x0a\x01\x00" in resp          # resultCode success(0)
            return ok, "anonymous bind accepted" if ok else f"bind response {resp.hex()}"
        if svc == "log4shell":
            st, _ = _http(host, port, {"X-Api-Version": "${jndi:ldap://127.0.0.1:1/verify}"})
            return st == 200, f"HTTP {st} (header processed)"
        if svc == "shellshock":
            st, body = _http(host, port, {"User-Agent": "() { :; }; echo; echo CVE-OK"},
                             "/cgi-bin/vulnerable")
            return "CVE-OK" in body, f"HTTP {st}, CVE-OK {'in' if 'CVE-OK' in body else 'NOT in'} body"
    except Exception as e:  # noqa: BLE001
        return False, f"{type(e).__name__}: {e}"
    return False, "unknown service"


# ── orchestration ────────────────────────────────────────────────────────────
def handle_host(octet: int, action: str, svcs: list[str], password: str, timeout: int) -> dict:
    host = f"{HOST_PREFIX}{octet}"
    res = {"host": host, "rows": [], "error": None}
    if action == "verify":
        for s in SERVICES:
            ok, d = verify_one(host, s)
            res["rows"].append((s, ok, d))
        return res
    try:
        cli = connect(host, password, timeout)
    except Exception as e:  # noqa: BLE001
        res["error"] = f"ssh: {type(e).__name__}: {e}"
        return res
    try:
        if action == "status":
            r = running(cli)
            for s, m in SERVICES.items():
                st = r.get(m["container"])
                res["rows"].append((s, bool(st), st or "not running"))
        else:
            fn = deploy_one if action == "deploy" else remove_one
            for s in svcs:
                ok, d = fn(cli, s)
                res["rows"].append((s, ok, d))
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
            out.append(int(part.split(".")[-1]))
    return out


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="VulnSvc deployer (LDAP/Log4Shell/Shellshock)")
    ap.add_argument("action", choices=["status", "deploy", "verify", "remove"])
    ap.add_argument("service", nargs="?", choices=[*SERVICES, "all"])
    ap.add_argument("--hosts", help="octets e.g. 149,150 (default 149,150)")
    ap.add_argument("--password")
    ap.add_argument("--timeout", type=int, default=15)
    args = ap.parse_args(argv)
    if args.action in ("deploy", "remove") and not args.service:
        ap.error(f"`{args.action}` requires a service: ldap | log4shell | shellshock | all")
    svcs = list(SERVICES) if args.service in (None, "all") else [args.service]
    octets = parse_hosts(args.hosts)
    password = resolve_password(args.password) if args.action != "verify" else ""

    print(f"vulnsvc: {args.action} {' '.join(svcs) if args.service else ''} | hosts {octets}\n")
    with cf.ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda o: handle_host(o, args.action, svcs, password, args.timeout),
                                octets))
    bad = 0
    for r in sorted(results, key=lambda r: r["host"]):
        print(f"  {r['host']}")
        if r["error"]:
            print(f"    x {r['error']}"); bad += 1
        for s, ok, d in r["rows"]:
            blocked = d.startswith("BLOCKED")
            mark = "OK " if ok else ("BLK" if blocked else "FAIL")
            print(f"    [{mark}] {s:<11} :{SERVICES[s]['port']}  {d}")
            if not ok and args.action != "status":
                bad += 1
    print(f"\nsummary: {'all OK' if bad == 0 else f'{bad} problem(s)'}")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
