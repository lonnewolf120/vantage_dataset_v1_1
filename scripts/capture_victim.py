#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Victim-side packet capture for the VANTAGE-NIDS dataset.

Attacks originate from ipvlan containers (203.0.113.68/.69/.70) and from Red VMs
(203.0.113.64/.65/.66) whose egress the host cannot reliably sniff. The reliable,
methodology-sound capture point is the VICTIM host itself -- which is where a NIDS actually sits.
This tool SSHes to each target VM (labadmin) and runs a bounded `tcpdump` there, then collects
the pcaps (and tcpdump's own log, for the kernel-drop count) back.

    # start a bounded capture on the hosts under attack (self-terminates after --duration)
    uv run pipeline_code/scripts/capture_victim.py start --session c1r-run1 --hosts 142 --duration 45

    # ... run the attack campaign against those hosts ...

    # pull the pcaps + logs back into artifacts/pcaps_victim/<session>/
    uv run pipeline_code/scripts/capture_victim.py collect --session c1r-run1 --hosts 142

SSH password resolution: --password, $MODSEC_SSH_PASS, pipeline_code/config/.modsec_secret.

Capture design (corrected 2026-10-18 after the cap01 diagnostic + advisor review):
  * `-i <iface>` on the victim's PHYSICAL NIC (ens160), NOT `-i any` -- `-i any` duplicates every
    docker-published-port packet into a pre-DNAT (victim:8081) and post-DNAT (172.x:80) leg.
  * A HOST-based, BIDIRECTIONAL filter `host <victim> and not host <control>`:
      - catches spoofed-source floods (hping3 --rand-source, S21), ICMP floods (S29, no port),
        and UDP floods (S27, port 53) that the old src-net+port-list filter silently dropped;
      - captures the victim's REPLIES (SYN-ACK / RST / HTTP response) -- required for the
        backward-direction flow features and for D1 response-based success confirmation;
      - excludes our own SSH/control plane (203.0.113.22) so the capture is not polluted by it.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]           # pipeline_code/
SECRET = BASE / "config" / ".modsec_secret"
SSH_USER = "labadmin"
HOST_PREFIX = "192.0.2."
OUT_DIR = BASE / "artifacts" / "pcaps_victim"
CONTROL_HOST = "203.0.113.22"     # this controller; never capture our own SSH/control plane
DEFAULT_IFACE = "ens160"          # Blue VulnWeb physical NIC (verified on .142; CLAUDE.md §3.2)
SSH_OPTS = ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=8", "-o", "LogLevel=ERROR"]


def default_filter(victim: str) -> str:
    """Host-based bidirectional BPF, built per victim (see module docstring)."""
    return f"host {victim} and not host {CONTROL_HOST}"


def password(cli: str | None) -> str:
    if cli:
        return cli
    if os.environ.get("MODSEC_SSH_PASS"):
        return os.environ["MODSEC_SSH_PASS"]
    if SECRET.exists():
        return SECRET.read_text().strip()
    sys.exit(f"no password: --password, $MODSEC_SSH_PASS, or {SECRET}")


def _ssh(host: str, pw: str, cmd: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["sshpass", "-e", "ssh", *SSH_OPTS, f"{SSH_USER}@{host}", cmd],
                          capture_output=True, text=True, timeout=timeout,
                          env={**os.environ, "SSHPASS": pw})


def _scp(host: str, pw: str, remote: str, local: Path, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(["sshpass", "-e", "scp", *SSH_OPTS, f"{SSH_USER}@{host}:{remote}", str(local)],
                          capture_output=True, text=True, timeout=timeout,
                          env={**os.environ, "SSHPASS": pw})


def octets(spec: str) -> list[int]:
    out: list[int] = []
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            out.extend(range(int(a), int(b) + 1))
        elif part:
            out.append(int(part))
    return [o if o < 256 else int(str(o).split(".")[-1]) for o in out]


def remote_pcap(session: str, octet: int) -> str:
    return f"/tmp/vantage_{session}_{octet}.pcap"


def remote_log(session: str, octet: int) -> str:
    return f"/tmp/vantage_{session}_{octet}.log"


def cmd_start(args) -> int:
    pw = password(args.password)
    print(f"capture start: session={args.session} duration={args.duration}s "
          f"iface={args.iface} hosts={args.hosts}\n"
          f"filter template: {args.filter or default_filter('<victim>')}\n")
    ok = 0
    hosts = octets(args.hosts)
    extra = parse_extra(args.extra_iface)
    for o in hosts:
        host = f"{HOST_PREFIX}{o}"
        filt = args.filter or default_filter(host)
        rp = remote_pcap(args.session, o)
        lg = remote_log(args.session, o)
        # physical NIC (not -i any) to avoid docker pre/post-DNAT duplicate legs; host filter
        # catches spoofed-source + ICMP/UDP floods AND the victim's replies, minus control traffic.
        launch = (f"sudo -n rm -f {rp} {lg}; "
                  f"nohup sudo -n timeout {args.duration} tcpdump -i {args.iface} -n -s 0 '{filt}' "
                  f"-w {rp} >{lg} 2>&1 & echo started")
        try:
            _ssh(host, pw, launch)
            # multi-homed victim (e.g. .142 gained ens192, requests ingress there while replies leave ens160):
            # one extra tcpdump per extra NIC, merged on collect so the pcap stays bidirectional.
            for ifc in extra.get(o, []):
                erp, elg = f"{rp}.{ifc}", f"{lg}.{ifc}"
                _ssh(host, pw, f"sudo -n rm -f {erp} {elg}; nohup sudo -n timeout {args.duration} tcpdump -i {ifc} -n -s 0 "
                               f"'{filt}' -w {erp} >{elg} 2>&1 & echo started")
                print(f"  {host:<16} + extra iface {ifc}")
            chk = _ssh(host, pw, "pgrep -x tcpdump >/dev/null && echo yes || echo no")
            up = "yes" in chk.stdout
            print(f"  {host:<16} {'running' if up else 'NOT RUNNING'}  (filter: {filt})")
            ok += 1 if up else 0
        except Exception as e:  # noqa: BLE001
            print(f"  {host:<16} error: {e}")
    print(f"\n{ok}/{len(hosts)} captures running. They self-stop after "
          f"{args.duration}s; run `collect` to pull pcaps + logs.")
    return 0 if ok else 1


def parse_extra(specs) -> dict[int, list[str]]:
    """--extra-iface 142:ens192 (repeatable) -> {142: ['ens192']}"""
    out: dict[int, list[str]] = {}
    for sp in specs or []:
        o, ifc = sp.split(":", 1)
        out.setdefault(int(o), []).append(ifc)
    return out


def cmd_collect(args) -> int:
    pw = password(args.password)
    dest = OUT_DIR / args.session
    dest.mkdir(parents=True, exist_ok=True)
    print(f"collect: session={args.session} -> {dest}\n")
    total = 0
    for o in octets(args.hosts):
        host = f"{HOST_PREFIX}{o}"
        rp = remote_pcap(args.session, o)
        lg = remote_log(args.session, o)
        local = dest / f"{host}.pcap"
        local_log = dest / f"{host}.log"
        try:
            r = _scp(host, pw, rp, local)
            # tcpdump's own log holds the "N packets captured / dropped by kernel" summary --
            # the only way to tell "flood didn't land" apart from "the capture dropped it" (D4).
            _scp(host, pw, lg, local_log)
            for ifc in parse_extra(args.extra_iface).get(o, []):
                ep = dest / f"{host}.{ifc}.pcap"
                _scp(host, pw, f"{rp}.{ifc}", ep)
                _scp(host, pw, f"{lg}.{ifc}", dest / f"{host}.{ifc}.log")
                if ep.exists() and ep.stat().st_size > 24 and local.exists():
                    base = dest / f"{host}.{args.iface}.pcap"
                    local.rename(base)
                    subprocess.run(["mergecap", "-w", str(local), str(base), str(ep)], check=True)
                    # drop-count lines of every NIC must live in the main .log so the zero-drop check covers all of them
                    with local_log.open("a") as lf:
                        for xl in ((dest / f"{host}.{ifc}.log"),):
                            lf.write(f"\n[extra iface {ifc}]\n" + xl.read_text())
            if local.exists() and local.stat().st_size > 0:
                cnt = _ssh(host, pw, f"sudo -n tcpdump -r {rp} 2>/dev/null | wc -l").stdout.strip()
                drops = ""
                if local_log.exists():
                    drops = " | ".join(l.strip() for l in local_log.read_text().splitlines()
                                       if "captured" in l or "dropped" in l) or "(no drop line)"
                print(f"  {host:<16} {local.stat().st_size:>10} bytes  ~{cnt} pkts  {drops}")
                total += 1
            else:
                print(f"  {host:<16} no pcap ({r.stderr.strip()[:60]})")
        except Exception as e:  # noqa: BLE001
            print(f"  {host:<16} error: {e}")
    print(f"\ncollected {total} pcaps (+ logs) into {dest}")
    return 0 if total else 1


def cmd_stop(args) -> int:
    """Force-stop captures early (they otherwise self-terminate at --duration)."""
    pw = password(args.password)
    for o in octets(args.hosts):
        host = f"{HOST_PREFIX}{o}"
        _ssh(host, pw, "sudo -n pkill -x tcpdump 2>/dev/null; echo stopped")
        print(f"  {host:<16} stopped")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="victim-side pcap capture for VANTAGE-NIDS")
    sub = ap.add_subparsers(dest="action", required=True)
    for name, fn, extra in (("start", cmd_start, True), ("collect", cmd_collect, False),
                            ("stop", cmd_stop, False)):
        sp = sub.add_parser(name)
        sp.add_argument("--session", required=True)
        sp.add_argument("--hosts", required=True, help="octets/ranges e.g. 141,142 or 141-160")
        sp.add_argument("--password")
        if extra:
            sp.add_argument("--duration", type=int, default=300, help="capture seconds (self-stop)")
            sp.add_argument("--iface", default=DEFAULT_IFACE, help="capture interface (physical NIC)")
            sp.add_argument("--filter", help="override the per-host BPF filter")
        if extra or name == "collect":
            sp.add_argument("--extra-iface", action="append", default=[], metavar="OCTET:IFACE",
                            help="additional NIC on a multi-homed victim, e.g. 142:ens192 (repeatable)")
        if name == "collect":
            sp.add_argument("--iface", default=DEFAULT_IFACE)
        sp.set_defaults(func=fn)
    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
