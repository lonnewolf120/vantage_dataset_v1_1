#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Derive the S18 Log4Shell confirmed-RCE manifest (+sidecar) from the victim pcaps.

Purely offline: reads pcaps_victim/c1r-exploit-s18-rce/192.0.2.{149,150}.pcap with tshark.
Window per fire = [SYN of the inbound :8086 connection, last packet before the next inbound SYN].
Outputs manifests/manifest_c1r_exploit_s18rce.jsonl (schema-1.1.0 clean) and
manifests/manifest_c1r_exploit_s18rce.sidecar.jsonl (derived_from + rce_evidence + framework).
"""
from __future__ import annotations
import datetime as dt, hashlib, json, subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
D = ROOT / "pipeline_code/artifacts/pcaps_victim/c1r-exploit-s18-rce"
M = ROOT / "pipeline_code/artifacts/manifests"
ATT, TOKEN = "203.0.113.66", "991335d0d08b28f7"
SRC_NAME = {"203.0.113.68": "attacker-src-68", "203.0.113.69": "attacker-src-69"}


def utc(t: float) -> str:
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).isoformat()


def rows(pcap: Path):
    out = subprocess.run(["tshark", "-r", str(pcap), "-T", "fields", "-e", "frame.time_epoch", "-e", "ip.src",
                          "-e", "ip.dst", "-e", "tcp.dstport", "-e", "tcp.len", "-e", "http.request.uri",
                          "-e", "tcp.flags.syn", "-e", "tcp.flags.ack"], capture_output=True, text=True, check=True).stdout
    return [l.split("\t") for l in out.splitlines()]


def sha(e: dict) -> str:
    c = json.loads(json.dumps(e)); c["provenance"]["entry_sha256"] = ""
    return hashlib.sha256(json.dumps(c, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def main() -> None:
    entries, side = [], []
    fires = []
    for octet in (149, 150):
        r = rows(D / f"192.0.2.{octet}.pcap")
        syns = [float(x[0]) for x in r if x[3] == "8086" and x[6] in ("1", "True") and x[7] in ("0", "False", "")
                and x[1].startswith("203.0.113.")]
        for i, s in enumerate(syns):
            e = syns[i + 1] if i + 1 < len(syns) else float("inf")
            win = [x for x in r if s <= float(x[0]) < e]
            src = next(x[1] for x in win if x[3] == "8086")
            ev = {
                "token": TOKEN,
                "outbound_ldap_pkts": sum(1 for x in win if x[2] == ATT and x[3] == "1389"),
                "outbound_ldap_data_pkts": sum(1 for x in win if x[2] == ATT and x[3] == "1389" and x[4] not in ("", "0")),
                "exploit_class_gets": sum(1 for x in win if x[2] == ATT and x[5] == "/Exploit.class"),
                "token_callback_gets": sum(1 for x in win if x[2] == ATT and TOKEN in x[5]),
            }
            fires.append((i + 1, octet, src, s, max(float(x[0]) for x in win), ev))
    tmpl = next(json.loads(l) for l in (M / "manifest_c1r_exploit.jsonl").read_text().splitlines() if '"scenario_id": "S18"' in l)
    assert tmpl["scenario_id"] == "S18"
    for rnd, octet, src, s, e, ev in sorted(fires, key=lambda f: (f[0], f[1])):
        assert all(ev[k] >= 1 for k in ("outbound_ldap_pkts", "exploit_class_gets", "token_callback_gets"))
        x = json.loads(json.dumps(tmpl))
        x.update({"entry_id": f"c1r:S18:r{rnd}:{octet}:0001", "round": rnd, "start_utc": utc(s), "end_utc": utc(e),
                  "victim_ips": [f"192.0.2.{octet}"], "source_ips": [src], "attacker_ip": src,
                  "attempt_outcome": "success", "exit_code": 0,
                  "notes": (f"success/rce_confirmed: out-of-band token {TOKEN} callback victim->{ATT}:8888 in pcap + "
                            f"attacker_http.log; JNDI ldap://{ATT}:1389/Exploit via X-Api-Version; src={SRC_NAME[src]}"),
                  "tool_config": {"profile": "c1r-exploit-s18-rce", "runlog": "attacker_http.log"},
                  "expected_capture_session": "c1r-exploit-s18-rce",
                  "outcome_derivation": {"derived_from": "manual", "rule_id": "c1r-s18-rce-oob-token-v1",
                                         "derived_utc": dt.datetime.now(dt.timezone.utc).isoformat()}})
        x["provenance"]["written_utc"] = x["outcome_derivation"]["derived_utc"]
        x["provenance"]["entry_sha256"] = sha(x)
        entries.append(x)
        side.append({"entry_id": x["entry_id"], "derived_from": "pcap+attacker_callback", "failure_mode": "",
                     "per_victim_outcome": {f"192.0.2.{octet}": "success"}, "outcome_class": "success",
                     "objective_confirmed": True, "source_container": SRC_NAME[src],
                     "source_arm": "heterogeneous", "supersedes": f"manifest_c1r_exploit.jsonl::{x['entry_id']}",
                     "rce_evidence": ev,
                     "framework": {"attack": "T1190", "tactic": "TA0001", "owasp": "A06:2021", "cwe": "CWE-502",
                                   "cwe_secondary": ["CWE-20", "CWE-917"], "capec": "CAPEC-242"}})
    (M / "manifest_c1r_exploit_s18rce.jsonl").write_text("".join(json.dumps(e) + "\n" for e in entries))
    (M / "manifest_c1r_exploit_s18rce.sidecar.jsonl").write_text("".join(json.dumps(e) + "\n" for e in side))
    for e, s in zip(entries, side):
        print(e["entry_id"], e["start_utc"], e["end_utc"], e["source_ips"][0], s["rce_evidence"])


if __name__ == "__main__":
    main()
