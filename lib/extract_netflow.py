"""NetFlow v5/v9-style bidirectional flow-record extractor (offline, from pcap).

Reads packets with `tshark -T fields`, aggregates them into bidirectional
5-tuple records using NetFlow-style timeouts (active 120 s / inactive 15 s,
matching flow_index so the views are comparable). No live exporter needed.

The canonical 5-tuple key is re-implemented here on purpose (NOT imported from
flow_index) so tests can assert the cross-view invariant independently.
"""
from __future__ import annotations

import csv
import io
import subprocess
from pathlib import Path

ACTIVE_TIMEOUT_SEC = 120.0
IDLE_TIMEOUT_SEC = 15.0

_FIELDS = ["frame.time_epoch", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport",
           "udp.srcport", "udp.dstport", "ip.proto", "ip.len", "tcp.flags"]
_FLAG_BITS = {"fin": 0x01, "syn": 0x02, "rst": 0x04, "psh": 0x08, "ack": 0x10, "urg": 0x20}


def canon_5tuple(src_ip: str, sport: int, dst_ip: str, dport: int, proto: int) -> str:
    lo, hi = sorted((f"{src_ip}:{sport}", f"{dst_ip}:{dport}"))
    return f"{lo}|{hi}|{proto}"


def read_packets(pcap_path: "str | Path") -> list[dict]:
    cmd = ["tshark", "-r", str(pcap_path), "-n", "-T", "fields", "-E", "separator=\t",
           "-E", "occurrence=f", "-E", "quote=n"]
    for f in _FIELDS:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    pkts = []
    for row in csv.reader(io.StringIO(out), delimiter="\t"):
        if len(row) < len(_FIELDS):
            continue
        t, src, dst, tsp, tdp, usp, udp_, proto, iplen, flags = row[:len(_FIELDS)]
        if not (t and src and dst):
            continue
        try:
            pkts.append({
                "t": float(t), "src": src, "dst": dst,
                "sport": int(tsp or usp or 0), "dport": int(tdp or udp_ or 0),
                "proto": int(proto or 0), "bytes": int(iplen or 0),
                "flags": int(flags, 16) if flags else 0,
            })
        except ValueError:
            continue
    return pkts


def aggregate(packets: list[dict], active_timeout: float = ACTIVE_TIMEOUT_SEC,
              idle_timeout: float = IDLE_TIMEOUT_SEC) -> list[dict]:
    """Aggregate time-ordered packets into bidirectional flow records."""
    open_: dict[str, dict] = {}
    done: list[dict] = []
    for p in sorted(packets, key=lambda x: x["t"]):
        key = canon_5tuple(p["src"], p["sport"], p["dst"], p["dport"], p["proto"])
        r = open_.get(key)
        if r is not None and (p["t"] - r["end"] > idle_timeout or p["t"] - r["start"] > active_timeout):
            done.append(open_.pop(key))
            r = None
        if r is None:
            r = {"canon_5tuple": key, "src_ip": p["src"], "dst_ip": p["dst"],
                 "sport": p["sport"], "dport": p["dport"], "proto": p["proto"],
                 "start": p["t"], "end": p["t"],
                 "fwd_pkts": 0, "fwd_bytes": 0, "rev_pkts": 0, "rev_bytes": 0,
                 "tcp_flags_or": 0, **{f"flags_{n}": 0 for n in _FLAG_BITS}}
            open_[key] = r
        fwd = (p["src"], p["sport"]) == (r["src_ip"], r["sport"])
        r["fwd_pkts" if fwd else "rev_pkts"] += 1
        r["fwd_bytes" if fwd else "rev_bytes"] += p["bytes"]
        r["end"] = p["t"]
        if p["proto"] == 6:
            r["tcp_flags_or"] |= p["flags"]
            for n, bit in _FLAG_BITS.items():
                if p["flags"] & bit:
                    r[f"flags_{n}"] += 1
    done.extend(open_.values())
    for r in done:
        r["duration"] = r["end"] - r["start"]
    return sorted(done, key=lambda r: r["start"])


def extract_netflow(pcap_path: "str | Path", **kw) -> list[dict]:
    return aggregate(read_packets(pcap_path), **kw)
