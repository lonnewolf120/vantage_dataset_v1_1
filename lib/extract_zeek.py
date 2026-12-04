"""Zeek conn.log wrapper. Degrades gracefully when Zeek is not installed.

extract_zeek(pcap) -> {"status": "ok"|"unavailable"|"error", "reason": str, "records": [...]}
Never raises for a missing binary.
"""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

_PROTO = {"tcp": 6, "udp": 17, "icmp": 1, "icmp6": 58}


def canon_5tuple(src_ip, sport, dst_ip, dport, proto) -> str:
    lo, hi = sorted((f"{src_ip}:{sport}", f"{dst_ip}:{dport}"))
    return f"{lo}|{hi}|{proto}"


def parse_conn_log(text: str) -> list[dict]:
    """Parse a Zeek TSV conn.log into records with a canonical 5-tuple key."""
    fields: list[str] = []
    out = []
    for line in text.splitlines():
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
        elif line.startswith("#") or not line.strip():
            continue
        elif fields:
            d = dict(zip(fields, line.split("\t")))
            proto = _PROTO.get(d.get("proto", ""), 0)
            try:
                sp, dp = int(d["id.orig_p"]), int(d["id.resp_p"])
            except (KeyError, ValueError):
                continue
            out.append({"uid": d.get("uid"), "ts": float(d["ts"]), "proto": proto,
                        "src_ip": d["id.orig_h"], "dst_ip": d["id.resp_h"],
                        "sport": sp, "dport": dp,
                        "canon_5tuple": canon_5tuple(d["id.orig_h"], sp, d["id.resp_h"], dp, proto)})
    return out


def extract_zeek(pcap_path: "str | Path", timeout: int = 600) -> dict:
    exe = shutil.which("zeek")
    if not exe:
        return {"status": "unavailable", "reason": "zeek unavailable (not on PATH)", "records": []}
    with tempfile.TemporaryDirectory() as td:
        try:
            subprocess.run([exe, "-C", "-r", str(Path(pcap_path).resolve())], cwd=td,
                           capture_output=True, text=True, check=True, timeout=timeout)
            log = Path(td) / "conn.log"
            recs = parse_conn_log(log.read_text()) if log.exists() else []
        except (subprocess.SubprocessError, OSError) as e:
            return {"status": "error", "reason": f"zeek failed: {e}", "records": []}
    return {"status": "ok", "reason": "", "records": recs}
