"""VANTAGE-NIDS canonical flow index.

Implements flow-index.spec.md §1 (canonical columns), §1.1 (labeling join),
§3.2 (flow_id formula), and the D10/D11 settled decisions. Reuses
lib/outcome.py for attempt_outcome/attack_taxonomy derivation -- outcome
logic is NOT reimplemented here.

Pipeline:
    packets  = read_pcap_fields(pcap_path)              # one segment
    flows    = cut_flows(packets, capture_session=...)   # bidirectional 5-tuple flows
    entries  = prepare_entries(manifest_entries)          # entry_id + epoch windows
    rows     = [assemble_row(f, entries, rules, matrix, logs_dir) for f in flows]
"""
from __future__ import annotations

import csv
import hashlib
import io
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import outcome as O

ACTIVE_TIMEOUT_SEC = 120.0
IDLE_TIMEOUT_SEC = 15.0

_SESSION_RE = re.compile(r"^(?P<session>.+?)\.pcap\d*$")

_TSHARK_FIELDS = [
    "frame.time_epoch", "ip.src", "ip.dst",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "ip.proto", "frame.number",
]


# ── §0 pcap reading ──────────────────────────────────────────────────────────
def capture_session_of(pcap_path: "str | Path") -> str:
    """Rotation group a segment belongs to: 'capture_20260928_145656.pcap002'
    -> 'capture_20260928_145656'. Segments sharing a session are the same
    capture; flows never merge across sessions (D10 capture_session field)."""
    name = Path(pcap_path).name
    m = _SESSION_RE.match(name)
    return m.group("session") if m else name


def read_pcap_fields(pcap_path: "str | Path") -> list[dict]:
    """Read one pcap segment via `tshark -T fields` into packet dicts:
    {pcap_file, frame_number, epoch_time, src_ip, dst_ip, sport, dport, proto}.
    Non-IP frames (no ip.src) are dropped. ICMP (proto=1, no ports) gets
    sport=dport=0 so it still canonicalizes."""
    pcap_path = Path(pcap_path)
    cmd = [
        "tshark", "-r", str(pcap_path), "-n", "-T", "fields",
        "-E", "separator=\t", "-E", "occurrence=f", "-E", "quote=n",
    ]
    for f in _TSHARK_FIELDS:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    pcap_name = pcap_path.name
    packets = []
    reader = csv.reader(io.StringIO(out), delimiter="\t")
    for row in reader:
        if len(row) < 9:
            continue
        t, src, dst, tsp, tdp, usp, udp_, proto, fno = row[:9]
        if not src or not dst or not t:
            continue
        try:
            epoch = float(t)
        except ValueError:
            continue
        sport = tsp or usp or "0"
        dport = tdp or udp_ or "0"
        try:
            proto_i = int(proto) if proto else 0
            sport_i = int(sport) if sport else 0
            dport_i = int(dport) if dport else 0
            fno_i = int(fno)
        except ValueError:
            continue
        packets.append({
            "pcap_file": pcap_name,
            "frame_number": fno_i,
            "epoch_time": epoch,
            "src_ip": src,
            "dst_ip": dst,
            "sport": sport_i,
            "dport": dport_i,
            "proto": proto_i,
        })
    return packets


# ── §3.2 canonical 5-tuple / flow_id ─────────────────────────────────────────
def canon_5tuple(src_ip: str, sport: int, dst_ip: str, dport: int, proto: int) -> str:
    """Sort the two ip:port endpoints lexicographically, append protocol, so a
    bidirectional flow hashes identically regardless of extractor-assigned
    direction (spec §3.2)."""
    ep_a = f"{src_ip}:{sport}"
    ep_b = f"{dst_ip}:{dport}"
    lo, hi = sorted((ep_a, ep_b))
    return f"{lo}|{hi}|{proto}"


def compute_flow_id(flow: dict) -> str:
    """flow_id = sha1(canon_5tuple | epoch_start_us | capture_session |
    first_frame_index)[:16] (D10). first_frame_index is the frame number of
    the flow's first packet within segments[0]."""
    canon = canon_5tuple(flow["src_ip"], flow["sport"], flow["dst_ip"], flow["dport"], flow["proto"])
    epoch_start_us = int(round(flow["epoch_start"] * 1e6))
    capture_session = flow["capture_session"]
    first_frame_index = flow["segments"][0]["first_frame"]
    key = f"{canon}|{epoch_start_us}|{capture_session}|{first_frame_index}"
    return hashlib.sha1(key.encode("utf-8")).hexdigest()[:16]


# ── flow cutting (120s active / 15s idle timeout) ────────────────────────────
def cut_flows(packets: list[dict], capture_session: str,
              active_timeout: float = ACTIVE_TIMEOUT_SEC,
              idle_timeout: float = IDLE_TIMEOUT_SEC) -> list[dict]:
    """Cut canonical bidirectional 5-tuple flows from a time-ordered packet
    stream (one or more segments of ONE capture_session). A flow is closed and
    a new one opened for the same canon_5tuple when the inter-packet gap
    exceeds idle_timeout, or when the running flow duration would exceed
    active_timeout. Direction (src_ip/dst_ip/sport/dport) is taken from the
    flow's first packet.
    """
    ordered = sorted(packets, key=lambda p: (p["epoch_time"], p["frame_number"]))
    open_flows: dict[str, dict] = {}
    closed: list[dict] = []

    def _close(key):
        f = open_flows.pop(key)
        closed.append(f)

    for p in ordered:
        key = canon_5tuple(p["src_ip"], p["sport"], p["dst_ip"], p["dport"], p["proto"])
        f = open_flows.get(key)
        if f is not None:
            gap = p["epoch_time"] - f["_last_time"]
            duration = p["epoch_time"] - f["epoch_start"]
            if gap > idle_timeout or duration > active_timeout:
                _close(key)
                f = None
        if f is None:
            f = {
                "src_ip": p["src_ip"], "dst_ip": p["dst_ip"],
                "sport": p["sport"], "dport": p["dport"], "proto": p["proto"],
                "capture_session": capture_session,
                "epoch_start": p["epoch_time"], "epoch_end": p["epoch_time"],
                "_last_time": p["epoch_time"],
                "segments": [{"pcap_file": p["pcap_file"],
                               "first_frame": p["frame_number"],
                               "last_frame": p["frame_number"]}],
            }
            open_flows[key] = f
            continue
        f["epoch_end"] = p["epoch_time"]
        f["_last_time"] = p["epoch_time"]
        seg = f["segments"][-1]
        if seg["pcap_file"] == p["pcap_file"]:
            seg["last_frame"] = p["frame_number"]
        else:
            f["segments"].append({"pcap_file": p["pcap_file"],
                                    "first_frame": p["frame_number"],
                                    "last_frame": p["frame_number"]})

    for key in list(open_flows.keys()):
        _close(key)

    for f in closed:
        f.pop("_last_time", None)
    return closed


# ── manifest entries ─────────────────────────────────────────────────────────
def _parse_iso(ts: str) -> float:
    return datetime.fromisoformat(ts).astimezone(timezone.utc).timestamp()


def prepare_entries(raw_entries: list[dict]) -> list[dict]:
    """Add entry_id (spec §3.1) and parsed epoch start/end to each manifest
    entry; fills source_ips=[attacker_ip] when absent (legacy v1.0 manifests
    lack an explicit source_ips field; the v1.1 schema says it 'mirrors
    [attacker_ip]' for attack entries -- the fallback this function encodes).
    entry_type defaults to 'attack' when absent, matching every entry seen in
    the C2 legacy manifest (it carries no benign rows)."""
    seq_counters: dict[tuple, int] = {}
    out = []
    for e in raw_entries:
        entry = dict(e)
        attacker_ip = entry.get("attacker_ip")
        source_ips = entry.get("source_ips") or ([attacker_ip] if attacker_ip else [])
        entry["source_ips"] = source_ips
        entry["entry_type"] = entry.get("entry_type", "attack")
        entry["_epoch_start"] = _parse_iso(entry["start_utc"])
        entry["_epoch_end"] = _parse_iso(entry["end_utc"])

        source_tag = _source_tag(attacker_ip) if attacker_ip else "none"
        seq_key = (entry["scenario_id"], entry.get("round"), attacker_ip)
        seq = seq_counters.get(seq_key, 0) + 1
        seq_counters[seq_key] = seq
        entry["entry_id"] = entry.get("entry_id") or (
            f"{entry['campaign_id']}:{entry['scenario_id']}:r{entry.get('round', 0)}:"
            f"{source_tag}:{seq:04d}"
        )
        out.append(entry)
    return out


def _source_tag(ip: str) -> str:
    parts = ip.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return parts[-1]
    return hashlib.sha1(ip.encode("utf-8")).hexdigest()[:6]


# ── §1.1 labeling join ────────────────────────────────────────────────────────
def match_flow_to_entry(flow: dict, entries: list[dict]) -> dict:
    """A flow matches an entry iff entry.start_utc <= epoch_start <= entry.end_utc
    AND dst_ip in entry.victim_ips AND src_ip in entry.source_ips (spec §1.1).
    Resolution: attack entries first, then benign. Among attack matches the
    entry with the narrowest [start,end] window wins (D11). A genuine tie
    (equal windows) -> label_source=none, attack_taxonomy=unlabeled,
    ambiguous=True; never guessed."""
    def _candidates(entry_type):
        out = []
        for e in entries:
            if e["entry_type"] != entry_type:
                continue
            if not (e["_epoch_start"] <= flow["epoch_start"] <= e["_epoch_end"]):
                continue
            if flow["dst_ip"] not in e.get("victim_ips", []):
                continue
            # D11/v1.2.0: entries flagged spoofed_sources (e.g. hping3 --rand-source) randomize the
            # source address on the wire, so src_ip will not be in source_ips; for those, match on
            # victim + time only (safe because such scenarios run in their own dedicated capture session).
            if not e.get("spoofed_sources") and flow["src_ip"] not in e.get("source_ips", []):
                continue
            out.append(e)
        return out

    for entry_type in ("attack", "benign"):
        cands = _candidates(entry_type)
        if not cands:
            continue
        widths = [e["_epoch_end"] - e["_epoch_start"] for e in cands]
        min_width = min(widths)
        narrowest = [e for e, w in zip(cands, widths) if w == min_width]
        if len(narrowest) > 1:
            return {
                "manifest_entry_id": None, "label_source": "none",
                "attack_taxonomy": "unlabeled", "ambiguous": True,
                "attempt_outcome": None,
            }
        winner = narrowest[0]
        return {
            "manifest_entry_id": winner["entry_id"],
            "label_source": entry_type,
            "attack_taxonomy": winner.get("attack_taxonomy", "unlabeled")
            if entry_type == "attack" else "benign",
            "ambiguous": False,
            "_winner": winner,
        }

    return {
        "manifest_entry_id": None, "label_source": "none",
        "attack_taxonomy": "unlabeled", "ambiguous": False,
        "attempt_outcome": None,
    }


# ── §1 row assembly ───────────────────────────────────────────────────────────
def assemble_row(flow: dict, entries: list[dict], rules: dict, matrix: dict,
                  logs_dir: "str | Path", campaign_id: str | None = None) -> dict:
    """Build one canonical flow-index row (spec §1) for a single cut flow."""
    match = match_flow_to_entry(flow, entries)
    winner = match.pop("_winner", None)

    attempt_outcome = None
    if match["label_source"] == "attack" and winner is not None:
        # The manifest's recorded attempt_outcome is AUTHORITATIVE for C1: these are hand-verified
        # per D1 (objective marker in the victim response) / D2 (target_declined), and many C1 runs
        # were fired manually with no campaign log, so log-based re-derivation would be wrong. Only
        # fall back to O.derive_entry when the manifest carries no outcome (legacy entries).
        if winner.get("attempt_outcome"):
            attempt_outcome = winner["attempt_outcome"]
        else:
            derived = O.derive_entry(winner, Path(logs_dir), rules, matrix)
            attempt_outcome = derived["attempt_outcome"]

    row = {
        "flow_id": compute_flow_id(flow),
        "capture_session": flow["capture_session"],
        "campaign": (winner.get("campaign_id") if winner else campaign_id),
        "segments": flow["segments"],
        "src_ip": flow["src_ip"], "dst_ip": flow["dst_ip"],
        "src_port": flow["sport"], "dst_port": flow["dport"],
        "protocol": flow["proto"],
        "epoch_start": flow["epoch_start"], "epoch_end": flow["epoch_end"],
        "manifest_entry_id": match["manifest_entry_id"],
        "label_source": match["label_source"],
        "attack_taxonomy": match["attack_taxonomy"],
        "attempt_outcome": attempt_outcome,
        "ambiguous": match["ambiguous"],
    }
    return row


# ── validation (spec §6 A1/A2) ────────────────────────────────────────────────
def validate_A1(rows: list[dict], attack_entries: list[dict]) -> dict:
    """Every attack entry has >=1 matched flow after labeling."""
    matched_ids = {r["manifest_entry_id"] for r in rows if r["manifest_entry_id"]}
    missing = [e["entry_id"] for e in attack_entries if e["entry_id"] not in matched_ids]
    return {"total_attack_entries": len(attack_entries),
            "entries_with_flow": len(attack_entries) - len(missing),
            "missing_entry_ids": missing,
            "passed": len(missing) == 0}


def validate_A2(rows: list[dict], entries: list[dict], max_lag_sec: float = 120.0) -> dict:
    """First attacker->victim packet lag from start_utc < 120s (checked
    against the flow index itself, which is built from tshark/pcap ground
    truth, per spec A2)."""
    by_entry = {}
    for r in rows:
        eid = r["manifest_entry_id"]
        if not eid:
            continue
        by_entry.setdefault(eid, []).append(r["epoch_start"])
    entries_by_id = {e["entry_id"]: e for e in entries}

    results = []
    violations = []
    for eid, starts in by_entry.items():
        e = entries_by_id.get(eid)
        if e is None:
            continue
        lag = min(starts) - e["_epoch_start"]
        results.append({"entry_id": eid, "lag_sec": lag})
        if lag >= max_lag_sec or lag < -1.0:
            violations.append({"entry_id": eid, "lag_sec": lag})
    return {"checked": len(results), "violations": violations,
            "passed": len(violations) == 0, "max_lag_sec": max_lag_sec}
