#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["pyarrow"]
# ///
"""
Build the de-identified public data deposit for VANTAGE-NIDS (C1R).

Governing contract: pipeline_code/DEPOSIT_DEIDENTIFICATION_SPEC.md (frozen 2026-11-03).
Tests:              pipeline_code/scripts/test_18_build_c1r_deposit.py   (T0..T9 + unit tests)

Usage:
    uv run pipeline_code/scripts/18_build_c1r_deposit.py [--out DIR] [--jobs N]

Produces a clean staging tree (default: <repo>/deposit_c1r/) of loose, de-identified files.
Source artifacts are NEVER modified.  Re-running wipes and rebuilds the staging tree
(deterministic: no timestamps, fixed ordering).  Does NOT package/tarball or author README/LICENSE.

De-identification rules
  * Only 10.72.0.0/16 is mapped (frozen map below).  192.168/16, 172.16/12, 255.255/16
    (spoofed DDoS sources = real data) and ALL payload bytes are preserved.
  * PCAP: IPv4 src/dst, ARP sender/target, ICMP-error embedded IPv4 header rewritten;
    IP / TCP / UDP (and ICMP-embedded) checksums recomputed.  Streaming, packet-by-packet.
  * Abort-on-unmapped guard: any 10.72.x.y without a map entry raises UnmappedLabIP.
  * Credentials (spec §4) are scrubbed from EVERYTHING including PCAP payloads (same-length
    byte replacement so framing / frame counts stay intact).

NOTE: this file embeds the real->anonymous map, so it is an INTERNAL tool and is never itself
deposited (same convention as 08/10/11/12 anonymisation scripts).
"""
from __future__ import annotations

import json as _json, os as _os
# Secrets are read at import time from the file named by SCRUB_SECRETS (JSON object, keys k0..k11).
# The shipped scrub_secrets.example.json holds placeholders; copy it to a private file and fill it in.
with open(_os.environ.get("SCRUB_SECRETS", "scrub_secrets.json"), encoding="utf8") as _fh:
    _SEC_S = _json.load(_fh)
_SEC_B = {_k: _v.encode("utf8") for _k, _v in _SEC_S.items()}
import argparse
import base64
import concurrent.futures as cf
import json
import mmap
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from array import array
from pathlib import Path

HERE = Path(__file__).resolve().parent
PIPE = HERE.parent
ROOT = PIPE.parent
SRC = PIPE / "artifacts"
SRC_PCAPS = SRC / "pcaps_victim"
SRC_INDEX = SRC / "flow_index_c1r"
SRC_MANIFESTS = SRC / "manifests"
DEFAULT_OUT = ROOT / "deposit_c1r"
REPORT_PATH = SRC / "deposit_c1r_build_report.json"   # INTERNAL (contains raw IPs) - never staged


# =============================================================================== IP MAP
class UnmappedLabIP(Exception):
    """A 10.72.x.y address was met that has no entry in IP_MAP (spec §3 abort guard)."""


# Spec §3 frozen map (octet-preserving RFC 5737).
IP_MAP: dict[str, str] = {}
for _n in (81, 101, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 155):
    IP_MAP[f"10.72.100.{_n}"] = f"192.0.2.{_n}"
for _n in (61, 62, 63, 64, 65, 66, 68, 69, 70, 90, 91, 22, 200, 255):
    IP_MAP[f"10.72.200.{_n}"] = f"203.0.113.{_n}"

# ---- EXTENSION (added 2026-11-03 by the build agent per spec §3 "extend the map, octet-preserving")
# Discovered by the abort guard on the real C1R sources (see build report):
#   10.72.100.222                -> 192.0.2.222  (same 10.72.100.X rule)
#   10.72.A.B, A not in {100,200} (randomised spoofed DDoS sources inside the lab /16)
#                                -> 198.18.A.B   (RFC 2544 benchmark range; octet-preserving, injective)
# Filled in explicitly (not by rule) so the guard still protects against anything not observed.
EXTENSION_100 = (1, 222)                    # .1 = lab gateway seen in 44 ARP/ICMP frames
EXTENSION_SPOOF: tuple[str, ...] = ()   # populated below
for _n in EXTENSION_100:
    IP_MAP[f"10.72.100.{_n}"] = f"192.0.2.{_n}"
EXTENSION_SPOOF = (
    "10.72.112.202", "10.72.115.67", "10.72.130.56", "10.72.208.218", "10.72.237.243", "10.72.237.96",
    "10.72.253.179", "10.72.52.253", "10.72.63.52", "10.72.63.96", "10.72.73.187", "10.72.86.144",
)
# text-only forms: CIDR network address "10.72.200.0/24" and the shorthand "10.72.200.6x" in run notes
IP_MAP["10.72.200.0"] = "203.0.113.0"
IP_MAP["10.72.200.6"] = "203.0.113.6"
for _ip in EXTENSION_SPOOF:
    _a, _b = _ip.split(".")[2:]
    IP_MAP[_ip] = f"198.18.{_a}.{_b}"

_BYTES_MAP = {bytes(map(int, k.split("."))): bytes(map(int, v.split("."))) for k, v in IP_MAP.items()}
_LAB2 = b"\x0a\x48"   # 10.72


def _ip_str(b: bytes) -> str:
    return ".".join(map(str, b))


def map_ip(ip: str) -> str:
    """Map one dotted-quad. 10.72.* must be in IP_MAP (else abort); everything else passes through."""
    if ip.startswith("10.72."):
        try:
            return IP_MAP[ip]
        except KeyError:
            raise UnmappedLabIP(ip) from None
    return ip


def anon_name(name: str) -> str:
    """Rename IP-named files: '10.72.100.141.pcap' -> '192.0.2.141.pcap' (also .ens160/.r2 variants)."""
    m = re.match(r"^(10\.72\.\d{1,3}\.\d{1,3})(\..*)?$", name)
    if not m:
        if "10.72" in name:
            raise UnmappedLabIP(name)
        return name
    return map_ip(m.group(1)) + (m.group(2) or "")


# =============================================================================== CREDENTIALS (§4)
CRED_LITERALS = [_SEC_B["k0"], _SEC_B["k1"], _SEC_B["k2"], b"mist:", b"mist@"]
_PLAIN = [_SEC_B["k0"], _SEC_B["k1"], _SEC_B["k2"], b"mist:", b"mist@",
          _SEC_B["k3"], _SEC_B["k4"]]
_REPL_FILL = {_SEC_B["k0"]: b"REDACTED_PASSWORD_", _SEC_B["k1"]: b"REDACTED_PW",
              _SEC_B["k2"]: b"labadmin__", b"mist:": b"user:", b"mist@": b"user@",
              _SEC_B["k3"]: b"REDACTED_PASSWORD_____", _SEC_B["k4"]: b"REDACTED_PW____"}


def _same_len(rep: bytes, n: int) -> bytes:
    return (rep + b"X" * n)[:n]


def _b64_cores() -> list[bytes]:
    """Alignment-stable cores of base64(secret) for the three possible byte alignments."""
    cores = []
    for sec in (_SEC_B["k5"], _SEC_B["k6"], _SEC_B["k0"], _SEC_B["k1"], _SEC_B["k2"]):
        for pad in range(3):
            enc = base64.b64encode(b"\x01" * pad + sec)
            core = enc[(4 if pad else 0):-4] if len(enc) > 12 else enc[(4 if pad else 0):-2]
            if len(core) >= 8:
                cores.append(core)
    out = []
    for c in sorted(set(cores), key=len, reverse=True):
        out.append(c)
    return out


_B64_CORES = _b64_cores()
_CRED_RE = re.compile(b"|".join(re.escape(x) for x in sorted(_PLAIN + _B64_CORES, key=len, reverse=True)))


def scrub_credentials_bytes(data: bytes) -> bytes:
    """Same-length replacement of the §4 credential literals (plain, URL-encoded, and base64 forms)."""
    if not _CRED_RE.search(data):
        return data

    def rep(m: re.Match) -> bytes:
        s = m.group(0)
        if s in _REPL_FILL:
            return _same_len(_REPL_FILL[s], len(s))
        return b"A" * len(s)           # base64 core -> inert base64 run of identical length
    return _CRED_RE.sub(rep, data)


_TEXT_CREDS = [(_SEC_S["k7"], "REDACTED_PASSWORD"), (_SEC_S["k8"], "REDACTED_PASSWORD"),
               (_SEC_S["k9"], "REDACTED_PASSWORD"), (_SEC_S["k10"], "REDACTED_PASSWORD"),
               (_SEC_S["k11"], "labadmin"), ("mist@", "labuser@"), ("mist:", "labuser:")]


def scrub_credentials_text(s: str) -> str:
    for a, b in _TEXT_CREDS:
        s = s.replace(a, b)
    return s


# =============================================================================== TEXT ANONYMISATION
_FULL_IP = re.compile(r"(?<![\d.])10\.72\.(\d{1,3})\.(\d{1,3})(?!\d)")
_PREFIX_100 = re.compile(r"10(?P<d>\\?\.)72(?P=d)100(?P=d)")
_PREFIX_200 = re.compile(r"10(?P<d>\\?\.)72(?P=d)200(?P=d)")
_RESIDUAL = re.compile(r"(?<![\d.])10(?:\\?\.)72(?!\d)")
LAB_ANY = re.compile(r"(?<![\d.])10\.72(?!\d)")   # boundary-aware: "0.203.210.72" is NOT a 10.72 address


def anonymize_text(s: str) -> str:
    """IP-placeholder (spec §3 map; abort on unmapped full IPs) + credential scrub for text artifacts."""
    def full(m: re.Match) -> str:
        return map_ip(m.group(0))
    s = _FULL_IP.sub(full, s)
    # prefix forms used in code/config ("10.72.100.{octet}", "10.72.200.$i", regex-escaped variants)
    s = _PREFIX_100.sub(lambda m: "192%s0%s2%s" % (m.group("d"), m.group("d"), m.group("d")), s)
    s = _PREFIX_200.sub(lambda m: "203%s0%s113%s" % (m.group("d"), m.group("d"), m.group("d")), s)
    s = scrub_credentials_text(s)
    return s


# =============================================================================== PACKET REWRITE
def _csum(buf: bytes) -> int:
    if len(buf) & 1:
        buf = buf + b"\x00"
    a = array("H", buf)
    if sys.byteorder == "little":
        a.byteswap()
    s = sum(a)
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s


def _adjust(cs: int, old: bytes, new: bytes) -> int:
    """RFC1624 incremental checksum update: cs' = ~(~cs + ~old + new) over 16-bit words."""
    s = (~cs & 0xFFFF) + (~_csum(old) & 0xFFFF) + _csum(new)
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def _map4(b: bytes, seen: set | None) -> bytes:
    if b[:2] != _LAB2:
        return b
    if seen is not None:
        seen.add(_ip_str(b))
    try:
        return _BYTES_MAP[b]
    except KeyError:
        raise UnmappedLabIP(_ip_str(b)) from None


_NOCHANGE = {"rewritten": 0, "l4_full": 0, "l4_incr": 0, "icmp_inner": 0, "arp": 0}
_ICMP_ERR = {3, 4, 5, 11, 12}


def rewrite_frame(data: bytes, force_l4: bool = False, seen: set | None = None):
    """Rewrite one Ethernet frame. Returns (new_bytes, stats). Unchanged frames are returned as-is."""
    n = len(data)
    if n < 34:
        # too short for IPv4 - still might be ARP (42 bytes) or runt; fall through to ARP check
        if n < 42:
            return data, _NOCHANGE
    off = 12
    et = data[off:off + 2]
    while et in (b"\x81\x00", b"\x88\xa8", b"\x91\x00") and off + 6 <= n:
        off += 4
        et = data[off:off + 2]
    l3 = off + 2
    if et == b"\x08\x06":                                           # ARP
        if n >= l3 + 28 and data[l3:l3 + 6] == b"\x00\x01\x08\x00\x06\x04":
            spa, tpa = data[l3 + 14:l3 + 18], data[l3 + 24:l3 + 28]
            nspa, ntpa = _map4(spa, seen), _map4(tpa, seen)
            if nspa != spa or ntpa != tpa:
                b = bytearray(data)
                b[l3 + 14:l3 + 18] = nspa
                b[l3 + 24:l3 + 28] = ntpa
                return bytes(b), {**_NOCHANGE, "rewritten": 1, "arp": 1}
        return data, _NOCHANGE
    if et != b"\x08\x00" or n < l3 + 20 or data[l3] >> 4 != 4:
        return data, _NOCHANGE
    ihl = (data[l3] & 0x0F) * 4
    proto = data[l3 + 9]
    src, dst = data[l3 + 12:l3 + 16], data[l3 + 16:l3 + 20]
    icmp_err = proto == 1 and n >= l3 + ihl + 8 and data[l3 + ihl] in _ICMP_ERR
    if src[:2] != _LAB2 and dst[:2] != _LAB2 and not force_l4 and not icmp_err:
        if seen is not None:
            pass
        return data, _NOCHANGE
    nsrc, ndst = _map4(src, seen), _map4(dst, seen)
    b = bytearray(data)
    st = dict(_NOCHANGE)
    outer_changed = (nsrc != src) or (ndst != dst)
    if outer_changed or force_l4:
        b[l3 + 12:l3 + 16] = nsrc
        b[l3 + 16:l3 + 20] = ndst
        st["rewritten"] = 1
    if not (outer_changed or force_l4 or icmp_err):
        return data, _NOCHANGE

    tot = struct.unpack_from(">H", data, l3 + 2)[0]
    if tot < ihl:                                                    # TSO/GSO: IP length 0 in capture
        tot = n - l3
    flags_frag = struct.unpack_from(">H", data, l3 + 6)[0]
    frag_off = flags_frag & 0x1FFF
    more_frag = bool(flags_frag & 0x2000)
    l4 = l3 + ihl
    complete = (l3 + tot <= n)
    # ---- IP header checksum (always recomputable: header is within the capture)
    if outer_changed:
        b[l3 + 10:l3 + 12] = b"\x00\x00"
        b[l3 + 10:l3 + 12] = struct.pack(">H", ~_csum(bytes(b[l3:l3 + ihl])) & 0xFFFF)
    # ---- L4 checksum
    if proto in (6, 17) and frag_off == 0 and (outer_changed or force_l4):
        cs_off = l4 + (16 if proto == 6 else 6)
        min_hdr = 20 if proto == 6 else 8
        if n >= cs_off + 2 and tot - ihl >= min_hdr:
            if complete and not more_frag:
                seg_end = l3 + tot
                b[cs_off:cs_off + 2] = b"\x00\x00"
                pseudo = nsrc + ndst + struct.pack(">BBH", 0, proto, tot - ihl)
                s = _csum(pseudo + bytes(b[l4:seg_end]))
                cs = ~s & 0xFFFF
                if proto == 17 and cs == 0:
                    cs = 0xFFFF
                orig_cs = struct.unpack_from(">H", data, cs_off)[0]
                if proto == 17 and orig_cs == 0:                     # UDP checksum disabled by sender
                    cs = 0
                b[cs_off:cs_off + 2] = struct.pack(">H", cs)
                st["l4_full"] = 1
            else:                                                    # truncated / first fragment -> incremental
                orig_cs = struct.unpack_from(">H", data, cs_off)[0]
                if not (proto == 17 and orig_cs == 0):
                    cs = _adjust(orig_cs, src + dst, nsrc + ndst)
                    if proto == 17 and cs == 0:
                        cs = 0xFFFF
                    b[cs_off:cs_off + 2] = struct.pack(">H", cs)
                st["l4_incr"] = 1
    # ---- ICMP error: embedded original IPv4 header
    if icmp_err and frag_off == 0:
        i3 = l4 + 8
        if n >= i3 + 20 and data[i3] >> 4 == 4:
            iihl = (data[i3] & 0x0F) * 4
            isrc, idst = data[i3 + 12:i3 + 16], data[i3 + 16:i3 + 20]
            nisrc, nidst = _map4(isrc, seen), _map4(idst, seen)
            if nisrc != isrc or nidst != idst:
                old_words = bytes(data[i3 + 10:i3 + 20])               # cksum..dst (cksum included)
                b[i3 + 12:i3 + 16] = nisrc
                b[i3 + 16:i3 + 20] = nidst
                if n >= i3 + iihl:
                    b[i3 + 10:i3 + 12] = b"\x00\x00"
                    b[i3 + 10:i3 + 12] = struct.pack(">H", ~_csum(bytes(b[i3:i3 + iihl])) & 0xFFFF)
                iproto = data[i3 + 9]
                span_end = min(n, i3 + iihl)
                if iproto == 17 and n >= i3 + iihl + 8:                # embedded UDP header (checksum in first 8 bytes)
                    span_end = i3 + iihl + 8
                    ucs = struct.unpack_from(">H", data, i3 + iihl + 6)[0]
                    if ucs:
                        nu = _adjust(ucs, isrc + idst, nisrc + nidst) or 0xFFFF
                        b[i3 + iihl + 6:i3 + iihl + 8] = struct.pack(">H", nu)
                elif iproto == 6 and n >= i3 + iihl + 18:              # embedded TCP header incl. checksum field
                    span_end = i3 + iihl + 18
                    tcs = struct.unpack_from(">H", data, i3 + iihl + 16)[0]
                    b[i3 + iihl + 16:i3 + iihl + 18] = struct.pack(">H", _adjust(tcs, isrc + idst, nisrc + nidst))
                # ICMP checksum covers the embedded bytes: incremental update over everything that changed
                icmp_cs_off = l4 + 2
                ocs = struct.unpack_from(">H", data, icmp_cs_off)[0]
                changed_old = bytes(data[i3:span_end])
                changed_new = bytes(b[i3:span_end])
                if len(changed_old) & 1:
                    changed_old += b"\x00"
                    changed_new += b"\x00"
                b[icmp_cs_off:icmp_cs_off + 2] = struct.pack(">H", _adjust(ocs, changed_old, changed_new))
                st["icmp_inner"] = 1
                st["rewritten"] = 1
    if st["rewritten"] == 0:
        return data, _NOCHANGE
    return bytes(b), st


def frame_lab_ips(data: bytes) -> list[str]:
    """All 10.72.* addresses sitting in header positions of a frame (outer IPv4, ARP, ICMP-embedded IPv4)."""
    out: list[str] = []
    n = len(data)
    off = 12
    et = data[off:off + 2]
    while et in (b"\x81\x00", b"\x88\xa8", b"\x91\x00") and off + 6 <= n:
        off += 4
        et = data[off:off + 2]
    l3 = off + 2
    if et == b"\x08\x06" and n >= l3 + 28:
        for a in (data[l3 + 14:l3 + 18], data[l3 + 24:l3 + 28]):
            if a[:2] == _LAB2:
                out.append(_ip_str(a))
    elif et == b"\x08\x00" and n >= l3 + 20 and data[l3] >> 4 == 4:
        for a in (data[l3 + 12:l3 + 16], data[l3 + 16:l3 + 20]):
            if a[:2] == _LAB2:
                out.append(_ip_str(a))
        ihl = (data[l3] & 0x0F) * 4
        if data[l3 + 9] == 1 and n >= l3 + ihl + 8 + 20 and data[l3 + ihl] in _ICMP_ERR:
            i3 = l3 + ihl + 8
            if data[i3] >> 4 == 4:
                for a in (data[i3 + 12:i3 + 16], data[i3 + 16:i3 + 20]):
                    if a[:2] == _LAB2:
                        out.append(_ip_str(a))
    return out


# =============================================================================== PCAP STREAMING
def rewrite_pcap(src: Path, dst: Path) -> dict:
    """Stream-rewrite one classic-pcap file (pcapng is converted with editcap first)."""
    tmpdir = None
    try:
        with open(src, "rb") as fh:
            magic = fh.read(4)
        if magic == b"\x0a\x0d\x0d\x0a":                               # pcapng -> classic pcap
            tmpdir = tempfile.mkdtemp(prefix="c1r_deposit_")
            conv = Path(tmpdir) / "conv.pcap"
            subprocess.run(["editcap", "-F", "pcap", str(src), str(conv)], check=True, capture_output=True)
            read_path, converted = conv, True
        else:
            read_path, converted = src, False
        stats = {"src": str(src), "dst": str(dst), "frames": 0, "rewritten": 0, "l4_full": 0, "l4_incr": 0,
                 "icmp_inner": 0, "arp": 0, "scrubbed": 0, "converted_from_pcapng": converted, "lab_ips": set()}
        dst.parent.mkdir(parents=True, exist_ok=True)
        size = read_path.stat().st_size
        with open(read_path, "rb") as fh, open(dst, "wb", buffering=8 << 20) as out:
            if size == 0:
                return stats
            mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
            try:
                hdr = mm[:24]
                m4 = hdr[:4]
                if m4 in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
                    rec = struct.Struct("<IIII")
                elif m4 in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
                    rec = struct.Struct(">IIII")
                else:
                    raise ValueError(f"{src}: not a classic pcap (magic {m4.hex()})")
                linktype = struct.unpack(rec.format[0] + "I", hdr[20:24])[0]
                if linktype != 1:
                    raise ValueError(f"{src}: linktype {linktype} != Ethernet")
                out.write(hdr)
                pos, end = 24, len(mm)
                seen = stats["lab_ips"]
                rf = rewrite_frame
                scrub = scrub_credentials_bytes
                search = _CRED_RE.search
                while pos + 16 <= end:
                    ts_s, ts_f, incl, orig = rec.unpack_from(mm, pos)
                    if pos + 16 + incl > end:                          # truncated tail record: copy verbatim
                        out.write(mm[pos:end])
                        break
                    data = mm[pos + 16:pos + 16 + incl]
                    pos += 16 + incl
                    force = False
                    if search(data):
                        data = scrub(data)
                        stats["scrubbed"] += 1
                        force = True
                    data, st = rf(data, force, seen)
                    if st["rewritten"]:
                        stats["rewritten"] += 1
                        stats["l4_full"] += st["l4_full"]
                        stats["l4_incr"] += st["l4_incr"]
                        stats["icmp_inner"] += st["icmp_inner"]
                        stats["arp"] += st["arp"]
                    out.write(rec.pack(ts_s, ts_f, incl, orig))
                    out.write(data)
                    stats["frames"] += 1
            finally:
                mm.close()
        return stats
    finally:
        if tmpdir:
            shutil.rmtree(tmpdir, ignore_errors=True)


def _rewrite_job(args):
    s, d = args
    r = rewrite_pcap(Path(s), Path(d))
    r["lab_ips"] = sorted(r["lab_ips"])
    return r


# =============================================================================== INCLUDE SET
# short_scenarios_matrix.yaml also dropped: it carries the RateLimitBypass-AIChat (ai_attack-family) scenario
DROPPED_CONFIG = {"ai_attack_extended_matrix.yaml", "promptinjection_matrix.yaml", "promptinjection_smoke.yaml",
                  "short_scenarios_matrix.yaml"}
# Anonymisation tooling embeds the real->anonymous map; deposit-builder + its test are internal;
# 13-16 are paper-figure/DOCX tooling (not part of the generation pipeline).
DROPPED_SCRIPT_NAMES = {"08_anonymize_release.py", "10_anonymize_golden_subset.py", "10_anonymize_expanded_subset.py",
                        "11_anonymize_manifests_config.py", "12_placeholder_ips_for_scripts.py",
                        "13_build_figures.py", "14_build_docx.py", "15_build_drawio.py", "16_build_svg_diagrams.py",
                        "18_build_c1r_deposit.py", "test_18_build_c1r_deposit.py",
                        "prompt_injection.sh", "prompt_injection_paced.sh", "ratelimit_bypass_aichat.sh"}
SHARDS_EXPECTED = 22
TEXT_SUFFIXES = {".py", ".sh", ".yaml", ".yml", ".md", ".json", ".jsonl", ".txt", ".cfg", ".conf", ""}


def shard_dir(shard_stem: str) -> str:
    return shard_stem.replace("__", "/")


def referenced_pcaps(shards: list[Path]) -> dict[str, list[Path]]:
    """{shard_stem: [source pcap Paths incl. dual-NIC .ensNNN members]} (only files actually backing the shard)."""
    import pyarrow.parquet as pq
    res: dict[str, list[Path]] = {}
    for f in shards:
        d = SRC_PCAPS / shard_dir(f.stem)
        t = pq.read_table(f, columns=["segments"])
        refd = sorted({g["pcap_file"] for s in t["segments"].to_pylist() for g in (s or [])})
        files = []
        for r in refd:
            p = d / r
            if not p.is_file():
                raise FileNotFoundError(f"{f.name}: referenced pcap {p} missing")
            files.append(p)
            base = r[:-5] if r.endswith(".pcap") else r
            # dual-NIC members of the same round: <base>.ens160.pcap / <base>.ens192.pcap
            for nic in ("ens160", "ens192"):
                q = d / f"{base}.{nic}.pcap"
                if q.is_file():
                    files.append(q)
        res[f.stem] = sorted(set(files))
    return res


def include_set() -> dict:
    shards = sorted(SRC_INDEX.glob("*.parquet"))
    assert len(shards) == SHARDS_EXPECTED, f"expected 22 shards, found {len(shards)}"
    manifests = sorted(p for p in SRC_MANIFESTS.glob("manifest_c1r*.jsonl"))
    cfg = sorted(p for p in (PIPE / "config").iterdir()
                 if p.is_file() and not p.name.startswith(".") and p.name not in DROPPED_CONFIG)
    cfg.append(PIPE / "outcome_rules.yaml")
    scripts = sorted(p for p in (PIPE / "scripts").rglob("*")
                     if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc"
                     and p.name not in DROPPED_SCRIPT_NAMES and not p.name.startswith("."))
    lib = sorted(p for p in (PIPE / "lib").rglob("*") if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc")
    meta = sorted(p for p in (PIPE / "metadata").iterdir() if p.is_file())
    notes = sorted(SRC_PCAPS.glob("C1R_*_RUN_NOTES.md"))
    return {"shards": shards, "pcaps": referenced_pcaps(shards), "manifests": manifests, "config": cfg,
            "scripts": scripts, "lib": lib, "metadata": meta, "notes": notes,
            "topology": SRC / "CAPTURE_TOPOLOGY_NOTE.md"}


# =============================================================================== PARQUET
def anonymize_parquet(src: Path, dst: Path) -> dict:
    import pyarrow as pa
    import pyarrow.compute as pc
    import pyarrow.parquet as pq

    t = pq.read_table(src)                                       # read per shard (cross-shard null-type quirk)
    seen: set[str] = set()

    def remap_str(arr):
        arr = arr.combine_chunks() if isinstance(arr, pa.ChunkedArray) else arr
        uniq = pc.unique(arr).drop_null() if hasattr(pc.unique(arr), "drop_null") else pc.unique(arr)
        uniq_py = [u for u in uniq.to_pylist() if u is not None]
        for u in uniq_py:
            if u.startswith("10.72."):
                seen.add(u)
        mapped = pa.array([map_ip(u) for u in uniq_py], type=pa.string())
        idx = pc.index_in(arr, value_set=pa.array(uniq_py, type=pa.string()))
        return mapped.take(idx)

    for col in ("src_ip", "dst_ip"):
        i = t.schema.get_field_index(col)
        t = t.set_column(i, t.schema.field(col), remap_str(t[col]))

    i = t.schema.get_field_index("segments")
    segs = t["segments"].combine_chunks()
    vals = segs.values
    pf = vals.field("pcap_file")
    uniq = [u for u in pc.unique(pf).to_pylist() if u is not None]
    new_pf = pa.array([anon_name(u) for u in uniq], type=pa.string()).take(pc.index_in(pf, value_set=pa.array(uniq, type=pa.string())))
    fields = [vals.type.field(k) for k in range(vals.type.num_fields)]
    cols = [new_pf if f.name == "pcap_file" else vals.field(f.name) for f in fields]
    new_vals = pa.StructArray.from_arrays(cols, fields=fields)
    new_segs = pa.ListArray.from_arrays(segs.offsets, new_vals, type=segs.type, mask=segs.is_null() if segs.null_count else None)
    t = t.set_column(i, t.schema.field("segments"), pa.chunked_array([new_segs]))

    # residual check across every string column (incl. nested pcap_file already handled)
    for f in t.schema:
        if pa.types.is_string(f.type):
            for u in pc.unique(t[f.name]).to_pylist():
                if u and LAB_ANY.search(u):
                    raise UnmappedLabIP(f"{src.name}:{f.name}:{u}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    pq.write_table(t, dst, compression="snappy")
    return {"rows": t.num_rows, "lab_ips": sorted(seen)}


# =============================================================================== TEXT FILES
def stage_text(src: Path, dst: Path, seen: set[str]) -> None:
    raw = src.read_bytes()
    txt = raw.decode("utf-8", errors="surrogateescape")
    for m in _FULL_IP.finditer(txt):
        seen.add(m.group(0))
    out = anonymize_text(txt)
    if _RESIDUAL.search(out):
        ctx = [out[max(0, m.start() - 40):m.end() + 40].replace("\n", "\\n") for m in _RESIDUAL.finditer(out)][:3]
        raise UnmappedLabIP(f"{src}: residual '10.72' text form not handled: {ctx}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(out.encode("utf-8", errors="surrogateescape"))
    dst.chmod(src.stat().st_mode & 0o755 | 0o644)


def scan_source_lab_ips(include_pcap_report: bool = True) -> set[str]:
    """Every full 10.72.x.y in parquet / text sources (+ pcap header IPs from the last build report)."""
    import pyarrow.parquet as pq
    inc = include_set()
    seen: set[str] = set()
    for f in inc["shards"]:
        t = pq.read_table(f, columns=["src_ip", "dst_ip"])
        for c in ("src_ip", "dst_ip"):
            seen |= {u for u in set(t[c].to_pylist()) if u and u.startswith("10.72.")}
    for p in inc["manifests"] + inc["config"] + inc["scripts"] + inc["lib"] + inc["metadata"] + inc["notes"] + [inc["topology"]]:
        txt = p.read_bytes().decode("utf-8", errors="ignore")
        seen |= {m.group(0) for m in _FULL_IP.finditer(txt)}
    if include_pcap_report and REPORT_PATH.exists():
        seen |= set(json.loads(REPORT_PATH.read_text()).get("pcap_header_lab_ips", []))
    return seen


def _discover_job(src: str) -> dict:
    """Read-only: header lab IPs (with packet counts) of one pcap, via the same parser as the rewriter."""
    src = Path(src)
    tmp = None
    p = src
    if open(src, "rb").read(4) == b"\x0a\x0d\x0d\x0a":
        tmp = tempfile.mkdtemp(prefix="c1r_disc_")
        p = Path(tmp) / "c.pcap"
        subprocess.run(["editcap", "-F", "pcap", str(src), str(p)], check=True, capture_output=True)
    cnt: dict[str, int] = {}
    try:
        if p.stat().st_size == 0:
            return {"src": str(src), "ips": cnt}
        with open(p, "rb") as fh:
            mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
            rec = struct.Struct("<IIII" if mm[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">IIII")
            pos, end = 24, len(mm)
            while pos + 16 <= end:
                incl = rec.unpack_from(mm, pos)[2]
                for ip in frame_lab_ips(mm[pos + 16:pos + 16 + incl]):
                    cnt[ip] = cnt.get(ip, 0) + 1
                pos += 16 + incl
            mm.close()
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    return {"src": str(src), "ips": cnt}


def discover(jobs: int) -> dict:
    inc = include_set()
    files = sorted({str(p) for fl in inc["pcaps"].values() for p in fl})
    tot: dict[str, int] = {}
    with cf.ProcessPoolExecutor(jobs) as ex:
        for r in ex.map(_discover_job, files):
            for ip, c in r["ips"].items():
                tot[ip] = tot.get(ip, 0) + c
    return tot


# =============================================================================== BUILD
def build(out: Path, jobs: int) -> dict:
    if out.exists():
        assert out.name == "deposit_c1r" or out.name.startswith("deposit_c1r"), f"refusing to wipe {out}"
        shutil.rmtree(out)
    out.mkdir(parents=True)
    inc = include_set()
    report: dict = {"source_note": "INTERNAL - contains raw IPs; never deposited"}
    text_seen: set[str] = set()

    # 1. flow_index
    pq_seen: set[str] = set()
    for f in inc["shards"]:
        r = anonymize_parquet(f, out / "flow_index" / f.name)
        pq_seen |= set(r["lab_ips"])
        print(f"[parquet] {f.name}: {r['rows']} rows", flush=True)
    report["parquet_lab_ips"] = sorted(pq_seen)

    # 2. pcaps (parallel, streaming)
    jobs_list = []
    for stem, files in inc["pcaps"].items():
        for p in files:
            rel = p.relative_to(SRC_PCAPS / shard_dir(stem))
            dst = out / "pcaps" / shard_dir(stem) / rel.parent / anon_name(rel.name)
            jobs_list.append((str(p), str(dst)))
    # a pcap dir shared by several shards would duplicate; vulnbank/webatk are per-round dirs, so unique
    assert len({d for _, d in jobs_list}) == len(jobs_list), "duplicate pcap destinations"
    pcap_stats, hdr_seen = [], set()
    with cf.ProcessPoolExecutor(jobs) as ex:
        futs = {ex.submit(_rewrite_job, j): j for j in sorted(jobs_list, key=lambda j: -Path(j[0]).stat().st_size)}
        for fu in cf.as_completed(futs):
            r = fu.result()                                       # raises UnmappedLabIP -> abort build
            hdr_seen |= set(r["lab_ips"])
            pcap_stats.append(r)
            print(f"[pcap] {Path(r['dst']).relative_to(out)}: {r['frames']} frames, {r['rewritten']} rewritten, "
                  f"scrubbed={r['scrubbed']} l4_incr={r['l4_incr']}", flush=True)
    pcap_stats.sort(key=lambda r: r["dst"])
    report["pcap_header_lab_ips"] = sorted(hdr_seen)
    report["pcap_stats"] = [{k: v for k, v in r.items() if k != "lab_ips"} for r in pcap_stats]
    for p in inc["notes"]:
        stage_text(p, out / "pcaps" / p.name, text_seen)

    # 3. text artifacts
    for p in inc["manifests"]:
        stage_text(p, out / "manifests" / p.name, text_seen)
    for p in inc["config"]:
        stage_text(p, out / "config" / p.name, text_seen)
    for p in inc["scripts"]:
        stage_text(p, out / "scripts" / p.relative_to(PIPE / "scripts"), text_seen)
    for p in inc["lib"]:
        stage_text(p, out / "lib" / p.relative_to(PIPE / "lib"), text_seen)
    for p in inc["metadata"]:
        stage_text(p, out / "metadata" / p.name, text_seen)
    stage_text(inc["topology"], out / "CAPTURE_TOPOLOGY_NOTE.md", text_seen)
    report["text_lab_ips"] = sorted(text_seen)

    all_seen = pq_seen | hdr_seen | text_seen
    report["all_lab_ips"] = sorted(all_seen)
    report["unmapped"] = sorted(all_seen - set(IP_MAP))
    report["ip_map"] = IP_MAP
    REPORT_PATH.write_text(json.dumps(report, indent=1, default=str))
    return report


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--discover", action="store_true", help="read-only: list every 10.72 header address and whether it is mapped")
    ap.add_argument("--jobs", type=int, default=min(12, os.cpu_count() or 4))
    a = ap.parse_args(argv)
    if a.discover:
        tot = discover(a.jobs)
        for ip, c in sorted(tot.items(), key=lambda kv: tuple(map(int, kv[0].split(".")))):
            print(f"{ip:18s} {c:>10d} {'mapped -> ' + IP_MAP[ip] if ip in IP_MAP else 'UNMAPPED'}")
        text = scan_source_lab_ips(include_pcap_report=False)
        print("text/parquet unmapped:", sorted(text - set(IP_MAP)))
        return 0
    try:
        rep = build(a.out, a.jobs)
    except UnmappedLabIP as e:
        print(f"FATAL (abort-on-unmapped guard): {e}\nExtend IP_MAP (octet-preserving) and re-run.", file=sys.stderr)
        return 2
    n = sum(1 for p in a.out.rglob("*") if p.is_file())
    size = sum(p.stat().st_size for p in a.out.rglob("*") if p.is_file())
    print(f"BUILD OK: {n} files, {size/1e9:.2f} GB -> {a.out}; unmapped={rep['unmapped']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
