"""VANTAGE-NIDS outcome derivation + per-class audit.

Implements the deterministic function D(tool, scenario, block, exit_code) -> outcome,
applied per (source, victim) block parsed from the per-scenario stdout logs.
Contract: flow-index.spec.md §4, AGENT_BUILD_GUIDELINES.md §3, PRD R-L4 / TO-01..06.

Provenance discipline (PRD §0 rule 5): every emitted outcome carries derived_from
(tool_log | exit_code) and rule_id (content hash of outcome_rules.yaml).
"""
from __future__ import annotations
import hashlib
import json
import re
from pathlib import Path

import yaml

# container-name <-> attacker IP (from scripts/04_run_campaigns.py SRC_MAP)
SRC_MAP = {
    "attacker-src-68": "203.0.113.68",
    "attacker-src-69": "203.0.113.69",
    "attacker-src-70": "203.0.113.70",
}
IP_TO_SRC = {v: k for k, v in SRC_MAP.items()}

# scanners are recon by technique regardless of the taxonomy the scenario was filed under
SCANNER_TOOLS = {"nmap", "masscan", "gobuster", "nikto"}

OUTCOME_SEVERITY = {"success": 2, "partial": 1, "fail": 0}  # representative = least successful


# ── loading ──────────────────────────────────────────────────────────────────
def content_hash(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()[:16]


def load_rules(path: Path) -> dict:
    path = Path(path)
    rules = yaml.safe_load(path.read_text())
    rules["rule_id"] = content_hash(path)
    return rules


def load_matrix(path: Path) -> dict:
    matrix = yaml.safe_load(Path(path).read_text())
    return {s["id"]: s for s in matrix["scenarios"]}


# ── classification ─────────────────────────────────────────────────────────────
def tool_class(tool_name: str, sid: str, rules: dict, matrix: dict) -> str:
    if tool_name == "custom":
        cs = rules.get("custom_scripts", {}).get(sid)
        if cs and cs.get("class"):
            return cs["class"]
        tax = matrix.get(sid, {}).get("taxonomy", "web")
        return {"dos": "flood", "ddos": "flood", "botnet": "botnet",
                "exploit": "exploit", "reconnaissance": "scan"}.get(tax, "web")
    return rules["tool_class"].get(tool_name, "web")


def fidelity(sid: str, matrix: dict) -> dict:
    """A8 label-fidelity: does the delivered traffic match the class NAME?
    A scanner run filed as web_attack/XSS is recon, not that technique."""
    sc = matrix.get(sid, {})
    declared = sc.get("taxonomy")
    tool = sc.get("tool")
    technique = "reconnaissance" if tool in SCANNER_TOOLS else declared
    match = (technique == declared)
    return {"declared": declared, "technique_class": technique,
            "fidelity_match": match,
            "reason": "" if match else f"{tool} is a scanner (recon), not {declared}"}


# ── log parsing ────────────────────────────────────────────────────────────────
_BLOCK_RE = re.compile(r"^---\s*source=(?P<src>\S+)\s+target=(?P<tgt>\S+)\s*---\s*$", re.M)


def parse_log(text: str) -> list[dict]:
    """Split a per-scenario log into [{source, target, text}] blocks."""
    out = []
    marks = list(_BLOCK_RE.finditer(text))
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(text)
        out.append({"source": m.group("src"), "target": m.group("tgt"),
                    "text": text[m.end():end]})
    return out


def session_tag(campaign_id: str) -> str:
    return campaign_id[1:] if campaign_id.startswith("C") else campaign_id


def logfile_for(sid: str, rnd: int, campaign_id: str, logs_dir: Path) -> Path | None:
    p = Path(logs_dir) / f"{sid}_r{rnd}_{session_tag(campaign_id)}.log"
    return p if p.exists() else None


# ── core derivation (per block) ──────────────────────────────────────────────
def _search(pattern, text):
    return bool(pattern) and re.search(pattern, text, re.I) is not None


def derive_block(tool: str, sid: str, text: str, exit_code, rules: dict,
                 matrix: dict) -> dict:
    cls = tool_class(tool, sid, rules, matrix)
    pre = rules.get("pre_checks", {})

    # 1. exec failure (missing binary) — universal, highest precedence
    if _search(pre.get("exec_failure"), text):
        return {"outcome": "fail", "failure_mode": "command_bug", "evidence": "pre:exec_failure"}

    # named tools — precedence is evidence-ordered (holdout-validated):
    if tool != "custom":
        pats = rules.get("tools", {}).get(tool, {})
        # 2. objective confirmed (creds/injection) — always wins
        if _search(pats.get("success"), text):
            return {"outcome": "success", "failure_mode": None, "evidence": "tool:success"}
        # 3. ran + target refused -> partial, attempted traffic delivered (R-L5 "Attempted")
        if _search(pats.get("declined_partial"), text):
            return {"outcome": "partial", "failure_mode": "target_declined", "evidence": "tool:declined_partial"}
        # 4. reached + attempted, inconclusive -> partial (attempt traffic on the wire)
        if _search(pats.get("attempted"), text):
            return {"outcome": "partial", "failure_mode": "unconfirmed", "evidence": "tool:attempted"}
        # 5. command/orchestrator defect (wrong port/flag, aborted w/o reaching)
        if _search(pats.get("command_bug"), text):
            return {"outcome": "fail", "failure_mode": "command_bug", "evidence": "tool:command_bug"}
        # 6. scenario misconfig (403/placeholder session)
        if _search(pats.get("misconfigured"), text):
            return {"outcome": "fail", "failure_mode": "misconfigured", "evidence": "tool:misconfigured"}
        # 7. completed, nothing found (clean negative)
        if _search(pats.get("target_declined"), text):
            return {"outcome": "fail", "failure_mode": "target_declined", "evidence": "tool:declined"}
        # 8. generic reachability failure (no attempt landed)
        if _search(pre.get("connect_failure"), text):
            return {"outcome": "fail", "failure_mode": "service_down", "evidence": "pre:connect_failure"}
        # 9. no readable signal -> exit_code + class timeout semantics
        return _exit_fallback(cls, exit_code, text, rules)

    # custom scripts
    cs = {**rules.get("custom_defaults", {}), **rules.get("custom_scripts", {}).get(sid, {})}
    # connect failure in custom stdout (before http parsing) -> service_down
    if _search(pre.get("connect_failure"), text):
        return {"outcome": "fail", "failure_mode": "service_down", "evidence": "pre:connect_failure"}
    codes = re.findall(r"→\s*(\d{3})", text) if cs.get("http_markers", True) else []
    completion_hit = _search(cs.get("completion"), text)

    if cs.get("misconfig") and _search(cs["misconfig"], text):
        return {"outcome": "fail", "failure_mode": "misconfigured", "evidence": "custom:misconfig"}
    if codes and cs.get("all_zero_is_service_down", True) and all(c == "000" for c in codes):
        return {"outcome": "fail", "failure_mode": "service_down", "evidence": "custom:all-000"}
    if cs.get("confirm") and _search(cs["confirm"], text):
        return {"outcome": "success", "failure_mode": None, "evidence": "custom:confirm"}

    deliver_re = cs.get("deliver_code", r"^(2\d\d|3\d\d)$")
    delivered = any(re.match(deliver_re, c) for c in codes)
    if cls == "flood" and completion_hit:
        return {"outcome": "success", "failure_mode": None, "evidence": "custom:flood-complete"}
    if delivered and completion_hit:
        return {"outcome": "partial", "failure_mode": "unconfirmed",
                "evidence": "custom:delivered-unconfirmed"}
    if delivered:
        return {"outcome": "partial", "failure_mode": "unconfirmed", "evidence": "custom:delivered"}
    if completion_hit and not codes:
        # ran to completion, emitted no probes we can read (e.g. flood/beacon)
        sem = rules["timeout_semantics"].get(cls, "partial")
        return {"outcome": sem if sem == "success" else "partial",
                "failure_mode": None if sem == "success" else "unconfirmed",
                "evidence": "custom:complete-nocodes"}
    if codes:  # only non-deliver codes (e.g. all 4xx) and no confirm
        return {"outcome": "fail", "failure_mode": "target_declined", "evidence": "custom:4xx-only"}
    return {"outcome": "fail", "failure_mode": "command_bug", "evidence": "custom:no-output"}


def _exit_fallback(cls: str, exit_code, text: str, rules: dict) -> dict:
    """No stdout pattern matched: use exit_code + class timeout semantics.
    Class semantics decide the no-signal verdict: success-class -> success,
    fail-class (bruteforce) -> fail, else partial/unconfirmed."""
    sem = rules["timeout_semantics"].get(cls, "partial")
    if exit_code in (0, "0", None):
        if sem == "success":
            return {"outcome": "success", "failure_mode": None, "evidence": "exit0:timeout-success"}
        if sem == "fail":
            return {"outcome": "fail", "failure_mode": "command_bug", "evidence": "exit0:nosignal-fail"}
        return {"outcome": "partial", "failure_mode": "unconfirmed", "evidence": "exit0:partial"}
    return {"outcome": "fail", "failure_mode": "command_bug", "evidence": f"exit{exit_code}"}


# ── entry-level derivation (per-victim) ─────────────────────────────────────────
def derive_entry(entry: dict, logs_dir: Path, rules: dict, matrix: dict) -> dict:
    sid = entry["scenario_id"]
    tool = entry.get("tool_name")
    rnd = entry.get("round", 1)
    exit_code = entry.get("exit_code")
    src = IP_TO_SRC.get(entry.get("attacker_ip"), entry.get("attacker_ip"))
    victims = entry.get("victim_ips", [])

    lf = logfile_for(sid, rnd, entry["campaign_id"], logs_dir)
    derived_from = "tool_log"
    per_victim = {}

    if lf is None:
        # flood tools (hping3) write to remote /tmp -> no S-log: fall back on exit_code
        derived_from = "exit_code"
        cls = tool_class(tool, sid, rules, matrix)
        res = _exit_fallback(cls, exit_code, "", rules)
        for v in victims:
            per_victim[v] = {**res, "no_log": True}
    else:
        blocks = parse_log(lf.read_text(errors="replace"))
        for v in victims:
            matched = [b for b in blocks
                       if b["target"] == v and (b["source"] == src or b["source"] == entry.get("attacker_ip"))]
            if not matched:
                # source match may fail for ddos bare-IP sources; relax to target-only
                matched = [b for b in blocks if b["target"] == v]
            if not matched:
                per_victim[v] = {"outcome": "fail", "failure_mode": "command_bug",
                                 "evidence": "no-block-for-victim", "no_log": False}
            else:
                text = "\n".join(b["text"] for b in matched)
                per_victim[v] = derive_block(tool, sid, text, exit_code, rules, matrix)

    # representative = least successful across victims
    rep = min(per_victim.values(), key=lambda r: OUTCOME_SEVERITY[r["outcome"]]) if per_victim else \
        {"outcome": "fail", "failure_mode": "command_bug", "evidence": "no-victims"}

    fid = fidelity(sid, matrix)
    # objective_confirmed: a log-verified success (NOT an exit_code-only hping3 'success').
    objective_confirmed = (rep["outcome"] == "success" and derived_from == "tool_log")
    return {
        "attempt_outcome": rep["outcome"],
        "failure_mode": rep["failure_mode"],
        "objective_confirmed": objective_confirmed,
        "per_victim_outcome": {v: r["outcome"] for v, r in per_victim.items()},
        "per_victim_detail": per_victim,
        "outcome_derivation": {"derived_from": derived_from, "rule_id": rules["rule_id"]},
        "label_provenance": "reconstructed_from_logs" if derived_from == "tool_log" else "original_manifest",
        "fidelity": fid,
        "evidence": rep["evidence"],
    }


# ── audit over a manifest ──────────────────────────────────────────────────────
def audit(manifest_path: Path, logs_dir: Path, rules: dict, matrix: dict) -> list[dict]:
    rows = []
    for line in Path(manifest_path).read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        e = json.loads(line)
        d = derive_entry(e, logs_dir, rules, matrix)
        # per-victim traffic: victims whose own outcome is delivered (success/partial) — item A
        delivered_victims = [v for v, o in d["per_victim_outcome"].items() if o in ("success", "partial")]
        rows.append({
            "scenario_id": e["scenario_id"], "round": e.get("round"),
            "attacker_ip": e.get("attacker_ip"), "tool_name": e.get("tool_name"),
            "declared_class": e.get("attack_taxonomy"),
            "technique_class": d["fidelity"]["technique_class"],
            "fidelity_match": d["fidelity"]["fidelity_match"],
            "attempt_outcome": d["attempt_outcome"],
            "failure_mode": d["failure_mode"],
            "objective_confirmed": d["objective_confirmed"],
            "per_victim_outcome": d["per_victim_outcome"],
            "delivered_victims": delivered_victims,
            "derived_from": d["outcome_derivation"]["derived_from"],
            "evidence": d["evidence"],
        })
    return rows
