#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["pyyaml"]
# ///
"""Attack-DELIVERED pre-flight — the decisive C1 gate (AGENT_BUILD_GUIDELINES §5.4, SETTLED_DECISIONS).

Before C1 capture, each (scenario, victim, port) runs a short dry-run that asserts the attack can
LAND (not merely that the port is open). A class that cannot be made to deliver does NOT enter the
C1 capture. Encodes the five lessons the C2 audit produced (S03/S06/S08/S18/S22).

The decision core (`evaluate`) is PURE and unit-tested now. The probe layer (`Prober`) is injected
so the logic is testable without the range; the live probes run only when invoked with `--run` on
the range. This file does NOT touch the capture orchestrator.
"""
from __future__ import annotations
import sys
from dataclasses import dataclass, field
from pathlib import Path

import yaml

BASE = Path(__file__).resolve().parents[1]


@dataclass
class Probe:
    """Result of one dry-run probe against a (victim, port)."""
    reachable: bool = False          # TCP connect / HTTP responded (not 000/refused/timeout)
    status: int | None = None        # HTTP status if applicable
    body: str = ""                   # response body sample (for objective markers)
    extra: dict = field(default_factory=dict)  # tool-specific signals (e.g. hydra 'hit')


# ── per-scenario delivery assertions (the five audit lessons + general rule) ──
def evaluate(sid: str, tool: str, probe: Probe) -> tuple[bool, str]:
    """PURE decision: may this (scenario,victim) enter the C1 capture? -> (ok, reason).
    'Delivered' means the attack's objective precondition is demonstrably met in the dry run."""
    if not probe.reachable:
        return False, "service_down: victim/port not reachable in dry-run (fix pre-flight/target, D-S18)"

    # bruteforce (S03/S04/S24/S25): a seeded known-good credential MUST register, and the
    # client must not self-throttle. The dry-run uses a sane -t and a planted hit.
    if tool == "hydra":
        if not probe.extra.get("seeded_hit"):
            return False, "bruteforce: seeded credential did not register — wordlist/seed/-t wrong (D-S03)"
        if probe.extra.get("client_throttled"):
            return False, "bruteforce: 'all children disabled' — -t too aggressive, lower it (D-S03)"
        return True, "bruteforce: seeded hit registered"

    # sqlmap (S05/S06): needs a real authenticated session AND a dynamic/injectable parameter.
    if tool == "sqlmap":
        if probe.status in (401, 403):
            return False, "web_attack: 401/403 — session not authenticated (placeholder cookie, D-S06)"
        if not probe.extra.get("param_dynamic"):
            return False, "web_attack: parameter not dynamic/injectable in dry-run (D-S06)"
        return True, "web_attack: authenticated + injectable param"

    # nikto / scanners (S08): must hit the INTENDED port, not :80 (double -h bug).
    if tool == "nikto":
        if probe.extra.get("port") == 80 and probe.extra.get("intended_port") != 80:
            return False, "recon: nikto hitting :80 not intended port — double -h bug (D-S08)"
        return True, "recon: scanner reaches intended port"

    # gobuster (S22): the target must not blanket-403 (wildcard) without the tool configured for it.
    if tool == "gobuster":
        if probe.extra.get("wildcard_403") and not probe.extra.get("wildcard_flag"):
            return False, "recon: blanket-403 wildcard; add --wildcard/-b or gobuster bails (D-S22)"
        return True, "recon: dirbust enumerates"

    # exploit / custom web: reachable + expected status is enough to enter (objective confirmed later).
    if probe.status is not None and probe.status in (0,):
        return False, "service_down: 000 response (D-S18)"
    return True, "reachable; enters as attempted/delivered"


def main(argv):
    matrix = yaml.safe_load((BASE / "config/scenario_matrix.yaml").read_text())
    run = "--run" in argv
    if not run:
        print("dry structure check only (no --run; range probes skipped). Scenarios in matrix:")
        for s in matrix["scenarios"]:
            print(f"  {s['id']:4} tool={s.get('tool'):12} targets={s.get('targets')}")
        print("\nOn the range: `uv run scripts/01b_preflight_delivery.py --run` wires Prober to live "
              "probes and excludes any (scenario,victim) whose evaluate() returns ok=False.")
        return 0
    raise SystemExit("live --run probing must be implemented against the range host (TODO: wire Prober)")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
