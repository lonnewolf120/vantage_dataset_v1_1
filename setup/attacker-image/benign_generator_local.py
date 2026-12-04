#!/usr/bin/env python3
"""Benign background traffic generator — runs locally inside a container that already
has its own distinct source IP (via docker ipvlan), so no SSH wrapper is needed.
Same request pattern as pipeline_code/scripts/03_benign_generator.py, adapted to run
in-process instead of over SSH from a single shared host."""
import subprocess, time, random, sys
from datetime import datetime, timezone

TARGETS = {
    "blue01": "192.168.20.141",
    "blue02": "192.168.20.142",
}
SERVICES = [
    ("dvwa",        8081, "/dvwa/login.php"),
    ("bwapp",       8082, "/login.php"),
    ("vuln-bank",   8083, "/"),
]
DURATION_SECS = int(sys.argv[1]) if len(sys.argv) > 1 else 3600

def ts():
    return datetime.now(timezone.utc).isoformat()

def curl():
    target = random.choice(list(TARGETS.values()))
    svc, port, path = random.choice(SERVICES)
    url = f"http://{target}:{port}{path}"
    cmd = f"curl -s -o /dev/null -w '%{{http_code}}' --max-time 5 '{url}'"
    subprocess.run(["bash", "-c", cmd], capture_output=True, timeout=10)

print(f"[{ts()}] Benign generator started — running for {DURATION_SECS}s", flush=True)
deadline = time.time() + DURATION_SECS
cycles = 0
while time.time() < deadline:
    for _ in range(random.randint(2, 6)):
        curl()
    sleep_secs = random.uniform(3, 15)
    time.sleep(sleep_secs)
    cycles += 1
    if cycles % 20 == 0:
        print(f"[{ts()}] Benign: {cycles} cycles completed", flush=True)

print(f"[{ts()}] Benign generator complete — {cycles} cycles", flush=True)
