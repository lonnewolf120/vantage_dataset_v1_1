#!/usr/bin/env python3
"""Generate realistic benign background traffic from attacker-kali to victim services."""
import subprocess, time, random, sys
from datetime import datetime, timezone

TARGETS = {
    "blue01": "192.0.2.141",
    "blue02": "192.0.2.142",
}
SERVICES = [
    ("dvwa",        8081, "/dvwa/login.php"),
    ("bwapp",       8082, "/login.php"),
    ("vuln-bank",   8083, "/"),
    ("defense-net", 8085, "/"),
    ("log4shell",   8087, "/"),
]
DURATION_SECS = int(sys.argv[1]) if len(sys.argv) > 1 else 3600

def ts():
    return datetime.now(timezone.utc).isoformat()

def curl(host, user="labuser@203.0.113.66"):
    """Run a single curl via SSH from attacker-kali."""
    target = random.choice(list(TARGETS.values()))
    svc, port, path = random.choice(SERVICES)
    url = f"http://{target}:{port}{path}"
    cmd = f"curl -s -o /dev/null -w '%{{http_code}}' --max-time 5 '{url}'"
    subprocess.run(["ssh", "-o", "BatchMode=yes", user, cmd],
                   capture_output=True, timeout=10)

def dns_lookup(host="labuser@203.0.113.66"):
    targets = ["google.com", "github.com", "cloudflare.com"]
    cmd = f"dig +short {random.choice(targets)} @8.8.8.8"
    subprocess.run(["ssh", "-o", "BatchMode=yes", host, cmd],
                   capture_output=True, timeout=10)

print(f"[{ts()}] Benign generator started — running for {DURATION_SECS}s")
deadline = time.time() + DURATION_SECS
cycles = 0
while time.time() < deadline:
    # Simulate realistic user browsing patterns
    for _ in range(random.randint(2, 6)):
        curl("labuser@203.0.113.66")
    if random.random() < 0.3:
        dns_lookup()
    sleep_secs = random.uniform(3, 15)
    time.sleep(sleep_secs)
    cycles += 1
    if cycles % 20 == 0:
        print(f"[{ts()}] Benign: {cycles} cycles completed")

print(f"[{ts()}] Benign generator complete — {cycles} cycles")
