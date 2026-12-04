# Range setup for the attack and benign sources

- `attacker-image/Dockerfile` builds `cyberrange-attacker:v4`, used by every attack source container
  (attacker-src-68 to -70) and the benign-source containers (benign-src-90 and -91).
- `containers.sh` creates the ipvlan L2 network and starts the five containers.
- `attacker-image/benign_generator_local.py` is the benign browsing generator run inside benign-src-90/91.

The Dockerfile copies three files that are not in this repository; place them next to it before building:
- `gobuster`: the Linux amd64 release binary from the gobuster project (github.com/OJ/gobuster).
- `common.txt`: the dirb common.txt wordlist (also in SecLists, Discovery/Web-Content/common.txt).
- `rockyou.txt`: a 73 KB subset of the public rockyou list used for directory and credential probes.

Targets: DVWA, bWAPP and Vulnerable Bank web applications on the range VMs, behind OWASP ModSecurity CRS in
DetectionOnly mode. The LDAP, Log4Shell and Shellshock targets are defined in `../vulnsvc/` and started by
`scripts/vulnsvc_controller.py`. CICFlowMeter is the upstream build (ahlashkari/CICFlowMeter, commit 98a5eba);
its jar hash is recorded in the record's cfm_label_report.json.
