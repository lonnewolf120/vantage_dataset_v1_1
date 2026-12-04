# Pipeline stages

Set key: C1R = October 2026 labeled core (campaign c1r, captured 17 to 24 October 2026).
S-MS = 28 September 2026 multi-source capture (unlabeled). S-PH = 19 to 27 September 2026 primary-host
capture (unlabeled). Shared = used by more than one set.

| Stage | Script(s) | Inputs | Outputs | Set |
|---|---|---|---|---|
| 0 Preflight | scripts/00_inventory_tools.sh, scripts/01_preflight.sh, scripts/01b_preflight_delivery.py | tool list, range inventory (config/range_inventory.yaml) | artifacts/logs preflight records | Shared |
| 1 Capture | scripts/02_start_capture.sh, scripts/capture_victim.py, scripts/05_stop_capture.sh, lib/pcap_watcher.sh, lib/pcap_processor.sh, lib/watchdog.sh | capture_config.yaml | per-target pcap files; ring buffer on the primary host (dumpcap, eth1) | C1R, S-PH |
| 2 Campaigns | scripts/04_run_campaigns.py, scripts/run_webatk_campaign.py, scripts/run_recon_campaign.py, scripts/run_exploit_campaign.py, scripts/run_exploit_s17s33.py, scripts/attacks/run_bruteforce_c1.py, scripts/attacks/c1r_webatk/*, scripts/attacks/*.sh, scripts/03_benign_generator.py, scripts/modsec_controller.py, scripts/vulnsvc_controller.py | scenario matrices (config/scenario_matrix.yaml, config/framework_map.yaml) | executions with tool output logs; manifests | C1R |
| 3 Manifests | scripts/build_ddos_manifest.py, scripts/build_dos_manifest.py, scripts/build_botnet_manifest.py, scripts/build_benign_manifest.py, scripts/build_s18rce_manifest.py, scripts/build_php2shell_recon_manifest.py | campaign records | manifest entries with outcome, rule ID and evidence fields | C1R |
| 3a Bruteforce manifest | scripts/attacks/run_bruteforce_c1.py (outcomes, during the runs); scripts/migrate/migrate_brute_manifest_v1_2_0.py (schema 1.2.0 re-stamp, rule ID c1r-brute-migrated-v1.2.0, S21 spoofed flag) | hydra runs | 24 bruteforce manifest entries | C1R |
| 4 Extraction | scripts/06_extract_flows.sh, lib/common.sh | pcap files | CICFlowMeter 4.0 flow CSV per pcap (build recorded in cfm_label_report.json) | C1R, S-MS, S-PH |
| 4a CICFlowMeter tables | scripts/build_cfm_csv.py | flow CSV, flow index, manifests | labeled CSV (1,869,108 rows), capped CSV (282,236 rows), split columns, cfm_label_report.json | C1R |
| 5 Flow index | scripts/build_c1r_flow_index.py, lib/flow_index.py, lib/outcome.py, lib/framework_enrich.py | pcap files, manifests | 22 Parquet shards (3,163,725 flows) | C1R |
| 5a Views | lib/extract_netflow.py, lib/extract_zeek.py, scripts/reconcile_views.py | pcap files | NetFlow and Zeek views (regenerable; not in the release) | C1R |
| 6 Splits and quality | scripts/09_quality_report.py, scripts/08_schema_parity.py | labeled CSV | quality checks | C1R |
| 7 Outcome audit | scripts/17_outcome_audit.py, config/outcome_rules.yaml | manifest entries, tool logs | per-entry audit (needs the tool logs, which are not in this package) | C1R |
| S-MS run | scripts/september/run_ddos_multisource.sh | range inventory, config/ddos_multisource_matrix.yaml | multi-source DDoS runs | S-MS |
| S-MS capture point | scripts/september/capture_multisource_ens33.sh (tcpdump on ens33, 300 s rotation, host filter from CAPTURE_FILTER) | | 97 pcap files | S-MS |
| S-PH capture | scripts/02_start_capture.sh (dumpcap on eth1, primary host) | | 182 pcap files | S-PH |
| Packaging | scripts/september/packaging/run_scrub.sh, run_scrub2.sh, run_cfm.sh, cfm_member.sh, pack.sh, pack2.sh, pack_rest.sh, verify_tars.sh, bin/verify_one.sh | pcap files, scrub binary | scrubbed archives, checksums | S-MS, S-PH |

Earlier-pipeline scripts kept for reference, not used for the C1R labels:
- scripts/07_label_flows.py and scripts/07_label_topup.py: earlier labeling (no C1R outcome rules).
- scripts/09_build_splits.py: earlier split protocol. The released split columns are produced by
  scripts/build_cfm_csv.py, which contains the authoritative grouped, temporal, scenario and host rules.
- scripts/build_flow_index.py: earlier flow index builder. The C1R index is built by build_c1r_flow_index.py.

## Scrub tooling (new in this package)
- scripts/scrub/pcap_scrub.c: header and payload scrubber. Build with `gcc -O2 -o bin/pcap_scrub scripts/scrub/pcap_scrub.c`.
  It reads its credential strings from the file named by SCRUB_SECRETS (keys admin_pw, pw, user).
  Use scrub_secrets.example.env as the template and keep the filled copy private.
- scripts/scrub/18_build_c1r_deposit.py: builds the de-identified deposit. It reads its credential forms from
  the JSON file named by SCRUB_SECRETS (keys k0 to k11). Use scrub_secrets.example.json as the template.
- The lab-address mapping (10.72.100.X to 192.0.2.X, 10.72.200.X to 203.0.113.X, other 10.72.A.B to 198.18.A.B)
  is in the code. It is the mapping stated in the article.

## Range setup and services (added)

| Stage | Files | Purpose | Set |
|---|---|---|---|
| Setup: sources | setup/attacker-image/Dockerfile, setup/containers.sh, setup/attacker-image/benign_generator_local.py | Build cyberrange-attacker:v4; create the ipvlan network; start attacker-src-68 to -70 and benign-src-90/91 | C1R, S-MS |
| Setup: vulnerable services | vulnsvc/ (ldap, log4shell, shellshock compose files, LDAP seeds, attacker setup) | Targets started by scripts/vulnsvc_controller.py | C1R |
| Manifest schema | schema/manifest.schema.json | Schema the manifest builders and the migration validate against | C1R |
| S-MS extraction | scripts/september/extract_cfm_multisource.sh | CICFlowMeter extraction of the 97 multi-source pcap files | S-MS |
| S-PH orchestration | scripts/september/run_main_matrices.sh, scripts/september/archive_watcher.sh | Runs the scenario matrices on the primary host and archives the ring-buffer files | S-PH |
