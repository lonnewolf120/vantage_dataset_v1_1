# VANTAGE-NIDS (C1R): generation and labeling code

This directory holds the code that generated, labeled and packaged the VANTAGE-NIDS dataset from the
MIST cyber range. It is one documented pipeline. `PIPELINE.md` gives the stage table: for every script,
the stage it belongs to, its inputs and outputs, and the data set it produced (October labeled core,
September multi-source capture, or September primary-host capture).

## Scope
- Covers the October 2026 labeled core (campaign `c1r`), the September 2026 unlabeled captures, and the
  de-identification and packaging steps shared by both.
- The `ai_attack` (prompt-injection) tooling is excluded: that class is not part of this release.
  See `EXCLUDED.md` for the full list of omitted items and the reason for each.

## Layout
- `scripts/`, `lib/`, `config/`: the pipeline (stage table in `PIPELINE.md`).
- `setup/`: attack-source and benign-source containers (see `setup/README.md`).
- `vulnsvc/`: LDAP, Log4Shell and Shellshock target services.
- `schema/`: manifest JSON schema.

## Running
- Paths refer to the working tree in which the scripts were run. Set `PROJECT_ROOT` to that tree
  before running the packaging scripts under `scripts/september/packaging/`.
- The lab addresses, account names and credentials in the scripts are placeholders. Replace
  `192.168.x.x` addresses with your own hosts. Replace `RANGE_PASSWORD` and `RANGE_ADMIN_USER` with
  your own values. Do not run these scripts against systems you do not own or are not authorised to test.
- Scripts were validated for syntax only (`py_compile`, `bash -n`). The generation pipeline was not
  re-executed for this package.

## Data
- Released data: Zenodo record 10.5281/zenodo.24136926 (version 1.0.0). The flow index, CICFlowMeter
  tables, splits and manifests are described in the Data in Brief article.
- Outcome labels: each manifest entry records its outcome and the rule ID that produced it. The rule IDs
  are assigned by the manifest builders listed in `PIPELINE.md`.

## Capture filter (September multi-source)
`scripts/september/capture_multisource_ens33.sh` needs `CAPTURE_FILTER`, a BPF host filter for the 12 hosts
of the 28 September run: the three source containers, the two benign-source containers, the three source
virtual machines, and the target hosts (VulnWeb, RDP, the shared SIEM). Fill in the lab addresses of your range.

## Provenance of the September scripts
`scripts/september/capture_multisource_ens33.sh` and `scripts/migrate/migrate_brute_manifest_v1_2_0.py`
are transcribed from the commands as run. The migration only re-stamps the 24 bruteforce entries to
schema 1.2.0; outcomes are written by `scripts/attacks/run_bruteforce_c1.py` during the runs.

## Known gaps
- Tool stdout logs are excluded from this package (frozen de-identification spec); see EXCLUDED.md.
- Tool stdout logs cited in the manifest notes are not included in this package (by the frozen spec).
