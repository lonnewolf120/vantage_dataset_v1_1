#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# 06_extract_flows.sh — regenerate the shipped CICFlowMeter feature CSVs from the retained PCAPs
#
# DEPOSIT-SAFE: this script NEVER deletes a PCAP.
#
# This is the exact procedure that produced flow_features/ in this deposit:
#   1. CICFlowMeter 4.0 headless CLI (main class cic.cs.unb.ca.ifm.Cmd — NOT `java -jar`, which is
#      the Swing GUI) over every non-empty pcaps/<capture_session>/*.pcap, with the JVM in UTC so the
#      Timestamp column is UTC. Output: $RAW/<capture_session>/<pcap>_Flow.csv (84 columns).
#   2. scripts/build_cfm_csv.py labels every CICFlowMeter row from the canonical flow index
#      (flow_index/) and writes the release CSVs + cfm_label_report.json.
#
# Requirements (not shipped): Java 11+ and a CICFlowMeter 4.0 build (Gradle `installDist`), i.e. a
# directory CICFlowMeter/ holding lib/*.jar and lib/native/ (libjnetpcap.so + a libpcap.so symlink).
#   CFM_HOME=/path/to/CICFlowMeter  ./scripts/06_extract_flows.sh
# Stock CICFlowMeter behaviour is kept: flows with a single packet are not emitted, flow timeout
# 120 s, activity timeout 5 s.
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail
cd "$(dirname "$0")/.."

CFM_HOME="${CFM_HOME:?set CFM_HOME to the CICFlowMeter 4.0 install dir (holds lib/ and lib/native/)}"
RAW="${RAW:-flow_views/cicflowmeter_raw}"
OUT="${OUT:-flow_views/cicflowmeter}"
mkdir -p "$RAW"

find pcaps -name '*.pcap' -size +24c -printf '%P\n' | sort | while read -r p; do
  sess=$(dirname "$p"); mkdir -p "$RAW/$sess"
  echo "[$(date -u +%T)] $p"
  ( cd "$RAW/$sess" && LD_LIBRARY_PATH="$CFM_HOME/lib/native" java -Xmx12g -Duser.timezone=UTC \
      -Djava.library.path="$CFM_HOME/lib/native" -cp "$CFM_HOME/lib/*" cic.cs.unb.ca.ifm.Cmd \
      "$OLDPWD/pcaps/$p" "$PWD/" > /dev/null )
done

# record exactly which CICFlowMeter build produced the rows (audits found bugs in stock CFM)
JAR="$CFM_HOME/lib/CICFlowMeter-4.0.jar"
COMMIT=$(git -C "$CFM_HOME/../../.." rev-parse --short HEAD 2>/dev/null || echo unknown)
JAVA_V=$(java -version 2>&1 | head -1 | tr -d '"')
BUILD_INFO=$(printf '{"tool":"CICFlowMeter 4.0 (cic.cs.unb.ca.ifm.Cmd)","jar_sha256":"%s","source_commit":"%s","java":"%s"}' \
  "$(sha256sum "$JAR" | cut -d' ' -f1)" "$COMMIT" "$JAVA_V")

uv run scripts/build_cfm_csv.py --cfm-dir "$RAW" --fi-dir flow_index --out-dir "$OUT" --build-info "$BUILD_INFO"
echo "Done. Compare $OUT/ with flow_features/ (row counts in cfm_label_report.json). PCAPs retained."
