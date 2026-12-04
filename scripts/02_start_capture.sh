#!/usr/bin/env bash
set -euo pipefail
CAPTURE_HOST="labuser@203.0.113.66"
PCAP_DIR="/data/pcaps"
TRANSFER_HOST="labadmin@192.0.2.101"
TRANSFER_DIR="/data/dataset_generation/artifacts/pcaps"
SESSION_ID=$(date +%Y%m%d_%H%M%S)
PID_FILE="artifacts/logs/capture.pid"
mkdir -p artifacts/logs

echo "[$(date -u)] Starting capture session: $SESSION_ID"

# Ensure PCAP dir exists on kali and SIEM
ssh "$CAPTURE_HOST" "mkdir -p $PCAP_DIR"
ssh "$TRANSFER_HOST" "mkdir -p $TRANSFER_DIR"

# Start dumpcap on kali with ring buffer, background
ssh "$CAPTURE_HOST" "nohup dumpcap -i eth1 \
  -w ${PCAP_DIR}/capture_${SESSION_ID}.pcapng \
  -b filesize:1048576 -b files:20 \
  -q 2>/tmp/dumpcap.log & echo \$!" > "$PID_FILE"

REMOTE_PID=$(cat "$PID_FILE")
echo "[$(date -u)] dumpcap started on kali, PID=$REMOTE_PID"
echo "$SESSION_ID" > artifacts/logs/session_id.txt
echo "$REMOTE_PID" >> artifacts/logs/capture.pid

# Start background rsync loop: transfer completed files every 60s, delete after
ssh "$CAPTURE_HOST" "nohup bash -c '
  while true; do
    rsync -aq --remove-source-files \
      --exclude=\"capture_${SESSION_ID}.pcapng\" \
      ${PCAP_DIR}/ ${TRANSFER_HOST}:${TRANSFER_DIR}/ 2>/dev/null
    sleep 60
  done
' > /tmp/rsync.log 2>&1 & echo \$!" >> artifacts/logs/capture.pid

echo "[$(date -u)] PCAP transfer loop started"
echo "[$(date -u)] Capture running — proceed with: make campaigns"
