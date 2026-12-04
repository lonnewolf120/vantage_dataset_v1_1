#!/usr/bin/env bash
set -euo pipefail
CAPTURE_HOST="labuser@203.0.113.66"
TRANSFER_HOST="labadmin@192.0.2.101"
TRANSFER_DIR="/data/dataset_generation/artifacts/pcaps"
PCAP_DIR="/data/pcaps"

echo "[$(date -u)] Stopping capture..."

# Kill dumpcap and rsync loop on kali
ssh "$CAPTURE_HOST" "pkill -x dumpcap || true; pkill -f 'rsync.*pcaps' || true"

# Final rsync — transfer all remaining PCAPs
echo "[$(date -u)] Final PCAP transfer..."
ssh "$CAPTURE_HOST" "rsync -av --remove-source-files ${PCAP_DIR}/ ${TRANSFER_HOST}:${TRANSFER_DIR}/ 2>/dev/null || true"

COUNT=$(ssh "$TRANSFER_HOST" "ls $TRANSFER_DIR/*.pcapng 2>/dev/null | wc -l")
echo "[$(date -u)] Capture stopped. $COUNT PCAP files on SIEM."
