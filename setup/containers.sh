#!/usr/bin/env bash
# Attack-source and benign-source containers, as run on 28 September 2026 and reused for the
# October campaign (image cyberrange-attacker:v4). An ipvlan L2 network on the host's range
# interface gives each container its own address on the range network.
# Set the variables below for your own range before running.
set -eu
: "${PARENT_IF:=ens33}"                       # host interface on the range network
: "${SUBNET:?set SUBNET, e.g. 192.168.10.0/24}"
: "${GATEWAY:?set GATEWAY for SUBNET}"
: "${IP_RANGE:?set IP_RANGE, e.g. 192.168.10.67/29}"
: "${NET_PREFIX:?set NET_PREFIX, e.g. 192.168.10}"   # first three octets of SUBNET

docker build -t cyberrange-attacker:v4 "$(dirname "$0")/attacker-image"

docker network create -d ipvlan --subnet="$SUBNET" --gateway="$GATEWAY" \
  --ip-range="$IP_RANGE" -o parent="$PARENT_IF" -o ipvlan_mode=l2 cyberrange-attack-net

for i in 68 69 70; do
  docker run -d --name attacker-src-$i --network cyberrange-attack-net --ip "$NET_PREFIX.$i" \
    --cap-add=NET_RAW --cap-add=NET_ADMIN cyberrange-attacker:v4
done
for i in 90 91; do
  docker run -d --name benign-src-$i --network cyberrange-attack-net --ip "$NET_PREFIX.$i" \
    cyberrange-attacker:v4
  docker cp "$(dirname "$0")/attacker-image/benign_generator_local.py" benign-src-$i:/tmp/benign.py
done
docker ps --filter "name=attacker-src" --filter "name=benign-src"
