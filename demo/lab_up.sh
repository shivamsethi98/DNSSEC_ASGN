#!/usr/bin/env bash
# Start the local DNSSEC lab (root, edu, example.edu, resolver) - LINUX workstation only:
# the 10.9.0.x container IPs are not reachable from the host with Docker Desktop on macOS.
set -euo pipefail
cd "${DNSSEC_REPO:-$(cd "$(dirname "$0")/.." && pwd)}/Labsetup"
docker compose up -d --build
sleep 3; docker exec local-dns-10.9.0.53 rndc flush || true
echo "Lab up. Resolver 10.9.0.53, root 10.9.0.30, example.edu at 10.9.0.65"
