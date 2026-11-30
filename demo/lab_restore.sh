#!/usr/bin/env bash
set -euo pipefail
cd "${DNSSEC_REPO:-$(cd "$(dirname "$0")/.." && pwd)}/Labsetup"
docker compose up -d --force-recreate example_edu_server
docker exec local-dns-10.9.0.53 rndc flush
echo "example.edu restored"
