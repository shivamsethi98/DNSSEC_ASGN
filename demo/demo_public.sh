#!/usr/bin/env bash
# DNSSEC resolver on the public internet (works on macOS or Linux; needs outbound UDP/TCP 53).
# If the network blocks direct queries to root servers (some campus/office networks do),
# Q2 fails; Q1/Q3/Q4 still work through 8.8.8.8, and the lab demo covers Q2.
set -uo pipefail
cd "${DNSSEC_REPO:-$(cd "$(dirname "$0")/.." && pwd)}"
PY="${PY:-python3}"
step() { printf '\n\033[1m== %s ==\033[0m\n$ %s\n' "$1" "$2"; read -rp "(enter to run) " _; eval "$2"; }
step "Q1: validate one domain's chain (via 8.8.8.8)" "$PY q1_validate.py cloudflare.com A --server 8.8.8.8"
step "Q2: iterative resolution from a root server, validating every hop" "$PY q2_resolve.py example.com"
step "Q3: signed proof that a name does NOT exist (NSEC/NSEC3)" "$PY q3_denial.py nonexistent.example.com A --server 8.8.8.8"
step "Q4: key lifecycle (KSK/ZSK, DS match, RRSIG expiry, rollover state)" "$PY q4_keylife.py example.com --server 8.8.8.8"
