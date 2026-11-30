#!/usr/bin/env bash
# Q5 live: change www.example.edu's A record WITHOUT re-signing, then show the validator catch it
# and name the broken link. Restore afterwards with ./lab_restore.sh
set -uo pipefail
REPO="${DNSSEC_REPO:-$(cd "$(dirname "$0")/.." && pwd)}"; cd "$REPO"
PY="${PY:-python3}"
TA="$(awk '{d=""; for(i=7;i<=NF;i++) d=d $i; print $4, $5, $6, d}' Labsetup/nameserver/root/dsset-.)"   # lab root DS = trust anchor
step() { printf '\n\033[1m== %s ==\033[0m\n$ %s\n' "$1" "$2"; read -rp "(enter to run) " _; eval "$2"; }
step "Before: www.example.edu validates" "$PY q2_resolve.py www.example.edu --server 10.9.0.30 --trust-anchor \"$TA\""
step "Attacker edits the signed zone (1.2.3.5 -> 6.6.6.6), no re-signing" \
  "docker exec example-edu-10.9.0.65 sed -i -E 's/^(www\\.example\\.edu\\.[[:space:]]+[0-9]+[[:space:]]+IN A[[:space:]]+)1\\.2\\.3\\.5/\\16.6.6.6/' /etc/bind/example.edu.db.signed && docker exec example-edu-10.9.0.65 sh -c 'rndc reload example.edu || service named restart' && docker exec local-dns-10.9.0.53 rndc flush"
step "After: validator rejects the forged record and names the hop" "$PY q2_resolve.py www.example.edu --server 10.9.0.30 --trust-anchor \"$TA\""
step "Same via the lab's validating resolver (expect SERVFAIL / validation failure)" "$PY q1_validate.py www.example.edu A --server 10.9.0.53"
