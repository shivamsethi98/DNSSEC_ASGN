#!/usr/bin/env python3
"""
Q3: Authenticated Denial of Existence

Validates NSEC/NSEC3 proof when a domain name or record type
does not exist in a DNSSEC-signed zone.

Usage:
    python q3_denial.py <domain> <record_type> [--server SERVER]

Example:
    python q3_denial.py nonexistent.example.com A
    python q3_denial.py example.com LOC
"""

import argparse
import sys

from dnssec_core.trust import resolve_with_dnssec


def main():
    parser = argparse.ArgumentParser(
        description="Q3: Authenticated Denial of Existence using Recursive Resolver",
    )
    parser.add_argument("domain",
                        help="Domain name to query (e.g., nonexistent.example.com)")
    parser.add_argument("record_type",
                        help="DNS record type (e.g., A, TXT, MX)")
    parser.add_argument("--root-server", default="198.41.0.4",
                        help="Root server IP to begin recursive walk (default: a.root-servers.net / 198.41.0.4)")
    parser.add_argument("--trust-anchor", default=None,
                        help="Optional custom DS record string for root zone (useful for local lab testing)")
    args = parser.parse_args()

    result = resolve_with_dnssec(args.domain, args.record_type, root_server=args.root_server, trust_anchor=args.trust_anchor)

    # ── Print output in assignment format ─────────────────────────────
    print(f"\nQuery: {result.query} {result.record_type}")

    if result.exists:
        print(f"Result: EXISTS")
        print("(Record exists — no denial of existence to validate)")
    else:
        reason = "DOES NOT EXIST"
        if result.nxdomain:
            reason += " (NXDOMAIN — name not found)"
        elif result.nodata:
            reason += " (NODATA — type not found)"
        print(f"Result: {reason}")

        if result.denial_type:
            proof_status = "VALID" if result.denial_proof_valid else "INVALID"
            print(f"Proof: {proof_status} ({result.denial_type})")
        else:
            print(f"Proof: NO PROOF RECORDS FOUND")

    if result.hops:
        final_hop = result.hops[-1]
        if final_hop.steps:
            print("\nSteps:")
            for step in final_hop.steps:
                icon = "✓" if step.success else "✗"
                print(f"  {icon} {step.description}")
                if step.detail:
                    print(f"    → {step.detail}")

    if result.error:
        print(f"\nError: {result.error}")

    sys.exit(0 if (result.exists or result.denial_proof_valid) else 1)


if __name__ == "__main__":
    main()
