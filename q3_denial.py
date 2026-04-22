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

from dnssec_core.nsec import validate_denial


def main():
    parser = argparse.ArgumentParser(
        description="Q3: Authenticated Denial of Existence",
    )
    parser.add_argument("domain",
                        help="Domain name to query (e.g., nonexistent.example.com)")
    parser.add_argument("record_type",
                        help="DNS record type (e.g., A, TXT, MX)")
    parser.add_argument("--server", default="8.8.8.8",
                        help="DNS server to query (default: 8.8.8.8)")
    args = parser.parse_args()

    result = validate_denial(args.domain, args.record_type, server=args.server)

    # ── Print output in assignment format ─────────────────────────────
    print(f"\nQuery: {result.query_domain} {result.query_type}")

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
            proof_status = "VALID" if result.proof_valid else "INVALID"
            print(f"Proof: {proof_status} ({result.denial_type})")
        else:
            print(f"Proof: NO PROOF RECORDS FOUND")

    if result.steps:
        print("\nSteps:")
        for step in result.steps:
            icon = "✓" if step.success else "✗"
            print(f"  {icon} {step.description}")
            if step.detail:
                print(f"    → {step.detail}")

    if result.error:
        print(f"\nError: {result.error}")

    sys.exit(0 if (result.exists or result.proof_valid) else 1)


if __name__ == "__main__":
    main()
