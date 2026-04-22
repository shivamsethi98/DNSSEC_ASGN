#!/usr/bin/env python3
"""
Q1: DNSSEC Validation Module

Validates DNSSEC for a given domain and record type by:
  1. Retrieving answer records, DNSKEY, RRSIG, DS
  2. Verifying RRSIG using DNSKEY
  3. Verifying DNSKEY using DS (chain step)

Usage:
    python q1_validate.py <domain> <record_type> [--server SERVER]

Example:
    python q1_validate.py example.com A
    python q1_validate.py cloudflare.com A --server 8.8.8.8
"""

import argparse
import sys

from dnssec_core.validator import validate_domain


def main():
    parser = argparse.ArgumentParser(
        description="Q1: DNSSEC Validation Module",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("domain", help="Domain name to validate (e.g., example.com)")
    parser.add_argument("record_type", help="DNS record type (e.g., A, AAAA, MX)")
    parser.add_argument("--server", default="8.8.8.8",
                        help="DNS server to query (default: 8.8.8.8)")
    args = parser.parse_args()

    result = validate_domain(args.domain, args.record_type, server=args.server)

    # ── Print output in assignment format ─────────────────────────────
    print(f"\nDomain: {result.domain}")
    print(f"Record: {result.record_type}")

    if result.answer_records:
        print(f"Answer: {', '.join(result.answer_records)}")

    status = "VALID" if result.valid else "INVALID"
    print(f"\nDNSSEC Validation: {status}")

    if result.steps:
        print("\nSteps:")
        for step in result.steps:
            icon = "✓" if step.success else "✗"
            print(f"  {icon} {step.description}")
            if step.detail:
                print(f"    → {step.detail}")

    if result.error:
        print(f"\nError: {result.error}")

    # Exit with appropriate code
    sys.exit(0 if result.valid else 1)


if __name__ == "__main__":
    main()
