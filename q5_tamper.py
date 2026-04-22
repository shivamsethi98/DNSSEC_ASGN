#!/usr/bin/env python3
"""
Q5: DNSSEC Tampering Detection (SEED Lab)

Demonstrates how DNSSEC detects tampering with DNS data.
Queries a local DNSSEC-enabled environment before and after
record modification, and identifies the exact failure point.

** This script requires a local SEED Lab environment to be set up. **

Usage:
    python q5_tamper.py <domain> <record_type> --server <LOCAL_DNS_IP>

Example:
    python q5_tamper.py example.edu A --server 10.9.0.53
"""

import argparse
import sys

from dnssec_core.validator import validate_domain
from dnssec_core.resolver import query_recursive, extract_rrset, extract_rrsig
import dns.name
import dns.rdatatype
import dns.rcode
import dns.flags


def main():
    parser = argparse.ArgumentParser(
        description="Q5: DNSSEC Tampering Detection (SEED Lab)",
    )
    parser.add_argument("domain", help="Domain name to query")
    parser.add_argument("record_type", help="DNS record type (e.g., A)")
    parser.add_argument("--server", required=True,
                        help="Local DNS server IP (e.g., 10.9.0.53)")
    parser.add_argument("--phase", choices=["before", "after", "both"],
                        default="both",
                        help="Run before tampering, after, or both")
    args = parser.parse_args()

    domain = args.domain
    rdtype = args.record_type
    server = args.server

    print(f"\n{'=' * 60}")
    print(f"Q5: DNSSEC Tampering Detection")
    print(f"Domain: {domain}")
    print(f"Record: {rdtype}")
    print(f"Server: {server}")
    print(f"{'=' * 60}")

    if args.phase in ("before", "both"):
        print(f"\n── Phase: BEFORE Tampering ──")
        _run_validation(domain, rdtype, server)

        if args.phase == "both":
            print(f"\n{'─' * 60}")
            input(">>> Tamper with the DNS record now, then press Enter... ")

    if args.phase in ("after", "both"):
        print(f"\n── Phase: AFTER Tampering ──")
        _run_validation(domain, rdtype, server)

    print(f"\n{'=' * 60}")
    print("Analysis:")
    print("  Check the output above to identify:")
    print("  1. Whether the response is accepted or rejected")
    print("  2. The AD (Authenticated Data) flag status")
    print("  3. The exact step where validation fails")
    print("  4. Why DNSSEC validation fails in this scenario")


def _run_validation(domain, rdtype, server):
    """Run DNSSEC validation and print results."""
    domain_name = dns.name.from_text(domain)
    rdtype_enum = dns.rdatatype.from_text(rdtype)

    # ── Raw query (like dig +dnssec) ──────────────────────────────────
    print(f"\n  Raw query results:")
    try:
        response = query_recursive(domain, rdtype_enum, server)
        rcode = dns.rcode.to_text(response.rcode())
        ad_flag = bool(response.flags & dns.flags.AD)
        print(f"    RCODE: {rcode}")
        print(f"    AD flag: {'SET' if ad_flag else 'NOT SET'}")

        # Print answer records
        ans = extract_rrset(response, domain_name, rdtype_enum,
                            section=response.answer)
        if ans:
            for rr in ans:
                print(f"    {domain} {rdtype} → {rr}")
        else:
            print(f"    No {rdtype} records in answer")

        # Print RRSIG
        rrsig = extract_rrsig(response, domain_name, rdtype_enum,
                              section=response.answer)
        if rrsig:
            for rr in rrsig:
                print(f"    RRSIG: key_tag={rr.key_tag}, algo={rr.algorithm}")
        else:
            print(f"    No RRSIG for {rdtype}")

    except Exception as e:
        print(f"    Query error: {e}")

    # ── Custom validator ──────────────────────────────────────────────
    print(f"\n  Custom DNSSEC Validation:")
    result = validate_domain(domain, rdtype, server=server)

    status = "VALID" if result.valid else "INVALID"
    print(f"    DNSSEC Validation: {status}")

    if result.steps:
        for step in result.steps:
            icon = "✓" if step.success else "✗"
            print(f"    {icon} {step.description}")
            if step.detail:
                print(f"      → {step.detail}")

    if result.error:
        print(f"\n    Failure Reason:")
        print(f"    - {result.error}")

    # Identify failure point
    if not result.valid:
        _identify_failure_point(result)


def _identify_failure_point(result):
    """Identify and explain the exact failure point."""
    print(f"\n    Failure Analysis:")

    for step in result.steps:
        if not step.success:
            if "RRSIG" in step.description and "DNSKEY" not in step.description:
                print(f"    → RRSIG verification failed for answer record")
                print(f"    → Signature does not match DNSKEY")
                print(f"    → This indicates the record was tampered with")
                print(f"      after signing (A record IP changed, or RRSIG corrupted)")
            elif "DNSKEY" in step.description:
                print(f"    → DNSKEY verification failed")
                print(f"    → Zone key does not validate correctly")
            elif "DS" in step.description:
                print(f"    → Chain of trust failure (DS → DNSKEY)")
                print(f"    → Parent DS does not match child DNSKEY")
            break


if __name__ == "__main__":
    main()
