#!/usr/bin/env python3
"""
Q2: Recursive DNSSEC Resolver

Implements a recursive resolver that starts from a root server and
resolves the domain, validating DNSSEC at each delegation step:
    Root → TLD → Authoritative

Usage:
    python q2_resolve.py <domain> [--server ROOT_SERVER] [--type RECORD_TYPE]

Example:
    python q2_resolve.py example.com
    python q2_resolve.py cloudflare.com --type AAAA
"""

import argparse
import sys

from dnssec_core.trust import resolve_with_dnssec


def main():
    parser = argparse.ArgumentParser(
        description="Q2: Recursive DNSSEC Resolver",
    )
    parser.add_argument("domain", help="Domain name to resolve (e.g., example.com)")
    parser.add_argument("--type", default="A", dest="record_type",
                        help="DNS record type (default: A)")
    parser.add_argument("--server", default=None,
                        help="Root server to start from (default: a.root-servers.net)")
    parser.add_argument("--trust-anchor", default=None, dest="trust_anchor",
                        help="Custom root trust anchor DS record text")
    args = parser.parse_args()

    result = resolve_with_dnssec(
        args.domain,
        rdtype=args.record_type,
        root_server=args.server,
        trust_anchor=args.trust_anchor,
    )

    # ── Print output in assignment format ─────────────────────────────
    print(f"\nQuery: {result.query}")

    if result.ip_addresses:
        print(f"IP: {', '.join(result.ip_addresses)}")

    status = "VERIFIED" if result.dnssec_verified else "FAILED"
    print(f"DNSSEC: {status}")

    if result.path:
        print(f"\nPath:")
        print(f"  {' → '.join(result.path)}")

    # Detailed per-hop output
    print("\n" + "=" * 60)
    print("Detailed Validation Steps:")
    print("=" * 60)

    for hop in result.hops:
        print(f"\n── Zone: {hop.zone} (server: {hop.server}) ──")
        for step in hop.steps:
            icon = "✓" if step.success else "✗"
            print(f"  {icon} {step.description}")
            if step.detail:
                print(f"    → {step.detail}")
        if hop.error:
            print(f"  ⚠ Error: {hop.error}")

    if result.error:
        print(f"\nError: {result.error}")

    sys.exit(0 if result.dnssec_verified else 1)


if __name__ == "__main__":
    main()
