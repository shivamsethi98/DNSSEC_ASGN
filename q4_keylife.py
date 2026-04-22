#!/usr/bin/env python3
"""
Q4: DNSSEC Key Lifecycle Analyzer

Analyzes real-world DNSSEC key lifecycle for a domain:
  - Detects KSK/ZSK keys and their properties
  - Checks DS records from the parent zone
  - Identifies key rollover states (in-progress, completed, broken)
  - Reports RRSIG expiration and signing key details

Usage:
    python q4_keylife.py <domain> [--server SERVER]

Example:
    python q4_keylife.py example.com --server 8.8.8.8
    python q4_keylife.py example.edu --server 10.9.0.53
"""

import argparse
import sys
import datetime

import dns.name
import dns.rdatatype
import dns.dnssec

from dnssec_core.resolver import query_recursive, extract_rrset, extract_rrsig
from dnssec_core.validator import verify_ds_chain


def main():
    parser = argparse.ArgumentParser(
        description="Q4: DNSSEC Key Lifecycle Analyzer",
    )
    parser.add_argument("domain", help="Domain to analyze (e.g., cloudflare.com)")
    parser.add_argument("--server", required=True,
                        help="DNS server to query")
    args = parser.parse_args()

    domain = args.domain
    server = args.server
    domain_name = dns.name.from_text(domain)

    print(f"\nDomain: {domain}")
    print("=" * 60)

    # ── Fetch DNSKEY ──────────────────────────────────────────────────
    try:
        dk_resp = query_recursive(domain, dns.rdatatype.DNSKEY, server)
        dnskey_rrset = extract_rrset(dk_resp, domain_name, dns.rdatatype.DNSKEY,
                                     section=dk_resp.answer)
    except Exception as e:
        print(f"Error fetching DNSKEY: {e}")
        sys.exit(1)

    if dnskey_rrset is None:
        print("No DNSKEY records found — domain may not be DNSSEC-signed")
        sys.exit(1)

    # Separate KSKs and ZSKs
    ksks = []
    zsks = []
    for key in dnskey_rrset:
        key_id = dns.dnssec.key_id(key)
        algo = dns.dnssec.algorithm_to_text(key.algorithm)
        info = {
            "rdata": key,
            "key_id": key_id,
            "algorithm": algo,
            "flags": key.flags,
            "protocol": key.protocol,
        }
        if key.flags & 0x0001:  # SEP bit set → KSK
            ksks.append(info)
        else:
            zsks.append(info)

    print(f"\nDNSKEY Records: {len(dnskey_rrset)} total")
    print(f"  KSK (Key Signing Key, flag 257): {len(ksks)}")
    for k in ksks:
        print(f"    • Key ID: {k['key_id']}, Algorithm: {k['algorithm']}")
    print(f"  ZSK (Zone Signing Key, flag 256): {len(zsks)}")
    for z in zsks:
        print(f"    • Key ID: {z['key_id']}, Algorithm: {z['algorithm']}")

    # ── Fetch DS from parent ──────────────────────────────────────────
    try:
        ds_resp = query_recursive(domain, dns.rdatatype.DS, server)
        ds_rrset = extract_rrset(ds_resp, domain_name, dns.rdatatype.DS,
                                 section=ds_resp.answer)
    except Exception as e:
        print(f"\nError fetching DS: {e}")
        ds_rrset = None

    matched_ksks = set()
    unmatched_ksks = set()

    if ds_rrset:
        print(f"\nDS Records (from parent): {len(ds_rrset)}")
        for ds_rr in ds_rrset:
            algo = dns.dnssec.algorithm_to_text(ds_rr.algorithm)
            print(f"  • Key Tag: {ds_rr.key_tag}, Algorithm: {algo}, "
                  f"Digest Type: {ds_rr.digest_type}")

        # Match DS against KSKs
        for k in ksks:
            matched = False
            for ds_rr in ds_rrset:
                try:
                    computed = dns.dnssec.make_ds(
                        domain_name, k["rdata"], ds_rr.digest_type,
                        validating=True,
                    )
                    if (computed.key_tag == ds_rr.key_tag
                            and computed.digest == ds_rr.digest):
                        matched = True
                        matched_ksks.add(k["key_id"])
                        break
                except Exception:
                    continue
            if not matched:
                unmatched_ksks.add(k["key_id"])

        print(f"\n  DS ↔ KSK Matching:")
        for k in ksks:
            status = "✓ MATCHED" if k["key_id"] in matched_ksks else "✗ NO MATCH"
            print(f"    KSK {k['key_id']}: {status}")
    else:
        print("\nDS Records: None found (insecure delegation or root zone)")

    # ── Fetch RRSIG ───────────────────────────────────────────────────
    try:
        # Get RRSIG over DNSKEY
        dk_rrsig = extract_rrsig(dk_resp, domain_name, dns.rdatatype.DNSKEY,
                                 section=dk_resp.answer)

        # Get RRSIG over A record (or another common type)
        a_resp = query_recursive(domain, dns.rdatatype.A, server)
        a_rrsig = extract_rrsig(a_resp, domain_name, dns.rdatatype.A,
                                section=a_resp.answer)
    except Exception:
        dk_rrsig = None
        a_rrsig = None

    print(f"\nRRSIG Analysis:")
    now = datetime.datetime.now(datetime.timezone.utc)

    for label, rrsig_rrset, covers in [
        ("DNSKEY RRSIG", dk_rrsig, "DNSKEY"),
        ("A RRSIG", a_rrsig, "A"),
    ]:
        if rrsig_rrset:
            for rrsig_rr in rrsig_rrset:
                key_tag = rrsig_rr.key_tag
                algo = dns.dnssec.algorithm_to_text(rrsig_rr.algorithm)

                # Parse inception/expiration
                inception = _parse_dnssec_time(rrsig_rr.inception)
                expiration = _parse_dnssec_time(rrsig_rr.expiration)
                signer = str(rrsig_rr.signer)

                # Determine if it's signed by KSK or ZSK
                key_type = "unknown"
                for k in ksks:
                    if k["key_id"] == key_tag:
                        key_type = "KSK"
                        break
                else:
                    for z in zsks:
                        if z["key_id"] == key_tag:
                            key_type = "ZSK"
                            break

                days_left = (expiration - now).days if expiration else "?"

                print(f"  {label} (covers {covers}):")
                print(f"    Signed by: Key ID {key_tag} ({key_type}), "
                      f"Algorithm: {algo}")
                print(f"    Signer: {signer}")
                if inception:
                    print(f"    Inception:   {inception.strftime('%Y-%m-%d %H:%M:%S UTC')}")
                if expiration:
                    print(f"    Expiration:  {expiration.strftime('%Y-%m-%d %H:%M:%S UTC')} "
                          f"({days_left} days remaining)")
        else:
            print(f"  {label}: Not found")

    # ── Determine rollover status ─────────────────────────────────────
    print(f"\n{'=' * 60}")
    status, observations = _detect_rollover_status(
        ksks, zsks, matched_ksks, unmatched_ksks, ds_rrset,
    )
    print(f"Status: {status}")
    print(f"\nObservations:")
    for obs in observations:
        print(f"  - {obs}")


def _detect_rollover_status(ksks, zsks, matched_ksks, unmatched_ksks, ds_rrset):
    """Analyze key state and detect rollover conditions."""
    observations = []
    status = "Normal"

    # ── KSK analysis ──────────────────────────────────────────────────
    if len(ksks) > 1:
        observations.append(f"Multiple KSKs present ({len(ksks)} keys)")

        if matched_ksks and unmatched_ksks:
            status = "KSK Rollover in Progress"
            observations.append("Old + new KSK present")
            observations.append(
                f"DS matches key(s): {matched_ksks}, "
                f"unmatched: {unmatched_ksks}"
            )
            # Determine which is old vs new
            if len(matched_ksks) < len(ksks):
                observations.append("DS matches old KSK only → rollover not yet propagated to parent")
        elif matched_ksks and not unmatched_ksks:
            status = "KSK Rollover Completed (or pre-publish)"
            observations.append("All KSKs match DS records")
        elif not matched_ksks:
            status = "BROKEN — No KSK matches DS"
            observations.append("CRITICAL: No KSK matches any parent DS record")
    elif len(ksks) == 1:
        if matched_ksks:
            observations.append("Single KSK, DS matches — normal operation")
        elif ds_rrset:
            status = "BROKEN — KSK/DS Mismatch"
            observations.append("Single KSK does not match parent DS")
        else:
            observations.append("Single KSK, no DS at parent")
    else:
        observations.append("No KSK found — unusual configuration")

    # ── ZSK analysis ──────────────────────────────────────────────────
    if len(zsks) > 1:
        observations.append(f"Multiple ZSKs present ({len(zsks)} keys) — possible ZSK pre-publish rollover")
    elif len(zsks) == 1:
        observations.append("Single ZSK — normal operation")
    else:
        observations.append("No ZSK found — KSK may be used for signing all records (CSK mode)")

    return status, observations


def _parse_dnssec_time(ts):
    """
    Parse a DNSSEC timestamp into a datetime object.
    dnspython returns these as Unix epoch integers.
    """
    try:
        if isinstance(ts, int):
            return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)
        # Fallback: try YYYYMMDDHHMMSS string format
        s = str(ts)
        return datetime.datetime.strptime(s, "%Y%m%d%H%M%S").replace(
            tzinfo=datetime.timezone.utc
        )
    except Exception:
        return None


if __name__ == "__main__":
    main()
