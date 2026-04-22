"""
Low-level DNS query helpers with DNSSEC support.

Handles raw DNS message construction, UDP/TCP fallback,
and extraction of RRsets / RRSIGs from responses.
"""

import dns.message
import dns.query
import dns.name
import dns.rdatatype
import dns.rcode
import dns.flags


# ---------------------------------------------------------------------------
# Query helpers
# ---------------------------------------------------------------------------

def query_authoritative(domain, rdtype, server, want_dnssec=True, timeout=5):
    """
    Send a DNS query to *server* for *domain*/*rdtype*.

    Uses UDP first; falls back to TCP on truncation.
    Returns the dns.message.Message response.
    """
    if isinstance(domain, str):
        domain = dns.name.from_text(domain)
    if isinstance(rdtype, str):
        rdtype = dns.rdatatype.from_text(rdtype)

    request = dns.message.make_query(domain, rdtype, want_dnssec=want_dnssec)
    # Set the RD (Recursion Desired) bit to 0 — we do our own recursion
    request.flags &= ~dns.flags.RD

    try:
        response = dns.query.udp(request, server, timeout=timeout)
    except Exception:
        # Some servers may not respond on UDP
        response = dns.query.tcp(request, server, timeout=timeout)

    # If the response is truncated, retry over TCP
    if response.flags & dns.flags.TC:
        response = dns.query.tcp(request, server, timeout=timeout)

    return response


def query_recursive(domain, rdtype, server, want_dnssec=True, timeout=5):
    """
    Send a DNS query with RD=1 (let the server recurse for us).

    Useful when querying a caching resolver like 8.8.8.8 directly.
    """
    if isinstance(domain, str):
        domain = dns.name.from_text(domain)
    if isinstance(rdtype, str):
        rdtype = dns.rdatatype.from_text(rdtype)

    request = dns.message.make_query(domain, rdtype, want_dnssec=want_dnssec)
    # RD is set by default in make_query

    try:
        response = dns.query.udp(request, server, timeout=timeout)
    except Exception:
        response = dns.query.tcp(request, server, timeout=timeout)

    if response.flags & dns.flags.TC:
        response = dns.query.tcp(request, server, timeout=timeout)

    return response


# ---------------------------------------------------------------------------
# RRset extraction helpers
# ---------------------------------------------------------------------------

def extract_rrset(message, name, rdtype, section=None):
    """
    Extract an RRset from *message* matching *name* and *rdtype*.

    Searches answer, then authority, then additional sections
    (or only the specified *section*).

    Returns the RRset or None.
    """
    if isinstance(name, str):
        name = dns.name.from_text(name)
    if isinstance(rdtype, str):
        rdtype = dns.rdatatype.from_text(rdtype)

    sections = [section] if section is not None else [
        message.answer, message.authority, message.additional
    ]

    for sec in sections:
        for rrset in sec:
            if rrset.name == name and rrset.rdtype == rdtype:
                return rrset
    return None


def extract_rrsig(message, name, covers_rdtype, section=None):
    """
    Extract RRSIG records from *message* that cover *covers_rdtype*
    for the given *name*.

    Returns the RRSIG RRset or None.
    """
    if isinstance(name, str):
        name = dns.name.from_text(name)
    if isinstance(covers_rdtype, str):
        covers_rdtype = dns.rdatatype.from_text(covers_rdtype)

    sections = [section] if section is not None else [
        message.answer, message.authority, message.additional
    ]

    for sec in sections:
        for rrset in sec:
            if (rrset.name == name
                    and rrset.rdtype == dns.rdatatype.RRSIG
                    and rrset.covers == covers_rdtype):
                return rrset
    return None


def get_ns_addresses(domain, server, timeout=5):
    """
    Fetch NS records for *domain* from *server*, then resolve
    each NS name to an IP address.

    Returns a list of (ns_name, ip_address) tuples.
    """
    if isinstance(domain, str):
        domain = dns.name.from_text(domain)

    response = query_authoritative(domain, dns.rdatatype.NS, server, timeout=timeout)

    ns_names = []
    # Check authority section (referral) and answer section
    for section in [response.answer, response.authority]:
        for rrset in section:
            if rrset.rdtype == dns.rdatatype.NS:
                for rr in rrset:
                    ns_names.append(rr.target)

    results = []
    for ns_name in ns_names:
        # First try glue records in additional section
        for rrset in response.additional:
            if rrset.name == ns_name and rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
                for rr in rrset:
                    results.append((str(ns_name), str(rr)))
                break
        else:
            # No glue — resolve the NS name using the provided server
            try:
                a_resp = query_recursive(ns_name, dns.rdatatype.A, server, want_dnssec=False)
                for rrset in a_resp.answer:
                    if rrset.rdtype == dns.rdatatype.A:
                        for rr in rrset:
                            results.append((str(ns_name), str(rr)))
            except Exception:
                pass

    return results


def get_rcode(response):
    """Return the rcode of a DNS response as a string."""
    return dns.rcode.to_text(response.rcode())
