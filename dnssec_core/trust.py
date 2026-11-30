"""
Chain-of-trust resolution: recursive DNSSEC-aware resolver.

Walks the DNS hierarchy from root → TLD → authoritative,
validating DNSKEY/RRSIG/DS at each delegation step.
"""

from dataclasses import dataclass, field
from typing import Optional

import dns.name
import dns.rdatatype
import dns.rcode
import dns.dnssec
import dns.flags

from dnssec_core.resolver import (
    query_authoritative,
    query_recursive,
    extract_rrset,
    extract_rrsig,
    get_rcode,
)
from dnssec_core.validator import verify_rrsig, verify_ds_chain, ValidationStep


# ---------------------------------------------------------------------------
# IANA root trust anchor (DS for the root zone KSK)
# Updated: root KSK 2017 (key tag 20326)
# See https://data.iana.org/root-anchors/root-anchors.xml
# ---------------------------------------------------------------------------

# Root DNSKEY key tag 20326, algorithm 8 (RSASHA256), digest type 2 (SHA-256)
ROOT_DS_RECORDS = [
    # KSK-2017 (key tag 20326)
    ". IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
    # KSK-2024 (key tag 38696)
    ". IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"
]

# Well-known root server IPs
ROOT_SERVERS = [
    "198.41.0.4",      # a.root-servers.net
    "199.9.14.201",    # b.root-servers.net
    "192.33.4.12",     # c.root-servers.net
    "199.7.91.13",     # d.root-servers.net
    "192.203.230.10",  # e.root-servers.net
    "192.5.5.241",     # f.root-servers.net
    "192.112.36.4",    # g.root-servers.net
    "198.97.190.53",   # h.root-servers.net
    "192.36.148.17",   # i.root-servers.net
    "192.58.128.30",   # j.root-servers.net
    "193.0.14.129",    # k.root-servers.net
    "199.7.83.42",     # l.root-servers.net
    "202.12.27.33",    # m.root-servers.net
]


def _get_root_ds_list():
    """Parse the hardcoded root DS records into dns.rdata objects."""
    return [dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DS, ds.split("DS ")[1])
            for ds in ROOT_DS_RECORDS]


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------

@dataclass
class HopResult:
    """Validation result at one hop in the resolution chain."""
    zone: str
    server: str
    dnskey_validated: bool = False
    rrsig_validated: bool = False
    ds_validated: bool = False
    steps: list = field(default_factory=list)
    error: str = ""


@dataclass
class ResolutionResult:
    """Complete result of a recursive DNSSEC resolution."""
    query: str
    record_type: str
    ip_addresses: list = field(default_factory=list)
    dnssec_verified: bool = False
    path: list = field(default_factory=list)    # list of zone names traversed
    hops: list = field(default_factory=list)    # list of HopResult
    error: str = ""
    # Denial of existence fields
    exists: bool = True
    nxdomain: bool = False
    nodata: bool = False
    denial_type: str = ""
    denial_proof_valid: bool = False


# ---------------------------------------------------------------------------
# Recursive resolution with DNSSEC
# ---------------------------------------------------------------------------

def resolve_with_dnssec(domain, rdtype="A", root_server=None, trust_anchor=None):
    """
    Recursively resolve *domain*/*rdtype* starting from a root server,
    validating DNSSEC at each delegation step.

    *trust_anchor*: Optional DS record text for root validation. If None,
    uses the IANA root trust anchor.

    Returns a ResolutionResult.
    """
    result = ResolutionResult(query=domain, record_type=rdtype)

    if isinstance(rdtype, str):
        rdtype_enum = dns.rdatatype.from_text(rdtype)
    else:
        rdtype_enum = rdtype
        rdtype = dns.rdatatype.to_text(rdtype_enum)
    result.record_type = rdtype

    domain_name = dns.name.from_text(domain)
    server = root_server or ROOT_SERVERS[0]

    # Build the delegation chain: . → com. → example.com.
    labels = []
    current = domain_name
    while current != dns.name.root:
        labels.append(current)
        current = current.parent()
    labels.append(dns.name.root)
    labels.reverse()  # ['.', 'com.', 'example.com.']

    # ── Step 0: Validate root DNSKEY against trust anchor ────────────
    try:
        root_hop = _validate_root_dnskey(server, trust_anchor=trust_anchor)
        result.hops.append(root_hop)
        result.path.append("Root")

        if not root_hop.dnskey_validated:
            result.error = f"Root DNSKEY validation failed: {root_hop.error}"
            return result

        # Keep track of the current zone's validated DNSKEY
        current_dnskeys = root_hop._dnskey_rrset  # stashed on the hop
        current_zone = dns.name.root
        current_server = server

    except Exception as e:
        result.error = f"Failed to query root server: {e}"
        return result

    # ── Walk delegation chain ────────────────────────────────────────
    for i, zone_name in enumerate(labels[1:], start=1):
        hop = HopResult(zone=str(zone_name), server=current_server)
        is_final = (i == len(labels) - 1)

        try:
            # Query the current server for the next zone
            response = query_authoritative(
                domain_name if is_final else zone_name,
                rdtype_enum if is_final else dns.rdatatype.NS,
                current_server,
            )

            rcode = get_rcode(response)

            # ── Get the DS record for this zone from the parent ──────
            ds_response = query_authoritative(
                zone_name, dns.rdatatype.DS, current_server
            )
            ds_rrset = extract_rrset(ds_response, zone_name, dns.rdatatype.DS)
            ds_rrsig = extract_rrsig(ds_response, zone_name, dns.rdatatype.DS)

            if ds_rrset and ds_rrsig and current_dnskeys:
                # Validate the DS RRSIG using the parent's DNSKEY
                ok_ds_sig, detail = verify_rrsig(
                    ds_rrset, ds_rrsig, current_dnskeys,
                    owner_name=current_zone,
                )
                hop.steps.append(ValidationStep(
                    description="DS RRSIG verified" if ok_ds_sig else "DS RRSIG failed",
                    success=ok_ds_sig, detail=detail,
                ))
            elif ds_rrset is None:
                hop.steps.append(ValidationStep(
                    description="No DS at parent",
                    success=False, detail="Zone may not be signed",
                ))

            # ── Find NS for the child zone, get a server IP ──────────
            child_server = _find_child_server(response, zone_name, current_server)
            if child_server is None:
                # Try a different approach — query NS directly
                ns_resp = query_authoritative(zone_name, dns.rdatatype.NS, current_server)
                child_server = _find_child_server(ns_resp, zone_name, current_server)

            if child_server is None:
                if is_final:
                    # Not a delegation point — this is just a record under
                    # the current zone (e.g., www.example.com inside
                    # example.com). Query the answer from the last
                    # authoritative server instead.
                    child_server = current_server
                    child_dnskey = current_dnskeys
                    zone_name = current_zone
                    hop.zone = str(zone_name)
                    hop.server = child_server
                    hop.steps.clear()  # Remove any DS-check steps for the non-delegated label

                    # Skip DNSKEY/DS steps — we already validated this zone
                    # Jump directly to fetching the answer
                    final_response = query_authoritative(
                        domain_name, rdtype_enum, child_server
                    )
                    final_rcode = get_rcode(final_response)

                    if final_rcode != "NOERROR" and final_rcode != "NXDOMAIN":
                        hop.error = f"Final query returned {final_rcode}"
                        result.hops.append(hop)
                        result.path.append(str(zone_name).rstrip('.') or ".")
                        result.error = hop.error
                        return result

                    ans_rrset = extract_rrset(
                        final_response, domain_name, rdtype_enum,
                        section=final_response.answer,
                    )
                    
                    if final_rcode == "NXDOMAIN" or (final_rcode == "NOERROR" and not ans_rrset):
                        # Handle Denial of Existence
                        result.exists = False
                        if final_rcode == "NXDOMAIN":
                            result.nxdomain = True
                        else:
                            result.nodata = True
                            
                        from dnssec_core.nsec import verify_denial_proof
                        denial_res = verify_denial_proof(domain_name, rdtype_enum, final_response, child_dnskey, zone_name, result.nxdomain, result.nodata)
                        result.denial_type = denial_res.denial_type
                        result.denial_proof_valid = denial_res.proof_valid
                        hop.steps.extend(denial_res.steps)
                        if not denial_res.proof_valid:
                            hop.error = denial_res.error
                        result.dnssec_verified = denial_res.proof_valid
                        result.hops.append(hop)
                        result.path.append(str(zone_name).rstrip('.') or ".")
                        break
                        
                    ans_rrsig = extract_rrsig(
                        final_response, domain_name, rdtype_enum,
                        section=final_response.answer,
                    )

                    if ans_rrset:
                        result.ip_addresses = [str(rr) for rr in ans_rrset]

                    if ans_rrset and ans_rrsig and child_dnskey:
                        ok_ans, ans_detail = verify_rrsig(
                            ans_rrset, ans_rrsig, child_dnskey,
                            owner_name=zone_name,
                        )
                        hop.rrsig_validated = ok_ans
                        hop.dnskey_validated = True
                        hop.ds_validated = True
                        hop.steps.append(ValidationStep(
                            description=f"{rdtype} RRSIG verified" if ok_ans
                            else f"{rdtype} RRSIG FAILED",
                            success=ok_ans, detail=ans_detail,
                        ))

                    result.hops.append(hop)
                    result.path.append(str(zone_name).rstrip('.') or ".")
                    break
                else:
                    hop.error = "Could not find authoritative server for zone"
                    hop.steps.append(ValidationStep(
                        description="NS resolution",
                        success=False, detail="No glue/additional records found",
                    ))
                    result.hops.append(hop)
                    result.path.append(str(zone_name).rstrip('.') or ".")
                    result.error = hop.error
                    return result

            hop.server = child_server

            # ── Fetch DNSKEY for this zone from the child server ─────
            dk_response = query_authoritative(
                zone_name, dns.rdatatype.DNSKEY, child_server
            )
            child_dnskey = extract_rrset(
                dk_response, zone_name, dns.rdatatype.DNSKEY,
                section=dk_response.answer,
            )
            child_dnskey_rrsig = extract_rrsig(
                dk_response, zone_name, dns.rdatatype.DNSKEY,
                section=dk_response.answer,
            )

            if child_dnskey is None:
                hop.error = "No DNSKEY returned by child zone"
                hop.steps.append(ValidationStep(
                    description="DNSKEY retrieval",
                    success=False, detail="No DNSKEY in answer",
                ))
                result.hops.append(hop)
                result.path.append(str(zone_name).rstrip('.') or ".")
                result.error = hop.error
                return result

            hop.steps.append(ValidationStep(
                description="DNSKEY retrieved",
                success=True,
                detail=f"{len(child_dnskey)} key(s)",
            ))

            # ── Validate child DNSKEY via DS chain ───────────────────
            if ds_rrset:
                ok_chain, chain_detail = verify_ds_chain(
                    zone_name, child_dnskey, ds_rrset
                )
                hop.ds_validated = ok_chain
                hop.steps.append(ValidationStep(
                    description="DS → DNSKEY chain" if ok_chain
                    else "DS → DNSKEY chain FAILED",
                    success=ok_chain, detail=chain_detail,
                ))

            # ── Validate DNSKEY self-signature ───────────────────────
            if child_dnskey_rrsig:
                ok_dk, dk_detail = verify_rrsig(
                    child_dnskey, child_dnskey_rrsig, child_dnskey,
                    owner_name=zone_name,
                )
                hop.dnskey_validated = ok_dk
                hop.steps.append(ValidationStep(
                    description="DNSKEY self-signature verified" if ok_dk
                    else "DNSKEY self-signature FAILED",
                    success=ok_dk, detail=dk_detail,
                ))

            # ── If final zone, fetch and validate the answer ─────────
            if is_final:
                final_response = query_authoritative(
                    domain_name, rdtype_enum, child_server
                )
                final_rcode = get_rcode(final_response)

                if final_rcode != "NOERROR" and final_rcode != "NXDOMAIN":
                    hop.error = f"Final query returned {final_rcode}"
                    result.hops.append(hop)
                    result.path.append(str(zone_name).rstrip('.') or ".")
                    result.error = hop.error
                    return result

                ans_rrset = extract_rrset(
                    final_response, domain_name, rdtype_enum,
                    section=final_response.answer,
                )
                
                if final_rcode == "NXDOMAIN" or (final_rcode == "NOERROR" and not ans_rrset):
                    # Handle Denial of Existence
                    result.exists = False
                    if final_rcode == "NXDOMAIN":
                        result.nxdomain = True
                    else:
                        result.nodata = True
                        
                    from dnssec_core.nsec import verify_denial_proof
                    denial_res = verify_denial_proof(domain_name, rdtype_enum, final_response, child_dnskey, zone_name, result.nxdomain, result.nodata)
                    result.denial_type = denial_res.denial_type
                    result.denial_proof_valid = denial_res.proof_valid
                    hop.steps.extend(denial_res.steps)
                    if not denial_res.proof_valid:
                        hop.error = denial_res.error
                    result.dnssec_verified = denial_res.proof_valid
                    break
                    
                ans_rrsig = extract_rrsig(
                    final_response, domain_name, rdtype_enum,
                    section=final_response.answer,
                )

                if ans_rrset:
                    result.ip_addresses = [str(rr) for rr in ans_rrset]

                if ans_rrset and ans_rrsig and child_dnskey:
                    ok_ans, ans_detail = verify_rrsig(
                        ans_rrset, ans_rrsig, child_dnskey,
                        owner_name=zone_name,
                    )
                    hop.rrsig_validated = ok_ans
                    hop.steps.append(ValidationStep(
                        description=f"{rdtype} RRSIG verified" if ok_ans
                        else f"{rdtype} RRSIG FAILED",
                        success=ok_ans, detail=ans_detail,
                    ))
                elif ans_rrset and ans_rrsig is None:
                    hop.steps.append(ValidationStep(
                        description=f"No RRSIG for {rdtype}",
                        success=False,
                        detail="Answer has no RRSIG",
                    ))

            # Update state for next hop
            current_dnskeys = child_dnskey
            current_zone = zone_name
            current_server = child_server

        except Exception as e:
            hop.error = str(e)
            hop.steps.append(ValidationStep(
                description="Error during resolution",
                success=False, detail=str(e),
            ))
            result.hops.append(hop)
            result.path.append(str(zone_name).rstrip('.') or ".")
            result.error = str(e)
            return result

        result.hops.append(hop)
        result.path.append(str(zone_name).rstrip('.') or ".")

    # ── Check overall success ────────────────────────────────────────
    all_ok = all(
        hop.dnskey_validated and (hop.ds_validated or i == 0)
        for i, hop in enumerate(result.hops)
    )
    # Also check that the final hop has a verified RRSIG, or a valid denial proof
    if result.hops:
        final_hop = result.hops[-1]
        if result.exists:
            all_ok = all_ok and final_hop.rrsig_validated
        else:
            all_ok = all_ok and result.denial_proof_valid

    result.dnssec_verified = all_ok
    return result


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _validate_root_dnskey(server, trust_anchor=None):
    """
    Fetch and validate the root zone DNSKEY against the given trust anchor.
    If trust_anchor is None, uses the IANA trust anchor.
    """
    import dns.rdata
    import dns.rdataclass

    hop = HopResult(zone=".", server=server)

    # Fetch root DNSKEY
    response = query_authoritative(dns.name.root, dns.rdatatype.DNSKEY, server)
    dnskey_rrset = extract_rrset(response, dns.name.root, dns.rdatatype.DNSKEY,
                                 section=response.answer)
    dnskey_rrsig = extract_rrsig(response, dns.name.root, dns.rdatatype.DNSKEY,
                                 section=response.answer)

    if dnskey_rrset is None:
        hop.error = "No root DNSKEY returned"
        return hop

    hop.steps.append(ValidationStep(
        description="Root DNSKEY retrieved",
        success=True,
        detail=f"{len(dnskey_rrset)} key(s)",
    ))

    # Validate self-signature
    if dnskey_rrsig:
        ok, detail = verify_rrsig(dnskey_rrset, dnskey_rrsig, dnskey_rrset,
                                  owner_name=dns.name.root)
        hop.steps.append(ValidationStep(
            description="Root DNSKEY self-signature verified" if ok
            else "Root DNSKEY self-signature FAILED",
            success=ok, detail=detail,
        ))
        if not ok:
            hop.error = detail
            return hop
    else:
        hop.error = "No RRSIG for root DNSKEY"
        return hop

    # Validate against trust anchor DS
    if trust_anchor:
        root_ds_list = [dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DS,
                                            trust_anchor)]
    else:
        root_ds_list = _get_root_ds_list()

    for dnskey in dnskey_rrset:
        if (dnskey.flags & 0x0001) == 0:
            continue  # skip ZSKs
        try:
            for root_ds in root_ds_list:
                computed = dns.dnssec.make_ds(dns.name.root, dnskey,
                                              root_ds.digest_type, validating=True)
                if (computed.key_tag == root_ds.key_tag
                        and computed.digest == root_ds.digest):
                    hop.ds_validated = True
                    hop.steps.append(ValidationStep(
                        description="Root DNSKEY matches expected trust anchor",
                        success=True,
                        detail=f"Key tag {root_ds.key_tag}",
                    ))
                    break
            if hop.ds_validated:
                break
        except Exception:
            continue

    if not hop.ds_validated:
        hop.error = "Root DNSKEY does not match trust anchor"
        hop.steps.append(ValidationStep(
            description="Trust anchor verification FAILED",
            success=False,
            detail="No root KSK matched the expected DS",
        ))
        return hop

    hop.dnskey_validated = True

    # Stash the DNSKEY for use by the caller
    hop._dnskey_rrset = dnskey_rrset

    return hop


def _find_child_server(response, zone_name, fallback_server):
    """
    Extract an authoritative server IP for *zone_name* from a
    referral response (NS + glue in additional).
    """
    if isinstance(zone_name, str):
        zone_name = dns.name.from_text(zone_name)

    ns_names = []
    for section in [response.authority, response.answer]:
        for rrset in section:
            if rrset.rdtype == dns.rdatatype.NS and rrset.name == zone_name:
                for rr in rrset:
                    ns_names.append(rr.target)

    # Look for glue A records
    for ns_name in ns_names:
        for rrset in response.additional:
            if rrset.name == ns_name and rrset.rdtype == dns.rdatatype.A:
                for rr in rrset:
                    return str(rr)

    # No glue — try resolving NS name via the fallback server
    for ns_name in ns_names:
        try:
            a_resp = query_recursive(ns_name, dns.rdatatype.A, fallback_server,
                                     want_dnssec=False)
            for rrset in a_resp.answer:
                if rrset.rdtype == dns.rdatatype.A:
                    for rr in rrset:
                        return str(rr)
        except Exception:
            continue

    return None
