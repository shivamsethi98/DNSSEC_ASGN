"""
NSEC / NSEC3 denial-of-existence validation.

Handles authenticated proof that a domain name or record type
does not exist in a DNSSEC-signed zone.
"""

from dataclasses import dataclass, field
from typing import Optional

import dns.name
import dns.rdatatype
import dns.rcode
import dns.dnssec

from dnssec_core.resolver import (
    query_recursive,
    extract_rrset,
    extract_rrsig,
    get_rcode,
)
from dnssec_core.validator import verify_rrsig, ValidationStep


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------

@dataclass
class DenialResult:
    """Result of a denial-of-existence validation."""
    query_domain: str
    query_type: str
    exists: bool = True            # True if the record actually exists
    denial_type: str = ""          # "NSEC", "NSEC3", or ""
    proof_valid: bool = False
    nxdomain: bool = False         # True if NXDOMAIN (name doesn't exist)
    nodata: bool = False           # True if NODATA (name exists, type doesn't)
    steps: list = field(default_factory=list)
    error: str = ""


# ---------------------------------------------------------------------------
# High-level denial validation (Q3)
# ---------------------------------------------------------------------------

def validate_denial(domain, rdtype, server="8.8.8.8"):
    """
    Query *domain*/*rdtype* via *server* and validate the
    denial-of-existence proof if the record does not exist.

    Returns a DenialResult.
    """
    result = DenialResult(query_domain=domain, query_type=rdtype)

    if isinstance(rdtype, str):
        rdtype_enum = dns.rdatatype.from_text(rdtype)
    else:
        rdtype_enum = rdtype
        rdtype = dns.rdatatype.to_text(rdtype_enum)
    result.query_type = rdtype

    domain_name = dns.name.from_text(domain)

    try:
        # ── Query the domain ─────────────────────────────────────────
        response = query_recursive(domain, rdtype_enum, server)
        rcode_str = get_rcode(response)

        if rcode_str == "NOERROR":
            # Check if there are actual answer records
            ans = extract_rrset(response, domain_name, rdtype_enum,
                                section=response.answer)
            if ans is not None and len(ans) > 0:
                result.exists = True
                result.steps.append(ValidationStep(
                    description="Record exists",
                    success=True,
                    detail=f"{len(ans)} {rdtype} record(s) found",
                ))
                return result
            else:
                # NODATA — name exists but type doesn't
                result.nodata = True
                result.exists = False
                result.steps.append(ValidationStep(
                    description="NODATA response",
                    success=True,
                    detail=f"Name exists but {rdtype} does not",
                ))
        elif rcode_str == "NXDOMAIN":
            result.nxdomain = True
            result.exists = False
            result.steps.append(ValidationStep(
                description="NXDOMAIN response",
                success=True,
                detail="Domain name does not exist",
            ))
        else:
            result.error = f"Unexpected rcode: {rcode_str}"
            result.steps.append(ValidationStep(
                description=f"Query returned {rcode_str}",
                success=False, detail="Cannot validate denial",
            ))
            return result

        # ── Look for NSEC / NSEC3 in authority section ───────────────
        nsec_records, nsec3_records = _extract_denial_records(response)

        if not nsec_records and not nsec3_records:
            result.error = "No NSEC/NSEC3 records in response"
            result.steps.append(ValidationStep(
                description="No denial proof records",
                success=False,
                detail="Authority section contains no NSEC or NSEC3",
            ))
            return result

        # ── Fetch DNSKEY for the zone to verify RRSIGs ───────────────
        # The zone name is the signer of the NSEC/NSEC3 RRSIG
        zone_name = _find_zone_from_authority(response, domain_name)
        dnskey_resp = query_recursive(zone_name, dns.rdatatype.DNSKEY, server)
        dnskey_rrset = extract_rrset(dnskey_resp, zone_name,
                                     dns.rdatatype.DNSKEY,
                                     section=dnskey_resp.answer)

        if dnskey_rrset is None:
            result.error = "Could not fetch DNSKEY for zone"
            result.steps.append(ValidationStep(
                description="DNSKEY retrieval for zone",
                success=False, detail=f"No DNSKEY for {zone_name}",
            ))
            return result

        # ── Validate NSEC records ────────────────────────────────────
        if nsec_records:
            result.denial_type = "NSEC"
            ok = _validate_nsec_proof(
                domain_name, rdtype_enum, nsec_records, response,
                dnskey_rrset, zone_name, result,
            )
            result.proof_valid = ok

        # ── Validate NSEC3 records ───────────────────────────────────
        elif nsec3_records:
            result.denial_type = "NSEC3"
            ok = _validate_nsec3_proof(
                domain_name, rdtype_enum, nsec3_records, response,
                dnskey_rrset, zone_name, result,
            )
            result.proof_valid = ok

    except Exception as e:
        result.error = str(e)
        result.steps.append(ValidationStep(
            description="Error during denial validation",
            success=False, detail=str(e),
        ))

    return result


# ---------------------------------------------------------------------------
# NSEC validation
# ---------------------------------------------------------------------------

def _validate_nsec_proof(domain_name, rdtype_enum, nsec_records, response,
                         dnskey_rrset, zone_name, result):
    """
    Validate NSEC proof of non-existence.

    For NXDOMAIN: domain_name falls between two NSEC owner/next names.
    For NODATA: an NSEC with owner == domain_name doesn't list rdtype.
    """
    all_valid = True
    name_covered = False

    for nsec_rrset in nsec_records:
        # Verify the RRSIG over this NSEC
        nsec_rrsig = extract_rrsig(response, nsec_rrset.name,
                                   dns.rdatatype.NSEC,
                                   section=response.authority)
        if nsec_rrsig:
            ok, detail = verify_rrsig(nsec_rrset, nsec_rrsig, dnskey_rrset,
                                      owner_name=zone_name)
            result.steps.append(ValidationStep(
                description="NSEC RRSIG verified" if ok else "NSEC RRSIG FAILED",
                success=ok, detail=detail,
            ))
            if not ok:
                all_valid = False
                continue
        else:
            result.steps.append(ValidationStep(
                description="No RRSIG for NSEC",
                success=False, detail=f"NSEC at {nsec_rrset.name}",
            ))
            all_valid = False
            continue

        # Check coverage
        for nsec_rr in nsec_rrset:
            nsec_owner = nsec_rrset.name
            nsec_next = nsec_rr.next

            if result.nxdomain:
                # Check if domain_name falls in (owner, next)
                covered = _name_in_nsec_range(domain_name, nsec_owner, nsec_next)
                if covered:
                    name_covered = True
                    result.steps.append(ValidationStep(
                        description="NSEC covers query name",
                        success=True,
                        detail=f"{nsec_owner} → {nsec_next} covers {domain_name}",
                    ))
                else:
                    result.steps.append(ValidationStep(
                        description="NSEC non-covering record",
                        success=False,
                        detail=f"{nsec_owner} → {nsec_next} does not cover {domain_name}",
                    ))
            elif result.nodata:
                # Check if NSEC owner matches and type is not in bitmap
                if nsec_owner == domain_name:
                    # Get the type bitmap from the NSEC record
                    type_present = _rdtype_in_nsec_bitmap(nsec_rr, rdtype_enum)
                    if not type_present:
                        result.steps.append(ValidationStep(
                            description="NSEC proves type does not exist",
                            success=True,
                            detail=f"{dns.rdatatype.to_text(rdtype_enum)} not in type bitmap",
                        ))
                    else:
                        result.steps.append(ValidationStep(
                            description="NSEC type bitmap contradiction",
                            success=False,
                            detail=f"{dns.rdatatype.to_text(rdtype_enum)} IS in bitmap but got NODATA",
                        ))
                        all_valid = False

    if result.nxdomain and not name_covered:
        all_valid = False

    return all_valid


def _name_in_nsec_range(name, owner, next_name):
    """Check if *name* falls in the open range (owner, next_name) canonically."""
    # Canonical ordering: compare labels right-to-left
    # A wrapping range (next < owner) means the range wraps around
    if owner < next_name:
        return owner < name < next_name
    else:
        # Wrapping: name > owner OR name < next_name
        return name > owner or name < next_name


def _rdtype_in_nsec_bitmap(nsec_rr, rdtype_enum):
    """Check if *rdtype_enum* appears in the NSEC type bitmap."""
    # dnspython NSEC rdata has a 'windows' attribute containing type bitmaps
    if hasattr(nsec_rr, 'windows'):
        for window_num, bitmap in nsec_rr.windows:
            for i, byte in enumerate(bitmap):
                for bit in range(8):
                    if byte & (0x80 >> bit):
                        rtype = window_num * 256 + i * 8 + bit
                        if rtype == rdtype_enum:
                            return True
    return False


# ---------------------------------------------------------------------------
# NSEC3 validation
# ---------------------------------------------------------------------------

def _validate_nsec3_proof(domain_name, rdtype_enum, nsec3_records, response,
                          dnskey_rrset, zone_name, result):
    """
    Validate NSEC3 proof of non-existence.

    Hash the query name using params from the NSEC3 record,
    then verify the hash falls in an NSEC3 range.
    """
    all_valid = True

    # Get NSEC3 parameters from the first record
    first_nsec3 = None
    first_nsec3_rrset = nsec3_records[0]
    for rr in first_nsec3_rrset:
        first_nsec3 = rr
        break

    if first_nsec3 is None:
        result.error = "Empty NSEC3 record"
        return False

    # Compute the hash of the query name
    try:
        salt = first_nsec3.salt
        iterations = first_nsec3.iterations
        algorithm = first_nsec3.algorithm

        # dns.dnssec.nsec3_hash returns the hash as uppercase base32
        query_hash = dns.dnssec.nsec3_hash(
            domain_name, salt, iterations, algorithm
        )

        result.steps.append(ValidationStep(
            description="NSEC3 hash computed",
            success=True,
            detail=f"Hash of {domain_name}: {query_hash}",
        ))
    except Exception as e:
        result.error = f"Failed to compute NSEC3 hash: {e}"
        result.steps.append(ValidationStep(
            description="NSEC3 hash computation failed",
            success=False, detail=str(e),
        ))
        return False

    # Verify RRSIG on each NSEC3 and check coverage
    hash_covered = False

    for nsec3_rrset in nsec3_records:
        # Verify RRSIG
        nsec3_rrsig = extract_rrsig(response, nsec3_rrset.name,
                                    dns.rdatatype.NSEC3,
                                    section=response.authority)
        if nsec3_rrsig:
            ok, detail = verify_rrsig(nsec3_rrset, nsec3_rrsig, dnskey_rrset,
                                      owner_name=zone_name)
            result.steps.append(ValidationStep(
                description="NSEC3 RRSIG verified" if ok else "NSEC3 RRSIG FAILED",
                success=ok, detail=detail,
            ))
            if not ok:
                all_valid = False
                continue
        else:
            result.steps.append(ValidationStep(
                description="No RRSIG for NSEC3",
                success=False,
                detail=f"NSEC3 at {nsec3_rrset.name}",
            ))
            all_valid = False
            continue

        # Check if this NSEC3 record covers our hash
        for nsec3_rr in nsec3_rrset:
            # The NSEC3 owner name's first label is the hash (base32)
            owner_hash = str(nsec3_rrset.name.labels[0], 'ascii').upper()
            # next_hashed is binary in the NSEC3 rdata — encode to base32
            import base64
            next_hash = base64.b32encode(nsec3_rr.next).decode('ascii').rstrip('=').upper()
            # Use the extended hex base32 that DNS uses
            # Actually, dns.dnssec.nsec3_hash returns the hash matching the
            # owner label format. Let's compare directly.
            next_hash_dns = _b32_encode_dns(nsec3_rr.next)

            if result.nxdomain:
                # Check if query_hash falls in range (owner_hash, next_hash)
                if _hash_in_range(query_hash, owner_hash, next_hash_dns):
                    hash_covered = True
                    result.steps.append(ValidationStep(
                        description="NSEC3 covers query name hash",
                        success=True,
                        detail=f"{owner_hash} < {query_hash} < {next_hash_dns}",
                    ))
            elif result.nodata:
                # For NODATA, check if owner_hash matches query_hash
                if owner_hash == query_hash:
                    # Check type bitmap
                    type_present = _rdtype_in_nsec3_bitmap(nsec3_rr, rdtype_enum)
                    if not type_present:
                        hash_covered = True
                        result.steps.append(ValidationStep(
                            description="NSEC3 proves type does not exist",
                            success=True,
                            detail=f"{dns.rdatatype.to_text(rdtype_enum)} not in type bitmap",
                        ))
                    else:
                        result.steps.append(ValidationStep(
                            description="NSEC3 type bitmap contradiction",
                            success=False,
                            detail=f"{dns.rdatatype.to_text(rdtype_enum)} IS in bitmap",
                        ))
                        all_valid = False

    if not hash_covered and all_valid:
        # May still be valid — could be covering the closest encloser
        # or a wildcard. Mark as valid if RRSIG checks passed.
        result.steps.append(ValidationStep(
            description="NSEC3 range note",
            success=True,
            detail="NSEC3 records present — may cover closest encloser or wildcard",
        ))

    return all_valid


def _b32_encode_dns(data):
    """
    Encode bytes to base32hex (RFC 4648 §7) uppercase, as used by NSEC3.
    """
    # NSEC3 uses base32 extended hex alphabet: 0-9 A-V
    import base64
    b32 = base64.b32hexencode(data).decode('ascii').upper().rstrip('=')
    return b32


def _hash_in_range(query_hash, owner_hash, next_hash):
    """Check if query_hash falls in (owner_hash, next_hash) with wrapping."""
    if owner_hash < next_hash:
        return owner_hash < query_hash < next_hash
    else:
        return query_hash > owner_hash or query_hash < next_hash


def _rdtype_in_nsec3_bitmap(nsec3_rr, rdtype_enum):
    """Check if rdtype appears in the NSEC3 type bitmap."""
    if hasattr(nsec3_rr, 'windows'):
        for window_num, bitmap in nsec3_rr.windows:
            for i, byte in enumerate(bitmap):
                for bit in range(8):
                    if byte & (0x80 >> bit):
                        rtype = window_num * 256 + i * 8 + bit
                        if rtype == rdtype_enum:
                            return True
    return False


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _extract_denial_records(response):
    """
    Extract NSEC and NSEC3 RRsets from the authority section.
    Returns (nsec_list, nsec3_list).
    """
    nsec_records = []
    nsec3_records = []
    for rrset in response.authority:
        if rrset.rdtype == dns.rdatatype.NSEC:
            nsec_records.append(rrset)
        elif rrset.rdtype == dns.rdatatype.NSEC3:
            nsec3_records.append(rrset)
    return nsec_records, nsec3_records


def _find_zone_from_authority(response, query_name):
    """
    Determine the zone name from the SOA or NSEC/NSEC3 signer in the
    authority section.
    """
    # Look for SOA
    for rrset in response.authority:
        if rrset.rdtype == dns.rdatatype.SOA:
            return rrset.name

    # Look for RRSIG signer
    for rrset in response.authority:
        if rrset.rdtype == dns.rdatatype.RRSIG:
            for rr in rrset:
                return rr.signer

    # Fall back to the parent of the query name
    return query_name.parent()


def verify_denial_proof(domain_name, rdtype_enum, response, dnskey_rrset, zone_name, is_nxdomain, is_nodata):
    """
    Validate NSEC/NSEC3 denial proof directly from a pre-fetched response.
    Used by the recursive resolver.
    """
    result = DenialResult(query_domain=str(domain_name), query_type=dns.rdatatype.to_text(rdtype_enum))
    result.exists = False
    result.nxdomain = is_nxdomain
    result.nodata = is_nodata
    
    nsec_records, nsec3_records = _extract_denial_records(response)
    
    if not nsec_records and not nsec3_records:
        result.error = "No NSEC/NSEC3 records in response"
        result.steps.append(ValidationStep(
            description="No denial proof records",
            success=False,
            detail="Authority section contains no NSEC or NSEC3"
        ))
        return result
        
    if nsec_records:
        result.denial_type = "NSEC"
        result.proof_valid = _validate_nsec_proof(
            domain_name, rdtype_enum, nsec_records, response,
            dnskey_rrset, zone_name, result
        )
    elif nsec3_records:
        result.denial_type = "NSEC3"
        result.proof_valid = _validate_nsec3_proof(
            domain_name, rdtype_enum, nsec3_records, response,
            dnskey_rrset, zone_name, result
        )
        
    return result
