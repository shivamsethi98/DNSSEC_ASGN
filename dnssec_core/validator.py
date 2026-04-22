"""
DNSSEC validation functions.

Provides RRSIG verification, DS chain-step verification,
and a high-level single-zone validation orchestrator.
"""

from dataclasses import dataclass, field
from typing import Optional

import dns.dnssec
import dns.name
import dns.rdatatype
import dns.rcode

from dnssec_core.resolver import (
    query_recursive,
    extract_rrset,
    extract_rrsig,
)


# ---------------------------------------------------------------------------
# Result types
# ---------------------------------------------------------------------------

@dataclass
class ValidationStep:
    """One step in the validation process."""
    description: str
    success: bool
    detail: str = ""


@dataclass
class ValidationResult:
    """Complete result of a single-zone DNSSEC validation."""
    domain: str
    record_type: str
    valid: bool = False
    steps: list = field(default_factory=list)
    answer_records: list = field(default_factory=list)
    error: str = ""


# ---------------------------------------------------------------------------
# Core verification primitives
# ---------------------------------------------------------------------------

def verify_rrsig(rrset, rrsig_rrset, dnskey_rrset, owner_name=None):
    """
    Verify an RRSIG over *rrset* using the provided DNSKEY set.

    Returns (success: bool, description: str).
    """
    if owner_name is None:
        owner_name = rrset.name

    keys = {owner_name: dnskey_rrset}

    try:
        dns.dnssec.validate(rrset, rrsig_rrset, keys)
        # Determine which key type was used
        key_type = _identify_signing_key(rrsig_rrset, dnskey_rrset)
        return True, f"RRSIG verified using {key_type}"
    except dns.dnssec.ValidationFailure as e:
        return False, f"RRSIG verification failed: {e}"
    except Exception as e:
        return False, f"RRSIG verification error: {e}"


def verify_ds_chain(child_name, child_dnskey_rrset, parent_ds_rrset):
    """
    Verify that at least one KSK in *child_dnskey_rrset* matches
    a DS record in *parent_ds_rrset*.

    Uses dns.dnssec.make_ds() to compute the DS from each child DNSKEY
    and compares against the parent DS records.

    Returns (success: bool, description: str).
    """
    if isinstance(child_name, str):
        child_name = dns.name.from_text(child_name)

    matched_key_ids = []
    unmatched_key_ids = []

    for dnskey in child_dnskey_rrset:
        # Only check KSKs (flag bit 0 set → flags & 0x0001 == 1)
        # KSK has flags 257 (256 + 1), ZSK has flags 256
        if (dnskey.flags & 0x0001) == 0:
            continue  # skip ZSKs

        key_id = dns.dnssec.key_id(dnskey)

        for ds_rr in parent_ds_rrset:
            try:
                # Compute DS from the child DNSKEY using the same algorithm
                # as the parent DS record
                computed_ds = dns.dnssec.make_ds(
                    child_name, dnskey, ds_rr.digest_type, validating=True
                )
                if (computed_ds.key_tag == ds_rr.key_tag
                        and computed_ds.digest == ds_rr.digest
                        and computed_ds.algorithm == ds_rr.algorithm):
                    matched_key_ids.append(key_id)
                    break
            except Exception:
                continue
        else:
            unmatched_key_ids.append(key_id)

    if matched_key_ids:
        return True, f"DS matched parent (key IDs: {matched_key_ids})"
    else:
        return False, f"DS chain failed — no KSK matched parent DS (unmatched key IDs: {unmatched_key_ids})"


# ---------------------------------------------------------------------------
# High-level single-zone validation (Q1)
# ---------------------------------------------------------------------------

def validate_domain(domain, rdtype, server="8.8.8.8"):
    """
    Perform DNSSEC validation of *domain*/*rdtype* by querying *server*.

    This queries a recursive resolver (e.g., 8.8.8.8) for:
      1. The answer records + RRSIG
      2. The zone DNSKEY + RRSIG
      3. The DS record from the parent zone

    Then validates:
      - RRSIG over the answer using DNSKEY
      - RRSIG over DNSKEY (self-signed by KSK)
      - DS chain (DNSKEY → parent DS)

    Returns a ValidationResult.
    """
    result = ValidationResult(domain=domain, record_type=rdtype)

    if isinstance(rdtype, str):
        rdtype_enum = dns.rdatatype.from_text(rdtype)
    else:
        rdtype_enum = rdtype
        rdtype = dns.rdatatype.to_text(rdtype_enum)
    result.record_type = rdtype

    domain_name = dns.name.from_text(domain)

    try:
        # ── Step 1: Fetch answer records + RRSIG ──────────────────────
        ans_response = query_recursive(domain, rdtype_enum, server)
        rcode = dns.rcode.to_text(ans_response.rcode())

        if rcode != "NOERROR":
            result.error = f"Query returned {rcode}"
            result.steps.append(ValidationStep(
                description=f"Query {domain} {rdtype}",
                success=False,
                detail=f"Server returned {rcode}",
            ))
            return result

        answer_rrset = extract_rrset(ans_response, domain_name, rdtype_enum,
                                     section=ans_response.answer)
        answer_rrsig = extract_rrsig(ans_response, domain_name, rdtype_enum,
                                     section=ans_response.answer)

        if answer_rrset is None:
            result.error = "No answer records returned"
            result.steps.append(ValidationStep(
                description=f"Fetch {rdtype} records",
                success=False, detail="No records in answer section",
            ))
            return result

        result.answer_records = [str(rr) for rr in answer_rrset]
        result.steps.append(ValidationStep(
            description=f"{rdtype} records retrieved",
            success=True,
            detail=f"{len(answer_rrset)} record(s)",
        ))

        if answer_rrsig is None:
            result.error = "No RRSIG for answer records (domain may not be DNSSEC-signed)"
            result.steps.append(ValidationStep(
                description="Fetch RRSIG for answer",
                success=False,
                detail="No RRSIG returned — domain may not be DNSSEC-signed",
            ))
            return result

        # ── Step 2: Fetch DNSKEY ──────────────────────────────────────
        # First, determine the zone name from the RRSIG signer
        zone_name = domain_name
        for rrsig_rr in answer_rrsig:
            zone_name = rrsig_rr.signer
            break

        dnskey_response = query_recursive(zone_name, dns.rdatatype.DNSKEY, server)
        dnskey_rrset = extract_rrset(dnskey_response, zone_name,
                                     dns.rdatatype.DNSKEY,
                                     section=dnskey_response.answer)
        dnskey_rrsig = extract_rrsig(dnskey_response, zone_name,
                                     dns.rdatatype.DNSKEY,
                                     section=dnskey_response.answer)

        if dnskey_rrset is None:
            result.error = "No DNSKEY records returned"
            result.steps.append(ValidationStep(
                description="Fetch DNSKEY",
                success=False, detail=f"No DNSKEY in answer for {zone_name}",
            ))
            return result

        result.steps.append(ValidationStep(
            description="DNSKEY retrieved",
            success=True,
            detail=f"{len(dnskey_rrset)} key(s)",
        ))

        # ── Step 3: Verify RRSIG over answer using DNSKEY ────────────
        ok, detail = verify_rrsig(answer_rrset, answer_rrsig,
                                  dnskey_rrset, owner_name=zone_name)
        result.steps.append(ValidationStep(
            description="RRSIG verified" if ok else "RRSIG verification failed",
            success=ok, detail=detail,
        ))
        if not ok:
            result.error = detail
            return result

        # ── Step 4: Verify DNSKEY RRSIG (self-signed by KSK) ────────
        if dnskey_rrsig:
            ok_dk, detail_dk = verify_rrsig(
                dnskey_rrset, dnskey_rrsig, dnskey_rrset,
                owner_name=zone_name,
            )
            result.steps.append(ValidationStep(
                description="DNSKEY RRSIG verified (self-signed)" if ok_dk
                else "DNSKEY RRSIG verification failed",
                success=ok_dk, detail=detail_dk,
            ))
            if not ok_dk:
                result.error = detail_dk
                return result

        # ── Step 5: Verify DS chain (parent) ─────────────────────────
        parent = zone_name.parent()
        if parent != dns.name.root and parent != zone_name:
            ds_response = query_recursive(zone_name, dns.rdatatype.DS, server)
            ds_rrset = extract_rrset(ds_response, zone_name,
                                     dns.rdatatype.DS,
                                     section=ds_response.answer)
            if ds_rrset:
                ok_ds, detail_ds = verify_ds_chain(
                    zone_name, dnskey_rrset, ds_rrset
                )
                result.steps.append(ValidationStep(
                    description="DS matched parent" if ok_ds
                    else "DS chain verification failed",
                    success=ok_ds, detail=detail_ds,
                ))
                if not ok_ds:
                    result.error = detail_ds
                    return result
            else:
                result.steps.append(ValidationStep(
                    description="DS record lookup",
                    success=False,
                    detail="No DS records found at parent (may be trust anchor)",
                ))
        else:
            result.steps.append(ValidationStep(
                description="Root/TLD — DS check skipped",
                success=True,
                detail="Domain is at root or TLD level",
            ))

        # All checks passed
        result.valid = True

    except Exception as e:
        result.error = str(e)
        result.steps.append(ValidationStep(
            description="Unexpected error",
            success=False, detail=str(e),
        ))

    return result


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _identify_signing_key(rrsig_rrset, dnskey_rrset):
    """Identify whether the RRSIG was made with a ZSK or KSK."""
    for rrsig_rr in rrsig_rrset:
        key_tag = rrsig_rr.key_tag
        for dnskey in dnskey_rrset:
            if dns.dnssec.key_id(dnskey) == key_tag:
                if dnskey.flags & 0x0001:
                    return "KSK"
                else:
                    return "ZSK"
    return "unknown key"
