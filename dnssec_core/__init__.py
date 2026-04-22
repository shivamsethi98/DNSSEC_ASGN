"""
dnssec_core - Reusable DNSSEC validation module.

Provides functions for:
- DNS querying with DNSSEC support
- RRSIG signature verification
- DS chain-of-trust validation
- Recursive DNSSEC-aware resolution
- NSEC/NSEC3 denial-of-existence proofs
- Key lifecycle analysis
"""

from dnssec_core.validator import validate_domain, ValidationResult
from dnssec_core.resolver import query_authoritative, extract_rrset, extract_rrsig
from dnssec_core.trust import resolve_with_dnssec, ResolutionResult

__all__ = [
    "validate_domain",
    "ValidationResult",
    "query_authoritative",
    "extract_rrset",
    "extract_rrsig",
    "resolve_with_dnssec",
    "ResolutionResult",
]
