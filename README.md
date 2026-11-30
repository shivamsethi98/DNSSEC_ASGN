# DNSSEC Programming Assignment

**CS6903: Network Security, 2025-26**  
**IIT Hyderabad**

## System Description

- **Language**: Python 3.10+
- **Libraries**: `dnspython[dnssec]` (v2.6+), `cryptography` (v42+)
- **OS**: Linux (tested on Arch Linux)

## Project Structure

```
├── dnssec_core/           # Reusable DNSSEC validation module (Q1 core)
│   ├── __init__.py
│   ├── resolver.py        # Low-level DNS query helpers
│   ├── validator.py       # RRSIG verification, DS chain validation
│   ├── trust.py           # Root trust anchor, recursive DNSSEC resolver
│   └── nsec.py            # NSEC/NSEC3 denial-of-existence logic
├── q1_validate.py         # Q1: Single-domain DNSSEC validation
├── q2_resolve.py          # Q2: Recursive resolver with DNSSEC
├── q3_denial.py           # Q3: Authenticated denial of existence
├── q4_keylife.py          # Q4: Key lifecycle analyzer
├── requirements.txt       # Python dependencies
└── README.md              # This file
```

## Setup

```bash
# Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

## Running the Programs

### Q1: DNSSEC Validation Module

Validates DNSSEC for a given domain and record type.

```bash
python q1_validate.py <domain> <record_type> [--server SERVER]

# Examples (Public Internet):
python q1_validate.py example.com A
python q1_validate.py cloudflare.com A --server 8.8.8.8

# Examples (Local Lab):
python q1_validate.py example.edu A --server 10.9.0.53
```

### Q2: Recursive DNSSEC Resolver

Resolves a domain starting from root servers, validating DNSSEC at each step.

```bash
python q2_resolve.py <domain> [--type RECORD_TYPE] [--server ROOT_SERVER] [--trust-anchor DS_RECORD]

# Examples (Public Internet):
python q2_resolve.py example.com
python q2_resolve.py cloudflare.com --type AAAA

# Examples (Local Lab):
python q2_resolve.py example.edu --server 10.9.0.30 --trust-anchor "50150 8 2 A3038A982B4D49AD7F15F6BD0080D5241BF5A42E939A6BC9181795A64BE3FC2C"
```

### Q3: Authenticated Denial of Existence

Validates NSEC/NSEC3 proof for non-existent domains or record types.

```bash
python q3_denial.py <domain> <record_type> [--server SERVER]

# Examples (Public Internet):
python q3_denial.py nonexistent.example.com A
python q3_denial.py example.com LOC

# Examples (Local Lab):
python q3_denial.py nonexistent.example.edu A --server 10.9.0.53
```

### Q4: Key Lifecycle Analyzer

Analyzes DNSSEC key lifecycle and detects rollover states.
Note: You must specify the DNS server to query using `--server`.

```bash
python q4_keylife.py <domain> --server <dns_server>

# Examples (Public Internet):
python q4_keylife.py example.com --server 8.8.8.8

# Examples (Local SEED Lab):
python q4_keylife.py example.edu --server 10.9.0.53
python q4_keylife.py smith2022.edu --server 10.9.0.53
```

## Architecture

### Q5: Tampering Detection (Local Lab)

Test how the validator behaves when DNS records are modified but signatures remain invalid. Use `q1_validate.py` or `q2_resolve.py` against a tampered zone to observe the cryptographic failure.

```bash
# Example (after tampering with example.edu A record in Labsetup):
python q1_validate.py example.edu A --server 10.9.0.53
```

The `dnssec_core` module is the shared library used by all questions:

- **`resolver.py`**: Constructs DNS queries with `want_dnssec=True`, handles UDP/TCP fallback, and extracts RRsets/RRSIGs from responses.
- **`validator.py`**: Wraps `dns.dnssec.validate()` for RRSIG verification and `dns.dnssec.make_ds()` for DS chain verification.
- **`trust.py`**: Implements the recursive resolver that walks from root → TLD → authoritative, validating DNSKEY/RRSIG/DS at each delegation step. Uses the IANA root trust anchor.
- **`nsec.py`**: Validates denial-of-existence proofs using NSEC (lexicographic range check) and NSEC3 (hash range check via `dns.dnssec.nsec3_hash()`).
