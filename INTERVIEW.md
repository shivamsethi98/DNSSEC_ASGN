# DNSSEC Validating Resolver — interview guide

A DNSSEC-validating resolver in Python (CS6903 Network Security, April 2026). From the root
trust anchor it walks the delegation chain, verifies DS → DNSKEY → RRSIG at every hop,
validates NSEC/NSEC3 denial of existence, analyses key rollovers, and reports which link
broke when a record is tampered with.

## Run the demo

```bash
pip install -r requirements.txt
demo/demo_public.sh      # Q1–Q4 on real domains (needs outbound DNS, port 53)
# Linux only (lab container IPs 10.9.0.x aren't reachable from Docker Desktop on macOS):
demo/lab_up.sh           # root, edu, example.edu, validating resolver in Docker
demo/tamper_demo.sh      # change www.example.edu without re-signing -> validation fails at that record
demo/lab_restore.sh
```

Screenshots of every question are in `outputs/` as a fallback.

## Code map

| File | Role |
| --- | --- |
| `dnssec_core/resolver.py` | Queries with the DO bit, UDP with TCP fallback on truncation, RRset/RRSIG extraction |
| `dnssec_core/validator.py` | `verify_rrsig()` (dnspython `validate`), `verify_ds_chain()` (hash each KSK with `make_ds`, compare to parent DS) |
| `dnssec_core/trust.py` | Iterative resolver, one validation hop per delegation; root DS for KSK-2017 (20326) and KSK-2024 (38696) as trust anchors |
| `dnssec_core/nsec.py` | NSEC range + type bitmap; NSEC3 hash range + bitmap |
| `q1`–`q4` | Single-domain validation, iterative resolution, denial of existence, key lifecycle |

## One hop of validation (q2_resolve)

1. Get the child's DS (+RRSIG) from the parent; verify it with the parent's trusted DNSKEY.
2. Follow the referral (NS + glue) to the child.
3. Get the child's DNSKEY set; verify its self-signature by the KSK (flag 257).
4. Hash the KSK and compare with the DS. Match → the child's keys are trusted.
5. At the end, verify the answer's RRSIG with the ZSK, or the signed NSEC/NSEC3 proof.

## Key terms

RRSIG = signature over an RRset · DNSKEY = zone public key (256 ZSK, 257 KSK) · DS = hash of
the child KSK, published in the parent · NSEC/NSEC3 = signed proof of non-existence ·
states: secure, insecure, bogus (SERVFAIL), indeterminate · DNSSEC gives authenticity and
integrity, not confidentiality (that's DoT/DoH).
