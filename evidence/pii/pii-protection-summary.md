# ISO 27018 PII Protection Evidence

Author: Tariq Hussain

All customer records are synthetic laboratory data.

## PII lifecycle

| Metric | Result |
|---|---:|
| initial_records | 4 |
| encrypted_records | 4 |
| masked_records | 4 |
| purged_records | 2 |
| repeat_purge | 0 |
| remaining_records | 2 |
| expired_remaining | 0 |

## Backup verification

- Encrypted backup bytes: 2599
- Successfully restored records: 2

## TLS assessment

| Protocol | Scanner finding |
|---|---|
| SSLv2 | not offered |
| SSLv3 | not offered |
| TLS1 | not offered |
| TLS1_1 | not offered |
| TLS1_2 | offered |
| TLS1_3 | offered with final |

## Findings requiring internal audit

- Initial PostgreSQL trust authentication: True
- Self-signed TLS finding: True
- Database ports are not published externally.
- TLS demonstration endpoint is loopback-only.
- TLS endpoint does not transfer actual database records.
- GPG private key is laboratory-only and has no passphrase.
- Keys and credentials are excluded from public Git.
- Docker administrators can access container environment secrets.
- Email hashes remain potentially identifying in a real system.
- Role permissions do not establish row-level tenant isolation.
- Logical retention deletion is not physical secure erasure.
- Production backup retention and key management require separate controls.

## Technical acceptance

- Passed: 48
- Failed: 0
