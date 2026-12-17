# ISO 27001 / 27017 / 27018 — ISMS Cloud Security and Internal Audit

**Author: Tariq Hussain**

![Main Tasks](https://img.shields.io/badge/Main_Tasks-8%2F8-brightgreen)
![Challenges](https://img.shields.io/badge/Challenges-Partial-orange)
![Validation](https://img.shields.io/badge/Validation-Pending-orange)
![Major Findings](https://img.shields.io/badge/Open_Major_Findings-0-brightgreen)
![Evidence](https://img.shields.io/badge/Evidence-GPG_Signed-blue)

## Project Overview

A hands-on ISMS implementation and internal audit laboratory for a simulated
multi-tenant payment platform, NimbusPay Cloud Ltd.

## Technical Implementation

- ISMS scope, risk register and Statement of Applicability.
- Ubuntu 24.04 Linux security hardening.
- Lynis and OpenSCAP CIS baseline assessments.
- Executable Annex A controls with Cinc Auditor.
- Kubernetes tenant isolation using k3d and NetworkPolicy.
- Conftest/OPA, Checkov and Trivy compliance gates.
- PostgreSQL field-level encryption, masking and retention.
- Encrypted backups and actual restoration testing.
- SCRAM-SHA-256 authentication.
- Data-subject erasure and idempotency.
- Internal audit, corrective actions and GPG-signed evidence.
- Continuous compliance and automated release enforcement.

## Verified Security Outcomes

| Metric | Result |
|---|---:|
| Main tasks | 8/8 |
| Challenge extensions | 3 verified; final gate evidence pending |
| Final validation | Pending final validation |
| Tenant CRITICAL findings before remediation | 3 |
| Tenant CRITICAL findings after remediation | 0 |
| Tenant HIGH findings before remediation | 75 |
| Tenant HIGH findings after remediation | 6 |
| Open MAJOR audit findings | 0 |
| PostgreSQL trust authentication rules | 0 |
| Expiry exception regression tests | 7/7 |

## Documentation and Evidence

- [ISMS scope](isms/01-scope.md)
- [Risk register](isms/02-risk-register.csv)
- [Statement of Applicability](isms/03-soa.csv)
- [Corrective action register](isms/06-capa.csv)
- [Internal audit report](evidence/audit/report.md)
- [Final validation](evidence/validation/final.json)
- [Challenge acceptance](evidence/challenges/final-acceptance.json)
- [Troubleshooting and incident history](TROUBLESHOOTING.md)
- [Signed evidence manifest](evidence/MANIFEST.sha256)

## Evidence Verification

    sha256sum -c evidence/MANIFEST.sha256
    gpg --import pii/backup-public.asc
    gpg --verify evidence/MANIFEST.sha256.asc evidence/MANIFEST.sha256

## Security and Scope

All customer information is synthetic. Private keys, credentials and
sensitive raw security reports are excluded from the public repository.
Live validation requires the configured laboratory environment.

Residual vulnerability findings, benchmark gaps and the self-signed
TLS certificate remain documented.

This project demonstrates technical laboratory acceptance, not formal
ISO certification or comprehensive production compliance.

