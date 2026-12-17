# Shared Responsibility Matrix

ISO/IEC 27017 CLD.6.3.1
ISO/IEC 27001 A.5.23

Organisation: NimbusPay Cloud Ltd
Author: Tariq Hussain
Version: 1.0

| Area | NimbusPay (CSP) | Merchant (CSC) |
|---|---|---|
| Host OS hardening and patching | R/A | - |
| Cluster configuration and tenant segregation | R/A | I |
| Workload images and application code | C (scanning gate) | R/A |
| PII encryption at rest | R/A | I |
| PII lawful basis and consent | C | R/A (controller) |
| Backup and restore | R/A | I |

## Responsibility definitions

- R: Responsible
- A: Accountable
- C: Consulted
- I: Informed
- CSP: Cloud Service Provider
- CSC: Cloud Service Customer

## Evidence

Host configuration records, Kubernetes segregation tests,
policy validation, vulnerability scans and PII protection
tests will be collected during subsequent laboratory tasks.
