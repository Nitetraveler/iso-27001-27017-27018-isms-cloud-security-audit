# Internal Audit Report IA-2024-01

Author: Tariq Hussain

Generated: 2026-12-17T11:03:01.625747+00:00

## Metrics (Clause 9.1)

- Lynis hardening index: 59 -> 62
- OpenSCAP pass: 227
- OpenSCAP fail: 121
- Deployed image CRITICAL findings: 3
- Deployed image HIGH findings: 75
- Conftest failures: 0
- kube-bench FAIL: 9
- PostgreSQL trust rules: 6

## Findings

| ID | Grade | Control | Statement |
|---|---|---|---|
| F01 | MINOR | A.8.24 | API certificate is self-signed; no independently trusted chain. |
| F02 | OBS | CLD.12.4.5 | kube-bench reports 9 FAIL; review benchmark calibration for k3s. |
| F03 | OBS | A.8.9 | 121 CIS rules remain failing; risk treatment and acceptance review required. |
| F04 | OBS | A.8.20 | IPv4 forwarding retained for container networking; document risk acceptance. |
| F05 | MINOR | 27018-A.11 | PostgreSQL contains 6 trust authentication rules. |
| F06 | MAJOR | A.8.8 | Deployed images contain 3 CRITICAL and 75 HIGH findings. |
| F09 | OBS | A.8.9 | OpenSCAP unknown=15, error=1; review coverage. |

## Conclusion

Totals: {'MAJOR': 1, 'MINOR': 2, 'OBS': 4}

Technical release readiness: NOT READY (major NC open)

Simulated internal audit, not ISO certification.
Image assessment covers tenant workloads.
