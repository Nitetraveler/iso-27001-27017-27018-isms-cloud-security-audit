# Internal Audit Report IA-2024-01

Author: Tariq Hussain

Generated: 2026-12-17T11:11:43.100080+00:00

## Metrics (Clause 9.1)

- Lynis hardening index: 59 -> 62
- OpenSCAP pass: 227
- OpenSCAP fail: 121
- Deployed image CRITICAL findings: 0
- Deployed image HIGH findings: 6
- Conftest failures: 0
- kube-bench FAIL: 9
- PostgreSQL trust rules: 0

## Findings

| ID | Grade | Control | Statement |
|---|---|---|---|
| F01 | MINOR | A.8.24 | API certificate is self-signed; no independently trusted chain. |
| F02 | OBS | CLD.12.4.5 | kube-bench reports 9 FAIL; review benchmark calibration for k3s. |
| F03 | OBS | A.8.9 | 121 CIS rules remain failing; risk treatment and acceptance review required. |
| F04 | OBS | A.8.20 | IPv4 forwarding retained for container networking; document risk acceptance. |
| F06-R | OBS | A.8.8 | 6 HIGH findings remain. |
| F09 | OBS | A.8.9 | OpenSCAP unknown=15, error=1; review coverage. |

## Conclusion

Totals: {'MAJOR': 0, 'MINOR': 1, 'OBS': 5}

Technical release readiness: Subject to remaining findings and release gates

Simulated internal audit, not ISO certification.
Image assessment covers tenant workloads.
