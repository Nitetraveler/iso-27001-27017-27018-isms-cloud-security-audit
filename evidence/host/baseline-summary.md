# Host Technical Security Baseline

Author: Tariq Hussain

Assessment time: 2026-12-17T10:18:35.921275+00:00

## Lynis baseline

- Hardening index: 59/100
- Suggestions: 48
- Warnings: 1

## OpenSCAP CIS Level 1 Server baseline

- Platform: Ubuntu 24.04 LTS
- Assessment mode: Offline host scan
- SCAP Security Guide: 0.1.78
- Total rules: 639

| Result | Count |
|---|---:|
| error | 1 |
| fail | 132 |
| notapplicable | 41 |
| notselected | 234 |
| pass | 216 |
| unknown | 15 |

Evaluated pass rate: 62.07%

## Audit interpretation

- Results represent the host after lab tool installation
  but before Task 3 security hardening.
- CIS failures are technical findings, not automatically
  ISO 27001 nonconformities.
- The calculated pass rate uses pass and fail results only.
  It is not a certification score.
- Offline scanner limitations and unevaluated rules must
  be considered when interpreting results.
- IPv4 forwarding is required for Docker and Kubernetes.
- Raw scanner reports are retained privately.
- Task 3 will repeat the assessments after remediation.
