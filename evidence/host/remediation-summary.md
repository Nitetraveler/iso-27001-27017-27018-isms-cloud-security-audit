# Host Security Remediation Report

Author: Tariq Hussain

## Before and after assessment

| Metric | Before | After |
|---|---:|---:|
| Lynis hardening index | 59 | 62 |
| Lynis suggestions | 48 | 44 |
| Lynis warnings | 1 | 1 |
| OpenSCAP passed rules | 216 | 227 |
| OpenSCAP failed rules | 132 | 121 |
| OpenSCAP errors | 1 | 1 |
| OpenSCAP unknown results | 15 | 15 |
| OpenSCAP evaluated pass rate (%) | 62.07 | 65.23 |

## Risk-based configuration exception

IPv4 forwarding remains enabled because Docker and
Kubernetes require network forwarding.

This is a documented technical exception pending
formal risk acceptance during the internal audit.

## Limitations

- CIS benchmark results are not ISO certification results.
- Unknown and error results require audit review.
- Password ageing defaults do not automatically change
  existing account password expiry settings.
- Automatic update configuration does not prove that
  every available security update has been installed.
- PAM configuration and operational password enforcement
  are distinct evidence requirements.
- Raw scanner reports and security events remain private.

## Technical acceptance

- Passed checks: 48
- Failed checks: 0
