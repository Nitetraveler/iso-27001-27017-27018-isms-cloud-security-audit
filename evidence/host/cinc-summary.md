# Executable Annex A Compliance Audit

Author: Tariq Hussain

## Cinc Auditor control results

| Control | Annex A | Tests | Passed |
|---|---|---:|---:|
| a-8-15-auditd | A.8.15 | 4 | 4 |
| a-8-5-ssh | A.8.5 | 3 | 3 |
| a-8-5-pwquality | A.8.5 | 1 | 1 |
| a-8-20-sysctl | A.8.20 | 2 | 2 |
| a-8-8-autoupdate | A.8.8 | 2 | 2 |

## Intentional configuration drift test

- MaxAuthTries temporarily changed from 4 to 8.
- The running SSH service was not reloaded during drift.
- The executable audit identified one failed assertion.
- Secure configuration restored and verified.
- Final compliance tests repeated successfully.

## Acceptance

- Initial compliance: {'passed': 12}
- Negative test: {'passed': 2, 'failed': 1}
- Final compliance: {'passed': 12}
- Validator checks passed: 27
- Validator checks failed: 0

Raw reports remain private because they may contain
host-specific security and infrastructure information.
