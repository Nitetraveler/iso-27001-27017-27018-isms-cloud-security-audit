# Preventive Security Gates

Author: Tariq Hussain

## Conftest and OPA

- Tenant policy violations: 0
- Rogue policy violations: 5
- Unsafe deployment rejected by safe-apply.
- Approved deployment accepted.

## Detected rogue violations

- rogue: namespace missing 'tenant' label (ISO 27017 CLD.9.5.1)
- rogue/app: image must be pinned to a tag (A.8.8)
- rogue/app: memory limit required (CLD.9.5.1)
- rogue/app: privileged container forbidden (A.8.9)
- rogue/app: runAsNonRoot must be true (A.8.9)

## Checkov assessment

| Result | Count |
|---|---:|
| passed | 168 |
| failed | 10 |
| skipped | 0 |
| parsing_errors | 0 |

## Trivy vulnerability comparison

| Image | HIGH | CRITICAL | Total |
|---|---:|---:|---:|
| nginxinc/nginx-unprivileged:1.27-alpine | 75 | 3 | 78 |
| nginx:1.21 | 314 | 31 | 345 |

## Audit limitations

- Findings reflect the scanner database at assessment time.
- Image-tag scans do not establish immutable deployment identity.
- Production deployment should use verified image digests.
- Checkov failures require risk-based audit review.
- The safe-apply wrapper is an administrative gate, not
  a cluster-wide admission controller.
- Policy coverage is limited to the implemented rules
  and resource types.
- Intentionally insecure fixtures were not deployed.
- Scanner completion does not imply zero vulnerabilities.

## Acceptance

- Passed checks: 24
- Failed checks: 0
