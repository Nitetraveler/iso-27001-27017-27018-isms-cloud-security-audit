# Residual Risk Treatment

Author: Tariq Hussain

Organisation: NimbusPay Cloud Ltd (simulation)

## Remaining audit findings

| Finding | Grade | Control | Evidence |
|---|---|---|---|
| F01 | MINOR | A.8.24 | API certificate is self-signed; no independently trusted chain. |
| F02 | OBS | CLD.12.4.5 | kube-bench reports 9 FAIL; review benchmark calibration for k3s. |
| F03 | OBS | A.8.9 | 121 CIS rules remain failing; risk treatment and acceptance review required. |
| F04 | OBS | A.8.20 | IPv4 forwarding retained for container networking; document risk acceptance. |
| F06-R | OBS | A.8.8 | 6 HIGH findings remain. |
| F09 | OBS | A.8.9 | OpenSCAP unknown=15, error=1; review coverage. |

## IPv4 forwarding exception

Reference: RA-NET-001.

IPv4 forwarding is retained to support Docker and Kubernetes.
Compensating measures include tenant ingress isolation,
restricted service exposure and host network hardening.

Decision: Retain temporarily for the isolated laboratory.
Risk owner: Platform Security (simulated).
Review date: 2027-01-16.

This is a simulated risk-treatment decision, not actual
organisational management approval.

## Remaining vulnerability findings

- CRITICAL tenant image findings: 0
- HIGH tenant image findings: 6
- Review applicability, available fixes and exploitability.
- Repeat image scanning before subsequent releases.

## Assessment limitations

- OpenSCAP failed rules: 121
- OpenSCAP unknown results: 15
- OpenSCAP errors: 1
- kube-bench FAIL results: 9

Residual findings require individual review.
No blanket risk acceptance is implied.
The self-signed TLS certificate remains an open MINOR finding.
Other infrastructure images are outside the tenant-image gate.
Technical laboratory acceptance is not ISO certification.
