# Laboratory Troubleshooting and Incident Register

Author: Tariq Hussain

## ENV-001 - Original Trivy release unavailable

- Classification: Unexpected external dependency failure.
- Original requirement: Trivy 0.50.1.
- Symptom: HTTP 404, curl exit code 22.
- Impact: Installation stopped before remaining tools and env.sh.
- Root cause: Original GitHub release asset unavailable.
- Corrective action: Install Trivy 0.77.0 from the official release.
- Verification: Vendor checksum and executable version.
- Status: Installation recovered; checksum and version verified. Vulnerability scan verification pending.
- Raw evidence: Private environment installation and recovery logs.


## ENV-002 - Python dependency conflict

- Classification: Unexpected dependency incompatibility.
- Symptom: pip check returned exit code 1.
- Root cause: wheel 0.48.0 requires packaging >=24.0,
  while the Checkov installation selected packaging 23.2.
- Impact: Environment setup interrupted before testssl.sh and OpenSCAP.
- Corrective action: Pin wheel to 0.43.0.
- Preserved: Checkov 3.2.74 and packaging 23.2.
- Verification: pip check passed and Checkov version verified.
- Status: Resolved.

## DRIFT-001 - SSH configuration drift

- Classification: Deliberately injected negative test.
- Control: ISO 27001 A.8.5.
- Injected condition: MaxAuthTries changed from 4 to 8.
- Expected behaviour: Cinc Auditor detects noncompliance.
- Observed result: One failed and two passed SSH assertions.
- Safety: No SSH reload while insecure settings were present.
- Corrective action: Restore original SSH configuration.
- Verification: Configuration syntax validated, original
  file restored exactly, and all 12 compliance tests passed.
- Status: Resolved; secure configuration restored.
- Evidence: Task 4 compliance and negative-test reports.

## K8S-001 - Cross-tenant negative test interpretation

- Classification: Unexpected test assertion mismatch.
- Symptom: Cross-tenant wget returned Connection refused.
- Original assertion: Required a connection timeout.
- Root cause: Timeout-only acceptance logic was too narrow.
- Initial network rejection alone was insufficient evidence.
- Corrective action: Introduce a temporary probe-specific
  NetworkPolicy exception and repeat connectivity tests.
- Verification: Four blocked-allowed-blocked sequences
  demonstrated policy-dependent connectivity.
- Safety: Original policies remained installed throughout.
- Temporary exceptions and probes were removed.
- Status: Resolved; original tenant isolation restored.
- Evidence: Private Task 5 raw connectivity reports.

## POLICY-001 - Preventive deployment policy negative tests

- Classification: Deliberately injected noncompliant fixtures.
- Expected behaviour: Conftest rejects five rogue violations.
- Observed result: Five violations detected.
- Additional regression tests: latest image tag, untagged
  registry-port image and container-level root override.
- Corrective action: Deployment gate blocks unsafe changes.
- Verification: Rogue namespace absent and both approved
  tenant deployments available.
- Status: Expected negative tests passed.
- No intentionally insecure workload was deployed.

## PII-001 - PII disclosure and cryptographic negative tests

- Classification: Deliberately injected negative tests.
- Support role denied access to the underlying customer table.
- Support role denied modification of customer records.
- An intentionally incorrect encryption key was rejected.
- Repeated retention purge returned zero deleted records.
- Encrypted backup restored into a temporary database.
- Temporary restore database removed after verification.
- Status: Expected negative tests passed.

## PII-002 - Laboratory authentication and certificate limitations

- Classification: Genuine audit limitations, not injected errors.
- Original lab uses local PostgreSQL trust authentication.
- Actual authentication configuration captured for Task 8 review.
- TLS endpoint uses a self-signed laboratory certificate.
- Actual chain-of-trust assessment retained for internal audit.
- TLS host port adapted from 8443 to loopback-only 9443.
- Corrective actions and finding grades will be determined in Task 8.
