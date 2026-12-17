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

## K8S-002 - Container runtime inspection compatibility

- Classification: Unexpected runtime CLI compatibility issue.
- Symptom: k3s crictl inspecti returned exit code 3
  with the message "No help topic for 'crictl'".
- Impact: Initial internal audit interrupted before
  immutable deployed-image identity verification.
- Root cause: Original invocation was incompatible with
  the available runtime CLI. Exact packaging cause
  has not been established.
- Corrective action: Detect available CRI interfaces
  and specify the K3s containerd socket explicitly.
- Verification: Both running image identities verified
  against runtime metadata and Trivy assessment metadata.
- Original inspection script retained privately.
- Status: Resolved.

## CAPA-F05 - PostgreSQL trust authentication

- Classification: Genuine MINOR audit nonconformity.
- Root cause: Default database authentication configuration.
- Correction: Replace trust rules with SCRAM-SHA-256.
- Verification: Passwordless TCP and socket access rejected.
- Incorrect password rejected.
- All three authorised roles authenticate successfully.
- Support base-table access remains denied.
- Both retained synthetic records preserved.
- Status: Closed following verified corrective action.

## K8S-003 - Replacement image identity comparison

- Classification: Unexpected image identity assertion failure.
- Symptom: Candidate assessment interrupted immediately
  after successful Trivy JSON validation.
- Suspected root cause: Comparing Docker image-store IDs
  directly against scanner image configuration IDs.
- Diagnostics: Docker and Trivy identifiers captured.
- Correction: Resolve the registry index, linux/amd64
  manifest and configuration digest relationship.
- Verification: Scanner configuration digest must match
  the registry platform manifest configuration digest.
- Local image ID must belong to the verified digest chain.
- No vulnerability findings were suppressed.
- No image identity assertion was bypassed.
- Status: Identity verification repaired.

## K8S-004 - Post-rollout pod lifecycle inspection

- Classification: Unexpected verification interruption.
- Symptom: Scanner verified both replacement images,
  then encountered an additional unready tenant-b pod.
- Suspected cause: Old pod still terminating after rollout.
  Exact previous pod lifecycle state was not captured.
- Correction: Wait for exactly one active Ready pod per
  tenant and exclude only pods explicitly marked for deletion.
- Active unready workloads continue to fail verification.
- Verification: Both replacement images independently
  verified and tenant connectivity tests repeated.
- Status: Resolved.

## CAPA-F06 - CRITICAL tenant image vulnerabilities

- Classification: Genuine MAJOR audit finding.
- Original findings: 75 HIGH and 3 CRITICAL.
- Correction: Deploy assessed immutable replacement.
- Verification: Both tenant runtime identities verified.
- Replacement findings: Zero CRITICAL.
- Non-root execution and tenant isolation retested.
- Residual HIGH findings remain subject to treatment.
- Original vulnerability evidence preserved.
- Status: Closed following verified correction.

## INTEGRITY-001 - Deliberate evidence tampering

- Classification: Intentionally injected negative test.
- Modified artifact: evidence/audit/report.md.
- Expected result: SHA-256 verification rejects modified report.
- Observed result: Report checksum failed as intended.
- Corrective action: Restore exact original artifact.
- Verification: Public and full evidence checksums passed.
- GPG signature independently verified using public key.
- Status: Restored; no unresolved integrity failure.

## CI-001 - Deliberate vulnerability release-gate test

- Classification: Intentionally injected noncompliant fixture.
- Current remediated tenant image passes the CRITICAL gate.
- Legacy nginx:1.21 image is rejected by Trivy.
- Legacy fixture never deployed to the live cluster.
- Cinc, Conftest and required Checkov checks remain enforced.
- Status: Expected positive and negative tests passed.

## EXCEPTION-001 - Expiry-based risk acceptance

- Classification: Deliberate policy exception regression tests.
- RA-001 applies only to the memory-limit rule for tenant-a.
- Future expiry and matching namespace label are required.
- Expired, same-day, missing and mismatched acceptance denied.
- Valid exception does not bypass unrelated image rules.
- Seven regression tests passed.
- No exception label applied to the live tenant namespaces.
- Status: Verified in private test fixtures.

## DSR-001 - Data-subject erasure and idempotency

- Classification: Deliberate synthetic-data lifecycle test.
- A dedicated synthetic subject was inserted and erased.
- First erasure deleted one record.
- Repeated erasure deleted zero records.
- Original customer records were compared and remained unchanged.
- DSR log records the subject hash, timestamp and deletion count.
- Unauthorised function invocation and log access were denied.
- Hashes remain potentially identifying in real systems.
- Logical database deletion is not physical secure erasure.
- Production backup retention and erasure reconciliation
  require additional documented procedures.
- Status: Verified.

## RELEASE-001 - Automated audit release enforcement

- Classification: Deliberately injected negative release fixture.
- Current repository produced a successful CI and audit result.
- Legacy vulnerable image produced a failed CI gate.
- Audit generated a MAJOR release finding and returned exit code 1.
- Positive gate evidence for different manifests was rejected.
- Negative reports were preserved separately from the live audit.
- No vulnerable fixture was deployed.
- Complete live release command passed.
- Status: Verified.

## Final recovery and publication incidents

- EVIDENCE-001: Premature completion indication; required acceptance files were missing.
- CLI-001: Unexpected trailing Bash closing parenthesis.
- CLI-002: SQL history expansion error; corrected with NOT.
- CI-002: Fingerprint mismatch; shared fingerprint implementation introduced.
- PUB-001: Push attempted before remote configuration and final tag creation.
- Original Git history and completed technical work preserved.
- Final validator status: PENDING
