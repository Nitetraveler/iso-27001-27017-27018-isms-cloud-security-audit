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
