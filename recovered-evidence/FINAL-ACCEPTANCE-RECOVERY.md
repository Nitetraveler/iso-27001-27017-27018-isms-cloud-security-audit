# Final laboratory acceptance — recovered terminal evidence

**Author:** Tariq Hussain  
**Laboratory:** 21_ISO_27001_27017_27018_Lead_Implementer___Auditor  
**Date:** 17 December 2026  
**Last confirmed published commit:** `1e4709babd06ede28b1df3d7cb0e758cd31d074c`

## Evidence provenance and limitations

This Markdown report was reconstructed from terminal output pasted into the laboratory assistance conversation. It is not the original machine-generated `final.json`, `final.txt`, or an original signed evidence manifest. The instance powered off immediately after the final validation output. The final acceptance commit, final resealing, and final tag publication were not confirmed. The earlier GitHub publication and synchronization were confirmed. This report is supplementary evidence; it does not replace the original signed artifacts or assert an accredited ISO certification.

## Acceptance results

| Metric | Observed result |
|---|---:|
| Main tasks | 8/8 |
| Challenges | 4/4 |
| Final validation | 40/40 |
| Original acceptance checks | 21/21 |
| Enhanced acceptance checks | 19/19 |
| Failed final checks | 0 |
| Open MAJOR audit findings | 0 |
| MINOR audit findings | 1 |
| Observations | 5 |

## Final validator output (transcribed from the terminal)

```text
PASS: 01 ISMS governance committed
PASS: 02 Baseline evidence
PASS: 03 Audit identity rules
PASS: 04 SSH root login disabled
PASS: 05 Lynis improvement
PASS: 06 Cinc controls passed
PASS: 07 Four tenant policies
PASS: 08 Kube-bench evidence
PASS: 09 Tenant manifests compliant
PASS: 10 Rogue manifest rejected
PASS: 11 Trivy evidence present
PASS: 12 Support base table denied
PASS: 13 Two retained records
PASS: 14 Encrypted backup verified
PASS: 15 TLS 1.1 disabled
PASS: 16 Private material excluded
PASS: 17 Internal audit report
PASS: 18 Zero MAJOR findings
PASS: 19 Trust authentication removed
PASS: 20 Signed evidence valid
PASS: 21 SoA v1.0 tag
PASS: 22 Historical integrity
PASS: 23 Historical validators passed
PASS: 24 Tamper detection verified
PASS: 25 SoA distribution
PASS: 26 CAPA closures
PASS: 27 Live image identities
PASS: 28 Zero tenant CRITICAL findings
PASS: 29 Non-root workloads
PASS: 30 Isolation retests
PASS: 31 Rogue namespace absent
PASS: 32 Positive CI gate
PASS: 33 Negative CI gate
PASS: 34 Exception regressions
PASS: 35 Erasure and idempotency
PASS: 36 Audit release enforcement
PASS: 37 Four challenges passed
PASS: 38 Provider services active
PASS: 39 No lost audit events
PASS: 40 Fresh release evidence matches manifests

FINAL VALIDATION: 40/40
```

## Challenge acceptance and release enforcement

The terminal showed successful consolidation of all four challenges:

- Continuous compliance: positive gate passed; legacy image blocked.
- Expiring policy exceptions: seven regression tests passed, zero failed.
- Data-subject erasure: first deletion removed one record; second deletion removed zero; original records unchanged.
- Audit release enforcement: positive audit recorded zero MAJOR findings; negative audit recorded one MAJOR finding (F10); mismatched manifest evidence was rejected as expected.

Observed terminal lines:

```text
AssertionError: Release gate evidence does not match manifest contents
PASS: ALL FOUR CHALLENGES VERIFIED
```

The assertion was an intentional negative test, not a failure of the accepted release.

## Live release and residual risk

```text
CI GATE: PASS
F01 MINOR A.8.24       API certificate is self-signed; no independently trusted chain.
F02 OBS   CLD.12.4.5   kube-bench reports 9 FAIL; review benchmark calibration for k3s.
F03 OBS   A.8.9        121 CIS rules remain failing; risk treatment and acceptance review required.
F04 OBS   A.8.20       IPv4 forwarding retained for container networking; document risk acceptance.
F06-R OBS   A.8.8        6 HIGH findings remain.
F09 OBS   A.8.9        OpenSCAP unknown=15, error=1; review coverage.
TOTALS {'MAJOR': 0, 'MINOR': 1, 'OBS': 5}
AUDIT RELEASE EXIT CODE: 0
CI exit code: 0
Audit exit code: 0
RELEASE ACCEPTED
```

The observed tenant image was `nginx/nginx-unprivileged@sha256:71d2ce6de87c7c4ead9f956db54d6002bf9eb4c60041ad49e4dc7c6fc659a2bc`; the positive Trivy gate reported zero CRITICAL findings. Conftest reported zero violations. Checkov evaluated CKV_K8S_16 and CKV_K8S_20 with zero hard failures and zero parsing errors.

## Troubleshooting: final evidence checksum mismatch

- Symptom: initial final validation yielded 39/40. Check 20 (signed evidence valid) failed.
- Confirmed mismatch: `evidence/validation/final.txt: FAILED`.
- Cause: the validator output was written to a previously signed file during validation.
- Correction: resealed the existing evidence and captured the subsequent validator output outside the signed directory in the private recovery location.
- Verification: the rerun passed all 40 checks, including check 20. No check was bypassed.
- Before the final rerun, the sealing script reported 64 public evidence files and 84 full evidence files, with all hashes and both GPG signatures verified. The displayed signing fingerprint was `A89180CDE40F91744B5B21FE21634F1DE84A453C`; signature time was 17 December 2026, 12:15:12 UTC.
- Limitation: final reports were not confirmed resealed after the 40/40 rerun. This reconstruction is not covered by that signature.

## Shutdown and preservation status

```text
Broadcast message from root@[redacted-host] (Thu 2026-12-17 12:15:18 UTC):

The system will power off now!

Connection to [redacted-address] closed by remote host.
```

The original main branch and ten milestone tags had already been pushed successfully. The instance shutdown interrupted the final publication. Original unpublished raw evidence, private recovery files, final signed reports, and any uncommitted changes require access to the original instance storage to recover. The 30 portfolio graphics and manual secure cleanup were not confirmed completed.
