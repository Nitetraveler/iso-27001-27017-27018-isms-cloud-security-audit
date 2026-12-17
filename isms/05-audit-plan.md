# Internal Audit Plan IA-2024-01

Author: Tariq Hussain

Organisation: NimbusPay Cloud Ltd (simulation)

## Objective

Assess implementation and operating effectiveness of
selected ISO 27001, ISO 27017 and ISO 27018 controls.

## Audit criteria

- ISO/IEC 27001:2022.
- ISO/IEC 27017:2015.
- ISO/IEC 27018:2019.
- NimbusPay laboratory policies and risk register.

The standard editions and audit identifier follow the
original laboratory specification.

## Scope

- Linux host security controls.
- Multi-tenant Kubernetes workloads.
- Vulnerability management and preventive deployment gates.
- Synthetic PII encryption, disclosure and retention.
- Backup recovery and TLS controls.
- Documented information and evidence integrity.

## Method

- Automated evidence aggregation.
- Manual re-performance sampling.
- Configuration inspection.
- Positive and negative control tests.
- Corrective action effectiveness verification.

## Finding grades

- MAJOR: Control failure with significant security risk,
  including CRITICAL vulnerabilities in deployed tenant images.
- MINOR: Partial control effectiveness or isolated lapse.
- OBS: Observation or opportunity for improvement.

## Auditor independence

The implementer and auditor roles are simulated by the
same laboratory participant. Actual organisational
independence has not been demonstrated.

## Acceptance

Technical release acceptance requires zero unresolved
MAJOR findings.

Open minor findings and residual risks must be documented.

This is a laboratory assessment, not a certification audit.
