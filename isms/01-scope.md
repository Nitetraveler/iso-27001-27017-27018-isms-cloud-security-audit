# ISMS Scope Statement

ISO/IEC 27001:2022 Clause 4.3

Organisation: NimbusPay Cloud Ltd
Author: Tariq Hussain
Role: ISMS Lead Implementer and Internal Auditor (laboratory)
Version: 1.0

## Scope

The design, operation and support of the NimbusPay
multi-tenant merchant platform, comprising:

- Linux host "prod-node-01" running Ubuntu 24.04 LTS
  as the platform node.
- Kubernetes cluster "isms" (k3s) hosting tenant workloads.
- PostgreSQL PII datastore "piidb" and its encrypted backups.
- Supporting security monitoring, vulnerability management,
  configuration management and deployment controls.

## Organisational roles

- Cloud Service Provider (ISO/IEC 27017).
- PII processor (ISO/IEC 27018).

## Interfaces and exclusions

Merchant-side applications, corporate laptops and physical
premises are outside the technical laboratory scope.

Physical premises are assumed to be operated by a third-party
colocation provider and addressed through supplier assurance
under A.5.19-A.5.22.

This assumption requires documented supplier evidence and
formal approval in a real ISMS.

## Environment adaptation

The original laboratory specifies Ubuntu 22.04.
The provisioned environment runs Ubuntu 24.04.5 LTS.

Platform-specific technical assessments therefore use
Ubuntu 24.04-compatible security content.

## Information assets

- Host operating system and configuration.
- Kubernetes workloads and tenant networks.
- Synthetic customer PII.
- Encryption keys and backup material.
- Security monitoring and audit evidence.
- Deployment policies and configuration manifests.

## Laboratory limitation

NimbusPay Cloud Ltd is a simulated organisation.
Only synthetic customer data is processed.
This project demonstrates selected control implementations
and does not establish formal ISO certification.
