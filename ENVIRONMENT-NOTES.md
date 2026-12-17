# ISMS Laboratory Environment

Author: Tariq Hussain

| Component | Original lab | Actual environment |
|---|---|---|
| Ubuntu | 22.04 | 24.04.5 LTS |
| Docker | docker.io | Docker CE 29.9.0 |
| kubectl | 1.29.4 | 1.29.4 |
| k3d | 5.6.3 | 5.6.3 |
| Trivy | 0.50.1 | 0.77.0 |
| Conftest | 0.50.0 | 0.50.0 |
| Checkov | 3.2.74 | 3.2.74 |
| Python | System Python | 3.12.3 venv |
| wheel | Unspecified | 0.43.0 |
| packaging | Unspecified | 23.2 |
| testssl.sh | 3.0.9 | 3.0.9 |
| SCAP Security Guide | 0.1.74 | 0.1.78 |
| TLS port | 8443 | 9443 planned |
| Swap | Unspecified | Temporary 4 GiB |

## Adaptations

- Preserve existing provider Docker and kubectl installations.
- Replace unavailable Trivy release.
- Resolve Python dependency incompatibility.
- Use Ubuntu 24.04-specific SCAP content.
- Preserve provider DCV port 8443.
- Preserve IPv4 forwarding and SSH connectivity.
- Keep credentials and sensitive raw evidence private.
- Document all unexpected failures and intentional negative tests.
- Technical laboratory acceptance is not ISO certification.
