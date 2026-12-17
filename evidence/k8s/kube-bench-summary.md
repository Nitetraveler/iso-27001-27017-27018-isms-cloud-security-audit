# Kubernetes CIS Benchmark Summary

Author: Tariq Hussain
Scanner: kube-bench v0.8.0
Control: ISO 27017 CLD.12.4.5

| Result | Count |
|---|---:|
| PASS | 3 |
| FAIL | 9 |
| WARN | 35 |
| INFO | 0 |

## Audit limitations

- Generic control-plane benchmark applied to k3s.
- k3s configuration paths differ from kubeadm.
- Actual configuration permissions sampled privately.
- Findings require individual applicability review.
- This assessment is not a certification result.
