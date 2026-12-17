#!/usr/bin/env python3

import json
import os
import subprocess
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]

RAW = (
    Path(os.environ.get(
        "PRIVATE",
        str(Path.home() / "isms-private-recovery")
    ))
    / "raw-evidence/task4"
)

checks = []

def check(name, condition):
    passed = bool(condition)
    checks.append({"check": name, "passed": passed})
    print(f"{'PASS' if passed else 'FAIL'}: {name}")

def load(path):
    return json.loads(path.read_text())

def controls(data):
    return [
        c
        for p in data["profiles"]
        for c in p["controls"]
    ]

def results(items):
    return [
        r
        for c in items
        for r in c["results"]
    ]

initial = controls(load(RAW / "cinc-initial.json"))

final = controls(load(
    ROOT / "evidence/host/cinc-host.json"
))

drift = controls(load(RAW / "cinc-drift.json"))

expected = {
    "a-8-15-auditd": ("A.8.15", 4),
    "a-8-5-ssh": ("A.8.5", 3),
    "a-8-5-pwquality": ("A.8.5", 1),
    "a-8-20-sysctl": ("A.8.20", 2),
    "a-8-8-autoupdate": ("A.8.8", 2),
}

check("Five required controls", len(final) == 5)

check(
    "Expected control identifiers",
    {c["id"] for c in final} == set(expected),
)

check(
    "Initial 12 tests passed",
    len(results(initial)) == 12
    and all(
        r["status"] == "passed"
        for r in results(initial)
    ),
)

summary = []

for control in final:
    cid = control["id"]

    reference, count = expected.get(cid, ("", -1))

    status = Counter(
        r["status"]
        for r in control["results"]
    )

    check(
        f"{cid}: correct Annex A reference",
        control["tags"].get("iso27001") == reference,
    )

    check(
        f"{cid}: expected tests all passed",
        len(control["results"]) == count
        and status["passed"] == count,
    )

    summary.append({
        "control_id": cid,
        "annex_a": reference,
        "tests": len(control["results"]),
        "results": dict(status),
    })

final_results = results(final)

check(
    "Final 12 compliance tests passed",
    len(final_results) == 12
    and all(
        r["status"] == "passed"
        for r in final_results
    ),
)

drift_ssh = [
    c for c in drift
    if c["id"] == "a-8-5-ssh"
]

negative_results = results(drift_ssh)

negative_status = Counter(
    r["status"] for r in negative_results
)

check(
    "Negative test detected one failed assertion",
    negative_status["failed"] == 1,
)

check(
    "Negative test preserved two passing assertions",
    negative_status["passed"] == 2,
)

failed_drift = [
    r for r in negative_results
    if r["status"] == "failed"
]

check(
    "Negative failure relates to MaxAuthTries",
    len(failed_drift) == 1
    and "MaxAuthTries" in json.dumps(failed_drift[0])
    and "8" in json.dumps(failed_drift[0]),
)

check(
    "Negative test returned nonzero exit status",
    int(
        (RAW / "cinc-drift-exit-code.txt")
        .read_text().strip()
    ) != 0,
)

ssh = subprocess.check_output(
    ["sudo", "sshd", "-T"],
    text=True,
)

check(
    "MaxAuthTries restored to 4",
    "maxauthtries 4" in ssh.splitlines(),
)

check(
    "SSH configuration syntax valid",
    subprocess.run(
        ["sudo", "sshd", "-t"]
    ).returncode == 0,
)

check(
    "Original SSH file restored exactly",
    subprocess.run([
        "sudo", "cmp",
        "/etc/ssh/sshd_config.d/50-isms.conf",
        str(ROOT / "config/host/50-isms.conf"),
    ]).returncode == 0,
)

for service in [
    "ssh.service",
    "ssh.socket",
    "dcvserver",
    "docker",
    "containerd",
    "auditd",
]:
    check(
        f"Service {service} remains active",
        subprocess.run(
            ["systemctl", "is-active", "--quiet", service]
        ).returncode == 0,
    )

passed = sum(c["passed"] for c in checks)
failed = len(checks) - passed

report = {
    "task": 4,
    "author": "Tariq Hussain",
    "controls": summary,
    "initial_test_results": dict(Counter(
        r["status"] for r in results(initial)
    )),
    "final_test_results": dict(Counter(
        r["status"] for r in final_results
    )),
    "negative_test": {
        "injected_setting": "MaxAuthTries 8",
        "expected_setting": "MaxAuthTries <= 4",
        "results": dict(negative_status),
        "classification": "intentional configuration drift",
    },
    "checks": checks,
    "passed": passed,
    "failed": failed,
}

(ROOT / "evidence/validation/task4.json").write_text(
    json.dumps(report, indent=2) + "\n"
)

print("=" * 50)
print("Initial compliance:", report["initial_test_results"])
print("Intentional drift:", report["negative_test"]["results"])
print("Final compliance:", report["final_test_results"])
print(f"Passed: {passed}")
print(f"Failed: {failed}")
print(f"Total:  {len(checks)}")
print("=" * 50)

raise SystemExit(1 if failed else 0)
