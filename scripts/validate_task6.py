#!/usr/bin/env python3

import json
import os
import subprocess
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EV = ROOT / "evidence/k8s"
RAW = Path(os.environ["PRIVATE"]) / "raw-evidence/task6"

checks = []

def check(name, value):
    passed = bool(value)
    checks.append({"check": name, "passed": passed})
    print(f"{'PASS' if passed else 'FAIL'}: {name}")

def load(path):
    return json.loads(path.read_text())

def failures(data):
    return [
        f["msg"]
        for item in data
        for f in item.get("failures", [])
    ]

def exceptions(data):
    return [
        e
        for item in data
        for e in item.get("exceptions", [])
    ]

good = load(EV / "conftest-tenants.json")
bad = load(EV / "conftest-bad.json")

good_failures = failures(good)
bad_failures = failures(bad)

check("Compliant tenant manifests evaluated", len(good) > 0)

check(
    "Compliant manifests contain zero violations",
    len(good_failures) == 0,
)

check(
    "Exactly five rogue policy violations",
    len(bad_failures) == 5,
)

check(
    "No Conftest policy exceptions",
    not exceptions(good) and not exceptions(bad),
)

for label, phrase in {
    "Missing tenant label": "namespace missing",
    "Privileged container": "privileged container forbidden",
    "Missing memory limit": "memory limit required",
    "Untagged image": "image must be pinned",
    "Missing non-root setting": "runAsNonRoot must be true",
}.items():
    check(
        f"Rogue detection: {label}",
        any(phrase in x for x in bad_failures),
    )

for name, phrase in {
    "latest-image": "':latest' tag forbidden",
    "untagged-registry-port": "image must be pinned",
    "root-override": "runAsNonRoot must be true",
}.items():
    findings = failures(load(RAW / f"{name}.json"))

    check(
        f"Regression test: {name}",
        len(findings) == 1 and phrase in findings[0],
    )

check(
    "Rogue policy returned exit code 1",
    (RAW / "conftest-bad.exit").read_text().strip() == "1",
)

check(
    "Deployment gate returned exit code 1",
    (RAW / "safe-apply-bad.exit").read_text().strip() == "1",
)

check(
    "Deployment gate explicit rejection",
    "BLOCKED:" in (RAW / "safe-apply-bad.txt").read_text(),
)

rogue = subprocess.run(
    ["kubectl", "get", "ns", "rogue",
     "--ignore-not-found", "-o", "name"],
    capture_output=True,
    text=True,
)

check(
    "Rogue namespace absent",
    rogue.returncode == 0 and not rogue.stdout.strip(),
)

for tenant in ("tenant-a", "tenant-b"):
    deployment = json.loads(subprocess.check_output(
        ["kubectl", "-n", tenant,
         "get", "deploy", "web", "-o", "json"],
        text=True,
    ))

    check(
        f"{tenant} approved deployment available",
        deployment["status"].get("availableReplicas") == 1,
    )

checkov = load(EV / "checkov-tenants.json")
reports = checkov if isinstance(checkov, list) else [checkov]

totals = Counter()
findings = Counter()

for report in reports:
    for key in ("passed", "failed", "skipped", "parsing_errors"):
        totals[key] += report["summary"].get(key, 0)

    for item in report["results"].get("failed_checks", []):
        findings[item.get("check_id", "unknown")] += 1

check(
    "Checkov security checks evaluated",
    totals["passed"] + totals["failed"] > 0,
)

check(
    "Checkov reports no parsing errors",
    totals["parsing_errors"] == 0,
)

image_reports = {}

for label, name in {
    "approved": "trivy_nginxinc_nginx-unprivileged_1.27-alpine.json",
    "legacy": "trivy_nginx_1.21.json",
}.items():

    data = load(EV / name)

    counts = Counter(
        v.get("Severity", "UNKNOWN")
        for result in data.get("Results", [])
        for v in result.get("Vulnerabilities") or []
    )

    check(
        f"Trivy {label} image assessment exists",
        bool(data.get("ArtifactName"))
        and bool(data.get("Results")),
    )

    check(
        f"Trivy {label} severity filter correct",
        set(counts).issubset({"HIGH", "CRITICAL"}),
    )

    image_reports[label] = {
        "image": data.get("ArtifactName"),
        "high": counts["HIGH"],
        "critical": counts["CRITICAL"],
        "total": counts["HIGH"] + counts["CRITICAL"],
    }

passed = sum(c["passed"] for c in checks)
failed = len(checks) - passed

report = {
    "task": 6,
    "author": "Tariq Hussain",
    "conftest": {
        "tenant_failures": len(good_failures),
        "rogue_failures": len(bad_failures),
        "rogue_messages": bad_failures,
    },
    "checkov": {
        "summary": dict(totals),
        "failed_check_ids": dict(findings),
    },
    "trivy": image_reports,
    "checks": checks,
    "passed": passed,
    "failed": failed,
}

(ROOT / "evidence/validation/task6.json").write_text(
    json.dumps(report, indent=2) + "\n"
)

print("=" * 60)
print("Conftest tenant violations:", len(good_failures))
print("Conftest rogue violations:", len(bad_failures))
print("Checkov:", dict(totals))
print("Trivy:", image_reports)
print("Passed:", passed)
print("Failed:", failed)
print("Total:", len(checks))
print("=" * 60)

raise SystemExit(1 if failed else 0)
