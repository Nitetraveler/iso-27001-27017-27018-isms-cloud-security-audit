#!/usr/bin/env python3

import copy
import csv
import json
import os
import subprocess
import yaml

from datetime import datetime, timedelta, timezone
from pathlib import Path

raw = Path(os.environ["PRIVATE"]) / "raw-evidence/challenges/exceptions"
raw.mkdir(parents=True, exist_ok=True)

today = datetime.now(timezone.utc).date()

source = list(yaml.safe_load_all(
    Path("k8s/tenants/tenant-a.yaml").read_text()
))

with open("isms/07-risk-acceptances.csv") as f:
    acceptance = next(csv.DictReader(f))

cases = [
    ("valid", True, 7, "tenant-a", True, False, []),
    ("expired", True, -1, "tenant-a", True, False,
     ["memory limit required"]),
    ("expires-today", True, 0, "tenant-a", True, False,
     ["memory limit required"]),
    ("missing-label", False, 7, "tenant-a", True, False,
     ["memory limit required"]),
    ("wrong-namespace", True, 7, "tenant-b", True, False,
     ["memory limit required"]),
    ("missing-acceptance", True, 7, "tenant-a", False, False,
     ["memory limit required"]),
    ("valid-but-latest", True, 7, "tenant-a", True, True,
     ["':latest' tag forbidden"]),
]

results = []

for name, label, days, scope, include, latest, expected in cases:

    folder = raw / name
    folder.mkdir(exist_ok=True)

    docs = copy.deepcopy(source)

    ns = next(d for d in docs if d["kind"] == "Namespace")
    dep = next(d for d in docs if d["kind"] == "Deployment")

    if label:
        ns["metadata"]["labels"]["isms.nimbuspay/exception"] = "RA-001"

    container = dep["spec"]["template"]["spec"]["containers"][0]

    container["resources"]["limits"].pop("memory")

    if latest:
        container["image"] = "nginx/nginx-unprivileged:latest"

    manifest = folder / "fixture.yaml"

    manifest.write_text(
        yaml.safe_dump_all(docs, sort_keys=False)
    )

    row = dict(acceptance)
    row["namespace"] = scope
    row["expiry"] = (today + timedelta(days=days)).isoformat()

    register = folder / "acceptances.csv"

    with register.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(row))
        w.writeheader()

        if include:
            w.writerow(row)

    data = folder / "policy-data.json"

    subprocess.run([
        "python", "scripts/build_policy_data.py",
        str(manifest), str(register), str(data),
    ], check=True)

    result = subprocess.run([
        "conftest", "test",
        "--policy", "policy/conftest",
        "--data", str(data),
        "-o", "json",
        str(manifest),
    ], capture_output=True, text=True)

    (folder / "result.json").write_text(result.stdout)
    (folder / "stderr.txt").write_text(result.stderr)

    reports = json.loads(result.stdout)

    failures = [
        x["msg"]
        for report in reports
        for x in report.get("failures") or []
    ]

    exceptions = [
        x
        for report in reports
        for x in report.get("exceptions") or []
    ]

    passed = (
        result.returncode == (1 if expected else 0)
        and len(failures) == len(expected)
        and all(
            any(phrase in failure for failure in failures)
            for phrase in expected
        )
        and not exceptions
    )

    results.append({
        "test": name,
        "exit_code": result.returncode,
        "failures": failures,
        "passed": passed,
    })

    print(f"{'PASS' if passed else 'FAIL'}: {name}")

summary = {
    "challenge": 2,
    "author": "Tariq Hussain",
    "tests": results,
    "passed": sum(r["passed"] for r in results),
    "failed": sum(not r["passed"] for r in results),
}

Path("evidence/challenges/exception-tests.json").write_text(
    json.dumps(summary, indent=2) + "\n"
)

assert summary["failed"] == 0

print("PASS: All seven exception regression tests")
