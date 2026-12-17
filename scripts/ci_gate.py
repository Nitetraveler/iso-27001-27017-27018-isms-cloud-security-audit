#!/usr/bin/env python3

"""Continuous compliance gate: Cinc, OPA, Checkov and Trivy."""

import hashlib
from manifest_fingerprint import manifest_record
import json
import os
import shutil
import subprocess
import sys
import yaml

from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

manifests = Path(sys.argv[1]).resolve()
out = Path(sys.argv[2]).resolve()

out.mkdir(parents=True, exist_ok=True)

stages = {}

def execute(name, command, json_output=False):
    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        cwd=ROOT,
    )

    suffix = "json" if json_output else "txt"

    (out / f"{name}.{suffix}").write_text(result.stdout)
    (out / f"{name}.stderr").write_text(result.stderr)

    print(f"{name}: exit={result.returncode}", flush=True)

    return result.returncode

def read_json(name):
    return json.loads(
        (out / f"{name}.json").read_text()
    )

files = sorted(
    list(manifests.rglob("*.yaml"))
    + list(manifests.rglob("*.yml"))
)

assert files, "No tenant manifests"

manifest_hash = hashlib.sha256()

images = set()

for file in files:
    digest = hashlib.sha256(file.read_bytes()).hexdigest()

    manifest_hash.update(manifest_record(file, manifests))

    for doc in yaml.safe_load_all(file.read_text()):
        if not isinstance(doc, dict):
            continue

        if doc.get("kind") == "Deployment":
            spec = doc["spec"]["template"]["spec"]

            for container in (
                spec.get("containers", [])
                + spec.get("initContainers", [])
            ):
                images.add(container["image"])

assert images, "No workload images found"

# Stage 1: live host compliance.
cinc = shutil.which("cinc-auditor")
assert cinc, "Cinc Auditor not installed"

rc = execute("cinc", [
    "sudo", cinc, "exec",
    str(ROOT / "policy/cinc/nimbuspay-host"),
    "--no-color", "--reporter", "cli",
])

stages["cinc"] = {
    "exit_code": rc,
    "passed": rc == 0,
}

# Stage 2: evaluate policy against the selected manifest set.
rc = execute("policy-data", [
    sys.executable,
    str(ROOT / "scripts/build_policy_data.py"),
    str(manifests),
    str(ROOT / "isms/07-risk-acceptances.csv"),
    str(out / "policy-data.json"),
])

if rc == 0:
    rc = execute("conftest", [
        "conftest", "test",
        "--policy", str(ROOT / "policy/conftest"),
        "--data", str(out / "policy-data.json"),
        "-o", "json", str(manifests),
    ], True)

    try:
        reports = read_json("conftest")

        findings = sum(
            len(r.get("failures") or [])
            + len(r.get("exceptions") or [])
            for r in reports
        )

        passed = bool(reports) and rc == 0 and findings == 0

    except (ValueError, OSError, TypeError):
        findings = None
        passed = False

else:
    findings = None
    passed = False

stages["conftest"] = {
    "exit_code": rc,
    "violations": findings,
    "passed": passed,
}

# Stage 3: collect all Checkov findings.
# Hard-fail only the two explicitly required check IDs,
# or an assessment execution/parsing failure.

rc = execute("checkov", [
    "env", "-u", "BC_API_KEY",
    "checkov", "-d", str(manifests),
    "--framework", "kubernetes",
    "--soft-fail", "-o", "json",
], True)

required = {"CKV_K8S_16", "CKV_K8S_20"}

try:
    reports = read_json("checkov")

    if isinstance(reports, dict):
        reports = [reports]

    evaluated = set()
    hard_failures = []
    parsing_errors = 0

    for report in reports:
        parsing_errors += report["summary"].get("parsing_errors", 0)

        results = report["results"]

        for item in (
            results.get("passed_checks", [])
            + results.get("failed_checks", [])
        ):
            evaluated.add(item["check_id"])

        for item in results.get("failed_checks", []):
            if item["check_id"] in required:
                hard_failures.append(item["check_id"])

    passed = (
        rc == 0
        and required.issubset(evaluated)
        and not hard_failures
        and parsing_errors == 0
    )

    stages["checkov"] = {
        "exit_code": rc,
        "gate_exit_code": 0 if passed else 1,
        "required_checks_evaluated": sorted(required & evaluated),
        "hard_failures": hard_failures,
        "parsing_errors": parsing_errors,
        "passed": passed,
    }

except (ValueError, OSError, KeyError, TypeError):
    stages["checkov"] = {
        "exit_code": rc,
        "gate_exit_code": 1,
        "passed": False,
        "error": "Invalid or missing assessment report",
    }

# Stage 4: every unique workload image must pass Trivy.
image_results = []

for i, image in enumerate(sorted(images), 1):
    filename = out / f"trivy-{i}.json"

    rc = execute(f"trivy-{i}-execution", [
        "trivy", "image",
        "--image-src", "remote",
        "--platform", "linux/amd64",
        "--scanners", "vuln",
        "--severity", "CRITICAL",
        "--exit-code", "1",
        "--skip-db-update",
        "--timeout", "5m",
        "--format", "json",
        "--output", str(filename),
        image,
    ])

    try:
        report = json.loads(filename.read_text())

        assert report.get("Results")

        critical = sum(
            v.get("Severity") == "CRITICAL"
            for r in report["Results"]
            for v in r.get("Vulnerabilities") or []
        )

        passed = rc == 0 and critical == 0

    except (ValueError, OSError, AssertionError):
        critical = None
        passed = False

    item = {
        "image": image,
        "exit_code": rc,
        "critical": critical,
        "passed": passed,
    }

    image_results.append(item)

    print(json.dumps(item), flush=True)

stages["trivy"] = {
    "exit_code": 0 if all(
        i["passed"] for i in image_results
    ) else 1,
    "images": image_results,
    "passed": all(i["passed"] for i in image_results),
}

success = all(stage["passed"] for stage in stages.values())

summary = {
    "author": "Tariq Hussain",
    "generated_utc": datetime.now(timezone.utc).isoformat(),
    "manifest_sha256": manifest_hash.hexdigest(),
    "stages": stages,
    "exit_code": 0 if success else 1,
    "passed": success,
}

(out / "gate-summary.json").write_text(
    json.dumps(summary, indent=2) + "\n"
)

print(json.dumps(summary, indent=2))

print("CI GATE:", "PASS" if success else "BLOCKED")

raise SystemExit(summary["exit_code"])
