#!/usr/bin/env python3

import csv
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

checks = []

def check(name, condition):
    passed = bool(condition)
    checks.append({"check": name, "passed": passed})
    print(f"{'PASS' if passed else 'FAIL'}: {name}")

def load_csv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))

documents = [
    "01-scope.md",
    "02-risk-register.csv",
    "03-soa.csv",
    "04-shared-responsibility.md",
    "05-risk-methodology.md",
]

check(
    "All five governance documents exist",
    all((ROOT / "isms" / f).is_file() for f in documents),
)

risks = load_csv(ROOT / "isms/02-risk-register.csv")
soa = load_csv(ROOT / "isms/03-soa.csv")

check("Eight risks recorded", len(risks) == 8)

check(
    "Unique risk identifiers",
    len({r["risk_id"] for r in risks}) == len(risks),
)

check(
    "Risk scores correctly calculated",
    all(
        int(r["likelihood"]) * int(r["impact"])
        == int(r["score"])
        for r in risks
    ),
)

check(
    "Likelihood and impact within valid range",
    all(
        1 <= int(r["likelihood"]) <= 5
        and 1 <= int(r["impact"]) <= 5
        for r in risks
    ),
)

check(
    "Every risk has a treatment decision",
    all(r["treatment"] == "Modify" for r in risks),
)

check("21 Statement of Applicability entries", len(soa) == 21)

check(
    "Unique control identifiers",
    len({r["control_id"] for r in soa}) == len(soa),
)

check(
    "20 planned controls",
    sum(r["status"] == "planned" for r in soa) == 20,
)

check(
    "A.7.4 exclusion documented",
    any(
        r["control_id"] == "A.7.4"
        and r["applicable"] == "no"
        and r["status"] == "n/a"
        and bool(r["justification"])
        for r in soa
    ),
)

check(
    "All applicable controls have evidence references",
    all(
        bool(r["evidence"]) and r["evidence"] != "-"
        for r in soa
        if r["applicable"] == "yes"
    ),
)

check(
    "All three standards represented",
    {r["standard"] for r in soa}
    == {"27001", "27017", "27018"},
)

risk_ids = {r["risk_id"] for r in risks}

check(
    "Applicable controls reference valid risks",
    all(
        set(r["justification"].split()).issubset(risk_ids)
        for r in soa
        if r["applicable"] == "yes"
    ),
)

check(
    "All applicable controls have implementation plans",
    all(
        bool(r["implementation"])
        for r in soa
        if r["applicable"] == "yes"
    ),
)

scope = (ROOT / "isms/01-scope.md").read_text()

check(
    "Scope reflects actual Ubuntu platform",
    "Ubuntu 24.04" in scope,
)

check(
    "Scope includes host, Kubernetes and PII datastore",
    all(x in scope for x in [
        "prod-node-01", "Kubernetes", "piidb"
    ]),
)

check(
    "Shared responsibility matrix defines CSP and CSC",
    all(
        x in (
            ROOT / "isms/04-shared-responsibility.md"
        ).read_text()
        for x in ["CSP", "CSC", "R/A"]
    ),
)

risk_controls = {
    control
    for r in risks
    for control in r["controls"].split(";")
}

soa_controls = {r["control_id"] for r in soa}
coverage_gaps = sorted(risk_controls - soa_controls)

check(
    "Original SoA coverage limitation documented",
    all(
        gap in (
            ROOT / "isms/05-risk-methodology.md"
        ).read_text()
        for gap in coverage_gaps
    ),
)

passed = sum(c["passed"] for c in checks)
failed = len(checks) - passed

report = {
    "task": 1,
    "author": "Tariq Hussain",
    "risks": len(risks),
    "total_controls": len(soa),
    "standards": dict(Counter(
        r["standard"] for r in soa
    )),
    "control_status": dict(Counter(
        r["status"] for r in soa
    )),
    "risk_to_soa_coverage_gaps": coverage_gaps,
    "checks": checks,
    "passed": passed,
    "failed": failed,
}

output = ROOT / "evidence/validation/task1.json"
output.parent.mkdir(parents=True, exist_ok=True)
output.write_text(json.dumps(report, indent=2) + "\n")

print("=" * 46)
print(f"Passed: {passed}")
print(f"Failed: {failed}")
print(f"Total:  {len(checks)}")
print("=" * 46)

raise SystemExit(1 if failed else 0)
