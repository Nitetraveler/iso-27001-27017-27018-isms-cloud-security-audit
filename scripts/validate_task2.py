#!/usr/bin/env python3

import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOST = ROOT / "evidence/host"

checks = []

def check(name, condition):
    passed = bool(condition)
    checks.append({
        "check": name,
        "passed": passed,
    })
    print(f"{'PASS' if passed else 'FAIL'}: {name}")

lynis_path = HOST / "lynis-before.dat"
xml_path = HOST / "oscap-before.xml"
html_path = HOST / "oscap-before.html"

check(
    "Lynis baseline report exists",
    lynis_path.is_file() and lynis_path.stat().st_size > 0,
)

check(
    "OpenSCAP XML report exists",
    xml_path.is_file() and xml_path.stat().st_size > 0,
)

check(
    "OpenSCAP HTML report exists",
    html_path.is_file() and html_path.stat().st_size > 0,
)

lynis = lynis_path.read_text(errors="replace")

match = re.search(
    r"^hardening_index=(\d+)",
    lynis,
    re.MULTILINE,
)

index = int(match.group(1)) if match else -1

suggestions = len(re.findall(
    r"^suggestion\[\]=",
    lynis,
    re.MULTILINE,
))

warnings = len(re.findall(
    r"^warning\[\]=",
    lynis,
    re.MULTILINE,
))

check("Lynis hardening index present", match is not None)

check("Lynis index within 0-100", 0 <= index <= 100)

xml = ET.parse(xml_path).getroot()

test_results = xml.findall(".//{*}TestResult")

check(
    "OpenSCAP XCCDF TestResult exists",
    len(test_results) > 0,
)

rule_results = xml.findall(".//{*}rule-result")

counts = Counter(
    node.text.strip()
    for rule in rule_results
    for node in rule.findall("{*}result")
    if node.text
)

check(
    "OpenSCAP rule results collected",
    len(rule_results) > 0,
)

check(
    "Every rule has a recorded result",
    sum(counts.values()) == len(rule_results),
)

check(
    "Applicable rules evaluated",
    counts["pass"] + counts["fail"] > 0,
)

profiles = [
    node.attrib.get("idref", "")
    for result in test_results
    for node in result.findall("{*}profile")
]

check(
    "CIS Level 1 Server profile evaluated",
    any("cis_level1_server" in p for p in profiles),
)

check(
    "OpenSCAP HTML report contains HTML",
    "<html" in html_path.read_text(
        errors="replace"
    ).lower(),
)

evaluated = counts["pass"] + counts["fail"]

compliance = round(
    100 * counts["pass"] / evaluated, 2
) if evaluated else None

passed = sum(c["passed"] for c in checks)
failed = len(checks) - passed

report = {
    "task": 2,
    "author": "Tariq Hussain",
    "generated_utc": datetime.now(timezone.utc).isoformat(),
    "platform": "Ubuntu 24.04 LTS",
    "phase": "before_hardening",
    "lynis": {
        "hardening_index": index,
        "suggestions": suggestions,
        "warnings": warnings,
    },
    "oscap": {
        "mode": "offline",
        "profiles": profiles,
        "total_rules": len(rule_results),
        "results": dict(sorted(counts.items())),
        "evaluated_pass_fail": evaluated,
        "compliance_percent": compliance,
    },
    "checks": checks,
    "passed": passed,
    "failed": failed,
}

output = ROOT / "evidence/validation/task2.json"

output.write_text(
    json.dumps(report, indent=2) + "\n"
)

print("=" * 46)
print(f"Lynis hardening index: {index}")
print(f"Lynis suggestions: {suggestions}")
print(f"Lynis warnings: {warnings}")
print(f"OpenSCAP pass: {counts['pass']}")
print(f"OpenSCAP fail: {counts['fail']}")
print(f"OpenSCAP error: {counts['error']}")
print(f"OpenSCAP not applicable: {counts['notapplicable']}")
print(f"OpenSCAP evaluated pass rate: {compliance}%")
print("-" * 46)
print(f"Passed: {passed}")
print(f"Failed: {failed}")
print(f"Total:  {len(checks)}")
print("=" * 46)

raise SystemExit(1 if failed else 0)
