#!/usr/bin/env python3

"""NimbusPay internal audit - ISO 27001 Clause 9.2."""

import argparse
import hashlib
from manifest_fingerprint import manifest_record
import json
import re
import subprocess
import xml.etree.ElementTree as ET

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EV = ROOT / "evidence"


def load(path):
    return json.loads(path.read_text())


def lynis_index(name):
    text = (EV / "host" / name).read_text()

    match = re.search(
        r"^hardening_index=(\d+)", text, re.M
    )

    assert match, f"Missing Lynis index: {name}"

    return int(match.group(1))


def oscap_counts():
    root = ET.parse(EV / "host/oscap-after.xml").getroot()

    counts = Counter(
        result.text.strip()
        for rule in root.findall(".//{*}rule-result")
        for result in rule.findall("{*}result")
        if result.text
    )

    assert counts["pass"] + counts["fail"] > 0

    return dict(counts)


def cinc_failed_controls():
    data = load(EV / "host/cinc-host.json")

    controls = [
        c
        for p in data["profiles"]
        for c in p["controls"]
    ]

    assert len(controls) == 5

    return [
        c for c in controls
        if not c["results"]
        or any(
            r["status"] != "passed"
            for r in c["results"]
        )
    ]


def conftest_failures():
    data = load(EV / "k8s/conftest-remediated.json")

    assert data

    return sum(
        len(item.get("failures") or [])
        + len(item.get("exceptions") or [])
        for item in data
    )


def deployed_image_counts():
    inventory = load(EV / "audit/deployed-images.json")

    assert sorted(i["tenant"] for i in inventory) == [
        "tenant-a", "tenant-b"
    ]

    unique = {}

    for item in inventory:
        assert item["identity_verified"]

        report = load(ROOT / item["report"])

        assert report["Metadata"]["ImageID"] == (
            item["runtime_image_id"]
        )

        assert report.get("Results")

        findings = [
            v
            for result in report["Results"]
            for v in result.get("Vulnerabilities") or []
        ]

        unique[item["digest"]] = {
            "high": sum(
                v["Severity"] == "HIGH" for v in findings
            ),
            "critical": sum(
                v["Severity"] == "CRITICAL" for v in findings
            ),
        }

    return {
        "unique_images": len(unique),
        "high": sum(x["high"] for x in unique.values()),
        "critical": sum(
            x["critical"] for x in unique.values()
        ),
    }


def kube_bench_fail():
    text = (EV / "k8s/kube-bench.txt").read_text()

    totals = re.findall(r"(\d+) checks FAIL", text)

    assert totals, "Missing kube-bench summary"

    return int(totals[-1])


def tls_self_signed():
    data = load(EV / "pii/testssl.json")

    findings = [
        d.get("finding", "")
        for d in data
        if d.get("id", "").startswith("cert_chain_of_trust")
    ]

    assert findings, "Missing certificate trust evidence"

    return any(
        re.search(r"self[- ]signed", x, re.I)
        for x in findings
    )


def pg_hba_trust():
    output = subprocess.check_output([
        str(ROOT / "scripts/pii-psql.sh"),
        "postgres", "-At", "-c",
        """
        SELECT count(*)
        FROM pg_hba_file_rules
        WHERE auth_method='trust'
        """
    ], text=True)

    return int(output.strip())



def read_release_gate(summary_path, manifests):
    gate = load(summary_path)

    files = sorted(
        list(manifests.rglob("*.yaml"))
        + list(manifests.rglob("*.yml"))
    )

    assert files, "No release manifests"

    fingerprint = hashlib.sha256()

    for file in files:
        digest = hashlib.sha256(file.read_bytes()).hexdigest()

        fingerprint.update(manifest_record(file, manifests))

    assert gate["manifest_sha256"] == fingerprint.hexdigest(), (
        "Release gate evidence does not match manifest contents"
    )

    stages = gate["stages"]

    assert set(stages) == {
        "cinc", "conftest", "checkov", "trivy"
    }

    codes = {}
    failed = []

    for name, stage in stages.items():
        assert type(stage["passed"]) is bool

        code = stage.get(
            "gate_exit_code", stage["exit_code"]
        )

        assert type(code) is int

        codes[name] = code

        if code != 0 or not stage["passed"]:
            failed.append(name)

    expected = 1 if failed else 0

    assert gate["exit_code"] == expected
    assert gate["passed"] == (expected == 0)

    return {
        "manifest_sha256": gate["manifest_sha256"],
        "stage_exit_codes": codes,
        "failed_stages": sorted(failed),
        "ci_exit_code": gate["exit_code"],
        "passed": not failed,
    }


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--gate-summary",
        type=Path,
        default=EV / "challenges/ci-current.json",
    )

    parser.add_argument(
        "--manifests",
        type=Path,
        default=ROOT / "k8s/tenants",
    )

    parser.add_argument(
        "--output-dir",
        type=Path,
        default=EV / "audit",
    )

    args = parser.parse_args()

    args.output_dir.mkdir(parents=True, exist_ok=True)

    release = read_release_gate(
        args.gate_summary,
        args.manifests.resolve(),
    )

    findings = []

    def add(fid, grade, control, statement):
        findings.append({
            "id": fid,
            "grade": grade,
            "control": control,
            "statement": statement,
        })

    before = lynis_index("lynis-before.dat")
    after = lynis_index("lynis-after.dat")
    osc = oscap_counts()
    cinc = cinc_failed_controls()
    cf = conftest_failures()
    images = deployed_image_counts()
    kb = kube_bench_fail()
    trust = pg_hba_trust()
    signed = tls_self_signed()

    forward = subprocess.check_output(
        ["sysctl", "-n", "net.ipv4.ip_forward"],
        text=True,
    ).strip()

    if signed:
        add(
            "F01", "MINOR", "A.8.24",
            "API certificate is self-signed; "
            "no independently trusted chain.",
        )

    if kb:
        add(
            "F02", "OBS", "CLD.12.4.5",
            f"kube-bench reports {kb} FAIL; "
            "review benchmark calibration for k3s.",
        )

    if osc.get("fail", 0):
        add(
            "F03", "OBS", "A.8.9",
            f"{osc['fail']} CIS rules remain failing; "
            "risk treatment and acceptance review required.",
        )

    if forward == "1":
        add(
            "F04", "OBS", "A.8.20",
            "IPv4 forwarding retained for container networking; "
            "document risk acceptance.",
        )

    if trust:
        add(
            "F05", "MINOR", "27018-A.11",
            f"PostgreSQL contains {trust} trust authentication rules.",
        )

    if images["critical"]:
        add(
            "F06", "MAJOR", "A.8.8",
            f"Deployed images contain {images['critical']} "
            f"CRITICAL and {images['high']} HIGH findings.",
        )
    elif images["high"]:
        add(
            "F06-R", "OBS", "A.8.8",
            f"{images['high']} HIGH findings remain.",
        )

    if cf:
        add(
            "F07", "MAJOR", "CLD.9.5.1",
            f"{cf} tenant manifest policy violations or exceptions.",
        )

    for n, c in enumerate(cinc, 1):
        add(
            f"F08-{n}", "MINOR",
            c.get("tags", {}).get("iso27001", "?"),
            f"Executable control {c['id']} not fully successful.",
        )

    if osc.get("unknown", 0) or osc.get("error", 0):
        add(
            "F09", "OBS", "A.8.9",
            f"OpenSCAP unknown={osc.get('unknown',0)}, "
            f"error={osc.get('error',0)}; review coverage.",
        )

    if not release["passed"]:
        add(
            "F10", "MAJOR", "A.8.32",
            "Release gate failed: "
            + ", ".join(release["failed_stages"]),
        )

    totals = {
        grade: sum(
            f["grade"] == grade for f in findings
        )
        for grade in ("MAJOR", "MINOR", "OBS")
    }

    report = {
        "audit_id": "IA-2024-01",
        "author": "Tariq Hussain",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "metrics": {
            "lynis_before": before,
            "lynis_after": after,
            "oscap": osc,
            "conftest_failures": cf,
            "deployed_images": images,
            "kube_bench_fail": kb,
            "postgresql_trust_rules": trust,
            "self_signed_tls": signed,
            "ipv4_forwarding": forward,
        },
        "findings": findings,
        "totals": totals,
    }

    report["release_gate"] = release

    lines = [
        "# Internal Audit Report IA-2024-01",
        "",
        "Author: Tariq Hussain",
        "",
        f"Generated: {report['generated_utc']}",
        "",
        "## Metrics (Clause 9.1)",
        "",
        f"- Lynis hardening index: {before} -> {after}",
        f"- OpenSCAP pass: {osc.get('pass',0)}",
        f"- OpenSCAP fail: {osc.get('fail',0)}",
        f"- Deployed image CRITICAL findings: {images['critical']}",
        f"- Deployed image HIGH findings: {images['high']}",
        f"- Conftest failures: {cf}",
        f"- kube-bench FAIL: {kb}",
        f"- PostgreSQL trust rules: {trust}",
        "",
        "## Continuous compliance release gate",
        "",
        f"- CI exit code: {release['ci_exit_code']}",
        f"- Stage exit codes: {release['stage_exit_codes']}",
        "",
        "## Findings",
        "",
        "| ID | Grade | Control | Statement |",
        "|---|---|---|---|",
    ]

    for f in findings:
        lines.append(
            f"| {f['id']} | {f['grade']} | "
            f"{f['control']} | {f['statement']} |"
        )

        print(
            f"{f['id']} {f['grade']:5} "
            f"{f['control']:12} {f['statement']}"
        )

    lines.extend([
        "",
        "## Conclusion",
        "",
        f"Totals: {totals}",
        "",
        "Technical release readiness: " + (
            "NOT READY (major NC open)"
            if totals["MAJOR"]
            else "Subject to remaining findings and release gates"
        ),
        "",
        "Simulated internal audit, not ISO certification.",
        "Image assessment covers tenant workloads.",
        "",
    ])

    (args.output_dir / "report.md").write_text(
        "\n".join(lines)
    )

    (args.output_dir / "findings.json").write_text(
        json.dumps(report, indent=2) + "\n"
    )

    print("TOTALS", totals)

    exit_code = 1 if totals["MAJOR"] else 0

    print("AUDIT RELEASE EXIT CODE:", exit_code)

    return exit_code



if __name__ == "__main__":
    raise SystemExit(main())
