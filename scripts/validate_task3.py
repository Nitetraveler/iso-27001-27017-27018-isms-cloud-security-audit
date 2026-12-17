#!/usr/bin/env python3

import json
import re
import subprocess
import xml.etree.ElementTree as ET

from pathlib import Path
from collections import Counter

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

def run(*args):
    return subprocess.check_output(
        args,
        text=True,
    ).strip()

def metrics(phase):
    text = (HOST / f"lynis-{phase}.dat").read_text(
        errors="replace"
    )

    match = re.search(
        r"^hardening_index=(\d+)",
        text,
        re.M,
    )

    root = ET.parse(
        HOST / f"oscap-{phase}.xml"
    ).getroot()

    results = Counter(
        r.text.strip()
        for node in root.findall(".//{*}rule-result")
        for r in node.findall("{*}result")
        if r.text
    )

    evaluated = results["pass"] + results["fail"]

    return {
        "lynis": int(match.group(1)) if match else -1,
        "suggestions": len(re.findall(
            r"^suggestion\[\]=",
            text,
            re.M,
        )),
        "warnings": len(re.findall(
            r"^warning\[\]=",
            text,
            re.M,
        )),
        "oscap_pass": results["pass"],
        "oscap_fail": results["fail"],
        "oscap_error": results["error"],
        "oscap_unknown": results["unknown"],
        "oscap_total": sum(results.values()),
        "oscap_rate": round(
            100 * results["pass"] / evaluated,
            2,
        ) if evaluated else 0,
        "results": dict(results),
    }

before = metrics("before")
after = metrics("after")

ssh = dict(
    line.split(maxsplit=1)
    for line in run(
        "sudo", "sshd", "-T"
    ).splitlines()
    if " " in line
)

for name, expected in {
    "permitrootlogin": "no",
    "maxauthtries": "4",
    "x11forwarding": "no",
    "permitemptypasswords": "no",
    "passwordauthentication": "no",
    "pubkeyauthentication": "yes",
    "logingracetime": "60",
    "clientaliveinterval": "300",
    "clientalivecountmax": "3",
}.items():
    check(
        f"SSH {name} = {expected}",
        ssh.get(name) == expected,
    )

pw = Path(
    "/etc/security/pwquality.conf"
).read_text()

login = Path("/etc/login.defs").read_text()

check(
    "Password minimum length 14",
    re.search(r"^minlen\s*=\s*14\s*$", pw, re.M),
)

check(
    "Password minimum classes 3",
    re.search(r"^minclass\s*=\s*3\s*$", pw, re.M),
)

check(
    "Password maximum age 365 days",
    re.search(r"^PASS_MAX_DAYS\s+365\s*$", login, re.M),
)

check(
    "Password minimum age 1 day",
    re.search(r"^PASS_MIN_DAYS\s+1\s*$", login, re.M),
)

pam = Path("/etc/pam.d/common-password").read_text()

check(
    "PAM password quality integration",
    re.search(
        r"^\s*password[^\n]*pam_pwquality\.so",
        pam,
        re.M,
    ),
)

settings = {
    "net.ipv4.conf.all.accept_redirects": "0",
    "net.ipv4.conf.default.accept_redirects": "0",
    "net.ipv4.conf.all.send_redirects": "0",
    "net.ipv4.conf.all.log_martians": "1",
    "net.ipv4.icmp_ignore_bogus_error_responses": "1",
    "net.ipv4.tcp_syncookies": "1",
    "kernel.dmesg_restrict": "1",
    "net.ipv4.ip_forward": "1",
}

for name, expected in settings.items():
    check(
        f"{name} = {expected}",
        run("sysctl", "-n", name) == expected,
    )

rules = run("sudo", "auditctl", "-l")

for name, key in {
    "/etc/passwd": "identity",
    "/etc/shadow": "identity",
    "/etc/group": "identity",
    "/etc/gshadow": "identity",
    "/etc/sudoers": "privileged",
    "/etc/sudoers.d": "privileged",
    "/etc/ssh/sshd_config": "sshd_cfg",
    "/etc/ssh/sshd_config.d": "sshd_cfg",
    "/etc/localtime": "time_change",
}.items():
    check(
        f"Audit watch {name}",
        any(
            re.search(
                r"-w\s+" + re.escape(name) + r"/?\s",
                line,
            )
            and re.search(
                r"(?:-k\s+|key=)" + key + r"(?:\s|$)",
                line,
            )
            for line in rules.splitlines()
        ),
    )

check(
    "Time-change syscall audit rule",
    any(
        all(s in line for s in (
            "adjtimex",
            "settimeofday",
            "clock_settime",
            "time_change",
        ))
        for line in rules.splitlines()
    ),
)

check(
    "Audit subsystem has zero lost events",
    re.search(
        r"^lost\s+0$",
        run("sudo", "auditctl", "-s"),
        re.M,
    ),
)

check(
    "Auditd service active",
    run("systemctl", "is-active", "auditd") == "active",
)

check(
    "Automatic security update service enabled",
    run(
        "systemctl",
        "is-enabled",
        "unattended-upgrades",
    ) == "enabled",
)

apt = run("apt-config", "dump")

check(
    "Automatic package list updates enabled",
    'APT::Periodic::Update-Package-Lists "1";' in apt,
)

check(
    "Unattended security updates enabled",
    'APT::Periodic::Unattended-Upgrade "1";' in apt,
)

check(
    "Temporary test account removed",
    subprocess.run(
        ["getent", "passwd", "isms-test"],
        capture_output=True,
    ).returncode == 2,
)

control_evidence = (
    HOST / "host-control-verification.txt"
).read_text()

check(
    "Genuine audit event evidence recorded",
    "Genuine identity event: captured" in control_evidence,
)

check(
    "Lynis hardening index improved",
    after["lynis"] > before["lynis"],
)

check(
    "OpenSCAP passing rules increased",
    after["oscap_pass"] > before["oscap_pass"],
)

check(
    "OpenSCAP failing rules decreased",
    after["oscap_fail"] < before["oscap_fail"],
)

check(
    "OpenSCAP evaluated pass rate improved",
    after["oscap_rate"] > before["oscap_rate"],
)

check(
    "Same total OpenSCAP rule count",
    after["oscap_total"] == before["oscap_total"],
)

for service in [
    "ssh.socket",
    "dcvserver",
    "docker",
    "containerd",
]:
    check(
        f"Provider service {service} active",
        run("systemctl", "is-active", service) == "active",
    )

passed = sum(c["passed"] for c in checks)
failed = len(checks) - passed

report = {
    "task": 3,
    "author": "Tariq Hussain",
    "before": before,
    "after": after,
    "improvement": {
        "lynis_points": after["lynis"] - before["lynis"],
        "oscap_additional_passes":
            after["oscap_pass"] - before["oscap_pass"],
        "oscap_failures_reduced":
            before["oscap_fail"] - after["oscap_fail"],
        "oscap_percentage_points": round(
            after["oscap_rate"] - before["oscap_rate"], 2
        ),
    },
    "checks": checks,
    "passed": passed,
    "failed": failed,
}

output = ROOT / "evidence/validation/task3.json"

output.write_text(
    json.dumps(report, indent=2) + "\n"
)

print("=" * 64)
print(f"{'Metric':<32} {'Before':>12} {'After':>12}")
print("-" * 64)

for key in [
    "lynis",
    "suggestions",
    "warnings",
    "oscap_pass",
    "oscap_fail",
    "oscap_error",
    "oscap_unknown",
    "oscap_rate",
]:
    print(
        f"{key:<32} "
        f"{before[key]:>12} "
        f"{after[key]:>12}"
    )

print("=" * 64)
print(f"Passed: {passed}")
print(f"Failed: {failed}")
print(f"Total: {len(checks)}")
print("=" * 64)

raise SystemExit(1 if failed else 0)
