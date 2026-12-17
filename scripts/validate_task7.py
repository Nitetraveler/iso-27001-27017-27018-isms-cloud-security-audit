#!/usr/bin/env python3

import json
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = Path(os.environ["PRIVATE"]) / "raw-evidence/task7"
EV = ROOT / "evidence/pii"

checks = []

def check(name, value):
    passed = bool(value)
    checks.append({"check": name, "passed": passed})
    print(f"{'PASS' if passed else 'FAIL'}: {name}")

def text(name):
    return (RAW / name).read_text(errors="replace").strip()

def run(*args):
    return subprocess.check_output(args, text=True).strip()

check(
    "PostgreSQL container healthy",
    run("docker", "inspect",
        "--format", "{{.State.Health.Status}}",
        "piidb") == "healthy",
)

check("Database port not published",
      run("docker", "port", "piidb") == "")

check(
    "Internal database network",
    run("docker", "network", "inspect",
        "--format", "{{.Internal}}", "isms-net") == "true",
)

check("Four initial synthetic records",
      text("initial-row-count.txt") == "4")

check("Four encrypted records",
      text("encrypted-row-count.txt") == "4")

check("Support base-table access denied",
      "permission denied" in text("support-denied.txt"))

check("Support modification denied",
      "permission denied" in text("support-write-denied.txt"))

check("All four support records masked",
      text("masked-count.txt") == "4")

check("Correct encryption key decrypts record",
      text("decryption-test.txt") == "Alice Example")

check("Wrong encryption key rejected",
      re.search(r"wrong key|corrupt data",
                text("wrong-key.txt"), re.I))

check("Retention purge deleted two records",
      text("purge-first.txt") == "2")

check("Retention purge idempotent",
      text("purge-second.txt") == "0")

check("Two retained records remain",
      text("final-row-count.txt") == "2")

check("No expired records remain",
      text("expired-remaining.txt") == "0")

check("Correct tenant records retained",
      text("remaining-tenants.txt") == "tenant-a|2")

check("Support view shows two retained records",
      text("final-support-count.txt") == "2")

backup = EV / "nimbus-backup.sql.gpg"

check("Encrypted backup exists",
      backup.is_file() and backup.stat().st_size > 0)

check("No SQL table marker in encrypted backup",
      b"CREATE TABLE" not in backup.read_bytes())

check("Backup decryption verified",
      text("backup-table-count.txt") == "1")

check("Actual database restore verified",
      text("restore-row-count.txt") == "2")

check("Temporary restore database removed",
      text("restore-db-remaining.txt") == "0")

check("TLS endpoint responds correctly",
      text("tls-http-response.txt") == "nimbuspay api ok")

check("TLS endpoint loopback only",
      run("docker", "port", "pii-api", "8443/tcp")
      == "127.0.0.1:9443")

for protocol, version in (
    ("tls1_2", "TLSv1.2"),
    ("tls1_3", "TLSv1.3"),
):
    log = text(protocol + ".txt")

    check(f"{version} negotiated and verified",
          version in log and "Verification: OK" in log)

check("HSTS header present",
      "strict-transport-security:" in text("tls-headers.txt").lower())

data = json.loads((EV / "testssl.json").read_text())

protocols = {
    item["id"]: item.get("finding", "")
    for item in data
    if item.get("id") in {
        "SSLv2", "SSLv3", "TLS1", "TLS1_1",
        "TLS1_2", "TLS1_3"
    }
}

for protocol in ("SSLv2", "SSLv3", "TLS1", "TLS1_1"):
    check(
        f"{protocol} not offered",
        "not offered" in protocols.get(protocol, "").lower(),
    )

for protocol in ("TLS1_2", "TLS1_3"):
    finding = protocols.get(protocol, "").lower()

    check(
        f"{protocol} offered",
        "offered" in finding and "not offered" not in finding,
    )

chain = [
    item.get("finding", "")
    for item in data
    if item.get("id", "").startswith("cert_chain_of_trust")
]

self_signed = any(
    re.search(r"self[- ]signed", finding, re.I)
    for finding in chain
)

check("Certificate chain assessed", len(chain) > 0)

hba = text("pg-hba-before.txt")

local_trust = any(
    line.split()[-1] == "trust"
    for line in hba.splitlines()
    if line.split()
)

for secret in (
    "secrets/pii.key",
    "secrets/postgres.pass",
    "secrets/app_writer.pass",
    "secrets/support_ro.pass",
    "secrets/tls/tls.key",
):
    path = ROOT / secret

    check(
        f"{secret}: private permissions",
        path.is_file() and
        (path.stat().st_mode & 0o077) == 0,
    )

    check(
        f"{secret}: ignored by Git",
        subprocess.run(
            ["git", "check-ignore", "-q", secret],
            cwd=ROOT,
        ).returncode == 0,
    )

tracked = run("git", "ls-files").splitlines()

check(
    "No private keys or credentials tracked",
    not any(
        p.startswith("secrets/")
        or p.endswith((".key", ".pass", ".pgpass"))
        for p in tracked
    ),
)

for service in ("ssh.socket", "dcvserver", "docker", "auditd"):
    check(
        f"Provider service {service} active",
        subprocess.run(
            ["systemctl", "is-active", "--quiet", service]
        ).returncode == 0,
    )

passed = sum(c["passed"] for c in checks)
failed = len(checks) - passed

report = {
    "task": 7,
    "author": "Tariq Hussain",
    "pii": {
        "initial_records": int(text("initial-row-count.txt")),
        "encrypted_records": int(text("encrypted-row-count.txt")),
        "masked_records": int(text("masked-count.txt")),
        "purged_records": int(text("purge-first.txt")),
        "repeat_purge": int(text("purge-second.txt")),
        "remaining_records": int(text("final-row-count.txt")),
        "expired_remaining": int(text("expired-remaining.txt")),
    },
    "backup": {
        "encrypted": True,
        "size_bytes": backup.stat().st_size,
        "restored_records": int(text("restore-row-count.txt")),
    },
    "tls": {
        "host_port": 9443,
        "protocols": protocols,
        "chain_of_trust": chain,
        "self_signed_finding": self_signed,
    },
    "audit_findings": {
        "initial_pg_hba_trust": local_trust,
        "self_signed_tls": self_signed,
    },
    "checks": checks,
    "passed": passed,
    "failed": failed,
}

(ROOT / "evidence/validation/task7.json").write_text(
    json.dumps(report, indent=2) + "\n"
)

print("=" * 55)
print("PII:", report["pii"])
print("Backup:", report["backup"])
print("Audit findings:", report["audit_findings"])
print("Passed:", passed)
print("Failed:", failed)
print("Total:", len(checks))
print("=" * 55)

raise SystemExit(1 if failed else 0)
