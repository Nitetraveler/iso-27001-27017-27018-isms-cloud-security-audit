#!/usr/bin/env python3

import argparse
import hashlib
import subprocess
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("--allow-changed", action="append", default=[])
args = parser.parse_args()

ROOT = Path(__file__).resolve().parents[1]

tags = {
    1: "soa-v0.1",
    2: "host-baseline-v1",
    3: "host-hardened-v1",
    4: "controls-as-code-v1",
    5: "tenant-segregation-v1",
    6: "preventive-gates-v1",
    7: "pii-protection-v1",
}

def git_read(tag, path):
    return subprocess.check_output(
        ["git", "show", f"{tag}:{path}"],
        cwd=ROOT,
    )

count = 0

for task, tag in tags.items():
    manifest = f"evidence/task{task}-artifacts.sha256"
    original = git_read(tag, manifest)

    assert (ROOT / manifest).read_bytes() == original

    for line in original.decode().splitlines():
        expected, path = line.split(maxsplit=1)
        path = path.lstrip("*")

        historical = git_read(tag, path)

        assert hashlib.sha256(historical).hexdigest() == expected

        current = ROOT / path

        changed = (
            not current.is_file()
            or hashlib.sha256(current.read_bytes()).hexdigest()
            != expected
        )

        if changed:
            assert path in args.allow_changed, (
                f"Unexpected change: {path}"
            )
            print(f"AUTHORISED CHANGE: {path}; original at {tag}")

        count += 1

    print(f"PASS: Task {task} historical evidence at {tag}")

print(f"PASS: {count} historical artifact checksums verified")
