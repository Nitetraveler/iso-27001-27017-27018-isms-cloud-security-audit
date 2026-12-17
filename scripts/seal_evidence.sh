#!/usr/bin/env bash

# Author: Tariq Hussain
# ISO 27001 Clause 7.5.3 - evidence integrity

set -Eeuo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

cd "$ROOT"

export GNUPGHOME="$ROOT/secrets/gnupg"

PRIVATE_ROOT="${PRIVATE:-$HOME/isms-private-recovery}"

FULL="$PRIVATE_ROOT/signed-evidence"

mkdir -p "$FULL"
chmod 700 "$FULL"

echo "========== GENERATE PUBLIC EVIDENCE MANIFEST =========="

python - "$FULL" <<'PY'
import hashlib
import subprocess
import sys
from pathlib import Path

full = Path(sys.argv[1])

tracked = subprocess.check_output(
    ["git", "ls-files", "-z", "--", "evidence", "isms"]
).decode().split("\0")

def included(p):
    return p.is_file() and not p.name.startswith("MANIFEST")

def write_manifest(paths, output):
    paths = sorted(set(paths))

    assert paths, "No files to seal"

    lines = []

    for p in paths:
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        lines.append(f"{digest}  {p.as_posix()}")

    output.write_text("\n".join(lines) + "\n")

    print(f"{output.name}: {len(lines)} files")

public_paths = [
    Path(p) for p in tracked
    if p and included(Path(p))
]

full_paths = [
    p for folder in ("evidence", "isms")
    for p in Path(folder).rglob("*")
    if included(p)
]

write_manifest(
    public_paths,
    Path("evidence/MANIFEST.sha256"),
)

write_manifest(
    full_paths,
    full / "MANIFEST.full.sha256",
)
PY

echo "========== DIGITALLY SIGN PUBLIC MANIFEST =========="

gpg --batch --yes \
    --local-user backup@nimbuspay.example \
    --armor --detach-sign \
    --output evidence/MANIFEST.sha256.asc \
    evidence/MANIFEST.sha256

echo "========== DIGITALLY SIGN PRIVATE FULL MANIFEST =========="

gpg --batch --yes \
    --local-user backup@nimbuspay.example \
    --armor --detach-sign \
    --output "$FULL/MANIFEST.full.sha256.asc" \
    "$FULL/MANIFEST.full.sha256"

echo "========== VERIFY PUBLIC SIGNATURE =========="

gpg --batch --verify \
    evidence/MANIFEST.sha256.asc \
    evidence/MANIFEST.sha256

sha256sum -c --quiet evidence/MANIFEST.sha256

echo "PASS: All public evidence hashes verified"

echo "========== VERIFY FULL PRIVATE SIGNATURE =========="

gpg --batch --verify \
    "$FULL/MANIFEST.full.sha256.asc" \
    "$FULL/MANIFEST.full.sha256"

sha256sum -c --quiet "$FULL/MANIFEST.full.sha256"

echo "PASS: All full evidence hashes verified"
