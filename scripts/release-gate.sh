#!/usr/bin/env bash

set -Eeuo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

cd "$ROOT"
source env.sh

mkdir -p "$PRIVATE/ci-runs"

OUTPUT="$(mktemp -d "$PRIVATE/ci-runs/release.XXXXXX")"

echo "Release evidence: $OUTPUT"

CI_RC=0

scripts/ci-gate.sh \
    k8s/tenants \
    "$OUTPUT/ci" \
    || CI_RC=$?

test -s "$OUTPUT/ci/gate-summary.json"

AUDIT_RC=0

python scripts/audit_report.py \
    --gate-summary "$OUTPUT/ci/gate-summary.json" \
    --manifests k8s/tenants \
    --output-dir "$OUTPUT/audit" \
    || AUDIT_RC=$?

echo "CI exit code: $CI_RC"
echo "Audit exit code: $AUDIT_RC"

if test "$CI_RC" -ne 0 || test "$AUDIT_RC" -ne 0
then
    echo "RELEASE BLOCKED"
    exit 1
fi

echo "RELEASE ACCEPTED"
