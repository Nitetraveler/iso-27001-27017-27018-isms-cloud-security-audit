#!/usr/bin/env bash

set -Eeuo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

cd "$ROOT"

source "$ROOT/env.sh"

MANIFESTS="${1:-$ROOT/k8s/tenants}"

OUTPUT="${2:-$PRIVATE/ci-runs/$(date -u +%Y%m%dT%H%M%SZ)-$$}"

exec python "$ROOT/scripts/ci_gate.py" "$MANIFESTS" "$OUTPUT"
