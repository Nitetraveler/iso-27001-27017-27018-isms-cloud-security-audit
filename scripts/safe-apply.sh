#!/usr/bin/env bash

set -Eeuo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

export PATH="$ROOT/tools/bin:$PATH"
export KUBECONFIG="$ROOT/secrets/kubeconfig"

test "$#" -eq 1

test "$(kubectl config current-context)" = k3d-isms

TMP="$(mktemp -d)"

trap 'rm -rf "$TMP"' EXIT

"$ROOT/.venv/bin/python" \
    "$ROOT/scripts/build_policy_data.py" \
    "$1" \
    "$ROOT/isms/07-risk-acceptances.csv" \
    "$TMP/policy-data.json"

if conftest test \
    --policy "$ROOT/policy/conftest" \
    --data "$TMP/policy-data.json" \
    "$1"
then
    kubectl apply -f "$1"
else
    echo "BLOCKED: manifest violates ISMS policy" >&2
    exit 1
fi
