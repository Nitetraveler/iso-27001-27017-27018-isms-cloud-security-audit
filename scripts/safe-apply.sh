#!/usr/bin/env bash

# Author: Tariq Hussain
# CLD.12.1.5 / A.8.32 deployment security gate

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

export PATH="$ROOT/tools/bin:$PATH"
export KUBECONFIG="$ROOT/secrets/kubeconfig"

test "$#" -eq 1 || {
    echo "Usage: $0 <manifest-dir-or-file>" >&2
    exit 2
}

test "$(kubectl config current-context)" = "k3d-isms"

if conftest test --policy "$ROOT/policy/conftest" "$1"; then
    kubectl apply -f "$1"
else
    echo "BLOCKED: manifest violates ISMS policy; change not applied." >&2
    exit 1
fi
