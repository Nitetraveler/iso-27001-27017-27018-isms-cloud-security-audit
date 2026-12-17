#!/usr/bin/env bash

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

ROLE="${1:?Database role required}"
shift

case "$ROLE" in
    postgres|app_writer|support_ro)
        ;;
    *)
        echo "Unsupported database role" >&2
        exit 2
        ;;
esac

PGPASSWORD="$(cat "$ROOT/secrets/$ROLE.pass")" \
docker exec -i -e PGPASSWORD piidb \
    psql -X -w \
    -h 127.0.0.1 \
    -U "$ROLE" \
    -d nimbus \
    -v ON_ERROR_STOP=1 \
    "$@"
