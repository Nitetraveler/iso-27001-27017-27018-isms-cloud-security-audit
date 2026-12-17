#!/usr/bin/env python3

import csv
import json
import sys
import yaml

from datetime import date
from pathlib import Path

manifest_path, register, destination = map(Path, sys.argv[1:])

files = (
    sorted(manifest_path.rglob("*.yaml"))
    + sorted(manifest_path.rglob("*.yml"))
    if manifest_path.is_dir()
    else [manifest_path]
)

assert files, "No manifests found"

namespaces = {}

for file in files:
    for doc in yaml.safe_load_all(file.read_text()):
        if not isinstance(doc, dict):
            continue

        if doc.get("kind") == "Namespace":
            metadata = doc["metadata"]
            name = metadata["name"]

            assert name not in namespaces, (
                f"Duplicate namespace declaration: {name}"
            )

            namespaces[name] = metadata.get("labels") or {}

acceptances = {}

with register.open() as f:
    for row in csv.DictReader(f):
        assert row["id"] not in acceptances
        date.fromisoformat(row["expiry"])
        acceptances[row["id"]] = row

destination.write_text(json.dumps({
    "isms": {
        "namespaces": namespaces,
        "acceptances": acceptances,
    }
}, indent=2) + "\n")
