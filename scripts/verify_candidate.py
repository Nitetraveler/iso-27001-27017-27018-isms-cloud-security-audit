#!/usr/bin/env python3

"""Verify registry, platform and scanner image identities."""

import json
import re
import subprocess
import sys
from pathlib import Path

tag, reference, report_path, output_dir = sys.argv[1:]

output = Path(output_dir)
output.mkdir(parents=True, exist_ok=True)

def run(*args):
    return subprocess.check_output(args, text=True)

def inspect_manifest(ref):
    commands = [
        ["docker", "buildx", "imagetools",
         "inspect", "--raw", ref],
        ["docker", "manifest", "inspect", ref],
    ]

    for command in commands:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=120,
        )

        if result.returncode == 0:
            return json.loads(result.stdout)

    raise RuntimeError(
        f"Cannot inspect registry manifest: {ref}"
    )

assert "@sha256:" in reference

repository, index_digest = reference.rsplit("@", 1)

assert re.fullmatch(
    r"sha256:[0-9a-f]{64}", index_digest
)

local = json.loads(
    run("docker", "image", "inspect", tag)
)[0]

assert local["Os"] == "linux"
assert local["Architecture"] == "amd64"

local_digests = {
    x.rsplit("@", 1)[-1]
    for x in local.get("RepoDigests") or []
}

assert index_digest in local_digests, (
    "Local image repository digest mismatch"
)

index = inspect_manifest(reference)

(output / "registry-index.json").write_text(
    json.dumps(index, indent=2) + "\n"
)

if "manifests" in index:
    matches = [
        m for m in index["manifests"]
        if m.get("platform", {}).get("os") == "linux"
        and m.get("platform", {}).get("architecture") == "amd64"
    ]

    assert len(matches) == 1, (
        "Expected one linux/amd64 manifest"
    )

    platform_digest = matches[0]["digest"]

    platform_ref = f"{repository}@{platform_digest}"

    manifest = inspect_manifest(platform_ref)

else:
    platform_digest = index_digest
    platform_ref = reference
    manifest = index

(output / "platform-manifest.json").write_text(
    json.dumps(manifest, indent=2) + "\n"
)

config_digest = manifest["config"]["digest"]

assert re.fullmatch(
    r"sha256:[0-9a-f]{64}", config_digest
)

report = json.loads(
    Path(report_path).read_text()
)

assert report.get("Results"), "Empty vulnerability assessment"

scan_id = report["Metadata"]["ImageID"]

assert scan_id == config_digest, (
    f"Scanner ID {scan_id} does not match "
    f"platform config digest {config_digest}"
)

assert local["Id"] in {
    index_digest,
    platform_digest,
    config_digest,
}, "Docker image ID has no verified digest relationship"

findings = [
    v
    for r in report["Results"]
    for v in r.get("Vulnerabilities") or []
]

result = {
    "tag": tag,
    "registry_reference": reference,
    "index_digest": index_digest,
    "platform": "linux/amd64",
    "platform_digest": platform_digest,
    "platform_reference": platform_ref,
    "configuration_digest": config_digest,
    "docker_image_id": local["Id"],
    "trivy_image_id": scan_id,
    "identity_verified": True,
    "high": sum(
        v["Severity"] == "HIGH" for v in findings
    ),
    "critical": sum(
        v["Severity"] == "CRITICAL" for v in findings
    ),
}

(output / "identity-verification.json").write_text(
    json.dumps(result, indent=2) + "\n"
)

print(json.dumps(result, indent=2))

print("PASS: Registry/platform/configuration identity verified")
