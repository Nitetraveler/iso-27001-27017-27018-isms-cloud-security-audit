#!/usr/bin/env python3

"""Assess the immutable identities of running tenant images."""

import json
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = Path(os.environ["PRIVATE"]) / "raw-evidence/task8"

def run(*args):
    return subprocess.check_output(args, text=True)


def inspect_runtime_image(node, image_ref):
    endpoint = "unix:///run/k3s/containerd/containerd.sock"

    candidates = [
        ["crictl"],
        ["/bin/crictl"],
        ["/usr/bin/crictl"],
        ["/usr/local/bin/crictl"],
        ["/var/lib/rancher/k3s/data/current/bin/crictl"],
        ["k3s", "crictl"],
    ]

    errors = []

    for tool in candidates:
        cmd = [
            "docker", "exec", node,
            *tool,
            "--runtime-endpoint", endpoint,
            "--image-endpoint", endpoint,
            "inspecti", image_ref,
        ]

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=30,
        )

        if result.returncode != 0:
            errors.append({
                "tool": " ".join(tool),
                "exit_code": result.returncode,
                "error": result.stderr.strip(),
            })
            continue

        try:
            data = json.loads(result.stdout)
            status = data["status"]

            if not status.get("id"):
                raise ValueError("Missing runtime image ID")

            if not status.get("repoDigests"):
                raise ValueError("Missing repository digests")

            if "@sha256:" in image_ref:
                expected = image_ref.split("@", 1)[1]

                actual = {
                    ref.split("@", 1)[1]
                    for ref in status["repoDigests"]
                    if "@" in ref
                }

                if expected not in actual:
                    raise ValueError(
                        "Pod digest does not match runtime digest"
                    )

            print(
                f"PASS: {node} inspected using "
                f"{' '.join(tool)}"
            )

            return data

        except (KeyError, ValueError) as exc:
            errors.append({
                "tool": " ".join(tool),
                "error": str(exc),
            })

    raise RuntimeError(
        "No working CRI image inspection interface: "
        + json.dumps(errors, indent=2)
    )


pods = json.loads(run(
    "kubectl", "get", "pods", "-A",
    "-l", "app=web", "-o", "json"
))["items"]

inventory = []
scanned = {}

# Ignore only pods explicitly marked for deletion.
# Never ignore an unready active workload.
pods = [
    pod for pod in pods
    if pod["metadata"]["namespace"] in ("tenant-a", "tenant-b")
    and not pod["metadata"].get("deletionTimestamp")
]

for tenant in ("tenant-a", "tenant-b"):
    active = [
        pod for pod in pods
        if pod["metadata"]["namespace"] == tenant
    ]
    assert len(active) == 1, (
        f"{tenant}: expected exactly one active workload"
    )
    assert active[0]["status"]["phase"] == "Running"
    assert any(
        c["type"] == "Ready" and c["status"] == "True"
        for c in active[0]["status"]["conditions"]
    ), f"{tenant}: active workload not Ready"

for pod in pods:
    tenant = pod["metadata"]["namespace"]

    if tenant not in ("tenant-a", "tenant-b"):
        continue

    node = pod["spec"]["nodeName"]

    status = next(
        c for c in pod["status"]["containerStatuses"]
        if c["name"] == "web"
    )

    assert status["ready"], f"{tenant} workload not ready"

    runtime_ref = re.sub(
        r"^(?:docker-pullable|containerd|docker)://",
        "",
        status["imageID"],
    )

    inspected = inspect_runtime_image(
        node, runtime_ref
    )

    image_status = inspected["status"]

    runtime_id = image_status["id"]

    digests = image_status.get("repoDigests") or []

    assert digests, f"No repository digest for {tenant}"

    digest = next(
        (
            d for d in digests
            if "nginx-unprivileged@" in d
        ),
        digests[0],
    )

    assert "@sha256:" in digest

    suffix = digest.rsplit(":", 1)[1]

    filename = f"trivy_deployed_{suffix}.json"

    output = ROOT / "evidence/k8s" / filename

    if digest not in scanned:
        subprocess.run([
            "trivy", "image",
            "--image-src", "remote",
            "--platform", "linux/amd64",
            "--scanners", "vuln",
            "--severity", "HIGH,CRITICAL",
            "--skip-db-update",
            "--timeout", "5m",
            "--exit-code", "0",
            "--format", "json",
            "--output", str(output),
            digest,
        ], check=True)

        scanned[digest] = json.loads(output.read_text())

    report = scanned[digest]

    assert report.get("Results"), (
        f"No vulnerability scan results: {digest}"
    )

    scan_id = report.get("Metadata", {}).get("ImageID")

    assert scan_id == runtime_id, (
        f"Runtime/scan identity mismatch: "
        f"{runtime_id} != {scan_id}"
    )

    findings = [
        v
        for result in report["Results"]
        for v in result.get("Vulnerabilities") or []
    ]

    item = {
        "tenant": tenant,
        "image": status["image"],
        "digest": digest,
        "runtime_image_id": runtime_id,
        "identity_verified": True,
        "report": f"evidence/k8s/{filename}",
        "high": sum(
            v["Severity"] == "HIGH" for v in findings
        ),
        "critical": sum(
            v["Severity"] == "CRITICAL" for v in findings
        ),
    }

    inventory.append(item)

    print(json.dumps(item, indent=2))

assert sorted(
    i["tenant"] for i in inventory
) == ["tenant-a", "tenant-b"]

output = ROOT / "evidence/audit/deployed-images.json"

output.write_text(
    json.dumps(inventory, indent=2) + "\n"
)

print("PASS: Both running image identities verified")
