#!/usr/bin/env python3

import json
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = Path(os.environ["PRIVATE"]) / "raw-evidence/task5"
checks = []

def check(name, value):
    passed = bool(value)
    checks.append({"check": name, "passed": passed})
    print(f"{'PASS' if passed else 'FAIL'}: {name}")

def text(name):
    return (RAW / name).read_text()

def load(name):
    return json.loads(text(name))["items"]

def allowed(name):
    return "<title>Welcome to nginx!</title>" in text(name + ".txt")

def blocked(name):
    rc = int(text(name + ".exit").strip())
    log = text(name + ".txt")
    return rc == 1 and bool(re.search(
        r"wget:.*(connection refused|timed out|timeout|no route to host)",
        log, re.I,
    ))

nodes = load("nodes-final.json")
namespaces = load("namespaces.json")
deployments = load("deployments.json")
pods = load("pods.json")
policies = load("networkpolicies.json")
services = load("services.json")

check("Two cluster nodes", len(nodes) == 2)

check(
    "Both nodes Ready",
    all(
        any(
            c["type"] == "Ready" and c["status"] == "True"
            for c in n["status"]["conditions"]
        )
        for n in nodes
    ),
)

check(
    "Both tenant namespaces present",
    {n["metadata"]["name"] for n in namespaces}
    == {"tenant-a", "tenant-b"},
)

for ns in namespaces:
    name = ns["metadata"]["name"]
    labels = ns["metadata"]["labels"]

    check(f"{name} tenant label", labels.get("tenant") == name)

    check(
        f"{name} baseline PSA",
        labels.get("pod-security.kubernetes.io/enforce") == "baseline",
    )

    check(
        f"{name} restricted PSA warning",
        labels.get("pod-security.kubernetes.io/warn") == "restricted",
    )

for tenant in ("tenant-a", "tenant-b"):
    d = next(
        d for d in deployments
        if d["metadata"]["namespace"] == tenant
    )

    spec = d["spec"]["template"]["spec"]
    container = spec["containers"][0]
    sc = container["securityContext"]

    check(
        f"{tenant} available deployment",
        d["status"].get("availableReplicas") == 1,
    )

    check(
        f"{tenant} non-root runtime",
        int(text(f"uid-{tenant}.txt").strip()) != 0,
    )

    check(
        f"{tenant} non-root security context",
        spec["securityContext"]["runAsNonRoot"] is True,
    )

    check(
        f"{tenant} privilege escalation disabled",
        sc["allowPrivilegeEscalation"] is False,
    )

    check(
        f"{tenant} read-only root filesystem",
        sc["readOnlyRootFilesystem"] is True,
    )

    check(
        f"{tenant} all capabilities dropped",
        "ALL" in sc["capabilities"]["drop"],
    )

    check(
        f"{tenant} memory limit",
        container["resources"]["limits"]["memory"],
    )

    check(
        f"{tenant} service account token disabled",
        spec["automountServiceAccountToken"] is False,
    )

    check(
        f"{tenant} seccomp RuntimeDefault",
        spec["securityContext"]["seccompProfile"]["type"]
        == "RuntimeDefault",
    )

    pols = {
        p["metadata"]["name"]: p["spec"]
        for p in policies
        if p["metadata"]["namespace"] == tenant
    }

    check(
        f"{tenant} exactly two original policies",
        set(pols) == {
            "default-deny-ingress",
            "allow-same-namespace",
        },
    )

    deny = pols["default-deny-ingress"]
    allow = pols["allow-same-namespace"]

    check(
        f"{tenant} default-deny ingress",
        deny["podSelector"] == {}
        and "Ingress" in deny["policyTypes"]
        and not deny.get("ingress"),
    )

    check(
        f"{tenant} same-namespace ingress only",
        allow["podSelector"] == {}
        and allow["ingress"] == [
            {"from": [{"podSelector": {}}]}
        ],
    )

    check(
        f"{tenant} internal ClusterIP service",
        any(
            s["metadata"]["namespace"] == tenant
            and s["metadata"]["name"] == "web"
            and s["spec"]["type"] == "ClusterIP"
            for s in services
        ),
    )

    check(
        f"{tenant} initial positive HTTP test",
        allowed(f"positive-{tenant}"),
    )

    check(
        f"{tenant} final positive HTTP test",
        allowed(f"positive-after-{tenant}"),
    )

check(
    "Tenant workloads on different nodes",
    len({p["spec"]["nodeName"] for p in pods}) == 2,
)

negative = []

for src, dst, short in [
    ("tenant-a", "tenant-b", "a-to-b"),
    ("tenant-b", "tenant-a", "b-to-a"),
]:
    for kind in ("service", "podip"):
        initial = f"initial-{short}-{kind}"
        exception = f"allowed-{short}-{kind}"
        final = f"negative-{src}-to-{dst}-{kind}"

        before_blocked = blocked(initial)
        temporary_allowed = allowed(exception)
        after_blocked = blocked(final)

        check(f"{short} {kind}: initial isolation", before_blocked)

        check(
            f"{short} {kind}: temporary exception",
            temporary_allowed,
        )

        check(
            f"{short} {kind}: restored isolation",
            after_blocked,
        )

        negative.append({
            "source": src,
            "destination": dst,
            "target_type": kind,
            "initially_blocked": before_blocked,
            "exception_allowed": temporary_allowed,
            "blocked": after_blocked,
            "policy_enforcement_verified": (
                before_blocked
                and temporary_allowed
                and after_blocked
            ),
        })

benchmark = text("kube-bench.txt")

match = re.search(
    r"== Summary total ==(.*)",
    benchmark,
    re.S,
)

summary = {}

if match:
    summary = {
        name.lower(): int(count)
        for count, name in re.findall(
            r"(\d+)\s+checks\s+(PASS|FAIL|WARN|INFO)",
            match.group(1),
        )
    }

check(
    "Kube-bench summary captured",
    {"pass", "fail", "warn"}.issubset(summary),
)

check(
    "Kube-bench assessed security controls",
    sum(summary.values()) > 0,
)

check(
    "All four policy enforcement sequences verified",
    len(negative) == 4
    and all(
        n["policy_enforcement_verified"]
        for n in negative
    ),
)

passed = sum(c["passed"] for c in checks)
failed = len(checks) - passed

report = {
    "task": 5,
    "author": "Tariq Hussain",
    "nodes": len(nodes),
    "tenants": len(namespaces),
    "kube_bench": summary,
    "cross_tenant_tests": negative,
    "checks": checks,
    "passed": passed,
    "failed": failed,
}

(ROOT / "evidence/validation/task5.json").write_text(
    json.dumps(report, indent=2) + "\n"
)

print("=" * 50)
print("Kube-bench:", summary)
print("Passed:", passed)
print("Failed:", failed)
print("Total:", len(checks))
print("=" * 50)

raise SystemExit(1 if failed else 0)
