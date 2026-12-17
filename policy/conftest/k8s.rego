# Author: Tariq Hussain
# ISO 27001 and ISO 27017 preventive deployment controls

package main

import rego.v1

containers contains c if {
    input.kind == "Deployment"
    some c in input.spec.template.spec.containers
}

deny contains msg if {
    input.kind == "Namespace"
    not input.metadata.labels.tenant

    msg := sprintf(
        "%s: namespace missing 'tenant' label (ISO 27017 CLD.9.5.1)",
        [input.metadata.name],
    )
}

deny contains msg if {
    some c in containers
    c.securityContext.privileged == true

    msg := sprintf(
        "%s/%s: privileged container forbidden (A.8.9)",
        [input.metadata.name, c.name],
    )
}

deny contains msg if {
    some c in containers
    not c.resources.limits.memory
    not valid_memory_exception

    msg := sprintf(
        "%s/%s: memory limit required (CLD.9.5.1)",
        [input.metadata.name, c.name],
    )
}

deny contains msg if {
    some c in containers
    endswith(c.image, ":latest")

    msg := sprintf(
        "%s/%s: ':latest' tag forbidden (A.8.8)",
        [input.metadata.name, c.name],
    )
}

deny contains msg if {
    some c in containers
    parts := split(c.image, "/")
    image_name := parts[count(parts) - 1]
    not contains(image_name, ":")

    msg := sprintf(
        "%s/%s: image must be pinned to a tag (A.8.8)",
        [input.metadata.name, c.name],
    )
}

run_as_non_root(c) if {
    c.securityContext.runAsNonRoot == true
}

run_as_non_root(c) if {
    input.spec.template.spec.securityContext.runAsNonRoot == true
    not c.securityContext.runAsNonRoot == false
}

deny contains msg if {
    some c in containers
    not run_as_non_root(c)

    msg := sprintf(
        "%s/%s: runAsNonRoot must be true (A.8.9)",
        [input.metadata.name, c.name],
    )
}


# ISO 27017: controlled, namespace-scoped memory exception.
# Expiry is exclusive, at 00:00 UTC on the specified date.
# Missing, expired or mismatched acceptance data fails closed.

valid_memory_exception if {
    input.kind == "Deployment"

    namespace := input.metadata.namespace

    labels := data.isms.namespaces[namespace]

    labels["isms.nimbuspay/exception"] == "RA-001"

    acceptance := data.isms.acceptances["RA-001"]

    acceptance.namespace == namespace
    acceptance.control == "memory-limit"

    expiry := time.parse_rfc3339_ns(
        sprintf("%sT00:00:00Z", [acceptance.expiry])
    )

    time.now_ns() < expiry
}
