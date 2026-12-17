#!/usr/bin/env bash

export LAB="$HOME/isms-lab"
export PRIVATE="$HOME/isms-private-recovery"
export PATH="$LAB/tools/bin:$PATH"

source "$LAB/.venv/bin/activate"

export SSG_VERSION="0.1.78"
export SSG="$LAB/tools/oscap/scap-security-guide-$SSG_VERSION"
export SSG_DATASTREAM="ssg-ubuntu2404-ds.xml"
export OSCAP_PROFILE="xccdf_org.ssgproject.content_profile_cis_level1_server"

export ISMS_TLS_PORT=9443

export KUBECONFIG="$LAB/secrets/kubeconfig"

export GNUPGHOME="$LAB/secrets/gnupg"
