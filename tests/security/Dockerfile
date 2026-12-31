# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
#
# The scanners tests/security/run.sh runs, pinned. The two downloaded binaries
# are checked against the hashes below, taken when they were pinned: a
# release replaced upstream afterwards fails the build instead of running.
# To move to a newer version, change it and its hashes together (the hashes
# are in each release's checksums file) and bump PREP_VERSION in run.sh.

FROM debian:trixie-slim

ARG TARGETARCH
ARG GITLEAKS=8.30.1
ARG GITLEAKS_SHA_amd64=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG GITLEAKS_SHA_arm64=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
ARG TRIVY=0.77.0
ARG TRIVY_SHA_amd64=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
ARG TRIVY_SHA_arm64=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git shellcheck python3 python3-venv \
 && rm -rf /var/lib/apt/lists/*

RUN set -e; \
    case "$TARGETARCH" in \
      amd64) gl=linux_x64;   gs=$GITLEAKS_SHA_amd64; tv=Linux-64bit; ts=$TRIVY_SHA_amd64 ;; \
      arm64) gl=linux_arm64; gs=$GITLEAKS_SHA_arm64; tv=Linux-ARM64; ts=$TRIVY_SHA_arm64 ;; \
      *) echo "no scanner binaries pinned for $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    cd /tmp; \
    curl -sSfLo gl.tgz "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS}/gitleaks_${GITLEAKS}_${gl}.tar.gz"; \
    echo "$gs  gl.tgz" | sha256sum -c -; \
    tar -xzf gl.tgz -C /usr/local/bin gitleaks; \
    curl -sSfLo tv.tgz "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY}/trivy_${TRIVY}_${tv}.tar.gz"; \
    echo "$ts  tv.tgz" | sha256sum -c -; \
    tar -xzf tv.tgz -C /usr/local/bin trivy; \
    rm -f gl.tgz tv.tgz

RUN python3 -m venv /opt/scan \
 && /opt/scan/bin/pip install --no-cache-dir semgrep==1.187.0 bandit==1.9.4 ansible-lint==26.11.1
ENV PATH=/opt/scan/bin:$PATH
