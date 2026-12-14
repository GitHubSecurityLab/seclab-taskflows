# SPDX-FileCopyrightText: GitHub, Inc.
# SPDX-License-Identifier: MIT

# Reproduction container for the audit v2 pipeline.
#
# This is the only image in which candidate exploits are actually executed. It
# carries the runtimes and debugging tools needed to stand a target up and
# trigger a finding, but it is meant to run with no network by default; the
# operator opts into egress explicitly when a target needs to fetch its own
# dependencies.

ARG BASE_IMAGE=ghcr.io/githubsecuritylab/seclab-shell-base:latest
FROM ${BASE_IMAGE}
# `ltrace` is deliberately absent: it has no arm64 package on bookworm, which
# would make this image build on CI but not on Apple Silicon. strace covers it.
#
# Java gets a JDK and Maven, because a JRE alone cannot build a Java target.
# Ruby is small enough to include. Rust is not included: Debian's rustc is too
# old for most current crates and a current toolchain is several hundred
# megabytes, so Rust targets are recorded as unsupported instead.
# This image also runs the dependency pre-fetch, so fetched artifacts match the
# toolchain that will use them.
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential gdb valgrind strace \
    python3-venv python3-dev \
    nodejs npm \
    default-jdk-headless maven \
    ruby ruby-dev ruby-bundler \
    jq netcat-openbsd socat procps lsof psmisc \
    ripgrep tree less \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
