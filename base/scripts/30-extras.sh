#!/usr/bin/env bash
# gVisor (runsc) for sandboxed agent code: official static release.
set -xeuo pipefail
base=https://storage.googleapis.com/gvisor/releases/release/latest/x86_64
curl -fsSLo /usr/bin/runsc "$base/runsc"
curl -fsSL "$base/runsc.sha512" | sed 's#  .*#  /usr/bin/runsc#' | sha512sum -c -
chmod 0755 /usr/bin/runsc
