#!/usr/bin/env bash
# gVisor (runsc) for sandboxed agent code: official release bundle, checksum-verified.
set -xeuo pipefail
base=https://storage.googleapis.com/gvisor/releases/release/latest/x86_64
cd /tmp
curl -fsSLO "$base/gvisor.tar.bz2"
curl -fsSL "$base/gvisor.tar.bz2.sha512" | sha512sum -c -
tar -xjf gvisor.tar.bz2 runsc
install -m 0755 runsc /usr/bin/runsc
rm -f gvisor.tar.bz2 runsc
runsc --version
