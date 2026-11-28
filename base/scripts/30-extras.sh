#!/usr/bin/env bash
# gVisor (runsc) for sandboxed agent code: official release bundle, checksum-verified.
set -xeuo pipefail
base=https://storage.googleapis.com/gvisor/releases/release/latest/x86_64
cd /tmp
curl -fsSLO "$base/gvisor.tar.bz2"
curl -fsSL "$base/gvisor.tar.bz2.sha512" | sha512sum -c -
# runsc looks for its sidecar binaries in gvisor-bin/ next to itself.
tar -xjf gvisor.tar.bz2 runsc gvisor-bin
install -m 0755 runsc /usr/bin/runsc
rm -rf /usr/bin/gvisor-bin && cp -a gvisor-bin /usr/bin/gvisor-bin
rm -rf gvisor.tar.bz2 runsc gvisor-bin
runsc --version
