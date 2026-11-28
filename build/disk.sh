#!/usr/bin/env bash
# Write an Enclave OS image to a disk image (raw/qcow2) for VMs or imaging.
#   build/disk.sh <image> [raw|qcow2] [size]
# Real installs boot a live USB and run `bootc install to-disk` on the target.
set -euo pipefail
image=${1:?image}; fmt=${2:-raw}; size=${3:-64G}
mkdir -p out
truncate -s "$size" out/enclave.raw
sudo podman run --rm --privileged --pid=host \
  -v /dev:/dev -v /var/lib/containers:/var/lib/containers -v ./out:/out \
  --security-opt label=type:unconfined_t \
  "$image" bootc install to-disk --via-loopback --generic-image --filesystem btrfs /out/enclave.raw
[[ $fmt == qcow2 ]] && qemu-img convert -O qcow2 out/enclave.raw out/enclave.qcow2 && rm out/enclave.raw
ls -lh out/
