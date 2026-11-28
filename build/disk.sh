#!/usr/bin/env bash
# Turn an image into an installer ISO / qcow2 / raw disk with bootc-image-builder.
#   build/disk.sh <image> [iso|qcow2|raw|ami]
set -euo pipefail
image=${1:?image}; type=${2:-iso}
mkdir -p out
sudo podman run --rm --privileged --pull=newer \
  --security-opt label=type:unconfined_t \
  -v ./out:/output -v /var/lib/containers/storage:/var/lib/containers/storage \
  quay.io/centos-bootc/bootc-image-builder:latest \
  --type "$type" --rootfs xfs "$image"
