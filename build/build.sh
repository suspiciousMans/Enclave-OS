#!/usr/bin/env bash
# Build base -> [desktop] -> client images.
#   build/build.sh               # base image only (v3 + baseline)
#   build/build.sh <client>      # base + client's desktop layer + client overlay
set -euo pipefail
cd "$(dirname "$0")/.."
REG=${REGISTRY:-ghcr.io/suspiciousmans}
TAG=${TAG:-dev}
SNAPSHOT=${SNAPSHOT:-latest}
ENGINE=${ENGINE:-podman}

build_base() { # $1 = v3 | baseline
  local img=docker.io/cachyos/cachyos-v3:latest suffix=""
  [[ $1 == baseline ]] && img=docker.io/cachyos/cachyos:latest suffix="-baseline"
  $ENGINE build -f base/Containerfile \
    --build-arg CPU_LEVEL="$1" --build-arg CACHY_IMAGE="$img" --build-arg SNAPSHOT="$SNAPSHOT" \
    -t "$REG/enclave-os$suffix:$TAG" .
  echo "$REG/enclave-os$suffix:$TAG"
}

if [[ $# -eq 0 ]]; then
  build_base v3; build_base baseline; exit 0
fi

client=$1
dir="clients/$client"
[[ -f $dir/client.json ]] || { echo "no $dir/client.json" >&2; exit 1; }
get() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2], sys.argv[3]))' "$dir/client.json" "$1" "$2"; }
cpu=$(get cpu_level v3); desktop=$(get desktop none)

parent=$(build_base "$cpu" | tail -1)
if [[ $desktop != none ]]; then
  [[ -d desktops/$desktop ]] || { echo "unknown desktop $desktop" >&2; exit 1; }
  $ENGINE build -f "desktops/$desktop/Containerfile" --build-arg BASE_IMAGE="$parent" -t "$parent-$desktop" .
  parent="$parent-$desktop"
fi
$ENGINE build -f "$dir/Containerfile" --build-arg BASE_IMAGE="$parent" \
  -t "$REG/enclave-os-client-$client:$TAG" "$dir"
echo "built $REG/enclave-os-client-$client:$TAG"
