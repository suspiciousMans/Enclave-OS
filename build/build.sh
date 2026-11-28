#!/usr/bin/env bash
# Build base -> edition -> client images.
#   build/build.sh               # base + all editions
#   build/build.sh <client>      # base + that client's edition + client overlay
set -euo pipefail
cd "$(dirname "$0")/.."
REG=${REGISTRY:-ghcr.io/suspiciousmans}
TAG=${TAG:-dev}
ENGINE=${ENGINE:-podman}

$ENGINE build -f base/Containerfile -t "$REG/enclave-os-base:$TAG" .

build_edition() {
  $ENGINE build -f "editions/$1/Containerfile" \
    --build-arg BASE_IMAGE="$REG/enclave-os-base:$TAG" \
    -t "$REG/enclave-os-$1:$TAG" .
}

if [[ $# -eq 0 ]]; then
  for e in editions/*/; do build_edition "$(basename "$e")"; done
  exit 0
fi

client=$1
dir="clients/$client"
[[ -f $dir/client.json ]] || { echo "no $dir/client.json" >&2; exit 1; }
edition=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["edition"])' "$dir/client.json")
desktop=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("desktop","none"))' "$dir/client.json")
build_edition "$edition"
parent="$REG/enclave-os-$edition:$TAG"
if [[ $desktop != none ]]; then
  [[ -d desktops/$desktop ]] || { echo "unknown desktop $desktop" >&2; exit 1; }
  $ENGINE build -f "desktops/$desktop/Containerfile" \
    --build-arg EDITION_IMAGE="$parent" -t "$REG/enclave-os-$edition-$desktop:$TAG" .
  parent="$REG/enclave-os-$edition-$desktop:$TAG"
fi
$ENGINE build -f "$dir/Containerfile" \
  --build-arg EDITION_IMAGE="$parent" \
  -t "$REG/enclave-os-client-$client:$TAG" "$dir"
echo "built $REG/enclave-os-client-$client:$TAG"
