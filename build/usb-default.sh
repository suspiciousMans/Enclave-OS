#!/usr/bin/env bash
# Change what an installer stick does when nobody answers its boot menu.
#   build/usb-default.sh <usb.img> live|install
# (Used by CI to test both boot paths from one image; handy for making a
# zero-touch stick from a downloaded one.)
set -euo pipefail
img=${1:?usb.img}; want=${2:?live|install}
[[ $want == live || $want == install ]] || { echo "live or install" >&2; exit 2; }
dev=$(sudo losetup -fP --show "$img")
trap 'sudo umount "$mnt" 2>/dev/null || true; sudo losetup -d "$dev"; rmdir "$mnt" 2>/dev/null || true' EXIT
mnt=$(mktemp -d)
part=$(lsblk -lnpo NAME,PARTLABEL "$dev" | awk '$2=="ENCLAVE-PAYLOAD"{print $1}')
[[ -n $part ]] || { echo "no ENCLAVE-PAYLOAD partition in $img" >&2; exit 1; }
sudo mount "$part" "$mnt"
jq --arg d "$want" '.default=$d' "$mnt/install.json" | sudo tee "$mnt/install.json.new" >/dev/null
sudo mv "$mnt/install.json.new" "$mnt/install.json"
jq -c . "$mnt/install.json"
