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
sudo partprobe "$dev" 2>/dev/null || true; sudo udevadm settle 2>/dev/null || true
# The payload is the last partition; confirm by its filesystem label (read from
# the device itself, so it doesn't depend on udev having made the by-label links).
part=$(lsblk -lnpo NAME "$dev" | tail -1)
[[ $(sudo blkid -s LABEL -o value "$part") == ENCLAVE-PAYLOAD ]] || { echo "no ENCLAVE-PAYLOAD partition in $img" >&2; exit 1; }
sudo mount "$part" "$mnt"
jq --arg d "$want" '.default=$d' "$mnt/install.json" | sudo tee "$mnt/install.json.new" >/dev/null
sudo mv "$mnt/install.json.new" "$mnt/install.json"
jq -c . "$mnt/install.json"
