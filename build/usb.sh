#!/usr/bin/env bash
# Make a bootable Enclave OS installer USB image.
#   build/usb.sh <image> <out.img> [target_imgref] [authorized_keys]
# Write out.img to a USB stick with Rufus, balenaEtcher or dd. Booting it asks:
# Try (run from the stick, no internal disk touched) or Install (puts <image> on
# the largest internal disk and powers off); unanswered = Try. If the firmware is in
# Secure Boot Setup Mode and <image> is sealed, the keys are enrolled first.
set -euo pipefail
image=${1:?image}; out=${2:?out.img}; imgref=${3:-}; keys=${4:-}
work=$(mktemp -d "$(dirname "$out")/usb.XXXX"); trap 'sudo umount "$work/mnt" 2>/dev/null || true; sudo losetup -D; rm -rf "$work"' EXIT

sudo podman save --format oci-archive -o "$work/image.oci.tar" "$image"
need=$(( $(stat -c %s "$work/image.oci.tar") / 1048576 + 1024 ))   # MiB

# 1. The live system: the same image, installed to the stick.
# The live disk only has to hold the image (unpacked, plus the 2 GiB boot
# partition and some slack), not a fixed 20 GiB: that is what lets the stick
# fit a 32 GB card. Floor of 12 GiB.
unpacked=$(( $(sudo podman image inspect --format '{{.Size}}' "$image") / 1048576 ))   # MiB
live=$(( unpacked * 3 / 2 + 3072 )); (( live < 12288 )) && live=12288
echo "image unpacks to ${unpacked} MiB; live disk ${live} MiB"
rm -f "$out"; truncate -s "${live}M" "$out"
sudo podman run --rm --privileged --pid=host --security-opt label=type:unconfined_t \
  -v /dev:/dev -v /var/lib/containers:/var/lib/containers -v "$(dirname "$(realpath "$out")"):/data" "$image" \
  bootc install to-disk --composefs-backend --via-loopback --generic-image --filesystem ext4 --wipe \
    --bootloader systemd "/data/$(basename "$out")"

# 2. A payload partition after it with the image to install.
truncate -s +"${need}M" "$out"
sudo sgdisk -e "$out" >/dev/null
sudo sgdisk -n 0:0:0 -t 0:8300 -c 0:ENCLAVE-PAYLOAD "$out"
dev=$(sudo losetup -fP --show "$out")
part=$(lsblk -lnpo NAME "$dev" | tail -1)
sudo mkfs.ext4 -q -L ENCLAVE-PAYLOAD "$part"
mkdir -p "$work/mnt" && sudo mount "$part" "$work/mnt"
sudo mv "$work/image.oci.tar" "$work/mnt/"
# Boot menu on the stick: Install or Try. Nobody answering means Try (a forgotten
# stick never wipes a PC); set ENCLAVE_USB_DEFAULT=install for zero-touch sticks
# (with ENCLAVE_USB_MENU_TIMEOUT=0 to skip the menu entirely).
jq -n --arg r "$imgref" --arg d "${ENCLAVE_USB_DEFAULT:-live}" --argjson t "${ENCLAVE_USB_MENU_TIMEOUT:-30}" \
  '{target:"auto", target_imgref:$r, after:"poweroff", encrypt:"auto", default:$d, menu_timeout:$t}' | sudo tee "$work/mnt/install.json" >/dev/null
[[ -n $keys ]] && sudo cp "$keys" "$work/mnt/authorized_keys"
ls -l "$work/mnt"; sudo umount "$work/mnt"; sudo losetup -d "$dev"
sudo sgdisk -p "$out"
