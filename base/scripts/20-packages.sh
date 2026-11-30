#!/usr/bin/env bash
# Kernel + every driver, so any machine works on first boot. The driver set
# follows CachyOS chwd profiles. GPU compute userspace (CUDA/ROCm/oneAPI) is
# large and optional for VM/demo builds.
set -xeuo pipefail
compute=$1
pkgs=(
  base linux-cachyos linux-cachyos-headers linux-cachyos-nvidia-open linux-firmware
  amd-ucode intel-ucode sof-firmware
  dracut ostree composefs skopeo bubblewrap btrfs-progs e2fsprogs xfsprogs dosfstools
  dbus dbus-glib glib2 shadow openssh sudo curl jq
  mesa vulkan-icd-loader vulkan-radeon vulkan-intel vulkan-nouveau nvidia-utils nvidia-container-toolkit
  fwupd pciutils usbutils
  podman crun netavark aardvark-dns
  cockpit cockpit-podman cockpit-storaged
  apparmor audit usbguard nftables wireguard-tools
  tpm2-tools tpm2-tss sbctl cryptsetup
  sssd samba krb5 cyrus-sasl-gssapi
  chwd
)
if [[ $compute == full ]]; then
  pkgs+=(opencl-nvidia rocm-hip-runtime rocm-smi-lib hip-runtime-amd intel-compute-runtime level-zero-loader intel-media-driver)
fi
pacman -S --noconfirm --needed "${pkgs[@]}"
# sssd from Arch's own repo: with CachyOS's rebuild, sssd fails to load its AD
# provider ("Unable to load module ad", ELIBBAD), so directory sign-in can't start.
pacman -S --noconfirm extra/sssd || echo "WARNING: extra/sssd not installable; keeping $(pacman -Q sssd)"
pacman -Qi sssd | grep -E '^(Version|Packager)'
# Drop the stock Arch kernel if the base image had one; linux-cachyos is ours.
pacman -Q linux >/dev/null 2>&1 && pacman -Rdd --noconfirm linux || true
pacman -S --clean --noconfirm
