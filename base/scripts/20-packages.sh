#!/usr/bin/env bash
# Kernel + every driver, so any machine works on first boot. The driver set
# follows CachyOS chwd profiles. GPU compute userspace (CUDA/ROCm/oneAPI) is
# large and optional for VM/demo builds.
set -xeuo pipefail
compute=$1
pkgs=(
  base linux-cachyos linux-cachyos-nvidia-open linux-firmware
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
# Drop the stock Arch kernel if the base image had one; linux-cachyos is ours.
pacman -Q linux >/dev/null 2>&1 && pacman -Rdd --noconfirm linux || true
pacman -S --clean --noconfirm
# Keep the image small: tarballs, documentation and non-English message
# catalogs are dead weight on an appliance (and stay in this layer even if a
# later one deletes them, so they go here, in the layer that adds them).
rm -rf /usr/lib/sysimage/cache/pacman/pkg/* /var/cache/pacman/pkg/*
rm -rf /usr/share/doc /usr/share/man /usr/share/info /usr/share/gtk-doc /usr/share/help
find /usr/share/locale -mindepth 1 -maxdepth 1 ! -name 'en' ! -name 'en_*' ! -name locale.alias -exec rm -rf {} +
# Size report for the build log: the 25 biggest installed packages.
pacman -Qi | awk -F': *' '/^Name/{n=$2} /^Installed Size/{split($2,a," "); m=a[1]; if(a[2]=="GiB")m*=1024; else if(a[2]=="KiB")m/=1024; printf "%9.1f MiB  %s\n", m, n}' | sort -rn | head -25 || true
