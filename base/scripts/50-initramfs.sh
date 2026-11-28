#!/usr/bin/env bash
set -xeuo pipefail
mkdir -p /usr/lib/dracut/dracut.conf.d/
printf "systemdsystemconfdir=/etc/systemd/system\nsystemdsystemunitdir=/usr/lib/systemd/system\n" > /usr/lib/dracut/dracut.conf.d/30-fix-bootc-module.conf
printf 'reproducible=yes\nhostonly=no\ncompress=zstd\nadd_dracutmodules+=" bootc "\n' > /usr/lib/dracut/dracut.conf.d/30-bootc-container-build.conf
kver=$(ls /usr/lib/modules | sort -V | tail -1)
# pacman's depmod hook can't run inside a container build, so do it here.
depmod -a "$kver"
test -f "/usr/lib/modules/$kver/vmlinuz"
dracut --force "/usr/lib/modules/$kver/initramfs.img" "$kver"
