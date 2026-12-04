#!/usr/bin/env bash
# Keep pacman's state under /usr (bootc: /var is per-machine state), and pin
# repos to our tested snapshot when SNAPSHOT is a date.
set -xeuo pipefail
snapshot=$1
grep "= */var" /etc/pacman.conf | sed "/= *\/var/s/.*=// ; s/ //" | xargs -r -n1 sh -c 'mkdir -p "/usr/lib/sysimage/$(dirname $(echo $1 | sed "s@/var/@@"))" && mv -v "$1" "/usr/lib/sysimage/$(echo "$1" | sed "s@/var/@@")"' ''
sed -i -e "/= *\/var/ s/^#//" -e "s@= */var@= /usr/lib/sysimage@g" -e "/DownloadUser/d" /etc/pacman.conf
sed -i 's/^[[:space:]]*NoExtract/#&/' /etc/pacman.conf
if [[ $snapshot != latest ]]; then
  for f in /etc/pacman.d/*mirrorlist; do
    sed -i "s#^Server *= *https\?://[^/]*/#Server = https://mirror.enclave.example/${snapshot}/#" "$f"
  done
fi
pacman -Syu --noconfirm
# Package tarballs are never needed again; left here they ride along in this layer
# even though a later layer deletes them (the OCI archive keeps every layer).
rm -rf /usr/lib/sysimage/cache/pacman/pkg/* /var/cache/pacman/pkg/*
