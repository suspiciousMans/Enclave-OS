#!/usr/bin/env bash
# bootc layout: /usr is the image, /etc merges, /var is machine state.
set -xeuo pipefail
sed -i 's|^HOME=.*|HOME=/var/home|' /etc/default/useradd
# Demo user home must survive the /home -> /var/home move.
if [[ -d /home/enclave ]]; then mkdir -p /usr/share/enclave/skel-home && cp -a /home/enclave /usr/share/enclave/skel-home/; fi
rm -rf /boot /home /root /usr/local /srv /opt /mnt /var /usr/lib/sysimage/log /usr/lib/sysimage/cache/pacman/pkg
mkdir -p /sysroot /boot /usr/lib/ostree /var
ln -sT sysroot/ostree /ostree && ln -sT var/roothome /root && ln -sT var/srv /srv && ln -sT var/opt /opt && ln -sT var/mnt /mnt && ln -sT var/home /home && ln -sT ../var/usrlocal /usr/local
for d in opt home srv mnt usrlocal; do echo "d /var/$d 0755 root root -"; done >> /usr/lib/tmpfiles.d/bootc-base-dirs.conf
printf "d /var/roothome 0700 root root -\nd /run/media 0755 root root -\n" >> /usr/lib/tmpfiles.d/bootc-base-dirs.conf
if [[ -d /usr/share/enclave/skel-home/enclave ]]; then
  echo "C /var/home/enclave - - - - /usr/share/enclave/skel-home/enclave" >> /usr/lib/tmpfiles.d/bootc-base-dirs.conf
  echo "Z /var/home/enclave - enclave enclave -" >> /usr/lib/tmpfiles.d/bootc-base-dirs.conf
fi
printf '[composefs]\nenabled = yes\n[sysroot]\nreadonly = true\n' > /usr/lib/ostree/prepare-root.conf
