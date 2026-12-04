#!/usr/bin/env bash
set -xeuo pipefail
demo=$1
systemctl enable systemd-networkd systemd-resolved systemd-timesyncd sshd \
  apparmor auditd cockpit.socket nftables \
  enclave-hwdetect.service enclave-gateway.service enclave-ui.service enclave-health.service enclave-fleet-agent.service enclave-installer.service enclave-lockdown.service enclave-setup.service enclave-backup.timer enclave-policy-check.timer \
  podman-auto-update.timer
systemctl mask systemd-firstboot.service
# Rootful podman --userns=auto takes agent UIDs from this range. The user must
# exist too, or podman ignores the range.
id containers >/dev/null 2>&1 || useradd -r -M -d /var/empty -s /usr/bin/nologin containers
grep -q '^containers:' /etc/subuid 2>/dev/null || echo 'containers:2147483647:2147483648' >> /etc/subuid
grep -q '^containers:' /etc/subgid 2>/dev/null || echo 'containers:2147483647:2147483648' >> /etc/subgid
# sssd runs as user sssd and starts helpers (sssd_pam, ldap_child, krb5_child,
# ...) that the package makes root:sssd 0750, some with file capabilities. In
# an image build the group doesn't exist yet when that happens, so they end up
# root:root and sssd can't run them: no directory sign-in. Fix them here, and
# put back the mode and capabilities that chgrp clears.
systemd-sysusers sssd.conf 2>/dev/null || true
if getent group sssd >/dev/null; then
  pacman -Qlq sssd | while read -r f; do
    [[ -f $f && ! -L $f && $(stat -c '%a %G' "$f") == "750 root" ]] || continue
    caps=$(getcap "$f" | awk '{print $2}')
    chgrp sssd "$f"; chmod 0750 "$f"
    if [[ -n $caps ]]; then setcap "$caps" "$f"; fi
    echo "sssd: $(stat -c '%A %U:%G' "$f") $f $caps"
  done
fi
echo uninitialized > /etc/machine-id
ln -sf /usr/share/zoneinfo/UTC /etc/localtime
echo enclave > /etc/hostname
nvidia-ctk cdi generate --output=/usr/share/containers/cdi/nvidia.yaml 2>/dev/null || true
if [[ $demo == 1 ]]; then
  useradd -m -G wheel -s /bin/bash enclave
  echo 'enclave:enclave-demo' | chpasswd
  echo '%wheel ALL=(ALL:ALL) ALL' > /etc/sudoers.d/10-wheel
  echo 'DEMO BUILD: login enclave / enclave-demo' > /etc/issue.d/enclave-demo.issue 2>/dev/null || true
fi
