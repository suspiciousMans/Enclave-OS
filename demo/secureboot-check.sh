#!/usr/bin/env bash
# Run on a machine installed from the installer USB. Prints evidence and RESULT.
fail=0
step() { echo; echo "== $*"; }
check() { if eval "$2"; then echo "PASS  $1"; else echo "FAIL  $1"; fail=1; fi; }
step "Firmware Secure Boot state"
sb=$(od -An -tu1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c 2>/dev/null | awk '{print $NF}')
sm=$(od -An -tu1 /sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c 2>/dev/null | awk '{print $NF}')
echo "SecureBoot=$sb SetupMode=$sm"
check "Secure Boot enforcing" '[[ $sb == 1 ]]'
check "Keys enrolled (not in Setup Mode)" '[[ $sm == 0 ]]'
bootctl status 2>/dev/null | sed -n '1,25p'
step "Kernel lockdown"
cat /sys/kernel/security/lockdown
check "Lockdown on" 'grep -q "\[integrity\]\|\[confidentiality\]" /sys/kernel/security/lockdown'
step "Sealed root: composefs digest pinned in the signed UKI"
cat /proc/cmdline
check "composefs digest on cmdline" 'grep -q "composefs=" /proc/cmdline'
check "/usr read-only" '! touch /usr/.enclave-test 2>/dev/null'
step "bootc"
bootc status 2>&1 | head -n 20
step "Kernel module signatures (NVIDIA is the one real hardware needs)"
for m in nvidia nvidia_drm amdgpu; do echo "$m signer: $(modinfo -F signer "$m" 2>/dev/null || echo none)"; done
modprobe nvidia 2>&1 && echo "nvidia module loaded under lockdown" || echo "nvidia module refused (see dmesg)"
dmesg | grep -iE 'lockdown|module verification|PKCS#7' | tail -n 5
step "Disk encryption (LUKS2, unlocked by the TPM)"
lsblk -o NAME,TYPE,FSTYPE,SIZE,MOUNTPOINTS
st=$(enclave-disk status); echo "$st"
check "system disk is encrypted" 'jq -e .encrypted <<<"$st" >/dev/null'
check "the TPM unlocked it at boot (no passphrase typed)" 'jq -e .tpm2 <<<"$st" >/dev/null'
dev=$(jq -r .device <<<"$st")
# --disable-external-tokens: otherwise cryptsetup unlocks with the TPM token and ignores the key we test.
cryptsetup luksDump "$dev" | grep -E "^Version|systemd-tpm2|tpm2-pcrs|Keyslots:|^  [0-9]+: luks2" | head -n 12
key=$(enclave-disk new-recovery-key 2>/dev/null | grep -oE '([cbdefghijklnrtuv]{8}-){7}[cbdefghijklnrtuv]{8}' | head -1)
check "a recovery key can be made" '[[ -n $key ]]'
check "the recovery key opens the disk" 'printf %s "$key" | cryptsetup open --test-passphrase --disable-external-tokens --key-file=- "$dev"'
check "a wrong key does not" '! printf %s "cccccccc-cccccccc-cccccccc-cccccccc-cccccccc-cccccccc-cccccccc-cccccccc" | cryptsetup open --test-passphrase --disable-external-tokens --key-file=- "$dev"'
wiz=$(tr -dc a-z </dev/urandom | head -c 40)
printf '%s\n' "$wiz" | enclave-disk add-recovery-key
check "the setup wizard's key can be added" 'printf %s "$wiz" | cryptsetup open --test-passphrase --disable-external-tokens --key-file=- "$dev"'
check "and it replaced the earlier recovery key" '! printf %s "$key" | cryptsetup open --test-passphrase --disable-external-tokens --key-file=- "$dev" 2>/dev/null'
check "the HIPAA pack's disk check passes" 'enclave-policy -json check hipaa-lockdown | jq -e ".results[] | select(.id==\"disk-encryption\") | .ok" >/dev/null'
step "Services"
systemctl is-active enclave-gateway enclave-hwdetect sshd
systemctl --failed --no-legend
check "No failed units" '[[ -z $(systemctl --failed --no-legend) ]]'
if [[ -n $(systemctl --failed --no-legend) ]]; then
  step "Why: failed units"
  for u in $(systemctl --failed --no-legend --plain | awk '{print $1}'); do journalctl -u "$u" --no-pager -n 30 2>&1 | tail -30; done
  systemctl is-active nftables.service
  nft list chain inet enclave input 2>&1
fi
echo
[[ $fail == 0 ]] && echo "RESULT: PASS" || echo "RESULT: FAIL"
