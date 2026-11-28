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
step "Services"
systemctl is-active enclave-gateway enclave-hwdetect sshd
systemctl --failed --no-legend
check "No failed units" '[[ -z $(systemctl --failed --no-legend) ]]'
echo
[[ $fail == 0 ]] && echo "RESULT: PASS" || echo "RESULT: FAIL"
