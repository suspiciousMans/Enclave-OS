#!/usr/bin/env bash
# Runs inside the pilot VM, as root: joins the throwaway Samba AD domain that
# the workflow runs on the host (demo/samba-ad) and checks directory sign-in.
#   DC_IP                   the domain controller's address
#   ADMIN_PASS, USER_PASS   from the workflow (test-only passwords)
fail=0
step() { echo; echo "== $*"; }
check() { if eval "$2"; then echo "PASS  $1"; else echo "FAIL  $1"; fail=1; fi; }
pam() { # user password action -> the sssctl result line
  printf '%s\n' "$2" | sssctl user-checks "$1" -a "$3" -s system-auth 2>&1 | grep -E "^Password: pam_|^pam_"
}

step "Join the domain"
grep -q dc1.corp.example.test /etc/hosts || echo "${DC_IP:-10.0.2.2} dc1.corp.example.test dc1" >> /etc/hosts
cp /etc/enclave/sso.json /var/tmp/sso.json.before 2>/dev/null || true
cat > /etc/enclave/sso.json <<'J'
{"login": {"provider": "ad", "domain": "corp.example.test", "servers": ["dc1.corp.example.test"],
           "allowed_groups": ["Enclave Users"], "admin_groups": ["Enclave Admins"]}}
J
printf '%s\n' "$ADMIN_PASS" | enclave-sso join-ad Administrator; rc=$?
check "joined CORP.EXAMPLE.TEST" '[[ $rc == 0 ]] && net ads testjoin'
if [[ $rc != 0 ]]; then
  echo "-- why: can we reach the DC?"
  for p in 88 389 445; do timeout 3 bash -c "</dev/tcp/dc1.corp.example.test/$p" && echo "tcp $p open" || echo "tcp $p closed"; done
  net ads info -S dc1.corp.example.test -d 3 2>&1 | grep -iE "cldap|ldap|dc|error|fail" | tail -n 15
fi
for i in $(seq 1 20); do systemctl is-active -q sssd && break; sleep 2; done
if ! systemctl is-active -q sssd; then
  echo "-- why: sssd isn't running"
  journalctl -u sssd --no-pager -n 40 | grep -iE "module|load|init fn|dlopen" | head -n 6
  pacman -Qi sssd | grep -E "^(Version|Packager)"; pacman -Q samba smbclient ldb 2>&1
  systemctl show sssd.service -p User -p Group; id sssd 2>&1; getent group sssd
  for f in /usr/lib/sssd/sssd/{ldap,krb5}_child; do ls -l "$f"; getcap "$f"; done
  ls -ld /etc/krb5.keytab /etc/sssd /etc/sssd/sssd.conf /var/lib/sss /var/lib/sss/* /var/log/sssd 2>&1
  sed -i 's/^\[domain\/corp.example.test\]$/&\ndebug_level = 6/' /etc/sssd/sssd.conf
  systemctl restart sssd 2>/dev/null; sleep 3
  grep -hE "\((0x00[1-4]0)\)" /var/log/sssd/sssd_corp.example.test.log 2>/dev/null | head -n 25
  journalctl -u sssd --no-pager -n 40 | cut -c1-300
  tail -n 15 /var/log/sssd/ldap_child.log /var/log/sssd/sssd.log 2>/dev/null | cut -c1-300
fi
check "machine keytab written" 'klist -k /etc/krb5.keytab | grep -qi "enclave"'
for i in $(seq 1 20); do id alice >/dev/null 2>&1 && break; sleep 3; done

step "Directory users and groups"
id alice; id bob; id carol
check "alice resolves, in Enclave Users" 'id -Gn alice | grep -qi "enclave users"'
check "bob is in Enclave Admins" 'id -Gn bob | grep -qi "enclave admins"'

step "Sign-in through PAM (system-auth, the stack enclave-sso writes)"
r=$(pam alice "$USER_PASS" auth); echo "alice, right password: $r"
check "alice signs in with her directory password" '[[ $r == *Success* ]]'
r=$(pam alice "not-her-password" auth); echo "alice, wrong password: $r"
check "a wrong password is refused" '[[ $r != *Success* ]]'
r=$(pam alice "" acct); echo "alice, account: $r"
check "alice (Enclave Users) is allowed on this machine" '[[ $r == *Success* ]]'
r=$(pam carol "" acct); echo "carol, account: $r"
check "carol (no Enclave group) is refused" '[[ $r == *"Permission denied"* ]]'

step "sudo for directory admins"
sudo -l -U bob | tail -2; sudo -l -U alice | tail -1
check "bob (Enclave Admins) gets sudo" 'sudo -l -U bob | grep -q "(ALL : ALL) ALL"'
check "alice does not" '! sudo -l -U alice | grep -q "(ALL"'

step "Policy check sees directory sign-in"
enclave-policy check >/dev/null 2>&1; jq -c . /run/enclave/policy-check.json
enclave-sso status

if [[ $fail != 0 ]]; then
  step "Diagnostics: sssd"
  systemctl status sssd --no-pager -n 0 | head -n 6
  journalctl -u sssd --no-pager | grep -E "\(0x00[1-4]0\)|exited|signal|dumped|Failed" | grep -v "^.*monitor_cleanup" | tail -n 30 | cut -c1-300
  for l in krb5_child sssd_pam sssd_corp.example.test; do echo "-- $l.log"; grep -E "\(0x00[1-4]0\)" /var/log/sssd/$l.log 2>/dev/null | tail -n 10 | cut -c1-300; done
  coredumpctl list --no-pager 2>/dev/null | tail -n 3
fi

echo; [[ $fail == 0 ]] && echo "RESULT: PASS" || echo "RESULT: FAIL"
