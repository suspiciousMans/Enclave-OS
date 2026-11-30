#!/usr/bin/env bash
# Provision the test domain on first start, add the test users, run samba.
#   ADMIN_PASS   Administrator password (default: Adm1n-Test-Only!)
#   USER_PASS    password for alice, bob and carol (default: Us3r-Test-Only!)
set -euo pipefail
realm=CORP.EXAMPLE.TEST; domain=CORP
admin=${ADMIN_PASS:-Adm1n-Test-Only!}; pass=${USER_PASS:-Us3r-Test-Only!}
if [[ ! -f /var/lib/samba/private/sam.ldb ]]; then
  rm -f /etc/samba/smb.conf
  # No DNS server: clients are pointed at this DC by name (/etc/hosts) and by
  # the ad_server / kdc settings, the way a site without AD-integrated DNS works.
  samba-tool domain provision --realm="$realm" --domain="$domain" --server-role=dc \
    --dns-backend=NONE --adminpass="$admin" --use-rfc2307 --option="dns update command = /bin/true" --option="bind interfaces only = no" >/dev/null
  printf '[libdefaults]\n  default_realm = %s\n  dns_lookup_kdc = false\n[realms]\n  %s = {\n    kdc = 127.0.0.1\n  }\n' "$realm" "$realm" > /etc/krb5.conf
  samba-tool domain passwordsettings set --complexity=off --min-pwd-age=0 --max-pwd-age=0 >/dev/null
  for g in "Enclave Users" "Enclave Admins"; do samba-tool group add "$g" >/dev/null; done
  for u in alice bob carol; do samba-tool user create "$u" "$pass" --given-name="${u^}" >/dev/null; done
  samba-tool group addmembers "Enclave Users" alice,bob >/dev/null    # carol is in neither: must be refused
  samba-tool group addmembers "Enclave Admins" bob >/dev/null
  echo "provisioned $realm"
fi
echo "samba AD DC up: $realm"
exec samba -F --debug-stdout -d 1
