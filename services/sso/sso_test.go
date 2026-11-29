package sso

import (
	"strings"
	"testing"
)

func TestRenderAD(t *testing.T) {
	l := &Login{Provider: "ad", Domain: "Corp.Acme.com", AllowedGroups: []string{"Enclave Users"}, AdminGroups: []string{"Enclave Admins"}}
	f, err := l.Render()
	if err != nil {
		t.Fatal(err)
	}
	s := f["/etc/sssd/sssd.conf"]
	for _, want := range []string{"[domain/corp.acme.com]", "id_provider = ad", "krb5_realm = CORP.ACME.COM", "simple_allow_groups = Enclave Admins, Enclave Users", "fallback_homedir = /var/home/%u"} {
		if !strings.Contains(s, want) {
			t.Errorf("sssd.conf missing %q:\n%s", want, s)
		}
	}
	if !strings.Contains(f["/etc/samba/smb.conf"], "workgroup = CORP") || !strings.Contains(f["/etc/samba/smb.conf"], "realm = CORP.ACME.COM") {
		t.Error("smb.conf")
	}
	if !strings.Contains(f["/etc/sudoers.d/50-enclave-sso"], `%Enclave\ Admins ALL=(ALL:ALL) ALL`) {
		t.Error("sudoers")
	}
	if !strings.Contains(f["/etc/pam.d/system-auth"], "pam_sss.so") || !strings.Contains(f["/etc/nsswitch.conf"], "passwd: files systemd sss") {
		t.Error("pam/nss")
	}
}

func TestRenderGoogle(t *testing.T) {
	l := &Login{Provider: "google-ldap", Domain: "acme.com", CertFile: "/etc/enclave/google.crt", KeyFile: "/etc/enclave/google.key"}
	f, err := l.Render()
	if err != nil {
		t.Fatal(err)
	}
	if s := f["/etc/sssd/sssd.conf"]; !strings.Contains(s, "ldaps://ldap.google.com:636") || !strings.Contains(s, "ldap_search_base = dc=acme,dc=com") || !strings.Contains(s, "access_provider = permit") {
		t.Fatal(s)
	}
	if _, err := (&Login{Provider: "google-ldap", Domain: "acme.com"}).Render(); err == nil {
		t.Fatal("missing cert accepted")
	}
	if _, err := (&Login{Provider: "ad", Domain: "acme"}).Render(); err == nil {
		t.Fatal("short AD domain accepted")
	}
	if _, err := (&Login{Provider: "ad", Domain: "a.com", AdminGroups: []string{"x\nALL ALL"}}).Render(); err == nil {
		t.Fatal("newline in group accepted")
	}
}
