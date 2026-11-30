// Package sso sets up staff sign-in on an Enclave box from
// /etc/enclave/sso.json: computer login against Active Directory (sssd +
// Samba's net ads join) or Google Workspace (Secure LDAP via sssd), and single sign-on for
// the web pieces (gateway, fleet dashboard) via OIDC.
package sso

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/suspiciousMans/enclave-os/services/oidc"
)

type Config struct {
	Login *Login       `json:"login,omitempty"`
	Web   *oidc.Config `json:"web,omitempty"`
}

// Login is computer sign-in (console, desktop, Cockpit, SSH).
type Login struct {
	Provider  string `json:"provider"` // "ad" | "google-ldap" | "local"
	Domain    string `json:"domain"`   // AD: corp.acme.com; Google: acme.com
	OU        string `json:"ou,omitempty"`
	Workgroup string `json:"workgroup,omitempty"` // AD NetBIOS name if it isn't the first part of the domain
	// AD: domain controllers by name, for sites whose DNS doesn't serve the
	// domain's SRV records. Empty = find them in DNS (the usual case).
	Servers       []string `json:"servers,omitempty"`
	AllowedGroups []string `json:"allowed_groups,omitempty"` // who may sign in; empty = everyone in the domain
	AdminGroups   []string `json:"admin_groups,omitempty"`   // get sudo
	// Google Secure LDAP: the client certificate from the Admin console.
	CertFile string `json:"cert_file,omitempty"`
	KeyFile  string `json:"key_file,omitempty"`
}

func (l *Login) Validate() error {
	switch l.Provider {
	case "local", "":
		return nil
	case "ad":
		if !strings.Contains(l.Domain, ".") {
			return errors.New("ad: domain must be the full DNS name, e.g. corp.acme.com")
		}
	case "google-ldap":
		if l.Domain == "" || l.CertFile == "" || l.KeyFile == "" {
			return errors.New("google-ldap: domain, cert_file and key_file are required")
		}
	default:
		return fmt.Errorf("login provider %q: ad | google-ldap | local", l.Provider)
	}
	for _, sv := range l.Servers {
		if sv == "" || strings.ContainsAny(sv, " \t\n,{}=\"") {
			return fmt.Errorf("bad server name %q", sv)
		}
	}
	for _, g := range append(l.AllowedGroups, l.AdminGroups...) {
		if strings.ContainsAny(g, "\n,\"") {
			return fmt.Errorf("bad group name %q", g)
		}
	}
	return nil
}

func dn(domain string) string {
	var p []string
	for _, x := range strings.Split(domain, ".") {
		p = append(p, "dc="+x)
	}
	return strings.Join(p, ",")
}

// Render returns the files to write (path -> content, mode 0600 for sssd.conf).
func (l *Login) Render() (map[string]string, error) {
	if err := l.Validate(); err != nil {
		return nil, err
	}
	if l.Provider == "local" || l.Provider == "" {
		return map[string]string{}, nil
	}
	files := map[string]string{}
	var b strings.Builder
	dom := strings.ToLower(l.Domain)
	fmt.Fprintf(&b, "# Written by enclave-sso from /etc/enclave/sso.json. Don't edit; change sso.json and run enclave-sso apply.\n[sssd]\nservices = nss, pam\ndomains = %s\n\n[domain/%s]\n", dom, dom)
	switch l.Provider {
	case "ad":
		fmt.Fprintf(&b, "id_provider = ad\nauth_provider = ad\nchpass_provider = ad\nad_domain = %s\nkrb5_realm = %s\ncache_credentials = true\nkrb5_store_password_if_offline = true\nldap_id_mapping = true\nuse_fully_qualified_names = false\nkrb5_ccname_template = FILE:/tmp/krb5cc_%%U_XXXXXX\n", dom, strings.ToUpper(dom))
		workgroup := strings.ToUpper(strings.SplitN(dom, ".", 2)[0])
		if l.Workgroup != "" {
			workgroup = strings.ToUpper(l.Workgroup)
		}
		realm := strings.ToUpper(dom)
		smb := fmt.Sprintf("# Written by enclave-sso, for joining the domain (net ads join). sssd does the sign-in.\n[global]\n  workgroup = %s\n  realm = %s\n  security = ads\n  kerberos method = secrets and keytab\n  client signing = yes\n  client use spnego = yes\n", workgroup, realm)
		krb := fmt.Sprintf("[libdefaults]\n  default_realm = %s\n  dns_lookup_realm = false\n  dns_lookup_kdc = %t\n  rdns = false\n  dns_canonicalize_hostname = false\n  udp_preference_limit = 0\n", realm, len(l.Servers) == 0)
		if len(l.Servers) > 0 {
			fmt.Fprintf(&b, "ad_server = %s\ndyndns_update = false\n", strings.Join(l.Servers, ", "))
			smb += "  password server = " + strings.Join(l.Servers, " ") + "\n"
			krb += "\n[realms]\n  " + realm + " = {\n"
			for _, sv := range l.Servers {
				krb += "    kdc = " + sv + "\n"
			}
			krb += "    admin_server = " + l.Servers[0] + "\n  }\n"
		}
		files["/etc/samba/smb.conf"] = smb
		files["/etc/krb5.conf"] = krb
	case "google-ldap":
		fmt.Fprintf(&b, "id_provider = ldap\nauth_provider = ldap\nldap_uri = ldaps://ldap.google.com:636\nldap_search_base = %s\nldap_tls_cert = %s\nldap_tls_key = %s\nldap_tls_reqcert = demand\nldap_user_uuid = entryUUID\nldap_groups_use_matching_rule_in_chain = true\nldap_initgroups_use_matching_rule_in_chain = true\nenumerate = false\ncache_credentials = true\nuse_fully_qualified_names = false\n", dn(dom), l.CertFile, l.KeyFile)
	}
	b.WriteString("fallback_homedir = /var/home/%u\ndefault_shell = /bin/bash\n")
	if groups := append(append([]string{}, l.AllowedGroups...), l.AdminGroups...); len(l.AllowedGroups) > 0 {
		sort.Strings(groups)
		groups = dedupe(groups)
		fmt.Fprintf(&b, "access_provider = simple\nsimple_allow_groups = %s\n", strings.Join(groups, ", "))
	} else {
		b.WriteString("access_provider = permit\n")
	}
	files["/etc/sssd/sssd.conf"] = b.String()
	if len(l.AdminGroups) > 0 {
		var s strings.Builder
		s.WriteString("# Written by enclave-sso: directory admin groups get sudo.\n")
		for _, g := range l.AdminGroups {
			fmt.Fprintf(&s, "%%%s ALL=(ALL:ALL) ALL\n", strings.ReplaceAll(g, " ", "\\ "))
		}
		files["/etc/sudoers.d/50-enclave-sso"] = s.String()
	}
	files["/etc/nsswitch.conf"] = "# Written by enclave-sso\npasswd: files systemd sss\ngroup: files [SUCCESS=merge] systemd sss\nshadow: files sss\nhosts: mymachines resolve [!UNAVAIL=return] files myhostname dns\nnetgroup: files sss\nsudoers: files\n"
	files["/etc/pam.d/system-auth"] = pamSystemAuth
	return files, nil
}

func dedupe(s []string) []string {
	var out []string
	for i, x := range s {
		if i == 0 || x != s[i-1] {
			out = append(out, x)
		}
	}
	return out
}

// Arch's system-auth with sssd added; local accounts keep working first.
const pamSystemAuth = `#%PAM-1.0
# Written by enclave-sso: local accounts first, then the directory (sssd).
auth       required                    pam_faillock.so      preauth
auth       [success=2 default=ignore]  pam_unix.so          try_first_pass nullok
auth       [success=1 default=ignore]  pam_sss.so           use_first_pass
auth       [default=die]               pam_faillock.so      authfail
auth       optional                    pam_permit.so
auth       required                    pam_env.so
auth       required                    pam_faillock.so      authsucc

account    required                    pam_unix.so          broken_shadow
account    [default=bad success=ok user_unknown=ignore] pam_sss.so
account    optional                    pam_permit.so
account    required                    pam_time.so

password   [success=1 default=ignore]  pam_sss.so
password   required                    pam_unix.so          try_first_pass nullok shadow
password   optional                    pam_permit.so

session    required                    pam_limits.so
session    required                    pam_mkhomedir.so     skel=/etc/skel umask=0077
session    required                    pam_unix.so
session    optional                    pam_sss.so
session    optional                    pam_permit.so
`
