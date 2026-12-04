package setup

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

type step struct {
	ID, Title string
	Show      func() bool
	Save      func(r *http.Request) error
}

var (
	hostRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	userRe   = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	domRe    = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)+$`)
	reserved = []string{"root", "admin", "enclave", "bin", "daemon", "nobody", "containers", "sshd", "systemd-network"}
)

func always() bool { return true }

func field(r *http.Request, k string) string { return strings.TrimSpace(r.FormValue(k)) }

func strongPassword(p string) error {
	if len(p) < 12 {
		return errors.New("use at least 12 characters")
	}
	var lo, up, dig bool
	for _, c := range p {
		lo = lo || unicode.IsLower(c)
		up = up || unicode.IsUpper(c)
		dig = dig || unicode.IsDigit(c) || unicode.IsPunct(c) || unicode.IsSymbol(c)
	}
	if !(lo && up && dig) || strings.ContainsAny(p, ":\n") {
		return errors.New("mix upper and lower case letters with a number or symbol (no colons)")
	}
	return nil
}

func (s *Server) buildSteps() []step {
	a := &s.ans
	return []step{
		{ID: "welcome", Title: "Welcome", Show: always, Save: func(*http.Request) error { return nil }},
		{ID: "name", Title: "Name and time", Show: always, Save: func(r *http.Request) error {
			h, tz := strings.ToLower(field(r, "hostname")), field(r, "timezone")
			a.Hostname, a.TimeZone = h, tz
			if !hostRe.MatchString(h) {
				return errors.New("Machine name: letters, numbers and dashes only, for example front-desk-ai")
			}
			if !slices.Contains(s.Mach.Zones, tz) {
				return errors.New("Pick a time zone from the list")
			}
			return nil
		}},
		{ID: "admin", Title: "Administrator", Show: always, Save: func(r *http.Request) error {
			a.FullName, a.Username = field(r, "fullname"), strings.ToLower(field(r, "username"))
			p1, p2 := r.FormValue("password"), r.FormValue("password2")
			if !userRe.MatchString(a.Username) || slices.Contains(reserved, a.Username) {
				return errors.New("User name: lowercase letters and numbers, for example jsmith (not root or admin)")
			}
			if strings.ContainsAny(a.FullName, ":\n,") {
				return errors.New("Full name can't contain colons or commas")
			}
			if p1 == "" && a.Password != "" {
				return nil // keep the one entered earlier
			}
			if err := strongPassword(p1); err != nil {
				return errors.New("Password: " + err.Error())
			}
			if p1 != p2 {
				return errors.New("The two passwords don't match")
			}
			a.Password = p1
			return nil
		}},
		{ID: "signin", Title: "Staff sign-in", Show: always, Save: func(r *http.Request) error {
			a.SignIn = field(r, "signin")
			switch a.SignIn {
			case "local":
				if s.mustDirLogin() {
					return errors.New("This machine's policy needs staff to sign in with the company directory")
				}
			case "ad":
				a.ADDomain, a.ADUser, a.ADGroup, a.ADAdminGroup = strings.ToLower(field(r, "ad_domain")), field(r, "ad_user"), field(r, "ad_group"), field(r, "ad_admin_group")
				if p := r.FormValue("ad_pass"); p != "" {
					a.ADPass = p
				}
				if !domRe.MatchString(a.ADDomain) || a.ADUser == "" || a.ADPass == "" {
					return errors.New("Active Directory needs the domain (like corp.example.com), and a user and password allowed to join computers")
				}
				if strings.ContainsAny(a.ADGroup+a.ADAdminGroup, ",\n\"") {
					return errors.New("Group names can't contain commas or quotes")
				}
			case "google-ldap":
				a.GoogleDomain = strings.ToLower(field(r, "g_domain"))
				if c := field(r, "g_cert"); c != "" {
					a.GoogleCert = c
				}
				if k := field(r, "g_key"); k != "" {
					a.GoogleKey = k
				}
				if !domRe.MatchString(a.GoogleDomain) || !strings.Contains(a.GoogleCert, "BEGIN CERTIFICATE") || !strings.Contains(a.GoogleKey, "PRIVATE KEY") {
					return errors.New("Google Workspace needs your domain and the Secure LDAP certificate and key from the Admin console")
				}
			default:
				return errors.New("Choose how staff sign in")
			}
			return nil
		}},
		{ID: "fleet", Title: "Connect", Show: func() bool { return s.Mach.FleetMode != "airgapped" }, Save: func(r *http.Request) error {
			a.EnrollCode = field(r, "enroll")
			if a.EnrollCode == "" && s.mustFleet() {
				return errors.New("This machine's policy needs it connected. Ask your fleet administrator for the code")
			}
			if a.EnrollCode != "" && !regexp.MustCompile(`^[0-9a-f]{48}$`).MatchString(a.EnrollCode) {
				return errors.New("That code doesn't look right: it is 48 letters and numbers")
			}
			return nil
		}},
		{ID: "cloud", Title: "Cloud AI keys", Show: s.cloudOK, Save: func(r *http.Request) error {
			if k := field(r, "anthropic"); k != "" {
				a.AnthropicKey = k
			}
			if k := field(r, "openai"); k != "" {
				a.OpenAIKey = k
			}
			if strings.ContainsAny(a.AnthropicKey+a.OpenAIKey, " \n") {
				return errors.New("Keys can't contain spaces")
			}
			return nil
		}},
		{ID: "backup", Title: "Backups and recovery", Show: always, Save: func(r *http.Request) error {
			a.BackupDest, a.BackupDir = field(r, "dest"), field(r, "dir")
			a.CodeConfirmed = r.FormValue("confirmed") == "yes"
			switch a.BackupDest {
			case "off":
				if s.mustBackup() {
					return errors.New("This machine's policy needs backups")
				}
				if s.Mach.Disk.Encrypted && !a.CodeConfirmed {
					return errors.New("Write down the disk recovery key and tick the box")
				}
				return nil
			case "fleet":
				if a.EnrollCode == "" {
					return errors.New("Backing up to your fleet server needs the machine connected (previous step)")
				}
			case "dir":
				if !strings.HasPrefix(a.BackupDir, "/") || strings.Contains(a.BackupDir, "..") {
					return errors.New("Folder must be a full path, like /run/media/backup")
				}
			default:
				return errors.New("Choose where backups go")
			}
			if !a.CodeConfirmed {
				if s.Mach.Disk.Encrypted {
					return errors.New("Write down both codes and tick the box")
				}
				return errors.New("Write down the recovery code and tick the box")
			}
			return nil
		}},
		{ID: "model", Title: "AI model", Show: always, Save: func(r *http.Request) error {
			a.PullModel = r.FormValue("pull") == "yes"
			return nil
		}},
		{ID: "review", Title: "Finish", Show: always, Save: func(*http.Request) error { return nil }},
	}
}

func (s *Server) visible() []step {
	var out []step
	for _, st := range s.steps {
		if st.Show() {
			out = append(out, st)
		}
	}
	return out
}

func (s *Server) stepIndex(id string) (int, []step) {
	v := s.visible()
	for i, st := range v {
		if st.ID == id {
			return i, v
		}
	}
	return 0, v
}

func mask(k string) string {
	if len(k) < 10 {
		return strings.Repeat("•", len(k))
	}
	return k[:6] + "…" + k[len(k)-4:]
}

func (s *Server) summary() [][2]string {
	a := s.ans
	out := [][2]string{{"Machine name", a.Hostname}, {"Time zone", a.TimeZone}, {"Administrator", fmt.Sprintf("%s (%s)", a.FullName, a.Username)}}
	switch a.SignIn {
	case "ad":
		out = append(out, [2]string{"Staff sign-in", "Active Directory " + a.ADDomain})
	case "google-ldap":
		out = append(out, [2]string{"Staff sign-in", "Google Workspace " + a.GoogleDomain})
	default:
		out = append(out, [2]string{"Staff sign-in", "Accounts on this machine"})
	}
	if s.Mach.FleetMode != "airgapped" {
		out = append(out, [2]string{"Connected to your fleet", map[bool]string{true: "yes", false: "no"}[a.EnrollCode != ""]})
	}
	if s.cloudOK() {
		k := []string{}
		if a.AnthropicKey != "" {
			k = append(k, "Anthropic "+mask(a.AnthropicKey))
		}
		if a.OpenAIKey != "" {
			k = append(k, "OpenAI "+mask(a.OpenAIKey))
		}
		if len(k) == 0 {
			k = []string{"none (local model only)"}
		}
		out = append(out, [2]string{"Cloud keys", strings.Join(k, ", ")})
	}
	b := map[string]string{"off": "off", "fleet": "nightly, to your fleet server (encrypted)", "dir": "nightly, to " + a.BackupDir + " (encrypted)"}[a.BackupDest]
	out = append(out, [2]string{"Backups", b})
	out = append(out, [2]string{"Disk", map[bool]string{true: "encrypted, opens with this machine's security chip; recovery key written down", false: "not encrypted"}[s.Mach.Disk.Encrypted]})
	m := "use what is on the machine"
	if a.PullModel && s.Mach.Hardware["ENCLAVE_MODEL_MISSING"] == "true" {
		m = "download " + s.Mach.Hardware["ENCLAVE_MODEL_RECOMMENDED"]
	}
	out = append(out, [2]string{"AI model", m})
	return out
}
