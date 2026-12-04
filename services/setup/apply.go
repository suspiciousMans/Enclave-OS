package setup

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func (s *Server) write(p, body string, mode os.FileMode) error {
	dst := s.path(p)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	return os.WriteFile(dst, []byte(body), mode)
}

// Finish applies the answers, step by step. A failed step is reported and
// the rest still run, so one problem (say, the domain join) doesn't leave the
// machine without an admin.
func (s *Server) Finish() []Result {
	a := s.ans
	var out []Result
	do := func(name string, f func() error) {
		err := f()
		r := Result{Step: name, OK: err == nil}
		if err != nil {
			r.Detail = err.Error()
		}
		out = append(out, r)
	}
	run := func(stdin, name string, args ...string) error {
		b, err := s.Run.Run(stdin, name, args...)
		if err != nil {
			return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(b)))
		}
		return nil
	}

	do("Name the machine "+a.Hostname, func() error { return run("", "hostnamectl", "set-hostname", a.Hostname) })
	do("Set the time zone to "+a.TimeZone, func() error { return run("", "timedatectl", "set-timezone", a.TimeZone) })
	do("Create administrator "+a.Username, func() error {
		if err := run("", "useradd", "-m", "-G", "wheel", "-c", a.FullName, a.Username); err != nil {
			return err
		}
		if err := run(a.Username+":"+a.Password+"\n", "chpasswd"); err != nil {
			return err
		}
		return s.write("etc/sudoers.d/10-enclave-admins", "# Written by enclave-setup: local administrators.\n%wheel ALL=(ALL:ALL) ALL\n", 0o440)
	})

	switch a.SignIn {
	case "ad", "google-ldap":
		do("Connect staff sign-in", func() error {
			cfg := map[string]any{}
			if b, err := os.ReadFile(s.path("etc/enclave/sso.json")); err == nil {
				json.Unmarshal(b, &cfg)
			}
			login := map[string]any{"provider": a.SignIn}
			if a.SignIn == "ad" {
				login["domain"] = a.ADDomain
				if a.ADGroup != "" {
					login["allowed_groups"] = []string{a.ADGroup}
				}
				if a.ADAdminGroup != "" {
					login["admin_groups"] = []string{a.ADAdminGroup}
				}
			} else {
				if err := s.write("etc/enclave/google-ldap.crt", a.GoogleCert+"\n", 0o644); err != nil {
					return err
				}
				if err := s.write("etc/enclave/google-ldap.key", a.GoogleKey+"\n", 0o600); err != nil {
					return err
				}
				login["domain"], login["cert_file"], login["key_file"] = a.GoogleDomain, "/etc/enclave/google-ldap.crt", "/etc/enclave/google-ldap.key"
			}
			cfg["login"] = login
			b, _ := json.MarshalIndent(cfg, "", "  ")
			if err := s.write("etc/enclave/sso.json", string(b)+"\n", 0o644); err != nil {
				return err
			}
			if a.SignIn == "ad" {
				return run(a.ADPass+"\n", "enclave-sso", "join-ad", a.ADUser)
			}
			return run("", "enclave-sso", "apply")
		})
	}

	if a.EnrollCode != "" {
		do("Connect to your fleet", func() error {
			if err := s.write("var/lib/enclave-fleet/enroll-token", a.EnrollCode+"\n", 0o600); err != nil {
				return err
			}
			return run("", "systemctl", "restart", "enclave-fleet-agent.service")
		})
	}
	for p, k := range map[string]string{"anthropic": a.AnthropicKey, "openai": a.OpenAIKey} {
		if k != "" {
			do("Store the "+map[string]string{"anthropic": "Anthropic", "openai": "OpenAI"}[p]+" key (sealed to this machine)", func() error { return run(k, "enclave-set-key", p) })
		}
	}
	if s.Mach.Disk.Encrypted {
		do("Add the disk recovery key", func() error { return run(s.disk+"\n", "enclave-disk", "add-recovery-key") })
	}
	if a.BackupDest != "off" {
		do("Turn on encrypted backups", func() error {
			if err := run(s.key.RecoveryCode(), "systemd-creds", "encrypt", "--with-key=auto", "--name=enclave.backup-key", "-", "/etc/credstore.encrypted/enclave.backup-key"); err != nil {
				return err
			}
			dest := "fleet"
			if a.BackupDest == "dir" {
				dest = "dir:" + a.BackupDir
			}
			cfg := map[string]any{}
			if b, err := os.ReadFile(s.path("etc/enclave/backup.json")); err == nil {
				json.Unmarshal(b, &cfg)
			}
			cfg["destination"] = dest
			b, _ := json.MarshalIndent(cfg, "", "  ")
			if err := s.write("etc/enclave/backup.json", string(b)+"\n", 0o644); err != nil {
				return err
			}
			// First backup runs in the background once everything else is set.
			return run("", "systemctl", "start", "--no-block", "enclave-backup.service")
		})
	}
	if a.PullModel && s.Mach.Hardware["ENCLAVE_MODEL_MISSING"] == "true" {
		do("Download "+s.Mach.Hardware["ENCLAVE_MODEL_RECOMMENDED"]+" (in the background)", func() error {
			return run("", "systemd-run", "--unit=enclave-model-pull", "--no-block", "/usr/bin/enclave-models", "pull")
		})
	}
	do("Finish setup", func() error {
		b, _ := json.MarshalIndent(map[string]any{"done": time.Now().UTC(), "admin": a.Username, "hostname": a.Hostname, "sign_in": a.SignIn, "backup": a.BackupDest}, "", "  ")
		os.Remove(s.path("run/issue.d/40-enclave-setup.issue"))
		return s.write("var/lib/enclave/setup.json", string(b)+"\n", 0o644)
	})
	// Forget the secrets.
	s.ans.Password, s.ans.ADPass, s.ans.AnthropicKey, s.ans.OpenAIKey, s.ans.GoogleKey = "", "", "", "", ""
	s.disk = ""
	s.Log = out
	return out
}
