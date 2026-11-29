package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Client is the part of client.json apply reads.
type Client struct {
	Client     string          `json:"client"`
	PolicyPack string          `json:"policy_pack"`
	SSO        json.RawMessage `json:"sso"`
	Desktop    string          `json:"desktop"`
}

// Result of apply: files written and services to switch.
type Applied struct {
	Files   []string
	Disable []string
}

func writeFile(root, p, body string, mode os.FileMode, a *Applied) error {
	dst := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(dst, []byte(body), mode); err != nil {
		return err
	}
	a.Files = append(a.Files, p)
	return nil
}

func patchJSON(root, p string, f func(map[string]any)) error {
	dst := filepath.Join(root, p)
	b, err := os.ReadFile(dst)
	if err != nil {
		return err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	f(m)
	out, _ := json.MarshalIndent(m, "", "  ")
	return os.WriteFile(dst, append(out, '\n'), 0o644)
}

// Apply writes the pack's settings under root. It runs at image build time.
func Apply(p *Pack, c Client, root string) (*Applied, error) {
	a := &Applied{}
	b, _ := json.MarshalIndent(p, "", "  ")
	if err := writeFile(root, Effective, string(b)+"\n", 0o644, a); err != nil {
		return a, err
	}

	// Single sign-on config travels from client.json to /etc/enclave/sso.json.
	var sso struct {
		Web json.RawMessage `json:"web"`
	}
	hasSSO := len(c.SSO) > 0 && string(c.SSO) != "null"
	if hasSSO {
		json.Unmarshal(c.SSO, &sso)
		if err := writeFile(root, "/etc/enclave/sso.json", string(c.SSO)+"\n", 0o644, a); err != nil {
			return a, err
		}
	}

	// Gateway: what may leave the box, and whether people must sign in.
	if err := patchJSON(root, "/etc/enclave/gateway.json", func(m map[string]any) {
		m["cloud_allowed_for"] = p.Gateway.CloudAllowedFor
		m["default_data_class"] = p.Gateway.DefaultDataClass
		if len(sso.Web) > 0 && string(sso.Web) != "null" {
			req := p.Gateway.RequireSignIn
			if req == "" {
				req = "remote"
			}
			m["auth"] = map[string]any{"oidc": json.RawMessage(sso.Web), "require": req}
		}
	}); err != nil && !os.IsNotExist(err) {
		return a, err
	}
	a.Files = append(a.Files, "/etc/enclave/gateway.json")

	if p.Device.OfflineLockDays > 0 {
		if err := patchJSON(root, "/etc/enclave/fleet.json", func(m map[string]any) {
			if d, _ := m["offline_lock_days"].(float64); d == 0 || int(d) > p.Device.OfflineLockDays {
				m["offline_lock_days"] = p.Device.OfflineLockDays
			}
		}); err == nil {
			a.Files = append(a.Files, "/etc/enclave/fleet.json")
		}
	}

	if p.Device.USBStorage == "block" {
		writeFile(root, "/etc/modprobe.d/50-enclave-usb-storage.conf",
			"# Policy pack "+p.Name+": no USB drives.\ninstall usb-storage /bin/false\ninstall uas /bin/false\nblacklist usb-storage\nblacklist uas\n", 0o644, a)
	}
	switch p.Device.SSH {
	case "keys-only":
		writeFile(root, "/etc/ssh/sshd_config.d/50-enclave.conf",
			"# Policy pack "+p.Name+"\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\nMaxAuthTries 3\n", 0o644, a)
	case "off":
		a.Disable = append(a.Disable, "sshd.service")
	}
	if m := p.Device.IdleLogoutMinutes; m > 0 {
		writeFile(root, "/etc/profile.d/50-enclave-idle.sh", fmt.Sprintf("# Policy pack %s: log idle shells out.\nTMOUT=%d\nreadonly TMOUT\nexport TMOUT\n", p.Name, m*60), 0o644, a)
	}
	if m := p.Device.ScreenLockMinutes; m > 0 {
		writeFile(root, "/etc/dconf/profile/user", "user-db:user\nsystem-db:local\n", 0o644, a)
		writeFile(root, "/etc/dconf/db/local.d/50-enclave-lock", fmt.Sprintf("# Policy pack %s\n[org/gnome/desktop/session]\nidle-delay=uint32 %d\n\n[org/gnome/desktop/screensaver]\nlock-enabled=true\nlock-delay=uint32 0\n", p.Name, m*60), 0o644, a)
		writeFile(root, "/etc/dconf/db/local.d/locks/50-enclave-lock", "/org/gnome/desktop/session/idle-delay\n/org/gnome/desktop/screensaver/lock-enabled\n/org/gnome/desktop/screensaver/lock-delay\n", 0o644, a)
	}
	return a, nil
}

// ReadClient reads client.json.
func ReadClient(path string) (Client, error) {
	var c Client
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	err = json.Unmarshal(b, &c)
	c.PolicyPack = strings.TrimSpace(c.PolicyPack)
	return c, err
}
