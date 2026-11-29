package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type Result struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// Probe reads the running system; tests point Root at a fake tree.
type Probe struct {
	Root string
	Run  func(name string, args ...string) ([]byte, error)
	Now  func() time.Time
}

func (pr Probe) path(p string) string { return filepath.Join(pr.Root, p) }

func (pr Probe) exists(p string) bool { _, err := os.Stat(pr.path(p)); return err == nil }

const secureBootVar = "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"

// Check runs every check that applies to the pack.
func Check(p *Pack, pr Probe) []Result {
	var out []Result
	add := func(id, title string, ok bool, detail string) {
		out = append(out, Result{id, title, ok, detail})
	}
	gw := map[string]any{}
	if b, err := os.ReadFile(pr.path("etc/enclave/gateway.json")); err == nil {
		json.Unmarshal(b, &gw)
	}
	var allowed []string
	if l, ok := gw["cloud_allowed_for"].([]any); ok {
		for _, x := range l {
			allowed = append(allowed, fmt.Sprint(x))
		}
	}
	extra := []string{}
	for _, c := range allowed {
		if !slices.Contains(p.Gateway.CloudAllowedFor, c) {
			extra = append(extra, c)
		}
	}
	add("cloud-rules", "Only allowed data may use cloud models", len(extra) == 0, strings.Join(extra, ", "))

	if p.Require.TPM {
		add("tpm", "TPM present (keys sealed to this machine)", pr.exists("dev/tpmrm0") || pr.exists("sys/class/tpm/tpm0"), "")
	}
	if p.Require.SecureBoot {
		b, err := os.ReadFile(pr.path(secureBootVar))
		add("secure-boot", "Secure Boot on", err == nil && len(b) > 0 && b[len(b)-1] == 1, "")
	}
	if p.Require.DiskEncryption {
		ok := false
		if b, err := pr.Run("lsblk", "-J", "-o", "NAME,TYPE,MOUNTPOINTS"); err == nil {
			ok = systemOnCrypt(b)
		}
		add("disk-encryption", "System disk encrypted", ok, "")
	}
	if p.Device.USBStorage == "block" {
		loaded := pr.exists("sys/module/usb_storage")
		add("usb-storage", "USB drives blocked", pr.exists("etc/modprobe.d/50-enclave-usb-storage.conf") && !loaded, map[bool]string{true: "usb-storage driver is loaded"}[loaded])
	}
	switch p.Device.SSH {
	case "keys-only":
		add("ssh", "SSH: keys only, no passwords", pr.exists("etc/ssh/sshd_config.d/50-enclave.conf"), "")
	case "off":
		b, _ := pr.Run("systemctl", "is-active", "sshd.service")
		add("ssh", "SSH off", strings.TrimSpace(string(b)) != "active", "")
	}
	if p.Device.IdleLogoutMinutes > 0 {
		add("idle-logout", fmt.Sprintf("Idle shells log out after %d min", p.Device.IdleLogoutMinutes), pr.exists("etc/profile.d/50-enclave-idle.sh"), "")
	}
	if p.Device.ScreenLockMinutes > 0 && pr.exists("usr/bin/gnome-shell") {
		add("screen-lock", fmt.Sprintf("Screen locks after %d min", p.Device.ScreenLockMinutes), pr.exists("etc/dconf/db/local.d/locks/50-enclave-lock"), "")
	}
	if p.Agents.Isolation == "gvisor" {
		var bad []string
		m, _ := filepath.Glob(pr.path("etc/enclave/agents/*.json"))
		for _, f := range m {
			var a struct{ Name, Isolation string }
			if b, err := os.ReadFile(f); err == nil && json.Unmarshal(b, &a) == nil && a.Isolation == "container" {
				bad = append(bad, a.Name)
			}
		}
		add("agent-sandbox", "Every agent runs in gVisor", len(bad) == 0, strings.Join(bad, ", "))
	}
	if p.Require.Backup {
		st, err := os.Stat(pr.path("var/lib/enclave/backup/last"))
		ok := err == nil && pr.Now().Sub(st.ModTime()) < 48*time.Hour
		d := "no backup yet"
		if err == nil {
			d = "last " + st.ModTime().UTC().Format("2006-01-02 15:04")
		}
		add("backup", "Encrypted backup in the last 48 h", ok, map[bool]string{false: d}[ok])
	}
	if p.Require.SignIn {
		var s struct {
			Login *struct{ Provider string } `json:"login"`
		}
		b, err := os.ReadFile(pr.path("etc/enclave/sso.json"))
		ok := err == nil && json.Unmarshal(b, &s) == nil && s.Login != nil && s.Login.Provider != "" && s.Login.Provider != "local"
		add("directory-login", "Staff sign in with the company directory", ok, "")
	}
	if p.Require.Fleet {
		var f struct{ Mode string }
		b, err := os.ReadFile(pr.path("etc/enclave/fleet.json"))
		ok := err == nil && json.Unmarshal(b, &f) == nil && f.Mode != "airgapped" && pr.exists("var/lib/enclave-fleet/device.json")
		add("fleet", "Enrolled; audit log copied off the box", ok, "")
	}
	return out
}

// Summary is what the fleet agent reports.
type Summary struct {
	Pack   string   `json:"pack"`
	Passed int      `json:"passed"`
	Total  int      `json:"total"`
	Failed []string `json:"failed,omitempty"`
}

func Summarize(pack string, rs []Result) Summary {
	s := Summary{Pack: pack, Total: len(rs)}
	for _, r := range rs {
		if r.OK {
			s.Passed++
		} else {
			s.Failed = append(s.Failed, r.ID)
		}
	}
	return s
}

// systemOnCrypt reports whether the system filesystem (/sysroot, / or /var)
// sits on a dm-crypt device, from `lsblk -J -o NAME,TYPE,MOUNTPOINTS`.
func systemOnCrypt(lsblkJSON []byte) bool {
	type dev struct {
		Type        string    `json:"type"`
		Mountpoints []*string `json:"mountpoints"`
		Children    []dev     `json:"children"`
	}
	var out struct {
		Blockdevices []dev `json:"blockdevices"`
	}
	if json.Unmarshal(lsblkJSON, &out) != nil {
		return false
	}
	var walk func([]dev) bool
	walk = func(ds []dev) bool {
		for _, d := range ds {
			if d.Type == "crypt" {
				for _, m := range d.Mountpoints {
					if m != nil && slices.Contains([]string{"/sysroot", "/", "/var"}, *m) {
						return true
					}
				}
			}
			if walk(d.Children) {
				return true
			}
		}
		return false
	}
	return walk(out.Blockdevices)
}
