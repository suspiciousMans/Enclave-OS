// Package policy implements policy packs: named sets of lockdown rules a
// client picks in client.json ("policy_pack"). `enclave-policy apply` turns a
// pack into config files when the client image is built; `enclave-policy
// check` verifies the running box still meets it and reports to the fleet.
package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

type Pack struct {
	Name        string `json:"name"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Disclaimer  string `json:"disclaimer,omitempty"`

	Gateway struct {
		CloudAllowedFor  []string `json:"cloud_allowed_for"` // data classes that may use provider models; [] = none
		DefaultDataClass string   `json:"default_data_class"`
		RequireSignIn    string   `json:"require_sign_in,omitempty"` // none | remote | all (when SSO is configured)
	} `json:"gateway"`
	Device struct {
		USBStorage        string `json:"usb_storage"` // allow | block
		SSH               string `json:"ssh"`         // on | keys-only | off
		ScreenLockMinutes int    `json:"screen_lock_minutes,omitempty"`
		IdleLogoutMinutes int    `json:"idle_logout_minutes,omitempty"` // console/SSH shells
		OfflineLockDays   int    `json:"offline_lock_days,omitempty"`
	} `json:"device"`
	Agents struct {
		Isolation string `json:"isolation,omitempty"` // "gvisor" = every agent must use gVisor
	} `json:"agents"`
	Require struct {
		TPM            bool `json:"tpm"`
		SecureBoot     bool `json:"secure_boot"`
		DiskEncryption bool `json:"disk_encryption"`
		Backup         bool `json:"backup"`          // encrypted backup within the last 48 h
		SignIn         bool `json:"directory_login"` // staff sign in with AD/Google, not local accounts
		Fleet          bool `json:"fleet"`           // audit shipped to a control plane
	} `json:"require"`
}

const (
	PackDir   = "/usr/share/enclave/policy-packs"
	Effective = "/etc/enclave/policy.json"
)

func (p *Pack) Validate() error {
	if p.Name == "" {
		return fmt.Errorf("pack has no name")
	}
	if p.Gateway.CloudAllowedFor == nil {
		p.Gateway.CloudAllowedFor = []string{}
	}
	for _, c := range p.Gateway.CloudAllowedFor {
		if !slices.Contains([]string{"public", "internal", "local-only"}, c) {
			return fmt.Errorf("%s: unknown data class %q", p.Name, c)
		}
	}
	if p.Gateway.DefaultDataClass == "" {
		p.Gateway.DefaultDataClass = "local-only"
	}
	check := func(field, v string, ok ...string) error {
		if v != "" && !slices.Contains(ok, v) {
			return fmt.Errorf("%s: %s must be one of %v", p.Name, field, ok)
		}
		return nil
	}
	for _, e := range []error{
		check("device.usb_storage", p.Device.USBStorage, "allow", "block"),
		check("device.ssh", p.Device.SSH, "on", "keys-only", "off"),
		check("gateway.require_sign_in", p.Gateway.RequireSignIn, "none", "remote", "all"),
		check("agents.isolation", p.Agents.Isolation, "gvisor", "container"),
	} {
		if e != nil {
			return e
		}
	}
	return nil
}

// Load reads a pack by name from dir.
func Load(dir, name string) (*Pack, error) {
	if name == "" {
		name = "baseline"
	}
	if filepath.Base(name) != name {
		return nil, fmt.Errorf("bad pack name %q", name)
	}
	return LoadFile(filepath.Join(dir, name+".json"))
}

func LoadFile(path string) (*Pack, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Pack
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &p, p.Validate()
}

// Current is the pack the running box was built with (nil if none).
func Current(root string) *Pack {
	p, err := LoadFile(filepath.Join(root, Effective))
	if err != nil {
		return nil
	}
	return p
}
