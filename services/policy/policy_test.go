package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const packs = "../../base/rootfs/usr/share/enclave/policy-packs"

func TestPacksLoad(t *testing.T) {
	m, _ := filepath.Glob(filepath.Join(packs, "*.json"))
	if len(m) < 3 {
		t.Fatalf("packs: %v", m)
	}
	for _, f := range m {
		p, err := LoadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if p.Name+".json" != filepath.Base(f) {
			t.Errorf("%s: name %q doesn't match file", f, p.Name)
		}
	}
	if _, err := Load(packs, "../etc/passwd"); err == nil {
		t.Fatal("path in pack name accepted")
	}
}

func put(t *testing.T, root, p, s string) {
	os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
	os.WriteFile(filepath.Join(root, p), []byte(s), 0o644)
}

func TestApplyAndCheckHIPAA(t *testing.T) {
	root := t.TempDir()
	put(t, root, "etc/enclave/gateway.json", `{"listen":"0.0.0.0:8088","cloud_allowed_for":["public","internal"],"backends":{}}`)
	put(t, root, "etc/enclave/fleet.json", `{"mode":"hosted","offline_lock_days":0}`)
	put(t, root, "etc/enclave/agents/a.json", `{"name":"intake","isolation":"container"}`)
	put(t, root, "usr/bin/gnome-shell", "")
	p, err := Load(packs, "hipaa-lockdown")
	if err != nil {
		t.Fatal(err)
	}
	sso := json.RawMessage(`{"login":{"provider":"ad","domain":"corp.clinic.org"},"web":{"provider":"entra","tenant":"clinic.org","client_id":"abc"}}`)
	a, err := Apply(p, Client{Client: "clinic", PolicyPack: "hipaa-lockdown", SSO: sso}, root)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Files) < 8 {
		t.Fatalf("files: %v", a.Files)
	}
	var gw map[string]any
	b, _ := os.ReadFile(filepath.Join(root, "etc/enclave/gateway.json"))
	json.Unmarshal(b, &gw)
	if l := gw["cloud_allowed_for"].([]any); len(l) != 0 || gw["listen"] != "0.0.0.0:8088" {
		t.Fatalf("gateway not patched: %s", b)
	}
	if auth := gw["auth"].(map[string]any); auth["require"] != "all" || auth["oidc"].(map[string]any)["provider"] != "entra" {
		t.Fatalf("gateway auth: %s", b)
	}
	b, _ = os.ReadFile(filepath.Join(root, "etc/enclave/fleet.json"))
	if !strings.Contains(string(b), `"offline_lock_days": 30`) {
		t.Fatalf("fleet: %s", b)
	}

	now := time.Now()
	lsblk := ""
	pr := Probe{Root: root, Now: func() time.Time { return now }, Run: func(n string, args ...string) ([]byte, error) { return []byte(lsblk), nil }}
	byID := func() map[string]Result {
		m := map[string]Result{}
		for _, r := range Check(p, pr) {
			m[r.ID] = r
		}
		return m
	}
	r := byID()
	for _, id := range []string{"cloud-rules", "usb-storage", "ssh", "idle-logout", "screen-lock", "directory-login"} {
		if !r[id].OK {
			t.Errorf("%s should pass after apply: %+v", id, r[id])
		}
	}
	for _, id := range []string{"tpm", "secure-boot", "disk-encryption", "backup", "fleet", "agent-sandbox"} {
		if r[id].OK {
			t.Errorf("%s should fail on a bare tree", id)
		}
	}
	// Make the machine compliant.
	put(t, root, "dev/tpmrm0", "")
	put(t, root, secureBootVar, "\x06\x00\x00\x00\x01")
	lsblk = `{"blockdevices":[{"name":"vda","type":"disk","mountpoints":[null],"children":[{"name":"vda1","type":"part","mountpoints":["/boot"]},{"name":"vda2","type":"part","mountpoints":[null],"children":[{"name":"root","type":"crypt","mountpoints":["/sysroot","/var","/etc"]}]}]}]}`
	put(t, root, "var/lib/enclave/backup/last", "x")
	put(t, root, "var/lib/enclave-fleet/device.json", "{}")
	put(t, root, "etc/enclave/agents/a.json", `{"name":"intake","isolation":"gvisor"}`)
	if s := Summarize(p.Name, Check(p, pr)); s.Passed != s.Total {
		t.Fatalf("compliant machine fails: %+v", s)
	}
	// Someone loosens the gateway by hand: caught.
	put(t, root, "etc/enclave/gateway.json", `{"cloud_allowed_for":["internal"]}`)
	if r := byID(); r["cloud-rules"].OK || r["cloud-rules"].Detail != "internal" {
		t.Fatalf("loosened gateway not caught: %+v", r["cloud-rules"])
	}
	now = now.Add(72 * time.Hour)
	if r := byID(); r["backup"].OK {
		t.Fatal("stale backup passes")
	}
}
