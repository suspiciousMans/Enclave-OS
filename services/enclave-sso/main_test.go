package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func build(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "enclave-sso")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

// apply under a fake root writes the config with the right modes, and keeps a
// copy of a file it replaces that was not ours.
func TestApplyWritesFilesWithModes(t *testing.T) {
	bin := build(t)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sso.json")
	os.WriteFile(cfg, []byte(`{"login":{"provider":"ad","domain":"corp.acme.com","admin_groups":["Enclave Admins"]}}`), 0o600)
	root := filepath.Join(dir, "root")
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/nsswitch.conf"), []byte("passwd: files\n"), 0o644)

	out, err := exec.Command(bin, "-config", cfg, "-root", root, "apply").CombinedOutput()
	if err != nil {
		t.Fatalf("apply: %v\n%s", err, out)
	}
	for p, mode := range map[string]os.FileMode{"etc/sssd/sssd.conf": 0o600, "etc/sudoers.d/50-enclave-sso": 0o440, "etc/samba/smb.conf": 0o644} {
		fi, err := os.Stat(filepath.Join(root, p))
		if err != nil {
			t.Fatalf("%s not written: %v", p, err)
		}
		if fi.Mode().Perm() != mode {
			t.Errorf("%s mode %v, want %v", p, fi.Mode().Perm(), mode)
		}
	}
	if b, err := os.ReadFile(filepath.Join(root, "etc/nsswitch.conf.before-enclave-sso")); err != nil || string(b) != "passwd: files\n" {
		t.Errorf("original nsswitch.conf not kept: %v %q", err, b)
	}
	// Second run: our own file is not backed up again.
	os.Remove(filepath.Join(root, "etc/nsswitch.conf.before-enclave-sso"))
	if out, err := exec.Command(bin, "-config", cfg, "-root", root, "apply").CombinedOutput(); err != nil {
		t.Fatalf("second apply: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/nsswitch.conf.before-enclave-sso")); err == nil {
		t.Error("re-apply backed up its own file")
	}
}

func TestLocalOnlyAndBadConfig(t *testing.T) {
	bin := build(t)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sso.json")
	os.WriteFile(cfg, []byte(`{}`), 0o600)
	root := filepath.Join(dir, "root")
	out, err := exec.Command(bin, "-config", cfg, "-root", root, "apply").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "local accounts only") {
		t.Fatalf("empty config: %v %s", err, out)
	}
	if _, err := os.Stat(root); err == nil {
		t.Error("empty config wrote files")
	}
	os.WriteFile(cfg, []byte(`{"login":{"provider":"ad","domain":"acme"}}`), 0o600)
	if err := exec.Command(bin, "-config", cfg, "-root", root, "apply").Run(); err == nil {
		t.Error("invalid AD domain accepted")
	}
	if err := exec.Command(bin, "-config", filepath.Join(dir, "missing.json"), "apply").Run(); err == nil {
		t.Error("missing config accepted")
	}
	// join-ad refuses a non-AD config before touching anything.
	os.WriteFile(cfg, []byte(`{"login":{"provider":"google-ldap","domain":"acme.com","cert_file":"a","key_file":"b"}}`), 0o600)
	if err := exec.Command(bin, "-config", cfg, "-root", root, "join-ad", "admin").Run(); err == nil {
		t.Error("join-ad on a non-AD config succeeded")
	}
}
