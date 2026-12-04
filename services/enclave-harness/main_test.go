package main

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/suspiciousMans/enclave-os/services/harness"
)

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// signBundle writes a manifest and its files, then seals and signs them.
func signBundle(t *testing.T, dir, manifest string, files map[string]string, priv ed25519.PrivateKey) {
	t.Helper()
	write(t, filepath.Join(dir, harness.ManifestFile), manifest)
	for name, body := range files {
		write(t, filepath.Join(dir, name), body)
	}
	if _, _, err := harness.Sign(dir, priv); err != nil {
		t.Fatalf("sign %s: %v", dir, err)
	}
}

// testBox is a root with a pinned key and a signed bundle that ships a CLI and
// one agent, as the reference bundle does.
func testBox(t *testing.T) (root, bundle string, priv ed25519.PrivateKey) {
	t.Helper()
	base := t.TempDir()
	root, bundle = filepath.Join(base, "root"), filepath.Join(base, "bundle")
	pub, priv, err := harness.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, "etc/enclave/harness.pub"), "enclave-harness:"+b64(pub)+"\n")
	signBundle(t, bundle,
		`{"os_contract":2,"version":"1.0.0","entry":"bin/enclave","agents":["a"]}`,
		map[string]string{
			"bin/enclave":   "#!/bin/sh\necho bundle 1.0.0\n",
			"agents/a.json": `{"name":"a","data_class":"local-only"}`,
		}, priv)
	return root, bundle, priv
}

func pinnedKey(t *testing.T, root string) ed25519.PublicKey {
	t.Helper()
	pub, err := harness.LoadPublicKey([]byte(read(t, filepath.Join(root, "etc/enclave/harness.pub"))))
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestInstallPinsDeployedCopies(t *testing.T) {
	root, bundle, _ := testBox(t)
	if err := install(bundle, root); err != nil {
		t.Fatalf("install: %v", err)
	}
	cli := filepath.Join(root, "usr/local/bin/enclave")
	if got := read(t, cli); !strings.Contains(got, "bundle 1.0.0") {
		t.Fatalf("CLI not installed: %q", got)
	}
	if info, err := os.Stat(cli); err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("CLI mode: %v %v", info, err)
	}
	agent := filepath.Join(root, harness.AgentDir, "a.json")
	if got := read(t, agent); !strings.Contains(got, "local-only") {
		t.Fatalf("agent not installed: %q", got)
	}
	if _, err := harness.Open(filepath.Join(root, harness.InstallDir), pinnedKey(t, root)); err != nil {
		t.Fatalf("installed bundle does not verify: %v", err)
	}

	// Reinstalling repairs a deployed copy that drifted.
	write(t, agent, `{"name":"a","data_class":"public"}`)
	if err := install(bundle, root); err != nil {
		t.Fatalf("reinstall: %v", err)
	}
	if got := read(t, agent); !strings.Contains(got, "local-only") {
		t.Fatalf("deployed agent was not repaired: %q", got)
	}
}

func TestInstallSetsDocumentedModes(t *testing.T) {
	// umask 0277 would otherwise strip the modes OpenFile asks for.
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	root, bundle, _ := testBox(t)
	if err := install(bundle, root); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(root, "usr/local/bin/enclave")); err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("CLI mode: %v %v", info, err)
	}
	if info, err := os.Stat(filepath.Join(root, harness.AgentDir, "a.json")); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("agent manifest mode: %v %v", info, err)
	}
}

func TestStatusChecksDeployedCopies(t *testing.T) {
	root, bundle, _ := testBox(t)
	if err := install(bundle, root); err != nil {
		t.Fatal(err)
	}
	if err := status(root); err != nil {
		t.Fatalf("status after install: %v", err)
	}
	m, err := harness.Load(filepath.Join(root, harness.InstallDir))
	if err != nil {
		t.Fatal(err)
	}
	// A CLI that is present but not executable is not a working install, and
	// the message is the shared rule's, so the console shows the same one.
	cli := filepath.Join(root, "usr/local/bin/enclave")
	if err := os.Chmod(cli, 0o644); err != nil {
		t.Fatal(err)
	}
	want := m.CheckCLI(cli).Error()
	if err := status(root); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("status must name the CLI cause %q: %v", want, err)
	}
	if err := os.Chmod(cli, 0o755); err != nil {
		t.Fatal(err)
	}
	// status is the console's deployed-agent equivalent; it must see the same
	// drift with the same message.
	agent := filepath.Join(root, harness.AgentDir, "a.json")
	good := read(t, agent)
	write(t, agent, `{"name":"a","data_class":"public"}`)
	want = m.CheckAgents(filepath.Join(root, harness.AgentDir)).Error()
	if err := status(root); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("status must name the agent cause %q: %v", want, err)
	}
	write(t, agent, good)
	// A missing CLI is a third cause, not a hash mismatch.
	if err := os.Remove(cli); err != nil {
		t.Fatal(err)
	}
	want = m.CheckCLI("").Error()
	if err := status(root); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("status must name the missing CLI cause %q: %v", want, err)
	}
}

func TestInstallRefusesTamperedBundleAndKeepsTheBox(t *testing.T) {
	root, bundle, _ := testBox(t)
	if err := install(bundle, root); err != nil {
		t.Fatal(err)
	}
	agent := filepath.Join(root, harness.AgentDir, "a.json")
	good := read(t, agent)
	write(t, filepath.Join(bundle, "agents/a.json"), `{"name":"a","data_class":"public"}`)

	err := install(bundle, root)
	if err == nil || !strings.Contains(err.Error(), "agents/a.json") {
		t.Fatalf("tampered bundle should be refused by name: %v", err)
	}
	if got := read(t, agent); got != good {
		t.Fatalf("a refused install changed the box: %q", got)
	}
	if _, err := harness.Open(filepath.Join(root, harness.InstallDir), pinnedKey(t, root)); err != nil {
		t.Fatalf("installed bundle no longer verifies: %v", err)
	}
}

func TestInstallRemovesWhatTheNewBundleNoLongerOwns(t *testing.T) {
	root, bundle, priv := testBox(t)
	if err := install(bundle, root); err != nil {
		t.Fatal(err)
	}

	// A newer bundle with no CLI and no agents: what the old one owned goes.
	next := filepath.Join(t.TempDir(), "bundle")
	signBundle(t, next, `{"os_contract":2,"version":"2.0.0"}`, map[string]string{"README": "two"}, priv)
	if err := install(next, root); err != nil {
		t.Fatalf("install next: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "usr/local/bin/enclave")); !os.IsNotExist(err) {
		t.Fatal("a stale CLI survived an install that declares no entry")
	}
	if _, err := os.Stat(filepath.Join(root, harness.AgentDir, "a.json")); !os.IsNotExist(err) {
		t.Fatal("a stale agent manifest survived")
	}
	if got := read(t, filepath.Join(root, harness.InstallDir, "README")); got != "two" {
		t.Fatalf("new bundle not installed: %q", got)
	}
}

func TestPubFlagOnlyForVerify(t *testing.T) {
	for _, cmd := range []string{"install", "status", "sign"} {
		if err := checkFlags(cmd, "/tmp/other.pub"); err == nil || !strings.Contains(err.Error(), "-pub") {
			t.Fatalf("%s -pub must be rejected, not ignored: %v", cmd, err)
		}
	}
	if err := checkFlags("verify", "/tmp/other.pub"); err != nil {
		t.Fatalf("verify -pub is legitimate: %v", err)
	}
	if err := checkFlags("verify", ""); err != nil {
		t.Fatalf("verify without -pub: %v", err)
	}
	if err := checkFlags("", "/tmp/other.pub"); err != nil {
		t.Fatalf("usage should not be blocked by -pub: %v", err)
	}
}

func TestInstallNeedsTrustAnchor(t *testing.T) {
	root := t.TempDir()
	_, bundle, _ := testBox(t)
	err := install(bundle, root)
	if err == nil || !strings.Contains(err.Error(), "trust anchor") {
		t.Fatalf("install without a pinned key: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, harness.InstallDir)); !os.IsNotExist(err) {
		t.Fatal("install wrote a bundle without a trust anchor")
	}
}
