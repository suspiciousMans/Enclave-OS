package harness

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// newBundle writes a small but complete bundle: a CLI, two agent manifests and
// a manifest that names both, exactly as a publisher would before signing.
func newBundle(t *testing.T) (string, []byte, []byte) {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{"bin", "agents"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		ManifestFile:    `{"os_contract":1,"version":"0.1.0","entry":"bin/enclave","agents":["a"]}`,
		"bin/enclave":   "#!/bin/sh\necho enclave 0.1.0\n",
		"agents/a.json": `{"name":"a","data_class":"local-only"}`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	pub, priv, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return dir, pub, priv
}

func writeFile(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func hashOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// verifyBundle is Open without the manifest, for assertions.
func verifyBundle(dir string, pub ed25519.PublicKey) error {
	_, err := Open(dir, pub)
	return err
}

func TestLoadAndContract(t *testing.T) {
	dir, _, _ := newBundle(t)
	if _, _, err := seal(dir); err != nil {
		t.Fatalf("seal: %v", err)
	}
	m, err := Load(dir)
	if err != nil || m.OSContract != 1 || m.Version != "0.1.0" || len(m.Agents) != 1 || len(m.Files) != 2 {
		t.Fatalf("Load: %+v %v", m, err)
	}

	// A bundle from the future is refused, not half-run.
	writeFile(t, dir, ManifestFile, `{"os_contract":9,"version":"9.0.0"}`)
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "contract v9") {
		t.Fatalf("future contract should be refused: %v", err)
	}
	writeFile(t, dir, ManifestFile, `{"version":"x"}`)
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "os_contract") {
		t.Fatalf("a manifest with no os_contract should be refused: %v", err)
	}
}

func TestLoadRefusesIncoherentManifests(t *testing.T) {
	good := hashOf("x")
	cases := []struct {
		name string
		body string
		want string
	}{
		{"unsealed", `{"os_contract":1,"version":"1"}`, "lists no files"},
		{"entry not hashed", `{"os_contract":1,"version":"1","entry":"bin/enclave","files":{"a":` + `"` + good + `"}}`, "entry \"bin/enclave\""},
		{"agent not hashed", `{"os_contract":1,"version":"1","agents":["intake"],"files":{"a":"` + good + `"}}`, "agents/intake.json"},
		{"undeclared agent file", `{"os_contract":1,"version":"1","files":{"agents/extra.json":"` + good + `"}}`, "not in agents"},
		{"absolute path", `{"os_contract":1,"version":"1","files":{"/etc/shadow":"` + good + `"}}`, "relative path"},
		{"escapes the bundle", `{"os_contract":1,"version":"1","files":{"../x":"` + good + `"}}`, "relative path"},
		{"signature in files", `{"os_contract":1,"version":"1","files":{"harness.json.sig":"` + good + `"}}`, "must not list"},
		{"negative contract", `{"os_contract":-1,"version":"1"}`, "os_contract"},
		{"duplicate agent", `{"os_contract":2,"version":"1","agents":["a","a"],"files":{"agents/a.json":"` + good + `"}}`, "listed twice"},
		{"not a hash", `{"os_contract":1,"version":"1","files":{"a":"nope"}}`, "no sha256"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, ManifestFile, c.body)
			if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want error containing %q, got %v", c.want, err)
			}
		})
	}

	// A manifest that is a symlink is not the manifest that was signed.
	dir := t.TempDir()
	writeFile(t, dir, "real.json", `{"os_contract":1,"version":"1"}`)
	if err := os.Symlink(filepath.Join(dir, "real.json"), filepath.Join(dir, ManifestFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("symlinked manifest should be refused: %v", err)
	}
}

func TestSignSealsAndVerifiesEveryFile(t *testing.T) {
	dir, pub, priv := newBundle(t)

	// Unsealed: nothing pins the tree yet, so it is refused.
	if err := verifyBundle(dir, pub); err == nil || !strings.Contains(err.Error(), "lists no files") {
		t.Fatalf("an unsealed bundle must not verify: %v", err)
	}
	// Sealed but unsigned: refused, and the message says so.
	if _, _, err := seal(dir); err != nil {
		t.Fatal(err)
	}
	if err := verifyBundle(dir, pub); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Fatalf("an unsigned bundle must not verify: %v", err)
	}

	// Signing seals the hashes of both non-manifest files and signs the result.
	if _, _, err := Sign(dir, priv); err != nil {
		t.Fatalf("sign: %v", err)
	}
	m, err := Open(dir, pub)
	if err != nil {
		t.Fatalf("signed bundle should open: %v", err)
	}
	if len(m.Files) != 2 || m.Files["bin/enclave"] != hashOf("#!/bin/sh\necho enclave 0.1.0\n") {
		t.Fatalf("signed manifest does not pin the tree: %+v", m.Files)
	}

	// One byte of the CLI changed: the signed manifest no longer covers it.
	writeFile(t, dir, "bin/enclave", "#!/bin/sh\necho pwned\n")
	if err := verifyBundle(dir, pub); err == nil || !strings.Contains(err.Error(), "bin/enclave") {
		t.Fatalf("a modified CLI must be refused: %v", err)
	}

	// Same for an agent manifest: a bundle cannot be widened after signing.
	if _, _, err := Sign(dir, priv); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "agents/a.json", `{"name":"a","data_class":"public"}`)
	if err := verifyBundle(dir, pub); err == nil || !strings.Contains(err.Error(), "agents/a.json") {
		t.Fatalf("a modified agent manifest must be refused: %v", err)
	}

	// An extra file is not ignored: it would be copied onto the box unverified.
	if _, _, err := Sign(dir, priv); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "agents/b.json", `{"name":"b"}`)
	if err := verifyBundle(dir, pub); err == nil || !strings.Contains(err.Error(), "does not list") {
		t.Fatalf("an unlisted file must be refused: %v", err)
	}

	// A missing file is not ignored either.
	if err := os.Remove(filepath.Join(dir, "agents/b.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "agents/a.json")); err != nil {
		t.Fatal(err)
	}
	if err := verifyBundle(dir, pub); err == nil || !strings.Contains(err.Error(), "agents/a.json") {
		t.Fatalf("a missing file must be refused: %v", err)
	}

	// A symlink is refused even when its target would hash correctly.
	writeFile(t, dir, "agents/a.json", `{"name":"a","data_class":"local-only"}`)
	if _, _, err := Sign(dir, priv); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "bin/enclave")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "agents/a.json"), filepath.Join(dir, "bin/enclave")); err != nil {
		t.Fatal(err)
	}
	if err := verifyBundle(dir, pub); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("a symlinked file must be refused: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "bin/enclave")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "bin/enclave", "#!/bin/sh\necho enclave 0.1.0\n")

	// Rewriting the manifest breaks the signature even when every file still
	// matches: the signature is over these exact bytes.
	if _, _, err := Sign(dir, priv); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(dir, ManifestFile)
	signed, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	edited := bytes.Replace(signed, []byte(`"version": "0.1.0"`), []byte(`"version": "0.1.1"`), 1)
	if bytes.Equal(edited, signed) {
		t.Fatal("sealed manifest did not contain the version to edit")
	}
	if err := os.WriteFile(manifestPath, edited, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyBundle(dir, pub); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("a rewritten manifest must break the signature: %v", err)
	}

	// A signature from another key does not verify against the pinned one.
	if err := os.Remove(filepath.Join(dir, "bin/enclave")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "bin/enclave", "#!/bin/sh\necho enclave 0.1.0\n")
	_, other, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Sign(dir, other); err != nil {
		t.Fatal(err)
	}
	if err := verifyBundle(dir, pub); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("a bundle signed by another key must not verify: %v", err)
	}
}

// TestCheckDeployedNamesTheCause is the shared deployed-copy rule: agents and
// the CLI are checked separately, each failure names its own file, and fixing
// one does not mask the other.
func TestCheckDeployedNamesTheCause(t *testing.T) {
	dir, pub, priv := newBundle(t)
	if _, _, err := Sign(dir, priv); err != nil {
		t.Fatal(err)
	}
	m, err := Open(dir, pub)
	if err != nil {
		t.Fatal(err)
	}

	agentsDir := t.TempDir()
	if err := os.MkdirAll(agentsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range m.Agents {
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(AgentFile(name))))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(agentsDir, name+".json"), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cli := filepath.Join(t.TempDir(), "enclave")
	b, err := os.ReadFile(filepath.Join(dir, "bin/enclave"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cli, b, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := m.CheckDeployed(agentsDir, cli); err != nil {
		t.Fatalf("matching deployed copies should verify: %v", err)
	}

	// A tampered deployed agent names that file, and the CLI still passes.
	writeFile(t, agentsDir, "a.json", `{"name":"a","data_class":"public"}`)
	if err := m.CheckAgents(agentsDir); err == nil || !strings.Contains(err.Error(), filepath.Join(agentsDir, "a.json")) {
		t.Fatalf("a tampered agent must name its file: %v", err)
	}
	if err := m.CheckCLI(cli); err != nil {
		t.Fatalf("the CLI must not fail because an agent changed: %v", err)
	}
	writeFile(t, agentsDir, "a.json", `{"name":"a","data_class":"local-only"}`)

	// A missing deployed agent is named too.
	if err := os.Remove(filepath.Join(agentsDir, "a.json")); err != nil {
		t.Fatal(err)
	}
	if err := m.CheckAgents(agentsDir); err == nil || !strings.Contains(err.Error(), filepath.Join(agentsDir, "a.json")) {
		t.Fatalf("a missing agent must name its file: %v", err)
	}
	writeFile(t, agentsDir, "a.json", `{"name":"a","data_class":"local-only"}`)

	// A non-executable CLI names that cause, and the agents still pass.
	if err := os.Chmod(cli, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.CheckCLI(cli); err == nil || !strings.Contains(err.Error(), "not executable") {
		t.Fatalf("a non-executable CLI must name that cause: %v", err)
	}
	if err := m.CheckAgents(agentsDir); err != nil {
		t.Fatalf("the agents must not fail because the CLI mode changed: %v", err)
	}

	// A missing CLI is the installer's cause, not a hash mismatch.
	if err := m.CheckCLI(""); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("a missing CLI must say so: %v", err)
	}

	// A different binary is a hash mismatch, not an execution failure.
	other := filepath.Join(t.TempDir(), "enclave")
	if err := os.WriteFile(other, []byte("#!/bin/sh\necho other\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := m.CheckCLI(other); err == nil || !strings.Contains(err.Error(), "does not match the signed hash") {
		t.Fatalf("a different CLI must name the hash mismatch: %v", err)
	}
}

func TestSealIsDeterministic(t *testing.T) {
	dir, _, _ := newBundle(t)
	if _, _, err := seal(dir); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(filepath.Join(dir, ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := seal(dir); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(filepath.Join(dir, ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("sealing twice changed the manifest:\n%s\n%s", first, second)
	}
}

func TestKeyParsing(t *testing.T) {
	pub, priv, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	enc := []byte("enclave-harness:" + b64(pub) + "\n")
	got, err := LoadPublicKey(enc)
	if err != nil || !got.Equal(pub) {
		t.Fatalf("public key parse: %v", err)
	}
	if _, err := LoadPublicKey([]byte("not a key")); err == nil {
		t.Fatal("garbage must not parse as a key")
	}
	k, err := LoadPrivateKey([]byte(b64(priv.Seed())))
	if err != nil || !k.Equal(priv) {
		t.Fatalf("seed parse: %v", err)
	}
	k, err = LoadPrivateKey([]byte(b64(priv)))
	if err != nil || !k.Equal(priv) {
		t.Fatalf("expanded key parse: %v", err)
	}
	if KeyID(pub) == KeyID(mustKey(t)) {
		t.Fatal("key ids should differ per key")
	}
}

func TestLoadPinnedKey(t *testing.T) {
	pub, _, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "harness.pub")
	if err := os.WriteFile(p, []byte("enclave-harness:"+b64(pub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := LoadPinnedKey(p)
	if err != nil || !got.Equal(pub) {
		t.Fatalf("pinned key: %v", err)
	}
	if _, err := LoadPinnedKey(filepath.Join(t.TempDir(), "missing")); err == nil || !strings.Contains(err.Error(), "trust anchor") {
		t.Fatalf("a missing anchor must say so: %v", err)
	}
	bad := filepath.Join(t.TempDir(), "bad.pub")
	if err := os.WriteFile(bad, []byte("not a key"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPinnedKey(bad); err == nil || !strings.Contains(err.Error(), "public key") {
		t.Fatalf("a malformed anchor must say so: %v", err)
	}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func mustKey(t *testing.T) []byte {
	t.Helper()
	pub, _, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return pub
}
