// Package harness is the bundle format shared by the installer, the console and
// the reference bundle in harness/: a manifest that pins every file in the
// bundle by sha256, and an ed25519 signature over that manifest.
//
// The signature covers the exact bytes of harness.json, and harness.json lists
// every other file with its sha256. One signature therefore covers the CLI and
// the agent manifests too: a changed, added, missing or symlinked file is
// refused, and so is a manifest signed by anything but the key the box pins
// (/etc/enclave/harness.pub). See docs/harness.md.
package harness

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// Contract is the version of docs/harness.md this OS implements. v2 makes the
// signed `files` map mandatory: a box that cannot verify the tree refuses the
// bundle instead of installing it with weaker guarantees.
const Contract = 2

// Version is the version of this tooling.
const Version = "0.2.0"

// Where a bundle's contents land on a box, relative to its root.
const (
	InstallDir = "usr/share/enclave/harness"
	AgentDir   = "etc/enclave/agents"
)

// AgentFile is an agent manifest's path inside the bundle.
func AgentFile(name string) string { return "agents/" + name + ".json" }

// Manifest is harness.json.
type Manifest struct {
	OSContract int      `json:"os_contract"`
	Version    string   `json:"version"`
	Entry      string   `json:"entry,omitempty"` // CLI inside the bundle, if any
	Agents     []string `json:"agents,omitempty"`
	Publisher  string   `json:"publisher,omitempty"`
	// Files is every file in the bundle except harness.json and its signature:
	// relative path -> hex sha256. `sign` writes it; a bundle without it has
	// nothing to verify and is refused.
	Files map[string]string `json:"files"`
}

const (
	ManifestFile  = "harness.json"
	SignatureFile = "harness.json.sig"
)

// Load reads and validates the manifest of a bundle directory. It checks what
// the manifest claims; Open additionally verifies the signature and every file.
func Load(dir string) (Manifest, error) {
	m, _, err := read(dir)
	if err != nil {
		return m, err
	}
	return m, m.validate()
}

// Open is a fully attested bundle: the manifest is valid, its signature
// verifies against pub, and every file matches the hash the manifest pins.
func Open(dir string, pub ed25519.PublicKey) (Manifest, error) {
	m, manifest, err := read(dir)
	if err != nil {
		return m, err
	}
	if err := m.validate(); err != nil {
		return m, err
	}
	if err := verifySignature(dir, manifest, pub); err != nil {
		return m, err
	}
	if err := verifyFiles(dir, m.Files); err != nil {
		return m, err
	}
	return m, nil
}

// seal hashes every file in the bundle into harness.json and returns the
// manifest plus the exact bytes it wrote, which are what Sign must cover.
func seal(dir string) (Manifest, []byte, error) {
	m, _, err := read(dir)
	if err != nil {
		return m, nil, err
	}
	files := map[string]string{}
	if err := walkBundle(dir, func(rel, p string) error {
		sum, err := hashFile(p)
		if err != nil {
			return err
		}
		files[rel] = sum
		return nil
	}); err != nil {
		return m, nil, err
	}
	m.Files = files
	if err := m.validate(); err != nil {
		return m, nil, err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return m, nil, err
	}
	b = append(b, '\n')
	if err := os.WriteFile(filepath.Join(dir, ManifestFile), b, 0o644); err != nil {
		return m, nil, err
	}
	return m, b, nil
}

// Sign seals the bundle, then writes <dir>/harness.json.sig over the sealed
// manifest bytes, and returns the manifest it signed. Sealing first is what
// makes the signature cover the files: there is no way to sign a manifest that
// disagrees with the tree on disk.
func Sign(dir string, priv ed25519.PrivateKey) (Manifest, string, error) {
	m, manifest, err := seal(dir)
	if err != nil {
		return m, "", err
	}
	sig := ed25519.Sign(priv, manifest)
	out := filepath.Join(dir, SignatureFile)
	if err := os.WriteFile(out, []byte(base64.StdEncoding.EncodeToString(sig)+"\n"), 0o644); err != nil {
		return m, "", err
	}
	return m, out, nil
}

// LoadPublicKey reads a base64 ed25519 public key, with optional whitespace and
// a leading "enclave-harness:" label.
func LoadPublicKey(b []byte) (ed25519.PublicKey, error) {
	s := strings.TrimSpace(string(b))
	s = strings.TrimPrefix(s, "enclave-harness:")
	s = strings.TrimSpace(strings.SplitN(s, "\n", 2)[0])
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("public key must be a base64 ed25519 key")
	}
	return ed25519.PublicKey(raw), nil
}

// LoadPinnedKey reads the trust anchor a box pins: a base64 ed25519 public key
// at path. The installer, the gateway and the console all come through here, so
// a missing or malformed anchor is reported the same way everywhere.
func LoadPinnedKey(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("no trust anchor at %s", path)
	}
	pub, err := LoadPublicKey(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return pub, nil
}

// LoadPrivateKey reads a base64 ed25519 private key: either the 32-byte seed or
// the 64-byte expanded key.
func LoadPrivateKey(b []byte) (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.SplitN(string(b), "\n", 2)[0]))
	if err != nil {
		return nil, errors.New("private key must be base64")
	}
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw), nil
	default:
		return nil, fmt.Errorf("private key is %d bytes; want %d", len(raw), ed25519.SeedSize)
	}
}

// NewKey makes a keypair, for a development trust anchor.
func NewKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(nil)
}

// KeyID is a short, stable name for a public key, so the console can say which
// key it trusts instead of just "signed".
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// CheckAgents holds every deployed agent manifest the bundle declares to its
// signed hash. It is the policy input on a running box: the gateway refuses a
// set it cannot verify rather than enforcing it.
func (m Manifest) CheckAgents(agentsDir string) error {
	for _, name := range m.Agents {
		if err := checkHash(m.Files, AgentFile(name), filepath.Join(agentsDir, name+".json")); err != nil {
			return err
		}
	}
	return nil
}

// CheckCLI holds the deployed `enclave` binary to the signed entry hash and
// requires it to be executable; an empty path means it was not found.
func (m Manifest) CheckCLI(path string) error {
	if m.Entry == "" {
		return nil
	}
	if path == "" {
		return fmt.Errorf("bundle entry %s is not installed", m.Entry)
	}
	if err := checkHash(m.Files, m.Entry, path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("bundle entry %s is not installed", m.Entry)
		}
		return err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if fi.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%s is not executable (mode %04o)", path, fi.Mode().Perm())
	}
	return nil
}

// CheckDeployed is CheckAgents plus CheckCLI: what install, status and the
// console verify. One rule (checkHash) owns the comparison, so those surfaces
// cannot disagree about the same file.
func (m Manifest) CheckDeployed(agentsDir, cliPath string) error {
	if err := m.CheckAgents(agentsDir); err != nil {
		return err
	}
	return m.CheckCLI(cliPath)
}

// checkHash is the one file rule: the bytes at path must be a regular file and
// must hash to what the signed manifest records for rel. Bundle verification,
// deployed agents, the CLI, install, status and the console all come through
// here, so they cannot disagree about the same file.
func checkHash(files map[string]string, rel, path string) error {
	want, ok := files[rel]
	if !ok {
		return fmt.Errorf("harness.json does not list %s", rel)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	got, err := hashFile(path)
	if err != nil {
		return err
	}
	if !strings.EqualFold(got, want) {
		return fmt.Errorf("%s does not match the signed hash (sha256 %s…, want %s…)", path, got[:12], strings.ToLower(want)[:12])
	}
	return nil
}

// read parses harness.json and the contract, before any hashing work.
func read(dir string) (Manifest, []byte, error) {
	var m Manifest
	b, err := readRegular(filepath.Join(dir, ManifestFile))
	if err != nil {
		return m, nil, err
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, nil, fmt.Errorf("%s: %w", ManifestFile, err)
	}
	if m.OSContract < 1 {
		return m, nil, errors.New("harness.json does not state a positive os_contract")
	}
	if m.OSContract > Contract {
		return m, nil, fmt.Errorf("bundle wants contract v%d; this box serves v%d", m.OSContract, Contract)
	}
	return m, b, nil
}

// validate checks that the manifest describes a self-consistent bundle: every
// file has a sha256, the entry and the agents it names are among those files,
// and no agent manifest is smuggled in without being declared.
func (m Manifest) validate() error {
	if len(m.Files) == 0 {
		return errors.New("harness.json lists no files; run `enclave-harness sign` to seal the bundle")
	}
	for name, sum := range m.Files {
		if !safeRel(name) {
			return fmt.Errorf("harness.json: %q is not a relative path inside the bundle", name)
		}
		if name == ManifestFile || name == SignatureFile {
			return fmt.Errorf("harness.json must not list %s", name)
		}
		if b, err := hex.DecodeString(sum); err != nil || len(b) != sha256.Size {
			return fmt.Errorf("harness.json: %s has no sha256 (got %q)", name, sum)
		}
	}
	if m.Entry != "" {
		if _, ok := m.Files[m.Entry]; !ok {
			return fmt.Errorf("harness.json: entry %q is not one of the hashed files", m.Entry)
		}
	}
	declared := map[string]bool{}
	for _, a := range m.Agents {
		if a == "" || a == "." || a == ".." || strings.ContainsAny(a, `/\`) {
			return fmt.Errorf("harness.json: %q is not an agent name", a)
		}
		f := AgentFile(a)
		if _, ok := m.Files[f]; !ok {
			return fmt.Errorf("harness.json: agent %q is not in the bundle (%s)", a, f)
		}
		if declared[f] {
			return fmt.Errorf("harness.json: agent %q is listed twice", a)
		}
		declared[f] = true
	}
	for name := range m.Files {
		if strings.HasPrefix(name, "agents/") && strings.HasSuffix(name, ".json") && !declared[name] {
			return fmt.Errorf("harness.json: %s is an agent manifest but is not in agents", name)
		}
	}
	return nil
}

// verifySignature checks the manifest bytes against the pinned key.
func verifySignature(dir string, manifest []byte, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("not an ed25519 public key")
	}
	raw, err := readRegular(filepath.Join(dir, SignatureFile))
	if err != nil {
		return fmt.Errorf("bundle is not signed: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("signature is not a base64 ed25519 signature")
	}
	if !ed25519.Verify(pub, manifest, sig) {
		return errors.New("signature does not match the manifest with the key this box trusts")
	}
	return nil
}

// verifyFiles walks the bundle and holds every byte to the signed manifest.
func verifyFiles(dir string, want map[string]string) error {
	seen := map[string]bool{}
	if err := walkBundle(dir, func(rel, p string) error {
		if err := checkHash(want, rel, p); err != nil {
			return err
		}
		seen[rel] = true
		return nil
	}); err != nil {
		return err
	}
	var missing []string
	for name := range want {
		if !seen[name] {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("harness.json lists %s, but the bundle does not contain it", missing[0])
	}
	return nil
}

// walkBundle calls fn for every file that is part of the bundle: everything
// except the manifest and its signature. Anything that is not a regular file is
// refused rather than followed or skipped.
func walkBundle(dir string, fn func(rel, p string) error) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == ManifestFile || rel == SignatureFile {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("bundle contains %s, which is not a regular file", rel)
		}
		return fn(rel, p)
	})
}

// readRegular reads a file only if it is a regular file; a symlinked manifest
// or signature is not what was signed.
func readRegular(p string) ([]byte, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(p))
	}
	return os.ReadFile(p)
}

func hashFile(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// safeRel reports whether name is a clean, slash-separated path inside the
// bundle, so a manifest cannot list /etc/shadow or escape with "..".
func safeRel(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, `\`) {
		return false
	}
	clean := path.Clean(name)
	return clean == name && clean != "." && !strings.HasPrefix(clean, "../")
}
