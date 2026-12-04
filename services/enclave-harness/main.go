package main

import (
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/suspiciousMans/enclave-os/services/harness"
)

func main() {
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), `enclave-harness %s — sign, verify and install Harness bundles (contract v%d)

  keygen  -out <file>                          make a dev signing key
  sign    -key <file> -bundle <dir>            hash every bundle file into harness.json, then sign it
  verify  -bundle <dir> [-pub <file>] [-root <root>]
  install -bundle <dir> [-root <root>]
  status  [-root <root>]
`, harness.Version, harness.Contract)
	}
	version := flag.Bool("version", false, "print the version and exit")
	key := flag.String("key", "", "private key file (sign)")
	out := flag.String("out", "", "file to write (keygen)")
	pubOut := flag.String("pub-out", "", "also write the public key here, to pin it (keygen)")
	bundle := flag.String("bundle", "", "bundle directory")
	root := flag.String("root", "/", "filesystem root")
	pub := flag.String("pub", "", "public key file (default: <root>/etc/enclave/harness.pub)")
	// The command may come before or after its flags; take the first bare word.
	args := os.Args[1:]
	cmd := ""
	for i, a := range args {
		if !strings.HasPrefix(a, "-") && (i == 0 || !takesValue(args[i-1])) {
			cmd = a
			args = append(append([]string{}, args[:i]...), args[i+1:]...)
			break
		}
	}
	flag.CommandLine.Parse(args)

	if *version {
		fmt.Printf("enclave-harness %s (harness contract v%d)\n", harness.Version, harness.Contract)
		return
	}
	if err := checkFlags(cmd, *pub); err != nil {
		log.Fatal(err)
	}
	switch cmd {
	case "keygen":
		keygen(*out, *pubOut)
	case "sign":
		if *key == "" {
			log.Fatal("sign: -key is required")
		}
		raw, err := os.ReadFile(*key)
		if err != nil {
			log.Fatal(err)
		}
		priv, err := harness.LoadPrivateKey(raw)
		if err != nil {
			log.Fatal(err)
		}
		m, p, err := harness.Sign(*bundle, priv)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("sealed %d file(s) into %s, signed → %s\n", len(m.Files), harness.ManifestFile, p)
	case "verify":
		p, err := harness.LoadPinnedKey(keyPath(*root, *pub))
		if err != nil {
			log.Fatal(err)
		}
		m, err := harness.Open(*bundle, p)
		if err != nil {
			log.Fatalf("verify: %v", err)
		}
		fmt.Printf("bundle %s verifies (%d files hashed) against key %s\n", *bundle, len(m.Files), harness.KeyID(p))
	case "install":
		if err := install(*bundle, *root); err != nil {
			log.Fatal(err)
		}
	case "status":
		if err := status(*root); err != nil {
			log.Fatal(err)
		}
	case "":
		flag.Usage()
		os.Exit(2)
	default:
		log.Fatalf("unknown command %q", cmd)
	}
}

// takesValue reports whether a flag consumes the next argument.
func takesValue(a string) bool {
	switch strings.TrimPrefix(a, "-") {
	case "key", "out", "bundle", "root", "pub":
		return true
	}
	return false
}

// checkFlags rejects flags a command does not act on. Only verify takes a
// trust anchor; every command that acts on the box uses the pinned key, so a
// script that passes -pub elsewhere is told rather than silently ignored.
func checkFlags(cmd, pub string) error {
	if pub == "" || cmd == "" || cmd == "verify" {
		return nil
	}
	return fmt.Errorf("%s: -pub is only accepted by verify; this command always uses <root>/etc/enclave/harness.pub", cmd)
}

func keygen(path, pubOut string) {
	if path == "" {
		log.Fatal("keygen: -out is required")
	}
	pub, priv, err := harness.NewKey()
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(b64(priv.Seed())+"\n"), 0o600); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("wrote %s (0600)\n", path)
	if pubOut != "" {
		if err := os.WriteFile(pubOut, []byte("enclave-harness:"+b64(pub)+"\n"), 0o644); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("pinned %s (0644)\n", pubOut)
	}
	fmt.Printf("public key: enclave-harness:%s\n", b64(pub))
}

// install verifies the whole bundle, swaps it into place, and then holds the
// copies the box will actually run (the CLI on PATH, the agent manifests the
// gateway reads) to the same signed hashes. The trust anchor is always the
// box's pinned key, and only files the signed manifest declares are installed.
// A bundle owns what it declares: installing a newer one removes a CLI or agent
// the previous (verified) bundle owned and the new one no longer ships.
func install(dir, root string) error {
	if dir == "" {
		return fmt.Errorf("install: -bundle is required")
	}
	pub, err := harness.LoadPinnedKey(keyPath(root, ""))
	if err != nil {
		return fmt.Errorf("install: %w", err)
	}
	m, err := harness.Open(dir, pub)
	if err != nil {
		return fmt.Errorf("install: %v (a box only installs bundles signed by %s)", err, keyPath(root, ""))
	}
	dst := filepath.Join(root, harness.InstallDir)
	var prev harness.Manifest
	if p, err := harness.Open(dst, pub); err == nil {
		prev = p
	}

	// Stage and verify before replacing anything, so a bad copy cannot destroy
	// a working install.
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	staging := dst + ".new"
	if err := os.RemoveAll(staging); err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	if err := copyTree(staging, dir); err != nil {
		return err
	}
	if _, err := harness.Open(staging, pub); err != nil {
		return fmt.Errorf("install: copied bundle does not verify: %w", err)
	}
	if err := swapDir(dst, staging); err != nil {
		return err
	}
	fmt.Printf("installed bundle %s (contract v%d, %d files hashed) → %s\n", m.Version, m.OSContract, len(m.Files), dst)

	bin := filepath.Join(root, "usr/local/bin/enclave")
	if m.Entry == "" {
		if err := os.Remove(bin); err == nil {
			fmt.Printf("removed %s: this bundle declares no entry\n", bin)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	} else {
		if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
			return err
		}
		if err := copyFileMode(bin, filepath.Join(dst, m.Entry), 0o755); err != nil {
			return err
		}
		fmt.Printf("installed CLI %s → %s (0755)\n", m.Entry, bin)
	}

	ad := filepath.Join(root, harness.AgentDir)
	if len(m.Agents) > 0 {
		if err := os.MkdirAll(ad, 0o755); err != nil {
			return err
		}
	}
	for _, name := range m.Agents {
		if err := copyFileMode(filepath.Join(ad, name+".json"), filepath.Join(dst, harness.AgentFile(name)), 0o644); err != nil {
			return err
		}
	}
	if len(m.Agents) > 0 {
		fmt.Printf("installed %d agent manifest(s) → %s: %s\n", len(m.Agents), ad, strings.Join(m.Agents, ", "))
	}
	// One rule for what the box actually runs, shared with status and the console.
	if err := m.CheckDeployed(ad, bin); err != nil {
		return fmt.Errorf("install: %w", err)
	}

	keep := map[string]bool{}
	for _, name := range m.Agents {
		keep[name] = true
	}
	var dropped []string
	for _, name := range prev.Agents {
		if keep[name] {
			continue
		}
		if err := os.Remove(filepath.Join(ad, name+".json")); err == nil {
			dropped = append(dropped, name)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if len(dropped) > 0 {
		fmt.Printf("removed %d agent manifest(s) the previous bundle owned: %s\n", len(dropped), strings.Join(dropped, ", "))
	}
	return nil
}

func status(root string) error {
	dir := filepath.Join(root, harness.InstallDir)
	pub, err := harness.LoadPinnedKey(keyPath(root, ""))
	if err != nil {
		return err
	}
	m, err := harness.Open(dir, pub)
	if err != nil {
		return fmt.Errorf("%s: %v", dir, err)
	}
	if err := m.CheckDeployed(filepath.Join(root, harness.AgentDir), filepath.Join(root, "usr/local/bin/enclave")); err != nil {
		return fmt.Errorf("%s: %v", dir, err)
	}
	deployed := ""
	if m.Entry != "" || len(m.Agents) > 0 {
		deployed = "; deployed copies match"
	}
	fmt.Printf("bundle %s, contract v%d, %d files hashed, signed by key %s%s\n",
		m.Version, m.OSContract, len(m.Files), harness.KeyID(pub), deployed)
	if len(m.Agents) > 0 {
		fmt.Printf("agents: %s\n", strings.Join(m.Agents, ", "))
	}
	return nil
}

// swapDir replaces dst with src, keeping the old tree until src is in place so
// a failed rename cannot leave the box without a verified bundle.
func swapDir(dst, src string) error {
	old := dst + ".old"
	if err := os.RemoveAll(old); err != nil {
		return err
	}
	if err := os.Rename(dst, old); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Rename(src, dst); err != nil {
		if restore := os.Rename(old, dst); restore != nil {
			return fmt.Errorf("%v (and restoring the previous bundle failed: %v)", err, restore)
		}
		return err
	}
	return os.RemoveAll(old)
}

func keyPath(root, pub string) string {
	if pub != "" {
		return pub
	}
	return filepath.Join(root, "etc/enclave/harness.pub")
}

// copyTree copies the verified bundle into the image. Open has already refused
// anything that is not a regular file, so nothing here is followed or skipped.
func copyTree(dst, src string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", p)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return copyFileMode(target, p, info.Mode().Perm())
	})
}

func copyFileMode(dst, src string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	// OpenFile's mode is filtered by the process umask; install promises exact
	// modes (0755 CLI, 0644 manifests), so set them explicitly.
	return os.Chmod(dst, mode)
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
