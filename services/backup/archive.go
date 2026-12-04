package backup

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Config is /etc/enclave/backup.json.
type Config struct {
	Paths       []string `json:"paths"`
	Exclude     []string `json:"exclude"`     // path prefixes or globs
	Destination string   `json:"destination"` // "dir:/path" | "fleet" | "off"
	Keep        int      `json:"keep"`        // backups kept at the destination
	KeyCred     string   `json:"key_credential"`
	// Stamp is the file whose mtime is "the last backup" (the policy pack
	// checks it, the console shows it). Default: /var/lib/enclave/backup/last.
	Stamp string `json:"stamp,omitempty"`
}

// DefaultConfig is what a box backs up unless the client overlay says otherwise:
// settings, sealed keys, audit logs, fleet identity and people's files.
// Models are large and re-downloadable, so they're left out.
func DefaultConfig() Config {
	return Config{
		Paths: []string{"/etc/enclave", "/etc/credstore.encrypted", "/etc/hostname", "/etc/localtime", "/etc/sssd",
			"/var/lib/enclave", "/var/lib/private/enclave-gateway", "/var/lib/enclave-fleet", "/var/home"},
		Exclude:     []string{"/var/lib/enclave/models", "/var/lib/enclave/work", "/var/lib/enclave/backup", "/var/lib/enclave/lock", "*.gguf", "*/.cache"},
		Destination: "off",
		Keep:        7,
		KeyCred:     "/etc/credstore.encrypted/enclave.backup-key",
		Stamp:       "/var/lib/enclave/backup/last",
	}
}

func (c Config) excluded(p string) bool {
	for _, e := range c.Exclude {
		if p == e || strings.HasPrefix(p, strings.TrimSuffix(e, "/")+"/") {
			return true
		}
		if ok, _ := path.Match(e, p); ok {
			return true
		}
		if ok, _ := path.Match(e, path.Base(p)); ok && !strings.Contains(e, "/") {
			return true
		}
		if strings.HasPrefix(e, "*/") && strings.Contains(p, e[1:]) {
			return true
		}
	}
	return false
}

// Archive writes a gzip'd tar of cfg.Paths (read under root) to w.
func Archive(w io.Writer, root string, cfg Config) (files int, err error) {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	for _, top := range cfg.Paths {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					return nil
				}
				return err
			}
			rel := "/" + strings.TrimPrefix(filepath.ToSlash(strings.TrimPrefix(p, filepath.Clean(root))), "/")
			if cfg.excluded(rel) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			link := ""
			if info.Mode()&fs.ModeSymlink != 0 {
				link, _ = os.Readlink(p)
			} else if !info.Mode().IsRegular() && !info.IsDir() {
				return nil // sockets, fifos, devices
			}
			h, err := tar.FileInfoHeader(info, link)
			if err != nil {
				return err
			}
			h.Name = strings.TrimPrefix(rel, "/")
			if info.IsDir() {
				h.Name += "/"
			}
			if err := tw.WriteHeader(h); err != nil {
				return err
			}
			if info.Mode().IsRegular() {
				f, err := os.Open(p)
				if err != nil {
					return err
				}
				_, err = io.Copy(tw, f)
				f.Close()
				if err != nil {
					return err
				}
				files++
			}
			return nil
		})
		if err != nil {
			return files, fmt.Errorf("%s: %w", top, err)
		}
	}
	if err := tw.Close(); err != nil {
		return files, err
	}
	return files, gz.Close()
}

// Extract restores an archive under root. Entries can't escape root.
// With list set, it only reports what it would restore.
func Extract(r io.Reader, root string, list func(name string, size int64)) (int, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return 0, err
	}
	tr := tar.NewReader(gz)
	n := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, err
		}
		name := path.Clean("/" + h.Name) // can't climb above "/"
		if list != nil {
			if h.Typeflag == tar.TypeReg {
				list(name, h.Size)
				n++
			}
			continue
		}
		dst := filepath.Join(root, filepath.FromSlash(name))
		if !strings.HasPrefix(dst, filepath.Clean(root)+string(os.PathSeparator)) && dst != filepath.Clean(root) {
			return n, fmt.Errorf("unsafe path %q in backup", h.Name)
		}
		mode := fs.FileMode(h.Mode) & fs.ModePerm
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dst, mode|0o700); err != nil {
				return n, err
			}
		case tar.TypeSymlink:
			if path.IsAbs(h.Linkname) || strings.Contains(h.Linkname, "..") {
				continue // only restore links that stay inside their folder
			}
			os.MkdirAll(filepath.Dir(dst), 0o755)
			os.Remove(dst)
			if err := os.Symlink(h.Linkname, dst); err != nil {
				return n, err
			}
		case tar.TypeReg:
			os.MkdirAll(filepath.Dir(dst), 0o755)
			tmp := dst + ".enclave-restore"
			f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
			if err != nil {
				return n, err
			}
			_, err = io.Copy(f, tr)
			f.Close()
			if err != nil {
				os.Remove(tmp)
				return n, err
			}
			if err := os.Rename(tmp, dst); err != nil {
				return n, err
			}
			os.Lchown(dst, h.Uid, h.Gid)
			n++
		}
	}
}
