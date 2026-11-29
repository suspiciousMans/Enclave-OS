package backup

import (
	"bytes"
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecoveryCode(t *testing.T) {
	k, _ := NewKey()
	c := k.RecoveryCode()
	if len(strings.Split(c, "-")) != 14 {
		t.Fatalf("code %q", c)
	}
	k2, err := ParseRecoveryCode(strings.ToLower(strings.ReplaceAll(c, "-", " ")))
	if err != nil || k2 != k {
		t.Fatalf("round trip: %v", err)
	}
	bad := []byte(c)
	if bad[0] == 'A' {
		bad[0] = 'B'
	} else {
		bad[0] = 'A'
	}
	if _, err := ParseRecoveryCode(string(bad)); err == nil {
		t.Fatal("typo not caught by checksum")
	}
}

func seal(t *testing.T, k Key, data []byte) []byte {
	var buf bytes.Buffer
	w, err := NewWriter(&buf, k, Header{Host: "box"})
	if err != nil {
		t.Fatal(err)
	}
	w.Write(data)
	w.Close()
	return buf.Bytes()
}

func open(k Key, b []byte) ([]byte, error) {
	_, r, err := NewReader(bytes.NewReader(b), k)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func TestEncryptDetectsTampering(t *testing.T) {
	k, _ := NewKey()
	data := make([]byte, 3*chunkSize+123)
	rand.Read(data)
	ct := seal(t, k, data)
	if pt, err := open(k, ct); err != nil || !bytes.Equal(pt, data) {
		t.Fatalf("round trip: %v", err)
	}
	if bytes.Contains(ct, data[:64]) {
		t.Fatal("plaintext visible")
	}
	other, _ := NewKey()
	if _, err := open(other, ct); err == nil {
		t.Fatal("wrong key accepted")
	}
	flip := bytes.Clone(ct)
	flip[len(flip)/2] ^= 1
	if _, err := open(k, flip); err == nil {
		t.Fatal("edit not detected")
	}
	// Drop the final chunk: truncation must fail, not look like a short backup.
	cut := ct[:len(magic)+4+bytes.IndexByte(ct[len(magic)+4:], '}')+1]
	n := len(cut)
	for i := 0; i < 3; i++ { // keep three full chunks
		l := int(ct[n])<<24 | int(ct[n+1])<<16 | int(ct[n+2])<<8 | int(ct[n+3])
		n += 4 + l
	}
	if _, err := open(k, ct[:n]); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("truncation: %v", err)
	}
	// Header edits break every chunk.
	hdr := bytes.Replace(ct, []byte(`"host":"box"`), []byte(`"host":"bad"`), 1)
	if _, err := open(k, hdr); err == nil {
		t.Fatal("header edit not detected")
	}
	if _, err := open(k, append(bytes.Clone(ct), 'x')); err == nil {
		t.Fatal("trailing data accepted")
	}
}

func TestArchiveRestore(t *testing.T) {
	src := t.TempDir()
	put := func(p, s string) {
		os.MkdirAll(filepath.Dir(filepath.Join(src, p)), 0o755)
		os.WriteFile(filepath.Join(src, p), []byte(s), 0o600)
	}
	put("etc/enclave/gateway.json", `{"listen":"x"}`)
	put("var/lib/enclave/models/big.gguf", "model")
	put("var/home/ana/notes.txt", "hello")
	put("var/home/ana/.cache/junk", "junk")
	put("var/lib/enclave/lock", "locked")
	os.Symlink("notes.txt", filepath.Join(src, "var/home/ana/link"))
	cfg := DefaultConfig()
	k, _ := NewKey()
	var buf bytes.Buffer
	w, _ := NewWriter(&buf, k, Header{Host: "box"})
	n, err := Archive(w, src, cfg)
	w.Close()
	if err != nil || n != 2 {
		t.Fatalf("archive: %d %v", n, err)
	}
	_, r, err := NewReader(&buf, k)
	if err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	if n, err := Extract(r, dst, nil); err != nil || n != 2 {
		t.Fatalf("extract: %d %v", n, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "var/home/ana/notes.txt")); string(b) != "hello" {
		t.Fatal("file not restored")
	}
	if l, _ := os.Readlink(filepath.Join(dst, "var/home/ana/link")); l != "notes.txt" {
		t.Fatal("symlink not restored")
	}
	for _, p := range []string{"var/lib/enclave/models/big.gguf", "var/home/ana/.cache/junk", "var/lib/enclave/lock"} {
		if _, err := os.Stat(filepath.Join(dst, p)); err == nil {
			t.Errorf("%s should be excluded", p)
		}
	}
}
