package main

import (
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// The wizard binary starts in dry-run mode, prints the PIN banner, serves the
// page on loopback without a PIN, and changes nothing under the root.
func TestWizardServesInDryRun(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "enclave-setup")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	root := t.TempDir()
	addr := freePort(t)
	cmd := exec.Command(bin, "-dry-run", "-root", root, "-listen", addr, "-pin", "424242")
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()

	var resp *http.Response
	var err error
	for i := 0; i < 50; i++ {
		if resp, err = http.Get("http://" + addr + "/"); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("wizard never answered: %v\n%s", err, out.String())
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || len(body) == 0 {
		t.Fatalf("GET / = %d (%d bytes)", resp.StatusCode, len(body))
	}
	if !strings.Contains(out.String(), "PIN 424242") {
		t.Errorf("banner missing the PIN: %s", out.String())
	}
	if ents, _ := os.ReadDir(root); len(ents) != 0 {
		t.Errorf("dry run wrote under the root: %v", ents)
	}
}
