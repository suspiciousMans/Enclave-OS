package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/suspiciousMans/enclave-os/services/audit"
	"github.com/suspiciousMans/enclave-os/services/oidc"
	"github.com/suspiciousMans/enclave-os/services/oidc/oidctest"
)

func TestGatewaySSO(t *testing.T) {
	fp := oidctest.New("enclave-harness")
	defer fp.Close()
	var upstreamAuth string
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamAuth = r.Header.Get("Authorization")
		io.WriteString(w, `{"ok":true}`)
	}))
	defer local.Close()
	cfg := testConfig(local.URL, "http://unused")
	cfg.Auth = &Auth{OIDC: oidc.Config{Provider: "oidc", Issuer: fp.URL, ClientID: "enclave-harness", AllowedDomains: []string{"acme.com"}}, Require: "remote"}
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	a, _ := audit.Open(logPath)
	s, err := NewServer(cfg, a)
	if err != nil {
		t.Fatal(err)
	}
	call := func(remote, token string) int {
		r := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(`{"model":"local/qwen"}`))
		r.RemoteAddr = remote
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w.Code
	}
	if c := call("127.0.0.1:5000", ""); c != 200 {
		t.Fatalf("local agent without sign-in: %d", c)
	}
	if c := call("192.168.1.20:5000", ""); c != 401 {
		t.Fatalf("remote without sign-in: %d", c)
	}
	if c := call("192.168.1.20:5000", fp.Token(map[string]any{"email": "eve@evil.com"})); c != 401 {
		t.Fatalf("outsider: %d", c)
	}
	if c := call("192.168.1.20:5000", fp.Token(map[string]any{"email": "ana@acme.com"})); c != 200 {
		t.Fatalf("signed-in user: %d", c)
	}
	if upstreamAuth != "" {
		t.Fatal("user token leaked to the model backend")
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), `"user":"ana@acme.com"`) || !strings.Contains(string(b), `"auth.deny"`) {
		t.Fatalf("audit missing user/deny: %s", b)
	}
}
