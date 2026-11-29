package fleet

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/suspiciousMans/enclave-os/services/oidc/oidctest"
)

func TestDashboardSSO(t *testing.T) {
	fp := oidctest.New("fleet")
	defer fp.Close()
	dir := t.TempDir()
	st, _ := OpenStore(filepath.Join(dir, "fleet.json"))
	srv := &Server{Store: st, AdminToken: "adm"}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	cfg := filepath.Join(dir, "sso.json")
	os.WriteFile(cfg, []byte(`{"provider":"oidc","issuer":"`+fp.URL+`","client_id":"fleet","redirect_url":"`+ts.URL+`/auth/callback","allowed_domains":["acme.com"]}`), 0o600)
	var err error
	if srv.SSO, err = LoadAdminSSO(cfg, filepath.Join(dir, "key")); err != nil {
		t.Fatal(err)
	}
	// Handler was built before SSO was set; rebuild.
	ts.Config.Handler = srv.Handler()

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	fp.NextClaims = map[string]any{"email": "eve@evil.com"}
	resp, err := c.Get(ts.URL + "/login?go=1&next=/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(b), "not in an allowed domain") {
		t.Fatalf("outsider not refused: %s", b)
	}
	fp.NextClaims = map[string]any{"email": "ana@acme.com"}
	resp, _ = c.Get(ts.URL + "/")
	b, _ = io.ReadAll(resp.Body)
	if !strings.Contains(string(b), "Sign in with") {
		t.Fatalf("anonymous dashboard should show sign-in: %s", b)
	}
	resp, _ = c.Get(ts.URL + "/login?go=1&next=/")
	b, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(b), "ana@acme.com") || !strings.Contains(string(b), "Machines") {
		t.Fatalf("SSO sign-in failed: %d %s", resp.StatusCode, b)
	}
	// Open redirects are refused.
	if safeNext("//evil.example") != "/" || safeNext("https://evil") != "/" || safeNext("/devices/x") != "/devices/x" {
		t.Fatal("safeNext")
	}
}
