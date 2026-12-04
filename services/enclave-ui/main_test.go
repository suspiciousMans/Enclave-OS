package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	enclaveharness "github.com/suspiciousMans/enclave-os/services/harness"
)

// testServer builds a console against a throwaway tree, the same way the image
// or the demo lays one out, so the tests exercise the real config paths.
func testServer(t *testing.T) (*Server, Config, string) {
	t.Helper()
	dir := t.TempDir()
	tok := filepath.Join(dir, "ui", "admin-token")
	cfg := Config{
		Listen:       "127.0.0.1:0",
		Gateway:      "http://127.0.0.1:1", // nothing listens; the console must not care
		AgentsDir:    filepath.Join(dir, "agents"),
		ModelsDir:    filepath.Join(dir, "models"),
		HardwareEnv:  filepath.Join(dir, "hardware.env"),
		AuditLogs:    []string{filepath.Join(dir, "audit.jsonl")},
		PolicyRoot:   dir,
		PacksDir:     filepath.Join(dir, "packs"),
		BackupStamp:  filepath.Join(dir, "backup", "last"),
		BackupConfig: filepath.Join(dir, "backup.json"),
		ClientJSON:   filepath.Join(dir, "client.json"),
		HarnessDir:   filepath.Join(dir, "harness"),
		HarnessKey:   filepath.Join(dir, "harness.pub"),
		AllowHosts:   []string{"gateway.enclave"},
		TokenFile:    tok,
		SessionKey:   filepath.Join(dir, "ui", "session-key"),
		FleetToken:   filepath.Join(dir, "fleet", "admin-token"),
	}
	for _, d := range []string{"agents", "models", "harness", "packs"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return s, cfg, s.token
}

func do(h http.Handler, method, path, body string, hdr map[string]string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, path, nil)
	} else {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func signIn(t *testing.T, h http.Handler, token string) *http.Cookie {
	t.Helper()
	w := do(h, "POST", "/api/session", `{"token":"`+token+`"}`,
		map[string]string{"Content-Type": "application/json", "Origin": "http://example.com"})
	if w.Code == http.StatusForbidden {
		// httptest's host is "example.com", so a matching Origin is this one.
		w = do(h, "POST", "/api/session", `{"token":"`+token+`"}`,
			map[string]string{"Content-Type": "application/json", "Sec-Fetch-Site": "same-origin"})
	}
	if w.Code != http.StatusOK {
		t.Fatalf("sign-in: %d %s", w.Code, w.Body.String())
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == "enclave_ui" {
			return c
		}
	}
	t.Fatal("sign-in set no session cookie")
	return nil
}

func TestSignInNeedsTheToken(t *testing.T) {
	s, _, token := testServer(t)
	h := s.Handler()
	if len(token) < 32 {
		t.Fatalf("generated token is too short: %q", token)
	}
	// A wrong token must not sign anyone in.
	w := do(h, "POST", "/api/session", `{"token":"nope"}`,
		map[string]string{"Sec-Fetch-Site": "same-origin"})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: got %d, want 401", w.Code)
	}
	// Cross-site writes are refused before the token is even looked at.
	w = do(h, "POST", "/api/session", `{"token":"`+token+`"}`,
		map[string]string{"Origin": "http://evil.example"})
	if w.Code != http.StatusForbidden {
		t.Fatalf("foreign origin: got %d, want 403", w.Code)
	}
	c := signIn(t, h, token)
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie must be HttpOnly+SameSite=Strict, got %+v", c)
	}
}

func TestAPIRequiresASession(t *testing.T) {
	s, _, token := testServer(t)
	h := s.Handler()
	for _, p := range []string{"/api/overview", "/api/audit", "/api/harness", "/api/fleet/devices"} {
		if w := do(h, "GET", p, "", nil); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s without a session: got %d, want 401", p, w.Code)
		}
	}
	c := signIn(t, h, token)
	if w := do(h, "GET", "/api/overview", "", nil, c); w.Code != http.StatusOK {
		t.Fatalf("/api/overview: %d %s", w.Code, w.Body.String())
	}
	// A signed-in session still may not be driven from another origin.
	if w := do(h, "POST", "/api/chat", `{}`, map[string]string{"Origin": "http://evil.example"}, c); w.Code != http.StatusForbidden {
		t.Fatalf("cross-site chat: got %d, want 403", w.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	s, _, _ := testServer(t)
	w := do(s.Handler(), "GET", "/healthz", "", nil)
	csp := w.Header().Get("Content-Security-Policy")
	for _, must := range []string{"default-src 'none'", "frame-ancestors 'none'", "script-src 'self'"} {
		if !strings.Contains(csp, must) {
			t.Fatalf("CSP missing %q: %s", must, csp)
		}
	}
	if w.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("X-Frame-Options: %q", w.Header().Get("X-Frame-Options"))
	}
}

func TestAllowlistRefusesOffBoxEgress(t *testing.T) {
	a := newAllowlist([]string{"gateway.enclave", "Fleet.Enclave."})
	cases := []struct {
		host string
		ok   bool
	}{
		{"127.0.0.1", true},
		{"::1", true},
		{"localhost", true},
		{"gateway.enclave", true}, // named in allow_hosts (resolves nowhere, so only host-set is checked here)
		{"fleet.enclave", true},   // config case/whitespace normalised
		{"8.8.8.8", false},        // an address literal off-box
		{"2001:4860:4860::8888", false},
		{"evil.example", false}, // not named
		{"", false},
	}
	for _, c := range cases {
		err := a.check(t.Context(), c.host)
		// Named hosts are resolved, which fails in a sandbox without DNS: the
		// point of the assertion is the allow_hosts decision, not DNS.
		if c.ok && err != nil && strings.Contains(err.Error(), "not in allow_hosts") {
			t.Fatalf("%q should be allowed by allow_hosts: %v", c.host, err)
		}
		if !c.ok && err == nil {
			t.Fatalf("%q should be refused", c.host)
		}
	}
}

func TestHarnessContract(t *testing.T) {
	// Hermetic PATH: the console checks the CLI that `enclave` resolves to, so
	// the test decides what that is instead of inheriting the developer's.
	tools := t.TempDir()
	t.Setenv("PATH", tools)
	s, cfg, _ := testServer(t)
	// No bundle: the contract checks must say so rather than pass by default.
	h := s.harness()
	if h.Present {
		t.Fatal("empty harness dir must not report a bundle")
	}
	for _, c := range h.Checks {
		if c.OK && (c.Name == "Harness bundle installed" || c.Name == "Bundle is signed" || c.Name == "Contract version" ||
			c.Name == "Deployed agents match" || c.Name == "Harness CLI on PATH") {
			t.Fatalf("no bundle, but %q passed", c.Name)
		}
	}

	write := func(name, body string) {
		p := filepath.Join(cfg.HarnessDir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("agents/intake.json", `{"name":"intake"}`)
	write("agents/reports.json", `{"name":"reports"}`)
	write("bin/enclave", "#!/bin/sh\necho enclave-test 0.1.0\n")
	write(enclaveharness.ManifestFile, `{"os_contract":2,"version":"2.4.0","entry":"bin/enclave","agents":["intake","reports"]}`)
	checks := func(v HarnessView) map[string]ContractCheck {
		m := map[string]ContractCheck{}
		for _, c := range v.Checks {
			m[c.Name] = c
		}
		return m
	}

	// The bundle exists but the box has no trust anchor: signed must fail.
	pub, priv, err := enclaveharness.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	h = s.harness()
	if c := checks(h)["Bundle is signed"]; c.OK || !strings.Contains(c.Detail, "trust anchor") {
		t.Fatalf("no pinned key should fail signing: %+v", c)
	}

	// Pin the key, sign: now it passes, and says which key it trusts.
	os.WriteFile(cfg.HarnessKey, []byte(enclaveharness.KeyID(pub)+"\n"), 0o644)
	if c := checks(s.harness())["Bundle is signed"]; c.OK {
		t.Fatalf("a non-key file must not be accepted as a trust anchor: %+v", c)
	}
	os.WriteFile(cfg.HarnessKey, []byte(base64key(pub)+"\n"), 0o644)
	if c := checks(s.harness())["Bundle is signed"]; c.OK {
		t.Fatalf("unsigned bundle must fail after pinning: %+v", c)
	}
	signed, _, err := enclaveharness.Sign(cfg.HarnessDir, priv)
	if err != nil {
		t.Fatal(err)
	}
	// Install what the bundle declares, as enclave-harness does: the console
	// holds these deployed copies to the signed hashes too.
	for _, name := range []string{"intake", "reports"} {
		b, err := os.ReadFile(filepath.Join(cfg.HarnessDir, "agents", name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfg.AgentsDir, name+".json"), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cli, err := os.ReadFile(filepath.Join(cfg.HarnessDir, "bin", "enclave"))
	if err != nil {
		t.Fatal(err)
	}
	deployedCLI := filepath.Join(tools, "enclave")
	if err := os.WriteFile(deployedCLI, cli, 0o755); err != nil {
		t.Fatal(err)
	}

	h = s.harness()
	if !h.Present || h.Version != "2.4.0" || len(h.Bundled) != 2 {
		t.Fatalf("bundle not read: %+v", h)
	}
	ok := checks(h)
	for _, want := range []string{"Harness bundle installed", "Contract version", "Bundle is signed", "Deployed agents match", "Harness CLI on PATH"} {
		if !ok[want].OK {
			t.Fatalf("check %q should pass: %+v", want, ok[want])
		}
	}
	if !strings.Contains(ok["Bundle is signed"].Detail, enclaveharness.KeyID(pub)) {
		t.Fatalf("signature detail should name the pinned key: %q", ok["Bundle is signed"].Detail)
	}

	if h.CliVersion != "enclave-test 0.1.0" {
		t.Fatalf("deployed CLI should answer --version: %+v", h.Cli)
	}

	// The deployed CLI on PATH must match the bundle too, and the failure must
	// land on the CLI check rather than under the signature's label.
	if err := os.WriteFile(deployedCLI, []byte("#!/bin/sh\necho pwned\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	all := checks(s.harness())
	if !all["Bundle is signed"].OK {
		t.Fatalf("the bundle tree still verifies; only the deployed CLI is wrong: %+v", all["Bundle is signed"])
	}
	if c := all["Harness CLI on PATH"]; c.OK || !strings.Contains(c.Detail, deployedCLI) {
		t.Fatalf("a modified deployed CLI must fail the CLI check: %+v", c)
	}
	if err := os.WriteFile(deployedCLI, cli, 0o755); err != nil {
		t.Fatal(err)
	}

	// A CLI that is present but not executable must name that cause, with the
	// same message `enclave-harness status` gives: both use CheckCLI.
	if err := os.Chmod(deployedCLI, 0o644); err != nil {
		t.Fatal(err)
	}
	all = checks(s.harness())
	if !all["Bundle is signed"].OK || !all["Deployed agents match"].OK {
		t.Fatalf("a non-executable CLI must not fail the other checks: %+v", all)
	}
	if c := all["Harness CLI on PATH"]; c.OK || !strings.Contains(c.Detail, "not executable") {
		t.Fatalf("a non-executable CLI must fail with its own cause: %+v", c)
	}
	if got, want := all["Harness CLI on PATH"].Detail, signed.CheckCLI(deployedCLI).Error(); got != want {
		t.Fatalf("console and status must give the same CLI verdict:\n console: %s\n status:  %s", got, want)
	}
	if err := os.Chmod(deployedCLI, 0o755); err != nil {
		t.Fatal(err)
	}

	// A CLI that exists but does not answer --version is not a pass.
	if err := os.WriteFile(deployedCLI, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	all = checks(s.harness())
	if !all["Bundle is signed"].OK || all["Harness CLI on PATH"].OK {
		t.Fatalf("a CLI that fails --version must fail only the CLI check: %+v", all)
	}
	if err := os.WriteFile(deployedCLI, cli, 0o755); err != nil {
		t.Fatal(err)
	}

	// A missing CLI is the same cause and message as `status`: CheckCLI("").
	if err := os.Remove(deployedCLI); err != nil {
		t.Fatal(err)
	}
	all = checks(s.harness())
	if !all["Bundle is signed"].OK || !all["Deployed agents match"].OK {
		t.Fatalf("a missing CLI must not fail the other checks: %+v", all)
	}
	if c := all["Harness CLI on PATH"]; c.OK || !strings.Contains(c.Detail, "not installed") {
		t.Fatalf("a missing CLI must fail with its own cause: %+v", c)
	}
	if got, want := all["Harness CLI on PATH"].Detail, signed.CheckCLI("").Error(); got != want {
		t.Fatalf("console and status must give the same missing-CLI verdict:\n console: %s\n status:  %s", got, want)
	}
	if err := os.WriteFile(deployedCLI, cli, 0o755); err != nil {
		t.Fatal(err)
	}

	// The deployed copy the gateway reads must match the bundle, or the page
	// would say "signed" while policy runs different bytes. The failure belongs
	// to the deployed-agents check, and must be the same message status gives.
	deployed := filepath.Join(cfg.AgentsDir, "intake.json")
	if err := os.WriteFile(deployed, []byte(`{"name":"intake","data_class":"public"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	all = checks(s.harness())
	if !all["Bundle is signed"].OK || !all["Harness CLI on PATH"].OK {
		t.Fatalf("a tampered deployed agent must not fail the other checks: %+v", all)
	}
	if c := all["Deployed agents match"]; c.OK || !strings.Contains(c.Detail, "intake.json") {
		t.Fatalf("a modified deployed agent manifest must fail the deployed-agents check: %+v", c)
	}
	if got, want := all["Deployed agents match"].Detail, signed.CheckAgents(cfg.AgentsDir).Error(); got != want {
		t.Fatalf("console and status must give the same agent verdict:\n console: %s\n status:  %s", got, want)
	}
	if err := os.WriteFile(deployed, []byte(`{"name":"intake"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if c := checks(s.harness())["Deployed agents match"]; !c.OK {
		t.Fatalf("restoring the deployed bytes should verify again: %+v", c)
	}

	// The signature covers every file, not just harness.json: a changed agent
	// manifest, or an extra one, must break the check.
	write("agents/reports.json", `{"name":"reports","data_class":"public"}`)
	if c := checks(s.harness())["Bundle is signed"]; c.OK || !strings.Contains(c.Detail, "agents/reports.json") {
		t.Fatalf("a modified agent manifest must not verify: %+v", c)
	}
	write("agents/reports.json", `{"name":"reports"}`)
	all = checks(s.harness())
	if !all["Bundle is signed"].OK || !all["Deployed agents match"].OK {
		t.Fatalf("restoring the signed bytes should verify again: %+v", all)
	}
	write("agents/extra.json", `{"name":"extra"}`)
	if c := checks(s.harness())["Bundle is signed"]; c.OK || !strings.Contains(c.Detail, "does not list") {
		t.Fatalf("an unlisted file must not verify: %+v", c)
	}
	if err := os.Remove(filepath.Join(cfg.HarnessDir, "agents", "extra.json")); err != nil {
		t.Fatal(err)
	}

	// Editing the manifest after signing must break it again.
	write(enclaveharness.ManifestFile, `{"os_contract":1,"version":"2.4.1"}`)
	all = checks(s.harness())
	if c := all["Bundle is signed"]; c.OK {
		t.Fatalf("a modified manifest must not verify: %+v", c)
	}
	if c := all["Deployed agents match"]; c.OK {
		t.Fatalf("deployed agents cannot be trusted under a broken bundle: %+v", c)
	}

	// A bundle from the future is refused, not half-run.
	write(enclaveharness.ManifestFile, `{"os_contract":99,"version":"9.0.0"}`)
	h = s.harness()
	if c := checks(h)["Contract version"]; c.OK {
		t.Fatalf("contract v99 must not pass on a v%d box", ContractVersion)
	}
}

func base64key(pub []byte) string { return base64.StdEncoding.EncodeToString(pub) }

func TestBackupWithoutStampIsNeverNotZeroTime(t *testing.T) {
	s, cfg, _ := testServer(t)
	if err := os.WriteFile(cfg.BackupConfig, []byte(`{"destination":"off"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	v := s.backup()
	if v.Last != nil || v.AgeHours != 0 {
		t.Fatalf("a machine that never backed up must say so, not 0001-01-01: %+v", v)
	}
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"last"`) {
		t.Fatalf("zero backup time must be omitted from JSON: %s", b)
	}

	// A stamp is a real backup: its age is measured, and its name is shown.
	if err := os.MkdirAll(filepath.Dir(cfg.BackupStamp), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.BackupStamp, []byte("/var/backups/enclave-x.ebk\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := s.now
	s.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	defer func() { s.now = old }()
	v = s.backup()
	if v.Last == nil || v.AgeHours < 1.9 || v.AgeHours > 2.1 || v.Latest == "" {
		t.Fatalf("stamped backup: %+v", v)
	}
}

func TestOverviewDescribesThisMachine(t *testing.T) {
	s, cfg, token := testServer(t)
	// An agent manifest and a hardware.env, as the boot would have written them.
	os.WriteFile(filepath.Join(cfg.AgentsDir, "analyst.json"), []byte(`{
	  "name":"analyst","image":"ghcr.io/x@sha256:`+strings.Repeat("a", 64)+`","command":["a"],
	  "model":"local/default","data_class":"local-only","isolation":"gvisor"}`), 0o644)
	os.WriteFile(cfg.HardwareEnv, []byte("ENCLAVE_ACCEL=cpu\nENCLAVE_MODEL=test.gguf\nENCLAVE_CTX=4096\nENCLAVE_RAM_GB=8\n"), 0o644)

	h := s.Handler()
	c := signIn(t, h, token)
	w := do(h, "GET", "/api/overview", "", nil, c)
	if w.Code != http.StatusOK {
		t.Fatalf("overview: %d %s", w.Code, w.Body.String())
	}
	var ov Overview
	if err := json.Unmarshal(w.Body.Bytes(), &ov); err != nil {
		t.Fatalf("overview json: %v", err)
	}
	if ov.Engine.Model != "test.gguf" || ov.Engine.Accel != "cpu" || ov.Engine.Ctx != 4096 {
		t.Fatalf("engine not read from hardware.env: %+v", ov.Engine)
	}
	if len(ov.Agents) != 1 || ov.Agents[0].Name != "analyst" || ov.Agents[0].Class != "local-only" {
		t.Fatalf("agents not read from manifests: %+v", ov.Agents)
	}
	if ov.Host.Name == "" || ov.Host.Version != version {
		t.Fatalf("host: %+v", ov.Host)
	}
	// A missing audit log is reported as an empty chain, not an error.
	if !ov.Audit.Verified || ov.Audit.Entries != 0 {
		t.Fatalf("audit without a log: %+v", ov.Audit)
	}
}
