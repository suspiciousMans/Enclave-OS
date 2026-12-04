package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/suspiciousMans/enclave-os/services/audit"
)

func testConfig(local, cloud string) *Config {
	cu, err := url.Parse(cloud)
	if err != nil {
		panic(err)
	}
	return &Config{
		DefaultDataClass: ClassLocalOnly,
		CloudAllowedFor:  []string{ClassPublic},
		FallbackModel:    "local/qwen",
		Backends: map[string]Backend{
			"local": {BaseURL: local + "/v1", Local: true, StripPrefix: "local/"},
			"cloud": {BaseURL: cloud + "/v1"},
		},
		Routes: []Route{{Model: "local/*", Backend: "local"}, {Model: "claude-*", Backend: "cloud"}},
		Egress: &Egress{Allow: []string{cu.Host}},
	}
}

func TestEgressAllowNormalised(t *testing.T) {
	write := func(body string) string {
		p := filepath.Join(t.TempDir(), "gateway.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	base := `"backends":{"local":{"base_url":"http://127.0.0.1:1/v1","local":true}},"routes":[{"model":"local/*","backend":"local"}]`

	if _, err := LoadConfig(write(`{` + base + `,"egress":{"allow":[" "]}}`)); err == nil || !strings.Contains(err.Error(), "egress.allow") {
		t.Fatalf("a blank allow entry must be rejected: %v", err)
	}
	c, err := LoadConfig(write(`{` + base + `,"egress":{"allow":[" API.Example.COM:443 ","api.example.com:443"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Egress.Allow) != 1 || c.Egress.Allow[0] != "api.example.com:443" {
		t.Fatalf("allow list not normalised: %v", c.Egress.Allow)
	}
	if err := c.Attest(mustURL(t, "https://api.example.com:443/v1")); err != nil {
		t.Fatalf("a normalised entry should attest: %v", err)
	}
	if err := c.Attest(mustURL(t, "https://other.example:443/v1")); err == nil {
		t.Fatal("an unlisted target must be refused")
	}
}

func TestDecide(t *testing.T) {
	c := testConfig("http://l", "http://c")
	if d := c.Decide("claude-x", ClassPublic); d.BackendName != "cloud" || d.Rerouted {
		t.Fatalf("public should go to cloud: %+v", d)
	}
	if d := c.Decide("claude-x", ""); d.BackendName != "local" || !d.Rerouted || d.UpstreamModel() != "qwen" {
		t.Fatalf("default class should fall back local: %+v", d)
	}
	c.FallbackModel = ""
	if d := c.Decide("claude-x", ClassInternal); d.Denied == "" {
		t.Fatal("internal data should be denied cloud with no fallback")
	}
	if d := c.Decide("gpt-x", ClassPublic); d.Denied == "" {
		t.Fatal("unrouted model should be denied")
	}
}

// TestProxyKeysAndAudit covers the contract the sandbox relies on: the
// manifest decides who the caller is and what may leave the box, provider keys
// are injected here and never seen by the caller, and every decision — and the
// round trip that followed it — is in the hash-chained log.
func TestProxyKeysAndAudit(t *testing.T) {
	var gotAuth, gotModel, gotPath string
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotPath = r.Header.Get("Authorization"), r.URL.Path
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		gotModel, _ = m["model"].(string)
		io.WriteString(w, `{"ok":true}`)
	}))
	defer cloud.Close()
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		gotModel, _ = m["model"].(string)
		gotAuth = r.Header.Get("Authorization")
		io.WriteString(w, `{"ok":"local"}`)
	}))
	defer local.Close()

	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key")
	os.WriteFile(keyFile, []byte("sk-secret\n"), 0o600)
	// Manifests are the authority: "intake" may use providers, "analyst" is
	// local-only, and anyone else is unregistered.
	agents := filepath.Join(dir, "agents")
	os.MkdirAll(agents, 0o700)
	os.WriteFile(filepath.Join(agents, "intake.json"), []byte(`{"name":"intake","data_class":"public","image":"x"}`), 0o600)
	os.WriteFile(filepath.Join(agents, "analyst.json"), []byte(`{"name":"analyst","data_class":"local-only","image":"x"}`), 0o600)

	cfg := testConfig(local.URL, cloud.URL)
	cfg.AgentsDir = agents
	b := cfg.Backends["cloud"]
	b.APIKeyFile = keyFile
	cfg.Backends["cloud"] = b
	logPath := filepath.Join(dir, "audit.jsonl")
	a, _ := audit.Open(logPath)
	s, _ := NewServer(cfg, a)
	gw := httptest.NewServer(s)
	defer gw.Close()

	post := func(agent, class string) *http.Response {
		req, _ := http.NewRequest("POST", gw.URL+"/v1/chat/completions", strings.NewReader(`{"model":"claude-x","messages":[]}`))
		req.Header.Set("X-Enclave-Agent", agent)
		req.Header.Set("Authorization", "Bearer agent-should-not-leak")
		if class != "" {
			req.Header.Set("X-Enclave-Data-Class", class)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// A public agent asking for a provider gets one, with our key.
	post("intake", ClassPublic).Body.Close()
	if gotAuth != "Bearer sk-secret" || gotModel != "claude-x" || gotPath != "/v1/chat/completions" {
		t.Fatalf("cloud call wrong: auth=%q model=%q path=%q", gotAuth, gotModel, gotPath)
	}
	// No class on the request: the manifest's class applies.
	post("intake", "").Body.Close()
	if gotModel != "claude-x" || gotAuth != "Bearer sk-secret" {
		t.Fatalf("manifest class should allow the provider: model=%q auth=%q", gotModel, gotAuth)
	}
	// A local-only agent cannot talk its way onto a provider by claiming public.
	post("analyst", ClassPublic).Body.Close()
	if gotModel != "qwen" || gotAuth != "" {
		t.Fatalf("local-only agent reached a provider: model=%q auth=%q", gotModel, gotAuth)
	}
	// Neither can a caller with no manifest at all.
	post("stranger", ClassPublic).Body.Close()
	if gotModel != "qwen" || gotAuth != "" {
		t.Fatalf("unregistered caller reached a provider: model=%q auth=%q", gotModel, gotAuth)
	}

	// With the log closed, data must not leave: no record, no egress.
	a.Close()
	if resp := post("intake", ClassPublic); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("audit failure should stop egress, got %d", resp.StatusCode)
	}
	resp := post("analyst", "")
	resp.Body.Close()
	if resp.StatusCode == http.StatusServiceUnavailable {
		t.Fatal("a local-only request should still be served when the log is unwritable")
	}

	// 4 routed requests, 2 of them to a provider and so followed by an
	// egress.result, plus 2 refused widenings.
	var actions []string
	n := 0
	if err := audit.Verify(logPath, func(e audit.Entry) {
		n++
		actions = append(actions, e.Action)
	}); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
	if n != 8 {
		t.Fatalf("audit entries: n=%d want 8 (%v)", n, actions)
	}
	count := map[string]int{}
	for _, a := range actions {
		count[a]++
	}
	if count["model.route"] != 4 || count["class.widen-refused"] != 2 || count["egress.result"] != 2 {
		t.Fatalf("audit actions: %v", count)
	}
}

// TestAttestedEgress is the fail-closed rule at the edge of the box: a cloud
// target that was never attested is refused before any connection, even when
// the data class allows cloud and the endpoint would have answered.
func TestAttestedEgress(t *testing.T) {
	var allowedCalls, blockedCalls atomic.Int64
	allowed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowedCalls.Add(1)
		w.Header().Set("X-Provider", "allowed")
		io.WriteString(w, `{"ok":true}`)
	}))
	defer allowed.Close()
	// This one is healthy and reachable: only the allowlist can stop it.
	blocked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blockedCalls.Add(1)
		io.WriteString(w, `{"ok":"should never be seen"}`)
	}))
	defer blocked.Close()

	agents := t.TempDir()
	os.WriteFile(filepath.Join(agents, "intake.json"), []byte(`{"name":"intake","data_class":"public","image":"x"}`), 0o600)

	cfg := testConfig(allowed.URL, allowed.URL)
	cfg.AgentsDir = agents
	cfg.Backends["other"] = Backend{BaseURL: blocked.URL + "/v1"}
	cfg.Routes = append(cfg.Routes, Route{Model: "gpt-*", Backend: "other"})
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	a, _ := audit.Open(logPath)
	s, _ := NewServer(cfg, a)
	gw := httptest.NewServer(s)
	defer gw.Close()

	ask := func(model string) (*http.Response, string) {
		req, _ := http.NewRequest("POST", gw.URL+"/v1/chat/completions", strings.NewReader(`{"model":"`+model+`","messages":[]}`))
		req.Header.Set("X-Enclave-Agent", "intake")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}

	// Attested: the request leaves and comes back, and the log records both.
	resp, body := ask("claude-x")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Enclave-Backend") != "cloud" {
		t.Fatalf("attested cloud call: %d %q", resp.StatusCode, body)
	}
	if allowedCalls.Load() != 1 {
		t.Fatalf("provider calls = %d", allowedCalls.Load())
	}

	// Unattested: refused fail-closed, and the healthy endpoint is never dialled.
	resp, body = ask("gpt-x")
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unattested target: got %d, want 503 (%s)", resp.StatusCode, body)
	}
	if !strings.Contains(body, "not attested") {
		t.Fatalf("refusal should say why: %s", body)
	}
	if blockedCalls.Load() != 0 {
		t.Fatalf("an unattested target was dialled %d time(s)", blockedCalls.Load())
	}

	// No allowlist at all is not "allow everything": it is no cloud egress.
	cfg.Egress = nil
	if err := cfg.Attest(mustURL(t, allowed.URL)); err == nil {
		t.Fatal("an empty egress allowlist must refuse every cloud target")
	}

	var actions []string
	if err := audit.Verify(logPath, func(e audit.Entry) {
		actions = append(actions, e.Action)
		if e.Action == "egress.refused" {
			if e.Data["host"] == "" || e.Data["denied"] == nil {
				t.Errorf("egress.refused without host/denied: %v", e.Data)
			}
		}
		if e.Action == "egress.result" {
			if e.Data["served"] != true || e.Data["status"] != float64(200) {
				t.Errorf("egress.result should record the 200: %v", e.Data)
			}
		}
	}); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
	want := []string{"model.route", "egress.result", "egress.refused"}
	if strings.Join(actions, ",") != strings.Join(want, ",") {
		t.Fatalf("audit actions: got %v, want %v", actions, want)
	}
}

func TestAttestRequiresHTTPS(t *testing.T) {
	c := &Config{Egress: &Egress{Allow: []string{"api.example.com", "127.0.0.1:8082"}}}
	if err := c.Attest(mustURL(t, "https://api.example.com/v1")); err != nil {
		t.Fatalf("https to an allowed host must pass: %v", err)
	}
	if err := c.Attest(mustURL(t, "http://api.example.com/v1")); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("plain http to a remote host must be refused: %v", err)
	}
	if err := c.Attest(mustURL(t, "http://127.0.0.1:8082/v1")); err != nil {
		t.Fatalf("loopback http (the demo stand-in) must pass: %v", err)
	}
	if err := c.Attest(nil); err == nil {
		t.Fatal("a nil target must be refused")
	}
}

// TestClientGatewayConfigsAttestTheirProviders is the regression for the
// fail-closed egress default: a client image that routes to a provider must
// name that provider in egress.allow, or its cloud path is refused and the
// client cannot use the keys it was given.
func TestClientGatewayConfigsAttestTheirProviders(t *testing.T) {
	paths, err := filepath.Glob("../../clients/*/rootfs/etc/enclave/gateway.json")
	if err != nil || len(paths) == 0 {
		t.Fatalf("no client gateway configs found: %v", err)
	}
	for _, p := range paths {
		c, err := LoadConfig(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		for name, b := range c.Backends {
			if b.Local {
				continue
			}
			u, err := url.Parse(b.BaseURL)
			if err != nil {
				t.Fatalf("%s: backend %s: %v", p, name, err)
			}
			if err := c.Attest(u); err != nil {
				t.Errorf("%s: backend %s is routed but never attested: %v", p, name, err)
			}
		}
		// The request path itself: a public request for a cloud model picks a
		// provider backend and passes attestation, and a local-only one does not.
		if d := c.Decide("claude-haiku-5-5", ClassLocalOnly); d.Denied == "" && !d.Backend.Local {
			t.Errorf("%s: a local-only request was routed to %s", p, d.BackendName)
		}
		d := c.Decide("claude-haiku-5-5", ClassPublic)
		if d.Denied != "" {
			t.Errorf("%s: a public request was denied: %s", p, d.Denied)
		}
		if d.Backend.Local {
			t.Fatalf("%s: a public request should pick the provider, not local", p)
		}
		u, err := url.Parse(d.Backend.BaseURL)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Attest(u); err != nil {
			t.Errorf("%s: the provider it routes to is not attested: %v", p, err)
		}
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
