package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/suspiciousMans/enclave-os/services/audit"
)

func testConfig(local, cloud string) *Config {
	return &Config{
		DefaultDataClass: ClassLocalOnly,
		CloudAllowedFor:  []string{ClassPublic},
		FallbackModel:    "local/qwen",
		Backends: map[string]Backend{
			"local": {BaseURL: local + "/v1", Local: true, StripPrefix: "local/"},
			"cloud": {BaseURL: cloud + "/v1"},
		},
		Routes: []Route{{Model: "local/*", Backend: "local"}, {Model: "claude-*", Backend: "cloud"}},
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
	cfg := testConfig(local.URL, cloud.URL)
	b := cfg.Backends["cloud"]
	b.APIKeyFile = keyFile
	cfg.Backends["cloud"] = b
	logPath := filepath.Join(dir, "audit.jsonl")
	a, _ := audit.Open(logPath)
	s, _ := NewServer(cfg, a)
	gw := httptest.NewServer(s)
	defer gw.Close()

	post := func(class string) *http.Response {
		req, _ := http.NewRequest("POST", gw.URL+"/v1/chat/completions", strings.NewReader(`{"model":"claude-x","messages":[]}`))
		req.Header.Set("X-Enclave-Agent", "intake")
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

	post(ClassPublic).Body.Close()
	if gotAuth != "Bearer sk-secret" || gotModel != "claude-x" || gotPath != "/v1/chat/completions" {
		t.Fatalf("cloud call wrong: auth=%q model=%q path=%q", gotAuth, gotModel, gotPath)
	}
	post("").Body.Close()
	if gotModel != "qwen" || gotAuth != "" {
		t.Fatalf("local fallback wrong: model=%q auth=%q", gotModel, gotAuth)
	}

	a.Close()
	n := 0
	if err := audit.Verify(logPath, func(e audit.Entry) { n++ }); err != nil || n != 2 {
		t.Fatalf("audit: n=%d err=%v", n, err)
	}
}
