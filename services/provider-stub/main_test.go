package main

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func stub(t *testing.T) (*httptest.Server, *server) {
	t.Helper()
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	os.WriteFile(key, []byte("sk-standin\n"), 0o600)
	s := &server{name: "provider.enclave", key: "sk-standin"}
	m := http.NewServeMux()
	m.HandleFunc("POST /v1/chat/completions", s.chat)
	m.HandleFunc("POST /v1/messages", s.chat)
	m.HandleFunc("GET /stats", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"requests": s.requests.Load()})
	})
	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)
	return srv, s
}

func TestRequiresTheGatewayKey(t *testing.T) {
	srv, _ := stub(t)
	resp, err := http.Post(srv.URL+"/v1/chat/completions", "application/json",
		strings.NewReader(`{"model":"claude-x","messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no key: got %d, want 401", resp.StatusCode)
	}
}

func TestStreamsAndNamesItself(t *testing.T) {
	srv, _ := stub(t)
	req, _ := http.NewRequest("POST", srv.URL+"/v1/chat/completions",
		strings.NewReader(`{"model":"claude-haiku-4-5","stream":true}`))
	req.Header.Set("Authorization", "Bearer sk-standin")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get("X-Provider"); got != "provider.enclave" {
		t.Fatalf("X-Provider = %q", got)
	}
	var text strings.Builder
	done := false
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		line := strings.TrimPrefix(sc.Text(), "data: ")
		if line == "[DONE]" {
			done = true
			continue
		}
		if line == "" || !strings.HasPrefix(sc.Text(), "data: ") {
			continue
		}
		var chunk struct {
			Model   string `json:"model"`
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(line), &chunk); err != nil {
			t.Fatalf("chunk %q: %v", line, err)
		}
		for _, c := range chunk.Choices {
			text.WriteString(c.Delta.Content)
		}
	}
	if !done {
		t.Fatal("stream ended without [DONE]")
	}
	got := text.String()
	if !strings.Contains(got, "provider.enclave") || !strings.Contains(got, "local stand-in") {
		t.Fatalf("answer should name the stand-in provider: %q", got)
	}
	if !strings.Contains(got, "claude-haiku-4-5") {
		t.Fatalf("answer should name the model it was asked for: %q", got)
	}
}

func TestNonStreamShape(t *testing.T) {
	srv, s := stub(t)
	req, _ := http.NewRequest("POST", srv.URL+"/v1/messages", strings.NewReader(`{"model":"m1"}`))
	req.Header.Set("Authorization", "Bearer sk-standin")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body struct {
		Choices []struct {
			Message struct{ Content, Role string } `json:"message"`
		} `json:"choices"`
		SystemFingerprint string `json:"system_fingerprint"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if len(body.Choices) != 1 || body.Choices[0].Message.Role != "assistant" {
		t.Fatalf("unexpected shape: %+v", body)
	}
	if body.SystemFingerprint == "" || s.requests.Load() != 1 {
		t.Fatalf("fingerprint=%q requests=%d", body.SystemFingerprint, s.requests.Load())
	}
}
