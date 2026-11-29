// enclave-gateway is the single model endpoint on an Enclave OS box. Agents
// talk OpenAI-compatible HTTP to it; it decides per request whether the call
// runs on a local engine or may go to a provider, injects provider keys (which
// agents never see), and writes every decision to the audit log.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"

	"github.com/suspiciousMans/enclave-os/services/audit"
	"github.com/suspiciousMans/enclave-os/services/oidc"
)

const maxBody = 32 << 20

type Server struct {
	cfg   *Config
	audit *audit.Log
	keys  map[string]string
	sso   *oidc.Provider
}

func NewServer(cfg *Config, a *audit.Log) (*Server, error) {
	s := &Server{cfg: cfg, audit: a, keys: map[string]string{}}
	for name, b := range cfg.Backends {
		if b.APIKeyFile == "" {
			continue
		}
		k, err := os.ReadFile(b.APIKeyFile)
		if err != nil {
			log.Printf("backend %s: no key (%v); calls to it will fail upstream", name, err)
			continue
		}
		s.keys[name] = strings.TrimSpace(string(k))
	}
	if cfg.Auth != nil {
		p, err := oidc.New(cfg.Auth.OIDC)
		if err != nil {
			return nil, fmt.Errorf("auth: %w", err)
		}
		s.sso = p
	}
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/healthz":
		w.Write([]byte("ok\n"))
		return
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/"):
	default:
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	var req map[string]any
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "body must be JSON", http.StatusBadRequest)
		return
	}
	model, _ := req["model"].(string)
	agent := r.Header.Get("X-Enclave-Agent")
	if agent == "" {
		agent = "anonymous"
	}
	class := r.Header.Get("X-Enclave-Data-Class")
	user, err := s.user(r)
	if err != nil {
		s.audit.Append("agent:"+agent, "auth.deny", map[string]any{"path": r.URL.Path, "model": model, "reason": err.Error(), "remote": r.RemoteAddr})
		w.Header().Set("WWW-Authenticate", `Bearer realm="enclave"`)
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	d := s.cfg.Decide(model, class)

	entry := map[string]any{"path": r.URL.Path, "model": model, "data_class": class, "backend": d.BackendName, "rerouted": d.Rerouted}
	if user != "" {
		entry["user"] = user
	}
	if d.Denied != "" {
		entry["denied"] = d.Denied
		s.audit.Append("agent:"+agent, "model.deny", entry)
		writeErr(w, http.StatusForbidden, d.Denied)
		return
	}
	s.audit.Append("agent:"+agent, "model.route", entry)
	w.Header().Set("X-Enclave-Backend", d.BackendName)
	if d.Rerouted {
		w.Header().Set("X-Enclave-Rerouted", "true")
	}

	if up := d.UpstreamModel(); up != model {
		req["model"] = up
		body, _ = json.Marshal(req)
	}
	target, err := url.Parse(d.Backend.BaseURL)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "bad backend url")
		return
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.URL.Path = strings.TrimSuffix(target.Path, "/") + strings.TrimPrefix(r.URL.Path, "/v1")
			pr.Out.Header.Del("X-Enclave-Agent")
			pr.Out.Header.Del("X-Enclave-Data-Class")
			pr.Out.Header.Del("Authorization")
			if k := s.keys[d.BackendName]; k != "" {
				pr.Out.Header.Set("Authorization", "Bearer "+k)
			}
			pr.Out.Body = io.NopCloser(bytes.NewReader(body))
			pr.Out.ContentLength = int64(len(body))
		},
		FlushInterval: -1, // stream tokens as they arrive
	}
	proxy.ServeHTTP(w, r)
}

// user returns the signed-in person, if any, and refuses requests that
// must sign in but didn't.
func (s *Server) user(r *http.Request) (string, error) {
	if s.sso == nil {
		return "", nil
	}
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if ok && strings.Count(tok, ".") == 2 {
		c, err := s.sso.Verify(r.Context(), strings.TrimSpace(tok), "")
		if err != nil {
			return "", fmt.Errorf("sign-in refused: %v", err)
		}
		return c.User(), nil
	}
	switch s.cfg.Auth.Require {
	case "all":
		return "", errors.New("sign in required")
	case "remote":
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			return "", errors.New("sign in required for requests from other machines")
		}
	}
	return "", nil
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"type": "enclave_policy", "message": msg}})
}

func main() {
	cfgPath := flag.String("config", "/etc/enclave/gateway.json", "config file")
	verify := flag.String("verify-audit", "", "verify an audit log's hash chain and exit")
	flag.Parse()
	if *verify != "" {
		n := 0
		if err := audit.Verify(*verify, func(audit.Entry) { n++ }); err != nil {
			log.Fatalf("FAILED: %v", err)
		}
		fmt.Printf("audit log OK: %d entries, hash chain intact\n", n)
		return
	}
	cfg, err := LoadConfig(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	a, err := audit.Open(cfg.AuditLog)
	if err != nil {
		log.Fatal(err)
	}
	s, err := NewServer(cfg, a)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("enclave-gateway listening on %s", cfg.Listen)
	log.Fatal(http.ListenAndServe(cfg.Listen, s))
}
