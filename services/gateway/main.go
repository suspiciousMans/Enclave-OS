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
	cfg    *Config
	audit  *audit.Log
	keys   map[string]string
	sso    *oidc.Provider
	agents *AgentPolicy // authoritative agent identity and data classes, reloaded on change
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
	reg, err := NewAgentPolicy(cfg.AgentsDir, cfg.HarnessDir, cfg.HarnessPub, cfg.PolicyState)
	if err != nil {
		return nil, fmt.Errorf("agents: %w", err)
	}
	s.agents = reg
	if err := reg.Drift(); err != nil {
		// source says where the enforced set came from, so a restart on the
		// persisted map is not read as a reload from the deployed files.
		s.audit.Append("gateway", "agents.drift", map[string]any{"reason": err.Error(), "kept": reg.Names(), "source": reg.EnforcedFrom(), "startup": true})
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
	// Pick up a bundle installed since the last request before deciding this
	// one, so enforcement follows the box without a restart.
	s.syncAgents()
	// Identity and data class come from the agent's manifest on this box, never
	// from the request: anything inside a sandbox can set those headers.
	who := s.agents.Resolve(r.Header.Get("X-Enclave-Agent"), r.Header.Get("X-Enclave-Data-Class"), s.cfg.DefaultDataClass)
	agent, class := who.Agent, who.Class
	user, err := s.user(r)
	if err != nil {
		s.audit.Append("agent:"+agent, "auth.deny", map[string]any{"path": r.URL.Path, "model": model, "reason": err.Error(), "remote": r.RemoteAddr})
		w.Header().Set("WWW-Authenticate", `Bearer realm="enclave"`)
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	if who.Widened {
		s.audit.Append("agent:"+agent, "class.widen-refused", map[string]any{
			"path": r.URL.Path, "model": model, "asked": who.Asked, "enforced": class, "class_source": who.Source,
		})
	}
	d := s.cfg.Decide(model, class)

	entry := map[string]any{"path": r.URL.Path, "model": model, "data_class": class, "class_source": who.Source, "backend": d.BackendName, "rerouted": d.Rerouted}
	if user != "" {
		entry["user"] = user
	}
	if d.Denied != "" {
		entry["denied"] = d.Denied
		s.audit.Append("agent:"+agent, "model.deny", entry)
		writeErr(w, http.StatusForbidden, d.Denied)
		return
	}
	target, err := url.Parse(d.Backend.BaseURL)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "bad backend url")
		return
	}
	// Attested egress: a cloud target this box was never told about is refused
	// before the socket, whether or not something is listening there.
	if !d.Backend.Local {
		entry["host"] = target.Host
		if err := s.cfg.Attest(target); err != nil {
			entry["denied"] = err.Error()
			s.audit.Append("agent:"+agent, "egress.refused", entry)
			writeErr(w, http.StatusServiceUnavailable, err.Error())
			return
		}
	}
	if _, err := s.audit.Append("agent:"+agent, "model.route", entry); err != nil && !d.Backend.Local {
		// No audit record, no egress: if we can't write down that data left, it
		// doesn't leave.
		writeErr(w, http.StatusServiceUnavailable, "audit log unavailable; refusing to send data off this machine")
		return
	}
	w.Header().Set("X-Enclave-Backend", d.BackendName)
	if d.Rerouted {
		w.Header().Set("X-Enclave-Rerouted", "true")
	}

	if up := d.UpstreamModel(); up != model {
		req["model"] = up
		body, _ = json.Marshal(req)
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
	if d.Backend.Local {
		proxy.ServeHTTP(w, r)
		return
	}
	// Cloud: record what actually came back, so the log shows the round trip and
	// not merely the intention to make one.
	rec := &statusRecorder{ResponseWriter: w, code: http.StatusOK}
	proxy.ServeHTTP(rec, r)
	// The same request context as model.route, plus what the provider did: the
	// log then shows the round trip and not merely the intention to make one.
	entry["status"], entry["served"] = rec.code, rec.code == http.StatusOK
	s.audit.Append("agent:"+agent, "egress.result", entry)
}

// statusRecorder keeps the upstream status and still passes flushes through, so
// a streamed answer reaches the caller as it arrives.
type statusRecorder struct {
	http.ResponseWriter
	code int
}

func (r *statusRecorder) WriteHeader(c int) {
	r.code = c
	r.ResponseWriter.WriteHeader(c)
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// syncAgents reloads the agent manifests when the installed files changed. A
// reload that verifies is audited; one that does not keeps the last good set
// and records the drift, so an unverified manifest is reported, never enforced.
func (s *Server) syncAgents() {
	ev := s.agents.Sync()
	if ev == nil {
		return
	}
	var err error
	if ev.Drift != nil {
		_, err = s.audit.Append("gateway", "agents.drift", map[string]any{"reason": ev.Drift.Error(), "kept": s.agents.Names(), "source": s.agents.EnforcedFrom()})
	} else {
		_, err = s.audit.Append("gateway", "agents.reload", map[string]any{"agents": s.agents.Classes(), "source": ev.Source})
	}
	if err != nil {
		log.Printf("agents: could not write the reload record: %v", err)
	}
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
	agentsDir := flag.String("agents", "/etc/enclave/agents", "agent manifests: the authority for who an agent is and what may leave the box")
	harnessDir := flag.String("harness", "/usr/share/enclave/harness", "installed Harness bundle whose agent manifests must verify (empty disables)")
	harnessPub := flag.String("harness-pub", "/etc/enclave/harness.pub", "pinned Harness key the bundle must verify against")
	policyState := flag.String("policy-state", "/var/lib/enclave-gateway/verified-agents.json", "last verified agent classes, kept across restarts")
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
	cfg.AgentsDir = *agentsDir
	cfg.HarnessDir, cfg.HarnessPub = *harnessDir, *harnessPub
	cfg.PolicyState = *policyState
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
