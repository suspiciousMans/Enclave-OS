// enclave-ui is the box's own console: one clean page that shows what the
// machine is, what it may do, and what it has done. It is a thin, read-mostly
// view over the same primitives everything else uses (agent manifests, the
// gateway, the policy pack, the audit log, the fleet agent, backups), so what
// you see here is the machine's state, not a copy of it.
//
// It is also the only place the machine talks to the outside world on the
// operator's behalf, and it only reaches endpoints that are on this box or
// named in allow_hosts (see allowlist.go).
package main

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/suspiciousMans/enclave-os/services/oidc"
)

const version = "0.1.0"

//go:embed web
var web embed.FS

// Config is /etc/enclave/ui.json. Every path is overridable so the console can
// run against a directory tree (tests, demo, image build checks).
type Config struct {
	Listen       string   `json:"listen"`
	Gateway      string   `json:"gateway"`       // OpenAI-compatible router on this box
	Fleet        string   `json:"fleet"`         // control plane (optional)
	AgentsDir    string   `json:"agents_dir"`    //
	ModelsDir    string   `json:"models_dir"`    //
	HardwareEnv  string   `json:"hardware_env"`  // enclave-hwdetect output
	AuditLogs    []string `json:"audit_logs"`    //
	PolicyRoot   string   `json:"policy_root"`   //
	PacksDir     string   `json:"packs_dir"`     //
	BackupStamp  string   `json:"backup_stamp"`  //
	BackupConfig string   `json:"backup_config"` // /etc/enclave/backup.json
	ClientJSON   string   `json:"client_json"`   //
	HarnessDir   string   `json:"harness_dir"`   //
	HarnessKey   string   `json:"harness_key"`   // pinned ed25519 key bundles must be signed with
	AllowHosts   []string `json:"allow_hosts"`   // FQDNs the console may reach besides loopback
	TokenFile    string   `json:"admin_token_file"`
	SessionKey   string   `json:"session_key_file"`
	FleetToken   string   `json:"fleet_admin_token_file"`
	BootImageCmd string   `json:"boot_image_cmd"` // default: bootc status --json
}

func defaults() Config {
	return Config{
		Listen:       "127.0.0.1:8099",
		Gateway:      "http://127.0.0.1:8088",
		Fleet:        "http://127.0.0.1:8443",
		AgentsDir:    "/etc/enclave/agents",
		ModelsDir:    "/var/lib/enclave/models",
		HardwareEnv:  "/run/enclave/hardware.env",
		AuditLogs:    []string{"/var/lib/enclave-gateway/audit.jsonl", "/var/lib/enclave/audit.jsonl"},
		PolicyRoot:   "/",
		PacksDir:     "/usr/share/enclave/policy-packs",
		BackupStamp:  "/var/lib/enclave/backup/last",
		BackupConfig: "/etc/enclave/backup.json",
		ClientJSON:   "/usr/share/enclave/client.json",
		HarnessDir:   "/usr/share/enclave/harness",
		HarnessKey:   "/etc/enclave/harness.pub",
		AllowHosts:   []string{"gateway.enclave", "fleet.enclave"},
		TokenFile:    "/var/lib/enclave/ui/admin-token",
		SessionKey:   "/var/lib/enclave/ui/session-key",
		FleetToken:   "/var/lib/enclave-fleetd/admin-token",
		BootImageCmd: "bootc",
	}
}

func loadConfig(path string) (Config, error) {
	c := defaults()
	if path == "" {
		return c, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return c, nil
		}
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Server is the console.
type Server struct {
	cfg    Config
	sealer *oidc.Sealer
	token  string
	allow  *allowlist
	fleet  *fleetClient
	http   *http.Client
	now    func() time.Time
}

func NewServer(cfg Config) (*Server, error) {
	key, err := os.ReadFile(cfg.SessionKey)
	if err != nil || len(key) < 32 {
		key = []byte(newToken() + newToken())
		if cfg.SessionKey != "" {
			if err := os.MkdirAll(filepath.Dir(cfg.SessionKey), 0o700); err == nil {
				os.WriteFile(cfg.SessionKey, key, 0o600)
			}
		}
	}
	tok, err := os.ReadFile(cfg.TokenFile)
	if err != nil || strings.TrimSpace(string(tok)) == "" {
		t, err := newAdminToken(cfg.TokenFile)
		if err != nil {
			return nil, fmt.Errorf("admin token: %w", err)
		}
		tok = []byte(t)
	}
	al := newAllowlist(cfg.AllowHosts)
	client := &http.Client{Timeout: 20 * time.Second, Transport: al.transport()}
	return &Server{
		cfg:    cfg,
		sealer: oidc.NewSealer(key),
		token:  strings.TrimSpace(string(tok)),
		allow:  al,
		fleet:  newFleetClient(cfg.Fleet, cfg.FleetToken, client),
		http:   client,
		now:    time.Now,
	}, nil
}

// newAdminToken makes the console's sign-in token once, shows it on the
// machine's own console, and keeps it at 0600.
func newAdminToken(path string) (string, error) {
	t := newToken() + newToken()
	if path != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return "", err
		}
		if err := os.WriteFile(path, []byte(t+"\n"), 0o600); err != nil {
			return "", err
		}
	}
	return t, nil
}

func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	sub, err := fs.Sub(web, "web")
	if err != nil {
		panic(err)
	}
	files := http.FileServer(http.FS(sub))

	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "ok")
	})
	m.HandleFunc("GET /api/session", s.getSession)
	m.HandleFunc("POST /api/session", s.postSession)
	m.HandleFunc("DELETE /api/session", s.deleteSession)

	m.Handle("/api/overview", s.authed(s.overview))
	m.Handle("/api/audit", s.authed(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.auditView())
	}))
	m.Handle("/api/policy/recheck", s.authed(s.policyRecheck))
	m.Handle("/api/chat", s.authed(s.chat))
	m.Handle("/api/agents/{name}/plan", s.authed(s.agentPlan))
	m.Handle("/api/harness", s.authed(s.harnessView))
	m.Handle("/api/fleet/devices", s.authed(s.fleetDevices))

	// The app itself. Unknown paths fall through to the shell so the client
	// router can handle deep links.
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}
		if _, err := fs.Stat(sub, strings.TrimPrefix(r.URL.Path, "/")); err != nil || r.URL.Path == "/" {
			r.URL.Path = "/"
			w.Header().Set("Cache-Control", "no-store")
			files.ServeHTTP(w, r)
			return
		}
		files.ServeHTTP(w, r)
	})
	return securityHeaders(m)
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy",
			"default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		h.ServeHTTP(w, r)
	})
}

// ---- sessions

type session struct {
	User string `json:"u"`
	Exp  int64  `json:"e"`
	Src  string `json:"src,omitempty"`
}

func (s *Server) session(r *http.Request) (string, bool) {
	c, err := r.Cookie("enclave_ui")
	if err != nil {
		return "", false
	}
	var v session
	if s.sealer.Open(c.Value, &v) != nil || s.now().Unix() > v.Exp {
		return "", false
	}
	return v.User, true
}

func (s *Server) getSession(w http.ResponseWriter, r *http.Request) {
	who, ok := s.session(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"signed_in": ok,
		"user":      who,
		"host":      hostname(),
		"version":   version,
		"brand":     "Enclave",
	})
}

func (s *Server) postSession(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		fail(w, http.StatusForbidden, "cross-site request refused")
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		fail(w, http.StatusBadRequest, "bad json")
		return
	}
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(req.Token)), []byte(s.token)) != 1 {
		time.Sleep(400 * time.Millisecond) // no free guessing
		log.Printf("console: failed sign-in from %s", r.RemoteAddr)
		fail(w, http.StatusUnauthorized, "That token isn't right. It is on the machine's console, and in "+s.cfg.TokenFile+".")
		return
	}
	v := session{User: "administrator", Exp: s.now().Add(12 * time.Hour).Unix(), Src: "token"}
	cookie(w, r, s.sealer.Seal(v, 12*time.Hour), 12*time.Hour)
	writeJSON(w, http.StatusOK, map[string]any{"signed_in": true, "user": v.User})
}

func (s *Server) deleteSession(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		fail(w, http.StatusForbidden, "cross-site request refused")
		return
	}
	cookie(w, r, "", -time.Hour)
	writeJSON(w, http.StatusOK, map[string]any{"signed_in": false})
}

func cookie(w http.ResponseWriter, r *http.Request, val string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name: "enclave_ui", Value: val, Path: "/", HttpOnly: true,
		Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode,
		MaxAge: int(ttl.Seconds()),
	})
}

// authed wraps the API: a session is required, and writes must come from this
// origin. Reads are safe to poll, so they only need the session.
func (s *Server) authed(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := s.session(r); !ok {
			fail(w, http.StatusUnauthorized, "sign in first")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !sameOrigin(r) {
			fail(w, http.StatusForbidden, "cross-site request refused")
			return
		}
		h(w, r)
	})
}

func sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return r.Header.Get("Sec-Fetch-Site") == "" || r.Header.Get("Sec-Fetch-Site") == "same-origin"
	}
	u := strings.SplitN(strings.TrimPrefix(strings.TrimPrefix(o, "http://"), "https://"), "/", 2)[0]
	return u == r.Host
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "enclave"
	}
	return h
}

func newToken() string {
	b := make([]byte, 16)
	f, err := os.Open("/dev/urandom")
	if err == nil {
		f.Read(b)
		f.Close()
	}
	const hexd = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, x := range b {
		out[i*2], out[i*2+1] = hexd[x>>4], hexd[x&15]
	}
	return string(out)
}

func main() {
	cfgPath := flag.String("config", "/etc/enclave/ui.json", "config file")
	listen := flag.String("listen", "", "override listen address")
	printToken := flag.Bool("print-token", false, "print the sign-in token to the console and exit")
	flag.Parse()

	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	if *listen != "" {
		cfg.Listen = *listen
	}
	s, err := NewServer(cfg)
	if err != nil {
		log.Fatal(err)
	}
	if *printToken {
		fmt.Println(s.token)
		return
	}
	// Show the token on the machine's console, like a first-boot password.
	if ln, err := net.Listen("tcp", cfg.Listen); err == nil {
		ln.Close()
	} else {
		log.Fatalf("listen %s: %v", cfg.Listen, err)
	}
	srv := &http.Server{Addr: cfg.Listen, Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	log.Printf("enclave-ui %s listening on http://%s", version, cfg.Listen)
	log.Fatal(srv.ListenAndServe())
}
