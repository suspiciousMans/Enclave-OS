package fleet

import (
	"bufio"
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Server is the control plane HTTP API.
type Server struct {
	Store      *Store
	AdminToken string
	AuditDir   string
}

var idRe = regexp.MustCompile(`^dev-[0-9a-f]{12}$`)

func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /v1/enroll", s.enroll)
	m.HandleFunc("POST /v1/heartbeat", s.device(s.heartbeat))
	m.HandleFunc("POST /v1/audit", s.device(s.audit))
	m.HandleFunc("POST /admin/enroll-tokens", s.admin(s.newEnrollToken))
	m.HandleFunc("POST /admin/release", s.admin(s.release))
	m.HandleFunc("POST /admin/devices/{id}", s.admin(s.setDevice))
	m.HandleFunc("POST /admin/window", s.admin(s.setWindow))
	m.HandleFunc("GET /admin/devices", s.admin(s.listDevices))
	m.HandleFunc("GET /{$}", s.admin(s.dashboard))
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok\n") })
	return m
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (s *Server) admin(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if c, err := r.Cookie("enclave_admin"); err == nil && tok == "" {
			tok = c.Value
		}
		if q := r.URL.Query().Get("token"); q != "" && r.Method == http.MethodGet {
			http.SetCookie(w, &http.Cookie{Name: "enclave_admin", Value: q, HttpOnly: true, SameSite: http.SameSiteStrictMode, Path: "/"})
			tok = q
		}
		if s.AdminToken == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(s.AdminToken)) != 1 {
			fail(w, http.StatusUnauthorized, "admin token required")
			return
		}
		h(w, r)
	}
}

type deviceHandler func(http.ResponseWriter, *http.Request, *Device)

func (s *Server) device(h deviceHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, secret, ok := strings.Cut(strings.TrimPrefix(r.Header.Get("Authorization"), "Device "), ":")
		var d *Device
		if ok {
			d = s.Store.Auth(id, secret)
		}
		if d == nil {
			fail(w, http.StatusUnauthorized, "device credentials required")
			return
		}
		h(w, r, d)
	}
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	var req struct{ Token, Hostname string }
	if json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req) != nil {
		fail(w, http.StatusBadRequest, "bad json")
		return
	}
	d, secret, err := s.Store.Enroll(req.Token, req.Hostname)
	if err != nil {
		fail(w, http.StatusForbidden, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"device_id": d.ID, "secret": secret, "client": d.Client})
}

func (s *Server) heartbeat(w http.ResponseWriter, r *http.Request, d *Device) {
	var hb Heartbeat
	if json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&hb) != nil {
		fail(w, http.StatusBadRequest, "bad json")
		return
	}
	if err := s.Store.RecordHeartbeat(d.ID, hb); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	want, _ := s.Store.DesiredFor(d.ID)
	writeJSON(w, http.StatusOK, want)
}

// audit appends the box's audit entries (JSONL) to its own file here, so the
// client's records survive even if the box is lost.
func (s *Server) audit(w http.ResponseWriter, r *http.Request, d *Device) {
	if !idRe.MatchString(d.ID) {
		fail(w, http.StatusBadRequest, "bad device id")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		fail(w, http.StatusBadRequest, "bad body")
		return
	}
	var keep bytes.Buffer
	n := 0
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		if json.Valid(sc.Bytes()) {
			keep.Write(sc.Bytes())
			keep.WriteByte('\n')
			n++
		}
	}
	os.MkdirAll(s.AuditDir, 0o700)
	f, err := os.OpenFile(filepath.Join(s.AuditDir, d.ID+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		fail(w, http.StatusInternalServerError, "audit store")
		return
	}
	defer f.Close()
	f.Write(keep.Bytes())
	s.Store.AddAudit(d.ID, n)
	writeJSON(w, http.StatusOK, map[string]int{"stored": n})
}

func (s *Server) newEnrollToken(w http.ResponseWriter, r *http.Request) {
	var req struct{ Client string }
	json.NewDecoder(r.Body).Decode(&req)
	if req.Client == "" {
		fail(w, http.StatusBadRequest, "client required")
		return
	}
	t, err := s.Store.AddEnrollToken(req.Client)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"enroll_token": t, "client": req.Client})
}

func (s *Server) release(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Channel, Image string
		Percent        int
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil || req.Image == "" {
		fail(w, http.StatusBadRequest, "channel, image, percent required")
		return
	}
	if err := s.Store.Release(req.Channel, req.Image, req.Percent); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, req)
}

func (s *Server) setDevice(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Channel string `json:"channel"`
		Pinned  string `json:"pinned_image"`
		Reboot  string `json:"reboot_policy"`
	}
	json.NewDecoder(r.Body).Decode(&req)
	if err := s.Store.SetDevice(r.PathValue("id"), req.Channel, req.Pinned, req.Reboot); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, req)
}

func (s *Server) setWindow(w http.ResponseWriter, r *http.Request) {
	var req struct{ Start, End string }
	json.NewDecoder(r.Body).Decode(&req)
	if err := s.Store.SetWindow(req.Start, req.End); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, req)
}

func (s *Server) listDevices(w http.ResponseWriter, r *http.Request) {
	ds, cs := s.Store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{"devices": ds, "channels": cs})
}

var dash = template.Must(template.New("d").Funcs(template.FuncMap{
	"ago": func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		return time.Since(t).Round(time.Second).String() + " ago"
	},
	"short": func(s string) string {
		if i := strings.LastIndexAny(s, "/@"); i >= 0 && len(s)-i > 24 {
			return s[:i+20] + "…"
		}
		return s
	},
}).Parse(`<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Enclave Fleet</title><style>
:root{--bg:#f6f7f9;--fg:#15181d;--mut:#5b6472;--card:#fff;--line:#e3e6ea;--ok:#1a7f37;--bad:#cf222e}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--mut:#8b949e;--card:#161b22;--line:#30363d;--ok:#3fb950;--bad:#f85149}}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,sans-serif}main{max-width:1100px;margin:0 auto;padding:24px 16px}
h1{font-size:20px;margin:0 0 16px}h2{font-size:15px;margin:24px 0 8px;color:var(--mut)}
.t{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden}
.t th,.t td{padding:8px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}.t th{color:var(--mut);font-weight:500}
.ok{color:var(--ok)}.bad{color:var(--bad)}code{font-size:12px}.wrap{overflow-x:auto}
</style></head><body><main><h1>Enclave Fleet</h1>
<h2>Channels</h2><div class="wrap"><table class="t"><tr><th>Channel</th><th>Image</th><th>Rollout</th><th>Fallback</th></tr>
{{range .Channels}}<tr><td>{{.Name}}</td><td><code>{{short .Image}}</code></td><td>{{.Percent}}%</td><td><code>{{short .PreviousImage}}</code></td></tr>{{end}}</table></div>
<h2>Devices ({{len .Devices}})</h2><div class="wrap"><table class="t"><tr><th>Device</th><th>Client</th><th>Channel</th><th>Running</th><th>Hardware</th><th>Health</th><th>Audit</th><th>Seen</th></tr>
{{range .Devices}}<tr><td>{{.Last.Hostname}}<br><code>{{.ID}}</code></td><td>{{.Client}}</td><td>{{.Channel}}{{if .Pinned}} (pinned){{end}}</td>
<td><code>{{short .Last.BootedImage}}</code>{{if .Last.StagedImage}}<br>next: <code>{{short .Last.StagedImage}}</code>{{end}}</td>
<td>{{index .Last.Hardware "ENCLAVE_ACCEL"}}</td>
<td>{{if .Last.FailedUnits}}<span class="bad">{{len .Last.FailedUnits}} failed</span>{{else}}<span class="ok">healthy</span>{{end}}</td>
<td>{{.AuditCount}}</td><td>{{ago .LastSeen}}</td></tr>{{end}}</table></div>
</main></body></html>`))

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	ds, cs := s.Store.Snapshot()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := dash.Execute(w, map[string]any{"Devices": ds, "Channels": cs}); err != nil {
		fmt.Fprintln(w, err)
	}
}
