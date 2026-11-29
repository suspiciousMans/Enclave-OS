package fleet

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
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
	BackupDir  string
	SSO        *AdminSSO // optional single sign-on for the dashboard
	Now        func() time.Time
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

type ctxKey struct{}

// adminName is who made an admin request (an SSO email, or "admin-token").
func adminName(r *http.Request) string {
	if v, ok := r.Context().Value(ctxKey{}).(string); ok {
		return v
	}
	return "admin-token"
}

var idRe = regexp.MustCompile(`^dev-[0-9a-f]{12}$`)

func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /v1/enroll", s.enroll)
	m.HandleFunc("POST /v1/heartbeat", s.device(s.heartbeat))
	m.HandleFunc("POST /v1/audit", s.device(s.audit))
	m.HandleFunc("POST /v1/backup", s.device(s.putBackup))
	m.HandleFunc("GET /v1/backup/latest", s.device(s.getBackupDevice))
	m.HandleFunc("GET /admin/devices/{id}/backups", s.admin(s.listBackups))
	m.HandleFunc("GET /admin/devices/{id}/backups/{name}", s.admin(s.getBackupAdmin))
	m.HandleFunc("POST /admin/enroll-tokens", s.admin(s.newEnrollToken))
	m.HandleFunc("POST /admin/release", s.admin(s.release))
	m.HandleFunc("POST /admin/devices/{id}", s.admin(s.setDevice))
	m.HandleFunc("POST /admin/window", s.admin(s.setWindow))
	m.HandleFunc("GET /admin/devices", s.admin(s.listDevices))
	m.HandleFunc("GET /admin/devices/{id}", s.admin(s.getDevice))
	m.HandleFunc("POST /admin/devices/{id}/command", s.admin(s.command))
	m.HandleFunc("GET /admin/summary", s.admin(s.summary))
	m.HandleFunc("GET /{$}", s.admin(s.dashboard))
	m.HandleFunc("GET /devices/{id}", s.admin(s.devicePage))
	m.HandleFunc("POST /devices/{id}/command", s.admin(s.commandForm))
	if s.SSO != nil {
		m.HandleFunc("GET /login", s.SSO.login)
		m.HandleFunc("GET /auth/callback", s.SSO.callback)
		m.HandleFunc("POST /logout", s.SSO.logout)
	}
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
		if s.AdminToken != "" && tok != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(s.AdminToken)) == 1 {
			h(w, r)
			return
		}
		if s.SSO != nil {
			if who := s.SSO.session(r); who != "" {
				h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, who)))
				return
			}
			if r.Method == http.MethodGet && !strings.HasPrefix(r.URL.Path, "/admin/") {
				http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
				return
			}
		}
		fail(w, http.StatusUnauthorized, "admin token required")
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

func (s *Server) getDevice(w http.ResponseWriter, r *http.Request) {
	d, ok := s.Store.Get(r.PathValue("id"))
	if !ok {
		fail(w, http.StatusNotFound, "unknown device")
		return
	}
	st, why := d.Assess(s.now())
	writeJSON(w, http.StatusOK, map[string]any{"device": d, "state": st, "reasons": why})
}

func (s *Server) summary(w http.ResponseWriter, r *http.Request) {
	ds, _ := s.Store.Snapshot()
	counts := map[string]int{}
	for _, d := range ds {
		st, _ := d.Assess(s.now())
		counts[st]++
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": len(ds), "states": counts})
}

type commandReq struct {
	Action  string `json:"action"`
	Message string `json:"message"`
	Confirm string `json:"confirm"` // wipe: must equal the device id
}

func (s *Server) queue(r *http.Request, id string, req commandReq) (Command, error) {
	if req.Action == ActionWipe && req.Confirm != id {
		return Command{}, fmt.Errorf("to wipe, confirm with the device id %s", id)
	}
	return s.Store.Queue(id, req.Action, req.Message, adminName(r))
}

func (s *Server) command(w http.ResponseWriter, r *http.Request) {
	var req commandReq
	if json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req) != nil {
		fail(w, http.StatusBadRequest, "bad json")
		return
	}
	c, err := s.queue(r, r.PathValue("id"), req)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, c)
}

// commandForm is the dashboard's lock/unlock/wipe form. Cookies are
// SameSite=Strict, and the Origin must be this host, so other sites can't post it.
func (s *Server) commandForm(w http.ResponseWriter, r *http.Request) {
	if o := r.Header.Get("Origin"); o != "" {
		if u, err := url.Parse(o); err != nil || u.Host != r.Host {
			fail(w, http.StatusForbidden, "cross-site request refused")
			return
		}
	}
	id := r.PathValue("id")
	req := commandReq{Action: r.FormValue("action"), Message: r.FormValue("message"), Confirm: strings.TrimSpace(r.FormValue("confirm"))}
	msg := ""
	if _, err := s.queue(r, id, req); err != nil {
		msg = "?error=" + url.QueryEscape(err.Error())
	} else {
		msg = "?queued=" + url.QueryEscape(req.Action)
	}
	http.Redirect(w, r, "/devices/"+url.PathEscape(id)+msg, http.StatusSeeOther)
}
