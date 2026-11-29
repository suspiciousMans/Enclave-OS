package fleet

import (
	"encoding/json"
	"html/template"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/suspiciousMans/enclave-os/services/oidc"
	"github.com/suspiciousMans/enclave-os/services/ui"
)

// AdminSSO signs admins in to the dashboard with Google Workspace, Microsoft
// Entra ID (Active Directory) or another OIDC provider. The admin token keeps
// working for scripts.
type AdminSSO struct {
	P      *oidc.Provider
	Sealer *oidc.Sealer
	TTL    time.Duration
	Secure bool // set the Secure flag on cookies (behind TLS)
}

// LoadAdminSSO reads an oidc.Config JSON file. The cookie key lives next to it
// in the data dir so sessions survive restarts.
func LoadAdminSSO(path, keyFile string) (*AdminSSO, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c oidc.Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	p, err := oidc.New(c)
	if err != nil {
		return nil, err
	}
	key, err := os.ReadFile(keyFile)
	if err != nil || len(key) < 32 {
		key = []byte(NewToken() + NewToken())
		os.WriteFile(keyFile, key, 0o600)
	}
	return &AdminSSO{P: p, Sealer: oidc.NewSealer(key), TTL: 12 * time.Hour, Secure: strings.HasPrefix(c.RedirectURL, "https://")}, nil
}

func (a *AdminSSO) cookie(w http.ResponseWriter, name, val string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: val, Path: "/", HttpOnly: true, Secure: a.Secure, SameSite: http.SameSiteLaxMode, MaxAge: int(ttl.Seconds())})
}

type session struct {
	User string `json:"u"`
}

func (a *AdminSSO) session(r *http.Request) string {
	c, err := r.Cookie("enclave_session")
	if err != nil {
		return ""
	}
	var s session
	if a.Sealer.Open(c.Value, &s) != nil {
		return ""
	}
	return s.User
}

var loginTmpl = template.Must(template.New("l").Funcs(template.FuncMap{"head": ui.Head}).Parse(`{{head "Sign in · Enclave Fleet"}}<body><header class="top"><div class="in"><span class="mark">Enclave<small>Fleet</small></span></div></header>
<main style="max-width:480px"><h1>Sign in</h1>{{if .Err}}<div class="note bad">{{.Err}}</div>{{end}}
<p class="mute">Use your work account. Only fleet administrators can sign in.</p>
<p><a class="btn primary" href="/login?go=1&next={{.Next}}">Sign in with {{.Provider}}</a></p></main></body></html>`))

func providerName(p string) string {
	switch p {
	case "google":
		return "Google"
	case "entra", "azure", "ad":
		return "Microsoft"
	}
	return "single sign-on"
}

func safeNext(n string) string {
	if !strings.HasPrefix(n, "/") || strings.HasPrefix(n, "//") || strings.Contains(n, "\\") {
		return "/"
	}
	return n
}

func (a *AdminSSO) login(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.URL.Query().Get("next"))
	if r.URL.Query().Get("go") == "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		loginTmpl.Execute(w, map[string]string{"Next": next, "Provider": providerName(a.P.Cfg.Provider), "Err": r.URL.Query().Get("error")})
		return
	}
	u, l, err := a.P.Start(r.Context(), next)
	if err != nil {
		http.Error(w, "sign-in provider unreachable: "+err.Error(), http.StatusBadGateway)
		return
	}
	a.cookie(w, "enclave_login", a.Sealer.Seal(l, 10*time.Minute), 10*time.Minute)
	http.Redirect(w, r, u, http.StatusFound)
}

func (a *AdminSSO) callback(w http.ResponseWriter, r *http.Request) {
	var l oidc.Login
	c, err := r.Cookie("enclave_login")
	if err == nil {
		err = a.Sealer.Open(c.Value, &l)
	}
	if err != nil {
		http.Redirect(w, r, "/login?error=Sign-in+expired.+Try+again.", http.StatusFound)
		return
	}
	a.cookie(w, "enclave_login", "", -time.Second)
	if e := r.URL.Query().Get("error"); e != "" {
		http.Redirect(w, r, "/login?error="+urlq(e), http.StatusFound)
		return
	}
	cl, err := a.P.Finish(r.Context(), l, r.URL.Query().Get("state"), r.URL.Query().Get("code"))
	if err != nil {
		http.Redirect(w, r, "/login?error="+urlq(err.Error()), http.StatusFound)
		return
	}
	a.cookie(w, "enclave_session", a.Sealer.Seal(session{User: cl.User()}, a.TTL), a.TTL)
	http.Redirect(w, r, safeNext(l.Next), http.StatusFound)
}

func (a *AdminSSO) logout(w http.ResponseWriter, r *http.Request) {
	a.cookie(w, "enclave_session", "", -time.Second)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func urlq(s string) string { return template.URLQueryEscaper(s) }
