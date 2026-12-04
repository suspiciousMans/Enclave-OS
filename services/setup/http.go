package setup

import (
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/suspiciousMans/enclave-os/services/ui"
)

var tmpl = template.Must(template.New("s").Funcs(template.FuncMap{"head": ui.Head, "inc": func(i int) int { return i + 1 }}).Parse(`{{head "Set up Enclave"}}<body>
<header class="top"><div class="in"><span class="mark">Enclave<small>Setup</small></span><span class="mute">{{.M.DisplayName}}</span></div></header>
<main style="max-width:760px">
{{if .PinPage}}
<h1>Enter the setup PIN</h1><p class="mute">The PIN is on this machine's screen, under the web address.</p>
{{if .Err}}<div class="note bad">{{.Err}}</div>{{end}}
<form method="post" action="/pin"><label for="pin">PIN</label><input id="pin" name="pin" inputmode="numeric" autocomplete="one-time-code" autofocus style="max-width:200px"><p></p><button class="primary">Continue</button></form>
{{else if .Done}}
<h1>All set</h1>
<p>{{.A.Hostname}} is ready. Here is what happened:</p>
<div class="wrap"><table>{{range .Log}}<tr><td>{{.Step}}</td><td>{{if .OK}}<span class="st healthy">done</span>{{else}}<span class="st locked">failed</span><div class="why">{{.Detail}}</div>{{end}}</td></tr>{{end}}</table></div>
{{if .Failed}}<div class="note bad">Some steps failed. The machine works, but give the list above to your Enclave contact, or finish those parts in Cockpit (port 9090).</div>{{end}}
<h2>Next</h2><p>Staff open the Enclave app and sign in{{if ne .A.SignIn "local"}} with their work account{{end}}. Administrators can manage this machine in Cockpit at <span class="mono">https://{{.A.Hostname}}:9090</span>.</p>
<p class="mute">This setup page is now switched off.</p>
{{else}}
<ol class="filters" style="list-style:none;padding:0">{{range $i, $s := .Steps}}<li><a href="/step/{{$s.ID}}" {{if eq $s.ID $.Step}}class="on"{{end}}>{{inc $i}}. {{$s.Title}}</a></li>{{end}}</ol>
{{if .Err}}<div class="note bad">{{.Err}}</div>{{end}}
<form method="post" action="/step/{{.Step}}">
{{if eq .Step "welcome"}}
<h1>Let's set up this machine</h1>
<p>This takes about ten minutes. You'll need: a name for the machine, a password for its administrator{{if eq .A.SignIn "ad"}}, an Active Directory account that can join computers{{end}}{{if ne .M.FleetMode "airgapped"}}, and the connection code from your Enclave contact if you have one{{end}}.</p>
<dl class="kv card">
<dt>Organisation</dt><dd>{{or .M.DisplayName .M.Client "–"}}</dd>
<dt>AI engine</dt><dd>{{index .M.Hardware "ENCLAVE_ACCEL"}}{{with index .M.Hardware "ENCLAVE_VRAM_GB"}}{{if ne . "0.0"}} · {{.}} GB GPU memory{{end}}{{end}} · {{index .M.Hardware "ENCLAVE_RAM_GB"}} GB memory</dd>
<dt>Best model for it</dt><dd class="mono">{{index .M.Hardware "ENCLAVE_MODEL_RECOMMENDED"}}</dd>
{{with .M.Pack}}<dt>Rules</dt><dd>{{.Title}}<div class="why">{{.Description}}</div>{{if .Disclaimer}}<div class="why">{{.Disclaimer}}</div>{{end}}</dd>{{end}}
</dl>
{{else if eq .Step "name"}}
<h1>Name and time</h1>
<label for="h">Machine name <span class="mute">(how it shows up on your network)</span></label><input id="h" name="hostname" value="{{.A.Hostname}}" placeholder="front-desk-ai" autocapitalize="none">
<label for="tz">Time zone</label><select id="tz" name="timezone">{{range .M.Zones}}<option {{if eq . $.A.TimeZone}}selected{{end}}>{{.}}</option>{{end}}</select>
{{else if eq .Step "admin"}}
<h1>Administrator</h1><p class="mute">The person who looks after this machine. {{if ne .A.SignIn "local"}}Staff will use their work accounts; this account still works if the directory is down.{{end}}</p>
<label for="fn">Full name</label><input id="fn" name="fullname" value="{{.A.FullName}}" autocomplete="name">
<label for="u">User name</label><input id="u" name="username" value="{{.A.Username}}" placeholder="jsmith" autocapitalize="none" autocomplete="username">
<label for="p">Password <span class="mute">(12 or more characters, upper and lower case, and a number or symbol)</span></label><input id="p" type="password" name="password" autocomplete="new-password" {{if .A.Password}}placeholder="(already set; leave blank to keep)"{{end}}>
<label for="p2">Password again</label><input id="p2" type="password" name="password2" autocomplete="new-password">
{{else if eq .Step "signin"}}
<h1>How staff sign in</h1>
<label><input type="radio" name="signin" value="local" style="width:auto" {{if eq .A.SignIn "local"}}checked{{end}}> Accounts on this machine <span class="mute">(the administrator adds people in Cockpit)</span></label>
<label><input type="radio" name="signin" value="ad" style="width:auto" {{if eq .A.SignIn "ad"}}checked{{end}}> Active Directory <span class="mute">(Windows domain)</span></label>
<div class="card"><label for="ad1">Domain</label><input id="ad1" name="ad_domain" value="{{.A.ADDomain}}" placeholder="corp.example.com">
<div class="row"><div style="flex:1"><label for="ad2">Account that can join computers</label><input id="ad2" name="ad_user" value="{{.A.ADUser}}" placeholder="it-admin"></div><div style="flex:1"><label for="ad3">Its password</label><input id="ad3" type="password" name="ad_pass" {{if .A.ADPass}}placeholder="(already entered)"{{end}}></div></div>
<div class="row"><div style="flex:1"><label for="ad4">Who may sign in <span class="mute">(group, optional)</span></label><input id="ad4" name="ad_group" value="{{.A.ADGroup}}" placeholder="Enclave Users"></div><div style="flex:1"><label for="ad5">Administrators <span class="mute">(group, optional)</span></label><input id="ad5" name="ad_admin_group" value="{{.A.ADAdminGroup}}" placeholder="Enclave Admins"></div></div></div>
<label><input type="radio" name="signin" value="google-ldap" style="width:auto" {{if eq .A.SignIn "google-ldap"}}checked{{end}}> Google Workspace <span class="mute">(needs Secure LDAP, in Workspace Business Plus and up)</span></label>
<div class="card"><label for="g1">Domain</label><input id="g1" name="g_domain" value="{{.A.GoogleDomain}}" placeholder="example.com">
<label for="g2">Secure LDAP certificate <span class="mute">(Admin console, Apps, LDAP, download certificate: paste the .crt file)</span></label><textarea id="g2" name="g_cert" rows="3" placeholder="-----BEGIN CERTIFICATE-----">{{.A.GoogleCert}}</textarea>
<label for="g3">Its key <span class="mute">(the .key file)</span></label><textarea id="g3" name="g_key" rows="3" placeholder="{{if .A.GoogleKey}}(already entered){{else}}-----BEGIN PRIVATE KEY-----{{end}}"></textarea></div>
{{else if eq .Step "fleet"}}
<h1>Connect to your fleet</h1><p>With a connection, your own administrator's fleet server can keep this machine updated, see that it's healthy, and keep a copy of its audit log. It is run by your organisation, not by Enclave. Your documents and prompts are not sent.</p>
<label for="e">Connection code <span class="mute">({{if .MustFleet}}required by this machine's rules{{else}}optional; you can add it later{{end}})</span></label><input id="e" name="enroll" value="{{.A.EnrollCode}}" autocomplete="off" class="mono">
{{else if eq .Step "cloud"}}
<h1>Cloud AI keys <span class="mute" style="font-size:16px">(optional)</span></h1><p>Requests marked public may use these larger cloud models. Everything else stays on this machine whatever you enter here. Keys are sealed to this machine and never shown again.</p>
{{if index .M.Providers "anthropic"}}<label for="k1">Anthropic API key</label><input id="k1" name="anthropic" autocomplete="off" class="mono" placeholder="{{if .A.AnthropicKey}}(entered){{else}}sk-ant-…{{end}}">{{end}}
{{if index .M.Providers "openai"}}<label for="k2">OpenAI API key</label><input id="k2" name="openai" autocomplete="off" class="mono" placeholder="{{if .A.OpenAIKey}}(entered){{else}}sk-…{{end}}">{{end}}
{{else if eq .Step "backup"}}
<h1>Backups</h1><p>Every night the machine saves its settings, keys, audit log and people's files, encrypted. Models aren't included; they download again.</p>
{{if ne .M.FleetMode "airgapped"}}<label><input type="radio" name="dest" value="fleet" style="width:auto" {{if eq .A.BackupDest "fleet"}}checked{{end}}> To your fleet server <span class="mute">(it stores the backup but can't open it)</span></label>{{end}}
<label><input type="radio" name="dest" value="dir" style="width:auto" {{if eq .A.BackupDest "dir"}}checked{{end}}> To a drive or network folder</label><input name="dir" value="{{.A.BackupDir}}" placeholder="/run/media/backup" aria-label="Folder">
{{if not .MustBackup}}<label><input type="radio" name="dest" value="off" style="width:auto" {{if eq .A.BackupDest "off"}}checked{{end}}> No backups</label>{{end}}
<h2>Backup recovery code</h2><p>To restore onto a new machine you need this code. Write it down and keep it away from this machine, like a spare key. Nobody, including Enclave, can recover it for you.</p>
<p class="card mono" style="font-size:18px;letter-spacing:.04em;text-align:center;word-spacing:6px">{{.Code}}</p>
{{if .M.Disk.Encrypted}}<h2>Disk recovery key</h2><p>This machine's disk is encrypted and opens by itself when it starts. If it ever can't (after a motherboard repair, or if someone changes the security settings), it asks for this key. Keep it with the code above.</p>
<p class="card mono" style="font-size:16px;letter-spacing:.02em;text-align:center;word-spacing:4px">{{.DiskKey}}</p>
<label><input type="checkbox" name="confirmed" value="yes" style="width:auto" {{if .A.CodeConfirmed}}checked{{end}}> I have written down both codes</label>
{{else}}<label><input type="checkbox" name="confirmed" value="yes" style="width:auto" {{if .A.CodeConfirmed}}checked{{end}}> I have written down the recovery code</label>{{end}}
{{else if eq .Step "model"}}
<h1>AI model</h1>
<p>{{index .M.Hardware "ENCLAVE_MODEL_REASON"}}</p>
{{if eq (index .M.Hardware "ENCLAVE_MODEL_MISSING") "true"}}{{if eq .M.FleetMode "airgapped"}}<div class="note">This machine is offline. Copy <span class="mono">{{index .M.Hardware "ENCLAVE_MODEL_RECOMMENDED"}}</span> into /var/lib/enclave/models from a USB drive.</div>{{else}}
<label><input type="checkbox" name="pull" value="yes" style="width:auto" {{if .A.PullModel}}checked{{end}}> Download <span class="mono">{{index .M.Hardware "ENCLAVE_MODEL_RECOMMENDED"}}</span> now <span class="mute">(several GB; runs in the background)</span></label>{{end}}
{{else}}<p class="note">The model is already on this machine.</p>{{end}}
{{else if eq .Step "review"}}
<h1>Check and finish</h1>
<div class="wrap"><table>{{range .Summary}}<tr><th style="width:35%">{{index . 0}}</th><td>{{index . 1}}</td></tr>{{end}}</table></div>
<p class="mute" style="margin-top:12px">Change anything with the steps above. Finishing takes a minute or two.</p>
{{end}}
<p></p><div class="row">{{if .Prev}}<a class="btn" href="/step/{{.Prev}}">Back</a>{{end}}
{{if eq .Step "review"}}<button class="primary" formaction="/finish">Finish setup</button>{{else}}<button class="primary">Continue</button>{{end}}</div>
</form>{{end}}
</main></body></html>`))

func (s *Server) render(w http.ResponseWriter, data map[string]any) {
	data["M"], data["A"] = s.Mach, s.ans
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
	w.Header().Set("Cache-Control", "no-store")
	tmpl.Execute(w, data)
}

func sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return true
	}
	u, err := url.Parse(o)
	return err == nil && u.Host == r.Host
}

func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /pin", func(w http.ResponseWriter, r *http.Request) { s.render(w, map[string]any{"PinPage": true}) })
	m.HandleFunc("POST /pin", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkPIN(w, r) {
			s.render(w, map[string]any{"PinPage": true, "Err": "That PIN isn't right (after 5 tries, wait a minute)."})
			return
		}
		http.Redirect(w, r, "/step/welcome", http.StatusSeeOther)
	})
	guard := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !s.authed(r) {
				http.Redirect(w, r, "/pin", http.StatusSeeOther)
				return
			}
			if r.Method == http.MethodPost && !sameOrigin(r) {
				http.Error(w, "cross-site request refused", http.StatusForbidden)
				return
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if len(s.Log) > 0 && !strings.HasPrefix(r.URL.Path, "/done") {
				http.Redirect(w, r, "/done", http.StatusSeeOther)
				return
			}
			h(w, r)
		}
	}
	m.HandleFunc("GET /{$}", guard(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/step/welcome", http.StatusSeeOther)
	}))
	m.HandleFunc("GET /step/{id}", guard(func(w http.ResponseWriter, r *http.Request) { s.page(w, r.PathValue("id"), "") }))
	m.HandleFunc("POST /step/{id}", guard(func(w http.ResponseWriter, r *http.Request) {
		i, v := s.stepIndex(r.PathValue("id"))
		if err := v[i].Save(r); err != nil {
			s.page(w, v[i].ID, err.Error())
			return
		}
		next := v[min(i+1, len(v)-1)].ID
		http.Redirect(w, r, "/step/"+next, http.StatusSeeOther)
	}))
	m.HandleFunc("POST /finish", guard(func(w http.ResponseWriter, r *http.Request) {
		// Every step must still validate (answers could have changed what's required).
		for _, st := range s.visible() {
			if msg := s.incomplete(st.ID); msg != "" {
				s.page(w, st.ID, msg)
				return
			}
		}
		s.Finish()
		http.Redirect(w, r, "/done", http.StatusSeeOther)
	}))
	m.HandleFunc("GET /done", guard(func(w http.ResponseWriter, r *http.Request) {
		failed := false
		for _, l := range s.Log {
			failed = failed || !l.OK
		}
		if len(s.Log) == 0 {
			http.Redirect(w, r, "/step/welcome", http.StatusSeeOther)
			return
		}
		s.render(w, map[string]any{"Done": true, "Log": s.Log, "Failed": failed})
		if s.Done != nil {
			go s.Done()
		}
	}))
	return m
}

// incomplete reports what's missing on a step before finishing.
func (s *Server) incomplete(id string) string {
	a := s.ans
	switch id {
	case "admin":
		if a.Username == "" || a.Password == "" {
			return "Set up the administrator first"
		}
	case "signin":
		if a.SignIn == "ad" && a.ADPass == "" || a.SignIn == "google-ldap" && a.GoogleKey == "" {
			return "Enter the sign-in details"
		}
		if a.SignIn == "local" && s.mustDirLogin() {
			return "This machine's policy needs directory sign-in"
		}
	case "fleet":
		if a.EnrollCode == "" && s.mustFleet() {
			return "This machine's policy needs it connected"
		}
	case "backup":
		if a.BackupDest == "off" && s.mustBackup() || (a.BackupDest != "off" || s.Mach.Disk.Encrypted) && !a.CodeConfirmed {
			return "Finish the backup step"
		}
	}
	return ""
}

func (s *Server) page(w http.ResponseWriter, id, errMsg string) {
	i, v := s.stepIndex(id)
	prev := ""
	if i > 0 {
		prev = v[i-1].ID
	}
	s.render(w, map[string]any{"Step": v[i].ID, "Steps": v, "Prev": prev, "Err": errMsg, "Code": s.key.RecoveryCode(), "DiskKey": s.disk,
		"Summary": s.summary(), "MustBackup": s.mustBackup(), "MustFleet": s.mustFleet()})
}
