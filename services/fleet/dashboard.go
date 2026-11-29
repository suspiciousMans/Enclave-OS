package fleet

import (
	"fmt"
	"html/template"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/suspiciousMans/enclave-os/services/ui"
)

type row struct {
	Device
	State   string
	Reasons []string
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	}
	return fmt.Sprintf("%d days ago", int(d.Hours()/24))
}

func uptime(sec int64) string {
	d := time.Duration(sec) * time.Second
	if d >= 24*time.Hour {
		return fmt.Sprintf("%dd %dh", int(d.Hours())/24, int(d.Hours())%24)
	}
	return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
}

var funcs = template.FuncMap{
	"ago":    ago,
	"uptime": uptime,
	"meter":  ui.Meter,
	"head":   ui.Head,
	"short": func(s string) string {
		if i := strings.LastIndexAny(s, "/@"); i >= 0 && len(s)-i > 24 {
			return s[:i+20] + "…"
		}
		return s
	},
	"pct": func(a, b int64) float64 {
		if b == 0 {
			return 0
		}
		return 100 * float64(a) / float64(b)
	},
	"gb":    func(mb int64) string { return fmt.Sprintf("%.1f GB", float64(mb)/1024) },
	"chart": ui.Chart,
	"series": func(h []HealthSample, f string) []float64 {
		out := make([]float64, len(h))
		for i, s := range h {
			switch f {
			case "load":
				out[i] = s.Load
			case "mem":
				out[i] = s.MemPct
			case "disk":
				out[i] = s.DiskPct
			case "temp":
				out[i] = s.TempC
			case "vram":
				out[i] = s.VRAMPct
			}
		}
		return out
	},
	"model":   func(f string) string { return strings.TrimSuffix(strings.TrimSuffix(f, ".gguf"), "-instruct-q4_k_m") },
	"join":    strings.Join,
	"mb":      func(b int64) float64 { return float64(b) / 1e6 },
	"loadpct": func(l float64, cpus int) float64 { return 100 * l / float64(max(cpus, 1)) },
}

const topbar = `<header class="top"><div class="in"><a class="mark" href="/">Enclave<small>Fleet</small></a>
<span class="mute">{{.Who}}{{if .SSO}} · <form method="post" action="/logout" style="display:inline"><button style="padding:2px 8px">Sign out</button></form>{{end}}</span></div></header>`

var overviewTmpl = template.Must(template.New("o").Funcs(funcs).Parse(`{{head "Enclave Fleet"}}<body>` + topbar + `<main>
<h1>Fleet</h1><p class="mute">{{len .All}} machines{{if .Clients}} across {{len .Clients}} client{{if gt (len .Clients) 1}}s{{end}}{{end}}. Updated {{.Now.Format "15:04:05 MST"}}; boxes report every 5 minutes.</p>
<div class="tiles">
<div class="tile"><div class="n">{{index .Counts "healthy"}}</div><div class="l">Healthy</div></div>
<div class="tile"><div class="n">{{index .Counts "degraded"}}</div><div class="l">Need attention</div></div>
<div class="tile"><div class="n">{{index .Counts "offline"}}</div><div class="l">Offline</div></div>
<div class="tile"><div class="n">{{index .Counts "locked"}}</div><div class="l">Locked</div></div>
<div class="tile"><div class="n">{{.Updating}}</div><div class="l">Update staged</div></div>
</div>
<h2>Machines</h2>
<div class="filters"><a href="/" {{if eq .Filter ""}}class="on"{{end}}>All</a>{{range .States}}<a href="/?state={{.}}" {{if eq $.Filter .}}class="on"{{end}}>{{.}}</a>{{end}}{{range .Clients}}<a href="/?client={{.}}" {{if eq $.ClientF .}}class="on"{{end}}>{{.}}</a>{{end}}</div>
<div class="wrap"><table><tr><th>Machine</th><th>Status</th><th>CPU load</th><th>Memory</th><th>Disk</th><th class="hide-sm">GPU</th><th class="hide-sm">Model</th><th class="hide-sm">Policy</th><th>Seen</th></tr>
{{range .Rows}}<tr><td><a href="/devices/{{.ID}}">{{or .Last.Hostname .ID}}</a><div class="why">{{.Client}}</div></td>
<td><span class="st {{.State}}">{{.State}}</span>{{range .Reasons}}<div class="why">{{.}}</div>{{end}}</td>
{{with .Last.Health}}<td>{{if .CPUs}}{{meter (loadpct .Load1 .CPUs)}}{{end}}<span class="data">{{printf "%.2f" .Load1}} / {{.CPUs}} cpu</span></td>
<td>{{meter .MemUsedPct}}</td><td>{{meter .DiskUsedPct}}</td>
<td class="hide-sm">{{if .GPUs}}{{range .GPUs}}<div class="data">{{.Name}}</div>{{end}}{{meter .VRAMUsedPct}}{{else}}<span class="mute">none</span>{{end}}</td>
<td class="hide-sm data">{{or (model .Model) "–"}}</td>
<td class="hide-sm">{{with .Policy}}<span class="data">{{.Pack}} {{.Passed}}/{{.Total}}</span>{{else}}<span class="mute">–</span>{{end}}</td>
{{else}}<td colspan="6" class="mute">no health report yet</td>{{end}}
<td class="data" style="white-space:nowrap">{{ago .LastSeen}}</td></tr>{{else}}<tr><td colspan="9" class="mute">No machines{{if .Filter}} in this view{{end}}. Make an enroll token with <code>enclave-fleetd enroll-token &lt;client&gt;</code>.</td></tr>{{end}}
</table></div>
<h2>Release channels</h2>
<div class="wrap"><table><tr><th>Channel</th><th>Image</th><th>Rollout</th><th>Fallback</th></tr>
{{range .Channels}}<tr><td>{{.Name}}</td><td class="data">{{or (short .Image) "–"}}</td><td class="data">{{.Percent}}%</td><td class="data">{{or (short .PreviousImage) "–"}}</td></tr>{{end}}</table></div>
</main></body></html>`))

var deviceTmpl = template.Must(template.New("d").Funcs(funcs).Parse(`{{head "Enclave Fleet"}}<body>` + topbar + `<main>
{{with .D}}<p class="mute"><a href="/">Fleet</a> / {{.Client}}</p>
<h1>{{or .Last.Hostname .ID}} <span class="st {{$.State}}" style="font-size:15px;vertical-align:middle">{{$.State}}</span></h1>
<p class="mute mono">{{.ID}} · enrolled {{.Enrolled.Format "2006-01-02"}} · seen {{ago .LastSeen}} · agent {{or .Last.AgentVersion "?"}}</p>
{{if $.Queued}}<div class="note">{{$.Queued}} queued. The machine runs it on its next check-in (within 5 minutes).</div>{{end}}
{{if $.Error}}<div class="note bad">{{$.Error}}</div>{{end}}
{{range $.Reasons}}<div class="note {{if ne $.State "healthy"}}bad{{end}}">{{.}}</div>{{end}}
{{with .Last.Health}}
<div class="tiles" style="margin-top:20px">
<div class="tile"><div class="n">{{printf "%.2f" .Load1}}</div><div class="l">Load ({{.CPUs}} CPUs)</div></div>
<div class="tile"><div class="n">{{printf "%.0f" .MemUsedPct}}%</div><div class="l">Memory of {{gb .MemTotalMB}}</div></div>
<div class="tile"><div class="n">{{printf "%.0f" .DiskFreeGB}} GB</div><div class="l">Disk free of {{printf "%.0f" .DiskTotalGB}} GB</div></div>
<div class="tile"><div class="n">{{if .TempC}}{{printf "%.0f" .TempC}} C{{else}}–{{end}}</div><div class="l">Hottest sensor</div></div>
<div class="tile"><div class="n">{{uptime .UptimeSec}}</div><div class="l">Up since boot</div></div>
</div>{{end}}
<h2>Last 24 hours</h2>
<div class="grid2">
<div class="card">{{chart "CPU load" (series .History "load") 0 ""}}</div>
<div class="card">{{chart "Memory used" (series .History "mem") 100 "%"}}</div>
<div class="card">{{chart "Disk used" (series .History "disk") 100 "%"}}</div>
<div class="card">{{chart "GPU memory used" (series .History "vram") 100 "%"}}</div>
</div>
<div class="grid2">
<div><h2>AI services</h2><dl class="kv">{{with .Last.Health}}
<dt>Gateway</dt><dd>{{if .GatewayOK}}answering{{else}}<b>not answering</b>{{end}}</dd>
<dt>Local model</dt><dd>{{if .ModelOK}}answering{{else}}<b>not answering</b>{{end}}{{if .Model}} · <span class="data">{{.Model}}</span>{{end}}</dd>{{end}}
<dt>Engine</dt><dd class="data">{{index .Last.Hardware "ENCLAVE_ACCEL"}} {{index .Last.Hardware "ENCLAVE_MODEL_REASON"}}</dd>
{{range $u, $s := .Last.Services}}<dt class="mono">{{$u}}</dt><dd>{{$s}}</dd>{{end}}
</dl>
{{with .Last.Health}}{{if .GPUs}}<h2>GPUs</h2><div class="wrap"><table><tr><th>GPU</th><th>Memory</th><th>Temp</th><th>Busy</th></tr>{{range .GPUs}}<tr><td>{{.Name}}</td><td>{{meter (pct .VRAMUsedMB .VRAMTotalMB)}}<span class="data">{{gb .VRAMUsedMB}} / {{gb .VRAMTotalMB}}</span></td><td class="data">{{printf "%.0f" .TempC}} C</td><td class="data">{{printf "%.0f" .UtilPct}}%</td></tr>{{end}}</table></div>{{end}}{{end}}
</div>
<div><h2>Software</h2><dl class="kv"><dt>Channel</dt><dd>{{.Channel}}{{if .Pinned}} (pinned){{end}}</dd>
<dt>Running</dt><dd class="data">{{short .Last.BootedImage}}</dd>{{if .Last.StagedImage}}<dt>Next boot</dt><dd class="data">{{short .Last.StagedImage}}</dd>{{end}}
<dt>Audit entries</dt><dd class="data">{{.AuditCount}} collected</dd>
{{with .Last.Health}}{{with .Policy}}<dt>Policy pack</dt><dd>{{.Pack}}: {{.Passed}} of {{.Total}} checks pass{{if .Failed}}<div class="why">failing: {{join .Failed ", "}}</div>{{end}}</dd>{{end}}
<dt>Last backup</dt><dd>{{ago .LastBackup}}</dd>{{end}}
</dl></div></div>
<h2>Lock or wipe</h2>
{{if .Wiped}}<p>This machine was wiped on {{.WipedAt.Format "2006-01-02 15:04"}}. It no longer has its keys or data.</p>{{else}}
<div class="grid2"><div class="card"><h3>{{if .Last.Locked}}Unlock{{else}}Lock{{end}}</h3>
{{if .Last.Locked}}<p class="mute">Locked: {{.Last.LockReason}}</p><form method="post" action="/devices/{{.ID}}/command"><input type="hidden" name="action" value="unlock"><button class="primary">Unlock this machine</button></form>
{{else}}<p class="mute">Stops the AI services and blocks staff sign-in until you unlock it. Data stays on the machine.</p>
<form method="post" action="/devices/{{.ID}}/command"><input type="hidden" name="action" value="lock"><label for="m">Message on screen <span class="mute">(optional)</span></label><input id="m" name="message" placeholder="This machine is locked. Call IT on 555-0100."><p></p><button class="primary">Lock this machine</button></form>{{end}}</div>
<div class="card"><h3>Wipe</h3><p class="mute">For a lost or stolen machine. Destroys its keys, data and audit copy on the box, then powers off. Audit already collected here is kept. This cannot be undone.</p>
<form method="post" action="/devices/{{.ID}}/command"><input type="hidden" name="action" value="wipe"><label for="c">Type the device id <span class="mono">{{.ID}}</span> to confirm</label><input id="c" name="confirm" autocomplete="off"><p></p><button class="danger">Wipe this machine</button></form></div></div>{{end}}
<h2>Backups held here</h2>{{with $.Backups}}<div class="wrap"><table><tr><th>File</th><th>Size</th><th>Received</th></tr>{{range .}}<tr><td class="data"><a href="/admin/devices/{{$.D.ID}}/backups/{{.Name}}">{{.Name}}</a></td><td class="data">{{printf "%.1f" (mb .Bytes)}} MB</td><td class="data">{{.Created.Format "2006-01-02 15:04"}}</td></tr>{{end}}</table></div><p class="mute">Encrypted on the machine. Restoring needs the recovery code written down at setup.</p>{{else}}<p class="mute">None. The machine backs up to {{if eq $.State "waiting"}}…{{else}}its own destination, or backups are off{{end}}.</p>{{end}}
{{if or .Pending .CommandLog}}<h2>Commands</h2><div class="wrap"><table><tr><th>When</th><th>Action</th><th>Result</th></tr>
{{range .Pending}}<tr><td class="data">{{.Issued.Format "2006-01-02 15:04"}}</td><td>{{.Action}} <span class="mute">by {{.By}}</span></td><td class="mute">waiting for the machine</td></tr>{{end}}
{{range .CommandLog}}<tr><td class="data">{{.Time.Format "2006-01-02 15:04"}}</td><td>{{.Action}}</td><td>{{if .OK}}done{{else}}<b>failed</b>{{end}} <span class="mute">{{.Detail}}</span></td></tr>{{end}}</table></div>{{end}}
{{end}}</main></body></html>`))

var stateOrder = []string{StateDegraded, StateOffline, StateLocked, StateNew, StateHealthy, StateWiped}

type pageCtx struct {
	Who string
	SSO bool
}

func (s *Server) page(r *http.Request) pageCtx {
	return pageCtx{Who: adminName(r), SSO: s.SSO != nil && adminName(r) != "admin-token"}
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	ds, cs := s.Store.Snapshot()
	now := s.now()
	filter, clientF := r.URL.Query().Get("state"), r.URL.Query().Get("client")
	counts := map[string]int{}
	clients := map[string]bool{}
	var rows []row
	updating := 0
	for _, d := range ds {
		st, why := d.Assess(now)
		counts[st]++
		clients[d.Client] = true
		if d.Last.StagedImage != "" {
			updating++
		}
		if (filter == "" || filter == st) && (clientF == "" || clientF == d.Client) {
			rows = append(rows, row{d, st, why})
		}
	}
	rank := map[string]int{}
	for i, s := range stateOrder {
		rank[s] = i
	}
	sort.SliceStable(rows, func(i, j int) bool { return rank[rows[i].State] < rank[rows[j].State] })
	var cl []string
	for c := range clients {
		cl = append(cl, c)
	}
	sort.Strings(cl)
	var states []string
	for _, st := range stateOrder {
		if counts[st] > 0 {
			states = append(states, st)
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'")
	pc := s.page(r)
	if err := overviewTmpl.Execute(w, map[string]any{"Who": pc.Who, "SSO": pc.SSO, "All": ds, "Rows": rows, "Channels": cs, "Counts": counts, "Clients": cl, "States": states,
		"Filter": filter, "ClientF": clientF, "Now": now, "Updating": updating}); err != nil {
		fmt.Fprintln(w, err)
	}
}

func (s *Server) devicePage(w http.ResponseWriter, r *http.Request) {
	d, ok := s.Store.Get(r.PathValue("id"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	st, why := d.Assess(s.now())
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'")
	pc := s.page(r)
	q := r.URL.Query()
	queued := ""
	if a := q.Get("queued"); a != "" {
		queued = strings.ToUpper(a[:1]) + a[1:]
	}
	if err := deviceTmpl.Execute(w, map[string]any{"Who": pc.Who, "SSO": pc.SSO, "D": d, "State": st, "Reasons": why, "Queued": queued, "Backups": s.Backups(d.ID), "Error": q.Get("error")}); err != nil {
		fmt.Fprintln(w, err)
	}
}
