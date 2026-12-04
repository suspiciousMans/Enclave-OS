package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/suspiciousMans/enclave-os/services/audit"
	"github.com/suspiciousMans/enclave-os/services/policy"
)

// Overview is everything the console shows on one page. It is assembled per
// request from the machine itself: no cached copy to fall out of date.
type Overview struct {
	Host    Host        `json:"host"`
	Engine  Engine      `json:"engine"`
	Agents  []AgentView `json:"agents"`
	Policy  *PolicyView `json:"policy"`
	Audit   AuditView   `json:"audit"`
	Backup  BackupView  `json:"backup"`
	Fleet   *FleetView  `json:"fleet"`
	Harness HarnessView `json:"harness"`
	Gateway GatewayView `json:"gateway"`
	Client  ClientView  `json:"client"`
	Now     time.Time   `json:"now"`
}

type Host struct {
	Name    string `json:"name"`
	Uptime  int64  `json:"uptime_sec"`
	Kernel  string `json:"kernel"`
	Arch    string `json:"arch"`
	CPUs    int    `json:"cpus"`
	MemMB   int64  `json:"mem_total_mb"`
	Image   string `json:"image,omitempty"`
	Digest  string `json:"digest,omitempty"`
	Staged  string `json:"staged,omitempty"`
	Version string `json:"version"`
}

type Engine struct {
	Accel       string      `json:"accel"`
	NPU         bool        `json:"npu"`
	GPUs        string      `json:"gpus,omitempty"`
	RAMGB       float64     `json:"ram_gb"`
	VRAMGB      float64     `json:"vram_gb"`
	BudgetGB    float64     `json:"model_budget_gb"`
	Model       string      `json:"model"`
	Recommended string      `json:"recommended"`
	Missing     bool        `json:"missing"`
	URL         string      `json:"url,omitempty"`
	Ctx         int         `json:"ctx"`
	Reason      string      `json:"reason"`
	OnDisk      []ModelFile `json:"on_disk"`
	LocalOK     bool        `json:"local_ok"` // llama.cpp answers
}

type ModelFile struct {
	Name  string  `json:"name"`
	Bytes int64   `json:"bytes"`
	GB    float64 `json:"gb"`
	InUse bool    `json:"in_use"`
}

type AgentView struct {
	Name     string   `json:"name"`
	Image    string   `json:"image"`
	Model    string   `json:"model"`
	Class    string   `json:"data_class"`
	Isolate  string   `json:"isolation"`
	Tools    []string `json:"tools"`
	Egress   []string `json:"egress"`
	Triggers []string `json:"triggers"`
	Approval []string `json:"approval"`
	CPU      string   `json:"cpu"`
	Memory   string   `json:"memory"`
	Timeout  string   `json:"timeout"`
	Problems []string `json:"problems"`
}

type PolicyView struct {
	Name       string          `json:"name"`
	Title      string          `json:"title"`
	Desc       string          `json:"description"`
	Disclaimer string          `json:"disclaimer,omitempty"`
	Passed     int             `json:"passed"`
	Total      int             `json:"total"`
	Results    []policy.Result `json:"results"`
	Cloud      []string        `json:"cloud_allowed_for"`
	CheckedAt  time.Time       `json:"checked_at"`
}

type AuditView struct {
	Verified bool       `json:"verified"`
	Entries  int        `json:"entries"`
	Last     uint64     `json:"last_seq"`
	Files    []AuditLog `json:"files"`
	Recent   []Entry    `json:"recent"`
	Error    string     `json:"error,omitempty"`
}

type AuditLog struct {
	Path     string `json:"path"`
	Entries  int    `json:"entries"`
	Verified bool   `json:"verified"`
	Bytes    int64  `json:"bytes"`
	Error    string `json:"error,omitempty"`
}

type Entry struct {
	Seq    uint64         `json:"seq"`
	Time   time.Time      `json:"time"`
	Actor  string         `json:"actor"`
	Action string         `json:"action"`
	Data   map[string]any `json:"data,omitempty"`
	Log    string         `json:"log"`
}

type BackupView struct {
	Last         *time.Time `json:"last,omitempty"`
	Destination  string     `json:"destination"`
	AgeHours     float64    `json:"age_hours"`
	Files        int        `json:"files"`
	Latest       string     `json:"latest,omitempty"`
	KeySealed    bool       `json:"key_sealed"`
	RecoveryCode bool       `json:"recovery_code"`
}

type ClientView struct {
	Client      string   `json:"client"`
	DisplayName string   `json:"display_name"`
	Pack        string   `json:"policy_pack"`
	Desktop     string   `json:"desktop"`
	Channel     string   `json:"update_channel"`
	Models      []string `json:"models"`
}

type GatewayView struct {
	OK      bool   `json:"ok"`
	URL     string `json:"url"`
	Backend string `json:"backend,omitempty"`
}

// ---- assembly

func (s *Server) buildOverview() Overview {
	o := Overview{Now: s.now().UTC()}
	o.Host = s.host()
	o.Engine = s.engine()
	o.Agents = s.agents()
	o.Policy = s.policy()
	o.Audit = s.auditView()
	o.Backup = s.backup()
	o.Client = s.client()
	o.Harness = s.harness()
	o.Gateway = s.gateway()
	if s.cfg.Fleet != "" {
		o.Fleet = s.fleet.summary(s.http)
	}
	return o
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.buildOverview())
}

func (s *Server) host() Host {
	h := Host{Name: hostname(), Arch: runtime.GOARCH, CPUs: runtime.NumCPU(), Version: version}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			if v, err := strconv.ParseFloat(f[0], 64); err == nil {
				h.Uptime = int64(v)
			}
		}
	}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		h.Kernel = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "MemTotal:"); ok {
				kb, _ := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "kB")), 64)
				h.MemMB = int64(kb) / 1024
			}
		}
	}
	if out, err := exec.Command(s.cfg.BootImageCmd, "status", "--json").Output(); err == nil {
		var st struct {
			Status struct {
				Booted *struct {
					Image *struct {
						Image       struct{ Image, Transport string } `json:"image"`
						ImageDigest string                            `json:"imageDigest"`
					} `json:"image"`
				} `json:"booted"`
				Staged *struct {
					Image *struct {
						Image struct{ Image, Transport string } `json:"image"`
					} `json:"image"`
				} `json:"staged"`
			} `json:"status"`
		}
		if json.Unmarshal(out, &st) == nil {
			if b := st.Status.Booted; b != nil && b.Image != nil {
				h.Image, h.Digest = b.Image.Image.Image, b.Image.ImageDigest
			}
			if st2 := st.Status.Staged; st2 != nil && st2.Image != nil {
				h.Staged = st2.Image.Image.Image
			}
		}
	}
	return h
}

func (s *Server) hardware() map[string]string {
	out := map[string]string{}
	b, err := os.ReadFile(s.cfg.HardwareEnv)
	if err != nil {
		return out
	}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	return out
}

func (s *Server) engine() Engine {
	hw := s.hardware()
	f := func(k string) float64 { v, _ := strconv.ParseFloat(hw[k], 64); return v }
	e := Engine{
		Accel:       hw["ENCLAVE_ACCEL"],
		NPU:         hw["ENCLAVE_NPU"] == "true",
		GPUs:        hw["ENCLAVE_GPUS"],
		RAMGB:       f("ENCLAVE_RAM_GB"),
		VRAMGB:      f("ENCLAVE_VRAM_GB"),
		BudgetGB:    f("ENCLAVE_MODEL_BUDGET_GB"),
		Model:       hw["ENCLAVE_MODEL"],
		Recommended: hw["ENCLAVE_MODEL_RECOMMENDED"],
		Missing:     hw["ENCLAVE_MODEL_MISSING"] == "true",
		URL:         hw["ENCLAVE_MODEL_URL"],
		Ctx:         int(f("ENCLAVE_CTX")),
		Reason:      hw["ENCLAVE_MODEL_REASON"],
	}
	if e.Accel == "" {
		e.Accel = "cpu"
		e.Reason = "the engine probe has not run on this machine yet"
	}
	files, _ := filepath.Glob(filepath.Join(s.cfg.ModelsDir, "*.gguf"))
	sort.Strings(files)
	for _, p := range files {
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		e.OnDisk = append(e.OnDisk, ModelFile{
			Name: filepath.Base(p), Bytes: st.Size(), GB: float64(st.Size()) / (1 << 30),
			InUse: filepath.Base(p) == e.Model,
		})
	}
	// The local engine is what makes the box enclave-ready: check it answers.
	resp, err := s.http.Get(strings.TrimSuffix(s.engineURL(), "/health"))
	if err == nil {
		resp.Body.Close()
		e.LocalOK = resp.StatusCode == 200
	}
	return e
}

// engineURL is where llama.cpp listens (the gateway routes local/* there).
func (s *Server) engineURL() string {
	if u := os.Getenv("ENCLAVE_ENGINE"); u != "" {
		return u
	}
	return "http://127.0.0.1:8081"
}

func (s *Server) gateway() GatewayView {
	g := GatewayView{URL: s.cfg.Gateway}
	resp, err := s.http.Get(strings.TrimSuffix(s.cfg.Gateway, "/") + "/healthz")
	if err == nil {
		resp.Body.Close()
		g.OK = resp.StatusCode == 200
	}
	return g
}

func (s *Server) agents() []AgentView {
	files, _ := filepath.Glob(filepath.Join(s.cfg.AgentsDir, "*.json"))
	sort.Strings(files)
	out := []AgentView{}
	seen := map[string]bool{}
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var a struct {
			Name      string   `json:"name"`
			Image     string   `json:"image"`
			Model     string   `json:"model"`
			DataClass string   `json:"data_class"`
			Isolation string   `json:"isolation"`
			Tools     []string `json:"tools"`
			Egress    []string `json:"egress"`
			Approval  []string `json:"approval_required"`
			Limits    struct {
				CPU, Memory, Timeout string
			} `json:"limits"`
			Triggers []struct{ Type, Schedule, Path string } `json:"triggers"`
		}
		v := AgentView{Name: filepath.Base(p), Problems: []string{}}
		if err := json.Unmarshal(b, &a); err != nil {
			v.Problems = append(v.Problems, "manifest is not valid JSON: "+err.Error())
			out = append(out, v)
			continue
		}
		if seen[a.Name] {
			v.Problems = append(v.Problems, "duplicate agent name "+a.Name)
		}
		seen[a.Name] = true
		v.Name, v.Image, v.Model = a.Name, a.Image, a.Model
		v.Class, v.Isolate = a.DataClass, a.Isolation
		v.Tools, v.Egress, v.Approval = a.Tools, a.Egress, a.Approval
		v.CPU, v.Memory, v.Timeout = a.Limits.CPU, a.Limits.Memory, a.Limits.Timeout
		for _, t := range a.Triggers {
			s := t.Type
			if t.Schedule != "" {
				s += " " + t.Schedule
			} else if t.Path != "" {
				s += " " + t.Path
			}
			v.Triggers = append(v.Triggers, s)
		}
		if v.Class == "" {
			v.Class = "local-only"
			v.Problems = append(v.Problems, "no data_class: defaults to local-only")
		}
		if v.Isolate == "" {
			v.Isolate = "gvisor"
		}
		if a.Image == "" {
			v.Problems = append(v.Problems, "no image")
		} else if !strings.Contains(a.Image, "@sha256:") {
			v.Problems = append(v.Problems, "image is a tag, not a digest: it can change under the agent")
		}
		if len(v.Egress) > 0 {
			v.Problems = append(v.Problems, "egress is not supported yet: the agent network has no route off the box")
		}
		out = append(out, v)
	}
	return out
}

func (s *Server) policy() *PolicyView {
	p, err := policy.LoadFile(filepath.Join(s.cfg.PolicyRoot, policy.Effective))
	if err != nil {
		return nil
	}
	rs := policy.Check(p, policy.Probe{
		Root: s.cfg.PolicyRoot,
		Now:  s.now,
		Run:  func(n string, a ...string) ([]byte, error) { return exec.Command(n, a...).Output() },
	})
	v := &PolicyView{
		Name: p.Name, Title: p.Title, Desc: p.Description, Disclaimer: p.Disclaimer,
		Results: rs, Cloud: append([]string{}, p.Gateway.CloudAllowedFor...), CheckedAt: s.now().UTC(),
	}
	v.Total = len(rs)
	for _, r := range rs {
		if r.OK {
			v.Passed++
		}
	}
	return v
}

func (s *Server) policyRecheck(w http.ResponseWriter, r *http.Request) {
	p := s.policy()
	if p == nil {
		fail(w, http.StatusNotFound, "no policy pack is applied on this machine")
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) auditView() AuditView {
	v := AuditView{Verified: true}
	var all []Entry
	for _, path := range s.cfg.AuditLogs {
		l := AuditLog{Path: path, Verified: true}
		st, err := os.Stat(path)
		if err != nil {
			continue
		}
		l.Bytes = st.Size()
		if err := audit.Verify(path, func(e audit.Entry) {
			l.Entries++
			v.Last = max(v.Last, e.Seq)
			all = append(all, Entry{Seq: e.Seq, Time: e.Time, Actor: e.Actor, Action: e.Action, Data: e.Data, Log: filepath.Base(filepath.Dir(path))})
		}); err != nil {
			l.Verified, l.Error = false, err.Error()
			v.Verified, v.Error = false, err.Error()
		}
		v.Entries += l.Entries
		v.Files = append(v.Files, l)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Time.After(all[j].Time) })
	if len(all) > 80 {
		all = all[:80]
	}
	v.Recent = all
	return v
}

func (s *Server) backup() BackupView {
	b := BackupView{Destination: "off"}
	if raw, err := os.ReadFile(s.cfg.BackupConfig); err == nil {
		var c struct {
			Destination string `json:"destination"`
		}
		if json.Unmarshal(raw, &c) == nil && c.Destination != "" {
			b.Destination = c.Destination
		}
	}
	if st, err := os.Stat(s.cfg.BackupStamp); err == nil {
		at := st.ModTime().UTC()
		b.Last = &at
		b.AgeHours = s.now().Sub(at).Hours()
		if raw, err := os.ReadFile(s.cfg.BackupStamp); err == nil {
			b.Latest = strings.TrimSpace(string(raw))
		}
	}
	if _, err := os.Stat("/etc/credstore.encrypted/enclave.backup-key"); err == nil {
		b.KeySealed = true
	}
	if dir, ok := strings.CutPrefix(b.Destination, "dir:"); ok {
		files, _ := filepath.Glob(filepath.Join(dir, "*.ebk"))
		b.Files = len(files)
	}
	return b
}

func (s *Server) client() ClientView {
	var c ClientView
	b, err := os.ReadFile(s.cfg.ClientJSON)
	if err != nil {
		return c
	}
	var raw struct {
		Client    string   `json:"client"`
		Name      string   `json:"display_name"`
		Pack      string   `json:"policy_pack"`
		Desktop   string   `json:"desktop"`
		Channel   string   `json:"update_channel"`
		Models    []string `json:"models"`
		Fleet     struct{ Mode string }
		Providers map[string]bool `json:"providers"`
	}
	if json.Unmarshal(b, &raw) != nil {
		return c
	}
	c.Client, c.DisplayName, c.Pack = raw.Client, raw.Name, raw.Pack
	c.Desktop, c.Channel, c.Models = raw.Desktop, raw.Channel, raw.Models
	if c.DisplayName == "" {
		c.DisplayName = "Enclave"
	}
	return c
}

// ---- fleet

type FleetView struct {
	Reachable bool           `json:"reachable"`
	Devices   int            `json:"devices"`
	States    map[string]int `json:"states"`
	Machines  []FleetRow     `json:"machines"`
	Error     string         `json:"error,omitempty"`
}

type FleetRow struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	Client   string `json:"client"`
	State    string `json:"state"`
	Image    string `json:"image"`
	Seen     string `json:"seen"`
	Audit    uint64 `json:"audit_entries"`
}

type fleetClient struct {
	url     string
	tokenFn func() string
}

func newFleetClient(url, tokenFile string, _ *http.Client) *fleetClient {
	return &fleetClient{url: url, tokenFn: func() string {
		b, err := os.ReadFile(tokenFile)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}}
}

func (f *fleetClient) summary(c *http.Client) *FleetView {
	v := &FleetView{States: map[string]int{}}
	if f.url == "" {
		return nil
	}
	req, _ := http.NewRequest("GET", strings.TrimSuffix(f.url, "/")+"/admin/devices", nil)
	if tok := f.tokenFn(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.Do(req)
	if err != nil {
		v.Error = err.Error()
		return v
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		v.Error = fmt.Sprintf("control plane answered %s", resp.Status)
		return v
	}
	var out struct {
		Devices []struct {
			ID       string `json:"id"`
			Client   string `json:"client"`
			Audit    uint64 `json:"audit_entries"`
			LastSeen string `json:"last_seen"`
			Last     struct {
				Hostname    string `json:"hostname"`
				BootedImage string `json:"booted_image"`
			} `json:"last_heartbeat"`
		} `json:"devices"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		v.Error = err.Error()
		return v
	}
	v.Reachable = true
	for _, d := range out.Devices {
		state := "healthy"
		if t, err := time.Parse(time.RFC3339, d.LastSeen); err == nil {
			if time.Since(t) > 15*time.Minute {
				state = "offline"
			}
		}
		v.States[state]++
		v.Machines = append(v.Machines, FleetRow{
			ID: d.ID, Hostname: d.Last.Hostname, Client: d.Client, State: state,
			Image: d.Last.BootedImage, Seen: d.LastSeen, Audit: d.Audit,
		})
	}
	v.Devices = len(out.Devices)
	sort.Slice(v.Machines, func(i, j int) bool { return v.Machines[i].Hostname < v.Machines[j].Hostname })
	return v
}

func (s *Server) fleetDevices(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Fleet == "" {
		fail(w, http.StatusNotFound, "no control plane is configured")
		return
	}
	v := s.fleet.summary(s.http)
	writeJSON(w, http.StatusOK, v)
}

// auditTailReader is a small helper for tests: the newest n lines of a JSONL log.
func auditTailReader(path string, n int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		lines = append(lines, sc.Text())
		if len(lines) > n {
			lines = lines[1:]
		}
	}
	return lines, sc.Err()
}
