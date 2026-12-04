package fleet

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, root, p, s string) {
	t.Helper()
	f := filepath.Join(root, p)
	os.MkdirAll(filepath.Dir(f), 0o755)
	if err := os.WriteFile(f, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fakeRoot(t *testing.T) string {
	r := t.TempDir()
	write(t, r, "proc/uptime", "93784.12 1000.0\n")
	write(t, r, "proc/loadavg", "1.50 1.20 0.90 2/300 1234\n")
	write(t, r, "proc/cpuinfo", "processor\t: 0\nprocessor\t: 1\nprocessor\t: 2\nprocessor\t: 3\n")
	write(t, r, "proc/meminfo", "MemTotal:       16384000 kB\nMemFree:  100 kB\nMemAvailable:    8192000 kB\n")
	write(t, r, "sys/class/thermal/thermal_zone0/temp", "48000\n")
	write(t, r, "sys/class/thermal/thermal_zone1/temp", "61500\n")
	write(t, r, "sys/class/drm/card1/device/mem_info_vram_total", "17179869184\n")
	write(t, r, "sys/class/drm/card1/device/mem_info_vram_used", "4294967296\n")
	write(t, r, "sys/class/drm/card1/device/gpu_busy_percent", "37\n")
	write(t, r, "run/enclave/hardware.env", "ENCLAVE_ACCEL=rocm\nENCLAVE_MODEL=qwen2.5-14b-instruct-q4_k_m.gguf\n")
	write(t, r, "run/enclave/policy-check.json", `{"pack":"hipaa-lockdown","passed":8,"total":9,"failed":["disk-encryption"]}`)
	os.MkdirAll(filepath.Join(r, "var"), 0o755)
	return r
}

func TestCollectHealth(t *testing.T) {
	root := fakeRoot(t)
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	defer ok.Close()
	a := &Agent{Cfg: AgentConfig{Root: root, GatewayHealth: ok.URL, ModelHealth: "http://127.0.0.1:1/health"}, Run: &fakeRunner{}, Now: time.Now, Log: t.Logf}
	h := a.collectHealth()
	if h.CPUs != 4 || h.Load1 != 1.5 || h.MemTotalMB != 16000 || h.MemAvailMB != 8000 || h.UptimeSec != 93784 || h.TempC != 61.5 {
		t.Fatalf("basic health wrong: %+v", h)
	}
	if len(h.GPUs) != 1 || h.GPUs[0].VRAMTotalMB != 16384 || h.GPUs[0].VRAMUsedMB != 4096 || h.GPUs[0].UtilPct != 37 {
		t.Fatalf("gpu wrong: %+v", h.GPUs)
	}
	if !h.GatewayOK || h.ModelOK || h.Model != "qwen2.5-14b-instruct-q4_k_m.gguf" || h.Policy == nil || h.Policy.Passed != 8 {
		t.Fatalf("services/policy wrong: %+v", h)
	}
	if h.DiskTotalGB == 0 {
		t.Fatal("disk not read")
	}
}

func TestAssess(t *testing.T) {
	now := time.Now()
	good := &Health{GatewayOK: true, ModelOK: true, MemTotalMB: 100, MemAvailMB: 50, DiskTotalGB: 100, DiskFreeGB: 50}
	cases := []struct {
		d    Device
		want string
	}{
		{Device{}, StateNew},
		{Device{LastSeen: now.Add(-time.Hour), Last: Heartbeat{Health: good}}, StateOffline},
		{Device{LastSeen: now, Last: Heartbeat{Health: good}}, StateHealthy},
		{Device{LastSeen: now, Last: Heartbeat{Health: good, FailedUnits: []string{"x.service"}}}, StateDegraded},
		{Device{LastSeen: now, Last: Heartbeat{Health: &Health{GatewayOK: true, ModelOK: true, DiskTotalGB: 100, DiskFreeGB: 3}}}, StateDegraded},
		{Device{LastSeen: now, Last: Heartbeat{Health: good, Locked: true}}, StateLocked},
		{Device{Wiped: true}, StateWiped},
	}
	for i, c := range cases {
		if got, why := c.d.Assess(now); got != c.want {
			t.Errorf("%d: got %s %v want %s", i, got, why, c.want)
		}
	}
}

// Lock, unlock and wipe go from the admin API to the box and back.
func TestRemoteCommands(t *testing.T) {
	dir := t.TempDir()
	st, _ := OpenStore(filepath.Join(dir, "fleet.json"))
	srv := &Server{Store: st, AdminToken: "adm", AuditDir: filepath.Join(dir, "audit")}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	tok, _ := st.AddEnrollToken("acme")
	tokFile := filepath.Join(dir, "tok")
	os.WriteFile(tokFile, []byte(tok), 0o600)
	root := fakeRoot(t)
	run := &fakeRunner{booted: "reg/x:1"}
	a := &Agent{Cfg: AgentConfig{Mode: "onprem", ControlPlane: ts.URL, EnrollTokenFile: tokFile, StateDir: filepath.Join(dir, "agent"), Root: root, Lockdown: "lockdown"},
		Run: run, HTTP: http.DefaultClient, Now: time.Now, Log: t.Logf}
	if _, err := a.Once(); err != nil {
		t.Fatal(err)
	}
	ds, _ := st.Snapshot()
	id := ds[0].ID
	if len(ds[0].History) != 1 || ds[0].Last.Health == nil {
		t.Fatal("health history not recorded")
	}

	// Wipe needs the id typed back.
	b, _ := httpPost(ts.URL+"/admin/devices/"+id+"/command", "adm", `{"action":"wipe","confirm":"nope"}`)
	if b != 400 {
		t.Fatalf("unconfirmed wipe accepted: %d", b)
	}
	admin(t, ts.URL, "adm", "/admin/devices/"+id+"/command", map[string]string{"action": "lock", "message": "Call IT"})
	a.Once()
	if !run.did("lockdown lock Call IT") {
		t.Fatalf("lock not run: %v", run.calls)
	}
	write(t, root, "var/lib/enclave/lock", "Call IT\n")
	a.Once() // delivers the ack, reports locked
	d, _ := st.Get(id)
	if len(d.Pending) != 0 || len(d.CommandLog) != 1 || !d.CommandLog[0].OK {
		t.Fatalf("lock ack missing: %+v %+v", d.Pending, d.CommandLog)
	}
	if s, _ := d.Assess(time.Now()); s != StateLocked {
		t.Fatalf("state %s", s)
	}
	// Running the same command twice must not happen.
	run.calls = nil
	a.Once()
	if run.did("lockdown lock") {
		t.Fatal("lock ran twice")
	}

	// Dashboard form: cross-site post refused, same-site queues a wipe.
	form := url.Values{"action": {"wipe"}, "confirm": {id}}
	req, _ := http.NewRequest("POST", ts.URL+"/devices/"+id+"/command", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer adm")
	req.Header.Set("Origin", "https://evil.example")
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 403 {
		t.Fatalf("cross-site form accepted: %d", resp.StatusCode)
	}
	req, _ = http.NewRequest("POST", ts.URL+"/devices/"+id+"/command", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer adm")
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if resp, _ := noRedirect.Do(req); resp.StatusCode != 303 || !strings.Contains(resp.Header.Get("Location"), "queued=wipe") {
		t.Fatalf("form wipe: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	run.calls = nil
	a.Once()
	if !run.did("lockdown wipe") {
		t.Fatalf("wipe not run: %v", run.calls)
	}
	d, _ = st.Get(id)
	if !d.Wiped {
		t.Fatal("wipe ack not recorded before wiping")
	}
	if want, _ := st.DesiredFor(id); want.Image != "" || len(want.Commands) != 0 {
		t.Fatalf("wiped device still gets work: %+v", want)
	}
	// Pages render.
	for _, p := range []string{"/", "/devices/" + id, "/?state=wiped"} {
		code, body := httpGet(ts.URL+p, "adm")
		if code != 200 || !strings.Contains(body, "Enclave") || strings.Contains(body, "template:") {
			t.Fatalf("%s: %d %s", p, code, body)
		}
	}
}

func TestOfflineLock(t *testing.T) {
	dir := t.TempDir()
	run := &fakeRunner{}
	now := time.Now()
	a := &Agent{Cfg: AgentConfig{Mode: "onprem", ControlPlane: "http://127.0.0.1:1", StateDir: dir, Root: fakeRoot(t), OfflineLockDays: 7, Lockdown: "lockdown", EnrollTokenFile: filepath.Join(dir, "none")},
		Run: run, HTTP: &http.Client{Timeout: time.Second}, Now: func() time.Time { return now }, Log: t.Logf}
	os.WriteFile(filepath.Join(dir, "device.json"), []byte(`{"device_id":"dev-000000000000","secret":"x"}`), 0o600)
	a.saveJSON("state.json", agentState{LastContact: now.Add(-3 * 24 * time.Hour)})
	a.Once()
	if run.did("lockdown lock") {
		t.Fatal("locked too early")
	}
	now = now.Add(5 * 24 * time.Hour)
	a.Once()
	if !run.did("lockdown lock") || !a.state().OfflineLock {
		t.Fatalf("not locked after 8 days offline: %v", run.calls)
	}
}

func httpPost(u, tok, body string) (int, string) {
	req, _ := http.NewRequest("POST", u, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func httpGet(u, tok string) (int, string) {
	req, _ := http.NewRequest("GET", u, nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestFleetBackupStore(t *testing.T) {
	dir := t.TempDir()
	st, _ := OpenStore(filepath.Join(dir, "fleet.json"))
	srv := &Server{Store: st, AdminToken: "adm", BackupDir: filepath.Join(dir, "b")}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	tok, _ := st.AddEnrollToken("acme")
	d, secret, _ := st.Enroll(tok, "box")
	up := func(name, body string) int {
		req, _ := http.NewRequest("POST", ts.URL+"/v1/backup?name="+name, strings.NewReader(body))
		req.Header.Set("Authorization", "Device "+d.ID+":"+secret)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}
	if up("enclave-box-1.ebk", "not a backup") != 400 || up("../x.ebk", "ENCLAVE-BACKUP-1\nx") != 400 {
		t.Fatal("bad upload accepted")
	}
	for i := 0; i < 9; i++ {
		if c := up("enclave-box-2026112"+string(rune('0'+i))+".ebk", "ENCLAVE-BACKUP-1\nsecret"); c != 200 {
			t.Fatalf("upload %d: %d", i, c)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n := len(srv.Backups(d.ID)); n != keepBackups {
		t.Fatalf("kept %d backups", n)
	}
	req, _ := http.NewRequest("GET", ts.URL+"/v1/backup/latest", nil)
	req.Header.Set("Authorization", "Device "+d.ID+":"+secret)
	resp, _ := http.DefaultClient.Do(req)
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(b) != "ENCLAVE-BACKUP-1\nsecret" {
		t.Fatalf("latest: %d %q", resp.StatusCode, b)
	}
	if code, body := httpGet(ts.URL+"/admin/devices/"+d.ID+"/backups", "adm"); code != 200 || !strings.Contains(body, "enclave-box-20261128.ebk") {
		t.Fatalf("admin list: %d %s", code, body)
	}
}
