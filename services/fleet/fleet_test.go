package fleet

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeRunner struct {
	booted, staged string
	calls          []string
}

func (f *fakeRunner) Run(name string, args ...string) ([]byte, error) {
	cmd := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, cmd)
	switch {
	case cmd == "bootc status --json":
		st := map[string]any{"status": map[string]any{
			"booted": map[string]any{"image": map[string]any{"image": map[string]any{"image": f.booted}, "imageDigest": "sha256:aaa"}},
		}}
		if f.staged != "" {
			st["status"].(map[string]any)["staged"] = map[string]any{"image": map[string]any{"image": map[string]any{"image": f.staged}}}
		}
		return json.Marshal(st)
	case strings.HasPrefix(cmd, "bootc switch"):
		f.staged = args[len(args)-1]
	case cmd == "systemctl is-active enclave-gateway":
		return []byte("active\n"), nil
	}
	return nil, nil
}

func (f *fakeRunner) did(prefix string) bool {
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func admin(t *testing.T, base, tok, path string, body any) map[string]any {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", base+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%s: %v %v", path, err, resp.Status)
	}
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return out
}

func TestEnrollHeartbeatRolloutAudit(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(filepath.Join(dir, "fleet.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Store: st, AdminToken: "adm", AuditDir: filepath.Join(dir, "audit")}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	tok := admin(t, ts.URL, "adm", "/admin/enroll-tokens", map[string]string{"client": "acme"})["enroll_token"].(string)
	admin(t, ts.URL, "adm", "/admin/release", map[string]any{"channel": "stable", "image": "reg/enclave:v1", "percent": 100})

	auditLog := filepath.Join(dir, "gw", "audit.jsonl")
	os.MkdirAll(filepath.Dir(auditLog), 0o700)
	os.WriteFile(auditLog, []byte(`{"seq":1,"action":"model.route"}`+"\n"+`{"seq":2,"action":"model.deny"}`+"\n"), 0o600)
	tokFile := filepath.Join(dir, "enroll-token")
	os.WriteFile(tokFile, []byte(tok+"\n"), 0o600)

	run := &fakeRunner{booted: "reg/enclave:v0"}
	now := time.Date(2026, 11, 28, 3, 0, 0, 0, time.UTC)
	a := &Agent{Cfg: AgentConfig{Mode: "hosted", ControlPlane: ts.URL, EnrollTokenFile: tokFile, StateDir: filepath.Join(dir, "agent"), AuditLogs: []string{auditLog}},
		Run: run, HTTP: http.DefaultClient, Now: func() time.Time { return now }, Log: t.Logf}

	// Window 02:00-04:00 and it's 03:00: stage and reboot.
	admin(t, ts.URL, "adm", "/admin/window", map[string]string{"start": "02:00", "end": "04:00"})
	res, err := a.Once()
	if err != nil {
		t.Fatal(err)
	}
	if !run.did("bootc switch reg/enclave:v1") || !run.did("systemctl reboot") {
		t.Fatalf("expected switch+reboot, got %q calls=%v", res, run.calls)
	}
	if _, err := os.Stat(tokFile); !os.IsNotExist(err) {
		t.Fatal("enroll token should be consumed")
	}

	// After reboot: up to date; audit not re-shipped.
	run.booted, run.staged, run.calls = "reg/enclave:v1", "", nil
	if res, _ := a.Once(); res != "up to date" {
		t.Fatalf("got %q", res)
	}
	ds, _ := st.Snapshot()
	if len(ds) != 1 || ds[0].Client != "acme" || ds[0].AuditCount != 2 || ds[0].Last.Services["enclave-gateway"] != "active" {
		t.Fatalf("device state wrong: %+v", ds)
	}

	// 0% rollout of v2: device stays on v1 (fallback).
	admin(t, ts.URL, "adm", "/admin/release", map[string]any{"channel": "stable", "image": "reg/enclave:v2", "percent": 0})
	run.calls = nil
	if res, _ := a.Once(); res != "up to date" || run.did("bootc switch") {
		t.Fatalf("0%% rollout should not move device: %q %v", res, run.calls)
	}

	// Outside the window: stage only.
	admin(t, ts.URL, "adm", "/admin/release", map[string]any{"channel": "stable", "image": "reg/enclave:v2", "percent": 100})
	now = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	run.calls = nil
	res, _ = a.Once()
	if !run.did("bootc switch reg/enclave:v2") || run.did("systemctl reboot") || !strings.Contains(res, "window") {
		t.Fatalf("outside window should stage only: %q %v", res, run.calls)
	}

	// Bad device secret is refused.
	req, _ := http.NewRequest("POST", ts.URL+"/v1/heartbeat", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Device "+ds[0].ID+":wrong")
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 401 {
		t.Fatalf("bad secret accepted: %d", resp.StatusCode)
	}
	// Dashboard needs the admin token.
	if resp, _ := http.Get(ts.URL + "/"); resp.StatusCode != 401 {
		t.Fatal("dashboard open without token")
	}
	if resp, _ := http.Get(ts.URL + "/?token=adm"); resp.StatusCode != 200 {
		t.Fatal("dashboard with token failed")
	}
}

func TestAirgapped(t *testing.T) {
	dir := t.TempDir()
	run := &fakeRunner{booted: "reg/enclave:v1"}
	a := &Agent{Cfg: AgentConfig{Mode: "airgapped", OfflineDir: dir, StateDir: dir}, Run: run, Now: time.Now, Log: t.Logf}
	if res, err := a.Once(); err != nil || !strings.Contains(res, "no offline update") {
		t.Fatalf("%q %v", res, err)
	}
	os.WriteFile(filepath.Join(dir, "desired.json"), []byte(`{"image":"oci-archive:/media/usb/enclave-v2.tar","reboot_policy":"never"}`), 0o600)
	if _, err := a.Once(); err != nil || !run.did("bootc switch --transport oci-archive /media/usb/enclave-v2.tar") {
		t.Fatalf("%v %v", err, run.calls)
	}
}

func TestWindowAndBucket(t *testing.T) {
	at := func(h, m int) time.Time { return time.Date(2026, 1, 1, h, m, 0, 0, time.UTC) }
	if !InWindow(at(23, 30), "22:00", "04:00") || InWindow(at(12, 0), "22:00", "04:00") || !InWindow(at(3, 59), "22:00", "04:00") {
		t.Fatal("midnight-crossing window wrong")
	}
	n := 0
	for i := 0; i < 1000; i++ {
		if Bucket(NewToken()) < 30 {
			n++
		}
	}
	if n < 220 || n > 380 {
		t.Fatalf("30%% bucket got %d/1000", n)
	}
}

func TestPinAndRebootPolicy(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "fleet.json"))
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := st.AddEnrollToken("acme")
	dev, _, err := st.Enroll(tok, "box")
	if err != nil {
		t.Fatal(err)
	}
	id := dev.ID
	if err := st.SetDevice(id, "", "oci-archive:/var/tmp/next.tar", "now"); err != nil {
		t.Fatal(err)
	}
	d, _ := st.DesiredFor(id)
	if d.Image != "oci-archive:/var/tmp/next.tar" || d.RebootPolicy != "now" {
		t.Fatalf("desired %+v", d)
	}
	if st.SetDevice(id, "", "", "sometimes") == nil {
		t.Fatal("bad reboot policy accepted")
	}
}

func TestImageRefTransport(t *testing.T) {
	for in, want := range map[imageRef]string{
		{Image: "ghcr.io/a/b:1", Transport: "registry"}:     "ghcr.io/a/b:1",
		{Image: "/var/tmp/x.tar", Transport: "oci-archive"}: "oci-archive:/var/tmp/x.tar",
		{Image: "ghcr.io/a/b:1"}:                            "ghcr.io/a/b:1",
	} {
		if got := in.String(); got != want {
			t.Errorf("%+v: %q", in, got)
		}
	}
}
