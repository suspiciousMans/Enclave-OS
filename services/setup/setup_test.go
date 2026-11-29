package setup

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/suspiciousMans/enclave-os/services/backup"
)

type rec struct {
	calls []string
	stdin map[string]string
	out   map[string]string // canned output by command
}

func (r *rec) Run(stdin, name string, args ...string) ([]byte, error) {
	c := name + " " + strings.Join(args, " ")
	r.calls = append(r.calls, c)
	if r.stdin == nil {
		r.stdin = map[string]string{}
	}
	r.stdin[c] = stdin
	return []byte(r.out[c]), nil
}

func put(t *testing.T, root, p, s string) {
	os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
	os.WriteFile(filepath.Join(root, p), []byte(s), 0o644)
}

func newServer(t *testing.T, pack string) (*Server, *rec, string) {
	root := t.TempDir()
	put(t, root, "usr/share/enclave/client.json", `{"client":"clinic","display_name":"Northside Clinic","providers":{"anthropic":true},"fleet":{"mode":"hosted"}}`)
	put(t, root, "run/enclave/hardware.env", "ENCLAVE_ACCEL=cuda\nENCLAVE_RAM_GB=64.0\nENCLAVE_VRAM_GB=24.0\nENCLAVE_MODEL_RECOMMENDED=qwen2.5-32b-instruct-q4_k_m.gguf\nENCLAVE_MODEL_MISSING=true\n")
	put(t, root, "usr/share/zoneinfo/America/Chicago", "x")
	if pack != "" {
		b, _ := os.ReadFile("../../base/rootfs/usr/share/enclave/policy-packs/" + pack + ".json")
		put(t, root, "etc/enclave/policy.json", string(b))
	}
	r := &rec{}
	s := &Server{Root: root, Run: r, PIN: "123456"}
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	return s, r, root
}

type browser struct {
	t   *testing.T
	c   *http.Client
	url string
}

func (b browser) post(path string, v url.Values) (string, string) {
	resp, err := b.c.PostForm(b.url+path, v)
	if err != nil {
		b.t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	return resp.Request.URL.Path, string(body)
}

func TestWizardEndToEnd(t *testing.T) {
	s, r, root := newServer(t, "hipaa-lockdown")
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	jar, _ := cookiejar.New(nil)
	b := browser{t, &http.Client{Jar: jar}, ts.URL}

	// The test client connects from 127.0.0.1 (the machine's own screen): no PIN.
	at, body := b.post("/step/welcome", nil)
	if at != "/step/name" || !strings.Contains(body, "Machine name") {
		t.Fatalf("welcome -> %s", at)
	}
	if at, body = b.post("/step/name", url.Values{"hostname": {"Front Desk!"}, "timezone": {"America/Chicago"}}); at != "/step/name" || !strings.Contains(body, "letters, numbers and dashes") {
		t.Fatalf("bad hostname accepted: %s", at)
	}
	b.post("/step/name", url.Values{"hostname": {"front-desk"}, "timezone": {"America/Chicago"}})
	if at, _ = b.post("/step/admin", url.Values{"fullname": {"Dana Reyes"}, "username": {"dreyes"}, "password": {"short"}, "password2": {"short"}}); at != "/step/admin" {
		t.Fatal("weak password accepted")
	}
	b.post("/step/admin", url.Values{"fullname": {"Dana Reyes"}, "username": {"dreyes"}, "password": {"Correct-Horse-9"}, "password2": {"Correct-Horse-9"}})
	// HIPAA pack: local accounts only is refused.
	if at, body = b.post("/step/signin", url.Values{"signin": {"local"}}); at != "/step/signin" || !strings.Contains(body, "company directory") {
		t.Fatalf("local sign-in accepted under hipaa: %s", at)
	}
	b.post("/step/signin", url.Values{"signin": {"ad"}, "ad_domain": {"corp.northside.org"}, "ad_user": {"it-admin"}, "ad_pass": {"Join-Pass-1"}, "ad_group": {"Clinic Staff"}})
	if at, _ = b.post("/step/fleet", url.Values{"enroll": {""}}); at != "/step/fleet" {
		t.Fatal("hipaa pack must require the fleet")
	}
	code := strings.Repeat("ab", 24)
	at, _ = b.post("/step/fleet", url.Values{"enroll": {code}})
	// HIPAA sends nothing to the cloud, so the cloud keys step is skipped.
	if at != "/step/backup" {
		t.Fatalf("after fleet: %s", at)
	}
	if at, body = b.post("/step/backup", url.Values{"dest": {"fleet"}}); at != "/step/backup" || !strings.Contains(body, "tick the box") {
		t.Fatal("unconfirmed recovery code accepted")
	}
	b.post("/step/backup", url.Values{"dest": {"fleet"}, "confirmed": {"yes"}})
	at, _ = b.post("/step/model", url.Values{"pull": {"yes"}})
	if at != "/step/review" {
		t.Fatalf("model -> %s", at)
	}
	resp, _ := b.c.Get(ts.URL + "/step/review")
	rv, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(rv), "Active Directory corp.northside.org") || strings.Contains(string(rv), "Correct-Horse") {
		t.Fatalf("review page wrong or leaks the password")
	}
	at, body = b.post("/finish", nil)
	if at != "/done" || !strings.Contains(body, "All set") {
		t.Fatalf("finish: %s %s", at, body)
	}
	want := []string{"hostnamectl set-hostname front-desk", "timedatectl set-timezone America/Chicago", "useradd -m -G wheel -c Dana Reyes dreyes", "chpasswd ",
		"enclave-sso join-ad it-admin", "systemctl restart enclave-fleet-agent.service", "systemd-creds encrypt", "systemctl start --no-block enclave-backup.service", "systemd-run --unit=enclave-model-pull"}
	for _, w := range want {
		found := false
		for _, c := range r.calls {
			found = found || strings.HasPrefix(c, w)
		}
		if !found {
			t.Errorf("missing command %q in %v", w, r.calls)
		}
	}
	if r.stdin["chpasswd "] != "dreyes:Correct-Horse-9\n" || r.stdin["enclave-sso join-ad it-admin"] != "Join-Pass-1\n" {
		t.Fatal("secrets must go on stdin")
	}
	for c := range r.stdin {
		if strings.Contains(c, "Correct-Horse") || strings.Contains(c, "Join-Pass") {
			t.Fatalf("secret in command line: %s", c)
		}
	}
	// The sealed backup key is the code shown on the page.
	var sealed string
	for c, in := range r.stdin {
		if strings.HasPrefix(c, "systemd-creds encrypt") {
			sealed = in
		}
	}
	if k, err := backup.ParseRecoveryCode(sealed); err != nil || k != s.key {
		t.Fatal("sealed key isn't the recovery code shown")
	}
	for p, want := range map[string]string{
		"var/lib/enclave-fleet/enroll-token": code, "etc/enclave/sso.json": `"Clinic Staff"`, "etc/enclave/backup.json": `"destination": "fleet"`, "var/lib/enclave/setup.json": `"admin": "dreyes"`,
	} {
		got, _ := os.ReadFile(filepath.Join(root, p))
		if !strings.Contains(string(got), want) {
			t.Errorf("%s: %s", p, got)
		}
	}
	if s.ans.Password != "" || s.ans.ADPass != "" {
		t.Fatal("secrets kept in memory after finishing")
	}
	// Once finished, every page shows the result.
	if resp, _ := b.c.Get(ts.URL + "/step/admin"); resp.Request.URL.Path != "/done" {
		t.Fatal("wizard still open after finishing")
	}
}

func TestRemoteNeedsPIN(t *testing.T) {
	s, _, _ := newServer(t, "baseline")
	h := s.Handler()
	req := httptest.NewRequest("GET", "/step/name", nil)
	req.RemoteAddr = "192.168.1.50:4000"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 303 || w.Header().Get("Location") != "/pin" {
		t.Fatalf("remote without PIN: %d %s", w.Code, w.Header().Get("Location"))
	}
	try := func(pin string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/pin", strings.NewReader("pin="+pin))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "192.168.1.50:4000"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	if w := try("000000"); w.Code != 200 || !strings.Contains(w.Body.String(), "That PIN isn") {
		t.Fatal("wrong PIN accepted")
	}
	w = try("123456")
	if w.Code != 303 {
		t.Fatalf("right PIN: %d", w.Code)
	}
	req = httptest.NewRequest("GET", "/step/name", nil)
	req.RemoteAddr = "192.168.1.50:4000"
	req.Header.Set("Cookie", w.Header().Get("Set-Cookie"))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("with PIN cookie: %d", w.Code)
	}
	// Baseline allows cloud: the keys step shows.
	if _, v := s.stepIndex("x"); len(v) != 9 {
		t.Fatalf("baseline steps: %d", len(v))
	}
}

func TestEncryptedDiskRecoveryKey(t *testing.T) {
	root := t.TempDir()
	put(t, root, "usr/share/enclave/client.json", `{"client":"c","fleet":{"mode":"onprem"}}`)
	r := &rec{out: map[string]string{"enclave-disk status": `{"encrypted":true,"device":"/dev/vda3","tpm2":true,"recovery_keys":0}`}}
	s := &Server{Root: root, Run: r, PIN: "1"}
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	if !s.Mach.Disk.Encrypted || !s.Mach.Disk.TPM2 {
		t.Fatalf("disk status not read: %+v", s.Mach.Disk)
	}
	key := s.disk
	if len(key) != 71 || strings.Trim(key, "cbdefghijklnrtuv-") != "" {
		t.Fatalf("bad key %q", key)
	}
	for _, st := range s.steps {
		if st.ID == "backup" {
			req := httptest.NewRequest("POST", "/", strings.NewReader("dest=off"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if err := st.Save(req); err == nil {
				t.Error("backups off with an encrypted disk: key not confirmed but accepted")
			}
		}
	}
	s.Finish()
	if got := r.stdin["enclave-disk add-recovery-key"]; got != key+"\n" {
		t.Errorf("recovery key not enrolled: %q", got)
	}
	if s.disk != "" {
		t.Error("key kept after finishing")
	}
}
