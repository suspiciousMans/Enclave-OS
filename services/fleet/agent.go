package fleet

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// AgentConfig is /etc/enclave/fleet.json, written from client.json's fleet block.
type AgentConfig struct {
	Mode            string   `json:"mode"` // hosted | onprem | airgapped
	ControlPlane    string   `json:"control_plane"`
	EnrollTokenFile string   `json:"enroll_token_file"`
	StateDir        string   `json:"state_dir"`
	OfflineDir      string   `json:"offline_dir"` // airgapped: desired.json (+ image archive) dropped here
	AuditLogs       []string `json:"audit_logs"`
	Client          string   `json:"client"`
}

// Runner runs system commands; tests swap in a fake.
type Runner interface {
	Run(name string, args ...string) ([]byte, error)
}

type ExecRunner struct{}

func (ExecRunner) Run(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

type Agent struct {
	Cfg     AgentConfig
	Run     Runner
	HTTP    *http.Client
	Now     func() time.Time
	Version string
	Log     func(format string, args ...any)
}

type creds struct {
	DeviceID string `json:"device_id"`
	Secret   string `json:"secret"`
	Client   string `json:"client"`
}

type agentState struct {
	Shipped map[string]uint64 `json:"shipped"` // audit log path -> last seq shipped
}

func (a *Agent) path(n string) string { return filepath.Join(a.Cfg.StateDir, n) }

func (a *Agent) loadJSON(n string, v any) error {
	b, err := os.ReadFile(a.path(n))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func (a *Agent) saveJSON(n string, v any) error {
	os.MkdirAll(a.Cfg.StateDir, 0o700)
	b, _ := json.MarshalIndent(v, "", "  ")
	return os.WriteFile(a.path(n), b, 0o600)
}

func (a *Agent) post(path string, c *creds, body io.Reader, out any) error {
	req, _ := http.NewRequest("POST", strings.TrimSuffix(a.Cfg.ControlPlane, "/")+path, body)
	req.Header.Set("Content-Type", "application/json")
	if c != nil {
		req.Header.Set("Authorization", "Device "+c.DeviceID+":"+c.Secret)
	}
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%s: %s %s", path, resp.Status, bytes.TrimSpace(b))
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func (a *Agent) enroll() (*creds, error) {
	var c creds
	if a.loadJSON("device.json", &c) == nil && c.DeviceID != "" {
		return &c, nil
	}
	tok, err := os.ReadFile(a.Cfg.EnrollTokenFile)
	if err != nil {
		return nil, fmt.Errorf("not enrolled and no enroll token: %w", err)
	}
	host, _ := os.Hostname()
	body, _ := json.Marshal(map[string]string{"token": strings.TrimSpace(string(tok)), "hostname": host})
	if err := a.post("/v1/enroll", nil, bytes.NewReader(body), &c); err != nil {
		return nil, err
	}
	if err := a.saveJSON("device.json", c); err != nil {
		return nil, err
	}
	os.Remove(a.Cfg.EnrollTokenFile) // one-time
	a.Log("enrolled as %s for client %s", c.DeviceID, c.Client)
	return &c, nil
}

// bootcStatus is the subset of `bootc status --json` we use.
type bootcStatus struct {
	Status struct {
		Booted *struct {
			Image *struct {
				Image       imageRef `json:"image"`
				ImageDigest string   `json:"imageDigest"`
			} `json:"image"`
		} `json:"booted"`
		Staged *struct {
			Image *struct {
				Image imageRef `json:"image"`
			} `json:"image"`
		} `json:"staged"`
	} `json:"status"`
}

// imageRef is bootc's image reference; non-registry transports are written
// as "<transport>:<path>", the same form the control plane hands out.
type imageRef struct {
	Image     string `json:"image"`
	Transport string `json:"transport"`
}

func (r imageRef) String() string {
	if r.Transport == "" || r.Transport == "registry" {
		return r.Image
	}
	return r.Transport + ":" + r.Image
}

func (a *Agent) Collect() Heartbeat {
	hb := Heartbeat{Hardware: map[string]string{}, Services: map[string]string{}, AgentVersion: a.Version, Time: a.Now().UTC(), Client: a.Cfg.Client}
	hb.Hostname, _ = os.Hostname()
	if out, err := a.Run.Run("bootc", "status", "--json"); err == nil {
		var st bootcStatus
		if json.Unmarshal(out, &st) == nil {
			if b := st.Status.Booted; b != nil && b.Image != nil {
				hb.BootedImage, hb.BootedDigest = b.Image.Image.String(), b.Image.ImageDigest
			}
			if s := st.Status.Staged; s != nil && s.Image != nil {
				hb.StagedImage = s.Image.Image.String()
			}
		}
	}
	if b, err := os.ReadFile("/run/enclave/hardware.env"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if k, v, ok := strings.Cut(l, "="); ok {
				hb.Hardware[k] = v
			}
		}
	}
	if out, err := a.Run.Run("systemctl", "--failed", "--no-legend", "--plain"); err == nil {
		for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if f := strings.Fields(l); len(f) > 0 {
				hb.FailedUnits = append(hb.FailedUnits, f[0])
			}
		}
	}
	for _, u := range []string{"enclave-gateway", "enclave-hwdetect", "enclave-health"} {
		out, _ := a.Run.Run("systemctl", "is-active", u)
		hb.Services[u] = strings.TrimSpace(string(out))
	}
	return hb
}

// Apply moves the box toward want: stage the new image any time, reboot into
// it only inside the maintenance window. bootc keeps the old image for rollback.
func (a *Agent) Apply(hb Heartbeat, want Desired) (string, error) {
	if want.Image == "" || want.Image == hb.BootedImage {
		return "up to date", nil
	}
	if hb.StagedImage != want.Image {
		args := []string{"switch"}
		img := want.Image
		if p, ok := strings.CutPrefix(img, "oci-archive:"); ok {
			args = append(args, "--transport", "oci-archive")
			img = p
		}
		if out, err := a.Run.Run("bootc", append(args, img)...); err != nil {
			return "", fmt.Errorf("bootc switch: %v: %s", err, out)
		}
		a.Log("staged %s", want.Image)
	}
	switch {
	case want.RebootPolicy == "never":
		return "staged; waiting for manual reboot", nil
	case want.RebootPolicy == "now" || InWindow(a.Now(), want.WindowStart, want.WindowEnd):
		if _, err := a.Run.Run("systemctl", "reboot"); err != nil {
			return "", err
		}
		return "rebooting into " + want.Image, nil
	}
	return fmt.Sprintf("staged; reboot in window %s-%s", want.WindowStart, want.WindowEnd), nil
}

// shipAudit sends audit entries newer than the last shipped seq.
func (a *Agent) shipAudit(c *creds) error {
	var st agentState
	a.loadJSON("state.json", &st)
	if st.Shipped == nil {
		st.Shipped = map[string]uint64{}
	}
	for _, p := range a.Cfg.AuditLogs {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		var buf bytes.Buffer
		last := st.Shipped[p]
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 16<<20)
		for sc.Scan() {
			var e struct{ Seq uint64 }
			if json.Unmarshal(sc.Bytes(), &e) != nil || e.Seq <= st.Shipped[p] {
				continue
			}
			line, _ := json.Marshal(map[string]any{"log": filepath.Base(filepath.Dir(p)), "entry": json.RawMessage(sc.Bytes())})
			buf.Write(append(line, '\n'))
			last = e.Seq
		}
		f.Close()
		if buf.Len() == 0 {
			continue
		}
		if err := a.post("/v1/audit", c, &buf, nil); err != nil {
			return err
		}
		st.Shipped[p] = last
	}
	return a.saveJSON("state.json", st)
}

// Once runs one heartbeat → desired → apply cycle.
func (a *Agent) Once() (string, error) {
	hb := a.Collect()
	if a.Cfg.Mode == "airgapped" {
		var want Desired
		b, err := os.ReadFile(filepath.Join(a.Cfg.OfflineDir, "desired.json"))
		if errors.Is(err, os.ErrNotExist) {
			return "airgapped: no offline update present", nil
		}
		if err != nil || json.Unmarshal(b, &want) != nil {
			return "", fmt.Errorf("offline desired.json unreadable")
		}
		return a.Apply(hb, want)
	}
	c, err := a.enroll()
	if err != nil {
		return "", err
	}
	if err := a.shipAudit(c); err != nil {
		a.Log("audit ship: %v", err)
	}
	body, _ := json.Marshal(hb)
	var want Desired
	if err := a.post("/v1/heartbeat", c, bytes.NewReader(body), &want); err != nil {
		return "", err
	}
	return a.Apply(hb, want)
}
