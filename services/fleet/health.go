package fleet

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Health is the machine-health part of a heartbeat: what an operator needs to
// see a box is fine (or why it isn't) without logging into it.
type Health struct {
	UptimeSec   int64       `json:"uptime_sec"`
	CPUs        int         `json:"cpus"`
	Load1       float64     `json:"load1"`
	MemTotalMB  int64       `json:"mem_total_mb"`
	MemAvailMB  int64       `json:"mem_avail_mb"`
	DiskTotalGB float64     `json:"disk_total_gb"` // the /var filesystem (models, audit, user data)
	DiskFreeGB  float64     `json:"disk_free_gb"`
	TempC       float64     `json:"temp_c,omitempty"` // hottest thermal zone
	GPUs        []GPUHealth `json:"gpus,omitempty"`
	GatewayOK   bool        `json:"gateway_ok"`
	ModelOK     bool        `json:"model_ok"`        // local inference engine answers /health
	Model       string      `json:"model,omitempty"` // model file chosen by enclave-hwdetect
	Policy      *PolicySum  `json:"policy,omitempty"`
	LastBackup  time.Time   `json:"last_backup,omitempty"`
}

type GPUHealth struct {
	Name        string  `json:"name"`
	VRAMTotalMB int64   `json:"vram_total_mb"`
	VRAMUsedMB  int64   `json:"vram_used_mb"`
	TempC       float64 `json:"temp_c,omitempty"`
	UtilPct     float64 `json:"util_pct,omitempty"`
}

// PolicySum is the result of `enclave-policy check` on the box.
type PolicySum struct {
	Pack   string   `json:"pack"`
	Passed int      `json:"passed"`
	Total  int      `json:"total"`
	Failed []string `json:"failed,omitempty"`
}

// HealthSample is one point of a device's health history (for the charts).
type HealthSample struct {
	Time     time.Time `json:"t"`
	Load     float64   `json:"load"`
	MemPct   float64   `json:"mem"`
	DiskPct  float64   `json:"disk"`
	TempC    float64   `json:"temp,omitempty"`
	VRAMPct  float64   `json:"vram,omitempty"`
	Failures int       `json:"fail,omitempty"`
}

const historyLen = 288 // 24 h at the default 5 min interval

func (h Health) MemUsedPct() float64 {
	if h.MemTotalMB == 0 {
		return 0
	}
	return 100 * float64(h.MemTotalMB-h.MemAvailMB) / float64(h.MemTotalMB)
}

func (h Health) DiskUsedPct() float64 {
	if h.DiskTotalGB == 0 {
		return 0
	}
	return 100 * (h.DiskTotalGB - h.DiskFreeGB) / h.DiskTotalGB
}

func (h Health) VRAMUsedPct() float64 {
	var t, u int64
	for _, g := range h.GPUs {
		t += g.VRAMTotalMB
		u += g.VRAMUsedMB
	}
	if t == 0 {
		return 0
	}
	return 100 * float64(u) / float64(t)
}

func (h Health) Sample(t time.Time, failures int) HealthSample {
	return HealthSample{Time: t, Load: h.Load1, MemPct: round1(h.MemUsedPct()), DiskPct: round1(h.DiskUsedPct()), TempC: h.TempC, VRAMPct: round1(h.VRAMUsedPct()), Failures: failures}
}

func round1(f float64) float64 { return float64(int(f*10+0.5)) / 10 }

// Device states shown on the dashboard.
const (
	StateHealthy  = "healthy"
	StateDegraded = "degraded"
	StateOffline  = "offline"
	StateLocked   = "locked"
	StateWiped    = "wiped"
	StateNew      = "waiting" // enrolled, no heartbeat yet
)

// OfflineAfter is how long without a heartbeat before a box counts as offline.
const OfflineAfter = 15 * time.Minute

// Assess turns the last heartbeat into a state and the reasons for it.
func (d Device) Assess(now time.Time) (string, []string) {
	if d.Wiped {
		return StateWiped, []string{"wiped " + d.WipedAt.Format("2006-01-02 15:04")}
	}
	if d.LastSeen.IsZero() {
		return StateNew, nil
	}
	if now.Sub(d.LastSeen) > OfflineAfter {
		off := now.Sub(d.LastSeen)
		txt := fmt.Sprintf("%d min", int(off.Minutes()))
		if off >= 48*time.Hour {
			txt = fmt.Sprintf("%d days", int(off.Hours()/24))
		} else if off >= 2*time.Hour {
			txt = fmt.Sprintf("%d hours", int(off.Hours()))
		}
		return StateOffline, []string{"no report for " + txt}
	}
	if d.Last.Locked {
		return StateLocked, []string{"locked: " + d.Last.LockReason}
	}
	var why []string
	if n := len(d.Last.FailedUnits); n > 0 {
		why = append(why, strconv.Itoa(n)+" failed unit(s): "+strings.Join(d.Last.FailedUnits, ", "))
	}
	h := d.Last.Health
	if h != nil {
		if !h.GatewayOK {
			why = append(why, "gateway not answering")
		}
		if !h.ModelOK {
			why = append(why, "local model not answering")
		}
		if h.DiskTotalGB > 0 && h.DiskFreeGB/h.DiskTotalGB < 0.10 {
			why = append(why, "disk over 90% full")
		}
		if h.MemTotalMB > 0 && float64(h.MemAvailMB)/float64(h.MemTotalMB) < 0.05 {
			why = append(why, "memory nearly exhausted")
		}
		if h.TempC >= 90 {
			why = append(why, "running hot ("+strconv.Itoa(int(h.TempC))+" C)")
		}
		for _, g := range h.GPUs {
			if g.TempC >= 90 {
				why = append(why, "GPU running hot ("+strconv.Itoa(int(g.TempC))+" C)")
			}
		}
		if p := h.Policy; p != nil && p.Passed < p.Total {
			why = append(why, "policy "+p.Pack+": "+strings.Join(p.Failed, ", "))
		}
	}
	if len(why) > 0 {
		return StateDegraded, why
	}
	return StateHealthy, nil
}

// collectHealth reads /proc, /sys and the local services. root lets tests
// point it at a fake filesystem.
func (a *Agent) collectHealth() *Health {
	root := a.Cfg.Root
	if root == "" {
		root = "/"
	}
	p := func(s string) string { return filepath.Join(root, s) }
	h := &Health{}
	if b, err := os.ReadFile(p("proc/uptime")); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			v, _ := strconv.ParseFloat(f[0], 64)
			h.UptimeSec = int64(v)
		}
	}
	if b, err := os.ReadFile(p("proc/loadavg")); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			h.Load1, _ = strconv.ParseFloat(f[0], 64)
		}
	}
	if f, err := os.Open(p("proc/cpuinfo")); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "processor") {
				h.CPUs++
			}
		}
		f.Close()
	}
	mem := readKV(p("proc/meminfo"))
	h.MemTotalMB = kb(mem["MemTotal"]) / 1024
	h.MemAvailMB = kb(mem["MemAvailable"]) / 1024
	var fs syscall.Statfs_t
	disk := a.Cfg.DiskPath
	if disk == "" {
		disk = p("var")
	}
	if syscall.Statfs(disk, &fs) == nil {
		h.DiskTotalGB = round1(float64(fs.Blocks) * float64(fs.Bsize) / (1 << 30))
		h.DiskFreeGB = round1(float64(fs.Bavail) * float64(fs.Bsize) / (1 << 30))
	}
	zones, _ := filepath.Glob(p("sys/class/thermal/thermal_zone*/temp"))
	for _, z := range zones {
		if b, err := os.ReadFile(z); err == nil {
			if v, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64); err == nil && v/1000 > h.TempC {
				h.TempC = v / 1000
			}
		}
	}
	h.GPUs = a.gpuHealth(p)
	hc := &http.Client{Timeout: 3 * time.Second}
	get := func(u string) bool {
		if u == "" {
			return false
		}
		r, err := hc.Get(u)
		if err != nil {
			return false
		}
		r.Body.Close()
		return r.StatusCode == 200
	}
	h.GatewayOK = get(a.Cfg.GatewayHealth)
	h.ModelOK = get(a.Cfg.ModelHealth)
	hw := readKV(p("run/enclave/hardware.env"))
	h.Model = hw["ENCLAVE_MODEL"]
	if b, err := os.ReadFile(p("run/enclave/policy-check.json")); err == nil {
		var ps PolicySum
		if json.Unmarshal(b, &ps) == nil && ps.Total > 0 {
			h.Policy = &ps
		}
	}
	if st, err := os.Stat(p("var/lib/enclave/backup/last")); err == nil {
		h.LastBackup = st.ModTime().UTC()
	}
	return h
}

// gpuHealth asks nvidia-smi for NVIDIA cards and reads amdgpu's sysfs files.
func (a *Agent) gpuHealth(p func(string) string) []GPUHealth {
	var out []GPUHealth
	if b, err := a.Run.Run("nvidia-smi", "--query-gpu=name,memory.total,memory.used,temperature.gpu,utilization.gpu", "--format=csv,noheader,nounits"); err == nil {
		for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			f := strings.Split(l, ",")
			if len(f) < 5 {
				continue
			}
			num := func(i int) float64 { v, _ := strconv.ParseFloat(strings.TrimSpace(f[i]), 64); return v }
			out = append(out, GPUHealth{Name: strings.TrimSpace(f[0]), VRAMTotalMB: int64(num(1)), VRAMUsedMB: int64(num(2)), TempC: num(3), UtilPct: num(4)})
		}
	}
	cards, _ := filepath.Glob(p("sys/class/drm/card[0-9]*/device/mem_info_vram_total"))
	for _, c := range cards {
		dev := filepath.Dir(c)
		total := readInt(c)
		if total == 0 {
			continue
		}
		g := GPUHealth{Name: "AMD GPU", VRAMTotalMB: total >> 20, VRAMUsedMB: readInt(filepath.Join(dev, "mem_info_vram_used")) >> 20, UtilPct: float64(readInt(filepath.Join(dev, "gpu_busy_percent")))}
		if hw, _ := filepath.Glob(filepath.Join(dev, "hwmon/hwmon*/temp1_input")); len(hw) > 0 {
			g.TempC = float64(readInt(hw[0])) / 1000
		}
		out = append(out, g)
	}
	return out
}

func readInt(path string) int64 {
	b, _ := os.ReadFile(path)
	v, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return v
}

// readKV reads "Key: value" (meminfo) and "KEY=value" (env) files.
func readKV(path string) map[string]string {
	m := map[string]string{}
	b, err := os.ReadFile(path)
	if err != nil {
		return m
	}
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			k, v, ok = strings.Cut(l, ":")
		}
		if ok {
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return m
}

func kb(s string) int64 {
	v, _ := strconv.ParseInt(strings.TrimSpace(strings.TrimSuffix(s, "kB")), 10, 64)
	return v
}
