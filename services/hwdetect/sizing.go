package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// Model sizing: measure the memory the chosen engine can use, then pick the
// largest model tier (and context length) that fits. If that model isn't on
// disk yet, run the largest one that is, and report what to download.

type Model struct {
	ID      string  `json:"id"`
	File    string  `json:"file"`
	ParamsB float64 `json:"params_b"`
	SizeGB  float64 `json:"size_gb"`
	KVGB8k  float64 `json:"kv_gb_8k"`
	URL     string  `json:"url,omitempty"`
}

type Catalog struct {
	CPUMaxParamsB float64 `json:"cpu_max_params_b"` // bigger models are too slow without a GPU
	Models        []Model `json:"models"`
}

const overheadGB = 0.5

func (m Model) NeedGB(ctx int) float64 { return m.SizeGB + m.KVGB8k*float64(ctx)/8192 + overheadGB }

// Memory is what the engine can use.
type Memory struct {
	RAMGB    float64
	VRAMGB   float64 // dedicated GPU memory usable by the engine (summed over GPUs of the chosen vendor)
	Unified  bool    // GPU shares system RAM (iGPU / APU)
	BudgetGB float64
	Source   string
}

// Budget decides how much memory the model may take for this engine.
func Budget(accel string, ramGB, vramGB float64, unifiedGB float64) Memory {
	m := Memory{RAMGB: ramGB, VRAMGB: vramGB}
	switch {
	case accel != AccelCPU && vramGB >= 2:
		// Dedicated memory: keep 1 GB for the driver and compute buffers.
		m.BudgetGB, m.Source = vramGB-1, fmt.Sprintf("%.0f GB GPU memory", vramGB)
	case accel == AccelCUDA:
		// nvidia-smi didn't answer: assume a modest card rather than guess big.
		m.BudgetGB, m.Source = 7, "NVIDIA GPU (memory unknown, assuming 8 GB)"
	case accel == AccelROCm || accel == AccelVulkan:
		// Integrated GPU or APU: it shares system RAM. Leave half for the OS
		// and agents unless the firmware set aside a big GPU carve-out.
		m.Unified = true
		m.BudgetGB = max(ramGB*0.5, unifiedGB*0.9)
		m.Source = fmt.Sprintf("shared memory (%.0f GB RAM)", ramGB)
	default:
		m.BudgetGB, m.Source = ramGB*0.6, fmt.Sprintf("%.0f GB RAM, CPU only", ramGB)
	}
	return m
}

type Choice struct {
	Recommended Model  // largest tier that fits
	Run         string // file to run (may be a smaller present tier, or default.gguf)
	Ctx         int
	GPULayers   int
	Missing     bool // the recommended model isn't downloaded
	Reason      string
}

// Choose picks a model and context for mem. present reports whether a file
// is on disk.
func Choose(cat Catalog, accel string, mem Memory, present func(string) bool) (Choice, error) {
	c := Choice{Ctx: 8192}
	if accel == AccelCUDA || accel == AccelROCm || accel == AccelVulkan {
		c.GPULayers = 999
	}
	cpuCap := cat.CPUMaxParamsB
	if cpuCap == 0 {
		cpuCap = 15
	}
	fits := func(m Model, ctx int) bool {
		if accel == AccelCPU && m.ParamsB > cpuCap {
			return false
		}
		return m.NeedGB(ctx) <= mem.BudgetGB
	}
	best := -1
	for i, m := range cat.Models {
		if fits(m, 8192) {
			best = i
		}
	}
	if best < 0 {
		if len(cat.Models) == 0 {
			return c, fmt.Errorf("model catalog is empty")
		}
		best = 0 // smallest; may not fit, but it's the only option
	}
	c.Recommended = cat.Models[best]
	// Spare memory buys a longer context.
	for _, ctx := range []int{32768, 16384} {
		if fits(c.Recommended, ctx) {
			c.Ctx = ctx
			break
		}
	}
	c.Reason = fmt.Sprintf("%s fits %s (needs %.1f of %.1f GB at %dk context)", c.Recommended.ID, mem.Source, c.Recommended.NeedGB(c.Ctx), mem.BudgetGB, c.Ctx/1024)
	if present(c.Recommended.File) {
		c.Run = c.Recommended.File
		return c, nil
	}
	c.Missing = true
	for i := best - 1; i >= 0; i-- {
		if present(cat.Models[i].File) {
			c.Run = cat.Models[i].File
			c.Ctx = 8192
			c.Reason += fmt.Sprintf("; not downloaded yet, running %s meanwhile", cat.Models[i].ID)
			return c, nil
		}
	}
	if present("default.gguf") {
		c.Run, c.Ctx = "default.gguf", 8192
		c.Reason += "; not downloaded yet, running default.gguf meanwhile"
		return c, nil
	}
	c.Reason += "; no model on disk yet"
	return c, nil
}

func ramGB(meminfo string) float64 {
	b, err := os.ReadFile(meminfo)
	if err != nil {
		return 0
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "MemTotal:"); ok {
			kb, _ := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "kB")), 64)
			return kb / (1 << 20)
		}
	}
	return 0
}

// gpuMemGB sums VRAM for the GPUs the engine will use. NVIDIA via
// nvidia-smi; AMD via amdgpu's sysfs (also reports the GTT size, which is
// what an APU can map).
func gpuMemGB(accel, pciRoot string, gpus []string) (vram, gtt float64) {
	switch accel {
	case AccelCUDA:
		out, err := exec.Command("nvidia-smi", "--query-gpu=memory.total", "--format=csv,noheader,nounits").Output()
		if err == nil {
			for _, l := range strings.Fields(string(out)) {
				mb, _ := strconv.ParseFloat(l, 64)
				vram += mb / 1024
			}
		}
	case AccelROCm, AccelVulkan:
		for _, g := range gpus {
			vendor, addr, _ := strings.Cut(g, ":")
			if vendor != vAMD {
				continue
			}
			read := func(f string) float64 {
				b, _ := os.ReadFile(filepath.Join(pciRoot, addr, f))
				v, _ := strconv.ParseFloat(strings.TrimSpace(string(b)), 64)
				return v / (1 << 30)
			}
			vram += read("mem_info_vram_total")
			gtt += read("mem_info_gtt_total")
		}
	}
	return
}

func loadCatalog(p string) (Catalog, error) {
	var c Catalog
	b, err := os.ReadFile(p)
	if err != nil {
		return c, err
	}
	return c, json.Unmarshal(b, &c)
}
