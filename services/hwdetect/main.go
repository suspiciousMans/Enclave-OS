// enclave-hwdetect runs at every boot. Enclave OS ships one universal image
// with every GPU/NPU driver baked in (package set follows CachyOS chwd
// profiles); this tool picks which inference engine to start for the hardware
// actually present, and writes /run/enclave/hardware.env for other services.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

type Device struct {
	Vendor, Class, Addr string
}

const (
	vNVIDIA = "0x10de"
	vAMD    = "0x1002"
	vIntel  = "0x8086"
)

// Accel names map to enclave-llama-<accel>.service (Quadlet units).
const (
	AccelCUDA   = "cuda"
	AccelROCm   = "rocm"
	AccelVulkan = "vulkan"
	AccelCPU    = "cpu"
)

type Result struct {
	Accel   string
	GPUs    []string // vendor:addr
	NPU     bool
	Summary string
}

// Emulated display adapters in VMs: not usable for inference.
var virtualVendors = map[string]bool{
	"0x1234": true, // QEMU/Bochs std VGA
	"0x1af4": true, // virtio-gpu
	"0x1b36": true, // Red Hat QXL
	"0x15ad": true, // VMware SVGA
	"0x1414": true, // Hyper-V
	"0x80ee": true, // VirtualBox
}

func isDisplay(class string) bool { return strings.HasPrefix(class, "0x03") }
func isAccel(class string) bool   { return strings.HasPrefix(class, "0x12") }

// Detect picks the best engine: NVIDIA > AMD > any other GPU via Vulkan > CPU.
func Detect(devs []Device, rocmSupported func(Device) bool) Result {
	var r Result
	var nv, amd, other bool
	for _, d := range devs {
		if virtualVendors[d.Vendor] {
			continue
		}
		switch {
		case isDisplay(d.Class) || (isAccel(d.Class) && d.Vendor != vIntel):
			r.GPUs = append(r.GPUs, d.Vendor+":"+d.Addr)
			switch d.Vendor {
			case vNVIDIA:
				nv = true
			case vAMD:
				if rocmSupported == nil || rocmSupported(d) {
					amd = true
				} else {
					other = true
				}
			default:
				other = true
			}
		case isAccel(d.Class) && d.Vendor == vIntel:
			r.NPU = true
		}
	}
	switch {
	case nv:
		r.Accel = AccelCUDA
	case amd:
		r.Accel = AccelROCm
	case other:
		r.Accel = AccelVulkan
	default:
		r.Accel = AccelCPU
	}
	r.Summary = fmt.Sprintf("accel=%s gpus=%d npu=%v", r.Accel, len(r.GPUs), r.NPU)
	return r
}

func scanPCI(root string) ([]Device, error) {
	dirs, err := filepath.Glob(filepath.Join(root, "*"))
	if err != nil {
		return nil, err
	}
	sort.Strings(dirs)
	var out []Device
	for _, d := range dirs {
		v, err1 := os.ReadFile(filepath.Join(d, "vendor"))
		c, err2 := os.ReadFile(filepath.Join(d, "class"))
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, Device{Vendor: strings.TrimSpace(string(v)), Class: strings.TrimSpace(string(c)), Addr: filepath.Base(d)})
	}
	return out, nil
}

func main() {
	pci := flag.String("pci", "/sys/bus/pci/devices", "PCI sysfs root")
	out := flag.String("out", "/run/enclave/hardware.env", "env file to write")
	start := flag.Bool("start", false, "(re)start the matching enclave-llama-<accel>.service with the sized model")
	catalog := flag.String("catalog", "/usr/share/enclave/models.json", "model tiers")
	modelsDir := flag.String("models", "/var/lib/enclave/models", "model files")
	meminfo := flag.String("meminfo", "/proc/meminfo", "meminfo file")
	llamaEnv := flag.String("llama-env", "/run/enclave/llama.env", "env file for the inference engine")
	forceModel := flag.String("model", os.Getenv("ENCLAVE_MODEL"), "override the model file")
	force := flag.String("accel", os.Getenv("ENCLAVE_ACCEL"), "override detection (cuda|rocm|vulkan|cpu)")
	flag.Parse()

	devs, err := scanPCI(*pci)
	if err != nil {
		log.Fatal(err)
	}
	r := Detect(devs, nil)
	if *force != "" {
		r.Accel = *force
	}
	env := fmt.Sprintf("ENCLAVE_ACCEL=%s\nENCLAVE_GPUS=%s\nENCLAVE_NPU=%v\n", r.Accel, strings.Join(r.GPUs, ","), r.NPU)

	// Model sizing.
	vram, gtt := gpuMemGB(r.Accel, *pci, r.GPUs)
	mem := Budget(r.Accel, ramGB(*meminfo), vram, gtt)
	llama := ""
	if cat, err := loadCatalog(*catalog); err != nil {
		log.Printf("model catalog: %v (sizing skipped)", err)
	} else if ch, err := Choose(cat, r.Accel, mem, func(f string) bool {
		st, err := os.Stat(filepath.Join(*modelsDir, f))
		return err == nil && st.Size() > 0
	}); err != nil {
		log.Printf("model sizing: %v", err)
	} else {
		if *forceModel != "" {
			ch.Run, ch.Reason = *forceModel, "set by ENCLAVE_MODEL"
		}
		env += fmt.Sprintf("ENCLAVE_RAM_GB=%.1f\nENCLAVE_VRAM_GB=%.1f\nENCLAVE_MODEL_BUDGET_GB=%.1f\nENCLAVE_MODEL=%s\nENCLAVE_MODEL_RECOMMENDED=%s\nENCLAVE_MODEL_MISSING=%v\nENCLAVE_MODEL_URL=%s\nENCLAVE_CTX=%d\nENCLAVE_MODEL_REASON=%q\n",
			mem.RAMGB, mem.VRAMGB, mem.BudgetGB, ch.Run, ch.Recommended.File, ch.Missing, ch.Recommended.URL, ch.Ctx, ch.Reason)
		if ch.Run != "" {
			llama = fmt.Sprintf("LLAMA_ARG_MODEL=/models/%s\nLLAMA_ARG_CTX_SIZE=%d\nLLAMA_ARG_N_GPU_LAYERS=%d\n", ch.Run, ch.Ctx, ch.GPULayers)
		}
		r.Summary += " model=" + ch.Run + " ctx=" + fmt.Sprint(ch.Ctx) + " (" + ch.Reason + ")"
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(*llamaEnv), 0o755); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*out, []byte(env), 0o644); err != nil {
		log.Fatal(err)
	}
	if llama == "" {
		llama = "LLAMA_ARG_MODEL=/models/default.gguf\nLLAMA_ARG_CTX_SIZE=8192\n"
	}
	old, _ := os.ReadFile(*llamaEnv)
	changed := string(old) != llama
	{
		if err := os.WriteFile(*llamaEnv, []byte(llama), 0o644); err != nil {
			log.Fatal(err)
		}
	}
	fmt.Println(r.Summary)
	if *start {
		unit := "enclave-llama-" + r.Accel + ".service"
		if b, err := exec.Command("systemctl", map[bool]string{true: "restart", false: "start"}[changed], "--no-block", unit).CombinedOutput(); err != nil {
			log.Fatalf("start %s: %v: %s", unit, err, b)
		}
	}
}
