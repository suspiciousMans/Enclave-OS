package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDetect(t *testing.T) {
	igpu := Device{Vendor: vIntel, Class: "0x030000"}
	npu := Device{Vendor: vIntel, Class: "0x120000"}
	cases := []struct {
		name string
		devs []Device
		want string
	}{
		{"none", nil, AccelCPU},
		{"intel igpu", []Device{igpu}, AccelVulkan},
		{"intel + nvidia", []Device{igpu, {Vendor: vNVIDIA, Class: "0x030200"}}, AccelCUDA},
		{"amd", []Device{{Vendor: vAMD, Class: "0x038000"}}, AccelROCm},
		{"npu only", []Device{npu}, AccelCPU},
		{"qemu vga", []Device{{Vendor: "0x1234", Class: "0x030000"}}, AccelCPU},
	}
	for _, c := range cases {
		if got := Detect(c.devs, nil).Accel; got != c.want {
			t.Errorf("%s: got %s want %s", c.name, got, c.want)
		}
	}
	if !Detect([]Device{npu}, nil).NPU {
		t.Error("npu not flagged")
	}
	noRocm := func(Device) bool { return false }
	if got := Detect([]Device{{Vendor: vAMD, Class: "0x030000"}}, noRocm).Accel; got != AccelVulkan {
		t.Errorf("unsupported AMD should fall back to vulkan, got %s", got)
	}
}

func TestScanPCI(t *testing.T) {
	root := t.TempDir()
	d := filepath.Join(root, "0000:01:00.0")
	os.MkdirAll(d, 0o755)
	os.WriteFile(filepath.Join(d, "vendor"), []byte("0x10de\n"), 0o644)
	os.WriteFile(filepath.Join(d, "class"), []byte("0x030000\n"), 0o644)
	devs, err := scanPCI(root)
	if err != nil || len(devs) != 1 || Detect(devs, nil).Accel != AccelCUDA {
		t.Fatalf("devs=%v err=%v", devs, err)
	}
}

func TestModelSizing(t *testing.T) {
	cat, err := loadCatalog("../../base/rootfs/usr/share/enclave/models.json")
	if err != nil {
		t.Fatal(err)
	}
	all := func(string) bool { return true }
	cases := []struct {
		name         string
		accel        string
		ram, vram, g float64
		want         string
	}{
		{"8 GB laptop, CPU", AccelCPU, 8, 0, 0, "llama3.2-3b"},
		{"64 GB server, CPU (capped for speed)", AccelCPU, 64, 0, 0, "qwen2.5-14b"},
		{"RTX 4060 8 GB", AccelCUDA, 32, 8, 0, "qwen2.5-7b"},
		{"RTX 4090 24 GB", AccelCUDA, 64, 24, 0, "qwen2.5-32b"},
		{"2x RTX 6000 Ada 96 GB", AccelCUDA, 256, 96, 0, "llama3.3-70b"},
		{"Radeon 7900 XTX 24 GB", AccelROCm, 64, 24, 0, "qwen2.5-32b"},
		{"Intel iGPU, 16 GB shared", AccelVulkan, 16, 0, 0, "qwen2.5-7b"},
		{"Strix Halo APU, 128 GB", AccelROCm, 128, 0.5, 96, "llama3.3-70b"},
		{"tiny 2 GB box", AccelCPU, 2, 0, 0, "qwen2.5-0.5b"},
	}
	for _, c := range cases {
		ch, err := Choose(cat, c.accel, Budget(c.accel, c.ram, c.vram, c.g), all)
		if err != nil || ch.Recommended.ID != c.want {
			t.Errorf("%s: got %s (%s) want %s", c.name, ch.Recommended.ID, ch.Reason, c.want)
		}
		if ch.Recommended.NeedGB(ch.Ctx) > Budget(c.accel, c.ram, c.vram, c.g).BudgetGB && c.want != "qwen2.5-0.5b" {
			t.Errorf("%s: picked context %d that doesn't fit", c.name, ch.Ctx)
		}
	}
	// 24 GB card, only the 7B and default.gguf downloaded: runs 7B, flags the 32B as missing.
	have := map[string]bool{"qwen2.5-7b-instruct-q4_k_m.gguf": true, "default.gguf": true}
	ch, _ := Choose(cat, AccelCUDA, Budget(AccelCUDA, 64, 24, 0), func(f string) bool { return have[f] })
	if ch.Run != "qwen2.5-7b-instruct-q4_k_m.gguf" || !ch.Missing || ch.Recommended.ID != "qwen2.5-32b" {
		t.Fatalf("partial download: %+v", ch)
	}
	// Nothing from the catalog: the image's default.gguf still runs (pilot).
	ch, _ = Choose(cat, AccelCPU, Budget(AccelCPU, 8, 0, 0), func(f string) bool { return f == "default.gguf" })
	if ch.Run != "default.gguf" || ch.GPULayers != 0 {
		t.Fatalf("default fallback: %+v", ch)
	}
}

func TestMainWritesEnv(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "meminfo"), []byte("MemTotal:       16384000 kB\n"), 0o644)
	gpu := filepath.Join(dir, "pci", "0000:03:00.0")
	os.MkdirAll(gpu, 0o755)
	os.WriteFile(filepath.Join(gpu, "vendor"), []byte("0x1002\n"), 0o644)
	os.WriteFile(filepath.Join(gpu, "class"), []byte("0x030000\n"), 0o644)
	os.WriteFile(filepath.Join(gpu, "mem_info_vram_total"), []byte("17163091968\n"), 0o644)
	vram, _ := gpuMemGB(AccelROCm, filepath.Join(dir, "pci"), []string{"0x1002:0000:03:00.0"})
	if vram < 15.9 || vram > 16.1 {
		t.Fatalf("vram %.2f", vram)
	}
	if r := ramGB(filepath.Join(dir, "meminfo")); r < 15.6 || r > 15.7 {
		t.Fatalf("ram %.2f", r)
	}
}
