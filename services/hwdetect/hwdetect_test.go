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
