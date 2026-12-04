package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestTemplateAgentManifest(t *testing.T) {
	m, err := LoadManifest("../../clients/_template/rootfs/etc/enclave/agents/example-agent.json")
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := RunCommand(m, "r1")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"--cap-drop=all", "--read-only", "--runtime=runsc", "MemoryMax=" + m.Limits.Memory, "--network=" + AgentNetwork} {
		if !slices.ContainsFunc(cmd, func(s string) bool { return strings.Contains(s, want) }) {
			t.Errorf("command missing %q: %v", want, cmd)
		}
	}
	// The agent's data class travels with it, so the gateway can check the
	// request against it (the manifest is still the authority there).
	if !slices.Contains(cmd, "--env=ENCLAVE_DATA_CLASS="+m.DataClass) {
		t.Errorf("command missing the data class: %v", cmd)
	}
}

func TestEgressIsRefusedNotIgnored(t *testing.T) {
	m := &Manifest{Name: "e1", Image: "x", Limits: Limits{CPU: "1", Memory: "1G", Timeout: "1m"}}
	m.Egress = []string{"api.example.com"}
	m.Isolation, m.DataClass = "gvisor", "public"
	if _, err := RunCommand(m, "r1"); err == nil {
		t.Fatal("declaring egress must fail until the egress proxy exists")
	}
}

func TestMountCannotEscapeThroughSymlink(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "var/lib/enclave/work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	// A symlink planted in the work dir that points at the host root.
	if err := os.Symlink("/", filepath.Join(work, "escape")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	m := &Manifest{Name: "m1", Image: "x", Isolation: "gvisor", DataClass: "local-only",
		Limits: Limits{CPU: "1", Memory: "1G", Timeout: "1m"}}
	m.Mounts = []Mount{{Host: filepath.Join(work, "escape"), Path: "/data"}}
	if _, err := safeMountHost(m.Mounts[0].Host); err == nil {
		t.Fatal("a symlink out of the work dir must not be mountable")
	}
}

func TestRejects(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"badname": `{"name":"Bad Name","image":"x"}`,
		"mount":   `{"name":"a1","image":"x","mounts":[{"host":"/etc","path":"/e"}]}`,
		"unknown": `{"name":"a1","image":"x","surprise":true}`,
		"isolate": `{"name":"a1","image":"x","isolation":"none"}`,
		"noimage": `{"name":"a1"}`,
		"relpath": `{"name":"a1","image":"x","mounts":[{"host":"/var/lib/enclave/../..","path":"/e"}]}`,
	}
	for name, body := range cases {
		p := filepath.Join(dir, name+".json")
		os.WriteFile(p, []byte(body), 0o600)
		if _, err := LoadManifest(p); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}
