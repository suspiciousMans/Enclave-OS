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

func TestMountEscape(t *testing.T) {
	dir := t.TempDir()
	mountRoots = []string{dir}
	t.Cleanup(func() { mountRoots = []string{"/var/lib/enclave", "/srv"} })
	work := filepath.Join(dir, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	// A symlink planted in the work dir that points at the host root.
	if err := os.Symlink("/", filepath.Join(work, "escape")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	m := &Manifest{Name: "m1", Image: "x", Isolation: "gvisor", DataClass: "local-only",
		Limits: Limits{CPU: "1", Memory: "1G", Timeout: "1m"}}
	// The linked dir and a leaf under it that does not exist yet: both resolve
	// out of the tree, so neither may be mounted.
	for name, host := range map[string]string{
		"a symlinked dir":         filepath.Join(work, "escape"),
		"a missing leaf under it": filepath.Join(work, "escape", "tmp"),
	} {
		m.Mounts = []Mount{{Host: host, Path: "/data"}}
		if _, err := RunCommand(m, "r1"); err == nil {
			t.Errorf("%s must not be mountable", name)
		}
	}
	// A leaf that does not exist yet, inside the tree, is fine.
	m.Mounts = []Mount{{Host: filepath.Join(work, "new"), Path: "/data"}}
	if _, err := RunCommand(m, "r1"); err != nil {
		t.Fatalf("a new leaf inside the tree should be allowed: %v", err)
	}
}

func TestEnsureAgentNetwork(t *testing.T) {
	dir := t.TempDir()
	state, logPath := filepath.Join(dir, "state"), filepath.Join(dir, "calls")
	if err := os.MkdirAll(state, 0o755); err != nil {
		t.Fatal(err)
	}
	// A stand-in podman that records what it was asked and keeps the bridge in
	// two marker files. A bridge from before this rule is "exists" without
	// "internal".
	script := "#!/bin/sh\necho \"$@\" >> '" + logPath + "'\ncase \"$1 $2\" in\n" +
		"'network exists') [ -f '" + state + "/exists' ] && exit 0 || exit 1 ;;\n" +
		"'network inspect') [ -f '" + state + "/internal' ] && echo true || echo false ;;\n" +
		"'network rm') rm -f '" + state + "/exists' '" + state + "/internal' ;;\n" +
		"'network create') touch '" + state + "/exists' '" + state + "/internal' ;;\n" +
		"esac\n"
	if err := os.WriteFile(filepath.Join(dir, "podman"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := os.WriteFile(filepath.Join(state, "exists"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := EnsureAgentNetwork(); err != nil {
		t.Fatalf("a bridge without --internal should be replaced: %v", err)
	}
	calls, _ := os.ReadFile(logPath)
	if !strings.Contains(string(calls), "network rm "+AgentNetwork) || !strings.Contains(string(calls), "network create --internal") {
		t.Fatalf("expected rm then create --internal, got:\n%s", calls)
	}
	// Now it is internal: kept as-is, not recreated.
	if err := os.WriteFile(logPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := EnsureAgentNetwork(); err != nil {
		t.Fatal(err)
	}
	calls, _ = os.ReadFile(logPath)
	if strings.Contains(string(calls), "network rm") || strings.Contains(string(calls), "network create") {
		t.Fatalf("an internal bridge must be kept, got:\n%s", calls)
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
