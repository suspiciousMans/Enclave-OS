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
	// Symlinks planted in the work dir: one to the host root, one dangling
	// that podman would follow to wherever it points by the time it runs.
	if err := os.Symlink("/", filepath.Join(work, "escape")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Symlink("/does-not-exist-enclave-test", filepath.Join(work, "dangling")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	m := &Manifest{Name: "m1", Image: "x", Isolation: "gvisor", DataClass: "local-only",
		Limits: Limits{CPU: "1", Memory: "1G", Timeout: "1m"}}
	// The linked dir, a leaf under it that does not exist yet, and the
	// dangling link with a leaf under it: all resolve out of the tree (or not
	// at all), so none may be mounted.
	for name, host := range map[string]string{
		"a symlinked dir":              filepath.Join(work, "escape"),
		"a missing leaf under it":      filepath.Join(work, "escape", "tmp"),
		"a dangling symlink":           filepath.Join(work, "dangling"),
		"a leaf under a dangling link": filepath.Join(work, "dangling", "leaf"),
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

func fakePodman(t *testing.T) (state, logPath string) {
	t.Helper()
	dir := t.TempDir()
	state, logPath = filepath.Join(dir, "state"), filepath.Join(dir, "calls")
	if err := os.MkdirAll(state, 0o755); err != nil {
		t.Fatal(err)
	}
	// A stand-in podman that records what it was asked and keeps the bridge in
	// marker files. "exists" without "internal" is a bridge from before this
	// rule; "inspect-fail" makes inspect fail, as a busy or broken podman does.
	script := "#!/bin/sh\necho \"$@\" >> '" + logPath + "'\ncase \"$1 $2\" in\n" +
		"'network exists') [ -f '" + state + "/exists' ] && exit 0 || exit 1 ;;\n" +
		"'network inspect') [ -f '" + state + "/inspect-fail' ] && exit 1\n" +
		"[ -f '" + state + "/internal' ] && echo true || echo false ;;\n" +
		"'network rm') rm -f '" + state + "/exists' '" + state + "/internal' ;;\n" +
		"'network create') touch '" + state + "/exists' '" + state + "/internal' ;;\n" +
		"esac\n"
	if err := os.WriteFile(filepath.Join(dir, "podman"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return state, logPath
}

func TestEnsureAgentNetwork(t *testing.T) {
	state, logPath := fakePodman(t)
	// A bridge from before this rule is replaced, not used as-is.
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

func TestEnsureAgentNetworkRefusesUnclearInspect(t *testing.T) {
	state, logPath := fakePodman(t)
	for _, marker := range []string{"exists", "internal", "inspect-fail"} {
		if err := os.WriteFile(filepath.Join(state, marker), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := EnsureAgentNetwork(); err == nil {
		t.Fatal("a bridge that cannot be inspected must not be replaced blindly")
	}
	if calls, _ := os.ReadFile(logPath); strings.Contains(string(calls), "network rm") {
		t.Fatalf("a flaky inspect must not delete a bridge:\n%s", calls)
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
