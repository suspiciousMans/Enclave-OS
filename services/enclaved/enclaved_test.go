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
	cmd := RunCommand(m, "r1")
	for _, want := range []string{"--cap-drop=all", "--read-only", "--runtime=runsc", "MemoryMax=" + m.Limits.Memory} {
		if !slices.ContainsFunc(cmd, func(s string) bool { return strings.Contains(s, want) }) {
			t.Errorf("command missing %q: %v", want, cmd)
		}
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
	}
	for name, body := range cases {
		p := filepath.Join(dir, name+".json")
		os.WriteFile(p, []byte(body), 0o600)
		if _, err := LoadManifest(p); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}
