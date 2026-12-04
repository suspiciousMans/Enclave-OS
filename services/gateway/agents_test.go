package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolve(t *testing.T) {
	r := &AgentRegistry{Dir: "x", byName: map[string]string{
		"intake":  ClassLocalOnly,
		"summary": ClassInternal,
		"news":    ClassPublic,
	}}
	cases := []struct {
		name, agent, claimed, want, src string
		widened                         bool
	}{
		{"manifest only", "intake", "", ClassLocalOnly, "manifest", false},
		{"narrower wins", "news", ClassInternal, ClassInternal, "request (narrower than manifest)", false},
		{"cannot widen", "intake", ClassPublic, ClassLocalOnly, "manifest (caller asked for public)", true},
		{"same class", "summary", ClassInternal, ClassInternal, "manifest", false},
		{"invalid class ignored", "intake", "secret", ClassLocalOnly, "manifest (caller asked for invalid class secret)", true},
		{"unregistered gets the default", "stranger", ClassPublic, ClassLocalOnly, "default (caller asked for public)", true},
		{"unregistered narrower is fine", "stranger", ClassLocalOnly, ClassLocalOnly, "default (no manifest for this caller)", false},
	}
	for _, c := range cases {
		got := r.Resolve(c.agent, c.claimed, ClassLocalOnly)
		if got.Class != c.want || got.Source != c.src || got.Widened != c.widened {
			t.Errorf("%s: got class=%q source=%q widened=%v, want %q %q %v", c.name, got.Class, got.Source, got.Widened, c.want, c.src, c.widened)
		}
	}
	if got := r.Resolve("intake", "", ClassPublic); got.Agent != "intake" || !got.Known {
		t.Errorf("known agent not reported: %+v", got)
	}
	if got := r.Resolve("", "", ClassLocalOnly); got.Agent != "anonymous" {
		t.Errorf("empty agent should be anonymous: %+v", got)
	}
}

func TestLoadAgents(t *testing.T) {
	dir := t.TempDir()
	write := func(name, class string) {
		body, _ := json.Marshal(map[string]string{"name": name, "data_class": class, "image": "x"})
		if err := os.WriteFile(filepath.Join(dir, name+".json"), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("intake", "local-only")
	write("news", "public")
	r, err := LoadAgents(dir)
	if err != nil {
		t.Fatal(err)
	}
	if names := strings.Join(r.Names(), ","); names != "intake,news" {
		t.Fatalf("names = %q", names)
	}
	// An unreadable registry must not silently become "no agents": a typo in a
	// manifest is an error, not a downgrade.
	if err := os.WriteFile(filepath.Join(dir, "broken.json"), []byte(`{"name":"broken","data_class":"secret"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAgents(dir); err == nil {
		t.Fatal("bad data_class in a manifest should fail the load")
	}
	// No directory at all is fine: a bare box has no agents.
	if r, err := LoadAgents(dir + "/nope"); err != nil || r == nil || len(r.Names()) != 0 {
		t.Fatalf("missing dir: %v %v", r, err)
	}
}
