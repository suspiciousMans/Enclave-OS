package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// AgentRegistry is the set of agent manifests installed on this box
// (/etc/enclave/agents, written from the client image and read-only at
// runtime).
//
// The gateway trusts this registry, not the caller. Anything inside an agent
// sandbox can put whatever it likes in X-Enclave-Agent and
// X-Enclave-Data-Class, so a request's identity and data class both come from
// its manifest. A request may only ever *narrow* its class: an agent whose
// manifest says local-only cannot talk its way onto a provider by claiming
// "public", and an unregistered caller gets the config default. A refused
// widening is written to the audit log.
type AgentRegistry struct {
	Dir    string
	byName map[string]string
}

// Resolution is what the gateway enforces for one request.
type Resolution struct {
	Agent   string // manifest name, or "anonymous"
	Class   string // data class to enforce
	Source  string // where Class came from, for the audit log
	Known   bool   // the agent has a manifest on this box
	Widened bool   // the request asked for a broader class than its manifest
	Asked   string // the class the request asked for, when it was ignored
}

func classRank(c string) int {
	switch c {
	case ClassLocalOnly:
		return 0
	case ClassInternal:
		return 1
	case ClassPublic:
		return 2
	}
	return -1
}

// LoadAgents reads every manifest in dir. A missing directory is not an error:
// the box simply has no agents installed, and every request is unregistered.
func LoadAgents(dir string) (*AgentRegistry, error) {
	r := &AgentRegistry{Dir: dir, byName: map[string]string{}}
	if dir == "" {
		return r, nil
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var m struct {
			Name      string `json:"name"`
			DataClass string `json:"data_class"`
			Model     string `json:"model"`
		}
		if err := json.Unmarshal(b, &m); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if m.Name == "" {
			return nil, fmt.Errorf("%s: manifest has no name", f)
		}
		class := m.DataClass
		if class == "" {
			class = ClassLocalOnly // same default as enclaved's validator
		}
		if classRank(class) < 0 {
			return nil, fmt.Errorf("%s: unknown data_class %q", f, class)
		}
		if _, dup := r.byName[m.Name]; dup {
			return nil, fmt.Errorf("%s: duplicate agent %q", f, m.Name)
		}
		r.byName[m.Name] = class
	}
	return r, nil
}

// Names lists the agents that have a manifest here.
func (r *AgentRegistry) Names() []string {
	if r == nil {
		return nil
	}
	out := make([]string, 0, len(r.byName))
	for n := range r.byName {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Resolve decides the identity and data class for a request that claims to
// come from agent, in data class claimed, with fallback as the box default.
func (r *AgentRegistry) Resolve(agent, claimed, fallback string) Resolution {
	claimed = strings.ToLower(strings.TrimSpace(claimed))
	agent = strings.TrimSpace(agent)
	if classRank(fallback) < 0 {
		fallback = ClassLocalOnly
	}
	declared, known := "", false
	if r != nil {
		declared, known = r.byName[agent]
	}
	if !known {
		res := Resolution{Agent: "anonymous", Class: fallback, Source: "default (no manifest for this caller)"}
		// Without a manifest there is nothing to widen to: the header is only
		// ever a hint, and claiming a broader class is recorded.
		if classRank(claimed) >= 0 && classRank(claimed) > classRank(fallback) {
			res.Widened, res.Asked = true, claimed
			res.Source = "default (caller asked for " + claimed + ")"
		}
		return res
	}
	res := Resolution{Agent: agent, Class: declared, Source: "manifest", Known: true}
	switch {
	case claimed == "":
		return res
	case classRank(claimed) < 0:
		res.Widened, res.Asked = true, claimed
		res.Source = "manifest (caller asked for invalid class " + claimed + ")"
		return res
	case classRank(claimed) < classRank(declared):
		res.Class, res.Source = claimed, "request (narrower than manifest)"
	case classRank(claimed) > classRank(declared):
		res.Widened, res.Asked = true, claimed
		res.Source = "manifest (caller asked for " + claimed + ")"
	}
	return res
}
