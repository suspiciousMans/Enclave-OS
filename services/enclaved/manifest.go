package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// Manifest declares everything an agent may do. Anything not declared is denied.
type Manifest struct {
	Name      string    `json:"name"`
	Image     string    `json:"image"`   // OCI image the agent runs in
	Command   []string  `json:"command"` // entrypoint args
	Model     string    `json:"model"`   // default model, via enclave-gateway
	DataClass string    `json:"data_class"`
	Isolation string    `json:"isolation"` // "container" (runc) or "gvisor"
	Tools     []string  `json:"tools"`     // MCP servers from the tool registry
	Egress    []string  `json:"egress"`    // allowed hosts besides the gateway
	Mounts    []Mount   `json:"mounts"`
	Triggers  []Trigger `json:"triggers"`
	Approval  []string  `json:"approval_required"` // tool actions that pause for a human
	Limits    Limits    `json:"limits"`
}

type Mount struct {
	Host     string `json:"host"`
	Path     string `json:"path"`
	ReadOnly bool   `json:"read_only"`
}

type Trigger struct {
	Type     string `json:"type"` // schedule | webhook | file | manual
	Schedule string `json:"schedule,omitempty"`
	Path     string `json:"path,omitempty"`
}

type Limits struct {
	CPU     string `json:"cpu"`    // e.g. "2"
	Memory  string `json:"memory"` // e.g. "4G"
	Timeout string `json:"timeout"`
}

var nameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,40}$`)

func LoadManifest(p string) (*Manifest, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var m Manifest
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return &m, m.Validate()
}

func (m *Manifest) Validate() error {
	if !nameRe.MatchString(m.Name) {
		return fmt.Errorf("name %q: lowercase letters, digits and dashes only", m.Name)
	}
	if m.Image == "" {
		return fmt.Errorf("%s: image is required", m.Name)
	}
	switch m.Isolation {
	case "":
		m.Isolation = "gvisor"
	case "gvisor", "container":
	default:
		return fmt.Errorf("%s: isolation must be gvisor or container", m.Name)
	}
	switch m.DataClass {
	case "":
		m.DataClass = "local-only"
	case "local-only", "internal", "public":
	default:
		return fmt.Errorf("%s: unknown data_class %q", m.Name, m.DataClass)
	}
	for _, mt := range m.Mounts {
		if !strings.HasPrefix(mt.Host, "/var/lib/enclave/") && !strings.HasPrefix(mt.Host, "/srv/") {
			return fmt.Errorf("%s: mount %q outside /var/lib/enclave or /srv", m.Name, mt.Host)
		}
		if strings.Contains(mt.Host, "..") {
			return fmt.Errorf("%s: mount %q contains ..", m.Name, mt.Host)
		}
	}
	for _, t := range m.Triggers {
		switch t.Type {
		case "schedule":
			if t.Schedule == "" {
				return fmt.Errorf("%s: schedule trigger needs schedule", m.Name)
			}
		case "webhook", "file", "manual":
		default:
			return fmt.Errorf("%s: unknown trigger %q", m.Name, t.Type)
		}
	}
	if m.Limits.Memory == "" {
		m.Limits.Memory = "2G"
	}
	if m.Limits.CPU == "" {
		m.Limits.CPU = "1"
	}
	if m.Limits.Timeout == "" {
		m.Limits.Timeout = "30m"
	}
	return nil
}
