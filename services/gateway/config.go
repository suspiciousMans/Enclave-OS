package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"slices"
	"strings"
)

// Data classes, from most to least restricted. A request's class decides
// whether it may leave the box.
const (
	ClassLocalOnly = "local-only"
	ClassInternal  = "internal"
	ClassPublic    = "public"
)

type Backend struct {
	BaseURL     string `json:"base_url"`
	Local       bool   `json:"local"`
	APIKeyFile  string `json:"api_key_file,omitempty"`
	StripPrefix string `json:"strip_prefix,omitempty"`
}

type Route struct {
	Model   string `json:"model"` // glob, e.g. "claude-*"
	Backend string `json:"backend"`
}

type Config struct {
	Listen           string             `json:"listen"`
	AuditLog         string             `json:"audit_log"`
	DefaultDataClass string             `json:"default_data_class"`
	CloudAllowedFor  []string           `json:"cloud_allowed_for"`
	FallbackModel    string             `json:"fallback_model,omitempty"` // local model used when cloud is refused
	Backends         map[string]Backend `json:"backends"`
	Routes           []Route            `json:"routes"`
}

func LoadConfig(p string) (*Config, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8088"
	}
	if c.DefaultDataClass == "" {
		c.DefaultDataClass = ClassLocalOnly
	}
	for i, r := range c.Routes {
		if _, ok := c.Backends[r.Backend]; !ok {
			return nil, fmt.Errorf("route %d: unknown backend %q", i, r.Backend)
		}
	}
	return &c, nil
}

type Decision struct {
	Model       string
	BackendName string
	Backend     Backend
	Rerouted    bool
	Denied      string
}

// Decide picks a backend for model under dataClass.
func (c *Config) Decide(model, dataClass string) Decision {
	if dataClass == "" {
		dataClass = c.DefaultDataClass
	}
	d := Decision{Model: model}
	for _, r := range c.Routes {
		if ok, _ := path.Match(r.Model, model); ok {
			d.BackendName, d.Backend = r.Backend, c.Backends[r.Backend]
			break
		}
	}
	if d.BackendName == "" {
		d.Denied = fmt.Sprintf("no route for model %q", model)
		return d
	}
	if !d.Backend.Local && !slices.Contains(c.CloudAllowedFor, dataClass) {
		if c.FallbackModel == "" || c.FallbackModel == model {
			d.Denied = fmt.Sprintf("data class %q may not leave this machine", dataClass)
			return d
		}
		fb := c.Decide(c.FallbackModel, ClassLocalOnly)
		if fb.Denied != "" || !fb.Backend.Local {
			d.Denied = fmt.Sprintf("data class %q may not leave this machine and fallback is not local", dataClass)
			return d
		}
		fb.Rerouted = true
		return fb
	}
	return d
}

func (d Decision) UpstreamModel() string {
	return strings.TrimPrefix(d.Model, d.Backend.StripPrefix)
}
