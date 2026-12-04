package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/suspiciousMans/enclave-os/services/oidc"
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
	// Egress is the list of cloud targets this box has been told to trust. A
	// backend whose host is not on it is refused before a connection is made:
	// an empty list means no cloud egress at all.
	Egress *Egress `json:"egress,omitempty"`
	Auth   *Auth   `json:"auth,omitempty"`
	// AgentsDir holds the agent manifests that define identity and data class
	// (the -agents flag). Not read from the config file.
	AgentsDir string `json:"-"`
	// HarnessDir and HarnessPub locate the signed Harness bundle and pinned key
	// that the bundle-declared agent manifests must verify against (the
	// -harness / -harness-pub flags). Not read from the config file.
	HarnessDir string `json:"-"`
	HarnessPub string `json:"-"`
	// PolicyState is where the last verified agent-class map is persisted, so a
	// restart can keep enforcing last-known-good if the bundle is gone. Not read
	// from the config file.
	PolicyState string `json:"-"`
}

// Egress is the attested egress list. Entries are host or host:port, matched
// case-insensitively against a backend's base_url. Nothing is implicit: not
// loopback, not a name that merely looks internal, and not a redirect.
type Egress struct {
	Allow []string `json:"allow"`
}

// Auth puts single sign-on in front of the gateway: people (e.g. the Harness
// on their laptop) send their ID token as "Authorization: Bearer <token>", and
// the audit log records who asked.
type Auth struct {
	OIDC oidc.Config `json:"oidc"`
	// Require: "none" (record users who sign in), "remote" (anything not from
	// this machine must sign in; the default) or "all".
	Require string `json:"require"`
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
	if c.Auth != nil {
		switch c.Auth.Require {
		case "":
			c.Auth.Require = "remote"
		case "none", "remote", "all":
		default:
			return nil, fmt.Errorf("auth.require: none | remote | all")
		}
	}
	for i, r := range c.Routes {
		if _, ok := c.Backends[r.Backend]; !ok {
			return nil, fmt.Errorf("route %d: unknown backend %q", i, r.Backend)
		}
	}
	if c.Egress != nil {
		// Normalise once, here, so the request path is a pair of lookups. A
		// blank entry is a typo that would silently attest nothing.
		allow := make([]string, 0, len(c.Egress.Allow))
		for _, a := range c.Egress.Allow {
			a = strings.ToLower(strings.TrimSpace(a))
			if a == "" || strings.Contains(a, "://") || strings.ContainsAny(a, "/ ") {
				return nil, fmt.Errorf("egress.allow: %q must be host or host:port", a)
			}
			if !slices.Contains(allow, a) {
				allow = append(allow, a)
			}
		}
		c.Egress.Allow = allow
	}
	return &c, nil
}

// Attest reports whether this box may dial target. It is the gate in front of
// every cloud byte: no entry, no connection, and the refusal is audited. An
// entry is a host ("api.openai.com", any port) or host:port; nothing is
// implicit, not loopback and not a name that merely looks internal. Entries are
// normalised at load (LoadConfig), so matching here is two lookups.
//
// A cloud target must be https unless it is loopback: the provider key is in the
// request headers, and over plain http it would leave the box in cleartext. The
// loopback exception is the demo's provider stand-in on one machine.
func (c *Config) Attest(target *url.URL) error {
	if target == nil {
		return fmt.Errorf("egress target is nil")
	}
	host, name := strings.ToLower(target.Host), strings.ToLower(target.Hostname())
	if c.Egress == nil || (!slices.Contains(c.Egress.Allow, host) && !slices.Contains(c.Egress.Allow, name)) {
		return fmt.Errorf("egress target %q is not attested in egress.allow", target.Host)
	}
	if target.Scheme != "https" && !loopbackHost(target.Hostname()) {
		return fmt.Errorf("egress target %q must be https: the provider key would leave in cleartext", target.Host)
	}
	return nil
}

// loopbackHost reports whether host is the loopback interface or localhost.
func loopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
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
