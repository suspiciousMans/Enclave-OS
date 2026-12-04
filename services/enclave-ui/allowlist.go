package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// The console is the machine's only operator-facing egress path, so it gets
// the same rule agents do: nothing but this box, unless an endpoint is named.
//
// allowlistTransport refuses any connection whose host is not loopback and not
// in allow_hosts (FQDNs only: an IPv4/IPv6 literal is refused outright, and a
// hostname is only accepted if it resolves, because a name that doesn't
// resolve can't be checked). It is applied to the client that talks to the
// gateway and the fleet control plane, so a config typo, a poisoned DNS answer
// or a redirect can't quietly turn the console into a data path off the box.
type allowlist struct {
	hosts map[string]bool
}

func newAllowlist(hosts []string) *allowlist {
	m := map[string]bool{}
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h != "" {
			m[h] = true
		}
	}
	return &allowlist{hosts: m}
}

// check reports whether this console may talk to host (as written in a URL).
func (a *allowlist) check(ctx context.Context, host string) error {
	h := strings.ToLower(host)
	if h == "" {
		return fmt.Errorf("empty host")
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsLoopback() {
			return nil
		}
		return fmt.Errorf("refusing to connect to %s: the console only reaches this machine or a named endpoint", h)
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return nil
	}
	if !a.hosts[h] {
		return fmt.Errorf("refusing to connect to %q: not in allow_hosts", h)
	}
	// Resolve it once, so a name that points somewhere odd is at least known.
	if _, err := net.DefaultResolver.LookupHost(ctx, h); err != nil {
		return fmt.Errorf("refusing to connect to %q: %w", h, err)
	}
	return nil
}

func (a *allowlist) transport() http.RoundTripper {
	dial := &net.Dialer{Timeout: 5 * time.Second}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}
		if err := a.check(ctx, host); err != nil {
			return nil, err
		}
		return dial.DialContext(ctx, network, addr)
	}
	return t
}
