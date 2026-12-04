package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// RunCommand turns a manifest into a transient systemd unit wrapping a
// locked-down Podman container. The agent reaches models only through the
// gateway socket and gets no provider keys.
//
// Two rules are enforced here rather than trusted from the manifest:
//   - a mount host must resolve (its deepest existing ancestor, symlinks and
//     all) inside /var/lib/enclave or /srv, so a symlink planted in the work
//     dir can't mount the host's /, not even through a leaf that doesn't exist
//     yet;
//   - an agent may not declare egress, because the agent network has no route
//     off the box. Declaring egress used to add a label that nothing read,
//     which looked like a promise and wasn't one.
func RunCommand(m *Manifest, runID string) ([]string, error) {
	if len(m.Egress) > 0 {
		return nil, fmt.Errorf("%s: egress %v is not supported: agents reach only the gateway (see docs/agent-network.md)", m.Name, m.Egress)
	}
	unit := fmt.Sprintf("enclave-agent-%s-%s", m.Name, runID)
	args := []string{
		"systemd-run", "--unit=" + unit, "--collect", "--quiet", "--wait", "--pipe",
		"--property=RuntimeMaxSec=" + m.Limits.Timeout,
		"--property=MemoryMax=" + m.Limits.Memory,
		"--property=CPUQuota=" + cpuQuota(m.Limits.CPU),
		"--",
		"podman", "run", "--rm", "--name=" + unit,
		"--read-only", "--cap-drop=all", "--security-opt=no-new-privileges",
		"--user=65534:65534", "--pids-limit=256",
		"--label=enclave.agent=" + m.Name, "--label=enclave.run=" + runID,
		"--network=" + AgentNetwork,
		"--add-host=gateway.enclave:" + AgentGatewayIP,
		"--env=OPENAI_BASE_URL=http://gateway.enclave:8088/v1",
		"--env=ENCLAVE_AGENT=" + m.Name,
		"--env=ENCLAVE_DATA_CLASS=" + m.DataClass,
		"--env=ENCLAVE_MODEL=" + m.Model,
	}
	if hasSubIDs("containers") {
		args = append(args, "--userns=auto") // each agent also gets its own UID range
	}
	if m.Isolation == "gvisor" {
		args = append(args, "--runtime=runsc")
	}
	for _, mt := range m.Mounts {
		host, err := safeMountHost(mt.Host)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", m.Name, err)
		}
		opt := "rw"
		if mt.ReadOnly {
			opt = "ro"
		}
		args = append(args, fmt.Sprintf("--volume=%s:%s:%s,Z", host, mt.Path, opt))
	}
	args = append(args, m.Image)
	return append(args, m.Command...), nil
}

// mountRoots are the trees an agent may mount from. Only tests replace this,
// and only with a temporary tree.
var mountRoots = []string{"/var/lib/enclave", "/srv"}

// safeMountHost resolves a manifest mount host and re-checks the resolved path,
// so a symlink under /var/lib/enclave can't point the mount somewhere else.
//
// The deepest part that exists is what gets resolved, then the rest is put back
// on top: a container may mount a leaf that will be created, but not under a
// parent that resolves outside an allowed tree.
func safeMountHost(host string) (string, error) {
	clean := filepath.Clean(host)
	if !allowedMount(clean) {
		return "", fmt.Errorf("mount %q outside %s", host, strings.Join(mountRoots, ", "))
	}
	existing, rest := clean, ""
	for {
		real, err := filepath.EvalSymlinks(existing)
		if err == nil {
			resolved := filepath.Join(real, rest)
			if !allowedMount(resolved) {
				return "", fmt.Errorf("mount %q resolves to %q, outside %s", host, resolved, strings.Join(mountRoots, ", "))
			}
			return resolved, nil
		}
		if !os.IsNotExist(err) {
			return "", fmt.Errorf("mount %q: %w", host, err)
		}
		// A component that exists but does not resolve is a dangling symlink:
		// podman would follow it later, so refuse it. Only a name that is
		// really absent (and will be created) can be walked past.
		if _, lerr := os.Lstat(existing); lerr == nil || !os.IsNotExist(lerr) {
			return "", fmt.Errorf("mount %q: %q does not resolve", host, existing)
		}
		parent := filepath.Dir(existing)
		if parent == existing {
			return "", fmt.Errorf("mount %q: no existing ancestor inside %s", host, strings.Join(mountRoots, ", "))
		}
		rest = filepath.Join(filepath.Base(existing), rest)
		existing = parent
	}
}

func allowedMount(p string) bool {
	for _, root := range mountRoots {
		if p == root || strings.HasPrefix(p, root+"/") {
			return true
		}
	}
	return false
}

// EnsureAgentNetwork makes the shared agent bridge exist with --internal, so an
// agent reaches the gateway and nothing else. A bridge left over without
// --internal (from before this rule, or created by hand) is replaced: keeping
// it would give agents a route off the box, and a warning is not a control.
func EnsureAgentNetwork() error {
	if exec.Command("podman", "network", "exists", AgentNetwork).Run() == nil {
		internal, err := networkInternal()
		if err != nil {
			// A flaky inspect is not evidence that the bridge is wrong: retry
			// once, then refuse and leave it alone rather than deleting a
			// bridge that agents may be running on.
			if internal, err = networkInternal(); err != nil {
				return fmt.Errorf("network %s: cannot tell whether it is internal, refusing to replace it: %w", AgentNetwork, err)
			}
		}
		if internal {
			return nil
		}
		if b, err := exec.Command("podman", "network", "rm", AgentNetwork).CombinedOutput(); err != nil {
			return fmt.Errorf("network %s exists without --internal and could not be replaced: %v: %s", AgentNetwork, err, b)
		}
	}
	if b, err := exec.Command("podman", "network", "create", "--internal", "--subnet", AgentSubnet, "--gateway", AgentGatewayIP, AgentNetwork).CombinedOutput(); err != nil {
		return fmt.Errorf("create network: %v: %s", err, b)
	}
	return nil
}

// networkInternal reports whether the agent bridge exists with --internal.
func networkInternal() (bool, error) {
	b, err := exec.Command("podman", "network", "inspect", "--format", "{{.Internal}}", AgentNetwork).Output()
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(b)) == "true", nil
}

// AgentNetwork is the bridge all agent containers share. It is created with
// --internal (see main.go): agents reach the gateway at AgentGatewayIP and
// nothing else. nftables keeps the gateway port closed to the outside network.
const (
	AgentNetwork   = "enclave-agents"
	AgentSubnet    = "10.89.7.0/24"
	AgentGatewayIP = "10.89.7.1" // the host side of the bridge, where the gateway listens
)

func cpuQuota(cpu string) string {
	var n float64
	if _, err := fmt.Sscanf(cpu, "%g", &n); err != nil || n <= 0 {
		n = 1
	}
	return fmt.Sprintf("%d%%", int(n*100))
}

// hasSubIDs reports whether user has subordinate UID and GID ranges, which
// rootful podman --userns=auto needs.
func hasSubIDs(user string) bool {
	if pw, err := os.ReadFile("/etc/passwd"); err != nil || !strings.Contains("\n"+string(pw), "\n"+user+":") {
		return false
	}
	for _, f := range []string{"/etc/subuid", "/etc/subgid"} {
		b, err := os.ReadFile(f)
		if err != nil || !strings.Contains("\n"+string(b), "\n"+user+":") {
			return false
		}
	}
	return true
}
