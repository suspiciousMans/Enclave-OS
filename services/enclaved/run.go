package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// RunCommand turns a manifest into a transient systemd unit wrapping a
// locked-down Podman container. The agent reaches models only through the
// gateway socket and gets no provider keys.
//
// Two rules are enforced here rather than trusted from the manifest:
//   - a mount host must resolve (symlinks and all) inside /var/lib/enclave or
//     /srv, so a symlink planted in the work dir can't mount the host's /;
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

// safeMountHost resolves a manifest mount host and re-checks it, so a symlink
// under /var/lib/enclave can't point the mount somewhere else.
func safeMountHost(host string) (string, error) {
	clean := filepath.Clean(host)
	if !allowedMount(clean) {
		return "", fmt.Errorf("mount %q outside /var/lib/enclave or /srv", host)
	}
	real, err := filepath.EvalSymlinks(clean)
	if err != nil {
		// Not there yet: containers can mount a path that will be created, but
		// only inside an allowed tree.
		return clean, nil
	}
	if !allowedMount(real) {
		return "", fmt.Errorf("mount %q resolves to %q, outside /var/lib/enclave or /srv", host, real)
	}
	return real, nil
}

func allowedMount(p string) bool {
	for _, root := range []string{"/var/lib/enclave", "/srv"} {
		if p == root || strings.HasPrefix(p, root+"/") {
			return true
		}
	}
	return false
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
