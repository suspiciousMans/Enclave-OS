package main

import (
	"fmt"
	"os"
	"strings"
)

// RunCommand turns a manifest into a transient systemd unit wrapping a
// locked-down Podman container. The agent reaches models only through the
// gateway socket and gets no provider keys.
func RunCommand(m *Manifest, runID string) []string {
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
	if len(m.Egress) > 0 {
		args = append(args, "--label=enclave.egress="+strings.Join(m.Egress, ","))
	}
	for _, mt := range m.Mounts {
		opt := "rw"
		if mt.ReadOnly {
			opt = "ro"
		}
		args = append(args, fmt.Sprintf("--volume=%s:%s:%s,Z", mt.Host, mt.Path, opt))
	}
	args = append(args, m.Image)
	return append(args, m.Command...)
}

// AgentNetwork is the bridge all agent containers share. The gateway port is
// reachable from it; nftables keeps it closed to the outside network.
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
