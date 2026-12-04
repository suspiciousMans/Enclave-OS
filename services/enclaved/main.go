// enclaved is the Enclave OS agent runtime. This first cut validates agent
// manifests and prints or launches sandboxed runs; triggers, approvals and the
// Agent API come next (see docs/plan.md, milestone M2).
package main

import (
	"flag"
	"fmt"
	"github.com/suspiciousMans/enclave-os/services/policy"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/suspiciousMans/enclave-os/services/audit"
)

func main() {
	dir := flag.String("agents", "/etc/enclave/agents", "agent manifest directory")
	auditPath := flag.String("audit", "/var/lib/enclave/audit.jsonl", "audit log")
	dry := flag.Bool("dry-run", false, "print commands instead of running")
	policyRoot := flag.String("policy-root", "/", "root holding etc/enclave/policy.json")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: enclaved [flags] validate | list | run <agent>")
		flag.PrintDefaults()
	}
	flag.Parse()

	manifests, err := loadAll(*dir)
	if err != nil {
		log.Fatal(err)
	}
	if err := enforce(manifests, policy.Current(*policyRoot)); err != nil {
		log.Fatal(err)
	}
	switch flag.Arg(0) {
	case "validate":
		fmt.Printf("%d agent manifest(s) OK\n", len(manifests))
	case "list":
		for _, m := range manifests {
			fmt.Printf("%-24s model=%s class=%s isolation=%s\n", m.Name, m.Model, m.DataClass, m.Isolation)
		}
	case "run":
		m, ok := manifests[flag.Arg(1)]
		if !ok {
			log.Fatalf("no agent %q", flag.Arg(1))
		}
		runID := time.Now().UTC().Format("20060102t150405")
		cmd, err := RunCommand(m, runID)
		if err != nil {
			log.Fatal(err)
		}
		if *dry {
			fmt.Println(strings.Join(cmd, " "))
			return
		}
		a, err := audit.Open(*auditPath)
		if err != nil {
			log.Fatal(err)
		}
		defer a.Close()
		// --internal: no NAT, no route off the box. The agent reaches the gateway
		// on the host side of the bridge and nothing else.
		if exec.Command("podman", "network", "exists", AgentNetwork).Run() != nil {
			if b, err := exec.Command("podman", "network", "create", "--internal", "--subnet", AgentSubnet, "--gateway", AgentGatewayIP, AgentNetwork).CombinedOutput(); err != nil {
				log.Fatalf("create network: %v: %s", err, b)
			}
		} else if b, err := exec.Command("podman", "network", "inspect", "--format", "{{.Internal}}", AgentNetwork).Output(); err == nil && strings.TrimSpace(string(b)) != "true" {
			log.Printf("WARNING: network %s already exists without --internal, so agents have internet access; delete it (podman network rm %s) to fix", AgentNetwork, AgentNetwork)
		}
		a.Append("enclaved", "agent.start", map[string]any{"agent": m.Name, "run": runID, "isolation": m.Isolation})
		c := exec.Command(cmd[0], cmd[1:]...)
		c.Stdout, c.Stderr = os.Stdout, os.Stderr
		if err := c.Run(); err != nil {
			a.Append("enclaved", "agent.fail", map[string]any{"agent": m.Name, "run": runID, "error": err.Error()})
			log.Fatal(err)
		}
		a.Append("enclaved", "agent.done", map[string]any{"agent": m.Name, "run": runID})
	default:
		flag.Usage()
		os.Exit(2)
	}
}

func loadAll(dir string) (map[string]*Manifest, error) {
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	out := map[string]*Manifest{}
	for _, f := range files {
		m, err := LoadManifest(f)
		if err != nil {
			return nil, err
		}
		if _, dup := out[m.Name]; dup {
			return nil, fmt.Errorf("duplicate agent name %q", m.Name)
		}
		out[m.Name] = m
	}
	return out, nil
}

// enforce applies the machine's policy pack to agent manifests.
func enforce(ms map[string]*Manifest, p *policy.Pack) error {
	if p == nil {
		return nil
	}
	for _, m := range ms {
		if p.Agents.Isolation == "gvisor" && m.Isolation != "gvisor" {
			return fmt.Errorf("%s: policy pack %s requires gVisor isolation (manifest says %q)", m.Name, p.Name, m.Isolation)
		}
		if m.DataClass != "local-only" && !slices.Contains(p.Gateway.CloudAllowedFor, m.DataClass) {
			log.Printf("%s: data_class %s may not use cloud models under policy pack %s; its calls stay local", m.Name, m.DataClass, p.Name)
		}
	}
	return nil
}
