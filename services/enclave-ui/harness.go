package main

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	enclaveharness "github.com/suspiciousMans/enclave-os/services/harness"
)

// The Enclave Harness is the per-client layer that runs on top of this OS: its
// tools, workflows and skills, talking to the box through four stable APIs
// (see docs/harness.md). The console's Harness view answers one question:
// would the Harness we shipped actually work against this machine right now?
type HarnessView struct {
	Present    bool            `json:"present"`
	Dir        string          `json:"dir"`
	Cli        string          `json:"cli,omitempty"`
	Version    string          `json:"version,omitempty"`
	Publisher  string          `json:"publisher,omitempty"`
	CliVersion string          `json:"cli_version,omitempty"`
	Checks     []ContractCheck `json:"checks"`
	Bundled    []string        `json:"bundled_agents"`
	Passed     int             `json:"passed"`
	Total      int             `json:"total"`
	Contract   int             `json:"contract_version"`
}

type ContractCheck struct {
	Name   string `json:"name"`
	Detail string `json:"detail"`
	OK     bool   `json:"ok"`
}

// ContractVersion is the version of the OS/Harness contract in docs/harness.md.
const ContractVersion = enclaveharness.Contract

func (s *Server) harness() HarnessView {
	h := HarnessView{Dir: s.cfg.HarnessDir, Contract: ContractVersion}
	add := func(name, detail string, ok bool) {
		h.Checks = append(h.Checks, ContractCheck{name, detail, ok})
	}

	// 1. Is there a bundle at all? A directory with something in it is not a
	//    bundle: harness.json has to be there.
	manifest, loadErr := enclaveharness.Load(s.cfg.HarnessDir)
	h.Present = loadErr == nil || fileExists(filepath.Join(s.cfg.HarnessDir, enclaveharness.ManifestFile))
	if h.Present {
		h.Version, h.Bundled, h.Publisher = manifest.Version, manifest.Agents, manifest.Publisher
	}
	add("Harness bundle installed", s.cfg.HarnessDir, h.Present)

	// 2. Does it declare an OS contract this box can serve?
	switch {
	case !h.Present:
		add("Contract version", "no bundle to check", false)
	case manifest.OSContract == 0:
		add("Contract version", "bundle does not state os_contract", false)
	case loadErr != nil:
		add("Contract version", loadErr.Error(), false)
	default:
		add("Contract version", "v"+strconv.Itoa(manifest.OSContract)+" is supported", true)
	}

	// 3. Is the bundle tree signed by the key this box trusts? The bundle's own
	//    claims about itself don't count; only /etc/enclave/harness.pub does.
	m, sigDetail, sigOK := s.signedBundle()
	add("Bundle is signed", sigDetail, sigOK)

	// 4. Do the agent manifests the gateway enforces match the signed hashes?
	//    This is its own check: a tampered deployed agent must not hide under
	//    the signature check's name.
	agentDetail, agentOK := s.deployedAgents(m, sigOK, h.Present)
	add("Deployed agents match", agentDetail, agentOK)

	// 5. The CLI on PATH, including that it is the signed entry and executable.
	cliDetail, cliPath, cliVersion, cliOK := s.harnessCLI(m, sigOK)
	h.Cli, h.CliVersion = cliPath, cliVersion
	add("Harness CLI on PATH", cliDetail, cliOK)

	// 6. The four APIs it needs. This is the real test: the Harness is only
	//    integrated if the OS side is answering.
	add("Model API (gateway)", s.cfg.Gateway, s.gateway().OK)
	enclaved := "/usr/bin/enclaved"
	if p, err := exec.LookPath("enclaved"); err == nil {
		enclaved = p
	}
	add("Agent API (enclaved)", enclaved, fileExists(enclaved))
	p := s.policy()
	add("Policy/audit API", "policy pack + hash-chained log", p != nil && s.auditView().Verified)
	add("Console API", "this page", true)

	h.Total = len(h.Checks)
	for _, c := range h.Checks {
		if c.OK {
			h.Passed++
		}
	}
	return h
}

// signedBundle verifies the installed tree and signature. It deliberately does
// not look at deployed copies: those are separate checks, so a mismatch names
// the file that is actually wrong.
func (s *Server) signedBundle() (enclaveharness.Manifest, string, bool) {
	var m enclaveharness.Manifest
	if !fileExists(filepath.Join(s.cfg.HarnessDir, enclaveharness.ManifestFile)) {
		return m, "no bundle to check", false
	}
	pub, err := enclaveharness.LoadPinnedKey(s.cfg.HarnessKey)
	if err != nil {
		return m, err.Error(), false
	}
	m, err = enclaveharness.Open(s.cfg.HarnessDir, pub)
	if err != nil {
		return m, err.Error(), false
	}
	return m, fmt.Sprintf("ed25519, key %s, %d files hashed (pinned at %s)",
		enclaveharness.KeyID(pub), len(m.Files), s.cfg.HarnessKey), true
}

// deployedAgents holds the copies the gateway reads to the signed hashes.
func (s *Server) deployedAgents(m enclaveharness.Manifest, bundleOK, present bool) (string, bool) {
	if !present {
		return "no bundle installed, so there are no declared agents to check", false
	}
	if !bundleOK {
		return "bundle does not verify, so its agent manifests are not trusted", false
	}
	if len(m.Agents) == 0 {
		return "bundle declares no agents", true
	}
	if err := m.CheckAgents(s.cfg.AgentsDir); err != nil {
		return err.Error(), false
	}
	return fmt.Sprintf("%d manifest(s) match: %s", len(m.Agents), strings.Join(m.Agents, ", ")), true
}

// harnessCLI finds `enclave` on PATH and, when the bundle verifies, holds it to
// the signed entry and requires it to be executable. A missing binary, a
// non-executable one and a different binary are three different messages.
func (s *Server) harnessCLI(m enclaveharness.Manifest, bundleOK bool) (detail, path, version string, ok bool) {
	p, mode, found := lookEnclave()
	if !found {
		if bundleOK && m.Entry != "" {
			return m.CheckCLI("").Error(), "", "", false
		}
		return "not installed (the bundle installs one as `enclave`)", "", "", false
	}
	if bundleOK && m.Entry != "" {
		if err := m.CheckCLI(p); err != nil {
			return err.Error(), p, "", false
		}
	} else if mode&0o111 == 0 {
		return fmt.Sprintf("%s is not executable (mode %04o)", p, mode), p, "", false
	}
	out, err := exec.Command(p, "--version").Output()
	if err != nil {
		return fmt.Sprintf("%s did not answer --version (%v)", p, err), p, "", false
	}
	version = strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	detail = p
	if version != "" {
		detail += " · " + version
	}
	return detail, p, version, true
}

// lookEnclave finds `enclave` on PATH even when it is not executable, so the
// check can say which of the two it is.
func lookEnclave() (string, os.FileMode, bool) {
	if p, err := exec.LookPath("enclave"); err == nil {
		if fi, err := os.Stat(p); err == nil {
			return p, fi.Mode().Perm(), true
		}
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			dir = "."
		}
		p := filepath.Join(dir, "enclave")
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p, fi.Mode().Perm(), true
		}
	}
	return "", 0, false
}

func (s *Server) harnessView(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.harness())
}

// agentPlan returns the exact command the runtime would run for an agent,
// generated by enclaved itself (-dry-run), so the console can't drift from the
// real sandbox flags.
func (s *Server) agentPlan(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	cmd := exec.Command("enclaved", "-agents", s.cfg.AgentsDir, "-dry-run", "run", name)
	out, err := cmd.CombinedOutput()
	res := map[string]any{"agent": name, "command": strings.TrimSpace(string(out)), "ok": err == nil}
	if err != nil {
		res["error"] = strings.TrimSpace(string(out))
	}
	writeJSON(w, http.StatusOK, res)
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
