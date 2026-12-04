package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/suspiciousMans/enclave-os/services/harness"
)

// PolicyEvent is what one Sync saw on disk.
type PolicyEvent struct {
	Reloaded bool   // the new set verified and is now enforced
	Source   string // where the enforced set came from: "bundle" or "client"
	Drift    error  // the new set did not verify; the last good set stayed
}

// policyRecord is the last verified name -> data class map. It is written only
// after a bundle verifies, so its existence means this box once had a verified
// Harness bundle. On a later start, if that bundle is missing or does not
// verify, the record is the last-known-good policy rather than the files left
// in the deployed directory. Key binds it to the pinned key it was written
// under, so a record from another trust anchor is refused.
type policyRecord struct {
	Key    string            `json:"key,omitempty"` // SHA-256 of the pinned public key
	Agents map[string]string `json:"agents"`
}

// errNoRecord distinguishes "this box has never persisted a verified policy"
// from "a record exists but cannot be used", which must fail closed.
var errNoRecord = errors.New("no verified policy record")

// verifyKind is the one place the result of reading the installed state is
// classified. Startup recovery and live reload both map these kinds to their
// own outcome, so neither has a second copy of the verification sequence.
type verifyKind int

const (
	verifyAbsent    verifyKind = iota // no bundle manifest is installed
	verifyUntrusted                   // a bundle is installed but does not open
	verifyDrifted                     // the bundle opens, deployed copies do not match
	verifyVerified                    // bundle and deployed copies verify
)

// verification is one read of the installed state: the deployed manifests, the
// bundle (if trusted), and the persisted last-good record (if usable).
type verification struct {
	kind          verifyKind
	deployed      *AgentRegistry
	manifest      harness.Manifest  // set for verifyDrifted
	pub           ed25519.PublicKey // the pinned key, read once
	record        policyRecord
	recordOK      bool // the record was read and is usable
	recordPresent bool // a record exists, even if it is not usable
	recordErr     error
	present       bool  // a bundle manifest exists
	cause         error // the true failure, when kind is not verified
}

// AgentPolicy is the live set of agent manifests. It reloads when the files
// change, but only adopts a set whose bundle-declared manifests verify against
// the installed signed bundle. A failed verification keeps the last good set
// and reports the drift: an unverified manifest never becomes policy.
type AgentPolicy struct {
	dir, harnessDir, pubPath, statePath string

	mu        sync.RWMutex
	reg       *AgentRegistry
	fp        string
	drift     error
	from      string // where the enforced set came from: bundle, client, record or refused
	hadBundle bool   // a bundle has been present; its disappearance is drift
}

// NewAgentPolicy loads the manifests and verifies them against the installed
// bundle. If verification fails, the persisted last-known-good (if any) is
// enforced; with none, the bundle's agents are refused rather than enforced
// unverified. A box that has never had a verified bundle keeps its client
// agent manifests.
func NewAgentPolicy(dir, harnessDir, pubPath, statePath string) (*AgentPolicy, error) {
	p := &AgentPolicy{dir: dir, harnessDir: harnessDir, pubPath: pubPath, statePath: statePath}
	p.fp = p.fingerprint()
	v, err := p.verify(false)
	if err != nil {
		return nil, err
	}
	p.reg = v.deployed
	p.hadBundle = v.present
	switch v.kind {
	case verifyVerified:
		p.persist(v.pub)
	case verifyAbsent:
		switch {
		case p.harnessDir != "" && v.recordOK:
			// A verified policy was persisted before the bundle went away. Enforce
			// it instead of trusting whatever is left in the deployed directory.
			p.reg = recordRegistry(v.record, dir)
			p.drift = fmt.Errorf("installed Harness bundle is missing from %s; enforcing %s", p.harnessDir, p.lastGood())
			p.hadBundle = true
		case p.harnessDir != "" && v.recordPresent:
			// A record exists but is unusable. Trust no deployed agent manifest:
			// a box that once verified a bundle must not fall back to the files.
			p.reg = emptyRegistry(dir)
			p.drift = fmt.Errorf("%s cannot be used (%v); refusing the agent manifests deployed in %s", p.statePath, v.recordErr, p.dir)
			p.hadBundle = true
		}
		// No bundle and no record has ever verified here: the deployed manifests
		// are client policy, not an unverified bundle.
	case verifyUntrusted:
		switch {
		case v.recordOK:
			p.useRecord(v.record, dir, v.cause)
		case v.recordPresent:
			// Untrusted tree and no usable last good: nothing from it is enforced.
			p.reg = emptyRegistry(dir)
			p.drift = fmt.Errorf("%v; %s cannot be used (%v), so the deployed agent manifests are refused", v.cause, p.statePath, v.recordErr)
		default:
			p.reg = emptyRegistry(dir)
			p.drift = v.cause
		}
	case verifyDrifted:
		switch {
		case v.recordOK:
			p.useRecord(v.record, dir, v.cause)
		default:
			// The bundle itself is good; only deployed copies are wrong. Drop
			// exactly what it declares and keep client agents working.
			p.reg = withoutDeclared(v.deployed, v.manifest.Agents)
			p.drift = v.cause
		}
	}
	switch {
	case v.kind == verifyVerified:
		p.from = "bundle"
	case v.kind == verifyAbsent && v.cause == nil:
		p.from = "client"
	case v.kind == verifyDrifted && !v.recordOK:
		p.from = "bundle" // the bundle is good; only the deployed copies were dropped
	case v.recordOK:
		p.from = "record"
	default:
		p.from = "refused"
	}
	return p, nil
}

// verify is the single path that reads the installed state and classifies why
// it is or is not usable. It owns deployed-manifest loading, the record check,
// bundle opening and agent verification; callers only decide what to do with
// the result.
func (p *AgentPolicy) verify(hadBundle bool) (verification, error) {
	deployed, err := LoadAgents(p.dir)
	if err != nil {
		return verification{}, err
	}
	v := verification{deployed: deployed, present: p.bundlePresent()}
	var rec policyRecord
	var recErr, keyErr error
	recordPresent := false
	if p.harnessDir != "" {
		rec, recErr = p.loadRecord()
		recordPresent = !errors.Is(recErr, errNoRecord)
	}
	// One read of the trust anchor serves the record check and bundle open.
	if p.harnessDir != "" && (v.present || recordPresent) {
		v.pub, keyErr = harness.LoadPinnedKey(p.pubPath)
	}
	if p.harnessDir != "" {
		if recErr == nil {
			recErr = p.checkRecord(rec, v.pub, keyErr)
		}
		v.record, v.recordErr = rec, recErr
		v.recordOK = recErr == nil
		v.recordPresent = recordPresent
	}
	if !v.present {
		v.kind = verifyAbsent
		if hadBundle {
			// The box has verified a bundle before. Its disappearance is not an
			// invitation to read the deployed agent files as client policy: keep
			// the last verified set and let the caller report the drift.
			v.cause = fmt.Errorf("installed Harness bundle disappeared from %s; keeping the last verified policy", p.harnessDir)
		}
		return v, nil
	}
	if keyErr != nil {
		v.kind, v.cause = verifyUntrusted, keyErr
		return v, nil
	}
	m, err := harness.Open(p.harnessDir, v.pub)
	if err != nil {
		v.kind, v.cause = verifyUntrusted, fmt.Errorf("installed bundle: %w", err)
		return v, nil
	}
	if err := m.CheckAgents(p.dir); err != nil {
		v.kind, v.manifest, v.cause = verifyDrifted, m, err
		return v, nil
	}
	v.kind = verifyVerified
	return v, nil
}

func (p *AgentPolicy) lastGood() string {
	return fmt.Sprintf("the last verified policy from %s", p.statePath)
}

func (p *AgentPolicy) useRecord(rec policyRecord, dir string, cause error) {
	p.reg = recordRegistry(rec, dir)
	p.drift = fmt.Errorf("%v (enforcing %s)", cause, p.lastGood())
	p.hadBundle = true
}

// EnforcedFrom says where the enforced set came from: "bundle" (verified and
// deployed), "client" (no bundle has ever verified here), "record" (the
// persisted last-known-good, because the bundle is gone or does not verify) or
// "refused" (no agent manifest is enforced at all).
func (p *AgentPolicy) EnforcedFrom() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.from
}

// Drift is the last failed verification, or nil.
func (p *AgentPolicy) Drift() error {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.drift
}

// Sync reloads if the installed files changed since the last call. It returns
// an event only on a change, so the caller can audit a reload or a drift once
// rather than on every request; nil means nothing changed.
func (p *AgentPolicy) Sync() *PolicyEvent {
	fp := p.fingerprint()
	p.mu.RLock()
	same := fp == p.fp
	p.mu.RUnlock()
	if same {
		return nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if fp == p.fp { // another request reloaded first
		return nil
	}
	v, err := p.verify(p.hadBundle)
	if err != nil {
		p.fp, p.drift = fp, err
		if p.bundlePresent() {
			p.hadBundle = true
		}
		return &PolicyEvent{Drift: err}
	}
	switch v.kind {
	case verifyVerified:
		p.reg, p.fp, p.drift = v.deployed, fp, nil
		p.hadBundle, p.from = true, "bundle"
		p.persist(v.pub)
		return &PolicyEvent{Reloaded: true, Source: "bundle"}
	case verifyAbsent:
		if v.cause == nil {
			// No bundle has ever verified here: the deployed files are client
			// policy, and changing them is an ordinary reload.
			p.reg, p.fp, p.drift = v.deployed, fp, nil
			p.hadBundle, p.from = false, "client"
			return &PolicyEvent{Reloaded: true, Source: "client"}
		}
	}
	p.fp, p.drift = fp, v.cause
	if v.present {
		p.hadBundle = true
	}
	return &PolicyEvent{Drift: v.cause}
}

// Resolve is the per-request decision against the currently enforced set.
func (p *AgentPolicy) Resolve(agent, claimed, fallback string) Resolution {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.reg.Resolve(agent, claimed, fallback)
}

func (p *AgentPolicy) Names() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.reg.Names()
}

// Classes is the enforced name -> data class map, for the audit entry.
func (p *AgentPolicy) Classes() map[string]string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make(map[string]string, len(p.reg.byName))
	for n, c := range p.reg.byName {
		out[n] = c
	}
	return out
}

func (p *AgentPolicy) bundlePresent() bool {
	if p.harnessDir == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(p.harnessDir, harness.ManifestFile))
	return err == nil
}

// persist writes the currently enforced classes after a bundle verifies. It is
// the durable copy of last-known-good, not a second policy input: an unverified
// bundle never overwrites it.
func (p *AgentPolicy) persist(pub ed25519.PublicKey) {
	if p.statePath == "" {
		return
	}
	keyID := ""
	if len(pub) > 0 {
		sum := sha256.Sum256(pub)
		keyID = hex.EncodeToString(sum[:])
	}
	rec := policyRecord{Key: keyID, Agents: make(map[string]string, len(p.reg.byName))}
	for n, c := range p.reg.byName {
		rec.Agents[n] = c
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		log.Printf("agents: could not encode the verified policy: %v", err)
		return
	}
	b = append(b, '\n')
	if err := os.MkdirAll(filepath.Dir(p.statePath), 0o700); err != nil {
		log.Printf("agents: could not create the policy state directory: %v", err)
		return
	}
	tmp := p.statePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		log.Printf("agents: could not write the verified policy: %v", err)
		return
	}
	if err := os.Rename(tmp, p.statePath); err != nil {
		log.Printf("agents: could not install the verified policy: %v", err)
	}
}

// loadRecord reads the last verified policy. A missing file is the only case
// that means "no record"; anything else that cannot be parsed is reported so
// the caller can refuse the deployed files.
func (p *AgentPolicy) loadRecord() (policyRecord, error) {
	var rec policyRecord
	if p.statePath == "" {
		return rec, errNoRecord
	}
	b, err := os.ReadFile(p.statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return rec, errNoRecord
		}
		return rec, err
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		return rec, fmt.Errorf("%s: %w", p.statePath, err)
	}
	return rec, nil
}

// checkRecord validates the persisted classes and binds the record to the
// pinned key it was written under, so a stale record from another trust anchor
// cannot be enforced. The key was read once by verify.
func (p *AgentPolicy) checkRecord(rec policyRecord, pub ed25519.PublicKey, keyErr error) error {
	if len(rec.Agents) == 0 {
		return fmt.Errorf("%s lists no agents", p.statePath)
	}
	for n, c := range rec.Agents {
		if n == "" || classRank(c) < 0 {
			return fmt.Errorf("%s: invalid agent %q", p.statePath, n)
		}
	}
	if rec.Key == "" {
		return fmt.Errorf("%s has no pinned-key binding", p.statePath)
	}
	if p.pubPath == "" {
		return nil
	}
	if keyErr != nil {
		return fmt.Errorf("%s: %w", p.statePath, keyErr)
	}
	sum := sha256.Sum256(pub)
	if hex.EncodeToString(sum[:]) != rec.Key {
		return fmt.Errorf("%s was written under a different pinned key", p.statePath)
	}
	return nil
}

func recordRegistry(rec policyRecord, dir string) *AgentRegistry {
	return &AgentRegistry{Dir: dir, byName: rec.Agents}
}

func emptyRegistry(dir string) *AgentRegistry {
	return &AgentRegistry{Dir: dir, byName: map[string]string{}}
}

// withoutDeclared drops exactly the agents a verified manifest declares.
func withoutDeclared(reg *AgentRegistry, agents []string) *AgentRegistry {
	drop := make(map[string]bool, len(agents))
	for _, n := range agents {
		drop[n] = true
	}
	out := &AgentRegistry{Dir: reg.Dir, byName: make(map[string]string, len(reg.byName))}
	for n, c := range reg.byName {
		if !drop[n] {
			out.byName[n] = c
		}
	}
	return out
}

// fingerprint is a cheap change detector over every file whose contents can
// change enforcement: the pinned key, the bundle manifest and signature, and
// each deployed agent manifest. Sizes and nanosecond mtimes are enough to catch
// an install without hashing the files on every request.
func (p *AgentPolicy) fingerprint() string {
	h := sha256.New()
	stat := func(path string) {
		fi, err := os.Stat(path)
		if err != nil {
			fmt.Fprintf(h, "%s|missing\n", path)
			return
		}
		fmt.Fprintf(h, "%s|%d|%d\n", path, fi.Size(), fi.ModTime().UnixNano())
	}
	if p.pubPath != "" {
		stat(p.pubPath)
	}
	if p.harnessDir != "" {
		stat(filepath.Join(p.harnessDir, harness.ManifestFile))
		stat(filepath.Join(p.harnessDir, harness.SignatureFile))
	}
	files, _ := filepath.Glob(filepath.Join(p.dir, "*.json"))
	sort.Strings(files)
	for _, f := range files {
		stat(f)
	}
	return hex.EncodeToString(h.Sum(nil))
}
