package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/suspiciousMans/enclave-os/services/audit"
	"github.com/suspiciousMans/enclave-os/services/harness"
)

func writeTestFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// signedAgentBundle makes a minimal v2 bundle declaring one agent.
func signedAgentBundle(t *testing.T, class string) (string, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, harness.ManifestFile), `{"os_contract":2,"version":"1.0.0","agents":["a"]}`)
	writeTestFile(t, filepath.Join(dir, harness.AgentFile("a")), `{"name":"a","data_class":"`+class+`"}`)
	pub, priv, err := harness.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := harness.Sign(dir, priv); err != nil {
		t.Fatal(err)
	}
	return dir, pub, priv
}

func pinTestKey(t *testing.T, pub ed25519.PublicKey) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "harness.pub")
	writeTestFile(t, p, base64.StdEncoding.EncodeToString(pub)+"\n")
	return p
}

func deployAgent(t *testing.T, bundle, agentsDir, name string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(bundle, harness.AgentFile(name)))
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(agentsDir, name+".json"), string(b))
}

// TestAgentPolicyReloadsOnlyVerified is the policy half of the live-install
// promise: a verified install changes enforcement, while a half-written or
// tampered copy is drift and the last good policy stays in force.
func TestAgentPolicyReloadsOnlyVerified(t *testing.T) {
	bundle, pub, priv := signedAgentBundle(t, ClassLocalOnly)
	pubPath := pinTestKey(t, pub)
	agentsDir := t.TempDir()
	deployAgent(t, bundle, agentsDir, "a")

	statePath := filepath.Join(t.TempDir(), "verified-agents.json")
	p, err := NewAgentPolicy(agentsDir, bundle, pubPath, statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Drift(); err != nil {
		t.Fatalf("a fresh verified install: %v", err)
	}
	if b, err := os.ReadFile(statePath); err != nil || !strings.Contains(string(b), `"a": "local-only"`) {
		t.Fatalf("the verified policy must be persisted: %q %v", b, err)
	}
	if b, err := os.ReadFile(statePath); err != nil || strings.Contains(string(b), `"bundle"`) {
		t.Fatalf("the record must not carry unused bundle state: %q %v", b, err)
	}
	sync := func() *PolicyEvent {
		t.Helper()
		ev := p.Sync()
		if ev == nil {
			t.Fatal("expected a policy change")
		}
		return ev
	}
	if r := p.Resolve("a", ClassPublic, ClassLocalOnly); r.Class != ClassLocalOnly || !r.Widened {
		t.Fatalf("before reload: %+v", r)
	}

	// The bundle now declares public but the deployed copy is still the old
	// bytes: this install is incomplete and must not become policy.
	writeTestFile(t, filepath.Join(bundle, harness.AgentFile("a")), `{"name":"a","data_class":"public"}`)
	if _, _, err := harness.Sign(bundle, priv); err != nil {
		t.Fatal(err)
	}
	ev := sync()
	if ev.Reloaded || ev.Drift == nil {
		t.Fatalf("a half-installed policy must drift, not reload: %+v", ev)
	}
	if r := p.Resolve("a", "", ClassLocalOnly); r.Class != ClassLocalOnly {
		t.Fatalf("last-known-good lost after drift: %+v", r)
	}

	// Installing the matching deployed copy reloads the running policy.
	deployAgent(t, bundle, agentsDir, "a")
	ev = sync()
	if !ev.Reloaded || ev.Drift != nil {
		t.Fatalf("a complete install should reload: %+v", ev)
	}
	if r := p.Resolve("a", "", ClassLocalOnly); r.Class != ClassPublic || !r.Known {
		t.Fatalf("after reload: %+v", r)
	}

	// A tampered deployed copy is drift; the verified policy stays in force.
	writeTestFile(t, filepath.Join(agentsDir, "a.json"), `{"name":"a","data_class":"local-only"}`)
	ev = sync()
	if ev.Reloaded || ev.Drift == nil {
		t.Fatalf("a tampered deployed agent must drift: %+v", ev)
	}
	if !strings.Contains(ev.Drift.Error(), "a.json") {
		t.Fatalf("drift must name the file: %v", ev.Drift)
	}
	if r := p.Resolve("a", "", ClassLocalOnly); r.Class != ClassPublic {
		t.Fatalf("unverified bytes must not replace policy: %+v", r)
	}

	// Restoring the signed bytes is a reload again.
	deployAgent(t, bundle, agentsDir, "a")
	if ev = sync(); !ev.Reloaded {
		t.Fatalf("restoring the signed copy should reload: %+v", ev)
	}

	// The installed bundle disappearing is not an invitation to read the
	// deployed files as client policy: keep the last verified set and drift.
	gone := bundle + ".gone"
	if err := os.Rename(bundle, gone); err != nil {
		t.Fatal(err)
	}
	ev = sync()
	if ev.Reloaded || ev.Drift == nil || !strings.Contains(ev.Drift.Error(), "disappeared") {
		t.Fatalf("a removed bundle must drift: %+v", ev)
	}
	if r := p.Resolve("a", "", ClassLocalOnly); r.Class != ClassPublic {
		t.Fatalf("removing the bundle changed policy: %+v", r)
	}
	if err := os.Rename(gone, bundle); err != nil {
		t.Fatal(err)
	}
	if ev = sync(); !ev.Reloaded {
		t.Fatalf("restoring the verified bundle should reload: %+v", ev)
	}

	// A changed bundle manifest without a new signature is drift too.
	writeTestFile(t, filepath.Join(bundle, harness.ManifestFile), `{"os_contract":2,"version":"9.9.9","agents":["a"]}`)
	ev = sync()
	if ev.Reloaded || ev.Drift == nil {
		t.Fatalf("a modified manifest must drift: %+v", ev)
	}
	if r := p.Resolve("a", "", ClassLocalOnly); r.Class != ClassPublic {
		t.Fatalf("a broken bundle must not change policy: %+v", r)
	}
	if b, err := os.ReadFile(statePath); err != nil || !strings.Contains(string(b), `"a": "public"`) {
		t.Fatalf("drift must not overwrite the persisted policy: %q %v", b, err)
	}
}

// TestAgentPolicyStartupRefusesUnverified covers a box that boots with an
// already-tampered deployed agent: there is no last-known-good, so the agents
// the bundle declares start unregistered rather than unverified.
func TestAgentPolicyStartupRefusesUnverified(t *testing.T) {
	bundle, pub, _ := signedAgentBundle(t, ClassLocalOnly)
	pubPath := pinTestKey(t, pub)
	agentsDir := t.TempDir()
	deployAgent(t, bundle, agentsDir, "a")
	// An agent outside the bundle must keep working.
	writeTestFile(t, filepath.Join(agentsDir, "b.json"), `{"name":"b","data_class":"internal"}`)
	writeTestFile(t, filepath.Join(agentsDir, "a.json"), `{"name":"a","data_class":"public"}`)

	p, err := NewAgentPolicy(agentsDir, bundle, pubPath, filepath.Join(t.TempDir(), "verified-agents.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Drift(); err == nil {
		t.Fatal("startup should report the drift it refused")
	}
	if r := p.Resolve("a", "", ClassLocalOnly); r.Known || r.Agent != "anonymous" {
		t.Fatalf("an unverified bundle agent must not be enforced: %+v", r)
	}
	if r := p.Resolve("b", "", ClassLocalOnly); !r.Known || r.Class != ClassInternal {
		t.Fatalf("a client agent outside the bundle should still load: %+v", r)
	}

	// A tampered manifest is untrusted even about which agents to drop: with no
	// verified bundle, nothing from this tree is enforced as policy.
	writeTestFile(t, filepath.Join(bundle, harness.ManifestFile), `{"os_contract":2,"version":"9.9.9","agents":["a"]}`)
	p2, err := NewAgentPolicy(agentsDir, bundle, pubPath, filepath.Join(t.TempDir(), "verified-agents-2.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := p2.Drift(); err == nil {
		t.Fatal("startup with a tampered manifest should report drift")
	}
	for _, name := range []string{"a", "b"} {
		if r := p2.Resolve(name, "", ClassLocalOnly); r.Known {
			t.Fatalf("no manifest from an unverified tree may be enforced (%s): %+v", name, r)
		}
	}
}

// TestAgentPolicyLastGoodSurvivesRestart closes the cold-start hole: after a
// verified bundle goes away, a fresh gateway process must enforce the persisted
// last verified classes, not whatever is left in /etc/enclave/agents.
func TestAgentPolicyLastGoodSurvivesRestart(t *testing.T) {
	bundle, pub, _ := signedAgentBundle(t, ClassPublic)
	pubPath := pinTestKey(t, pub)
	statePath := filepath.Join(t.TempDir(), "verified-agents.json")
	agentsDir := t.TempDir()
	deployAgent(t, bundle, agentsDir, "a")

	p, err := NewAgentPolicy(agentsDir, bundle, pubPath, statePath)
	if err != nil {
		t.Fatal(err)
	}
	if r := p.Resolve("a", "", ClassLocalOnly); r.Class != ClassPublic {
		t.Fatalf("before restart: %+v", r)
	}

	// The bundle disappears and the deployed copy is tampered while the gateway
	// is down. A fresh process must use the persisted class, not the file.
	gone := bundle + ".gone"
	if err := os.Rename(bundle, gone); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(agentsDir, "a.json"), `{"name":"a","data_class":"local-only"}`)
	p2, err := NewAgentPolicy(agentsDir, bundle, pubPath, statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := p2.Drift(); err == nil || !strings.Contains(err.Error(), "last verified policy") {
		t.Fatalf("a missing bundle after restart must drift to last-good: %v", err)
	}
	if r := p2.Resolve("a", "", ClassLocalOnly); r.Class != ClassPublic {
		t.Fatalf("restart adopted the tampered deployed copy: %+v", r)
	}

	// Restoring the signed tree is not enough: the deployed copy is still wrong,
	// so the record remains last-good.
	if err := os.Rename(gone, bundle); err != nil {
		t.Fatal(err)
	}
	p3, err := NewAgentPolicy(agentsDir, bundle, pubPath, statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := p3.Drift(); err == nil || !strings.Contains(err.Error(), "a.json") {
		t.Fatalf("a tampered deployed copy after restart must drift: %v", err)
	}
	if r := p3.Resolve("a", "", ClassLocalOnly); r.Class != ClassPublic {
		t.Fatalf("restored bundle adopted the tampered copy: %+v", r)
	}

	// Restoring the deployed bytes verifies and is adopted again.
	deployAgent(t, bundle, agentsDir, "a")
	p4, err := NewAgentPolicy(agentsDir, bundle, pubPath, statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := p4.Drift(); err != nil {
		t.Fatalf("restored deployed bytes should verify: %v", err)
	}
	if r := p4.Resolve("a", "", ClassLocalOnly); r.Class != ClassPublic {
		t.Fatalf("after repair: %+v", r)
	}
}

// TestAgentPolicyRefusesUnusableRecord is the corrupt-state counterpart: once a
// verified policy exists, an unreadable or foreign record must not silently
// reopen the deployed files as policy.
func TestAgentPolicyRefusesUnusableRecord(t *testing.T) {
	_, pub, _ := signedAgentBundle(t, ClassPublic)
	pubPath := pinTestKey(t, pub)
	for _, tc := range []struct{ name, body, want string }{
		{"empty", `{}`, "lists no agents"},
		{"bad class", `{"agents":{"a":"publicx"}}`, "invalid agent"},
		{"no key binding", `{"agents":{"a":"public"}}`, "no pinned-key binding"},
		{"foreign key", `{"key":"deadbeef","agents":{"a":"public"}}`, "different pinned key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeTestFile(t, filepath.Join(dir, "a.json"), `{"name":"a","data_class":"local-only"}`)
			statePath := filepath.Join(t.TempDir(), "verified.json")
			writeTestFile(t, statePath, tc.body)

			p, err := NewAgentPolicy(dir, filepath.Join(t.TempDir(), "harness"), pubPath, statePath)
			if err != nil {
				t.Fatal(err)
			}
			if err := p.Drift(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("a %s record must be refused: %v", tc.name, err)
			}
			if r := p.Resolve("a", "", ClassInternal); r.Known || r.Agent != "anonymous" || r.Class != ClassInternal {
				t.Fatalf("a %s record adopted the deployed manifest: %+v", tc.name, r)
			}
		})
	}
}

func copyBundleForTest(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	for _, rel := range []string{harness.ManifestFile, harness.SignatureFile, harness.AgentFile("a")} {
		b, err := os.ReadFile(filepath.Join(src, rel))
		if err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(dst, rel), string(b))
	}
	return dst
}

// TestAgentPolicyVerifyMatrix locks the one typed verification path: all four
// kinds against an absent, usable and unusable record, and the resulting
// startup policy. It covers the fallbacks that the focused tests do not:
// untrusted bundle + usable record, client-only with no bundle or record, and
// drifted copies + unusable record.
func TestAgentPolicyVerifyMatrix(t *testing.T) {
	bundle, pub, _ := signedAgentBundle(t, ClassPublic)
	pubPath := pinTestKey(t, pub)
	seedAgents := t.TempDir()
	deployAgent(t, bundle, seedAgents, "a")
	writeTestFile(t, filepath.Join(seedAgents, "b.json"), `{"name":"b","data_class":"internal"}`)
	seedState := filepath.Join(t.TempDir(), "seed.json")
	if _, err := NewAgentPolicy(seedAgents, bundle, pubPath, seedState); err != nil {
		t.Fatal(err)
	}
	usable, err := os.ReadFile(seedState)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name, bundle, record            string
		wantKind                        verifyKind
		wantRecordOK, wantRecordPresent bool
		wantClass                       string
		wantKnown, wantDrift            bool
	}{
		{"verified/absent", "verified", "absent", verifyVerified, false, false, ClassPublic, true, false},
		{"verified/usable", "verified", "usable", verifyVerified, true, true, ClassPublic, true, false},
		{"verified/unusable", "verified", "unusable", verifyVerified, false, true, ClassPublic, true, false},
		{"untrusted/absent", "untrusted", "absent", verifyUntrusted, false, false, ClassLocalOnly, false, true},
		{"untrusted/usable", "untrusted", "usable", verifyUntrusted, true, true, ClassPublic, true, true},
		{"untrusted/unusable", "untrusted", "unusable", verifyUntrusted, false, true, ClassLocalOnly, false, true},
		{"drifted/absent", "drifted", "absent", verifyDrifted, false, false, ClassLocalOnly, false, true},
		{"drifted/usable", "drifted", "usable", verifyDrifted, true, true, ClassPublic, true, true},
		{"drifted/unusable", "drifted", "unusable", verifyDrifted, false, true, ClassLocalOnly, false, true},
		{"absent/absent", "absent", "absent", verifyAbsent, false, false, ClassLocalOnly, true, false},
		{"absent/usable", "absent", "usable", verifyAbsent, true, true, ClassPublic, true, true},
		{"absent/unusable", "absent", "unusable", verifyAbsent, false, true, ClassLocalOnly, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := tc.bundle
			switch b {
			case "verified":
				b = copyBundleForTest(t, bundle)
			case "untrusted":
				b = copyBundleForTest(t, bundle)
				writeTestFile(t, filepath.Join(b, harness.ManifestFile), `{"os_contract":2,"version":"9.9.9","agents":["a"]}`)
			case "drifted":
				b = copyBundleForTest(t, bundle)
			case "absent":
				b = filepath.Join(t.TempDir(), "missing")
			}

			agentsDir := t.TempDir()
			class := ClassPublic
			if tc.bundle == "drifted" || tc.bundle == "absent" {
				class = ClassLocalOnly
			}
			writeTestFile(t, filepath.Join(agentsDir, "a.json"), `{"name":"a","data_class":"`+class+`"}`)
			writeTestFile(t, filepath.Join(agentsDir, "b.json"), `{"name":"b","data_class":"internal"}`)

			statePath := filepath.Join(t.TempDir(), "verified.json")
			switch tc.record {
			case "usable":
				writeTestFile(t, statePath, string(usable))
			case "unusable":
				writeTestFile(t, statePath, `{"key":"deadbeef","agents":{"a":"public"}}`)
			}

			raw := &AgentPolicy{dir: agentsDir, harnessDir: b, pubPath: pubPath, statePath: statePath}
			v, err := raw.verify(false)
			if err != nil {
				t.Fatal(err)
			}
			if v.kind != tc.wantKind || v.recordOK != tc.wantRecordOK || v.recordPresent != tc.wantRecordPresent {
				t.Fatalf("verify:\n got %+v\nwant kind=%v recordOK=%v present=%v", v, tc.wantKind, tc.wantRecordOK, tc.wantRecordPresent)
			}

			p, err := NewAgentPolicy(agentsDir, b, pubPath, statePath)
			if err != nil {
				t.Fatal(err)
			}
			if got := p.Drift() != nil; got != tc.wantDrift {
				t.Fatalf("drift=%v want %v: %v", got, tc.wantDrift, p.Drift())
			}
			r := p.Resolve("a", "", ClassLocalOnly)
			if r.Known != tc.wantKnown || (r.Known && r.Class != tc.wantClass) {
				t.Fatalf("a resolved %+v, want known=%v class=%s", r, tc.wantKnown, tc.wantClass)
			}
			if tc.bundle == "drifted" {
				if r := p.Resolve("b", "", ClassLocalOnly); !r.Known || r.Class != ClassInternal {
					t.Fatalf("client agent b lost: %+v", r)
				}
			}
		})
	}
}

// TestAgentPolicyClientOnlyReload covers the live arm for a box that has never
// had a bundle: a changed client manifest reloads, and a malformed one drifts
// without dropping the last good client set.
func TestAgentPolicyClientOnlyReload(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "a.json"), `{"name":"a","data_class":"internal"}`)
	p, err := NewAgentPolicy(dir, filepath.Join(t.TempDir(), "missing"), "", filepath.Join(t.TempDir(), "none.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Drift(); err != nil {
		t.Fatalf("a client-only box has no drift: %v", err)
	}
	if r := p.Resolve("a", "", ClassLocalOnly); !r.Known || r.Class != ClassInternal {
		t.Fatalf("client manifest: %+v", r)
	}

	writeTestFile(t, filepath.Join(dir, "a.json"), `{"name":"a","data_class":"public"}`)
	if ev := p.Sync(); ev == nil || !ev.Reloaded || ev.Drift != nil {
		t.Fatalf("a changed client manifest should reload: %+v", ev)
	}
	if r := p.Resolve("a", "", ClassLocalOnly); r.Class != ClassPublic {
		t.Fatalf("after client reload: %+v", r)
	}

	writeTestFile(t, filepath.Join(dir, "a.json"), `{`)
	if ev := p.Sync(); ev == nil || ev.Reloaded || ev.Drift == nil {
		t.Fatalf("a malformed client manifest should drift: %+v", ev)
	}
	if r := p.Resolve("a", "", ClassLocalOnly); r.Class != ClassPublic {
		t.Fatalf("a malformed client manifest replaced the last good set: %+v", r)
	}

	writeTestFile(t, filepath.Join(dir, "a.json"), `{"name":"a","data_class":"local-only"}`)
	if ev := p.Sync(); ev == nil || !ev.Reloaded || ev.Drift != nil {
		t.Fatalf("repairing the client manifest should reload: %+v", ev)
	}
	if r := p.Resolve("a", "", ClassLocalOnly); r.Class != ClassLocalOnly {
		t.Fatalf("after repair: %+v", r)
	}
}

// TestAgentPolicyRecordWithoutPinnedKeyPath covers a harness configured without
// a key path: the record cannot be bound, so it is accepted only as the local
// last good when the bundle is gone. This is the one key/record branch the
// matrix cannot express.
func TestAgentPolicyRecordWithoutPinnedKeyPath(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "a.json"), `{"name":"a","data_class":"local-only"}`)
	statePath := filepath.Join(t.TempDir(), "verified.json")
	writeTestFile(t, statePath, `{"key":"unchecked","agents":{"a":"public"}}`)

	p, err := NewAgentPolicy(dir, filepath.Join(t.TempDir(), "missing"), "", statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Drift(); err == nil || !strings.Contains(err.Error(), "last verified policy") {
		t.Fatalf("a missing bundle must still use the local record: %v", err)
	}
	if r := p.Resolve("a", "", ClassLocalOnly); !r.Known || r.Class != ClassPublic {
		t.Fatalf("record without a key path: %+v", r)
	}
}

// TestAgentPolicySaysWhereItCameFrom covers the audit provenance: a restart on
// the persisted map says "record" (not "client"), a verified bundle says
// "bundle", client manifests say "client", and nothing enforced says
// "refused" without claiming a last good.
func TestAgentPolicySaysWhereItCameFrom(t *testing.T) {
	bundle, pub, _ := signedAgentBundle(t, ClassPublic)
	agentsDir := t.TempDir()
	deployAgent(t, bundle, agentsDir, "a")
	pubPath := pinTestKey(t, pub)
	statePath := filepath.Join(t.TempDir(), "verified.json")

	p, err := NewAgentPolicy(agentsDir, bundle, pubPath, statePath)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.EnforcedFrom(); got != "bundle" {
		t.Fatalf("a verified bundle should say bundle: %q", got)
	}

	// The bundle goes away and the deployed copy is tampered while the gateway
	// is down: a restart enforces the record and must say so.
	if err := os.Rename(bundle, bundle+".gone"); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(agentsDir, "a.json"), `{"name":"a","data_class":"`+ClassLocalOnly+`"}`)
	p2, err := NewAgentPolicy(agentsDir, bundle, pubPath, statePath)
	if err != nil {
		t.Fatal(err)
	}
	if got := p2.EnforcedFrom(); got != "record" {
		t.Fatalf("a restart on the persisted map must say record: %q", got)
	}
	if p2.Drift() == nil {
		t.Fatal("a restart on the record must report the drift")
	}
	if r := p2.Resolve("a", "", ClassLocalOnly); r.Class != ClassPublic {
		t.Fatalf("the record should be enforced: %+v", r)
	}

	// A box that never verified a bundle keeps client manifests: "client".
	plain := t.TempDir()
	writeTestFile(t, filepath.Join(plain, "a.json"), `{"name":"a","data_class":"`+ClassLocalOnly+`"}`)
	p3, err := NewAgentPolicy(plain, filepath.Join(t.TempDir(), "missing"), "", filepath.Join(t.TempDir(), "none.json"))
	if err != nil {
		t.Fatal(err)
	}
	if got := p3.EnforcedFrom(); got != "client" {
		t.Fatalf("client manifests should say client: %q", got)
	}

	// A record bound to another key is unusable: nothing is enforced, and the
	// reason must not claim a last good.
	bad := filepath.Join(t.TempDir(), "verified.json")
	writeTestFile(t, bad, `{"key":"0000","agents":{"a":"`+ClassPublic+`"}}`)
	p4, err := NewAgentPolicy(plain, filepath.Join(t.TempDir(), "missing"), pubPath, bad)
	if err != nil {
		t.Fatal(err)
	}
	if got := p4.EnforcedFrom(); got != "refused" {
		t.Fatalf("an unusable record must refuse: %q", got)
	}
	if err := p4.Drift(); err == nil || strings.Contains(err.Error(), "last verified policy") {
		t.Fatalf("the reason must not claim a last good: %v", err)
	}
}

// TestGatewayReloadsAgentsWhileRunning is the end-to-end rule at the request
// boundary: the same server process serves the old class, reloads after an
// install, refuses a tampered copy, and records both reload and drift.
func TestGatewayReloadsAgentsWhileRunning(t *testing.T) {
	var providerCalls atomic.Int64
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		providerCalls.Add(1)
		io.WriteString(w, `{"ok":true}`)
	}))
	defer provider.Close()
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"ok":"local"}`)
	}))
	defer local.Close()

	bundle, pub, priv := signedAgentBundle(t, ClassLocalOnly)
	pubPath := pinTestKey(t, pub)
	agentsDir := t.TempDir()
	deployAgent(t, bundle, agentsDir, "a")

	cfg := testConfig(local.URL, provider.URL)
	cfg.AgentsDir = agentsDir
	cfg.HarnessDir, cfg.HarnessPub = bundle, pubPath
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	a, err := audit.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(cfg, a)
	if err != nil {
		t.Fatal(err)
	}
	gw := httptest.NewServer(s)
	defer gw.Close()

	post := func() *http.Response {
		req, _ := http.NewRequest("POST", gw.URL+"/v1/chat/completions", strings.NewReader(`{"model":"claude-x","messages":[]}`))
		req.Header.Set("X-Enclave-Agent", "a")
		req.Header.Set("X-Enclave-Data-Class", ClassPublic)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	backend := func(resp *http.Response) string {
		defer resp.Body.Close()
		return resp.Header.Get("X-Enclave-Backend")
	}

	if got := backend(post()); got != "local" {
		t.Fatalf("before install: backend %q, want local", got)
	}
	if n := providerCalls.Load(); n != 0 {
		t.Fatalf("local-only policy reached a provider %d time(s)", n)
	}

	// Install the new class while this same gateway is serving.
	writeTestFile(t, filepath.Join(bundle, harness.AgentFile("a")), `{"name":"a","data_class":"public"}`)
	if _, _, err := harness.Sign(bundle, priv); err != nil {
		t.Fatal(err)
	}
	deployAgent(t, bundle, agentsDir, "a")
	if got := backend(post()); got != "cloud" {
		t.Fatalf("after install: backend %q, want cloud without a restart", got)
	}
	if n := providerCalls.Load(); n != 1 {
		t.Fatalf("after install: provider calls %d, want 1", n)
	}

	// A tampered deployed copy is refused; last-known-good stays in force.
	writeTestFile(t, filepath.Join(agentsDir, "a.json"), `{"name":"a","data_class":"local-only"}`)
	if got := backend(post()); got != "cloud" {
		t.Fatalf("after tamper: backend %q, want the last good class (cloud)", got)
	}
	if n := providerCalls.Load(); n != 2 {
		t.Fatalf("after tamper: provider calls %d, want 2", n)
	}

	// Restoring the signed copy reloads again.
	deployAgent(t, bundle, agentsDir, "a")
	backend(post())

	var reloads, drifts, publicRoutes int
	if err := audit.Verify(logPath, func(e audit.Entry) {
		switch e.Action {
		case "agents.reload":
			reloads++
			agents, ok := e.Data["agents"].(map[string]any)
			if !ok || agents["a"] != ClassPublic {
				t.Errorf("agents.reload should carry the enforced classes: %v", e.Data)
			}
		case "agents.drift":
			drifts++
			reason, _ := e.Data["reason"].(string)
			if !strings.Contains(reason, "a.json") {
				t.Errorf("agents.drift should name the file: %v", e.Data)
			}
		case "model.route":
			if e.Data["data_class"] == ClassPublic {
				publicRoutes++
			}
		}
	}); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
	if reloads != 2 {
		t.Fatalf("agents.reload entries: got %d, want 2 (install and restore)", reloads)
	}
	if drifts != 1 {
		t.Fatalf("agents.drift entries: got %d, want 1", drifts)
	}
	if publicRoutes != 3 {
		t.Fatalf("requests enforced as public: got %d, want 3 (after install, after tamper, after restore)", publicRoutes)
	}
}
