package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestChainAndTamper(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := l.Append("agent:test", "model.call", map[string]any{"i": i}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()

	// Reopen continues the chain.
	l, _ = Open(p)
	e, _ := l.Append("agent:test", "model.call", nil)
	l.Close()
	if e.Seq != 4 {
		t.Fatalf("seq = %d, want 4", e.Seq)
	}
	if err := Verify(p, nil); err != nil {
		t.Fatal(err)
	}

	b, _ := os.ReadFile(p)
	os.WriteFile(p, []byte(strings.Replace(string(b), `"i":1`, `"i":9`, 1)), 0o600)
	if err := Verify(p, nil); err == nil {
		t.Fatal("tampered log verified")
	}
}
