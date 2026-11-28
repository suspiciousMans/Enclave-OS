// Package audit is an append-only, hash-chained JSONL log. Each entry stores
// the SHA-256 of the previous entry, so any edit or deletion breaks the chain.
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

type Entry struct {
	Seq    uint64         `json:"seq"`
	Time   time.Time      `json:"time"`
	Actor  string         `json:"actor"`
	Action string         `json:"action"`
	Data   map[string]any `json:"data,omitempty"`
	Prev   string         `json:"prev"`
	Hash   string         `json:"hash"`
}

type Log struct {
	mu   sync.Mutex
	f    *os.File
	seq  uint64
	prev string
}

const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// Open opens (or creates) the log and resumes the chain from its last entry.
func Open(path string) (*Log, error) {
	l := &Log{prev: genesis}
	if err := Verify(path, func(e Entry) { l.seq, l.prev = e.Seq, e.Hash }); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	l.f = f
	return l, nil
}

func hashOf(e Entry) string {
	e.Hash = ""
	b, _ := json.Marshal(e)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func (l *Log) Append(actor, action string, data map[string]any) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := Entry{Seq: l.seq + 1, Time: time.Now().UTC(), Actor: actor, Action: action, Data: data, Prev: l.prev}
	e.Hash = hashOf(e)
	b, err := json.Marshal(e)
	if err != nil {
		return e, err
	}
	if _, err := l.f.Write(append(b, '\n')); err != nil {
		return e, err
	}
	if err := l.f.Sync(); err != nil {
		return e, err
	}
	l.seq, l.prev = e.Seq, e.Hash
	return e, nil
}

func (l *Log) Close() error { return l.f.Close() }

// Verify walks the whole log and fails on the first broken link.
func Verify(path string, each func(Entry)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	prev, seq := genesis, uint64(0)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return fmt.Errorf("entry %d: %w", seq+1, err)
		}
		if e.Seq != seq+1 || e.Prev != prev || hashOf(e) != e.Hash {
			return fmt.Errorf("audit chain broken at entry %d", seq+1)
		}
		prev, seq = e.Hash, e.Seq
		if each != nil {
			each(e)
		}
	}
	return sc.Err()
}
