// Package backup makes encrypted backups of an Enclave box's settings and
// data. Only the holder of the recovery key can read a backup: the key never
// leaves the box (sealed to its TPM) except as the recovery key the admin
// writes down at setup. The fleet control plane can store backups but can't
// open them.
//
// File format (version 1):
//
//	"ENCLAVE-BACKUP-1\n"
//	header length (uint32 BE) + header JSON (authenticated as AAD of every chunk)
//	chunks: length (uint32 BE) + AES-256-GCM(chunk)
//	        nonce = 8-byte random prefix (in header) + uint32 counter; the
//	        final chunk sets the counter's high bit, so truncation is detected.
package backup

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	magic     = "ENCLAVE-BACKUP-1\n"
	chunkSize = 1 << 20
	lastFlag  = 1 << 31
)

// Key is a 32-byte backup key.
type Key [32]byte

var enc = base32.StdEncoding.WithPadding(base32.NoPadding)

func NewKey() (Key, error) {
	var k Key
	_, err := rand.Read(k[:])
	return k, err
}

// RecoveryCode prints the key for a person to write down:
// 13 groups of 4 letters/digits, the last group a checksum.
func (k Key) RecoveryCode() string {
	s := enc.EncodeToString(k[:]) // 52 chars
	sum := sha256.Sum256(k[:])
	s += enc.EncodeToString(sum[:3])[:4]
	var g []string
	for i := 0; i < len(s); i += 4 {
		g = append(g, s[i:min(i+4, len(s))])
	}
	return strings.Join(g, "-")
}

// ParseRecoveryCode reads a code back, forgiving case, spaces and 0/O, 1/I, 8/B mix-ups.
func ParseRecoveryCode(code string) (Key, error) {
	var k Key
	r := strings.NewReplacer("-", "", " ", "", "\n", "", "\t", "", "0", "O", "1", "I", "8", "B")
	s := r.Replace(strings.ToUpper(strings.TrimSpace(code)))
	if len(s) != 56 {
		return k, fmt.Errorf("recovery code has %d characters, want 56", len(s))
	}
	b, err := enc.DecodeString(s[:52])
	if err != nil || len(b) != 32 {
		return k, errors.New("recovery code is not valid")
	}
	copy(k[:], b)
	sum := sha256.Sum256(k[:])
	if enc.EncodeToString(sum[:3])[:4] != s[52:] {
		return k, errors.New("recovery code checksum does not match (typo?)")
	}
	return k, nil
}

// Header describes a backup. It's readable without the key (so you can list
// backups) but tampering with it breaks decryption.
type Header struct {
	Version  int       `json:"version"`
	Created  time.Time `json:"created"`
	Host     string    `json:"host"`
	Client   string    `json:"client,omitempty"`
	Image    string    `json:"image,omitempty"`
	KeyID    string    `json:"key_id"` // first bytes of a hash of the key, to match key and backup
	Salt     []byte    `json:"salt"`
	Nonce    []byte    `json:"nonce_prefix"`
	Contents []string  `json:"contents"`
}

func (k Key) ID() string {
	s := sha256.Sum256(append([]byte("enclave-backup-key-id"), k[:]...))
	return fmt.Sprintf("%x", s[:6])
}

func (k Key) aead(salt []byte) (cipher.AEAD, error) {
	dk, err := hkdf.Key(sha256.New, k[:], salt, "enclave-backup-v1", 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(dk)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

type writer struct {
	w    io.Writer
	aead cipher.AEAD
	aad  []byte
	pfx  []byte
	n    uint32
	buf  []byte
	done bool
}

// NewWriter writes the header and returns a writer that encrypts what you
// write to it. Close it to write the final chunk.
func NewWriter(w io.Writer, k Key, h Header) (io.WriteCloser, error) {
	h.Version, h.KeyID = 1, k.ID()
	h.Salt, h.Nonce = make([]byte, 16), make([]byte, 8)
	rand.Read(h.Salt)
	rand.Read(h.Nonce)
	a, err := k.aead(h.Salt)
	if err != nil {
		return nil, err
	}
	hb, _ := json.Marshal(h)
	if _, err := io.WriteString(w, magic); err != nil {
		return nil, err
	}
	binary.Write(w, binary.BigEndian, uint32(len(hb)))
	if _, err := w.Write(hb); err != nil {
		return nil, err
	}
	return &writer{w: w, aead: a, aad: hb, pfx: h.Nonce, buf: make([]byte, 0, chunkSize)}, nil
}

func (x *writer) nonce(last bool) []byte {
	n := make([]byte, 12)
	copy(n, x.pfx)
	c := x.n
	if last {
		c |= lastFlag
	}
	binary.BigEndian.PutUint32(n[8:], c)
	return n
}

func (x *writer) flush(last bool) error {
	if x.n >= lastFlag-1 {
		return errors.New("backup too large")
	}
	ct := x.aead.Seal(nil, x.nonce(last), x.buf, x.aad)
	x.n++
	x.buf = x.buf[:0]
	if err := binary.Write(x.w, binary.BigEndian, uint32(len(ct))); err != nil {
		return err
	}
	_, err := x.w.Write(ct)
	return err
}

func (x *writer) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		m := copy(x.buf[len(x.buf):cap(x.buf)], p)
		x.buf = x.buf[:len(x.buf)+m]
		p, n = p[m:], n+m
		if len(x.buf) == cap(x.buf) {
			if err := x.flush(false); err != nil {
				return n, err
			}
		}
	}
	return n, nil
}

func (x *writer) Close() error {
	if x.done {
		return nil
	}
	x.done = true
	return x.flush(true)
}

// ReadHeader reads just the header (no key needed).
func ReadHeader(r io.Reader) (Header, []byte, error) {
	var h Header
	m := make([]byte, len(magic))
	if _, err := io.ReadFull(r, m); err != nil || string(m) != magic {
		return h, nil, errors.New("not an Enclave backup")
	}
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil || n > 1<<20 {
		return h, nil, errors.New("bad backup header")
	}
	hb := make([]byte, n)
	if _, err := io.ReadFull(r, hb); err != nil {
		return h, nil, err
	}
	if err := json.Unmarshal(hb, &h); err != nil || h.Version != 1 || len(h.Nonce) != 8 {
		return h, nil, errors.New("bad backup header")
	}
	return h, hb, nil
}

type reader struct {
	r    *bufio.Reader
	aead cipher.AEAD
	aad  []byte
	pfx  []byte
	n    uint32
	buf  []byte
	eof  bool
}

// NewReader checks the key against the header and returns a reader of the
// plaintext. Any edit, reordering or truncation makes Read fail.
func NewReader(r io.Reader, k Key) (Header, io.Reader, error) {
	br := bufio.NewReader(r)
	h, hb, err := ReadHeader(br)
	if err != nil {
		return h, nil, err
	}
	if h.KeyID != k.ID() {
		return h, nil, errors.New("this backup was made with a different key")
	}
	a, err := k.aead(h.Salt)
	if err != nil {
		return h, nil, err
	}
	return h, &reader{r: br, aead: a, aad: hb, pfx: h.Nonce}, nil
}

func (x *reader) Read(p []byte) (int, error) {
	for len(x.buf) == 0 {
		if x.eof {
			return 0, io.EOF
		}
		var n uint32
		if err := binary.Read(x.r, binary.BigEndian, &n); err != nil {
			return 0, errors.New("backup is truncated")
		}
		if n > chunkSize+64 {
			return 0, errors.New("backup is corrupt")
		}
		ct := make([]byte, n)
		if _, err := io.ReadFull(x.r, ct); err != nil {
			return 0, errors.New("backup is truncated")
		}
		nonce := make([]byte, 12)
		copy(nonce, x.pfx)
		binary.BigEndian.PutUint32(nonce[8:], x.n)
		pt, err := x.aead.Open(nil, nonce, ct, x.aad)
		if err != nil {
			binary.BigEndian.PutUint32(nonce[8:], x.n|lastFlag)
			if pt, err = x.aead.Open(nil, nonce, ct, x.aad); err != nil {
				return 0, errors.New("backup failed authentication (corrupt, edited, or wrong key)")
			}
			x.eof = true
			if _, err := x.r.ReadByte(); err != io.EOF {
				return 0, errors.New("backup has data after its final chunk")
			}
		}
		x.n++
		x.buf = pt
	}
	n := copy(p, x.buf)
	x.buf = x.buf[n:]
	return n, nil
}
