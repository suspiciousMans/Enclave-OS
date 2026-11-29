package oidc

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Sealer signs small values for cookies (sign-in state, sessions).
type Sealer struct{ key []byte }

func NewSealer(key []byte) *Sealer {
	if len(key) == 0 {
		key = make([]byte, 32)
		rand.Read(key)
	}
	return &Sealer{key: key}
}

type sealed struct {
	V   json.RawMessage `json:"v"`
	Exp int64           `json:"e"`
}

func (s *Sealer) mac(b []byte) []byte {
	m := hmac.New(sha256.New, s.key)
	m.Write(b)
	return m.Sum(nil)
}

func (s *Sealer) Seal(v any, ttl time.Duration) string {
	vb, _ := json.Marshal(v)
	b, _ := json.Marshal(sealed{V: vb, Exp: time.Now().Add(ttl).Unix()})
	return base64.RawURLEncoding.EncodeToString(b) + "." + base64.RawURLEncoding.EncodeToString(s.mac(b))
}

func (s *Sealer) Open(tok string, v any) error {
	a, m, ok := strings.Cut(tok, ".")
	if !ok {
		return errors.New("bad cookie")
	}
	b, err1 := base64.RawURLEncoding.DecodeString(a)
	mac, err2 := base64.RawURLEncoding.DecodeString(m)
	if err1 != nil || err2 != nil || !hmac.Equal(mac, s.mac(b)) {
		return errors.New("bad cookie")
	}
	var x sealed
	if json.Unmarshal(b, &x) != nil || time.Now().Unix() > x.Exp {
		return errors.New("expired")
	}
	return json.Unmarshal(x.V, v)
}
