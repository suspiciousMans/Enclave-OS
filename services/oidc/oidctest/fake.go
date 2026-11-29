// Package oidctest is a fake OIDC provider for tests.
package oidctest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"time"
)

type Provider struct {
	*httptest.Server
	Key      *rsa.PrivateKey
	ClientID string
	mu       sync.Mutex
	codes    map[string]map[string]any
	// NextClaims are the claims for the next sign-in (set before /authorize).
	NextClaims map[string]any
}

func New(clientID string) *Provider {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	p := &Provider{Key: k, ClientID: clientID, codes: map[string]map[string]any{}}
	m := http.NewServeMux()
	p.Server = httptest.NewServer(m)
	m.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"issuer": p.URL, "authorization_endpoint": p.URL + "/authorize", "token_endpoint": p.URL + "/token", "jwks_uri": p.URL + "/jwks"})
	})
	m.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		e := big.NewInt(int64(k.E)).Bytes()
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(e)}}})
	})
	// /authorize signs the user in at once and redirects back with a code.
	m.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		c := map[string]any{}
		for k, v := range p.NextClaims {
			c[k] = v
		}
		c["nonce"] = q.Get("nonce")
		c["_challenge"] = q.Get("code_challenge")
		code := "code-" + q.Get("state")
		p.mu.Lock()
		p.codes[code] = c
		p.mu.Unlock()
		u, _ := url.Parse(q.Get("redirect_uri"))
		v := u.Query()
		v.Set("code", code)
		v.Set("state", q.Get("state"))
		u.RawQuery = v.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	})
	m.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		p.mu.Lock()
		c := p.codes[r.Form.Get("code")]
		delete(p.codes, r.Form.Get("code"))
		p.mu.Unlock()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if c == nil || c["_challenge"] != base64.RawURLEncoding.EncodeToString(sum[:]) {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		delete(c, "_challenge")
		json.NewEncoder(w).Encode(map[string]string{"id_token": p.Token(c)})
	})
	return p
}

// Token signs claims, filling in iss, aud and exp when missing.
func (p *Provider) Token(claims map[string]any) string {
	c := map[string]any{"iss": p.URL, "aud": p.ClientID, "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "sub": "user-1"}
	for k, v := range claims {
		c[k] = v
	}
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	b, _ := json.Marshal(c)
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(b)
	d := sha256.Sum256([]byte(in))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, p.Key, crypto.SHA256, d[:])
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}
