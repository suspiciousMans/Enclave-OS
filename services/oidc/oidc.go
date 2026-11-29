// Package oidc is a small OpenID Connect client (authorization code + PKCE,
// ID token verification against the provider's JWKS) for single sign-on with
// Google Workspace, Microsoft Entra ID (Azure AD / Active Directory) or any
// other OIDC provider. Standard library only.
package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// Config names a provider and who may sign in.
type Config struct {
	// Provider: "google", "entra" (Microsoft Entra ID / Azure AD) or "oidc".
	Provider     string `json:"provider"`
	Tenant       string `json:"tenant,omitempty"` // entra: tenant id or domain
	Issuer       string `json:"issuer,omitempty"` // oidc: issuer URL (google/entra fill it in)
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret,omitempty"`
	SecretFile   string `json:"client_secret_file,omitempty"`
	RedirectURL  string `json:"redirect_url,omitempty"`
	// Who may sign in. Empty lists don't restrict; all set lists must pass.
	AllowedDomains []string `json:"allowed_domains,omitempty"` // email domain (Google also checks hd)
	AllowedEmails  []string `json:"allowed_emails,omitempty"`
	AllowedGroups  []string `json:"allowed_groups,omitempty"` // from the groups claim (Entra group object ids)
	GroupsClaim    string   `json:"groups_claim,omitempty"`   // default "groups"
}

// Normalize fills in the issuer for known providers.
func (c *Config) Normalize() error {
	switch c.Provider {
	case "google":
		c.Issuer = "https://accounts.google.com"
	case "entra", "azure", "ad":
		if c.Tenant == "" {
			return errors.New("entra: tenant is required")
		}
		c.Issuer = "https://login.microsoftonline.com/" + c.Tenant + "/v2.0"
	case "oidc", "":
		if c.Issuer == "" {
			return errors.New("oidc: issuer is required")
		}
	default:
		return fmt.Errorf("unknown provider %q (google | entra | oidc)", c.Provider)
	}
	if c.ClientID == "" {
		return errors.New("client_id is required")
	}
	if c.GroupsClaim == "" {
		c.GroupsClaim = "groups"
	}
	return nil
}

// Claims are the ID token fields Enclave uses.
type Claims struct {
	Issuer        string   `json:"iss"`
	Subject       string   `json:"sub"`
	Audience      audience `json:"aud"`
	Expiry        int64    `json:"exp"`
	IssuedAt      int64    `json:"iat"`
	NotBefore     int64    `json:"nbf,omitempty"`
	Nonce         string   `json:"nonce,omitempty"`
	Email         string   `json:"email"`
	EmailVerified *bool    `json:"email_verified,omitempty"`
	HostedDomain  string   `json:"hd,omitempty"`  // Google Workspace domain
	PreferredName string   `json:"preferred_username,omitempty"`
	Name          string   `json:"name,omitempty"`
	TenantID      string   `json:"tid,omitempty"`
	Groups        []string `json:"-"`
}

// User is the name to show and to write in the audit log.
func (c Claims) User() string {
	if c.Email != "" {
		return strings.ToLower(c.Email)
	}
	if c.PreferredName != "" {
		return strings.ToLower(c.PreferredName)
	}
	return c.Subject
}

type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*a = []string{s}
		return nil
	}
	var l []string
	err := json.Unmarshal(b, &l)
	*a = l
	return err
}

// Provider talks to one OIDC provider.
type Provider struct {
	Cfg  Config
	HTTP *http.Client
	Now  func() time.Time

	mu        sync.Mutex
	meta      *metadata
	keys      map[string]crypto.PublicKey
	keysFetch time.Time
}

type metadata struct {
	Issuer   string `json:"issuer"`
	AuthURL  string `json:"authorization_endpoint"`
	TokenURL string `json:"token_endpoint"`
	JWKSURL  string `json:"jwks_uri"`
}

func New(cfg Config) (*Provider, error) {
	if err := cfg.Normalize(); err != nil {
		return nil, err
	}
	if cfg.ClientSecret == "" && cfg.SecretFile != "" {
		b, err := os.ReadFile(cfg.SecretFile)
		if err != nil {
			return nil, fmt.Errorf("client secret: %w", err)
		}
		cfg.ClientSecret = strings.TrimSpace(string(b))
	}
	return &Provider{Cfg: cfg, HTTP: &http.Client{Timeout: 15 * time.Second}, Now: time.Now}, nil
}

func (p *Provider) getJSON(ctx context.Context, u string, v any) error {
	req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
	resp, err := p.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s: %s", u, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

func (p *Provider) metadata(ctx context.Context) (*metadata, error) {
	p.mu.Lock()
	m := p.meta
	p.mu.Unlock()
	if m != nil {
		return m, nil
	}
	m = &metadata{}
	if err := p.getJSON(ctx, strings.TrimSuffix(p.Cfg.Issuer, "/")+"/.well-known/openid-configuration", m); err != nil {
		return nil, err
	}
	// Entra's multi-tenant metadata uses a {tenantid} template.
	if m.Issuer != p.Cfg.Issuer && !strings.Contains(m.Issuer, "{tenantid}") {
		return nil, fmt.Errorf("issuer mismatch: %s != %s", m.Issuer, p.Cfg.Issuer)
	}
	p.mu.Lock()
	p.meta = m
	p.mu.Unlock()
	return m, nil
}

func b64(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "=")) }

func (p *Provider) key(ctx context.Context, kid string) (crypto.PublicKey, error) {
	p.mu.Lock()
	k, ok := p.keys[kid]
	fresh := p.Now().Sub(p.keysFetch) < time.Minute
	p.mu.Unlock()
	if ok {
		return k, nil
	}
	if fresh {
		return nil, fmt.Errorf("unknown signing key %q", kid)
	}
	m, err := p.metadata(ctx)
	if err != nil {
		return nil, err
	}
	var set struct {
		Keys []struct {
			Kty, Kid, Use, Alg, N, E, Crv, X, Y string
		} `json:"keys"`
	}
	if err := p.getJSON(ctx, m.JWKSURL, &set); err != nil {
		return nil, err
	}
	keys := map[string]crypto.PublicKey{}
	for _, j := range set.Keys {
		if j.Use != "" && j.Use != "sig" {
			continue
		}
		switch j.Kty {
		case "RSA":
			n, err1 := b64(j.N)
			e, err2 := b64(j.E)
			if err1 != nil || err2 != nil {
				continue
			}
			keys[j.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		case "EC":
			if j.Crv != "P-256" {
				continue
			}
			x, err1 := b64(j.X)
			y, err2 := b64(j.Y)
			if err1 != nil || err2 != nil {
				continue
			}
			keys[j.Kid] = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		}
	}
	p.mu.Lock()
	p.keys, p.keysFetch = keys, p.Now()
	p.mu.Unlock()
	if k, ok := keys[kid]; ok {
		return k, nil
	}
	return nil, fmt.Errorf("unknown signing key %q", kid)
}

// Verify checks an ID token's signature, issuer, audience, time and nonce
// (if non-empty), then the allow lists.
func (p *Provider) Verify(ctx context.Context, token, nonce string) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWT")
	}
	hb, err := b64(parts[0])
	if err != nil {
		return nil, errors.New("bad token header")
	}
	var h struct{ Alg, Kid string }
	if json.Unmarshal(hb, &h) != nil {
		return nil, errors.New("bad token header")
	}
	sig, err := b64(parts[2])
	if err != nil {
		return nil, errors.New("bad signature encoding")
	}
	k, err := p.key(ctx, h.Kid)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	switch pk := k.(type) {
	case *rsa.PublicKey:
		if h.Alg != "RS256" || rsa.VerifyPKCS1v15(pk, crypto.SHA256, digest[:], sig) != nil {
			return nil, errors.New("bad signature")
		}
	case *ecdsa.PublicKey:
		if h.Alg != "ES256" || len(sig) != 64 || !ecdsa.Verify(pk, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return nil, errors.New("bad signature")
		}
	default:
		return nil, errors.New("unsupported key")
	}
	pb, err := b64(parts[1])
	if err != nil {
		return nil, errors.New("bad token payload")
	}
	var c Claims
	if err := json.Unmarshal(pb, &c); err != nil {
		return nil, errors.New("bad token payload")
	}
	var raw map[string]any
	json.Unmarshal(pb, &raw)
	if g, ok := raw[p.Cfg.GroupsClaim].([]any); ok {
		for _, x := range g {
			if s, ok := x.(string); ok {
				c.Groups = append(c.Groups, s)
			}
		}
	}
	return &c, p.check(&c, nonce)
}

func (p *Provider) check(c *Claims, nonce string) error {
	iss := p.Cfg.Issuer
	if strings.Contains(iss, "{tenantid}") || (p.Cfg.Provider == "entra" && c.TenantID != "") {
		iss = strings.ReplaceAll(iss, "{tenantid}", c.TenantID)
	}
	if c.Issuer != iss && !(p.Cfg.Provider == "google" && c.Issuer == "accounts.google.com") {
		return fmt.Errorf("token from %q, want %q", c.Issuer, iss)
	}
	if !slices.Contains(c.Audience, p.Cfg.ClientID) {
		return errors.New("token is for another application")
	}
	now := p.Now().Unix()
	if c.Expiry == 0 || now > c.Expiry+60 {
		return errors.New("token expired")
	}
	if c.NotBefore != 0 && now < c.NotBefore-60 {
		return errors.New("token not valid yet")
	}
	if nonce != "" && c.Nonce != nonce {
		return errors.New("nonce mismatch")
	}
	user := c.User()
	if c.EmailVerified != nil && !*c.EmailVerified {
		return errors.New("email not verified")
	}
	if len(p.Cfg.AllowedDomains) > 0 {
		_, dom, _ := strings.Cut(user, "@")
		ok := slices.ContainsFunc(p.Cfg.AllowedDomains, func(d string) bool { return strings.EqualFold(d, dom) })
		if p.Cfg.Provider == "google" && !slices.ContainsFunc(p.Cfg.AllowedDomains, func(d string) bool { return strings.EqualFold(d, c.HostedDomain) }) {
			ok = false // a personal Gmail account can't pass as a Workspace user
		}
		if !ok {
			return fmt.Errorf("%s is not in an allowed domain", user)
		}
	}
	if len(p.Cfg.AllowedEmails) > 0 && !slices.ContainsFunc(p.Cfg.AllowedEmails, func(e string) bool { return strings.EqualFold(e, user) }) {
		return fmt.Errorf("%s may not sign in here", user)
	}
	if len(p.Cfg.AllowedGroups) > 0 && !slices.ContainsFunc(c.Groups, func(g string) bool { return slices.Contains(p.Cfg.AllowedGroups, g) }) {
		return fmt.Errorf("%s is not in an allowed group", user)
	}
	return nil
}

// Login is one sign-in attempt: keep it (signed, in a cookie) until the callback.
type Login struct {
	State, Nonce, Verifier, Next string
}

func randString() string {
	b := make([]byte, 24)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Start returns the provider URL to send the browser to.
func (p *Provider) Start(ctx context.Context, next string) (string, Login, error) {
	m, err := p.metadata(ctx)
	if err != nil {
		return "", Login{}, err
	}
	l := Login{State: randString(), Nonce: randString(), Verifier: randString() + randString(), Next: next}
	ch := sha256.Sum256([]byte(l.Verifier))
	q := url.Values{
		"response_type": {"code"}, "client_id": {p.Cfg.ClientID}, "redirect_uri": {p.Cfg.RedirectURL},
		"scope": {"openid email profile"}, "state": {l.State}, "nonce": {l.Nonce},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(ch[:])}, "code_challenge_method": {"S256"},
	}
	if p.Cfg.Provider == "google" && len(p.Cfg.AllowedDomains) == 1 {
		q.Set("hd", p.Cfg.AllowedDomains[0])
	}
	sep := "?"
	if strings.Contains(m.AuthURL, "?") {
		sep = "&"
	}
	return m.AuthURL + sep + q.Encode(), l, nil
}

// Finish trades the callback's code for a verified ID token.
func (p *Provider) Finish(ctx context.Context, l Login, state, code string) (*Claims, error) {
	if state == "" || state != l.State {
		return nil, errors.New("sign-in expired or was started elsewhere; try again")
	}
	m, err := p.metadata(ctx)
	if err != nil {
		return nil, err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {p.Cfg.RedirectURL},
		"client_id": {p.Cfg.ClientID}, "code_verifier": {l.Verifier}}
	if p.Cfg.ClientSecret != "" {
		form.Set("client_secret", p.Cfg.ClientSecret)
	}
	req, _ := http.NewRequestWithContext(ctx, "POST", m.TokenURL, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := p.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var tr struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
		Desc    string `json:"error_description"`
	}
	json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tr)
	if resp.StatusCode != 200 || tr.IDToken == "" {
		return nil, fmt.Errorf("token exchange failed: %s %s %s", resp.Status, tr.Error, tr.Desc)
	}
	return p.Verify(ctx, tr.IDToken, l.Nonce)
}
