package oidc_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/suspiciousMans/enclave-os/services/oidc"
	"github.com/suspiciousMans/enclave-os/services/oidc/oidctest"
)

func TestVerify(t *testing.T) {
	fp := oidctest.New("enclave")
	defer fp.Close()
	p, err := oidc.New(oidc.Config{Provider: "oidc", Issuer: fp.URL, ClientID: "enclave", AllowedDomains: []string{"acme.com"}, AllowedGroups: []string{"enclave-admins"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	good := map[string]any{"email": "Ana@Acme.com", "groups": []string{"staff", "enclave-admins"}}
	c, err := p.Verify(ctx, fp.Token(good), "")
	if err != nil || c.User() != "ana@acme.com" {
		t.Fatalf("good token: %v %+v", err, c)
	}
	bad := map[string]map[string]any{
		"wrong domain": {"email": "eve@evil.com", "groups": []string{"enclave-admins"}},
		"not in group": {"email": "bob@acme.com", "groups": []string{"staff"}},
		"expired":      {"email": "ana@acme.com", "groups": []string{"enclave-admins"}, "exp": time.Now().Add(-time.Hour).Unix()},
		"wrong aud":    {"email": "ana@acme.com", "groups": []string{"enclave-admins"}, "aud": "other-app"},
		"wrong iss":    {"email": "ana@acme.com", "groups": []string{"enclave-admins"}, "iss": "https://evil"},
		"unverified":   {"email": "ana@acme.com", "groups": []string{"enclave-admins"}, "email_verified": false},
	}
	for name, cl := range bad {
		if _, err := p.Verify(ctx, fp.Token(cl), ""); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	tok := fp.Token(good)
	parts := strings.Split(tok, ".")
	if _, err := p.Verify(ctx, parts[0]+"."+fp.Token(map[string]any{"email": "eve@acme.com"})[len(parts[0])+1:len(parts[0])+1+len(parts[1])]+"."+parts[2], ""); err == nil {
		t.Error("forged payload accepted")
	}
}

func TestGoogleNeedsWorkspaceDomain(t *testing.T) {
	fp := oidctest.New("enclave")
	defer fp.Close()
	p, _ := oidc.New(oidc.Config{Provider: "google", ClientID: "enclave", AllowedDomains: []string{"acme.com"}})
	p.Cfg.Issuer = fp.URL // point the google preset at the fake
	ctx := context.Background()
	if _, err := p.Verify(ctx, fp.Token(map[string]any{"email": "ana@acme.com", "hd": "acme.com"}), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Verify(ctx, fp.Token(map[string]any{"email": "ana@acme.com"}), ""); err == nil {
		t.Fatal("token without hd accepted for a Workspace domain")
	}
}

func TestSealer(t *testing.T) {
	s := oidc.NewSealer(nil)
	tok := s.Seal(map[string]string{"u": "ana"}, time.Minute)
	var v map[string]string
	if s.Open(tok, &v) != nil || v["u"] != "ana" {
		t.Fatal("round trip")
	}
	if oidc.NewSealer(nil).Open(tok, &v) == nil || s.Open(tok[:len(tok)-2]+"xx", &v) == nil {
		t.Fatal("bad seal accepted")
	}
	if s.Open(s.Seal(1, -time.Second), &v) == nil {
		t.Fatal("expired accepted")
	}
}
