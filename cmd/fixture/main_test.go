package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/catalystcommunity/linkchain/internal/token"
)

// TestWrite checks a new fixture with internal/token.Verify: the tokens
// that must verify do, with their claims, and each other token is refused
// for its reason.
func TestWrite(t *testing.T) {
	var buf bytes.Buffer
	if err := write(&buf); err != nil {
		t.Fatal(err)
	}
	var f struct {
		Issuer string `json:"issuer"`
		Note   string `json:"note"`
		JWKS   struct {
			Keys []json.RawMessage `json:"keys"`
		} `json:"jwks"`
		Tokens map[string]string `json:"tokens"`
	}
	if err := json.Unmarshal(buf.Bytes(), &f); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, buf.Bytes())
	}
	if f.Issuer != "https://linkchain.example.local" {
		t.Errorf("issuer = %q", f.Issuer)
	}
	if f.Note == "" {
		t.Error("no note")
	}

	var names []string
	for n := range f.Tokens {
		names = append(names, n)
	}
	sort.Strings(names)
	want := []string{"eddsa_release", "eddsa_wrong_audience", "expired", "no_scope", "other_key", "valid", "wrong_audience", "wrong_issuer"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("tokens = %v, want %v", names, want)
	}

	if len(f.JWKS.Keys) != 2 {
		t.Fatalf("jwks has %d keys, want 2", len(f.JWKS.Keys))
	}
	var keys []*token.Key
	for _, raw := range f.JWKS.Keys {
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		for _, private := range []string{"priv", "d", token.AudienceMember} {
			if _, ok := m[private]; ok {
				t.Errorf("public JWK has %q: %s", private, raw)
			}
		}
		k, err := token.ParseJWK(raw)
		if err != nil {
			t.Fatalf("JWK %s: %v", raw, err)
		}
		keys = append(keys, k)
	}
	if keys[0].Alg() != token.MLDSA44 || keys[1].Alg() != token.EdDSA {
		t.Fatalf("jwks algorithms = %s, %s; want %s, %s", keys[0].Alg(), keys[1].Alg(), token.MLDSA44, token.EdDSA)
	}

	now := func() time.Time { return time.Unix(1797400000, 0) }
	magi := token.Config{Alg: token.MLDSA44, Issuer: f.Issuer, Audience: "magi", Keys: keys[:1], Now: now}
	release := token.Config{Alg: token.EdDSA, Issuer: f.Issuer, Audience: "release", Keys: keys[1:], Now: now}

	person := token.Claims{Iss: f.Issuer, Sub: "user:019d0000-0000-7000-8000-000000000001@example.local",
		ClientID: "magi-cli", Name: "Alex", Sid: "ses_fixture", Iat: 1797300000, Exp: 4102444800, Jti: "fixture"}
	good := []struct {
		name  string
		cfg   token.Config
		aud   string
		scope string
	}{
		{"valid", magi, "magi", "release:read release:operate"},
		{"no_scope", magi, "magi", ""},
		{"eddsa_release", release, "release", "release:read"},
	}
	for _, g := range good {
		c, err := token.Verify(f.Tokens[g.name], g.cfg)
		if err != nil {
			t.Errorf("%s: %v", g.name, err)
			continue
		}
		w := person
		w.Aud, w.Scope = g.aud, g.scope
		if c != w {
			t.Errorf("%s: claims = %+v, want %+v", g.name, c, w)
		}
	}

	bad := []struct {
		name string
		cfg  token.Config
		want error
	}{
		{"expired", magi, token.ErrExpired},
		{"wrong_audience", magi, token.ErrAudience},
		{"wrong_issuer", magi, token.ErrIssuer},
		{"other_key", magi, token.ErrUnknownKID},
		{"eddsa_wrong_audience", release, token.ErrAudience},
	}
	for _, b := range bad {
		if _, err := token.Verify(f.Tokens[b.name], b.cfg); !errors.Is(err, b.want) {
			t.Errorf("%s: err = %v, want %v", b.name, err, b.want)
		}
	}
}
