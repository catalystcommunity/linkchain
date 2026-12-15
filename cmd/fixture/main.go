// Command fixture writes tokens that linkchain's token package signs, with
// the public JWK set, for verifiers in other languages. tools/gen-fixture.sh
// runs it and writes testdata/interop/tokens.json. The keys are new on each
// run.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/catalystcommunity/linkchain/internal/token"
)

// The issuer of the fixture tokens.
const issuer = "https://linkchain.example.local"

// The times of the tokens: iat is 2026-12, exp is 2100-01-01, and the exp of
// the expired token is iat + 1 h.
const (
	iat         = 1797300000
	exp         = 4102444800
	expiredExp  = 1797303600
	fixtureNote = "Made by linkchain internal/token (cmd/fixture, written again by tools/gen-fixture.sh). " +
		"valid, no_scope: aud magi, ML-DSA-44. eddsa_release: aud release, EdDSA key bound to release. " +
		"The others must be refused by a verifier for issuer, audience magi (or release for eddsa_*)."
)

// fixture is the JSON document that the command writes.
type fixture struct {
	Issuer string            `json:"issuer"`
	Note   string            `json:"note"`
	JWKS   jwks              `json:"jwks"`
	Tokens map[string]string `json:"tokens"`
}

type jwks struct {
	Keys []json.RawMessage `json:"keys"`
}

func main() {
	if err := write(os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "fixture:", err)
		os.Exit(1)
	}
}

// write makes new keys, signs the fixture tokens, and writes the document
// to w as indented JSON.
func write(w io.Writer) error {
	f, err := build()
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(f)
}

func build() (*fixture, error) {
	ml, err := token.GenerateKey(token.MLDSA44)
	if err != nil {
		return nil, err
	}
	// A key that is not in the JWK set.
	other, err := token.GenerateKey(token.MLDSA44)
	if err != nil {
		return nil, err
	}
	edAny, err := token.GenerateKey(token.EdDSA)
	if err != nil {
		return nil, err
	}
	ed, err := edAny.ForAudience("release")
	if err != nil {
		return nil, err
	}

	claims := func(aud, scope string, expires int64) token.Claims {
		return token.Claims{Iss: issuer, Sub: "user:019d0000-0000-7000-8000-000000000001@example.local", Aud: aud,
			Scope: scope, ClientID: "magi-cli", Name: "Alex", Sid: "ses_fixture", Iat: iat, Exp: expires, Jti: "fixture"}
	}
	specs := []struct {
		name string
		c    token.Claims
		k    *token.Key
	}{
		{"valid", claims("magi", "release:read release:operate", exp), ml},
		{"no_scope", claims("magi", "", exp), ml},
		{"expired", claims("magi", "release:read", expiredExp), ml},
		{"wrong_audience", claims("other", "release:read", exp), ml},
		{"wrong_issuer", token.Claims{Iss: "https://evil.example.local", Sub: "service:magi", Aud: "magi",
			ClientID: "x", Iat: iat, Exp: exp, Jti: "f"}, ml},
		{"other_key", claims("magi", "release:read", exp), other},
		{"eddsa_release", claims("release", "release:read", exp), ed},
		{"eddsa_wrong_audience", claims("magi", "release:read", exp), ed},
	}
	toks := make(map[string]string, len(specs))
	for _, s := range specs {
		t, err := token.Issue(s.c, s.k)
		if err != nil {
			return nil, fmt.Errorf("token %s: %w", s.name, err)
		}
		toks[s.name] = t
	}

	var set jwks
	for _, k := range []*token.Key{ml, ed} {
		j, err := k.Public().PublicJWK()
		if err != nil {
			return nil, err
		}
		set.Keys = append(set.Keys, j)
	}
	return &fixture{Issuer: issuer, Note: fixtureNote, JWKS: set, Tokens: toks}, nil
}
