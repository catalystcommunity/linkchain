package verify_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/catalystcommunity/linkchain/verify"
)

// interopFixture is testdata/interop/tokens.json of the repository: tokens
// that internal/token signs (cmd/fixture, tools/gen-fixture.sh), for
// verifiers in other languages.
const interopFixture = "../testdata/interop/tokens.json"

// TestInteropFixture checks the committed fixture with this module, so that
// the file stays correct: the tokens that a verifier must accept verify,
// and the others are refused.
func TestInteropFixture(t *testing.T) {
	b, err := os.ReadFile(interopFixture)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Issuer string            `json:"issuer"`
		JWKS   json.RawMessage   `json:"jwks"`
		Tokens map[string]string `json:"tokens"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatalf("%s: %v", interopFixture, err)
	}
	if f.Issuer != issuer {
		t.Errorf("issuer = %q, want %q", f.Issuer, issuer)
	}
	var names []string
	for n := range f.Tokens {
		names = append(names, n)
	}
	sort.Strings(names)
	wantNames := []string{"eddsa_release", "eddsa_wrong_audience", "expired", "no_scope", "other_key", "valid", "wrong_audience", "wrong_issuer"}
	if !reflect.DeepEqual(names, wantNames) {
		t.Fatalf("tokens = %v, want %v", names, wantNames)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(f.JWKS)
	}))
	defer srv.Close()

	// After the exp of expired (1797303600) and before the exp of the
	// valid tokens (4102444800).
	now := func() time.Time { return time.Unix(1797400000, 0) }
	newV := func(audience, alg string) *verify.Verifier {
		t.Helper()
		v, err := verify.New(f.Issuer, audience, alg, srv.URL+"/jwks/"+audience+".json",
			verify.WithHTTPClient(srv.Client()), verify.WithClock(now))
		if err != nil {
			t.Fatalf("New(%s, %s): %v", audience, alg, err)
		}
		return v
	}
	magi := newV("magi", verify.MLDSA44)
	release := newV("release", verify.EdDSA)

	const sub = "user:019d0000-0000-7000-8000-000000000001@example.local"
	good := []struct {
		name string
		v    *verify.Verifier
		want verify.Principal
	}{
		{"valid", magi, verify.Principal{Subject: sub, Scopes: []string{"release:read", "release:operate"},
			Expires: time.Unix(4102444800, 0), SID: "ses_fixture", Name: "Alex"}},
		{"no_scope", magi, verify.Principal{Subject: sub, Scopes: []string{},
			Expires: time.Unix(4102444800, 0), SID: "ses_fixture", Name: "Alex"}},
		{"eddsa_release", release, verify.Principal{Subject: sub, Scopes: []string{"release:read"},
			Expires: time.Unix(4102444800, 0), SID: "ses_fixture", Name: "Alex"}},
	}
	for _, g := range good {
		p, err := g.v.Verify(f.Tokens[g.name])
		if err != nil {
			t.Errorf("%s: %v", g.name, err)
			continue
		}
		if !reflect.DeepEqual(p, g.want) {
			t.Errorf("%s: principal = %+v, want %+v", g.name, p, g.want)
		}
	}

	bad := []struct {
		name string
		v    *verify.Verifier
		want error
	}{
		{"expired", magi, verify.ErrExpired},
		{"wrong_audience", magi, verify.ErrAudience},
		{"wrong_issuer", magi, verify.ErrIssuer},
		{"other_key", magi, verify.ErrUnknownKID},
		{"eddsa_wrong_audience", release, verify.ErrAudience},
		// The audience magi uses ML-DSA-44 only.
		{"eddsa_wrong_audience", magi, verify.ErrAlg},
	}
	for _, c := range bad {
		if p, err := c.v.Verify(f.Tokens[c.name]); !errors.Is(err, c.want) {
			t.Errorf("%s: Verify = %+v, %v; want error %v", c.name, p, err, c.want)
		}
	}
}
