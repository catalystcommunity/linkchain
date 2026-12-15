package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	api "github.com/catalystcommunity/linkchain/api"
	"github.com/catalystcommunity/linkchain/internal/server"
	"github.com/catalystcommunity/linkchain/internal/token"
)

// The key routes of section 4.3, and the EdDSA keys of an audience.

// jwksSetup is exchangeSetup with a second ML-DSA-44 key, two EdDSA keys of
// the audience third (old, and active: the one of LINKCHAIN_SIGNING_KIDS),
// one EdDSA key of fourth (active), and the EdDSA audiences third, fourth,
// and nokey (no key), each with the role app.user.
func jwksSetup(t *testing.T) (e env, ml2, thirdOld, thirdNew, fourth *token.Key) {
	t.Helper()
	ml2, err := token.GenerateKey(token.MLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	thirdOld, thirdNew, fourth = newEdKey(t, "third"), newEdKey(t, "third"), newEdKey(t, "fourth")
	e = exchangeSetupWith(t, options{keys: []*token.Key{ml2, thirdOld, thirdNew, fourth},
		kids: map[string]string{"third": thirdNew.KID(), "fourth": fourth.KID()}})
	ctx := context.Background()
	for _, name := range []string{"third", "fourth", "nokey"} {
		if _, err := e.cred(root).PutAudience(ctx, api.PutAudienceRequest{Name: name, Alg: ptr(token.EdDSA)}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.db.SetRoleScopes(ctx, name, "app.user", []string{"t:read"}, "test", 1); err != nil {
			t.Fatal(err)
		}
	}
	return e, ml2, thirdOld, thirdNew, fourth
}

// get sends GET path to the test server.
func (e env) get(path string) (*http.Response, []byte) {
	e.t.Helper()
	resp, err := e.hs.Client().Get(e.hs.URL + path)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	return resp, b
}

// jwks gets the JWK set at path, checks the response, and gives its keys
// by kid. Each key must have alg (the algorithm alg), use "sig", and no
// private member, and it must parse as a public key.
func (e env) jwks(path, alg string) map[string]*token.Key {
	e.t.Helper()
	resp, body := e.get(path)
	if resp.StatusCode != 200 {
		e.t.Fatalf("GET %s: %d %s", path, resp.StatusCode, body)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "max-age=300" {
		e.t.Fatalf("GET %s: Cache-Control %q, want max-age=300", path, cc)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		e.t.Fatalf("GET %s: Content-Type %q", path, ct)
	}
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil || set.Keys == nil {
		e.t.Fatalf("GET %s: %s, %v", path, body, err)
	}
	out := map[string]*token.Key{}
	for _, m := range set.Keys {
		if m["alg"] != alg || m["use"] != "sig" {
			e.t.Fatalf("GET %s: key %v, want alg %s and use sig", path, m, alg)
		}
		for _, private := range []string{"priv", "d", "linkchain_aud"} {
			if _, ok := m[private]; ok {
				e.t.Fatalf("GET %s: key %v has the member %s", path, m, private)
			}
		}
		b, _ := json.Marshal(m)
		k, err := token.ParseJWK(b)
		if err != nil {
			e.t.Fatalf("GET %s: key %s: %v", path, b, err)
		}
		if _, err := token.Issue(token.Claims{Iss: public, Sub: "service:x", Aud: "x", ClientID: "x", Exp: 1}, k); err == nil {
			e.t.Fatalf("GET %s: key %s can sign", path, k.KID())
		}
		out[k.KID()] = k
	}
	return out
}

func kidsOf(keys map[string]*token.Key) []string {
	var out []string
	for kid := range keys {
		out = append(out, kid)
	}
	slices.Sort(out)
	return out
}

func sorted(kids ...string) []string {
	slices.Sort(kids)
	return kids
}

// GET /jwks/<audience>.json gives the keys of the algorithm of the audience
// only: all ML-DSA-44 keys for an ML-DSA audience, and only the EdDSA keys
// of that audience for an EdDSA audience. /.well-known/jwks.json gives the
// ML-DSA-44 keys only. An unknown audience is 404.
func TestJWKS(t *testing.T) {
	e, ml2, thirdOld, thirdNew, fourth := jwksSetup(t)
	mlKids := sorted(e.keys.Signing.KID(), ml2.KID())
	for _, path := range []string{"/jwks/" + client + ".json", "/jwks/" + server.Audience + ".json", "/.well-known/jwks.json"} {
		if got := kidsOf(e.jwks(path, token.MLDSA44)); !slices.Equal(got, mlKids) {
			t.Errorf("%s: kids %v, want the ML-DSA-44 keys %v", path, got, mlKids)
		}
	}
	if got, want := kidsOf(e.jwks("/jwks/third.json", token.EdDSA)), sorted(thirdOld.KID(), thirdNew.KID()); !slices.Equal(got, want) {
		t.Errorf("third: kids %v, want its two keys %v", got, want)
	}
	if got := kidsOf(e.jwks("/jwks/fourth.json", token.EdDSA)); !slices.Equal(got, []string{fourth.KID()}) {
		t.Errorf("fourth: kids %v, want its key %s", got, fourth.KID())
	}
	if got := e.jwks("/jwks/nokey.json", token.EdDSA); len(got) != 0 {
		t.Errorf("nokey: kids %v, want none", kidsOf(got))
	}
	for path, want := range map[string]int{
		"/jwks/nope.json":            404,
		"/jwks/" + client:            404,
		"/jwks/.json":                404,
		"/jwks/" + client + ".json/": 404,
	} {
		if resp, body := e.get(path); resp.StatusCode != want {
			t.Errorf("GET %s: %d %s, want %d", path, resp.StatusCode, body, want)
		}
	}
	if _, body := e.get("/jwks/nope.json"); !json.Valid(body) || !strings.Contains(string(body), `unknown_audience: \"nope\" is not an audience`) {
		t.Errorf("unknown audience: %s", body)
	}
	resp, err := e.hs.Client().Post(e.hs.URL+"/jwks/"+client+".json", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d, want 405", resp.StatusCode)
	}
}

// After an EdDSA rotation, a token that the earlier key of the audience
// signed still verifies, at the server and with the JWKS of the audience.
// A token signed by a key of another EdDSA audience does not, and the
// JWKS of another audience does not verify a token of this one.
func TestEdDSAEarlierKeyOfAudience(t *testing.T) {
	e, _, thirdOld, thirdNew, fourth := jwksSetup(t)
	ctx := context.Background()
	now := time.UnixMilli(e.nowMs())
	issue := func(k *token.Key, aud string) string {
		t.Helper()
		tok, err := token.Issue(token.Claims{Iss: public, Sub: "runner:r1", Aud: aud, ClientID: aud, Scope: "t:read",
			Iat: now.Unix(), Exp: now.Add(time.Hour).Unix()}, k)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	// The active key signs new tokens of third.
	e.grant("runner:r1", "app.user")
	r := e.mustExchange(e.mustMint("runner:r1", time.Hour).Credential, "third")
	if _, err := e.verifyAs(r.Token, "third", token.EdDSA, thirdNew.Public()); err != nil {
		t.Fatalf("exchange token with the active key: %v", err)
	}

	old := issue(thirdOld, "third")
	if who, err := e.client(old).WhoAmI(ctx, api.WhoAmIRequest{}); err != nil || who.Audience != "third" || who.Subject != "runner:r1" {
		t.Fatalf("who-am-i with a token of the earlier key: %+v, %v", who, err)
	}
	third := e.jwks("/jwks/third.json", token.EdDSA)
	for name, tok := range map[string]string{"earlier key": old, "active key": r.Token} {
		if _, err := e.verifyAs(tok, "third", token.EdDSA, third[thirdOld.KID()], third[thirdNew.KID()]); err != nil {
			t.Fatalf("%s with the JWKS of third: %v", name, err)
		}
	}

	// A key of fourth does not sign for third, at the server or with the
	// JWKS of third.
	foreign := issue(fourth, "third")
	_, err := e.client(foreign).WhoAmI(ctx, api.WhoAmIRequest{})
	wantErr(t, "who-am-i with a key of another audience", err, 401, "credential_invalid: token: unknown kid")
	if _, err := e.verifyAs(foreign, "third", token.EdDSA, third[thirdOld.KID()], third[thirdNew.KID()]); !errors.Is(err, token.ErrUnknownKID) {
		t.Fatalf("a key of fourth with the JWKS of third: %v", err)
	}
	// The JWKS of fourth does not verify a token of third.
	var fourthKeys []*token.Key
	for _, k := range e.jwks("/jwks/fourth.json", token.EdDSA) {
		fourthKeys = append(fourthKeys, k)
	}
	if _, err := e.verifyAs(old, "third", token.EdDSA, fourthKeys...); !errors.Is(err, token.ErrUnknownKID) {
		t.Fatalf("a token of third with the JWKS of fourth: %v", err)
	}
}
