package verify_test

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/catalystcommunity/linkchain/verify"
)

const (
	issuer = "https://linkchain.example.local"
	aud    = "magi"
)

var b64 = base64.RawURLEncoding

// clock is a fake clock.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Unix(1_800_000_000, 0)} }

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// signer is a signing key of the tests, as a linkchain key file has it.
type signer struct {
	alg, kid string
	ml       *mldsa.PrivateKey
	ed       ed25519.PrivateKey
	public   map[string]any // the JWK of a JWK set
}

func thumb(json string) string {
	sum := sha256.Sum256([]byte(json))
	return b64.EncodeToString(sum[:])
}

func newSigner(t *testing.T, alg string) *signer {
	t.Helper()
	switch alg {
	case verify.MLDSA44:
		sk, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		pub := b64.EncodeToString(sk.PublicKey().Bytes())
		kid := thumb(`{"alg":"ML-DSA-44","kty":"AKP","pub":"` + pub + `"}`)
		return &signer{alg: alg, kid: kid, ml: sk,
			public: map[string]any{"kty": "AKP", "alg": alg, "pub": pub, "kid": kid, "use": "sig"}}
	case verify.EdDSA:
		pk, sk, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		x := b64.EncodeToString(pk)
		kid := thumb(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`)
		return &signer{alg: alg, kid: kid, ed: sk,
			public: map[string]any{"kty": "OKP", "crv": "Ed25519", "alg": alg, "x": x, "kid": kid, "use": "sig"}}
	}
	t.Fatalf("alg %q", alg)
	return nil
}

func (s *signer) sign(t *testing.T, input string) []byte {
	t.Helper()
	if s.ml != nil {
		sig, err := s.ml.Sign(nil, []byte(input), nil)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	return ed25519.Sign(s.ed, []byte(input))
}

// claimsAt are the claims of a good token of aud, issued at now for an
// hour.
func claimsAt(now time.Time) map[string]any {
	return map[string]any{"iss": issuer, "sub": "service:x", "aud": aud, "client_id": aud, "scope": "a:read b:write",
		"name": "X", "sid": "ses_1", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "jti": "j"}
}

// raw signs the JSON of header and claims as they are.
func (s *signer) raw(t *testing.T, header, claims string) string {
	t.Helper()
	input := b64.EncodeToString([]byte(header)) + "." + b64.EncodeToString([]byte(claims))
	return input + "." + b64.EncodeToString(s.sign(t, input))
}

// token signs claims with the header of section 4.1.
func (s *signer) token(t *testing.T, claims map[string]any) string {
	t.Helper()
	c, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return s.raw(t, `{"alg":"`+s.alg+`","kid":"`+s.kid+`","typ":"at+jwt"}`, string(c))
}

// jwksServer is a TLS server of a JWK set that the test changes.
type jwksServer struct {
	*httptest.Server
	mu      sync.Mutex
	keys    []map[string]any
	status  int    // 0 means 200
	body    string // when not "", the body instead of the set
	fetches atomic.Int64
}

func newJWKSServer(t *testing.T, keys ...*signer) *jwksServer {
	t.Helper()
	j := &jwksServer{}
	j.set(keys...)
	j.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		j.fetches.Add(1)
		j.mu.Lock()
		defer j.mu.Unlock()
		if j.status != 0 && j.status != 200 {
			http.Error(w, "down", j.status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if j.body != "" {
			w.Write([]byte(j.body))
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"keys": j.keys})
	}))
	t.Cleanup(j.Close)
	return j
}

func (j *jwksServer) set(keys ...*signer) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.keys = []map[string]any{}
	for _, k := range keys {
		j.keys = append(j.keys, k.public)
	}
	j.status, j.body = 0, ""
}

func (j *jwksServer) fail(status int, body string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.status, j.body = status, body
}

func (j *jwksServer) url() string { return j.URL + "/jwks/" + aud + ".json" }

func newVerifier(t *testing.T, j *jwksServer, alg string, c *clock) *verify.Verifier {
	t.Helper()
	v, err := verify.New(issuer, aud, alg, j.url(), verify.WithHTTPClient(j.Client()), verify.WithClock(c.Now))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func wantFetches(t *testing.T, j *jwksServer, n int64, when string) {
	t.Helper()
	if got := j.fetches.Load(); got != n {
		t.Fatalf("%s: %d fetches, want %d", when, got, n)
	}
}

func mustVerify(t *testing.T, v *verify.Verifier, tok, what string) verify.Principal {
	t.Helper()
	p, err := v.Verify(tok)
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	return p
}

func TestPrincipal(t *testing.T) {
	c := newClock()
	k := newSigner(t, verify.MLDSA44)
	v := newVerifier(t, newJWKSServer(t, k), verify.MLDSA44, c)
	p := mustVerify(t, v, k.token(t, claimsAt(c.Now())), "good token")
	want := verify.Principal{Subject: "service:x", Scopes: []string{"a:read", "b:write"}, Expires: c.Now().Add(time.Hour), SID: "ses_1", Name: "X"}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("principal %+v, want %+v", p, want)
	}
	cl := claimsAt(c.Now())
	cl["scope"] = ""
	delete(cl, "sid")
	delete(cl, "name")
	cl["unknown"] = []int{1} // a verifier ignores claims that it does not know
	p = mustVerify(t, v, k.token(t, cl), "no scopes")
	if p.Scopes == nil || len(p.Scopes) != 0 || p.SID != "" || p.Name != "" {
		t.Fatalf("principal %+v, want empty scopes, sid, and name", p)
	}
}

// Rotation of section 4.3 against an httptest server, for each algorithm:
// the new key is published, then active, then the old key is removed.
// Tokens of both keys verify in between.
func TestRotation(t *testing.T) {
	for _, alg := range []string{verify.MLDSA44, verify.EdDSA} {
		t.Run(alg, func(t *testing.T) {
			c := newClock()
			oldKey, newKey := newSigner(t, alg), newSigner(t, alg)
			j := newJWKSServer(t, oldKey)
			v := newVerifier(t, j, alg, c)
			wantFetches(t, j, 1, "start")
			oldTok := oldKey.token(t, claimsAt(c.Now()))
			mustVerify(t, v, oldTok, "old key before the rotation")

			// 1. The new key is published; the old key still signs. The
			// verifier gets the new key at its periodic fetch.
			j.set(oldKey, newKey)
			c.Advance(verify.RefreshInterval)
			mustVerify(t, v, oldTok, "old key, new key published")
			wantFetches(t, j, 2, "periodic fetch after 10 minutes")

			// 3. One hour later the new key is active. Tokens of both keys
			// verify, with no fetch for an unknown kid.
			c.Advance(time.Hour)
			newTok := newKey.token(t, claimsAt(c.Now()))
			oldTok = oldKey.token(t, claimsAt(c.Now().Add(-time.Minute)))
			mustVerify(t, v, newTok, "new key, active")
			mustVerify(t, v, oldTok, "old key, new key active")
			wantFetches(t, j, 3, "one periodic fetch")
			mustVerify(t, v, newTok, "new key again")
			wantFetches(t, j, 3, "no fetch for a known kid")

			// 4. The old key is removed. After the next periodic fetch, a
			// token of the old key fails; the new key still verifies.
			j.set(newKey)
			c.Advance(verify.RefreshInterval)
			mustVerify(t, v, newTok, "new key, old key removed")
			if _, err := v.Verify(oldTok); !errors.Is(err, verify.ErrUnknownKID) {
				t.Fatalf("old key after removal: %v, want an unknown kid", err)
			}
		})
	}
}

// A new key that the verifier does not know yet verifies at once: the
// unknown kid makes the verifier get the keys again.
func TestUnknownKIDFetchesNewKey(t *testing.T) {
	c := newClock()
	oldKey, newKey := newSigner(t, verify.MLDSA44), newSigner(t, verify.MLDSA44)
	j := newJWKSServer(t, oldKey)
	v := newVerifier(t, j, verify.MLDSA44, c)
	j.set(oldKey, newKey)
	mustVerify(t, v, newKey.token(t, claimsAt(c.Now())), "a key published after the last fetch")
	wantFetches(t, j, 2, "one fetch for the unknown kid")
}

// An unknown kid makes at most one fetch in 60 seconds (fake clock).
func TestUnknownKIDRefetchAtMostOnceIn60Seconds(t *testing.T) {
	c := newClock()
	known, unknown := newSigner(t, verify.EdDSA), newSigner(t, verify.EdDSA)
	j := newJWKSServer(t, known)
	v := newVerifier(t, j, verify.EdDSA, c)
	wantFetches(t, j, 1, "start")
	tok := unknown.token(t, claimsAt(c.Now()))
	for i, step := range []struct {
		advance time.Duration
		fetches int64
	}{
		{0, 2},                // the first unknown kid fetches
		{0, 2},                // at once again: no fetch
		{30 * time.Second, 2}, // 30 s later: no fetch
		{29 * time.Second, 2}, // 59 s after the fetch: no fetch
		{time.Second, 3},      // 60 s after the fetch: one fetch
		{time.Second, 3},
		{59 * time.Second, 4},
	} {
		c.Advance(step.advance)
		for range 5 {
			if _, err := v.Verify(tok); !errors.Is(err, verify.ErrUnknownKID) {
				t.Fatalf("step %d: %v, want an unknown kid", i, err)
			}
		}
		wantFetches(t, j, step.fetches, "step "+string(rune('0'+i)))
	}
	// A key published now is found at the next allowed fetch, not before.
	j.set(known, unknown)
	c.Advance(30 * time.Second)
	if _, err := v.Verify(tok); !errors.Is(err, verify.ErrUnknownKID) {
		t.Fatalf("30 s after the last fetch: %v, want an unknown kid", err)
	}
	wantFetches(t, j, 4, "no fetch within 60 s")
	c.Advance(30 * time.Second)
	mustVerify(t, v, tok, "60 s after the last fetch")
	wantFetches(t, j, 5, "one fetch after 60 s")
	mustVerify(t, v, known.token(t, claimsAt(c.Now())), "known key")
	wantFetches(t, j, 5, "no fetch for a known kid")
}

// When a fetch fails, the verifier keeps the last good key set: an error
// status, a body that is not a JWK set, an empty set, and a set with only
// keys of another algorithm.
func TestFailedFetchKeepsLastKeySet(t *testing.T) {
	c := newClock()
	k, other := newSigner(t, verify.MLDSA44), newSigner(t, verify.MLDSA44)
	ed := newSigner(t, verify.EdDSA)
	j := newJWKSServer(t, k)
	v := newVerifier(t, j, verify.MLDSA44, c)
	edOnly, _ := json.Marshal(map[string]any{"keys": []any{ed.public}})
	fetches := int64(1)
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"HTTP 503", 503, "", "gave HTTP 503"},
		{"not JSON", 200, "<html>", "JWK set: invalid character"},
		{"empty set", 200, `{"keys":[]}`, "JWK set: no ML-DSA-44 key"},
		{"only EdDSA keys", 200, string(edOnly), `alg "EdDSA", the audience uses "ML-DSA-44"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j.fail(tc.status, tc.body)
			c.Advance(verify.RefreshInterval)
			mustVerify(t, v, k.token(t, claimsAt(c.Now())), "the key of the last good set")
			fetches++
			wantFetches(t, j, fetches, "the periodic fetch ran")
			if err := v.LastFetchError(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("last fetch error %v, want %q", err, tc.want)
			}
			// An unknown kid fetches again, fails, and keeps the set too.
			c.Advance(verify.UnknownKIDInterval)
			if _, err := v.Verify(other.token(t, claimsAt(c.Now()))); !errors.Is(err, verify.ErrUnknownKID) {
				t.Fatalf("unknown kid: %v", err)
			}
			fetches++
			wantFetches(t, j, fetches, "the fetch for the unknown kid ran")
			mustVerify(t, v, k.token(t, claimsAt(c.Now())), "the key of the last good set after the failed fetch")
		})
	}
	// The server works again with a new set: the verifier takes it.
	j.set(other)
	c.Advance(verify.RefreshInterval)
	mustVerify(t, v, other.token(t, claimsAt(c.Now())), "the key of the new set")
	if err := v.LastFetchError(); err != nil {
		t.Fatalf("last fetch error %v after a good fetch", err)
	}
	if _, err := v.Verify(k.token(t, claimsAt(c.Now()))); !errors.Is(err, verify.ErrUnknownKID) {
		t.Fatalf("the key that left the set: %v", err)
	}
}

// An EdDSA token signed by an earlier key of the audience still verifies
// with the JWKS of that audience. A token of a JWKS of another audience does
// not: a verifier of third that is given the JWKS of fourth refuses the
// tokens of third, and a token of fourth fails on its aud.
func TestEdDSAKeysOfAudience(t *testing.T) {
	c := newClock()
	thirdOld, thirdNew, fourth := newSigner(t, verify.EdDSA), newSigner(t, verify.EdDSA), newSigner(t, verify.EdDSA)
	thirdJWKS, fourthJWKS := newJWKSServer(t, thirdOld, thirdNew), newJWKSServer(t, fourth)
	claimsOf := func(a string) map[string]any {
		cl := claimsAt(c.Now())
		cl["aud"], cl["client_id"] = a, a
		return cl
	}
	v, err := verify.New(issuer, "third", verify.EdDSA, thirdJWKS.url(), verify.WithHTTPClient(thirdJWKS.Client()), verify.WithClock(c.Now))
	if err != nil {
		t.Fatal(err)
	}
	mustVerify(t, v, thirdOld.token(t, claimsOf("third")), "earlier key of third")
	mustVerify(t, v, thirdNew.token(t, claimsOf("third")), "active key of third")
	if _, err := v.Verify(fourth.token(t, claimsOf("third"))); !errors.Is(err, verify.ErrUnknownKID) {
		t.Fatalf("a key of fourth with aud third: %v, want an unknown kid", err)
	}

	wrong, err := verify.New(issuer, "third", verify.EdDSA, fourthJWKS.url(), verify.WithHTTPClient(fourthJWKS.Client()), verify.WithClock(c.Now))
	if err != nil {
		t.Fatal(err)
	}
	for name, tok := range map[string]string{"earlier": thirdOld.token(t, claimsOf("third")), "active": thirdNew.token(t, claimsOf("third"))} {
		if _, err := wrong.Verify(tok); !errors.Is(err, verify.ErrUnknownKID) {
			t.Fatalf("%s key of third with the JWKS of fourth: %v, want an unknown kid", name, err)
		}
	}
	if _, err := wrong.Verify(fourth.token(t, claimsOf("fourth"))); !errors.Is(err, verify.ErrAudience) {
		t.Fatalf("a token of fourth at a verifier of third: %v, want a wrong audience", err)
	}
}

// The token rules 1 to 7 of section 4.4.
func TestRules(t *testing.T) {
	c := newClock()
	k := newSigner(t, verify.MLDSA44)
	ed := newSigner(t, verify.EdDSA)
	v := newVerifier(t, newJWKSServer(t, k), verify.MLDSA44, c)
	good := k.token(t, claimsAt(c.Now()))
	mustVerify(t, v, good, "good token")
	head := func(extra string) string {
		return `{"alg":"ML-DSA-44","kid":"` + k.kid + `","typ":"at+jwt"` + extra + `}`
	}
	claims := func(change func(map[string]any)) string {
		cl := claimsAt(c.Now())
		change(cl)
		b, _ := json.Marshal(cl)
		return string(b)
	}
	goodClaims := claims(func(map[string]any) {})
	parts := strings.Split(good, ".")
	sig, _ := b64.DecodeString(parts[2])
	sig[10] ^= 1
	long := claimsAt(c.Now())
	long["pad"] = strings.Repeat("x", verify.MaxLen)
	for name, tc := range map[string]struct {
		tok  string
		want error
		text string
	}{
		"changed signature byte":            {parts[0] + "." + parts[1] + "." + b64.EncodeToString(sig), verify.ErrSignature, ""},
		"changed claims":                    {parts[0] + "." + b64.EncodeToString([]byte(claims(func(m map[string]any) { m["sub"] = "service:y" }))) + "." + parts[2], verify.ErrSignature, ""},
		"over 8192 bytes":                   {k.token(t, long), verify.ErrTooLong, ""},
		"extra header field":                {k.raw(t, head(`,"cty":"JWT"`), goodClaims), verify.ErrHeader, `unknown field "cty"`},
		"jku":                               {k.raw(t, head(`,"jku":"https://evil"`), goodClaims), verify.ErrHeader, `field "jku" is refused`},
		"crit":                              {k.raw(t, head(`,"crit":["x"]`), goodClaims), verify.ErrHeader, `field "crit" is refused`},
		"typ JWT":                           {k.raw(t, `{"alg":"ML-DSA-44","kid":"`+k.kid+`","typ":"JWT"}`, goodClaims), verify.ErrHeader, `typ "JWT"`},
		"alg none":                          {k.raw(t, `{"alg":"none","kid":"`+k.kid+`","typ":"at+jwt"}`, goodClaims), verify.ErrAlg, `"none" is never accepted`},
		"alg HS256":                         {k.raw(t, `{"alg":"HS256","kid":"`+k.kid+`","typ":"at+jwt"}`, goodClaims), verify.ErrAlg, `"HS256" is never accepted`},
		"EdDSA token at an ML-DSA audience": {ed.token(t, claimsAt(c.Now())), verify.ErrAlg, `"EdDSA", the audience uses "ML-DSA-44"`},
		"alg swap with the kid of the ML-DSA key": {ed.raw(t, `{"alg":"EdDSA","kid":"`+k.kid+`","typ":"at+jwt"}`, goodClaims), verify.ErrAlg, ""},
		"wrong issuer":            {k.token(t, claimsMap(c, func(m map[string]any) { m["iss"] = "https://evil.example" })), verify.ErrIssuer, ""},
		"wrong audience":          {k.token(t, claimsMap(c, func(m map[string]any) { m["aud"] = "nats" })), verify.ErrAudience, `"nats"`},
		"aud array":               {k.token(t, claimsMap(c, func(m map[string]any) { m["aud"] = []string{aud} })), verify.ErrAudience, "aud must be one string"},
		"no exp":                  {k.token(t, claimsMap(c, func(m map[string]any) { delete(m, "exp") })), verify.ErrMalformed, "no exp"},
		"expired past the leeway": {k.token(t, claimsMap(c, func(m map[string]any) { m["exp"] = c.Now().Add(-verify.Leeway).Unix() })), verify.ErrExpired, ""},
		"padded base64":           {parts[0] + "=." + parts[1] + "." + parts[2], verify.ErrMalformed, "header"},
		"two parts":               {parts[0] + "." + parts[1], verify.ErrMalformed, "want 3 parts"},
		"duplicate name":          {k.raw(t, head(""), `{"aud":"magi","aud":"magi","iss":"`+issuer+`","exp":`+jsonInt(c.Now().Add(time.Hour).Unix())+`}`), verify.ErrMalformed, "comes twice"},
	} {
		_, err := v.Verify(tc.tok)
		if !errors.Is(err, tc.want) || !strings.Contains(err.Error(), tc.text) {
			t.Errorf("%s: err = %v, want %v with %q", name, err, tc.want, tc.text)
		}
	}
	// The leeway: a token is good until exp + 60 s.
	mustVerify(t, v, k.token(t, claimsMap(c, func(m map[string]any) { m["exp"] = c.Now().Add(-verify.Leeway + time.Second).Unix() })), "within the leeway")
}

func claimsMap(c *clock, change func(map[string]any)) map[string]any {
	cl := claimsAt(c.Now())
	change(cl)
	return cl
}

func jsonInt(n int64) string { b, _ := json.Marshal(n); return string(b) }

// The keys come over TLS: New accepts an https URL, and an http URL only
// for 127.0.0.1 or localhost. A redirect to plain http is refused.
func TestJWKSURL(t *testing.T) {
	k := newSigner(t, verify.MLDSA44)
	for _, u := range []string{"http://linkchain.example.local/jwks/magi.json", "ftp://linkchain.example.local/jwks/magi.json",
		"//linkchain.example.local/jwks/magi.json", "https://user@linkchain.example.local/jwks/magi.json", "http://10.0.0.1/jwks/magi.json"} {
		_, err := verify.New(issuer, aud, verify.MLDSA44, u)
		if err == nil || !strings.Contains(err.Error(), "JWKS URL") {
			t.Errorf("%s: %v, want a refused URL", u, err)
		}
	}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{k.public}})
	}))
	defer plain.Close()
	port := plain.URL[strings.LastIndex(plain.URL, ":"):]
	for _, u := range []string{plain.URL + "/jwks/magi.json", "http://localhost" + port + "/jwks/magi.json"} {
		if _, err := verify.New(issuer, aud, verify.MLDSA44, u); err != nil {
			t.Errorf("%s: %v, want http allowed for a loopback host", u, err)
		}
	}
	j := newJWKSServer(t, k)
	redirect := httptest.NewTLSServer(http.RedirectHandler("http://linkchain.example.local/jwks/magi.json", http.StatusFound))
	defer redirect.Close()
	_, err := verify.New(issuer, aud, verify.MLDSA44, redirect.URL+"/jwks/magi.json", verify.WithHTTPClient(redirect.Client()))
	if err == nil || !strings.Contains(err.Error(), "is not https") {
		t.Fatalf("redirect to http: %v, want a refused URL", err)
	}
	for name, tc := range map[string]struct {
		iss, aud, alg, want string
	}{
		"alg":      {issuer, aud, "RS256", `algorithm "RS256" is not ML-DSA-44 or EdDSA`},
		"issuer":   {"", aud, verify.MLDSA44, "an issuer and an audience are required"},
		"audience": {issuer, "", verify.MLDSA44, "an issuer and an audience are required"},
	} {
		_, err := verify.New(tc.iss, tc.aud, tc.alg, j.url(), verify.WithHTTPClient(j.Client()))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	// A failed first fetch is an error: there is no key set to keep.
	j.fail(500, "")
	if _, err := verify.New(issuer, aud, verify.MLDSA44, j.url(), verify.WithHTTPClient(j.Client())); err == nil || !strings.Contains(err.Error(), "gave HTTP 500") {
		t.Fatalf("first fetch fails: %v", err)
	}
}

// Many goroutines verify at once while the key set changes: no race, and
// one fetch for an unknown kid.
func TestConcurrentVerify(t *testing.T) {
	c := newClock()
	k, unknown := newSigner(t, verify.EdDSA), newSigner(t, verify.EdDSA)
	j := newJWKSServer(t, k)
	v := newVerifier(t, j, verify.EdDSA, c)
	good, bad := k.token(t, claimsAt(c.Now())), unknown.token(t, claimsAt(c.Now()))
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := v.Verify(good); err != nil {
				t.Error(err)
			}
			v.Verify(bad)
		}()
	}
	wg.Wait()
	wantFetches(t, j, 2, "start and one fetch for the unknown kid")
}
