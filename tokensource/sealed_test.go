package tokensource_test

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	api "github.com/catalystcommunity/linkchain/api"
	"github.com/catalystcommunity/linkchain/internal/fakelk"
	lk "github.com/catalystcommunity/linkchain/internal/linkkeys"
	"github.com/catalystcommunity/linkchain/internal/rpc"
	"github.com/catalystcommunity/linkchain/internal/server"
	"github.com/catalystcommunity/linkchain/internal/store"
	"github.com/catalystcommunity/linkchain/internal/testenv"
	"github.com/catalystcommunity/linkchain/internal/token"
	"github.com/catalystcommunity/linkchain/tokensource"
)

const aliceID = "0190d2c1-0000-7000-8000-00000000a11c"

// signInServer is a real linkchain server (internal/server over TLS, with a
// database) with a fake LinkKeys domain example.local. Its audience app
// allows example.local, and alice has the role app.user, which gives
// x:read in app.
type signInServer struct {
	t   *testing.T
	hs  *httptest.Server
	d   *fakelk.Domain
	rec *bodyRecorder
	api *api.TokenClient
}

func startSignInServer(t *testing.T) signInServer {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, testenv.Database(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	if _, err := db.PutAudience(ctx, store.Audience{Name: "app", Alg: token.MLDSA44, MaxTTLMs: time.Hour.Milliseconds(),
		AllowedDomains: []string{"example.local"}, CreatedMs: 1, CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetRoleScopes(ctx, "app", "app.user", []string{"x:read"}, "test", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetSubjectRoles(ctx, "user:"+aliceID+"@example.local", []string{"app.user"}, "test", 1); err != nil {
		t.Fatal(err)
	}
	keys := testenv.NewKeys(t)
	d := fakelk.New(t, "example.local")
	rt := d.Runtime()
	svc, err := server.New(server.Config{DB: db, PublicURL: public,
		LinkKeys: &lk.Client{RP: lk.NewRpClient(rt.Transport()), RPDomain: rt.RPDomain, DNS: d},
		Keys:     []*token.Key{keys.Signing}, SigningKIDs: map[string]string{token.MLDSA44: keys.Signing.KID()},
		SessionIdle: day, SessionMax: 30 * day, PollInterval: 20 * time.Millisecond,
		Log: slog.New(slog.NewJSONHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewTLSServer(svc.Handler())
	t.Cleanup(hs.Close)
	rec := &bodyRecorder{base: hs.Client().Transport}
	c := rpc.NewClient(hs.URL, nil)
	c.HTTP = &http.Client{Transport: rec}
	return signInServer{t: t, hs: hs, d: d, rec: rec, api: api.NewTokenClient(c)}
}

// bodyRecorder keeps the response body of each call of the generated client.
type bodyRecorder struct {
	base   http.RoundTripper
	mu     sync.Mutex
	bodies [][]byte
}

func (r *bodyRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := r.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.bodies = append(r.bodies, b)
	r.mu.Unlock()
	resp.Body = io.NopCloser(bytes.NewReader(b))
	return resp, nil
}

func (r *bodyRecorder) last() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.bodies[len(r.bodies)-1]
}

var codeRE = regexp.MustCompile(`lcd_[A-Za-z0-9_-]{43}`)

// signIn runs begin-login for alice with credentialKey (none when empty),
// the browser sign-in as the poll-login tests of internal/server do it, and
// poll-login with the code of the page.
func (s signInServer) signIn(credentialKey string) api.PollLoginResponse {
	s.t.Helper()
	ctx := context.Background()
	hint := "alice@example.local"
	req := api.BeginLoginRequest{Client: "app", IdentityHint: &hint}
	if credentialKey != "" {
		req.CredentialKey = &credentialKey
	}
	r, err := s.api.BeginLogin(ctx, req)
	if err != nil {
		s.t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Transport: s.hs.Client().Transport, Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	local := func(u string) string { return strings.Replace(u, public, s.hs.URL, 1) }
	start := strings.TrimPrefix(r.Url, public+"/login/start?t=")
	post, _ := http.NewRequest("POST", local(public+"/login/start"), strings.NewReader(url.Values{"t": {start}}.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Origin", public)
	resp, err := browser.Do(post)
	if err != nil {
		s.t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		s.t.Fatalf("start post: %d", resp.StatusCode)
	}
	cb, err := s.d.Authorize(resp.Header.Get("Location"), aliceID, "Alice")
	if err != nil {
		s.t.Fatal(err)
	}
	// The IDP posts the callback form.
	resp, err = browser.PostForm(local(cb.URL), cb.Form)
	if err != nil {
		s.t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	code := codeRE.FindString(string(page))
	if resp.StatusCode != 200 || code == "" {
		s.t.Fatalf("callback %d: %s", resp.StatusCode, page)
	}
	w := uint64(0)
	p, err := s.api.PollLogin(ctx, api.PollLoginRequest{LoginId: r.LoginId, WaitMs: &w, Code: &code})
	if err != nil || p.Status != "complete" {
		s.t.Fatalf("poll = %+v, %v", p, err)
	}
	return p
}

// exchange exchanges credential for a token of the audience app.
func (s signInServer) exchange(credential string) (api.ExchangeResponse, error) {
	return s.api.Exchange(context.Background(), api.ExchangeRequest{SubjectToken: credential,
		SubjectTokenType: tokensource.CredentialType, Audience: "app"})
}

func newKey(t *testing.T) (*mlkem.DecapsulationKey768, string) {
	t.Helper()
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	return dk, base64.RawURLEncoding.EncodeToString(dk.EncapsulationKey().Bytes())
}

// A sign-in with a credential_key, through the HTTP transport and the
// generated client: poll-login gives only sealed_credential, and no plain
// credential is in its reply. OpenSealedCredential opens it with the
// decapsulation key, and the credential works for exchange. Another key or
// changed data does not open it. A sign-in without a key gives the plain
// credential.
func TestSealedCredentialSignIn(t *testing.T) {
	s := startSignInServer(t)
	alice := "user:" + aliceID + "@example.local"
	dk, key := newKey(t)
	p := s.signIn(key)
	reply := s.rec.last()
	if p.Credential != nil || p.SealedCredential == nil || p.Subject == nil || *p.Subject != alice || p.ExpiresMs == nil {
		t.Fatalf("poll = %+v", p)
	}
	credential, err := tokensource.OpenSealedCredential(dk, *p.SealedCredential)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	// The reply has no part of the credential in plain text.
	for i, part := range strings.Split(credential, ".") {
		if len(part) < 8 || bytes.Contains(reply, []byte(part)) {
			t.Fatalf("part %d of the credential is in the poll-login reply (or is too short to check)", i)
		}
	}
	r, err := s.exchange(credential)
	if err != nil || r.Subject != alice || r.Audience != "app" || len(r.Scope) != 1 || r.Scope[0] != "x:read" {
		t.Fatalf("exchange of the opened credential = %+v, %v", r, err)
	}
	// expires_ms is the exp of the credential, as for a plain credential.
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(credential, ".")[1])
	var claims struct {
		Exp uint64 `json:"exp"`
	}
	if err != nil || json.Unmarshal(payload, &claims) != nil || claims.Exp*1000 != *p.ExpiresMs {
		t.Fatalf("expires_ms %d, credential exp %d, %v", *p.ExpiresMs, claims.Exp, err)
	}

	t.Run("another key", func(t *testing.T) {
		other, _ := newKey(t)
		if c, err := tokensource.OpenSealedCredential(other, *p.SealedCredential); !errors.Is(err, tokensource.ErrSealedCredential) || c != "" {
			t.Fatalf("open with another key = %q, %v; want ErrSealedCredential", c, err)
		}
	})
	t.Run("changed data", func(t *testing.T) {
		raw, err := base64.RawURLEncoding.DecodeString(*p.SealedCredential)
		if err != nil {
			t.Fatal(err)
		}
		// A byte of the ML-KEM ciphertext, of the nonce, and of the sealed
		// credential.
		for _, i := range []int{0, mlkem.CiphertextSize768, len(raw) - 1} {
			changed := bytes.Clone(raw)
			changed[i] ^= 1
			c, err := tokensource.OpenSealedCredential(dk, base64.RawURLEncoding.EncodeToString(changed))
			if !errors.Is(err, tokensource.ErrSealedCredential) || c != "" {
				t.Fatalf("open with byte %d changed = %q, %v; want ErrSealedCredential", i, c, err)
			}
		}
		for name, tc := range map[string]struct{ sealed, text string }{
			"short":   {base64.RawURLEncoding.EncodeToString(raw[:mlkem.CiphertextSize768+12+15]), "the sealed credential is too short"},
			"padded":  {*p.SealedCredential + "=", "the sealed credential is not base64url without padding"},
			"no data": {"", "the sealed credential is too short"},
		} {
			if _, err := tokensource.OpenSealedCredential(dk, tc.sealed); err == nil || !strings.Contains(err.Error(), tc.text) {
				t.Errorf("%s: err = %v, want %q", name, err, tc.text)
			}
		}
		if _, err := tokensource.OpenSealedCredential(nil, *p.SealedCredential); err == nil || !strings.Contains(err.Error(), "no decapsulation key") {
			t.Errorf("no key: err = %v", err)
		}
	})
	t.Run("no credential_key", func(t *testing.T) {
		p := s.signIn("")
		if p.Credential == nil || p.SealedCredential != nil {
			t.Fatalf("poll without a key = %+v", p)
		}
		if r, err := s.exchange(*p.Credential); err != nil || r.Subject != alice {
			t.Fatalf("exchange of the plain credential = %+v, %v", r, err)
		}
	})
	t.Run("bad credential_key", func(t *testing.T) {
		// Good base64url, but 1183 bytes: not an encapsulation key.
		hint, bad := "alice@example.local", base64.RawURLEncoding.EncodeToString(dk.EncapsulationKey().Bytes()[:mlkem.EncapsulationKeySize768-1])
		_, err := s.api.BeginLogin(context.Background(), api.BeginLoginRequest{Client: "app", IdentityHint: &hint, CredentialKey: &bad})
		var re *rpc.Error
		if !errors.As(err, &re) || re.Code != 400 || !strings.Contains(re.Message, "credential_key: not an ML-KEM-768 encapsulation key") {
			t.Fatalf("begin-login with a bad key: %v", err)
		}
	})
}
