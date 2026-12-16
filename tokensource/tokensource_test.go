package tokensource_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	api "github.com/catalystcommunity/linkchain/api"
	lk "github.com/catalystcommunity/linkchain/internal/linkkeys"
	"github.com/catalystcommunity/linkchain/internal/server"
	"github.com/catalystcommunity/linkchain/internal/store"
	"github.com/catalystcommunity/linkchain/internal/testenv"
	"github.com/catalystcommunity/linkchain/internal/token"
	"github.com/catalystcommunity/linkchain/tokensource"
	"github.com/catalystcommunity/linkchain/verify"
)

const (
	public     = "https://linkchain.example.local"
	machine    = "runner:r1"
	day        = 24 * time.Hour
	magiIssuer = "magi"
	magiKID    = "magi-2026"
)

// clock is a fake clock that the server and the Source share.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

// linkchain is a real linkchain server (internal/server over TLS, with a
// database) for the machine runner:r1 that import-magi made, whose role
// app.user gives x:read in the audience app and release:read in the
// audience magi (max_ttl 1 hour). Its legacy renewal takes the magi1.
// tokens of magiKey until 31 days after the start.
type linkchain struct {
	hs      *httptest.Server
	keys    testenv.Keys
	magiKey ed25519.PrivateKey
	logs    *strings.Builder
	mu      *sync.Mutex
}

func startLinkchain(t *testing.T, c *clock) linkchain {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, testenv.Database(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	for aud, scope := range map[string]string{"app": "x:read", "magi": "release:read"} {
		if _, err := db.PutAudience(ctx, store.Audience{Name: aud, Alg: token.MLDSA44, MaxTTLMs: time.Hour.Milliseconds(),
			AllowedDomains: []string{"example.local"}, CreatedMs: 1, CreatedBy: "test"}); err != nil {
			t.Fatal(err)
		}
		if _, err := db.SetRoleScopes(ctx, aud, "app.user", []string{scope}, "test", 1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.PutSubject(ctx, store.Subject{Subject: machine, Class: store.ClassMachine, Renews: true, CreatedMs: 1, CreatedBy: store.ImportedFromMagi}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetSubjectRoles(ctx, machine, []string{"app.user"}, "test", 1); err != nil {
		t.Fatal(err)
	}
	keys := testenv.NewKeys(t)
	magiPub, magiKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	l := linkchain{keys: keys, magiKey: magiKey, logs: &strings.Builder{}, mu: &sync.Mutex{}}
	svc, err := server.New(server.Config{DB: db, LinkKeys: &lk.Client{RPDomain: "example.local"}, PublicURL: public,
		Keys: []*token.Key{keys.Signing}, SigningKIDs: map[string]string{token.MLDSA44: keys.Signing.KID()},
		SessionIdle: day, SessionMax: 30 * day, Now: c.Now, Log: slog.New(slog.NewJSONHandler(lockedWriter{l.mu, l.logs}, nil)),
		LegacyKeys: []server.LegacyKey{{Issuer: magiIssuer, KID: magiKID, PublicKey: magiPub}}, LegacyUntil: c.Now().Add(31 * day)})
	if err != nil {
		t.Fatal(err)
	}
	l.hs = httptest.NewTLSServer(svc.Handler())
	t.Cleanup(l.hs.Close)
	return l
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (w lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.w.Write(p)
}

func (l linkchain) log() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.logs.String()
}

// credential gives a machine credential of 30 days issued at iat, as mint
// gives it.
func (l linkchain) credential(t *testing.T, iat time.Time) string {
	t.Helper()
	tok, err := token.Issue(token.Claims{Iss: public, Sub: machine, Aud: tokensource.Audience, ClientID: tokensource.Audience,
		Iat: iat.Unix(), Exp: iat.Add(30 * day).Unix()}, l.keys.Signing)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// magi1 gives the magi1. token of Magi for sub, issued at iat and good for
// a day, signed with signer: "magi1.<payload>.<signature>", the signature
// Ed25519 over the ASCII bytes "magi1.<payload>".
func magi1(t *testing.T, signer ed25519.PrivateKey, sub string, iat time.Time) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"sub": sub, "kind": "machine", "scopes": []string{"release:read"}, "iss": magiIssuer,
		"kid": magiKID, "iat": iat.Unix(), "exp": iat.Add(day).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	payload := base64.RawURLEncoding.EncodeToString(b)
	return "magi1." + payload + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(signer, []byte("magi1."+payload)))
}

// recorder is an http.RoundTripper that keeps the request of each exchange
// before it sends it with next.
type recorder struct {
	t    *testing.T
	next http.RoundTripper
	mu   sync.Mutex
	reqs []api.ExchangeRequest
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	x, err := api.DecodeExchangeRequest(body)
	if err != nil {
		r.t.Errorf("request %s: not an exchange request: %v", req.URL.Path, err)
	}
	r.mu.Lock()
	r.reqs = append(r.reqs, x)
	r.mu.Unlock()
	req.Body = io.NopCloser(bytes.NewReader(body))
	return r.next.RoundTrip(req)
}

func (r *recorder) requests() []api.ExchangeRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]api.ExchangeRequest(nil), r.reqs...)
}

// recordingClient gives a copy of c whose requests r keeps.
func recordingClient(t *testing.T, c *http.Client) (*http.Client, *recorder) {
	r := &recorder{t: t, next: c.Transport}
	return &http.Client{Transport: r, Timeout: c.Timeout}, r
}

// writeCredential writes the credential file of mode 600 in a new
// directory.
func writeCredential(t *testing.T, cred string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "credential")
	if err := os.WriteFile(path, []byte(cred+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// Against a real linkchain server: the Source renews the credential at 2/3
// of its life (20 of 30 days) and writes it to the file atomically with mode
// 600, and it gets a new audience token at 2/3 of the life of the old one
// (40 of 60 minutes), before the old one expires. The verify module accepts
// each audience token with the JWKS of the audience.
func TestRenewAndRefreshAgainstLinkchain(t *testing.T) {
	t0 := time.Now().Truncate(time.Second)
	c := &clock{t: t0}
	l := startLinkchain(t, c)
	ctx := context.Background()
	cred := l.credential(t, t0)
	path := writeCredential(t, cred)
	src, err := tokensource.New(l.hs.URL, path, tokensource.WithHTTPClient(l.hs.Client()), tokensource.WithClock(c.Now))
	if err != nil {
		t.Fatal(err)
	}
	v, err := verify.New(public, "app", verify.MLDSA44, l.hs.URL+"/jwks/app.json", verify.WithHTTPClient(l.hs.Client()), verify.WithClock(c.Now))
	if err != nil {
		t.Fatal(err)
	}
	check := func(tok string) verify.Principal {
		t.Helper()
		p, err := v.Verify(tok)
		if err != nil {
			t.Fatalf("the audience token does not verify: %v", err)
		}
		if p.Subject != machine || !reflect.DeepEqual(p.Scopes, []string{"x:read"}) {
			t.Fatalf("principal %+v", p)
		}
		return p
	}
	exchanges := func() int { return strings.Count(l.log(), `"msg":"token issued"`) }

	tok1, err := src.Token(ctx, "app")
	if err != nil {
		t.Fatal(err)
	}
	p1 := check(tok1)
	if !p1.Expires.Equal(t0.Add(time.Hour)) {
		t.Fatalf("exp %s, want now + 1 hour", p1.Expires)
	}
	// The kept token, with no exchange, until 2/3 of its life.
	c.Set(t0.Add(40*time.Minute - time.Second))
	if tok, err := src.Token(ctx, "app"); err != nil || tok != tok1 {
		t.Fatalf("before 2/3 of the life: a new token (%v)", err)
	}
	if n := exchanges(); n != 1 {
		t.Fatalf("%d tokens issued, want 1", n)
	}
	// At 2/3 of its life, 20 minutes before it expires, a new token.
	c.Set(t0.Add(40 * time.Minute))
	tok2, err := src.Token(ctx, "app")
	if err != nil {
		t.Fatal(err)
	}
	if tok2 == tok1 {
		t.Fatal("at 2/3 of the life: the same token")
	}
	if p2 := check(tok2); !p2.Expires.Equal(t0.Add(100 * time.Minute)) {
		t.Fatalf("new token exp %s, want %s", p2.Expires, t0.Add(100*time.Minute))
	}
	if _, err := v.Verify(tok1); err != nil {
		t.Fatalf("the old token was refreshed after it expired: %v", err)
	}
	if got := readFile(t, path); got != cred {
		t.Fatal("the credential file changed before 2/3 of its life")
	}

	// The credential renews at 2/3 of its life: not before.
	c.Set(t0.Add(20*day - time.Second))
	if got, err := src.Credential(ctx); err != nil || got != cred {
		t.Fatalf("before 2/3 of the credential life: renewed (%v)", err)
	}
	if strings.Contains(l.log(), `"msg":"credential renewed"`) {
		t.Fatal("a renewal before 2/3 of the life")
	}
	renewAt := t0.Add(20 * day)
	c.Set(renewAt)
	tok3, err := src.Token(ctx, "app")
	if err != nil {
		t.Fatal(err)
	}
	check(tok3)
	if !strings.Contains(l.log(), `"msg":"credential renewed","sub":"runner:r1","class":"machine"`) {
		t.Fatalf("no renewal at 2/3 of the life: %s", l.log())
	}
	renewed := readFile(t, path)
	if renewed == cred {
		t.Fatal("the credential file did not change at 2/3 of its life")
	}
	if got, err := src.Credential(ctx); err != nil || got != renewed {
		t.Fatalf("Credential gives another credential than the file (%v)", err)
	}
	cl, err := token.Verify(renewed, token.Config{Alg: token.MLDSA44, Issuer: public, Audience: tokensource.Audience,
		Keys: []*token.Key{l.keys.Signing.Public()}, Now: c.Now})
	if err != nil {
		t.Fatalf("the renewed credential: %v", err)
	}
	if cl.Sub != machine || cl.Iat != renewAt.Unix() || cl.Exp != renewAt.Add(30*day).Unix() {
		t.Fatalf("renewed credential %+v, want a new 30-day life", cl)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("credential file mode %o, want 600", st.Mode().Perm())
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("files in the credential directory: %v, want only the credential", entries)
	}
	// A new Source reads the renewed file, and it does not renew again.
	src2, err := tokensource.New(l.hs.URL, path, tokensource.WithHTTPClient(l.hs.Client()), tokensource.WithClock(c.Now))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := src2.Credential(ctx); err != nil || got != renewed {
		t.Fatalf("a new Source: %v", err)
	}
	// The audience linkchain gives the credential.
	if got, err := src.Token(ctx, tokensource.Audience); err != nil || got != renewed {
		t.Fatalf("Token(linkchain): %v", err)
	}
}

// fakeLinkchain answers each call with an error status and counts the
// calls.
func fakeLinkchain(t *testing.T, status int) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var calls atomic.Int64
	hs := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/rpc/TokenService/exchange" || r.Method != http.MethodPost || r.Header.Get("Authorization") != "" {
			t.Errorf("request %s %s with Authorization %q", r.Method, r.URL.Path, r.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		w.Write([]byte(`{"code":` + strconv.Itoa(status) + `,"message":"subject_not_permitted: a service credential does not renew"}`))
	}))
	t.Cleanup(hs.Close)
	return hs, &calls
}

// unsigned gives a token with iat and exp, as a credential file has it.
// The Source does not check its signature.
func unsigned(iat, exp time.Time) string {
	claims := `{"aud":"linkchain","iat":` + strconv.FormatInt(iat.Unix(), 10) + `,"exp":` + strconv.FormatInt(exp.Unix(), 10) + `}`
	return "eyJhbGciOiJNTC1EU0EtNDQifQ." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".c2ln"
}

// A credential whose renewal linkchain refuses (a service credential) stays
// in use until it expires. The renewal is tried again after RefusedRetry,
// not at each call. After exp, the error names the expiry and the refusal.
func TestRefusedRenewalKeepsCredential(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	c := &clock{t: t0}
	hs, calls := fakeLinkchain(t, http.StatusForbidden)
	cred := unsigned(t0, t0.Add(3*time.Hour))
	path := writeCredential(t, cred)
	src, err := tokensource.New(hs.URL, path, tokensource.WithHTTPClient(hs.Client()), tokensource.WithClock(c.Now))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	c.Set(t0.Add(2 * time.Hour)) // 2/3 of the life
	for range 3 {
		if got, err := src.Credential(ctx); err != nil || got != cred {
			t.Fatalf("after a refused renewal: %v", err)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d renewal calls, want 1", n)
	}
	c.Set(t0.Add(2*time.Hour + tokensource.RefusedRetry - time.Second))
	src.Credential(ctx)
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d renewal calls before RefusedRetry, want 1", n)
	}
	c.Set(t0.Add(3 * time.Hour)) // 2 h + RefusedRetry: exp
	_, err = src.Credential(ctx)
	if err == nil || !strings.Contains(err.Error(), "the credential expired, and its renewal failed") ||
		!strings.Contains(err.Error(), "service error 403: subject_not_permitted: a service credential does not renew") {
		t.Fatalf("after exp: %v", err)
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("%d renewal calls, want 2", n)
	}
	if got := readFile(t, path); got != cred {
		t.Fatal("a refused renewal changed the file")
	}
	// An audience token needs a valid credential.
	if _, err := src.Token(ctx, "app"); err == nil || !strings.Contains(err.Error(), "the credential expired at") {
		t.Fatalf("audience token with an expired credential: %v", err)
	}
}

// Against a real linkchain server: a fresh magi1. token in the credential
// file (not at 2/3 of its life) renews at the first Token call by the legacy
// renewal, the file then has the new linkchain credential, and the exchange
// for magi uses the new credential, never the magi1. token. After that, the
// normal rules apply. A magi1. token that linkchain refuses gives the error
// of the legacy renewal and no exchange for magi.
func TestMagi1RenewsAtOnce(t *testing.T) {
	t0 := time.Now().Truncate(time.Second)
	c := &clock{t: t0}
	l := startLinkchain(t, c)
	ctx := context.Background()
	m := magi1(t, l.magiKey, machine, t0)
	path := writeCredential(t, m)
	hc, rec := recordingClient(t, l.hs.Client())
	src, err := tokensource.New(l.hs.URL, path, tokensource.WithHTTPClient(hc), tokensource.WithClock(c.Now))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := src.Token(ctx, "magi")
	if err != nil {
		t.Fatalf("Token(magi) with a magi1. token in the file: %v", err)
	}
	renewed := readFile(t, path)
	if renewed == m || strings.HasPrefix(renewed, "magi1.") {
		t.Fatalf("the credential file still has the magi1. token: %q", renewed)
	}
	cl, err := token.Verify(renewed, token.Config{Alg: token.MLDSA44, Issuer: public, Audience: tokensource.Audience,
		Keys: []*token.Key{l.keys.Signing.Public()}, Now: c.Now})
	if err != nil {
		t.Fatalf("the file after the legacy renewal: %v", err)
	}
	if cl.Sub != machine || cl.Iat != t0.Unix() || cl.Exp != t0.Add(30*day).Unix() {
		t.Fatalf("renewed credential %+v, want a machine credential of 30 days", cl)
	}
	want := []api.ExchangeRequest{
		{SubjectToken: m, SubjectTokenType: tokensource.CredentialType, Audience: tokensource.Audience},
		{SubjectToken: renewed, SubjectTokenType: tokensource.CredentialType, Audience: "magi"},
	}
	if got := rec.requests(); !reflect.DeepEqual(got, want) {
		t.Fatalf("exchanges %+v, want the legacy renewal and then the exchange of the new credential for magi", got)
	}
	if !strings.Contains(l.log(), `"msg":"legacy renewal","sub":"runner:r1"`) {
		t.Fatalf("no legacy renewal: %s", l.log())
	}
	v, err := verify.New(public, "magi", verify.MLDSA44, l.hs.URL+"/jwks/magi.json", verify.WithHTTPClient(l.hs.Client()), verify.WithClock(c.Now))
	if err != nil {
		t.Fatal(err)
	}
	if p, err := v.Verify(tok); err != nil || p.Subject != machine || !reflect.DeepEqual(p.Scopes, []string{"release:read"}) {
		t.Fatalf("the magi token: %+v, %v", p, err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("credential file after the legacy renewal: %v, %v", st, err)
	}
	// The normal rules apply to the new credential: no renewal before 2/3
	// of its life.
	c.Set(t0.Add(20*day - time.Second))
	if got, err := src.Credential(ctx); err != nil || got != renewed {
		t.Fatalf("before 2/3 of the life of the new credential: renewed (%v)", err)
	}
	if n := len(rec.requests()); n != 2 {
		t.Fatalf("%d exchanges, want 2", n)
	}

	// Credential renews a magi1. token first too.
	c.Set(t0)
	m2 := magi1(t, l.magiKey, machine, t0)
	path2 := writeCredential(t, m2)
	src2, err := tokensource.New(l.hs.URL, path2, tokensource.WithHTTPClient(l.hs.Client()), tokensource.WithClock(c.Now))
	if err != nil {
		t.Fatal(err)
	}
	got, err := src2.Credential(ctx)
	if err != nil || got == m2 || got != readFile(t, path2) {
		t.Fatalf("Credential with a magi1. token in the file: %v", err)
	}

	// A magi1. token of a key that linkchain does not have: the legacy
	// renewal is refused, and nothing exchanges it for magi.
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bad := magi1(t, other, machine, t0)
	path3 := writeCredential(t, bad)
	hc3, rec3 := recordingClient(t, l.hs.Client())
	src3, err := tokensource.New(l.hs.URL, path3, tokensource.WithHTTPClient(hc3), tokensource.WithClock(c.Now))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src3.Token(ctx, "magi"); err == nil || !strings.Contains(err.Error(), "the legacy renewal of the magi1. token failed") ||
		!strings.Contains(err.Error(), "credential_invalid: magi1. token: bad signature") {
		t.Fatalf("Token(magi) with a refused magi1. token: %v", err)
	}
	want = []api.ExchangeRequest{{SubjectToken: bad, SubjectTokenType: tokensource.CredentialType, Audience: tokensource.Audience}}
	if got := rec3.requests(); !reflect.DeepEqual(got, want) {
		t.Fatalf("exchanges %+v, want only the legacy renewal", got)
	}
	if got := readFile(t, path3); got != bad {
		t.Fatal("a refused legacy renewal changed the file")
	}
}

// A failed legacy renewal: Token for another audience, Token for linkchain,
// and Credential give the error of the renewal and never the magi1. token,
// and nothing exchanges the magi1. token for another audience. The renewal
// is tried again after RefusedRetry (refused) or FailedRetry (another
// failure), not at each call.
func TestMagi1RenewalFails(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		status int
		wait   time.Duration
	}{
		{http.StatusForbidden, tokensource.RefusedRetry},
		{http.StatusServiceUnavailable, tokensource.FailedRetry},
	} {
		t.Run(strconv.Itoa(tc.status), func(t *testing.T) {
			t0 := time.Unix(1_800_000_000, 0)
			c := &clock{t: t0}
			hs, calls := fakeLinkchain(t, tc.status)
			m := magi1(t, key, machine, t0)
			path := writeCredential(t, m)
			hc, rec := recordingClient(t, hs.Client())
			src, err := tokensource.New(hs.URL, path, tokensource.WithHTTPClient(hc), tokensource.WithClock(c.Now))
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			wantErr := "tokensource: the legacy renewal of the magi1. token failed: tokensource: renewal: service error " +
				strconv.Itoa(tc.status) + ": subject_not_permitted: a service credential does not renew"
			check := func(what string, got string, err error) {
				t.Helper()
				if got != "" || err == nil || err.Error() != wantErr {
					t.Fatalf("%s: %q, %v, want the error %q", what, got, err, wantErr)
				}
			}
			got, err := src.Token(ctx, "magi")
			check("Token(magi)", got, err)
			got, err = src.Token(ctx, tokensource.Audience)
			check("Token(linkchain)", got, err)
			got, err = src.Credential(ctx)
			check("Credential", got, err)
			want := []api.ExchangeRequest{{SubjectToken: m, SubjectTokenType: tokensource.CredentialType, Audience: tokensource.Audience}}
			if got := rec.requests(); !reflect.DeepEqual(got, want) {
				t.Fatalf("exchanges %+v, want one legacy renewal and no exchange for magi", got)
			}
			c.Set(t0.Add(tc.wait - time.Second))
			got, err = src.Token(ctx, "magi")
			check("Token(magi) before the retry wait", got, err)
			if n := calls.Load(); n != 1 {
				t.Fatalf("%d calls before the retry wait, want 1", n)
			}
			c.Set(t0.Add(tc.wait))
			got, err = src.Token(ctx, "magi")
			check("Token(magi) after the retry wait", got, err)
			want = append(want, want[0])
			if got := rec.requests(); !reflect.DeepEqual(got, want) {
				t.Fatalf("exchanges after the retry wait %+v, want two legacy renewals and no exchange for magi", got)
			}
			if got := readFile(t, path); got != m {
				t.Fatal("a failed legacy renewal changed the file")
			}
		})
	}
}

func TestNewRefuses(t *testing.T) {
	t0 := time.Now()
	good := writeCredential(t, unsigned(t0, t0.Add(time.Hour)))
	for name, tc := range map[string]struct{ base, path, want string }{
		"http":           {"http://linkchain.example.local", good, "is not https"},
		"no host":        {"https:///x", good, "is not an absolute URL with a host"},
		"no file":        {"https://linkchain.example.local", filepath.Join(t.TempDir(), "none"), "credential file: open"},
		"not a token":    {"https://linkchain.example.local", writeCredential(t, "magi1.abc"), "not a token (want 3 parts)"},
		"exp before iat": {"https://linkchain.example.local", writeCredential(t, unsigned(t0, t0.Add(-time.Hour))), "no iat and exp with exp after iat"},
	} {
		if _, err := tokensource.New(tc.base, tc.path); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	for _, base := range []string{"http://127.0.0.1:1", "http://localhost:1", "https://linkchain.example.local/"} {
		if _, err := tokensource.New(base, good); err != nil {
			t.Errorf("%s: %v", base, err)
		}
	}
}
