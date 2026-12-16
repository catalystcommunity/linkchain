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
	public  = "https://linkchain.example.local"
	machine = "runner:r1"
	day     = 24 * time.Hour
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
// database) for the machine runner:r1, whose role app.user gives x:read in
// the audience app (max_ttl 1 hour). With legacy keys, the legacy renewal
// is on for 31 days, and runner:r1 is a machine that import-magi made.
type linkchain struct {
	hs   *httptest.Server
	keys testenv.Keys
	logs *strings.Builder
	mu   *sync.Mutex
}

func startLinkchain(t *testing.T, c *clock, legacy ...server.LegacyKey) linkchain {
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
	createdBy := "test"
	if len(legacy) > 0 {
		createdBy = store.ImportedFromMagi
	}
	if _, err := db.PutSubject(ctx, store.Subject{Subject: machine, Class: store.ClassMachine, Renews: true, CreatedMs: 1, CreatedBy: createdBy}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetRoleScopes(ctx, "app", "app.user", []string{"x:read"}, "test", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetSubjectRoles(ctx, machine, []string{"app.user"}, "test", 1); err != nil {
		t.Fatal(err)
	}
	keys := testenv.NewKeys(t)
	l := linkchain{keys: keys, logs: &strings.Builder{}, mu: &sync.Mutex{}}
	svc, err := server.New(server.Config{DB: db, LinkKeys: &lk.Client{RPDomain: "example.local"}, PublicURL: public,
		Keys: []*token.Key{keys.Signing}, SigningKIDs: map[string]string{token.MLDSA44: keys.Signing.KID()},
		SessionIdle: day, SessionMax: 30 * day, Now: c.Now, LegacyKeys: legacy, LegacyUntil: legacyUntil(c, legacy), Log: slog.New(slog.NewJSONHandler(lockedWriter{l.mu, l.logs}, nil))})
	if err != nil {
		t.Fatal(err)
	}
	l.hs = httptest.NewTLSServer(svc.Handler())
	t.Cleanup(l.hs.Close)
	return l
}

// legacyUntil is the end of the legacy renewal: 31 days from now with
// legacy keys, else none.
func legacyUntil(c *clock, legacy []server.LegacyKey) time.Time {
	if len(legacy) == 0 {
		return time.Time{}
	}
	return c.Now().Add(31 * day)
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

// recorder is an http.RoundTripper that keeps the exchange request of each
// call, and then sends it.
type recorder struct {
	next http.RoundTripper
	mu   sync.Mutex
	reqs []api.ExchangeRequest
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	b, err := io.ReadAll(req.Body)
	req.Body.Close()
	if err != nil {
		return nil, err
	}
	er, err := api.DecodeExchangeRequest(b)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.reqs = append(r.reqs, er)
	r.mu.Unlock()
	req.Body = io.NopCloser(bytes.NewReader(b))
	return r.next.RoundTrip(req)
}

func (r *recorder) calls() []api.ExchangeRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]api.ExchangeRequest(nil), r.reqs...)
}

// recording gives a client like c whose exchange requests the recorder
// keeps.
func recording(c *http.Client) (*http.Client, *recorder) {
	r := &recorder{next: c.Transport}
	return &http.Client{Transport: r, Timeout: c.Timeout}, r
}

const magiKID = "magi-2026"

// magi1 gives the magi1. machine token of runner:r1 that Magi issued at
// iat, good for 30 days, signed by priv: "magi1.<payload>.<signature>", the
// Ed25519 signature over the ASCII bytes "magi1.<payload>".
func magi1(t *testing.T, priv ed25519.PrivateKey, iat time.Time) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"sub": machine, "kind": "machine", "scopes": []string{"release:read"}, "iss": "magi",
		"kid": magiKID, "iat": iat.Unix(), "exp": iat.Add(30 * day).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	payload := base64.RawURLEncoding.EncodeToString(b)
	return "magi1." + payload + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte("magi1."+payload)))
}

func newMagiKey(t *testing.T) (ed25519.PrivateKey, server.LegacyKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv, server.LegacyKey{Issuer: "magi", KID: magiKID, PublicKey: pub}
}

// Against a real linkchain server with the legacy renewal: a fresh magi1.
// token in the credential file (an hour old, far before 2/3 of its life)
// renews at the first Token call. The file then has the new linkchain
// credential, the exchange for the audience app uses it, and after that
// the normal rules apply to it.
func TestMagi1RenewsAtOnce(t *testing.T) {
	t0 := time.Now().Truncate(time.Second)
	c := &clock{t: t0}
	priv, key := newMagiKey(t)
	l := startLinkchain(t, c, key)
	ctx := context.Background()
	old := magi1(t, priv, t0.Add(-time.Hour))
	path := writeCredential(t, old)
	client, rec := recording(l.hs.Client())
	src, err := tokensource.New(l.hs.URL, path, tokensource.WithHTTPClient(client), tokensource.WithClock(c.Now))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := src.Token(ctx, "app")
	if err != nil {
		t.Fatalf("first Token with a magi1. token: %v", err)
	}
	renewed := readFile(t, path)
	if renewed == old || strings.HasPrefix(renewed, "magi1.") {
		t.Fatalf("the credential file has %q, want a linkchain credential", renewed)
	}
	calls := rec.calls()
	if len(calls) != 2 {
		t.Fatalf("%d exchanges, want 2 (renewal, then app): %+v", len(calls), calls)
	}
	if calls[0].SubjectToken != old || calls[0].Audience != tokensource.Audience || calls[0].SubjectTokenType != tokensource.CredentialType {
		t.Fatalf("first exchange %+v, want the renewal of the magi1. token", calls[0])
	}
	if calls[1].SubjectToken != renewed || calls[1].Audience != "app" {
		t.Fatalf("second exchange %+v, want the new credential for app", calls[1])
	}
	if !strings.Contains(l.log(), `"msg":"legacy renewal","sub":"runner:r1"`) {
		t.Fatalf("no legacy renewal in the log: %s", l.log())
	}
	cl, err := token.Verify(renewed, token.Config{Alg: token.MLDSA44, Issuer: public, Audience: tokensource.Audience,
		Keys: []*token.Key{l.keys.Signing.Public()}, Now: c.Now})
	if err != nil {
		t.Fatalf("the renewed credential: %v", err)
	}
	if cl.Sub != machine || cl.Iat != t0.Unix() || cl.Exp != t0.Add(30*day).Unix() {
		t.Fatalf("renewed credential %+v, want a 30-day life from now", cl)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("credential file mode %o, want 600", st.Mode().Perm())
	}
	v, err := verify.New(public, "app", verify.MLDSA44, l.hs.URL+"/jwks/app.json", verify.WithHTTPClient(l.hs.Client()), verify.WithClock(c.Now))
	if err != nil {
		t.Fatal(err)
	}
	if p, err := v.Verify(tok); err != nil || p.Subject != machine || !reflect.DeepEqual(p.Scopes, []string{"x:read"}) {
		t.Fatalf("the app token: %+v, %v", p, err)
	}
	// The normal rules: the new credential is not due, and the app token
	// is kept.
	c.Set(t0.Add(time.Minute))
	if got, err := src.Credential(ctx); err != nil || got != renewed {
		t.Fatalf("Credential after the legacy renewal: %v", err)
	}
	if got, err := src.Token(ctx, "app"); err != nil || got != tok {
		t.Fatalf("Token(app) after the legacy renewal: a new token (%v)", err)
	}
	if n := len(rec.calls()); n != 2 {
		t.Fatalf("%d exchanges, want still 2", n)
	}
	if n := strings.Count(l.log(), `"msg":"legacy renewal"`); n != 1 {
		t.Fatalf("%d legacy renewals, want 1", n)
	}
}

// When the legacy renewal of a magi1. token fails, the Source never uses the
// magi1. token: Token(app), Token(linkchain), and Credential give the error
// of the renewal, with no exchange for app. A refused renewal (a magi1.
// token that linkchain does not verify) is tried again after RefusedRetry,
// and another failure after FailedRetry. The file keeps the magi1. token.
func TestMagi1RenewalFails(t *testing.T) {
	t0 := time.Now().Truncate(time.Second)
	c := &clock{t: t0}
	_, key := newMagiKey(t)
	other, _ := newMagiKey(t) // the kid of the key, but another private key
	l := startLinkchain(t, c, key)
	ctx := context.Background()
	old := magi1(t, other, t0.Add(-time.Hour))
	path := writeCredential(t, old)
	client, rec := recording(l.hs.Client())
	src, err := tokensource.New(l.hs.URL, path, tokensource.WithHTTPClient(client), tokensource.WithClock(c.Now))
	if err != nil {
		t.Fatal(err)
	}
	refused := func(what string, tok string, err error) {
		t.Helper()
		if tok != "" || err == nil || !strings.Contains(err.Error(), "the legacy renewal of the magi1. token failed") ||
			!strings.Contains(err.Error(), "service error 401: credential_invalid: magi1. token: bad signature") {
			t.Fatalf("%s: %q, %v; want the error of the refused legacy renewal", what, tok, err)
		}
	}
	onlyRenewals := func(want int) {
		t.Helper()
		calls := rec.calls()
		if len(calls) != want {
			t.Fatalf("%d exchanges, want %d: %+v", len(calls), want, calls)
		}
		for _, r := range calls {
			if r.SubjectToken != old || r.Audience != tokensource.Audience {
				t.Fatalf("exchange %+v, want only renewals of the magi1. token", r)
			}
		}
	}
	tok, err := src.Token(ctx, "app")
	refused("Token(app)", tok, err)
	onlyRenewals(1)
	tok, err = src.Credential(ctx)
	refused("Credential", tok, err)
	tok, err = src.Token(ctx, tokensource.Audience)
	refused("Token(linkchain)", tok, err)
	c.Set(t0.Add(tokensource.RefusedRetry - time.Second))
	tok, err = src.Token(ctx, "app")
	refused("Token(app) before RefusedRetry", tok, err)
	onlyRenewals(1)
	c.Set(t0.Add(tokensource.RefusedRetry))
	tok, err = src.Token(ctx, "app")
	refused("Token(app) at RefusedRetry", tok, err)
	onlyRenewals(2)
	if got := readFile(t, path); got != old {
		t.Fatal("a failed legacy renewal changed the file")
	}
	if strings.Contains(l.log(), `"msg":"legacy renewal"`) {
		t.Fatalf("a legacy renewal in the log: %s", l.log())
	}

	// A failure that is not a refusal (HTTP 503) is tried again after
	// FailedRetry.
	hs, _ := fakeLinkchain(t, http.StatusServiceUnavailable)
	client, rec = recording(hs.Client())
	t1 := time.Unix(1_800_000_000, 0)
	c.Set(t1)
	old = "magi1." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"runner:r1","iat":1799996400,"exp":1802592000}`)) + ".c2ln"
	path = writeCredential(t, old)
	src, err = tokensource.New(hs.URL, path, tokensource.WithHTTPClient(client), tokensource.WithClock(c.Now))
	if err != nil {
		t.Fatal(err)
	}
	failed := func(what string, tok string, err error) {
		t.Helper()
		if tok != "" || err == nil || !strings.Contains(err.Error(), "the legacy renewal of the magi1. token failed") ||
			!strings.Contains(err.Error(), "service error 503") {
			t.Fatalf("%s: %q, %v; want the error of the failed legacy renewal", what, tok, err)
		}
	}
	tok, err = src.Token(ctx, "app")
	failed("Token(app)", tok, err)
	onlyRenewals(1)
	c.Set(t1.Add(tokensource.FailedRetry - time.Second))
	tok, err = src.Credential(ctx)
	failed("Credential before FailedRetry", tok, err)
	onlyRenewals(1)
	c.Set(t1.Add(tokensource.FailedRetry))
	tok, err = src.Token(ctx, "app")
	failed("Token(app) at FailedRetry", tok, err)
	onlyRenewals(2)
	if got := readFile(t, path); got != old {
		t.Fatal("a failed legacy renewal changed the file")
	}
}
