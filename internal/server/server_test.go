package server_test

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	api "github.com/catalystcommunity/linkchain/api"
	"github.com/catalystcommunity/linkchain/internal/fakelk"
	"github.com/catalystcommunity/linkchain/internal/rpc"
	"github.com/catalystcommunity/linkchain/internal/server"
	"github.com/catalystcommunity/linkchain/internal/store"
	"github.com/catalystcommunity/linkchain/internal/testenv"
	"github.com/catalystcommunity/linkchain/internal/token"
	lkapi "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"
)

// The tests run the sign-in through the real HTTP transport (rpc.Client
// and the generated client), with the channel-bound transport of the
// LinkKeys SDK to a fake LinkKeys RP (fakelk), and a disposable database. They are the sign-in
// tests of Magi's identity primitive, and the tests of the linkchain rules.

const (
	public  = "https://linkchain.example.local"
	client  = "app"                       // the audience of the tests
	appSite = "https://app.example.local" // its redirect origin
	other   = "other.example"             // a second allowed identity domain
	aliceID = "0190d2c1-0000-7000-8000-00000000a11c"
	bobID   = "0190d2c1-0000-7000-8000-000000000b0b"
)

type env struct {
	t      *testing.T
	hs     *httptest.Server
	db     *store.DB
	keys   testenv.Keys
	d      *fakelk.Domain
	offset *atomic.Int64 // service clock offset in ms
	logs   *syncBuffer
}

// syncBuffer collects the log lines of the service.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type options struct {
	idle, max time.Duration
	trusted   []netip.Prefix
	// keys are more keys of the keys directory, and kids more entries of
	// LINKCHAIN_SIGNING_KIDS (for example the EdDSA key of an audience).
	keys []*token.Key
	kids map[string]string
	// legacyKeys and legacyUntil are LINKCHAIN_LEGACY_KEYS and
	// LINKCHAIN_LEGACY_UNTIL.
	legacyKeys  []server.LegacyKey
	legacyUntil time.Time
}

func setup(t *testing.T) env { return setupWith(t, options{}) }

func setupWith(t *testing.T, o options) env {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, testenv.Database(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	if _, err := db.PutAudience(ctx, store.Audience{Name: client, Alg: token.MLDSA44, MaxTTLMs: 3600000,
		AllowedDomains: []string{"example.local", other}, RedirectURIs: []string{appSite, "org.example.app"},
		CreatedMs: 1, CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	keys := testenv.NewKeys(t)
	d := fakelk.New(t, "example.local")
	if o.idle == 0 {
		o.idle = 24 * time.Hour
	}
	if o.max == 0 {
		o.max = 720 * time.Hour
	}
	var off atomic.Int64
	logs := &syncBuffer{}
	kids := map[string]string{token.MLDSA44: keys.Signing.KID()}
	for name, kid := range o.kids {
		kids[name] = kid
	}
	svc, err := server.New(server.Config{
		DB: db, PublicURL: public,
		LinkKeys:    d.Client(t),
		Keys:        append([]*token.Key{keys.Signing}, o.keys...),
		SigningKIDs: kids,
		SessionIdle: o.idle, SessionMax: o.max, TrustedProxies: o.trusted,
		Now:          func() time.Time { return time.Now().Add(time.Duration(off.Load()) * time.Millisecond) },
		Log:          slog.New(slog.NewJSONHandler(logs, nil)),
		PollInterval: 20 * time.Millisecond,
		LegacyKeys:   o.legacyKeys, LegacyUntil: o.legacyUntil,
	})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewTLSServer(svc.Handler())
	t.Cleanup(hs.Close)
	return env{t: t, hs: hs, db: db, keys: keys, d: d, offset: &off, logs: logs}
}

func (e env) client(tok string) *api.TokenClient {
	c := rpc.NewClient(e.hs.URL, rpc.StaticToken(tok))
	c.HTTP = e.hs.Client()
	return api.NewTokenClient(c)
}

// forwardedClient is a client whose requests have X-Forwarded-For xff.
func (e env) forwardedClient(xff string) *api.TokenClient {
	c := rpc.NewClient(e.hs.URL, nil)
	c.HTTP = &http.Client{Transport: xffTransport{e.hs.Client().Transport, xff}}
	return api.NewTokenClient(c)
}

type xffTransport struct {
	base http.RoundTripper
	xff  string
}

func (x xffTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Forwarded-For", x.xff)
	return x.base.RoundTrip(r)
}

// wantErr checks that err is the service error code with text in its
// message.
func wantErr(t *testing.T, what string, err error, code int, text string) {
	t.Helper()
	var e *rpc.Error
	if !errors.As(err, &e) || e.Code != code || !strings.Contains(e.Message, text) {
		t.Fatalf("%s: err = %v, want %d with %q", what, err, code, text)
	}
}

// browser is a cookie-keeping HTTP client that does not follow redirects.
type browser struct {
	e   env
	hc  *http.Client
	jar *siteJar
}

func (e env) browser() *browser {
	jar, _ := cookiejar.New(nil)
	sj := &siteJar{CookieJar: jar, none: map[string]bool{}}
	hc := &http.Client{Transport: e.hs.Client().Transport, Jar: sj,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &browser{e, hc, sj}
}

// siteJar is a cookie jar that acts as a browser does for a cross-site
// POST: while crossSite is set, it sends only the cookies that were set
// SameSite=None; Secure. A browser keeps back a SameSite=Lax cookie, and a
// cookie with no SameSite (Lax by default), from a cross-site POST.
type siteJar struct {
	http.CookieJar
	mu        sync.Mutex
	none      map[string]bool // cookie name: set with SameSite=None; Secure
	crossSite bool
}

func (j *siteJar) SetCookies(u *url.URL, cs []*http.Cookie) {
	j.mu.Lock()
	for _, c := range cs {
		j.none[c.Name] = c.SameSite == http.SameSiteNoneMode && c.Secure
	}
	j.mu.Unlock()
	j.CookieJar.SetCookies(u, cs)
}

func (j *siteJar) Cookies(u *url.URL) []*http.Cookie {
	cs := j.CookieJar.Cookies(u)
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.crossSite {
		return cs
	}
	var out []*http.Cookie
	for _, c := range cs {
		if j.none[c.Name] {
			out = append(out, c)
		}
	}
	return out
}

func (j *siteJar) setCrossSite(on bool) {
	j.mu.Lock()
	j.crossSite = on
	j.mu.Unlock()
}

// do sends a request for a public linkchain URL to the test server. headers
// are pairs of a name and a value.
func (b *browser) do(method, publicURL string, form url.Values, headers ...string) (*http.Response, string) {
	b.e.t.Helper()
	u := strings.Replace(publicURL, public, b.e.hs.URL, 1)
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequest(method, u, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := b.hc.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	text, _ := io.ReadAll(resp.Body)
	return resp, string(text)
}

// callback posts the callback form of the IDP to linkchain, as the
// auto-submitting page of the IDP does: a cross-site POST of
// encrypted_token in an application/x-www-form-urlencoded body. The
// browser sends only its SameSite=None cookies (siteJar).
func (b *browser) callback(cb fakelk.Callback) (*http.Response, string) {
	b.e.t.Helper()
	b.jar.setCrossSite(true)
	defer b.jar.setCrossSite(false)
	return b.do("POST", cb.URL, cb.Form, "Origin", "https://idp.example.local", "Sec-Fetch-Site", "cross-site")
}

func startToken(startURL string) string {
	return strings.TrimPrefix(startURL, public+"/login/start?t=")
}

// start opens the start page and continues to the IDP, with identity in
// the form. It returns the IDP URL.
func (b *browser) start(startURL, identity string) string {
	b.e.t.Helper()
	resp, page := b.do("GET", startURL, nil)
	if resp.StatusCode != 200 || !strings.Contains(page, "Continue") {
		b.e.t.Fatalf("start page %d: %s", resp.StatusCode, page)
	}
	resp, page = b.do("POST", public+"/login/start", url.Values{"t": {startToken(startURL)}, "identity": {identity}}, "Origin", public)
	if resp.StatusCode != http.StatusSeeOther {
		b.e.t.Fatalf("start post %d: %s", resp.StatusCode, page)
	}
	return resp.Header.Get("Location")
}

func (e env) begin(hint string) api.BeginLoginResponse {
	e.t.Helper()
	r, err := e.client("").BeginLogin(context.Background(), api.BeginLoginRequest{Client: client, IdentityHint: &hint})
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func (e env) poll(id string, waitMs uint64) api.PollLoginResponse {
	return e.pollCode(id, waitMs, "")
}

func (e env) pollCode(id string, waitMs uint64, code string) api.PollLoginResponse {
	e.t.Helper()
	req := api.PollLoginRequest{LoginId: id, WaitMs: &waitMs}
	if code != "" {
		req.Code = &code
	}
	r, err := e.client("").PollLogin(context.Background(), req)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

var pageCodeRE = regexp.MustCompile(`lcd_[A-Za-z0-9_-]{43}`)

// groupedCode is the code as the code page shows it: in groups of 4
// characters, with the prefix "lcd_" in the first group.
func groupedCode(code string) string {
	g := "<span>" + code[:8] + "</span>"
	code = code[8:]
	for len(code) > 4 {
		g += "<span>" + code[:4] + "</span>"
		code = code[4:]
	}
	return g + "<span>" + code + "</span>"
}

// redirectCode checks that location is back plus a code, and returns the code.
func redirectCode(t *testing.T, location, back string) string {
	t.Helper()
	u, err := url.Parse(location)
	code := ""
	if err == nil {
		code = u.Query().Get("code")
		q := u.Query()
		q.Del("code")
		u.RawQuery = q.Encode()
	}
	b, _ := url.Parse(back)
	b.RawQuery = b.Query().Encode()
	if err != nil || u.String() != b.String() || !pageCodeRE.MatchString(code) {
		t.Fatalf("redirect %q, want %q with a code", location, back)
	}
	return code
}

// login runs a complete browser sign-in of the user userID of
// example.local, and returns the callback URL used.
func (e env) login(b *browser, r api.BeginLoginResponse, userID, handle string) (fakelk.Callback, *http.Response, string) {
	e.t.Helper()
	cb, err := e.d.Authorize(b.start(r.Url, ""), userID, handle)
	if err != nil {
		e.t.Fatal(err)
	}
	resp, page := b.callback(cb)
	return cb, resp, page
}

// direct opens the start link of a web or app sign-in that goes straight
// to LinkKeys: the GET answers 303 to the IDP, with no page and no click.
// It returns the response.
func (b *browser) direct(startURL string) *http.Response {
	b.e.t.Helper()
	resp, page := b.do("GET", startURL, nil)
	if resp.StatusCode != http.StatusSeeOther {
		b.e.t.Fatalf("start link %d, want 303 to LinkKeys: %s", resp.StatusCode, page)
	}
	return resp
}

// loginDirect runs a complete web or app sign-in that goes straight to
// LinkKeys (direct), and gives the response of the callback.
func (e env) loginDirect(b *browser, r api.BeginLoginResponse, userID, handle string) (*http.Response, string) {
	e.t.Helper()
	cb, err := e.d.Authorize(b.direct(r.Url).Header.Get("Location"), userID, handle)
	if err != nil {
		e.t.Fatal(err)
	}
	return b.callback(cb)
}

// signIn runs a whole sign-in of alice and gives the poll result with the
// credential.
func (e env) signIn() api.PollLoginResponse {
	e.t.Helper()
	r := e.begin("alice@example.local")
	_, resp, page := e.login(e.browser(), r, aliceID, "Alice")
	code := pageCodeRE.FindString(page)
	if resp.StatusCode != 200 || code == "" {
		e.t.Fatalf("callback %d: %s", resp.StatusCode, page)
	}
	p := e.pollCode(r.LoginId, 0, code)
	if p.Status != "complete" || p.Credential == nil || p.SealedCredential != nil {
		e.t.Fatalf("poll = %+v", p)
	}
	return p
}

// verifyCredential checks the credential with the token package, as a
// verifier of the audience linkchain does.
func (e env) verifyCredential(credential string) token.Claims {
	e.t.Helper()
	c, err := token.Verify(credential, token.Config{Alg: token.MLDSA44, Issuer: public, Audience: server.Audience,
		Keys: []*token.Key{e.keys.Signing.Public()}})
	if err != nil {
		e.t.Fatalf("the credential does not verify: %v", err)
	}
	return c
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func TestLoginSuccessAndCredentialOnce(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	alice := "user:" + aliceID + "@example.local"
	r := e.begin("Alice@Example.Local")
	if !strings.HasPrefix(r.LoginId, "lgn_") || !strings.HasPrefix(r.Url, public+"/login/start?t=lst_") ||
		time.Until(time.UnixMilli(int64(r.ExpiresMs))) > server.LoginTTL || strings.Contains(r.Url, r.LoginId) {
		t.Fatalf("begin = %+v", r)
	}
	if p := e.poll(r.LoginId, 0); p.Status != "pending" || p.Credential != nil {
		t.Fatalf("poll before login = %+v", p)
	}
	b := e.browser()
	_, page := b.do("GET", r.Url, nil)
	if !strings.Contains(page, client) || !strings.Contains(page, "alice@example.local") {
		t.Fatalf("start page: %s", page)
	}

	// A long poll returns when the callback completes.
	got := make(chan api.PollLoginResponse, 1)
	go func() {
		w := uint64(10000)
		p, _ := e.client("").PollLogin(ctx, api.PollLoginRequest{LoginId: r.LoginId, WaitMs: &w})
		got <- p
	}()
	cb, resp, page := e.login(b, r, aliceID, "Alice")
	if resp.StatusCode != 200 || !strings.Contains(page, "Signed in as Alice") {
		t.Fatalf("callback %d: %s", resp.StatusCode, page)
	}
	if p := <-got; p.Status != "needs_code" || p.Credential != nil {
		t.Fatalf("poll without code = %+v", p)
	}
	code := pageCodeRE.FindString(page)
	if code == "" {
		t.Fatalf("no code on the page: %s", page)
	}
	// The page shows the code in groups of 4 characters; the whole code is
	// only in the Copy button.
	if strings.Count(page, code) != 1 || !strings.Contains(page, `data-code="`+code+`"`) || !strings.Contains(page, groupedCode(code)) {
		t.Fatalf("code is not grouped: %s", page)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'nonce-") {
		t.Fatalf("csp = %q", csp)
	}
	// No credential_key at begin-login: the credential comes in plain text.
	p := e.pollCode(r.LoginId, 0, code)
	if p.Status != "complete" || p.Credential == nil || p.SealedCredential != nil || str(p.Subject) != alice {
		t.Fatalf("poll = %+v", p)
	}
	if again := e.pollCode(r.LoginId, 0, code); again.Status != "complete" || again.Credential != nil {
		t.Fatalf("second poll = %+v", again)
	}

	// The credential verifies: aud and client_id linkchain, iss the public
	// URL, the sid of a new session, and exp at the idle end of the session.
	c := e.verifyCredential(*p.Credential)
	if c.Sub != alice || c.ClientID != server.Audience || c.Scope != "" || c.Name != "Alice" || c.Sid == "" || c.Jti == "" {
		t.Fatalf("claims = %+v", c)
	}
	sess, err := e.db.GetSession(ctx, c.Sid)
	if err != nil || sess.Subject != alice || sess.Name != "Alice" || !sess.Active(time.Now().UnixMilli()) {
		t.Fatalf("session = %+v, %v", sess, err)
	}
	if c.Exp != sess.IdleEndMs/1000 || uint64(c.Exp)*1000 != *p.ExpiresMs {
		t.Fatalf("exp %d, expires_ms %d; session idle end %d", c.Exp, *p.ExpiresMs, sess.IdleEndMs)
	}
	if d := time.Until(time.Unix(c.Exp, 0)); d < 24*time.Hour-time.Minute || d > 24*time.Hour {
		t.Fatalf("credential life %v, want the idle time of 24h", d)
	}

	who, err := e.client(*p.Credential).WhoAmI(ctx, api.WhoAmIRequest{})
	if err != nil || who.Subject != alice || who.Audience != server.Audience || len(who.Scope) != 0 ||
		str(who.Name) != "Alice" || who.ExpiresMs != uint64(c.Exp)*1000 {
		t.Fatalf("who-am-i = %+v, %v", who, err)
	}

	// The log has the sign-in and the issued token, and no secret.
	logs := e.logs.String()
	if !strings.Contains(logs, `"msg":"sign-in","sub":"`+alice+`","client":"app","sid":"`+c.Sid+`"`) {
		t.Fatalf("no sign-in log line: %s", logs)
	}
	if !strings.Contains(logs, `"msg":"token issued","sub":"`+alice+`","aud":"linkchain","jti":"`+c.Jti+`"`) ||
		!strings.Contains(logs, `"alg":"ML-DSA-44","kid":"`+e.keys.Signing.KID()+`"`) {
		t.Fatalf("no token log line: %s", logs)
	}
	u, _ := url.Parse(cb.URL)
	for name, secret := range map[string]string{"credential": *p.Credential, "code": code, "login_id": r.LoginId,
		"start token": startToken(r.Url), "lk_state": u.Query().Get("lk_state")} {
		if strings.Contains(logs, secret) {
			t.Errorf("the log has the %s", name)
		}
	}

	t.Run("replayed callback", func(t *testing.T) {
		resp, page := b.callback(cb)
		if resp.StatusCode != http.StatusConflict || !strings.Contains(page, "unknown or was already used") {
			t.Fatalf("replay %d: %s", resp.StatusCode, page)
		}
	})
	t.Run("start link works once", func(t *testing.T) {
		if resp, page := b.do("GET", r.Url, nil); resp.StatusCode != http.StatusGone || !strings.Contains(page, "This sign-in link was already used") {
			t.Fatalf("reused start link %d: %s", resp.StatusCode, page)
		}
		resp, page := b.do("POST", public+"/login/start", url.Values{"t": {startToken(r.Url)}}, "Origin", public)
		if resp.StatusCode != http.StatusGone || !strings.Contains(page, "This sign-in link was already used") {
			t.Fatalf("reused start post %d: %s", resp.StatusCode, page)
		}
	})
}

// Only hashes of login_id, the start token, lk_state, the cookie, and the
// code are in the database (section 8.1).
func TestOnlyHashesStored(t *testing.T) {
	e := setup(t)
	r := e.begin("alice@example.local")
	b := e.browser()
	idp := b.start(r.Url, "")
	hu, _ := url.Parse(e.hs.URL)
	var cookie string
	for _, c := range b.hc.Jar.Cookies(&url.URL{Scheme: "https", Host: hu.Host, Path: "/login/callback"}) {
		cookie = c.Value
	}
	cb, err := e.d.Authorize(idp, aliceID, "Alice")
	if err != nil {
		t.Fatal(err)
	}
	_, page := b.callback(cb)
	code := pageCodeRE.FindString(page)
	u, _ := url.Parse(cb.URL)
	state := u.Query().Get("lk_state")
	l, err := e.db.LoginByID(context.Background(), store.Hash(r.LoginId))
	if err != nil || cookie == "" || code == "" {
		t.Fatalf("login %+v, %v; cookie %q, code %q", l, err, cookie, code)
	}
	if l.StartHash != store.Hash(startToken(r.Url)) || l.StateHash != store.Hash(state) ||
		l.CookieHash != store.Hash(cookie) || l.CodeHash != store.Hash(code) {
		t.Fatalf("login = %+v: not the hashes of the secrets", l)
	}
	row := fmt.Sprintf("%+v", l)
	for name, secret := range map[string]string{"login_id": r.LoginId, "start token": startToken(r.Url),
		"lk_state": state, "cookie": cookie, "code": code} {
		if strings.Contains(row, secret) {
			t.Errorf("the %s is in the login", name)
		}
	}
}

func TestCallbackFailures(t *testing.T) {
	e := setup(t)

	t.Run("wrong state", func(t *testing.T) {
		resp, page := e.browser().do("POST", public+"/login/callback?lk_state=nope", url.Values{"encrypted_token": {"x"}})
		if resp.StatusCode != http.StatusConflict || !strings.Contains(page, "unknown or was already used") {
			t.Fatalf("status %d: %s", resp.StatusCode, page)
		}
	})
	t.Run("other browser", func(t *testing.T) {
		r := e.begin("bob@example.local")
		cb, err := e.d.Authorize(e.browser().start(r.Url, ""), bobID, "bob")
		if err != nil {
			t.Fatal(err)
		}
		resp, page := e.browser().callback(cb)
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(page, "This browser did not start this sign in") {
			t.Fatalf("status %d: %s", resp.StatusCode, page)
		}
		if p := e.poll(r.LoginId, 0); p.Status != "failed" || p.Credential != nil {
			t.Fatalf("poll = %+v", p)
		}
	})
	t.Run("expired", func(t *testing.T) {
		r := e.begin("carol@example.local")
		b := e.browser()
		idp := b.start(r.Url, "")
		e.offset.Store((11 * time.Minute).Milliseconds())
		defer e.offset.Store(0)
		if p := e.poll(r.LoginId, 0); p.Status != "failed" {
			t.Fatalf("poll = %+v", p)
		}
		cb, _ := e.d.Authorize(idp, bobID, "carol")
		if resp, page := b.callback(cb); resp.StatusCode != http.StatusGone || !strings.Contains(page, "expired") {
			t.Fatalf("status %d: %s", resp.StatusCode, page)
		}
	})
	t.Run("expired start link", func(t *testing.T) {
		r := e.begin("dan@example.local")
		e.offset.Store((11 * time.Minute).Milliseconds())
		defer e.offset.Store(0)
		if resp, page := e.browser().do("GET", r.Url, nil); resp.StatusCode != http.StatusGone || !strings.Contains(page, "This sign-in link expired") {
			t.Fatalf("status %d: %s", resp.StatusCode, page)
		}
		resp, page := e.browser().do("POST", public+"/login/start", url.Values{"t": {startToken(r.Url)}}, "Origin", public)
		if resp.StatusCode != http.StatusGone || !strings.Contains(page, "This sign-in link expired") {
			t.Fatalf("post status %d: %s", resp.StatusCode, page)
		}
	})
	t.Run("cross-site start post", func(t *testing.T) {
		r := e.begin("erin@example.local")
		tok := startToken(r.Url)
		b := e.browser()
		for _, h := range [][]string{{}, {"Origin", "https://evil.example"}, {"Origin", public, "Sec-Fetch-Site", "cross-site"}} {
			resp, page := b.do("POST", public+"/login/start", url.Values{"t": {tok}}, h...)
			if resp.StatusCode != http.StatusForbidden || !strings.Contains(page, "did not come from the linkchain sign-in page") {
				t.Fatalf("headers %q: status %d", h, resp.StatusCode)
			}
		}
		// The refused posts did not use the link.
		if idp := b.start(r.Url, ""); idp == "" {
			t.Fatal("no IDP redirect")
		}
	})
	t.Run("invalid user id", func(t *testing.T) {
		r := e.begin("frank@example.local")
		_, resp, page := e.login(e.browser(), r, "frank smith", "frank")
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(page, "user ID is not valid") || e.poll(r.LoginId, 0).Status != "failed" {
			t.Fatalf("status %d: %s", resp.StatusCode, page)
		}
	})
	t.Run("rejected assertion", func(t *testing.T) {
		r := e.begin("gina@example.local")
		e.d.Unverified = true
		defer func() { e.d.Unverified = false }()
		_, resp, page := e.login(e.browser(), r, aliceID, "gina")
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(page, "assertion-unverified") {
			t.Fatalf("status %d: %s", resp.StatusCode, page)
		}
	})
}

// The IDP posts the callback: POST /login/callback with encrypted_token in
// an application/x-www-form-urlencoded body, through the real handler. A
// GET is not a callback route, and a token in the query does not count.
func TestCallbackPost(t *testing.T) {
	e := setup(t)

	t.Run("form post completes", func(t *testing.T) {
		r := e.begin("alice@example.local")
		b := e.browser()
		cb, err := e.d.Authorize(b.start(r.Url, ""), aliceID, "Alice")
		if err != nil {
			t.Fatal(err)
		}
		if u, _ := url.Parse(cb.URL); u.Path != "/login/callback" || u.Query().Get("lk_state") == "" || u.Query().Has("encrypted_token") {
			t.Fatalf("callback URL %s", cb.URL)
		}
		// A GET of the callback URL with the token in the query: 405, and
		// the login stays started.
		withToken := cb.URL + "&encrypted_token=" + url.QueryEscape(cb.Form.Get("encrypted_token"))
		if resp, page := b.do("GET", withToken, nil); resp.StatusCode != http.StatusMethodNotAllowed || pageCodeRE.MatchString(page) {
			t.Fatalf("GET callback %d: %s", resp.StatusCode, page)
		}
		if p := e.poll(r.LoginId, 0); p.Status != "pending" {
			t.Fatalf("poll after the GET = %+v", p)
		}
		resp, page := b.callback(cb)
		code := pageCodeRE.FindString(page)
		if resp.StatusCode != http.StatusOK || code == "" {
			t.Fatalf("callback %d: %s", resp.StatusCode, page)
		}
		if p := e.pollCode(r.LoginId, 0, code); p.Status != "complete" || str(p.Subject) != "user:"+aliceID+"@example.local" {
			t.Fatalf("poll = %+v", p)
		}
	})
	t.Run("token only in the query", func(t *testing.T) {
		r := e.begin("bob@example.local")
		b := e.browser()
		cb, err := e.d.Authorize(b.start(r.Url, ""), bobID, "Bob")
		if err != nil {
			t.Fatal(err)
		}
		withToken := cb.URL + "&encrypted_token=" + url.QueryEscape(cb.Form.Get("encrypted_token"))
		resp, page := b.callback(fakelk.Callback{URL: withToken, Form: url.Values{}})
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(page, "assertion-unverified") || pageCodeRE.MatchString(page) {
			t.Fatalf("callback %d: %s", resp.StatusCode, page)
		}
		if p := e.poll(r.LoginId, 0); p.Status != "failed" || p.Credential != nil {
			t.Fatalf("poll = %+v", p)
		}
	})
}

// The cookies that the cross-site callback POST needs are SameSite=None;
// Secure: the binding cookie of the start and the remembered identity and
// account. A browser sends only those on the POST of the IDP (siteJar).
func TestCallbackCookiesSameSiteNone(t *testing.T) {
	e := setup(t)
	back := appSite + "/done"
	r, err := e.client("").BeginLogin(context.Background(), api.BeginLoginRequest{Client: client, ReturnUrl: &back})
	if err != nil {
		t.Fatal(err)
	}
	b := e.browser()
	b.do("GET", r.Url, nil)
	resp, page := b.do("POST", public+"/login/start", url.Values{"t": {startToken(r.Url)}, "identity": {"alice@example.local"}}, "Origin", public)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("start post %d: %s", resp.StatusCode, page)
	}
	var binding *http.Cookie
	for _, c := range resp.Cookies() {
		if strings.HasPrefix(c.Name, "linkchain_login_") {
			binding = c
		}
	}
	if binding == nil || binding.SameSite != http.SameSiteNoneMode || !binding.Secure || !binding.HttpOnly ||
		binding.Path != "/login/callback" || binding.MaxAge <= 0 {
		t.Fatalf("binding cookie %+v: want SameSite=None; Secure; HttpOnly", binding)
	}
	if !strings.Contains(resp.Header.Get("Set-Cookie"), "SameSite=None") || !strings.Contains(resp.Header.Get("Set-Cookie"), "Secure") {
		t.Fatalf("Set-Cookie %q", resp.Header.Get("Set-Cookie"))
	}
	cb, err := e.d.Authorize(resp.Header.Get("Location"), aliceID, "Alice")
	if err != nil {
		t.Fatal(err)
	}
	resp, page = b.callback(cb)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("callback %d: %s", resp.StatusCode, page)
	}
	redirectCode(t, resp.Header.Get("Location"), back)
	wantRememberCookie(t, "identity", identityCookieOf(resp), "alice@example.local")
	wantRememberCookie(t, "account", accountCookieOf(resp), aliceID+"@example.local")
	if c := cookieOf(resp, binding.Name); c == nil || c.MaxAge >= 0 || c.SameSite != http.SameSiteNoneMode || !c.Secure {
		t.Fatalf("binding cookie delete %+v", c)
	}
	for _, line := range resp.Header.Values("Set-Cookie") {
		if !strings.Contains(line, "; Secure") || !strings.Contains(line, "; SameSite=None") {
			t.Errorf("callback Set-Cookie %q: not SameSite=None; Secure", line)
		}
	}
	// POST /login/forget deletes the two cookies with the same attributes.
	resp, _ = b.do("POST", public+"/login/forget", url.Values{}, "Origin", public)
	for _, name := range []string{"linkchain_identity", "linkchain_account"} {
		if c := cookieOf(resp, name); c == nil || c.MaxAge >= 0 || c.SameSite != http.SameSiteNoneMode || !c.Secure {
			t.Fatalf("forget %s: %+v", name, c)
		}
	}
}

var (
	formActionRE = regexp.MustCompile(`<form method="post" action="([^"]+)" id="lk-authorize">`)
	hiddenRE     = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)
)

// A signed request too large for a URL (an ML-DSA signed request is
// several kilobytes) goes to the IDP as a form POST: the start answers
// with a page whose form posts signed_request and username to the
// authorize entry, and a script with the nonce of the CSP submits it.
func TestStartAutoPost(t *testing.T) {
	e := setup(t)
	e.d.LongRequest = 4500
	r := e.begin("alice@example.local")
	b := e.browser()
	b.do("GET", r.Url, nil)
	resp, page := b.do("POST", public+"/login/start", url.Values{"t": {startToken(r.Url)}}, "Origin", public)
	m := formActionRE.FindStringSubmatch(page)
	if resp.StatusCode != http.StatusOK || m == nil || m[1] != "https://idp.example.local/lk/auth/authorize" {
		t.Fatalf("start post %d: %s", resp.StatusCode, page)
	}
	csp := resp.Header.Get("Content-Security-Policy")
	nonce := regexp.MustCompile(`script-src 'nonce-([A-Za-z0-9_-]+)'`).FindStringSubmatch(csp)
	if nonce == nil || !strings.Contains(page, `<script nonce="`+nonce[1]+`">document.getElementById("lk-authorize").submit();</script>`) ||
		!strings.Contains(csp, "form-action 'self' https:") || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("csp %q: %s", csp, page)
	}
	form := url.Values{}
	for _, f := range hiddenRE.FindAllStringSubmatch(page, -1) {
		form.Add(html.UnescapeString(f[1]), html.UnescapeString(f[2]))
	}
	// The authorize form of the SDK (POST /auth/authorize): signed_request
	// and username only; the signed request has the callback and the nonce.
	if len(form.Get("signed_request")) != 4500 || form.Get("username") != "alice" || len(form) != 2 {
		t.Fatalf("form %v", form)
	}
	if c := resp.Header.Get("Set-Cookie"); !strings.HasPrefix(c, "linkchain_login_") || !strings.Contains(c, "; SameSite=None") {
		t.Fatalf("binding cookie %q", c)
	}
	cb, err := e.d.AuthorizeForm(html.UnescapeString(m[1]), form, "example.local", aliceID, "Alice")
	if err != nil {
		t.Fatal(err)
	}
	resp, page = b.callback(cb)
	code := pageCodeRE.FindString(page)
	if resp.StatusCode != http.StatusOK || code == "" {
		t.Fatalf("callback %d: %s", resp.StatusCode, page)
	}
	if p := e.pollCode(r.LoginId, 0, code); p.Status != "complete" {
		t.Fatalf("poll = %+v", p)
	}
}

// The callback verifies the assertion with the identity domain and the
// nonce that the start of this browser selected and stored.
func TestCallbackUsesStoredDomainAndNonce(t *testing.T) {
	e := setup(t)

	t.Run("second allowed domain", func(t *testing.T) {
		r := e.begin("bob@" + other)
		b := e.browser()
		idp := b.start(r.Url, "")
		if u, _ := url.Parse(idp); u.Host != other {
			t.Fatalf("IDP URL %s: not at %s", idp, other)
		}
		cb, err := e.d.AuthorizeFor(idp, other, bobID, "Bob")
		if err != nil {
			t.Fatal(err)
		}
		resp, page := b.callback(cb)
		code := pageCodeRE.FindString(page)
		if resp.StatusCode != 200 || code == "" {
			t.Fatalf("callback %d: %s", resp.StatusCode, page)
		}
		p := e.pollCode(r.LoginId, 0, code)
		bob := "user:" + bobID + "@" + other
		if p.Status != "complete" || str(p.Subject) != bob || e.verifyCredential(*p.Credential).Sub != bob {
			t.Fatalf("poll = %+v", p)
		}
	})
	for name, tc := range map[string]struct {
		run  func(b *browser, idp string) (fakelk.Callback, error)
		want string
	}{
		// The IDP asserts another allowed domain than the start selected.
		"other domain asserted": {func(_ *browser, idp string) (fakelk.Callback, error) {
			return e.d.AuthorizeFor(idp, other, bobID, "Bob")
		}, "assertion-unverified"},
		"domain changed after verification": {func(_ *browser, idp string) (fakelk.Callback, error) {
			e.d.Tamper = func(a *lkapi.IdentityAssertion) { a.Domain = other }
			return e.d.Authorize(idp, aliceID, "Alice")
		}, "domain-mismatch"},
		"nonce": {func(_ *browser, idp string) (fakelk.Callback, error) {
			e.d.Tamper = func(a *lkapi.IdentityAssertion) { a.Nonce = "another-nonce" }
			return e.d.Authorize(idp, aliceID, "Alice")
		}, "nonce-mismatch"},
	} {
		t.Run(name, func(t *testing.T) {
			defer func() { e.d.Tamper = nil }()
			r := e.begin("alice@example.local")
			b := e.browser()
			cb, err := tc.run(b, b.start(r.Url, ""))
			if err != nil {
				t.Fatal(err)
			}
			resp, page := b.callback(cb)
			if resp.StatusCode != http.StatusForbidden || !strings.Contains(page, tc.want) {
				t.Fatalf("callback %d: %s", resp.StatusCode, page)
			}
			if p := e.poll(r.LoginId, 0); p.Status != "failed" || p.Credential != nil {
				t.Fatalf("poll = %+v", p)
			}
		})
	}
}

func TestAdmission(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	c := e.client("")
	hint := func(s string) *string { return &s }
	_, err := c.BeginLogin(ctx, api.BeginLoginRequest{Client: client, IdentityHint: hint("eve@evil.example")})
	wantErr(t, "disallowed domain", err, 403, "subject_not_permitted: identity domain evil.example is not allowed for app")
	_, err = c.BeginLogin(ctx, api.BeginLoginRequest{Client: client, IdentityHint: hint("not an identity")})
	wantErr(t, "bad identity", err, 400, "identity_hint: identity must be username@domain or domain")
	_, err = c.BeginLogin(ctx, api.BeginLoginRequest{Client: "nothing", IdentityHint: hint("alice@example.local")})
	wantErr(t, "unknown client", err, 404, `unknown_audience: client "nothing" is not an audience`)

	// The domain policy is checked again on the verified identity.
	r := e.begin("alice@example.local")
	b := e.browser()
	idp := b.start(r.Url, "")
	if _, err := e.db.PutAudience(ctx, store.Audience{Name: client, Alg: token.MLDSA44, MaxTTLMs: 3600000,
		AllowedDomains: []string{other}, CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	cb, _ := e.d.Authorize(idp, aliceID, "alice")
	resp, page := b.callback(cb)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(page, "People of example.local cannot sign in to app") {
		t.Fatalf("callback %d: %s", resp.StatusCode, page)
	}
	if p := e.poll(r.LoginId, 0); p.Status != "failed" {
		t.Fatalf("poll = %+v", p)
	}
	_, err = c.PollLogin(ctx, api.PollLoginRequest{LoginId: "lgn_unknown"})
	wantErr(t, "unknown login", err, 404, "unknown login")
}

// poll-login waits at most 10 s: a wait_ms of 10000 waits 10 s, and a
// larger wait_ms (60000) or no wait_ms waits 10 s too, with no error. A
// proxy in front of linkchain (often a 15 s timeout) then does not cut it.
func TestPollWaitCap(t *testing.T) {
	e := setup(t)
	r := e.begin("alice@example.local")
	cases := []struct {
		name string
		wait *uint64
	}{
		{"at 10000", ptr(uint64(10000))},
		{"past, 60000", ptr(uint64(60000))},
		{"no wait_ms", nil},
	}
	var wg sync.WaitGroup
	for _, tc := range cases {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			p, err := e.client("").PollLogin(context.Background(), api.PollLoginRequest{LoginId: r.LoginId, WaitMs: tc.wait})
			took := time.Since(start)
			if err != nil || p.Status != "pending" {
				t.Errorf("%s: poll = %+v, %v", tc.name, p, err)
			}
			if took < 10*time.Second || took > 11*time.Second {
				t.Errorf("%s: the poll took %v, want 10 s", tc.name, took)
			}
		}()
	}
	wg.Wait()
}

// A client that cancels a long poll is not a server fault: the log has the
// INFO line "rpc canceled by the client" with the op, and no ERROR line.
func TestPollCanceledByClient(t *testing.T) {
	e := setup(t)
	r := e.begin("alice@example.local")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	w := uint64(10000)
	if _, err := e.client("").PollLogin(ctx, api.PollLoginRequest{LoginId: r.LoginId, WaitMs: &w}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("poll: %v, want the deadline of the client", err)
	}
	// The handler ends after the client is gone.
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(e.logs.String(), "rpc canceled by the client"); {
		if time.Now().After(deadline) {
			t.Fatalf("no canceled line in the log:\n%s", e.logs)
		}
		time.Sleep(10 * time.Millisecond)
	}
	e.hs.Close() // waits for the handler
	lines := logLines(t, e.logs.String())
	wantLogLine(t, lines, "rpc canceled by the client", "level", "INFO", "op", "TokenService/poll-login")
	for _, l := range lines {
		if l["level"] == "ERROR" || l["msg"] == "rpc" && l["op"] == "TokenService/poll-login" {
			t.Fatalf("log line %v for a canceled poll", l)
		}
	}
}

// A begin-login request with only the required field: the encoder leaves
// out identity_hint and return_url, and the person gives the identity on
// the start page.
func TestMinimalBeginLogin(t *testing.T) {
	e := setup(t)
	req := api.BeginLoginRequest{Client: client}
	enc, err := api.EncodeBeginLoginRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := api.DecodeBeginLoginRequest(enc)
	if err != nil || dec.Client != client || dec.IdentityHint != nil || dec.ReturnUrl != nil {
		t.Fatalf("decoded = %+v, %v", dec, err)
	}
	r, err := e.client("").BeginLogin(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	b := e.browser()
	_, page := b.do("GET", r.Url, nil)
	if !strings.Contains(page, `name="identity"`) {
		t.Fatalf("no identity field: %s", page)
	}
	tok := startToken(r.Url)
	// A bad identity and a domain that is not allowed keep the link.
	for identity, want := range map[string]string{"not an identity": "Give your identity", "eve@evil.example": "People of evil.example cannot sign in to app"} {
		resp, page := b.do("POST", public+"/login/start", url.Values{"t": {tok}, "identity": {identity}}, "Origin", public)
		if resp.StatusCode/100 != 4 || !strings.Contains(page, want) || !strings.Contains(page, "Continue") {
			t.Fatalf("identity %q: %d %s", identity, resp.StatusCode, page)
		}
	}
	idp := b.start(r.Url, "Alice@Example.Local")
	if u, _ := url.Parse(idp); u.Query().Get("username") != "Alice" {
		t.Fatalf("IDP URL %s: no username hint", idp)
	}
	cb, _ := e.d.Authorize(idp, aliceID, "Alice")
	_, page = b.callback(cb)
	if p := e.pollCode(r.LoginId, 0, pageCodeRE.FindString(page)); p.Status != "complete" || p.Credential == nil {
		t.Fatalf("poll = %+v", p)
	}
}

// The identity hint of begin-login wins over an identity in the form.
func TestHintWinsOverForm(t *testing.T) {
	e := setup(t)
	r := e.begin("alice@example.local")
	idp := e.browser().start(r.Url, "mallory@"+other)
	u, _ := url.Parse(idp)
	if u.Host != "idp.example.local" || u.Query().Get("username") != "alice" {
		t.Fatalf("IDP URL %s", idp)
	}
}

func TestReturnURLSameTab(t *testing.T) {
	// Each refused begin-login comes from its own client IP, so the rate
	// limit does not refuse them first.
	e := setupWith(t, options{trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}})
	ctx := context.Background()
	hint := "alice@example.local"
	for i, bad := range []string{"https://evil.example/", "http://app.example.local/", appSite + ".evil.example/",
		"https://evil.example/" + appSite, appSite + "/#x", "https://user@app.example.local/", public + "/",
		"http://127.0.0.1:8123/done", "javascript:alert(1)", "data:text/html,x", "org.example.other:/done",
		"org.example.app://host/done", "org.example.app:done", appSite + "/" + strings.Repeat("a", 600)} {
		_, err := e.forwardedClient(fmt.Sprintf("203.0.113.%d", i)).BeginLogin(ctx, api.BeginLoginRequest{Client: client, IdentityHint: &hint, ReturnUrl: &bad})
		var re *rpc.Error
		if !errors.As(err, &re) || re.Code != 400 || !strings.HasPrefix(re.Message, "return_url: ") {
			t.Errorf("return_url %s: err = %v", bad, err)
		}
	}
	// A return_url of the redirect_uris of another audience is refused.
	if _, err := e.db.PutAudience(ctx, store.Audience{Name: "other-app", Alg: token.MLDSA44, MaxTTLMs: 3600000,
		RedirectURIs: []string{"https://other-app.example.local"}, CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	otherBack := "https://other-app.example.local/done"
	_, err := e.client("").BeginLogin(ctx, api.BeginLoginRequest{Client: client, IdentityHint: &hint, ReturnUrl: &otherBack})
	wantErr(t, "return_url of another audience", err, 400, "return_url: its origin or scheme is not in the redirect_uris of the client")

	back := "https://APP.example.local/?signed-in"
	r, err := e.client("").BeginLogin(ctx, api.BeginLoginRequest{Client: client, IdentityHint: &hint, ReturnUrl: &back})
	if err != nil {
		t.Fatal(err)
	}
	// The identity hint is known: the start link goes straight to LinkKeys.
	resp, page := e.loginDirect(e.browser(), r, aliceID, "Alice")
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("callback %d %q: %s", resp.StatusCode, resp.Header.Get("Location"), page)
	}
	code := redirectCode(t, resp.Header.Get("Location"), back)
	if p := e.pollCode(r.LoginId, 0, code); p.Status != "complete" || p.Credential == nil {
		t.Fatalf("poll = %+v", p)
	}
}

func TestReturnURLAppScheme(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	hint := "alice@example.local"
	back := "org.example.app:/done"
	r, err := e.client("").BeginLogin(ctx, api.BeginLoginRequest{Client: client, IdentityHint: &hint, ReturnUrl: &back})
	if err != nil {
		t.Fatalf("%s: %v", back, err)
	}
	resp, page := e.loginDirect(e.browser(), r, aliceID, "Alice")
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("callback %d %q: %s", resp.StatusCode, resp.Header.Get("Location"), page)
	}
	code := redirectCode(t, resp.Header.Get("Location"), back)
	if p := e.pollCode(r.LoginId, 0, code); p.Status != "complete" || p.Credential == nil {
		t.Fatalf("poll = %+v", p)
	}
}

// cookieOf gives the cookie name that resp sets, or nil.
func cookieOf(resp *http.Response, name string) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// identityCookieOf gives the cookie linkchain_identity that resp sets, or
// nil.
func identityCookieOf(resp *http.Response) *http.Cookie { return cookieOf(resp, "linkchain_identity") }

// accountCookieOf gives the cookie linkchain_account that resp sets, or nil.
func accountCookieOf(resp *http.Response) *http.Cookie { return cookieOf(resp, "linkchain_account") }

// wantRememberCookie checks that c sets value, with the attributes of the
// remembered identity and account: HttpOnly, Secure, SameSite=None, Path
// /login, and 400 days. The callback is a cross-site POST of the IDP, and
// the browser sends it only SameSite=None cookies.
func wantRememberCookie(t *testing.T, what string, c *http.Cookie, value string) {
	t.Helper()
	if c == nil || c.Value != value || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteNoneMode ||
		c.Path != "/login" || c.MaxAge != 400*24*60*60 {
		t.Fatalf("%s: cookie %+v, want %q", what, c, value)
	}
}

// cookie gives the value of the cookie name that the browser sends to
// /login/start, or "".
func (b *browser) cookie(name string) string {
	hu, _ := url.Parse(b.e.hs.URL)
	for _, c := range b.hc.Jar.Cookies(&url.URL{Scheme: "https", Host: hu.Host, Path: "/login/start"}) {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

// remembered gives the identity that the browser sends to /login/start, or
// "".
func (b *browser) remembered() string { return b.cookie("linkchain_identity") }

// rememberedAccount gives the account that the browser sends to /login, or
// "".
func (b *browser) rememberedAccount() string { return b.cookie("linkchain_account") }

var anotherRE = regexp.MustCompile(`<a href="(start\?another=1&amp;t=lst_[A-Za-z0-9_-]{43})">Use another identity</a>`)

// The browser remembers the identity that signed in, in a cookie with no
// authority. A web sign-in with it goes straight to LinkKeys, with no
// click; a CLI sign-in, choose_identity, and a domain that is not allowed
// show the page. POST /login/forget deletes the cookie (section 8.1).
func TestRememberedIdentity(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	back := appSite + "/done"
	begin := func(req api.BeginLoginRequest) api.BeginLoginResponse {
		t.Helper()
		r, err := e.client("").BeginLogin(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	web := api.BeginLoginRequest{Client: client, ReturnUrl: &back}
	cli := api.BeginLoginRequest{Client: client}
	yes := true
	choose := api.BeginLoginRequest{Client: client, ReturnUrl: &back, ChooseIdentity: &yes}
	status := func(r api.BeginLoginResponse) string {
		t.Helper()
		l, err := e.db.LoginByID(ctx, store.Hash(r.LoginId))
		if err != nil {
			t.Fatal(err)
		}
		return l.Status
	}
	// showsPage checks that the start link r shows the start page with the
	// empty identity field, and does not use the link.
	showsPage := func(what string, b *browser, startURL string, r api.BeginLoginResponse, not string) {
		t.Helper()
		resp, page := b.do("GET", startURL, nil)
		if resp.StatusCode != http.StatusOK || !strings.Contains(page, `<input id="identity" name="identity" value="" required`) ||
			!strings.Contains(page, "Continue to LinkKeys") || strings.Contains(page, not) || strings.Contains(page, "Use another identity") {
			t.Fatalf("%s: start page %d: %s", what, resp.StatusCode, page)
		}
		if s := status(r); s != store.LoginPending {
			t.Fatalf("%s: login %s, want pending", what, s)
		}
	}
	b := e.browser()

	t.Run("cookie set after the callback", func(t *testing.T) {
		r := begin(web)
		showsPage("no remembered identity", b, r.Url, r, "You sign in as")
		cb, err := e.d.Authorize(b.start(r.Url, "Alice@Example.Local"), aliceID, "Alice")
		if err != nil {
			t.Fatal(err)
		}
		resp, page := b.callback(cb)
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("callback %d: %s", resp.StatusCode, page)
		}
		redirectCode(t, resp.Header.Get("Location"), back)
		c := identityCookieOf(resp)
		if c == nil || c.Value != "alice@example.local" || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteNoneMode ||
			c.Path != "/login" || c.MaxAge != 400*24*60*60 {
			t.Fatalf("identity cookie %+v", c)
		}
		if got := b.remembered(); got != "alice@example.local" {
			t.Fatalf("remembered %q", got)
		}
		wantRememberCookie(t, "account", accountCookieOf(resp), aliceID+"@example.local")
		if got := b.rememberedAccount(); got != aliceID+"@example.local" {
			t.Fatalf("remembered account %q", got)
		}
	})

	t.Run("web sign-in with the cookie goes straight to LinkKeys", func(t *testing.T) {
		r := begin(web)
		resp := b.direct(r.Url)
		idp, err := url.Parse(resp.Header.Get("Location"))
		if err != nil || idp.Host != "idp.example.local" || idp.Query().Get("username") != "alice" {
			t.Fatalf("IDP URL %s", resp.Header.Get("Location"))
		}
		var binding *http.Cookie
		for _, c := range resp.Cookies() {
			if strings.HasPrefix(c.Name, "linkchain_login_") {
				binding = c
			}
		}
		if binding == nil || binding.Value == "" || binding.Path != "/login/callback" || !binding.HttpOnly || !binding.Secure ||
			binding.SameSite != http.SameSiteNoneMode {
			t.Fatalf("binding cookie %+v", binding)
		}
		l, err := e.db.LoginByID(ctx, store.Hash(r.LoginId))
		if err != nil || l.Status != store.LoginStarted || l.CookieHash != store.Hash(binding.Value) {
			t.Fatalf("login %+v, %v", l, err)
		}
		// The start link works one time.
		if resp, page := b.do("GET", r.Url, nil); resp.StatusCode != http.StatusGone || !strings.Contains(page, "This sign-in link was already used") {
			t.Fatalf("second GET %d: %s", resp.StatusCode, page)
		}
		cb, err := e.d.Authorize(idp.String(), aliceID, "Alice")
		if err != nil {
			t.Fatal(err)
		}
		resp, page := b.callback(cb)
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("callback %d: %s", resp.StatusCode, page)
		}
		code := redirectCode(t, resp.Header.Get("Location"), back)
		if p := e.pollCode(r.LoginId, 0, code); p.Status != "complete" || str(p.Subject) != "user:"+aliceID+"@example.local" {
			t.Fatalf("poll = %+v", p)
		}
	})

	t.Run("CLI sign-in with the cookie shows the page", func(t *testing.T) {
		r := begin(cli)
		resp, page := b.do("GET", r.Url, nil)
		for _, w := range []string{"You sign in as <strong>alice@example.local</strong>.",
			`<input type="hidden" name="identity" value="alice@example.local">`, "Continue to LinkKeys",
			`<form method="post" action="forget"><input type="hidden" name="t" value="` + startToken(r.Url) + `">`} {
			if resp.StatusCode != http.StatusOK || !strings.Contains(page, w) {
				t.Fatalf("start page %d: no %q: %s", resp.StatusCode, w, page)
			}
		}
		for _, c := range resp.Cookies() {
			if strings.HasPrefix(c.Name, "linkchain_login_") {
				t.Fatalf("binding cookie %+v before the click", c)
			}
		}
		if s := status(r); s != store.LoginPending {
			t.Fatalf("login %s, want pending", s)
		}
		// "Use another identity" shows the empty field.
		m := anotherRE.FindStringSubmatch(page)
		if m == nil {
			t.Fatalf("no link to use another identity: %s", page)
		}
		showsPage("another identity", b, public+"/login/"+html.UnescapeString(m[1]), r, "alice@example.local")
		// A sign-in with another identity replaces the cookie.
		cb, err := e.d.Authorize(b.start(r.Url, "bob@example.local"), bobID, "bob")
		if err != nil {
			t.Fatal(err)
		}
		resp, page = b.callback(cb)
		code := pageCodeRE.FindString(page)
		if c := identityCookieOf(resp); resp.StatusCode != http.StatusOK || code == "" || c == nil || c.Value != "bob@example.local" {
			t.Fatalf("callback %d, identity cookie %+v: %s", resp.StatusCode, c, page)
		}
		if got := b.remembered(); got != "bob@example.local" {
			t.Fatalf("remembered %q", got)
		}
	})

	t.Run("choose_identity shows the empty field", func(t *testing.T) {
		r := begin(choose)
		showsPage("choose_identity", b, r.Url, r, "bob@example.local")
		hint := "alice@example.local"
		_, err := e.client("").BeginLogin(ctx, api.BeginLoginRequest{Client: client, IdentityHint: &hint, ReturnUrl: &back, ChooseIdentity: &yes})
		wantErr(t, "choose_identity with identity_hint", err, 400, "choose_identity: not with an identity_hint")
	})

	t.Run("remembered domain not allowed", func(t *testing.T) {
		d := e.browser()
		hu, _ := url.Parse(e.hs.URL)
		d.hc.Jar.SetCookies(&url.URL{Scheme: "https", Host: hu.Host, Path: "/login"},
			[]*http.Cookie{{Name: "linkchain_identity", Value: "mallory@evil.example", Path: "/login", Secure: true}})
		r := begin(web)
		showsPage("domain not allowed", d, r.Url, r, "mallory@evil.example")
		// The cookie stays.
		if got := d.remembered(); got != "mallory@evil.example" {
			t.Fatalf("remembered %q", got)
		}
	})

	t.Run("forget", func(t *testing.T) {
		r := begin(cli)
		tok := startToken(r.Url)
		for _, h := range [][]string{{}, {"Origin", "https://evil.example"}, {"Origin", public, "Sec-Fetch-Site", "cross-site"}} {
			resp, page := b.do("POST", public+"/login/forget", url.Values{"t": {tok}}, h...)
			if resp.StatusCode != http.StatusForbidden || !strings.Contains(page, "did not come from the linkchain sign-in page") || identityCookieOf(resp) != nil ||
				accountCookieOf(resp) != nil {
				t.Fatalf("headers %q: status %d: %s", h, resp.StatusCode, page)
			}
		}
		if got := b.remembered(); got != "bob@example.local" {
			t.Fatalf("a refused post changed the cookie: remembered %q", got)
		}
		if got := b.rememberedAccount(); got != bobID+"@example.local" {
			t.Fatalf("a refused post changed the account cookie: %q", got)
		}
		resp, page := b.do("POST", public+"/login/forget", url.Values{"t": {tok}}, "Origin", public)
		c := identityCookieOf(resp)
		if resp.StatusCode != http.StatusOK || c == nil || c.MaxAge >= 0 || c.Path != "/login" ||
			!strings.Contains(page, "This device does not remember your identity now.") ||
			!strings.Contains(page, `<input id="identity" name="identity" value="" required`) || strings.Contains(page, "bob@example.local") {
			t.Fatalf("forget %d, cookie %+v: %s", resp.StatusCode, c, page)
		}
		if a := accountCookieOf(resp); a == nil || a.MaxAge >= 0 || a.Path != "/login" {
			t.Fatalf("forget: account cookie %+v, want deleted", a)
		}
		if got := b.remembered(); got != "" {
			t.Fatalf("remembered %q after forget", got)
		}
		if got := b.rememberedAccount(); got != "" {
			t.Fatalf("remembered account %q after forget", got)
		}
		// A web sign-in now shows the page.
		w := begin(web)
		showsPage("after forget", b, w.Url, w, "You sign in as")
		// With a start link that does not work now: a short page, with a
		// link back to the app.
		b.start(w.Url, "alice@example.local")
		resp, page = b.do("POST", public+"/login/forget", url.Values{"t": {startToken(w.Url)}}, "Origin", public)
		if resp.StatusCode != http.StatusOK || !strings.Contains(page, "<h1>linkchain forgot your identity</h1>") ||
			!strings.Contains(page, `<a href="`+back+`">Back to app</a>`) {
			t.Fatalf("forget with a used link %d: %s", resp.StatusCode, page)
		}
	})
}

// The identity cookie holds the identity of the LinkKeys request, not the
// handle claim: the handle is free text that the person sets (a display
// name, another name, or nothing). linkchain does not compare it, so it
// does not refuse a sign-in or change the cookie.
func TestRememberedIdentityNotHandle(t *testing.T) {
	e := setup(t)
	back := appSite + "/done"
	cases := []struct{ entered, handle, want string }{
		{"alice@example.local", "", "alice@example.local"},
		{"alice@example.local", "Alice Smith", "alice@example.local"},
		{"alice@example.local", "Bobby", "alice@example.local"},
		{"alice@example.local", "ALICE@Example.Local", "alice@example.local"},
		{"Example.Local", "Alice", "example.local"},
	}
	for _, c := range cases {
		b := e.browser()
		r, err := e.client("").BeginLogin(context.Background(), api.BeginLoginRequest{Client: client, ReturnUrl: &back})
		if err != nil {
			t.Fatal(err)
		}
		cb, err := e.d.Authorize(b.start(r.Url, c.entered), aliceID, c.handle)
		if err != nil {
			t.Fatal(err)
		}
		resp, page := b.callback(cb)
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("entered %q, handle %q: callback %d: %s", c.entered, c.handle, resp.StatusCode, page)
		}
		if ck := identityCookieOf(resp); ck == nil || ck.Value != c.want {
			t.Fatalf("entered %q, handle %q: identity cookie %+v, want %q", c.entered, c.handle, ck, c.want)
		}
		// The next web sign-in sends that identity to LinkKeys, with no click.
		next, err := e.client("").BeginLogin(context.Background(), api.BeginLoginRequest{Client: client, ReturnUrl: &back})
		if err != nil {
			t.Fatal(err)
		}
		idp, err := url.Parse(b.direct(next.Url).Header.Get("Location"))
		wantUser, _, _ := strings.Cut(c.want, "@")
		if c.want == "example.local" {
			wantUser = ""
		}
		if err != nil || idp.Query().Get("username") != wantUser {
			t.Fatalf("handle %q: IDP URL %s, want username %q", c.handle, idp, wantUser)
		}
	}
}

// On a shared computer, LinkKeys can still have the session of alice. The
// person selects "Use another identity" and gives bob@example.local, and
// LinkKeys sends back the account of alice with no prompt. When the request
// has a user, the browser remembers another identity, and the remembered
// account is the account that LinkKeys sent back, the callback refuses the
// sign-in (section 8.1). In all other cases the sign-in works.
func TestCallbackIdentityMismatch(t *testing.T) {
	ctx := context.Background()
	alice := "user:" + aliceID + "@example.local"
	bob := "user:" + bobID + "@example.local"
	aliceAccount, bobAccount := aliceID+"@example.local", bobID+"@example.local"
	// signIn runs a CLI sign-in in b: the person gives entered at the start,
	// and LinkKeys sends back the user userID with the handle claim handle.
	signIn := func(e env, b *browser, entered, userID, handle string) (api.BeginLoginResponse, *http.Response, string) {
		t.Helper()
		r, err := e.client("").BeginLogin(ctx, api.BeginLoginRequest{Client: client})
		if err != nil {
			t.Fatal(err)
		}
		cb, err := e.d.Authorize(b.start(r.Url, entered), userID, handle)
		if err != nil {
			t.Fatal(err)
		}
		resp, page := b.callback(cb)
		return r, resp, page
	}
	// completes checks that the sign-in r completed for subject, and that it
	// set the identity cookie to identity and the account cookie to account.
	completes := func(e env, what string, r api.BeginLoginResponse, resp *http.Response, page, subject, identity, account string) {
		t.Helper()
		code := pageCodeRE.FindString(page)
		if resp.StatusCode != http.StatusOK || code == "" {
			t.Fatalf("%s: callback %d: %s", what, resp.StatusCode, page)
		}
		if p := e.pollCode(r.LoginId, 0, code); p.Status != "complete" || p.Credential == nil || str(p.Subject) != subject {
			t.Fatalf("%s: poll = %+v", what, p)
		}
		wantRememberCookie(t, what+": identity", identityCookieOf(resp), identity)
		wantRememberCookie(t, what+": account", accountCookieOf(resp), account)
	}
	// remembers checks the cookies of b.
	remembers := func(what string, b *browser, identity, account string) {
		t.Helper()
		if got := b.remembered(); got != identity {
			t.Fatalf("%s: remembered %q, want %q", what, got, identity)
		}
		if got := b.rememberedAccount(); got != account {
			t.Fatalf("%s: remembered account %q, want %q", what, got, account)
		}
	}

	t.Run("same account, another identity", func(t *testing.T) {
		e := setup(t)
		cases := []struct {
			before, entered, handle, remembered string
		}{
			{"alice@example.local", "bob@example.local", "alice", "alice@example.local"},
			// The handle is not compared: a handle "bob" does not help.
			{"alice@example.local", "Bob@Example.Local", "bob", "alice@example.local"},
			{"alice@example.local", "carol@example.local", "", "alice@example.local"},
			// The remembered identity is only a domain.
			{"Example.Local", "bob@example.local", "Alice", "example.local"},
			// The page escapes the values.
			{"o'neil&co@example.local", "bob@example.local", "<b>alice</b>", "o'neil&co@example.local"},
		}
		if len(cases) == 0 {
			t.Fatal("no cases")
		}
		for _, c := range cases {
			b := e.browser()
			// alice signed in before on this computer.
			r, resp, page := signIn(e, b, c.before, aliceID, c.handle)
			completes(e, "before", r, resp, page, alice, c.remembered, aliceAccount)
			r, resp, page = signIn(e, b, c.entered, aliceID, c.handle)
			req := html.EscapeString(strings.ToLower(c.entered))
			rem := html.EscapeString(c.remembered)
			for _, w := range []string{
				"<h1>LinkKeys signed you in as the same account as before</h1>",
				"You asked for " + req + ", but LinkKeys sent back the account that last signed in on this browser (" + rem +
					"). LinkKeys probably still has that session.",
				"<p>Sign out of LinkKeys at example.local, then start the sign-in again in app. If " + req +
					" is really another name for the same account, select Forget this identity on this device on the sign-in page, then start again.</p>",
			} {
				if resp.StatusCode != http.StatusForbidden || !strings.Contains(page, w) {
					t.Fatalf("%q then %q: callback %d, no %q: %s", c.before, c.entered, resp.StatusCode, w, page)
				}
			}
			if strings.Contains(page, c.remembered) && c.remembered != rem || strings.Contains(page, "<b>alice</b>") || pageCodeRE.MatchString(page) {
				t.Fatalf("%q then %q: not escaped, or a code: %s", c.before, c.entered, page)
			}
			// Neither cookie changes.
			if ck, ac := identityCookieOf(resp), accountCookieOf(resp); ck != nil || ac != nil {
				t.Fatalf("%q then %q: cookies %+v, %+v", c.before, c.entered, ck, ac)
			}
			remembers("refused", b, c.remembered, aliceAccount)
			// The login failed, with no subject and no session, and poll-login
			// sees the failure.
			l, err := e.db.LoginByID(ctx, store.Hash(r.LoginId))
			if err != nil || l.Status != store.LoginFailed || l.Subject != "" || l.SID != "" {
				t.Fatalf("%q then %q: login %+v, %v", c.before, c.entered, l, err)
			}
			if p := e.poll(r.LoginId, 0); p.Status != "failed" || p.Credential != nil || p.Subject != nil {
				t.Fatalf("%q then %q: poll = %+v", c.before, c.entered, p)
			}
		}
		if n := strings.Count(e.logs.String(), `"msg":"sign-in refused","code":"identity_mismatch","client":"app","domain":"example.local"`); n != len(cases) {
			t.Fatalf("%d log lines of identity_mismatch, want %d: %s", n, len(cases), e.logs.String())
		}
		// Only the sign-ins before have a session; the refused ones have none.
		now := time.Now().UnixMilli()
		if n, err := e.db.EndSubjectSessions(ctx, alice, now); err != nil || n != int64(len(cases)) {
			t.Fatalf("sessions of alice: %d, %v; want %d", n, err, len(cases))
		}
	})

	t.Run("forget, then the same account with another name", func(t *testing.T) {
		e := setup(t)
		b := e.browser()
		r, resp, page := signIn(e, b, "alice@example.local", aliceID, "Alice")
		completes(e, "alice", r, resp, page, alice, "alice@example.local", aliceAccount)
		if _, resp, _ := signIn(e, b, "al@example.local", aliceID, "Alice"); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("another name: callback %d, want 403", resp.StatusCode)
		}
		if resp, _ := b.do("POST", public+"/login/forget", url.Values{}, "Origin", public); resp.StatusCode != http.StatusOK {
			t.Fatalf("forget %d", resp.StatusCode)
		}
		remembers("after forget", b, "", "")
		r, resp, page = signIn(e, b, "al@example.local", aliceID, "Alice")
		completes(e, "another name after forget", r, resp, page, alice, "al@example.local", aliceAccount)
	})

	t.Run("another account, another identity", func(t *testing.T) {
		e := setup(t)
		b := e.browser()
		r, resp, page := signIn(e, b, "alice@example.local", aliceID, "Alice")
		completes(e, "alice", r, resp, page, alice, "alice@example.local", aliceAccount)
		// The handle is not compared: a handle "alice" does not refuse.
		r, resp, page = signIn(e, b, "bob@example.local", bobID, "alice")
		completes(e, "bob", r, resp, page, bob, "bob@example.local", bobAccount)
		remembers("bob", b, "bob@example.local", bobAccount)
	})

	t.Run("same identity", func(t *testing.T) {
		e := setup(t)
		b := e.browser()
		r, resp, page := signIn(e, b, "alice@example.local", aliceID, "Alice")
		completes(e, "first", r, resp, page, alice, "alice@example.local", aliceAccount)
		for _, entered := range []string{"alice@example.local", "ALICE@Example.Local"} {
			r, resp, page = signIn(e, b, entered, aliceID, "Tod")
			completes(e, entered, r, resp, page, alice, "alice@example.local", aliceAccount)
		}
		remembers("same identity", b, "alice@example.local", aliceAccount)
	})

	t.Run("no cookies", func(t *testing.T) {
		e := setup(t)
		b := e.browser()
		// Also with no handle claim: LinkKeys can keep it back.
		r, resp, page := signIn(e, b, "bob@example.local", aliceID, "")
		completes(e, "no cookies", r, resp, page, alice, "bob@example.local", aliceAccount)
		remembers("no cookies", b, "bob@example.local", aliceAccount)
	})

	t.Run("domain only", func(t *testing.T) {
		e := setup(t)
		b := e.browser()
		r, resp, page := signIn(e, b, "alice@example.local", aliceID, "Alice")
		completes(e, "alice", r, resp, page, alice, "alice@example.local", aliceAccount)
		// The request has no user: the same account does not refuse.
		r, resp, page = signIn(e, b, "Example.Local", aliceID, "bob")
		completes(e, "domain only", r, resp, page, alice, "example.local", aliceAccount)
		remembers("domain only", b, "example.local", aliceAccount)
	})
}

// The person who signs in gets the code, not the program that started the
// login. Without the code, a sign-in link sent to another person is useless.
func TestWrongCodeFailsLogin(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	r := e.begin("alice@example.local")
	_, _, page := e.login(e.browser(), r, aliceID, "Alice")
	code := pageCodeRE.FindString(page)
	if p := e.poll(r.LoginId, 0); p.Status != "needs_code" || p.Credential != nil {
		t.Fatalf("poll without code = %+v", p)
	}
	if p := e.pollCode(r.LoginId, 0, "lcd_"+strings.Repeat("A", 43)); p.Status != "failed" || p.Credential != nil {
		t.Fatalf("wrong code = %+v", p)
	}
	if p := e.pollCode(r.LoginId, 0, code); p.Status != "failed" || p.Credential != nil {
		t.Fatalf("right code after a wrong one = %+v", p)
	}
	// The session of the failed sign-in ended.
	l, err := e.db.LoginByID(ctx, store.Hash(r.LoginId))
	if err != nil {
		t.Fatal(err)
	}
	if sess, err := e.db.GetSession(ctx, l.SID); err != nil || sess.EndedMs == nil {
		t.Fatalf("session = %+v, %v; want ended", sess, err)
	}
}

// The code works one time, until the login expires: the code page says
// for how long.
func TestCodeExpires(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	defer e.offset.Store(0)
	login := func() (api.BeginLoginResponse, string, store.Login) {
		t.Helper()
		e.offset.Store(0)
		r := e.begin("alice@example.local")
		_, resp, page := e.login(e.browser(), r, aliceID, "Alice")
		code := pageCodeRE.FindString(page)
		if resp.StatusCode != 200 || code == "" || !strings.Contains(page, "The code works one time, for the next 10 minutes.") {
			t.Fatalf("callback %d: %s", resp.StatusCode, page)
		}
		l, err := e.db.LoginByID(ctx, store.Hash(r.LoginId))
		if err != nil {
			t.Fatal(err)
		}
		return r, code, l
	}

	// 5 s before the expiry, the code works.
	r, code, l := login()
	e.offset.Store(l.ExpiresMs - time.Now().UnixMilli() - 5000)
	if p := e.pollCode(r.LoginId, 0, code); p.Status != "complete" || p.Credential == nil {
		t.Fatalf("poll before the expiry = %+v", p)
	}

	// At the expiry, the code fails, and the session of the login ends.
	r, code, l = login()
	e.offset.Store(l.ExpiresMs - time.Now().UnixMilli())
	if p := e.pollCode(r.LoginId, 0, code); p.Status != "failed" || p.Credential != nil {
		t.Fatalf("poll at the expiry = %+v", p)
	}
	if p := e.poll(r.LoginId, 0); p.Status != "failed" {
		t.Fatalf("poll without code after the expiry = %+v", p)
	}
	if sess, err := e.db.GetSession(ctx, l.SID); err != nil || sess.EndedMs == nil {
		t.Fatalf("session = %+v, %v; want ended", sess, err)
	}
	if !strings.Contains(e.logs.String(), `"msg":"sign-in refused","code":"code_expired","sub":"user:`+aliceID+`@example.local"`) {
		t.Fatalf("no log line of the expired code: %s", e.logs.String())
	}
}

// credentialKey gives the credential_key of a new ML-KEM-768 key pair.
func credentialKey(t *testing.T) string {
	t.Helper()
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(dk.EncapsulationKey().Bytes())
}

// begin-login refuses a credential_key that is not an ML-KEM-768
// encapsulation key in base64url without padding. A good key stays with the
// login until the login is delivered, fails, or expires; with it, poll-login
// gives only sealed_credential. (The tokensource module opens it.)
func TestCredentialKey(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	defer e.offset.Store(0)
	hint := "alice@example.local"
	begin := func(key string) (api.BeginLoginResponse, error) {
		return e.client("").BeginLogin(ctx, api.BeginLoginRequest{Client: client, IdentityHint: &hint, CredentialKey: &key})
	}
	key := credentialKey(t)
	raw, _ := base64.RawURLEncoding.DecodeString(key)
	for name, tc := range map[string]struct{ key, text string }{
		"empty":           {"", "credential_key: not an ML-KEM-768 encapsulation key"},
		"padded":          {key + "=", "credential_key: not base64url without padding"},
		"not url":         {"+" + key[1:], "credential_key: not base64url without padding"},
		"short":           {base64.RawURLEncoding.EncodeToString(raw[:len(raw)-1]), "credential_key: not an ML-KEM-768 encapsulation key"},
		"bad coefficient": {base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, len(raw))), "credential_key: not an ML-KEM-768 encapsulation key"},
	} {
		_, err := begin(tc.key)
		wantErr(t, name, err, 400, tc.text)
	}
	login := func(id string) store.Login {
		t.Helper()
		l, err := e.db.LoginByID(ctx, store.Hash(id))
		if err != nil {
			t.Fatal(err)
		}
		return l
	}

	// The key stays with the login, and leaves the database at the expiry.
	r, err := begin(key)
	if err != nil {
		t.Fatal(err)
	}
	if l := login(r.LoginId); l.CredentialKey != key {
		t.Fatalf("stored key %q, want %q", l.CredentialKey, key)
	}
	e.offset.Store(int64(r.ExpiresMs) - time.Now().UnixMilli())
	if p := e.poll(r.LoginId, 0); p.Status != "failed" || p.Credential != nil || p.SealedCredential != nil {
		t.Fatalf("poll after the expiry = %+v", p)
	}
	if l := login(r.LoginId); l.CredentialKey != "" {
		t.Fatalf("an expired login keeps its credential key")
	}
	e.offset.Store(0)

	// A failed login keeps no key.
	r, err = begin(credentialKey(t))
	if err != nil {
		t.Fatal(err)
	}
	e.login(e.browser(), r, aliceID, "Alice")
	if p := e.pollCode(r.LoginId, 0, "lcd_"+strings.Repeat("A", 43)); p.Status != "failed" || p.SealedCredential != nil {
		t.Fatalf("wrong code = %+v", p)
	}
	if l := login(r.LoginId); l.Status != store.LoginFailed || l.CredentialKey != "" {
		t.Fatalf("a failed login keeps its credential key: %+v", l)
	}

	// The delivery gives only the sealed credential, one time, and the key
	// leaves the database.
	key = credentialKey(t)
	r, err = begin(key)
	if err != nil {
		t.Fatal(err)
	}
	_, resp, page := e.login(e.browser(), r, aliceID, "Alice")
	code := pageCodeRE.FindString(page)
	if resp.StatusCode != 200 || code == "" {
		t.Fatalf("callback %d: %s", resp.StatusCode, page)
	}
	if p := e.poll(r.LoginId, 0); p.Status != "needs_code" || p.Credential != nil || p.SealedCredential != nil {
		t.Fatalf("poll without code = %+v", p)
	}
	p := e.pollCode(r.LoginId, 0, code)
	if p.Status != "complete" || p.Credential != nil || p.SealedCredential == nil || p.ExpiresMs == nil ||
		str(p.Subject) != "user:"+aliceID+"@example.local" {
		t.Fatalf("poll = %+v", p)
	}
	sealed, err := base64.RawURLEncoding.Strict().DecodeString(*p.SealedCredential)
	if err != nil || len(sealed) <= mlkem.CiphertextSize768+12+16 {
		t.Fatalf("sealed_credential of %d bytes, %v", len(sealed), err)
	}
	if l := login(r.LoginId); l.Status != store.LoginDelivered || l.CredentialKey != "" {
		t.Fatalf("a delivered login keeps its credential key: %+v", l)
	}
	if again := e.pollCode(r.LoginId, 0, code); again.Status != "complete" || again.Credential != nil || again.SealedCredential != nil {
		t.Fatalf("second poll = %+v", again)
	}
	if !strings.Contains(e.logs.String(), `"msg":"credential delivered","sub":"user:`+aliceID+`@example.local","client":"app"`) ||
		strings.Contains(e.logs.String(), *p.SealedCredential) {
		t.Fatalf("log of the delivery: %s", e.logs.String())
	}
}

// The pages of a sign-in name the app and the current step, say what to
// do, and never have the login_id or a token.
func TestSignInPages(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	var pages []string
	have := func(what string, resp *http.Response, page string, status int, want ...string) {
		t.Helper()
		pages = append(pages, page)
		if resp.StatusCode != status {
			t.Fatalf("%s: status %d, want %d: %s", what, resp.StatusCode, status, page)
		}
		for _, w := range want {
			if !strings.Contains(page, w) {
				t.Errorf("%s: no %q in the page: %s", what, w, page)
			}
		}
		csp := resp.Header.Get("Content-Security-Policy")
		if !strings.Contains(csp, "style-src 'sha256-") || !strings.Contains(csp, "frame-ancestors 'none'") ||
			resp.Header.Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: CSP %q", what, csp)
		}
	}

	// A start with a return_url and no identity hint.
	back := appSite + "/done"
	r, err := e.client("").BeginLogin(ctx, api.BeginLoginRequest{Client: client, ReturnUrl: &back})
	if err != nil {
		t.Fatal(err)
	}
	b := e.browser()
	resp, page := b.do("GET", r.Url, nil)
	have("start", resp, page, 200, `<span class="app">app</span> wants you to sign in with LinkKeys`,
		`you go back to <span class="origin">https://app.example.local</span>.`,
		`<li aria-current="step"><span class="n">Step 1</span><span>Confirm here</span></li>`, `name="identity"`, "Continue to LinkKeys")
	resp, page = b.do("POST", public+"/login/start", url.Values{"t": {startToken(r.Url)}, "identity": {"eve@evil.example"}}, "Origin", public)
	have("domain not allowed", resp, page, http.StatusForbidden, "People of evil.example cannot sign in to app yet.",
		"Ask the admin of linkchain to add evil.example.", `value="eve@evil.example"`, "Continue to LinkKeys")
	// The callback in another browser: the page links back to the app.
	cb, err := e.d.Authorize(b.start(r.Url, "alice@example.local"), aliceID, "Alice")
	if err != nil {
		t.Fatal(err)
	}
	resp, page = e.browser().callback(cb)
	have("other browser", resp, page, http.StatusForbidden, "<h2>What to do</h2>",
		"Start the sign-in again in app, and finish it in this browser.",
		`<li aria-current="step"><span class="n">Step 2</span><span>Sign in at LinkKeys</span></li>`,
		`<a href="`+back+`">Back to app</a>`)

	// A sign-in with a code.
	r2 := e.begin("alice@example.local")
	_, resp, page = e.login(e.browser(), r2, aliceID, "Alice")
	code := pageCodeRE.FindString(page)
	have("code", resp, page, 200, "Go back to app and paste this code.", `aria-label="sign-in code"`,
		groupedCode(code), `data-code="`+code+`"`,
		`<li aria-current="step"><span class="n">Step 3</span><span>Back to app</span></li>`)
	nonce := strings.TrimSuffix(strings.TrimPrefix(regexp.MustCompile(`'nonce-[^']+'`).FindString(resp.Header.Get("Content-Security-Policy")), "'nonce-"), "'")
	if nonce == "" || !strings.Contains(page, `<script nonce="`+nonce+`">`) {
		t.Errorf("the script has not the nonce %q of the CSP", nonce)
	}
	p := e.pollCode(r2.LoginId, 0, code)
	if p.Status != "complete" || p.Credential == nil {
		t.Fatalf("poll = %+v", p)
	}

	if len(pages) != 4 {
		t.Fatalf("%d pages", len(pages))
	}
	for i, page := range pages {
		for name, secret := range map[string]string{"login_id": r.LoginId, "second login_id": r2.LoginId, "credential": *p.Credential} {
			if strings.Contains(page, secret) {
				t.Errorf("page %d has the %s", i, name)
			}
		}
	}
}

// begin-login: at most 10 each minute and 100 each hour for each client IP
// (section 8.4).
func TestRateLimit(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	begin := func() error {
		_, err := e.client("").BeginLogin(ctx, api.BeginLoginRequest{Client: client})
		return err
	}
	at := func(d time.Duration) { e.offset.Store(d.Milliseconds()) }
	for minute := range 10 {
		at(time.Duration(minute) * 61 * time.Second)
		for i := range 10 {
			if err := begin(); err != nil {
				t.Fatalf("minute %d, start %d: %v", minute, i, err)
			}
		}
		if minute == 0 {
			wantErr(t, "11th start in one minute", begin(), 429, "rate_limited: too many sign-ins")
		}
	}
	// 100 starts in the last hour: a new minute does not help.
	at(10 * 61 * time.Second)
	wantErr(t, "101st start in one hour", begin(), 429, "rate_limited: too many sign-ins")
	// One hour after the first minute, its 10 starts no longer count.
	at(time.Hour + time.Second)
	if err := begin(); err != nil {
		t.Fatalf("after one hour: %v", err)
	}
	if !strings.Contains(e.logs.String(), `"msg":"begin-login refused","code":"rate_limited","ip":"127.0.0.1"`) {
		t.Fatalf("no log line of the refusal: %s", e.logs.String())
	}
}

// X-Forwarded-For counts only from a trusted proxy, read from the right.
func TestRateLimitClientIP(t *testing.T) {
	ctx := context.Background()
	fill := func(t *testing.T, c *api.TokenClient) {
		t.Helper()
		for i := range 10 {
			if _, err := c.BeginLogin(ctx, api.BeginLoginRequest{Client: client}); err != nil {
				t.Fatalf("start %d: %v", i, err)
			}
		}
		_, err := c.BeginLogin(ctx, api.BeginLoginRequest{Client: client})
		wantErr(t, "11th start", err, 429, "rate_limited")
	}
	t.Run("trusted proxy", func(t *testing.T) {
		e := setupWith(t, options{trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}})
		fill(t, e.forwardedClient("203.0.113.5"))
		// A client cannot add addresses on the left to get a new count.
		_, err := e.forwardedClient("198.51.100.1, 203.0.113.5").BeginLogin(ctx, api.BeginLoginRequest{Client: client})
		wantErr(t, "spoofed left address", err, 429, "rate_limited")
		// A trusted proxy on the right is skipped.
		_, err = e.forwardedClient("203.0.113.5, 127.0.0.2").BeginLogin(ctx, api.BeginLoginRequest{Client: client})
		wantErr(t, "behind two proxies", err, 429, "rate_limited")
		// Another client has its own count.
		if _, err := e.forwardedClient("203.0.113.6").BeginLogin(ctx, api.BeginLoginRequest{Client: client}); err != nil {
			t.Fatalf("other client: %v", err)
		}
	})
	t.Run("untrusted peer", func(t *testing.T) {
		e := setup(t)
		fill(t, e.forwardedClient("203.0.113.5"))
		_, err := e.forwardedClient("203.0.113.6").BeginLogin(ctx, api.BeginLoginRequest{Client: client})
		wantErr(t, "X-Forwarded-For of an untrusted peer", err, 429, "rate_limited")
	})
}

// A request body over 64 KB is refused before decoding (section 8.4).
func TestBodyLimit(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	_, err := e.client("").BeginLogin(ctx, api.BeginLoginRequest{Client: strings.Repeat("a", 65<<10)})
	wantErr(t, "body over 64 KB", err, 413, "request body larger than 65536 bytes")
	// A body under the limit is decoded: its client is not an audience.
	_, err = e.client("").BeginLogin(ctx, api.BeginLoginRequest{Client: strings.Repeat("a", 60<<10)})
	wantErr(t, "body under 64 KB", err, 404, "unknown_audience")
	// A chunked body (no length) over the limit is refused too.
	req, _ := http.NewRequest("POST", e.hs.URL+"/rpc/TokenService/begin-login", io.MultiReader(strings.NewReader(strings.Repeat("a", 65<<10))))
	req.ContentLength = -1
	resp, err := e.hs.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 400 || !strings.Contains(string(body), "too large") {
		t.Fatalf("chunked body over 64 KB: %d %s", resp.StatusCode, body)
	}
}

// end-session ends the session of a person's credential; after it,
// who-am-i with that credential fails because the session ended.
func TestEndSession(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	p := e.signIn()
	cred := e.client(*p.Credential)
	if _, err := cred.WhoAmI(ctx, api.WhoAmIRequest{}); err != nil {
		t.Fatalf("who-am-i before end-session: %v", err)
	}
	if _, err := cred.EndSession(ctx, api.EndSessionRequest{}); err != nil {
		t.Fatal(err)
	}
	_, err := cred.WhoAmI(ctx, api.WhoAmIRequest{})
	wantErr(t, "who-am-i after end-session", err, 401, "session_ended: the session of the credential has ended")
	_, err = cred.EndSession(ctx, api.EndSessionRequest{})
	wantErr(t, "second end-session", err, 401, "session_ended")
	if !strings.Contains(e.logs.String(), `"msg":"session ended","sub":"user:`+aliceID+`@example.local"`) {
		t.Fatalf("no log line of the end: %s", e.logs.String())
	}

	// Another session of the same person stays active.
	q := e.signIn()
	if _, err := e.client(*q.Credential).WhoAmI(ctx, api.WhoAmIRequest{}); err != nil {
		t.Fatalf("who-am-i of a new session: %v", err)
	}
	// Only a person's credential can end a session.
	svc := e.keys.Token(t, public, "service:worker", client)
	_, err = e.client(svc).EndSession(ctx, api.EndSessionRequest{})
	wantErr(t, "end-session with an audience token", err, 403, "only a person's credential can end its session")
	_, err = e.client("").EndSession(ctx, api.EndSessionRequest{})
	wantErr(t, "anonymous end-session", err, 401, "bearer token required")
}

// The exp of a credential is the session end: the idle end, and never past
// the max end (section 4.5).
func TestCredentialExpNeverPastMax(t *testing.T) {
	e := setupWith(t, options{idle: 48 * time.Hour, max: time.Hour})
	ctx := context.Background()
	p := e.signIn()
	c := e.verifyCredential(*p.Credential)
	sess, err := e.db.GetSession(ctx, c.Sid)
	if err != nil {
		t.Fatal(err)
	}
	if sess.MaxEndMs-sess.StartedMs != time.Hour.Milliseconds() || sess.IdleEndMs != sess.MaxEndMs {
		t.Fatalf("session = %+v: the idle end must stop at the max end", sess)
	}
	if c.Exp*1000 > sess.MaxEndMs || c.Exp != sess.MaxEndMs/1000 || *p.ExpiresMs != uint64(c.Exp)*1000 {
		t.Fatalf("exp %d, expires_ms %d: past the max end %d", c.Exp, *p.ExpiresMs, sess.MaxEndMs)
	}
	who, err := e.client(*p.Credential).WhoAmI(ctx, api.WhoAmIRequest{})
	if err != nil || int64(who.ExpiresMs) > sess.MaxEndMs {
		t.Fatalf("who-am-i = %+v, %v", who, err)
	}
	// After the max end, the session is over: within the 60-second leeway
	// of the token, who-am-i still fails.
	e.offset.Store(sess.MaxEndMs - time.Now().UnixMilli() + 1000)
	_, err = e.client(*p.Credential).WhoAmI(ctx, api.WhoAmIRequest{})
	wantErr(t, "who-am-i after the max end", err, 401, "session_ended")
}

// who-am-i takes any token of linkchain and verifies it for its audience.
func TestWhoAmI(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	tok := e.keys.Token(t, public, "service:worker", client, "x:read", "y:write")
	who, err := e.client(tok).WhoAmI(ctx, api.WhoAmIRequest{})
	if err != nil || who.Subject != "service:worker" || who.Audience != client || strings.Join(who.Scope, " ") != "x:read y:write" || who.Name != nil {
		t.Fatalf("who-am-i = %+v, %v", who, err)
	}
	_, err = e.client(e.keys.Token(t, public, "service:worker", "nothing")).WhoAmI(ctx, api.WhoAmIRequest{})
	wantErr(t, "unknown audience", err, 401, `credential_invalid: unknown audience "nothing"`)
	_, err = e.client(e.keys.Token(t, "https://other.example.local", "service:worker", client)).WhoAmI(ctx, api.WhoAmIRequest{})
	wantErr(t, "other issuer", err, 401, "credential_invalid: token: wrong issuer")
	other := testenv.NewKeys(t)
	_, err = e.client(other.Token(t, public, "service:worker", client)).WhoAmI(ctx, api.WhoAmIRequest{})
	wantErr(t, "unknown key", err, 401, "credential_invalid: token: unknown kid")
	// A person's credential needs its session.
	_, err = e.client(e.keys.Token(t, public, "user:"+aliceID+"@example.local", server.Audience)).WhoAmI(ctx, api.WhoAmIRequest{})
	wantErr(t, "credential with no sid", err, 401, "credential_invalid: a person's credential has no sid")
	_, err = e.client("").WhoAmI(ctx, api.WhoAmIRequest{})
	wantErr(t, "anonymous who-am-i", err, 401, "bearer token required")
}

// CORS headers go only to the origins in the redirect_uris of the
// audiences (section 8.2).
func TestCORS(t *testing.T) {
	e := setup(t)
	b := e.browser()
	resp, _ := b.do("OPTIONS", public+"/rpc/TokenService/begin-login", nil, "Origin", appSite,
		"Access-Control-Request-Method", "POST", "Access-Control-Request-Headers", "content-type")
	if resp.StatusCode != http.StatusNoContent || resp.Header.Get("Access-Control-Allow-Origin") != appSite ||
		resp.Header.Get("Access-Control-Allow-Methods") != "POST" || !strings.Contains(resp.Header.Get("Access-Control-Allow-Headers"), "Authorization") {
		t.Fatalf("preflight of %s: %d %v", appSite, resp.StatusCode, resp.Header)
	}
	resp, _ = b.do("OPTIONS", public+"/rpc/TokenService/begin-login", nil, "Origin", "https://evil.example",
		"Access-Control-Request-Method", "POST")
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("preflight of another origin: %d %v", resp.StatusCode, resp.Header)
	}
	for origin, want := range map[string]string{appSite: appSite, "https://evil.example": "", public: ""} {
		c := rpc.NewClient(e.hs.URL, nil)
		c.HTTP = &http.Client{Transport: originTransport{e.hs.Client().Transport, origin, &resp}}
		if _, err := api.NewTokenClient(c).BeginLogin(context.Background(), api.BeginLoginRequest{Client: client}); err != nil {
			t.Fatal(err)
		}
		if got := resp.Header.Get("Access-Control-Allow-Origin"); got != want {
			t.Errorf("origin %s: Access-Control-Allow-Origin %q, want %q", origin, got, want)
		}
	}
}

// originTransport sets Origin and keeps the last response.
type originTransport struct {
	base   http.RoundTripper
	origin string
	last   **http.Response
}

func (o originTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Origin", o.origin)
	resp, err := o.base.RoundTrip(r)
	*o.last = resp
	return resp, err
}
