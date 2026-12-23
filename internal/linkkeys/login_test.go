package linkkeys_test

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/catalystcommunity/linkchain/internal/fakelk"
	lk "github.com/catalystcommunity/linkchain/internal/linkkeys"
)

func TestParseIdentity(t *testing.T) {
	good := map[string]lk.Identity{
		"alice@Example.Local":   {Username: "alice", Domain: "example.local"},
		" example.local ":       {Domain: "example.local"},
		"a.b@localhost:8443":    {Username: "a.b", Domain: "localhost:8443"},
		"Bob+x@sub.example.org": {Username: "Bob+x", Domain: "sub.example.org"},
	}
	for in, want := range good {
		got, err := lk.ParseIdentity(in)
		if err != nil || got != want {
			t.Errorf("ParseIdentity(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "a@b@c.d", "@example.local", "alice@", "alice@localhost", "https://x.y", "a b@x.y",
		"alice@x.y/path", "alice@-x.y", "alice@x.y:0", "alice@x.y:70000", ".a@x.y", "ä@x.y"} {
		if _, err := lk.ParseIdentity(in); err == nil {
			t.Errorf("ParseIdentity(%q) accepted", in)
		}
	}
}

type env struct {
	d *fakelk.Domain
	c *lk.Client
}

func setup(t *testing.T) env {
	d := fakelk.New(t, "example.local")
	rt := d.Runtime()
	return env{d, &lk.Client{RP: lk.NewRpClient(rt.Transport()), RPDomain: rt.RPDomain, DNS: d}}
}

// begin begins a login of alice and gives the authorize request as a GET
// URL.
func (e env) begin(t *testing.T) (string, lk.Pending) {
	t.Helper()
	a, p, err := e.c.Begin(context.Background(), lk.Identity{Username: "alice", Domain: "example.local"}, "https://linkchain.example.local/login/callback")
	if err != nil {
		t.Fatal(err)
	}
	return a.URL(), p
}

// token is the encrypted token of the callback form that the IDP posts.
// The callback URL never has it.
func token(t *testing.T, cb fakelk.Callback) string {
	t.Helper()
	u, err := url.Parse(cb.URL)
	if err != nil || u.Query().Has("encrypted_token") {
		t.Fatalf("callback URL %q has the token", cb.URL)
	}
	return cb.Form.Get("encrypted_token")
}

func code(err error) string {
	var le *lk.LoginError
	if errors.As(err, &le) {
		return le.Code
	}
	return ""
}

func TestBeginAndComplete(t *testing.T) {
	e := setup(t)
	idp, p := e.begin(t)
	u, _ := url.Parse(idp)
	q := u.Query()
	if u.Host != "idp.example.local" || u.Path != "/lk/auth/authorize" || q.Get("username") != "alice" ||
		q.Get("relying_party") != "example.local" || q.Get("nonce") != p.Nonce || !strings.Contains(q.Get("callback_url"), "lk_state="+p.State) {
		t.Fatalf("redirect = %s", idp)
	}
	if p.APIBase != "https://idp.example.local/lk" {
		t.Fatalf("api base = %s", p.APIBase)
	}
	cb, err := e.d.Authorize(idp, "u-1", "Alice")
	if err != nil {
		t.Fatal(err)
	}
	v, err := e.c.Complete(context.Background(), p, token(t, cb))
	if err != nil {
		t.Fatal(err)
	}
	if v.UserID != "u-1" || v.Domain != "example.local" || v.Handle != "Alice" {
		t.Fatalf("verified = %+v", v)
	}
}

// A request that fits in a URL is a redirect. A longer one, as an ML-DSA
// signed request is, must go to the IDP as a form POST with the same
// fields.
func TestAuthorizeRedirectOrPost(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	id := lk.Identity{Username: "alice", Domain: "example.local"}
	short, _, err := e.c.Begin(ctx, id, "https://linkchain.example.local/login/callback")
	if err != nil || !short.Redirect() || len(short.URL()) > lk.MaxRedirectURL {
		t.Fatalf("short request %+v, %v: want a redirect", short, err)
	}
	e.d.LongRequest = 4500
	long, p, err := e.c.Begin(ctx, id, "https://linkchain.example.local/login/callback")
	if err != nil || long.Redirect() {
		t.Fatalf("long request %+v, %v: want a form post", long, err)
	}
	if long.Action != "https://idp.example.local/lk/auth/authorize" || len(long.Form.Get("signed_request")) != 4500 ||
		long.Form.Get("username") != "alice" || long.Form.Get("nonce") != p.Nonce {
		t.Fatalf("form post %s %v", long.Action, long.Form)
	}
	cb, err := e.d.AuthorizeForm(long.Action, long.Form, "example.local", "u-1", "Alice")
	if err != nil {
		t.Fatal(err)
	}
	if v, err := e.c.Complete(ctx, p, token(t, cb)); err != nil || v.UserID != "u-1" {
		t.Fatalf("verified = %+v, %v", v, err)
	}
}

func TestCompleteChecks(t *testing.T) {
	cases := map[string]struct {
		setup func(*env, *lk.Pending)
		want  string
	}{
		"unverified": {func(e *env, _ *lk.Pending) { e.d.Unverified = true }, "assertion-unverified"},
		"audience": {func(e *env, _ *lk.Pending) {
			e.d.Tamper = func(a *lk.IdentityAssertion) { a.Audience = "evil.example" }
		}, "audience-mismatch"},
		"nonce":     {func(_ *env, p *lk.Pending) { p.Nonce = "other" }, "nonce-mismatch"},
		"domain":    {func(e *env, _ *lk.Pending) { e.d.Tamper = func(a *lk.IdentityAssertion) { a.Domain = "other.example" } }, "domain-mismatch"},
		"expired":   {func(e *env, _ *lk.Pending) { e.c.Now = func() time.Time { return time.Now().Add(time.Hour) } }, "invalid-assertion-time"},
		"future":    {func(e *env, _ *lk.Pending) { e.c.Now = func() time.Time { return time.Now().Add(-time.Hour) } }, "invalid-assertion-time"},
		"no handle": {func(e *env, _ *lk.Pending) { e.d.Tamper = func(a *lk.IdentityAssertion) { a.AuthorizedClaims = nil } }, "unauthorized-claim"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			idp, p := e.begin(t)
			cb, err := e.d.Authorize(idp, "u-1", "alice")
			if err != nil {
				t.Fatal(err)
			}
			tc.setup(&e, &p)
			_, err = e.c.Complete(context.Background(), p, token(t, cb))
			if code(err) != tc.want {
				t.Fatalf("err = %v, want %s", err, tc.want)
			}
		})
	}
}

func TestMissingHandle(t *testing.T) {
	e := setup(t)
	idp, p := e.begin(t)
	cb, _ := e.d.Authorize(idp, "u-1", "")
	v, err := e.c.Complete(context.Background(), p, token(t, cb))
	if err != nil || v.UserID != "u-1" || v.Handle != "" {
		t.Fatalf("v = %+v, err = %v", v, err)
	}
}

func TestCallbackURL(t *testing.T) {
	e := setup(t)
	for _, cb := range []string{"http://linkchain.example.local/cb", "https://evil.example/cb", "https://linkchain.example.local/cb?lk_state=x",
		"https://u:p@linkchain.example.local/cb", "https://notexample.local/cb", "https://linkchain.example.local/cb#f"} {
		if _, _, err := e.c.Begin(context.Background(), lk.Identity{Domain: "example.local"}, cb); code(err) != "invalid-callback" {
			t.Errorf("Begin(%s) err = %v", cb, err)
		}
	}
}

func TestTransportPin(t *testing.T) {
	e := setup(t)
	rt := e.d.Runtime()
	ctx := context.Background()
	bad := rt.Transport()
	bad.Fingerprints = []string{strings.Repeat("0", 64)}
	if _, err := lk.NewRpClient(bad).SignRequest(ctx, lk.RpSignRequest{CallbackUrl: "https://x.example.local", Nonce: "n"}); err == nil || !strings.Contains(err.Error(), "not pinned") {
		t.Fatalf("wrong pin err = %v", err)
	}
	key := rt.Transport()
	key.APIKey = "wrong"
	var se *lk.ServerError
	if _, err := lk.NewRpClient(key).SignRequest(ctx, lk.RpSignRequest{CallbackUrl: "https://x.example.local", Nonce: "n"}); !errors.As(err, &se) || se.Status != 16 {
		t.Fatalf("wrong key err = %v", err)
	}
}

// A reply of the RP server names its arm. The error arm (for example an
// API key of an account that is not an application account) comes back as
// a typed error with the code of LinkKeys, not as a decode failure.
func TestReplyArms(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	c := lk.NewRpClient(e.d.Runtime().Transport())
	if r, err := c.SignRequest(ctx, lk.RpSignRequest{CallbackUrl: "https://x.example.local", Nonce: "nonce-123456"}); err != nil || r.SignedRequest == "" {
		t.Fatalf("sign-request = %+v, %v", r, err)
	}
	e.d.NotApplication = true
	_, err := c.SignRequest(ctx, lk.RpSignRequest{CallbackUrl: "https://x.example.local", Nonce: "nonce-123456"})
	var app *lk.RPCApplicationError[lk.RpError]
	if !errors.As(err, &app) || app.Value.Code != lk.RpErrorCodeNotApplicationAccount {
		t.Fatalf("err = %v: want the RpError arm with not_application_account", err)
	}
	if why := lk.Why(err); !strings.Contains(why, "application account") {
		t.Fatalf("Why = %q", why)
	}
}

// A time in a signed payload is whole seconds: a time with a fraction was
// never signed, so the payload cannot be made.
func TestSignedTimes(t *testing.T) {
	at := time.Unix(1795000000, 0).UTC()
	cl := lk.Claim{ClaimId: "c", UserId: "u", ClaimType: "handle", ClaimValue: []byte("kim"), AttestedAt: at}
	a, err := lk.ClaimPayload(cl, "example.local", "example.local")
	if err != nil || len(a) == 0 {
		t.Fatalf("payload: %v", err)
	}
	later := at.Add(time.Hour)
	cl.ExpiresAt = &later
	b, err := lk.ClaimPayload(cl, "example.local", "example.local")
	if err != nil || string(a) == string(b) {
		t.Fatalf("the expiry is not in the payload: %v", err)
	}
	cl.AttestedAt = at.Add(time.Millisecond)
	if _, err := lk.ClaimPayload(cl, "example.local", "example.local"); err == nil {
		t.Fatal("a payload with a fraction of a second")
	}
	if _, err := lk.RevocationPayload("k", "fp", at.Add(time.Microsecond), "example.local"); err == nil {
		t.Fatal("a revocation payload with a fraction of a second")
	}
}
