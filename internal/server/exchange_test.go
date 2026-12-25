package server_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	api "github.com/catalystcommunity/linkchain/api"
	"github.com/catalystcommunity/linkchain/internal/rpc"
	"github.com/catalystcommunity/linkchain/internal/server"
	"github.com/catalystcommunity/linkchain/internal/store"
	"github.com/catalystcommunity/linkchain/internal/token"
)

// The tests of mint, exchange, renewal, and stop (docs/design.md sections
// 4.5 and 5), through the real HTTP transport with the generated client.
// exchange needs no bearer token: each call here is anonymous, with the
// credential in subject_token.

const (
	day   = 24 * time.Hour
	alice = "user:" + aliceID + "@example.local"
)

// exchangeSetupWith is adminSetupWith with a role map in the audience app
// (max_ttl 1 hour): app.user gives x:read and x:write, and app.home gives
// x:read and the template home:{owner}.
func exchangeSetupWith(t *testing.T, o options) env {
	t.Helper()
	e := adminSetupWith(t, o)
	ctx := context.Background()
	for role, scopes := range map[string][]string{"app.user": {"x:read", "x:write"}, "app.home": {"x:read", "home:{owner}"}} {
		if _, err := e.db.SetRoleScopes(ctx, client, role, scopes, "test", 1); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func exchangeSetup(t *testing.T) env { t.Helper(); return exchangeSetupWith(t, options{}) }

// exchange calls exchange with no bearer token.
func (e env) exchange(cred, aud string, scopes ...string) (api.ExchangeResponse, error) {
	req := api.ExchangeRequest{SubjectToken: cred, SubjectTokenType: server.CredentialType, Audience: aud}
	if len(scopes) > 0 {
		req.Scope = scopes
	}
	return e.client("").Exchange(context.Background(), req)
}

func (e env) mustExchange(cred, aud string, scopes ...string) api.ExchangeResponse {
	e.t.Helper()
	r, err := e.exchange(cred, aud, scopes...)
	if err != nil {
		e.t.Fatalf("exchange for %s: %v", aud, err)
	}
	return r
}

// mint mints a credential through the AdminService, as root.
func (e env) mint(subject string, ttl time.Duration) (api.MintResponse, error) {
	return e.cred(root).Mint(context.Background(), api.MintRequest{Subject: subject, TtlMs: uint64(ttl.Milliseconds())})
}

func (e env) mustMint(subject string, ttl time.Duration) api.MintResponse {
	e.t.Helper()
	r, err := e.mint(subject, ttl)
	if err != nil {
		e.t.Fatalf("mint %s: %v", subject, err)
	}
	return r
}

// nowMs is the time of the service.
func (e env) nowMs() int64 { return time.Now().UnixMilli() + e.offset.Load() }

// issue signs c with the signing key of the service. An empty iss, aud,
// client_id, or iat gets the value of a credential issued now.
func (e env) issue(c token.Claims) string {
	e.t.Helper()
	if c.Iss == "" {
		c.Iss = public
	}
	if c.Aud == "" {
		c.Aud = server.Audience
	}
	if c.ClientID == "" {
		c.ClientID = c.Aud
	}
	if c.Iat == 0 {
		c.Iat = e.nowMs() / 1000
	}
	tok, err := token.Issue(c, e.keys.Signing)
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

// verifyAs verifies tok as a verifier of aud with alg and keys does, at the
// time of the service.
func (e env) verifyAs(tok, aud, alg string, keys ...*token.Key) (token.Claims, error) {
	return token.Verify(tok, token.Config{Alg: alg, Issuer: public, Audience: aud, Keys: keys,
		Now: func() time.Time { return time.UnixMilli(e.nowMs()) }})
}

// claims verifies an ML-DSA token of aud, and checks expires_ms against
// its exp.
func (e env) claims(tok, aud string, expiresMs uint64) token.Claims {
	e.t.Helper()
	c, err := e.verifyAs(tok, aud, token.MLDSA44, e.keys.Signing.Public())
	if err != nil {
		e.t.Fatalf("token of %s does not verify: %v", aud, err)
	}
	if uint64(c.Exp)*1000 != expiresMs {
		e.t.Fatalf("expires_ms %d is not exp %d", expiresMs, c.Exp)
	}
	return c
}

// near checks that the time gotMs is within 2 seconds of wantMs.
func near(t *testing.T, what string, gotMs, wantMs int64) {
	t.Helper()
	if d := gotMs - wantMs; d > 2000 || d < -2000 {
		t.Fatalf("%s = %d, want %d (difference %d ms)", what, gotMs, wantMs, d)
	}
}

// wantRefused checks the error and the log line of a refused exchange.
func (e env) wantRefused(t *testing.T, what string, err error, status int, code, text, sub string) {
	t.Helper()
	wantErr(t, what, err, status, code+": "+text)
	if line := `"msg":"exchange refused","code":"` + code + `","sub":"` + sub + `"`; !strings.Contains(e.logs.String(), line) {
		t.Fatalf("%s: no log line %s in %s", what, line, e.logs.String())
	}
}

// One row for each row of the lifetime table of section 4.5, and the
// strong-scope cap of section 6.4.
func TestLifetimes(t *testing.T) {
	cases := []struct {
		name string
		o    options
		run  func(t *testing.T, e env)
	}{
		{"person credential: the session end, idle end moves at renewal but never past the max", options{idle: time.Hour, max: 90 * time.Minute}, func(t *testing.T, e env) {
			e.grant(alice, "app.user")
			p := e.signIn()
			c := e.claims(*p.Credential, server.Audience, *p.ExpiresMs)
			sess, err := e.db.GetSession(context.Background(), c.Sid)
			if err != nil || c.Exp != sess.IdleEndMs/1000 {
				t.Fatalf("sign-in exp %d, session %+v, %v", c.Exp, sess, err)
			}
			e.offset.Store((10 * time.Minute).Milliseconds())
			r := e.mustExchange(*p.Credential, server.Audience)
			c1 := e.claims(r.Token, server.Audience, r.ExpiresMs)
			sess, _ = e.db.GetSession(context.Background(), c.Sid)
			near(t, "idle end after renewal at 10 min", sess.IdleEndMs, e.nowMs()+time.Hour.Milliseconds())
			if c1.Sid != c.Sid || c1.Exp != sess.IdleEndMs/1000 || r.Subject != alice || len(r.Scope) != 0 || c1.Scope != "" {
				t.Fatalf("renewed credential %+v, response %+v, session %+v", c1, r, sess)
			}
			e.offset.Store((50 * time.Minute).Milliseconds())
			r = e.mustExchange(r.Token, server.Audience)
			c2 := e.claims(r.Token, server.Audience, r.ExpiresMs)
			sess, _ = e.db.GetSession(context.Background(), c.Sid)
			if sess.IdleEndMs != sess.MaxEndMs || c2.Exp != sess.MaxEndMs/1000 || c2.Sid != c.Sid {
				t.Fatalf("renewal at 50 min: credential exp %d, session %+v; the idle end must stop at the max end", c2.Exp, sess)
			}
		}},
		{"machine credential: 30 days", options{}, func(t *testing.T, e env) {
			m := e.mustMint("runner:r1", server.MachineTTL)
			near(t, "expires_ms", int64(m.ExpiresMs), e.nowMs()+server.MachineTTL.Milliseconds())
			e.claims(m.Credential, server.Audience, m.ExpiresMs)
			_, err := e.mint("runner:r1", server.MachineTTL+time.Millisecond)
			wantErr(t, "31 days", err, 400, "ttl_exceeds_cap: ttl_ms 2592000001 is over the cap 2592000000 of runner:r1")
			r := e.mustExchange(e.mustMint("runner:r1", time.Hour).Credential, server.Audience)
			near(t, "renewal expires_ms", int64(r.ExpiresMs), e.nowMs()+server.MachineTTL.Milliseconds())
		}},
		{"service credential: 365 days", options{}, func(t *testing.T, e env) {
			m := e.mustMint("service:magi", server.ServiceTTL)
			near(t, "expires_ms", int64(m.ExpiresMs), e.nowMs()+server.ServiceTTL.Milliseconds())
			e.claims(m.Credential, server.Audience, m.ExpiresMs)
			_, err := e.mint("service:magi", server.ServiceTTL+time.Millisecond)
			wantErr(t, "366 days", err, 400, "ttl_exceeds_cap: ttl_ms 31536000001 is over the cap 31536000000 of service:magi")
		}},
		{"strong scope: 7 days unless class service", options{idle: 10 * day, max: 30 * day}, func(t *testing.T, e env) {
			ctx := context.Background()
			if _, err := e.cred(root).PutAudience(ctx, api.PutAudienceRequest{Name: "vault", StrongScopes: []string{"vault:admin"},
				AllowedDomains: []string{"example.local"}}); err != nil {
				t.Fatal(err)
			}
			if _, err := e.db.SetRoleScopes(ctx, "vault", "vault.admin", []string{"vault:admin", "vault:read"}, "test", 1); err != nil {
				t.Fatal(err)
			}
			if _, err := e.db.SetRoleScopes(ctx, "vault", "vault.reader", []string{"vault:read"}, "test", 1); err != nil {
				t.Fatal(err)
			}
			// A machine with a strong scope: 7 days, also at renewal.
			e.grant("runner:strong", "vault.admin")
			m := e.mustMint("runner:strong", server.StrongTTL)
			near(t, "strong machine expires_ms", int64(m.ExpiresMs), e.nowMs()+server.StrongTTL.Milliseconds())
			_, err := e.mint("runner:strong", server.StrongTTL+time.Millisecond)
			wantErr(t, "strong machine 7 days + 1 ms", err, 400, "ttl_exceeds_cap: ttl_ms 604800001 is over the cap 604800000 of runner:strong (class machine, and it can get a strong scope)")
			r := e.mustExchange(m.Credential, server.Audience)
			near(t, "strong machine renewal", int64(r.ExpiresMs), e.nowMs()+server.StrongTTL.Milliseconds())
			// A machine with only a scope that is not strong: 30 days.
			e.grant("runner:weak", "vault.reader")
			e.mustMint("runner:weak", server.MachineTTL)
			// A service with a strong scope: 365 days.
			e.grant("service:strong", "vault.admin")
			s := e.mustMint("service:strong", server.ServiceTTL)
			near(t, "strong service expires_ms", int64(s.ExpiresMs), e.nowMs()+server.ServiceTTL.Milliseconds())
			// A person: the session end (10 days) without a strong scope, 7
			// days with one, at sign-in and at renewal.
			p := e.signIn()
			near(t, "person without a strong scope", int64(*p.ExpiresMs), e.nowMs()+10*day.Milliseconds())
			e.grant(alice, "vault.admin")
			p = e.signIn()
			c := e.claims(*p.Credential, server.Audience, *p.ExpiresMs)
			near(t, "person with a strong scope", c.Exp*1000, e.nowMs()+server.StrongTTL.Milliseconds())
			r = e.mustExchange(*p.Credential, server.Audience)
			near(t, "person renewal with a strong scope", int64(r.ExpiresMs), e.nowMs()+server.StrongTTL.Milliseconds())
			sess, _ := e.db.GetSession(ctx, c.Sid)
			near(t, "session idle end", sess.IdleEndMs, e.nowMs()+10*day.Milliseconds())
		}},
		{"audience token: max_ttl, never past the credential exp or the session end", options{idle: 30 * time.Minute}, func(t *testing.T, e env) {
			e.grant("runner:r1", "app.user")
			e.grant(alice, "app.user")
			// max_ttl of the audience (1 hour).
			r := e.mustExchange(e.mustMint("runner:r1", server.MachineTTL).Credential, client)
			near(t, "max_ttl", int64(r.ExpiresMs), e.nowMs()+time.Hour.Milliseconds())
			// The exp of the credential.
			m := e.mustMint("runner:r1", 10*time.Minute)
			r = e.mustExchange(m.Credential, client)
			if r.ExpiresMs != m.ExpiresMs {
				t.Fatalf("token expires_ms %d, credential %d", r.ExpiresMs, m.ExpiresMs)
			}
			// The session end, before the exp of the credential.
			p := e.signIn()
			c := e.claims(*p.Credential, server.Audience, *p.ExpiresMs)
			long := e.issue(token.Claims{Sub: alice, Sid: c.Sid, Exp: (e.nowMs() + 2*time.Hour.Milliseconds()) / 1000})
			r = e.mustExchange(long, client)
			sess, _ := e.db.GetSession(context.Background(), c.Sid)
			if int64(r.ExpiresMs) != sess.IdleEndMs/1000*1000 {
				t.Fatalf("token expires_ms %d, session end %d", r.ExpiresMs, sess.IdleEndMs)
			}
			// The cap of max_ttl_ms is 24 hours.
			_, err := e.cred(root).PutAudience(context.Background(), api.PutAudienceRequest{Name: client, MaxTtlMs: ptr(uint64(day.Milliseconds() + 1))})
			wantErr(t, "max_ttl over 24 hours", err, 400, "max_ttl_ms: 86400001 is not 1 to 86400000")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { tc.run(t, exchangeSetupWith(t, tc.o)) })
	}
}

// One row for each error code of section 5.5. Each refused exchange has a
// log line with its code and sub.
func TestExchangeErrors(t *testing.T) {
	e := exchangeSetup(t)
	ctx := context.Background()
	e.grant("runner:r1", "app.user")
	good := e.mustMint("runner:r1", time.Hour).Credential
	if _, err := e.cred(root).PutAudience(ctx, api.PutAudienceRequest{Name: "narrow", AllowedDomains: []string{other}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.SetRoleScopes(ctx, "narrow", "app.user", []string{"n:read"}, "test", 1); err != nil {
		t.Fatal(err)
	}
	e.grant(alice, "app.user")
	person := *e.signIn().Credential
	ended := e.signIn()
	if _, err := e.client(*ended.Credential).EndSession(ctx, api.EndSessionRequest{}); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(good, ".")
	sig := []byte(parts[2])
	if sig[10] == 'A' {
		sig[10] = 'B'
	} else {
		sig[10] = 'A'
	}
	changed := parts[0] + "." + parts[1] + "." + string(sig)

	cases := []struct {
		name   string
		call   func() error
		status int
		code   string
		text   string
		sub    string // "" for mint: no exchange log line
	}{
		{"credential_invalid: bad signature", func() error { _, err := e.exchange(changed, client); return err },
			401, "credential_invalid", "token: bad signature", ""},
		{"credential_invalid: expired", func() error {
			_, err := e.exchange(e.issue(token.Claims{Sub: "runner:r1", Iat: e.nowMs()/1000 - 7200, Exp: e.nowMs()/1000 - 3600}), client)
			return err
		}, 401, "credential_invalid", "token: expired", ""},
		{"credential_invalid: expired within the leeway of verifiers", func() error {
			_, err := e.exchange(e.issue(token.Claims{Sub: "runner:r1", Iat: e.nowMs()/1000 - 7200, Exp: e.nowMs()/1000 - 10}), client)
			return err
		}, 401, "credential_invalid", "the credential expired", "runner:r1"},
		{"credential_invalid: wrong iss", func() error {
			_, err := e.exchange(e.issue(token.Claims{Iss: "https://other.example.local", Sub: "runner:r1", Exp: e.nowMs()/1000 + 600}), client)
			return err
		}, 401, "credential_invalid", "token: wrong issuer", ""},
		{"credential_type_unsupported: subject_token_type", func() error {
			_, err := e.client("").Exchange(ctx, api.ExchangeRequest{SubjectToken: good, SubjectTokenType: "urn:ietf:params:oauth:token-type:jwt", Audience: client})
			return err
		}, 400, "credential_type_unsupported", `subject_token_type "urn:ietf:params:oauth:token-type:jwt" is not urn:linkchain:token-type:credential`, ""},
		{"credential_type_unsupported: actor_token", func() error {
			_, err := e.client("").Exchange(ctx, api.ExchangeRequest{SubjectToken: good, SubjectTokenType: server.CredentialType, Audience: client,
				ActorToken: ptr(good), ActorTokenType: ptr(server.CredentialType)})
			return err
		}, 400, "credential_type_unsupported", "actor_token and actor_token_type are reserved for delegation", ""},
		{"credential_type_unsupported: aud is not linkchain", func() error {
			_, err := e.exchange(e.keys.Token(t, public, "runner:r1", client), client)
			return err
		}, 400, "credential_type_unsupported", `the subject_token is a token of the audience "app", not a credential of linkchain`, ""},
		{"unknown_audience", func() error { _, err := e.exchange(good, "nothing"); return err },
			404, "unknown_audience", `"nothing" is not an audience`, "runner:r1"},
		{"subject_not_permitted: no role", func() error {
			_, err := e.exchange(e.mustMint("runner:norole", time.Hour).Credential, client)
			return err
		}, 403, "subject_not_permitted", "runner:norole has no role of the audience app", "runner:norole"},
		{"subject_not_permitted: domain outside the allowed list", func() error { _, err := e.exchange(person, "narrow"); return err },
			403, "subject_not_permitted", "people of example.local cannot get a token of narrow", alice},
		{"subject_stopped", func() error {
			cred := e.mustMint("runner:stopped", time.Hour).Credential
			e.grant("runner:stopped", "app.user")
			if _, err := e.cred(root).StopSubject(ctx, api.StopSubjectRequest{Subject: "runner:stopped"}); err != nil {
				t.Fatal(err)
			}
			_, err := e.exchange(cred, client)
			return err
		}, 403, "subject_stopped", "runner:stopped is stopped", "runner:stopped"},
		{"session_ended", func() error { _, err := e.exchange(*ended.Credential, client); return err },
			403, "session_ended", "the session of the credential has ended", alice},
		{"ttl_exceeds_cap", func() error { _, err := e.mint("bridge:mail", server.MachineTTL+time.Second); return err },
			400, "ttl_exceeds_cap", "ttl_ms 2592001000 is over the cap 2592000000 of bridge:mail (class machine)", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			wantErr(t, tc.name, err, tc.status, tc.code+": "+tc.text)
			if line := `"msg":"exchange refused","code":"` + tc.code + `","sub":"` + tc.sub + `"`; tc.code != "ttl_exceeds_cap" && !strings.Contains(e.logs.String(), line) {
				t.Fatalf("no log line %s", line)
			}
		})
	}

	// scope_not_allowed lists the missing scopes in missing_scopes.
	_, err := e.exchange(good, client, "x:read", "x:admin", "y:write", "x:admin")
	e.wantRefused(t, "scope_not_allowed", err, 403, "scope_not_allowed", "runner:r1 cannot get these scopes of app: x:admin y:write", "runner:r1")
	var re *rpc.Error
	if !errors.As(err, &re) || !reflect.DeepEqual(re.MissingScopes, []string{"x:admin", "y:write"}) {
		t.Fatalf("missing_scopes of %v", err)
	}
	// The other errors have no missing_scopes.
	_, err = e.exchange(good, "nothing")
	if !errors.As(err, &re) || re.MissingScopes != nil {
		t.Fatalf("missing_scopes of unknown_audience: %#v", err)
	}
}

// A magi1. token of Magi, signed as Magi signed it, of a runner that
// import-magi made and that has a role in app, is an invalid credential: the
// renewal and the exchange for app give the same answer as for a token that
// differs only in its first part, 401 credential_invalid with no word of
// magi1., and no token. It is also no bearer token.
func TestMagi1TokenIsInvalid(t *testing.T) {
	e := exchangeSetup(t)
	ctx := context.Background()
	if _, err := e.db.ImportMagi(ctx, store.MagiImport{Machines: []store.Subject{
		{Subject: "runner:r1", Class: store.ClassMachine, Renews: true, CreatedMs: 1, CreatedBy: store.ImportedFromMagi}}}); err != nil {
		t.Fatal(err)
	}
	e.grant("runner:r1", "app.user")
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := e.nowMs() / 1000
	claims, err := json.Marshal(map[string]any{"sub": "runner:r1", "kind": "machine", "scopes": []string{"x:read"},
		"iss": "magi", "kid": "magi-2026", "iat": now - 3600, "exp": now + 86400})
	if err != nil {
		t.Fatal(err)
	}
	signed := "magi1." + base64.RawURLEncoding.EncodeToString(claims)
	magi1 := signed + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(signed)))
	other := "other1" + strings.TrimPrefix(magi1, "magi1")
	for _, aud := range []string{server.Audience, client} {
		_, err := e.exchange(magi1, aud)
		e.wantRefused(t, "magi1. token for "+aud, err, 401, "credential_invalid", "token: wrong audience", "")
		_, otherErr := e.exchange(other, aud)
		var got, want *rpc.Error
		if !errors.As(err, &got) || !errors.As(otherErr, &want) || got.Code != want.Code || got.Message != want.Message {
			t.Fatalf("%s: magi1. token: %v; other invalid token: %v; want the same answer", aud, err, otherErr)
		}
		if strings.Contains(got.Message, "magi1") {
			t.Fatalf("%s: the answer names magi1.: %v", aud, err)
		}
	}
	_, err = e.client(magi1).WhoAmI(ctx, api.WhoAmIRequest{})
	wantErr(t, "who-am-i with a magi1. token", err, 401, "")
	for _, gone := range []string{"legacy renewal", `"msg":"credential renewed","sub":"runner:r1"`, `"msg":"token issued","sub":"runner:r1"`} {
		if strings.Contains(e.logs.String(), gone) {
			t.Fatalf("the log has %q: %s", gone, e.logs.String())
		}
	}
}

// One row for each rule of section 5.3.
func TestExchangeRules(t *testing.T) {
	e := exchangeSetupWith(t, options{idle: 30 * time.Minute})
	ctx := context.Background()
	e.grant("runner:r1", "app.user")
	e.grant(alice, "app.user")
	cases := []struct {
		name string
		run  func(t *testing.T)
	}{
		{"1: only a credential exchanges, not a token of another audience", func(t *testing.T) {
			tok := e.mustExchange(e.mustMint("runner:r1", time.Hour).Credential, client).Token
			_, err := e.exchange(tok, client)
			e.wantRefused(t, "audience token", err, 400, "credential_type_unsupported", `the subject_token is a token of the audience "app"`, "")
		}},
		{"2: the subject is not stopped, the session is active, and the subject has a record", func(t *testing.T) {
			cred := e.mustMint("runner:r2", time.Hour).Credential
			e.grant("runner:r2", "app.user")
			e.mustExchange(cred, client)
			if err := e.db.StopSubject(ctx, "runner:r2", e.nowMs()); err != nil {
				t.Fatal(err)
			}
			_, err := e.exchange(cred, client)
			e.wantRefused(t, "stopped", err, 403, "subject_stopped", "runner:r2 is stopped", "runner:r2")
			p := e.signIn()
			e.mustExchange(*p.Credential, client)
			if _, err := e.client(*p.Credential).EndSession(ctx, api.EndSessionRequest{}); err != nil {
				t.Fatal(err)
			}
			_, err = e.exchange(*p.Credential, client)
			e.wantRefused(t, "ended session", err, 403, "session_ended", "the session of the credential has ended", alice)
			_, err = e.exchange(e.issue(token.Claims{Sub: "runner:ghost", Exp: e.nowMs()/1000 + 600}), client)
			e.wantRefused(t, "no record", err, 403, "subject_not_permitted", "runner:ghost has no identity record", "runner:ghost")
			_, err = e.exchange(e.issue(token.Claims{Sub: alice, Exp: e.nowMs()/1000 + 600}), client)
			e.wantRefused(t, "person with no sid", err, 401, "credential_invalid", "a person's credential has no sid", alice)
		}},
		{"3: the audience exists and the subject is permitted in it", func(t *testing.T) {
			cred := e.mustMint("runner:r1", time.Hour).Credential
			_, err := e.exchange(cred, "nothing")
			e.wantRefused(t, "unknown audience", err, 404, "unknown_audience", `"nothing" is not an audience`, "runner:r1")
			e.grant("runner:r3")
			_, err = e.exchange(e.mustMint("runner:r3", time.Hour).Credential, client)
			e.wantRefused(t, "no role", err, 403, "subject_not_permitted", "runner:r3 has no role of the audience app", "runner:r3")
			// Bob of the other allowed domain, with a role: permitted.
			bob := "user:" + bobID + "@" + other
			e.grant(bob, "app.user")
			if err := e.db.CreateSession(ctx, store.Session{SID: "ses_bob", Subject: bob, StartedMs: e.nowMs(),
				IdleEndMs: e.nowMs() + 600000, MaxEndMs: e.nowMs() + 600000}); err != nil {
				t.Fatal(err)
			}
			e.mustExchange(e.issue(token.Claims{Sub: bob, Sid: "ses_bob", Exp: e.nowMs()/1000 + 600}), client)
			// A person of a domain that is not allowed, with a role: refused.
			carol := "user:" + bobID + "@carol.example"
			e.grant(carol, "app.user")
			if err := e.db.CreateSession(ctx, store.Session{SID: "ses_carol", Subject: carol, StartedMs: e.nowMs(),
				IdleEndMs: e.nowMs() + 600000, MaxEndMs: e.nowMs() + 600000}); err != nil {
				t.Fatal(err)
			}
			_, err = e.exchange(e.issue(token.Claims{Sub: carol, Sid: "ses_carol", Exp: e.nowMs()/1000 + 600}), client)
			e.wantRefused(t, "domain not allowed", err, 403, "subject_not_permitted", "people of carol.example cannot get a token of app", carol)
		}},
		{"4: the permitted scopes come from the current roles; a requested scope must be permitted", func(t *testing.T) {
			cred := e.mustMint("runner:r4", time.Hour).Credential
			e.grant("runner:r4", "app.user")
			r := e.mustExchange(cred, client)
			c := e.claims(r.Token, client, r.ExpiresMs)
			if !reflect.DeepEqual(r.Scope, []string{"x:read", "x:write"}) || c.Scope != "x:read x:write" {
				t.Fatalf("all permitted scopes: response %v, token %q", r.Scope, c.Scope)
			}
			r = e.mustExchange(cred, client, "x:write")
			if c := e.claims(r.Token, client, r.ExpiresMs); !reflect.DeepEqual(r.Scope, []string{"x:write"}) || c.Scope != "x:write" {
				t.Fatalf("requested scope: response %v, token %q", r.Scope, c.Scope)
			}
			_, err := e.exchange(cred, client, "x:write", "x:delete")
			e.wantRefused(t, "not permitted", err, 403, "scope_not_allowed", "runner:r4 cannot get these scopes of app: x:delete", "runner:r4")
			// A change of the roles has an effect at the next exchange.
			e.grant("runner:r4", "app.home")
			r = e.mustExchange(cred, client)
			if !reflect.DeepEqual(r.Scope, []string{"x:read"}) {
				t.Fatalf("after the role change: %v", r.Scope)
			}
		}},
		{"5: exp is the earliest of now + max_ttl, the credential exp, and the session end", func(t *testing.T) {
			r := e.mustExchange(e.mustMint("runner:r1", 2*time.Hour).Credential, client)
			near(t, "max_ttl", int64(r.ExpiresMs), e.nowMs()+time.Hour.Milliseconds())
			m := e.mustMint("runner:r1", 5*time.Minute)
			if r = e.mustExchange(m.Credential, client); r.ExpiresMs != m.ExpiresMs {
				t.Fatalf("credential exp: %d, want %d", r.ExpiresMs, m.ExpiresMs)
			}
			p := e.signIn()
			c := e.claims(*p.Credential, server.Audience, *p.ExpiresMs)
			sess, _ := e.db.GetSession(ctx, c.Sid)
			long := e.issue(token.Claims{Sub: alice, Sid: c.Sid, Exp: (e.nowMs() + 3*time.Hour.Milliseconds()) / 1000})
			if r = e.mustExchange(long, client); int64(r.ExpiresMs) != sess.IdleEndMs/1000*1000 {
				t.Fatalf("session end: %d, want %d", r.ExpiresMs, sess.IdleEndMs)
			}
			// The user token has the sid and the name of the credential.
			if tc := e.claims(r.Token, client, r.ExpiresMs); tc.Sid != c.Sid || tc.ClientID != client || tc.Aud != client {
				t.Fatalf("user token %+v", tc)
			}
		}},
		{"6: an exchange does not move the session end", func(t *testing.T) {
			p := e.signIn()
			c := e.claims(*p.Credential, server.Audience, *p.ExpiresMs)
			before, _ := e.db.GetSession(ctx, c.Sid)
			e.offset.Store(60000)
			defer e.offset.Store(0)
			e.mustExchange(*p.Credential, client)
			after, _ := e.db.GetSession(ctx, c.Sid)
			if after.IdleEndMs != before.IdleEndMs || after.MaxEndMs != before.MaxEndMs {
				t.Fatalf("session before %+v, after %+v", before, after)
			}
		}},
		{"7: one log line for each issued token", func(t *testing.T) {
			r := e.mustExchange(e.mustMint("runner:r1", time.Hour).Credential, client)
			c := e.claims(r.Token, client, r.ExpiresMs)
			line := fmt.Sprintf(`"msg":"token issued","sub":"runner:r1","aud":"app","jti":%q,"exp":%d,"alg":"ML-DSA-44","kid":%q}`,
				c.Jti, c.Exp, e.keys.Signing.KID())
			if n := strings.Count(e.logs.String(), line); n != 1 {
				t.Fatalf("%d log lines %s", n, line)
			}
			if b, _ := base64.RawURLEncoding.DecodeString(c.Jti); len(b) != 16 {
				t.Fatalf("jti %q is not 16 bytes", c.Jti)
			}
			if strings.Contains(e.logs.String(), r.Token) {
				t.Fatal("a log line has the token")
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, tc.run)
	}
}

// A role that set-role-scopes maps to an empty list is a role of the
// audience: exchange gives a token with an empty scope claim, and
// list-role-scopes shows the role with an empty scope. A role with no row
// for the audience stays refused (docs/design.md sections 6.2 and 12.2).
func TestExchangeRoleWithNoScopes(t *testing.T) {
	e := exchangeSetup(t)
	ctx := context.Background()
	adm := e.cred(root)
	e.grant("runner:empty", "app.empty")
	e.grant(alice, "app.empty")
	e.grant("runner:nomap", "app.nomap")
	cred := e.mustMint("runner:empty", time.Hour).Credential
	person := *e.signIn().Credential

	// No row for app.empty: refused.
	_, err := e.exchange(cred, client)
	e.wantRefused(t, "no row", err, 403, "subject_not_permitted", "runner:empty has no role of the audience app", "runner:empty")

	// setEmpty maps app.empty to an empty list, and checks the response and
	// the lists of the role map.
	setEmpty := func(what string) {
		t.Helper()
		set, err := adm.SetRoleScopes(ctx, api.SetRoleScopesRequest{Audience: client, Role: "app.empty", Scopes: []string{}})
		if err != nil {
			t.Fatalf("%s: set-role-scopes: %v", what, err)
		}
		if len(set.RoleScopes) != 1 {
			t.Fatalf("%s: set-role-scopes = %+v, want one row", what, set)
		}
		if r := set.RoleScopes[0]; r.Audience != client || r.Role != "app.empty" || r.Scope != "" || r.GrantedBy != root {
			t.Fatalf("%s: set-role-scopes row = %+v", what, r)
		}
		one, err := adm.ListRoleScopes(ctx, api.ListRoleScopesRequest{Audience: client, Role: ptr("app.empty")})
		if err != nil || !reflect.DeepEqual(one, set) {
			t.Fatalf("%s: list-role-scopes of app.empty = %+v, %v; want %+v", what, one, err, set)
		}
		all, err := adm.ListRoleScopes(ctx, api.ListRoleScopesRequest{Audience: client})
		if err != nil || !slices.Contains(all.RoleScopes, set.RoleScopes[0]) {
			t.Fatalf("%s: list-role-scopes of app = %+v, %v; want the row %+v", what, all, err, set.RoleScopes[0])
		}
	}
	// wantEmpty exchanges each credential and checks that the token has an
	// empty scope claim.
	wantEmpty := func(what string) {
		t.Helper()
		for _, c := range []string{cred, person} {
			r := e.mustExchange(c, client)
			if r.Scope == nil || len(r.Scope) != 0 {
				t.Fatalf("%s: scope of the response = %#v, want []", what, r.Scope)
			}
			if tc := e.claims(r.Token, client, r.ExpiresMs); tc.Scope != "" {
				t.Fatalf("%s: scope of the token = %q, want empty", what, tc.Scope)
			}
			payload, err := base64.RawURLEncoding.DecodeString(strings.Split(r.Token, ".")[1])
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(payload), `"scope":""`) {
				t.Fatalf("%s: the token has no empty scope claim: %s", what, payload)
			}
		}
	}

	setEmpty("empty list")
	wantEmpty("empty list")
	// A requested scope is still not permitted.
	_, err = e.exchange(cred, client, "x:read")
	e.wantRefused(t, "requested scope", err, 403, "scope_not_allowed", "runner:empty cannot get these scopes of app: x:read", "runner:empty")
	// A role with no row for the audience stays refused.
	_, err = e.exchange(e.mustMint("runner:nomap", time.Hour).Credential, client)
	e.wantRefused(t, "role with no row", err, 403, "subject_not_permitted", "runner:nomap has no role of the audience app", "runner:nomap")

	// The list changes to one scope, and back to empty.
	if _, err := adm.SetRoleScopes(ctx, api.SetRoleScopesRequest{Audience: client, Role: "app.empty", Scopes: []string{"x:read"}}); err != nil {
		t.Fatal(err)
	}
	r := e.mustExchange(cred, client)
	if tc := e.claims(r.Token, client, r.ExpiresMs); !reflect.DeepEqual(r.Scope, []string{"x:read"}) || tc.Scope != "x:read" {
		t.Fatalf("one scope: response %v, token %q", r.Scope, tc.Scope)
	}
	setEmpty("back to empty")
	wantEmpty("back to empty")
}

// A token of another audience is not a credential, even when it is good;
// a credential of a person still exchanges after it.
func TestExchangeRefusesAudienceToken(t *testing.T) {
	e := exchangeSetup(t)
	e.grant(alice, "app.user")
	p := e.signIn()
	tok := e.mustExchange(*p.Credential, client).Token
	if _, err := e.client(tok).WhoAmI(context.Background(), api.WhoAmIRequest{}); err != nil {
		t.Fatalf("the audience token is good: %v", err)
	}
	for _, aud := range []string{client, server.Audience} {
		_, err := e.exchange(tok, aud)
		e.wantRefused(t, "audience token for "+aud, err, 400, "credential_type_unsupported", `the subject_token is a token of the audience "app", not a credential of linkchain`, "")
	}
}

// Renewal of each class (section 5.4).
func TestRenewal(t *testing.T) {
	e := exchangeSetupWith(t, options{idle: time.Hour, max: 2 * time.Hour})
	ctx := context.Background()
	e.grant("runner:r1", "app.user")

	// A machine: a new credential of 30 days, with no scopes, that
	// exchanges.
	m := e.mustMint("runner:r1", time.Hour)
	r := e.mustExchange(m.Credential, server.Audience)
	c := e.claims(r.Token, server.Audience, r.ExpiresMs)
	near(t, "machine renewal", int64(r.ExpiresMs), e.nowMs()+server.MachineTTL.Milliseconds())
	if r.Subject != "runner:r1" || r.Audience != server.Audience || len(r.Scope) != 0 || c.Scope != "" || c.Sid != "" || c.ClientID != server.Audience {
		t.Fatalf("machine renewal %+v, claims %+v", r, c)
	}
	e.mustExchange(r.Token, client)
	if !strings.Contains(e.logs.String(), `"msg":"credential renewed","sub":"runner:r1","class":"machine"`) {
		t.Fatalf("no log line of the renewal: %s", e.logs.String())
	}

	// A machine credential with more than 31 days of life renews at once.
	if _, err := e.db.PutSubject(ctx, store.Subject{Subject: "runner:legacy", Class: store.ClassMachine, Renews: true, CreatedMs: 1, CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	old := e.issue(token.Claims{Sub: "runner:legacy", Exp: (e.nowMs() + 60*day.Milliseconds()) / 1000})
	r = e.mustExchange(old, server.Audience)
	near(t, "renewal of a 60-day machine credential", int64(r.ExpiresMs), e.nowMs()+server.MachineTTL.Milliseconds())

	// A service: refused; an admin mints a new one.
	s := e.mustMint("service:magi", server.ServiceTTL)
	_, err := e.exchange(s.Credential, server.Audience)
	e.wantRefused(t, "service renewal", err, 403, "subject_not_permitted", "a service credential does not renew; an admin mints a new one", "service:magi")
	// The class comes from the record, not from the kind of the subject.
	if _, err := e.db.PutSubject(ctx, store.Subject{Subject: "runner:svc", Class: store.ClassService, CreatedMs: 1, CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	near(t, "mint of a runner of class service", int64(e.mustMint("runner:svc", server.ServiceTTL).ExpiresMs), e.nowMs()+server.ServiceTTL.Milliseconds())
	_, err = e.exchange(e.mustMint("runner:svc", time.Hour).Credential, server.Audience)
	e.wantRefused(t, "runner of class service", err, 403, "subject_not_permitted", "a service credential does not renew", "runner:svc")

	// A person: a credential of the same session; the idle end moves, but
	// never past the max end. A person needs no role in linkchain.
	p := e.signIn()
	pc := e.claims(*p.Credential, server.Audience, *p.ExpiresMs)
	e.offset.Store((30 * time.Minute).Milliseconds())
	r = e.mustExchange(*p.Credential, server.Audience)
	rc := e.claims(r.Token, server.Audience, r.ExpiresMs)
	sess, _ := e.db.GetSession(ctx, pc.Sid)
	near(t, "idle end", sess.IdleEndMs, e.nowMs()+time.Hour.Milliseconds())
	if rc.Sid != pc.Sid || rc.Sub != alice || rc.Name != "Alice" || rc.Exp != sess.IdleEndMs/1000 || rc.Exp <= pc.Exp {
		t.Fatalf("person renewal %+v, first %+v, session %+v", rc, pc, sess)
	}
	// After the first idle end, the renewed credential works.
	e.offset.Store((70 * time.Minute).Milliseconds())
	if _, err := e.exchange(*p.Credential, server.Audience); err == nil {
		t.Fatal("the first credential renewed after its exp")
	}
	r = e.mustExchange(r.Token, server.Audience)
	rc = e.claims(r.Token, server.Audience, r.ExpiresMs)
	sess, _ = e.db.GetSession(ctx, pc.Sid)
	if sess.IdleEndMs != sess.MaxEndMs || rc.Exp != sess.MaxEndMs/1000 {
		t.Fatalf("renewal near the max end: %+v, session %+v", rc, sess)
	}
	// A renewal of an ended session fails.
	if _, err := e.client(r.Token).EndSession(ctx, api.EndSessionRequest{}); err != nil {
		t.Fatal(err)
	}
	_, err = e.exchange(r.Token, server.Audience)
	e.wantRefused(t, "renewal of an ended session", err, 403, "session_ended", "the session of the credential has ended", alice)
}

// stop-subject, then exchange and renewal fail; a credential minted after
// the stop works; start-subject ends the stop. For a person, stop-subject
// ends all sessions, and a new sign-in works.
func TestStopSubject(t *testing.T) {
	e := exchangeSetup(t)
	ctx := context.Background()
	const r1 = "runner:r1"
	e.grant(r1, "app.user")
	before := e.mustMint(r1, time.Hour).Credential
	e.mustExchange(before, client)
	st, err := e.cred(root).StopSubject(ctx, api.StopSubjectRequest{Subject: r1})
	if err != nil || st.Subject != r1 || st.StoppedMs == nil {
		t.Fatalf("stop-subject = %+v, %v", st, err)
	}
	near(t, "stopped_ms", int64(*st.StoppedMs), e.nowMs())
	rec, _ := e.db.GetSubject(ctx, r1)
	if rec.StoppedMs == nil || uint64(*rec.StoppedMs) != *st.StoppedMs {
		t.Fatalf("record %+v", rec)
	}
	_, err = e.exchange(before, client)
	e.wantRefused(t, "exchange after the stop", err, 403, "subject_stopped", "runner:r1 is stopped", r1)
	_, err = e.exchange(before, server.Audience)
	e.wantRefused(t, "renewal after the stop", err, 403, "subject_stopped", "runner:r1 is stopped", r1)

	// Minted after the stop (in the same second, often): it works, and it
	// renews.
	after := e.mustMint(r1, time.Hour).Credential
	e.mustExchange(after, client)
	renewed := e.mustExchange(after, server.Audience).Token
	e.mustExchange(renewed, client)
	_, err = e.exchange(before, client)
	e.wantRefused(t, "old credential, still", err, 403, "subject_stopped", "runner:r1 is stopped", r1)

	// start-subject ends the stop.
	st, err = e.cred(root).StartSubject(ctx, api.StartSubjectRequest{Subject: r1})
	if err != nil || st.Subject != r1 || st.StoppedMs != nil {
		t.Fatalf("start-subject = %+v, %v", st, err)
	}
	e.mustExchange(before, client)

	// A person: all sessions end.
	e.grant(alice, "app.user")
	p1, p2 := e.signIn(), e.signIn()
	st, err = e.cred(root).StopSubject(ctx, api.StopSubjectRequest{Subject: alice})
	if err != nil || st.StoppedMs == nil {
		t.Fatalf("stop-subject of a person = %+v, %v", st, err)
	}
	for _, p := range []api.PollLoginResponse{p1, p2} {
		_, err = e.exchange(*p.Credential, client)
		e.wantRefused(t, "person after the stop", err, 403, "session_ended", "the session of the credential has ended", alice)
	}
	e.mustExchange(*e.signIn().Credential, client)
	if st, err = e.cred(root).StartSubject(ctx, api.StartSubjectRequest{Subject: alice}); err != nil || st.StoppedMs != nil {
		t.Fatalf("start-subject of a person = %+v, %v", st, err)
	}

	// Errors.
	_, err = e.cred(root).StopSubject(ctx, api.StopSubjectRequest{Subject: "runner:none"})
	wantErr(t, "stop of an unknown subject", err, 404, "subject: runner:none has no identity record")
	_, err = e.cred(root).StartSubject(ctx, api.StartSubjectRequest{Subject: "runner:none"})
	wantErr(t, "start of an unknown subject", err, 404, "subject: runner:none has no identity record")
	_, err = e.cred(root).StopSubject(ctx, api.StopSubjectRequest{Subject: "app:x"})
	wantErr(t, "stop of a bad subject", err, 400, `subject: "app:x" is not a subject`)
	_, err = e.cred(keeper).StopSubject(ctx, api.StopSubjectRequest{Subject: r1})
	wantErr(t, "stop without linkchain:admin", err, 403, "subject_not_permitted: stop-subject needs the scope linkchain:admin")
	_, err = e.cred(keeper).StartSubject(ctx, api.StartSubjectRequest{Subject: r1})
	wantErr(t, "start without linkchain:admin", err, 403, "subject_not_permitted: start-subject needs the scope linkchain:admin")
	if rec, _ := e.db.GetSubject(ctx, r1); rec.StoppedMs != nil {
		t.Fatalf("a refused stop stopped %s", r1)
	}
	for _, want := range []string{`"msg":"subject stopped","by":"service:root","subject":"runner:r1"`,
		`"msg":"subject started","by":"service:root","subject":"runner:r1"`} {
		if !strings.Contains(e.logs.String(), want) {
			t.Errorf("no log line %s", want)
		}
	}
}

// mint: linkchain:admin; refuses user: subjects; makes the record with the
// class of the kind; keeps a record that exists.
func TestMint(t *testing.T) {
	e := exchangeSetup(t)
	ctx := context.Background()
	for subject, class := range map[string]string{"service:magi": store.ClassService, "runner:r": store.ClassMachine,
		"inference:i": store.ClassMachine, "bridge:mail": store.ClassMachine} {
		m := e.mustMint(subject, time.Hour)
		c := e.claims(m.Credential, server.Audience, m.ExpiresMs)
		if m.Subject != subject || c.Sub != subject || c.Scope != "" || c.ClientID != server.Audience || c.Sid != "" {
			t.Fatalf("mint %s = %+v, claims %+v", subject, m, c)
		}
		near(t, "expires_ms of "+subject, int64(m.ExpiresMs), e.nowMs()+time.Hour.Milliseconds())
		rec, err := e.db.GetSubject(ctx, subject)
		if err != nil || rec.Class != class || rec.Renews != (class == store.ClassMachine) || rec.CreatedBy != root {
			t.Fatalf("record of %s = %+v, %v", subject, rec, err)
		}
		if !strings.Contains(e.logs.String(), `"msg":"credential minted","by":"service:root","subject":"`+subject+`","class":"`+class+`"`) {
			t.Errorf("no log line of the mint of %s", subject)
		}
	}
	// A record that exists stays.
	first, _ := e.db.GetSubject(ctx, "runner:r")
	e.offset.Store(5000)
	e.mustMint("runner:r", time.Hour)
	if again, _ := e.db.GetSubject(ctx, "runner:r"); again != first {
		t.Fatalf("record changed: %+v, was %+v", again, first)
	}

	_, err := e.mint(alice, time.Hour)
	wantErr(t, "user subject", err, 400, "subject: mint refuses user: subjects")
	_, err = e.mint("app:x", time.Hour)
	wantErr(t, "app subject", err, 400, `subject: "app:x" is not a service, runner, inference, or bridge subject`)
	_, err = e.mint("runner:r", time.Second)
	wantErr(t, "short ttl", err, 400, "ttl_ms: 1000 is less than 60000")
	_, err = e.cred(keeper).Mint(ctx, api.MintRequest{Subject: "runner:k", TtlMs: 60000})
	wantErr(t, "no linkchain:admin", err, 403, "subject_not_permitted: mint needs the scope linkchain:admin")
	_, err = e.mint("runner:big", server.MachineTTL+time.Second)
	wantErr(t, "over the cap", err, 400, "ttl_exceeds_cap")
	for _, s := range []string{alice, "app:x", "runner:k", "runner:big"} {
		if _, err := e.db.GetSubject(ctx, s); err == nil {
			t.Errorf("a refused mint made the record of %s", s)
		}
	}
}

// {owner} in the role map: replaced with the owner slug; a subject with no
// slug gets no scope with {owner}.
func TestOwnerTemplates(t *testing.T) {
	e := exchangeSetup(t)
	ctx := context.Background()
	e.grant("bridge:mail", "app.home")
	e.grant("bridge:feed", "app.home")
	mail := e.mustMint("bridge:mail", time.Hour).Credential
	r := e.mustExchange(mail, client)
	if !reflect.DeepEqual(r.Scope, []string{"x:read"}) {
		t.Fatalf("no slug: %v", r.Scope)
	}
	_, err := e.exchange(mail, client, "home:{owner}")
	e.wantRefused(t, "template asked literally", err, 403, "scope_not_allowed", "bridge:mail cannot get these scopes of app: home:{owner}", "bridge:mail")
	for subject, slug := range map[string]string{"bridge:mail": "alex", "bridge:feed": "home"} {
		if _, err := e.cred(root).SetOwnerSlug(ctx, api.SetOwnerSlugRequest{Subject: subject, Slug: slug}); err != nil {
			t.Fatal(err)
		}
	}
	r = e.mustExchange(mail, client)
	c := e.claims(r.Token, client, r.ExpiresMs)
	if !reflect.DeepEqual(r.Scope, []string{"home:alex", "x:read"}) || c.Scope != "home:alex x:read" {
		t.Fatalf("slug alex: %v, token %q", r.Scope, c.Scope)
	}
	if r = e.mustExchange(mail, client, "home:alex"); !reflect.DeepEqual(r.Scope, []string{"home:alex"}) {
		t.Fatalf("requested home:alex: %v", r.Scope)
	}
	_, err = e.exchange(mail, client, "home:home")
	e.wantRefused(t, "scope of another slug", err, 403, "scope_not_allowed", "bridge:mail cannot get these scopes of app: home:home", "bridge:mail")
	if r = e.mustExchange(e.mustMint("bridge:feed", time.Hour).Credential, client); !reflect.DeepEqual(r.Scope, []string{"home:home", "x:read"}) {
		t.Fatalf("slug home: %v", r.Scope)
	}
}

// newEdKey gives a new EdDSA key of the audience aud.
func newEdKey(t *testing.T, aud string) *token.Key {
	t.Helper()
	k, err := token.GenerateKey(token.EdDSA)
	if err != nil {
		t.Fatal(err)
	}
	if k, err = k.ForAudience(aud); err != nil {
		t.Fatal(err)
	}
	return k
}

// An EdDSA audience gets an EdDSA token, signed with the key that
// LINKCHAIN_SIGNING_KIDS names for it; it verifies with that key only. An
// EdDSA audience with no key is a 500 with a log line.
func TestEdDSAAudience(t *testing.T) {
	edKey, otherEd := newEdKey(t, "third"), newEdKey(t, "fourth")
	e := exchangeSetupWith(t, options{keys: []*token.Key{edKey, otherEd}, kids: map[string]string{"third": edKey.KID(), "fourth": otherEd.KID()}})
	ctx := context.Background()
	for _, name := range []string{"third", "fourth", "nokey"} {
		if _, err := e.cred(root).PutAudience(ctx, api.PutAudienceRequest{Name: name, Alg: ptr(token.EdDSA)}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.db.SetRoleScopes(ctx, name, "app.user", []string{"t:read"}, "test", 1); err != nil {
			t.Fatal(err)
		}
	}
	e.grant("runner:r1", "app.user")
	cred := e.mustMint("runner:r1", time.Hour).Credential
	r := e.mustExchange(cred, "third")
	hb, _ := base64.RawURLEncoding.DecodeString(strings.Split(r.Token, ".")[0])
	var h map[string]string
	if err := json.Unmarshal(hb, &h); err != nil || h["alg"] != token.EdDSA || h["kid"] != edKey.KID() {
		t.Fatalf("header %s, %v", hb, err)
	}
	c, err := e.verifyAs(r.Token, "third", token.EdDSA, edKey.Public())
	if err != nil || c.Scope != "t:read" || c.ClientID != "third" || uint64(c.Exp)*1000 != r.ExpiresMs {
		t.Fatalf("with the key of third: %+v, %v", c, err)
	}
	_, err = e.verifyAs(r.Token, "third", token.EdDSA, otherEd.Public())
	if !errors.Is(err, token.ErrUnknownKID) {
		t.Fatalf("with the key of fourth: %v", err)
	}
	_, err = e.verifyAs(r.Token, "third", token.MLDSA44, e.keys.Signing.Public())
	if !errors.Is(err, token.ErrAlg) {
		t.Fatalf("with the ML-DSA key: %v", err)
	}
	if who, err := e.client(r.Token).WhoAmI(ctx, api.WhoAmIRequest{}); err != nil || who.Audience != "third" {
		t.Fatalf("who-am-i = %+v, %v", who, err)
	}
	if !strings.Contains(e.logs.String(), `"aud":"third","jti":"`+c.Jti+`","exp":`+fmt.Sprint(c.Exp)+`,"alg":"EdDSA","kid":"`+edKey.KID()+`"`) {
		t.Fatalf("no log line of the EdDSA token: %s", e.logs.String())
	}
	// The other EdDSA audience gets its own key.
	r = e.mustExchange(cred, "fourth")
	if _, err := e.verifyAs(r.Token, "fourth", token.EdDSA, otherEd.Public()); err != nil {
		t.Fatalf("fourth with its key: %v", err)
	}
	if _, err := e.verifyAs(r.Token, "fourth", token.EdDSA, edKey.Public()); !errors.Is(err, token.ErrUnknownKID) {
		t.Fatalf("fourth with the key of third: %v", err)
	}
	// An ML-DSA audience still gets ML-DSA.
	r = e.mustExchange(cred, client)
	e.claims(r.Token, client, r.ExpiresMs)

	_, err = e.exchange(cred, "nokey")
	wantErr(t, "EdDSA audience with no key", err, 500, "signing_key_missing: linkchain has no EdDSA signing key for the audience nokey")
	if !strings.Contains(e.logs.String(), `"level":"ERROR","msg":"no signing key for the audience: LINKCHAIN_SIGNING_KIDS names no key of its algorithm for it","aud":"nokey","alg":"EdDSA"`) {
		t.Fatalf("no log line of the missing key: %s", e.logs.String())
	}
}
