package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	api "github.com/catalystcommunity/linkchain/api"
	"github.com/catalystcommunity/linkchain/internal/server"
	"github.com/catalystcommunity/linkchain/internal/token"
)

// logLine is one JSON line of the service log.
type logLine map[string]any

// logLines parses each line of the log; a line that is not JSON fails.
func logLines(t *testing.T, log string) []logLine {
	t.Helper()
	var out []logLine
	for _, raw := range strings.Split(strings.TrimSpace(log), "\n") {
		d := json.NewDecoder(strings.NewReader(raw))
		d.UseNumber()
		var l logLine
		if err := d.Decode(&l); err != nil {
			t.Fatalf("log line is not JSON: %v: %s", err, raw)
		}
		out = append(out, l)
	}
	return out
}

// wantLogLine checks that a line has msg and each of attrs (pairs of a key
// and the text of its value).
func wantLogLine(t *testing.T, lines []logLine, msg string, attrs ...string) {
	t.Helper()
next:
	for _, l := range lines {
		if l["msg"] != msg {
			continue
		}
		for i := 0; i+1 < len(attrs); i += 2 {
			v, ok := l[attrs[i]]
			if !ok || fmt.Sprint(v) != attrs[i+1] {
				continue next
			}
		}
		return
	}
	var b bytes.Buffer
	for _, l := range lines {
		fmt.Fprintln(&b, l)
	}
	t.Fatalf("no log line %q with %v in:\n%s", msg, attrs, b.String())
}

// The log of section 14: each issued token, refused exchange, sign-in,
// renewal, stop, and change of a role, an audience, or a role map has its
// line, with who and what. No line has a token, an Authorization header,
// the credential, or the secrets of the sign-in.
func TestLogLines(t *testing.T) {
	e := exchangeSetup(t)
	ctx := context.Background()
	admin := e.cred(root)

	// A change of a role: alice gets app.user in the audience app.
	if _, err := admin.SetSubjectRoles(ctx, api.SetSubjectRolesRequest{Subject: alice, Roles: []string{"app.user"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.SetRoleSubjects(ctx, api.SetRoleSubjectsRequest{Role: "app.home", Subjects: []string{"service:home"}}); err != nil {
		t.Fatal(err)
	}
	// A change of an audience and of a role map.
	if _, err := admin.PutAudience(ctx, api.PutAudienceRequest{Name: client, Alg: ptr(token.MLDSA44), MaxTtlMs: ptr(uint64(3600000)),
		AllowedDomains: []string{"example.local", other}, RedirectUris: []string{appSite, "org.example.app"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.SetRoleScopes(ctx, api.SetRoleScopesRequest{Audience: client, Role: "app.user", Scopes: []string{"x:read", "x:write"}}); err != nil {
		t.Fatal(err)
	}

	// A sign-in: the login_id and the code are secrets of the sign-in.
	r := e.begin("alice@example.local")
	_, resp, page := e.login(e.browser(), r, aliceID, "Alice")
	code := pageCodeRE.FindString(page)
	if resp.StatusCode != 200 || code == "" {
		t.Fatalf("callback %d: %s", resp.StatusCode, page)
	}
	p := e.pollCode(r.LoginId, 0, code)
	if p.Status != "complete" || p.Credential == nil {
		t.Fatalf("poll = %+v", p)
	}
	cred := *p.Credential
	cc := e.verifyCredential(cred)

	// An exchange, and refused exchanges: a scope that alice cannot get, and
	// a changed credential.
	ex := e.mustExchange(cred, client)
	exc := e.claims(ex.Token, client, ex.ExpiresMs)
	if _, err := e.exchange(cred, client, "x:admin"); err == nil {
		t.Fatal("exchange for x:admin passed")
	}
	bad := cred[:len(cred)-4] + "AAAA"
	if bad == cred {
		bad = cred[:len(cred)-4] + "BBBB"
	}
	if _, err := e.exchange(bad, client); err == nil {
		t.Fatal("exchange of a changed credential passed")
	}
	// A renewal, a mint, a stop, and the end of the session.
	renewed := e.mustExchange(cred, server.Audience)
	minted := e.mustMint("runner:logs", day)
	if _, err := admin.StopSubject(ctx, api.StopSubjectRequest{Subject: "runner:logs"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.client(cred).EndSession(ctx, api.EndSessionRequest{}); err != nil {
		t.Fatal(err)
	}

	log := e.logs.String()
	lines := logLines(t, log)
	secrets := map[string]string{
		"the credential": cred, "the exchanged token": ex.Token, "the changed credential": bad,
		"the renewed credential": renewed.Token, "the minted credential": minted.Credential,
		"the login_id": r.LoginId, "the code": code, "the start token": startToken(r.Url),
		"the API key of LinkKeys": e.d.APIKey,
	}
	for i, raw := range strings.Split(strings.TrimSpace(log), "\n") {
		if strings.Contains(raw, "eyJ") {
			t.Errorf("log line %d has a token (eyJ): %s", i, raw)
		}
		if l := strings.ToLower(raw); strings.Contains(l, "authorization") || strings.Contains(l, "bearer") {
			t.Errorf("log line %d has an Authorization header: %s", i, raw)
		}
		for what, s := range secrets {
			if s != "" && strings.Contains(raw, s) {
				t.Errorf("log line %d has %s: %s", i, what, raw)
			}
		}
	}

	// Each named event has its line, with who and what.
	wantLogLine(t, lines, "sign-in", "sub", alice, "client", client, "sid", cc.Sid)
	wantLogLine(t, lines, "token issued", "sub", alice, "aud", server.Audience, "jti", cc.Jti, "exp", fmt.Sprint(cc.Exp),
		"alg", token.MLDSA44, "kid", e.keys.Signing.KID())
	wantLogLine(t, lines, "token issued", "sub", alice, "aud", client, "jti", exc.Jti, "exp", fmt.Sprint(exc.Exp),
		"alg", token.MLDSA44, "kid", e.keys.Signing.KID())
	wantLogLine(t, lines, "exchange refused", "code", "scope_not_allowed", "sub", alice)
	wantLogLine(t, lines, "exchange refused", "code", "credential_invalid", "sub", "")
	wantLogLine(t, lines, "credential renewed", "sub", alice, "sid", cc.Sid)
	wantLogLine(t, lines, "credential minted", "by", root, "subject", "runner:logs")
	wantLogLine(t, lines, "subject stopped", "by", root, "subject", "runner:logs")
	wantLogLine(t, lines, "session ended", "sub", alice, "sid", cc.Sid)
	wantLogLine(t, lines, "subject roles set", "by", root, "subject", alice, "roles", "[app.user]")
	wantLogLine(t, lines, "role subjects set", "by", root, "role", "app.home", "subjects", "[service:home]")
	wantLogLine(t, lines, "audience changed", "by", root, "audience", client, "alg", token.MLDSA44)
	wantLogLine(t, lines, "role scopes set", "by", root, "audience", client, "role", "app.user", "scopes", "[x:read x:write]")
}
