package server_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	api "github.com/catalystcommunity/linkchain/api"
	"github.com/catalystcommunity/linkchain/internal/server"
	"github.com/catalystcommunity/linkchain/internal/store"
)

// The legacy renewal of slice 2 (docs/design.md section 12.3, step 5),
// through the real HTTP transport with the generated client: a magi1.
// token of an imported machine renews to a linkchain machine credential,
// and nothing else.

const (
	magiIssuer = "magi"
	magiKID    = "magi-2026"
)

// magiKey is an Ed25519 key of Magi, made in the test.
type magiKey struct {
	priv ed25519.PrivateKey
	kid  string
}

func newMagiKey(t *testing.T, kid string) magiKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return magiKey{priv, kid}
}

func (k magiKey) legacy(issuer string) server.LegacyKey {
	return server.LegacyKey{Issuer: issuer, KID: k.kid, PublicKey: k.priv.Public().(ed25519.PublicKey)}
}

// magi1Payload is the base64url payload of the claims, as Magi makes it.
func magi1Payload(t *testing.T, claims map[string]any) string {
	t.Helper()
	b, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// signMagi1 gives "magi1.<payload>.<signature>", the signature over the
// ASCII bytes "magi1.<payload>".
func (k magiKey) signMagi1(payload string) string {
	sig := ed25519.Sign(k.priv, []byte("magi1."+payload))
	return "magi1." + payload + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// claims gives the claims of a magi1. machine token of sub, issued an hour
// ago and good for a day, at the time of the service.
func (e env) magiClaims(sub string) map[string]any {
	now := e.nowMs() / 1000
	return map[string]any{"sub": sub, "kind": "machine", "scopes": []string{"release:read"}, "iss": magiIssuer,
		"kid": magiKID, "iat": now - 3600, "exp": now + 86400, "name": "Runner " + sub}
}

// legacySetup has the legacy key, the end of the legacy renewal in 31
// days, and these records that import-magi makes: runner:r1, and
// runner:stopped with a stop time a minute ago. runner:minted is a machine
// that mint made, not import-magi. runner:r1 has the role app.user.
func legacySetup(t *testing.T) (env, magiKey) {
	t.Helper()
	k := newMagiKey(t, magiKID)
	e := exchangeSetupWith(t, options{legacyKeys: []server.LegacyKey{k.legacy(magiIssuer)},
		legacyUntil: time.Now().Add(31 * day)})
	stop := e.nowMs() - time.Minute.Milliseconds()
	res, err := e.db.ImportMagi(context.Background(), store.MagiImport{Machines: []store.Subject{
		{Subject: "runner:r1", Class: store.ClassMachine, Renews: true, CreatedMs: 1, CreatedBy: store.ImportedFromMagi},
		{Subject: "runner:stopped", Class: store.ClassMachine, Renews: true, StoppedMs: &stop, CreatedMs: 1, CreatedBy: store.ImportedFromMagi},
	}})
	if err != nil || res.Machines.Added != 2 {
		t.Fatalf("import = %+v, %v", res, err)
	}
	e.grant("runner:r1", "app.user")
	e.mustMint("runner:minted", time.Hour)
	return e, k
}

// A magi1. token of an imported runner renews to a linkchain machine
// credential of 30 days, which exchanges as a credential of a normal
// renewal does. The log has a legacy renewal line with the subject, and
// never the token.
func TestLegacyRenewal(t *testing.T) {
	e, k := legacySetup(t)
	tok := k.signMagi1(magi1Payload(t, e.magiClaims("runner:r1")))
	r := e.mustExchange(tok, server.Audience)
	c := e.claims(r.Token, server.Audience, r.ExpiresMs)
	near(t, "legacy renewal expires_ms", int64(r.ExpiresMs), e.nowMs()+server.MachineTTL.Milliseconds())
	if r.Subject != "runner:r1" || r.Audience != server.Audience || len(r.Scope) != 0 || c.Sub != "runner:r1" ||
		c.Aud != server.Audience || c.Scope != "" || c.Sid != "" || c.Iss != public || c.Name != "Runner runner:r1" {
		t.Fatalf("legacy renewal %+v, claims %+v", r, c)
	}
	// The new credential is a credential: it exchanges and renews.
	x := e.mustExchange(r.Token, client)
	if strings.Join(x.Scope, " ") != "x:read x:write" {
		t.Fatalf("exchange of the new credential: scope %v", x.Scope)
	}
	e.mustExchange(r.Token, server.Audience)
	logs := e.logs.String()
	if !strings.Contains(logs, `"level":"INFO","msg":"legacy renewal","sub":"runner:r1"`) {
		t.Fatalf("no legacy renewal log line: %s", logs)
	}
	if strings.Count(logs, `"msg":"legacy renewal"`) != 1 {
		t.Fatalf("one legacy renewal, but the log has %d lines of it", strings.Count(logs, `"msg":"legacy renewal"`))
	}
	if strings.Contains(logs, tok) || strings.Contains(logs, strings.Split(tok, ".")[2]) {
		t.Fatal("the log has the magi1. token")
	}

	// A stopped subject whose token was issued after the stop renews.
	claims := e.magiClaims("runner:stopped")
	claims["iat"] = e.nowMs()/1000 + 1
	r = e.mustExchange(k.signMagi1(magi1Payload(t, claims)), server.Audience)
	if r.Subject != "runner:stopped" {
		t.Fatalf("renewal after the stop: %+v", r)
	}
	// An inference machine renews too.
	if _, err := e.db.ImportMagi(context.Background(), store.MagiImport{Machines: []store.Subject{
		{Subject: "inference:gpu-1", Class: store.ClassMachine, Renews: true, CreatedMs: 1, CreatedBy: store.ImportedFromMagi}}}); err != nil {
		t.Fatal(err)
	}
	r = e.mustExchange(k.signMagi1(magi1Payload(t, e.magiClaims("inference:gpu-1"))), server.Audience)
	if r.Subject != "inference:gpu-1" {
		t.Fatalf("inference renewal: %+v", r)
	}
}

// flipTrailingBit sets a bit after the last byte of a base64url string with
// no padding: a lenient decoder gives the same bytes, a strict one refuses.
func flipTrailingBit(t *testing.T, s string) string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	if len(s)%4 == 0 {
		t.Fatalf("%q has no trailing bits", s)
	}
	v := strings.IndexByte(alphabet, s[len(s)-1])
	out := s[:len(s)-1] + string(alphabet[v|1])
	if b, err := base64.RawURLEncoding.DecodeString(out); err != nil || len(b) == 0 {
		t.Fatalf("a lenient decoder refuses %q: %v", out, err)
	}
	return out
}

// Each rule of a magi1. token, and each place where it is not accepted.
func TestLegacyRenewalRefused(t *testing.T) {
	e, k := legacySetup(t)
	good := magi1Payload(t, e.magiClaims("runner:r1"))
	with := func(sub string, change func(map[string]any)) string {
		c := e.magiClaims(sub)
		if change != nil {
			change(c)
		}
		return magi1Payload(t, c)
	}
	// A payload whose JSON needs base64 padding, padded and signed as it
	// is: only the padding is wrong.
	padClaims := e.magiClaims("runner:r1")
	for {
		b, _ := json.Marshal(padClaims)
		if len(b)%3 != 0 {
			break
		}
		padClaims["name"] = padClaims["name"].(string) + "x"
	}
	padJSON, _ := json.Marshal(padClaims)
	padded := base64.URLEncoding.EncodeToString(padJSON)
	if !strings.HasSuffix(padded, "=") {
		t.Fatalf("payload %q has no padding", padded)
	}
	goodTok := k.signMagi1(good)
	parts := strings.Split(goodTok, ".")
	other := newMagiKey(t, magiKID)
	otherKID := newMagiKey(t, "magi-other")
	tamperedClaims := e.magiClaims("runner:r1")
	tamperedClaims["exp"] = tamperedClaims["exp"].(int64) + 86400

	cases := []struct {
		name   string
		tok    string
		status int
		code   string
		text   string
		sub    string
	}{
		{"unknown subject", k.signMagi1(with("runner:ghost", nil)), 403, "subject_not_permitted", "runner:ghost has no identity record", "runner:ghost"},
		{"a machine that import-magi did not make", k.signMagi1(with("runner:minted", nil)), 403, "subject_not_permitted",
			"runner:minted is not a machine imported from Magi; a magi1. token does not renew it", "runner:minted"},
		{"not a runner or inference subject", k.signMagi1(with("service:magi", nil)), 403, "subject_not_permitted",
			`a magi1. token renews only a runner or inference machine, not "service:magi"`, "service:magi"},
		{"stopped subject: iat before the stop", k.signMagi1(with("runner:stopped", nil)), 403, "subject_stopped", "runner:stopped is stopped", "runner:stopped"},
		{"expired", k.signMagi1(with("runner:r1", func(c map[string]any) { c["exp"] = e.nowMs()/1000 - 1 })), 401, "credential_invalid", "magi1. token: expired", ""},
		{"wrong kid", otherKID.signMagi1(with("runner:r1", func(c map[string]any) { c["kid"] = "magi-other" })), 401, "credential_invalid", "magi1. token: unknown kid", ""},
		{"wrong issuer", k.signMagi1(with("runner:r1", func(c map[string]any) { c["iss"] = "evil" })), 401, "credential_invalid", "magi1. token: wrong issuer", ""},
		{"signed by another key with the kid", other.signMagi1(good), 401, "credential_invalid", "magi1. token: bad signature", ""},
		{"tampered payload", "magi1." + magi1Payload(t, tamperedClaims) + "." + parts[2], 401, "credential_invalid", "magi1. token: bad signature", ""},
		{"tampered subject", "magi1." + with("runner:stopped", nil) + "." + parts[2], 401, "credential_invalid", "magi1. token: bad signature", ""},
		{"non-strict base64: padding", k.signMagi1(padded), 401, "credential_invalid", "magi1. token: payload: not base64url with no padding", ""},
		{"non-strict base64: bits after the last byte", parts[0] + "." + parts[1] + "." + flipTrailingBit(t, parts[2]), 401, "credential_invalid", "magi1. token: signature: illegal base64 data", ""},
		{"non-strict base64: a line break", k.signMagi1(good[:10] + "\n" + good[10:]), 401, "credential_invalid", "magi1. token: payload: not base64url with no padding", ""},
		{"non-strict base64: standard alphabet", "magi1." + good + "." + strings.NewReplacer("-", "+", "_", "/").Replace(parts[2]) + "+", 401, "credential_invalid", "magi1. token: signature: not base64url", ""},
		{"four parts", goodTok + ".x", 401, "credential_invalid", "magi1. token: not magi1.<payload>.<signature>", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := e.exchange(tc.tok, server.Audience)
			e.wantRefused(t, tc.name, err, tc.status, tc.code, tc.text, tc.sub)
		})
	}
	if strings.Contains(e.logs.String(), `"msg":"legacy renewal"`) {
		t.Fatalf("a refused magi1. token has a legacy renewal line: %s", e.logs.String())
	}

	// The good token renews; the cases above fail for their reason only.
	e.mustExchange(goodTok, server.Audience)

	// Never at exchange for another audience, also for an imported runner
	// with a role there.
	_, err := e.exchange(goodTok, client)
	e.wantRefused(t, "exchange for app", err, 400, "credential_type_unsupported", "a magi1. token does not exchange", "")
	// Never as the bearer token of another operation.
	_, err = e.client(goodTok).WhoAmI(context.Background(), api.WhoAmIRequest{})
	wantErr(t, "who-am-i with a magi1. token", err, 401, "")
	_, err = e.admin(goodTok).ListAudiences(context.Background(), api.ListAudiencesRequest{})
	wantErr(t, "list-audiences with a magi1. token", err, 401, "")

	// After LINKCHAIN_LEGACY_UNTIL: refused.
	e.offset.Store((31*day + time.Minute).Milliseconds())
	late := k.signMagi1(magi1Payload(t, e.magiClaims("runner:r1")))
	_, err = e.exchange(late, server.Audience)
	e.wantRefused(t, "after LINKCHAIN_LEGACY_UNTIL", err, 400, "credential_type_unsupported", "the renewal of magi1. tokens ended at ", "")
}

// Without LINKCHAIN_LEGACY_KEYS, a magi1. token does not renew.
func TestLegacyRenewalOff(t *testing.T) {
	e := exchangeSetup(t)
	k := newMagiKey(t, magiKID)
	if _, err := e.db.ImportMagi(context.Background(), store.MagiImport{Machines: []store.Subject{
		{Subject: "runner:r1", Class: store.ClassMachine, Renews: true, CreatedMs: 1, CreatedBy: store.ImportedFromMagi}}}); err != nil {
		t.Fatal(err)
	}
	_, err := e.exchange(k.signMagi1(magi1Payload(t, e.magiClaims("runner:r1"))), server.Audience)
	e.wantRefused(t, "legacy renewal off", err, 400, "credential_type_unsupported", "a magi1. token does not exchange", "")
}

// The key file of LINKCHAIN_LEGACY_KEYS: one object or a list; public_key
// in standard or URL base64.
func TestParseLegacyKeys(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// A key whose base64 has + or / in the standard alphabet.
	for !strings.ContainsAny(base64.StdEncoding.EncodeToString(pub), "+/") {
		pub, _, _ = ed25519.GenerateKey(rand.Reader)
	}
	std, url := base64.StdEncoding.EncodeToString(pub), base64.RawURLEncoding.EncodeToString(pub)
	for name, file := range map[string]string{
		"object, standard base64": `{"issuer":"magi","kid":"k1","public_key":"` + std + `"}`,
		"object, URL base64":      `{"issuer":"magi","kid":"k1","public_key":"` + url + `"}`,
		"list":                    ` [{"issuer":"magi","kid":"k1","public_key":"` + url + `"}]`,
	} {
		keys, err := server.ParseLegacyKeys([]byte(file))
		if err != nil || len(keys) != 1 || keys[0].Issuer != "magi" || keys[0].KID != "k1" || !keys[0].PublicKey.Equal(pub) {
			t.Errorf("%s: %+v, %v", name, keys, err)
		}
	}
	keys, err := server.ParseLegacyKeys([]byte(`[{"issuer":"magi","kid":"k1","public_key":"` + std + `"},{"issuer":"magi2","kid":"k2","public_key":"` + url + `"}]`))
	if err != nil || len(keys) != 2 || keys[1].Issuer != "magi2" || keys[1].KID != "k2" {
		t.Errorf("two keys: %+v, %v", keys, err)
	}
	for name, tc := range map[string]struct{ file, want string }{
		"not JSON":        {`magi`, "not a JSON key object or list"},
		"empty list":      {`[]`, "no keys"},
		"no issuer":       {`{"kid":"k1","public_key":"` + std + `"}`, "issuer, kid, and public_key are required"},
		"no kid":          {`{"issuer":"magi","public_key":"` + std + `"}`, "issuer, kid, and public_key are required"},
		"short key":       {`{"issuer":"magi","kid":"k1","public_key":"` + std[:20] + `"}`, `key "k1": public_key is not the base64 of 32 Ed25519 bytes`},
		"not base64":      {`{"issuer":"magi","kid":"k1","public_key":"%%%"}`, `key "k1": public_key is not the base64`},
		"kid comes twice": {`[{"issuer":"magi","kid":"k1","public_key":"` + std + `"},{"issuer":"magi","kid":"k1","public_key":"` + url + `"}]`, `kid "k1" comes twice`},
	} {
		if _, err := server.ParseLegacyKeys([]byte(tc.file)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}
