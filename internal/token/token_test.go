package token

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

const (
	testIssuer   = "https://linkchain.example.local"
	testAudience = "magi"
)

func testClaims(now time.Time) Claims {
	return Claims{
		Iss:      testIssuer,
		Sub:      "service:magi",
		Aud:      testAudience,
		Scope:    "a.read b.write",
		ClientID: testAudience,
		Iat:      now.Unix(),
		Exp:      now.Add(time.Hour).Unix(),
	}
}

func testConfig(alg string, now time.Time, keys ...*Key) Config {
	return Config{Alg: alg, Issuer: testIssuer, Audience: testAudience, Keys: keys, Now: func() time.Time { return now }}
}

func genKey(t *testing.T, alg string) *Key {
	t.Helper()
	k, err := GenerateKey(alg)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func issue(t *testing.T, c Claims, k *Key) string {
	t.Helper()
	tok, err := Issue(c, k)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// signRaw signs the given encoded header and claims with the real signer of
// the package, so a test can make a token that Issue never makes.
func signRaw(t *testing.T, k *Key, encHeader, encClaims string) string {
	t.Helper()
	input := encHeader + "." + encClaims
	sig, err := sign(k, []byte(input))
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func enc(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func encJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func wantErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("verify: %v, want %v", err, want)
	}
}

var algs = []string{MLDSA44, EdDSA}

func TestGoodToken(t *testing.T) {
	for _, alg := range algs {
		t.Run(alg, func(t *testing.T) {
			now := time.Unix(1_800_000_000, 0)
			k := genKey(t, alg)
			c := testClaims(now)
			c.Name = "Magi"
			tok := issue(t, c, k)

			parts := strings.Split(tok, ".")
			if len(parts) != 3 {
				t.Fatalf("token has %d parts", len(parts))
			}
			h, err := base64.RawURLEncoding.DecodeString(parts[0])
			if err != nil {
				t.Fatal(err)
			}
			if want := `{"alg":"` + alg + `","kid":"` + k.KID() + `","typ":"at+jwt"}`; string(h) != want {
				t.Fatalf("header %s, want %s", h, want)
			}

			got, err := Verify(tok, testConfig(alg, now, k.Public()))
			if err != nil {
				t.Fatal(err)
			}
			jti, err := base64.RawURLEncoding.Strict().DecodeString(got.Jti)
			if err != nil || len(jti) != 16 {
				t.Fatalf("jti %q: want 16 bytes base64url (%v)", got.Jti, err)
			}
			c.Jti = got.Jti
			if got != c {
				t.Fatalf("claims %+v, want %+v", got, c)
			}
		})
	}
}

// Sign is randomized for ML-DSA: two tokens of the same claims differ, and
// both verify.
func TestMLDSASignIsRandomized(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	k := genKey(t, MLDSA44)
	c := testClaims(now)
	c.Jti = "AAAAAAAAAAAAAAAAAAAAAA"
	a, b := issue(t, c, k), issue(t, c, k)
	if a == b {
		t.Fatal("two signatures of the same claims are equal")
	}
	for _, tok := range []string{a, b} {
		if _, err := Verify(tok, testConfig(MLDSA44, now, k)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestChangedByte(t *testing.T) {
	for _, alg := range algs {
		for _, part := range []int{1, 2} {
			t.Run(alg+"/part"+string(rune('0'+part)), func(t *testing.T) {
				now := time.Unix(1_800_000_000, 0)
				k := genKey(t, alg)
				parts := strings.Split(issue(t, testClaims(now), k), ".")
				b := []byte(parts[part])
				i := len(b) / 2
				if b[i] == 'A' {
					b[i] = 'B'
				} else {
					b[i] = 'A'
				}
				parts[part] = string(b)
				_, err := Verify(strings.Join(parts, "."), testConfig(alg, now, k))
				wantErr(t, err, ErrSignature)
			})
		}
	}
}

// The header of an ML-DSA token says EdDSA: the ML-DSA verifier refuses it.
func TestAlgSwap(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	k := genKey(t, MLDSA44)
	parts := strings.Split(issue(t, testClaims(now), k), ".")
	parts[0] = encJSON(t, header{Alg: EdDSA, Kid: k.KID(), Typ: "at+jwt"})
	_, err := Verify(strings.Join(parts, "."), testConfig(MLDSA44, now, k))
	wantErr(t, err, ErrAlg)
}

// An EdDSA token at an ML-DSA audience is refused, even when the verifier
// has the Ed25519 key.
func TestEdDSATokenAtMLDSAAudience(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	ed, ml := genKey(t, EdDSA), genKey(t, MLDSA44)
	tok := issue(t, testClaims(now), ed)
	_, err := Verify(tok, testConfig(MLDSA44, now, ml.Public(), ed.Public()))
	wantErr(t, err, ErrAlg)
}

// The kid names a key whose JWK alg is not the algorithm of the audience.
func TestKeyOfOtherAlg(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	ed, ml := genKey(t, EdDSA), genKey(t, MLDSA44)
	h := encJSON(t, header{Alg: EdDSA, Kid: ml.KID(), Typ: "at+jwt"})
	tok := signRaw(t, ed, h, encJSON(t, testClaims(now)))
	_, err := Verify(tok, testConfig(EdDSA, now, ed.Public(), ml.Public()))
	wantErr(t, err, ErrKeyAlg)
}

func TestUnknownKID(t *testing.T) {
	for _, alg := range algs {
		t.Run(alg, func(t *testing.T) {
			now := time.Unix(1_800_000_000, 0)
			k, other := genKey(t, alg), genKey(t, alg)
			_, err := Verify(issue(t, testClaims(now), k), testConfig(alg, now, other.Public()))
			wantErr(t, err, ErrUnknownKID)
		})
	}
}

func TestExpiryLeeway(t *testing.T) {
	for _, alg := range algs {
		t.Run(alg, func(t *testing.T) {
			iat := time.Unix(1_800_000_000, 0)
			k := genKey(t, alg)
			c := testClaims(iat)
			tok := issue(t, c, k)
			exp := time.Unix(c.Exp, 0)
			for _, tc := range []struct {
				at   time.Time
				good bool
			}{
				{exp.Add(-time.Second), true},
				{exp, true},
				{exp.Add(59 * time.Second), true},
				{exp.Add(59*time.Second + 999*time.Millisecond), true},
				{exp.Add(60 * time.Second), false},
				{exp.Add(time.Hour), false},
			} {
				_, err := Verify(tok, testConfig(alg, tc.at, k))
				if tc.good && err != nil {
					t.Errorf("at exp%+v: %v, want good", tc.at.Sub(exp), err)
				}
				if !tc.good && !errors.Is(err, ErrExpired) {
					t.Errorf("at exp%+v: %v, want %v", tc.at.Sub(exp), err, ErrExpired)
				}
			}
		})
	}
}

// A real token longer than 8,192 bytes is refused; the longest token of at
// most 8,192 bytes is good.
func TestTooLong(t *testing.T) {
	for _, alg := range algs {
		t.Run(alg, func(t *testing.T) {
			now := time.Unix(1_800_000_000, 0)
			k := genKey(t, alg)
			c := testClaims(now)
			c.Jti = "AAAAAAAAAAAAAAAAAAAAAA"
			var fit, over string
			for n := 0; over == ""; n++ {
				c.Name = strings.Repeat("n", n)
				tok := issue(t, c, k)
				if len(tok) <= MaxLen {
					fit = tok
				} else {
					over = tok
				}
			}
			if fit == "" || len(over) != len(fit)+1 && len(over) != len(fit)+2 {
				t.Fatalf("lengths %d and %d", len(fit), len(over))
			}
			if _, err := Verify(fit, testConfig(alg, now, k)); err != nil {
				t.Fatalf("token of %d bytes: %v", len(fit), err)
			}
			_, err := Verify(over, testConfig(alg, now, k))
			wantErr(t, err, ErrTooLong)
		})
	}
	// The length check comes before the parse.
	_, err := Verify(strings.Repeat("!", MaxLen+1), testConfig(MLDSA44, time.Now()))
	wantErr(t, err, ErrTooLong)
}

func TestHeaderFields(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	k := genKey(t, EdDSA)
	kid := k.KID()
	claims := encJSON(t, testClaims(now))
	for _, tc := range []struct {
		name, header string
		want         error
	}{
		{"extra field", `{"alg":"EdDSA","kid":"` + kid + `","typ":"at+jwt","cty":"JWT"}`, ErrHeader},
		{"jku", `{"alg":"EdDSA","kid":"` + kid + `","typ":"at+jwt","jku":"https://x.example/k"}`, ErrHeader},
		{"x5u", `{"alg":"EdDSA","kid":"` + kid + `","typ":"at+jwt","x5u":"https://x.example/c"}`, ErrHeader},
		{"jwk", `{"alg":"EdDSA","kid":"` + kid + `","typ":"at+jwt","jwk":{}}`, ErrHeader},
		{"x5c", `{"alg":"EdDSA","kid":"` + kid + `","typ":"at+jwt","x5c":[]}`, ErrHeader},
		{"crit", `{"alg":"EdDSA","kid":"` + kid + `","typ":"at+jwt","crit":["exp"]}`, ErrHeader},
		{"typ JWT", `{"alg":"EdDSA","kid":"` + kid + `","typ":"JWT"}`, ErrHeader},
		{"typ application/at+jwt", `{"alg":"EdDSA","kid":"` + kid + `","typ":"application/at+jwt"}`, ErrHeader},
		{"no typ", `{"alg":"EdDSA","kid":"` + kid + `"}`, ErrHeader},
		{"no kid", `{"alg":"EdDSA","typ":"at+jwt"}`, ErrHeader},
		{"kid not a string", `{"alg":"EdDSA","kid":1,"typ":"at+jwt"}`, ErrHeader},
		{"alg twice", `{"alg":"none","alg":"EdDSA","kid":"` + kid + `","typ":"at+jwt"}`, ErrMalformed},
		{"alg none", `{"alg":"none","kid":"` + kid + `","typ":"at+jwt"}`, ErrAlg},
		{"alg HS256", `{"alg":"HS256","kid":"` + kid + `","typ":"at+jwt"}`, ErrAlg},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Verify(signRaw(t, k, enc(tc.header), claims), testConfig(EdDSA, now, k))
			wantErr(t, err, tc.want)
		})
	}
	// The same header with only alg, kid, and typ is good: the cases above
	// fail for their own reason.
	good := `{"alg":"EdDSA","kid":"` + kid + `","typ":"at+jwt"}`
	if _, err := Verify(signRaw(t, k, enc(good), claims), testConfig(EdDSA, now, k)); err != nil {
		t.Fatal(err)
	}
}

func TestAudArray(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	k := genKey(t, MLDSA44)
	h := encJSON(t, header{Alg: MLDSA44, Kid: k.KID(), Typ: "at+jwt"})
	c := testClaims(now)
	claims := `{"iss":"` + testIssuer + `","sub":"service:magi","aud":["` + testAudience + `"],"scope":"","client_id":"magi","iat":` +
		jsonInt(c.Iat) + `,"exp":` + jsonInt(c.Exp) + `,"jti":"AAAAAAAAAAAAAAAAAAAAAA"}`
	_, err := Verify(signRaw(t, k, h, enc(claims)), testConfig(MLDSA44, now, k))
	wantErr(t, err, ErrAudience)
}

func jsonInt(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestIssuerAndAudience(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	k := genKey(t, MLDSA44)
	tok := issue(t, testClaims(now), k)

	cfg := testConfig(MLDSA44, now, k)
	cfg.Issuer = "https://other.example.local"
	_, err := Verify(tok, cfg)
	wantErr(t, err, ErrIssuer)

	cfg = testConfig(MLDSA44, now, k)
	cfg.Audience = "nats"
	_, err = Verify(tok, cfg)
	wantErr(t, err, ErrAudience)
}

func TestClaimRules(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	k := genKey(t, EdDSA)
	h := encJSON(t, header{Alg: EdDSA, Kid: k.KID(), Typ: "at+jwt"})
	exp := jsonInt(now.Add(time.Hour).Unix())
	base := `"iss":"` + testIssuer + `","sub":"service:magi","aud":"` + testAudience + `"`
	for _, tc := range []struct {
		name, claims string
		want         error
	}{
		{"no exp", `{` + base + `}`, ErrMalformed},
		{"exp a string", `{` + base + `,"exp":"` + exp + `"}`, ErrMalformed},
		{"exp a fraction", `{` + base + `,"exp":` + exp + `.5}`, ErrMalformed},
		{"exp null", `{` + base + `,"exp":null}`, ErrMalformed},
		{"aud twice", `{` + base + `,"aud":"other","exp":` + exp + `}`, ErrMalformed},
		{"no aud", `{"iss":"` + testIssuer + `","exp":` + exp + `}`, ErrAudience},
		{"aud of other case", `{"iss":"` + testIssuer + `","AUD":"` + testAudience + `","exp":` + exp + `}`, ErrAudience},
		{"not an object", `[]`, ErrMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Verify(signRaw(t, k, h, enc(tc.claims)), testConfig(EdDSA, now, k))
			wantErr(t, err, tc.want)
		})
	}
	// Claims that the verifier does not know are ignored.
	extra := `{` + base + `,"exp":` + exp + `,"act":{"sub":"x"},"other":1}`
	if _, err := Verify(signRaw(t, k, h, enc(extra)), testConfig(EdDSA, now, k)); err != nil {
		t.Fatalf("unknown claims: %v", err)
	}
}

// Rule 7: each part is strict base64url. The bad encodings are signed, so
// only the decoding refuses them.
func TestStrictBase64(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	k := genKey(t, EdDSA)
	h := encJSON(t, header{Alg: EdDSA, Kid: k.KID(), Typ: "at+jwt"})
	c := encJSON(t, testClaims(now))
	if _, err := Verify(signRaw(t, k, h, c), testConfig(EdDSA, now, k)); err != nil {
		t.Fatalf("good: %v", err)
	}
	// The header JSON is 3n+1 bytes long with a final space, so its last
	// character carries unused bits.
	hj := `{"alg":"EdDSA","kid":"` + k.KID() + `","typ":"at+jwt"}`
	for len(hj)%3 != 1 {
		hj += " "
	}
	hOdd := enc(hj)
	if _, err := Verify(signRaw(t, k, hOdd, c), testConfig(EdDSA, now, k)); err != nil {
		t.Fatalf("header with spaces: %v", err)
	}
	last := hOdd[len(hOdd)-1]
	nonCanon := hOdd[:len(hOdd)-1] + string(last+1)
	for name, tok := range map[string]string{
		"padded header":        signRaw(t, k, base64.URLEncoding.EncodeToString([]byte(hj)), c),
		"non-canonical header": signRaw(t, k, nonCanon, c),
		"newline in header":    signRaw(t, k, h[:10]+"\n"+h[10:], c),
		"standard alphabet":    signRaw(t, k, strings.NewReplacer("-", "+", "_", "/").Replace(h)+"+", c),
		"newline in claims":    signRaw(t, k, h, c[:10]+"\r\n"+c[10:]),
		"padded signature":     signRaw(t, k, h, c) + "==",
		"two parts":            h + "." + c,
		"four parts":           signRaw(t, k, h, c) + ".x",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Verify(tok, testConfig(EdDSA, now, k))
			wantErr(t, err, ErrMalformed)
		})
	}
}

func TestIssueNeedsPrivateKey(t *testing.T) {
	k := genKey(t, MLDSA44)
	if _, err := Issue(testClaims(time.Now()), k.Public()); err == nil {
		t.Fatal("Issue with a public key: no error")
	}
}
