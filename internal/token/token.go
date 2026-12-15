// Package token issues and verifies linkchain tokens (design section 4): a
// JWS in compact form, profile RFC 9068, signed with ML-DSA-44 or EdDSA.
package token

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// MaxLen is the longest token that Verify parses (section 4.4 rule 1).
const MaxLen = 8192

// Leeway is the time after exp in which a token is still good (rule 6).
const Leeway = 60 * time.Second

// typ is the only header typ (RFC 9068).
const typ = "at+jwt"

// The reasons of a refusal. Verify wraps one of them in each error.
var (
	ErrTooLong    = errors.New("token: longer than 8192 bytes")
	ErrMalformed  = errors.New("token: malformed")
	ErrHeader     = errors.New("token: bad header")
	ErrAlg        = errors.New("token: algorithm refused")
	ErrUnknownKID = errors.New("token: unknown kid")
	ErrKeyAlg     = errors.New("token: key of another algorithm")
	ErrSignature  = errors.New("token: bad signature")
	ErrIssuer     = errors.New("token: wrong issuer")
	ErrAudience   = errors.New("token: wrong audience")
	ErrExpired    = errors.New("token: expired")
)

// Claims are the claims of section 4.1. Name and Sid are left out of the
// token when they are empty. act is reserved and never set.
type Claims struct {
	Iss      string `json:"iss"`
	Sub      string `json:"sub"`
	Aud      string `json:"aud"`
	Scope    string `json:"scope"`
	ClientID string `json:"client_id"`
	Name     string `json:"name,omitempty"`
	Sid      string `json:"sid,omitempty"`
	Iat      int64  `json:"iat"`
	Exp      int64  `json:"exp"`
	Jti      string `json:"jti"`
}

type header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

// Issue signs the claims with the key. When c.Jti is empty, Issue sets it
// to 16 random bytes in base64url.
func Issue(c Claims, k *Key) (string, error) {
	if k == nil || !k.private() {
		return "", errors.New("token: the key has no private part")
	}
	if c.Iss == "" || c.Sub == "" || c.Aud == "" || c.ClientID == "" {
		return "", errors.New("token: iss, sub, aud, and client_id are required")
	}
	if c.Exp <= c.Iat {
		return "", errors.New("token: exp must be after iat")
	}
	if c.Jti == "" {
		var b [16]byte
		rand.Read(b[:])
		c.Jti = base64.RawURLEncoding.EncodeToString(b[:])
	}
	h, err := json.Marshal(header{Alg: k.alg, Kid: k.kid, Typ: typ})
	if err != nil {
		return "", err
	}
	p, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	sig, err := sign(k, []byte(input))
	if err != nil {
		return "", err
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// sign signs the JWS signing input: pure ML-DSA-44 with an empty context and
// the randomized (hedged) Sign, or Ed25519.
func sign(k *Key, input []byte) ([]byte, error) {
	switch {
	case k.mldsaKey != nil:
		return k.mldsaKey.Sign(nil, input, nil)
	case k.edKey != nil:
		return ed25519.Sign(k.edKey, input), nil
	}
	return nil, errors.New("token: the key has no private part")
}

// Config is the configuration of a verifier for one audience.
type Config struct {
	// Alg is the one algorithm of the audience: MLDSA44 or EdDSA.
	Alg string
	// Issuer is the iss that a token must have.
	Issuer string
	// Audience is the aud that a token must have.
	Audience string
	// Keys are the verification keys. Verify picks one by kid.
	Keys []*Key
	// Now gives the time. Nil means time.Now.
	Now func() time.Time
}

// Verify checks the token by the rules 1 to 7 of section 4.4 and gives its
// claims.
func Verify(token string, cfg Config) (Claims, error) {
	if len(token) > MaxLen {
		return Claims{}, ErrTooLong
	}
	if cfg.Alg != MLDSA44 && cfg.Alg != EdDSA {
		return Claims{}, fmt.Errorf("token: verifier algorithm %q is not %s or %s", cfg.Alg, MLDSA44, EdDSA)
	}
	if cfg.Issuer == "" || cfg.Audience == "" {
		return Claims{}, errors.New("token: verifier needs an issuer and an audience")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Claims{}, fmt.Errorf("%w: want 3 parts, got %d", ErrMalformed, len(parts))
	}

	hb, err := strictB64(parts[0])
	if err != nil {
		return Claims{}, fmt.Errorf("%w: header: %v", ErrMalformed, err)
	}
	h, err := parseHeader(hb)
	if err != nil {
		return Claims{}, err
	}
	if h.Alg == "none" || strings.HasPrefix(h.Alg, "HS") {
		return Claims{}, fmt.Errorf("%w: %q is never accepted", ErrAlg, h.Alg)
	}
	if h.Alg != cfg.Alg {
		return Claims{}, fmt.Errorf("%w: %q, the audience uses %q", ErrAlg, h.Alg, cfg.Alg)
	}

	var key *Key
	for _, k := range cfg.Keys {
		if k.kid == h.Kid {
			key = k
			break
		}
	}
	if key == nil {
		return Claims{}, fmt.Errorf("%w: %q", ErrUnknownKID, h.Kid)
	}
	if key.alg != cfg.Alg {
		return Claims{}, fmt.Errorf("%w: key %q is %s, the audience uses %s", ErrKeyAlg, key.kid, key.alg, cfg.Alg)
	}

	sig, err := strictB64(parts[2])
	if err != nil {
		return Claims{}, fmt.Errorf("%w: signature: %v", ErrMalformed, err)
	}
	input := []byte(parts[0] + "." + parts[1])
	switch key.alg {
	case MLDSA44:
		err = mldsa.Verify(key.mldsaPub, input, sig, nil)
	case EdDSA:
		if !ed25519.Verify(key.edPub, input, sig) {
			err = errors.New("ed25519")
		}
	default:
		err = errors.New("no key")
	}
	if err != nil {
		return Claims{}, ErrSignature
	}

	pb, err := strictB64(parts[1])
	if err != nil {
		return Claims{}, fmt.Errorf("%w: claims: %v", ErrMalformed, err)
	}
	c, err := parseClaims(pb)
	if err != nil {
		return Claims{}, err
	}
	if c.Iss != cfg.Issuer {
		return Claims{}, fmt.Errorf("%w: %q", ErrIssuer, c.Iss)
	}
	if c.Aud != cfg.Audience {
		return Claims{}, fmt.Errorf("%w: %q", ErrAudience, c.Aud)
	}
	now := time.Now
	if cfg.Now != nil {
		now = cfg.Now
	}
	// now >= exp + 60 s, in whole seconds; exp + 60 is a whole second.
	if now().Unix()-int64(Leeway/time.Second) >= c.Exp {
		return Claims{}, fmt.Errorf("%w: exp %d", ErrExpired, c.Exp)
	}
	return c, nil
}

// parseHeader reads a header that has exactly the fields alg, kid, and typ,
// with typ at+jwt.
func parseHeader(b []byte) (header, error) {
	m, err := decodeObject(b)
	if err != nil {
		return header{}, fmt.Errorf("%w: header: %v", ErrMalformed, err)
	}
	for _, f := range []string{"crit", "jku", "x5u", "jwk", "x5c"} {
		if _, ok := m[f]; ok {
			return header{}, fmt.Errorf("%w: field %q is refused", ErrHeader, f)
		}
	}
	for f := range m {
		if f != "alg" && f != "kid" && f != "typ" {
			return header{}, fmt.Errorf("%w: unknown field %q", ErrHeader, f)
		}
	}
	var h header
	for _, f := range []struct {
		name string
		v    *string
	}{{"alg", &h.Alg}, {"kid", &h.Kid}, {"typ", &h.Typ}} {
		raw, ok := m[f.name]
		if !ok {
			return header{}, fmt.Errorf("%w: no %q", ErrHeader, f.name)
		}
		if err := decodeString(raw, f.v); err != nil {
			return header{}, fmt.Errorf("%w: %q: %v", ErrHeader, f.name, err)
		}
	}
	if h.Typ != typ {
		return header{}, fmt.Errorf("%w: typ %q, want %q", ErrHeader, h.Typ, typ)
	}
	return h, nil
}

// parseClaims reads the claims of section 4.1 by their exact names. It
// ignores claims that it does not know. aud must be one string, and exp an
// integer.
func parseClaims(b []byte) (Claims, error) {
	m, err := decodeObject(b)
	if err != nil {
		return Claims{}, fmt.Errorf("%w: claims: %v", ErrMalformed, err)
	}
	var c Claims
	if raw, ok := m["aud"]; !ok || decodeString(raw, &c.Aud) != nil {
		return Claims{}, fmt.Errorf("%w: aud must be one string", ErrAudience)
	}
	if _, ok := m["exp"]; !ok {
		return Claims{}, fmt.Errorf("%w: no exp", ErrMalformed)
	}
	for name, v := range map[string]any{
		"iss": &c.Iss, "sub": &c.Sub, "scope": &c.Scope, "client_id": &c.ClientID,
		"name": &c.Name, "sid": &c.Sid, "jti": &c.Jti, "iat": &c.Iat, "exp": &c.Exp,
	} {
		raw, ok := m[name]
		if !ok {
			continue
		}
		if bytes.Equal(raw, []byte("null")) {
			return Claims{}, fmt.Errorf("%w: claim %q is null", ErrMalformed, name)
		}
		if err := json.Unmarshal(raw, v); err != nil {
			return Claims{}, fmt.Errorf("%w: claim %q: %v", ErrMalformed, name, err)
		}
	}
	return c, nil
}

// decodeString decodes a JSON string; null and other types are errors.
func decodeString(raw json.RawMessage, v *string) error {
	if len(raw) == 0 || raw[0] != '"' {
		return errors.New("not a string")
	}
	return json.Unmarshal(raw, v)
}

// decodeObject decodes one JSON object into its members. It refuses a name
// that comes twice and data after the object.
func decodeObject(b []byte) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	m := map[string]json.RawMessage{}
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, err
		}
		name, _ := t.(string)
		if _, dup := m[name]; dup {
			return nil, fmt.Errorf("name %q comes twice", name)
		}
		var v json.RawMessage
		if err := d.Decode(&v); err != nil {
			return nil, err
		}
		m[name] = v
	}
	if _, err := d.Token(); err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("data after the JSON object")
	}
	return m, nil
}

// strictB64 decodes base64url with no padding (rule 7). It refuses a
// non-canonical encoding: padding, line breaks, or unused bits that are not
// zero.
func strictB64(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, err
	}
	if base64.RawURLEncoding.EncodeToString(b) != s {
		return nil, errors.New("not canonical base64url")
	}
	return b, nil
}
