package verify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// The token rules 1 to 7 of section 4.4. They are a copy of the rules of
// the linkchain server (internal/token), so this module imports no package
// of the server.

// MaxLen is the longest token that Verify parses (rule 1).
const MaxLen = 8192

// Leeway is the time after exp in which a token is still good (rule 6).
const Leeway = 60 * time.Second

// typ is the only header typ (RFC 9068).
const typ = "at+jwt"

// The reasons of a refusal. Verify wraps one of them in each error.
var (
	ErrTooLong    = errors.New("verify: token longer than 8192 bytes")
	ErrMalformed  = errors.New("verify: malformed token")
	ErrHeader     = errors.New("verify: bad header")
	ErrAlg        = errors.New("verify: algorithm refused")
	ErrUnknownKID = errors.New("verify: unknown kid")
	ErrSignature  = errors.New("verify: bad signature")
	ErrIssuer     = errors.New("verify: wrong issuer")
	ErrAudience   = errors.New("verify: wrong audience")
	ErrExpired    = errors.New("verify: expired")
)

// claims are the claims of section 4.1 that a verifier reads.
type claims struct {
	Iss, Sub, Aud, Scope, ClientID, Name, Sid, Jti string
	Iat, Exp                                       int64
}

type header struct {
	Alg, Kid, Typ string
}

// parsed is a token after the checks that need no key: its length, its
// three parts in strict base64url, and its header.
type parsed struct {
	h       header
	input   []byte // the JWS signing input
	sig     []byte
	payload []byte
}

// parse applies the rules 1, 2, 4, 7, and the alg part of rule 3.
func parse(token, alg string) (parsed, error) {
	if len(token) > MaxLen {
		return parsed{}, ErrTooLong
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return parsed{}, fmt.Errorf("%w: want 3 parts, got %d", ErrMalformed, len(parts))
	}
	hb, err := strictB64(parts[0])
	if err != nil {
		return parsed{}, fmt.Errorf("%w: header: %v", ErrMalformed, err)
	}
	h, err := parseHeader(hb)
	if err != nil {
		return parsed{}, err
	}
	if h.Alg == "none" || strings.HasPrefix(h.Alg, "HS") {
		return parsed{}, fmt.Errorf("%w: %q is never accepted", ErrAlg, h.Alg)
	}
	if h.Alg != alg {
		return parsed{}, fmt.Errorf("%w: %q, the audience uses %q", ErrAlg, h.Alg, alg)
	}
	sig, err := strictB64(parts[2])
	if err != nil {
		return parsed{}, fmt.Errorf("%w: signature: %v", ErrMalformed, err)
	}
	pb, err := strictB64(parts[1])
	if err != nil {
		return parsed{}, fmt.Errorf("%w: claims: %v", ErrMalformed, err)
	}
	return parsed{h: h, input: []byte(parts[0] + "." + parts[1]), sig: sig, payload: pb}, nil
}

// check verifies the signature of p with k, then the claims: rules 3 (the
// key), 5, and 6.
func check(p parsed, k *key, alg, issuer, audience string, now time.Time) (claims, error) {
	if k.alg != alg {
		// The key set has only keys of alg; this is a second guard.
		return claims{}, fmt.Errorf("%w: key %q is %s, the audience uses %s", ErrAlg, k.kid, k.alg, alg)
	}
	ok := false
	switch k.alg {
	case MLDSA44:
		ok = mldsa.Verify(k.mldsaPub, p.input, p.sig, nil) == nil
	case EdDSA:
		ok = ed25519.Verify(k.edPub, p.input, p.sig)
	}
	if !ok {
		return claims{}, ErrSignature
	}
	c, err := parseClaims(p.payload)
	if err != nil {
		return claims{}, err
	}
	if c.Iss != issuer {
		return claims{}, fmt.Errorf("%w: %q", ErrIssuer, c.Iss)
	}
	if c.Aud != audience {
		return claims{}, fmt.Errorf("%w: %q", ErrAudience, c.Aud)
	}
	// now >= exp + 60 s, in whole seconds; exp + 60 is a whole second.
	if now.Unix()-int64(Leeway/time.Second) >= c.Exp {
		return claims{}, fmt.Errorf("%w: exp %d", ErrExpired, c.Exp)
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
func parseClaims(b []byte) (claims, error) {
	m, err := decodeObject(b)
	if err != nil {
		return claims{}, fmt.Errorf("%w: claims: %v", ErrMalformed, err)
	}
	var c claims
	if raw, ok := m["aud"]; !ok || decodeString(raw, &c.Aud) != nil {
		return claims{}, fmt.Errorf("%w: aud must be one string", ErrAudience)
	}
	if _, ok := m["exp"]; !ok {
		return claims{}, fmt.Errorf("%w: no exp", ErrMalformed)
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
			return claims{}, fmt.Errorf("%w: claim %q is null", ErrMalformed, name)
		}
		if err := json.Unmarshal(raw, v); err != nil {
			return claims{}, fmt.Errorf("%w: claim %q: %v", ErrMalformed, name, err)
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
