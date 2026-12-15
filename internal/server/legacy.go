package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// The legacy renewal of slice 2 (docs/design.md section 12.3, step 5): for
// a limited time, a magi1. token of an imported machine renews to a
// linkchain machine credential. It never exchanges for another audience.

// magi1Prefix starts each magi1. token.
const magi1Prefix = "magi1."

// LegacyKey is one public key of Magi (LINKCHAIN_LEGACY_KEYS): magi1.
// tokens with its kid must have its issuer and verify with it.
type LegacyKey struct {
	Issuer    string
	KID       string
	PublicKey ed25519.PublicKey
}

// legacyKeyJSON is one key of the key file.
type legacyKeyJSON struct {
	Issuer    string `json:"issuer"`
	KID       string `json:"kid"`
	PublicKey string `json:"public_key"`
}

// ParseLegacyKeys reads the key file of LINKCHAIN_LEGACY_KEYS: one JSON
// object {"issuer", "kid", "public_key"} or a JSON list of them. public_key
// is the 32 bytes of an Ed25519 public key in standard or URL base64, with
// or without padding. Each kid comes one time.
func ParseLegacyKeys(b []byte) ([]LegacyKey, error) {
	b = bytes.TrimSpace(b)
	var list []legacyKeyJSON
	if len(b) > 0 && b[0] == '[' {
		if err := json.Unmarshal(b, &list); err != nil {
			return nil, fmt.Errorf("not a JSON list of keys: %w", err)
		}
	} else {
		var one legacyKeyJSON
		if err := json.Unmarshal(b, &one); err != nil {
			return nil, fmt.Errorf("not a JSON key object or list: %w", err)
		}
		list = []legacyKeyJSON{one}
	}
	if len(list) == 0 {
		return nil, errors.New("no keys")
	}
	var out []LegacyKey
	seen := map[string]bool{}
	for i, k := range list {
		if k.Issuer == "" || k.KID == "" || k.PublicKey == "" {
			return nil, fmt.Errorf("key %d: issuer, kid, and public_key are required", i)
		}
		if seen[k.KID] {
			return nil, fmt.Errorf("kid %q comes twice", k.KID)
		}
		seen[k.KID] = true
		pub, err := decodeKeyBytes(k.PublicKey)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("key %q: public_key is not the base64 of %d Ed25519 bytes", k.KID, ed25519.PublicKeySize)
		}
		out = append(out, LegacyKey{Issuer: k.Issuer, KID: k.KID, PublicKey: ed25519.PublicKey(pub)})
	}
	return out, nil
}

// decodeKeyBytes decodes standard or URL base64, with or without padding.
func decodeKeyBytes(s string) ([]byte, error) {
	var err error
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		var b []byte
		if b, err = enc.Strict().DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, err
}

// rawURLRE is the alphabet of base64url with no padding. The decoder of Go
// skips \r and \n, so the alphabet is checked first.
var rawURLRE = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// decodeStrict decodes strict base64url with no padding: only the
// alphabet, no padding, and no bits set after the last byte.
func decodeStrict(s string) ([]byte, error) {
	if !rawURLRE.MatchString(s) {
		return nil, errors.New("not base64url with no padding")
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

// magi1Claims is the payload of a magi1. token. kind and scopes are not
// used: a legacy renewal gives a credential, which carries no scopes.
type magi1Claims struct {
	Sub    string          `json:"sub"`
	Kind   json.RawMessage `json:"kind"`
	Scopes json.RawMessage `json:"scopes"`
	Iss    string          `json:"iss"`
	KID    string          `json:"kid"`
	Iat    int64           `json:"iat"`
	Exp    int64           `json:"exp"`
	Name   string          `json:"name,omitempty"`
}

// verifyMagi1 verifies a magi1. token: "magi1.<payload>.<signature>", both
// parts strict base64url with no padding; the payload is JSON; the
// signature is Ed25519 over the ASCII bytes "magi1.<payload>" by the
// legacy key of the kid of the payload, whose issuer must be the iss of
// the payload. exp (seconds) must be after now. The caller checks the
// subject.
func verifyMagi1(tok string, keys []LegacyKey, now time.Time) (magi1Claims, error) {
	var c magi1Claims
	rest, ok := strings.CutPrefix(tok, magi1Prefix)
	if !ok {
		return c, errors.New("not a magi1. token")
	}
	payload, sig, ok := strings.Cut(rest, ".")
	if !ok || strings.Contains(sig, ".") {
		return c, errors.New("not magi1.<payload>.<signature>")
	}
	pb, err := decodeStrict(payload)
	if err != nil {
		return c, fmt.Errorf("payload: %w", err)
	}
	sb, err := decodeStrict(sig)
	if err != nil {
		return c, fmt.Errorf("signature: %w", err)
	}
	if err := json.Unmarshal(pb, &c); err != nil {
		return magi1Claims{}, errors.New("payload: not a JSON object of claims")
	}
	var key *LegacyKey
	for i := range keys {
		if keys[i].KID == c.KID {
			key = &keys[i]
			break
		}
	}
	if key == nil {
		return magi1Claims{}, errors.New("unknown kid")
	}
	if c.Iss != key.Issuer {
		return magi1Claims{}, errors.New("wrong issuer")
	}
	if len(sb) != ed25519.SignatureSize || !ed25519.Verify(key.PublicKey, []byte(magi1Prefix+payload), sb) {
		return magi1Claims{}, errors.New("bad signature")
	}
	if c.Sub == "" || c.Iat <= 0 || c.Exp <= 0 {
		return magi1Claims{}, errors.New("sub, iat, and exp are required")
	}
	if c.Exp <= now.Unix() {
		return magi1Claims{}, errors.New("expired")
	}
	return c, nil
}

// legacyMachine reports whether subject is a machine of Magi: runner:<name>
// or inference:<name>.
func legacyMachine(subject string) bool {
	kind, _, _ := strings.Cut(subject, ":")
	return (kind == "runner" || kind == "inference") && nameRE.MatchString(subject)
}
