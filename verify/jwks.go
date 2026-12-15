package verify

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// key is a public verification key of a JWK set.
type key struct {
	alg      string
	kid      string
	mldsaPub *mldsa.PublicKey
	edPub    ed25519.PublicKey
}

// jwk is a member of a JWK set (section 4.3). Members that a verifier does
// not need are ignored; a private member is never read.
type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	Pub string `json:"pub"`
	X   string `json:"x"`
	Kid string `json:"kid"`
}

// The required members of RFC 7638, in lexicographic order. json.Marshal
// writes the fields in this order with no spaces.
type akpThumb struct {
	Alg string `json:"alg"`
	Kty string `json:"kty"`
	Pub string `json:"pub"`
}

type okpThumb struct {
	Crv string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
}

func thumbprint(members any) string {
	b, err := json.Marshal(members)
	if err != nil {
		panic(err) // a struct of strings always marshals
	}
	sum := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// parseKey reads one public JWK of the algorithm alg. It refuses a key of
// another algorithm (rule 3), a key whose use is not sig, and a kid that is
// not the RFC 7638 thumbprint.
func parseKey(j jwk, alg string) (*key, error) {
	if j.Alg != alg {
		return nil, fmt.Errorf("key %q: alg %q, the audience uses %q", j.Kid, j.Alg, alg)
	}
	if j.Use != "" && j.Use != "sig" {
		return nil, fmt.Errorf("key %q: use %q is not sig", j.Kid, j.Use)
	}
	var k *key
	switch {
	case alg == MLDSA44 && j.Kty == "AKP":
		b, err := strictB64(j.Pub)
		if err != nil {
			return nil, fmt.Errorf("key %q: pub: %v", j.Kid, err)
		}
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA44(), b)
		if err != nil {
			return nil, fmt.Errorf("key %q: pub: %v", j.Kid, err)
		}
		k = &key{alg: MLDSA44, kid: thumbprint(akpThumb{Alg: MLDSA44, Kty: "AKP", Pub: j.Pub}), mldsaPub: pub}
	case alg == EdDSA && j.Kty == "OKP" && j.Crv == "Ed25519":
		x, err := strictB64(j.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("key %q: x is not a %d-byte base64url value", j.Kid, ed25519.PublicKeySize)
		}
		k = &key{alg: EdDSA, kid: thumbprint(okpThumb{Crv: "Ed25519", Kty: "OKP", X: j.X}), edPub: ed25519.PublicKey(x)}
	default:
		return nil, fmt.Errorf("key %q: kty %q crv %q is not a key of %s", j.Kid, j.Kty, j.Crv, alg)
	}
	if j.Kid != k.kid {
		return nil, fmt.Errorf("key %q: kid is not the thumbprint %q", j.Kid, k.kid)
	}
	return k, nil
}

// parseSet reads a JWK set and gives its keys of the algorithm alg by kid.
// A key of another algorithm, or one that does not parse, is left out. A
// set with no key of alg, or with a kid that comes twice, is an error: it is
// not a good key set, and the verifier keeps the last good one.
func parseSet(b []byte, alg string) (map[string]*key, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(b, &set); err != nil {
		return nil, fmt.Errorf("JWK set: %w", err)
	}
	out := map[string]*key{}
	var refused []error
	for _, raw := range set.Keys {
		var j jwk
		if err := json.Unmarshal(raw, &j); err != nil {
			refused = append(refused, err)
			continue
		}
		k, err := parseKey(j, alg)
		if err != nil {
			refused = append(refused, err)
			continue
		}
		if _, dup := out[k.kid]; dup {
			return nil, fmt.Errorf("JWK set: kid %q comes twice", k.kid)
		}
		out[k.kid] = k
	}
	if len(out) == 0 && len(refused) == 0 {
		return nil, fmt.Errorf("JWK set: no %s key", alg)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("JWK set: no usable %s key: %w", alg, errors.Join(refused...))
	}
	return out, nil
}
