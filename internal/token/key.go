package token

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// The algorithms of section 4.2. Each audience has exactly one.
const (
	MLDSA44 = "ML-DSA-44"
	EdDSA   = "EdDSA"
)

// Key is a signing key (with its private part) or a verification key (only
// the public part) of one algorithm. Its kid is the RFC 7638 thumbprint of
// its JWK.
type Key struct {
	alg      string
	kid      string
	mldsaPub *mldsa.PublicKey
	mldsaKey *mldsa.PrivateKey // nil in a public key
	edPub    ed25519.PublicKey
	edKey    ed25519.PrivateKey // nil in a public key
}

// Alg is the JWK alg of the key: MLDSA44 or EdDSA.
func (k *Key) Alg() string { return k.alg }

// KID is the key ID: the RFC 7638 thumbprint of the JWK.
func (k *Key) KID() string { return k.kid }

// Public gives the key without its private part.
func (k *Key) Public() *Key {
	return &Key{alg: k.alg, kid: k.kid, mldsaPub: k.mldsaPub, edPub: k.edPub}
}

func (k *Key) private() bool { return k.mldsaKey != nil || k.edKey != nil }

// GenerateKey makes a new random signing key of the algorithm alg.
func GenerateKey(alg string) (*Key, error) {
	switch alg {
	case MLDSA44:
		sk, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			return nil, err
		}
		return newMLDSAKey(sk.PublicKey(), sk), nil
	case EdDSA:
		pub, sk, err := ed25519.GenerateKey(nil)
		if err != nil {
			return nil, err
		}
		return newEdKey(pub, sk), nil
	}
	return nil, fmt.Errorf("token: unknown algorithm %q (want %s or %s)", alg, MLDSA44, EdDSA)
}

func newMLDSAKey(pub *mldsa.PublicKey, sk *mldsa.PrivateKey) *Key {
	return &Key{alg: MLDSA44, kid: thumbprint(akpThumb{Alg: MLDSA44, Kty: "AKP", Pub: base64.RawURLEncoding.EncodeToString(pub.Bytes())}), mldsaPub: pub, mldsaKey: sk}
}

func newEdKey(pub ed25519.PublicKey, sk ed25519.PrivateKey) *Key {
	return &Key{alg: EdDSA, kid: thumbprint(okpThumb{Crv: "Ed25519", Kty: "OKP", X: base64.RawURLEncoding.EncodeToString(pub)}), edPub: pub, edKey: sk}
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

// jwk is the JSON form of a key (section 4.3).
type jwk struct {
	Kty  string `json:"kty"`
	Crv  string `json:"crv,omitempty"`
	Alg  string `json:"alg"`
	Pub  string `json:"pub,omitempty"`
	Priv string `json:"priv,omitempty"`
	X    string `json:"x,omitempty"`
	D    string `json:"d,omitempty"`
	Kid  string `json:"kid"`
}

// MarshalJWK gives the JWK of the key, with its private part if it has one.
func (k *Key) MarshalJWK() ([]byte, error) {
	j := jwk{Alg: k.alg, Kid: k.kid}
	switch k.alg {
	case MLDSA44:
		j.Kty, j.Pub = "AKP", base64.RawURLEncoding.EncodeToString(k.mldsaPub.Bytes())
		if k.mldsaKey != nil {
			j.Priv = base64.RawURLEncoding.EncodeToString(k.mldsaKey.Bytes())
		}
	case EdDSA:
		j.Kty, j.Crv, j.X = "OKP", "Ed25519", base64.RawURLEncoding.EncodeToString(k.edPub)
		if k.edKey != nil {
			j.D = base64.RawURLEncoding.EncodeToString(k.edKey.Seed())
		}
	default:
		return nil, fmt.Errorf("token: key has no algorithm")
	}
	return json.Marshal(j)
}

// ParseJWK reads one JWK: AKP with alg ML-DSA-44, or OKP with crv Ed25519
// and alg EdDSA. The private part (priv or d) is optional; when it is there
// it must give the public part. The kid must be the thumbprint.
func ParseJWK(data []byte) (*Key, error) {
	var j jwk
	if err := json.Unmarshal(data, &j); err != nil {
		return nil, fmt.Errorf("token: JWK: %w", err)
	}
	var k *Key
	switch {
	case j.Kty == "AKP" && j.Alg == MLDSA44:
		if j.Crv != "" || j.X != "" || j.D != "" {
			return nil, errors.New("token: JWK: AKP key with OKP members")
		}
		pubBytes, err := strictB64(j.Pub)
		if err != nil {
			return nil, fmt.Errorf("token: JWK pub: %w", err)
		}
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA44(), pubBytes)
		if err != nil {
			return nil, fmt.Errorf("token: JWK pub: %w", err)
		}
		var sk *mldsa.PrivateKey
		if j.Priv != "" {
			seed, err := strictB64(j.Priv)
			if err != nil {
				return nil, fmt.Errorf("token: JWK priv: %w", err)
			}
			if sk, err = mldsa.NewPrivateKey(mldsa.MLDSA44(), seed); err != nil {
				return nil, fmt.Errorf("token: JWK priv: %w", err)
			}
			if !sk.PublicKey().Equal(pub) {
				return nil, errors.New("token: JWK: priv does not match pub")
			}
		}
		k = newMLDSAKey(pub, sk)
	case j.Kty == "OKP" && j.Crv == "Ed25519" && j.Alg == EdDSA:
		if j.Pub != "" || j.Priv != "" {
			return nil, errors.New("token: JWK: OKP key with AKP members")
		}
		x, err := strictB64(j.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("token: JWK x: not a %d-byte base64url value", ed25519.PublicKeySize)
		}
		var sk ed25519.PrivateKey
		if j.D != "" {
			d, err := strictB64(j.D)
			if err != nil || len(d) != ed25519.SeedSize {
				return nil, fmt.Errorf("token: JWK d: not a %d-byte base64url value", ed25519.SeedSize)
			}
			sk = ed25519.NewKeyFromSeed(d)
			if !bytes.Equal(sk.Public().(ed25519.PublicKey), x) {
				return nil, errors.New("token: JWK: d does not match x")
			}
		}
		k = newEdKey(ed25519.PublicKey(x), sk)
	default:
		return nil, fmt.Errorf("token: JWK: unsupported key kty=%q crv=%q alg=%q", j.Kty, j.Crv, j.Alg)
	}
	if j.Kid != k.kid {
		return nil, fmt.Errorf("token: JWK: kid %q is not the thumbprint %q", j.Kid, k.kid)
	}
	return k, nil
}

// LoadKeyFile reads a key file: one JWK (section 4.3).
func LoadKeyFile(path string) (*Key, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := ParseJWK(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

// WriteKeyFile writes the JWK of the key, with its private part, to a new
// file of mode 600. It refuses to replace a file that exists.
func WriteKeyFile(path string, k *Key) (err error) {
	data, err := k.MarshalJWK()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(path)
		}
	}()
	// The umask can only remove bits; Chmod makes the mode exact.
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	_, err = f.Write(append(data, '\n'))
	return err
}
