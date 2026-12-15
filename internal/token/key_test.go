package token

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The Ed25519 key of RFC 8037 appendix A.1.
const (
	rfc8037D = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"
	rfc8037X = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
)

// handThumbprint is RFC 7638 done by hand: the JSON of the required members
// in lexicographic order with no spaces, SHA-256, base64url.
func handThumbprint(json string) string {
	sum := sha256.Sum256([]byte(json))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestThumbprintOKP(t *testing.T) {
	k, err := ParseJWK([]byte(`{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","x":"` + rfc8037X + `","d":"` + rfc8037D +
		`","kid":"kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"}`))
	if err != nil {
		t.Fatal(err)
	}
	want := handThumbprint(`{"crv":"Ed25519","kty":"OKP","x":"` + rfc8037X + `"}`)
	// The thumbprint of RFC 8037 appendix A.3.
	if want != "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k" {
		t.Fatalf("hand thumbprint %q, want the RFC 8037 value", want)
	}
	if k.KID() != want {
		t.Fatalf("kid %q, want %q", k.KID(), want)
	}
}

func TestThumbprintAKP(t *testing.T) {
	seed := make([]byte, mldsa.PrivateKeySize)
	for i := range seed {
		seed[i] = byte(i)
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
	if err != nil {
		t.Fatal(err)
	}
	pub := base64.RawURLEncoding.EncodeToString(sk.PublicKey().Bytes())
	want := handThumbprint(`{"alg":"ML-DSA-44","kty":"AKP","pub":"` + pub + `"}`)
	k, err := ParseJWK([]byte(`{"kty":"AKP","alg":"ML-DSA-44","pub":"` + pub + `","priv":"` +
		base64.RawURLEncoding.EncodeToString(seed) + `","kid":"` + want + `"}`))
	if err != nil {
		t.Fatal(err)
	}
	if k.KID() != want {
		t.Fatalf("kid %q, want %q", k.KID(), want)
	}
}

// A key goes through a written and reloaded key file, then signs a token
// that the original key verifies, and the other way.
func TestKeyFileRoundTrip(t *testing.T) {
	for _, alg := range []string{MLDSA44, EdDSA} {
		t.Run(alg, func(t *testing.T) {
			orig, err := GenerateKey(alg)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "key.jwk")
			if err := WriteKeyFile(path, orig); err != nil {
				t.Fatal(err)
			}
			loaded, err := LoadKeyFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if loaded.KID() != orig.KID() || loaded.Alg() != alg {
				t.Fatalf("loaded kid %q alg %q, want %q %q", loaded.KID(), loaded.Alg(), orig.KID(), alg)
			}
			now := time.Unix(1_800_000_000, 0)
			for _, pair := range []struct {
				name           string
				signer, public *Key
			}{{"loaded signs", loaded, orig.Public()}, {"original signs", orig, loaded.Public()}} {
				tok, err := Issue(testClaims(now), pair.signer)
				if err != nil {
					t.Fatalf("%s: %v", pair.name, err)
				}
				cfg := testConfig(alg, now, pair.public)
				if _, err := Verify(tok, cfg); err != nil {
					t.Fatalf("%s: verify: %v", pair.name, err)
				}
			}
		})
	}
}

func TestWriteKeyFileModeAndNoReplace(t *testing.T) {
	k, err := GenerateKey(EdDSA)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "key.jwk")
	if err := WriteKeyFile(path, k); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o, want 600", st.Mode().Perm())
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	other, err := GenerateKey(EdDSA)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteKeyFile(path, other); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("second write: %v, want an error of an existing file", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("the second write changed the file")
	}
}

// The key file has the members of section 4.3.
func TestKeyFileMembers(t *testing.T) {
	for alg, want := range map[string][]string{
		MLDSA44: {`"kty":"AKP"`, `"alg":"ML-DSA-44"`, `"pub":"`, `"priv":"`, `"kid":"`},
		EdDSA:   {`"kty":"OKP"`, `"crv":"Ed25519"`, `"alg":"EdDSA"`, `"x":"`, `"d":"`, `"kid":"`},
	} {
		k, err := GenerateKey(alg)
		if err != nil {
			t.Fatal(err)
		}
		b, err := k.MarshalJWK()
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range want {
			if !strings.Contains(string(b), m) {
				t.Errorf("%s JWK %s has no %s", alg, b, m)
			}
		}
		pub, err := k.Public().MarshalJWK()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(pub), `"priv"`) || strings.Contains(string(pub), `"d"`) {
			t.Errorf("%s public JWK %s has a private member", alg, pub)
		}
	}
}

func TestParseJWKRefuses(t *testing.T) {
	good := `{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","x":"` + rfc8037X + `","d":"` + rfc8037D +
		`","kid":"kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"}`
	if _, err := ParseJWK([]byte(good)); err != nil {
		t.Fatalf("good JWK: %v", err)
	}
	other, err := GenerateKey(EdDSA)
	if err != nil {
		t.Fatal(err)
	}
	otherJWK, err := other.MarshalJWK()
	if err != nil {
		t.Fatal(err)
	}
	otherD := strings.Split(strings.Split(string(otherJWK), `"d":"`)[1], `"`)[0]
	for name, data := range map[string]string{
		"wrong kid":        strings.Replace(good, `"kid":"kPrK`, `"kid":"xPrK`, 1),
		"no kid":           strings.Replace(good, `,"kid":"kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"`, ``, 1),
		"d of another key": strings.Replace(good, rfc8037D, otherD, 1),
		"no alg":           strings.Replace(good, `"alg":"EdDSA",`, ``, 1),
		"alg of AKP":       strings.Replace(good, `"alg":"EdDSA"`, `"alg":"ML-DSA-44"`, 1),
		"padded x":         strings.Replace(good, rfc8037X, rfc8037X+"=", 1),
		"short x":          strings.Replace(good, rfc8037X, rfc8037X[:40], 1),
	} {
		if _, err := ParseJWK([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
