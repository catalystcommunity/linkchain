package main

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/catalystcommunity/linkchain/internal/token"
)

// keygen writes a key file of mode 600 that loads and signs, and prints its
// kid.
func TestKeygen(t *testing.T) {
	for alg, aud := range map[string]string{token.MLDSA44: "", token.EdDSA: "nats"} {
		t.Run(alg, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "key.jwk")
			var out bytes.Buffer
			args := []string{"keygen", "--alg", alg, "--out", path}
			if aud != "" {
				args = append(args, "--aud", aud)
			}
			if err := command(args, &out, io.Discard); err != nil {
				t.Fatal(err)
			}
			st, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if st.Mode().Perm() != 0o600 {
				t.Fatalf("mode %o, want 600", st.Mode().Perm())
			}
			k, err := token.LoadKeyFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if k.Alg() != alg || k.Audience() != aud {
				t.Fatalf("alg %q aud %q, want %q %q", k.Alg(), k.Audience(), alg, aud)
			}
			if b, _ := os.ReadFile(path); aud != "" && !strings.Contains(string(b), `"linkchain_aud":"`+aud+`"`) {
				t.Fatalf("the key file has no linkchain_aud: %s", b)
			}
			if out.String() != k.KID()+"\n" {
				t.Fatalf("printed %q, want the kid %q", out.String(), k.KID()+"\n")
			}
			now := time.Now()
			tok, err := token.Issue(token.Claims{Iss: "https://l.example", Sub: "service:magi", Aud: "magi", ClientID: "magi",
				Iat: now.Unix(), Exp: now.Add(time.Hour).Unix()}, k)
			if err != nil {
				t.Fatal(err)
			}
			cfg := token.Config{Alg: alg, Issuer: "https://l.example", Audience: "magi", Keys: []*token.Key{k.Public()}}
			if _, err := token.Verify(tok, cfg); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestKeygenDoesNotReplace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.jwk")
	if err := os.WriteFile(path, []byte("keep me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := command([]string{"keygen", "--alg", token.EdDSA, "--aud", "nats", "--out", path}, &out, io.Discard)
	if !errors.Is(err, fs.ErrExist) {
		t.Fatalf("keygen over a file: %v, want an error of an existing file", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "keep me\n" {
		t.Fatalf("the file changed: %q", b)
	}
	if out.Len() != 0 {
		t.Fatalf("printed %q, want nothing", out.String())
	}
}

func TestKeygenRefuses(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key.jwk")
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"unknown alg":        {[]string{"keygen", "--alg", "HS256", "--out", path}, `unknown algorithm "HS256"`},
		"no alg":             {[]string{"keygen", "--out", path}, "usage: linkchain keygen"},
		"no out":             {[]string{"keygen", "--alg", token.EdDSA, "--aud", "nats"}, "usage: linkchain keygen"},
		"extra arg":          {[]string{"keygen", "--alg", token.EdDSA, "--aud", "nats", "--out", path, "more"}, `unexpected argument "more"`},
		"unknown cmd":        {[]string{"keygen2"}, `unknown command "keygen2"`},
		"EdDSA with no aud":  {[]string{"keygen", "--alg", token.EdDSA, "--out", path}, "an EdDSA key signs for exactly one audience: give --aud AUDIENCE"},
		"ML-DSA with an aud": {[]string{"keygen", "--alg", token.MLDSA44, "--aud", "magi", "--out", path}, "it takes no --aud"},
		"bad aud":            {[]string{"keygen", "--alg", token.EdDSA, "--aud", "Nats!", "--out", path}, `audience "Nats!" is not 1 to 64 characters`},
	} {
		err := command(tc.args, io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
		if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s: a file was written (%v)", name, err)
		}
	}
}
